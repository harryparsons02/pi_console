"""Hardened authentication, TOTP 2FA, server-side sessions, and rate limiting for Pi Console."""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import socket
import threading
import time
from pathlib import Path
from typing import Any, Optional

import pyotp
import qrcode
import qrcode.image.svg
from fastapi import HTTPException, Request, Response, WebSocket
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("PI_CONSOLE_DATA_DIR") or (BASE_DIR / "data"))
AUTH_FILE = DATA_DIR / "auth.json"
SESSIONS_FILE = DATA_DIR / "sessions.json"
RATELIMIT_FILE = DATA_DIR / "ratelimit.json"
COOKIE_NAME = "pi_console_session"
DEFAULT_MAX_AGE = 60 * 60 * 24 * 7   # 7 days
REMEMBER_MAX_AGE = 60 * 60 * 24 * 30  # 30 days
PBKDF2_ITERATIONS = 310_000
CHALLENGE_MAX_AGE = 300               # 5 minutes to complete 2FA step
CHALLENGE_MAX_FAILS = 3               # Burn challenge after 3 wrong 2FA attempts

# Rate limiting thresholds (per-IP & global)
IP_SOFT_LIMIT = 5          # 5 failures -> 5 minute lockout
IP_SOFT_LOCK_SEC = 300
IP_HARD_LIMIT = 10         # 10 failures -> 30 minute lockout
IP_HARD_LOCK_SEC = 1800
GLOBAL_WINDOW_SEC = 300
GLOBAL_MAX_ATTEMPTS = 20   # Protects against distributed multi-IP guessing

_lock = threading.Lock()
_ip_failures: dict[str, list[float]] = {}
_ip_lockout_until: dict[str, float] = {}
_global_failures: list[float] = []
_pending_totp: dict[str, Any] = {}
_used_challenges: dict[str, float] = {}
_challenge_failures: dict[str, int] = {}
_ratelimit_loaded = False


def _ensure_data_dir() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    _ensure_data_dir()
    tmp = path.with_suffix(".tmp")
    with tmp.open("w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    os.chmod(tmp, 0o600)
    tmp.replace(path)


def _load_auth_data() -> dict[str, Any]:
    _ensure_data_dir()
    if not AUTH_FILE.exists():
        data = {
            "secret_key": secrets.token_hex(32),
            "password_hash": None,
            "salt": None,
            "iterations": PBKDF2_ITERATIONS,
            "username": "pi",
            "totp_enabled": False,
            "totp_secret": None,
            "totp_last_step": 0,
            "recovery_codes": [],
            "created_at": time.time(),
        }
        _atomic_write_json(AUTH_FILE, data)
        return data
    with AUTH_FILE.open("r", encoding="utf-8") as f:
        return json.load(f)


def _load_sessions() -> dict[str, dict[str, Any]]:
    _ensure_data_dir()
    if not SESSIONS_FILE.exists():
        return {}
    try:
        with SESSIONS_FILE.open("r", encoding="utf-8") as f:
            data = json.load(f)
        now = time.time()
        active = {sid: meta for sid, meta in data.items() if meta.get("expires_at", 0) > now}
        if len(active) != len(data):
            _atomic_write_json(SESSIONS_FILE, active)
        return active
    except Exception:
        return {}


def _save_sessions(sessions: dict[str, dict[str, Any]]) -> None:
    _atomic_write_json(SESSIONS_FILE, sessions)


def _hash_password(password: str, salt_hex: str, iterations: int = PBKDF2_ITERATIONS) -> str:
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt_hex),
        iterations,
    )
    return dk.hex()


def _hash_recovery_code(code: str, salt_hex: str) -> str:
    normalized = re.sub(r"[^A-Z0-9]", "", code.upper())
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        normalized.encode("utf-8"),
        bytes.fromhex(salt_hex),
        100_000,
    )
    return dk.hex()


def _generate_recovery_codes(count: int = 8) -> tuple[list[str], list[dict[str, str]]]:
    plain: list[str] = []
    hashed: list[dict[str, str]] = []
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # Avoid ambiguous 0/O/1/I
    for _ in range(count):
        part1 = "".join(secrets.choice(alphabet) for _ in range(4))
        part2 = "".join(secrets.choice(alphabet) for _ in range(4))
        code = f"{part1}-{part2}"
        salt = secrets.token_hex(12)
        plain.append(code)
        hashed.append({"salt": salt, "hash": _hash_recovery_code(code, salt)})
    return plain, hashed


def _make_qr_svg_data_uri(provisioning_uri: str) -> str:
    img = qrcode.make(provisioning_uri, image_factory=qrcode.image.svg.SvgPathImage, box_size=8, border=2)
    buf = io.BytesIO()
    img.save(buf)
    b64 = base64.b64encode(buf.getvalue()).decode("ascii")
    return f"data:image/svg+xml;base64,{b64}"


def is_setup_complete() -> bool:
    data = _load_auth_data()
    return bool(data.get("password_hash") and data.get("salt"))


def is_2fa_enabled() -> bool:
    data = _load_auth_data()
    return bool(data.get("totp_enabled") and data.get("totp_secret"))


def get_2fa_status() -> dict[str, Any]:
    data = _load_auth_data()
    enabled = bool(data.get("totp_enabled") and data.get("totp_secret"))
    return {
        "enabled": enabled,
        "recovery_codes_remaining": len(data.get("recovery_codes") or []) if enabled else 0,
    }


def get_username() -> str:
    data = _load_auth_data()
    return data.get("username") or "pi"


def get_client_ip(request: Request) -> str:
    """Only trust proxy headers when arriving from local nginx reverse proxy."""
    peer = request.client.host if request.client else "unknown"
    if peer in ("127.0.0.1", "::1"):
        real_ip = (request.headers.get("x-real-ip") or "").strip()
        # If nginx real_ip resolved a non-loopback client IP, trust it directly
        if real_ip and real_ip not in ("127.0.0.1", "::1"):
            return real_ip
        # Fallback for Tailscale Funnel/Serve when connecting via 127.0.0.1:
        # Take the rightmost non-loopback IP appended by the local trusted proxy
        xff = request.headers.get("x-forwarded-for") or ""
        if xff:
            for hop in reversed([h.strip() for h in xff.split(",") if h.strip()]):
                if hop not in ("127.0.0.1", "::1"):
                    return hop
        if real_ip:
            return real_ip
    return peer


def get_cookie_path(request: Request) -> str:
    """Scope cookie to /console when behind /console reverse proxy so other apps on / never receive it."""
    prefix = (request.headers.get("x-forwarded-prefix") or "").strip()
    if prefix.startswith("/") and len(prefix) > 1:
        return prefix.rstrip("/")
    return "/"


def is_https_request(request: Request | WebSocket) -> bool:
    proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
    if proto == "https":
        return True
    return request.url.scheme in ("https", "wss")


def setup_password(username: str, password: str) -> None:
    if is_setup_complete():
        raise HTTPException(status_code=400, detail="Console password is already configured")
    clean_user = (username or "pi").strip()
    if not clean_user or len(clean_user) > 32:
        raise HTTPException(status_code=400, detail="Username must be between 1 and 32 characters")
    if len(password) < 8:
        raise HTTPException(status_code=400, detail="Password must be at least 8 characters")
    data = _load_auth_data()
    salt = secrets.token_hex(16)
    data["username"] = clean_user
    data["salt"] = salt
    data["iterations"] = PBKDF2_ITERATIONS
    data["password_hash"] = _hash_password(password, salt, PBKDF2_ITERATIONS)
    data["updated_at"] = time.time()
    _atomic_write_json(AUTH_FILE, data)


def change_password(current_password: str, new_password: str) -> None:
    if not verify_credentials(get_username(), current_password, check_user=False):
        raise HTTPException(status_code=403, detail="Current password is incorrect")
    if len(new_password) < 8:
        raise HTTPException(status_code=400, detail="New password must be at least 8 characters")
    with _lock:
        data = _load_auth_data()
        salt = secrets.token_hex(16)
        data["salt"] = salt
        data["iterations"] = PBKDF2_ITERATIONS
        data["password_hash"] = _hash_password(new_password, salt, PBKDF2_ITERATIONS)
        data["secret_key"] = secrets.token_hex(32)
        data["updated_at"] = time.time()
        _atomic_write_json(AUTH_FILE, data)
        _save_sessions({})


def verify_credentials(username: str, password: str, check_user: bool = True) -> bool:
    """Constant-time verification to prevent username enumeration via timing."""
    data = _load_auth_data()
    if not data.get("password_hash") or not data.get("salt"):
        return False
    stored_iters = int(data.get("iterations") or 260_000)
    expected_user = (data.get("username") or "pi").lower()
    given_user = (username or "").strip().lower()

    actual_hash = _hash_password(password or "", data["salt"], stored_iters)
    pwd_ok = hmac.compare_digest(data["password_hash"], actual_hash)
    user_ok = True if not check_user else hmac.compare_digest(expected_user, given_user)
    return bool(pwd_ok and user_ok)


def _verify_totp_secret(secret: str, code: str, last_step: int = 0) -> tuple[bool, int]:
    """Verify a 6-digit TOTP code with +-1 window tolerance & replay protection."""
    clean = re.sub(r"\s+", "", code or "")
    if not re.match(r"^\d{6}$", clean):
        return False, last_step
    totp = pyotp.TOTP(secret)
    now = int(time.time())
    current_step = now // totp.interval
    for offset in (0, -1, 1):
        step = current_step + offset
        if step <= last_step:
            continue
        expected = totp.at(step * totp.interval)
        if hmac.compare_digest(expected, clean):
            return True, step
    return False, last_step


def verify_second_factor(code: str) -> tuple[bool, str]:
    """Verify either a live 6-digit TOTP code or a single-use recovery code."""
    with _lock:
        data = _load_auth_data()
        if not data.get("totp_enabled") or not data.get("totp_secret"):
            return True, "none"

        ok, new_step = _verify_totp_secret(
            data["totp_secret"],
            code,
            int(data.get("totp_last_step") or 0),
        )
        if ok:
            data["totp_last_step"] = new_step
            _atomic_write_json(AUTH_FILE, data)
            return True, "totp"

        # Try single-use recovery codes (format XXXX-XXXX)
        codes = data.get("recovery_codes") or []
        matched_idx = -1
        for idx, item in enumerate(codes):
            cand = _hash_recovery_code(code or "", item["salt"])
            if hmac.compare_digest(item["hash"], cand):
                matched_idx = idx
                break
        if matched_idx >= 0:
            codes.pop(matched_idx)
            data["recovery_codes"] = codes
            _atomic_write_json(AUTH_FILE, data)
            return True, "recovery"

        return False, "invalid"


def begin_2fa_setup(current_password: str) -> dict[str, Any]:
    if not verify_credentials(get_username(), current_password, check_user=False):
        raise HTTPException(status_code=403, detail="Current password is incorrect")
    if is_2fa_enabled():
        raise HTTPException(status_code=400, detail="2FA is already enabled. Disable it first to re-enroll.")

    secret = pyotp.random_base32()
    host_label = socket.gethostname() or "raspberrypi"
    account = f"{get_username()}@{host_label}"
    uri = pyotp.TOTP(secret).provisioning_uri(name=account, issuer_name="Pi Console")
    qr_data_uri = _make_qr_svg_data_uri(uri)

    with _lock:
        _pending_totp.clear()
        _pending_totp.update({"secret": secret, "created_at": time.time()})

    return {
        "secret": secret,
        "account": account,
        "issuer": "Pi Console",
        "qr_svg": qr_data_uri,
    }


def confirm_2fa_setup(code: str) -> dict[str, Any]:
    with _lock:
        secret = _pending_totp.get("secret")
        created_at = _pending_totp.get("created_at", 0)
        if not secret or (time.time() - created_at) > 600:
            raise HTTPException(status_code=400, detail="2FA setup session expired. Please start setup again.")
        ok, step = _verify_totp_secret(secret, code, last_step=0)
        if not ok:
            raise HTTPException(status_code=400, detail="Invalid 6-digit authenticator code. Check your device clock and try again.")

        plain_codes, hashed_codes = _generate_recovery_codes(8)
        data = _load_auth_data()
        data["totp_enabled"] = True
        data["totp_secret"] = secret
        data["totp_last_step"] = step
        data["recovery_codes"] = hashed_codes
        data["updated_at"] = time.time()
        _atomic_write_json(AUTH_FILE, data)
        _pending_totp.clear()

    return {
        "ok": True,
        "enabled": True,
        "recovery_codes": plain_codes,
    }


def disable_2fa(current_password: str, code: str) -> dict[str, Any]:
    if not verify_credentials(get_username(), current_password, check_user=False):
        raise HTTPException(status_code=403, detail="Current password is incorrect")
    if not is_2fa_enabled():
        return {"ok": True, "enabled": False}
    ok, _ = verify_second_factor(code)
    if not ok:
        raise HTTPException(status_code=403, detail="Invalid authenticator or recovery code")
    with _lock:
        data = _load_auth_data()
        data["totp_enabled"] = False
        data["totp_secret"] = None
        data["totp_last_step"] = 0
        data["recovery_codes"] = []
        data["updated_at"] = time.time()
        _atomic_write_json(AUTH_FILE, data)
    return {"ok": True, "enabled": False}


def regenerate_recovery_codes(current_password: str, code: str) -> dict[str, Any]:
    if not verify_credentials(get_username(), current_password, check_user=False):
        raise HTTPException(status_code=403, detail="Current password is incorrect")
    if not is_2fa_enabled():
        raise HTTPException(status_code=400, detail="2FA is not enabled")
    ok, _ = verify_second_factor(code)
    if not ok:
        raise HTTPException(status_code=403, detail="Invalid authenticator code")
    with _lock:
        plain_codes, hashed_codes = _generate_recovery_codes(8)
        data = _load_auth_data()
        data["recovery_codes"] = hashed_codes
        data["updated_at"] = time.time()
        _atomic_write_json(AUTH_FILE, data)
    return {"ok": True, "recovery_codes": plain_codes}


def _get_serializer() -> URLSafeTimedSerializer:
    data = _load_auth_data()
    return URLSafeTimedSerializer(data["secret_key"], salt="pi-console-auth-v2")


def _get_challenge_serializer() -> URLSafeTimedSerializer:
    data = _load_auth_data()
    return URLSafeTimedSerializer(data["secret_key"], salt="pi-console-2fa-challenge-v1")


def create_2fa_challenge(username: str, remember: bool, client_ip: str) -> str:
    nonce = secrets.token_urlsafe(16)
    return _get_challenge_serializer().dumps(
        {"u": username, "r": bool(remember), "ip": client_ip, "n": nonce}
    )


def consume_2fa_challenge(challenge_token: str, client_ip: str, mark_used: bool = False) -> dict[str, Any]:
    try:
        payload = _get_challenge_serializer().loads(challenge_token, max_age=CHALLENGE_MAX_AGE)
    except (BadSignature, SignatureExpired):
        raise HTTPException(status_code=401, detail="2FA challenge expired. Please sign in again.")

    if payload.get("ip") != client_ip:
        raise HTTPException(status_code=401, detail="2FA challenge IP mismatch. Please sign in again.")

    nonce = payload.get("n")
    with _lock:
        now = time.time()
        # Prune old nonces
        for k in [k for k, ts in _used_challenges.items() if now - ts > CHALLENGE_MAX_AGE + 60]:
            del _used_challenges[k]
        if nonce in _used_challenges:
            raise HTTPException(status_code=401, detail="2FA challenge already used. Please sign in again.")
        if mark_used and nonce:
            _used_challenges[nonce] = now

    return payload


def _load_ratelimit_unlocked() -> None:
    global _ratelimit_loaded
    if _ratelimit_loaded:
        return
    _ratelimit_loaded = True
    if not RATELIMIT_FILE.exists():
        return
    try:
        raw = json.loads(RATELIMIT_FILE.read_text(encoding="utf-8"))
        now = time.time()
        for ip, until in (raw.get("lockouts") or {}).items():
            if float(until) > now:
                _ip_lockout_until[ip] = float(until)
        for ip, ts_list in (raw.get("failures") or {}).items():
            recent = [float(t) for t in ts_list if now - float(t) < IP_HARD_LOCK_SEC]
            if recent:
                _ip_failures[ip] = recent
    except Exception:
        pass


def _save_ratelimit_unlocked() -> None:
    now = time.time()
    payload = {
        "lockouts": {ip: until for ip, until in _ip_lockout_until.items() if until > now},
        "failures": {
            ip: [t for t in ts_list if now - t < IP_HARD_LOCK_SEC]
            for ip, ts_list in _ip_failures.items()
            if any(now - t < IP_HARD_LOCK_SEC for t in ts_list)
        },
    }
    try:
        _atomic_write_json(RATELIMIT_FILE, payload)
    except Exception:
        pass


def record_challenge_failure(challenge_token: str) -> None:
    """Burn a 2FA challenge after CHALLENGE_MAX_FAILS failed code attempts."""
    try:
        payload = _get_challenge_serializer().loads(challenge_token, max_age=CHALLENGE_MAX_AGE)
        nonce = payload.get("n")
        if not nonce:
            return
        with _lock:
            fails = _challenge_failures.get(nonce, 0) + 1
            _challenge_failures[nonce] = fails
            if fails >= CHALLENGE_MAX_FAILS:
                _used_challenges[nonce] = time.time()
                _challenge_failures.pop(nonce, None)
    except Exception:
        pass


def check_rate_limit(client_ip: str) -> None:
    now = time.time()
    with _lock:
        _load_ratelimit_unlocked()
        lock_until = _ip_lockout_until.get(client_ip, 0.0)
        if now < lock_until:
            remaining = max(1, int(lock_until - now))
            raise HTTPException(
                status_code=429,
                detail=f"Too many failed login attempts. Try again in {remaining}s.",
            )
        recent_global = [t for t in _global_failures if now - t < GLOBAL_WINDOW_SEC]
        _global_failures[:] = recent_global
        if len(recent_global) >= GLOBAL_MAX_ATTEMPTS:
            raise HTTPException(
                status_code=429,
                detail="Login temporarily locked due to high failed-attempt volume. Try again in a few minutes.",
            )


def record_failed_attempt(client_ip: str) -> None:
    now = time.time()
    with _lock:
        _load_ratelimit_unlocked()
        recent = [t for t in _ip_failures.get(client_ip, []) if now - t < IP_HARD_LOCK_SEC]
        recent.append(now)
        _ip_failures[client_ip] = recent
        _global_failures.append(now)

        if len(recent) >= IP_HARD_LIMIT:
            _ip_lockout_until[client_ip] = now + IP_HARD_LOCK_SEC
        elif len(recent) >= IP_SOFT_LIMIT:
            _ip_lockout_until[client_ip] = now + IP_SOFT_LOCK_SEC
        _save_ratelimit_unlocked()


def clear_failed_attempts(client_ip: str) -> None:
    with _lock:
        _load_ratelimit_unlocked()
        changed = (client_ip in _ip_failures) or (client_ip in _ip_lockout_until)
        _ip_failures.pop(client_ip, None)
        _ip_lockout_until.pop(client_ip, None)
        if changed:
            _save_ratelimit_unlocked()


def create_session_cookie(
    response: Response,
    request: Request,
    username: str,
    remember: bool = True,
) -> str:
    sid = secrets.token_urlsafe(32)
    max_age = REMEMBER_MAX_AGE if remember else DEFAULT_MAX_AGE
    now = time.time()
    with _lock:
        sessions = _load_sessions()
        sessions[sid] = {
            "username": username,
            "created_at": int(now),
            "last_seen": int(now),
            "expires_at": int(now + max_age),
            "ip": get_client_ip(request),
            "ua": (request.headers.get("user-agent") or "")[:120],
        }
        _save_sessions(sessions)

    serializer = _get_serializer()
    token = serializer.dumps({"u": username, "sid": sid, "t": int(now)})
    cookie_path = get_cookie_path(request)
    # Clear any legacy root-scoped cookie when migrating to /console scope
    if cookie_path != "/":
        response.delete_cookie(key=COOKIE_NAME, path="/")
    response.set_cookie(
        key=COOKIE_NAME,
        value=token,
        max_age=max_age,
        httponly=True,
        secure=is_https_request(request),
        samesite="lax",
        path=cookie_path,
    )
    return sid


def revoke_session_from_request(request: Request, response: Response) -> None:
    token = request.cookies.get(COOKIE_NAME)
    if token:
        try:
            payload = _get_serializer().loads(token, max_age=REMEMBER_MAX_AGE)
            sid = payload.get("sid")
            if sid:
                with _lock:
                    sessions = _load_sessions()
                    if sid in sessions:
                        del sessions[sid]
                        _save_sessions(sessions)
        except Exception:
            pass
    response.delete_cookie(key=COOKIE_NAME, path="/")
    cookie_path = get_cookie_path(request)
    if cookie_path != "/":
        response.delete_cookie(key=COOKIE_NAME, path=cookie_path)


def revoke_all_sessions() -> int:
    with _lock:
        sessions = _load_sessions()
        count = len(sessions)
        _save_sessions({})
        return count


def list_active_sessions() -> list[dict[str, Any]]:
    with _lock:
        sessions = _load_sessions()
        return [
            {
                "id_prefix": sid[:8],
                "username": meta.get("username"),
                "ip": meta.get("ip"),
                "created_at": meta.get("created_at"),
                "ua": meta.get("ua"),
            }
            for sid, meta in sessions.items()
        ]


def get_authenticated_user(request: Request | WebSocket) -> Optional[str]:
    if not is_setup_complete():
        return None
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        return None
    serializer = _get_serializer()
    try:
        payload = serializer.loads(token, max_age=REMEMBER_MAX_AGE)
    except (BadSignature, SignatureExpired):
        return None

    sid = payload.get("sid")
    user = payload.get("u")
    if not sid or not user:
        return None

    with _lock:
        sessions = _load_sessions()
        meta = sessions.get(sid)
        if not meta or meta.get("expires_at", 0) <= time.time():
            return None
        if meta.get("username") != user:
            return None
    return user


def require_auth(request: Request) -> str:
    user = get_authenticated_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Authentication required")
    return user
