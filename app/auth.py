"""Hardened authentication, server-side sessions, and rate limiting for Pi Console."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from pathlib import Path
from typing import Any, Optional

from fastapi import HTTPException, Request, Response, WebSocket
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("PI_CONSOLE_DATA_DIR") or (BASE_DIR / "data"))
AUTH_FILE = DATA_DIR / "auth.json"
SESSIONS_FILE = DATA_DIR / "sessions.json"
COOKIE_NAME = "pi_console_session"
DEFAULT_MAX_AGE = 60 * 60 * 24 * 7   # 7 days
REMEMBER_MAX_AGE = 60 * 60 * 24 * 30  # 30 days
PBKDF2_ITERATIONS = 310_000

# Rate limiting thresholds (per-IP & global)
IP_SOFT_LIMIT = 5          # 5 failures -> 5 minute lockout
IP_SOFT_LOCK_SEC = 300
IP_HARD_LIMIT = 10         # 10 failures -> 30 minute lockout
IP_HARD_LOCK_SEC = 1800
GLOBAL_WINDOW_SEC = 300
GLOBAL_MAX_ATTEMPTS = 15   # Protects against distributed multi-IP guessing

_lock = threading.Lock()
_ip_failures: dict[str, list[float]] = {}
_ip_lockout_until: dict[str, float] = {}
_global_failures: list[float] = []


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
        # Prune expired sessions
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


def is_setup_complete() -> bool:
    data = _load_auth_data()
    return bool(data.get("password_hash") and data.get("salt"))


def get_username() -> str:
    data = _load_auth_data()
    return data.get("username") or "pi"


def get_client_ip(request: Request) -> str:
    """Only trust X-Real-IP when arriving from local nginx reverse proxy."""
    peer = request.client.host if request.client else "unknown"
    if peer in ("127.0.0.1", "::1"):
        real_ip = request.headers.get("x-real-ip")
        if real_ip:
            return real_ip.strip()
    return peer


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
        # Immediately revoke all existing server-side sessions
        _save_sessions({})


def verify_credentials(username: str, password: str, check_user: bool = True) -> bool:
    """Constant-time verification to prevent username enumeration via timing."""
    data = _load_auth_data()
    if not data.get("password_hash") or not data.get("salt"):
        return False
    stored_iters = int(data.get("iterations") or 260_000)
    expected_user = (data.get("username") or "pi").lower()
    given_user = (username or "").strip().lower()

    # Always run PBKDF2 regardless of username match to eliminate timing oracle
    actual_hash = _hash_password(password or "", data["salt"], stored_iters)
    pwd_ok = hmac.compare_digest(data["password_hash"], actual_hash)
    user_ok = True if not check_user else hmac.compare_digest(expected_user, given_user)
    return bool(pwd_ok and user_ok)


def _get_serializer() -> URLSafeTimedSerializer:
    data = _load_auth_data()
    return URLSafeTimedSerializer(data["secret_key"], salt="pi-console-auth-v2")


def check_rate_limit(client_ip: str) -> None:
    now = time.time()
    with _lock:
        lock_until = _ip_lockout_until.get(client_ip, 0.0)
        if now < lock_until:
            remaining = max(1, int(lock_until - now))
            raise HTTPException(
                status_code=429,
                detail=f"Too many failed login attempts. Try again in {remaining}s.",
            )
        # Global distributed brute-force guard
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
        recent = [t for t in _ip_failures.get(client_ip, []) if now - t < IP_HARD_LOCK_SEC]
        recent.append(now)
        _ip_failures[client_ip] = recent
        _global_failures.append(now)

        if len(recent) >= IP_HARD_LIMIT:
            _ip_lockout_until[client_ip] = now + IP_HARD_LOCK_SEC
        elif len(recent) >= IP_SOFT_LIMIT:
            _ip_lockout_until[client_ip] = now + IP_SOFT_LOCK_SEC


def clear_failed_attempts(client_ip: str) -> None:
    with _lock:
        _ip_failures.pop(client_ip, None)
        _ip_lockout_until.pop(client_ip, None)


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
            "expires_at": int(now + max_age),
            "ip": get_client_ip(request),
            "ua": (request.headers.get("user-agent") or "")[:120],
        }
        _save_sessions(sessions)

    serializer = _get_serializer()
    token = serializer.dumps({"u": username, "sid": sid, "t": int(now)})
    response.set_cookie(
        key=COOKIE_NAME,
        value=token,
        max_age=max_age,
        httponly=True,
        secure=is_https_request(request),
        samesite="lax",
        path="/",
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
