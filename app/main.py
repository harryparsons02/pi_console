"""Main FastAPI application for Pi Console."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, Response, UploadFile, WebSocket
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from app import auth, files_mgr, settings_mgr, terminal_mgr
from app.docker_mgr import docker_manager
from app.telemetry import telemetry_collector

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"
sec_log = logging.getLogger("pi_console.security")


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Collect initial snapshot synchronously so first load is immediate
    telemetry_collector.collect_once()
    bg_tasks = [
        asyncio.create_task(telemetry_collector.run_loop(interval=2.0)),
        asyncio.create_task(docker_manager.run_stats_loop(interval=6.0)),
        asyncio.create_task(docker_manager.run_version_check_loop()),
    ]
    yield
    for t in bg_tasks:
        t.cancel()


app = FastAPI(
    title="Pi Console",
    version="1.0.0",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    # Strict Same-Origin CSRF protection for all mutating methods
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        host = (request.headers.get("host") or "").strip().lower()
        origin = request.headers.get("origin")
        referer = request.headers.get("referer")
        source = origin or referer
        if source:
            try:
                parsed = urlparse(source)
                if (parsed.netloc or "").strip().lower() != host:
                    sec_log.warning("Blocked cross-origin %s %s from %s (host=%s)", request.method, request.url.path, source, host)
                    return JSONResponse(status_code=403, content={"detail": "Cross-origin request blocked"})
            except Exception:
                return JSONResponse(status_code=403, content={"detail": "Invalid origin header"})

    response = await call_next(request)
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    response.headers.setdefault("X-Robots-Tag", "noindex, nofollow, noarchive")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    if auth.is_https_request(request):
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self' ws: wss:; frame-ancestors 'none';",
    )
    return response


# ---------------------------------------------------------------------------
# Pydantic Models
# ---------------------------------------------------------------------------

class LoginPayload(BaseModel):
    username: str = "pi"
    password: str
    remember: bool = True


class SetupPayload(BaseModel):
    username: str = "pi"
    password: str


class ChangePasswordPayload(BaseModel):
    current_password: str
    new_password: str


class TwoFactorLoginPayload(BaseModel):
    challenge_token: str
    code: str


class TwoFactorBeginPayload(BaseModel):
    current_password: str


class TwoFactorConfirmPayload(BaseModel):
    code: str


class TwoFactorDisablePayload(BaseModel):
    current_password: str
    code: str


class FileWritePayload(BaseModel):
    path: str
    content: str


class FileCreatePayload(BaseModel):
    parent: str
    name: str


class FileRenamePayload(BaseModel):
    path: str
    new_name: str


class FileMovePayload(BaseModel):
    source: str
    dest_dir: str


class HostnamePayload(BaseModel):
    hostname: str


class TimezonePayload(BaseModel):
    timezone: str


class GovernorPayload(BaseModel):
    governor: str


class ServiceActionPayload(BaseModel):
    unit: str
    action: str


class RadioPayload(BaseModel):
    radio: str
    blocked: bool


# ---------------------------------------------------------------------------
# Root / SPA Entry
# ---------------------------------------------------------------------------

@app.get("/", response_class=HTMLResponse)
async def serve_index() -> HTMLResponse:
    index_file = STATIC_DIR / "index.html"
    return HTMLResponse(index_file.read_text(encoding="utf-8"))


@app.get("/robots.txt", response_class=PlainTextResponse)
async def robots_txt() -> PlainTextResponse:
    return PlainTextResponse("User-agent: *\nDisallow: /\n")


@app.get("/api/health")
async def health_check() -> dict[str, Any]:
    boot_hash = ""
    try:
        raw_id = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="utf-8").strip()
        boot_hash = hashlib.sha256(raw_id.encode("utf-8")).hexdigest()[:12]
    except Exception:
        pass
    return {"ok": True, "boot_id": boot_hash}


# ---------------------------------------------------------------------------
# Authentication Endpoints
# ---------------------------------------------------------------------------

@app.get("/api/auth/status")
async def auth_status(request: Request) -> dict[str, Any]:
    setup_done = auth.is_setup_complete()
    user = auth.get_authenticated_user(request) if setup_done else None
    if not user:
        # Never expose username or 2FA configuration to unauthenticated visitors
        return {
            "setup_complete": setup_done,
            "authenticated": False,
        }
    return {
        "setup_complete": setup_done,
        "authenticated": True,
        "username": user,
        "two_factor_enabled": auth.is_2fa_enabled(),
    }


@app.post("/api/auth/setup")
async def auth_setup(payload: SetupPayload, request: Request, response: Response) -> dict[str, Any]:
    auth.setup_password(payload.username, payload.password)
    auth.create_session_cookie(response, request, auth.get_username(), remember=True)
    return {"ok": True, "username": auth.get_username()}


@app.post("/api/auth/login")
async def auth_login(payload: LoginPayload, request: Request, response: Response) -> dict[str, Any]:
    if not auth.is_setup_complete():
        raise HTTPException(status_code=400, detail="First-time setup has not been completed yet")
    client_ip = auth.get_client_ip(request)
    auth.check_rate_limit(client_ip)
    if not auth.verify_credentials(payload.username, payload.password):
        auth.record_failed_attempt(client_ip)
        sec_log.warning("Failed login attempt for user=%r from ip=%s", payload.username, client_ip)
        raise HTTPException(status_code=401, detail="Invalid username or password")

    if auth.is_2fa_enabled():
        challenge_token = auth.create_2fa_challenge(auth.get_username(), payload.remember, client_ip)
        return {
            "ok": False,
            "requires_2fa": True,
            "challenge_token": challenge_token,
        }

    auth.clear_failed_attempts(client_ip)
    auth.create_session_cookie(response, request, auth.get_username(), remember=payload.remember)
    sec_log.info("Successful login for user=%r from ip=%s", auth.get_username(), client_ip)
    return {"ok": True, "requires_2fa": False, "username": auth.get_username()}


@app.post("/api/auth/login/2fa")
async def auth_login_2fa(
    payload: TwoFactorLoginPayload,
    request: Request,
    response: Response,
) -> dict[str, Any]:
    client_ip = auth.get_client_ip(request)
    auth.check_rate_limit(client_ip)
    # Validate challenge first (without marking used yet in case code is mistyped once)
    chal = auth.consume_2fa_challenge(payload.challenge_token, client_ip, mark_used=False)
    ok, method = auth.verify_second_factor(payload.code)
    if not ok:
        auth.record_failed_attempt(client_ip)
        auth.record_challenge_failure(payload.challenge_token)
        sec_log.warning("Failed 2FA verification for user=%r from ip=%s", chal.get("u"), client_ip)
        raise HTTPException(status_code=401, detail="Invalid authenticator or recovery code")

    # Mark challenge single-use now that verification succeeded
    auth.consume_2fa_challenge(payload.challenge_token, client_ip, mark_used=True)
    auth.clear_failed_attempts(client_ip)
    auth.create_session_cookie(response, request, chal["u"], remember=bool(chal.get("r", True)))
    sec_log.info("Successful 2FA (%s) login for user=%r from ip=%s", method, chal["u"], client_ip)
    return {"ok": True, "username": chal["u"], "method": method}


@app.get("/api/auth/2fa/status")
async def auth_2fa_status(_: str = Depends(auth.require_auth)) -> dict[str, Any]:
    return auth.get_2fa_status()


@app.post("/api/auth/2fa/setup")
async def auth_2fa_setup(
    payload: TwoFactorBeginPayload,
    _: str = Depends(auth.require_auth),
) -> dict[str, Any]:
    return auth.begin_2fa_setup(payload.current_password)


@app.post("/api/auth/2fa/confirm")
async def auth_2fa_confirm(
    payload: TwoFactorConfirmPayload,
    _: str = Depends(auth.require_auth),
) -> dict[str, Any]:
    return auth.confirm_2fa_setup(payload.code)


@app.post("/api/auth/2fa/disable")
async def auth_2fa_disable(
    payload: TwoFactorDisablePayload,
    _: str = Depends(auth.require_auth),
) -> dict[str, Any]:
    return auth.disable_2fa(payload.current_password, payload.code)


@app.post("/api/auth/2fa/recovery-codes")
async def auth_2fa_regen_recovery(
    payload: TwoFactorDisablePayload,
    _: str = Depends(auth.require_auth),
) -> dict[str, Any]:
    return auth.regenerate_recovery_codes(payload.current_password, payload.code)


@app.post("/api/auth/logout")
async def auth_logout(request: Request, response: Response) -> dict[str, Any]:
    auth.revoke_session_from_request(request, response)
    return {"ok": True}


@app.post("/api/auth/logout-all")
async def auth_logout_all(
    request: Request,
    response: Response,
    _: str = Depends(auth.require_auth),
) -> dict[str, Any]:
    revoked = auth.revoke_all_sessions()
    response.delete_cookie(key=auth.COOKIE_NAME, path="/")
    cpath = auth.get_cookie_path(request)
    if cpath != "/":
        response.delete_cookie(key=auth.COOKIE_NAME, path=cpath)
    return {"ok": True, "revoked": revoked}


@app.get("/api/auth/sessions")
async def auth_sessions(_: str = Depends(auth.require_auth)) -> dict[str, Any]:
    return {"sessions": auth.list_active_sessions()}


@app.post("/api/auth/change-password")
async def auth_change_password(
    payload: ChangePasswordPayload,
    request: Request,
    response: Response,
    user: str = Depends(auth.require_auth),
) -> dict[str, Any]:
    auth.change_password(payload.current_password, payload.new_password)
    auth.create_session_cookie(response, request, user, remember=True)
    return {"ok": True}


# ---------------------------------------------------------------------------
# Telemetry Endpoints (REST + Live SSE Stream)
# ---------------------------------------------------------------------------

@app.get("/api/telemetry")
async def get_telemetry(_: str = Depends(auth.require_auth)) -> dict[str, Any]:
    return telemetry_collector.get_snapshot()


@app.get("/api/telemetry/stream")
async def stream_telemetry(request: Request, _: str = Depends(auth.require_auth)) -> StreamingResponse:
    async def event_generator():
        while True:
            if await request.is_disconnected():
                break
            snap = telemetry_collector.get_snapshot()
            yield f"data: {json.dumps(snap)}\n\n"
            await asyncio.sleep(2.0)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


# ---------------------------------------------------------------------------
# Docker Endpoints
# ---------------------------------------------------------------------------

@app.get("/api/docker/containers")
async def list_containers(_: str = Depends(auth.require_auth)) -> dict[str, Any]:
    loop = asyncio.get_running_loop()
    data = await loop.run_in_executor(None, docker_manager.list_containers)
    # If any newly-added container image hasn't been checked yet, kick off a background check
    if any(c["version"]["status"] == "unknown" for c in data.get("containers", [])):
        if not docker_manager._checking_versions:
            asyncio.create_task(docker_manager.check_all_updates(force=True))
    return data


@app.post("/api/docker/containers/{name}/{action}")
async def container_action(
    name: str,
    action: str,
    _: str = Depends(auth.require_auth),
) -> dict[str, Any]:
    loop = asyncio.get_running_loop()
    try:
        if action == "update":
            return await loop.run_in_executor(None, docker_manager.start_container_update, name)
        return await loop.run_in_executor(None, docker_manager.container_action, name, action)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except RuntimeError as exc:
        raise HTTPException(status_code=500, detail=str(exc))


@app.get("/api/docker/containers/{name}/update-status")
async def container_update_status(
    name: str,
    _: str = Depends(auth.require_auth),
) -> dict[str, Any]:
    return docker_manager.get_update_status(name)


@app.get("/api/docker/containers/{name}/logs")
async def container_logs(
    name: str,
    tail: int = Query(default=200, ge=10, le=1000),
    _: str = Depends(auth.require_auth),
) -> dict[str, Any]:
    loop = asyncio.get_running_loop()
    try:
        logs = await loop.run_in_executor(None, docker_manager.get_logs, name, tail)
        return {"name": name, "logs": logs}
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.post("/api/docker/check-updates")
async def check_docker_updates(_: str = Depends(auth.require_auth)) -> dict[str, Any]:
    return await docker_manager.check_all_updates(force=True)


@app.get("/api/docker/disk-usage")
async def docker_disk_usage(_: str = Depends(auth.require_auth)) -> dict[str, Any]:
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, docker_manager.get_disk_usage)


@app.post("/api/docker/prune-images")
async def docker_prune_images(_: str = Depends(auth.require_auth)) -> dict[str, Any]:
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, docker_manager.prune_images)


# ---------------------------------------------------------------------------
# Virtual File Browser Endpoints
# ---------------------------------------------------------------------------

@app.get("/api/files/list")
async def api_files_list(
    path: str = Query(default="~"),
    hidden: bool = Query(default=False),
    _: str = Depends(auth.require_auth),
) -> dict[str, Any]:
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, files_mgr.list_directory, path, hidden)


@app.get("/api/files/read")
async def api_files_read(
    path: str = Query(...),
    _: str = Depends(auth.require_auth),
) -> dict[str, Any]:
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, files_mgr.read_text_file, path)


@app.post("/api/files/write")
async def api_files_write(
    payload: FileWritePayload,
    _: str = Depends(auth.require_auth),
) -> dict[str, Any]:
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, files_mgr.write_text_file, payload.path, payload.content)


@app.get("/api/files/download")
async def api_files_download(
    path: str = Query(...),
    inline: bool = Query(default=False),
    _: str = Depends(auth.require_auth),
) -> FileResponse:
    target = files_mgr.normalize_path(path)
    if not target.exists() or not target.is_file():
        raise HTTPException(status_code=404, detail="File not found")
    disposition = "inline" if inline else "attachment"
    return FileResponse(
        path=str(target),
        filename=target.name,
        content_disposition_type=disposition,
    )


@app.post("/api/files/upload")
async def api_files_upload(
    directory: str = Form(...),
    relative_path: str = Form(default=""),
    file: UploadFile = File(...),
    _: str = Depends(auth.require_auth),
) -> dict[str, Any]:
    dest_dir = files_mgr.normalize_path(directory)
    if not dest_dir.exists() or not dest_dir.is_dir():
        raise HTTPException(status_code=404, detail="Destination directory not found")

    if relative_path and relative_path.strip():
        parts = [p for p in Path(relative_path.strip()).parts if p not in ("", ".", "..", "/")]
        if not parts:
            raise HTTPException(status_code=400, detail="Invalid relative upload path")
        dest = dest_dir.joinpath(*parts)
        # Ensure resolved target stays inside dest_dir
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
        except PermissionError:
            raise HTTPException(status_code=403, detail=f"Permission denied creating folders in {dest_dir}")
    else:
        clean_name = Path(file.filename or "upload.bin").name
        if not clean_name or clean_name in (".", ".."):
            raise HTTPException(status_code=400, detail="Invalid filename")
        dest = dest_dir / clean_name

    try:
        with dest.open("wb") as out:
            while chunk := await file.read(1024 * 256):
                out.write(chunk)
    except PermissionError:
        raise HTTPException(status_code=403, detail=f"Permission denied writing to {dest_dir}")
    return {"ok": True, "path": str(dest), "size": dest.stat().st_size}


@app.post("/api/files/move")
async def api_files_move(
    payload: FileMovePayload,
    _: str = Depends(auth.require_auth),
) -> dict[str, Any]:
    return files_mgr.move_path(payload.source, payload.dest_dir)


@app.post("/api/files/mkdir")
async def api_files_mkdir(
    payload: FileCreatePayload,
    _: str = Depends(auth.require_auth),
) -> dict[str, Any]:
    return files_mgr.make_directory(payload.parent, payload.name)


@app.post("/api/files/touch")
async def api_files_touch(
    payload: FileCreatePayload,
    _: str = Depends(auth.require_auth),
) -> dict[str, Any]:
    return files_mgr.create_empty_file(payload.parent, payload.name)


@app.post("/api/files/rename")
async def api_files_rename(
    payload: FileRenamePayload,
    _: str = Depends(auth.require_auth),
) -> dict[str, Any]:
    return files_mgr.rename_path(payload.path, payload.new_name)


@app.delete("/api/files/delete")
async def api_files_delete(
    path: str = Query(...),
    _: str = Depends(auth.require_auth),
) -> dict[str, Any]:
    return files_mgr.delete_path(path)


# ---------------------------------------------------------------------------
# Raspberry Pi Settings & Host Power Endpoints
# ---------------------------------------------------------------------------

@app.get("/api/system/settings")
async def api_get_settings(_: str = Depends(auth.require_auth)) -> dict[str, Any]:
    loop = asyncio.get_running_loop()
    settings = await loop.run_in_executor(None, settings_mgr.get_system_settings)
    docker_df = await loop.run_in_executor(None, docker_manager.get_disk_usage)
    settings["docker_disk"] = docker_df
    return settings


@app.post("/api/system/hostname")
async def api_set_hostname(
    payload: HostnamePayload,
    _: str = Depends(auth.require_auth),
) -> dict[str, Any]:
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, settings_mgr.set_hostname, payload.hostname)


@app.post("/api/system/timezone")
async def api_set_timezone(
    payload: TimezonePayload,
    _: str = Depends(auth.require_auth),
) -> dict[str, Any]:
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, settings_mgr.set_timezone, payload.timezone)


@app.post("/api/system/governor")
async def api_set_governor(
    payload: GovernorPayload,
    _: str = Depends(auth.require_auth),
) -> dict[str, Any]:
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, settings_mgr.set_governor, payload.governor)


@app.post("/api/system/service")
async def api_control_service(
    payload: ServiceActionPayload,
    _: str = Depends(auth.require_auth),
) -> dict[str, Any]:
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, settings_mgr.control_service, payload.unit, payload.action)


@app.post("/api/system/radio")
async def api_toggle_radio(
    payload: RadioPayload,
    _: str = Depends(auth.require_auth),
) -> dict[str, Any]:
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, settings_mgr.toggle_radio, payload.radio, payload.blocked)


@app.post("/api/system/apt-update")
async def api_apt_update(_: str = Depends(auth.require_auth)) -> dict[str, Any]:
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, settings_mgr.refresh_apt_cache)


@app.get("/api/system/apt-packages")
async def api_apt_packages(_: str = Depends(auth.require_auth)) -> dict[str, Any]:
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, settings_mgr.list_upgradable_packages)


@app.post("/api/system/apt-upgrade")
async def api_apt_upgrade(_: str = Depends(auth.require_auth)) -> dict[str, Any]:
    return settings_mgr.start_apt_upgrade()


@app.get("/api/system/apt-upgrade/status")
async def api_apt_upgrade_status(_: str = Depends(auth.require_auth)) -> dict[str, Any]:
    return settings_mgr.get_apt_upgrade_status()


@app.post("/api/system/power/{action}")
async def api_power_action(
    action: str,
    _: str = Depends(auth.require_auth),
) -> dict[str, Any]:
    return await settings_mgr.schedule_power_action(action)


# ---------------------------------------------------------------------------
# Interactive PTY Terminal WebSocket
# ---------------------------------------------------------------------------

@app.websocket("/ws/terminal")
async def ws_terminal(websocket: WebSocket, cwd: str = Query(default="~")) -> None:
    await terminal_mgr.handle_terminal_ws(websocket, start_dir=cwd)

