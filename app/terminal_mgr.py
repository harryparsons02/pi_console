"""Interactive Linux PTY WebSocket terminal for Pi Console."""

from __future__ import annotations

import asyncio
import fcntl
import json
import os
import pty
import signal
import struct
import subprocess
import termios
from pathlib import Path
from urllib.parse import urlparse

from fastapi import WebSocket, WebSocketDisconnect

from app import auth


def _is_same_origin_ws(websocket: WebSocket) -> bool:
    """Block Cross-Site WebSocket Hijacking (CSWSH) by verifying Origin matches Host."""
    origin = websocket.headers.get("origin")
    host = (websocket.headers.get("host") or "").strip().lower()
    if not origin or not host:
        return False
    try:
        parsed = urlparse(origin)
        if parsed.scheme not in ("http", "https"):
            return False
        origin_host = (parsed.netloc or "").strip().lower()
        return origin_host == host
    except Exception:
        return False


def _set_winsize(fd: int, rows: int, cols: int) -> None:
    rows = max(5, min(rows, 200))
    cols = max(20, min(cols, 400))
    winsize = struct.pack("HHHH", rows, cols, 0, 0)
    try:
        fcntl.ioctl(fd, termios.TIOCSWINSZ, winsize)
    except OSError:
        pass


async def handle_terminal_ws(websocket: WebSocket, start_dir: str = "~") -> None:
    # Enforce strict same-origin check (prevents CSWSH from malicious browser tabs)
    if not _is_same_origin_ws(websocket):
        await websocket.close(code=4403, reason="Cross-origin WebSocket rejected")
        return

    # Enforce authentication cookie before accepting interactive shell
    user = auth.get_authenticated_user(websocket)
    if not user:
        await websocket.close(code=4401, reason="Authentication required")
        return

    await websocket.accept()

    home_dir = Path.home()
    cwd = home_dir if (not start_dir or start_dir.strip() == "~") else Path(start_dir)
    if not cwd.exists() or not cwd.is_dir():
        cwd = home_dir

    master_fd, slave_fd = pty.openpty()
    _set_winsize(master_fd, 30, 110)

    env = os.environ.copy()
    sys_user = os.environ.get("USER") or home_dir.name
    env["TERM"] = "xterm-256color"
    env["COLORTERM"] = "truecolor"
    env["HOME"] = str(home_dir)
    env["USER"] = sys_user
    env["LOGNAME"] = sys_user

    def _preexec() -> None:
        os.setsid()
        fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)

    proc = subprocess.Popen(
        ["/bin/bash", "-l"],
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        cwd=str(cwd),
        env=env,
        preexec_fn=_preexec,
        close_fds=True,
    )
    os.close(slave_fd)

    # Set non-blocking read on master_fd
    flags = fcntl.fcntl(master_fd, fcntl.F_GETFL)
    fcntl.fcntl(master_fd, fcntl.F_SETFL, flags | os.O_NONBLOCK)

    loop = asyncio.get_running_loop()
    read_queue: asyncio.Queue[bytes | None] = asyncio.Queue()

    def _on_pty_readable() -> None:
        try:
            data = os.read(master_fd, 16384)
            if data:
                read_queue.put_nowait(data)
            else:
                read_queue.put_nowait(None)
        except BlockingIOError:
            pass
        except OSError:
            read_queue.put_nowait(None)

    loop.add_reader(master_fd, _on_pty_readable)

    async def _pty_to_ws() -> None:
        try:
            while True:
                chunk = await read_queue.get()
                if chunk is None:
                    break
                await websocket.send_text(chunk.decode("utf-8", errors="replace"))
        except Exception:
            pass

    async def _ws_to_pty() -> None:
        try:
            while True:
                msg = await websocket.receive_text()
                if msg.startswith("{"):
                    try:
                        payload = json.loads(msg)
                        mtype = payload.get("type")
                        if mtype == "resize":
                            _set_winsize(
                                master_fd,
                                int(payload.get("rows", 30)),
                                int(payload.get("cols", 110)),
                            )
                            continue
                        if mtype == "input":
                            data = payload.get("data", "")
                            if data:
                                os.write(master_fd, data.encode("utf-8"))
                            continue
                    except json.JSONDecodeError:
                        pass
                os.write(master_fd, msg.encode("utf-8"))
        except WebSocketDisconnect:
            pass
        except Exception:
            pass

    t_out = asyncio.create_task(_pty_to_ws())
    t_in = asyncio.create_task(_ws_to_pty())

    try:
        done, pending = await asyncio.wait(
            [t_out, t_in],
            return_when=asyncio.FIRST_COMPLETED,
        )
        for task in pending:
            task.cancel()
    finally:
        try:
            loop.remove_reader(master_fd)
        except Exception:
            pass
        try:
            os.close(master_fd)
        except OSError:
            pass
        if proc.poll() is None:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGHUP)
            except Exception:
                try:
                    proc.terminate()
                except Exception:
                    pass
            try:
                proc.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                except Exception:
                    pass
        try:
            await websocket.close()
        except Exception:
            pass
