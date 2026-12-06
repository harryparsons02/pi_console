"""Virtual file browser backend for Raspberry Pi filesystem."""

from __future__ import annotations

import grp
import mimetypes
import os
import pwd
import shutil
import stat
from datetime import datetime
from pathlib import Path
from typing import Any

from fastapi import HTTPException

MAX_EDIT_BYTES = 2 * 1024 * 1024  # 2 MB text editing limit
HOME_DIR = str(Path.home())


def get_bookmarks() -> list[dict[str, str]]:
    bookmarks = [
        {"label": f"Home ({HOME_DIR})", "path": HOME_DIR, "icon": "home"},
    ]
    # Auto-discover mounted drives/shares under /mnt and /media
    for root_name in ("/mnt", "/media"):
        root = Path(root_name)
        if root.exists() and root.is_dir():
            try:
                for child in sorted(root.iterdir(), key=lambda p: p.name.lower()):
                    if child.is_dir():
                        bookmarks.append(
                            {
                                "label": f"{child.name.title()} ({child})",
                                "path": str(child),
                                "icon": "hard-drive",
                            }
                        )
            except PermissionError:
                pass
    bookmarks.extend(
        [
            {"label": "System Config (/etc)", "path": "/etc", "icon": "settings"},
            {"label": "Boot Firmware (/boot/firmware)", "path": "/boot/firmware", "icon": "cpu"},
            {"label": "Root (/)", "path": "/", "icon": "folder"},
        ]
    )
    return [b for b in bookmarks if os.path.exists(b["path"])]


def _is_protected_path(target: Path) -> bool:
    s = str(target)
    if s in PROTECTED_DELETE_PATHS or s == HOME_DIR:
        return True
    # Protect direct mount points under /mnt or /media
    if target.parent in (Path("/mnt"), Path("/media")) and os.path.ismount(s):
        return True
    return False


PROTECTED_DELETE_PATHS = {
    "/",
    "/bin",
    "/boot",
    "/boot/firmware",
    "/dev",
    "/etc",
    "/home",
    "/lib",
    "/lib64",
    "/mnt",
    "/media",
    "/opt",
    "/proc",
    "/root",
    "/run",
    "/sbin",
    "/srv",
    "/sys",
    "/tmp",
    "/usr",
    "/var",
}

TEXT_EXTENSIONS = {
    ".txt", ".md", ".py", ".js", ".ts", ".jsx", ".tsx", ".json", ".yaml", ".yml",
    ".toml", ".ini", ".cfg", ".conf", ".env", ".sh", ".bash", ".zsh", ".css",
    ".html", ".htm", ".xml", ".csv", ".log", ".service", ".timer", ".socket",
    ".rules", ".list", ".sources", ".dockerfile", ".gitignore", ".sql", ".c",
    ".h", ".cpp", ".rs", ".go", ".java", ".rb", ".php", ".lua",
}

IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp"}


def normalize_path(raw_path: str) -> Path:
    if not raw_path or not raw_path.strip() or raw_path.strip() == "~":
        return Path(HOME_DIR)
    p = Path(raw_path.strip())
    if not p.is_absolute():
        p = Path(HOME_DIR) / p
    norm = Path(os.path.normpath(str(p)))
    return norm


def _mode_string(mode: int) -> str:
    return stat.filemode(mode)


def _owner_name(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def _group_name(gid: int) -> str:
    try:
        return grp.getgrgid(gid).gr_name
    except KeyError:
        return str(gid)


def _is_likely_text(path: Path) -> bool:
    if path.suffix.lower() in TEXT_EXTENSIONS:
        return True
    name_lower = path.name.lower()
    if name_lower in {"dockerfile", "makefile", "compose.yaml", "compose.yml", ".env", ".bashrc", ".profile", "fstab", "hosts", "hostname"}:
        return True
    mime, _ = mimetypes.guess_type(str(path))
    if mime and (mime.startswith("text/") or mime in ("application/json", "application/xml", "application/javascript", "application/x-yaml")):
        return True
    return False


def list_directory(raw_path: str, show_hidden: bool = False) -> dict[str, Any]:
    target = normalize_path(raw_path)
    if not target.exists():
        raise HTTPException(status_code=404, detail=f"Path not found: {target}")
    if not target.is_dir():
        raise HTTPException(status_code=400, detail=f"Not a directory: {target}")

    entries: list[dict[str, Any]] = []
    try:
        with os.scandir(target) as it:
            for entry in it:
                if not show_hidden and entry.name.startswith("."):
                    continue
                try:
                    lstat = entry.stat(follow_symlinks=False)
                    is_symlink = stat.S_ISLNK(lstat.st_mode)
                    link_target = os.readlink(entry.path) if is_symlink else None
                    try:
                        st = entry.stat(follow_symlinks=True)
                        is_dir = stat.S_ISDIR(st.st_mode)
                        size = 0 if is_dir else st.st_size
                        mtime = st.st_mtime
                        mode = st.st_mode
                        uid, gid = st.st_uid, st.st_gid
                        broken_link = False
                    except OSError:
                        is_dir = False
                        size = lstat.st_size
                        mtime = lstat.st_mtime
                        mode = lstat.st_mode
                        uid, gid = lstat.st_uid, lstat.st_gid
                        broken_link = True

                    ext = Path(entry.name).suffix.lower()
                    kind = "dir" if is_dir else (
                        "image" if ext in IMAGE_EXTENSIONS else (
                            "text" if _is_likely_text(Path(entry.path)) else "file"
                        )
                    )
                    entries.append(
                        {
                            "name": entry.name,
                            "path": str(Path(target) / entry.name),
                            "is_dir": is_dir,
                            "is_symlink": is_symlink,
                            "link_target": link_target,
                            "broken_link": broken_link,
                            "kind": kind,
                            "size": size,
                            "mtime": int(mtime),
                            "mtime_iso": datetime.fromtimestamp(mtime).strftime("%Y-%m-%d %H:%M"),
                            "mode": _mode_string(mode),
                            "owner": _owner_name(uid),
                            "group": _group_name(gid),
                            "writable": os.access(entry.path, os.W_OK),
                            "readable": os.access(entry.path, os.R_OK),
                        }
                    )
                except PermissionError:
                    entries.append(
                        {
                            "name": entry.name,
                            "path": str(Path(target) / entry.name),
                            "is_dir": False,
                            "is_symlink": False,
                            "link_target": None,
                            "broken_link": False,
                            "kind": "restricted",
                            "size": 0,
                            "mtime": 0,
                            "mtime_iso": "-",
                            "mode": "----------",
                            "owner": "?",
                            "group": "?",
                            "writable": False,
                            "readable": False,
                        }
                    )
    except PermissionError:
        raise HTTPException(status_code=403, detail=f"Permission denied reading directory: {target}")

    entries.sort(key=lambda e: (not e["is_dir"], e["name"].lower()))

    # Build breadcrumbs
    breadcrumbs = [{"name": "/", "path": "/"}]
    if str(target) != "/":
        parts = target.parts[1:]
        acc = Path("/")
        for part in parts:
            acc = acc / part
            breadcrumbs.append({"name": part, "path": str(acc)})

    parent = str(target.parent) if str(target) != "/" else None

    return {
        "path": str(target),
        "parent": parent,
        "writable": os.access(target, os.W_OK),
        "breadcrumbs": breadcrumbs,
        "bookmarks": get_bookmarks(),
        "entries": entries,
        "count": len(entries),
    }


def read_text_file(raw_path: str) -> dict[str, Any]:
    target = normalize_path(raw_path)
    if not target.exists() or not target.is_file():
        raise HTTPException(status_code=404, detail=f"File not found: {target}")
    size = target.stat().st_size
    if size > MAX_EDIT_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"File is too large ({round(size / 1024 / 1024, 2)} MB) to open in the text editor (max 2 MB). Download it instead.",
        )
    try:
        raw = target.read_bytes()
    except PermissionError:
        raise HTTPException(status_code=403, detail=f"Permission denied reading file: {target}")

    # Quick binary heuristic (null bytes in first 8KB)
    if b"\x00" in raw[:8192]:
        raise HTTPException(status_code=415, detail="Binary file cannot be opened as text. Use Download instead.")

    content = raw.decode("utf-8", errors="replace")
    return {
        "path": str(target),
        "name": target.name,
        "size": size,
        "writable": os.access(target, os.W_OK),
        "content": content,
    }


def write_text_file(raw_path: str, content: str) -> dict[str, Any]:
    target = normalize_path(raw_path)
    if _is_protected_path(target):
        raise HTTPException(status_code=403, detail="Cannot overwrite protected system path")
    if target.exists() and target.is_dir():
        raise HTTPException(status_code=400, detail="Target is a directory")
    if len(content.encode("utf-8")) > MAX_EDIT_BYTES:
        raise HTTPException(status_code=413, detail="Content exceeds 2 MB limit")
    try:
        target.write_text(content, encoding="utf-8")
    except PermissionError:
        raise HTTPException(status_code=403, detail=f"Permission denied writing file: {target}")
    except OSError as exc:
        raise HTTPException(status_code=500, detail=str(exc))
    return {"ok": True, "path": str(target), "size": target.stat().st_size}


def make_directory(parent_path: str, name: str) -> dict[str, Any]:
    clean = name.strip()
    if not clean or "/" in clean or clean in (".", ".."):
        raise HTTPException(status_code=400, detail="Invalid folder name")
    target = normalize_path(parent_path) / clean
    if target.exists():
        raise HTTPException(status_code=409, detail="A file or folder with that name already exists")
    try:
        target.mkdir(parents=False, exist_ok=False)
    except PermissionError:
        raise HTTPException(status_code=403, detail="Permission denied creating folder")
    return {"ok": True, "path": str(target)}


def create_empty_file(parent_path: str, name: str) -> dict[str, Any]:
    clean = name.strip()
    if not clean or "/" in clean or clean in (".", ".."):
        raise HTTPException(status_code=400, detail="Invalid file name")
    target = normalize_path(parent_path) / clean
    if target.exists():
        raise HTTPException(status_code=409, detail="A file or folder with that name already exists")
    try:
        target.write_text("", encoding="utf-8")
    except PermissionError:
        raise HTTPException(status_code=403, detail="Permission denied creating file")
    return {"ok": True, "path": str(target)}


def rename_path(raw_path: str, new_name: str) -> dict[str, Any]:
    target = normalize_path(raw_path)
    if _is_protected_path(target):
        raise HTTPException(status_code=403, detail="Cannot rename protected system path")
    clean = new_name.strip()
    if not clean or "/" in clean or clean in (".", ".."):
        raise HTTPException(status_code=400, detail="Invalid new name")
    dest = target.parent / clean
    if dest.exists():
        raise HTTPException(status_code=409, detail="Destination name already exists")
    try:
        target.rename(dest)
    except PermissionError:
        raise HTTPException(status_code=403, detail="Permission denied renaming item")
    return {"ok": True, "path": str(dest)}


def move_path(src_raw: str, dest_dir_raw: str) -> dict[str, Any]:
    src = normalize_path(src_raw)
    dest_dir = normalize_path(dest_dir_raw)
    if _is_protected_path(src):
        raise HTTPException(status_code=403, detail="Cannot move protected system path")
    if not src.exists() and not src.is_symlink():
        raise HTTPException(status_code=404, detail=f"Source not found: {src}")
    if not dest_dir.exists() or not dest_dir.is_dir():
        raise HTTPException(status_code=400, detail=f"Destination is not a directory: {dest_dir}")
    dest = dest_dir / src.name
    if dest == src:
        return {"ok": True, "path": str(dest)}
    if src.is_dir() and str(dest_dir).startswith(str(src) + "/"):
        raise HTTPException(status_code=400, detail="Cannot move a folder inside itself")
    if dest.exists():
        raise HTTPException(status_code=409, detail=f"'{src.name}' already exists in {dest_dir}")
    try:
        shutil.move(str(src), str(dest))
    except PermissionError:
        raise HTTPException(status_code=403, detail="Permission denied moving item")
    except OSError as exc:
        raise HTTPException(status_code=500, detail=str(exc))
    return {"ok": True, "path": str(dest)}


def delete_path(raw_path: str) -> dict[str, Any]:
    target = normalize_path(raw_path)
    resolved_str = str(target)
    if _is_protected_path(target):
        raise HTTPException(status_code=403, detail="Refusing to delete protected system path")
    if not target.exists() and not target.is_symlink():
        raise HTTPException(status_code=404, detail="Path not found")
    try:
        if target.is_symlink() or target.is_file():
            target.unlink()
        elif target.is_dir():
            shutil.rmtree(target)
    except PermissionError:
        raise HTTPException(status_code=403, detail="Permission denied deleting item")
    except OSError as exc:
        raise HTTPException(status_code=500, detail=str(exc))
    return {"ok": True, "deleted": resolved_str}
