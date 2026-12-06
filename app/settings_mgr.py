"""Raspberry Pi system settings manager and host power controls."""

from __future__ import annotations

import asyncio
import re
import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

from fastapi import HTTPException

HELPER_BIN = "/usr/local/bin/pi-console-sys"

# Background APT upgrade job state
_apt_lock = threading.Lock()
_apt_job: dict[str, Any] = {
    "running": False,
    "started_at": None,
    "finished_at": None,
    "exit_code": None,
    "lines": [],
}

MANAGED_SERVICES = [
    {"unit": "ssh.service", "label": "SSH Server", "description": "Remote terminal access (port 22)", "critical": True},
    {"unit": "docker.service", "label": "Docker Engine", "description": "Container runtime for all stacks", "critical": True},
    {"unit": "tailscaled.service", "label": "Tailscale VPN", "description": "Mesh VPN & remote HTTPS access", "critical": False},
    {"unit": "bluetooth.service", "label": "Bluetooth", "description": "Bluetooth wireless daemon", "critical": False},
    {"unit": "lightdm.service", "label": "Desktop GUI (LightDM)", "description": "Graphical desktop login manager (disable to save RAM headlessly)", "critical": False},
    {"unit": "cups.service", "label": "CUPS Printing", "description": "Network print server", "critical": False},
    {"unit": "cron.service", "label": "Cron Scheduler", "description": "Scheduled background tasks", "critical": False},
]

ALLOWED_UNITS = {s["unit"] for s in MANAGED_SERVICES}
ALLOWED_GOVERNORS = {"ondemand", "performance", "powersave", "schedutil", "conservative"}

COMMON_TIMEZONES = [
    "Europe/London",
    "UTC",
    "Europe/Dublin",
    "Europe/Paris",
    "Europe/Berlin",
    "Europe/Amsterdam",
    "Europe/Madrid",
    "Europe/Rome",
    "America/New_York",
    "America/Chicago",
    "America/Denver",
    "America/Los_Angeles",
    "America/Toronto",
    "Asia/Tokyo",
    "Asia/Singapore",
    "Asia/Dubai",
    "Asia/Kolkata",
    "Australia/Sydney",
    "Pacific/Auckland",
]


def _run(cmd: list[str], timeout: float = 15.0) -> tuple[int, str, str]:
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return res.returncode, res.stdout.strip(), res.stderr.strip()
    except Exception as exc:
        return 1, "", str(exc)


def _run_helper(args: list[str], timeout: float = 30.0) -> str:
    code, out, err = _run(["sudo", "-n", HELPER_BIN, *args], timeout=timeout)
    if code != 0:
        detail = err or out or f"System command failed (exit {code})"
        raise HTTPException(status_code=500, detail=detail)
    return out


def get_system_settings() -> dict[str, Any]:
    # Hostname
    hostname = socket.gethostname()

    # Timezone
    _, tz, _ = _run(["timedatectl", "show", "--property=Timezone", "--value"])
    _, ntp, _ = _run(["timedatectl", "show", "--property=NTP", "--value"])

    # CPU governor
    gov_path = Path("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
    avail_path = Path("/sys/devices/system/cpu/cpu0/cpufreq/scaling_available_governors")
    governor = gov_path.read_text().strip() if gov_path.exists() else "unknown"
    available_governors = (
        [g for g in avail_path.read_text().strip().split() if g in ALLOWED_GOVERNORS]
        if avail_path.exists()
        else []
    )

    # Services status
    services: list[dict[str, Any]] = []
    for svc in MANAGED_SERVICES:
        unit = svc["unit"]
        _, active_state, _ = _run(["systemctl", "is-active", unit])
        _, enabled_state, _ = _run(["systemctl", "is-enabled", unit])
        services.append(
            {
                **svc,
                "active": active_state == "active",
                "active_state": active_state or "unknown",
                "enabled": enabled_state == "enabled",
                "enabled_state": enabled_state or "unknown",
            }
        )

    # Wireless radios (rfkill)
    radios: list[dict[str, Any]] = []
    code, rf_out, _ = _run(["rfkill", "list"])
    if code == 0 and rf_out:
        current: dict[str, Any] | None = None
        for line in rf_out.splitlines():
            m = re.match(r"^(\d+):\s+([^:]+):\s+(.+)$", line.strip())
            if m:
                if current:
                    radios.append(current)
                current = {
                    "id": m.group(1),
                    "name": m.group(2).strip(),
                    "type": m.group(3).strip(),
                    "soft_blocked": False,
                    "hard_blocked": False,
                }
            elif current and "Soft blocked:" in line:
                current["soft_blocked"] = "yes" in line.lower()
            elif current and "Hard blocked:" in line:
                current["hard_blocked"] = "yes" in line.lower()
        if current:
            radios.append(current)

    # Upgradable apt packages count (fast local cache check)
    upgradable_count = 0
    upgradable_sample: list[str] = []
    code, apt_out, _ = _run(["apt", "list", "--upgradable"], timeout=10.0)
    if code == 0 and apt_out:
        lines = [l for l in apt_out.splitlines() if "/" in l and not l.startswith("Listing")]
        upgradable_count = len(lines)
        upgradable_sample = [l.split("/")[0] for l in lines[:12]]

    # Full timezone list (fallback to common)
    _, tz_out, _ = _run(["timedatectl", "list-timezones"], timeout=5.0)
    all_timezones = tz_out.splitlines() if tz_out else COMMON_TIMEZONES

    return {
        "hostname": hostname,
        "timezone": tz or "UTC",
        "ntp_enabled": ntp.lower() == "yes",
        "common_timezones": COMMON_TIMEZONES,
        "all_timezones": all_timezones,
        "governor": governor,
        "available_governors": available_governors,
        "services": services,
        "radios": radios,
        "apt": {
            "upgradable_count": upgradable_count,
            "sample": upgradable_sample,
            "upgrade_running": _apt_job["running"],
        },
    }


def set_hostname(new_hostname: str) -> dict[str, Any]:
    clean = new_hostname.strip()
    if not re.match(r"^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$", clean):
        raise HTTPException(
            status_code=400,
            detail="Hostname must be 1-63 letters, digits, or hyphens (cannot start or end with a hyphen).",
        )
    _run_helper(["hostname", clean])
    return {"ok": True, "hostname": clean}


def set_timezone(tz: str) -> dict[str, Any]:
    clean = tz.strip()
    if not re.match(r"^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+){0,2}$", clean):
        raise HTTPException(status_code=400, detail="Invalid timezone format")
    _run_helper(["timezone", clean])
    return {"ok": True, "timezone": clean}


def set_governor(governor: str) -> dict[str, Any]:
    clean = governor.strip().lower()
    if clean not in ALLOWED_GOVERNORS:
        raise HTTPException(status_code=400, detail=f"Unsupported CPU governor: {clean}")
    _run_helper(["governor", clean])
    return {"ok": True, "governor": clean}


def control_service(unit: str, action: str) -> dict[str, Any]:
    if unit not in ALLOWED_UNITS:
        raise HTTPException(status_code=400, detail=f"Service '{unit}' is not in the managed allowlist")
    if action not in ("start", "stop", "restart", "enable", "disable"):
        raise HTTPException(status_code=400, detail=f"Unsupported service action: {action}")
    _run_helper(["service", action, unit])
    return {"ok": True, "unit": unit, "action": action}


def toggle_radio(radio_type: str, blocked: bool) -> dict[str, Any]:
    clean = radio_type.strip().lower()
    if clean not in ("wifi", "bluetooth"):
        raise HTTPException(status_code=400, detail="Radio type must be 'wifi' or 'bluetooth'")
    state = "block" if blocked else "unblock"
    _run_helper(["rfkill", state, clean])
    return {"ok": True, "radio": clean, "blocked": blocked}


def refresh_apt_cache() -> dict[str, Any]:
    _run_helper(["apt-update"], timeout=90.0)
    code, apt_out, _ = _run(["apt", "list", "--upgradable"], timeout=10.0)
    lines = [l for l in apt_out.splitlines() if "/" in l and not l.startswith("Listing")] if code == 0 else []
    return {
        "ok": True,
        "upgradable_count": len(lines),
        "sample": [l.split("/")[0] for l in lines[:12]],
    }


def list_upgradable_packages() -> dict[str, Any]:
    code, apt_out, _ = _run(["apt", "list", "--upgradable"], timeout=15.0)
    packages: list[dict[str, str]] = []
    if code == 0 and apt_out:
        for line in apt_out.splitlines():
            if "/" not in line or line.startswith("Listing"):
                continue
            # Format: pkg/suite new_ver arch [upgradable from: old_ver]
            name = line.split("/", 1)[0]
            m = re.search(r"^\S+\s+(\S+)\s+\S+\s+\[upgradable from:\s+([^\]]+)\]", line)
            if m:
                packages.append({"name": name, "new_version": m.group(1), "current_version": m.group(2)})
            else:
                packages.append({"name": name, "new_version": "", "current_version": ""})
    return {"count": len(packages), "packages": packages}


def start_apt_upgrade() -> dict[str, Any]:
    with _apt_lock:
        if _apt_job["running"]:
            return {"ok": True, "already_running": True}
        _apt_job["running"] = True
        _apt_job["started_at"] = int(time.time())
        _apt_job["finished_at"] = None
        _apt_job["exit_code"] = None
        _apt_job["lines"] = ["Starting apt-get update && apt-get upgrade -y ..."]

    def _runner() -> None:
        try:
            proc = subprocess.Popen(
                ["sudo", "-n", HELPER_BIN, "apt-upgrade"],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
            assert proc.stdout is not None
            for line in proc.stdout:
                with _apt_lock:
                    _apt_job["lines"].append(line.rstrip("\n"))
                    if len(_apt_job["lines"]) > 2000:
                        _apt_job["lines"] = _apt_job["lines"][-2000:]
            rc = proc.wait()
            with _apt_lock:
                _apt_job["exit_code"] = rc
                _apt_job["finished_at"] = int(time.time())
                _apt_job["running"] = False
                _apt_job["lines"].append(
                    "=== Upgrade completed successfully! ==="
                    if rc == 0
                    else f"=== Upgrade finished with exit code {rc} ==="
                )
        except Exception as exc:
            with _apt_lock:
                _apt_job["exit_code"] = 1
                _apt_job["finished_at"] = int(time.time())
                _apt_job["running"] = False
                _apt_job["lines"].append(f"ERROR: {exc}")

    threading.Thread(target=_runner, daemon=True).start()
    return {"ok": True, "already_running": False}


def get_apt_upgrade_status() -> dict[str, Any]:
    with _apt_lock:
        return {
            "running": _apt_job["running"],
            "started_at": _apt_job["started_at"],
            "finished_at": _apt_job["finished_at"],
            "exit_code": _apt_job["exit_code"],
            "log": "\n".join(_apt_job["lines"]),
        }


async def schedule_power_action(action: str) -> dict[str, Any]:
    if action not in ("reboot", "shutdown"):
        raise HTTPException(status_code=400, detail="Power action must be 'reboot' or 'shutdown'")

    async def _delayed_exec() -> None:
        await asyncio.sleep(1.5)
        subprocess.Popen(["sudo", "-n", HELPER_BIN, action])

    asyncio.create_task(_delayed_exec())
    return {
        "ok": True,
        "action": action,
        "message": f"Raspberry Pi is initiating {action} now...",
    }
