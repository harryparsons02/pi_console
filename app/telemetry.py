"""Raspberry Pi 5 system telemetry collector with rolling history buffer."""

from __future__ import annotations

import asyncio
import os
import platform
import re
import socket
import subprocess
import time
from collections import deque
from pathlib import Path
from typing import Any

import psutil


class TelemetryCollector:
    def __init__(self, history_size: int = 60) -> None:
        self.history: deque[dict[str, Any]] = deque(maxlen=history_size)
        self._last_net_io: dict[str, Any] = {}
        self._last_net_time: float = 0.0
        self._last_disk_io: Any = None
        self._last_disk_time: float = 0.0
        self._latest_snapshot: dict[str, Any] = {}
        self._static_info: dict[str, Any] = self._collect_static_info()
        self._devices_cache: list[dict[str, Any]] = []
        self._last_devices_time: float = 0.0
        self._wifi_cache: dict[str, Any] = {"ssid": "", "signal": None}
        self._last_wifi_time: float = 0.0
        self._disk_models_cache: dict[str, str] = {}
        # Prime cpu_percent
        psutil.cpu_percent(interval=None, percpu=True)

    def _run_cmd(self, cmd: list[str], timeout: float = 2.0) -> str:
        try:
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            return res.stdout.strip()
        except Exception:
            return ""

    def _collect_static_info(self) -> dict[str, Any]:
        model = "Raspberry Pi"
        model_path = Path("/proc/device-tree/model")
        if model_path.exists():
            try:
                model = model_path.read_text(encoding="utf-8", errors="ignore").replace("\x00", "").strip()
            except Exception:
                pass

        os_pretty = platform.platform()
        os_release = Path("/etc/os-release")
        if os_release.exists():
            try:
                for line in os_release.read_text(encoding="utf-8").splitlines():
                    if line.startswith("PRETTY_NAME="):
                        os_pretty = line.split("=", 1)[1].strip().strip('"')
                        break
            except Exception:
                pass

        return {
            "model": model,
            "os": os_pretty,
            "kernel": platform.release(),
            "arch": platform.machine(),
            "cpu_count": psutil.cpu_count(logical=True) or 4,
            "boot_time": psutil.boot_time(),
        }

    def _read_pi_hardware(self) -> dict[str, Any]:
        # CPU temperature
        cpu_temp_c: float | None = None
        thermal = Path("/sys/class/thermal/thermal_zone0/temp")
        if thermal.exists():
            try:
                cpu_temp_c = round(int(thermal.read_text().strip()) / 1000.0, 1)
            except Exception:
                pass

        if cpu_temp_c is None:
            out = self._run_cmd(["vcgencmd", "measure_temp"])
            m = re.search(r"temp=([\d.]+)", out)
            if m:
                cpu_temp_c = round(float(m.group(1)), 1)

        # PWM Fan RPM & duty cycle + RP1 temp from hwmon
        fan_rpm: int | None = None
        fan_pwm_pct: int | None = None
        rp1_temp_c: float | None = None
        hwmon_root = Path("/sys/class/hwmon")
        if hwmon_root.exists():
            for hw in hwmon_root.iterdir():
                name_file = hw / "name"
                if not name_file.exists():
                    continue
                try:
                    name = name_file.read_text().strip()
                except Exception:
                    continue
                if name == "pwmfan":
                    try:
                        fan_rpm = int((hw / "fan1_input").read_text().strip())
                    except Exception:
                        pass
                    try:
                        pwm = int((hw / "pwm1").read_text().strip())
                        fan_pwm_pct = round((pwm / 255.0) * 100)
                    except Exception:
                        pass
                elif name == "rp1_adc":
                    try:
                        rp1_temp_c = round(int((hw / "temp1_input").read_text().strip()) / 1000.0, 1)
                    except Exception:
                        pass

        # ARM clock MHz
        arm_mhz: int | None = None
        clock_out = self._run_cmd(["vcgencmd", "measure_clock", "arm"])
        m = re.search(r"=(\d+)", clock_out)
        if m:
            arm_mhz = round(int(m.group(1)) / 1_000_000)

        # Throttle flags
        throttled_hex = "0x0"
        throttle_flags: list[str] = []
        throttled_out = self._run_cmd(["vcgencmd", "get_throttled"])
        m = re.search(r"throttled=(0x[0-9a-fA-F]+)", throttled_out)
        if m:
            throttled_hex = m.group(1)
            val = int(throttled_hex, 16)
            flag_map = [
                (0x1, "Under-voltage active"),
                (0x2, "ARM freq capped"),
                (0x4, "Currently throttled"),
                (0x8, "Soft temp limit active"),
                (0x10000, "Under-voltage occurred"),
                (0x20000, "ARM freq cap occurred"),
                (0x40000, "Throttling occurred"),
                (0x80000, "Soft temp limit occurred"),
            ]
            for bit, label in flag_map:
                if val & bit:
                    throttle_flags.append(label)

        # PMIC supply voltage & total SoC power estimate
        ext5v: float | None = None
        soc_watts: float | None = None
        pmic_out = self._run_cmd(["vcgencmd", "pmic_read_adc"])
        if pmic_out:
            currents: dict[str, float] = {}
            volts: dict[str, float] = {}
            for line in pmic_out.splitlines():
                cm = re.search(r"(\S+)_A\s+current\(\d+\)=([\d.]+)A", line)
                if cm:
                    currents[cm.group(1)] = float(cm.group(2))
                vm = re.search(r"(\S+)_V\s+volt\(\d+\)=([\d.]+)V", line)
                if vm:
                    volts[vm.group(1)] = float(vm.group(2))
            if "EXT5V" in volts:
                ext5v = round(volts["EXT5V"], 2)
            total_w = 0.0
            matched = 0
            for rail, amp in currents.items():
                if rail in volts:
                    total_w += amp * volts[rail]
                    matched += 1
            if matched > 0:
                soc_watts = round(total_w, 2)

        # CPU governor
        governor = ""
        gov_file = Path("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
        if gov_file.exists():
            try:
                governor = gov_file.read_text().strip()
            except Exception:
                pass

        return {
            "cpu_temp_c": cpu_temp_c,
            "rp1_temp_c": rp1_temp_c,
            "fan_rpm": fan_rpm,
            "fan_pwm_pct": fan_pwm_pct,
            "arm_mhz": arm_mhz,
            "ext5v": ext5v,
            "soc_watts": soc_watts,
            "throttled_hex": throttled_hex,
            "throttle_flags": throttle_flags,
            "healthy_power": len(throttle_flags) == 0,
            "governor": governor,
        }

    def _read_storage(self) -> list[dict[str, Any]]:
        storage: list[dict[str, Any]] = []
        seen_mounts: set[str] = set()

        def add_mount(
            mountpoint: str,
            label: str,
            role: str,
            device: str,
            fstype: str,
            is_virtual: bool = False,
        ) -> None:
            if mountpoint in seen_mounts or not os.path.exists(mountpoint):
                return
            seen_mounts.add(mountpoint)
            if is_virtual:
                mounted = os.path.ismount(mountpoint)
                storage.append(
                    {
                        "label": label,
                        "role": role,
                        "mountpoint": mountpoint,
                        "device": device,
                        "fstype": fstype,
                        "is_virtual": True,
                        "mounted": mounted,
                        "total_gb": None,
                        "used_gb": None,
                        "free_gb": None,
                        "percent": 0.0,
                    }
                )
                return
            try:
                u = psutil.disk_usage(mountpoint)
                storage.append(
                    {
                        "label": label,
                        "role": role,
                        "mountpoint": mountpoint,
                        "device": device,
                        "fstype": fstype,
                        "is_virtual": False,
                        "mounted": True,
                        "total_gb": round(u.total / (1024**3), 2),
                        "used_gb": round(u.used / (1024**3), 2),
                        "free_gb": round(u.free / (1024**3), 2),
                        "percent": round(u.percent, 1),
                    }
                )
            except Exception:
                pass

        # Discover partitions dynamically
        part_by_mount: dict[str, Any] = {}
        for p in psutil.disk_partitions(all=True):
            part_by_mount[p.mountpoint] = p

        # Refresh block drive models map
        if not self._disk_models_cache:
            self._disk_models_cache = self._read_block_models()

        # 1. External real block mounts under /mnt or /media (e.g. USB SSDs/NVMe/HDDs)
        for mp, p in sorted(part_by_mount.items()):
            if not (mp.startswith("/mnt/") or mp.startswith("/media/")):
                continue
            if p.fstype in ("tmpfs", "devtmpfs", "overlay", "squashfs"):
                continue
            is_virt = "fuse" in p.fstype or ":" in p.device
            if is_virt:
                continue
            base_dev = re.sub(r"p?\d+$", "", Path(p.device).name)
            model = self._disk_models_cache.get(base_dev, "")
            mount_name = Path(mp).name.upper() if Path(mp).name.lower() in ("ssd", "nvme", "hdd", "usb") else Path(mp).name.title()
            label = f"External {mount_name} ({model})" if model else f"External {mount_name}"
            add_mount(mp, label, "ssd", p.device, p.fstype)

        # 2. Boot / Root OS drive (SD Card or NVMe root)
        if "/" in part_by_mount:
            p = part_by_mount["/"]
            root_label = "SD Card (Root OS)" if "mmcblk" in p.device else "Root OS Drive"
            add_mount("/", root_label, "sdcard", p.device, p.fstype)

        # 3. Boot Firmware partition (/boot/firmware)
        if "/boot/firmware" in part_by_mount:
            p = part_by_mount["/boot/firmware"]
            boot_label = "SD Card (Boot Partition)" if "mmcblk" in p.device else "Boot Partition"
            add_mount("/boot/firmware", boot_label, "boot", p.device, p.fstype)

        # 4. Any virtual/network/FUSE mounts under /mnt or /media
        for mp, p in sorted(part_by_mount.items()):
            if mp in seen_mounts:
                continue
            if not (mp.startswith("/mnt/") or mp.startswith("/media/")):
                continue
            if p.fstype in ("tmpfs", "devtmpfs", "overlay", "squashfs"):
                continue
            is_virt = "fuse" in p.fstype or ":" in p.device
            label = f"{Path(mp).name.title()} Mount"
            add_mount(mp, label, "cloud" if is_virt else "extra", p.device, p.fstype, is_virtual=is_virt)

        return storage

    def _read_block_models(self) -> dict[str, str]:
        models: dict[str, str] = {}
        out = self._run_cmd(["lsblk", "-d", "-n", "-o", "NAME,MODEL"])
        for line in out.splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) == 2 and parts[1].strip():
                models[parts[0].strip()] = parts[1].strip()
        return models

    def _read_devices(self) -> list[dict[str, Any]]:
        now = time.time()
        if self._devices_cache and (now - self._last_devices_time) < 10.0:
            return self._devices_cache

        devices: list[dict[str, Any]] = []
        self._disk_models_cache = self._read_block_models()

        # Map ttyUSB* / ttyACM* to USB device sysfs paths
        tty_by_usb: dict[str, list[str]] = {}
        tty_root = Path("/sys/class/tty")
        if tty_root.exists():
            for t in tty_root.iterdir():
                if not t.name.startswith(("ttyUSB", "ttyACM")):
                    continue
                try:
                    real = str(t.resolve())
                    m = re.search(r"/usb\d+/([\d.-]+)/", real)
                    if m:
                        tty_by_usb.setdefault(m.group(1), []).append(f"/dev/{t.name}")
                except Exception:
                    pass

        # Map sd* block devices to USB device sysfs paths
        blk_by_usb: dict[str, list[str]] = {}
        blk_root = Path("/sys/block")
        if blk_root.exists():
            for b in blk_root.iterdir():
                if not b.name.startswith("sd"):
                    continue
                try:
                    real = str(b.resolve())
                    m = re.search(r"/usb\d+/([\d.-]+)/", real)
                    if m:
                        model = self._disk_models_cache.get(b.name, b.name)
                        blk_by_usb.setdefault(m.group(1), []).append(f"{model} (/dev/{b.name})")
                except Exception:
                    pass

        # Read plugged-in USB devices directly from sysfs
        usb_root = Path("/sys/bus/usb/devices")
        if usb_root.exists():
            for dev in sorted(usb_root.iterdir(), key=lambda p: p.name):
                if dev.name.startswith("usb") or ":" in dev.name:
                    continue
                vid_f = dev / "idVendor"
                pid_f = dev / "idProduct"
                if not vid_f.exists() or not pid_f.exists():
                    continue
                try:
                    vid = vid_f.read_text().strip()
                    pid = pid_f.read_text().strip()
                    if vid == "1d6b":  # Linux Foundation root hub
                        continue
                    manufacturer = (dev / "manufacturer").read_text().strip() if (dev / "manufacturer").exists() else ""
                    product = (dev / "product").read_text().strip() if (dev / "product").exists() else f"USB Device {vid}:{pid}"
                    speed_raw = (dev / "speed").read_text().strip() if (dev / "speed").exists() else ""
                    speed_label = ""
                    if speed_raw:
                        try:
                            spd = float(speed_raw)
                            if spd >= 5000:
                                speed_label = f"USB 3.0 ({int(spd / 1000)} Gbps)"
                            elif spd >= 480:
                                speed_label = "USB 2.0 (480 Mbps)"
                            else:
                                speed_label = f"USB ({int(spd)} Mbps)"
                        except ValueError:
                            speed_label = f"{speed_raw} Mbps"

                    attached = []
                    attached.extend(blk_by_usb.get(dev.name, []))
                    attached.extend(tty_by_usb.get(dev.name, []))

                    # Determine icon/category
                    kind = "usb"
                    if blk_by_usb.get(dev.name):
                        kind = "storage"
                    elif tty_by_usb.get(dev.name) or any(w in product.lower() for w in ("dongle", "zigbee", "uart", "serial", "sonoff", "conbee")):
                        kind = "radio"

                    devices.append(
                        {
                            "name": product,
                            "manufacturer": manufacturer,
                            "bus": "USB",
                            "kind": kind,
                            "port": dev.name,
                            "usb_id": f"{vid}:{pid}",
                            "speed": speed_label,
                            "details": ", ".join(attached) if attached else f"USB port {dev.name}",
                        }
                    )
                except Exception:
                    continue

        # Connected Bluetooth devices (if any)
        bt_out = self._run_cmd(["bluetoothctl", "devices", "Connected"], timeout=2.0)
        for line in bt_out.splitlines():
            m = re.match(r"^Device\s+([0-9A-Fa-f:]+)\s+(.+)$", line.strip())
            if m:
                devices.append(
                    {
                        "name": m.group(2).strip(),
                        "manufacturer": "Bluetooth",
                        "bus": "Bluetooth",
                        "kind": "bluetooth",
                        "port": m.group(1),
                        "usb_id": m.group(1),
                        "speed": "Connected",
                        "details": f"MAC {m.group(1)}",
                    }
                )

        self._devices_cache = devices
        self._last_devices_time = now
        return devices

    def _read_wifi_info(self) -> dict[str, Any]:
        now = time.time()
        if (now - self._last_wifi_time) < 10.0:
            return self._wifi_cache
        ssid = ""
        signal_pct = None
        out = self._run_cmd(["nmcli", "-t", "-f", "ACTIVE,SSID,SIGNAL", "dev", "wifi"], timeout=2.0)
        for line in out.splitlines():
            if line.startswith("yes:"):
                parts = line.split(":")
                if len(parts) >= 3:
                    ssid = parts[1]
                    try:
                        signal_pct = int(parts[2])
                    except ValueError:
                        pass
                break
        self._wifi_cache = {"ssid": ssid, "signal": signal_pct}
        self._last_wifi_time = now
        return self._wifi_cache

    def _read_network(self) -> dict[str, Any]:
        now = time.time()
        counters = psutil.net_io_counters(pernic=True)
        addrs = psutil.net_if_addrs()
        stats = psutil.net_if_stats()

        interfaces: list[dict[str, Any]] = []
        total_rx_bps = 0.0
        total_tx_bps = 0.0
        dt = now - self._last_net_time if self._last_net_time > 0 else 0.0

        priority = ["eth0", "wlan0", "tailscale0"]
        iface_names = [n for n in priority if n in addrs] + [
            n for n in sorted(addrs.keys())
            if n not in priority and not n.startswith(("lo", "veth", "br-", "docker"))
        ]

        eth_info: dict[str, Any] = {"connected": False, "speed_mbps": 0, "ipv4": [], "rx_bps": 0.0, "tx_bps": 0.0, "rx_total_gb": 0.0, "tx_total_gb": 0.0}
        wifi_info: dict[str, Any] = {"connected": False, "ssid": "", "signal": None, "speed_mbps": 0, "ipv4": [], "rx_bps": 0.0, "tx_bps": 0.0, "rx_total_gb": 0.0, "tx_total_gb": 0.0}
        tailscale_info: dict[str, Any] = {"connected": False, "ipv4": []}

        for name in iface_names:
            ipv4s = [a.address for a in addrs.get(name, []) if a.family == socket.AF_INET]
            if not ipv4s and name not in ("eth0", "wlan0", "tailscale0"):
                continue
            c = counters.get(name)
            rx_bps = 0.0
            tx_bps = 0.0
            if c and dt > 0.1 and name in self._last_net_io:
                prev = self._last_net_io[name]
                rx_bps = max(0.0, (c.bytes_recv - prev.bytes_recv) / dt)
                tx_bps = max(0.0, (c.bytes_sent - prev.bytes_sent) / dt)
                if name in ("eth0", "wlan0"):
                    total_rx_bps += rx_bps
                    total_tx_bps += tx_bps
            st = stats.get(name)
            is_up = bool(st.isup) if st else False
            speed_mbps = st.speed if (st and st.speed > 0) else 0
            # Fallback read /sys/class/net/<name>/speed
            if speed_mbps == 0 and is_up:
                sp_file = Path(f"/sys/class/net/{name}/speed")
                if sp_file.exists():
                    try:
                        val = int(sp_file.read_text().strip())
                        if val > 0:
                            speed_mbps = val
                    except Exception:
                        pass

            rx_gb = round(c.bytes_recv / (1024**3), 2) if c else 0.0
            tx_gb = round(c.bytes_sent / (1024**3), 2) if c else 0.0

            entry = {
                "name": name,
                "is_up": is_up,
                "speed_mbps": speed_mbps,
                "ipv4": ipv4s,
                "rx_bps": round(rx_bps, 1),
                "tx_bps": round(tx_bps, 1),
                "rx_total_gb": rx_gb,
                "tx_total_gb": tx_gb,
            }
            interfaces.append(entry)

            if name == "eth0":
                eth_info = {
                    "connected": is_up and bool(ipv4s),
                    "speed_mbps": speed_mbps,
                    "ipv4": ipv4s,
                    "rx_bps": round(rx_bps, 1),
                    "tx_bps": round(tx_bps, 1),
                    "rx_total_gb": rx_gb,
                    "tx_total_gb": tx_gb,
                }
            elif name == "wlan0":
                wf = self._read_wifi_info() if (is_up and ipv4s) else {"ssid": "", "signal": None}
                wifi_info = {
                    "connected": is_up and bool(ipv4s),
                    "ssid": wf.get("ssid", ""),
                    "signal": wf.get("signal"),
                    "speed_mbps": speed_mbps or (150 if (is_up and ipv4s) else 0),
                    "ipv4": ipv4s,
                    "rx_bps": round(rx_bps, 1),
                    "tx_bps": round(tx_bps, 1),
                    "rx_total_gb": rx_gb,
                    "tx_total_gb": tx_gb,
                }
            elif name == "tailscale0":
                tailscale_info = {"connected": is_up and bool(ipv4s), "ipv4": ipv4s}

        self._last_net_io = counters
        self._last_net_time = now

        if eth_info["connected"] and wifi_info["connected"]:
            connection_type = "Ethernet + Wi-Fi"
            active_link_mbps = max(eth_info["speed_mbps"], wifi_info["speed_mbps"], 100)
        elif eth_info["connected"]:
            connection_type = "Ethernet"
            active_link_mbps = eth_info["speed_mbps"] or 1000
        elif wifi_info["connected"]:
            connection_type = "Wi-Fi"
            active_link_mbps = wifi_info["speed_mbps"] or 150
        else:
            connection_type = "Offline"
            active_link_mbps = 0

        total_bps = total_rx_bps + total_tx_bps
        util_pct = (
            round(min(100.0, (total_bps * 8.0) / (active_link_mbps * 1_000_000.0) * 100.0), 2)
            if active_link_mbps > 0
            else 0.0
        )

        return {
            "hostname": socket.gethostname(),
            "connection_type": connection_type,
            "link_speed_mbps": active_link_mbps,
            "utilization_percent": util_pct,
            "rx_bps": round(total_rx_bps, 1),
            "tx_bps": round(total_tx_bps, 1),
            "rx_total_gb": round(eth_info["rx_total_gb"] + wifi_info["rx_total_gb"], 2),
            "tx_total_gb": round(eth_info["tx_total_gb"] + wifi_info["tx_total_gb"], 2),
            "ethernet": eth_info,
            "wifi": wifi_info,
            "tailscale": tailscale_info,
            "interfaces": interfaces,
        }

    def collect_once(self) -> dict[str, Any]:
        now = time.time()
        per_cpu = [round(x, 1) for x in psutil.cpu_percent(interval=None, percpu=True)]
        cpu_total = round(sum(per_cpu) / len(per_cpu), 1) if per_cpu else 0.0
        load1, load5, load15 = os.getloadavg()

        mem = psutil.virtual_memory()
        swap = psutil.swap_memory()
        hw = self._read_pi_hardware()
        storage = self._read_storage()
        net = self._read_network()
        devices = self._read_devices()
        uptime_sec = int(now - self._static_info["boot_time"])

        # Disk I/O rates
        dio = psutil.disk_io_counters()
        read_bps = 0.0
        write_bps = 0.0
        if dio and self._last_disk_io and self._last_disk_time > 0:
            dt = now - self._last_disk_time
            if dt > 0.1:
                read_bps = max(0.0, (dio.read_bytes - self._last_disk_io.read_bytes) / dt)
                write_bps = max(0.0, (dio.write_bytes - self._last_disk_io.write_bytes) / dt)
        self._last_disk_io = dio
        self._last_disk_time = now

        snapshot = {
            "timestamp": int(now),
            "system": {
                **self._static_info,
                "hostname": net["hostname"],
                "uptime_sec": uptime_sec,
                "process_count": len(psutil.pids()),
            },
            "cpu": {
                "percent": cpu_total,
                "per_core": per_cpu,
                "load_avg": [round(load1, 2), round(load5, 2), round(load15, 2)],
                "arm_mhz": hw["arm_mhz"],
                "governor": hw["governor"],
            },
            "memory": {
                "total_gb": round(mem.total / (1024**3), 2),
                "used_gb": round(mem.used / (1024**3), 2),
                "available_gb": round(mem.available / (1024**3), 2),
                "cached_gb": round(getattr(mem, "cached", 0) / (1024**3), 2),
                "percent": round(mem.percent, 1),
                "swap_total_gb": round(swap.total / (1024**3), 2),
                "swap_used_gb": round(swap.used / (1024**3), 2),
                "swap_percent": round(swap.percent, 1),
            },
            "hardware": hw,
            "storage": storage,
            "devices": devices,
            "disk_io": {
                "read_bps": round(read_bps, 1),
                "write_bps": round(write_bps, 1),
            },
            "network": net,
        }

        self.history.append(
            {
                "t": int(now),
                "cpu": cpu_total,
                "ram": round(mem.percent, 1),
                "temp": hw["cpu_temp_c"],
                "rx_kbps": round(net["rx_bps"] / 1024.0, 1),
                "tx_kbps": round(net["tx_bps"] / 1024.0, 1),
            }
        )
        self._latest_snapshot = snapshot
        return snapshot

    def get_snapshot(self) -> dict[str, Any]:
        if not self._latest_snapshot:
            self.collect_once()
        return {
            **self._latest_snapshot,
            "history": list(self.history),
        }

    async def run_loop(self, interval: float = 2.0) -> None:
        loop = asyncio.get_running_loop()
        while True:
            try:
                await loop.run_in_executor(None, self.collect_once)
            except Exception:
                pass
            await asyncio.sleep(interval)


telemetry_collector = TelemetryCollector()
