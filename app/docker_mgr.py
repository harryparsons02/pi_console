"""Docker container management, live stats, and registry version checking."""

from __future__ import annotations

import asyncio
import json
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import docker
import httpx
import psutil
from docker.errors import APIError, NotFound

BASE_DIR = Path(__file__).resolve().parent.parent
CACHE_FILE = BASE_DIR / "data" / "version_cache.json"

# Common homelab web UI mappings (auto-detected ports cover any other containers automatically)
KNOWN_SERVICES: dict[str, dict[str, Any]] = {
    "homeassistant": {"label": "Home Assistant", "port": 8123, "path": "/", "icon": "home"},
    "plex": {"label": "Plex Media", "port": 32400, "path": "/web", "icon": "film"},
    "jellyfin": {"label": "Jellyfin", "port": 8096, "path": "/", "icon": "film"},
    "pihole": {"label": "Pi-hole DNS", "port": None, "path": "/admin", "icon": "shield"},
    "uptime-kuma": {"label": "Uptime Kuma", "port": 3001, "path": "/", "icon": "activity"},
    "matter-hub": {"label": "Matter Hub", "port": 8482, "path": "/", "icon": "cpu"},
    "matter-server": {"label": "Matter Server", "port": 5580, "path": "/", "icon": "radio"},
    "portainer": {"label": "Portainer", "port": 9000, "path": "/", "icon": "box"},
    "grafana": {"label": "Grafana", "port": 3000, "path": "/", "icon": "activity"},
}


def _parse_image_ref(image_ref: str) -> tuple[str, str, str]:
    """Return (registry, repository, tag) for a Docker image reference."""
    ref = image_ref.split("@")[0]
    parts = ref.split("/")
    if len(parts) == 1:
        registry = "registry-1.docker.io"
        repo_tag = f"library/{parts[0]}"
    elif "." in parts[0] or ":" in parts[0] or parts[0] == "localhost":
        registry = parts[0]
        if registry in ("docker.io", "index.docker.io"):
            registry = "registry-1.docker.io"
        repo_tag = "/".join(parts[1:])
    else:
        registry = "registry-1.docker.io"
        repo_tag = ref

    if ":" in repo_tag.split("/")[-1]:
        repo, tag = repo_tag.rsplit(":", 1)
    else:
        repo, tag = repo_tag, "latest"
    return registry, repo, tag


def _short_digest(digest: str | None) -> str:
    if not digest:
        return ""
    if ":" in digest:
        digest = digest.split(":", 1)[1]
    return digest[:12]


def _extract_version_label(labels: dict[str, str] | None) -> str:
    if not labels:
        return ""
    for key in (
        "org.opencontainers.image.version",
        "build_version",
        "version",
        "org.label-schema.version",
    ):
        val = labels.get(key)
        if val and val.lower() not in ("unknown", "latest", ""):
            return val.strip()
    return ""


class DockerManager:
    def __init__(self) -> None:
        self._client: docker.DockerClient | None = None
        self._stats_cache: dict[str, dict[str, Any]] = {}
        self._version_cache: dict[str, dict[str, Any]] = {}
        self._checking_versions = False
        self._last_version_check: float = 0.0
        self._executor = ThreadPoolExecutor(max_workers=6)
        self._update_lock = threading.Lock()
        self._update_jobs: dict[str, dict[str, Any]] = {}
        self._load_version_cache()

    @property
    def client(self) -> docker.DockerClient:
        if self._client is None:
            self._client = docker.from_env(timeout=10)
        return self._client

    def _load_version_cache(self) -> None:
        if CACHE_FILE.exists():
            try:
                data = json.loads(CACHE_FILE.read_text(encoding="utf-8"))
                self._version_cache = data.get("images", {})
                self._last_version_check = data.get("checked_at", 0.0)
            except Exception:
                pass

    def _save_version_cache(self) -> None:
        try:
            CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)
            CACHE_FILE.write_text(
                json.dumps(
                    {"checked_at": self._last_version_check, "images": self._version_cache},
                    indent=2,
                ),
                encoding="utf-8",
            )
        except Exception:
            pass

    def _collect_single_stat(self, container: Any) -> tuple[str, dict[str, Any]]:
        try:
            st = container.stats(stream=False)
            cpu_delta = (
                st.get("cpu_stats", {}).get("cpu_usage", {}).get("total_usage", 0)
                - st.get("precpu_stats", {}).get("cpu_usage", {}).get("total_usage", 0)
            )
            sys_delta = (
                st.get("cpu_stats", {}).get("system_cpu_usage", 0)
                - st.get("precpu_stats", {}).get("system_cpu_usage", 0)
            )
            online_cpus = st.get("cpu_stats", {}).get("online_cpus") or len(
                st.get("cpu_stats", {}).get("cpu_usage", {}).get("percpu_usage", []) or [1]
            )
            cpu_pct = 0.0
            if sys_delta > 0 and cpu_delta > 0:
                cpu_pct = round((cpu_delta / sys_delta) * online_cpus * 100.0, 2)

            mem_stats = st.get("memory_stats", {})
            mem_usage = mem_stats.get("usage", 0)
            # Subtract inactive_file cache on cgroup v2 for realistic RSS
            mem_cache = mem_stats.get("stats", {}).get("inactive_file", 0) or mem_stats.get("stats", {}).get("cache", 0)
            mem_actual = max(0, mem_usage - mem_cache)
            mem_limit = mem_stats.get("limit", 0) or psutil.virtual_memory().total

            # Fallback on Raspberry Pi OS when cgroup memory accounting is disabled
            if mem_actual == 0:
                try:
                    top = container.top(ps_args="-o pid")
                    pids = [int(r[0]) for r in (top.get("Processes") or []) if r and str(r[0]).strip().isdigit()]
                    rss_total = 0
                    for pid in pids:
                        try:
                            rss_total += psutil.Process(pid).memory_info().rss
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            pass
                    mem_actual = rss_total
                except Exception:
                    pass

            mem_mb = round(mem_actual / (1024 * 1024), 1)
            mem_pct = round((mem_actual / max(1, mem_limit)) * 100.0, 2)
            return container.name, {
                "cpu_percent": cpu_pct,
                "mem_mb": mem_mb,
                "mem_percent": mem_pct,
                "updated_at": time.time(),
            }
        except Exception:
            return container.name, {"cpu_percent": 0.0, "mem_mb": 0.0, "mem_percent": 0.0}

    def refresh_stats_sync(self) -> None:
        try:
            containers = self.client.containers.list(filters={"status": "running"})
            futures = [self._executor.submit(self._collect_single_stat, c) for c in containers]
            new_stats = {}
            for fut in futures:
                try:
                    name, val = fut.result(timeout=8)
                    new_stats[name] = val
                except Exception:
                    pass
            self._stats_cache = new_stats
        except Exception:
            pass

    async def run_stats_loop(self, interval: float = 6.0) -> None:
        loop = asyncio.get_running_loop()
        while True:
            try:
                await loop.run_in_executor(None, self.refresh_stats_sync)
            except Exception:
                pass
            await asyncio.sleep(interval)

    async def _fetch_remote_digest_and_version(
        self, client: httpx.AsyncClient, image_ref: str
    ) -> dict[str, Any]:
        registry, repo, tag = _parse_image_ref(image_ref)
        accept = ", ".join(
            [
                "application/vnd.oci.image.index.v1+json",
                "application/vnd.docker.distribution.manifest.list.v2+json",
                "application/vnd.oci.image.manifest.v1+json",
                "application/vnd.docker.distribution.manifest.v2+json",
            ]
        )

        # Acquire bearer token if required
        manifest_url = f"https://{registry}/v2/{repo}/manifests/{tag}"
        headers = {"Accept": accept}

        async def get_with_auth(url: str, hdrs: dict[str, str]) -> httpx.Response:
            resp = await client.get(url, headers=hdrs)
            if resp.status_code == 401:
                www_auth = resp.headers.get("www-authenticate", "")
                if www_auth.lower().startswith("bearer "):
                    params: dict[str, str] = {}
                    for part in www_auth[7:].split(","):
                        if "=" in part:
                            k, v = part.strip().split("=", 1)
                            params[k.strip()] = v.strip().strip('"')
                    realm = params.get("realm")
                    if realm:
                        q: dict[str, str] = {}
                        if "service" in params:
                            q["service"] = params["service"]
                        if "scope" in params:
                            q["scope"] = params["scope"]
                        t_resp = await client.get(realm, params=q)
                        if t_resp.status_code == 200:
                            tdata = t_resp.json()
                            token = tdata.get("token") or tdata.get("access_token")
                            if token:
                                hdrs_auth = {**hdrs, "Authorization": f"Bearer {token}"}
                                return await client.get(url, headers=hdrs_auth)
            return resp

        try:
            resp = await get_with_auth(manifest_url, headers)
            if resp.status_code != 200:
                return {"error": f"Registry HTTP {resp.status_code}"}

            top_digest = resp.headers.get("docker-content-digest", "")
            body = resp.json()
            media_type = body.get("mediaType", "")

            platform_digest = top_digest
            config_digest = ""

            # Multi-arch index/manifest list -> resolve linux/arm64
            if "manifests" in body and isinstance(body["manifests"], list):
                arm64_manifest = None
                for m in body["manifests"]:
                    plat = m.get("platform") or {}
                    if plat.get("os") == "linux" and plat.get("architecture") == "arm64":
                        arm64_manifest = m
                        break
                if arm64_manifest and arm64_manifest.get("digest"):
                    platform_digest = arm64_manifest["digest"]
                    sub_url = f"https://{registry}/v2/{repo}/manifests/{platform_digest}"
                    sub_resp = await get_with_auth(sub_url, headers)
                    if sub_resp.status_code == 200:
                        sub_body = sub_resp.json()
                        config_digest = (sub_body.get("config") or {}).get("digest", "")
            else:
                config_digest = (body.get("config") or {}).get("digest", "")

            remote_version = ""
            remote_created = ""
            if config_digest:
                blob_url = f"https://{registry}/v2/{repo}/blobs/{config_digest}"
                b_resp = await get_with_auth(blob_url, {"Accept": "application/json"})
                if b_resp.status_code == 200:
                    try:
                        cfg = b_resp.json()
                        remote_created = (cfg.get("created") or "")[:10]
                        labels = (cfg.get("config") or {}).get("Labels") or {}
                        remote_version = _extract_version_label(labels)
                    except Exception:
                        pass

            return {
                "remote_digest": top_digest,
                "remote_platform_digest": platform_digest,
                "remote_version": remote_version,
                "remote_created": remote_created,
                "checked_at": time.time(),
                "error": None,
            }
        except Exception as exc:
            return {"error": str(exc)[:120], "checked_at": time.time()}

    async def check_all_updates(self, force: bool = False) -> dict[str, Any]:
        if self._checking_versions:
            return {"status": "already_running", "checked_at": self._last_version_check}
        if not force and self._last_version_check and (time.time() - self._last_version_check) < 3600:
            return {"status": "cached", "checked_at": self._last_version_check}

        self._checking_versions = True
        try:
            loop = asyncio.get_running_loop()
            containers = await loop.run_in_executor(
                None, lambda: self.client.containers.list(all=True)
            )
            unique_refs: set[str] = set()
            for c in containers:
                img_ref = c.attrs.get("Config", {}).get("Image") or ""
                if img_ref:
                    unique_refs.add(img_ref)

            async with httpx.AsyncClient(timeout=15.0, follow_redirects=True) as http:
                tasks = {
                    ref: self._fetch_remote_digest_and_version(http, ref)
                    for ref in unique_refs
                }
                results = await asyncio.gather(*tasks.values(), return_exceptions=True)
                for ref, res in zip(tasks.keys(), results):
                    if isinstance(res, dict):
                        self._version_cache[ref] = res
                    else:
                        self._version_cache[ref] = {"error": str(res)[:120], "checked_at": time.time()}

            self._last_version_check = time.time()
            self._save_version_cache()
            return {"status": "completed", "checked_at": self._last_version_check}
        finally:
            self._checking_versions = False

    async def run_version_check_loop(self) -> None:
        # Initial check shortly after startup
        await asyncio.sleep(5)
        while True:
            try:
                await self.check_all_updates(force=False)
            except Exception:
                pass
            await asyncio.sleep(6 * 3600)

    def _compute_uptime_str(self, started_at: str) -> str:
        if not started_at or started_at.startswith("0001-"):
            return "-"
        try:
            # Truncate nanoseconds to microseconds
            clean = started_at.replace("Z", "+00:00")
            if "." in clean:
                base, frac = clean.split(".", 1)
                tz = ""
                if "+" in frac:
                    frac, tz = frac.split("+", 1)
                    tz = "+" + tz
                clean = f"{base}.{frac[:6]}{tz}"
            dt = datetime.fromisoformat(clean)
            delta = int((datetime.now(timezone.utc) - dt).total_seconds())
            if delta < 0:
                return "just now"
            days, rem = divmod(delta, 86400)
            hours, rem = divmod(rem, 3600)
            mins, _ = divmod(rem, 60)
            if days > 0:
                return f"{days}d {hours}h"
            if hours > 0:
                return f"{hours}h {mins}m"
            return f"{mins}m"
        except Exception:
            return "-"

    def list_containers(self) -> dict[str, Any]:
        containers = self.client.containers.list(all=True)
        result: list[dict[str, Any]] = []

        for c in containers:
            attrs = c.attrs
            state_obj = attrs.get("State") or {}
            config_obj = attrs.get("Config") or {}
            host_cfg = attrs.get("HostConfig") or {}
            labels = config_obj.get("Labels") or {}

            image_ref = config_obj.get("Image") or (c.image.tags[0] if c.image and c.image.tags else "unknown")
            _, _, tag = _parse_image_ref(image_ref)

            # Local image digests & version metadata
            local_digests: list[str] = []
            local_version = ""
            local_created = ""
            try:
                img = c.image
                if img:
                    img_attrs = img.attrs or {}
                    for rd in img_attrs.get("RepoDigests") or []:
                        if "@" in rd:
                            local_digests.append(rd.split("@", 1)[1])
                    local_created = (img_attrs.get("Created") or "")[:10]
                    img_labels = (img_attrs.get("Config") or {}).get("Labels") or {}
                    local_version = _extract_version_label(img_labels)
            except Exception:
                pass

            # Compare with cached remote manifest info
            remote = self._version_cache.get(image_ref) or {}
            update_status = "unknown"
            remote_version = remote.get("remote_version") or ""
            remote_created = remote.get("remote_created") or ""
            remote_digest = remote.get("remote_digest") or ""
            remote_platform_digest = remote.get("remote_platform_digest") or ""

            if remote.get("error"):
                update_status = "error"
            elif remote_digest or remote_platform_digest:
                if any(
                    d in (remote_digest, remote_platform_digest)
                    for d in local_digests
                    if d
                ):
                    update_status = "up_to_date"
                else:
                    update_status = "update_available"

            # Health status
            health_obj = state_obj.get("Health")
            if health_obj:
                health = health_obj.get("Status", "none")
            elif state_obj.get("Running"):
                health = "running"
            else:
                health = "stopped"

            # Ports
            ports_list: list[str] = []
            net_ports = (attrs.get("NetworkSettings") or {}).get("Ports") or {}
            for cport, bindings in net_ports.items():
                if bindings:
                    for b in bindings:
                        hp = b.get("HostPort")
                        if hp and hp not in ports_list:
                            ports_list.append(hp)

            # Quick service UI info (known services + auto-detected HTTP ports on new containers)
            known = KNOWN_SERVICES.get(c.name)
            web_ui = None
            if known:
                web_ui = {
                    "label": known["label"],
                    "port": known["port"],
                    "path": known["path"],
                    "icon": known["icon"],
                }
            elif ports_list:
                non_web_ports = {"22", "53", "1883", "3306", "5432", "6379", "27017"}
                web_port = next((p for p in ports_list if p not in non_web_ports), None)
                if web_port:
                    web_ui = {
                        "label": c.name.replace("-", " ").replace("_", " ").title(),
                        "port": int(web_port),
                        "path": "/",
                        "icon": "box",
                    }

            stat = self._stats_cache.get(c.name, {})
            compose_dir = labels.get("com.docker.compose.project.working_dir", "")
            compose_service = labels.get("com.docker.compose.service", "")
            compose_project = labels.get("com.docker.compose.project", "")

            local_digest_short = _short_digest(local_digests[0]) if local_digests else ""
            remote_digest_short = _short_digest(remote_digest or remote_platform_digest)

            current_display = local_version or (f"{tag} ({local_created})" if local_created else tag)
            latest_display = (
                remote_version
                or (f"{tag} ({remote_created})" if remote_created else (remote_digest_short or "Checking..."))
            )

            result.append(
                {
                    "id": c.short_id,
                    "name": c.name,
                    "image": image_ref,
                    "tag": tag,
                    "state": state_obj.get("Status", "unknown"),
                    "running": bool(state_obj.get("Running")),
                    "health": health,
                    "uptime": self._compute_uptime_str(state_obj.get("StartedAt", "")) if state_obj.get("Running") else "-",
                    "restart_count": attrs.get("RestartCount", 0),
                    "network_mode": host_cfg.get("NetworkMode", ""),
                    "ports": ports_list,
                    "compose_project": compose_project,
                    "compose_dir": compose_dir,
                    "compose_service": compose_service,
                    "can_update": bool(compose_dir and compose_service),
                    "updating": bool(self._update_jobs.get(c.name, {}).get("running")),
                    "web_ui": web_ui,
                    "cpu_percent": stat.get("cpu_percent", 0.0) if state_obj.get("Running") else 0.0,
                    "mem_mb": stat.get("mem_mb", 0.0) if state_obj.get("Running") else 0.0,
                    "mem_percent": stat.get("mem_percent", 0.0) if state_obj.get("Running") else 0.0,
                    "version": {
                        "current": current_display,
                        "latest": latest_display,
                        "local_digest": local_digest_short,
                        "remote_digest": remote_digest_short,
                        "local_created": local_created,
                        "remote_created": remote_created,
                        "status": update_status,
                        "error": remote.get("error"),
                    },
                }
            )

        result.sort(key=lambda x: (not x["running"], x["name"].lower()))
        running_count = sum(1 for c in result if c["running"])
        healthy_count = sum(1 for c in result if c["health"] in ("healthy", "running"))
        updates_count = sum(1 for c in result if c["version"]["status"] == "update_available")

        return {
            "containers": result,
            "summary": {
                "total": len(result),
                "running": running_count,
                "stopped": len(result) - running_count,
                "healthy": healthy_count,
                "updates_available": updates_count,
                "checking_updates": self._checking_versions,
                "last_version_check": self._last_version_check,
            },
        }

    def container_action(self, name: str, action: str) -> dict[str, Any]:
        try:
            container = self.client.containers.get(name)
        except NotFound:
            raise ValueError(f"Container '{name}' not found")

        if action == "restart":
            container.restart(timeout=15)
        elif action == "start":
            container.start()
        elif action == "stop":
            container.stop(timeout=15)
        else:
            raise ValueError(f"Unsupported action: {action}")

        return {"ok": True, "name": name, "action": action}

    def start_container_update(self, name: str) -> dict[str, Any]:
        try:
            container = self.client.containers.get(name)
        except NotFound:
            raise ValueError(f"Container '{name}' not found")

        labels = (container.attrs.get("Config") or {}).get("Labels") or {}
        compose_dir = labels.get("com.docker.compose.project.working_dir")
        compose_service = labels.get("com.docker.compose.service")
        if not compose_dir or not compose_service:
            raise ValueError("Container is not managed by Docker Compose")

        with self._update_lock:
            existing = self._update_jobs.get(name)
            if existing and existing.get("running"):
                return {"ok": True, "name": name, "already_running": True}
            job: dict[str, Any] = {
                "name": name,
                "running": True,
                "started_at": int(time.time()),
                "finished_at": None,
                "exit_code": None,
                "lines": [f"Starting update for '{name}' (service: {compose_service} in {compose_dir})..."],
            }
            self._update_jobs[name] = job

        def _append(line: str) -> None:
            with self._update_lock:
                job["lines"].append(line)
                if len(job["lines"]) > 1000:
                    job["lines"] = job["lines"][-1000:]

        def _run_step(cmd: list[str], cwd: str) -> int:
            _append(f"$ {' '.join(cmd)}")
            proc = subprocess.Popen(
                cmd,
                cwd=cwd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
            assert proc.stdout is not None
            for raw in proc.stdout:
                cleaned = raw.rstrip("\r\n")
                if cleaned:
                    _append(cleaned)
            return proc.wait()

        def _worker() -> None:
            rc = 1
            try:
                rc = _run_step(["docker", "compose", "pull", "--policy", "always", compose_service], compose_dir)
                if rc != 0:
                    _append(f"=== Pull failed (exit {rc}) ===")
                else:
                    rc = _run_step(["docker", "compose", "up", "-d", compose_service], compose_dir)
                    if rc == 0:
                        _append(f"=== Container '{name}' updated and recreated successfully! ===")
                    else:
                        _append(f"=== Recreate failed (exit {rc}) ===")
            except Exception as exc:
                _append(f"ERROR: {exc}")
                rc = 1
            finally:
                with self._update_lock:
                    job["exit_code"] = rc
                    job["finished_at"] = int(time.time())
                    job["running"] = False
                # Refresh local container stats right away
                try:
                    self.refresh_stats_sync()
                except Exception:
                    pass

        threading.Thread(target=_worker, daemon=True).start()
        return {"ok": True, "name": name, "already_running": False}

    def get_update_status(self, name: str) -> dict[str, Any]:
        with self._update_lock:
            job = self._update_jobs.get(name)
            if not job:
                return {"name": name, "running": False, "exit_code": None, "log": ""}
            return {
                "name": name,
                "running": job["running"],
                "started_at": job["started_at"],
                "finished_at": job["finished_at"],
                "exit_code": job["exit_code"],
                "log": "\n".join(job["lines"]),
            }

    def get_logs(self, name: str, tail: int = 200) -> str:
        try:
            container = self.client.containers.get(name)
        except NotFound:
            raise ValueError(f"Container '{name}' not found")
        tail = max(10, min(tail, 1000))
        raw = container.logs(tail=tail, timestamps=True)
        return raw.decode("utf-8", errors="replace")

    def get_disk_usage(self) -> dict[str, Any]:
        try:
            df = self.client.df()
            images = df.get("Images") or []
            containers = df.get("Containers") or []
            volumes = df.get("Volumes") or []
            img_size = sum(i.get("Size", 0) for i in images)
            vol_size = sum((v.get("UsageData") or {}).get("Size", 0) for v in volumes)
            return {
                "images_count": len(images),
                "images_gb": round(img_size / (1024**3), 2),
                "containers_count": len(containers),
                "volumes_count": len(volumes),
                "volumes_gb": round(vol_size / (1024**3), 2),
            }
        except APIError:
            return {}

    def prune_images(self) -> dict[str, Any]:
        res = self.client.images.prune(filters={"dangling": False})
        reclaimed = res.get("SpaceReclaimed", 0)
        deleted = len(res.get("ImagesDeleted") or [])
        return {
            "ok": True,
            "deleted_count": deleted,
            "reclaimed_mb": round(reclaimed / (1024 * 1024), 1),
        }


docker_manager = DockerManager()
