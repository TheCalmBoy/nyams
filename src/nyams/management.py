"""Local NYAMS service-management dashboard and API."""

from __future__ import annotations

import errno
import hashlib
import ipaddress
import json
import os
import secrets
import shutil
import socket
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from queue import Empty, Queue
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

import yaml

from .config import INSTALL_PATH, load_config, settings
from .parse import (  # noqa: F401  (re-exported for existing callers/tests)
    _host_memory_bytes,
    _json_lines,
    _parse_percent,
    _parse_used_bytes,
    _published_host_port,
    _token_expired,
)
from .wizard import CONTAINER_NAME_RE, SECRET_FIELDS, _render_page, _secret_status, _validate_submission


# Heavy modules (install/integrations/containers -> rich/requests) are
# imported lazily at toggle/configure time so the idle dashboard stays
# a light stdlib server. These three helpers are trivial; keep local
# copies (tests monkeypatch get_install_path here).
def get_install_path() -> Path:
    return INSTALL_PATH

def get_compose_env() -> dict[str, str]:
    env = os.environ.copy()
    env["PODMAN_COMPOSE_PROVIDER"] = "podman-compose"
    return env

def compose_command(*arguments: str) -> list[str]:
    return ["podman", "compose", "--project-name", "nyams",
            "--file", "podman-compose.yml", *arguments]

SERVICE_INFO = {
    "jellyfin": ("Jellyfin", "Media server", 8096),
    "emby": ("Emby", "Media server", 8096),
    "plex": ("Plex", "Media server", 32400),
    "silo": ("Silo", "Media server", 8090),
    "sonarr": ("Sonarr", "TV and anime", 8989),
    "radarr": ("Radarr", "Movies", 7878),
    "lidarr": ("Lidarr", "Music", 8686),
    "prowlarr": ("Prowlarr", "Indexer management", 9696),
    "qbittorrent": ("qBittorrent", "Torrent downloads", 8081),
    "sabnzbd": ("SABnzbd", "Usenet downloads", 8080),
    "bazarr": ("Bazarr", "Subtitles", 6767),
    "flaresolverr": ("FlareSolverr", "Indexer helper", 8191),
    "watchtower": ("Watchtower", "Container updates", None),
    "seerr": ("Seerr", "Media requests", 5055),
    "unpackerr": ("Unpackerr", "Archive extraction", None),
    "recyclarr": ("Recyclarr", "Quality profile sync", None),
    "gluetun": ("Gluetun", "VPN gateway", None),
}

_jobs: dict[str, dict[str, Any]] = {}
_jobs_lock = threading.Lock()
_config_lock = threading.RLock()
_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="nyams-job")


def _managed_container_names(service: str) -> set[str]:
    """Container names for `service` carrying the NYAMS project label."""
    result = _run([
        "podman", "ps", "-a",
        "--filter", "label=io.podman.compose.project=nyams",
        "--filter", f"label=io.podman.compose.service={service}",
        "--format", "json",
    ])
    if result.returncode:
        raise RuntimeError(result.stderr or "Could not inspect NYAMS containers.")
    names: set[str] = set()
    for container in _json_lines(result.stdout):
        labels = container.get("Labels") or {}
        if not isinstance(labels, dict):
            continue
        label = labels.get("io.podman.compose.service") or labels.get("com.docker.compose.service")
        if label != service:
            continue
        raw = container.get("Names") or container.get("NamesStr") or []
        name = raw[0] if isinstance(raw, list) and raw else str(raw).lstrip("/")
        if name:
            names.add(str(name).lstrip("/"))
    return names


def _load_compose() -> dict[str, Any]:
    path = get_install_path() / "podman-compose.yml"
    if not path.exists():
        return {"services": {}}
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {"services": {}}


def _run(argv: list[str], timeout: int = 25) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            argv,
            cwd=get_install_path(),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env=get_compose_env(),
        )
    except FileNotFoundError as exc:
        return subprocess.CompletedProcess(argv, 127, "", str(exc))


def _append_job_output(job_id: str, chunk: str) -> None:
    with _jobs_lock:
        job = _jobs.get(job_id)
        if job:
            job["output"] = (job.get("output", "") + chunk)[-12000:]


def _run_job(argv: list[str], job_id: str, timeout: int = 25) -> subprocess.CompletedProcess[str]:
    """Run a container command while making its output available to the UI."""
    process = subprocess.Popen(
        argv,
        cwd=get_install_path(),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
        env=get_compose_env(),
    )
    lines: Queue[str | None] = Queue()

    def collect() -> None:
        assert process.stdout is not None
        try:
            for line in process.stdout:
                lines.put(line)
        finally:
            lines.put(None)

    reader = threading.Thread(target=collect, daemon=True)
    reader.start()
    deadline = time.monotonic() + timeout
    output = ""
    stream_done = False
    while not stream_done or process.poll() is None:
        if time.monotonic() >= deadline and process.poll() is None:
            process.kill()
            process.wait()
            raise subprocess.TimeoutExpired(argv, timeout, output=output)
        try:
            item = lines.get(timeout=0.2)
        except Empty:
            continue
        if item is None:
            stream_done = True
        else:
            output = (output + item)[-12000:]
            _append_job_output(job_id, item)
    reader.join(timeout=1)
    return subprocess.CompletedProcess(argv, process.returncode or 0, output, "")


def _lan_ipv4() -> str:
    """Pick a private LAN address, skipping VPN and container interfaces."""
    excluded = ("lo", "docker", "podman", "virbr", "tun", "tap", "wg", "tailscale", "mihomo")
    try:
        result = subprocess.run(
            ["ip", "-json", "-4", "address", "show", "scope", "global"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        interfaces = json.loads(result.stdout) if result.returncode == 0 else []
        for interface in interfaces:
            name = str(interface.get("ifname", "")).casefold()
            if name.startswith(excluded):
                continue
            for address in interface.get("addr_info", []):
                candidate = str(address.get("local", ""))
                try:
                    parsed = ipaddress.ip_address(candidate)
                except ValueError:
                    continue
                if parsed.version == 4 and any(
                    parsed in network
                    for network in (
                        ipaddress.ip_network("10.0.0.0/8"),
                        ipaddress.ip_network("172.16.0.0/12"),
                        ipaddress.ip_network("192.168.0.0/16"),
                    )
                ):
                    return str(parsed)
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        pass
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("192.0.2.1", 80))
            candidate = ipaddress.ip_address(probe.getsockname()[0])
            if any(candidate in network for network in (
                ipaddress.ip_network("10.0.0.0/8"),
                ipaddress.ip_network("172.16.0.0/12"),
                ipaddress.ip_network("192.168.0.0/16"),
            )):
                return str(candidate)
    except (OSError, ValueError):
        pass
    return ""


def _snapshot() -> dict[str, Any]:
    compose = _load_compose()
    expected = compose.get("services", {})
    result = _run([
        "podman", "ps", "-a", "--filter", "label=io.podman.compose.project=nyams",
        "--format", "json",
    ])
    actual = _json_lines(result.stdout) if result.returncode == 0 else []
    by_service: dict[str, dict[str, Any]] = {}
    for container in actual:
        labels = container.get("Labels") or {}
        if not isinstance(labels, dict):
            labels = {}
        name = labels.get("com.docker.compose.service") or labels.get("io.podman.compose.service")
        if not name:
            names = container.get("Names") or container.get("NamesStr") or []
            name = names[0] if isinstance(names, list) and names else str(names).lstrip("/")
        by_service[str(name)] = container

    stats_result = _run(["podman", "stats", "--no-stream", "--format", "json"], timeout=15)
    stats_by_name: dict[str, dict[str, Any]] = {}
    if stats_result.returncode == 0:
        for stat in _json_lines(stats_result.stdout):
            name = stat.get("Name") or stat.get("name")
            if name:
                stats_by_name[str(name).lstrip("/")] = stat

    services: list[dict[str, Any]] = []
    host_cpu_count = os.cpu_count() or 0
    custom_names: dict[str, Any] = {}
    custom_file = get_install_path() / "custom-services.yml"
    if custom_file.exists():
        try:
            custom_data = yaml.safe_load(custom_file.read_text(encoding="utf-8")) or {}
            if isinstance(custom_data, dict) and isinstance(custom_data.get("services"), dict):
                custom_names = custom_data["services"]
        except (OSError, yaml.YAMLError):
            custom_names = {}
    disabled_custom = {
        item.strip()
        for item in str(settings.get("CUSTOM_SERVICES_DISABLED", "")).split(",")
        if item.strip()
    }
    service_catalog = dict(SERVICE_INFO)
    for extra_name in sorted(dict.fromkeys([*expected, *custom_names])):
        if extra_name not in service_catalog:
            service_catalog[extra_name] = (extra_name.replace("_", " ").title(), "Additional service", None)
    for name, (title, description, port) in service_catalog.items():
        service_config = expected.get(name) or custom_names.get(name) or {}
        if port is None and isinstance(service_config, dict):
            port = _published_host_port(service_config)
        enabled_key = f"{name.upper()}_ENABLED"
        if name in {"jellyfin", "emby", "plex", "silo"}:
            enabled_key = "MEDIA_SERVER_ENABLED"
            selected = settings.get("MEDIA_SERVICE", "jellyfin") == name
            enabled = bool(settings.get(enabled_key, True)) and selected
            mode = settings.get("MEDIA_SERVER_MODE", "local") if selected else "local"
            external_url = settings.get("MEDIA_SERVER_EXTERNAL_URL", "") if selected else ""
        elif name == "prowlarr":
            enabled = bool(settings.get("PROWLARR_ENABLED", True))
            mode = settings.get("PROWLARR_MODE", "local")
            external_url = settings.get("EXTERNAL_PROWLARR_URL", "")
        elif name == "gluetun":
            enabled = bool(settings.get("USE_VPN", False))
            mode = "local"
            external_url = ""
        elif name in SERVICE_INFO:
            enabled = bool(settings.get(enabled_key, name not in {"seerr", "unpackerr", "recyclarr", "flaresolverr", "gluetun", "watchtower"}))
            mode = settings.get(f"{name.upper()}_MODE", "local")
            external_url = settings.get(f"{name.upper()}_EXTERNAL_URL", "")
        else:
            enabled = name not in disabled_custom
            mode = "local"
            external_url = ""
        container = by_service.get(name, {})
        state = str(container.get("State", "not created")) if container else "not created"
        names = container.get("Names") or container.get("NamesStr") or []
        if isinstance(names, list):
            container_name = str(names[0]).lstrip("/") if names else name
        else:
            container_name = str(names).lstrip("/") or name
        stat = stats_by_name.get(container_name, {})
        urls = external_url or (f"http://localhost:{port}" if port and mode == "local" else "")
        cpu_value = stat.get("CPUPerc") or stat.get("CPU %") or stat.get("cpu_percent")
        memory_value = stat.get("MemUsage") or stat.get("MemUsageStr") or stat.get("mem_usage")
        # Podman's percentage is expressed relative to one logical CPU core.
        # Normalize to total host CPU capacity so the dashboard meter stays
        # meaningful on machines with more than one core.
        raw_cpu_percent = _parse_percent(cpu_value)
        cpu_percent = (
            raw_cpu_percent / host_cpu_count
            if raw_cpu_percent is not None and host_cpu_count > 0
            else None
        )
        memory_bytes = _parse_used_bytes(memory_value)
        services.append({
            "name": name,
            "title": title,
            "description": description,
            "enabled": enabled,
            "mode": mode,
            "externalUrl": external_url if mode == "external" else "",
            "configured": name in expected,
            "state": state,
            "containerName": container_name,
            "url": urls,
            "port": port,
            "cpuPercent": cpu_percent,
            "memoryBytes": memory_bytes,
            "network": stat.get("NetIO") or stat.get("net_io") or "—",
            "image": str(container.get("Image", "")) if container else "",
        })
    running_local = [
        service for service in services
        if service["enabled"]
        and service["configured"]
        and service["mode"] == "local"
        and str(service["state"]).casefold() == "running"
    ]
    local_enabled = [
        service for service in services
        if service["enabled"] and service["mode"] == "local"
    ]
    stopped_local = [
        service for service in local_enabled
        if not (service["configured"] and str(service["state"]).casefold() == "running")
    ]
    cpu_samples = [item["cpuPercent"] for item in running_local]
    memory_samples = [item["memoryBytes"] for item in running_local]
    metrics_complete = stats_result.returncode == 0
    if running_local:
        metrics_complete = metrics_complete and all(value is not None for value in cpu_samples)
        memory_complete = stats_result.returncode == 0 and all(
            value is not None for value in memory_samples
        )
    else:
        memory_complete = stats_result.returncode == 0
    return {
        "configured": (get_install_path() / "podman-compose.yml").exists(),
        "services": services,
        "summary": {
            "total": len([x for x in services if x["enabled"]]),
            # Only enabled, configured, local services count as running;
            # external services are never health-checked here, and a
            # disabled-but-running container must not inflate health.
            "running": len(running_local),
            "stopped": len(stopped_local),
            "needsAttention": len(stopped_local),
            "local": len(local_enabled),
            "external": sum(x["enabled"] and x["mode"] == "external" for x in services),
            # Honest health: zero local services is not "all running".
            "healthy": bool(local_enabled) and not stopped_local and not result.returncode,
        },
        "jobs": _recent_jobs(),
        "resources": {
            "available": stats_result.returncode == 0,
            "runningContainers": len(running_local),
            "cpuPercent": round(sum(value for value in cpu_samples if value is not None), 2)
            if metrics_complete and host_cpu_count > 0 else None,
            "hostCpuCount": host_cpu_count or None,
            "cpuCores": round(
                sum(value for value in cpu_samples if value is not None) * host_cpu_count / 100,
                3,
            ) if metrics_complete and host_cpu_count > 0 else None,
            "memoryBytes": sum(value for value in memory_samples if value is not None)
            if memory_complete else None,
            "hostMemoryBytes": _host_memory_bytes(),
        },
        "engine": "Podman",
        "engineError": result.stderr if result.returncode else "",
        "mediaDirectory": str(settings.get("MEDIA_DIRECTORY", "")),
    }


def _recent_jobs() -> list[dict[str, Any]]:
    with _jobs_lock:
        return [
            {key: value for key, value in job.items() if key != "output"}
            for job in sorted(_jobs.values(), key=lambda item: item["created"], reverse=True)[:12]
        ]


def _job_output(job_id: str) -> dict[str, Any] | None:
    with _jobs_lock:
        job = _jobs.get(job_id)
        if not job:
            return None
        return {**job, "output": job.get("output", "")[-12000:]}


def _create_job(title: str, work: Any) -> str:
    job_id = secrets.token_hex(8)
    with _jobs_lock:
        _jobs[job_id] = {"id": job_id, "title": title, "status": "queued", "created": time.time(), "output": ""}

    def execute() -> None:
        with _jobs_lock:
            _jobs[job_id]["status"] = "running"
            _jobs[job_id]["started"] = time.time()
        try:
            output = work(job_id)
            with _jobs_lock:
                if output:
                    _jobs[job_id]["output"] = str(output)[-12000:]
                elif not _jobs[job_id]["output"]:
                    _jobs[job_id]["output"] = "Completed."
                _jobs[job_id]["status"] = "completed"
                _jobs[job_id]["finished"] = time.time()
        except Exception as exc:
            with _jobs_lock:
                prior = _jobs[job_id].get("output", "")
                import traceback as _tb
                detail = "".join(_tb.format_exception(type(exc), exc, exc.__traceback__))
                hint = ("\nHint: a module vanished under this long-running dashboard "
                        "(package upgrade?). Restart the dashboard and retry."
                        if isinstance(exc, ModuleNotFoundError) else "")
                _jobs[job_id]["output"] = (prior + f"\n{type(exc).__name__}: {exc}{hint}\n{detail}")[-12000:]
                _jobs[job_id]["status"] = "failed"
                _jobs[job_id]["finished"] = time.time()

    _executor.submit(execute)
    return job_id


def _service_command(service: str, action: str, confirmation: str = "", job_id: str = "") -> str:
    compose = _load_compose()
    available = compose.get("services", {})
    if service not in available:
        raise ValueError("That service is not part of the current NYAMS Compose project.")
    config = available[service] if isinstance(available[service], dict) else {}
    container_name = str(config.get("container_name", service))
    if not CONTAINER_NAME_RE.fullmatch(container_name):
        raise ValueError("That service has an invalid container name; refusing to act on it.")
    allowed = {"start", "stop", "restart", "pause", "resume", "update", "remove", "destroy"}
    if action not in allowed:
        raise ValueError("Unsupported service action.")

    run = (lambda argv, timeout=25: _run_job(argv, job_id, timeout)) if job_id else _run

    if action == "destroy":
        if confirmation != service:
            raise ValueError(f"Type {service} to confirm deleting this service's stored configuration.")
        _toggle_service(service, False, job_id)
        if container_name in _managed_container_names(service):
            result = run(["podman", "rm", "--force", "--", container_name], timeout=45)
        else:
            result = subprocess.CompletedProcess([], 0, "Container already removed or not NYAMS-managed.", "")
        # Delete only service-specific config directories within NYAMS's config tree.
        install_dir = get_install_path().resolve()
        removed: list[str] = []
        for folder in ("config", "data"):
            base = (install_dir / folder).resolve()
            candidate = (base / service).resolve()
            try:
                candidate.relative_to(base)
            except ValueError:
                continue
            if candidate.parent != base or candidate.name != service:
                continue
            if candidate.exists():
                shutil.rmtree(candidate)
                removed.append(str(candidate))
        summary = "Deleted service data: " + (", ".join(removed) if removed else "no service data folder existed")
        if job_id:
            _append_job_output(job_id, "\n" + summary)
            return ""
        return (result.stdout + result.stderr + "\n" + summary).strip()

    if action in {"start", "restart", "update"}:
        args = ["podman", "compose", "--project-name", "nyams", "--file", "podman-compose.yml"]
        if action == "update":
            pull = run(args + ["pull", service], timeout=900)
            if pull.returncode:
                raise RuntimeError(pull.stderr or pull.stdout or "Image update failed")
        verb = "restart" if action == "restart" else "up"
        tail = [service] if verb == "restart" else ["-d", service]
        result = run(args + [verb, *tail], timeout=300)
    elif action == "stop":
        result = run(compose_command("stop", service), timeout=120)
    elif action == "remove":
        result = run(compose_command("rm", "--stop", "--force", service), timeout=120)
    else:
        verb = "pause" if action == "pause" else "unpause"
        if container_name not in _managed_container_names(service):
            raise RuntimeError(
                f"{container_name} is not a NYAMS-managed container for {service}; refusing to {verb} it."
            )
        result = run(["podman", verb, "--", container_name], timeout=60)
    if result.returncode:
        raise RuntimeError(result.stderr or result.stdout or f"{action} failed")
    return (result.stdout + result.stderr).strip() or f"{service} {action} completed."


def _apply_saved_compose(job_id: str = "") -> str:
    result = _run_job(compose_command("up", "-d"), job_id, timeout=900) if job_id else _run(compose_command("up", "-d"), timeout=900)
    if result.returncode:
        raise RuntimeError(result.stderr or result.stdout or "Could not apply Compose changes")
    integration_notes: list[str] = []
    if settings.get("QBITTORRENT_ENABLED") and settings.get("QBITTORRENT_MODE") == "external":
        note = "Configuring the external qBittorrent connection…"
        if job_id:
            _append_job_output(job_id, "\n" + note + "\n")
        from .integrations import configure_external_qbittorrent
        configure_external_qbittorrent(settings)
        integration_notes.append("External qBittorrent setup attempted.")
    if settings.get("PROWLARR_ENABLED") and settings.get("PROWLARR_MODE") == "external":
        note = "Registering NYAMS apps with external Prowlarr…"
        if job_id:
            _append_job_output(job_id, "\n" + note + "\n")
        from .integrations import register_external_prowlarr
        register_external_prowlarr(settings)
        integration_notes.append("External Prowlarr app registration attempted.")
    return "\n".join([item for item in [result.stdout.strip(), *integration_notes] if item]) or "Configuration saved and services reconciled."


def _remove_managed_custom_container(service: str, job_id: str = "") -> str:
    containers = _run([
        "podman", "ps", "-a",
        "--filter", "label=io.podman.compose.project=nyams",
        "--filter", f"label=io.podman.compose.service={service}",
        "--format", "json",
    ])
    if containers.returncode:
        raise RuntimeError(containers.stderr or "Could not inspect the custom service container.")
    run = (lambda argv, timeout=25: _run_job(argv, job_id, timeout)) if job_id else _run
    removed: list[str] = []
    for container in _json_lines(containers.stdout):
        labels = container.get("Labels") or {}
        if not isinstance(labels, dict):
            continue
        service_label = labels.get("io.podman.compose.service") or labels.get("com.docker.compose.service")
        if service_label != service:
            continue
        names = container.get("Names") or container.get("NamesStr") or []
        name = names[0] if isinstance(names, list) and names else str(names).lstrip("/")
        if not name or not CONTAINER_NAME_RE.fullmatch(str(name)):
            continue
        result = run(["podman", "rm", "--force", "--", str(name)], timeout=60)
        if result.returncode:
            raise RuntimeError(result.stderr or result.stdout or f"Could not remove {service}.")
        removed.append(str(name))
    return "Removed custom container: " + ", ".join(removed) if removed else "No custom container was running."


def _toggle_service(service: str, enabled: bool, job_id: str = "") -> str:
    with _config_lock:
        snapshot = dict(settings)
        try:
            return _toggle_service_locked(service, enabled, job_id)
        except Exception:
            # A failed save/validation must not leave in-memory settings
            # diverged from what is on disk.
            settings.clear()
            settings.update(snapshot)
            raise


def _toggle_service_locked(service: str, enabled: bool, job_id: str = "") -> str:
    _env = get_install_path() / ".env"
    if _env.exists() and not _env.is_symlink():
        settings.update(load_config(env_file=_env))
    custom_service = service not in SERVICE_INFO
    current_media_enabled = bool(settings.get("MEDIA_SERVER_ENABLED", True))
    current_arrs = {
        name: bool(settings.get(f"{name.upper()}_ENABLED", name in {"sonarr", "radarr"}))
        for name in ("sonarr", "radarr", "lidarr")
    }
    if service in {"jellyfin", "emby", "plex", "silo"}:
        current_media_enabled = enabled or service != settings.get("MEDIA_SERVICE", "jellyfin")
    if service in current_arrs:
        current_arrs[service] = enabled
    if service in {"jellyfin", "emby", "plex", "silo", "sonarr", "radarr", "lidarr"}:
        has_movies_or_tv = current_arrs["sonarr"] or current_arrs["radarr"]
        has_any_arr = has_movies_or_tv or current_arrs["lidarr"]
        if settings.get("BAZARR_ENABLED", False) and not has_movies_or_tv:
            raise ValueError("Keep Sonarr or Radarr enabled while Bazarr is enabled.")
        if settings.get("SEERR_ENABLED", False) and (not current_media_enabled or not has_movies_or_tv):
            raise ValueError("Seerr needs a media server and at least one of Sonarr or Radarr.")
        if settings.get("RECYCLARR_ENABLED", False) and not has_movies_or_tv:
            raise ValueError("Recyclarr needs Sonarr or Radarr enabled.")
        if settings.get("UNPACKERR_ENABLED", False) and not has_any_arr:
            raise ValueError("Unpackerr needs at least one Arr app enabled.")
    if service == "gluetun" and enabled and not str(settings.get("VPN_SERVICE", "")).strip():
        raise ValueError("Configure a VPN provider and credentials in Configuration before enabling Gluetun.")
    if service in {"jellyfin", "emby", "plex", "silo"}:
        if enabled:
            if settings.get("MEDIA_SERVICE", "jellyfin") != service:
                settings["MEDIA_SERVER_MODE"] = "local"
                settings["MEDIA_SERVER_EXTERNAL_URL"] = ""
            settings["MEDIA_SERVICE"] = service
            settings["MEDIA_SERVER_ENABLED"] = True
        elif settings.get("MEDIA_SERVICE", "jellyfin") == service:
            settings["MEDIA_SERVER_ENABLED"] = False
    elif service == "prowlarr":
        settings["PROWLARR_ENABLED"] = enabled
    elif service == "gluetun":
        settings["USE_VPN"] = enabled
    elif service not in SERVICE_INFO:
        custom_path = get_install_path() / "custom-services.yml"
        custom_data = yaml.safe_load(custom_path.read_text(encoding="utf-8")) if custom_path.exists() else {}
        custom_services = custom_data.get("services", {}) if isinstance(custom_data, dict) else {}
        if service not in custom_services:
            raise ValueError("That service is not defined in NYAMS or its add-on configuration.")
        disabled = {
            item.strip()
            for item in str(settings.get("CUSTOM_SERVICES_DISABLED", "")).split(",")
            if item.strip()
        }
        if enabled:
            disabled.discard(service)
        else:
            disabled.add(service)
        settings["CUSTOM_SERVICES_DISABLED"] = ",".join(sorted(disabled))
    else:
        settings[f"{service.upper()}_ENABLED"] = enabled
    settings["QBITTORRENT_LOCAL_ENABLED"] = bool(settings.get("QBITTORRENT_ENABLED")) and settings.get("QBITTORRENT_MODE") == "local"
    from .install import Installer
    installer = Installer()
    installer.config.update(settings)
    if service == "watchtower" and enabled:
        installer.enable_podman_socket()
    custom = get_install_path() / "custom-services.yml"
    if custom.exists():
        installer.custom_services_yaml = custom.read_text(encoding="utf-8")
        parsed = yaml.safe_load(installer.custom_services_yaml) or {}
        installer.custom_services = parsed.get("services", {}) if isinstance(parsed, dict) else {}
    installer.save_files()
    operation_note = ""
    if custom_service and not enabled:
        operation_note = _remove_managed_custom_container(service, job_id)
    installer.create_directories()
    settings.update(installer.config)
    apply_note = _apply_saved_compose(job_id)
    notes = [operation_note, apply_note]
    if service == "watchtower" and enabled:
        from .install import WATCHTOWER_WARNING
        notes.append(WATCHTOWER_WARNING)
    return "\n".join(note for note in notes if note)


def _safe_initial() -> tuple[dict[str, Any], dict[str, bool]]:
    env_file = get_install_path() / ".env"
    if env_file.exists() and not env_file.is_symlink():
        # Disk is the truth; a long-running dashboard must not render or
        # re-save stale in-memory values over newer ones.
        settings.update(load_config(env_file=env_file))
    initial = dict(settings)
    custom = get_install_path() / "custom-services.yml"
    if custom.exists():
        initial["CUSTOM_SERVICES_YAML"] = custom.read_text(encoding="utf-8")
    initial["INSTALL_DIRECTORY"] = str(initial.get("INSTALL_DIRECTORY", INSTALL_PATH))
    initial["MEDIA_DIRECTORY"] = str(initial.get("MEDIA_DIRECTORY", ""))
    initial["_saved_secrets"] = {name: bool(settings.get(name)) for name in SECRET_FIELDS}
    for name in SECRET_FIELDS:
        initial[name] = ""
    return initial, _secret_status(initial)


def _setup_page(csrf: str, nonce: str, return_url: str) -> str:
    initial, saved = _safe_initial()
    template = (Path(__file__).parent / "templates" / "setup.html").read_text(encoding="utf-8")
    return _render_page(template, initial, saved, csrf, nonce, return_url)


# --- dashboard authentication -------------------------------------------------
# Fixed port + password login. The old random-token URL (/<hash>) is gone:
# old bookmarks redirect to /login. Sessions are server-side, cookie is
# HttpOnly + SameSite=Strict; login is rate-limited per client address.

SESSION_COOKIE = "nyams_session"
LOGIN_MAX_FAILURES = 5
LOGIN_WINDOW_SECONDS = 300


def _constant_time_eq(given: Any, expected: Any) -> bool:
    """compare_digest on UTF-8 bytes: the str form raises TypeError for
    non-ASCII input, so a non-ASCII password/CSRF token would crash the
    handler instead of simply matching (or not)."""
    return secrets.compare_digest(
        str(given).encode("utf-8"), str(expected).encode("utf-8"))


def _credential_fingerprint(username: str, password: str) -> str:
    """Bind a session to the credentials it was issued under, without
    storing the password itself: rotating username/password in .env
    changes the fingerprint and revokes existing sessions."""
    return hashlib.sha256(
        b"nyams-session-credential\0" + username.encode("utf-8")
        + b"\0" + password.encode("utf-8")).hexdigest()


def _dashboard_credentials() -> tuple[str, str, bool]:
    """(username, password, generated_now) from .env, generating+persisting
    the per-install admin password on first dashboard launch if needed."""
    from .envfile import _atomic_write, _env_content, ensure_admin_password

    env_file = get_install_path() / ".env"
    if env_file.exists() and not env_file.is_symlink():
        settings.update(load_config(env_file=env_file))
    before = str(settings.get("NYAMS_ADMIN_PASSWORD") or "")
    if env_file.is_symlink() and (not before or before == "changeme"):
        # Generating would need to persist through the symlink, which the
        # atomic writer refuses; fail with instructions, not a traceback.
        raise ValueError(
            f"NYAMS dashboard cannot generate an admin password because "
            f"{env_file} is a symlink and no NYAMS_ADMIN_PASSWORD is set. "
            "Set NYAMS_ADMIN_PASSWORD in the file the symlink points to, "
            "or replace the symlink with a regular .env file "
            "(chmod 600), then start the dashboard again.")
    password = ensure_admin_password(settings)
    generated = password != before
    if generated:
        existing = env_file.read_text(encoding="utf-8") if env_file.exists() else ""
        try:
            _atomic_write(env_file, _env_content(settings, existing), 0o600)
        except ValueError as exc:
            raise ValueError(
                f"NYAMS dashboard cannot save the generated admin password "
                f"to {env_file}: {exc} Set NYAMS_ADMIN_PASSWORD in .env "
                "yourself, or replace any symlink with a regular .env "
                "file (chmod 600), then start the dashboard again.") from exc
    return str(settings.get("NYAMS_ADMIN_USERNAME") or "admin"), password, generated


def _current_credential_fingerprint() -> str:
    """Fingerprint of the credentials currently in .env, read-only (unlike
    _dashboard_credentials it never generates/persists a password, so
    checking a session has no write side effect). A missing .env counts
    as no password, which revokes sessions issued under the old one."""
    env_file = get_install_path() / ".env"
    if env_file.exists() and not env_file.is_symlink():
        settings.update(load_config(env_file=env_file))
        username = str(settings.get("NYAMS_ADMIN_USERNAME") or "admin")
        password = str(settings.get("NYAMS_ADMIN_PASSWORD") or "")
    elif env_file.is_symlink():
        username = str(settings.get("NYAMS_ADMIN_USERNAME") or "admin")
        password = str(settings.get("NYAMS_ADMIN_PASSWORD") or "")
    else:
        username, password = "admin", ""
    return _credential_fingerprint(username, password)


def _login_page(nonce: str, error: str = "") -> bytes:
    import html as _html
    error_html = f'<p class="error" role="alert">{_html.escape(error)}</p>' if error else ""
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in · NYAMS</title>
<style nonce="{nonce}">
 body{{font-family:system-ui,sans-serif;background:#0f1622;color:#e8edf5;display:grid;place-items:center;min-height:100vh;margin:0;padding:16px;box-sizing:border-box}}
 main{{width:min(360px,100%);background:#16202f;border:1px solid #26344a;border-radius:10px;padding:28px;box-sizing:border-box}}
 h1{{font-size:20px;margin:0 0 6px}} p{{color:#9fb0c3;font-size:13px;line-height:1.5}}
 label{{display:block;font-size:13px;margin:16px 0 6px}}
 input{{width:100%;box-sizing:border-box;padding:11px;border-radius:6px;border:1px solid #33465f;background:#0f1622;color:inherit;font-size:15px}}
 button{{width:100%;margin-top:20px;padding:12px;border:0;border-radius:6px;background:#2f9e6e;color:#fff;font-size:15px;font-weight:650;cursor:pointer;min-height:44px}}
 .error{{color:#ff9c9c}} input:focus,button:focus{{outline:2px solid #7cc7ff;outline-offset:2px}}
</style></head><body><main>
<h1>NYAMS</h1><p>Sign in as <code>admin</code> (default username) with your NYAMS admin password
(<code>NYAMS_ADMIN_USERNAME</code> / <code>NYAMS_ADMIN_PASSWORD</code> in
<code>~/.config/nyams/.env</code>).</p>
{error_html}
<form method="post" action="/login">
<label for="username">Username</label>
<input id="username" name="username" value="admin" autocomplete="username" autocapitalize="none" autocorrect="off" spellcheck="false" required autofocus>
<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password" required>
<button type="submit">Sign in</button>
</form></main></body></html>""".encode()


_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}

def _origin_ok(headers: Any, server_port: int) -> bool:
    """Origin check accepting loopback spelling equivalence.

    localhost <-> 127.0.0.1 (same port) is the same machine and port;
    rejecting it broke sign-in when the page was opened via one
    spelling and posted via the other. Non-loopback Host still
    requires an exact Origin match; wrong port / https / null /
    userinfo / path Origins always reject. A valid Origin is
    authoritative: Sec-Fetch-Site must not veto it. With no Origin,
    Sec-Fetch-Site absent/same-origin/none is accepted.
    """
    host = headers.get("Host", "")
    origin = headers.get("Origin")
    if origin is None:
        return headers.get("Sec-Fetch-Site") in (None, "same-origin", "none")
    parts = urlsplit(origin)
    if parts.scheme != "http" or parts.username or parts.password:
        return False
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        return False
    try:
        origin_port = parts.port
    except ValueError:
        return False
    if origin_port != server_port:
        return False
    origin_host = (parts.hostname or "").casefold().rstrip(".")
    host_name = host.rsplit(":", 1)[0].strip("[]").casefold().rstrip(".")
    if origin_host == host_name:
        return True
    return origin_host in _LOOPBACK_HOSTS and host_name in _LOOPBACK_HOSTS


def create_dashboard_server(port: int | None = None, host: str = "127.0.0.1"):
    """Build (but do not start) the dashboard server. Split out for tests."""
    if host == "127.0.0.1":
        host = str(settings.get("NYAMS_DASHBOARD_HOST") or "127.0.0.1")
    host = host.strip()
    _host_candidate = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        _host_ip = ipaddress.ip_address(_host_candidate)
    except ValueError:
        _host_ip = None
    if ":" in host or (_host_ip is not None and _host_ip.version == 6):
        # ThreadingHTTPServer is AF_INET here; binding ::1 would die with
        # a gaierror traceback (misreported as "port in use" upstream).
        raise ValueError(
            f"NYAMS dashboard host {host!r} is an IPv6 address, which the "
            "dashboard does not support yet. Set NYAMS_DASHBOARD_HOST to "
            "127.0.0.1 (loopback) or 0.0.0.0 (LAN) in ~/.config/nyams/.env.")
    install_dir = get_install_path()
    install_dir.mkdir(parents=True, exist_ok=True)
    try:
        install_dir.chmod(0o700)
    except OSError:
        pass
    if port is None:
        try:
            port = int(settings.get("NYAMS_DASHBOARD_PORT") or 8765)
        except (TypeError, ValueError):
            port = 8765
    username, password, generated = _dashboard_credentials()
    # Session TTL default is None so the legacy TOKEN_TTL is honoured when
    # only it is set; an explicit session TTL wins over the legacy name.
    raw_ttl = settings.get("NYAMS_DASHBOARD_SESSION_TTL_HOURS")
    if raw_ttl is None or raw_ttl == "":
        raw_ttl = settings.get("NYAMS_DASHBOARD_TOKEN_TTL_HOURS", 24)
    try:
        ttl_hours = float(raw_ttl)
    except (TypeError, ValueError):
        ttl_hours = 24.0
    session_ttl = ttl_hours * 3600 if ttl_hours > 0 else 24 * 3600
    nonce = secrets.token_urlsafe(18)
    html_page = (Path(__file__).parent / "templates" / "dashboard.html").read_text(encoding="utf-8")
    sessions: dict[str, dict[str, Any]] = {}
    failures: dict[str, list[float]] = {}
    # In-flight login attempts holding a rate-limit slot (see _login).
    reservations: dict[str, list[float]] = {}
    auth_lock = threading.Lock()

    class LocalServer(ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = True
        # Bound the listen backlog so a flood of parallel sign-in attempts
        # queues at most this many pending connections.
        request_queue_size = 64

    class Handler(BaseHTTPRequestHandler):
        server: Any

        def log_message(self, _format: str, *args: Any) -> None:
            return

        def send_body(self, code: int, body: bytes, content_type: str = "application/json; charset=utf-8",
                      extra: list[tuple[str, str]] | None = None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", f"default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'nonce-{nonce}'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
            for key, value in extra or []:
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)

        def send_json(self, code: int, data: Any) -> None:
            self.send_body(code, json.dumps(data, separators=(",", ":")).encode())

        def redirect(self, location: str, extra: list[tuple[str, str]] | None = None) -> None:
            self.send_body(303, b"", "text/html; charset=utf-8",
                           [("Location", location), *(extra or [])])

        def host_ok(self) -> bool:
            return self.headers.get("Host", "") in self.server.allowed_hosts

        def session(self) -> dict[str, Any] | None:
            cookie = self.headers.get("Cookie", "")
            sid = ""
            for part in cookie.split(";"):
                name, _, value = part.strip().partition("=")
                if name == SESSION_COOKIE:
                    sid = value
            if not sid:
                return None
            with auth_lock:
                entry = sessions.get(sid)
                if not entry or entry["expires"] <= time.time():
                    sessions.pop(sid, None)
                    return None
            # Revoke if the credentials rotated since sign-in: re-read .env
            # (outside the lock; it does file IO) and compare fingerprints.
            try:
                current_fingerprint = _current_credential_fingerprint()
            except (OSError, ValueError):
                with auth_lock:
                    sessions.pop(sid, None)
                return None
            if not _constant_time_eq(
                    entry.get("credential", ""), current_fingerprint):
                with auth_lock:
                    sessions.pop(sid, None)
                return None
            return entry

        def valid_post(self) -> bool:
            return (
                self.host_ok()
                and _origin_ok(self.headers, self.server.server_address[1])
                and self.headers.get_content_type() == "application/json"
            )

        def do_GET(self) -> None:  # noqa: N802
            path = urlsplit(self.path).path
            if not self.host_ok():
                if path.startswith("/api/"):
                    self.send_json(403, {"error": "This NYAMS dashboard is not valid here."})
                else:
                    self.send_body(403, _login_page(
                        nonce, "Open the dashboard at http://127.0.0.1:"
                        f"{self.server.server_address[1]}/login directly."),
                        "text/html; charset=utf-8")
                return
            entry = self.session()
            if path == "/login":
                if entry:
                    self.redirect("/")
                else:
                    self.send_body(200, _login_page(nonce), "text/html; charset=utf-8")
                return
            if not entry:
                if path.startswith("/api/"):
                    self.send_json(401, {"error": "Sign in required."})
                else:
                    # Includes old /<random-token> bookmarks: land on login.
                    self.redirect("/login")
                return
            csrf = entry["csrf"]
            if path in ("/", ""):
                page = html_page.replace("{{CSRF}}", csrf).replace("{{NONCE}}", nonce)
                self.send_body(200, page.encode(), "text/html; charset=utf-8")
            elif path == "/configure":
                self.send_body(200, _setup_page(csrf, nonce, "/").encode(), "text/html; charset=utf-8")
            elif path == "/api/state":
                self.send_json(200, _snapshot())
            elif path.startswith("/api/jobs/"):
                job = _job_output(path.rsplit("/", 1)[-1])
                self.send_json(200 if job else 404, job or {"error": "Unknown job."})
            elif path.startswith("/api/logs/"):
                service = unquote(path.rsplit("/", 1)[-1])
                if service not in _load_compose().get("services", {}):
                    self.send_json(404, {"error": "Unknown service."})
                    return
                query = parse_qs(urlsplit(self.path).query)
                try:
                    tail = max(1, min(1000, int((query.get("tail") or ["150"])[0])))
                except ValueError:
                    tail = 150
                result = _run(compose_command("logs", "--no-color", f"--tail={tail}", service), timeout=25)
                self.send_json(200, {"output": (result.stdout + result.stderr)[-20000:]})
            else:
                self.send_json(404, {"error": "Not found."})

        def do_POST(self) -> None:  # noqa: N802
            path = urlsplit(self.path).path
            if path == "/login":
                self._login()
                return
            entry = self.session()
            if not entry:
                self.send_json(401, {"error": "Sign in required."})
                return
            if not self.valid_post():
                self.send_json(403, {"error": "This dashboard request was rejected."})
                return
            length = self.headers.get("Content-Length", "")
            if not length.isdigit() or int(length) > 128_000:
                self.send_json(413, {"error": "Request is too large."})
                return
            try:
                payload = json.loads(self.rfile.read(int(length)).decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self.send_json(400, {"error": "Invalid JSON."})
                return
            if not isinstance(payload, dict) or not _constant_time_eq(payload.get("csrf", ""), entry["csrf"]):
                self.send_json(403, {"error": "Invalid request token."})
                return
            if path == "/logout":
                with auth_lock:
                    sessions.pop(entry["id"], None)
                self.send_body(200, b'{"ok":true}', extra=[
                    ("Set-Cookie", f"{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0")])
            elif path == "/configure":
                if payload.get("action") == "cancel":
                    self.send_json(200, {"ok": True, "cancelled": True})
                    return
                initial, saved = _safe_initial()
                result, errors = _validate_submission(payload, initial, saved)
                if errors:
                    self.send_json(422, {"ok": False, "errors": errors})
                    return
                try:
                    with _config_lock:
                        from .install import Installer
                        installer = Installer()
                        installer.apply_wizard_config(result or {})
                        if installer.config.get("WATCHTOWER_ENABLED", False):
                            installer.enable_podman_socket()
                        installer.save_files()
                        installer.create_directories()
                        settings.update(installer.config)
                except (ValueError, OSError) as exc:
                    self.send_json(422, {"ok": False, "message": str(exc)})
                    return
                job_id = _create_job("Apply saved configuration", _apply_saved_compose)
                self.send_json(202, {"ok": True, "jobId": job_id, "message": "Configuration saved. Applying changes…"})
            elif path.startswith("/api/services/"):
                parts = path[len("/api/services/"):].split("/")
                if len(parts) != 2:
                    self.send_json(404, {"error": "Invalid service action."})
                    return
                service, action = map(unquote, parts)
                try:
                    if action == "configure":
                        if not (get_install_path() / "podman-compose.yml").exists():
                            self.send_json(409, {"error": "Save the initial stack configuration before toggling services."})
                            return
                        if not isinstance(payload.get("enabled"), bool):
                            self.send_json(400, {"error": "Choose whether the service should be enabled."})
                            return
                        title = f"Configure {SERVICE_INFO.get(service, (service, '', None))[0]}"
                        job_id = _create_job(title, lambda job: _toggle_service(service, payload["enabled"], job))
                        self.send_json(202, {"ok": True, "jobId": job_id})
                        return
                    if action not in {"start", "stop", "restart", "pause", "resume", "update", "remove", "destroy"}:
                        self.send_json(400, {"error": "Unsupported service action."})
                        return
                    if action == "destroy":
                        if service not in _load_compose().get("services", {}):
                            self.send_json(404, {"error": "That service is not part of the current NYAMS Compose project."})
                            return
                        if str(payload.get("confirm", "")) != service:
                            compose_service = _load_compose().get("services", {}).get(service, {})
                            root = get_install_path()
                            data_dirs = [root / "config" / service, root / "data" / service]
                            targets = ", ".join(str(item) for item in data_dirs if item.exists()) or "its service-specific configuration folders"
                            self.send_json(200, {"confirm": service, "message": f"This disables {service}, removes {compose_service.get('container_name', service)}, and deletes only {targets}. It never deletes your media library."})
                            return
                    title = f"{action.title()} {SERVICE_INFO.get(service, (service, '', None))[0]}"
                    confirmation = str(payload.get("confirm", ""))
                    job_id = _create_job(title, lambda job: _service_command(service, action, confirmation, job))
                    self.send_json(202, {"ok": True, "jobId": job_id})
                except (ValueError, KeyError) as exc:
                    self.send_json(400, {"error": str(exc)})
            else:
                self.send_json(404, {"error": "Not found."})

        def _login(self) -> None:
            if not self.host_ok() or not _origin_ok(
                    self.headers, self.server.server_address[1]):
                # Friendly HTML, never raw JSON in a browser navigation.
                # Log header values only (never credentials) for diagnosis.
                print("NYAMS sign-in rejected: "
                      f"Host={str(self.headers.get('Host'))[:200]!r} "
                      f"Origin={str(self.headers.get('Origin'))[:200]!r} "
                      f"Sec-Fetch-Site={str(self.headers.get('Sec-Fetch-Site'))[:50]!r}",
                      flush=True)
                self.send_body(403, _login_page(
                    nonce, "This sign-in request was rejected because it did not "
                    "come from the NYAMS dashboard address. Open "
                    f"http://127.0.0.1:{self.server.server_address[1]}/login "
                    "directly and sign in as admin."),
                    "text/html; charset=utf-8")
                return
            length = self.headers.get("Content-Length", "")
            if not length.isdigit() or int(length) > 16384:
                self.send_body(413, _login_page(nonce, "Sign-in request too large."),
                               "text/html; charset=utf-8")
                return
            form = parse_qs(self.rfile.read(int(length)).decode("utf-8", "replace"))
            given_user = (form.get("username") or [""])[0]
            given_pass = (form.get("password") or [""])[0]
            client = self.client_address[0]
            now = time.time()
            # Reserve a rate-limit slot under the lock *before* checking
            # credentials: recording the failure only afterwards let a
            # parallel burst all pass the check before any failure landed.
            with auth_lock:
                recent_failures = [t for t in failures.get(client, [])
                                   if now - t < LOGIN_WINDOW_SECONDS]
                recent_reserved = [t for t in reservations.get(client, [])
                                   if now - t < LOGIN_WINDOW_SECONDS]
                failures[client] = recent_failures
                reservations[client] = recent_reserved
                throttled = (len(recent_failures) + len(recent_reserved)
                             >= LOGIN_MAX_FAILURES)
                if not throttled:
                    recent_reserved.append(now)
            if throttled:
                self.send_body(429, _login_page(nonce, "Too many failed sign-ins. Wait a few minutes and try again."),
                               "text/html; charset=utf-8", [("Retry-After", str(LOGIN_WINDOW_SECONDS))])
                return
            try:
                # Read fresh so a password changed in .env applies without
                # restart of anything except this process's next sign-in.
                current_user, current_pass, _ = _dashboard_credentials()
            except (OSError, ValueError) as exc:
                with auth_lock:
                    if now in reservations.get(client, []):
                        reservations[client].remove(now)
                self.send_json(500, {"error": str(exc)})
                return
            ok = (_constant_time_eq(given_user, current_user)
                  and _constant_time_eq(given_pass, current_pass))
            with auth_lock:
                if now in reservations.get(client, []):
                    reservations[client].remove(now)
                if ok:
                    failures.pop(client, None)
                    sid = secrets.token_urlsafe(32)
                    sessions[sid] = {
                        "id": sid, "csrf": secrets.token_urlsafe(24),
                        "expires": now + session_ttl,
                        "credential": _credential_fingerprint(
                            current_user, current_pass)}
                else:
                    failures.setdefault(client, []).append(now)
            if not ok:
                self.send_body(401, _login_page(nonce, "Wrong username or password."),
                               "text/html; charset=utf-8")
                return
            cookie = (f"{SESSION_COOKIE}={sid}; Path=/; HttpOnly; SameSite=Strict; "
                      f"Max-Age={int(session_ttl)}")
            self.redirect("/", [("Set-Cookie", cookie)])

    # Dedicated port: never silently fall back to a random one. If it is
    # taken, say so and name the override instead of moving the dashboard.
    server = LocalServer((host, port), Handler)
    server.nonce = nonce  # type: ignore[attr-defined]
    server.host = host  # type: ignore[attr-defined]
    server.generated_password = password if generated else None  # type: ignore[attr-defined]
    server.username = username  # type: ignore[attr-defined]
    server.origin = f"http://127.0.0.1:{server.server_address[1]}"  # type: ignore[attr-defined]
    server.allowed_hosts = {  # type: ignore[attr-defined]
        f"127.0.0.1:{server.server_address[1]}",
        f"localhost:{server.server_address[1]}",
    }
    lan_address = _lan_ipv4() if host == "0.0.0.0" else ""
    server.lan_address = lan_address  # type: ignore[attr-defined]
    if host not in ("127.0.0.1", "localhost", "::1", "0.0.0.0"):
        server.allowed_hosts.add(f"{host}:{server.server_address[1]}")  # type: ignore[attr-defined]
    if lan_address:
        server.allowed_hosts.add(f"{lan_address}:{server.server_address[1]}")  # type: ignore[attr-defined]
    return server


def serve_dashboard(port: int | None = None, open_browser: bool = True, host: str = "127.0.0.1") -> None:
    """Serve the NYAMS management UI on a dedicated port (default 8765,
    NYAMS_DASHBOARD_PORT / --port override), loopback by default, behind
    username/password sign-in. No random port, no token in the URL."""
    try:
        server = create_dashboard_server(port=port, host=host)
    except ValueError as exc:
        # Config errors (IPv6 host, symlinked .env with no password, ...):
        # a clean message and exit, not a traceback.
        raise SystemExit(str(exc)) from exc
    except OSError as exc:
        wanted = port if port is not None else settings.get("NYAMS_DASHBOARD_PORT", 8765)
        if exc.errno in (errno.EADDRINUSE, 10048):  # 10048: Windows WSAEADDRINUSE
            from .autostart import probe_dashboard
            wanted_port = int(wanted) if str(wanted).isdigit() else 8765
            settings["NYAMS_DASHBOARD_PORT"] = wanted_port
            if probe_dashboard():
                url = f"http://127.0.0.1:{wanted_port}/"
                print(f"NYAMS dashboard already running: {url} "
                      "(unverified process on that port; if it is an old "
                      "dashboard, restart it to pick up new code)")
                return
            raise SystemExit(
                f"NYAMS dashboard port {wanted} is already in use ({exc.strerror or exc}). "
                "Stop the other process, or set NYAMS_DASHBOARD_PORT in "
                "~/.config/nyams/.env (or pass `nyams dashboard --port <port>`)."
            ) from exc
        raise SystemExit(
            f"NYAMS dashboard could not start on port {wanted} "
            f"({exc.strerror or exc}). Check NYAMS_DASHBOARD_HOST and "
            "NYAMS_DASHBOARD_PORT in ~/.config/nyams/.env."
        ) from exc
    try:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        url = f"{server.origin}/"
        print(f"NYAMS dashboard: {url}  (sign in as {server.username!r}; "
              "password is NYAMS_ADMIN_PASSWORD in ~/.config/nyams/.env)")
        if server.generated_password and __import__("sys").stdout.isatty():
            print(f"Generated your NYAMS admin password: {server.generated_password} "
                  "(saved to ~/.config/nyams/.env)")
        if server.lan_address:
            print(f"NYAMS dashboard on your LAN (plaintext HTTP, password sign-in): "
                  f"http://{server.lan_address}:{server.server_address[1]}/")
        if open_browser:
            import webbrowser
            webbrowser.open(url, new=1, autoraise=True)
        try:
            thread.join()
        except KeyboardInterrupt:
            pass
    finally:
        server.shutdown()
        server.server_close()
