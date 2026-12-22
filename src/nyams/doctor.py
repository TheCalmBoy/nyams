import ipaddress
import os
import shutil
import socket
import stat
import subprocess
from pathlib import Path

import yaml
from rich.table import Table

from ._console import console, escape
from .config import INSTALL_PATH, IS_WINDOWS, settings

_TIMEOUT = 15


def _run(cmd: list[str]) -> tuple[bool, str]:
    """Run a probe command with a timeout; (ok, first output/error line)."""
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=_TIMEOUT
        )
    except FileNotFoundError:
        return False, f"{cmd[0]} not found in PATH"
    except subprocess.TimeoutExpired:
        return False, f"{' '.join(cmd)} timed out after {_TIMEOUT}s"
    except OSError as e:
        return False, str(e)
    output = (result.stdout or result.stderr or "").strip().splitlines()
    detail = output[0] if output else f"exit {result.returncode}"
    return result.returncode == 0, detail


def _as_list(value: object) -> list:
    """Compose list fields, tolerating malformed YAML: a bare string/dict/
    int is one entry (not an iterable of characters/keys), anything else
    non-list is no entries."""
    if isinstance(value, (list, tuple)):
        return list(value)
    if isinstance(value, (str, dict)) or (
            isinstance(value, int) and not isinstance(value, bool)):
        return [value]
    return []


def _is_loopback_host(host_ip: object) -> bool:
    """True for localhost and any loopback IP (127.0.0.0/8, ::1), via
    ipaddress rather than an exact-string allowlist."""
    host = str(host_ip or "").strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if host.casefold() in ("localhost", "localhost.localdomain"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _port_host_ip(entry: object) -> str | None:
    """Host IP a compose port entry binds; "" if it binds all interfaces,
    None if the entry is malformed and should be skipped."""
    if isinstance(entry, dict):
        host_ip = entry.get("host_ip")
        if host_ip is None:
            return ""
        return host_ip if isinstance(host_ip, str) else str(host_ip)
    if isinstance(entry, bool) or not isinstance(entry, (str, int)):
        return None
    text = str(entry).strip()
    if not text:
        return None
    if text.startswith("["):
        closing = text.find("]")
        # "[::1]:8989:8989" (bracketed IPv6); no closing bracket is junk.
        return text[1:closing] if closing > 0 else None
    parts = text.split(":")
    if len(parts) < 3:
        return ""  # "8989:8989" / bare "8989": all interfaces
    # "127.0.0.1:8989:8989"; joining all but the last two also copes with
    # unbracketed IPv6 like "::1:8989:8989".
    return ":".join(parts[:-2])


def _compose_ports(compose_file: Path) -> list[int]:
    """Host ports published by the generated compose file."""
    try:
        data = yaml.safe_load(compose_file.read_text()) or {}
    except Exception:
        return []
    if not isinstance(data, dict):
        return []
    services = data.get("services")
    if not isinstance(services, dict):
        return []
    ports: set[int] = set()
    for service in services.values():
        if not isinstance(service, dict):
            continue
        for entry in _as_list(service.get("ports")):
            host: object = None
            if isinstance(entry, dict):
                host = entry.get("published")
            elif isinstance(entry, (str, int)) and not isinstance(entry, bool):
                parts = str(entry).split(":")
                # "8989:8989", "127.0.0.1:8989:8989", or bare "8989"
                host = parts[-2] if len(parts) >= 2 else None
            try:
                if host is not None:
                    ports.add(int(str(host).split("-")[0]))
            except ValueError:
                continue
    return sorted(ports)


# Services whose generated Compose legitimately uses host networking.
_HOST_NET_OK = {"seerr"}


def compose_drift(data: dict, cfg: dict) -> list[tuple[str, str]]:
    """Detect legacy/drifted Compose vs what NYAMS generates today.

    Returns (check, detail) warnings: host-network drift, LAN-exposed
    ports, anonymous volumes, legacy Watchtower. Pure function for tests.
    """
    warnings: list[tuple[str, str]] = []
    # Malformed YAML can make any of these a list/str/None instead of a
    # mapping; drift detection must report, never crash doctor.
    if not isinstance(data, dict):
        data = {}
    if not isinstance(cfg, dict):
        cfg = {}
    services = data.get("services")
    if not isinstance(services, dict):
        services = {}
    host_net, lan_ports, anon_vols = [], [], []
    for name, svc in services.items():
        if not isinstance(svc, dict):
            continue
        if str(svc.get("network_mode", "")).casefold() == "host" and name not in _HOST_NET_OK:
            host_net.append(str(name))
        for entry in _as_list(svc.get("ports")):
            host_ip = _port_host_ip(entry)
            if host_ip is None:
                continue
            if not _is_loopback_host(host_ip):
                lan_ports.append(f"{name}:{entry}")
        for vol in _as_list(svc.get("volumes")):
            if isinstance(vol, dict):
                target, source = vol.get("target"), vol.get("source")
                if not isinstance(target, str) or not target:
                    continue
                if source is not None and not isinstance(source, str):
                    source = str(source)
            elif isinstance(vol, str):
                target = vol.strip()
                if not target:
                    continue
                source = target.split(":")[0] if ":" in target else ""
            else:
                continue
            if target and not source:
                anon_vols.append(f"{name}:{target}")
    if host_net:
        warnings.append(("Host Networking",
            f"{', '.join(sorted(host_net))} use network_mode: host (legacy compose); "
            "generated stack uses the container network — re-save setup in the "
            "dashboard to regenerate, then restart. Until then Arr->qBittorrent "
            "must use 127.0.0.1, not host.containers.internal"))
    if lan_ports:
        warnings.append(("LAN-Exposed Ports",
            f"{', '.join(sorted(lan_ports)[:8])} publish on all interfaces (0.0.0.0/*); "
            "generated stack binds 127.0.0.1 only — re-save setup to regenerate, "
            "or keep only if you deliberately want LAN access with strong passwords"))
    if anon_vols:
        warnings.append(("Anonymous Volumes",
            f"{', '.join(sorted(anon_vols))} use anonymous volumes (data hides in "
            "podman volume ls, not ~/.config/nyams); re-save setup to regenerate "
            "with bind mounts before removing containers"))
    if "watchtower" in services or cfg.get("WATCHTOWER_ENABLED"):
        warnings.append(("Watchtower",
            "Watchtower is enabled (legacy installs had it on by default); it holds "
            "the Podman socket and auto-updates labelled services — disable it in "
            "dashboard Configuration unless you deliberately want unattended updates"))
    return warnings


def stale_mapping_warnings(cfg: dict) -> list[tuple[str, str]]:
    warnings = []
    if not isinstance(cfg, dict):
        return warnings
    if str(cfg.get("PROWLARR_MODE", "")).casefold() == "external":
        warnings.append(("External Prowlarr",
            "Prowlarr is external: NYAMS does not health-check it, and Arr app "
            "URLs inside Prowlarr must match current networking (127.0.0.1 under "
            "host networking, container names/host.containers.internal on the "
            "container network) — check Prowlarr Settings > Apps for stale hosts"))
    if cfg.get("QBITTORRENT_EXTERNAL_REMOTE_PATH") or cfg.get("QBITTORRENT_EXTERNAL_LOCAL_PATH"):
        warnings.append(("Remote Path Mapping",
            "qBittorrent remote/local path mapping is configured: if downloads "
            "land but Arr cannot import, check Settings > Download Clients > "
            "Remote Path Mappings in each Arr for a stale host "
            "(host.containers.internal vs 127.0.0.1) or old download path, "
            "delete the stale mapping, and re-save setup"))
    return warnings


def run_doctor() -> bool:
    """Run real health checks. Returns False (nonzero exit) if any check
    fails; warnings are reported but do not fail the run."""
    console.print(
        "[bold blue]NYAMS System Doctor - Diagnosing your setup...[/bold blue]\n"
    )

    table: Table = Table(show_header=True, header_style="bold magenta", box=None)
    table.add_column("Check", width=30)
    table.add_column("Status", width=15)
    table.add_column("Details")

    failures = 0
    warnings = 0

    def row(check: str, status: str, detail: str) -> None:
        nonlocal failures, warnings
        if status == "FAIL":
            failures += 1
            label = "[red]FAIL[/red]"
        elif status == "WARN":
            warnings += 1
            label = "[yellow]WARN[/yellow]"
        else:
            label = "[green]PASS[/green]"
        table.add_row(check, label, escape(detail))

    # 1. Podman engine actually responds.
    podman_path = shutil.which("podman")
    if not podman_path:
        row("Podman Engine", "FAIL", "podman not found in PATH")
    else:
        ok, detail = _run(["podman", "info", "--format", "{{.Version.Version}}"])
        if ok:
            row("Podman Engine", "PASS", f"{podman_path} (version {detail})")
        else:
            row("Podman Engine", "FAIL", f"podman info failed: {detail}")

    # 2. Compose provider actually runs (NYAMS pins podman-compose).
    if not shutil.which("podman-compose"):
        row(
            "Podman-Compose",
            "FAIL",
            "podman-compose not found in PATH (NYAMS requires it)",
        )
    else:
        ok, detail = _run(["podman-compose", "--version"])
        row(
            "Podman-Compose",
            "PASS" if ok else "FAIL",
            detail if ok else f"podman-compose --version failed: {detail}",
        )
    if podman_path:
        ok, detail = _run(["podman", "compose", "version"])
        row(
            "podman compose",
            "PASS" if ok else "FAIL",
            detail if ok else f"podman compose version failed: {detail}",
        )

    # 3. Rootless Podman API socket must be a socket, not just exist.
    if not IS_WINDOWS:
        socket_path = Path(
            settings.get("PODMAN_SOCK")
            or f"/run/user/{os.getuid()}/podman/podman.sock"
        )
        try:
            mode = socket_path.stat().st_mode
        except OSError:
            row(
                "Podman API Socket",
                "WARN",
                f"{socket_path} missing; Watchtower needs it "
                "(systemctl --user enable --now podman.socket)",
            )
        else:
            if stat.S_ISSOCK(mode):
                row("Podman API Socket", "PASS", str(socket_path))
            else:
                row(
                    "Podman API Socket",
                    "FAIL",
                    f"{socket_path} exists but is not a socket",
                )

    # 4. Install directory, compose file, .env.
    install_path: Path = INSTALL_PATH
    compose_file = install_path / "podman-compose.yml"
    env_file = install_path / ".env"
    if not install_path.exists():
        row("Install Directory", "WARN", f"{install_path} (not installed yet)")
    elif not os.access(install_path, os.W_OK):
        row("Install Directory", "FAIL", f"{install_path} is not writable")
    else:
        row("Install Directory", "PASS", str(install_path))

    if install_path.exists():
        if not compose_file.exists():
            row(
                "Compose File",
                "WARN",
                "podman-compose.yml missing (run install/dashboard first)",
            )
        else:
            try:
                data = yaml.safe_load(compose_file.read_text())
                services = (data or {}).get("services")
                if isinstance(services, dict) and services:
                    row(
                        "Compose File",
                        "PASS",
                        f"{len(services)} service(s) defined",
                    )
                else:
                    row("Compose File", "FAIL", "no services mapping in compose file")
            except Exception as e:
                row("Compose File", "FAIL", f"invalid YAML: {e}")

        if not env_file.exists():
            row(
                ".env File",
                "FAIL" if compose_file.exists() else "WARN",
                ".env missing"
                + (" but compose file exists" if compose_file.exists() else ""),
            )
        elif env_file.is_symlink():
            row(".env File", "WARN", ".env is a symlink; secrets may be exposed")
        elif not IS_WINDOWS and env_file.stat().st_mode & 0o077:
            row(
                ".env Permissions",
                "WARN",
                f".env is mode {oct(env_file.stat().st_mode & 0o777)}; "
                "it contains secrets, chmod 600 recommended",
            )
        else:
            row(".env File", "PASS", "present, permissions OK")

    # 4b. Legacy compose drift (host-net, LAN ports, watchtower, mappings).
    if compose_file.exists():
        try:
            drift_data = yaml.safe_load(compose_file.read_text()) or {}
        except Exception:
            drift_data = {}
        for check, detail in compose_drift(drift_data, settings):
            row(check, "WARN", detail)
    for check, detail in stale_mapping_warnings(settings):
        row(check, "WARN", detail)

    # 5. Media directory.
    media_dir = settings.get("MEDIA_DIRECTORY")
    if media_dir:
        media_path = Path(media_dir)
        if not media_path.exists():
            row(
                "Media Directory",
                "WARN" if not compose_file.exists() else "FAIL",
                f"{media_path} does not exist",
            )
        elif not os.access(media_path, os.W_OK):
            row("Media Directory", "FAIL", f"{media_path} is not writable")
        else:
            row("Media Directory", "PASS", str(media_path))

    # 6. Published ports: report which are listening on loopback.
    # Not listening is only a warning (stack may be stopped); this is
    # information, not proof a service is healthy.
    if compose_file.exists():
        ports = _compose_ports(compose_file)
        if ports:
            listening, quiet = [], []
            for port in ports:
                with socket.socket() as sock:
                    sock.settimeout(0.3)
                    if sock.connect_ex(("127.0.0.1", port)) == 0:
                        listening.append(port)
                    else:
                        quiet.append(port)
            detail = (
                f"listening: {', '.join(map(str, listening)) or 'none'}; "
                f"not listening: {', '.join(map(str, quiet)) or 'none'}"
            )
            row("Service Ports", "PASS" if not quiet else "WARN", detail)

    # 7. IDs (Linux only).
    if not IS_WINDOWS:
        current_uid = os.getuid()
        puid = str(settings.get("PUID", ""))
        if puid and puid != str(current_uid):
            row(
                "User ID Match",
                "WARN",
                f"current UID {current_uid} != configured PUID {puid}",
            )
        else:
            row("User ID Match", "PASS", f"running as UID {current_uid}")

    # 8. Disk space.
    try:
        total, _used, free = shutil.disk_usage(
            install_path if install_path.exists() else Path.home()
        )
        free_gb = free // (2**30)
        pct_used = round(100 * (total - free) / total) if total else 0
        row(
            "Disk Space",
            "WARN" if free_gb <= 5 or pct_used >= 85 else "PASS",
            f"{free_gb}GB free ({pct_used}% used)"
            + ("; media stacks fill disks — check downloads/transcode folders"
               if pct_used >= 85 else ""),
        )
    except OSError as e:
        row("Disk Space", "WARN", f"could not check: {e}")

    # 9. Dashboard autostart drift (flag vs unit file).
    try:
        from .autostart import unit_path
        flag = bool(settings.get("NYAMS_DASHBOARD_AUTOSTART"))
        unit = unit_path()
        if flag and not unit.exists():
            row("Dashboard Autostart", "WARN",
                "NYAMS_DASHBOARD_AUTOSTART=true but no systemd user unit; "
                "run `nyams dashboard --install-autostart`")
        elif unit.exists() and not flag:
            row("Dashboard Autostart", "WARN",
                f"{unit} exists but NYAMS_DASHBOARD_AUTOSTART is off; "
                "run `nyams dashboard --install-autostart` to sync")
        elif flag:
            row("Dashboard Autostart", "PASS", f"enabled ({unit})")
        else:
            row("Dashboard Autostart", "PASS",
                "off (enable: nyams dashboard --install-autostart)")
    except Exception as exc:
        row("Dashboard Autostart", "WARN", f"could not check: {exc}")

    console.print(table)
    if failures:
        console.print(
            f"\n[red]Doctor found {failures} failing check(s)"
            f"{f' and {warnings} warning(s)' if warnings else ''}.[/red]\n"
        )
        return False
    if warnings:
        console.print(
            f"\n[yellow]Doctor passed with {warnings} warning(s).[/yellow]\n"
        )
    else:
        console.print("\n[green]Doctor: all checks passed.[/green]\n")
    return True
