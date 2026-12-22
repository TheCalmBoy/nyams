import os
import shutil
import socket
import stat
import subprocess
from pathlib import Path

import yaml
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from .config import INSTALL_PATH, IS_WINDOWS, settings

console: Console = Console()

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


def _compose_ports(compose_file: Path) -> list[int]:
    """Host ports published by the generated compose file."""
    try:
        data = yaml.safe_load(compose_file.read_text()) or {}
    except Exception:
        return []
    ports: set[int] = set()
    for service in (data.get("services") or {}).values():
        if not isinstance(service, dict):
            continue
        for entry in service.get("ports") or []:
            host: object = None
            if isinstance(entry, dict):
                host = entry.get("published")
            elif isinstance(entry, (str, int)):
                parts = str(entry).split(":")
                # "8989:8989", "127.0.0.1:8989:8989", or bare "8989"
                host = parts[-2] if len(parts) >= 2 else None
            try:
                if host is not None:
                    ports.add(int(str(host).split("-")[0]))
            except ValueError:
                continue
    return sorted(ports)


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
        _, _, free = shutil.disk_usage(
            install_path if install_path.exists() else Path.home()
        )
        free_gb = free // (2**30)
        row(
            "Disk Space",
            "PASS" if free_gb > 5 else "WARN",
            f"{free_gb}GB free",
        )
    except OSError as e:
        row("Disk Space", "WARN", f"could not check: {e}")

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
