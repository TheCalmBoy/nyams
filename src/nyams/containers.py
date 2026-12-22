import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import yaml
from rich.console import Console
from rich.markup import escape
from rich.prompt import Confirm
from rich.table import Table

from .config import INSTALL_PATH, settings

console: Console = Console()

# Generous but finite: a hung podman must not hang the CLI forever.
TIMEOUT_PS = 30
TIMEOUT_STOP = 300
TIMEOUT_COMPOSE = 900  # up/pull may download images

_SERVICE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")


def get_compose_env() -> dict[str, str]:
    """Force the Podman Compose provider instead of Docker Compose."""
    env = os.environ.copy()
    env["PODMAN_COMPOSE_PROVIDER"] = "podman-compose"
    return env


def compose_command(*arguments: str) -> list[str]:
    """Use Podman Compose with a stable project name and the generated config file."""
    return [
        "podman",
        "compose",
        "--project-name",
        "nyams",
        "--file",
        "podman-compose.yml",
        *arguments,
    ]


def get_install_path() -> Path:
    """Helper to get the standard installation path."""
    return INSTALL_PATH


def valid_service_names(services: list[str] | None) -> bool:
    """Reject names that could be read as flags (e.g. --all) by podman."""
    bad = [s for s in (services or []) if not _SERVICE_RE.match(s)]
    if bad:
        console.print(
            f"[red]Invalid service name(s): {escape(', '.join(bad))}[/red]"
        )
        return False
    return True


def _run(
    cmd: list[str],
    cwd: Path | None = None,
    timeout: int = TIMEOUT_COMPOSE,
    capture: bool = True,
) -> subprocess.CompletedProcess[str] | None:
    """Run a command; print an escaped error and return None on
    missing binary / timeout instead of raising a traceback."""
    try:
        return subprocess.run(
            cmd,
            cwd=cwd,
            capture_output=capture,
            text=True,
            timeout=timeout,
            env=get_compose_env(),
        )
    except FileNotFoundError:
        console.print(
            f"[red]{escape(cmd[0])} not found in PATH. "
            "Install Podman (and podman-compose) first.[/red]"
        )
    except subprocess.TimeoutExpired:
        console.print(
            f"[red]Timed out after {timeout}s: {escape(' '.join(cmd))}[/red]"
        )
    except OSError as e:
        console.print(f"[red]Could not run {escape(cmd[0])}: {escape(str(e))}[/red]")
    return None


def _report_failure(action: str, result: subprocess.CompletedProcess[str]) -> None:
    console.print(f"[red]Failed to {action} (exit {result.returncode}):[/red]")
    detail = (result.stderr or result.stdout or "").strip()
    if detail:
        console.print(f"[dim]{escape(detail)}[/dim]")


def _compose_file() -> Path | None:
    """Return the compose file path, or None (with message) if not installed."""
    compose_file = get_install_path() / "podman-compose.yml"
    if not compose_file.exists():
        console.print(
            f"[red]Compose file not found at {escape(str(compose_file))}. "
            "Please run install first.[/red]"
        )
        return None
    return compose_file


def print_container_summary(services: list[str] | None = None) -> bool:
    """Print a simple summary of the container statuses using a Rich table."""
    install_path: Path = get_install_path()
    compose_file: Path = install_path / "podman-compose.yml"

    if not compose_file.exists():
        return False

    try:
        with open(compose_file) as f:
            compose_data: dict[str, Any] = yaml.safe_load(f) or {}
        all_services: list[str] = list(
            (compose_data.get("services") or {}).keys()
        )
    except Exception:
        all_services = []

    expected_services: list[str] = sorted(
        s for s in all_services if not services or s in services
    )

    result = _run(
        [
            "podman",
            "ps",
            "-a",
            "--filter",
            "label=io.podman.compose.project=nyams",
            "--format",
            "json",
        ],
        timeout=TIMEOUT_PS,
    )
    if result is None or result.returncode != 0:
        if result is not None:
            _report_failure("list containers", result)
        return False
    try:
        containers: list[dict[str, Any]] = json.loads(result.stdout or "[]")
    except json.JSONDecodeError:
        containers = []

    service_status: dict[str, str] = {}
    for container in containers:
        labels: dict[str, Any] = container.get("Labels") or {}
        names = container.get("Names") or ["unknown"]
        service_name: str = (
            labels.get("com.docker.compose.service") or names[0]
        )
        service_status[service_name] = container.get("State", "unknown")

    table: Table = Table(title="Container Status Summary", title_justify="left")
    table.add_column("Service", style="cyan")
    table.add_column("Status", style="magenta")
    table.add_column("Result", justify="center")

    for service in expected_services:
        status: str = service_status.get(service, "not created")
        if status == "running":
            result_icon: str = "[green]✓ Started[/green]"
        elif status == "not created":
            result_icon = "[red]✗ Failed to create[/red]"
        else:
            result_icon = f"[yellow]! {escape(status.capitalize())}[/yellow]"
        table.add_row(escape(service), escape(status), result_icon)

    console.print(table)
    return True


def show_status(services: list[str] | None = None) -> bool:
    """Public command to show container status with a nicely formatted Rich table."""
    if not valid_service_names(services):
        return False
    result = _run(
        [
            "podman",
            "ps",
            "-a",
            "--filter",
            "label=io.podman.compose.project=nyams",
            "--format",
            "json",
        ],
        timeout=TIMEOUT_PS,
    )
    if result is None:
        return False
    if result.returncode != 0:
        _report_failure("check services", result)
        return False
    try:
        containers: list[dict[str, Any]] = json.loads(result.stdout or "[]")
    except json.JSONDecodeError as e:
        console.print(f"[red]Could not parse podman output: {escape(str(e))}[/red]")
        return False

    if not containers:
        console.print("[yellow]No containers found for this project.[/yellow]")
        return False

    table: Table = Table(
        title="NYAMS Service Status",
        title_justify="left",
        show_header=True,
        header_style="bold magenta",
    )
    table.add_column("Service", style="cyan")
    table.add_column("Status")
    table.add_column("Ports")

    matched = 0
    for container in sorted(
        containers,
        key=lambda c: str((c.get("Labels") or {}).get("com.docker.compose.service", "")),
    ):
        labels: dict[str, Any] = container.get("Labels") or {}
        service_name: str = labels.get("com.docker.compose.service", "unknown")
        if services and service_name not in services:
            continue
        matched += 1
        status: str = container.get("Status", "unknown")
        state: str = container.get("State", "unknown")
        if state == "running":
            display_status: str = f"[green]{escape(status)}[/green]"
        elif state == "exited":
            display_status = f"[red]{escape(status)}[/red]"
        else:
            display_status = f"[yellow]{escape(status)}[/yellow]"

        ports_list: list[dict[str, Any]] = container.get("Ports") or []
        port_mappings: list[str] = []
        for p in ports_list:
            if p and p.get("host_port"):
                port_mappings.append(
                    f"{p['host_port']}->{p.get('container_port')}/{p.get('protocol')}"
                )
        table.add_row(
            escape(service_name), display_status, escape(", ".join(port_mappings))
        )

    if services and matched == 0:
        console.print(
            f"[yellow]No containers found for: {escape(', '.join(services))}[/yellow]"
        )
        return False
    console.print(table)
    return True


def create_containers() -> bool:
    """Check if containers exist and create them if they don't."""
    install_path: Path = get_install_path()
    if _compose_file() is None:
        return False

    with console.status("[bold blue]Checking for existing containers..."):
        result = _run(
            compose_command("ps", "--quiet"),
            cwd=install_path,
            timeout=TIMEOUT_PS,
        )
    if result is None:
        return False
    if result.returncode == 0 and result.stdout.strip():
        console.print("[yellow]Containers already exist. Skipping creation.[/yellow]")
        return True
    return start_containers()


def _compose_action(
    action: str,
    verb: str,
    services: list[str] | None,
    timeout: int,
    extra: list[str] | None = None,
) -> bool:
    install_path: Path = get_install_path()
    if _compose_file() is None:
        return False
    if not valid_service_names(services):
        return False
    msg = (
        f"{verb} containers"
        if not services
        else f"{verb} services: {', '.join(services)}"
    )
    console.print(f"[blue]{escape(msg)} using Podman Compose...[/blue]")
    cmd = compose_command(action, *(extra or []), *(services or []))
    with console.status(f"[bold]{verb} containers..."):
        result = _run(cmd, cwd=install_path, timeout=timeout)
    if result is None:
        return False
    if result.returncode != 0:
        _report_failure(f"{verb.lower()} containers", result)
        return False
    past = {"Start": "started", "Stop": "stopped", "Restart": "restarted"}[verb]
    console.print(f"[green]Containers {past} successfully![/green]")
    return True


# Services whose (re)start can change the Arr <-> qBittorrent wiring.
_RECONCILE_SERVICES = {"sonarr", "radarr", "lidarr", "qbittorrent"}


def _should_reconcile(services: list[str] | None) -> bool:
    """Reconcile on a full start/restart, or when an Arr/qBittorrent
    service is among those started -- never block an unrelated partial
    start (e.g. `start jellyfin`) on Arr API readiness waits."""
    if not services:
        return True
    return bool(
        {service.strip().casefold() for service in services}
        & _RECONCILE_SERVICES
    )


def _reconcile_after_start(ok: bool, services: list[str] | None = None) -> bool:
    if ok and _should_reconcile(services):
        try:
            from .integrations import reconcile_qbittorrent

            reconcile_qbittorrent(settings)
        except Exception:
            pass  # reconcile is best-effort; start already succeeded
    return ok


def start_containers(services: list[str] | None = None) -> bool:
    """Start containers, then auto-reconcile Arr qBittorrent host/mappings."""
    extra = ["-d"] + ([] if services else ["--remove-orphans"])
    return _reconcile_after_start(
        _compose_action("up", "Start", services, TIMEOUT_COMPOSE, extra),
        services)


def stop_containers(services: list[str] | None = None) -> bool:
    """Stop containers defined in the compose file."""
    return _compose_action("stop", "Stop", services, TIMEOUT_STOP)


def restart_containers(services: list[str] | None = None) -> bool:
    """Restart containers, then auto-reconcile Arr qBittorrent host/mappings."""
    return _reconcile_after_start(
        _compose_action("restart", "Restart", services, TIMEOUT_COMPOSE),
        services)


def remove_containers() -> bool:
    """Stop and remove all containers and networks defined in the compose file."""
    install_path: Path = get_install_path()
    if _compose_file() is None:
        return False
    if not Confirm.ask(
        "[red]Are you sure you want to remove all containers? This will not delete your data, but it will remove the container instances.[/red]",
        default=False,
    ):
        console.print("[yellow]Cancelled.[/yellow]")
        return True
    console.print("[blue]Removing containers using Podman Compose...[/blue]")
    with console.status("[bold red]Removing containers and networks..."):
        result = _run(
            compose_command("down", "--remove-orphans"),
            cwd=install_path,
            timeout=TIMEOUT_STOP,
        )
    if result is None:
        return False
    if result.returncode != 0:
        _report_failure("remove containers", result)
        return False
    console.print("[green]Containers removed successfully![/green]")
    return True


def _is_marked_install(path: Path) -> bool:
    return (path / "podman-compose.yml").exists() or (path / ".env").exists()


def _destroy_problem(
    raw: Path, resolved: Path, kind: str, install_resolved: Path
) -> str | None:
    """Return a refusal reason for a destroy target, or None if acceptable."""
    home = Path.home().resolve()
    if not raw.is_absolute():
        return f"{kind} path {raw} is not absolute; fix it in .env first"
    if raw.is_symlink():
        return f"{kind} path {raw} is a symlink to {resolved}; refusing"
    if resolved == Path(resolved.anchor):
        return f"{kind} path is the filesystem root"
    if resolved == home:
        return f"{kind} path is your home directory"
    if resolved in home.parents:
        return f"{kind} path is an ancestor of your home directory"
    if len(resolved.parts) < 3:
        return f"{kind} path {resolved} is too shallow to delete safely"
    if kind == "media" and (
        resolved == install_resolved or resolved in install_resolved.parents
    ):
        return "media path contains the install directory; refusing"
    return None


def destroy_containers() -> bool:
    """Stop and remove all containers, networks, AND VOLUMES, then clean up host files.

    Refuses (deleting nothing) unless every existing target is a plausible
    NYAMS directory: resolved paths are printed first, and /, $HOME,
    ancestors of $HOME, symlinks, relative and unmarked dirs are refused.
    """
    install_path: Path = get_install_path()
    media_raw = settings.get("MEDIA_DIRECTORY")
    config_raw = settings.get("INSTALL_DIRECTORY", install_path)

    raw_targets: list[tuple[str, Path]] = []
    if media_raw:
        raw_targets.append(("media", Path(media_raw)))
    raw_targets.append(("config", Path(config_raw)))
    if Path(config_raw) != install_path:
        raw_targets.append(("config", install_path))

    install_resolved = install_path.resolve()
    # A marked install dir proves this machine was actually configured;
    # without it, defaults (e.g. ~/media/nyams) must not be deleted.
    marked = any(
        _is_marked_install(Path(r).resolve())
        for kind, r in raw_targets
        if kind == "config" and Path(r).exists()
    )

    console.print("[bold red]Destroy would permanently delete:[/bold red]")
    targets: list[tuple[str, Path]] = []
    problems: list[str] = []
    seen: set[Path] = set()
    for kind, raw in raw_targets:
        resolved = raw.resolve()
        state = "exists" if raw.exists() or raw.is_symlink() else "missing"
        console.print(f"  {kind}: {escape(str(resolved))} ({state})")
        if resolved in seen:
            continue
        seen.add(resolved)
        if not (raw.exists() or raw.is_symlink()):
            continue
        problem = _destroy_problem(raw, resolved, kind, install_resolved)
        if problem is None and kind == "config" and not _is_marked_install(resolved):
            problem = (
                f"config path {resolved} has no NYAMS marker "
                "(podman-compose.yml/.env); refusing to delete an unmarked directory"
            )
        if problem is None and kind == "media" and not marked:
            problem = (
                f"media path {resolved} but no marked NYAMS install found; "
                "refusing to delete an unmarked directory"
            )
        if problem:
            problems.append(problem)
        else:
            targets.append((kind, resolved))

    if problems:
        for problem in problems:
            console.print(f"[red]Refusing to destroy: {escape(problem)}[/red]")
        console.print("[red]Nothing was deleted.[/red]")
        return False
    if not targets:
        console.print(
            "[yellow]Nothing to destroy: no NYAMS installation found.[/yellow]"
        )
        return False

    if not Confirm.ask(
        "[bold red]WARNING: This will destroy all containers, networks, VOLUMES, and the directories listed above. Your media and database data will be PERMANENTLY DELETED. Are you sure?[/bold red]",
        default=False,
    ):
        console.print("[yellow]Cancelled.[/yellow]")
        return True
    if not Confirm.ask(
        "[bold red]Are you REALLY sure? This action is IRREVERSIBLE and all your media will be lost.[/bold red]",
        default=False,
    ):
        console.print("[yellow]Cancelled.[/yellow]")
        return True

    if (install_path / "podman-compose.yml").exists():
        console.print(
            "[bold red]Destroying everything (containers + volumes) using Podman Compose...[/bold red]"
        )
        with console.status(
            "[bold red]Destroying containers, networks, and volumes..."
        ):
            result = _run(
                compose_command("down", "--volumes", "--remove-orphans"),
                cwd=install_path,
                timeout=TIMEOUT_STOP,
            )
        if result is None or result.returncode != 0:
            if result is not None:
                _report_failure("destroy containers", result)
            console.print(
                "[red]Aborting: containers could not be removed, "
                "so no files were deleted.[/red]"
            )
            return False

    # Delete media before config; skip anything already covered by a
    # parent target (e.g. media inside the install dir).
    targets.sort(key=lambda t: len(t[1].parts), reverse=True)
    failures: list[str] = []
    deleted: list[Path] = []
    for kind, path in targets:
        if any(path == d or d in path.parents for d in deleted):
            continue
        try:
            shutil.rmtree(path)
        except OSError as e:
            failures.append(f"{path}: {e}")
            continue
        if path.exists() or path.is_symlink():
            failures.append(f"{path}: still exists after deletion")
        else:
            deleted.append(path)
            console.print(f"[dim]Removed {kind} directory: {escape(str(path))}[/dim]")

    if failures:
        for failure in failures:
            console.print(f"[red]Failed to delete {escape(failure)}[/red]")
        return False
    console.print("[green]Everything destroyed and cleaned up successfully![/green]")
    return True


def recycle_containers(services: list[str] | None = None) -> bool:
    """Stop, remove, and recreate containers.

    Scoped to the named services when given; a full recycle downs the
    whole project (with --remove-orphans) and brings it all back up.
    """
    install_path: Path = get_install_path()
    if _compose_file() is None:
        return False
    if not valid_service_names(services):
        return False
    msg = (
        "Recycling all containers"
        if not services
        else f"Recycling services: {', '.join(services)}"
    )
    console.print(f"[bold blue]{escape(msg)}...[/bold blue]")

    if not stop_containers(services):
        console.print("[red]Recycle aborted: stop failed.[/red]")
        return False

    if services:
        remove_cmd = compose_command("rm", "-f", *services)
    else:
        remove_cmd = compose_command("down", "--remove-orphans")
    with console.status("[bold red]Removing containers..."):
        result = _run(remove_cmd, cwd=install_path, timeout=TIMEOUT_STOP)
    removed = result is not None and result.returncode == 0
    if not removed:
        if result is not None:
            _report_failure("remove containers for recycle", result)
        console.print("[yellow]Attempting to start services again anyway...[/yellow]")

    started = start_containers(services)
    return removed and started


def show_logs(service: str, follow: bool = True) -> bool:
    """Show logs for a specific service."""
    install_path: Path = get_install_path()
    if _compose_file() is None:
        return False
    if not valid_service_names([service]):
        return False

    cmd: list[str] = compose_command("logs")
    if follow:
        cmd.append("-f")
    cmd.append(service)

    console.print(
        f"[blue]Showing logs for {escape(service)}... (Press Ctrl+C to exit)[/blue]"
    )
    try:
        result = subprocess.run(
            cmd,
            cwd=install_path,
            env=get_compose_env(),
            timeout=None if follow else TIMEOUT_PS,
        )
    except KeyboardInterrupt:
        return True
    except FileNotFoundError:
        console.print("[red]podman not found in PATH.[/red]")
        return False
    except subprocess.TimeoutExpired:
        console.print("[red]Timed out fetching logs.[/red]")
        return False
    if result.returncode != 0:
        console.print(
            f"[red]Failed to fetch logs for {escape(service)} "
            f"(exit {result.returncode})[/red]"
        )
        return False
    return True


def update_containers(services: list[str] | None = None) -> bool:
    """Pull the latest images and restart containers."""
    install_path: Path = get_install_path()
    if _compose_file() is None:
        return False
    if not valid_service_names(services):
        return False

    msg = (
        "Updating all services"
        if not services
        else f"Updating services: {', '.join(services)}"
    )
    console.print(f"[bold blue]{escape(msg)}...[/bold blue]")

    cmd_pull: list[str] = compose_command("pull", *(services or []))
    with console.status("[bold green]Pulling latest images..."):
        result = _run(cmd_pull, cwd=install_path, timeout=TIMEOUT_COMPOSE)
    if result is None:
        return False
    if result.returncode != 0:
        _report_failure("update containers", result)
        return False

    console.print("[green]Images pulled successfully. Restarting containers...[/green]")
    return start_containers(services)
