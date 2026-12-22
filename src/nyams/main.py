from typing import Any

import typer
import yaml

from . import __version__
from .config import INSTALL_PATH, settings
from .containers import (
    destroy_containers,
    recycle_containers,
    remove_containers,
    restart_containers,
    show_logs,
    show_status,
    start_containers,
    stop_containers,
    update_containers,
)
from .doctor import run_doctor
from .integrations import register_external_prowlarr
from .management import serve_dashboard
from .utils import backup_data, list_backups, restore_data, verify_backup
from .vpn import check_vpn as vpn_check

app: typer.Typer = typer.Typer(
    help="NYAMS - Python Yet Another Media Server CLI",
    no_args_is_help=False,
)


def _exit_if_failed(ok: bool) -> None:
    """Propagate a command failure as a nonzero process exit code."""
    if not ok:
        raise typer.Exit(code=1)


def version_callback(value: bool) -> None:
    if value:
        typer.echo(f"NYAMS version: {__version__}")
        raise typer.Exit()


def get_service_names(ctx: typer.Context, incomplete: str) -> list[str]:
    """Autocompletion for service names from the compose file."""
    compose_file: Any = INSTALL_PATH / "podman-compose.yml"
    if not compose_file.exists():
        return []
    try:
        with open(compose_file) as f:
            data: dict[str, Any] = yaml.safe_load(f) or {}
        services: list[str] = list((data.get("services") or {}).keys())
        return sorted(s for s in services if s.startswith(incomplete))
    except Exception:
        return []


@app.callback()
def common(
    ctx: typer.Context,
    version: bool | None = typer.Option(
        None,
        "--version",
        "-v",
        callback=version_callback,
        help="Show version and exit.",
    ),
) -> None:
    if ctx.invoked_subcommand is not None or version:
        return

    compose_file = INSTALL_PATH / "podman-compose.yml"
    if compose_file.exists():
        if not start_containers():
            typer.echo("Warning: containers failed to start; opening dashboard anyway.")
    else:
        INSTALL_PATH.mkdir(parents=True, exist_ok=True)

    # First launch opens the dashboard before configuration; later launches
    # bring the saved stack up and open the same panel.
    serve_dashboard()


@app.command(help="Open the NYAMS setup and management dashboard.")
def install() -> None:
    compose_file = INSTALL_PATH / "podman-compose.yml"
    if compose_file.exists():
        if not start_containers():
            typer.echo("Warning: containers failed to start; opening dashboard anyway.")
    else:
        INSTALL_PATH.mkdir(parents=True, exist_ok=True)
    typer.echo("Opening the NYAMS setup and management dashboard. Press Ctrl+C to close it.")
    serve_dashboard()


@app.command(help="Open the NYAMS browser dashboard.")
def dashboard(
    port: int | None = typer.Option(None, "--port", min=1, max=65535, help="Dashboard port (default: NYAMS_DASHBOARD_PORT or 8765)."),
    open_browser: bool = typer.Option(True, "--open-browser/--no-browser", help="Open the dashboard in your browser."),
) -> None:
    serve_dashboard(port=port, open_browser=open_browser)


@app.command(help="Register or update local apps in external Prowlarr.")
def sync_prowlarr() -> None:
    if not settings.get("PROWLARR_ENABLED", True) or settings.get("PROWLARR_MODE") != "external":
        typer.echo("Enable external Prowlarr in `nyams install` before syncing applications.")
        raise typer.Exit(code=1)
    register_external_prowlarr(settings)


@app.command(help="Start the media server containers.")
def start(
    services: list[str] = typer.Argument(
        None, help="Specific services to start", autocompletion=get_service_names
    ),
) -> None:
    _exit_if_failed(start_containers(services))


@app.command(help="Stop the media server containers.")
def stop(
    services: list[str] = typer.Argument(
        None, help="Specific services to stop", autocompletion=get_service_names
    ),
) -> None:
    _exit_if_failed(stop_containers(services))


@app.command(help="Restart the media server containers.")
def restart(
    services: list[str] = typer.Argument(
        None, help="Specific services to restart", autocompletion=get_service_names
    ),
) -> None:
    _exit_if_failed(restart_containers(services))


@app.command(help="Remove all containers and networks (data is preserved).")
def remove() -> None:
    _exit_if_failed(remove_containers())


@app.command(help="Destroy all containers, networks, AND VOLUMES (DATA LOSS!).")
def destroy() -> None:
    _exit_if_failed(destroy_containers())


@app.command(help="Show the current status of all services.")
def status(
    services: list[str] = typer.Argument(
        None, help="Specific services to check", autocompletion=get_service_names
    ),
) -> None:
    _exit_if_failed(show_status(services))


@app.command(help="Stop, destroy, and recreate containers.")
def recycle(
    services: list[str] = typer.Argument(
        None, help="Specific services to recycle", autocompletion=get_service_names
    ),
) -> None:
    _exit_if_failed(recycle_containers(services))


@app.command(name="check-vpn", help="Verify if the VPN is correctly masking your IP.")
def check_vpn() -> None:
    _exit_if_failed(vpn_check())


@app.command(help="Create a compressed backup of your configuration and data.")
def backup(
    destination: str | None = typer.Argument(None, help="Directory to save the backup"),
    media: bool = typer.Option(
        False, "--media", help="Include media directory in backup"
    ),
    list_only: bool = typer.Option(
        False, "--list", help="List existing backups instead of creating one"
    ),
    verify: str | None = typer.Option(
        None, "--verify", help="Verify a backup file (checksum + archive safety)"
    ),
) -> None:
    if verify is not None:
        _exit_if_failed(verify_backup(verify))
    elif list_only:
        _exit_if_failed(list_backups(destination))
    else:
        _exit_if_failed(backup_data(destination, media))


@app.command(help="Restore your configuration and data from a backup archive.")
def restore(
    backup_file: str = typer.Argument(..., help="Path to the backup file to restore"),
) -> None:
    _exit_if_failed(restore_data(backup_file))


@app.command(help="Pull the latest images and restart containers.")
def update(
    services: list[str] = typer.Argument(
        None, help="Specific services to update", autocompletion=get_service_names
    ),
) -> None:
    _exit_if_failed(update_containers(services))


@app.command(help="Show logs for a specific service.")
def logs(
    service: str = typer.Argument(
        ...,
        help="The name of the service to show logs for",
        autocompletion=get_service_names,
    ),
) -> None:
    _exit_if_failed(show_logs(service))


@app.command(help="Run a system health check to diagnose setup issues.")
def doctor() -> None:
    _exit_if_failed(run_doctor())


if __name__ == "__main__":
    app()
