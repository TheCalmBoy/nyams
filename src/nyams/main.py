from typing import Any

import typer

from .config import INSTALL_PATH, settings

# Heavy command modules (containers/doctor/integrations/utils/vpn ->
# rich/requests) import lazily inside each command so `nyams dashboard`
# and --help stay light. Names are resolved via module __getattr__ for
# backwards-compatible `from nyams.main import start_containers` etc.
_LAZY = {
    "destroy_containers": ".containers", "recycle_containers": ".containers",
    "remove_containers": ".containers", "restart_containers": ".containers",
    "show_logs": ".containers", "show_status": ".containers",
    "start_containers": ".containers", "stop_containers": ".containers",
    "update_containers": ".containers", "run_doctor": ".doctor",
    "register_external_prowlarr": ".integrations",
    "serve_dashboard": ".management", "backup_data": ".utils",
    "list_backups": ".utils", "restore_data": ".utils",
    "verify_backup": ".utils", "vpn_check": ".vpn",
}

def __getattr__(name: str) -> Any:
    if name == "__version__":
        from . import __version__
        return __version__
    if name in _LAZY:
        import importlib
        mod = importlib.import_module(_LAZY[name], __package__)
        attr = "check_vpn" if name == "vpn_check" else name
        return getattr(mod, attr)
    raise AttributeError(name)

def _lazy(name: str) -> Any:
    if name in globals():
        return globals()[name]
    return __getattr__(name)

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
        from . import __version__
        typer.echo(f"NYAMS version: {__version__}")
        raise typer.Exit()


def get_service_names(ctx: typer.Context, incomplete: str) -> list[str]:
    """Autocompletion for service names from the compose file."""
    compose_file: Any = INSTALL_PATH / "podman-compose.yml"
    if not compose_file.exists():
        return []
    try:
        with open(compose_file) as f:
            import yaml
            data: dict[str, Any] = yaml.safe_load(f) or {}
        services: list[str] = list((data.get("services") or {}).keys())
        return sorted(s for s in services if s.startswith(incomplete))
    except Exception:
        return []


def _warn_drift() -> None:
    try:
        compose = INSTALL_PATH / "podman-compose.yml"
        if not compose.exists():
            return
        import yaml

        from .doctor import compose_drift
        data = yaml.safe_load(compose.read_text()) or {}
        for check, detail in compose_drift(data, settings):
            typer.echo(f"Warning ({check}): {detail}")
    except Exception:
        pass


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
        if not _lazy("start_containers")():
            typer.echo("Warning: containers failed to start; opening dashboard anyway.")
    else:
        INSTALL_PATH.mkdir(parents=True, exist_ok=True)

    # First launch opens the dashboard before configuration; later launches
    # bring the saved stack up and open the same panel.
    _lazy("serve_dashboard")()


@app.command(help="Open the NYAMS setup and management dashboard.")
def install() -> None:
    compose_file = INSTALL_PATH / "podman-compose.yml"
    if compose_file.exists():
        if not _lazy("start_containers")():
            typer.echo("Warning: containers failed to start; opening dashboard anyway.")
    else:
        INSTALL_PATH.mkdir(parents=True, exist_ok=True)
    typer.echo("Opening the NYAMS setup and management dashboard. Press Ctrl+C to close it.")
    _lazy("serve_dashboard")()


@app.command(help="Open the NYAMS browser dashboard.")
def dashboard(
    port: int | None = typer.Option(None, "--port", min=1, max=65535, help="Dashboard port (default: NYAMS_DASHBOARD_PORT or 8765)."),
    open_browser: bool = typer.Option(True, "--open-browser/--no-browser", help="Open the dashboard in your browser."),
    install_autostart: bool = typer.Option(False, "--install-autostart", help="Install+enable systemd user unit so dashboard autostarts at login."),
    uninstall_autostart: bool = typer.Option(False, "--uninstall-autostart", help="Disable+remove dashboard autostart unit."),
) -> None:
    if install_autostart and uninstall_autostart:
        typer.echo("Choose only one of --install-autostart / --uninstall-autostart.")
        raise typer.Exit(code=2)
    if (install_autostart or uninstall_autostart) and port is not None:
        typer.echo("Set NYAMS_DASHBOARD_PORT in ~/.config/nyams/.env; the unit follows .env.")
        raise typer.Exit(code=2)
    if install_autostart or uninstall_autostart:
        from .autostart import install_autostart as _install
        from .autostart import uninstall_autostart as _uninstall
        _exit_if_failed(_install() if install_autostart else _uninstall())
        return
    _lazy("serve_dashboard")(port=port, open_browser=open_browser)


@app.command(help="Register or update local apps in external Prowlarr.")
def sync_prowlarr() -> None:
    if not settings.get("PROWLARR_ENABLED", True) or settings.get("PROWLARR_MODE") != "external":
        typer.echo("Enable external Prowlarr in `nyams install` before syncing applications.")
        raise typer.Exit(code=1)
    _lazy("register_external_prowlarr")(settings)


@app.command(help="Start the media server containers.")
def start(
    services: list[str] = typer.Argument(
        None, help="Specific services to start", autocompletion=get_service_names
    ),
) -> None:
    ok = _lazy("start_containers")(services)
    if ok and not services:
        _warn_drift()
    if ok and not services:
        try:
            from .autostart import ensure_dashboard_running
            ensure_dashboard_running()
        except Exception:
            pass
    _exit_if_failed(ok)


@app.command(help="Stop the media server containers.")
def stop(
    services: list[str] = typer.Argument(
        None, help="Specific services to stop", autocompletion=get_service_names
    ),
) -> None:
    _exit_if_failed(_lazy("stop_containers")(services))


@app.command(help="Restart the media server containers.")
def restart(
    services: list[str] = typer.Argument(
        None, help="Specific services to restart", autocompletion=get_service_names
    ),
) -> None:
    ok = _lazy("restart_containers")(services)
    if ok and not services:
        _warn_drift()
    if ok and not services:
        try:
            from .autostart import ensure_dashboard_running
            ensure_dashboard_running()
        except Exception:
            pass
    _exit_if_failed(ok)


@app.command(help="Remove all containers and networks (data is preserved).")
def remove() -> None:
    _exit_if_failed(_lazy("remove_containers")())


@app.command(help="Destroy all containers, networks, AND VOLUMES (DATA LOSS!).")
def destroy() -> None:
    _exit_if_failed(_lazy("destroy_containers")())


@app.command(help="Show the current status of all services.")
def status(
    services: list[str] = typer.Argument(
        None, help="Specific services to check", autocompletion=get_service_names
    ),
) -> None:
    _exit_if_failed(_lazy("show_status")(services))


@app.command(help="Stop, destroy, and recreate containers.")
def recycle(
    services: list[str] = typer.Argument(
        None, help="Specific services to recycle", autocompletion=get_service_names
    ),
) -> None:
    _exit_if_failed(_lazy("recycle_containers")(services))


@app.command(name="check-vpn", help="Verify if the VPN is correctly masking your IP.")
def check_vpn() -> None:
    _exit_if_failed(_lazy("vpn_check")())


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
        _exit_if_failed(_lazy("verify_backup")(verify))
    elif list_only:
        _exit_if_failed(_lazy("list_backups")(destination))
    else:
        _exit_if_failed(_lazy("backup_data")(destination, media))


@app.command(help="Restore your configuration and data from a backup archive.")
def restore(
    backup_file: str = typer.Argument(..., help="Path to the backup file to restore"),
) -> None:
    _exit_if_failed(_lazy("restore_data")(backup_file))


@app.command(help="Pull the latest images and restart containers.")
def update(
    services: list[str] = typer.Argument(
        None, help="Specific services to update", autocompletion=get_service_names
    ),
) -> None:
    _exit_if_failed(_lazy("update_containers")(services))


@app.command(help="Show logs for a specific service.")
def logs(
    service: str = typer.Argument(
        ...,
        help="The name of the service to show logs for",
        autocompletion=get_service_names,
    ),
) -> None:
    _exit_if_failed(_lazy("show_logs")(service))


@app.command(help="Run a system health check to diagnose setup issues.")
def doctor() -> None:
    _exit_if_failed(_lazy("run_doctor")())


if __name__ == "__main__":
    app()
