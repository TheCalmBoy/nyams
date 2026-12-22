"""Light entry point: `nyams dashboard` must not import typer/rich/requests.

The dashboard is a stdlib HTTP server; routing it through the full
Typer CLI cost ~50MB RSS on user machines. Only the dashboard command
is parsed here; everything else delegates to nyams.main:app unchanged.
"""
from __future__ import annotations

import sys


def main() -> None:
    argv = sys.argv[1:]
    if argv and argv[0] == "dashboard":
        _dashboard(argv[1:])
        return
    from .main import app
    app()


def _dashboard(args: list[str]) -> None:
    port: int | None = None
    open_browser = True
    install_auto = uninstall_auto = False
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--port" and i + 1 < len(args):
            i += 1
            try:
                port = int(args[i])
            except ValueError:
                print(f"Invalid --port value: {args[i]}")
                raise SystemExit(2) from None
        elif arg.startswith("--port="):
            try:
                port = int(arg.split("=", 1)[1])
            except ValueError:
                print(f"Invalid --port value: {arg}")
                raise SystemExit(2) from None
        elif arg == "--no-browser":
            open_browser = False
        elif arg == "--open-browser":
            open_browser = True
        elif arg == "--install-autostart":
            install_auto = True
        elif arg == "--uninstall-autostart":
            uninstall_auto = True
        elif arg in ("--help", "-h"):
            print("Usage: nyams dashboard [--port PORT] [--open-browser|--no-browser] "
                  "[--install-autostart|--uninstall-autostart]")
            return
        else:
            print(f"Unknown dashboard option: {arg}")
            raise SystemExit(2)
        i += 1
    if port is not None and not 1 <= port <= 65535:
        print(f"Invalid --port value: {port} (must be 1-65535)")
        raise SystemExit(2)
    if install_auto and uninstall_auto:
        print("Choose only one of --install-autostart / --uninstall-autostart.")
        raise SystemExit(2)
    if (install_auto or uninstall_auto) and port is not None:
        print("Set NYAMS_DASHBOARD_PORT in ~/.config/nyams/.env; the autostart "
              "unit follows .env, it does not bake in a port.")
        raise SystemExit(2)
    if install_auto or uninstall_auto:
        from .autostart import install_autostart, uninstall_autostart
        ok = install_autostart() if install_auto else uninstall_autostart()
        raise SystemExit(0 if ok else 1)
    from .management import serve_dashboard
    serve_dashboard(port=port, open_browser=open_browser)
