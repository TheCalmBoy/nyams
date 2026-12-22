"""Dashboard autostart: systemd user unit + ensure-up on `nyams start`.

Leaf module (stdlib + config/envfile only) so importing it never pulls
rich/typer/requests into the dashboard or CLI start path.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path

from .config import INSTALL_PATH, load_config, settings

UNIT_NAME = "nyams-dashboard.service"


def unit_path() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME", "")
    base = xdg if xdg and Path(xdg).is_absolute() else str(Path.home() / ".config")
    return Path(base) / "systemd" / "user" / UNIT_NAME


def resolve_exe() -> str | None:
    argv0 = sys.argv[0] if sys.argv else ""
    candidates: list[str] = []
    if argv0:
        p = Path(argv0)
        if "/" in argv0:
            candidates.append(str(p if p.is_absolute() else Path.cwd() / p))
        else:
            found = shutil.which(argv0)
            if found:
                candidates.append(found)
    found = shutil.which("nyams")
    if found:
        candidates.append(found)
    for cand in candidates:
        path = Path(cand)
        if path.name.startswith("nyams") and path.is_file() and os.access(path, os.X_OK):
            return str(path.absolute())
    return None


def render_unit(exe: str) -> str:
    if any(ord(c) < 32 or ord(c) == 127 or c in "\"'\\" for c in exe):
        raise ValueError("nyams executable path contains characters systemd rejects")
    quoted = exe.replace("%", "%%")
    if any(c.isspace() for c in quoted) or '"' in quoted or "\\" in quoted:
        quoted = '"' + quoted.replace("\\", "\\\\").replace('"', '\\"') + '"'
    return (
        "[Unit]\nDescription=NYAMS dashboard\n"
        "StartLimitIntervalSec=60\nStartLimitBurst=5\n\n"
        "[Service]\nType=simple\n"
        f"ExecStart={quoted} dashboard --no-browser\n"
        "Environment=PYTHONUNBUFFERED=1\nRestart=on-failure\nRestartSec=2\n\n"
        "[Install]\nWantedBy=default.target\n"
    )


def _set_flag(enabled: bool) -> None:
    from .envfile import _atomic_write, _env_content

    env_file = INSTALL_PATH / ".env"
    INSTALL_PATH.mkdir(parents=True, exist_ok=True)
    if env_file.exists() and not env_file.is_symlink():
        settings.update(load_config(env_file=env_file))
    settings["NYAMS_DASHBOARD_AUTOSTART"] = enabled
    existing = env_file.read_text(encoding="utf-8") if env_file.exists() else ""
    _atomic_write(env_file, _env_content(settings, existing), 0o600)


def _systemctl(*args: str) -> subprocess.CompletedProcess[str] | None:
    if not shutil.which("systemctl"):
        return None
    try:
        return subprocess.run(["systemctl", "--user", *args],
                              capture_output=True, text=True, timeout=30, check=False)
    except (OSError, subprocess.SubprocessError):
        return None


def install_autostart() -> bool:
    exe = resolve_exe()
    if not exe:
        print("Could not locate the nyams executable; run this via the installed `nyams` command.")
        return False
    unit = unit_path()
    env_file = INSTALL_PATH / ".env"
    if env_file.is_symlink():
        print("~/.config/nyams/.env is a symlink; replace it with a regular "
              "file (chmod 600) before enabling autostart.")
        return False
    if unit.is_symlink():
        print(f"{unit} is a symlink (masked or linked unit); "
              "unmask/remove it first: systemctl --user unmask nyams-dashboard")
        return False
    try:
        content = render_unit(exe)
        changed = not unit.exists() or unit.read_text(encoding="utf-8") != content
    except (ValueError, OSError, UnicodeDecodeError) as exc:
        print(f"Could not prepare autostart unit: {exc}")
        return False
    if changed:
        from .envfile import _atomic_write
        unit.parent.mkdir(parents=True, exist_ok=True)
        _atomic_write(unit, content, 0o644)
    _set_flag(True)
    reload_result = _systemctl("daemon-reload")
    if reload_result is None or reload_result.returncode:
        print("Dashboard autostart flag set. No systemd here: dashboard starts "
              "detached on `nyams start`, but not at login/boot.")
        return True
    if changed:
        enable_result = _systemctl("enable", UNIT_NAME)
        result = _systemctl("restart", UNIT_NAME)
        if enable_result is not None and enable_result.returncode:
            result = enable_result
    else:
        result = _systemctl("enable", "--now", UNIT_NAME)
    if result is not None and result.returncode:
        print(f"Unit installed but systemctl failed: {(result.stderr or result.stdout).strip()}")
        print(f"Check: systemctl --user status {UNIT_NAME}")
        return False
    print(f"NYAMS dashboard autostart enabled ({unit}).")
    print(f"Dashboard: {dashboard_url()}  (starts at login; at boot too if "
          "linger is enabled: sudo loginctl enable-linger \"$USER\")")
    return True


def uninstall_autostart() -> bool:
    env_file = INSTALL_PATH / ".env"
    if env_file.is_symlink():
        print("~/.config/nyams/.env is a symlink; replace it with a regular "
              "file (chmod 600) before disabling autostart.")
        return False
    _systemctl("disable", "--now", UNIT_NAME)
    unit = unit_path()
    try:
        unit.unlink()
    except FileNotFoundError:
        pass
    _systemctl("daemon-reload")
    _set_flag(False)
    print("NYAMS dashboard autostart disabled.")
    return True


def dashboard_url() -> str:
    try:
        port = int(settings.get("NYAMS_DASHBOARD_PORT") or 8765)
    except (TypeError, ValueError):
        port = 8765
    return f"http://127.0.0.1:{port}/"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # type: ignore[override]
        return None


def probe_dashboard(timeout: float = 1.5) -> bool:
    try:
        opener = urllib.request.build_opener(_NoRedirect())
        with opener.open(dashboard_url() + "login", timeout=timeout) as resp:
            return resp.status == 200 and b"NYAMS" in resp.read(8192)
    except Exception:
        return False


def ensure_dashboard_running() -> None:
    """Best-effort: never fail `nyams start` over the dashboard."""
    try:
        env_file = INSTALL_PATH / ".env"
        if env_file.exists() and not env_file.is_symlink():
            settings.update(load_config(env_file=env_file))
        if not settings.get("NYAMS_DASHBOARD_AUTOSTART"):
            return
        if probe_dashboard():
            print(f"NYAMS dashboard: {dashboard_url()} (already running)")
            return
        if unit_path().exists() and shutil.which("systemctl"):
            result = _systemctl("start", UNIT_NAME)
            if result is not None and result.returncode == 0:
                import time as _time
                for _ in range(10):
                    if probe_dashboard():
                        break
                    _time.sleep(0.3)
                print(f"NYAMS dashboard: {dashboard_url()}"
                      + ("" if probe_dashboard() else " (not answering yet; check systemctl --user status nyams-dashboard)"))
                return
            print(f"Warning: could not start dashboard unit; check "
                  f"`systemctl --user status {UNIT_NAME}`")
            return
        exe = resolve_exe()
        if not exe:
            print("Warning: dashboard autostart is on but nyams executable not found.")
            return
        INSTALL_PATH.mkdir(parents=True, exist_ok=True)
        log_path = INSTALL_PATH / "dashboard.log"
        if log_path.is_symlink():
            print("Warning: dashboard.log is a symlink; refusing to write through it.")
            return
        fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        log = os.fdopen(fd, "ab")
        subprocess.Popen([exe, "dashboard", "--no-browser"],
                         stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                         start_new_session=True)
        print(f"NYAMS dashboard: {dashboard_url()} (started detached)")
    except Exception as exc:  # noqa: BLE001 - start must not fail over dashboard
        print(f"Warning: dashboard autostart failed: {exc}")
