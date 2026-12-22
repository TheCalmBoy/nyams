import os
import re
import secrets
import stat
import tempfile
import shutil
import subprocess
from urllib.parse import urlsplit
from pathlib import Path
from typing import Any

import yaml
from rich.console import Console
from rich.prompt import Confirm

from .config import INSTALL_PATH, IS_LINUX, IS_WINDOWS, OS, settings
from .wizard import CONTAINER_NAME_RE, run_setup_wizard, validate_custom_services

console: Console = Console()

WATCHTOWER_WARNING = (
    "Watchtower is enabled: it holds the Podman socket (equivalent to "
    "control of your rootless containers) and will auto-update "
    "NYAMS-labelled services. It is scoped to NYAMS services only "
    "(Gluetun excluded), but unattended updates can still break a "
    "working stack."
)


def _atomic_write(path: Path, content: str, mode: int = 0o600) -> None:
    """Write atomically with `mode`, refusing to follow a symlinked target."""
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        existing = os.lstat(path)
    except FileNotFoundError:
        existing = None
    if existing is not None and stat.S_ISLNK(existing.st_mode):
        raise ValueError(f"Refusing to write through symlinked file: {path}")
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".", suffix=".tmp")
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as tmp:
            tmp.write(content)
            tmp.flush()
            os.fsync(tmp.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    try:
        dir_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass


def _quote_env_value(value: str) -> str:
    """Quote a .env value so dotenv and podman-compose read it back exactly.

    "$" is doubled: podman-compose interpolation collapses "$$" to a
    literal "$" in containers, and config.load_config undoes the doubling.
    "${...}" cannot be represented safely in either parser, so reject it.
    """
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError("Configuration values may not contain control characters or newlines.")
    if "${" in value:
        raise ValueError("Configuration values may not contain '${...}'.")
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("$", "$$")
    return f'"{escaped}"'


def _env_content(config: dict[str, Any], existing_text: str) -> str:
    """Render .env, preserving unknown keys/comments already in the file."""
    lines: list[str] = []
    for key, value in config.items():
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", str(key)):
            continue
        if key in ("VPN_PORT_FORWARDING", "PORT_FORWARDING"):
            rendered = "on" if value else "off"
        elif isinstance(value, bool):
            rendered = "true" if value else "false"
        elif isinstance(value, Path):
            rendered = value.as_posix()
        else:
            rendered = str(value)
        lines.append(f"{key}={_quote_env_value(rendered)}")
    known = set(config)
    for line in existing_text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            lines.append(line)
            continue
        match = re.match(r"(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=", stripped)
        if match and match.group(1) not in known:
            lines.append(line)
    return "\n".join(lines) + "\n"


def ensure_admin_password(config: dict[str, Any]) -> str:
    """Generate the per-install admin password once; keep a user-set one."""
    current = str(config.get("NYAMS_ADMIN_PASSWORD") or "")
    if not current or current == "changeme":
        current = secrets.token_urlsafe(24)
        config["NYAMS_ADMIN_PASSWORD"] = current
    config.setdefault("NYAMS_ADMIN_USERNAME", "admin")
    if not config.get("NYAMS_ADMIN_USERNAME"):
        config["NYAMS_ADMIN_USERNAME"] = "admin"
    return current



class Installer:
    def __init__(self) -> None:
        self.os: str = OS
        self.is_linux: bool = IS_LINUX
        self.is_windows: bool = IS_WINDOWS
        self.install_path: Path = INSTALL_PATH

        if not self.is_linux and not self.is_windows:
            console.print(
                f"[yellow]Warning: Unsupported OS '{self.os}' detected. Defaulting to Windows settings.[/yellow]"
            )

        # Use the global settings but keep a local reference we can modify during run()
        # before saving back to .env
        self.config: dict[str, Any] = settings.copy()
        self.custom_services_yaml = ""
        self.custom_services: dict[str, Any] = {}

    @staticmethod
    def form_bool(value: Any) -> bool:
        """Read a checkbox value from the browser form."""
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in {"true", "1", "yes", "on"}

    @staticmethod
    def clean_http_url(value: Any, label: str, required: bool = False) -> str:
        """Validate an HTTP(S) URL, including an optional path prefix."""
        url = str(value or "").strip()
        if not url and not required:
            return ""
        try:
            parsed = urlsplit(url)
        except ValueError as exc:
            raise ValueError(f"{label} is not a valid URL") from exc
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.netloc
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError(f"{label} must be a full HTTP(S) URL without credentials or query parameters")
        return url.rstrip("/")

    def apply_wizard_config(self, submitted: dict[str, Any]) -> None:
        """Validate and apply values from the local browser setup wizard."""
        try:
            puid = int(submitted.get("PUID", self.config["PUID"]))
            pgid = int(submitted.get("PGID", self.config["PGID"]))
        except (TypeError, ValueError) as exc:
            raise ValueError("PUID and PGID must be whole numbers") from exc
        if puid < 0 or pgid < 0:
            raise ValueError("PUID and PGID cannot be negative")
        self.config["PUID"] = puid
        self.config["PGID"] = pgid

        timezone = str(submitted.get("TZ", "")).strip()
        if not timezone:
            raise ValueError("Timezone is required")
        self.config["TZ"] = timezone

        media_service = str(submitted.get("MEDIA_SERVICE", "")).strip().lower()
        if media_service not in {"jellyfin", "emby", "plex", "silo"}:
            raise ValueError("Choose Jellyfin, Emby, Plex, or Silo")
        self.config["MEDIA_SERVICE"] = media_service
        mode_keys = {
            "MEDIA_SERVER": ("MEDIA_SERVER_ENABLED", "MEDIA_SERVER_MODE", "MEDIA_SERVER_EXTERNAL_URL", ()),
            "SONARR": ("SONARR_ENABLED", "SONARR_MODE", "SONARR_EXTERNAL_URL", ("SONARR_EXTERNAL_API_KEY",)),
            "RADARR": ("RADARR_ENABLED", "RADARR_MODE", "RADARR_EXTERNAL_URL", ("RADARR_EXTERNAL_API_KEY",)),
            "LIDARR": ("LIDARR_ENABLED", "LIDARR_MODE", "LIDARR_EXTERNAL_URL", ("LIDARR_EXTERNAL_API_KEY",)),
            "BAZARR": ("BAZARR_ENABLED", "BAZARR_MODE", "BAZARR_EXTERNAL_URL", ("BAZARR_EXTERNAL_API_KEY",)),
            "QBITTORRENT": ("QBITTORRENT_ENABLED", "QBITTORRENT_MODE", "QBITTORRENT_EXTERNAL_URL", ("QBITTORRENT_EXTERNAL_USERNAME", "QBITTORRENT_EXTERNAL_PASSWORD")),
            "SABNZBD": ("SABNZBD_ENABLED", "SABNZBD_MODE", "SABNZBD_EXTERNAL_URL", ("SABNZBD_API_KEY",)),
            "FLARESOLVERR": ("FLARESOLVERR_ENABLED", "FLARESOLVERR_MODE", "FLARESOLVERR_EXTERNAL_URL", ()),
        }
        for mode_name, (enabled_key, mode_key, url_key, credential_keys) in mode_keys.items():
            self.config[enabled_key] = self.form_bool(submitted.get(enabled_key, True))
            mode = str(submitted.get(mode_key, "local")).strip().lower()
            if mode not in {"local", "external"}:
                raise ValueError(f"Choose local or external for {mode_name.title()}")
            self.config[mode_key] = mode
            self.config[url_key] = str(submitted.get(url_key, "")).strip()
            for credential_key in credential_keys:
                value = str(submitted.get(credential_key, "")).strip()
                if value:
                    self.config[credential_key] = value
        self.config["QBITTORRENT_LOCAL_ENABLED"] = (
            self.config["QBITTORRENT_ENABLED"]
            and self.config["QBITTORRENT_MODE"] == "local"
        )
        remote_download_path = str(
            submitted.get("QBITTORRENT_EXTERNAL_REMOTE_PATH", "")
        ).strip()
        self.config["QBITTORRENT_EXTERNAL_REMOTE_PATH"] = remote_download_path
        local_download_path = str(
            submitted.get("QBITTORRENT_EXTERNAL_LOCAL_PATH", "")
        ).strip()
        self.config["QBITTORRENT_EXTERNAL_LOCAL_PATH"] = local_download_path
        if (
            self.config["QBITTORRENT_ENABLED"]
            and self.config["QBITTORRENT_MODE"] == "external"
            and not remote_download_path
        ):
            raise ValueError(
                "External qBittorrent needs its download path for Sonarr/Radarr path mapping"
            )
        if self.config["QBITTORRENT_ENABLED"] and self.config["QBITTORRENT_MODE"] == "external":
            local_path = Path(local_download_path).expanduser()
            if not local_download_path or not local_path.is_dir():
                raise ValueError(
                    "External qBittorrent needs a local download folder that exists on this computer"
                )
            self.config["QBITTORRENT_EXTERNAL_LOCAL_PATH"] = str(local_path.resolve())

        self.custom_services_yaml = str(submitted.get("CUSTOM_SERVICES_YAML", ""))
        self.custom_services = submitted.get("CUSTOM_SERVICES", {})
        if self.is_windows:
            self.config["MEDIA_DIRECTORY"] = INSTALL_PATH / "media"
        else:
            media_directory = str(submitted.get("MEDIA_DIRECTORY", "")).strip()
            if not media_directory:
                raise ValueError("Media directory is required")
            media_path = Path(media_directory).expanduser()
            if media_service == "silo" and not media_path.is_absolute():
                raise ValueError("Silo requires an absolute media directory path")
            self.config["MEDIA_DIRECTORY"] = media_path

        prowlarr_mode = str(submitted.get("PROWLARR_MODE", "local")).strip().lower()
        self.config["PROWLARR_ENABLED"] = self.form_bool(submitted.get("PROWLARR_ENABLED", True))
        if prowlarr_mode not in {"local", "external"}:
            raise ValueError("Choose local or external Prowlarr")
        self.config["PROWLARR_MODE"] = prowlarr_mode
        if self.config["PROWLARR_ENABLED"] and prowlarr_mode == "external":
            self.config["EXTERNAL_PROWLARR_URL"] = self.clean_http_url(
                submitted.get("EXTERNAL_PROWLARR_URL"), "Prowlarr URL", required=True
            )
            api_key = str(submitted.get("EXTERNAL_PROWLARR_API_KEY", "")).strip()
            if api_key:
                self.config["EXTERNAL_PROWLARR_API_KEY"] = api_key
            if not self.config.get("EXTERNAL_PROWLARR_API_KEY"):
                raise ValueError("Enter the external Prowlarr API key")
            for service in ("SONARR", "RADARR", "LIDARR"):
                key = f"{service}_PROWLARR_URL"
                if not self.config.get(f"{service}_ENABLED", True):
                    self.config[key] = ""
                    continue
                self.config[key] = self.clean_http_url(
                    submitted.get(key),
                    f"{service.title()} URL",
                    required=service == "SONARR",
                )

        self.config["WATCHTOWER_ENABLED"] = self.form_bool(
            submitted.get("WATCHTOWER_ENABLED", False)
        )
        if self.config["WATCHTOWER_ENABLED"]:
            console.print(f"[yellow]{WATCHTOWER_WARNING}[/yellow]")
        for key in ("SEERR_ENABLED", "UNPACKERR_ENABLED", "RECYCLARR_ENABLED"):
            self.config[key] = self.form_bool(submitted.get(key, False))

        use_vpn = self.form_bool(submitted.get("USE_VPN", False))
        self.config["USE_VPN"] = use_vpn
        vpn_type = str(submitted.get("VPN_TYPE", "openvpn")).strip().lower()
        if vpn_type not in {"openvpn", "wireguard"}:
            raise ValueError("VPN type must be OpenVPN or WireGuard")
        self.config["VPN_TYPE"] = vpn_type
        vpn_service = str(submitted.get("VPN_SERVICE", "")).strip()
        if use_vpn and not vpn_service:
            raise ValueError("VPN provider is required when VPN routing is enabled")
        self.config["VPN_SERVICE"] = vpn_service
        for secret_name in ("VPN_PASSWORD", "WIREGUARD_PRIVATE_KEY"):
            secret_value = str(submitted.get(secret_name, "")).strip()
            if secret_value:
                self.config[secret_name] = secret_value
        if use_vpn and vpn_type == "openvpn":
            self.config["VPN_USER"] = str(submitted.get("VPN_USER", "")).strip()
            if not self.config["VPN_USER"] or not self.config.get("VPN_PASSWORD"):
                raise ValueError("OpenVPN username and password are required")
            self.config["WIREGUARD_PRIVATE_KEY"] = ""
        elif use_vpn and vpn_type == "wireguard":
            if not self.config.get("WIREGUARD_PRIVATE_KEY"):
                raise ValueError("WireGuard private key is required")
            self.config["VPN_USER"] = ""
            self.config["VPN_PASSWORD"] = ""

        port_forwarding = use_vpn and self.form_bool(
            submitted.get("VPN_PORT_FORWARDING", False)
        )
        self.config["VPN_PORT_FORWARDING"] = port_forwarding
        self.config["PORT_FORWARDING"] = port_forwarding
        port_forwarding_provider = str(
            submitted.get("VPN_PORT_FORWARDING_PROVIDER", "")
        ).strip()
        if port_forwarding and not port_forwarding_provider:
            raise ValueError("Port-forwarding provider is required when port forwarding is enabled")
        self.config["VPN_PORT_FORWARDING_PROVIDER"] = port_forwarding_provider
        self.config["USE_PROWLARR_VPN"] = (
            use_vpn
            and self.config["PROWLARR_ENABLED"]
            and prowlarr_mode == "local"
            and self.form_bool(submitted.get("USE_PROWLARR_VPN", False))
        )

        self.config["INSTALL_DIRECTORY"] = self.install_path
        if self.is_linux:
            # The socket belongs to the real invoking user, not the
            # (possibly edited) PUID field; never preserve a stale path.
            real_uid = os.getuid()
            self.config["PODMAN_SOCK"] = (
                "/run/podman/podman.sock"
                if real_uid == 0
                else f"/run/user/{real_uid}/podman/podman.sock"
            )
        else:
            self.config["PODMAN_SOCK"] = r"//./pipe/podman-machine-default"

        ensure_admin_password(self.config)
        for key in ["SONARR_API_KEY", "RADARR_API_KEY", "BAZARR_API_KEY", "LIDARR_API_KEY"]:
            if not self.config[key]:
                self.config[key] = secrets.token_hex(16)
        if prowlarr_mode == "local" and not self.config["PROWLARR_API_KEY"]:
            self.config["PROWLARR_API_KEY"] = secrets.token_hex(16)
        if media_service == "silo" and not self.config.get("SILO_SECRET_KEY"):
            self.config["SILO_SECRET_KEY"] = secrets.token_urlsafe(48)
        if self.config["RECYCLARR_ENABLED"] and not self.config.get("RECYCLARR_API_KEY"):
            self.config["RECYCLARR_API_KEY"] = secrets.token_hex(32)

        for app in ("SONARR", "RADARR", "LIDARR"):
            if not self.config.get(f"{app}_ENABLED"):
                unpack_url = unpack_key = ""
            elif self.config.get(f"{app}_MODE") == "external":
                unpack_url = self.config.get(f"{app}_EXTERNAL_URL", "")
                unpack_key = self.config.get(f"{app}_EXTERNAL_API_KEY", "")
            else:
                port = {"SONARR": 8989, "RADARR": 7878, "LIDARR": 8686}[app]
                unpack_url = f"http://{app.lower()}:{port}"
                unpack_key = self.config.get(f"{app}_API_KEY", "")
            self.config[f"UN_{app}_0_URL"] = unpack_url
            self.config[f"UN_{app}_0_API_KEY"] = unpack_key
            self.config[f"UN_{app}_0_PATHS_0"] = "/data/downloads"

    def install_podman(self) -> bool:
        """Install Podman and podman-compose with the available package manager."""
        if self.is_linux:
            try:
                with console.status(
                    "[yellow]Attempting to install Podman and Podman Compose...[/yellow]"
                ):
                    if shutil.which("pacman"):
                        subprocess.run(
                            ["sudo", "pacman", "-S", "--needed", "podman", "podman-compose"],
                            check=True,
                        )
                    elif shutil.which("apt-get"):
                        subprocess.run(["sudo", "apt-get", "update"], check=True)
                        subprocess.run(
                            ["sudo", "apt-get", "install", "-y", "podman", "podman-compose"],
                            check=True,
                        )
                    elif shutil.which("dnf"):
                        subprocess.run(
                            ["sudo", "dnf", "install", "-y", "podman", "podman-compose"],
                            check=True,
                        )
                    elif shutil.which("zypper"):
                        subprocess.run(
                            ["sudo", "zypper", "--non-interactive", "install", "podman", "podman-compose"],
                            check=True,
                        )
                    else:
                        console.print(
                            "[yellow]No supported package manager found. Install podman and podman-compose manually.[/yellow]"
                        )
                        return False
                console.print("[green]Podman and podman-compose installed successfully![/green]")
                return True
            except Exception:
                console.print(
                    "[red]Failed to install Podman automatically. Please install podman and podman-compose manually.[/red]"
                )
                return False
        elif self.is_windows:
            try:
                with console.status(
                    "[yellow]Attempting to install Podman via winget...[/yellow]"
                ):
                    subprocess.run(
                        [
                            "winget",
                            "install",
                            "-e",
                            "--id",
                            "RedHat.Podman",
                            "--accept-source-agreements",
                            "--accept-package-agreements",
                            "--silent",
                        ],
                        check=True,
                        capture_output=True,
                    )
                console.print(
                    "[green]Podman installation started! Please follow the installer prompts.[/green]"
                )
                return True
            except (subprocess.CalledProcessError, FileNotFoundError):
                console.print(
                    "[red]winget not found or installation failed. Please install Podman manually: https://podman-desktop.io/[/red]"
                )
                return False
        else:
            console.print(f"[red]Auto-installation not supported for {self.os}.[/red]")
        return False

    def check_windows_virtualization(self) -> bool:
        """Check if WSL or Hyper-V is enabled on Windows."""
        if not self.is_windows:
            return True

        with console.status("[bold blue]Checking Windows Virtualization features..."):
            # Check for WSL
            wsl_installed = shutil.which("wsl.exe") is not None

            # Check for Hyper-V (Virtual Machine Management Service)
            hyperv_enabled = False
            try:
                # Attempt to check for the Hyper-V service
                result = subprocess.run(
                    [
                        "powershell",
                        "-Command",
                        "Get-Service -Name vmms -ErrorAction SilentlyContinue",
                    ],
                    capture_output=True,
                    text=True,
                )
                if result.returncode == 0 and "Running" in result.stdout:
                    hyperv_enabled = True
            except Exception:
                pass

        if not wsl_installed and not hyperv_enabled:
            console.print(
                "[yellow]Warning: Neither WSL nor Hyper-V appears to be fully enabled.[/yellow]"
            )
            console.print(
                "[yellow]Podman requires one of these to function on Windows.[/yellow]"
            )
            if Confirm.ask(
                "WSL is a required dependency. Would you like to attempt to install it?",
                default=True,
            ):
                try:
                    with console.status(
                        "[yellow]Attempting to install WSL...[/yellow]"
                    ):
                        subprocess.run(["wsl", "--install"], check=True)
                    console.print(
                        "[green]WSL installation initiated! You will likely need to restart your computer to complete the setup.[/green]"
                    )
                    return True
                except (subprocess.CalledProcessError, FileNotFoundError):
                    console.print(
                        "[red]Failed to install WSL automatically. Please run 'wsl --install' in an Administrator PowerShell window.[/red]"
                    )
                    return False

            return False

        if wsl_installed:
            console.print("[green]WSL detected![/green]")
        elif hyperv_enabled:
            console.print("[green]Hyper-V detected![/green]")

        return True

    def ensure_podman_machine(self) -> bool:
        """Initialize and start Podman machine on Windows."""
        if not self.is_windows:
            return True

        try:
            # Check if any machine exists
            result = subprocess.run(
                ["podman", "machine", "list", "--format", "{{.Name}}"],
                capture_output=True,
                text=True,
                check=False,
            )

            if result.returncode != 0 or not result.stdout.strip():
                with console.status("[bold blue]Initializing Podman machine..."):
                    console.print(
                        "[yellow]No Podman machine found. Initializing...[/yellow]"
                    )
                    subprocess.run(["podman", "machine", "init"], check=True)

            # Check if machine is running
            result = subprocess.run(
                ["podman", "machine", "list", "--format", "{{.Running}}"],
                capture_output=True,
                text=True,
                check=False,
            )

            # If "true" is not in the output, start it
            if "true" not in result.stdout.lower():
                with console.status("[bold blue]Starting Podman machine..."):
                    console.print(
                        "[yellow]Podman machine is not running. Starting...[/yellow]"
                    )
                    subprocess.run(["podman", "machine", "start"], check=True)

            return True
        except subprocess.CalledProcessError as e:
            console.print(f"[red]Error managing Podman machine: {e}[/red]")
            return False
        except FileNotFoundError:
            return False

    def check_dependencies(self) -> bool:
        """Check if Podman and Podman-Compose are installed."""
        with console.status("[bold blue]Checking dependencies..."):
            podman_installed: bool = shutil.which("podman") is not None
            podman_compose_installed: bool = shutil.which("podman-compose") is not None

        if not podman_installed:
            console.print("[yellow]Podman is not installed.[/yellow]")
            if Confirm.ask(
                "Would you like to attempt to install Podman automatically?",
                default=True,
            ):
                if self.install_podman():
                    podman_installed = shutil.which("podman") is not None
                    podman_compose_installed = (
                        shutil.which("podman-compose") is not None
                    )
                    if not podman_installed:
                        console.print(
                            "[yellow]Podman was installed but is not yet in your PATH. You may need to restart your terminal to continue.[/yellow]"
                        )
                        return False
                else:
                    return False
            else:
                return False
        else:
            console.print("[green]Podman detected![/green]")

        if podman_compose_installed:
            console.print("[green]Podman-Compose detected![/green]")

        if self.is_windows:
            if not self.ensure_podman_machine():
                return False

        if not podman_compose_installed:
            console.print("[yellow]Podman-Compose is not installed.[/yellow]")
            if self.is_linux and shutil.which("pacman") and Confirm.ask(
                "Install podman-compose from the Arch repositories with pacman?",
                default=True,
            ):
                try:
                    subprocess.run(
                        ["sudo", "pacman", "-S", "--needed", "podman-compose"],
                        check=True,
                    )
                    podman_compose_installed = shutil.which("podman-compose") is not None
                except Exception:
                    console.print("[red]Failed to install podman-compose with pacman.[/red]")

            if not podman_compose_installed and Confirm.ask(
                "Would you like to install podman-compose with uv?", default=True
            ):
                try:
                    subprocess.run(["uv", "tool", "install", "podman-compose"], check=True)
                    podman_compose_installed = shutil.which("podman-compose") is not None
                except Exception:
                    console.print("[red]Failed to install podman-compose via uv.[/red]")

            if not podman_compose_installed:
                console.print(
                    "[red]Podman-Compose is required. Please install it manually.[/red]"
                )
                return False

        console.print("[green]Podman and Podman-Compose are available![/green]")
        return True

    def enable_podman_socket(self) -> None:
        """Enable the rootless API socket used by Watchtower on systemd Linux."""
        if not self.is_linux or self.config["PUID"] == 0:
            return

        if not shutil.which("systemctl"):
            console.print(
                "[yellow]systemctl was not found. Watchtower needs the Podman API socket; see the Arch setup notes in the README.[/yellow]"
            )
            return

        try:
            subprocess.run(
                ["systemctl", "--user", "enable", "--now", "podman.socket"],
                check=True,
                capture_output=True,
                text=True,
            )
            console.print("[green]Enabled the rootless Podman API socket for Watchtower.[/green]")
        except (subprocess.CalledProcessError, FileNotFoundError):
            console.print(
                "[yellow]Could not enable the rootless Podman API socket. Watchtower may not update containers until you run: systemctl --user enable --now podman.socket[/yellow]"
            )

    def get_user_info(self) -> tuple[int, int]:
        """Get PUID and PGID (for Linux)."""
        if self.is_linux:
            return os.getuid(), os.getgid()
        return 1000, 1000

    def run(self) -> bool:
        console.print("[bold green]Welcome to the NYAMS Installer![/bold green]")

        if self.is_windows:
            if not self.check_windows_virtualization():
                return False

        if not self.check_dependencies():
            return False

        # The browser wizard gathers configuration in one page. Nothing is saved
        # until the user submits a valid form.
        if not self.install_path.exists():
            self.install_path.mkdir(parents=True, exist_ok=True)
            if self.is_linux:
                try:
                    self.install_path.chmod(0o700)
                except OSError:
                    pass
            console.print(
                f"[blue]Created configuration directory at {self.install_path}[/blue]"
            )

        self.config["INSTALL_DIRECTORY"] = self.install_path
        browser_config = self.config.copy()
        browser_config["MEDIA_DIRECTORY"] = str(browser_config["MEDIA_DIRECTORY"])
        browser_config["INSTALL_DIRECTORY"] = str(self.install_path)
        browser_config["EXTERNAL_PROWLARR_API_KEY"] = ""
        browser_config["VPN_PASSWORD"] = ""
        browser_config["WIREGUARD_PRIVATE_KEY"] = ""
        browser_config["SILO_SECRET_KEY"] = ""
        browser_config["NYAMS_ADMIN_PASSWORD"] = ""
        browser_config["RECYCLARR_API_KEY"] = ""
        for secret_name in (
            "SONARR_EXTERNAL_API_KEY", "RADARR_EXTERNAL_API_KEY", "LIDARR_EXTERNAL_API_KEY",
            "BAZARR_EXTERNAL_API_KEY", "QBITTORRENT_EXTERNAL_PASSWORD", "SABNZBD_API_KEY",
            "RECYCLARR_API_KEY",
        ):
            browser_config[secret_name] = ""
        browser_config["CUSTOM_SERVICES_YAML"] = ""
        custom_services_path = self.install_path / "custom-services.yml"
        if custom_services_path.exists():
            self.custom_services_yaml = custom_services_path.read_text(encoding="utf-8")
            browser_config["CUSTOM_SERVICES_YAML"] = self.custom_services_yaml
        saved_secret_names = [
            "NYAMS_ADMIN_PASSWORD",
            "EXTERNAL_PROWLARR_API_KEY", "VPN_PASSWORD", "WIREGUARD_PRIVATE_KEY",
            "SONARR_EXTERNAL_API_KEY", "RADARR_EXTERNAL_API_KEY", "LIDARR_EXTERNAL_API_KEY",
            "BAZARR_EXTERNAL_API_KEY", "QBITTORRENT_EXTERNAL_PASSWORD", "SABNZBD_API_KEY",
            "RECYCLARR_API_KEY",
        ]
        browser_config["_saved_secrets"] = {
            name: bool(self.config.get(name)) for name in saved_secret_names
        }
        submitted = run_setup_wizard(browser_config)
        if submitted is None:
            console.print("[yellow]Setup cancelled; no configuration was saved.[/yellow]")
            return False

        try:
            self.apply_wizard_config(submitted)
        except ValueError as e:
            console.print(f"[red]Setup was not saved: {e}[/red]")
            return False

        if self.config.get("WATCHTOWER_ENABLED", False):
            console.print(f"[yellow]{WATCHTOWER_WARNING}[/yellow]")
            self.enable_podman_socket()

        # 7. Save Files & Create Directories
        try:
            self.save_files()
            self.create_directories()
        except (ValueError, OSError) as exc:
            console.print(f"[red]Setup was not saved: {exc}[/red]")
            return False
        settings.update(self.config)

        console.print(
            f"\n[bold green]NYAMS configured at {self.install_path}![/bold green]"
        )
        console.print(
            f"[bold green]Media directory set to {self.config['MEDIA_DIRECTORY']}[/bold green]"
        )
        if self.config["MEDIA_SERVICE"] == "silo":
            console.print(
                "[yellow]Silo is pre-release. Keep its generated secret key safe and back up Silo's data before updating.[/yellow]"
            )
            console.print("[bold green]Silo: http://localhost:8090[/bold green]")
        return True

    def save_files(self) -> None:
        """Validate everything, then atomically save .env/compose/scripts.

        Raises on any failure (callers must not report success). Nothing is
        written and no container is removed until all validation passes.
        """
        from importlib.resources import files

        with console.status("[blue]Saving configuration files..."):
            template_name: str = (
                "linux-podman-compose.yml"
                if self.is_linux
                else "windows-podman-compose.yml"
            )
            compose_path = self.install_path / "podman-compose.yml"
            previous_services: dict[str, Any] = {}
            if compose_path.exists() and not compose_path.is_symlink():
                previous_compose = yaml.safe_load(
                    compose_path.read_text(encoding="utf-8")
                ) or {}
                if isinstance(previous_compose, dict):
                    previous_services = previous_compose.get("services", {}) or {}

            ensure_admin_password(self.config)
            self.config.setdefault(
                "QBITTORRENT_LOCAL_ENABLED",
                bool(self.config.get("QBITTORRENT_ENABLED"))
                and self.config.get("QBITTORRENT_MODE") == "local",
            )

            # --- Validate custom services on EVERY save path (wizard,
            # dashboard toggle re-reading custom-services.yml, restore...).
            custom_services = validate_custom_services(
                self.custom_services,
                install_directory=self.install_path,
                media_directory=self.config.get("MEDIA_DIRECTORY"),
            )

            # --- Build compose fully in memory first.
            template_path: Any = files("nyams.templates").joinpath(template_name)
            with template_path.open("r") as f:
                compose_data: dict[str, Any] = yaml.safe_load(f)

            selected_media = (
                self.config["MEDIA_SERVICE"]
                if self.config.get("MEDIA_SERVER_ENABLED", True)
                and self.config.get("MEDIA_SERVER_MODE", "local") == "local"
                else None
            )
            for service in ["jellyfin", "emby", "plex", "silo"]:
                if service != selected_media:
                    compose_data["services"].pop(service, None)

            mode_services = {
                "sonarr": ("SONARR_ENABLED", "SONARR_MODE"),
                "radarr": ("RADARR_ENABLED", "RADARR_MODE"),
                "lidarr": ("LIDARR_ENABLED", "LIDARR_MODE"),
                "bazarr": ("BAZARR_ENABLED", "BAZARR_MODE"),
                "qbittorrent": ("QBITTORRENT_ENABLED", "QBITTORRENT_MODE"),
                "sabnzbd": ("SABNZBD_ENABLED", "SABNZBD_MODE"),
                "flaresolverr": ("FLARESOLVERR_ENABLED", "FLARESOLVERR_MODE"),
            }
            for service, (enabled_key, mode_key) in mode_services.items():
                if not self.config.get(enabled_key, True) or self.config.get(mode_key, "local") == "external":
                    compose_data["services"].pop(service, None)

            if not self.config.get("WATCHTOWER_ENABLED", False):
                compose_data["services"].pop("watchtower", None)

            if not self.config.get("PROWLARR_ENABLED", True) or self.config.get("PROWLARR_MODE") == "external":
                compose_data["services"].pop("prowlarr", None)
            if self.config.get("PROWLARR_MODE") == "external":
                compose_data["services"].pop("flaresolverr", None)

            for service, enabled_key in (
                ("seerr", "SEERR_ENABLED"),
                ("unpackerr", "UNPACKERR_ENABLED"),
                ("recyclarr", "RECYCLARR_ENABLED"),
            ):
                if not self.config.get(enabled_key, False):
                    compose_data["services"].pop(service, None)

            # Rootless PUID/PGID rewrite is all-or-none: every service that
            # takes PUID/PGID (env list, env mapping, or `user:`) gets 0,
            # which maps back to the unprivileged host user. Half-rewriting
            # left Jellyfin/Prowlarr/Seerr writing root-owned bind mounts.
            if self.is_linux and self._is_rootless_podman():
                for service_config in compose_data["services"].values():
                    if not isinstance(service_config, dict):
                        continue
                    environment = service_config.get("environment")
                    if isinstance(environment, list):
                        service_config["environment"] = [
                            "PUID=0" if isinstance(i, str) and i.startswith("PUID=") else
                            "PGID=0" if isinstance(i, str) and i.startswith("PGID=") else i
                            for i in environment
                        ]
                    elif isinstance(environment, dict):
                        for key in ("PUID", "PGID"):
                            if key in environment:
                                environment[key] = "0"
                    user = service_config.get("user")
                    if isinstance(user, str) and "${PUID}" in user:
                        service_config["user"] = "0:0"

            prowlarr_service = compose_data["services"].get("prowlarr")
            if prowlarr_service:
                prowlarr_environment = prowlarr_service.get("environment", [])
                if isinstance(prowlarr_environment, list):
                    for app in ("SONARR", "RADARR", "LIDARR"):
                        app_is_local = (
                            self.config.get(f"{app}_ENABLED", True)
                            and self.config.get(f"{app}_MODE", "local") == "local"
                        )
                        if not app_is_local:
                            prowlarr_environment = [
                                f"{app}_API_KEY=" if item.startswith(f"{app}_API_KEY=") else item
                                for item in prowlarr_environment
                            ]
                    prowlarr_environment = [
                        f"QBITTORRENT_LOCAL_ENABLED={str(self.config['QBITTORRENT_LOCAL_ENABLED']).lower()}"
                        if item.startswith("QBITTORRENT_LOCAL_ENABLED=") else item
                        for item in prowlarr_environment
                    ]
                    prowlarr_environment = [
                        f"FLARESOLVERR_ENABLED={str(self.config.get('FLARESOLVERR_ENABLED', False)).lower()}"
                        if item.startswith("FLARESOLVERR_ENABLED=") else item
                        for item in prowlarr_environment
                    ]
                    prowlarr_service["environment"] = prowlarr_environment

            for app in ("sonarr", "radarr", "lidarr"):
                app_service = compose_data["services"].get(app)
                if app_service:
                    env_list = app_service.setdefault("environment", [])
                    if isinstance(env_list, list):
                        env_list.append(
                            f"QBITTORRENT_LOCAL_ENABLED={str(self.config['QBITTORRENT_LOCAL_ENABLED']).lower()}"
                        )
                    if (
                        self.config.get("QBITTORRENT_ENABLED")
                        and self.config.get("QBITTORRENT_MODE") == "external"
                    ):
                        app_service.setdefault("volumes", []).append(
                            f"{self.config['QBITTORRENT_EXTERNAL_LOCAL_PATH']}:/external-downloads"
                        )

            if self.config.get("USE_VPN"):
                gluetun: dict[str, Any] | None = compose_data["services"].get("gluetun")
                if gluetun:
                    gluetun.setdefault("ports", [])
                    qbit: dict[str, Any] | None = compose_data["services"].get("qbittorrent")
                    if qbit:
                        for p in qbit.pop("ports", []):
                            if p not in gluetun["ports"]:
                                gluetun["ports"].append(p)
                        qbit["network_mode"] = "service:gluetun"
                        qbit.setdefault("depends_on", []).append("gluetun")
                        route_services = ["sonarr", "radarr", "lidarr", "bazarr"]
                        if self.config.get("PROWLARR_MODE") == "local":
                            route_services.append("prowlarr")
                        for s in route_services:
                            svc = compose_data["services"].get(s)
                            if svc is not None and isinstance(svc.get("environment"), list):
                                svc["environment"].append("QBITTORRENT_HOST=gluetun")
                    if self.config.get("USE_PROWLARR_VPN"):
                        prowlarr = compose_data["services"].get("prowlarr")
                        if prowlarr:
                            for p in prowlarr.pop("ports", []):
                                if p not in gluetun["ports"]:
                                    gluetun["ports"].append(p)
                            prowlarr["network_mode"] = "service:gluetun"
                            prowlarr.setdefault("depends_on", []).append("gluetun")
                            for s in ["sonarr", "radarr", "lidarr", "bazarr", "prowlarr"]:
                                svc = compose_data["services"].get(s)
                                if svc is not None and isinstance(svc.get("environment"), list):
                                    svc["environment"].append("PROWLARR_HOST=gluetun")
            else:
                compose_data["services"].pop("gluetun", None)

            disabled_custom_services = {
                item.strip()
                for item in str(self.config.get("CUSTOM_SERVICES_DISABLED", "")).split(",")
                if item.strip()
            }
            for service_name, service_config in custom_services.items():
                if service_name in compose_data["services"]:
                    raise ValueError(f"Custom service name collides with NYAMS service: {service_name}")
                if service_name not in disabled_custom_services:
                    compose_data["services"][service_name] = service_config

            # Watchtower scoping: label-enable only, NYAMS services only,
            # never Gluetun (updating it strands netns dependents) and
            # never Watchtower itself. Custom services are not labelled.
            watchtower = compose_data["services"].get("watchtower")
            if watchtower is not None:
                wt_env = watchtower.get("environment") or []
                if isinstance(wt_env, dict):
                    wt_env["WATCHTOWER_LABEL_ENABLE"] = "true"
                    watchtower["environment"] = wt_env
                else:
                    wt_env = [e for e in wt_env if not str(e).startswith("WATCHTOWER_LABEL_ENABLE=")]
                    wt_env.append("WATCHTOWER_LABEL_ENABLE=true")
                    watchtower["environment"] = wt_env
                for name, svc in compose_data["services"].items():
                    if name in ("watchtower", "gluetun") or name in custom_services:
                        continue
                    labels = svc.get("labels") or {}
                    if isinstance(labels, list):
                        labels = dict(
                            x.split("=", 1) for x in labels if isinstance(x, str) and "=" in x
                        )
                    labels["com.centurylinklabs.watchtower.enable"] = "true"
                    svc["labels"] = labels

            # Dedupe list-style environment entries (last wins).
            for svc in compose_data["services"].values():
                if isinstance(svc, dict) and isinstance(svc.get("environment"), list):
                    seen: dict[str, str] = {}
                    order: list[str] = []
                    for item in svc["environment"]:
                        if isinstance(item, str) and "=" in item:
                            key = item.split("=", 1)[0]
                            if key not in seen:
                                order.append(key)
                            seen[key] = item
                        else:
                            order.append(str(item))
                            seen[str(item)] = item
                    svc["environment"] = [seen[key] for key in order]

            # Validate every container_name before touching anything.
            for name, svc in compose_data["services"].items():
                if isinstance(svc, dict) and svc.get("container_name") is not None:
                    if not CONTAINER_NAME_RE.fullmatch(str(svc["container_name"])):
                        raise ValueError(f"Invalid container_name for {name}: {svc['container_name']!r}")

            managed_services = {
                "jellyfin", "emby", "plex", "silo", "sonarr", "radarr", "lidarr",
                "bazarr", "qbittorrent", "sabnzbd", "prowlarr", "flaresolverr",
                "homepage", "watchtower", "gluetun", "seerr", "unpackerr", "recyclarr",
            }
            containers_to_remove = [
                str(previous_services[name].get("container_name", name))
                for name in previous_services
                if name in managed_services
                and name not in compose_data["services"]
                and isinstance(previous_services[name], dict)
            ]
            if not self.config.get("USE_VPN") and "gluetun" in previous_services:
                gluetun_prev = previous_services["gluetun"]
                if isinstance(gluetun_prev, dict):
                    containers_to_remove.append(str(gluetun_prev.get("container_name", "gluetun")))

            # Render every file's content before writing any of them.
            env_path = self.install_path / ".env"
            existing_env = ""
            if env_path.exists() and not env_path.is_symlink():
                existing_env = env_path.read_text(encoding="utf-8", errors="replace")
            env_content = _env_content(self.config, existing_env)  # may raise
            compose_content = yaml.dump(compose_data, sort_keys=False)

            scripts_dir: Any = files("nyams.templates").joinpath("scripts")
            script_contents: dict[str, str] = {}
            for svc in [
                "sonarr", "radarr", "lidarr",
                *(["prowlarr"] if self.config.get("PROWLARR_MODE") == "local" else []),
                "qbittorrent", "bazarr", self.config.get("MEDIA_SERVICE", "jellyfin"),
            ]:
                script_name = f"{svc}-init.sh"
                script_source: Any = scripts_dir.joinpath(script_name)
                if script_source.exists():
                    script_contents[script_name] = script_source.read_text(encoding="utf-8")

            # --- All validation passed: write atomically, then remove
            # obsolete containers (label-checked inside).
            self.install_path.mkdir(parents=True, exist_ok=True)
            if self.is_linux:
                try:
                    self.install_path.chmod(0o700)
                except OSError:
                    pass
            _atomic_write(env_path, env_content, 0o600)
            _atomic_write(compose_path, compose_content, 0o600)
            for script_name, content in script_contents.items():
                _atomic_write(self.install_path / "scripts" / script_name, content, 0o755)
            custom_services_path = self.install_path / "custom-services.yml"
            if self.custom_services_yaml:
                _atomic_write(custom_services_path, self.custom_services_yaml, 0o600)
            elif custom_services_path.exists() and not custom_services_path.is_symlink():
                custom_services_path.unlink()

            self.remove_managed_containers(containers_to_remove)

    def _is_rootless_podman(self) -> bool:
        try:
            result = subprocess.run(
                ["podman", "info", "--format", "{{.Host.Security.Rootless}}"],
                capture_output=True, text=True, check=False, timeout=15,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return False
        return result.returncode == 0 and result.stdout.strip().lower() == "true"


    @staticmethod
    def remove_managed_containers(container_names: list[str]) -> None:
        """Remove obsolete containers only when NYAMS's Compose project owns them."""
        if not container_names:
            return
        try:
            result = subprocess.run(
                [
                    "podman",
                    "ps",
                    "--all",
                    "--filter",
                    "label=io.podman.compose.project=nyams",
                    "--format",
                    "{{.Names}}",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
        except FileNotFoundError:
            console.print("[yellow]Podman is unavailable; obsolete NYAMS containers could not be removed.[/yellow]")
            return
        if result.returncode != 0:
            console.print("[yellow]Could not inspect existing NYAMS containers before reconfiguration.[/yellow]")
            return

        managed_names = {name.strip().lstrip("/") for name in result.stdout.splitlines()}
        for container_name in dict.fromkeys(container_names):
            # Regex first (rejects "--all"-style flag injection), then the
            # NYAMS project-label check above via managed_names.
            if not CONTAINER_NAME_RE.fullmatch(str(container_name)):
                console.print(f"[yellow]Skipping invalid container name {container_name!r}.[/yellow]")
                continue
            if container_name not in managed_names:
                continue
            removed = subprocess.run(
                ["podman", "rm", "--force", "--", container_name],
                capture_output=True,
                text=True,
                check=False,
            )
            if removed.returncode != 0:
                console.print(
                    f"[yellow]Could not remove obsolete NYAMS container {container_name}; check it before starting the new setup.[/yellow]"
                )

    def create_directories(self) -> None:
        """Create necessary directories for configuration and media."""
        with console.status("[blue]Creating directory structure..."):
            # Media directories
            media_path: Path = self.config["MEDIA_DIRECTORY"]
            media_subdirs: list[str] = [
                "movies",
                "tv",
                "tvshows",
                "music",
                "books",
                "downloads",
            ]
            for subdir in media_subdirs:
                target_path: Path = media_path / subdir
                existed = target_path.exists()
                target_path.mkdir(parents=True, exist_ok=True)
                if self.is_linux and not existed:
                    # Only chmod directories we created; never stomp a
                    # pre-existing user directory's permissions.
                    try:
                        os.chmod(target_path, 0o755)
                    except PermissionError:
                        pass

            # Config directories
            if self.is_linux:
                try:
                    self.install_path.chmod(0o700)
                except OSError:
                    pass
            config_path: Path = self.install_path / "config"
            config_path.mkdir(parents=True, exist_ok=True)
            if self.is_linux:
                try:
                    config_path.chmod(0o700)
                except OSError:
                    pass

            with open(self.install_path / "podman-compose.yml", "r") as f:
                compose_data: dict[str, Any] = yaml.safe_load(f)

            for service_name in compose_data.get("services", {}).keys():
                service_config_path: Path = config_path / service_name
                service_config_path.mkdir(parents=True, exist_ok=True)
                if self.is_linux:
                    try:
                        os.chmod(service_config_path, 0o700)
                    except PermissionError:
                        pass

            if self.config["MEDIA_SERVICE"] == "plex":
                (self.install_path / "transcode" / "plex").mkdir(
                    parents=True, exist_ok=True
                )

            if self.config["MEDIA_SERVICE"] == "silo":
                for silo_directory in [
                    "transcode/silo",
                    "download-artifacts/silo",
                    "catalog-seeds/silo",
                ]:
                    (self.install_path / silo_directory).mkdir(parents=True, exist_ok=True)

        console.print("[green]Directories created successfully![/green]")
