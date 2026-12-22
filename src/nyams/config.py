import os
import platform
from pathlib import Path
from typing import Any

from dotenv import dotenv_values

# --- 1. SYSTEM DETECTION ---
OS: str = platform.system().lower()
IS_LINUX: bool = OS == "linux"
IS_WINDOWS: bool = OS == "windows"

def detect_timezone(localtime_path: Path | None = None) -> str:
    """Best-effort IANA timezone: $TZ, then /etc/localtime symlink, else UTC."""
    env_tz = os.environ.get("TZ", "").strip().lstrip(":")
    if env_tz and all(c.isalnum() or c in "_/+-" for c in env_tz):
        return env_tz
    try:
        target = os.readlink(localtime_path or Path("/etc/localtime"))
    except OSError:
        return "UTC"
    marker = "zoneinfo/"
    if marker in target:
        zone = target.split(marker, 1)[1].strip("/")
        if zone and ".." not in zone:
            return zone
    return "UTC"


# --- 2. BASE PATHS ---
INSTALL_PATH: Path = (
    Path.home() / ".config" / "nyams"
    if IS_LINUX
    else Path.home() / "AppData" / "Roaming" / "nyams"
)

# --- 3. DEFAULTS ---
DEFAULTS: dict[str, Any] = {
    "PUID": os.getuid() if IS_LINUX else 1000,
    "PGID": os.getgid() if IS_LINUX else 1000,
    "TZ": detect_timezone(),
    "MEDIA_DIRECTORY": (
        Path.home() / "media" / "nyams"
        if IS_LINUX
        else INSTALL_PATH / "media"
    ),
    "MEDIA_SERVICE": "jellyfin",
    "MEDIA_SERVER_ENABLED": True,
    "MEDIA_SERVER_MODE": "local",
    "MEDIA_SERVER_EXTERNAL_URL": "",
    "SILO_SECRET_KEY": "",
    "PROWLARR_MODE": "local",
    "PROWLARR_ENABLED": True,
    "EXTERNAL_PROWLARR_URL": "",
    "EXTERNAL_PROWLARR_API_KEY": "",
    "SONARR_PROWLARR_URL": "",
    "RADARR_PROWLARR_URL": "",
    "LIDARR_PROWLARR_URL": "",
    "SONARR_MODE": "local",
    "SONARR_ENABLED": True,
    "SONARR_EXTERNAL_URL": "",
    "SONARR_EXTERNAL_API_KEY": "",
    "RADARR_MODE": "local",
    "RADARR_ENABLED": True,
    "RADARR_EXTERNAL_URL": "",
    "RADARR_EXTERNAL_API_KEY": "",
    "LIDARR_MODE": "local",
    "LIDARR_ENABLED": False,
    "LIDARR_EXTERNAL_URL": "",
    "LIDARR_EXTERNAL_API_KEY": "",
    "BAZARR_MODE": "local",
    "BAZARR_ENABLED": False,
    "BAZARR_EXTERNAL_URL": "",
    "BAZARR_EXTERNAL_API_KEY": "",
    "QBITTORRENT_MODE": "local",
    "QBITTORRENT_ENABLED": True,
    "QBITTORRENT_EXTERNAL_URL": "",
    "QBITTORRENT_EXTERNAL_USERNAME": "",
    "QBITTORRENT_EXTERNAL_PASSWORD": "",
    "QBITTORRENT_EXTERNAL_REMOTE_PATH": "",
    "QBITTORRENT_EXTERNAL_LOCAL_PATH": "",
    "SABNZBD_MODE": "local",
    "SABNZBD_ENABLED": False,
    "SABNZBD_EXTERNAL_URL": "",
    "SABNZBD_API_KEY": "",
    "FLARESOLVERR_MODE": "local",
    "FLARESOLVERR_ENABLED": False,
    "FLARESOLVERR_EXTERNAL_URL": "",
    "WATCHTOWER_ENABLED": False,  # opt-in: holds the Podman socket
    "SEERR_ENABLED": False,
    "UNPACKERR_ENABLED": False,
    "RECYCLARR_ENABLED": False,
    "RECYCLARR_API_KEY": "",
    "CUSTOM_SERVICES_DISABLED": "",
    # service=image,... pins applied to generated Compose (see images.py).
    "NYAMS_IMAGE_OVERRIDES": "",
    "INSTALL_DIRECTORY": INSTALL_PATH,
    "VPN_SERVICE": "",
    "VPN_TYPE": "openvpn",
    "VPN_USER": "",
    "VPN_PASSWORD": "",
    "WIREGUARD_PRIVATE_KEY": "",
    "VPN_PORT_FORWARDING": False,
    "PORT_FORWARDING": False,
    "VPN_PORT_FORWARDING_PROVIDER": "",
    "USE_VPN": False,
    "USE_PROWLARR_VPN": False,
    "PODMAN_SOCK": "",
    "SONARR_API_KEY": "",
    "RADARR_API_KEY": "",
    "PROWLARR_API_KEY": "",
    "BAZARR_API_KEY": "",
    "LIDARR_API_KEY": "",
    # Random per-install admin password, generated on first save and
    # persisted in .env; init scripts consume it (never "changeme").
    "NYAMS_ADMIN_USERNAME": "admin",
    "NYAMS_ADMIN_PASSWORD": "",
    # Dashboard binds loopback unless explicitly opted into LAN.
    "NYAMS_DASHBOARD_HOST": "127.0.0.1",
    "NYAMS_DASHBOARD_PORT": 8765,
    "NYAMS_DASHBOARD_AUTOSTART": False,
    # None (not 24) so a legacy TOKEN_TTL set on its own is honoured;
    # an explicit session TTL wins, otherwise the legacy value applies.
    "NYAMS_DASHBOARD_SESSION_TTL_HOURS": None,
    # Legacy name, still honoured as the session TTL on upgrade.
    "NYAMS_DASHBOARD_TOKEN_TTL_HOURS": 24,
}


def load_config(env_file: Path | None = None) -> dict[str, Any]:
    """Load configuration from .env file and apply type casting."""
    config: dict[str, Any] = DEFAULTS.copy()
    env_file = env_file or INSTALL_PATH / ".env"

    if not env_file.exists():
        return config

    try:
        loaded: dict[str, Any | None] = dotenv_values(env_file, interpolate=False)
        for key, value in loaded.items():
            if value is None:
                continue

            # .env writer doubles "$" so podman-compose interpolation
            # yields a literal "$" in containers; undo that here.
            value = value.replace("$$", "$")
            if key in config:
                # Type Casting
                if key in ["PUID", "PGID", "NYAMS_DASHBOARD_PORT", "NYAMS_DASHBOARD_SESSION_TTL_HOURS", "NYAMS_DASHBOARD_TOKEN_TTL_HOURS"]:
                    try:
                        config[key] = int(value)
                    except ValueError:
                        pass
                elif key in [
                    "USE_VPN",
                    "USE_PROWLARR_VPN",
                    "WATCHTOWER_ENABLED",
                    "MEDIA_SERVER_ENABLED",
                    "PROWLARR_ENABLED",
                    "SONARR_ENABLED",
                    "RADARR_ENABLED",
                    "LIDARR_ENABLED",
                    "BAZARR_ENABLED",
                    "QBITTORRENT_ENABLED",
                    "SABNZBD_ENABLED",
                    "FLARESOLVERR_ENABLED",
                    "SEERR_ENABLED",
                    "UNPACKERR_ENABLED",
                    "RECYCLARR_ENABLED",
                    "VPN_PORT_FORWARDING",
                    "PORT_FORWARDING",
                    "NYAMS_DASHBOARD_AUTOSTART",
                ]:
                    config[key] = value.strip().lower() in (["true", "on", "1", "yes"] if key == "NYAMS_DASHBOARD_AUTOSTART" else ["true", "on"])
                elif key in ["MEDIA_DIRECTORY", "INSTALL_DIRECTORY"]:
                    config[key] = Path(value)
                else:
                    config[key] = value
    except Exception:
        # If loading fails, we fallback to defaults silently
        pass

    # Process environment wins for image pins, so a deterministic deploy
    # can pin without editing the protected .env file.
    env_overrides = os.environ.get("NYAMS_IMAGE_OVERRIDES")
    if env_overrides is not None:
        config["NYAMS_IMAGE_OVERRIDES"] = env_overrides
    return config


# --- 4. SINGLETON INSTANCE ---
# This object will be imported by all other modules
settings: dict[str, Any] = load_config()
