import os
import platform
from pathlib import Path
from typing import Any
from dotenv import dotenv_values

# --- 1. SYSTEM DETECTION ---
OS: str = platform.system().lower()
IS_LINUX: bool = OS == "linux"
IS_WINDOWS: bool = OS == "windows"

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
    "TZ": "UTC",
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
    "DASHBOARD_ENABLED": True,
    "WATCHTOWER_ENABLED": True,
    "SEERR_ENABLED": False,
    "UNPACKERR_ENABLED": False,
    "RECYCLARR_ENABLED": False,
    "RECYCLARR_API_KEY": "",
    "CUSTOM_SERVICES_DISABLED": "",
    "DASHBOARD_SERVER": "localhost",
    "DASHBOARD_ALLOWED_HOSTS": "localhost:3000,127.0.0.1:3000",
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
}


def load_config() -> dict[str, Any]:
    """Load configuration from .env file and apply type casting."""
    config: dict[str, Any] = DEFAULTS.copy()
    env_file: Path = INSTALL_PATH / ".env"

    if not env_file.exists():
        return config

    try:
        loaded: dict[str, Any | None] = dotenv_values(env_file)
        for key, value in loaded.items():
            if value is None:
                continue

            if key in config:
                # Type Casting
                if key in ["PUID", "PGID"]:
                    try:
                        config[key] = int(value)
                    except ValueError:
                        pass
                elif key in [
                    "USE_VPN",
                    "USE_PROWLARR_VPN",
                    "DASHBOARD_ENABLED",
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
                ]:
                    config[key] = value.lower() in ["true", "on"]
                elif key in ["MEDIA_DIRECTORY", "INSTALL_DIRECTORY"]:
                    config[key] = Path(value)
                else:
                    config[key] = value
    except Exception:
        # If loading fails, we fallback to defaults silently
        pass

    return config


# --- 4. SINGLETON INSTANCE ---
# This object will be imported by all other modules
settings: dict[str, Any] = load_config()
