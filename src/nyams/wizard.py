"""A loopback-only browser setup wizard for NYAMS."""

from __future__ import annotations

import html
import json
import re
import secrets
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml


SECRET_FIELDS = (
    "EXTERNAL_PROWLARR_API_KEY",
    "SONARR_EXTERNAL_API_KEY",
    "RADARR_EXTERNAL_API_KEY",
    "LIDARR_EXTERNAL_API_KEY",
    "BAZARR_EXTERNAL_API_KEY",
    "QBITTORRENT_EXTERNAL_PASSWORD",
    "SABNZBD_API_KEY",
    "RECYCLARR_API_KEY",
    "VPN_PASSWORD",
    "WIREGUARD_PRIVATE_KEY",
)
SERVICE_MODES = {
    "MEDIA_SERVER": ("MEDIA_SERVER_MODE", "MEDIA_SERVER_EXTERNAL_URL", ()),
    "SONARR": ("SONARR_MODE", "SONARR_EXTERNAL_URL", ("SONARR_EXTERNAL_API_KEY",)),
    "RADARR": ("RADARR_MODE", "RADARR_EXTERNAL_URL", ("RADARR_EXTERNAL_API_KEY",)),
    "LIDARR": ("LIDARR_MODE", "LIDARR_EXTERNAL_URL", ("LIDARR_EXTERNAL_API_KEY",)),
    "BAZARR": ("BAZARR_MODE", "BAZARR_EXTERNAL_URL", ("BAZARR_EXTERNAL_API_KEY",)),
    "QBITTORRENT": (
        "QBITTORRENT_MODE",
        "QBITTORRENT_EXTERNAL_URL",
        ("QBITTORRENT_EXTERNAL_USERNAME", "QBITTORRENT_EXTERNAL_PASSWORD"),
    ),
    "SABNZBD": ("SABNZBD_MODE", "SABNZBD_EXTERNAL_URL", ("SABNZBD_API_KEY",)),
    "FLARESOLVERR": ("FLARESOLVERR_MODE", "FLARESOLVERR_EXTERNAL_URL", ()),
}
SERVICE_ENABLES = {name: f"{name}_ENABLED" for name in SERVICE_MODES}
MAX_REQUEST_BYTES = 32 * 1024

_FORM_DEFAULTS: dict[str, Any] = {
    "PUID": 1000,
    "PGID": 1000,
    "TZ": "UTC",
    "MEDIA_DIRECTORY": str(Path.home() / "media" / "nyams"),
    "MEDIA_SERVICE": "jellyfin",
    "MEDIA_SERVER_ENABLED": True,
    "MEDIA_SERVER_MODE": "local",
    "MEDIA_SERVER_EXTERNAL_URL": "",
    "SONARR_MODE": "local",
    "SONARR_ENABLED": True,
    "SONARR_EXTERNAL_URL": "",
    "RADARR_MODE": "local",
    "RADARR_ENABLED": True,
    "RADARR_EXTERNAL_URL": "",
    "LIDARR_MODE": "local",
    "LIDARR_ENABLED": False,
    "LIDARR_EXTERNAL_URL": "",
    "BAZARR_MODE": "local",
    "BAZARR_ENABLED": False,
    "BAZARR_EXTERNAL_URL": "",
    "QBITTORRENT_MODE": "local",
    "QBITTORRENT_ENABLED": True,
    "QBITTORRENT_EXTERNAL_URL": "",
    "QBITTORRENT_EXTERNAL_USERNAME": "",
    "QBITTORRENT_EXTERNAL_REMOTE_PATH": "",
    "QBITTORRENT_EXTERNAL_LOCAL_PATH": "",
    "SABNZBD_MODE": "local",
    "SABNZBD_ENABLED": False,
    "SABNZBD_EXTERNAL_URL": "",
    "FLARESOLVERR_MODE": "local",
    "FLARESOLVERR_ENABLED": False,
    "FLARESOLVERR_EXTERNAL_URL": "",
    "PROWLARR_MODE": "local",
    "PROWLARR_ENABLED": True,
    "EXTERNAL_PROWLARR_URL": "",
    "SONARR_PROWLARR_URL": "",
    "RADARR_PROWLARR_URL": "",
    "LIDARR_PROWLARR_URL": "",
    "DASHBOARD_ENABLED": True,
    "WATCHTOWER_ENABLED": True,
    "SEERR_ENABLED": False,
    "UNPACKERR_ENABLED": False,
    "RECYCLARR_ENABLED": False,
    "RECYCLARR_API_KEY": "",
    "DASHBOARD_SERVER": "localhost",
    "USE_VPN": False,
    "VPN_SERVICE": "",
    "VPN_TYPE": "openvpn",
    "VPN_USER": "",
    "VPN_PORT_FORWARDING": False,
    "VPN_PORT_FORWARDING_PROVIDER": "",
    "USE_PROWLARR_VPN": False,
    "CUSTOM_SERVICES_YAML": "",
}

MANAGED_SERVICES = {
    "jellyfin", "emby", "plex", "silo", "qbittorrent", "sabnzbd",
    "sonarr", "radarr", "lidarr", "prowlarr", "bazarr", "flaresolverr",
    "gluetun", "homepage", "watchtower", "seerr", "unpackerr", "recyclarr",
}
FORBIDDEN_CUSTOM_SERVICE_KEYS = {"devices", "cap_add", "privileged"}


def _is_checked(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in {"true", "1", "on", "yes"}
    return bool(value)


def _valid_http_url(value: str) -> str | None:
    """Return a normalized URL, or None when it is not a safe HTTP URL."""
    value = value.strip()
    try:
        parsed = urlsplit(value)
        # Accessing .port also validates malformed/out-of-range ports.
        parsed.port
    except ValueError:
        return None

    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or not parsed.netloc
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        return None
    return value.rstrip("/")


def _valid_dashboard_host(value: str) -> str | None:
    """Accept a hostname or IP (optionally entered as an HTTP URL)."""
    value = value.strip()
    if not value:
        return None
    candidate = value if "://" in value else f"http://{value}"
    try:
        parsed = urlsplit(candidate)
        parsed.port
    except ValueError:
        return None
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or parsed.path not in {"", "/"}
        or parsed.port is not None
    ):
        return None
    return parsed.hostname


def _secret_status(initial: dict[str, Any]) -> dict[str, bool]:
    """Read non-secret indicators supplied by the caller for saved credentials."""
    supplied = initial.get("_saved_secrets", {})
    if not isinstance(supplied, dict):
        supplied = {}
    status: dict[str, bool] = {}
    for key in SECRET_FIELDS:
        # Accept an in-memory value for convenience, but never pass it to the page.
        status[key] = bool(initial.get(key)) or _is_checked(supplied.get(key, False))
    return status


def _render_page(
    template: str,
    values: dict[str, Any],
    saved_secrets: dict[str, bool],
    csrf_token: str,
    script_nonce: str,
) -> str:
    replacements: dict[str, str] = {
        "{{CSRF_TOKEN}}": html.escape(csrf_token, quote=True),
        "{{SCRIPT_NONCE}}": html.escape(script_nonce, quote=True),
    }
    for key in _FORM_DEFAULTS:
        value = values.get(key, _FORM_DEFAULTS[key])
        replacements[f"{{{{{key}}}}}"] = html.escape(str(value), quote=True)

    for service in ("jellyfin", "emby", "plex", "silo"):
        replacements[f"{{{{MEDIA_{service.upper()}_SELECTED}}}}"] = (
            "selected" if values.get("MEDIA_SERVICE", "jellyfin") == service else ""
        )
    for mode in ("local", "external"):
        replacements[f"{{{{PROWLARR_{mode.upper()}_CHECKED}}}}"] = (
            "checked" if values.get("PROWLARR_MODE", "local") == mode else ""
        )
    for mode_name, _url_name, _credential_names in SERVICE_MODES.values():
        for mode in ("local", "external"):
            replacements[f"{{{{{mode_name}_{mode.upper()}_SELECTED}}}}"] = (
                "selected" if values.get(mode_name, "local") == mode else ""
            )
    replacements["{{DASHBOARD_ENABLED_CHECKED}}"] = (
        "checked" if _is_checked(values.get("DASHBOARD_ENABLED", True)) else ""
    )
    replacements["{{WATCHTOWER_ENABLED_CHECKED}}"] = (
        "checked" if _is_checked(values.get("WATCHTOWER_ENABLED", True)) else ""
    )
    for toggle_name in (
        "MEDIA_SERVER_ENABLED", "PROWLARR_ENABLED", "SONARR_ENABLED",
        "RADARR_ENABLED", "LIDARR_ENABLED", "BAZARR_ENABLED",
        "QBITTORRENT_ENABLED", "SABNZBD_ENABLED", "FLARESOLVERR_ENABLED",
        "SEERR_ENABLED", "UNPACKERR_ENABLED", "RECYCLARR_ENABLED",
    ):
        replacements[f"{{{{{toggle_name}_CHECKED}}}}"] = (
            "checked" if _is_checked(values.get(toggle_name, _FORM_DEFAULTS[toggle_name])) else ""
        )
    replacements["{{USE_VPN_CHECKED}}"] = (
        "checked" if _is_checked(values.get("USE_VPN", False)) else ""
    )
    replacements["{{VPN_PORT_FORWARDING_CHECKED}}"] = (
        "checked" if _is_checked(values.get("VPN_PORT_FORWARDING", False)) else ""
    )
    replacements["{{USE_PROWLARR_VPN_CHECKED}}"] = (
        "checked" if _is_checked(values.get("USE_PROWLARR_VPN", False)) else ""
    )
    for vpn_type in ("openvpn", "wireguard"):
        replacements[f"{{{{VPN_{vpn_type.upper()}_SELECTED}}}}"] = (
            "selected" if values.get("VPN_TYPE", "openvpn") == vpn_type else ""
        )

    for key in SECRET_FIELDS:
        saved = saved_secrets.get(key, False)
        replacements[f"{{{{{key}_SAVED_NOTE}}}}"] = (
            "A saved value exists. Leave this blank to keep it."
            if saved
            else "Leave blank unless this credential is required for the selected setup."
        )
        replacements[f"{{{{{key}_REQUIRED}}}}"] = (
            "required" if key == "EXTERNAL_PROWLARR_API_KEY" and not saved else ""
        )

    for token, value in replacements.items():
        template = template.replace(token, value)
    return template


def _validate_submission(
    payload: dict[str, Any],
    initial: dict[str, Any],
    saved_secrets: dict[str, bool],
) -> tuple[dict[str, Any] | None, dict[str, str]]:
    errors: dict[str, str] = {}
    values: dict[str, Any] = {}

    def text(name: str, label: str) -> str:
        raw = payload.get(name, "")
        if not isinstance(raw, str):
            errors[name] = f"Enter a valid {label.lower()}."
            return ""
        value = raw.strip()
        if "\x00" in value:
            errors[name] = f"Enter a valid {label.lower()}."
            return ""
        return value

    def checkbox(name: str) -> bool:
        raw = payload.get(name)
        if not isinstance(raw, bool):
            errors[name] = "Choose whether this option is enabled."
            return False
        return raw

    for key, label in (("PUID", "PUID"), ("PGID", "PGID")):
        raw = text(key, label)
        try:
            number = int(raw)
            if number < 0 or number > 2_147_483_647:
                raise ValueError
            values[key] = number
        except ValueError:
            errors[key] = f"{label} must be a whole number from 0 to 2147483647."

    timezone = text("TZ", "timezone")
    if not timezone:
        errors["TZ"] = "Enter a timezone, such as UTC or Europe/London."
    else:
        values["TZ"] = timezone

    media_directory = text("MEDIA_DIRECTORY", "media directory")
    if not media_directory:
        errors["MEDIA_DIRECTORY"] = "Choose a media directory."
    elif "\n" in media_directory or "\r" in media_directory:
        errors["MEDIA_DIRECTORY"] = "Enter a single directory path."
    else:
        values["MEDIA_DIRECTORY"] = Path(media_directory).expanduser()

    media_service = text("MEDIA_SERVICE", "media server")
    if media_service not in {"jellyfin", "emby", "plex", "silo"}:
        errors["MEDIA_SERVICE"] = "Choose Jellyfin, Emby, Plex, or Silo."
    else:
        values["MEDIA_SERVICE"] = media_service

    for service_name, (mode_name, url_name, credential_names) in SERVICE_MODES.items():
        enabled_name = SERVICE_ENABLES[service_name]
        enabled = checkbox(enabled_name)
        values[enabled_name] = enabled
        mode_value = payload.get(mode_name, initial.get(mode_name, "local"))
        mode = str(mode_value).strip().lower() if isinstance(mode_value, str) else ""
        if enabled and mode not in {"local", "external"}:
            errors[mode_name] = "Choose local or external."
            mode = "local"
        elif mode not in {"local", "external"}:
            mode = "local"
        values[mode_name] = mode
        if enabled and mode == "external":
            url = _valid_http_url(text(url_name, f"{service_name.lower()} URL"))
            if not url:
                errors[url_name] = f"Enter a full http:// or https:// URL for external {service_name.title()}."
            else:
                values[url_name] = url
            for credential_name in credential_names:
                credential = text(credential_name, credential_name.replace("_", " "))
                if credential:
                    values[credential_name] = credential
                elif credential_name in SECRET_FIELDS and not saved_secrets.get(credential_name, False):
                    errors[credential_name] = f"Enter {credential_name.replace('_', ' ').lower()} for the external service."
                elif credential_name not in SECRET_FIELDS and not credential:
                    errors[credential_name] = f"Enter {credential_name.replace('_', ' ').lower()} for the external service."
        else:
            values[url_name] = (
                str(initial.get(url_name, "")) if not enabled else ""
            )

    if values.get("QBITTORRENT_ENABLED") and values.get("QBITTORRENT_MODE") == "external":
        remote_path = text("QBITTORRENT_EXTERNAL_REMOTE_PATH", "qBittorrent download path")
        if not remote_path:
            errors["QBITTORRENT_EXTERNAL_REMOTE_PATH"] = (
                "Enter the download path as qBittorrent reports it so Sonarr/Radarr can map it."
            )
        elif "\n" in remote_path or "\r" in remote_path:
            errors["QBITTORRENT_EXTERNAL_REMOTE_PATH"] = "Enter a single path."
        else:
            values["QBITTORRENT_EXTERNAL_REMOTE_PATH"] = remote_path.rstrip("/\\")
        local_path = text("QBITTORRENT_EXTERNAL_LOCAL_PATH", "local download folder")
        if not local_path:
            errors["QBITTORRENT_EXTERNAL_LOCAL_PATH"] = (
                "Enter the folder on this computer where the qBittorrent downloads are available."
            )
        elif "\n" in local_path or "\r" in local_path:
            errors["QBITTORRENT_EXTERNAL_LOCAL_PATH"] = "Enter a single path."
        else:
            values["QBITTORRENT_EXTERNAL_LOCAL_PATH"] = local_path.rstrip("/\\")
    else:
        values["QBITTORRENT_EXTERNAL_REMOTE_PATH"] = str(
            initial.get("QBITTORRENT_EXTERNAL_REMOTE_PATH", "")
        )
        values["QBITTORRENT_EXTERNAL_LOCAL_PATH"] = str(
            initial.get("QBITTORRENT_EXTERNAL_LOCAL_PATH", "")
        )

    prowlarr_enabled = checkbox("PROWLARR_ENABLED")
    values["PROWLARR_ENABLED"] = prowlarr_enabled
    mode_value = payload.get("PROWLARR_MODE", initial.get("PROWLARR_MODE", "local"))
    prowlarr_mode = str(mode_value).strip().lower() if isinstance(mode_value, str) else ""
    if prowlarr_enabled and prowlarr_mode not in {"local", "external"}:
        errors["PROWLARR_MODE"] = "Choose local or external Prowlarr."
        prowlarr_mode = "local"
    elif prowlarr_mode not in {"local", "external"}:
        prowlarr_mode = "local"
    values["PROWLARR_MODE"] = prowlarr_mode

    if prowlarr_enabled and prowlarr_mode == "external":
        prowlarr_url = text("EXTERNAL_PROWLARR_URL", "Prowlarr URL")
        normalized = _valid_http_url(prowlarr_url)
        if not normalized:
            errors["EXTERNAL_PROWLARR_URL"] = (
                "Enter a full http:// or https:// Prowlarr base URL, without /api/v1."
            )
        else:
            values["EXTERNAL_PROWLARR_URL"] = normalized

        api_key = text("EXTERNAL_PROWLARR_API_KEY", "Prowlarr API key")
        if api_key:
            values["EXTERNAL_PROWLARR_API_KEY"] = api_key
        elif not saved_secrets.get("EXTERNAL_PROWLARR_API_KEY", False):
            errors["EXTERNAL_PROWLARR_API_KEY"] = "Enter the external Prowlarr API key."

        for service in ("SONARR", "RADARR", "LIDARR"):
            if not values.get(f"{service}_ENABLED", True):
                values[f"{service}_PROWLARR_URL"] = ""
                continue
            key = f"{service}_PROWLARR_URL"
            app_url = text(key, f"{service.title()} URL")
            if not app_url and values.get(f"{service}_MODE") == "external":
                app_url = str(values.get(f"{service}_EXTERNAL_URL", ""))
            if not app_url:
                if service == "SONARR":
                    errors[key] = (
                        "Sonarr needs a URL that external Prowlarr can reach. "
                        "It may still run locally through a secure tunnel or proxy."
                    )
                else:
                    values[key] = ""
                continue
            normalized_app_url = _valid_http_url(app_url)
            if not normalized_app_url:
                errors[key] = "Enter a full http:// or https:// URL reachable from Prowlarr."
            else:
                values[key] = normalized_app_url
    elif prowlarr_enabled and prowlarr_mode == "local":
        # Clear obsolete remote settings when moving back to a local Prowlarr.
        values.update(
            {
                "EXTERNAL_PROWLARR_URL": "",
                "SONARR_PROWLARR_URL": "",
                "RADARR_PROWLARR_URL": "",
                "LIDARR_PROWLARR_URL": "",
            }
        )

    dashboard_enabled = checkbox("DASHBOARD_ENABLED")
    values["DASHBOARD_ENABLED"] = dashboard_enabled
    if dashboard_enabled:
        server = text("DASHBOARD_SERVER", "dashboard hostname")
        normalized_server = _valid_dashboard_host(server)
        if not normalized_server:
            errors["DASHBOARD_SERVER"] = "Enter a hostname or IP without a port or path."
        else:
            values["DASHBOARD_SERVER"] = normalized_server
    else:
        values["DASHBOARD_SERVER"] = str(initial.get("DASHBOARD_SERVER", "localhost"))

    values["WATCHTOWER_ENABLED"] = checkbox("WATCHTOWER_ENABLED")
    for toggle_name in ("SEERR_ENABLED", "UNPACKERR_ENABLED", "RECYCLARR_ENABLED"):
        values[toggle_name] = checkbox(toggle_name)
    media_or_tv_apps = (
        values.get("SONARR_ENABLED", True) or values.get("RADARR_ENABLED", True)
    )
    arr_apps = media_or_tv_apps or values.get("LIDARR_ENABLED", True)
    if values.get("BAZARR_ENABLED", True) and not media_or_tv_apps:
        errors["BAZARR_ENABLED"] = "Bazarr needs Sonarr or Radarr enabled to manage subtitles."
    if values["SEERR_ENABLED"] and (
        not values.get("MEDIA_SERVER_ENABLED", True) or not media_or_tv_apps
    ):
        errors["SEERR_ENABLED"] = "Seerr needs a media server and Sonarr or Radarr enabled."
    if values["UNPACKERR_ENABLED"] and not arr_apps:
        errors["UNPACKERR_ENABLED"] = "Unpackerr needs at least one Arr app enabled."
    if values["RECYCLARR_ENABLED"] and not media_or_tv_apps:
        errors["RECYCLARR_ENABLED"] = "Recyclarr needs Sonarr or Radarr enabled."

    use_vpn = checkbox("USE_VPN")
    values["USE_VPN"] = use_vpn
    if use_vpn:
        if not values.get("QBITTORRENT_ENABLED") or values.get("QBITTORRENT_MODE") == "external":
            errors["QBITTORRENT_MODE"] = (
                "VPN routing needs qBittorrent enabled locally in NYAMS. "
                "Enable local qBittorrent or turn off VPN routing."
            )
        provider = text("VPN_SERVICE", "VPN provider")
        if not provider:
            errors["VPN_SERVICE"] = "Enter your VPN provider."
        values["VPN_SERVICE"] = provider

        vpn_type = text("VPN_TYPE", "VPN type")
        if vpn_type not in {"openvpn", "wireguard"}:
            errors["VPN_TYPE"] = "Choose OpenVPN or WireGuard."
            vpn_type = "openvpn"
        values["VPN_TYPE"] = vpn_type

        if vpn_type == "openvpn":
            username = text("VPN_USER", "VPN username")
            if not username:
                errors["VPN_USER"] = "Enter your OpenVPN username."
            values["VPN_USER"] = username
            password = text("VPN_PASSWORD", "VPN password")
            if password:
                values["VPN_PASSWORD"] = password
            elif not saved_secrets.get("VPN_PASSWORD", False):
                errors["VPN_PASSWORD"] = "Enter your OpenVPN password."
            values["WIREGUARD_PRIVATE_KEY"] = ""
        else:
            wireguard_key = text("WIREGUARD_PRIVATE_KEY", "WireGuard key")
            if wireguard_key:
                values["WIREGUARD_PRIVATE_KEY"] = wireguard_key
            elif not saved_secrets.get("WIREGUARD_PRIVATE_KEY", False):
                errors["WIREGUARD_PRIVATE_KEY"] = "Enter your WireGuard private key."
            values["VPN_USER"] = ""
            values["VPN_PASSWORD"] = ""

        port_forwarding = checkbox("VPN_PORT_FORWARDING")
        values["VPN_PORT_FORWARDING"] = port_forwarding
        values["PORT_FORWARDING"] = port_forwarding
        if port_forwarding:
            forwarding_provider = text(
                "VPN_PORT_FORWARDING_PROVIDER", "port-forwarding provider"
            )
            if not forwarding_provider:
                errors["VPN_PORT_FORWARDING_PROVIDER"] = (
                    "Enter the provider that supplies port forwarding."
                )
            values["VPN_PORT_FORWARDING_PROVIDER"] = forwarding_provider
        else:
            values["VPN_PORT_FORWARDING_PROVIDER"] = ""

        use_prowlarr_vpn = checkbox("USE_PROWLARR_VPN")
        values["USE_PROWLARR_VPN"] = (
            use_prowlarr_vpn and prowlarr_enabled and prowlarr_mode == "local"
        )
    else:
        values.update(
            {
                "VPN_PORT_FORWARDING": False,
                "PORT_FORWARDING": False,
                "USE_PROWLARR_VPN": False,
            }
        )

    custom_yaml = text("CUSTOM_SERVICES_YAML", "additional Compose services")
    if len(custom_yaml) > 16_000:
        errors["CUSTOM_SERVICES_YAML"] = "Additional services must be under 16 KB."
    elif custom_yaml:
        try:
            custom_data = yaml.safe_load(custom_yaml)
        except yaml.YAMLError:
            custom_data = None
            errors["CUSTOM_SERVICES_YAML"] = "Enter valid YAML for additional services."
        if custom_data is not None:
            services = custom_data.get("services") if isinstance(custom_data, dict) else None
            if not isinstance(services, dict):
                errors["CUSTOM_SERVICES_YAML"] = "Use a top-level `services:` mapping."
            else:
                for service_name, service in services.items():
                    if not isinstance(service_name, str) or not service_name.strip():
                        errors["CUSTOM_SERVICES_YAML"] = "Each additional service needs a name."
                        break
                    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", service_name):
                        errors["CUSTOM_SERVICES_YAML"] = (
                            f"`{service_name}` is not a valid Compose service name."
                        )
                        break
                    if service_name in MANAGED_SERVICES:
                        errors["CUSTOM_SERVICES_YAML"] = (
                            f"`{service_name}` is managed by NYAMS; choose another service name."
                        )
                        break
                    if (
                        not isinstance(service, dict)
                        or not isinstance(service.get("image"), str)
                        or not service["image"].strip()
                        or "build" in service
                    ):
                        errors["CUSTOM_SERVICES_YAML"] = (
                            f"`{service_name}` needs an `image` value. Custom services must use images, not builds."
                        )
                        break
                    forbidden = FORBIDDEN_CUSTOM_SERVICE_KEYS.intersection(service)
                    if forbidden or service.get("network_mode") == "host" or service.get("pid") == "host" or service.get("ipc") == "host":
                        errors["CUSTOM_SERVICES_YAML"] = (
                            f"`{service_name}` uses a host-level or elevated setting that NYAMS does not allow."
                        )
                        break
                values["CUSTOM_SERVICES"] = services
                values["CUSTOM_SERVICES_YAML"] = custom_yaml
    else:
        values["CUSTOM_SERVICES"] = {}
        values["CUSTOM_SERVICES_YAML"] = ""

    if errors:
        return None, errors

    # Start with non-secret defaults so the installer can merge this result into
    # its config. Blank secret inputs are intentionally omitted: callers retain
    # previously saved values when updating their config.
    result = {
        key: value
        for key, value in initial.items()
        if key not in SECRET_FIELDS
        and key != "_saved_secrets"
        and not key.endswith("_CONFIGURED")
    }
    result.update(values)
    return result, {}


def run_setup_wizard(initial: dict[str, Any]) -> dict[str, Any] | None:
    """Open the local setup page and return its validated config, or None on cancel.

    Existing secret values must not be included in `initial`. To let the wizard
    distinguish a blank saved secret from a first-time secret, pass a boolean
    map such as `{"_saved_secrets": {"VPN_PASSWORD": True}}`.
    """
    initial_values = {key: value for key, value in initial.items() if not key.startswith("_")}
    saved_secrets = _secret_status(initial)
    csrf_token = secrets.token_urlsafe(32)
    script_nonce = secrets.token_urlsafe(18)
    template = files("nyams.templates").joinpath("setup.html").read_text(encoding="utf-8")
    page = _render_page(template, initial_values, saved_secrets, csrf_token, script_nonce)
    result_box: dict[str, Any] = {"result": None}
    finished = threading.Event()

    class SetupServer(ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = False

    server = SetupServer(("127.0.0.1", 0), _make_handler())
    port = int(server.server_address[1])
    expected_host = f"127.0.0.1:{port}"
    expected_origin = f"http://{expected_host}"
    route = f"/setup/{csrf_token}"
    server.expected_host = expected_host  # type: ignore[attr-defined]
    server.expected_origin = expected_origin  # type: ignore[attr-defined]
    server.route = route  # type: ignore[attr-defined]
    server.page = page  # type: ignore[attr-defined]
    server.csrf_token = csrf_token  # type: ignore[attr-defined]
    server.initial = initial  # type: ignore[attr-defined]
    server.saved_secrets = saved_secrets  # type: ignore[attr-defined]
    server.result_box = result_box  # type: ignore[attr-defined]
    server.finished = finished  # type: ignore[attr-defined]
    server.script_nonce = script_nonce  # type: ignore[attr-defined]

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    url = f"{expected_origin}{route}"
    try:
        thread.start()
        opened = webbrowser.open(url, new=1, autoraise=True)
        if not opened:
            print(f"Open this NYAMS setup page in your browser: {url}")
        finished.wait()
        return result_box["result"]
    except KeyboardInterrupt:
        return None
    finally:
        if thread.is_alive():
            server.shutdown()
            thread.join(timeout=2)
        server.server_close()


def _make_handler() -> type[BaseHTTPRequestHandler]:
    class SetupHandler(BaseHTTPRequestHandler):
        server: Any

        def log_message(self, _format: str, *args: Any) -> None:
            # Default HTTP logs can contain request paths and submitted values.
            return

        def _send(self, status: int, body: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store, max-age=0")
            self.send_header("Pragma", "no-cache")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; "
                "style-src 'unsafe-inline'; "
                f"script-src 'nonce-{self.server.script_nonce}'; "
                "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
            )
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, status: int, data: dict[str, Any]) -> None:
            self._send(
                status,
                json.dumps(data, separators=(",", ":")).encode("utf-8"),
                "application/json; charset=utf-8",
            )

        def _send_message(self, status: int, title: str, message: str) -> None:
            safe_title = html.escape(title)
            safe_message = html.escape(message)
            document = (
                "<!doctype html><html lang='en'><meta charset='utf-8'>"
                f"<title>{safe_title}</title><body><h1>{safe_title}</h1>"
                f"<p>{safe_message}</p></body></html>"
            ).encode("utf-8")
            self._send(status, document, "text/html; charset=utf-8")

        def _valid_request_origin(self) -> bool:
            if self.headers.get("Host", "") != self.server.expected_host:
                return False
            if self.headers.get("Origin", "") != self.server.expected_origin:
                return False
            fetch_site = self.headers.get("Sec-Fetch-Site")
            return fetch_site in (None, "same-origin")

        def do_GET(self) -> None:  # noqa: N802 - stdlib handler API
            if self.headers.get("Host", "") != self.server.expected_host:
                self._send_message(403, "NYAMS setup", "This local setup link is not valid here.")
                return
            request_path = urlsplit(self.path)
            if request_path.path != self.server.route or request_path.query:
                self._send_message(404, "NYAMS setup", "This setup page is no longer available.")
                return
            self._send(200, self.server.page.encode("utf-8"), "text/html; charset=utf-8")

        def do_POST(self) -> None:  # noqa: N802 - stdlib handler API
            if not self._valid_request_origin():
                self._send_json(403, {"ok": False, "message": "This local setup request was rejected."})
                return
            request_path = urlsplit(self.path)
            if request_path.path != self.server.route or request_path.query:
                self._send_json(404, {"ok": False, "message": "This setup page is no longer available."})
                return
            if self.headers.get_content_type() != "application/json":
                self._send_json(415, {"ok": False, "message": "Setup must be submitted as JSON."})
                return
            raw_length = self.headers.get("Content-Length", "")
            if not raw_length.isdigit() or int(raw_length) > MAX_REQUEST_BYTES:
                self._send_json(413, {"ok": False, "message": "The setup form was too large."})
                return
            try:
                raw = self.rfile.read(int(raw_length))
                payload = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(400, {"ok": False, "message": "The setup form could not be read."})
                return
            if not isinstance(payload, dict) or payload.get("csrf") != self.server.csrf_token:
                self._send_json(403, {"ok": False, "message": "This local setup request was rejected."})
                return

            if payload.get("action") == "cancel":
                self._send_json(200, {"ok": True, "cancelled": True})
                self.server.result_box["result"] = None
                self.server.finished.set()
                return
            if payload.get("action") != "save":
                self._send_json(400, {"ok": False, "message": "Choose Save or Cancel."})
                return

            result, errors = _validate_submission(
                payload, self.server.initial, self.server.saved_secrets
            )
            if errors:
                self._send_json(422, {"ok": False, "errors": errors})
                return

            self.server.result_box["result"] = result
            self._send_json(200, {"ok": True, "saved": True})
            self.server.finished.set()

    return SetupHandler
