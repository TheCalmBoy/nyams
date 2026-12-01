"""Integrations with services hosted outside the NYAMS Compose project."""

import json
import socket
import subprocess
import time
from typing import Any
from urllib.parse import urlsplit

import requests
from rich.console import Console

console = Console()

EXTERNAL_PROWLARR_APPS = (
    ("SONARR", "Sonarr", "SonarrSettings", "SONARR_API_KEY"),
    ("RADARR", "Radarr", "RadarrSettings", "RADARR_API_KEY"),
    ("LIDARR", "Lidarr", "LidarrSettings", "LIDARR_API_KEY"),
)


def _field_value(app: dict[str, Any], name: str) -> Any:
    for field in app.get("fields", []):
        if field.get("name") == name:
            return field.get("value")
    return None


def _merge_fields(
    existing: list[dict[str, Any]], updates: dict[str, Any]
) -> list[dict[str, Any]]:
    fields = [dict(field) for field in existing]
    by_name = {field.get("name"): field for field in fields}
    for name, value in updates.items():
        if name in by_name:
            by_name[name]["value"] = value
        else:
            fields.append({"name": name, "value": value})
    return fields


def _is_local_host(host: str) -> bool:
    """Return whether a URL host resolves to an address assigned to this machine."""
    try:
        target_addresses = {
            result[4][0].split("%", 1)[0]
            for result in socket.getaddrinfo(host, None)
        }
    except OSError:
        return False
    if not target_addresses:
        return False

    try:
        result = subprocess.run(
            ["ip", "-json", "address", "show"],
            check=True,
            capture_output=True,
            text=True,
            timeout=3,
        )
        interfaces = json.loads(result.stdout)
        local_addresses = {
            address.get("local", "").split("%", 1)[0]
            for interface in interfaces
            for address in interface.get("addr_info", [])
        }
    except (OSError, subprocess.SubprocessError, ValueError, TypeError):
        return False
    return bool(target_addresses & local_addresses)


def register_external_prowlarr(config: dict[str, Any]) -> None:
    """Create or update NYAMS apps in an externally hosted Prowlarr instance."""
    prowlarr_url = str(config.get("EXTERNAL_PROWLARR_URL", "")).rstrip("/")
    api_key = str(config.get("EXTERNAL_PROWLARR_API_KEY", ""))
    if not prowlarr_url or not api_key:
        console.print(
            "[red]External Prowlarr URL or API key is missing. Run `nyams install` to configure it.[/red]"
        )
        return

    endpoint = f"{prowlarr_url}/api/v1/applications"
    headers = {"X-Api-Key": api_key, "Content-Type": "application/json"}
    try:
        response = requests.get(endpoint, headers=headers, timeout=20)
        response.raise_for_status()
        applications: list[dict[str, Any]] = response.json()
        if not isinstance(applications, list):
            raise ValueError("Prowlarr returned an unexpected applications response")
    except (requests.RequestException, ValueError) as exc:
        console.print(
            "[red]Could not connect to external Prowlarr. Check its base URL, URL base, API key, and network access.[/red]"
        )
        console.print(f"[dim]{exc}[/dim]")
        return

    registered = 0
    skipped: list[str] = []
    for service_prefix, implementation, contract, api_key_name in EXTERNAL_PROWLARR_APPS:
        if not config.get(f"{service_prefix}_ENABLED", True):
            continue
        if config.get(f"{service_prefix}_MODE", "local") == "external":
            app_url = str(config.get(f"{service_prefix}_EXTERNAL_URL", "")).rstrip("/")
            service_api_key = str(config.get(f"{service_prefix}_EXTERNAL_API_KEY", ""))
        else:
            app_url = str(config.get(f"{service_prefix}_PROWLARR_URL", "")).rstrip("/")
            service_api_key = str(config.get(api_key_name, ""))
        if not app_url or not service_api_key:
            skipped.append(implementation)
            continue

        name = f"{implementation} (NYAMS)"
        fields_update = {
            "prowlarrUrl": prowlarr_url,
            "baseUrl": app_url,
            "apiKey": service_api_key,
        }
        existing = next(
            (
                app
                for app in applications
                if app.get("name") == name
                or (
                    app.get("implementation") == implementation
                    and _field_value(app, "baseUrl") == app_url
                )
            ),
            None,
        )

        payload: dict[str, Any] = {
            "name": name,
            "implementation": implementation,
            "configContract": contract,
            "syncLevel": "addOnly",
            "fields": _merge_fields(existing.get("fields", []), fields_update)
            if existing
            else [
                {"name": field_name, "value": value}
                for field_name, value in fields_update.items()
            ],
        }

        try:
            if existing:
                payload["id"] = existing["id"]
                app_response = requests.put(
                    f"{endpoint}/{existing['id']}",
                    headers=headers,
                    json={**existing, **payload},
                    timeout=20,
                )
            else:
                app_response = requests.post(
                    endpoint, headers=headers, json=payload, timeout=20
                )
            app_response.raise_for_status()
            registered += 1
        except requests.RequestException as exc:
            console.print(
                f"[red]Could not register {implementation} with external Prowlarr. Check the URL Prowlarr uses to reach it and its API key.[/red]"
            )
            console.print(f"[dim]{exc}[/dim]")
            continue

    if registered:
        console.print(
            f"[green]Registered or updated {registered} app(s) in external Prowlarr.[/green]"
        )
    if skipped:
        console.print(
            "[yellow]Skipped app registration because no Prowlarr-reachable URL was provided for: "
            + ", ".join(skipped)
            + ".[/yellow]"
        )


def configure_external_qbittorrent(config: dict[str, Any]) -> None:
    """Connect enabled local or external Arr apps to an existing qBittorrent."""
    if not config.get("QBITTORRENT_ENABLED") or config.get("QBITTORRENT_MODE") != "external":
        return

    qbit_url = str(config.get("QBITTORRENT_EXTERNAL_URL", "")).rstrip("/")
    remote_path = str(config.get("QBITTORRENT_EXTERNAL_REMOTE_PATH", "")).rstrip("/\\")
    local_path = str(config.get("QBITTORRENT_EXTERNAL_LOCAL_PATH", "")).rstrip("/\\")
    parsed = urlsplit(qbit_url)
    if not parsed.hostname or not remote_path or not local_path:
        console.print("[red]External qBittorrent is missing its URL or download path mapping.[/red]")
        return

    qbit_host = parsed.hostname
    if qbit_host.casefold() in {"localhost", "localhost.localdomain"} or _is_local_host(
        qbit_host
    ):
        # A host's LAN IP is not necessarily reachable from rootless Podman
        # containers; this alias is provided for container-to-host traffic.
        qbit_host = "host.containers.internal"
    qbit_port = parsed.port or (443 if parsed.scheme == "https" else 80)
    qbit_url_base = parsed.path.strip("/")
    category_fields = {
        "SONARR": ("Sonarr", "v3", "tvCategory", "tv"),
        "RADARR": ("Radarr", "v3", "movieCategory", "movies"),
        "LIDARR": ("Lidarr", "v1", "musicCategory", "music"),
    }
    configured = 0
    failed: list[str] = []

    for prefix, (title, api_version, category_name, category) in category_fields.items():
        if not config.get(f"{prefix}_ENABLED", False):
            continue
        if config.get(f"{prefix}_MODE") == "external":
            failed.append(f"{title} (configure qBittorrent and its download path mapping in the external app)")
            continue
        else:
            port = {"SONARR": 8989, "RADARR": 7878, "LIDARR": 8686}[prefix]
            app_url = f"http://127.0.0.1:{port}"
            api_key = str(config.get(f"{prefix}_API_KEY", ""))
        if not app_url or not api_key:
            failed.append(f"{title} (missing URL or API key)")
            continue

        root = f"{app_url}/api/{api_version}"
        headers = {"X-Api-Key": api_key, "Content-Type": "application/json"}
        try:
            ready = False
            for _ in range(15):
                try:
                    status = requests.get(f"{root}/system/status", headers=headers, timeout=5)
                    if status.ok:
                        ready = True
                        break
                except requests.RequestException:
                    pass
                time.sleep(2)
            if not ready:
                failed.append(f"{title} (not reachable)")
                continue

            schema_response = requests.get(
                f"{root}/downloadclient/schema", headers=headers, timeout=15
            )
            schema_response.raise_for_status()
            schemas = schema_response.json()
            schema = next(
                (
                    item for item in schemas
                    if str(item.get("implementation", "")).casefold() == "qbittorrent"
                ),
                None,
            )
            if schema is None:
                failed.append(f"{title} (qBittorrent client type unavailable)")
                continue

            updates: dict[str, Any] = {
                "host": qbit_host,
                "port": qbit_port,
                "useSsl": parsed.scheme == "https",
                "urlBase": qbit_url_base,
                "username": str(config.get("QBITTORRENT_EXTERNAL_USERNAME", "")),
                "password": str(config.get("QBITTORRENT_EXTERNAL_PASSWORD", "")),
                category_name: category,
            }
            schema["name"] = "qBittorrent (NYAMS)"
            schema["enable"] = True
            schema["fields"] = _merge_fields(schema.get("fields", []), updates)

            clients_response = requests.get(f"{root}/downloadclient", headers=headers, timeout=15)
            clients_response.raise_for_status()
            clients = clients_response.json()
            existing = next(
                (
                    item for item in clients
                    if item.get("name") == "qBittorrent (NYAMS)"
                    or str(item.get("implementation", "")).casefold() == "qbittorrent"
                ),
                None,
            )
            if existing:
                schema["id"] = existing["id"]
                response = requests.put(
                    f"{root}/downloadclient/{existing['id']}",
                    headers=headers,
                    json={**existing, **schema},
                    timeout=20,
                )
            else:
                response = requests.post(
                    f"{root}/downloadclient", headers=headers, json=schema, timeout=20
                )
            response.raise_for_status()

            mapping_response = requests.get(
                f"{root}/remotepathmapping", headers=headers, timeout=15
            )
            mapping_response.raise_for_status()
            mappings = mapping_response.json()
            mapping = next(
                (
                    item for item in mappings
                    if item.get("host", "").casefold() == qbit_host.casefold()
                    and item.get("remotePath", "").rstrip("/\\") == remote_path
                ),
                None,
            )
            path_payload = {
                "host": qbit_host,
                "remotePath": remote_path,
                "localPath": "/external-downloads",
            }
            if mapping:
                path_payload["id"] = mapping["id"]
                path_response = requests.put(
                    f"{root}/remotepathmapping/{mapping['id']}",
                    headers=headers,
                    json={**mapping, **path_payload},
                    timeout=15,
                )
            else:
                path_response = requests.post(
                    f"{root}/remotepathmapping",
                    headers=headers,
                    json=path_payload,
                    timeout=15,
                )
            path_response.raise_for_status()
            configured += 1
        except (requests.RequestException, ValueError, TypeError, KeyError) as exc:
            failed.append(f"{title} (configuration failed: {exc.__class__.__name__})")

    if configured:
        console.print(f"[green]Connected {configured} Arr app(s) to external qBittorrent.[/green]")
    if failed:
        console.print("[yellow]Could not configure: " + ", ".join(failed) + ".[/yellow]")
