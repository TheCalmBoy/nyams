"""Integrations with services hosted outside the NYAMS Compose project."""

import json
import re
import socket
import subprocess
import time
from typing import Any
from urllib.parse import urlsplit

import requests

from ._console import console

EXTERNAL_PROWLARR_APPS = (
    ("SONARR", "Sonarr", "SonarrSettings", "SONARR_API_KEY"),
    ("RADARR", "Radarr", "RadarrSettings", "RADARR_API_KEY"),
    ("LIDARR", "Lidarr", "LidarrSettings", "LIDARR_API_KEY"),
)

# Objects carrying this exact name are owned by NYAMS. When the entered
# qBittorrent is on this machine, a client pointing at this machine
# (loopback/container-host alias) on the configured qBittorrent port is
# also reconciled automatically -- that is the stale
# host.containers.internal-under-host-networking case, and fixing it by hand
# in every Arr app is exactly what NYAMS exists to avoid. When the entered
# qBittorrent is another machine, alias clients/mappings are never adopted,
# and clients pointing at other machines are left strictly alone.
NYAMS_QBIT_CLIENT_NAME = "qBittorrent (NYAMS)"
_THIS_MACHINE_HOSTS = {"localhost", "localhost.localdomain", "127.0.0.1", "::1",
                       "host.containers.internal"}
# Container-side mount of QBITTORRENT_EXTERNAL_LOCAL_PATH (see install.py).
# A remote-path mapping whose localPath is exactly this is NYAMS-era.
NYAMS_EXTERNAL_LOCAL_PATH = "/external-downloads"


def _field_value(app: dict[str, Any], name: str) -> Any:
    fields = app.get("fields")
    if not isinstance(fields, list):
        return None
    for field in fields:
        if isinstance(field, dict) and field.get("name") == name:
            return field.get("value")
    return None


def _merge_fields(
    existing: Any, updates: dict[str, Any]
) -> list[dict[str, Any]]:
    fields = (
        [dict(field) for field in existing if isinstance(field, dict)]
        if isinstance(existing, list)
        else []
    )
    by_name = {field.get("name"): field for field in fields}
    for name, value in updates.items():
        if name in by_name:
            by_name[name]["value"] = value
        else:
            fields.append({"name": name, "value": value})
    return fields


def _scrub(text: str, secrets: Any = ()) -> str:
    out = " ".join(str(text).split())[:300]
    for secret in secrets:
        if secret and len(str(secret)) >= 4:
            out = out.replace(str(secret), "***")
    return re.sub(r"(?i)(apikey=)[^&\s]+", r"\1***", out)


def _check_response(response: Any, method: str = "", path: str = "",
                    secrets: Any = ()) -> None:
    """Raise for HTTP errors and for redirects.

    Every request in this module is made with ``allow_redirects=False`` so an
    API key is never forwarded to a redirect target. ``raise_for_status``
    alone would let a 3xx through as success, so reject it explicitly.
    """
    status = getattr(response, "status_code", 0)
    where = f"{method} {path} " if method and path else ""
    if isinstance(status, int) and 300 <= status < 400:
        raise requests.RequestException(
            f"{where}unexpected redirect (HTTP {status}); refusing to follow it with an API key"
        )
    if isinstance(status, int) and status >= 400:
        snippet = ""
        try:
            data = response.json()
        except Exception:
            data = None
        if isinstance(data, list):
            parts = [f"{item.get('propertyName', '')}: {item.get('errorMessage', '')}"
                     for item in data[:3] if isinstance(item, dict)]
            snippet = _scrub("; ".join(parts), secrets)
        elif isinstance(data, dict):
            snippet = _scrub(str(data.get("message") or data.get("errorMessage")
                                 or data.get("title") or ""), secrets)
        if not snippet:
            text = getattr(response, "text", "") or ""
            snippet = _scrub(text, secrets) if "<" not in text[:50] else ""
        raise requests.HTTPError(
            f"{where}-> HTTP {status}" + (f": {snippet}" if snippet else ""),
            response=response)


def _json_list(response: Any, what: str) -> list[dict[str, Any]]:
    """Parse a JSON response that must be a list of objects.

    Malformed payloads (non-JSON, a dict, a list of scalars, ...) raise
    ValueError instead of crashing later with AttributeError/TypeError.
    Non-object entries are dropped rather than trusted.
    """
    data = response.json()
    if not isinstance(data, list):
        raise ValueError(f"{what} returned an unexpected response (expected a list)")
    return [item for item in data if isinstance(item, dict)]


def _valid_id(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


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
            if isinstance(interface, dict)
            for address in interface.get("addr_info", [])
            if isinstance(address, dict)
        }
    except (OSError, subprocess.SubprocessError, ValueError, TypeError):
        return False
    return bool(target_addresses & local_addresses)


def _container_network_mode(container_name: str) -> str | None:
    """Return a container's NetworkMode via podman inspect, or None.

    The generated Compose file puts Arr apps on the bridge network, but a
    hand-edited/older install may run them with host networking. The correct
    address for a qBittorrent on this machine depends on that mode, so ask
    Podman instead of assuming. Any failure (no podman, container not
    created yet) returns None and the caller falls back to bridge behaviour.
    """
    try:
        result = subprocess.run(
            [
                "podman",
                "inspect",
                "--format",
                "{{.HostConfig.NetworkMode}}",
                "--",
                container_name,
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    mode = result.stdout.strip().casefold()
    return mode or None


def _is_host_network_mode(network_mode: str | None) -> bool:
    return bool(network_mode) and network_mode.casefold() == "host"


def _is_this_machine_host(host: str) -> bool:
    """Whether an entered qBittorrent host is this machine (alias/loopback
    or an address assigned to a local interface), vs another machine."""
    return host.strip().casefold() in _THIS_MACHINE_HOSTS or _is_local_host(host)


def _resolve_qbit_host(
    qbit_host: str,
    network_mode: str | None,
    is_this_machine: bool | None = None,
) -> str:
    """Pick the host an Arr app should use to reach this machine's qBittorrent.

    - Host networking: the Arr app shares the host network namespace, so
      loopback is correct and ``host.containers.internal`` is meaningless.
    - Bridge networking (the generated Compose default, and the fallback
      when the mode cannot be detected): ``localhost`` would point back
      into the Arr container, so use ``host.containers.internal``.
    - A qBittorrent on some other machine is left exactly as entered.
    """
    host = qbit_host.strip()
    if is_this_machine is None:
        is_this_machine = _is_this_machine_host(host)
    if not is_this_machine:
        return host
    if _is_host_network_mode(network_mode):
        return "127.0.0.1"
    return "host.containers.internal"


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
        response = requests.get(
            endpoint, headers=headers, timeout=20, allow_redirects=False
        )
        _check_response(response)
        applications = _json_list(response, "Prowlarr")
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
        # Only ever update an app NYAMS created (exact NYAMS name). An app
        # the user registered themselves -- even for the same Arr instance --
        # must not be renamed, downgraded, or otherwise hijacked.
        existing = next(
            (app for app in applications if app.get("name") == name),
            None,
        )
        if existing is None:
            foreign = next(
                (
                    app
                    for app in applications
                    if app.get("implementation") == implementation
                    and _field_value(app, "baseUrl") == app_url
                ),
                None,
            )
            if foreign is not None:
                skipped.append(
                    f"{implementation} (an app you created already points at "
                    f"{app_url}; NYAMS will not modify it)"
                )
                continue
        elif not _valid_id(existing.get("id")):
            skipped.append(f"{implementation} (existing NYAMS app has no valid id)")
            continue

        payload: dict[str, Any] = {
            "name": name,
            "implementation": implementation,
            "configContract": contract,
            # Preserve the sync level on an app NYAMS already owns instead
            # of silently resetting it on every run.
            "syncLevel": existing.get("syncLevel", "addOnly")
            if existing
            else "addOnly",
            "fields": _merge_fields(existing.get("fields"), fields_update)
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
                    allow_redirects=False,
                )
            else:
                app_response = requests.post(
                    endpoint,
                    headers=headers,
                    json=payload,
                    timeout=20,
                    allow_redirects=False,
                )
            _check_response(app_response)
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
            "[yellow]Skipped app registration for: "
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
    try:
        parsed_port = parsed.port
    except ValueError:
        parsed_port = None
        console.print("[red]External qBittorrent URL has an invalid port.[/red]")
        return
    if not parsed.hostname or not remote_path or not local_path:
        console.print("[red]External qBittorrent is missing its URL or download path mapping.[/red]")
        return

    entered_host = parsed.hostname
    # Alias (non-NYAMS, this-machine) clients/mappings may only be adopted
    # when the entered qBittorrent is on this machine. If the user entered
    # another machine, a loopback/alias client or mapping in the Arr app
    # belongs to some other (local) qBittorrent and is left strictly alone.
    entered_is_this_machine = _is_this_machine_host(entered_host)
    qbit_port = parsed_port or (443 if parsed.scheme == "https" else 80)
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

        # The right qBittorrent host depends on how this Arr container is
        # networked: host networking -> 127.0.0.1, bridge -> the
        # container-to-host alias. An explicit <PREFIX>_NETWORK_MODE in the
        # config wins (useful when the container does not exist yet);
        # otherwise ask Podman. Unknown mode falls back to bridge, which is
        # what the generated Compose file creates.
        network_mode = (
            str(config.get(f"{prefix}_NETWORK_MODE", "")).strip().casefold()
            or _container_network_mode(prefix.casefold())
        )
        qbit_host = _resolve_qbit_host(
            entered_host, network_mode, entered_is_this_machine
        )

        root = f"{app_url}/api/{api_version}"
        headers = {"X-Api-Key": api_key, "Content-Type": "application/json"}
        try:
            ready = False
            last_status = ""
            for _ in range(15):
                try:
                    status = requests.get(
                        f"{root}/system/status",
                        headers=headers,
                        timeout=5,
                        allow_redirects=False,
                    )
                    last_status = f"HTTP {status.status_code}"
                    if status.status_code == 200:
                        ready = True
                        break
                except requests.RequestException as exc:
                    last_status = type(exc).__name__
                time.sleep(2)
            if not ready:
                failed.append(f"{title} (not reachable; last: {last_status or 'no response'} from GET /api/{api_version}/system/status)")
                continue

            schema_response = requests.get(
                f"{root}/downloadclient/schema",
                headers=headers,
                timeout=15,
                allow_redirects=False,
            )
            _check_response(schema_response, "GET", f"/api/{api_version}/downloadclient/schema", (api_key,))
            schemas = _json_list(schema_response, f"{title} download client schema")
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

            clients_response = requests.get(
                f"{root}/downloadclient",
                headers=headers,
                timeout=15,
                allow_redirects=False,
            )
            _check_response(clients_response, "GET", f"/api/{api_version}/downloadclient", (api_key,))
            clients = _json_list(clients_response, f"{title} download clients")
            # Only ever update the client NYAMS created. A qBittorrent
            # client the user added themselves is never overwritten,
            # renamed, or schema-reset.
            existing = next(
                (
                    item for item in clients
                    if item.get("name") == NYAMS_QBIT_CLIENT_NAME
                ),
                None,
            )
            adopted_client = False
            if existing is None and entered_is_this_machine:
                # Adopt a this-machine-alias client on the configured port:
                # it is the stale host.containers.internal-under-host-net
                # (or loopback-under-bridge) case. Never when the entered
                # qBittorrent is another machine -- then an alias client
                # is the user's own client for a local qBittorrent.
                existing = next(
                    (
                        item for item in clients
                        if str(item.get("implementation", "")).casefold() == "qbittorrent"
                        and str(_field_value(item, "host") or "").casefold() in _THIS_MACHINE_HOSTS
                        and _field_value(item, "port") in (qbit_port, str(qbit_port))
                    ),
                    None,
                )
                adopted_client = existing is not None
            if existing is None and any(
                str(item.get("implementation", "")).casefold() == "qbittorrent"
                for item in clients
            ):
                failed.append(
                    f"{title} (you already have a qBittorrent download client "
                    "NYAMS did not create; NYAMS will not modify it)"
                )
                continue
            if existing is not None and not _valid_id(existing.get("id")):
                failed.append(f"{title} (existing NYAMS qBittorrent client has no valid id)")
                continue

            if existing:
                # Merge into the existing client's fields so settings NYAMS
                # does not manage survive, instead of resetting to schema.
                if adopted_client:
                    # Adopted (not NYAMS-owned): correct only where the
                    # client points. Preserve name, enable, category and
                    # credentials exactly as the user set them.
                    payload = {
                        **existing,
                        "fields": _merge_fields(
                            existing.get("fields"),
                            {name: updates[name]
                             for name in ("host", "port", "useSsl", "urlBase")},
                        ),
                    }
                else:
                    payload = {
                        **existing,
                        "name": existing.get("name") or NYAMS_QBIT_CLIENT_NAME,
                        "enable": True,
                        "fields": _merge_fields(existing.get("fields"), updates),
                    }
                # Skip no-op PUT: Servarr re-tests qBit login on save,
                # which can re-trigger an IP ban on every restart.
                desired = {name: updates[name] for name in
                           ("host", "port", "useSsl", "urlBase")}
                if not adopted_client:
                    desired[category_name] = category
                    if updates.get("username"):
                        desired["username"] = updates["username"]
                if all(_field_value(existing, k) == v or
                       str(_field_value(existing, k)) == str(v)
                       for k, v in desired.items()):
                    response = None
                else:
                    response = requests.put(
                        f"{root}/downloadclient/{existing['id']}",
                        headers=headers,
                        json=payload,
                        timeout=20,
                        allow_redirects=False,
                    )
            else:
                payload = {
                    **schema,
                    "name": NYAMS_QBIT_CLIENT_NAME,
                    "enable": True,
                    "fields": _merge_fields(schema.get("fields"), updates),
                }
                response = requests.post(
                    f"{root}/downloadclient",
                    headers=headers,
                    json=payload,
                    timeout=20,
                    allow_redirects=False,
                )
            if response is not None:
                _check_response(response, "PUT" if existing else "POST", f"/api/{api_version}/downloadclient", (api_key, updates.get('password')))

            mapping_response = requests.get(
                f"{root}/remotepathmapping",
                headers=headers,
                timeout=15,
                allow_redirects=False,
            )
            _check_response(mapping_response, "GET", f"/api/{api_version}/remotepathmapping", (api_key,))
            mappings = _json_list(mapping_response, f"{title} remote path mappings")

            def _norm(value: Any) -> str:
                return value.rstrip("/\\") if isinstance(value, str) else ""

            mapping = next(
                (
                    item for item in mappings
                    if isinstance(item.get("host"), str)
                    and item["host"].casefold() == qbit_host.casefold()
                    and _norm(item.get("remotePath")) == remote_path
                ),
                None,
            )
            adopted_mapping = False
            if mapping is None and entered_is_this_machine:
                # Adopt a stale this-machine-alias mapping only on evidence
                # it is NYAMS-era / for this qBittorrent: the NYAMS local
                # path marker, or an alias that is wrong for the current
                # network mode while the remote path matches .env. Any
                # other alias mapping is the user's own and is left alone
                # (a fresh mapping is created instead). Never adopt when
                # the entered qBittorrent is another machine.
                mapping = next(
                    (
                        item for item in mappings
                        if isinstance(item.get("host"), str)
                        and item["host"].casefold() in _THIS_MACHINE_HOSTS
                        and (_norm(item.get("localPath")) == NYAMS_EXTERNAL_LOCAL_PATH
                             or (item["host"].casefold() != qbit_host.casefold()
                                 and _norm(item.get("remotePath")) == remote_path))
                    ),
                    None,
                )
                adopted_mapping = mapping is not None
            if mapping is not None and not adopted_mapping and _norm(mapping.get("localPath")):
                # Exact host+remote already, with a local path (the NYAMS
                # mount, the configured local path, or a user-chosen one):
                # already correct; do not silently rewrite where downloads
                # import from. An exact mapping with no local path falls
                # through and is repaired to the NYAMS mount below.
                configured += 1
                continue
            if mapping is not None and not _valid_id(mapping.get("id")):
                failed.append(f"{title} (existing remote path mapping has no valid id)")
                continue
            if adopted_mapping and _norm(mapping.get("localPath")) == local_path:
                # Adopted, but its local path is the configured one: keep it.
                mapping_local_path = mapping["localPath"]
            else:
                # Adopted mapping: correct a stale local path to the NYAMS
                # mount instead of preserving it. A new mapping, and an
                # exact mapping with an empty local path, get it too.
                mapping_local_path = NYAMS_EXTERNAL_LOCAL_PATH
            path_payload: dict[str, Any] = {
                "host": qbit_host,
                "remotePath": remote_path,
                "localPath": mapping_local_path,
            }
            if mapping:
                path_payload["id"] = mapping["id"]
                path_response = requests.put(
                    f"{root}/remotepathmapping/{mapping['id']}",
                    headers=headers,
                    json={**mapping, **path_payload},
                    timeout=15,
                    allow_redirects=False,
                )
            else:
                path_response = requests.post(
                    f"{root}/remotepathmapping",
                    headers=headers,
                    json=path_payload,
                    timeout=15,
                    allow_redirects=False,
                )
            _check_response(path_response, "PUT" if mapping else "POST", f"/api/{api_version}/remotepathmapping", (api_key,))
            configured += 1
        except (requests.RequestException, ValueError, TypeError, KeyError) as exc:
            detail = _scrub(str(exc), (api_key, config.get("QBITTORRENT_EXTERNAL_PASSWORD")))
            failed.append(
                f"{title} (configuration failed: {detail or exc.__class__.__name__}; "
                f"network_mode={network_mode or 'unknown'}, qbit_host={qbit_host})")

    if configured:
        console.print(f"[green]Connected {configured} Arr app(s) to external qBittorrent.[/green]")
    if failed:
        console.print("[yellow]Could not configure: " + ", ".join(failed) + ".[/yellow]")


def reconcile_qbittorrent(config: dict[str, Any]) -> None:
    """Auto-reconcile Arr qBittorrent clients/mappings on start/save.

    Mode-aware host (host-net 127.0.0.1, bridge host.containers.internal)
    and remote path from .env are applied to existing NYAMS-managed (or
    this-machine-alias) clients and stale mappings. No manual steps.
    """
    configure_external_qbittorrent(config)
