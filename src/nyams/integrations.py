"""Integrations with services hosted outside the NYAMS Compose project."""

from typing import Any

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
