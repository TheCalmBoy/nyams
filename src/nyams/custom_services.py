"""Allowlist validation for user-supplied extra Compose services.

Extracted verbatim from wizard.py. This validator runs on EVERY save
path (wizard submit, dashboard toggle re-reading custom-services.yml,
installer save), so it must not depend on the wizard HTTP server.
"""

import os
import re
from pathlib import Path
from typing import Any

MANAGED_SERVICES = {
    "jellyfin", "emby", "plex", "silo", "qbittorrent", "sabnzbd",
    "sonarr", "radarr", "lidarr", "prowlarr", "bazarr", "flaresolverr",
    "gluetun", "homepage", "watchtower", "seerr", "unpackerr", "recyclarr",
}
FORBIDDEN_CUSTOM_SERVICE_KEYS = {"devices", "cap_add", "privileged"}

# Custom services are an allowlist, not a denylist: anything not listed
# (privileged, devices, cap_add, network_mode, pid/ipc, env_file, user,
# command/entrypoint, security_opt, volumes_from, extends, cgroup, ...)
# is rejected. This validator runs on EVERY save path (wizard submit,
# dashboard toggle re-reading custom-services.yml, installer save).
ALLOWED_CUSTOM_SERVICE_KEYS = {
    "image", "container_name", "ports", "expose", "environment", "volumes",
    "restart", "depends_on", "labels", "healthcheck", "read_only", "tmpfs",
    "stop_grace_period", "profiles", "pull_policy", "working_dir",
    "hostname", "networks", "cap_drop",
}
CONTAINER_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]+")
# Interpolation a custom service may use; anything else could pull secrets
# out of .env into the custom container.
_ALLOWED_INTERPOLATION = {"TZ", "PUID", "PGID"}
_INTERPOLATION_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)[^}]*\}|\$([A-Za-z_][A-Za-z0-9_]*)")


def _check_interpolation(value: str, service_name: str, extra: set[str] | None = None) -> None:
    allowed = _ALLOWED_INTERPOLATION | (extra or set())
    for match in _INTERPOLATION_RE.finditer(value.replace("$$", "")):
        var = match.group(1) or match.group(2)
        if var not in allowed:
            raise ValueError(
                f"`{service_name}` may not interpolate ${{{var}}} from NYAMS configuration."
            )

def _validate_volume_source(source: str, service_name: str, roots: list[Path]) -> None:
    """Bind sources must live under the install/media roots; named volumes ok."""
    if not source or "\x00" in source:
        raise ValueError(f"`{service_name}` has an invalid volume source.")
    # Allowed interpolation prefixes resolve to known roots.
    for var in ("MEDIA_DIRECTORY", "INSTALL_DIRECTORY"):
        for prefix in (f"${{{var}}}", f"${var}"):
            if source == prefix or source.startswith(prefix + "/"):
                rest = source[len(prefix):].lstrip("/")
                if ".." in Path(rest).parts:
                    raise ValueError(f"`{service_name}` volume escapes its allowed folder.")
                return
    _check_interpolation(source, service_name)
    expanded = Path(source).expanduser()
    if "/" not in source and "\\" not in source and not source.startswith("."):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", source):
            raise ValueError(f"`{service_name}` has an invalid volume name `{source}`.")
        return  # named volume
    if not expanded.is_absolute():
        # Relative to the install directory (compose project dir).
        if not roots:
            raise ValueError(f"`{service_name}` relative volume `{source}` cannot be verified.")
        candidate = (roots[0] / expanded)
    else:
        candidate = expanded
    resolved = Path(os.path.normpath(candidate))
    for root in roots:
        root_resolved = Path(os.path.normpath(root.expanduser()))
        if resolved == root_resolved or root_resolved in resolved.parents:
            return
    raise ValueError(
        f"`{service_name}` volume source `{source}` is outside the NYAMS "
        "install and media folders; custom services may only mount those "
        "or named volumes."
    )

def validate_custom_services(
    services: Any,
    *,
    install_directory: Path | str | None = None,
    media_directory: Path | str | None = None,
) -> dict[str, Any]:
    """Validate custom compose services against the allowlist. Raises ValueError."""
    if services is None:
        return {}
    if not isinstance(services, dict):
        raise ValueError("Additional services must be a `services:` mapping.")
    roots = [Path(p) for p in (install_directory, media_directory) if p]
    seen_container_names: set[str] = set()
    for service_name, service in services.items():
        if not isinstance(service_name, str) or not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9_.-]*", service_name
        ):
            raise ValueError(f"`{service_name}` is not a valid Compose service name.")
        if service_name in MANAGED_SERVICES:
            raise ValueError(
                f"`{service_name}` is managed by NYAMS; choose another service name."
            )
        if not isinstance(service, dict):
            raise ValueError(f"`{service_name}` must be a mapping.")
        unknown = set(service) - ALLOWED_CUSTOM_SERVICE_KEYS
        if unknown:
            raise ValueError(
                f"`{service_name}` uses unsupported setting(s): "
                + ", ".join(sorted(str(k) for k in unknown))
                + ". Custom services may only use: "
                + ", ".join(sorted(ALLOWED_CUSTOM_SERVICE_KEYS))
                + "."
            )
        image = service.get("image")
        if not isinstance(image, str) or not image.strip() or any(
            c.isspace() for c in image
        ):
            raise ValueError(f"`{service_name}` needs an `image` value (builds are not allowed).")
        _check_interpolation(image, service_name)
        container_name = service.get("container_name")
        if container_name is not None:
            if not isinstance(container_name, str) or not CONTAINER_NAME_RE.fullmatch(container_name):
                raise ValueError(f"`{service_name}` has an invalid container_name.")
            if container_name in seen_container_names or container_name in MANAGED_SERVICES:
                raise ValueError(f"container_name `{container_name}` is already in use.")
            seen_container_names.add(container_name)
        for entry in service.get("volumes") or []:
            if isinstance(entry, str):
                parts = entry.split(":")
                if parts[-1] in {"ro", "rw", "z", "Z", "U", "shared", "slave", "private", "rshared", "rslave", "rprivate"}:
                    parts = parts[:-1]
                if len(parts) < 2:
                    raise ValueError(f"`{service_name}` volume `{entry}` needs source:target.")
                source = ":".join(parts[:-1])
                _validate_volume_source(source, service_name, roots)
            elif isinstance(entry, dict):
                if entry.get("type") not in (None, "volume", "bind", "tmpfs"):
                    raise ValueError(f"`{service_name}` volume type is not allowed.")
                if entry.get("type") == "bind" or entry.get("source"):
                    _validate_volume_source(str(entry.get("source", "")), service_name, roots)
            else:
                raise ValueError(f"`{service_name}` has an invalid volume entry.")
        env = service.get("environment") or []
        env_items = env.items() if isinstance(env, dict) else (
            (str(e).split("=", 1) + [""])[:2] for e in env
        )
        for _key, value in env_items:
            _check_interpolation(str(value), service_name)
        labels = service.get("labels") or []
        label_values = labels.values() if isinstance(labels, dict) else labels
        for value in label_values:
            _check_interpolation(str(value), service_name)
        networks = service.get("networks") or []
        network_names = networks.keys() if isinstance(networks, dict) else networks
        for network in network_names:
            if network not in ("default", "nyams_default"):
                raise ValueError(f"`{service_name}` may only join the default NYAMS network.")
        depends = service.get("depends_on") or []
        depends_names = depends.keys() if isinstance(depends, dict) else depends
        for dep in depends_names:
            if not isinstance(dep, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", dep):
                raise ValueError(f"`{service_name}` has an invalid depends_on entry.")
        for entry in service.get("ports") or []:
            _validate_port(entry, service_name)
    return services

def _validate_port(entry: Any, service_name: str) -> None:
    if isinstance(entry, dict):
        for key in ("published", "target"):
            value = entry.get(key)
            if value is not None and not (str(value).isdigit() and 1 <= int(value) <= 65535):
                raise ValueError(f"`{service_name}` has an invalid port.")
        host_ip = entry.get("host_ip")
        if host_ip and str(host_ip) not in ("127.0.0.1", "::1", "localhost"):
            raise ValueError(f"`{service_name}` ports may only bind loopback; publish via your own proxy for LAN access.")
        return
    text = str(entry).strip()
    if not re.fullmatch(r"(?:127\.0\.0\.1:|\[::1\]:|localhost:)?\d{1,5}:\d{1,5}(?:/(?:tcp|udp))?", text) and not re.fullmatch(r"\d{1,5}(?:/(?:tcp|udp))?", text):
        # Unqualified host ports would bind all interfaces; require loopback.
        raise ValueError(
            f"`{service_name}` port `{text}` must bind loopback, e.g. 127.0.0.1:8080:80."
        )
    port_part = re.sub(r"^(?:127\.0\.0\.1|\[::1\]|localhost):", "", text.split("/")[0])
    numbers = [int(n) for n in port_part.split(":")]
    if any(not 1 <= n <= 65535 for n in numbers):
        raise ValueError(f"`{service_name}` has an out-of-range port.")
