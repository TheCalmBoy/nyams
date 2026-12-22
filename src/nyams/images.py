"""Deterministic container-image overrides.

NYAMS templates intentionally float (``:latest`` or untagged, which is
the same thing) so a personal stack picks up upstream fixes, and
Watchtower can auto-update labelled services. That is not reproducible:
two installs a week apart run different code.

Pinning digests in the templates would fix that but they would rot and
could not be verified from here, so instead the user pins exactly the
services they care about::

    NYAMS_IMAGE_OVERRIDES="sonarr=lscr.io/linuxserver/sonarr@sha256:<64 hex>,jellyfin=lscr.io/linuxserver/jellyfin:10.10.7"

in the protected ``.env`` file (or the process environment, which wins),
then re-saves setup. Overrides are validated and applied to the
generated Compose file on every save; an override for a known but
disabled service is reported and ignored, an unknown service name is
an error (it is almost certainly a typo).
"""

import re
from typing import Any

# repository[:tag][@sha256:digest]; repository must be lowercase, tag may
# not start with '.' or '-'. No interpolation, whitespace, or leading '-'
# (flag injection into podman pull).
_IMAGE_RE = re.compile(
    r"[a-z0-9]+(?:[._-][a-z0-9]+)*(?::[0-9]+)?"
    r"(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)+"
    r"(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?"
    r"(?:@sha256:[0-9a-f]{64})?"
)
_SERVICE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")


def parse_image_overrides(raw: str | None) -> dict[str, str]:
    """Parse ``service=image,...`` into a dict sorted by service name."""
    overrides: dict[str, str] = {}
    for entry in str(raw or "").split(","):
        entry = entry.strip()
        if not entry:
            continue
        service, sep, image = entry.partition("=")
        service, image = service.strip(), image.strip()
        if not sep or not _SERVICE_RE.fullmatch(service):
            raise ValueError(
                f"Invalid NYAMS_IMAGE_OVERRIDES entry {entry!r}; "
                "expected service=image[,service=image...]."
            )
        if service in overrides:
            raise ValueError(f"Duplicate image override for {service!r}.")
        if not _IMAGE_RE.fullmatch(image):
            raise ValueError(
                f"Invalid image reference for {service!r}: {image!r}. Use a "
                "full reference such as registry.example/name:tag or "
                "registry.example/name@sha256:<64 hex digits>."
            )
        overrides[service] = image
    return dict(sorted(overrides.items()))


def apply_image_overrides(
    compose_data: dict[str, Any],
    raw: str | None,
    known_services: set[str],
) -> list[str]:
    """Apply overrides to generated compose data; return warnings.

    Raises ValueError for malformed overrides or unknown service names,
    before anything is written.
    """
    warnings: list[str] = []
    services = compose_data.get("services") or {}
    for service, image in parse_image_overrides(raw).items():
        if service in services and isinstance(services[service], dict):
            services[service]["image"] = image
        elif service in known_services:
            warnings.append(
                f"Image override for {service} ignored: service is not "
                "in the generated Compose file (disabled or external)."
            )
        else:
            raise ValueError(
                f"Image override for unknown service {service!r}; "
                "check the service name."
            )
    return warnings
