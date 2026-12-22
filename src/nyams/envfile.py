"""Atomic .env/compose file writing and .env rendering.

Extracted verbatim from install.py so the write path can be tested and
reused without the Installer class.
"""

import os
import re
import secrets
import stat
import tempfile
from pathlib import Path
from typing import Any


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
    """Render .env deterministically, preserving unknown keys/comments.

    Known keys are sorted, so the same configuration always renders the
    same bytes regardless of dict insertion order (defaults vs loaded
    .env vs wizard submission). Unknown keys/comments already in the
    file follow in their original order, comments staying attached to
    the lines around them.
    """
    lines: list[str] = []
    for key in sorted(config, key=str):
        value = config[key]
        if value is None:
            # Unset (e.g. session TTL falling back to the legacy name):
            # omit rather than rendering the literal string "None".
            continue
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
