"""Pure parsers for Podman/dashboard output.

Extracted verbatim from management.py: no I/O except reading
/proc/meminfo for the host memory total.
"""

import json
import re
import time
from typing import Any


def _token_expired(expires_at: float | None, now: float | None = None) -> bool:
    """Dashboard links expire; relaunching rotates the token."""
    if expires_at is None:
        return False
    return (time.time() if now is None else now) >= expires_at

def _json_lines(raw: str) -> list[dict[str, Any]]:
    try:
        value = json.loads(raw or "[]")
        return value if isinstance(value, list) else [value]
    except json.JSONDecodeError:
        values = []
        for line in raw.splitlines():
            try:
                item = json.loads(line)
                if isinstance(item, dict):
                    values.append(item)
            except json.JSONDecodeError:
                continue
        return values

def _parse_percent(value: Any) -> float | None:
    match = re.fullmatch(r"\s*([0-9]+(?:\.[0-9]+)?)\s*%\s*", str(value or ""))
    return float(match.group(1)) if match else None

def _parse_used_bytes(value: Any) -> int | None:
    """Parse the used side of Podman's `MemUsage` reading into bytes."""
    used = str(value or "").split("/", 1)[0].strip()
    match = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)\s*([KMGTPE]?i?B)", used, re.IGNORECASE)
    if not match:
        return None
    amount = float(match.group(1))
    unit = match.group(2).upper()
    if unit == "B":
        return int(amount)
    exponent = "KMGTPE".index(unit[0]) + 1
    base = 1024 if "I" in unit else 1000
    return int(amount * (base ** exponent))

def _host_memory_bytes() -> int | None:
    """Read total physical memory on Linux; return None where unavailable."""
    try:
        with open("/proc/meminfo", encoding="utf-8") as memory_info:
            for line in memory_info:
                if line.startswith("MemTotal:"):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    return None

def _published_host_port(service: dict[str, Any]) -> int | None:
    for entry in service.get("ports", []) or []:
        published: Any = entry.get("published") if isinstance(entry, dict) else None
        if published is None and isinstance(entry, (str, int)):
            parts = str(entry).split(":")
            if len(parts) >= 2:
                published = parts[-2].split("/")[0].split("-")[0]
        try:
            port = int(published)
        except (TypeError, ValueError):
            continue
        if 1 <= port <= 65535:
            return port
    return None
