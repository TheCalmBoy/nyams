"""NYAMS package. __version__ is lazy: importlib.metadata is heavy
and every dashboard import paid for it."""
from __future__ import annotations

__all__ = ["__version__"]

def __getattr__(name: str) -> str:
    if name == "__version__":
        import importlib.metadata
        try:
            value = importlib.metadata.version("nyams") or "0.1.3-dev"
        except Exception:
            value = "0.1.3-dev"
        globals()["__version__"] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

def __dir__() -> list[str]:
    return sorted(set(globals()) | {"__version__"})
