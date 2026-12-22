"""Lazy Rich console: importing nyams must not import rich.

Rich is heavy (~8MB RSS) and its Console lazily imports
rich._emoji_codes on first print, which crashed a long-running
dashboard after a pacman upgrade replaced the rich tree under it.
NYAMS never uses :emoji: codes, so emoji=False removes that lazy
import entirely; the proxy defers rich itself until first print.
"""
from __future__ import annotations

from typing import Any


class _LazyConsole:
    _real: Any = None
    def _get(self) -> Any:
        if self._real is None:
            from rich.console import Console
            self._real = Console(emoji=False)
        return self._real
    def print(self, *args: Any, **kwargs: Any) -> Any:
        return self._get().print(*args, **kwargs)
    def status(self, *args: Any, **kwargs: Any) -> Any:
        # Rich Status/Spinner re-renders markup with emoji=True,
        # ignoring Console(emoji=False); pass a pre-rendered Text.
        if args and isinstance(args[0], str):
            from rich.text import Text
            args = (Text.from_markup(args[0], emoji=False), *args[1:])
        return self._get().status(*args, **kwargs)
    def __setattr__(self, name: str, value: Any) -> None:
        if name == "_real":
            object.__setattr__(self, name, value)
        else:
            setattr(self._get(), name, value)
    def __getattr__(self, name: str) -> Any:
        return getattr(self._get(), name)

console = _LazyConsole()

def escape(text: str) -> str:
    from rich.markup import escape as _escape
    return _escape(text)
