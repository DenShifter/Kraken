"""Helpers for starting child processes without stray console windows."""
from __future__ import annotations

import subprocess
import sys
from typing import Any


def no_console_kwargs(*, show_gui: bool = False,
                      **kwargs: Any) -> dict[str, Any]:
    """Add Windows flags that suppress a child process' console window.

    The helper is deliberately a no-op on other platforms so callers can use
    it unconditionally with ``subprocess`` and ``asyncio`` process APIs.
    Existing Windows creation flags and startupinfo flags are preserved; only
    the show-state is set here. Use ``show_gui=True`` for a child that must
    display its GUI, such as a browser fallback or folder picker; console
    windows remain disabled.
    """
    if sys.platform != "win32":
        return kwargs

    kwargs["creationflags"] = (
        int(kwargs.get("creationflags") or 0) | subprocess.CREATE_NO_WINDOW)

    startupinfo = kwargs.get("startupinfo")
    if startupinfo is None:
        startupinfo = subprocess.STARTUPINFO()
    startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    # SW_SHOWNORMAL is 1; subprocess exports SW_HIDE but not SW_SHOWNORMAL.
    startupinfo.wShowWindow = 1 if show_gui else subprocess.SW_HIDE
    kwargs["startupinfo"] = startupinfo
    return kwargs
