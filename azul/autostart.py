"""Start-with-Windows registration (HKCU Run key, no admin needed).

The registered command launches the GUI; with start_minimized it passes
--background so AZUL starts straight into the tray. Windows-only; other
platforms report unavailable.
"""
from __future__ import annotations

import subprocess
import sys

RUN_VALUE = "AZUL"
_RUN_SUBKEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


def command_for(start_minimized: bool = False) -> list:
    from .runtime import gui_command
    # explicit `gui` subcommand: bare `python -m azul` prints CLI help in
    # source mode; --background must precede it (main-parser global flag)
    return gui_command("--background", "gui") if start_minimized else gui_command("gui")


def _quote(cmd: list) -> str:
    if sys.platform.startswith("win"):
        return subprocess.list2cmdline(cmd)
    import shlex
    return shlex.join(cmd)


def is_enabled() -> bool:
    if not sys.platform.startswith("win"):
        return False
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _RUN_SUBKEY) as k:
            winreg.QueryValueEx(k, RUN_VALUE)
            return True
    except Exception:
        return False


def set_enabled(enabled: bool, start_minimized: bool = False) -> bool:
    """Register/unregister the logon autostart entry. Returns success state."""
    if not sys.platform.startswith("win"):
        raise RuntimeError("autostart registration is Windows-only in AZUL")
    import winreg
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, _RUN_SUBKEY) as k:
        if enabled:
            winreg.SetValueEx(k, RUN_VALUE, 0, winreg.REG_SZ, _quote(command_for(start_minimized)))
        else:
            try:
                winreg.DeleteValue(k, RUN_VALUE)
            except OSError:
                pass
    return is_enabled()
