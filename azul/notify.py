"""Desktop notifications for threat detections.

Backend order:
  1. pystray tray icon (shared with the GUI when present; created lazily
     in a daemon thread otherwise — used by `azul monitor` in a terminal).
  2. Linux `notify-send`, macOS `osascript` (fire-and-forget subprocess).
  3. Windows BurntToast PowerShell module (only if the user installed it).

All failures degrade silently (return False) — notifications must never
break scanning. On Windows the bundled exe always has the pystray path.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
import threading

from .runtime import no_window_kwargs


class Notifier:
    def __init__(self, icon=None, log_cb=None, on_quit=None):
        self._icon = icon
        self._log_cb = log_cb
        self.on_quit = on_quit
        self._tried_icon = icon is not None
        self._backend: str | None = "tray" if icon is not None else None
        self._lock = threading.Lock()
        self._burnttoast_ok: bool | None = None

    def set_icon(self, icon):
        with self._lock:
            self._icon = icon
            self._backend = "tray"
            self._tried_icon = True

    def _log(self, msg):
        if self._log_cb:
            try:
                self._log_cb(msg)
            except Exception:
                pass

    def _ensure_icon(self) -> bool:
        if self._icon is not None:
            return True
        if self._tried_icon:
            return False
        self._tried_icon = True
        try:
            import pystray
            from .tray import make_icon_image
            menu = None
            if self.on_quit is not None:
                menu = pystray.Menu(
                    pystray.MenuItem("Stop AZUL monitor",
                                     lambda i, it: self._quit(), default=True))
            icon = pystray.Icon("azul-notify", make_icon_image(),
                                "AZUL — threat notifications", menu=menu)
            threading.Thread(target=icon.run, daemon=True, name="azul-notify-icon").start()
            self._icon = icon
            self._backend = "tray"
            self._log("[notify] tray notifications active")
            return True
        except Exception as e:
            self._log(f"[notify] tray icon unavailable ({e})")
            return False

    def _quit(self):
        if self.on_quit is not None:
            try:
                self.on_quit()
            except Exception:
                pass

    def _burnttoast_available(self) -> bool:
        if self._burnttoast_ok is None:
            try:
                r = subprocess.run(
                    ["powershell", "-NoProfile", "-Command",
                     "if (Get-Module -ListAvailable BurntToast) { 'yes' }"],
                    capture_output=True, text=True, timeout=15, **no_window_kwargs())
                self._burnttoast_ok = "yes" in (r.stdout or "")
            except Exception:
                self._burnttoast_ok = False
        return self._burnttoast_ok

    def _notify_burnttoast(self, title: str, message: str) -> bool:
        if not self._burnttoast_available():
            return False
        esc = lambda s: s.replace("'", "''")
        script = (f"New-BurntToastNotification -Text '{esc(title)}', "
                  f"'{esc(message)}' -Silent")
        try:
            r = subprocess.run(["powershell", "-NoProfile", "-Command", script],
                               capture_output=True, text=True, timeout=20, **no_window_kwargs())
            return r.returncode == 0
        except Exception:
            return False

    def notify(self, title: str, message: str, severity: str = "info") -> bool:
        with self._lock:
            if self._ensure_icon():
                try:
                    self._icon.notify(message, title)
                    return True
                except Exception:
                    pass
            try:
                if sys.platform.startswith("linux"):
                    exe = shutil.which("notify-send")
                    if exe:
                        subprocess.Popen([exe, title, message],
                                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                         **no_window_kwargs())
                        return True
                elif sys.platform == "darwin":
                    exe = shutil.which("osascript")
                    if exe:
                        esc = lambda s: s.replace("\\", "\\\\").replace('"', '\\"')
                        script = (f'display notification "{esc(message)}" '
                                  f'with title "{esc(title)}"')
                        subprocess.Popen([exe, "-e", script],
                                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                         **no_window_kwargs())
                        return True
                elif sys.platform.startswith("win"):
                    return self._notify_burnttoast(title, message)
            except Exception:
                pass
        return False

    @property
    def backend(self) -> str | None:
        return self._backend
