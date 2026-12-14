"""System-tray mode (`azul tray`) — optional dependency: pystray + Pillow.

The tray owns a Monitor instance in-process: start/stop monitoring from the
tray menu, get balloon notifications on alerts, launch the GUI, run an
on-demand scan. Run it detached (e.g. from `AZUL GUI.bat`-style shortcuts or
the daemon) — the GUI can stay closed.
"""
from __future__ import annotations

import subprocess
import sys
import threading
from pathlib import Path

from .severity import severity_label

try:
    import pystray
except Exception:  # e.g. no GUI backend on headless Linux — PIL may still work
    pystray = None

try:
    from PIL import Image, ImageDraw
except Exception:
    Image = None
    ImageDraw = None

TRAY_AVAILABLE = pystray is not None and Image is not None


def logo_candidates() -> list:
    """Where the AZUL logo (icon.png) may live: repo root (source), frozen
    bundle (_MEIPASS), cwd, or the user data dir."""
    import sys as _sys
    cands = [Path(__file__).resolve().parent.parent / "icon.png",
             Path(__file__).resolve().parent.parent.parent / "icon.png",
             Path.cwd() / "icon.png",
             Path.home() / ".azul" / "icon.png"]
    meipass = getattr(_sys, "_MEIPASS", None)
    if meipass:
        cands.insert(0, Path(meipass) / "icon.png")
    return cands


def load_logo_image(size: int | None = None):
    """Load the AZUL logo (PIL Image, RGBA), optionally thumbnailed to size.
    Returns None when Pillow or the file is unavailable."""
    if Image is None:
        return None
    for cand in logo_candidates():
        try:
            if cand.is_file():
                img = Image.open(cand).convert("RGBA")
                if size:
                    img = img.copy()
                    img.thumbnail((size, size), Image.LANCZOS)
                return img
        except Exception:
            continue
    return None


def make_icon_image(size: int = 64):
    """AZUL tray emblem: the branding logo when available, else a drawn tile."""
    logo = load_logo_image(size)
    if logo is not None:
        canvas = Image.new("RGBA", (size, size), (0, 0, 0, 0))
        canvas.paste(logo, ((size - logo.width) // 2, (size - logo.height) // 2), logo)
        return canvas
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([2, 2, size - 3, size - 3], radius=max(6, size // 6),
                        fill=(17, 21, 28, 255), outline=(47, 125, 246, 255),
                        width=max(2, size // 16))
    try:
        from PIL import ImageFont
        try:
            font = ImageFont.load_default(size=int(size * 0.62))
        except TypeError:  # older Pillow without size arg
            font = ImageFont.load_default()
    except Exception:
        font = None
    txt = "A"
    try:
        bbox = d.textbbox((0, 0), txt, font=font)
        tw, th = bbox[2] - bbox[0], bbox[3] - bbox[1]
        d.text(((size - tw) / 2 - bbox[0], (size - th) / 2 - bbox[1]), txt,
               fill=(125, 179, 255, 255), font=font)
    except Exception:
        cx, cy, r = size // 2, size // 2, size // 4
        d.polygon([(cx, cy - r), (cx - r, cy + r), (cx + r, cy + r)],
                  outline=(125, 179, 255, 255), width=max(2, size // 16))
    return img


class TrayApp:
    def __init__(self, data_dir=None, api_key=None, paths=None):
        if not TRAY_AVAILABLE:
            raise RuntimeError(
                "tray mode needs pystray+Pillow: pip install 'azul-av[tray]'")
        from .config import db_path, default_data_dir, resolve_api_key
        from .monitor import Monitor
        from .scanner import Scanner
        from .store import IOCStore

        self.data_dir = Path(data_dir) if data_dir else default_data_dir()
        self.store = IOCStore(db_path(self.data_dir))
        self.scanner = Scanner(self.store)
        from . import engines
        self.scanner.check_persistence = True
        self.scanner.heuristics = True
        self.scanner.yara_enabled = engines.YARA_AVAILABLE
        self.paths = [str(p) for p in paths] if paths else None
        self.monitor: Monitor | None = None
        self._api_key = api_key
        self._lock = threading.Lock()
        self.icon = pystray.Icon(
            "azul", make_icon_image(), "AZUL — abuse.ch malware scanner",
            menu=pystray.Menu(
                pystray.MenuItem("Open AZUL GUI", self._open_gui, default=True),
                pystray.MenuItem("Toggle monitoring", self._toggle_monitor,
                                 checked=lambda item: bool(self.monitor and self.monitor.running)),
                pystray.MenuItem("Scan now", self._scan_now),
                pystray.MenuItem("Join our Discord ↗",
                                 lambda i, it: __import__("webbrowser").open("https://ox0n.cloud/")),
                pystray.Menu.SEPARATOR,
                pystray.MenuItem("Quit", self._quit),
            ))

    # -- menu actions ------------------------------------------------------
    def _open_gui(self, icon=None, item=None):
        from .runtime import clean_frozen_env, gui_command
        cmd = gui_command("--data-dir", str(self.data_dir), "gui")
        try:
            if sys.platform.startswith("win"):
                subprocess.Popen(cmd, creationflags=0x00000200, env=clean_frozen_env())
            else:
                subprocess.Popen(cmd, start_new_session=True, env=clean_frozen_env())
        except Exception as e:
            self._notify("AZUL GUI failed to start", str(e))

    def _toggle_monitor(self, icon=None, item=None):
        with self._lock:
            if self.monitor and self.monitor.running:
                self.monitor.stop(timeout=3)
                self._notify("AZUL monitoring stopped", "")
                return
            from .config import default_data_dir
            from .feed import refresh_feed
            from .abusech import AbuseChClient
            from .monitor import Monitor
            paths = self.paths
            if not paths:
                home = Path.home()
                paths = [str(home / d) for d in ("Downloads", "Desktop", "Documents")
                         if (home / d).exists()] or [str(Path.cwd())]

            def feed_cb():
                from .config import resolve_api_key
                key = self._api_key or resolve_api_key(None, self.data_dir)
                if key:
                    refresh_feed(AbuseChClient(key), self.store,
                                 progress_cb=lambda m: print(f"[tray-feed] {m}", flush=True))

            self.monitor = Monitor(
                paths, self.store, self.scanner,
                on_alert=lambda t: self._notify(
                    f"[{severity_label(t.severity, heuristic=(t.source == 'heuristic'))}] {t.malware or 'threat'} detected",
                    f"{t.indicator}\n{t.title}"),
                on_log=lambda m: print(m, flush=True))
            self.monitor.start()
            self._notify("AZUL monitoring started",
                         f"Watching: {', '.join(paths)} ({self.monitor.watcher_mode})")

    def _scan_now(self, icon=None, item=None):
        def work():
            from .config import db_path  # noqa: F401 (ensures single store config)
            from .report import build_report
            paths = self.paths
            if not paths:
                home = Path.home()
                paths = [str(home / d) for d in ("Downloads", "Desktop", "Documents")
                         if (home / d).exists()] or [str(Path.cwd())]
            try:
                result = self.scanner.scan_paths(
                    paths, persistence_flag=True, heuristics_flag=True,
                    yara_flag=self.scanner.yara_enabled, workers=4)
                try:
                    self.store.record_scan(result, source="tray scan")
                except Exception:
                    pass
                by = result.threats_by_severity()
                self._notify(
                    "AZUL scan complete",
                    f"{result.files_scanned + result.files_cached} files, "
                    f"{len(result.threats)} threat(s) "
                    f"(H{by.get('high', 0)}/M{by.get('medium', 0)}/L{by.get('low', 0)})")
            except Exception as e:
                self._notify("AZUL scan failed", str(e))
        threading.Thread(target=work, daemon=True, name="azul-tray-scan").start()

    def _quit(self, icon=None, item=None):
        if self.monitor:
            try:
                self.monitor.stop(timeout=3)
            except Exception:
                pass
        try:
            self.icon.stop()
        except Exception:
            pass

    def _notify(self, title: str, msg: str):
        print(f"[tray] {title}: {msg}", flush=True)
        try:
            self.icon.notify(msg, title)
        except Exception:
            pass

    def run(self):
        self.icon.run()


def main(data_dir=None, api_key=None, paths=None) -> int:
    if not TRAY_AVAILABLE:
        print("Tray mode unavailable: install with  pip install 'azul-av[tray]'")
        return 1
    from .config import default_data_dir
    from .single_instance import SingleInstance
    single = SingleInstance(Path(data_dir) if data_dir else default_data_dir())
    if not single.acquire():
        print("AZUL is already running (GUI/tray instance found). Exiting.")
        return 1
    try:
        TrayApp(data_dir=data_dir, api_key=api_key, paths=paths).run()
    except Exception as e:
        print(f"Tray failed to start: {e}")
        return 1
    finally:
        single.release()
    return 0
