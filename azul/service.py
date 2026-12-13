"""True Windows service mode (`azul service install|start|stop|remove|status`).

Requires pywin32 on Windows (`pip install 'azul-av[service]'`) and an
elevated prompt for install/start/stop/remove. The service runs the AZUL
monitor under the Service Control Manager (starts at boot, auto-restarts per
SCM recovery options, no console window). Watch paths come from
~/.azul/service_paths.json ({"paths": [...], "realtime": true}) if present,
else Downloads/Desktop/Documents.

On non-Windows or without pywin32 this module is import-safe and main()
prints guidance (the cross-platform alternative is `azul daemon`).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

try:
    import win32event
    import win32service
    import win32serviceutil
    import servicemanager
    SERVICE_AVAILABLE = True
except Exception:
    win32serviceutil = None
    SERVICE_AVAILABLE = False


def _service_config() -> tuple[list, bool]:
    from .config import default_data_dir
    cfg = default_data_dir() / "service_paths.json"
    realtime = True
    paths = None
    try:
        data = json.loads(cfg.read_text(encoding="utf-8"))
        paths = data.get("paths") or None
        realtime = bool(data.get("realtime", True))
    except Exception:
        pass
    if not paths:
        home = Path.home()
        paths = [str(home / d) for d in ("Downloads", "Desktop", "Documents")
                 if (home / d).exists()] or [str(Path.cwd())]
    return paths, realtime


if SERVICE_AVAILABLE:
    class AZULService(win32serviceutil.ServiceFramework):
        _svc_name_ = "AZULMonitor"
        _svc_display_name_ = "AZUL Continuous Monitoring"
        _svc_description_ = "AZUL malware monitor (abuse.ch threat intelligence): watches files, processes and persistence points."

        def __init__(self, args):
            super().__init__(args)
            self._stop_event = win32event.CreateEvent(None, 0, 0, None)
            self._monitor = None

        def SvcDoStop(self):
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            try:
                win32event.SetEvent(self._stop_event)
            except Exception:
                pass
            if self._monitor:
                try:
                    self._monitor.stop(timeout=5)
                except Exception:
                    pass

        def SvcDoRun(self):
            servicemanager.LogMsg(servicemanager.EVENTLOG_INFORMATION_TYPE,
                                  servicemanager.PYS_SERVICE_STARTED, (self._svc_display_name_, ""))
            try:
                from .abusech import AbuseChClient
                from .config import db_path, resolve_api_key
                from .feed import refresh_feed
                from .monitor import Monitor
                from .scanner import Scanner
                from .store import IOCStore
                from . import engines

                store = IOCStore(db_path())
                scanner = Scanner(store)
                scanner.check_persistence = True
                scanner.heuristics = True
                scanner.yara_enabled = engines.YARA_AVAILABLE

                def feed_cb():
                    key = resolve_api_key()
                    if key:
                        refresh_feed(AbuseChClient(key), store)

                paths, realtime = _service_config()
                self._monitor = Monitor(
                    paths, store, scanner, realtime=realtime,
                    feed_refresh_cb=feed_cb,
                    on_alert=lambda t: servicemanager.LogMsg(
                        servicemanager.EVENTLOG_WARNING_TYPE,
                        servicemanager.PYS_SERVICE_STOPPED,
                        (f"[{t.severity}] {t.title}: {t.indicator}", "")),
                    on_log=lambda m: servicemanager.LogMsg(
                        servicemanager.EVENTLOG_INFORMATION_TYPE,
                        servicemanager.PYS_SERVICE_STOPPED, (str(m)[:200], "")))
                self._monitor.start()
                win32event.WaitForSingleObject(self._stop_event, win32event.INFINITE)
            except Exception as e:
                try:
                    servicemanager.LogMsg(servicemanager.EVENTLOG_ERROR_TYPE,
                                          servicemanager.PYS_SERVICE_STOPPED,
                                          (f"AZULMonitor failed: {e}", ""))
                except Exception:
                    pass
            finally:
                if self._monitor:
                    try:
                        self._monitor.stop(timeout=5)
                    except Exception:
                        pass
else:
    AZULService = None  # type: ignore


def main(argv=None) -> int:
    if not SERVICE_AVAILABLE:
        print("Windows service mode unavailable: it needs Windows + pywin32.\n"
              "Install with:  pip install 'azul-av[service]'  (then run from an elevated prompt)\n"
              "Cross-platform alternative:  azul daemon start|stop|status")
        return 1
    argv = list(argv if argv is not None else sys.argv)
    if not argv:
        argv = ["azul-service"]
    win32serviceutil.HandleCommandLine(AZULService, argv)
    return 0
