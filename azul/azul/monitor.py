"""Continuous monitoring.

File watching is real-time where the OS supports it (Windows
ReadDirectoryChangesW, Linux inotify — see watcher.py) with debouncing so
half-written files aren't scanned, and falls back to snapshot polling
anywhere else:
  * watched directories — new/changed files are hashed and matched as
    soon as their writes settle;
  * process + network checks on a slower cadence, persistence slower still;
  * abuse.ch feed refresh on the slowest cadence, after which previously
    seen files are re-matched against *new* hash IoCs via the hash cache
    (no re-reading files from disk).

All callbacks are optional: on_alert(Threat), on_log(str).
"""
from __future__ import annotations

import threading
import time
from pathlib import Path

from .models import Threat
from .scanner import Scanner, iter_files
from .store import IOCStore
from .watcher import PollingWatcher, make_watcher


class Monitor:
    def __init__(
        self,
        watch_paths,
        store: IOCStore,
        scanner: Scanner | None = None,
        *,
        poll_interval: float = 10.0,
        process_interval: float = 60.0,
        feed_interval: float = 3600.0,
        content_scan: bool = False,
        feed_refresh_cb=None,  # callable() -> None, run when feed is due
        on_alert=None,
        on_log=None,
        realtime: bool = True,  # OS-native watcher where available, else polling
    ):
        self.watch_paths = [str(p) for p in watch_paths]
        self.store = store
        self.poll_interval = max(1.0, poll_interval)
        self.process_interval = max(5.0, process_interval)
        self.feed_interval = max(60.0, feed_interval)
        self.content_scan = content_scan
        self.feed_refresh_cb = feed_refresh_cb
        self.on_alert = on_alert
        self.on_log = on_log
        self._snapshot: dict[str, tuple[int, int]] = {}
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.scanner = scanner or Scanner(store, cancel=self._stop, log_cb=on_log)
        # keep scanner's cancel event in sync with ours
        self.scanner.cancel = self._stop
        self._last_process_check = 0.0
        self._last_persistence_check = 0.0
        self._last_feed_check = 0.0
        self.alerts: list[Threat] = []
        self.realtime = realtime
        self._watcher = None
        self.watcher_mode = "pending" if realtime else "polling"

    # -- helpers ------------------------------------------------------------
    def _log(self, msg: str):
        if self.on_log:
            self.on_log(msg)

    def _emit(self, threats):
        for t in threats:
            self.alerts.append(t)
            try:
                self.store.record_alert(t)  # persistent, de-duplicated (1h window)
            except Exception:
                pass
            if self.on_alert:
                try:
                    self.on_alert(t)
                except Exception:
                    pass
        return threats

    def _take_snapshot(self) -> dict:
        snap = {}
        for fp in iter_files(self.watch_paths):
            if self.scanner.is_self_path(fp):
                continue  # AZUL's own data dir etc. never triggers rescans
            try:
                st = fp.stat()
            except OSError:
                continue
            snap[str(fp)] = (st.st_size, st.st_mtime_ns)
        return snap

    _TEXT_EXTS = {".txt", ".ps1", ".bat", ".vbs", ".js", ".html", ".php", ".py", ".sh", ".url"}

    def _scan_changed_files(self, paths) -> list:
        """Hash + match a set of changed file paths (no emit/record)."""
        threats = []
        for path in paths:
            pp = Path(path)
            try:
                _h, file_threats, _cached = self.scanner.check_file(pp)
            except (OSError, InterruptedError):
                continue
            threats.extend(file_threats)
            if self.content_scan and pp.suffix.lower() in self._TEXT_EXTS:
                threats.extend(self.scanner._scan_content(pp))
            if getattr(self.scanner, "yara_enabled", False):
                threats.extend(self.scanner.yara_threats_for(pp))
        return threats

    def poll_once(self) -> list:
        """One polling cycle: hash new/changed files, return new threats."""
        new_snap = self._take_snapshot()
        changed = [p for p, sig in new_snap.items() if self._snapshot.get(p) != sig]
        self._snapshot = new_snap
        return self._emit(self._scan_changed_files(changed))

    def _on_watcher_changed(self, paths):
        """Real-time watcher callback (fired from the watcher thread)."""
        files: list = []
        need_poll = False
        for p in paths:
            pp = Path(p)
            if self.scanner.is_self_path(pp):
                continue  # ignore AZUL's own writes (DB, logs, lock files)
            if pp.is_dir():
                need_poll = True  # overflow / new-dir catch-up: full snapshot diff
            elif pp.is_file():
                files.append(pp)
        threats = []
        if need_poll:
            try:
                threats.extend(self.poll_once())  # emits internally
            except Exception as e:
                self._log(f"[monitor] watcher rescan error: {e}")
        if files:
            threats.extend(self._emit(self._scan_changed_files(files)))

    def recheck_cached_against_feed(self) -> list:
        """After a feed refresh, re-match cached file hashes (no disk re-read).

        Scoped to watched roots only — the cache may hold every file ever
        scanned on the machine, and re-matching all of it hourly is wasteful.
        """
        threats = []
        roots = [str(Path(p)).lower().rstrip("\\/") for p in self.watch_paths]
        clauses, params = [], []
        for r in roots:
            if r:
                clauses.append("LOWER(path) LIKE ?")
                params.append(r + "%")
        where = (" WHERE " + " OR ".join(clauses)) if clauses else ""
        with self.store._lock:  # cache table scan under store lock
            rows = self.store._conn.execute(
                f"SELECT path,md5,sha1,sha256 FROM file_cache{where}", params).fetchall()
        for r in rows:
            if self._stop.is_set():
                break
            hashes = {"md5": r["md5"], "sha1": r["sha1"], "sha256": r["sha256"]}
            threats.extend(self.scanner._check_hashes(
                "file_hash", hashes, r["path"], path=r["path"]))
        return self._emit(threats)

    def process_and_network_once(self, include_persistence: bool = True) -> list:
        threats = []
        threats.extend(self.scanner.scan_processes())
        threats.extend(self.scanner.scan_network())
        if include_persistence and getattr(self.scanner, "check_persistence", True):
            try:
                p_threats, _n = self.scanner.scan_persistence()
                threats.extend(p_threats)
            except Exception as e:
                self._log(f"[monitor] persistence check error: {e}")
        return self._emit(threats)

    def persistence_once(self) -> list:
        if not getattr(self.scanner, "check_persistence", True):
            return []
        try:
            p_threats, _n = self.scanner.scan_persistence()
            return self._emit(p_threats)
        except Exception as e:
            self._log(f"[monitor] persistence check error: {e}")
            return []

    # -- lifecycle ------------------------------------------------------------
    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="azul-monitor", daemon=True)
        self._thread.start()
        self._log("[monitor] started")

    def _setup_watcher(self):
        """Start the filesystem watcher (realtime -> polling fallback chain)."""
        try:
            excl = self.scanner.self_dirs()
            if self.realtime:
                w = make_watcher(self.watch_paths, self._on_watcher_changed,
                                 self.on_log, debounce=1.5, exclude_dirs=excl)
                if w.start():
                    self._watcher = w
                    self.watcher_mode = w.mode
                    return
            w = PollingWatcher(self.watch_paths, self._on_watcher_changed,
                               self.on_log, debounce=0.0, exclude_dirs=excl,
                               poll_interval=max(2.0, min(self.poll_interval, 10.0)))
            if w.start():
                self._watcher = w
                self.watcher_mode = w.mode
        except Exception as e:
            self._log(f"[monitor] watcher unavailable ({e}); falling back to monitor polling")
            self._watcher = None
            self.watcher_mode = "monitor-polling"

    def stop(self, timeout: float = 5.0):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=timeout)
        if self._watcher is not None:
            try:
                self._watcher.stop(timeout=2.0)
            except Exception:
                pass
            self._watcher = None
        self._log("[monitor] stopped")

    @property
    def running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def _run(self):
        # baseline: first poll hashes everything under watch paths
        self._emit(self.poll_once() if not self._stop.is_set() else [])
        if not self._stop.is_set():
            self._setup_watcher()
        self._last_process_check = time.time()
        self._last_persistence_check = time.time()
        self._last_feed_check = time.time()
        while not self._stop.is_set():
            now = time.time()
            if now - self._last_process_check >= self.process_interval:
                self._last_process_check = now
                try:
                    self.process_and_network_once(include_persistence=False)
                except Exception as e:
                    self._log(f"[monitor] process/network check error: {e}")
            # persistence enumeration spawns PowerShell (~10-20s) — run on a
            # much slower cadence than process/network checks
            persistence_interval = max(self.process_interval * 5, 900.0)
            if now - self._last_persistence_check >= persistence_interval:
                self._last_persistence_check = now
                self.persistence_once()
            if self.feed_refresh_cb and now - self._last_feed_check >= self.feed_interval:
                self._last_feed_check = now
                try:
                    self._log("[monitor] refreshing abuse.ch feed...")
                    self.feed_refresh_cb()
                    self.recheck_cached_against_feed()
                    self._log("[monitor] feed refreshed; cached files re-matched")
                except Exception as e:
                    self._log(f"[monitor] feed refresh error: {e}")
            if self._watcher is None:
                # no watcher backend: drive directory polling from here
                try:
                    self.poll_once()
                except Exception as e:
                    self._log(f"[monitor] poll error: {e}")
            self._stop.wait(self.poll_interval)
