"""Continuous monitoring.

Polling-based (no third-party watcher dependency, works everywhere):
  * watched directories — a (size, mtime_ns) snapshot diff finds new/changed
    files, which are hashed and matched immediately;
  * process + network checks on a slower cadence;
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
            try:
                st = fp.stat()
            except OSError:
                continue
            snap[str(fp)] = (st.st_size, st.st_mtime_ns)
        return snap

    def poll_once(self) -> list:
        """One watching cycle: hash new/changed files, return new threats."""
        new_snap = self._take_snapshot()
        threats = []
        for path, sig in new_snap.items():
            if self._snapshot.get(path) == sig:
                continue
            try:
                _h, file_threats, _cached = self.scanner.check_file(Path(path))
            except (OSError, InterruptedError):
                continue
            threats.extend(file_threats)
            if self.content_scan and Path(path).suffix.lower() in {".txt", ".ps1", ".bat", ".vbs", ".js", ".html", ".php", ".py", ".sh", ".url"}:
                threats.extend(self.scanner._scan_content(Path(path)))
            if getattr(self.scanner, "yara_enabled", False):
                threats.extend(self.scanner.yara_threats_for(Path(path)))
        self._snapshot = new_snap
        return self._emit(threats)

    def recheck_cached_against_feed(self) -> list:
        """After a feed refresh, re-match cached file hashes (no disk re-read)."""
        threats = []
        with self.store._lock:  # cache table scan under store lock
            rows = self.store._conn.execute(
                "SELECT path,md5,sha1,sha256 FROM file_cache").fetchall()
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

    def stop(self, timeout: float = 5.0):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=timeout)
        self._log("[monitor] stopped")

    @property
    def running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def _run(self):
        # baseline: first poll hashes everything under watch paths
        self._emit(self.poll_once() if not self._stop.is_set() else [])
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
            persistence_interval = max(self.process_interval * 5, 300.0)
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
            try:
                self.poll_once()
            except Exception as e:
                self._log(f"[monitor] poll error: {e}")
            self._stop.wait(self.poll_interval)
