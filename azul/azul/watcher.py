"""Real-time filesystem watching with debouncing + polling fallback.

Backends:
  * Windows: ReadDirectoryChangesW (recursive, OVERLAPPED I/O + event waits
    so shutdown stays responsive) via ctypes/kernel32.
  * Linux:   inotify via ctypes/libc (recursive per-directory watches).
  * macOS / other / any failure: polling snapshot diff (same semantics,
    up to `poll_interval` latency).

All backends funnel paths through a debouncer: writers typically emit bursts
of events while a file is being written; we wait for `debounce` seconds of
quiet per path before reporting it, so AZUL scans finished files, not
half-written ones. Directory paths in a callback mean "rescan" (overflow or
new-directory catch-up) — Monitor handles those via its snapshot poll.
"""
from __future__ import annotations

import os
import sys
import threading
import time
from pathlib import Path

from .scanner import iter_files

DEFAULT_DEBOUNCE = 1.5


def diff_snapshots(old: dict, new: dict) -> tuple:
    """(changed_or_added, removed) path lists between two snapshots."""
    changed = [p for p in new if p not in old or old[p] != new[p]]
    removed = [p for p in old if p not in new]
    return changed, removed


def take_snapshot(roots, max_size=None, exclude_dirs=None) -> dict:
    snap = {}
    excl = [os.path.normcase(str(Path(d).absolute())).rstrip("\\/") for d in (exclude_dirs or [])]

    def _excluded(fp):
        p = os.path.normcase(str(Path(fp).absolute()))
        return any(p == d or p.startswith(d + "\\") or p.startswith(d + "/") for d in excl)

    for fp in iter_files(roots, max_size=max_size):
        if excl and _excluded(fp):
            continue
        try:
            st = fp.stat()
            snap[str(fp)] = (st.st_size, st.st_mtime_ns)
        except OSError:
            continue
    return snap


class WatcherUnavailable(RuntimeError):
    pass


class _BaseWatcher:
    mode = "base"

    def __init__(self, roots, on_changed, on_log=None, debounce: float = DEFAULT_DEBOUNCE,
                 exclude_dirs=None):
        self.roots = [str(r) for r in roots]
        self.on_changed = on_changed
        self.on_log = on_log
        self.debounce = float(debounce)
        self.exclude_dirs = list(exclude_dirs or [])
        self._stop = threading.Event()
        self._pending: dict[str, float] = {}
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None

    def _log(self, msg):
        if self.on_log:
            try:
                self.on_log(msg)
            except Exception:
                pass

    def _enqueue(self, paths):
        now = time.monotonic()
        with self._lock:
            for p in paths:
                if p:
                    self._pending[str(p)] = now

    def _flush_due(self, force: bool = False):
        now = time.monotonic()
        with self._lock:
            due = [p for p, t in self._pending.items() if force or (now - t) >= self.debounce]
            for p in due:
                del self._pending[p]
        if due:
            try:
                self.on_changed(due)
            except Exception as e:
                self._log(f"[watcher] callback error: {e}")

    def start(self) -> bool:
        raise NotImplementedError

    def stop(self, timeout: float = 5.0):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=timeout)
        self._flush_due(force=True)

    @property
    def running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def _run(self):  # pragma: no cover - overridden
        raise NotImplementedError


class PollingWatcher(_BaseWatcher):
    """Snapshot-diff polling (fallback backend; also the macOS backend)."""
    mode = "polling"

    def __init__(self, *a, poll_interval: float = 5.0, **kw):
        super().__init__(*a, **kw)
        self.poll_interval = max(0.5, float(poll_interval))
        self._snapshot: dict = {}

    def start(self) -> bool:
        self._snapshot = take_snapshot(self.roots, exclude_dirs=self.exclude_dirs)
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="azul-pollwatch", daemon=True)
        self._thread.start()
        self._log(f"[watcher] polling fallback active (every {self.poll_interval:.0f}s)")
        return True

    def _run(self):
        while not self._stop.is_set():
            if self._stop.wait(self.poll_interval):
                break
            try:
                new = take_snapshot(self.roots, exclude_dirs=self.exclude_dirs)
            except Exception as e:
                self._log(f"[watcher] snapshot error: {e}")
                continue
            changed, _removed = diff_snapshots(self._snapshot, new)
            self._snapshot = new
            if changed:
                self._enqueue(changed)
                self._flush_due(force=True)


class WindowsWatcher(_BaseWatcher):
    """ReadDirectoryChangesW backend (recursive subtree watches)."""
    mode = "realtime-windows"

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self._states = []  # per-root dicts

    # -- ctypes setup ------------------------------------------------------
    def _setup_lib(self):
        import ctypes
        import ctypes.wintypes as wt
        k32 = ctypes.windll.kernel32
        k32.CreateFileW.restype = wt.HANDLE
        k32.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p,
                                    wt.DWORD, wt.DWORD, wt.HANDLE]
        k32.ReadDirectoryChangesW.restype = wt.BOOL
        k32.CreateEventW.restype = wt.HANDLE
        k32.CreateEventW.argtypes = [ctypes.c_void_p, wt.BOOL, wt.BOOL, wt.LPCWSTR]
        k32.WaitForSingleObject.restype = wt.DWORD
        k32.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
        k32.ResetEvent.restype = wt.BOOL
        k32.ResetEvent.argtypes = [wt.HANDLE]
        k32.CloseHandle.restype = wt.BOOL
        k32.CloseHandle.argtypes = [wt.HANDLE]
        k32.GetOverlappedResult.restype = wt.BOOL
        k32.GetOverlappedResult.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.POINTER(wt.DWORD), wt.BOOL]
        OVERLAPPED = self._overlapped_cls()
        self._ov_cls = OVERLAPPED
        return k32

    @staticmethod
    def _overlapped_cls():
        import ctypes
        class OVERLAPPED(ctypes.Structure):
            _fields_ = [("Internal", ctypes.c_size_t), ("InternalHigh", ctypes.c_size_t),
                        ("Offset", ctypes.c_uint32), ("OffsetHigh", ctypes.c_uint32),
                        ("hEvent", ctypes.c_void_p)]
        return OVERLAPPED

    def start(self) -> bool:
        import ctypes
        k32 = self._setup_lib()
        self._k32 = k32
        FILE_LIST_DIRECTORY = 0x0001
        FILE_SHARE_ALL = 0x00000001 | 0x00000002 | 0x00000004
        OPEN_EXISTING = 3
        FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
        FILE_FLAG_OVERLAPPED = 0x40000000  # required: without it ReadDirectoryChangesW blocks
        INVALID = ctypes.c_void_p(-1).value
        states = []
        try:
            for root in self.roots:
                h = k32.CreateFileW(root, FILE_LIST_DIRECTORY, FILE_SHARE_ALL, None,
                                    OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, None)
                if not h or h == INVALID:
                    raise WatcherUnavailable(f"CreateFileW failed for {root} (err {ctypes.get_last_error()})")
                ev = k32.CreateEventW(None, True, False, None)
                ov = self._ov_cls()
                ov.hEvent = ev
                buf = ctypes.create_string_buffer(64 * 1024)
                st = {"root": root, "handle": h, "event": ev, "ov": ov, "buf": buf, "issued": False}
                states.append(st)
                self._issue(st)
        except WatcherUnavailable:
            raise
        except Exception as e:
            raise WatcherUnavailable(f"Windows watcher setup failed: {e}") from e
        self._states = states
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="azul-winwatch", daemon=True)
        self._thread.start()
        self._log(f"[watcher] real-time (ReadDirectoryChangesW): {', '.join(self.roots)}")
        return True

    def _issue(self, st) -> bool:
        import ctypes
        # FILE_NOTIFY_CHANGE_FILE_NAME|DIR_NAME|ATTRIBUTES|SIZE|LAST_WRITE
        NOTIFY_FILTER = 0x00000001 | 0x00000002 | 0x00000004 | 0x00000008 | 0x00000010
        ctypes.windll.kernel32.ResetEvent(st["event"])
        ok = self._k32.ReadDirectoryChangesW(
            st["handle"], st["buf"], ctypes.sizeof(st["buf"]), True,
            NOTIFY_FILTER, None, ctypes.byref(st["ov"]), None)
        if not ok:
            err = ctypes.get_last_error()
            if err != 997:  # ERROR_IO_PENDING is expected for async reads
                self._log(f"[watcher] ReadDirectoryChangesW issue failed err={err}")
                return False
        st["issued"] = True
        return True

    def _parse(self, root: str, raw: bytes) -> list:
        import struct
        paths = []
        off = 0
        while off + 12 <= len(raw):
            next_off, action, name_len = struct.unpack_from("<III", raw, off)
            name = raw[off + 12: off + 12 + name_len].decode("utf-16-le", "ignore")
            # 1=ADDED 2=REMOVED 3=MODIFIED 4=RENAMED_OLD 5=RENAMED_NEW
            if action in (1, 3, 5) and name:
                paths.append(str(Path(root) / name))
            if next_off == 0:
                break
            off += next_off
        return paths

    def _run(self):
        import ctypes
        WAIT_OBJECT_0 = 0
        try:
            while not self._stop.is_set():
                for st in self._states:
                    if self._stop.is_set():
                        break
                    rc = self._k32.WaitForSingleObject(st["event"], 100)
                    if rc == WAIT_OBJECT_0 and st["issued"]:
                        n = ctypes.c_ulong(0)
                        ok = self._k32.GetOverlappedResult(st["handle"], ctypes.byref(st["ov"]),
                                                           ctypes.byref(n), False)
                        st["issued"] = False
                        if ok and n.value:
                            raw = ctypes.string_at(st["buf"], n.value)
                            self._enqueue(self._parse(st["root"], raw))
                        elif ok and n.value == 0:
                            self._enqueue([st["root"]])  # overflow: signal full rescan
                        self._issue(st)
                self._flush_due()
        finally:
            for st in self._states:
                try:
                    self._k32.CancelIoEx(st["handle"], ctypes.byref(st["ov"]))
                except Exception:
                    pass
                try:
                    self._k32.CloseHandle(st["handle"])
                    self._k32.CloseHandle(st["event"])
                except Exception:
                    pass


class LinuxWatcher(_BaseWatcher):
    """inotify backend (recursive per-directory watches)."""
    mode = "realtime-linux"
    _MASK = 0x0002 | 0x0008 | 0x0040 | 0x0080 | 0x0100 | 0x0200 | 0x0004  # MODIFY|CLOSE_WRITE|MOVED_FROM|MOVED_TO|CREATE|DELETE|ATTRIB

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self._fd = -1
        self._wd_to_path: dict[int, str] = {}

    def _add_watch_recursive(self, base: str):
        import ctypes
        base_p = Path(base)
        if base_p.is_file():
            return
        for dirpath, dirs, _files in os.walk(base):
            self._add_watch(dirpath)
            dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", "node_modules")]

    def _add_watch(self, path: str):
        import ctypes
        wd = self._libc.inotify_add_watch(self._fd, path.encode(), ctypes.c_uint32(self._MASK))
        if wd >= 0:
            self._wd_to_path[wd] = path

    def start(self) -> bool:
        import ctypes
        import ctypes.util
        libname = ctypes.util.find_library("c") or "libc.so.6"
        self._libc = ctypes.CDLL(libname, use_errno=True)
        IN_NONBLOCK = 0o4000
        IN_CLOEXEC = 0o2000000
        fd = self._libc.inotify_init1(ctypes.c_int(IN_NONBLOCK | IN_CLOEXEC))
        if fd < 0:
            raise WatcherUnavailable("inotify_init1 failed")
        self._fd = int(fd)
        try:
            for r in self.roots:
                self._add_watch_recursive(r)
        except Exception as e:
            os.close(self._fd)
            raise WatcherUnavailable(f"inotify setup failed: {e}") from e
        if not self._wd_to_path:
            os.close(self._fd)
            raise WatcherUnavailable("no directories could be watched")
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="azul-inotify", daemon=True)
        self._thread.start()
        self._log(f"[watcher] real-time (inotify): {', '.join(self.roots)}")
        return True

    def _run(self):
        import select
        import struct
        HDR = struct.Struct("iIII")
        IN_ISDIR = 0x40000000
        IN_Q_OVERFLOW = 0x00004000
        IN_CREATE = 0x00000100
        IN_CLOSE_WRITE = 0x00000008
        IN_MOVED_TO = 0x00000080
        IN_ATTRIB = 0x00000004
        try:
            while not self._stop.is_set():
                try:
                    r, _w, _x = select.select([self._fd], [], [], 0.25)
                except (OSError, ValueError):
                    break
                if not r:
                    self._flush_due()
                    continue
                try:
                    data = os.read(self._fd, 65536)
                except OSError:
                    continue
                off = 0
                while off + 16 <= len(data):
                    wd, mask, _cookie, ln = HDR.unpack_from(data, off)
                    name = data[off + 16: off + 16 + ln].split(b"\x00")[0].decode("utf-8", "ignore") if ln else ""
                    off += 16 + ln
                    if mask & IN_Q_OVERFLOW:
                        self._enqueue(list(self.roots))
                        continue
                    base = self._wd_to_path.get(wd)
                    if not base or not name:
                        continue
                    full = str(Path(base) / name)
                    if mask & IN_CREATE and (mask & IN_ISDIR):
                        self._add_watch_recursive(full)
                        continue
                    if mask & (IN_CLOSE_WRITE | IN_MOVED_TO | IN_ATTRIB):
                        self._enqueue([full])
                self._flush_due()
        finally:
            try:
                os.close(self._fd)
            except OSError:
                pass


def make_watcher(roots, on_changed, on_log=None, debounce: float = DEFAULT_DEBOUNCE,
                 realtime: bool = True, exclude_dirs=None) -> _BaseWatcher:
    """Pick the best available backend. Falls back to polling on any failure
    at construction/start time (start() failures are the caller's cue to
    retry with PollingWatcher — Monitor does exactly that)."""
    if realtime and sys.platform.startswith("win"):
        return WindowsWatcher(roots, on_changed, on_log, debounce=debounce, exclude_dirs=exclude_dirs)
    if realtime and sys.platform.startswith("linux"):
        return LinuxWatcher(roots, on_changed, on_log, debounce=debounce, exclude_dirs=exclude_dirs)
    return PollingWatcher(roots, on_changed, on_log, debounce=debounce, exclude_dirs=exclude_dirs)
