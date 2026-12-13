"""Single-instance enforcement for the GUI/tray processes.

An exclusive lock file (<data_dir>/azul.lock) ensures only one GUI runs at
a time. A second launch writes an activation signal file and exits; the
running instance polls for that signal and brings its window to the front
(useful when AZUL is closed-to-tray and the user double-clicks the exe
again).
"""
from __future__ import annotations

import os
import sys
import time
from pathlib import Path


class AlreadyRunningError(RuntimeError):
    pass


class SingleInstance:
    def __init__(self, data_dir):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.lock_path = self.data_dir / "azul.lock"
        self.signal_path = self.data_dir / "activate.signal"
        self._fh = None
        self.acquired = False

    def acquire(self) -> bool:
        fh = open(self.lock_path, "a+b")
        try:
            fh.seek(0, os.SEEK_END)
            if fh.tell() == 0:
                fh.write(b"0")
                fh.flush()
            if sys.platform.startswith("win"):
                import msvcrt
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (OSError, BlockingIOError):
            fh.close()
            return False
        self._fh = fh
        self.acquired = True
        return True

    def release(self):
        if self._fh is None:
            return
        try:
            if sys.platform.startswith("win"):
                import msvcrt
                self._fh.seek(0)
                msvcrt.locking(self._fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(self._fh.fileno(), fcntl.LOCK_UN)
        except Exception:
            pass
        try:
            self._fh.close()
        except Exception:
            pass
        self._fh = None
        self.acquired = False

    def request_activation(self):
        """Ask the running instance to show its window (second-launch path)."""
        try:
            self.signal_path.write_text(str(time.time()), encoding="utf-8")
        except OSError:
            pass

    def activation_requested(self) -> bool:
        """Consume a pending activation signal, if any."""
        try:
            if self.signal_path.exists():
                self.signal_path.unlink(missing_ok=True)
                return True
        except OSError:
            pass
        return False


def request_activation_for(data_dir):
    """Signal-only helper for a process that failed to acquire the lock."""
    try:
        (Path(data_dir) / "activate.signal").write_text(str(time.time()), encoding="utf-8")
    except OSError:
        pass
