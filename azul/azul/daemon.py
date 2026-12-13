"""Background-daemon management for `azul monitor` (cross-platform).

`azul daemon start|stop|status` spawns the monitor detached from the
terminal (survives closing the shell), tracks it via a PID file in the
data dir, and logs to ~/.azul/monitor.log. For a true Windows service
(installed via SCM, starts at boot) see azul/service.py.
"""
from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

from .config import default_data_dir
from .runtime import no_window_kwargs


def pidfile_path(data_dir=None) -> Path:
    return (Path(data_dir) if data_dir else default_data_dir()) / "monitor.pid"


def logfile_path(data_dir=None) -> Path:
    return (Path(data_dir) if data_dir else default_data_dir()) / "monitor.log"


def read_pid(data_dir=None) -> int | None:
    try:
        txt = pidfile_path(data_dir).read_text(encoding="utf-8").strip()
        return int(txt.splitlines()[0]) if txt else None
    except (OSError, ValueError, IndexError):
        return None


def write_pid(pid: int, data_dir=None) -> Path:
    p = pidfile_path(data_dir)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(f"{pid}\n{time.strftime('%Y-%m-%dT%H:%M:%S')}\n", encoding="utf-8")
    return p


def clear_pid(data_dir=None):
    pidfile_path(data_dir).unlink(missing_ok=True)


def pid_alive(pid: int) -> bool:
    if not pid or pid <= 0:
        return False
    try:
        import psutil
        return psutil.pid_exists(pid)
    except Exception:
        pass
    if sys.platform.startswith("win"):
        try:
            r = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"],
                               capture_output=True, text=True, timeout=10, **no_window_kwargs())
            return str(pid) in (r.stdout or "")
        except Exception:
            return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def daemon_status(data_dir=None) -> tuple[bool, int | None]:
    pid = read_pid(data_dir)
    if pid and pid_alive(pid):
        return True, pid
    return False, pid


def start_daemon(paths, data_dir=None, extra_args=None) -> tuple[int, Path]:
    """Spawn detached `azul monitor`. Returns (pid, logfile)."""
    running, pid = daemon_status(data_dir)
    if running:
        raise RuntimeError(f"monitor daemon already running (pid {pid})")
    data = Path(data_dir) if data_dir else default_data_dir()
    data.mkdir(parents=True, exist_ok=True)
    log = logfile_path(data)
    from .runtime import self_command
    cmd = self_command("--data-dir", str(data), "monitor")
    cmd.extend(str(p) for p in paths)
    cmd.extend(extra_args or [])
    from .runtime import clean_frozen_env
    with open(log, "ab") as logfh:
        kwargs: dict = {"stdin": subprocess.DEVNULL, "stdout": logfh,
                        "stderr": logfh, "close_fds": True, "env": clean_frozen_env()}
        if sys.platform.startswith("win"):
            # Detached from the console so closing the terminal won't kill it;
            # std handles point at the log file.
            creationflags = 0x00000008 | 0x00000200  # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
            proc = subprocess.Popen(cmd, creationflags=creationflags, **kwargs)
        else:
            proc = subprocess.Popen(cmd, start_new_session=True, **kwargs)
    write_pid(proc.pid, data)
    return proc.pid, log


def _pid_looks_like_azul_monitor(pid: int):
    """True/False when psutil can positively identify the process, else None.
    Guards against killing a recycled PID from a stale PID file."""
    try:
        import psutil
        proc = psutil.Process(pid)
        cmd = proc.cmdline() or []
        if any(tok == "monitor" for tok in cmd):
            return True
        return proc.name().lower().startswith("azul")
    except Exception:
        return None


def stop_daemon(data_dir=None) -> tuple[bool, str]:
    running, pid = daemon_status(data_dir)
    if not pid:
        return False, "no monitor daemon PID file found"
    if not running:
        clear_pid(data_dir)
        return False, f"daemon pid {pid} is not running (stale PID file cleared)"
    if _pid_looks_like_azul_monitor(pid) is False:
        clear_pid(data_dir)
        return False, (f"pid {pid} no longer looks like an AZUL monitor "
                       f"(PID likely reused) — refusing to terminate; stale PID file cleared")
    from .scanner import terminate_process
    ok, msg = terminate_process(pid)
    if ok:
        # give it a moment, then clear pidfile
        for _ in range(10):
            if not pid_alive(pid):
                break
            time.sleep(0.3)
        clear_pid(data_dir)
        return True, f"stopped monitor daemon (pid {pid}): {msg}"
    return False, f"failed to stop daemon pid {pid}: {msg}"
