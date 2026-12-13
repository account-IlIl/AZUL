"""Frozen-executable runtime helpers (PyInstaller one-file build).

The shipped AZUL.exe is a GUI-subsystem binary: launched with no args (or
`gui`) it shows the desktop UI with no console; launched with CLI tokens it
attaches/rebinds stdio and runs the CLI. These helpers centralise that
dispatch plus self-reinvocation paths (tray -> GUI, daemon spawn) so they
work identically from source (`python -m azul`) and from the frozen exe.
"""
from __future__ import annotations

import os
import subprocess
import sys


def canonical_path(p) -> str:
    """Absolute, case-normalised path with 8.3 short names (e.g. RUNNER~1 in
    CI TEMP dirs) expanded to long form, for reliable prefix comparisons.

    GetLongPathNameW fails when the tail doesn't exist, so only the longest
    existing prefix is expanded and the remainder re-appended."""
    s = os.path.normcase(os.path.abspath(str(p)))
    if sys.platform.startswith("win") and "~" in s:
        try:
            import ctypes
            k32 = ctypes.windll.kernel32
            k32.GetLongPathNameW.restype = ctypes.c_ulong
            k32.GetLongPathNameW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_ulong]
            prefix, suffix = s, ""
            while prefix and not os.path.exists(prefix):
                parent, tail = os.path.split(prefix)
                if parent == prefix:
                    break
                suffix = os.path.join(tail, suffix) if suffix else tail
                prefix = parent
            needed = k32.GetLongPathNameW(prefix, None, 0)
            if needed:
                buf = ctypes.create_unicode_buffer(needed)
                if k32.GetLongPathNameW(prefix, buf, needed):
                    expanded = str(buf.value)
                    if suffix:
                        expanded = os.path.join(expanded, suffix)
                    return os.path.normcase(expanded)
        except Exception:
            pass
    return s


def no_window_kwargs() -> dict:
    """subprocess kwargs suppressing console windows on Windows.

    GUI-subsystem parents (AZUL.exe, tray) have no console; spawning a
    console-subsystem child (powershell/tasklist/clamscan/...) would
    otherwise flash a visible black console window for each call.
    """
    if sys.platform.startswith("win"):
        return {"creationflags": subprocess.CREATE_NO_WINDOW}
    return {}

# Subcommands that imply CLI behaviour when present in argv.
CLI_TOKENS = {
    "scan", "feed", "check-file", "lookup", "monitor", "quarantine",
    "history", "deep-check", "tray", "daemon", "service",
}


def is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def wants_cli(argv: list) -> bool:
    """True when argv looks like a CLI invocation (vs bare GUI launch).
    `--background` (start minimized to tray) and the global flags
    (--data-dir/--api-key/--insecure-ssl) do not by themselves imply CLI:
    `AZUL.exe --data-dir X gui` and `AZUL.exe --background` are GUI launches.
    """
    args = [a for a in (argv or []) if a and a != "--background"]
    rest: list[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("--data-dir", "--api-key"):
            i += 2
            continue
        if a == "--insecure-ssl":
            i += 1
            continue
        rest.append(a)
        i += 1
    if not rest:
        return False
    if rest == ["gui"]:
        return False
    return True


def gui_command(*args) -> list:
    """Command to launch the GUI (windowed where possible).

    Frozen: the AZUL.exe sibling (windowed). Source on Windows: pythonw.exe
    when available so no console window appears; elsewhere python -m azul.
    """
    if is_frozen():
        from pathlib import Path
        cand = Path(sys.executable).resolve().parent / "AZUL.exe"
        exe = str(cand) if cand.exists() else sys.executable
        return [exe, *[str(a) for a in args]]
    if sys.platform.startswith("win"):
        from pathlib import Path
        pyw = Path(sys.executable).with_name("pythonw.exe")
        exe = str(pyw) if pyw.exists() else sys.executable
        return [exe, "-m", "azul", *[str(a) for a in args]]
    return [sys.executable, "-m", "azul", *[str(a) for a in args]]


def self_command(*args) -> list:
    """Command line to re-invoke AZUL itself (frozen exe or `python -m azul`).

    Frozen builds ship two exes (python/pythonw pattern): AZUL.exe (windowed,
    for GUI) and AZUL-CLI.exe (console, for CLI/daemon/service children whose
    stdio must reach pipes/log files). Prefer the sibling matching the mode.
    """
    if is_frozen():
        from pathlib import Path
        here = Path(sys.executable).resolve().parent
        wants_gui = any(str(a) == "gui" for a in args)
        preferred = ("AZUL.exe", "AZUL-CLI.exe") if wants_gui else ("AZUL-CLI.exe", "AZUL.exe")
        for name in preferred:
            cand = here / name
            if cand.exists():
                return [str(cand), *[str(a) for a in args]]
        return [sys.executable, *[str(a) for a in args]]
    return [sys.executable, "-m", "azul", *[str(a) for a in args]]


def _launched_by_scm() -> bool:
    """Best-effort: parent process is services.exe (Windows SCM launch)."""
    if sys.platform != "win32":
        return False
    try:
        import psutil
        parent = psutil.Process(os.getpid()).parent()
        return bool(parent and parent.name().lower() == "services.exe")
    except Exception:
        return False


def clean_frozen_env() -> dict:
    """Environment for spawning AZUL child processes (daemon/GUI) from a
    frozen parent. PyInstaller one-file children normally *reuse* the
    parent's _MEI extraction dir (via _PYI_* env vars); when the parent
    exits it deletes that dir from under the child. Stripping those vars
    forces the child to extract its own copy and outlive the parent."""
    env = dict(os.environ)
    for k in list(env):
        if k.startswith("_PYI_") or k == "_MEIPASS":
            env.pop(k, None)
    return env


def prepare_cli_stdio() -> None:
    """Make sys.stdout/stderr usable for CLI mode from a GUI-subsystem exe.

    Uses GetStdHandle/GetFileType (the CRT fd 1 is unreliable in a windowed
    PyInstaller child):
      * inherited handle is a pipe/file (capture, daemon log): wrap it
        directly — never allocate a console;
      * inherited handle is a console/NUL: AttachConsole to the parent
        terminal if present, else allocate one, and rebind CONOUT$.
    """
    if sys.platform != "win32":
        return
    try:
        import ctypes
        import msvcrt
        k32 = ctypes.windll.kernel32
        # Correct pointer-sized signatures are essential: with the default
        # int restype, 64-bit HANDLEs get truncated and detection fails.
        k32.GetStdHandle.restype = ctypes.c_void_p
        k32.GetStdHandle.argtypes = [ctypes.c_ulong]
        k32.GetFileType.restype = ctypes.c_ulong
        k32.GetFileType.argtypes = [ctypes.c_void_p]
        k32.AttachConsole.restype = ctypes.c_int
        k32.AttachConsole.argtypes = [ctypes.c_ulong]
        k32.AllocConsole.restype = ctypes.c_int
        FILE_TYPE_UNKNOWN, FILE_TYPE_CHAR = 0, 2
        INVALID = ctypes.c_void_p(-1).value

        def wrap_handle(std_id, mode):
            h = k32.GetStdHandle(std_id)
            if not h or h == INVALID:
                return None
            if k32.GetFileType(h) in (FILE_TYPE_UNKNOWN, FILE_TYPE_CHAR):
                return None
            return msvcrt.open_osfhandle(h, mode)

        out_fd = wrap_handle(-11 & 0xFFFFFFFF, os.O_WRONLY)  # STD_OUTPUT_HANDLE
        if out_fd is not None:
            sys.stdout = os.fdopen(out_fd, "w", buffering=1, closefd=False,
                                   encoding="utf-8", errors="backslashreplace")
            err_fd = wrap_handle(-12 & 0xFFFFFFFF, os.O_WRONLY)  # STD_ERROR_HANDLE
            if err_fd is not None:
                sys.stderr = os.fdopen(err_fd, "w", buffering=1, closefd=False,
                                       encoding="utf-8", errors="backslashreplace")
            return
        attached = k32.AttachConsole(-1)  # ATTACH_PARENT_PROCESS
        if not attached:
            k32.AllocConsole()
        for stream in ("stdout", "stderr"):
            try:
                handle = os.open("CONOUT$", os.O_WRONLY)
                setattr(sys, stream, os.fdopen(handle, "w", buffering=1, closefd=False,
                                               encoding="utf-8", errors="backslashreplace"))
            except Exception:
                pass
        try:
            handle = os.open("CONIN$", os.O_RDONLY)
            sys.stdin = os.fdopen(handle, "r", buffering=1, closefd=False)
        except Exception:
            pass
    except Exception:
        pass
