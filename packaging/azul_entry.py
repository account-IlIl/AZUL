"""Frozen-entry shim for the AZUL.exe PyInstaller build.

The exe uses the *console* bootloader so stdio inheritance always works
(terminal, pipe capture, daemon log redirection, SCM service). Modes:
  * SCM launch (parent == services.exe) or `--run-service`
      -> Windows service host loop (azul.service)
  * `tray` subcommand
      -> FreeConsole + stdio to NUL, then tray loop (no visible console)
  * other CLI tokens / -h / --version
      -> CLI with inherited stdio (no console manipulation)
  * no args / `gui`
      -> FreeConsole, then desktop GUI (brief console flash during
         one-file extraction only)
"""
import os
import sys


def _subcommand(argv):
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ("--data-dir", "--api-key"):
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        return a
    return None


def _free_console():
    if sys.platform != "win32":
        return
    try:
        import ctypes
        ctypes.windll.kernel32.FreeConsole()
    except Exception:
        pass


def _free_console_and_null_stdio():
    _free_console()
    if sys.platform != "win32":
        return
    try:
        nul_out = os.open("NUL", os.O_WRONLY)
        nul_in = os.open("NUL", os.O_RDONLY)
        os.dup2(nul_out, 1)
        os.dup2(nul_out, 2)
        os.dup2(nul_in, 0)
        sys.stdout = os.fdopen(1, "w", buffering=1, closefd=False)
        sys.stderr = os.fdopen(2, "w", buffering=1, closefd=False)
        sys.stdin = os.fdopen(0, "r", buffering=1, closefd=False)
    except Exception:
        pass


def main() -> int:
    argv = sys.argv[1:]
    from azul.runtime import _launched_by_scm, wants_cli

    if argv == ["--run-service"] or _launched_by_scm():
        from azul import service
        return service.main([sys.executable])

    if wants_cli(argv):
        if _subcommand(argv) == "tray":
            _free_console_and_null_stdio()
        from azul.cli import main as cli_main
        return cli_main(argv)

    _free_console()
    from azul.ui import main as gui_main
    return gui_main()


if __name__ == "__main__":
    raise SystemExit(main())
