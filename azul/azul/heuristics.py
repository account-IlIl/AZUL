"""Heuristic helpers (pure logic + Windows Authenticode batch check).

Heuristics produce *leads*, not verdicts: every heuristic threat is labelled
as such in its title/notes so users never confuse it with a feed IoC match.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath, PureWindowsPath

# System binary names malware loves to masquerade as (in user-writable dirs).
MASQUERADE_NAMES = {
    "svchost.exe", "csrss.exe", "smss.exe", "winlogon.exe", "explorer.exe",
    "spoolsv.exe", "dllhost.exe", "conhost.exe", "rundll32.exe", "taskhost.exe",
    "taskhostw.exe", "dwm.exe", "ctfmon.exe", "lsass.exe", "services.exe",
    "regsvr32.exe", "wmiprvse.exe", "searchindexer.exe", "googleupdate.exe",
    "chrome.exe", "firefox.exe", "adobeupdaterservice.exe", "windowsupdate.exe",
}

USER_WRITABLE_MARKERS = (
    "\\appdata\\", "/appdata/", "\\downloads\\", "/downloads/",
    "\\desktop\\", "/desktop/", "\\documents\\", "/documents/",
    "\\temp\\", "/temp/", "/tmp/", "\\public\\", "/users/public/",
    "\\programdata\\", "/programdata/",
)

INTERPRETER_ABUSE = (
    ("powershell", ("-enc", "-encodedcommand", "downloadstring", "invoke-expression",
                    "invoke-webrequest", "iwr ", "net.webclient", "-windowstyle hidden",
                    "-w hidden", "bypass")),
    ("pwsh", ("-enc", "-encodedcommand", "downloadstring", "invoke-expression")),
    ("mshta", ("http",)),
    ("rundll32", ("javascript:", "http")),
    ("regsvr32", ("/i:http", "scrobj.dll")),
    ("wscript", ("http", ".vbs")),
    ("cscript", ("http", ".vbs")),
    ("certutil", ("-urlcache", "-decode")),
    ("bitsadmin", ("/transfer",)),
    ("curl", ("http://", "https://")),
    ("wget", ("http://", "https://")),
)


def _pure(path_str: str):
    """Return a PureWindowsPath/PurePosixPath view for a raw command/path string."""
    s = path_str.strip()
    if "\\" in s or re.match(r"^[a-zA-Z]:", s):
        return PureWindowsPath(s)
    return PurePosixPath(s)


def is_user_writable_path(path_str: str, home: str | None = None) -> bool:
    """True if the path lives somewhere standard users can write (home/AppData/Temp/...)."""
    if not path_str:
        return False
    p = _pure(re.sub(r"%[^%]+%", "", path_str))  # strip %ENV% tokens for marker scan
    norm = str(p).replace("/", "\\").lower()
    if home:
        hn = str(_pure(home)).replace("/", "\\").lower().rstrip("\\")
        if norm.startswith(hn + "\\") or norm == hn:
            return True
    return any(m.replace("/", "\\") in norm for m in USER_WRITABLE_MARKERS)


def extract_target(command: str) -> tuple[str, str]:
    """Extract (executable/script path, rest-of-command) from a command line.

    Handles quoted paths, unquoted paths with arguments, %ENV% tokens, and
    bare program names. Pure string logic — works for Windows-style commands
    on any host OS.
    """
    cmd = (command or "").strip()
    if not cmd:
        return "", ""
    if cmd.startswith('"'):
        end = cmd.find('"', 1)
        if end > 0:
            return cmd[1:end], cmd[end + 1:].strip()
    # unquoted: take tokens up to the first token that doesn't look like part of a path,
    # but paths with spaces unquoted are ambiguous — assume drive-letter paths have no
    # spaces before the extension if a known executable extension appears early.
    m = re.match(r"^((?:[a-zA-Z]:)?[^\s\"']+?\.(?:exe|dll|sys|scr|com|msi|bat|cmd|ps1|vbs|vbe|js|jse|wsf|wsh|py|pl|sh|elf|so))(?=\s|$)", cmd, re.I)
    if m:
        return m.group(1), cmd[m.end():].strip()
    parts = cmd.split(None, 1)
    return parts[0], (parts[1].strip() if len(parts) > 1 else "")


def expand_vars(path_str: str, environ: dict | None = None) -> str:
    env = environ if environ is not None else os.environ
    return os.path.expandvars(path_str or "")


def script_abuse_reasons(exe_path: str, full_command: str) -> list:
    """Reasons a persistence/command entry looks abusive (lolbin-style usage)."""
    reasons = []
    exe_name = Path(exe_path.replace("\\", "/")).name.lower() if exe_path else ""
    hay = (full_command or "").lower()
    for interp, needles in INTERPRETER_ABUSE:
        if exe_name.startswith(interp):
            for n in needles:
                if n in hay:
                    reasons.append(f"{interp} invoked with suspicious argument '{n.strip()}'")
            break
    if "-windowstyle hidden" in hay or "-w hidden" in hay or " -hidden" in hay:
        reasons.append("invoked hidden (windowstyle hidden)")
    return reasons


def unsigned_assessment(path_str: str, status: str | None) -> tuple[str, int, list] | None:
    """Judge an unsigned PE. Returns (severity, score, notes) or None if not flaggable.

    status: Authenticode status string ('Valid', 'NotSigned', 'HashMismatch',
    'Revoked', ...). Only provably-not-signed (NotSigned/HashMismatch) counts.
    """
    if status not in ("NotSigned", "HashMismatch"):
        return None
    name = Path(path_str.replace("\\", "/")).name.lower()
    notes = [
        "Heuristic only: this executable has no valid Authenticode signature. "
        "Unsigned != malicious (many legitimate dev/portable tools are unsigned) — verify the publisher/source."
    ]
    if status == "HashMismatch":
        notes.append("Signature hash mismatch: file content differs from what was signed — stronger suspicion.")
    if name in MASQUERADE_NAMES:
        notes.append(f"Filename '{name}' masquerades as a Windows system binary but lives in a user-writable location.")
        return "medium", 55, notes
    if status == "HashMismatch":
        return "medium", 50, notes
    return "low", 25, notes


def authenticode_statuses(paths: list) -> dict:
    """Batch Get-AuthenticodeSignature on Windows. Returns {path: status}.

    One PowerShell process reads paths from stdin. Non-Windows or failures
    yield {} (unknown) — callers must treat unknown as 'not signed-proven',
    never as unsigned.
    """
    if sys.platform != "win32" or not paths:
        return {}
    script = (
        "$input | ForEach-Object { $p = $_.Trim(); if ($p) { "
        "try { $s = (Get-AuthenticodeSignature -FilePath $p).Status } catch { $s = 'Error' }; "
        "\"$p`t$s\" } }"
    )
    try:
        from .runtime import no_window_kwargs
        r = subprocess.run(
            ["powershell", "-NoProfile", "-Command", script],
            input="\n".join(str(p) for p in paths),
            capture_output=True, text=True, timeout=max(30, min(300, 10 + len(paths) // 2)),
            **no_window_kwargs(),
        )
    except Exception:
        return {}
    out = {}
    for line in r.stdout.splitlines():
        if "\t" in line:
            path, status = line.rsplit("\t", 1)
            out[path.strip()] = status.strip()
    return out
