"""Persistence-point enumeration (autostart locations malware abuses).

Enumerates *where things launch from* on login/boot:
  Windows: HKCU/HKLM Run + RunOnce keys, Startup folders, scheduled tasks,
           services (PowerShell CIM/Tasks — same approach as process scan).
  Linux:   ~/.config/autostart and /etc/xdg/autostart .desktop Exec lines,
           user systemd units' ExecStart.
  macOS:   ~/Library/LaunchAgents plists (Program/ProgramArguments).

Enumeration only — classification lives in Scanner.scan_persistence.
"""
from __future__ import annotations

import csv
import io
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from .heuristics import extract_target
from .runtime import no_window_kwargs


@dataclass
class PersistenceEntry:
    kind: str       # registry_run | startup_folder | scheduled_task | service | autostart | launch_agent
    name: str
    command: str    # full command line as registered
    location: str   # human-readable registry key / file path

    @property
    def target(self) -> str:
        exe, _args = extract_target(self.command)
        return exe


def _ps_csv(command: str, timeout: int = 60) -> list:
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-Command", command],
                           capture_output=True, text=True, timeout=timeout, **no_window_kwargs())
    except Exception:
        return []
    if r.returncode != 0 or not r.stdout.strip().strip('"'):
        return []
    try:
        return list(csv.DictReader(io.StringIO(r.stdout)))
    except Exception:
        return []


def enumerate_windows() -> list:
    entries: list[PersistenceEntry] = []
    # Registry Run / RunOnce (winreg is stdlib on Windows)
    try:
        import winreg
        run_keys = [
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU Run"),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU RunOnce"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM RunOnce"),
        ]
        for hive, subkey, label in run_keys:
            try:
                with winreg.OpenKey(hive, subkey) as k:
                    i = 0
                    while True:
                        try:
                            name, value, _type = winreg.EnumValue(k, i)
                        except OSError:
                            break
                        i += 1
                        if name and value:
                            entries.append(PersistenceEntry(
                                "registry_run", name, str(value), f"{label}: {subkey}"))
            except OSError:
                continue
    except Exception:
        pass

    # Startup folders (per-user + all-users)
    for label, folder in (
        ("user Startup",
         Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup"),
        ("all-users Startup",
         Path(os.environ.get("ProgramData", r"C:\ProgramData")) / r"Microsoft\Windows\Start Menu\Programs\StartUp"),
    ):
        try:
            if folder.is_dir():
                for item in sorted(folder.iterdir()):
                    entries.append(PersistenceEntry(
                        "startup_folder", item.name, str(item),
                        f"{label}: {item}"))
        except OSError:
            continue

    # Scheduled tasks: name/path + first action execute/args
    task_cmd = (
        "Get-ScheduledTask | ForEach-Object { $a = $_.Actions | Select-Object -First 1; "
        "[PSCustomObject]@{ Name=$_.TaskName; Path=$_.TaskPath; State=[string]$_.State; "
        "Execute=$a.Execute; Arguments=$a.Arguments } } | "
        "ConvertTo-Csv -NoTypeInformation"
    )
    for row in _ps_csv(task_cmd, timeout=90):
        exe = (row.get("Execute") or "").strip()
        if not exe:
            continue
        args = (row.get("Arguments") or "").strip()
        entries.append(PersistenceEntry(
            "scheduled_task",
            f"{(row.get('Path') or '').strip()}{row.get('Name', '')}",
            f'"{exe}" {args}'.strip(),
            "Task Scheduler"))

    # Services
    svc_cmd = ("Get-CimInstance Win32_Service | "
               "Select-Object Name,DisplayName,State,StartMode,PathName | ConvertTo-Csv -NoTypeInformation")
    for row in _ps_csv(svc_cmd, timeout=90):
        path = (row.get("PathName") or "").strip()
        if path:
            entries.append(PersistenceEntry(
                "service", row.get("Name") or "",
                path, f"Service ({row.get('DisplayName', '')}, {row.get('State', '')}, {row.get('StartMode', '')})"))
    return entries


def enumerate_linux() -> list:
    entries = []
    for folder in (Path.home() / ".config/autostart", Path("/etc/xdg/autostart")):
        try:
            files = sorted(folder.glob("*.desktop")) if folder.is_dir() else []
        except OSError:
            files = []
        for f in files:
            try:
                for line in f.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if line.startswith("Exec="):
                        entries.append(PersistenceEntry(
                            "autostart", f.stem, line[5:].strip().strip('"'), str(f)))
                        break
            except OSError:
                continue
    unit_dir = Path.home() / ".config/systemd/user"
    try:
        units = sorted(unit_dir.glob("*.service")) if unit_dir.is_dir() else []
    except OSError:
        units = []
    for u in units:
        try:
            for line in u.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("ExecStart="):
                    entries.append(PersistenceEntry(
                        "service", u.stem, line[len("ExecStart="):].strip(), str(u)))
                    break
        except OSError:
            continue
    return entries


def enumerate_macos() -> list:
    entries = []
    folder = Path.home() / "Library/LaunchAgents"
    try:
        files = sorted(folder.glob("*.plist")) if folder.is_dir() else []
    except OSError:
        files = []
    import plistlib
    for f in files:
        try:
            with open(f, "rb") as fh:
                data = plistlib.load(fh)
            prog = data.get("Program", "")
            args = data.get("ProgramArguments") or ([prog] if prog else [])
            cmd = " ".join(str(a) for a in args)
            if cmd.strip():
                entries.append(PersistenceEntry("launch_agent", f.stem, cmd, str(f)))
        except Exception:
            continue
    return entries


def resolve_lnk_targets(paths: list) -> dict:
    """Resolve .lnk shortcuts to (target, arguments) via WScript.Shell (one
    batch PowerShell call). Returns {lnk_path: (target, arguments)}."""
    if sys.platform != "win32" or not paths:
        return {}
    script = (
        "$ws = New-Object -ComObject WScript.Shell; $input | ForEach-Object { "
        "$p = $_.Trim(); if ($p) { try { $s = $ws.CreateShortcut($p); "
        "Write-Output ($p + [char]9 + $s.TargetPath + [char]9 + $s.Arguments) } catch {} } }"
    )
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-Command", script],
                           input="\n".join(str(p) for p in paths),
                           capture_output=True, text=True, timeout=60, **no_window_kwargs())
    except Exception:
        return {}
    out = {}
    for line in (r.stdout or "").splitlines():
        parts = line.split("\t", 2)
        if len(parts) == 3 and parts[1]:
            out[parts[0].strip()] = (parts[1].strip(), parts[2].strip())
    return out


def enumerate_persistence() -> list:
    if sys.platform.startswith("win"):
        return enumerate_windows()
    if sys.platform.startswith("linux"):
        return enumerate_linux()
    if sys.platform == "darwin":
        return enumerate_macos()
    return []
