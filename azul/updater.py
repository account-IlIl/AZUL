"""Self-update from GitHub Releases (account-IlIl/AZUL).

Flow: check latest release (cached 12h, per-version skip respected) ->
user consent -> download asset -> verify SHA-256 against the release's
SHA256SUMS.txt -> apply:
  * installed builds: launch AZUL-Setup.exe elevated + silent (Inno
    upgrades in place; %USERPROFILE%\\.azul data is never touched);
  * portable builds: a detached PowerShell helper waits for this process
    to exit, replaces the exe(s), and relaunches.

All network/IO failures degrade to (None, latest, error) — update checks
must never break startup.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

REPO = "account-IlIl/AZUL"
LATEST_URL = f"https://api.github.com/repos/{REPO}/releases/latest"
UNINSTALL_KEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\{A7C3E29F-4D6B-4A1E-9F02-1B5D8C3A74E6}_is1"
USER_AGENT = "AZUL-Updater/1.0"


@dataclass
class UpdateInfo:
    tag: str
    version: str            # normalised, e.g. "1.2.0"
    version_tuple: tuple
    name: str = ""
    html_url: str = ""
    published_at: str = ""
    assets: dict = field(default_factory=dict)  # name -> {"url":..., "size":...}


def parse_version(value: str | None) -> tuple | None:
    if not value:
        return None
    v = str(value).strip().lstrip("vV")
    v = v.split("-", 1)[0].split("+", 1)[0]
    parts = []
    for chunk in v.split("."):
        if not chunk.isdigit():
            return None
        parts.append(int(chunk))
    return tuple(parts) if parts else None


def is_newer(latest: tuple | None, current: tuple | None) -> bool:
    if not latest or not current:
        return False
    n = max(len(latest), len(current))
    return latest + (0,) * (n - len(latest)) > current + (0,) * (n - len(current))


def _state_path(data_dir) -> Path:
    return Path(data_dir) / "update_state.json"


def _load_state(data_dir) -> dict:
    try:
        return json.loads(_state_path(data_dir).read_text(encoding="utf-8"))
    except Exception:
        return {}


def _save_state(data_dir, state: dict):
    try:
        p = _state_path(data_dir)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(state, indent=2), encoding="utf-8")
    except OSError:
        pass


def skip_version(data_dir, version: str):
    state = _load_state(data_dir)
    state["skipped_version"] = version
    _save_state(data_dir, state)


def _info_from_release(rel: dict) -> UpdateInfo | None:
    tag = rel.get("tag_name") or ""
    vt = parse_version(tag)
    if vt is None:
        return None
    assets = {}
    for a in rel.get("assets", []) or []:
        if a.get("name") and a.get("browser_download_url"):
            assets[a["name"]] = {"url": a["browser_download_url"],
                                 "size": int(a.get("size") or 0)}
    return UpdateInfo(
        tag=tag, version=tag.lstrip("vV"), version_tuple=vt,
        name=rel.get("name") or tag, html_url=rel.get("html_url") or "",
        published_at=rel.get("published_at") or "", assets=assets)


def _info_to_dict(info: UpdateInfo) -> dict:
    return {"tag": info.tag, "version": info.version, "name": info.name,
            "html_url": info.html_url, "published_at": info.published_at,
            "assets": info.assets}


def _info_from_dict(d: dict) -> UpdateInfo | None:
    vt = parse_version(d.get("version") or d.get("tag"))
    if vt is None:
        return None
    return UpdateInfo(tag=d.get("tag", ""), version=d.get("version", ""),
                      version_tuple=vt, name=d.get("name", ""),
                      html_url=d.get("html_url", ""),
                      published_at=d.get("published_at", ""),
                      assets=d.get("assets") or {})


def _fetch_latest_json(etag: str | None = None):
    """GET latest release. Returns (release_dict_or_None, etag).
    None dict means 304 Not Modified (conditional request, not rate-counted)."""
    from .abusech import _ssl_context
    headers = {"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"}
    if etag:
        headers["If-None-Match"] = etag
    req = urllib.request.Request(LATEST_URL, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20, context=_ssl_context()) as r:
            return json.loads(r.read().decode("utf-8", "ignore")), r.headers.get("ETag") or etag
    except urllib.error.HTTPError as e:
        if e.code == 304:
            return None, etag
        raise


def check_for_update(current_version: str, data_dir, *, force: bool = False,
                     min_interval_hours: float = 0.5, _fetch=None) -> tuple:
    """Returns (update_info_or_None, latest_version_or_None, error_or_None).

    update_info is set only when a newer, non-skipped release exists.
    Results are cached in <data_dir>/update_state.json. Within
    `min_interval_hours` of the last check the cache is used directly;
    otherwise a conditional (ETag) request revalidates cheaply — GitHub
    returns 304 for unchanged releases, which does not count against the
    API rate limit, so launch-time checks (force=True) stay lightweight
    while never serving day-stale answers.
    """
    cur = parse_version(current_version)
    state = _load_state(data_dir)
    skipped = state.get("skipped_version")
    now = datetime.now(timezone.utc)
    stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    last_checked = state.get("last_checked_at")
    fresh = False
    if last_checked:
        try:
            t = datetime.fromisoformat(last_checked.replace("Z", "+00:00"))
            fresh = (now - t).total_seconds() < min_interval_hours * 3600
        except ValueError:
            fresh = False

    def _from_cached():
        cached = _info_from_dict(state.get("latest_info") or {})
        latest = state.get("latest_version")
        if cached and is_newer(cached.version_tuple, cur) and cached.version != skipped:
            return cached, latest, None
        return None, latest, None

    if fresh and not force:
        return _from_cached()

    etag = state.get("etag")
    try:
        result = (_fetch or _fetch_latest_json)(etag)
    except Exception as e:
        return None, state.get("latest_version"), str(e)
    if isinstance(result, dict):  # injected fakes may return just the release
        rel, new_etag = result, etag
    else:
        rel, new_etag = result
    if rel is None:  # 304 Not Modified
        state["last_checked_at"] = stamp
        _save_state(data_dir, state)
        return _from_cached()

    info = _info_from_release(rel or {})
    state["last_checked_at"] = stamp
    if new_etag:
        state["etag"] = new_etag
    if info is None:
        _save_state(data_dir, state)
        return None, state.get("latest_version"), "unparseable release response"
    state["latest_version"] = info.version
    state["latest_info"] = _info_to_dict(info)
    _save_state(data_dir, state)
    if is_newer(info.version_tuple, cur) and info.version != skipped:
        return info, info.version, None
    return None, info.version, None


def fetch_sums(info: UpdateInfo) -> dict:
    """Parse the release SHA256SUMS.txt asset -> {filename: sha256hex}."""
    asset = info.assets.get("SHA256SUMS.txt")
    if not asset:
        return {}
    from .abusech import _ssl_context
    req = urllib.request.Request(asset["url"], headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=30, context=_ssl_context()) as r:
        text = r.read().decode("utf-8", "ignore")
    return parse_sums(text)


def parse_sums(text: str) -> dict:
    out = {}
    for line in (text or "").splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and len(parts[0]) == 64:
            name = parts[1].lstrip("*").split("/")[-1]
            out[name] = parts[0].lower()
    return out


def sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 256), b""):
            h.update(chunk)
    return h.hexdigest()


def download_asset(url: str, dest: Path, *, progress_cb=None,
                   cancel: threading.Event | None = None, timeout: float = 120) -> str:
    """Download to dest (streaming). Returns the file's SHA-256 hex."""
    from .abusech import _ssl_context
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    h = hashlib.sha256()
    done = 0
    with urllib.request.urlopen(req, timeout=timeout, context=_ssl_context()) as r:
        total = 0
        try:
            total = int(r.headers.get_content_length() or 0)
        except Exception:
            total = 0
        with open(dest, "wb") as f:
            while True:
                if cancel is not None and cancel.is_set():
                    raise InterruptedError("download cancelled")
                chunk = r.read(256 * 1024)
                if not chunk:
                    break
                f.write(chunk)
                h.update(chunk)
                done += len(chunk)
                if progress_cb:
                    progress_cb(done, total)
    return h.hexdigest()


def is_installed() -> bool:
    """True when an Inno Setup uninstall registration for AZUL exists."""
    if not sys.platform.startswith("win"):
        return False
    try:
        import winreg
        for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
            for sub in (UNINSTALL_KEY, r"Software\WOW6432Node\\" + UNINSTALL_KEY):
                try:
                    with winreg.OpenKey(hive, sub):
                        return True
                except OSError:
                    continue
    except Exception:
        pass
    return False


def portable_targets(current_exe=None) -> dict:
    """Absolute target paths for the two shipped exes, next to the running exe.
    Keyed by asset name. (Using sys.executable directly would replace the
    CLI binary with the GUI one when invoked via AZUL-CLI.exe.)"""
    here = Path(current_exe or sys.executable).resolve().parent
    return {"AZUL.exe": here / "AZUL.exe", "AZUL-CLI.exe": here / "AZUL-CLI.exe"}


def launch_setup_installer(setup_path) -> bool:
    """Launch the Inno setup elevated + silent (in-place upgrade)."""
    args = "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART"
    if sys.platform.startswith("win"):
        import ctypes
        rc = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", str(setup_path), args, str(Path(setup_path).parent), 1)
        return int(rc) > 32
    subprocess.Popen([str(setup_path)])
    return True


def portable_replace(new_files: dict, current_pid: int, launch_target: Path) -> Path:
    """Replace running exe(s) after this process exits, then relaunch.

    new_files: {downloaded_temp_path: final_target_path}. Writes a detached
    PowerShell helper (Windows) and launches it hidden; returns script path.
    Caller must exit promptly after spawning so the copies can proceed.
    """
    pairs = [(str(Path(src)), str(Path(dst))) for src, dst in new_files.items()]
    lines = [
        "$ErrorActionPreference = 'SilentlyContinue'",
        f"while (Get-Process -Id {int(current_pid)} -ErrorAction SilentlyContinue) {{ Start-Sleep -Milliseconds 400 }}",
    ]
    for src, dst in pairs:
        lines.append(f"for ($i=0; $i -lt 40; $i++) {{ Copy-Item -LiteralPath '{src}' -Destination '{dst}' -Force; if ($?) {{ break }}; Start-Sleep -Milliseconds 500 }}")
    lines.append(f"Start-Process -FilePath '{launch_target}'")
    for src, _dst in pairs:
        lines.append(f"Remove-Item -LiteralPath '{src}' -Force")
    lines.append("Remove-Item -LiteralPath $PSCommandPath -Force")
    script = Path(tempfile.mkdtemp(prefix="azul-update-")) / "azul-update.ps1"
    script.write_text("\n".join(lines) + "\n", encoding="utf-8")
    if sys.platform.startswith("win"):
        creationflags = 0x00000008 | 0x00000200 | 0x08000000  # DETACHED | NEW_GROUP | CREATE_NO_WINDOW
        subprocess.Popen(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
             "-WindowStyle", "Hidden", "-File", str(script)],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, creationflags=creationflags,
            close_fds=True)
    else:
        subprocess.Popen(["pwsh", "-File", str(script)] if shutil.which("pwsh") else ["true"])
    return script
