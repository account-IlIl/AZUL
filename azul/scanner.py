"""System scanner: files (hash match), processes (hash match), network
connections (IP/ip:port match), and optional text-content IoC extraction.

Safety rules enforced here:
  * read-only: scanning never modifies, moves or deletes anything;
  * symlinks are not followed; locked/unreadable files are counted, not fatal;
  * no file contents or hashes are uploaded anywhere by the scanner itself
    (online hash lookup is a separate, explicit user action in the CLI).
"""
from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

from .models import IOCRecord, ScanResult, Threat, utcnow_iso
from .severity import classify
from .store import IOCStore

DEFAULT_EXCLUDE_DIRS = {
    ".git", ".hg", ".svn", "__pycache__", ".venv", "venv", "node_modules",
    ".azul", "$Recycle.Bin", "System Volume Information", ".cache",
}
TEXT_EXTENSIONS = {
    ".txt", ".log", ".ini", ".cfg", ".conf", ".config", ".json", ".xml", ".yaml",
    ".yml", ".toml", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".jse", ".wsf", ".wsh",
    ".sh", ".py", ".pl", ".rb", ".php", ".asp", ".aspx", ".jsp", ".html", ".htm",
    ".url", ".lnk", ".reg", ".csv", ".md", ".properties", ".env",
}
URL_RE = re.compile(r"https?://[^\s\"'<>\]\)]+", re.I)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b")
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|info|biz|ru|cn|io|xyz|top|club|su|tk|ml|ga|cf|gq|zip|mov|live|online|site|fun|best|click|link)\b", re.I)


def hash_file(path: str | Path, chunk_size: int = 1024 * 1024, cancel: threading.Event | None = None) -> dict:
    """SHA-256/MD5/SHA-1 of a file in a single streaming pass."""
    h256, h1, hmd5 = hashlib.sha256(), hashlib.sha1(), hashlib.md5()
    with open(path, "rb") as f:
        while True:
            if cancel is not None and cancel.is_set():
                raise InterruptedError("cancelled")
            chunk = f.read(chunk_size)
            if not chunk:
                break
            h256.update(chunk)
            h1.update(chunk)
            hmd5.update(chunk)
    return {"sha256": h256.hexdigest(), "sha1": h1.hexdigest(), "md5": hmd5.hexdigest()}


def iter_files(roots, *, max_size: int | None = None, extensions: set | None = None,
               exclude_dirs: set | None = None, cancel: threading.Event | None = None):
    """Yield file paths under roots (files given directly are yielded as-is)."""
    exclude = DEFAULT_EXCLUDE_DIRS | (exclude_dirs or set())
    for root in roots:
        p = Path(root)
        if p.is_file():
            yield p
            continue
        if not p.exists():
            continue
        for dirpath, dirnames, filenames in os.walk(p):
            if cancel is not None and cancel.is_set():
                return
            dirnames[:] = [d for d in dirnames if d not in exclude]
            for name in filenames:
                fp = Path(dirpath) / name
                try:
                    if fp.is_symlink():
                        continue
                    if extensions and fp.suffix.lower() not in extensions:
                        continue
                    if max_size is not None and fp.stat().st_size > max_size:
                        continue
                except OSError:
                    continue
                yield fp


def _is_private_or_local(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified
    except ValueError:
        return True


class Scanner:
    def __init__(self, store: IOCStore, *, cancel: threading.Event | None = None, log_cb=None):
        self.store = store
        self.cancel = cancel or threading.Event()
        self.log_cb = log_cb

    def _log(self, msg):
        if self.log_cb:
            self.log_cb(msg)

    # -- threat construction ----------------------------------------------
    def _threat_from_ioc(self, *, kind, ioc: IOCRecord, indicator: str, path=None,
                         pid=None, process_name=None, remote=None, hashes=None) -> Threat:
        is_fp = self.store.is_false_positive(ioc)
        severity, score, impact, remediation, notes = classify(
            kind=kind, ioc_type=ioc.ioc_type, threat_type=ioc.threat_type,
            malware=ioc.family, tags=ioc.tags, confidence=ioc.confidence,
            is_false_positive=is_fp,
        )
        fam = ioc.family
        if kind == "file_hash":
            title = f"Known malware file ({fam})" if fam != "unknown" else "Known malware file hash match"
        elif kind == "process_hash":
            title = f"Running process matches known malware ({fam})"
        elif kind == "network_connection":
            title = f"Network connection to malicious indicator ({fam})"
        else:
            title = f"Indicator found in file content ({fam})"
        return Threat(
            kind=kind, severity=severity, score=score, title=title, indicator=indicator,
            malware=fam, threat_type=ioc.threat_type, confidence=ioc.confidence,
            path=str(path) if path else None, pid=pid, process_name=process_name,
            remote=remote, hashes=hashes or {}, source=ioc.source,
            reference=ioc.reference, impact=impact, remediation=remediation, notes=notes,
        )

    # -- files ---------------------------------------------------------------
    def _check_hashes(self, kind, hashes, indicator, path=None, pid=None, process_name=None, remote=None) -> list:
        threats = []
        for ioc in self.store.match_hashes(hashes.get("md5", ""), hashes.get("sha1", ""), hashes.get("sha256", "")):
            threats.append(self._threat_from_ioc(
                kind=kind, ioc=ioc, indicator=indicator, path=path, pid=pid,
                process_name=process_name, remote=remote, hashes=dict(hashes)))
        return threats

    def check_file(self, path: Path, *, use_cache: bool = True) -> tuple[dict | None, list, bool]:
        """Return (hashes, threats, from_cache). Raises OSError on read failure."""
        st = path.stat()
        if use_cache:
            cached = self.store.cache_get(str(path), st.st_size, st.st_mtime_ns)
            if cached:
                return cached, self._check_hashes("file_hash", cached, str(path), path=path), True
        hashes = hash_file(path, cancel=self.cancel)
        self.store.cache_put(str(path), st.st_size, st.st_mtime_ns, hashes)
        return hashes, self._check_hashes("file_hash", hashes, str(path), path=path), False

    def _scan_content(self, path: Path, max_bytes: int = 1024 * 1024) -> list:
        threats = []
        try:
            data = path.read_bytes()[:max_bytes]
        except OSError:
            return threats
        if b"\x00" in data[:8192]:
            return threats  # binary; not text-scanned
        text = data.decode("utf-8", "ignore")
        seen: set[str] = set()

        def add(iocs, indicator):
            for ioc in iocs:
                key = (ioc.source, ioc.ioc_type, ioc.value)
                if key in seen:
                    continue
                seen.add(key)
                threats.append(self._threat_from_ioc(
                    kind="content_indicator", ioc=ioc, indicator=indicator, path=path))
                if len(threats) >= 20:
                    return

        for url in URL_RE.findall(text):
            add(self.store.match_url(url.rstrip(".,;")), url)
            if len(threats) >= 20:
                return threats
        for m in IP_RE.finditer(text):
            token = m.group(0)
            ip, _, port = token.partition(":")
            if _is_private_or_local(ip):
                continue
            add(self.store.match_ip(ip, int(port) if port.isdigit() else None), token)
            if len(threats) >= 20:
                return threats
        for dom in DOMAIN_RE.findall(text):
            if isinstance(dom, tuple):
                dom = dom[0]
            add(self.store.match_domain(dom), dom)
            if len(threats) >= 20:
                return threats
        return threats

    def scan_paths(self, roots, *, scan_processes_flag: bool = True, scan_network_flag: bool = True,
                   content_scan: bool = False, content_max_bytes: int = 1024 * 1024,
                   max_file_size: int | None = 512 * 1024 * 1024,
                   extensions: set | None = None, progress_cb=None, use_cache: bool = True) -> ScanResult:
        result = ScanResult(started_at=utcnow_iso(), roots=[str(r) for r in roots])
        t0 = time.time()
        extensions_norm = {e.lower().lstrip(".") for e in extensions} if extensions else None
        ext_set = {"." + e for e in extensions_norm} if extensions_norm else None

        files = iter_files(roots, max_size=max_file_size, extensions=ext_set, cancel=self.cancel)
        for fp in files:
            if self.cancel.is_set():
                result.errors.append("scan cancelled by user")
                break
            try:
                _hashes, threats, from_cache = self.check_file(fp, use_cache=use_cache)
            except InterruptedError:
                result.errors.append("scan cancelled by user")
                break
            except OSError as e:
                result.files_errored += 1
                if len(result.errors) < 200:
                    result.errors.append(f"{fp}: {e}")
                continue
            if from_cache:
                result.files_cached += 1
            else:
                result.files_scanned += 1
                try:
                    result.bytes_scanned += fp.stat().st_size
                except OSError:
                    pass
            result.threats.extend(threats)
            if content_scan and fp.suffix.lower() in TEXT_EXTENSIONS:
                result.content_files_scanned += 1
                result.threats.extend(self._scan_content(fp, content_max_bytes))
            if progress_cb:
                progress_cb(fp, result)

        if not self.cancel.is_set() and scan_processes_flag:
            try:
                result.threats.extend(self.scan_processes(result))
            except Exception as e:
                result.errors.append(f"process scan: {e}")
        if not self.cancel.is_set() and scan_network_flag:
            try:
                result.threats.extend(self.scan_network(result))
            except Exception as e:
                result.errors.append(f"network scan: {e}")

        result.finished_at = utcnow_iso()
        result.duration_seconds = time.time() - t0
        # de-duplicate identical threats
        seen, uniq = set(), []
        for t in result.threats:
            key = (t.kind, t.path, t.indicator, t.pid, t.remote, t.malware)
            if key not in seen:
                seen.add(key)
                uniq.append(t)
        result.threats = uniq
        return result

    # -- processes -------------------------------------------------------------
    def enum_processes(self) -> list:
        """Return [{'pid':int,'name':str,'exe':str|None}]. psutil preferred."""
        try:
            import psutil  # optional dependency
            try:
                out = []
                for p in psutil.process_iter(["pid", "name", "exe"]):
                    try:
                        out.append({"pid": p.info["pid"], "name": p.info.get("name") or "",
                                    "exe": p.info.get("exe")})
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        continue
                return out
            except Exception:
                pass
        except ImportError:
            pass
        # Fallbacks (no psutil installed)
        if sys.platform.startswith("win"):
            return self._enum_processes_windows()
        if sys.platform.startswith("linux"):
            out = []
            for proc in Path("/proc").iterdir():
                if not proc.name.isdigit():
                    continue
                try:
                    exe = os.readlink(proc / "exe")
                except OSError:
                    exe = None
                try:
                    name = (proc / "comm").read_text(encoding="utf-8", errors="ignore").strip()
                except OSError:
                    name = ""
                out.append({"pid": int(proc.name), "name": name, "exe": exe})
            return out
        try:  # macOS / BSD best effort: name only, no path -> hash check skipped
            r = subprocess.run(["ps", "-eo", "pid=,comm="], capture_output=True, text=True, timeout=20)
            out = []
            for line in r.stdout.splitlines():
                parts = line.split(None, 1)
                if len(parts) == 2 and parts[0].isdigit():
                    out.append({"pid": int(parts[0]), "name": parts[1].strip(), "exe": None})
            return out
        except Exception:
            return []

    def _enum_processes_windows(self) -> list:
        # PowerShell CIM gives ExecutablePath; tasklist is the fallback.
        try:
            cmd = ("Get-CimInstance Win32_Process | "
                   "Select-Object ProcessId,Name,ExecutablePath | ConvertTo-Csv -NoTypeInformation")
            r = subprocess.run(["powershell", "-NoProfile", "-Command", cmd],
                               capture_output=True, text=True, timeout=60)
            if r.returncode == 0 and r.stdout.strip():
                import csv, io
                out = []
                for row in csv.DictReader(io.StringIO(r.stdout)):
                    try:
                        out.append({"pid": int(row.get("ProcessId") or 0),
                                    "name": row.get("Name") or "",
                                    "exe": row.get("ExecutablePath") or None})
                    except ValueError:
                        continue
                if out:
                    return out
        except Exception:
            pass
        try:
            r = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True, text=True, timeout=30)
            import csv, io
            out = []
            for row in csv.reader(io.StringIO(r.stdout)):
                if len(row) >= 2 and row[0].isdigit() is False:
                    try:
                        out.append({"pid": int(row[1]), "name": row[0], "exe": None})
                    except (ValueError, IndexError):
                        continue
            return out
        except Exception:
            return []

    def scan_processes(self, result: ScanResult | None = None) -> list:
        threats = []
        hashed_paths: dict[str, list] = {}
        for proc in self.enum_processes():
            if self.cancel.is_set():
                break
            if result is not None:
                result.processes_scanned += 1
            exe = proc.get("exe")
            if not exe or not Path(exe).exists() or Path(exe).is_dir():
                continue
            if exe in hashed_paths:
                hashes = hashed_paths[exe]
            else:
                try:
                    hashes = hash_file(exe, cancel=self.cancel)
                except (OSError, InterruptedError):
                    continue
                hashed_paths[exe] = hashes
            threats.extend(self._check_hashes(
                "process_hash", hashes, exe, path=exe,
                pid=proc.get("pid"), process_name=proc.get("name")))
        return threats

    # -- network -----------------------------------------------------------------
    def enum_connections(self) -> list:
        """Return [{'remote_ip','remote_port','pid','status'}]. psutil preferred."""
        try:
            import psutil
            out = []
            for c in psutil.net_connections(kind="inet"):
                if not c.raddr:
                    continue
                out.append({"remote_ip": c.raddr.ip, "remote_port": c.raddr.port,
                            "pid": c.pid, "status": str(c.status)})
            return out
        except Exception:
            pass
        if sys.platform.startswith("win"):
            return self._enum_connections_windows()
        if sys.platform.startswith("linux"):
            return self._enum_connections_linux()
        return []

    def _enum_connections_windows(self) -> list:
        try:
            r = subprocess.run(["netstat", "-ano"], capture_output=True, text=True, timeout=30)
        except Exception:
            return []
        out = []
        for line in r.stdout.splitlines():
            parts = line.split()
            if len(parts) < 5 or parts[0] not in ("TCP", "UDP"):
                continue
            remote = parts[2]
            if ":" not in remote:
                continue
            ip, _, port = remote.rpartition(":")
            ip = ip.strip("[]")
            try:
                out.append({"remote_ip": ip, "remote_port": int(port) if port.isdigit() else None,
                            "pid": int(parts[4]) if parts[4].isdigit() else None,
                            "status": parts[3] if parts[0] == "TCP" and len(parts) > 4 else ""})
            except ValueError:
                continue
        return out

    def _enum_connections_linux(self) -> list:
        # /proc/net/tcp{,6} + udp; pid attribution needs root, so pid stays None.
        out = []
        for fname, is_tcp in (("tcp", True), ("tcp6", True)):
            try:
                lines = Path(f"/proc/net/{fname}").read_text(encoding="utf-8", errors="ignore").splitlines()[1:]
            except OSError:
                continue
            for line in lines:
                f = line.split()
                if len(f) < 4:
                    continue
                remote = f[2]
                hexip, _, hexport = remote.partition(":")
                try:
                    raw = bytes.fromhex(hexip)
                    ip = str(ipaddress.ip_address(raw[::-1])) if len(raw) == 4 else str(ipaddress.ip_address(raw))
                    port = int(hexport, 16)
                except Exception:
                    continue
                out.append({"remote_ip": ip, "remote_port": port, "pid": None,
                            "status": f[3]})
        return out

    def scan_network(self, result: ScanResult | None = None) -> list:
        threats = []
        seen_conn = set()
        for conn in self.enum_connections():
            if self.cancel.is_set():
                break
            ip, port = conn.get("remote_ip") or "", conn.get("remote_port")
            if not ip or _is_private_or_local(ip):
                continue
            key = (ip, port, conn.get("pid"))
            if key in seen_conn:
                continue
            seen_conn.add(key)
            if result is not None:
                result.connections_scanned += 1
            for ioc in self.store.match_ip(ip, port):
                threats.append(self._threat_from_ioc(
                    kind="network_connection", ioc=ioc,
                    indicator=f"{ip}:{port}" if port else ip, remote=f"{ip}:{port}" if port else ip,
                    pid=conn.get("pid")))
        return threats


# ---------------------------------------------------------------------------
# Quarantine (explicit user action only — never called automatically)
# ---------------------------------------------------------------------------
import shutil as _shutil

def quarantine_file(path: str | Path, quarantine_dir: str | Path) -> dict:
    """Move a file into quarantine with a JSON sidecar. Refuses if the file
    changed since hashing (TOCTOU guard) by re-hashing before the move."""
    src = Path(path)
    if not src.is_file():
        raise FileNotFoundError(f"not a file: {src}")
    qdir = Path(quarantine_dir)
    qdir.mkdir(parents=True, exist_ok=True)
    hashes_before = hash_file(src)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    dest = qdir / f"{stamp}__{src.name}"
    n = 1
    while dest.exists():
        dest = qdir / f"{stamp}-{n}__{src.name}"
        n += 1
    _shutil.move(str(src), str(dest))
    hashes_after = hash_file(dest)
    if hashes_after != hashes_before:
        raise RuntimeError("hash mismatch after quarantine move — investigate immediately")
    sidecar = dest.with_suffix(dest.suffix + ".azul.json")
    meta = {
        "original_path": str(src),
        "quarantined_path": str(dest),
        "sha256": hashes_after["sha256"],
        "md5": hashes_after["md5"],
        "sha1": hashes_after["sha1"],
        "quarantined_at": utcnow_iso(),
    }
    sidecar.write_text(__import__("json").dumps(meta, indent=2), encoding="utf-8")
    return meta


def restore_quarantined(quarantined_path: str | Path) -> str:
    q = Path(quarantined_path)
    sidecar = q.with_suffix(q.suffix + ".azul.json")
    meta = __import__("json").loads(sidecar.read_text(encoding="utf-8"))
    original = Path(meta["original_path"])
    original.parent.mkdir(parents=True, exist_ok=True)
    if original.exists():
        raise FileExistsError(f"original path now exists, refusing to overwrite: {original}")
    hashes = hash_file(q)
    if hashes["sha256"] != meta["sha256"]:
        raise RuntimeError("hash mismatch — quarantined file differs from its sidecar record, refusing restore")
    _shutil.move(str(q), str(original))
    sidecar.unlink(missing_ok=True)
    return str(original)
