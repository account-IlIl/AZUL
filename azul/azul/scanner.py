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
import uuid
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from pathlib import Path

from . import engines
from .heuristics import (authenticode_statuses, expand_vars, is_user_writable_path,
                         script_abuse_reasons, unsigned_assessment)
from .models import IOCRecord, ScanResult, Threat, utcnow_iso
from .persistence import PersistenceEntry, enumerate_persistence
from .runtime import canonical_path, no_window_kwargs
from .severity import classify
from .store import IOCStore

PE_EXTENSIONS = {".exe", ".dll", ".sys", ".scr", ".com", ".msi"}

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
        # feature toggles (scan_paths params override these when not None).
        # Defaults OFF at library level: CLI/GUI/monitor frontends enable them
        # explicitly (persistence enumeration spawns PowerShell — too slow and
        # surprising as a hidden default for library callers/tests).
        self.check_persistence = False
        self.heuristics = False
        self.yara_enabled = False
        self.yara_dirs = None
        self.clamav_enabled = False
        self.clamav_path = None
        self.deep_enabled = False
        self.online_client = None  # injected by CLI/GUI/tests for deep-check
        self._yara_loaded = False
        self._yara_rules_cache = None
        self._yara_errors: list = []
        self._self_dirs_cache: list | None = None

    def self_dirs(self) -> list:
        """Directories AZUL must never flag as threats (itself): the package
        dir + source folder, its data dir (~/.azul), the frozen install dir
        and one-file extraction dir (_MEIPASS)."""
        if self._self_dirs_cache is not None:
            return self._self_dirs_cache
        dirs: list[str] = []

        def add(p):
            try:
                s = canonical_path(p)
            except Exception:
                return
            if s not in dirs:
                dirs.append(s)

        pkg = Path(__file__).resolve().parent
        add(pkg)
        add(pkg.parent)
        try:
            from .config import default_data_dir
            add(default_data_dir())
        except Exception:
            pass
        try:
            store_parent = Path(self.store.path).resolve().parent
            if store_parent.name.lower() == ".azul":
                add(store_parent)
        except Exception:
            pass
        if getattr(sys, "frozen", False):
            add(Path(sys.executable).resolve().parent)
            meipass = getattr(sys, "_MEIPASS", None)
            if meipass:
                add(meipass)
        self._self_dirs_cache = dirs
        return dirs

    def is_self_path(self, path) -> bool:
        try:
            p = canonical_path(path)
        except Exception:
            return False
        for d in self.self_dirs():
            base = d.rstrip("\\/")
            if p == base or p.startswith(base + "\\") or p.startswith(base + "/"):
                return True
        return False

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
        elif kind == "persistence_hash":
            title = f"Persistence entry runs known malware ({fam})"
        elif kind == "deep_online":
            title = f"Online deep-check: known malware ({fam})"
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

    def _hash_cached(self, path: Path) -> dict:
        """Hashes for a file, reusing the (size, mtime) cache when fresh.

        Used by process/persistence scans which re-examine the same
        executables every cycle — without this they re-read GBs from disk."""
        st = path.stat()
        cached = self.store.cache_get(str(path), st.st_size, st.st_mtime_ns)
        if cached:
            return cached
        hashes = hash_file(path, cancel=self.cancel)
        self.store.cache_put(str(path), st.st_size, st.st_mtime_ns, hashes)
        return hashes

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

    # -- heuristic / secondary-engine threats -----------------------------------
    def _heuristic_threat(self, *, kind, title, indicator, threat_type, malware="",
                          confidence=50, path=None, pid=None, process_name=None,
                          remote=None, hashes=None, notes=(), tags=()) -> Threat:
        severity, score, impact, remediation, class_notes = classify(
            kind=kind, ioc_type="", threat_type=threat_type, malware=malware,
            tags=list(tags), confidence=int(confidence or 50))
        return Threat(
            kind=kind, severity=severity, score=score, title=title, indicator=indicator,
            malware=malware, threat_type=threat_type, confidence=int(confidence or 50),
            path=str(path) if path else None, pid=pid, process_name=process_name,
            remote=remote, hashes=hashes or {}, source="heuristic",
            impact=impact, remediation=remediation,
            notes=list(notes) + class_notes)

    def _get_yara_rules(self):
        if not self._yara_loaded:
            self._yara_loaded = True
            rules, _n, errs = engines.load_yara_rules(self.yara_dirs)
            self._yara_rules_cache = rules
            self._yara_errors = errs
            for e in errs:
                self._log(f"[yara] disabled: {e}")
        return self._yara_rules_cache

    def yara_threats_for(self, path: Path) -> list:
        rules = self._get_yara_rules()
        if rules is None:
            return []
        out = []
        for rule, tags, meta in engines.yara_scan_file(rules, Path(path)):
            try:
                conf = int(meta.get("confidence", 70))
            except (TypeError, ValueError):
                conf = 70
            desc = str(meta.get("description", "") or "")
            out.append(self._heuristic_threat(
                kind="yara_match", title=f"YARA rule match: {rule} (heuristic)",
                indicator=str(path), threat_type="yara_match", malware=rule,
                confidence=conf, path=str(path),
                notes=[desc] if desc else [], tags=tags))
            if len(out) >= 5:
                break
        return out

    def _unsigned_threats_for(self, candidates: list) -> list:
        if not candidates:
            return []
        statuses = authenticode_statuses([str(p) for p in candidates])
        out = []
        for fp in candidates:
            a = unsigned_assessment(str(fp), statuses.get(str(fp)))
            if a:
                sev, score, notes = a
                th = self._heuristic_threat(
                    kind="unsigned_executable",
                    title="Unsigned executable in user-writable location (heuristic)",
                    indicator=str(fp), threat_type="unsigned_executable",
                    confidence=50, path=str(fp), notes=notes)
                th.severity, th.score = sev, score
                out.append(th)
        return out

    # -- online deep-check (exact + fuzzy) ----------------------------------------
    def _deep_client(self):
        if self.online_client is not None:
            return self.online_client
        from .abusech import AbuseChClient, AbuseChError
        from .config import resolve_api_key
        key = resolve_api_key()
        if not key:
            raise AbuseChError("deep online check needs an Auth-Key (ABUSECH_API_KEY env, .env, or --api-key)")
        self.online_client = AbuseChClient(key)
        return self.online_client

    def deep_check_file(self, path, hashes=None, *, client=None, force: bool = False) -> list:
        """Online reverification for ONE file: exact hash (MalwareBazaar/
        ThreatFox/URLhaus), then — if unknown — fuzzy variants by imphash
        (stdlib PE parser) and TLSH (when the native lib is available).
        Results are cached 30 days by SHA-256. Raises on total API failure
        so callers can surface configuration/rate-limit problems once."""
        from . import fuzzy as _fuzzy
        from .peimports import compute_imphash
        path = Path(path)
        if hashes is None:
            hashes = hash_file(path, cancel=self.cancel)
        sha = (hashes.get("sha256") or "").lower()
        if not force and sha:
            cached = self.store.deep_get(sha)
            if cached is not None:
                self._log(f"[deep] {path}: cached result — no identifiers sent")
                fields = Threat.__dataclass_fields__
                return [Threat(**{k: v for k, v in d.items() if k in fields}) for d in cached]
        client = client or self._deep_client()
        self._log(f"[deep] {path}: sending SHA-256 {sha[:12]}… to abuse.ch for exact lookup "
                  "(file contents are never uploaded)")
        errors: list[str] = []
        threats: list[Threat] = []
        seen_sources: set[str] = set()
        for label, fn in (
            ("MalwareBazaar get_info", lambda: client.malwarebazaar_get_info(sha)),
            ("ThreatFox search_hash", lambda: client.threatfox_search_hash(sha)),
            ("URLhaus payload", lambda: client.urlhaus_payload(sha)),
        ):
            try:
                recs = fn()
            except Exception as e:
                errors.append(f"{label}: {e}")
                continue
            if not recs:
                continue
            chosen = [r for r in recs if r.ioc_type == "sha256"][:1] or recs[:1]
            for r in chosen:
                if r.source in seen_sources:
                    continue
                seen_sources.add(r.source)
                th = self._threat_from_ioc(kind="deep_online", ioc=r,
                                            indicator=str(path), path=path,
                                            hashes=dict(hashes))
                th.notes = list(th.notes) + [f"Online deep-check via {label} (exact hash match)."]
                threats.append(th)

        if not threats:
            # Fuzzy variants — skipped for validly signed PEs (shared imphash
            # with malware is too weak to flag a Microsoft-signed binary).
            is_pe = path.suffix.lower() in PE_EXTENSIONS
            status = None
            if is_pe:
                try:
                    status = authenticode_statuses([str(path)]).get(str(path))
                except Exception:
                    status = None
            if status == "Valid":
                self._log(f"[deep] {path}: validly signed — skipping fuzzy lookups")
            if status != "Valid":
                imp = compute_imphash(path) if is_pe else None
                if imp:
                    self._log(f"[deep] {path}: no exact match — sending imphash {imp[:12]}… for fuzzy lookup")
                    try:
                        hits = 0
                        for raw in client.malwarebazaar_get_imphash(imp, limit=10):
                            rsha = (raw.get("sha256_hash") or "").lower()
                            if not rsha or rsha == sha:
                                continue
                            fam = str(raw.get("signature") or "unknown sample")
                            threats.append(self._heuristic_threat(
                                kind="fuzzy_match",
                                title=f"Imphash shared with known sample ({fam})",
                                indicator=f"imphash {imp} == {rsha[:16]}… ({fam})",
                                threat_type="fuzzy_imphash", malware=fam, confidence=40,
                                path=str(path), hashes=dict(hashes),
                                notes=["Weak fuzzy evidence: identical import profile to a known "
                                       "sample. Many unrelated programs share imphashes — "
                                       "corroborate before acting."]))
                            hits += 1
                            if hits >= 3:
                                break
                    except Exception as e:
                        errors.append(f"MalwareBazaar get_imphash: {e}")
                tlsh_hash = _fuzzy.compute_tlsh(path)
                if tlsh_hash:
                    self._log(f"[deep] {path}: sending TLSH {tlsh_hash[:12]}… for fuzzy lookup")
                    try:
                        hits = 0
                        for raw in client.malwarebazaar_get_tlsh(tlsh_hash, limit=10):
                            rsha = (raw.get("sha256_hash") or "").lower()
                            if not rsha or rsha == sha:
                                continue
                            dist = _fuzzy.tlsh_distance(tlsh_hash, raw.get("tlsh"))
                            conf = _fuzzy.tlsh_confidence(dist)
                            if conf is None:
                                continue
                            fam = str(raw.get("signature") or "unknown sample")
                            note = (f"TLSH distance {dist} to known sample {rsha[:16]}…"
                                    if dist is not None else
                                    "MalwareBazaar associates this TLSH with the sample "
                                    "(server-side similarity; local tlsh lib unavailable for distance).")
                            threats.append(self._heuristic_threat(
                                kind="fuzzy_match",
                                title=f"TLSH-similar to known sample ({fam})",
                                indicator=f"tlsh {tlsh_hash[:16]}… ~ {rsha[:16]}…",
                                threat_type="fuzzy_tlsh", malware=fam, confidence=conf,
                                path=str(path), hashes=dict(hashes), notes=[note]))
                            hits += 1
                            if hits >= 3:
                                break
                    except Exception as e:
                        errors.append(f"MalwareBazaar get_tlsh: {e}")

        for e in errors:
            self._log(f"[deep] {path}: {e}")
        if errors and not threats:
            raise RuntimeError("; ".join(errors))
        if not errors and sha:
            try:
                self.store.deep_put(sha, [t.to_dict() for t in threats])
            except Exception:
                pass
        return threats

    def scan_persistence(self, entries=None) -> tuple:
        """Check autostart/persistence entries. Returns (threats, entries_scanned).

        Threats are either IoC hash matches (kind=persistence_hash, high
        confidence evidence) or labelled heuristics (unsigned/abused-interpreter
        entries in user-writable locations).
        """
        entries = list(entries) if entries is not None else enumerate_persistence()
        threats: list = []
        # batch Authenticode for PE targets first
        pe_candidates = []
        seen_pe = set()
        for e in entries:
            t = expand_vars(e.target or "")
            if t and Path(t).suffix.lower() in PE_EXTENSIONS and str(Path(t)) not in seen_pe:
                seen_pe.add(str(Path(t)))
                if Path(t).exists():
                    pe_candidates.append(Path(t))
        statuses = authenticode_statuses([str(p) for p in pe_candidates]) if self.heuristics else {}
        home = str(Path.home())
        # Resolve .lnk shortcuts (Startup folders are full of them) to their
        # real targets so hash/heuristic checks examine the launched binary.
        lnk_map: dict = {}
        lnk_paths = [expand_vars(e.target or "") for e in entries
                     if (e.target or "").lower().endswith(".lnk")]
        lnk_paths = [p for p in dict.fromkeys(lnk_paths) if p]
        if lnk_paths:
            try:
                from .persistence import resolve_lnk_targets
                lnk_map = resolve_lnk_targets(lnk_paths)
            except Exception:
                lnk_map = {}
        for e in entries:
            if self.cancel.is_set() or len(threats) >= 100:
                break
            target_exp = expand_vars(e.target or "")
            tpath = Path(target_exp) if target_exp else None
            eff_command = e.command
            resolved_lnk = None
            if target_exp in lnk_map:
                tgt, args = lnk_map[target_exp]
                if tgt:
                    resolved_lnk = (tgt, args)
                    target_exp = tgt
                    tpath = Path(tgt)
                    eff_command = f'"{tgt}" {args}'.strip()
            # never flag AZUL's own autostart/service entries (checked before
            # any hashing so self-entries are skipped entirely)
            if self.is_self_path(target_exp) or (
                    (e.name or "").upper() == "AZUL" and "azul" in eff_command.lower()):
                continue
            hashes = None
            ioc_threats = []
            if tpath is not None and tpath.is_file():
                try:
                    hashes = self._hash_cached(tpath)
                except (OSError, InterruptedError):
                    hashes = None
                if hashes:
                    ioc_threats = self._check_hashes(
                        "persistence_hash", hashes,
                        f"{e.kind}:{e.name} -> {target_exp}", path=tpath)
            if ioc_threats:
                threats.extend(ioc_threats)
                continue
            writable = is_user_writable_path(target_exp, home) if target_exp else False
            if not writable:
                continue
            indicator = f"{e.kind}:{e.name} -> {eff_command}"
            base_notes = [f"Persistence location: {e.location}"]
            if resolved_lnk:
                base_notes.append(f"Shortcut resolves to: {eff_command}")
            reasons = script_abuse_reasons(target_exp, eff_command)
            if reasons:
                threats.append(self._heuristic_threat(
                    kind="persistence", title="Suspicious persistence entry (heuristic)",
                    indicator=indicator, threat_type="persistence", confidence=60,
                    path=str(tpath) if tpath else (target_exp or None),
                    hashes=hashes or {}, notes=base_notes + reasons))
                continue
            if hashes and self.heuristics and tpath is not None and tpath.suffix.lower() in PE_EXTENSIONS:
                a = unsigned_assessment(str(tpath), statuses.get(str(tpath)))
                if a:
                    sev, score, unotes = a
                    th = self._heuristic_threat(
                        kind="persistence", title="Unsigned persistence entry (heuristic)",
                        indicator=indicator, threat_type="persistence", confidence=50,
                        path=str(tpath), hashes=hashes or {}, notes=base_notes + unotes)
                    th.severity, th.score = sev, score
                    threats.append(th)
        return threats, len(entries)

    def scan_paths(self, roots, **kwargs) -> ScanResult:
        """Public entry: unexpected failures become status='failed' results
        (with findings preserved) instead of escaping to callers."""
        try:
            return self._scan_paths_inner(roots, **kwargs)
        except Exception as e:
            result = ScanResult(started_at=utcnow_iso(),
                                roots=[str(r) for r in roots], status="failed")
            result.errors.append(f"scan failed: {e}")
            result.finished_at = utcnow_iso()
            return result

    def _scan_paths_inner(self, roots, *, scan_processes_flag: bool = True, scan_network_flag: bool = True,
                   content_scan: bool = False, content_max_bytes: int = 1024 * 1024,
                   max_file_size: int | None = 512 * 1024 * 1024,
                   extensions: set | None = None, progress_cb=None, use_cache: bool = True,
                   persistence_flag: bool | None = None, heuristics_flag: bool | None = None,
                   yara_flag: bool | None = None, clamav_flag: bool | None = None,
                   deep_flag: bool | None = None, deep_max: int = 100,
                   workers: int = 1) -> ScanResult:
        persistence_on = self.check_persistence if persistence_flag is None else persistence_flag
        heuristics_on = self.heuristics if heuristics_flag is None else heuristics_flag
        yara_on = self.yara_enabled if yara_flag is None else yara_flag
        clamav_on = self.clamav_enabled if clamav_flag is None else clamav_flag
        deep_on = self.deep_enabled if deep_flag is None else deep_flag
        result = ScanResult(started_at=utcnow_iso(), roots=[str(r) for r in roots])
        t0 = time.time()
        phase_error = False
        extensions_norm = {e.lower().lstrip(".") for e in extensions} if extensions else None
        ext_set = {"." + e for e in extensions_norm} if extensions_norm else None

        yara_rules = None
        if yara_on:
            yara_rules = self._get_yara_rules()
            if yara_rules is None and self._yara_errors:
                result.errors.append("YARA unavailable: " + "; ".join(self._yara_errors[:2]))

        def _candidate_files():
            # Streamed discovery (bounded memory): self-excluded paths are
            # counted and never submitted for checking.
            for fp in iter_files(roots, max_size=max_file_size, extensions=ext_set, cancel=self.cancel):
                if self.is_self_path(fp):
                    result.files_skipped += 1
                    continue
                yield fp

        discovered = 0
        unsigned_candidates: list = []
        deep_candidates: list = []
        home_str = str(Path.home())

        def process_one(fp):
            """-> (fp, threats, from_cache, error, size, yara_attempted, content_done, hashes)"""
            try:
                _hashes, threats, from_cache = self.check_file(fp, use_cache=use_cache)
            except InterruptedError:
                return (fp, [], False, "cancelled", 0, False, False, None)
            except OSError as e:
                return (fp, [], False, f"OSError:{e}", 0, False, False, None)
            threats = list(threats)
            yara_attempted = False
            if yara_rules is not None:
                yara_attempted = True
                threats.extend(self.yara_threats_for(fp))
            content_done = False
            if content_scan and fp.suffix.lower() in TEXT_EXTENSIONS:
                content_done = True
                threats.extend(self._scan_content(fp, content_max_bytes))
            try:
                size = fp.stat().st_size
            except OSError:
                size = 0
            return (fp, threats, from_cache, None, size, yara_attempted, content_done, _hashes)

        def absorb(outcome):
            fp, threats, from_cache, error, size, yara_attempted, content_done, hashes = outcome
            if error == "cancelled":
                result.errors.append("scan cancelled by user")
                return False
            if error:
                result.files_errored += 1
                if len(result.errors) < 200:
                    result.errors.append(f"{fp}: {error[8:] if error.startswith('OSError:') else error}")
                return True
            if from_cache:
                result.files_cached += 1
            else:
                result.files_scanned += 1
                result.bytes_scanned += size
            result.threats.extend(threats)
            if yara_attempted:
                result.yara_files_scanned += 1
            if content_done:
                result.content_files_scanned += 1
            if (heuristics_on and fp.suffix.lower() in PE_EXTENSIONS
                    and is_user_writable_path(str(fp), home_str)
                    and not any(t.kind == "file_hash" for t in threats)):
                unsigned_candidates.append(fp)
            if (deep_on and hashes and fp.suffix.lower() in PE_EXTENSIONS
                    and not any(t.kind == "file_hash" for t in threats)):
                deep_candidates.append((fp, hashes))
            if progress_cb:
                progress_cb(fp, result)
            return True

        workers = max(1, int(workers or 1))
        candidates = _candidate_files()
        if workers > 1:
            # Bounded in-flight window: stop submitting when cancelled,
            # cancel queued jobs, absorb anything already finished.
            max_inflight = max(4, workers * 4)
            with ThreadPoolExecutor(max_workers=workers) as ex:
                futures: dict = {}
                exhausted = False
                while not exhausted or futures:
                    while not exhausted and len(futures) < max_inflight and not self.cancel.is_set():
                        try:
                            fp = next(candidates)
                        except StopIteration:
                            exhausted = True
                            break
                        discovered += 1
                        futures[ex.submit(process_one, fp)] = fp
                    if not futures:
                        break
                    done, _pending = wait(futures, return_when=FIRST_COMPLETED, timeout=0.25)
                    for fut in done:
                        fp0 = futures.pop(fut)
                        try:
                            outcome = fut.result()
                        except Exception as e:
                            result.files_errored += 1
                            result.errors.append(f"{fp0}: {e}")
                            continue
                        if not absorb(outcome):
                            exhausted = True
                    if self.cancel.is_set():
                        for fut in list(futures):
                            if fut.done() and not fut.cancelled():
                                try:
                                    absorb(fut.result())
                                except Exception:
                                    pass
                            fut.cancel()
                        futures.clear()
                        exhausted = True
        else:
            for fp in candidates:
                if self.cancel.is_set():
                    result.errors.append("scan cancelled by user")
                    break
                discovered += 1
                if not absorb(process_one(fp)):
                    break
        result.files_discovered = discovered

        if heuristics_on and unsigned_candidates and not self.cancel.is_set():
            capped = unsigned_candidates[:500]
            if len(unsigned_candidates) > 500:
                result.errors.append(
                    f"unsigned-executable heuristic capped at 500 files ({len(unsigned_candidates)} candidates)")
            try:
                result.threats.extend(self._unsigned_threats_for(capped))
            except Exception as e:
                phase_error = True
                result.errors.append(f"unsigned-executable heuristic: {e}")

        if deep_on and deep_candidates and not self.cancel.is_set():
            try:
                client = self._deep_client()
            except Exception as e:
                phase_error = True
                result.errors.append(f"deep online check unavailable: {e}")
                client = None
            if client is not None:
                capped = deep_candidates[: max(0, int(deep_max))]
                result.deep_check_selection = [
                    {"path": str(fp), "sha256": (h or {}).get("sha256", "")}
                    for fp, h in capped]
                self._log(f"[deep] selection preview: {len(deep_candidates)} unknown PE file(s) "
                          f"eligible, {len(capped)} will be checked online. Per file, AZUL sends "
                          "its SHA-256 (plus imphash/TLSH if unknown and not validly signed); "
                          "file contents are never uploaded.")
                if len(deep_candidates) > len(capped):
                    self._log(f"[deep] capping online checks at {len(capped)} of "
                              f"{len(deep_candidates)} unknown PE files (--deep-max)")
                for fp, hashes in capped:
                    if self.cancel.is_set():
                        result.errors.append("scan cancelled by user")
                        break
                    try:
                        result.threats.extend(self.deep_check_file(fp, hashes, client=client))
                    except Exception as e:
                        phase_error = True
                        if len(result.errors) < 200:
                            result.errors.append(f"deep-check {fp}: {e}")

        if persistence_on and not self.cancel.is_set():
            try:
                p_threats, p_count = self.scan_persistence()
                result.persistence_entries_scanned = p_count
                result.threats.extend(p_threats)
            except Exception as e:
                phase_error = True
                result.errors.append(f"persistence scan: {e}")

        if not self.cancel.is_set() and scan_processes_flag:
            try:
                result.threats.extend(self.scan_processes(result))
            except Exception as e:
                phase_error = True
                result.errors.append(f"process scan: {e}")
        if not self.cancel.is_set() and scan_network_flag:
            try:
                result.threats.extend(self.scan_network(result))
            except Exception as e:
                phase_error = True
                result.errors.append(f"network scan: {e}")

        if clamav_on and not self.cancel.is_set():
            binary = engines.clamav_binary(self.clamav_path)
            if not binary:
                result.errors.append("ClamAV requested but clamscan was not found on PATH")
            else:
                existing = [r for r in roots if Path(r).exists()]
                try:
                    hits = engines.clamav_scan_paths(existing, binary, cancel=self.cancel, log_cb=self._log)
                    seen_paths = set()
                    for hit_path, sig in hits:
                        if hit_path in seen_paths:
                            continue
                        seen_paths.add(hit_path)
                        result.threats.append(self._heuristic_threat(
                            kind="clamav_match",
                            title=f"ClamAV signature match: {sig}",
                            indicator=hit_path, threat_type="clamav_signature",
                            malware=sig, confidence=90, path=hit_path))
                    result.clamav_files_flagged = len(seen_paths)
                except Exception as e:
                    phase_error = True
                    result.errors.append(f"clamav scan: {e}")

        if self.cancel.is_set():
            result.status = "cancelled"
        elif phase_error or result.files_errored:
            result.status = "partial"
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
            r = subprocess.run(["ps", "-eo", "pid=,comm="], capture_output=True, text=True, timeout=20, **no_window_kwargs())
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
                               capture_output=True, text=True, timeout=60, **no_window_kwargs())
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
            r = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True, text=True, timeout=30, **no_window_kwargs())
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
        own_pids = {os.getpid()}
        try:
            import psutil as _ps
            _parent = _ps.Process(os.getpid()).parent()
            if _parent is not None:
                own_pids.add(_parent.pid)  # one-file bootloader parent
        except Exception:
            pass
        for proc in self.enum_processes():
            if self.cancel.is_set():
                break
            if result is not None:
                result.processes_scanned += 1
            if proc.get("pid") in own_pids:
                continue  # never flag AZUL's own process(es)
            exe = proc.get("exe")
            if exe and self.is_self_path(exe):
                continue
            if not exe or not Path(exe).exists() or Path(exe).is_dir():
                continue
            if exe in hashed_paths:
                hashes = hashed_paths[exe]
            else:
                try:
                    hashes = self._hash_cached(Path(exe))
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
            r = subprocess.run(["netstat", "-ano"], capture_output=True, text=True, timeout=30, **no_window_kwargs())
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


def terminate_process(pid: int | None, expected_name: str | None = None) -> tuple[bool, str]:
    """Terminate a process the user explicitly selected (GUI kill action).

    Guards: refuses pid<=4 (idle/system), refuses our own process, and when
    psutil is available verifies the process name still matches expectations
    (PID-reuse protection). Returns (ok, message).
    """
    import signal as _signal
    if not pid or int(pid) <= 4:
        return False, "refusing to terminate a system process"
    pid = int(pid)
    if pid == os.getpid():
        return False, "refusing to terminate AZUL itself"
    try:
        import psutil
        try:
            proc = psutil.Process(pid)
        except psutil.NoSuchProcess:
            return False, f"process {pid} no longer exists"
        if expected_name:
            try:
                actual = proc.name()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                actual = ""
            if actual and actual.lower() != expected_name.lower():
                return False, (f"process name changed since detection "
                               f"(expected {expected_name}, found {actual}) — not terminating")
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except psutil.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
        return True, f"terminated pid {pid}"
    except ImportError:
        pass
    try:
        os.kill(pid, _signal.SIGTERM)
        return True, f"sent SIGTERM to pid {pid}"
    except ProcessLookupError:
        return False, f"process {pid} no longer exists"
    except PermissionError:
        return False, f"permission denied terminating pid {pid} (try running as administrator)"
    except OSError as e:
        return False, f"failed to terminate pid {pid}: {e}"


def _sidecar_path_for(dest) -> Path:
    return Path(str(dest) + ".azul.json")


def _write_json_atomic(path: Path, data) -> None:
    """Write JSON via tmp-file + os.replace (crash-safe), fsync best-effort."""
    import json as _json
    tmp = Path(str(path) + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(_json.dumps(data, indent=2))
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)
    try:
        dfd = os.open(str(Path(path).parent), os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass


def reconcile_quarantine(quarantine_dir, log_cb=None) -> dict:
    """Settle interrupted quarantine operations found in qdir.

    Pending records (.pending-<id>.json, written before the move) are:
      * finalized — dest exists with matching hash: sidecar is written
        from the pending record (completing an interrupted move);
      * discarded — original still intact (move never happened, or a
        partial dest copy was removed): pending record dropped;
      * problems — dest exists but hash mismatches with no intact original:
        left in place (pending kept) for manual recovery.
    Also sweeps for files with no sidecar/pending record (unindexed).
    Returns {"finalized": n, "discarded": n, "problems": [...], "unindexed": [...]}.
    """
    import json as _json
    qdir = Path(quarantine_dir)
    result = {"finalized": 0, "discarded": 0, "problems": [], "unindexed": []}
    if not qdir.is_dir():
        return result

    def _log(m):
        if log_cb:
            try:
                log_cb(m)
            except Exception:
                pass

    indexed: set[str] = set()
    for sc in qdir.glob("*.azul.json"):
        try:
            meta = _json.loads(sc.read_text(encoding="utf-8"))
            indexed.add(str(Path(meta.get("quarantined_path", ""))))
        except Exception:
            result["problems"].append(str(sc))

    def _matches(p, expected_sha):
        try:
            return p.is_file() and hash_file(p)["sha256"] == expected_sha
        except Exception:
            return False

    for pending in sorted(qdir.glob(".pending-*.json")):
        try:
            rec = _json.loads(pending.read_text(encoding="utf-8"))
        except Exception:
            result["problems"].append(str(pending))
            continue
        orig = Path(rec.get("original_path", ""))
        dest = Path(rec.get("quarantined_path", ""))
        exp = rec.get("sha256", "")
        try:
            if dest.is_file() and _matches(dest, exp):
                if orig.is_file() and orig != dest and _matches(orig, exp):
                    orig.unlink()  # copy completed; the delete-original step was pending
                meta = {k: v for k, v in rec.items() if k != "state"}
                _write_json_atomic(_sidecar_path_for(dest), meta)
                pending.unlink(missing_ok=True)
                indexed.add(str(dest))
                result["finalized"] += 1
                _log(f"[quarantine] recovery: finalized {dest.name} from pending record")
            elif dest.is_file() and orig.is_file() and _matches(orig, exp):
                dest.unlink(missing_ok=True)  # partial/corrupt copy; original intact
                pending.unlink(missing_ok=True)
                result["discarded"] += 1
                _log(f"[quarantine] recovery: discarded partial move of {orig.name}")
            elif orig.is_file():
                pending.unlink(missing_ok=True)  # move never happened
                result["discarded"] += 1
            elif dest.is_file():
                result["problems"].append(str(dest))  # hash mismatch, no intact original — leave for manual recovery
            else:
                pending.unlink(missing_ok=True)
                result["discarded"] += 1
        except Exception as e:
            result["problems"].append(f"{pending}: {e}")

    for f in sorted(qdir.iterdir()):
        if not f.is_file() or f.name.startswith(".pending-") \
                or f.name.endswith(".azul.json") or f.name.endswith(".tmp"):
            continue
        if str(f) not in indexed:
            result["unindexed"].append(str(f))
    return result


def list_quarantine_entries(quarantine_dir) -> list:
    """List quarantined files from their .azul.json sidecars (newest last),
    reconciling interrupted operations first. Files with no record are
    listed as unindexed (recovery required) instead of being invisible."""
    import json as _json
    qdir = Path(quarantine_dir)
    entries = []
    if not qdir.is_dir():
        return entries
    try:
        rec = reconcile_quarantine(qdir)
    except Exception:
        rec = {"unindexed": []}
    indexed_paths = set()
    for sidecar in sorted(qdir.glob("*.azul.json")):
        try:
            meta = _json.loads(sidecar.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        qpath = str(sidecar)[: -len(".azul.json")]
        meta = dict(meta)
        meta["quarantined_path"] = meta.get("quarantined_path") or qpath
        meta["sidecar_path"] = str(sidecar)
        meta["exists"] = Path(meta["quarantined_path"]).is_file()
        indexed_paths.add(str(Path(meta["quarantined_path"])))
        entries.append(meta)
    for upath in rec.get("unindexed", []):
        if upath in indexed_paths:
            continue
        try:
            sha = hash_file(upath)["sha256"]
        except Exception:
            sha = ""
        entries.append({
            "original_path": "<unknown — recovery required>",
            "quarantined_path": upath, "sidecar_path": "",
            "sha256": sha, "md5": "", "sha1": "", "quarantined_at": "",
            "exists": True, "unindexed": True,
        })
    return entries


# ---------------------------------------------------------------------------
# Quarantine (explicit user action only — never called automatically)
# ---------------------------------------------------------------------------
import shutil as _shutil

def quarantine_file(path: str | Path, quarantine_dir: str | Path, meta_extra: dict | None = None) -> dict:
    """Move a file into quarantine with a durable pending record + JSON sidecar.

    Protocol: hash -> write pending record (fsynced, atomic) -> move ->
    verify hash at destination -> write sidecar (atomic) -> drop pending.
    An interruption at any point leaves enough state for
    reconcile_quarantine() to finalize or safely discard the operation —
    the file is always either at its original path or accounted for in
    quarantine. meta_extra (e.g. originating threat fields) is recorded in
    the sidecar without overriding core identity fields.
    """
    src = Path(path)
    if not src.is_file():
        raise FileNotFoundError(f"not a file: {src}")
    qdir = Path(quarantine_dir)
    qdir.mkdir(parents=True, exist_ok=True)
    reconcile_quarantine(qdir)
    hashes_before = hash_file(src)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    item_id = uuid.uuid4().hex
    dest = qdir / f"{stamp}__{item_id[:8]}__{src.name}"
    n = 1
    while dest.exists():
        dest = qdir / f"{stamp}-{n}__{item_id[:8]}__{src.name}"
        n += 1
    meta = {
        "original_path": str(src),
        "quarantined_path": str(dest),
        "sha256": hashes_before["sha256"],
        "md5": hashes_before["md5"],
        "sha1": hashes_before["sha1"],
        "quarantined_at": utcnow_iso(),
        "item_id": item_id,
    }
    if meta_extra:
        for k, v in meta_extra.items():
            meta.setdefault(k, v)
    pending = qdir / f".pending-{item_id}.json"
    _write_json_atomic(pending, {**meta, "state": "pending"})
    _shutil.move(str(src), str(dest))
    hashes_after = hash_file(dest)
    if hashes_after != hashes_before:
        raise RuntimeError("hash mismatch after quarantine move — pending record kept for recovery")
    _write_json_atomic(_sidecar_path_for(dest), meta)
    pending.unlink(missing_ok=True)
    return meta


def restore_quarantined(quarantined_path: str | Path) -> str:
    q = Path(quarantined_path)
    sidecar = _sidecar_path_for(q)
    if not sidecar.is_file():
        raise RuntimeError(
            f"no metadata sidecar for {q} — file requires recovery "
            f"(see the quarantine list; reconcile has been attempted)")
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
