"""SQLite-backed local threat-intelligence store + file-hash cache.

One row per (source, ioc_type, value). Normalised values are indexed so
hash / IP / domain lookups are point queries.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path

from .models import IOCRecord, normalize_ioc_type, normalize_value, utcnow_iso

SCHEMA = """
CREATE TABLE IF NOT EXISTS iocs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL,
    source_id TEXT DEFAULT '',
    value TEXT NOT NULL,
    value_norm TEXT NOT NULL,
    ioc_type TEXT NOT NULL,
    malware TEXT DEFAULT '',
    malware_printable TEXT DEFAULT '',
    threat_type TEXT DEFAULT '',
    threat_desc TEXT DEFAULT '',
    confidence INTEGER DEFAULT 50,
    first_seen TEXT,
    last_seen TEXT,
    tags TEXT DEFAULT '[]',
    reference TEXT,
    created_at TEXT NOT NULL,
    UNIQUE(source, ioc_type, value_norm)
);
CREATE INDEX IF NOT EXISTS idx_iocs_value ON iocs(value_norm);
CREATE INDEX IF NOT EXISTS idx_iocs_type_value ON iocs(ioc_type, value_norm);
CREATE INDEX IF NOT EXISTS idx_iocs_first_seen ON iocs(first_seen);

CREATE TABLE IF NOT EXISTS fplist (
    entry_type TEXT NOT NULL,
    entry_value TEXT NOT NULL,
    UNIQUE(entry_type, entry_value)
);

CREATE TABLE IF NOT EXISTS file_cache (
    path TEXT PRIMARY KEY,
    size INTEGER NOT NULL,
    mtime_ns INTEGER NOT NULL,
    md5 TEXT NOT NULL,
    sha1 TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    scanned_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS feed_meta (
    key TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS scan_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at TEXT,
    finished_at TEXT,
    source TEXT DEFAULT 'scan',
    roots TEXT DEFAULT '[]',
    files_scanned INTEGER DEFAULT 0,
    processes_scanned INTEGER DEFAULT 0,
    connections_scanned INTEGER DEFAULT 0,
    persistence_entries_scanned INTEGER DEFAULT 0,
    threats_total INTEGER DEFAULT 0,
    threats_high INTEGER DEFAULT 0,
    threats_medium INTEGER DEFAULT 0,
    threats_low INTEGER DEFAULT 0,
    duration_seconds REAL DEFAULT 0,
    status TEXT DEFAULT 'complete'
);

CREATE TABLE IF NOT EXISTS detections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER,
    detected_at TEXT NOT NULL,
    kind TEXT,
    severity TEXT,
    score INTEGER,
    malware TEXT DEFAULT '',
    threat_type TEXT DEFAULT '',
    indicator TEXT,
    path TEXT,
    pid INTEGER,
    remote TEXT,
    source TEXT DEFAULT '',
    origin TEXT DEFAULT 'scan'
);
CREATE INDEX IF NOT EXISTS idx_detections_detected ON detections(detected_at);
CREATE INDEX IF NOT EXISTS idx_detections_severity ON detections(severity);

CREATE TABLE IF NOT EXISTS deep_results (
    sha256 TEXT PRIMARY KEY,
    checked_at TEXT NOT NULL,
    threats TEXT DEFAULT '[]'
);
"""


def _path_in_roots(path: str, roots) -> bool:
    """True if path equals a root or lives under a root directory.
    Case-insensitive on Windows-style paths."""
    import os as _os
    norm = _os.path.normpath(str(path))
    nlow = norm.lower()
    for r in roots or []:
        rn = _os.path.normpath(str(r))
        if nlow == rn.lower() or norm.startswith(rn.rstrip(_os.sep) + _os.sep) \
                or nlow.startswith(rn.lower().rstrip("\\/") + "\\"):
            return True
    return False


def _row_to_ioc(row) -> IOCRecord:
    return IOCRecord(
        source=row["source"],
        source_id=row["source_id"] or "",
        value=row["value"],
        ioc_type=row["ioc_type"],
        malware=row["malware"] or "",
        malware_printable=row["malware_printable"] or "",
        threat_type=row["threat_type"] or "",
        threat_desc=row["threat_desc"] or "",
        confidence=row["confidence"] or 50,
        first_seen=row["first_seen"],
        last_seen=row["last_seen"],
        tags=json.loads(row["tags"] or "[]"),
        reference=row["reference"],
    )


class IOCStore:
    def __init__(self, path: Path | str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        with self._lock:
            self._conn.executescript(SCHEMA)
            # migrations for DBs created before status/origin columns existed
            try:
                cols = {r[1] for r in self._conn.execute("PRAGMA table_info(scan_history)")}
                if "status" not in cols:
                    self._conn.execute(
                        "ALTER TABLE scan_history ADD COLUMN status TEXT DEFAULT 'complete'")
            except Exception:
                pass
            try:
                cols = {r[1] for r in self._conn.execute("PRAGMA table_info(detections)")}
                if "origin" not in cols:
                    self._conn.execute(
                        "ALTER TABLE detections ADD COLUMN origin TEXT DEFAULT 'scan'")
            except Exception:
                pass
            self._conn.commit()

    def close(self):
        with self._lock:
            self._conn.close()

    # -- feed meta ---------------------------------------------------------
    def set_meta(self, key: str, value: str):
        with self._lock:
            self._conn.execute(
                "INSERT INTO feed_meta(key,value) VALUES(?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, value),
            )
            self._conn.commit()

    def get_meta(self, key: str) -> str | None:
        with self._lock:
            row = self._conn.execute("SELECT value FROM feed_meta WHERE key=?", (key,)).fetchone()
        return row["value"] if row else None

    @property
    def last_feed_at(self) -> str | None:
        return self.get_meta("last_feed_at")

    # -- IOCs --------------------------------------------------------------
    def upsert_iocs(self, iocs) -> int:
        now = utcnow_iso()
        rows = []
        for i in iocs:
            rows.append((
                i.source, i.source_id, i.value, i.value.lower().rstrip(".") if i.ioc_type == "domain" else i.value,
                i.ioc_type, i.malware, i.malware_printable, i.threat_type,
                i.threat_desc, i.confidence, i.first_seen, i.last_seen,
                json.dumps(list(i.tags or [])), i.reference, now,
            ))
        if not rows:
            return 0
        with self._lock:
            before = self._conn.total_changes
            self._conn.executemany(
                """INSERT INTO iocs(source,source_id,value,value_norm,ioc_type,malware,
                       malware_printable,threat_type,threat_desc,confidence,first_seen,
                       last_seen,tags,reference,created_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(source,ioc_type,value_norm) DO UPDATE SET
                       malware=excluded.malware, malware_printable=excluded.malware_printable,
                       threat_type=excluded.threat_type, threat_desc=excluded.threat_desc,
                       confidence=excluded.confidence,
                       first_seen=COALESCE(excluded.first_seen, iocs.first_seen),
                       last_seen=COALESCE(excluded.last_seen, iocs.last_seen),
                       tags=excluded.tags, reference=excluded.reference""",
                rows,
            )
            self._conn.commit()
            return self._conn.total_changes - before

    def replace_fplist(self, entries) -> int:
        """entries: iterable of (entry_type_raw, value)."""
        rows = []
        for etype, value in entries:
            t = normalize_ioc_type(etype)
            rows.append((t, normalize_value(t, value)))
        with self._lock:
            self._conn.execute("DELETE FROM fplist")
            self._conn.executemany("INSERT OR IGNORE INTO fplist(entry_type,entry_value) VALUES(?,?)", rows)
            self._conn.commit()
        return len(rows)

    def is_false_positive(self, ioc: IOCRecord) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM fplist WHERE entry_type=? AND entry_value=?",
                (ioc.ioc_type, ioc.value),
            ).fetchone()
        return row is not None

    def fplist_count(self) -> int:
        with self._lock:
            return self._conn.execute("SELECT COUNT(*) c FROM fplist").fetchone()["c"]

    def get_ioc(self, ioc_type: str, value: str) -> list:
        t = normalize_ioc_type(ioc_type)
        v = normalize_value(t, value)
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM iocs WHERE ioc_type=? AND value_norm=?", (t, v)
            ).fetchall()
        return [_row_to_ioc(r) for r in rows]

    def match_hashes(self, md5: str = "", sha1: str = "", sha256: str = "") -> list:
        """Return all IOC records matching any of the three digests."""
        wanted = [("md5", md5), ("sha1", sha1), ("sha256", sha256)]
        wanted = [(t, v.lower()) for t, v in wanted if v]
        if not wanted:
            return []
        clauses = " OR ".join("(ioc_type=? AND value_norm=?)" for _ in wanted)
        params = [p for pair in wanted for p in pair]
        with self._lock:
            rows = self._conn.execute(f"SELECT * FROM iocs WHERE {clauses}", params).fetchall()
        return [_row_to_ioc(r) for r in rows]

    def match_ip(self, ip: str, port: int | None = None) -> list:
        ip = ip.strip().lower()
        candidates = [("ip", ip)]
        if port:
            candidates.append(("ip_port", f"{ip}:{port}"))
        clauses = " OR ".join("(ioc_type=? AND value_norm=?)" for _ in candidates)
        params = [p for pair in candidates for p in pair]
        with self._lock:
            rows = self._conn.execute(f"SELECT * FROM iocs WHERE {clauses}", params).fetchall()
        return [_row_to_ioc(r) for r in rows]

    def match_domain(self, host: str) -> list:
        """Exact host match, plus parent-domain IOCs (mail.evil.com hits evil.com)."""
        host = normalize_value("domain", host)
        if not host:
            return []
        suffixes = [host]
        parts = host.split(".")
        for i in range(1, len(parts) - 1):
            suffixes.append(".".join(parts[i:]))
        placeholders = ",".join("?" for _ in suffixes)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM iocs WHERE ioc_type='domain' AND value_norm IN ({placeholders})",
                suffixes,
            ).fetchall()
        return [_row_to_ioc(r) for r in rows]

    def match_url(self, url: str) -> list:
        u = normalize_value("url", url)
        exact = self.get_ioc("url", u)
        if exact:
            return exact
        # host fallback: a known-malicious URL host referenced in scanned content
        try:
            from urllib.parse import urlparse
            host = urlparse(url).hostname or ""
        except Exception:
            host = ""
        return self.match_domain(host) if host else []

    def prune_expired_network_iocs(self, retain_days: int = 180) -> int:
        """Drop ip/domain/url IOCs whose first_seen is older than retain_days.

        Hash IOCs are retained (they cannot become false positives against
        new files the way recycled IPs/domains can). ThreatFox itself
        expires network IOCs after ~6 months.
        """
        with self._lock:
            cur = self._conn.execute(
                """DELETE FROM iocs WHERE ioc_type IN ('ip','ip_port','domain','url')
                   AND first_seen IS NOT NULL
                   AND first_seen < datetime('now', ?)""",
                (f"-{int(retain_days)} days",),
            )
            self._conn.commit()
            return cur.rowcount

    # -- scan history / persistent alerts ------------------------------------
    def record_scan(self, result, source: str = "scan") -> int:
        """Persist a finished ScanResult + its threats. Returns scan id."""
        by = result.threats_by_severity()
        with self._lock:
            cur = self._conn.execute(
                """INSERT INTO scan_history(started_at,finished_at,source,roots,files_scanned,
                       processes_scanned,connections_scanned,persistence_entries_scanned,
                       threats_total,threats_high,threats_medium,threats_low,duration_seconds,status)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (result.started_at, result.finished_at, source,
                 json.dumps(list(result.roots)), result.files_scanned + result.files_cached,
                 result.processes_scanned, result.connections_scanned,
                 getattr(result, "persistence_entries_scanned", 0),
                 len(result.threats), by.get("high", 0), by.get("medium", 0), by.get("low", 0),
                 round(float(result.duration_seconds or 0), 2),
                 getattr(result, "status", "complete") or "complete"),
            )
            scan_id = cur.lastrowid
            self._conn.executemany(
                """INSERT INTO detections(scan_id,detected_at,kind,severity,score,malware,
                       threat_type,indicator,path,pid,remote,source,origin)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                [(scan_id, t.detected_at, t.kind, t.severity, t.score, t.malware,
                  t.threat_type, t.indicator, t.path, t.pid, t.remote, t.source, "scan")
                 for t in result.threats],
            )
            self._conn.commit()
        return scan_id

    def record_alert(self, threat, dedup_hours: float = 1.0) -> bool:
        """Record a monitor alert unless an identical one is recent. True if recorded."""
        import datetime as _dt
        with self._lock:
            row = self._conn.execute(
                """SELECT detected_at FROM detections
                   WHERE kind=? AND indicator=? AND COALESCE(path,'')=COALESCE(?,'')
                     AND COALESCE(remote,'')=COALESCE(?,'') AND COALESCE(pid,-1)=COALESCE(?,-1)
                     AND COALESCE(source,'')=COALESCE(?,'')
                   ORDER BY id DESC LIMIT 1""",
                (threat.kind, threat.indicator, threat.path, threat.remote,
                 threat.pid, threat.source),
            ).fetchone()
            if row and row["detected_at"]:
                try:
                    last = _dt.datetime.fromisoformat(row["detected_at"].replace("Z", "+00:00"))
                    now = _dt.datetime.now(_dt.timezone.utc)
                    if (now - last).total_seconds() < dedup_hours * 3600:
                        return False
                except ValueError:
                    pass
            self._conn.execute(
                """INSERT INTO detections(scan_id,detected_at,kind,severity,score,malware,
                       threat_type,indicator,path,pid,remote,source,origin)
                   VALUES(NULL,?,?,?,?,?,?,?,?,?,?,?,'monitor')""",
                (threat.detected_at, threat.kind, threat.severity, threat.score,
                 threat.malware, threat.threat_type, threat.indicator, threat.path,
                 threat.pid, threat.remote, threat.source),
            )
            self._conn.commit()
        return True

    def monitor_detections(self, limit: int = 500) -> list:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM detections WHERE origin='monitor' ORDER BY id DESC LIMIT ?",
                (int(limit),)).fetchall()
        return [dict(r) for r in rows]

    def list_scans(self, limit: int = 50) -> list:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM scan_history ORDER BY id DESC LIMIT ?", (int(limit),)).fetchall()
        return [dict(r) for r in rows]

    def recent_detections(self, limit: int = 100) -> list:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM detections ORDER BY id DESC LIMIT ?", (int(limit),)).fetchall()
        return [dict(r) for r in rows]

    def scan_detections(self, scan_id: int) -> list:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM detections WHERE scan_id=? ORDER BY id", (int(scan_id),)).fetchall()
        return [dict(r) for r in rows]

    def scan_changes(self, current_scan_id: int | None = None) -> dict:
        """New / recurring / resolved / unchecked findings vs the previous
        equivalent scan (same roots). An item is only 'resolved' when the
        current scan completed (status complete) AND the item's path lies
        inside the current roots — anything else is 'unchecked', never
        silently treated as gone."""
        empty = {"current_scan_id": None, "previous_scan_id": None, "equivalent": False,
                 "new": [], "recurring": [], "resolved": [], "unchecked": []}
        scans = self.list_scans(200)
        if not scans:
            return empty
        if current_scan_id is not None:
            current = next((s for s in scans if s["id"] == int(current_scan_id)), None)
            if current is None:
                return empty
        else:
            current = scans[0]

        def _roots(scan):
            try:
                return {str(r) for r in json.loads(scan.get("roots") or "[]")}
            except (ValueError, TypeError):
                return set()

        cur_roots = _roots(current)
        previous = None
        for s in scans:
            if s["id"] >= current["id"]:
                continue
            if _roots(s) == cur_roots:
                previous = s
                break

        def _key(row):
            return (row.get("kind") or "", row.get("path") or row.get("indicator") or "",
                    row.get("remote") or "", row.get("malware") or "")

        def _pub(row, change):
            return {"change": change, "kind": row.get("kind"), "severity": row.get("severity"),
                    "score": row.get("score"), "malware": row.get("malware"),
                    "indicator": row.get("indicator"), "path": row.get("path"),
                    "remote": row.get("remote"), "source": row.get("source"),
                    "detected_at": row.get("detected_at")}

        cur_map: dict = {}
        for r in self.scan_detections(current["id"]):
            cur_map.setdefault(_key(r), r)
        result = {**empty, "current_scan_id": current["id"],
                  "previous_scan_id": previous["id"] if previous else None,
                  "equivalent": previous is not None}
        if previous is None:
            result["new"] = [_pub(r, "new") for r in cur_map.values()]
            return result

        prev_map: dict = {}
        for r in self.scan_detections(previous["id"]):
            prev_map.setdefault(_key(r), r)
        result["new"] = [_pub(cur_map[k], "new") for k in cur_map if k not in prev_map]
        result["recurring"] = [_pub(cur_map[k], "recurring") for k in cur_map if k in prev_map]

        file_kinds = {"file_hash", "process_hash", "persistence_hash", "deep_online",
                      "fuzzy_match", "yara_match", "clamav_match", "content_indicator",
                      "unsigned_executable"}
        complete = (current.get("status") or "complete") == "complete"
        for k, row in prev_map.items():
            if k in cur_map:
                continue
            target = row.get("path") or row.get("indicator") or ""
            in_scope = bool(target) and _path_in_roots(target, cur_roots)
            if complete and row.get("kind") in file_kinds and in_scope:
                result["resolved"].append(_pub(row, "resolved"))
            else:
                result["unchecked"].append(_pub(row, "unchecked"))
        return result

    def detection_stats(self) -> dict:
        with self._lock:
            total = self._conn.execute("SELECT COUNT(*) c FROM detections").fetchone()["c"]
            scans = self._conn.execute("SELECT COUNT(*) c FROM scan_history").fetchone()["c"]
            by_sev = {r["severity"]: r["c"] for r in self._conn.execute(
                "SELECT severity, COUNT(*) c FROM detections GROUP BY severity").fetchall()}
            last30 = self._conn.execute(
                "SELECT COUNT(*) c FROM detections WHERE detected_at >= datetime('now','-30 days')"
            ).fetchone()["c"]
            top = [{"name": r["n"], "count": r["c"]} for r in self._conn.execute(
                """SELECT COALESCE(NULLIF(malware,''),'unknown') n, COUNT(*) c FROM detections
                   GROUP BY n ORDER BY c DESC LIMIT 5""").fetchall()]
        return {"total_detections": total, "total_scans": scans, "by_severity": by_sev,
                "detections_last_30d": last30, "top_malware_detected": top}

    # -- deep-check cache -----------------------------------------------------
    def deep_get(self, sha256: str, max_age_days: int = 30) -> list | None:
        """Cached deep-check threats (list of Threat dicts) or None if absent/stale."""
        import datetime as _dt
        with self._lock:
            row = self._conn.execute(
                "SELECT checked_at, threats FROM deep_results WHERE sha256=?",
                (sha256.lower(),)).fetchone()
        if not row:
            return None
        try:
            checked = _dt.datetime.fromisoformat(row["checked_at"].replace("Z", "+00:00"))
            if (_dt.datetime.now(_dt.timezone.utc) - checked).days >= max_age_days:
                return None
            return json.loads(row["threats"] or "[]")
        except (ValueError, TypeError):
            return None

    def deep_put(self, sha256: str, threat_dicts: list):
        with self._lock:
            self._conn.execute(
                """INSERT INTO deep_results(sha256,checked_at,threats) VALUES(?,?,?)
                   ON CONFLICT(sha256) DO UPDATE SET checked_at=excluded.checked_at,
                       threats=excluded.threats""",
                (sha256.lower(), utcnow_iso(), json.dumps(threat_dicts)))
            self._conn.commit()

    def clear_history(self) -> dict:
        """Delete all recorded scans + detections. Returns counts removed."""
        with self._lock:
            scans = self._conn.execute("SELECT COUNT(*) c FROM scan_history").fetchone()["c"]
            dets = self._conn.execute("SELECT COUNT(*) c FROM detections").fetchone()["c"]
            self._conn.execute("DELETE FROM detections")
            self._conn.execute("DELETE FROM scan_history")
            try:
                self._conn.execute(
                    "DELETE FROM sqlite_sequence WHERE name IN ('scan_history','detections')")
            except Exception:
                pass
            self._conn.commit()
        return {"scans": scans, "detections": dets}

    # -- file hash cache ---------------------------------------------------
    def cache_get(self, path: str, size: int, mtime_ns: int):
        with self._lock:
            row = self._conn.execute(
                "SELECT md5,sha1,sha256 FROM file_cache WHERE path=? AND size=? AND mtime_ns=?",
                (path, size, mtime_ns),
            ).fetchone()
        if row:
            return {"md5": row["md5"], "sha1": row["sha1"], "sha256": row["sha256"]}
        return None

    def cache_put(self, path: str, size: int, mtime_ns: int, hashes: dict):
        with self._lock:
            self._conn.execute(
                """INSERT INTO file_cache(path,size,mtime_ns,md5,sha1,sha256,scanned_at)
                   VALUES(?,?,?,?,?,?,?)
                   ON CONFLICT(path) DO UPDATE SET size=excluded.size,
                       mtime_ns=excluded.mtime_ns, md5=excluded.md5,
                       sha1=excluded.sha1, sha256=excluded.sha256, scanned_at=excluded.scanned_at""",
                (path, size, mtime_ns, hashes["md5"], hashes["sha1"], hashes["sha256"], utcnow_iso()),
            )
            self._conn.commit()

    # -- stats / trends -----------------------------------------------------
    def stats(self) -> dict:
        with self._lock:
            total = self._conn.execute("SELECT COUNT(*) c FROM iocs").fetchone()["c"]
            by_type = {
                r["ioc_type"]: r["c"]
                for r in self._conn.execute(
                    "SELECT ioc_type, COUNT(*) c FROM iocs GROUP BY ioc_type"
                ).fetchall()
            }
            by_source = {
                r["source"]: r["c"]
                for r in self._conn.execute(
                    "SELECT source, COUNT(*) c FROM iocs GROUP BY source"
                ).fetchall()
            }
            newest = self._conn.execute("SELECT MAX(first_seen) m FROM iocs").fetchone()["m"]
            top_malware = [
                {"name": r["n"], "count": r["c"]}
                for r in self._conn.execute(
                    """SELECT COALESCE(NULLIF(malware_printable,''), NULLIF(malware,''),
                               'unknown') n, COUNT(*) c FROM iocs
                       GROUP BY n ORDER BY c DESC LIMIT 10"""
                ).fetchall()
            ]
            by_threat_type = {
                r["threat_type"]: r["c"]
                for r in self._conn.execute(
                    """SELECT COALESCE(NULLIF(threat_type,''),'unknown') threat_type, COUNT(*) c
                       FROM iocs GROUP BY threat_type ORDER BY c DESC LIMIT 15"""
                ).fetchall()
            }
            new_24h = self._conn.execute(
                "SELECT COUNT(*) c FROM iocs WHERE first_seen >= datetime('now','-1 day')"
            ).fetchone()["c"]
        return {
            "total_iocs": total,
            "by_type": by_type,
            "by_source": by_source,
            "newest_ioc_first_seen": newest,
            "top_malware": top_malware,
            "by_threat_type": by_threat_type,
            "new_last_24h": new_24h,
            "fplist_entries": self.fplist_count(),
            "last_feed_at": self.last_feed_at,
        }
