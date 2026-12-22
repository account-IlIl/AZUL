"""Core data models for AZUL."""
from __future__ import annotations

import datetime as _dt
from dataclasses import dataclass, field


def utcnow_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_ioc_type(raw: str | None) -> str:
    t = (raw or "").strip().lower()
    mapping = {
        "md5_hash": "md5",
        "filehash_md5": "md5",
        "md5": "md5",
        "sha1_hash": "sha1",
        "filehash_sha1": "sha1",
        "sha1": "sha1",
        "sha256_hash": "sha256",
        "filehash_sha256": "sha256",
        "sha256": "sha256",
        "ip:port": "ip_port",
        "ip_port": "ip_port",
        "ip": "ip",
        "domain": "domain",
        "hostname": "domain",
        "url": "url",
    }
    return mapping.get(t, t or "unknown")


def normalize_value(ioc_type: str, value: str) -> str:
    v = (value or "").strip()
    if ioc_type in ("md5", "sha1", "sha256", "domain", "ip"):
        v = v.lower()
    if ioc_type == "domain":
        v = v.rstrip(".")
    if ioc_type == "url":
        v = v.rstrip().lower()
    return v


@dataclass
class IOCRecord:
    """One indicator of compromise from an abuse.ch feed."""

    source: str  # threatfox | malwarebazaar | urlhaus | import
    value: str
    ioc_type: str  # md5|sha1|sha256|ip|ip_port|domain|url|...
    malware: str = ""
    malware_printable: str = ""
    threat_type: str = ""
    threat_desc: str = ""
    confidence: int = 50
    first_seen: str | None = None
    last_seen: str | None = None
    tags: list = field(default_factory=list)
    reference: str | None = None
    source_id: str = ""

    def __post_init__(self):
        self.ioc_type = normalize_ioc_type(self.ioc_type)
        self.value = normalize_value(self.ioc_type, self.value)
        try:
            self.confidence = int(self.confidence)
        except (TypeError, ValueError):
            self.confidence = 50
        if self.tags is None:
            self.tags = []

    @property
    def family(self) -> str:
        return self.malware_printable or self.malware or "unknown"


@dataclass
class Threat:
    """A detection produced by the scanner."""

    kind: str  # file_hash|process_hash|network_connection|content_indicator
    severity: str  # low|medium|high
    score: int
    title: str
    indicator: str
    malware: str = ""
    threat_type: str = ""
    confidence: int = 0
    path: str | None = None
    pid: int | None = None
    process_name: str | None = None
    remote: str | None = None
    hashes: dict = field(default_factory=dict)
    source: str = ""
    reference: str | None = None
    impact: str = ""
    remediation: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    detected_at: str = field(default_factory=utcnow_iso)

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "severity": self.severity,
            "score": self.score,
            "title": self.title,
            "indicator": self.indicator,
            "malware": self.malware,
            "threat_type": self.threat_type,
            "confidence": self.confidence,
            "path": self.path,
            "pid": self.pid,
            "process_name": self.process_name,
            "remote": self.remote,
            "hashes": self.hashes,
            "source": self.source,
            "reference": self.reference,
            "impact": self.impact,
            "remediation": list(self.remediation),
            "notes": list(self.notes),
            "detected_at": self.detected_at,
        }


@dataclass
class ScanResult:
    started_at: str = ""
    finished_at: str = ""
    duration_seconds: float = 0.0
    files_scanned: int = 0
    files_cached: int = 0
    files_skipped: int = 0
    files_errored: int = 0
    bytes_scanned: int = 0
    processes_scanned: int = 0
    connections_scanned: int = 0
    content_files_scanned: int = 0
    persistence_entries_scanned: int = 0
    yara_files_scanned: int = 0
    clamav_files_flagged: int = 0
    threats: list = field(default_factory=list)  # list[Threat]
    errors: list = field(default_factory=list)  # list[str]
    roots: list = field(default_factory=list)
    feed_stats: dict = field(default_factory=dict)
    status: str = "complete"  # complete | partial | cancelled | failed
    files_discovered: int = 0  # candidate files seen (post self-exclusion)
    scan_settings: dict = field(default_factory=dict)
    deep_check_selection: list = field(default_factory=list)  # files chosen for online deep-check

    def to_dict(self) -> dict:
        return {
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_seconds": round(self.duration_seconds, 2),
            "files_scanned": self.files_scanned,
            "files_cached": self.files_cached,
            "files_skipped": self.files_skipped,
            "files_errored": self.files_errored,
            "bytes_scanned": self.bytes_scanned,
            "processes_scanned": self.processes_scanned,
            "connections_scanned": self.connections_scanned,
            "content_files_scanned": self.content_files_scanned,
            "persistence_entries_scanned": self.persistence_entries_scanned,
            "yara_files_scanned": self.yara_files_scanned,
            "clamav_files_flagged": self.clamav_files_flagged,
            "roots": list(self.roots),
            "feed_stats": dict(self.feed_stats),
            "status": self.status,
            "files_discovered": self.files_discovered,
            "scan_settings": dict(self.scan_settings),
            "deep_check_selection": list(self.deep_check_selection),
            "threat_count": len(self.threats),
            "threats_by_severity": self.threats_by_severity(),
            "threats": [t.to_dict() for t in self.threats],
            "errors_sample": self.errors[:50],
        }

    def threats_by_severity(self) -> dict:
        out = {"high": 0, "medium": 0, "low": 0}
        for t in self.threats:
            out[t.severity] = out.get(t.severity, 0) + 1
        return out
