"""Feed refresh orchestration: pull abuse.ch datasets into the local store."""
from __future__ import annotations

import json
from pathlib import Path

from .abusech import AbuseChClient, AbuseChError
from .models import IOCRecord, utcnow_iso
from .store import IOCStore


def _log(cb, msg):
    if cb:
        cb(msg)


def import_iocs_json(path: str | Path, store: IOCStore) -> dict:
    """Import ThreatFox-shaped JSON ({"data": [...]}) or a bare IOC list.

    Useful for air-gapped machines and demos. Records lacking a source are
    tagged 'import'; ThreatFox-shaped records keep their fields.
    """
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    items = raw.get("data", raw) if isinstance(raw, dict) else raw
    records = []
    for r in items or []:
        if not isinstance(r, dict) or not r.get("ioc"):
            continue
        records.append(IOCRecord(
            source=str(r.get("source") or "import"),
            source_id=str(r.get("id", "")),
            value=str(r["ioc"]),
            ioc_type=str(r.get("ioc_type", "")),
            malware=str(r.get("malware", "") or ""),
            malware_printable=str(r.get("malware_printable", "") or ""),
            threat_type=str(r.get("threat_type", "") or ""),
            threat_desc=str(r.get("threat_type_desc", "") or ""),
            confidence=int(r.get("confidence_level", r.get("confidence", 50)) or 50),
            first_seen=r.get("first_seen"),
            last_seen=r.get("last_seen"),
            tags=r.get("tags") or [],
            reference=r.get("reference"),
        ))
    n = store.upsert_iocs(records)
    store.set_meta("last_feed_at", utcnow_iso())
    return {"imported": len(records), "changed_rows": n}


def refresh_feed(
    client: AbuseChClient,
    store: IOCStore,
    *,
    threatfox_days: int = 7,
    mb_hours: int = 48,
    urlhaus_limit: int = 1000,
    update_fplist: bool = True,
    retain_days: int = 180,
    progress_cb=None,
) -> dict:
    """Fetch each dataset independently; one source failing must not abort the rest."""
    summary: dict = {"sources": {}, "errors": {}, "fplist_entries": 0, "pruned": 0}

    def run(name, fn):
        try:
            records = fn()
            inserted = store.upsert_iocs(records)
            summary["sources"][name] = {"fetched": len(records), "db_changed_rows": inserted}
            _log(progress_cb, f"{name}: {len(records)} indicators fetched")
        except Exception as e:  # keep going with other sources
            summary["errors"][name] = str(e)
            _log(progress_cb, f"{name}: ERROR {e}")

    run("threatfox", lambda: client.threatfox_recent(threatfox_days))
    run("malwarebazaar", lambda: client.malwarebazaar_recent_detections(mb_hours))
    run("urlhaus_urls", lambda: client.urlhaus_recent_urls(urlhaus_limit))
    run("urlhaus_payloads", lambda: client.urlhaus_recent_payloads(urlhaus_limit))

    if update_fplist:
        try:
            entries = client.hunting_fplist()
            summary["fplist_entries"] = store.replace_fplist(entries)
            _log(progress_cb, f"hunting fplist: {summary['fplist_entries']} false-positive entries")
        except Exception as e:
            summary["errors"]["hunting_fplist"] = str(e)
            _log(progress_cb, f"hunting fplist: ERROR {e}")

    try:
        summary["pruned"] = store.prune_expired_network_iocs(retain_days)
    except Exception as e:
        summary["errors"]["prune"] = str(e)

    if summary["sources"]:
        store.set_meta("last_feed_at", utcnow_iso())
        summary["last_feed_at"] = store.last_feed_at
    summary["store"] = store.stats()
    return summary
