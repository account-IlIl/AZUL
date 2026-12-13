"""abuse.ch API client.

Endpoints used (all require the `Auth-Key` header; same key works across
the abuse.ch community APIs):

  ThreatFox       POST https://threatfox-api.abuse.ch/api/v1/        (JSON)
  MalwareBazaar   POST https://mb-api.abuse.ch/api/v1/               (form)
  URLhaus         POST/GET https://urlhaus-api.abuse.ch/v1/...       (form/GET)
  Hunting         POST https://hunting-api.abuse.ch/api/v1/          get_fplist

Note: https://hunting.abuse.ch/api/ documents only `get_fplist` and
`create_collection` on the Hunting API itself; the bulk IoC datasets live
on the ThreatFox / MalwareBazaar / URLhaus community APIs above, so AZUL
queries those directly and additionally uses Hunting for the consolidated
false-positive list. Docs: https://hunting.abuse.ch/api/

Malware *samples* are never downloaded — only metadata/hashes.
"""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from .models import IOCRecord

THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"
MALWAREBAZAAR_URL = "https://mb-api.abuse.ch/api/v1/"
URLHAUS_BASE = "https://urlhaus-api.abuse.ch/v1"
HUNTING_URL = "https://hunting-api.abuse.ch/api/v1/"
USER_AGENT = "AZUL/1.0 (+https://hunting.abuse.ch/api/)"


class AbuseChError(RuntimeError):
    pass


def _ssl_context(insecure: bool = False):
    if insecure:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    try:
        import certifi  # recommended: stock Windows Python often lacks a CA bundle path
        return ssl.create_default_context(cafile=certifi.where())
    except Exception:
        return ssl.create_default_context()


class AbuseChClient:
    def __init__(self, api_key: str, timeout: float = 30.0, insecure_ssl: bool = False, retries: int = 2):
        if not api_key:
            raise AbuseChError(
                "No abuse.ch Auth-Key configured. Set ABUSECH_API_KEY, create .env "
                "(see .env.example), or pass --api-key. Get a free key at https://auth.abuse.ch/"
            )
        self._key = api_key
        self.timeout = timeout
        self.retries = retries
        self._ctx = _ssl_context(insecure_ssl)
        self._insecure = insecure_ssl

    # -- transport ---------------------------------------------------------
    def _request(self, url: str, data: bytes | None, content_type: str | None) -> bytes:
        headers = {"Auth-Key": self._key, "User-Agent": USER_AGENT}
        if content_type:
            headers["Content-Type"] = content_type
        last_exc: Exception | None = None
        for attempt in range(self.retries + 1):
            req = urllib.request.Request(url, data=data, headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=self.timeout, context=self._ctx) as resp:
                    return resp.read()
            except urllib.error.HTTPError as e:
                last_exc = e
                body = ""
                try:
                    body = e.read().decode("utf-8", "ignore")[:200]
                except Exception:
                    pass
                if e.code in (429, 500, 502, 503, 504) and attempt < self.retries:
                    time.sleep(1.5 * (attempt + 1))
                    continue
                raise AbuseChError(f"{url} returned HTTP {e.code}: {body or e.reason}") from e
            except (urllib.error.URLError, TimeoutError, OSError) as e:
                last_exc = e
                if attempt < self.retries:
                    time.sleep(1.5 * (attempt + 1))
                    continue
                hint = ""
                if isinstance(e, urllib.error.URLError) and isinstance(getattr(e, "reason", None), ssl.SSLCertVerificationError):
                    hint = " (install `certifi` or check SSL_CERT_FILE; AZUL verifies certificates by default)"
                raise AbuseChError(f"{url} request failed: {e}{hint}") from e
        raise AbuseChError(f"{url} request failed: {last_exc}")  # pragma: no cover

    def _post_json(self, url: str, payload: dict) -> dict:
        raw = self._request(url, json.dumps(payload).encode(), "application/json")
        return json.loads(raw.decode("utf-8", "ignore"))

    def _post_form(self, url: str, payload: dict) -> dict:
        raw = self._request(url, urllib.parse.urlencode(payload).encode(), "application/x-www-form-urlencoded")
        return json.loads(raw.decode("utf-8", "ignore"))

    def _get_json(self, url: str) -> dict:
        raw = self._request(url, None, None)
        return json.loads(raw.decode("utf-8", "ignore"))

    @staticmethod
    def _check(resp: dict, source: str, allow_no_results: bool = False) -> dict:
        status = resp.get("query_status", "")
        if status == "ok":
            return resp
        if allow_no_results and (status.startswith("no_result") or status.endswith("not_found") or status == "no_results"):
            return {"query_status": "ok", "data": []}
        if status in ("no_api_key", "user_blacklisted", "illegal_query", "invalid_auth_key"):
            raise AbuseChError(f"{source}: query_status={status} (check Auth-Key / rate limits)")
        raise AbuseChError(f"{source}: query_status={status or 'unknown'}")

    # -- ThreatFox -----------------------------------------------------------
    @staticmethod
    def _tf_record(raw: dict) -> IOCRecord:
        return IOCRecord(
            source="threatfox",
            source_id=str(raw.get("id", "")),
            value=str(raw.get("ioc", "")),
            ioc_type=str(raw.get("ioc_type", "")),
            malware=str(raw.get("malware", "") or ""),
            malware_printable=str(raw.get("malware_printable", "") or ""),
            threat_type=str(raw.get("threat_type", "") or ""),
            threat_desc=str(raw.get("threat_type_desc", "") or ""),
            confidence=int(raw.get("confidence_level", 50) or 50),
            first_seen=raw.get("first_seen"),
            last_seen=raw.get("last_seen"),
            tags=raw.get("tags") or [],
            reference=raw.get("reference"),
        )

    def threatfox_recent(self, days: int = 7) -> list:
        days = max(1, min(7, int(days)))
        resp = self._post_json(THREATFOX_URL, {"query": "get_iocs", "days": days})
        resp = self._check(resp, "ThreatFox get_iocs")
        return [self._tf_record(r) for r in resp.get("data", []) if r.get("ioc")]

    def threatfox_search_ioc(self, term: str) -> list:
        resp = self._post_json(THREATFOX_URL, {"query": "search_ioc", "search_term": term, "exact_match": True})
        resp = self._check(resp, "ThreatFox search_ioc", allow_no_results=True)
        return [self._tf_record(r) for r in resp.get("data", []) if r.get("ioc")]

    def threatfox_search_hash(self, file_hash: str) -> list:
        resp = self._post_json(THREATFOX_URL, {"query": "search_hash", "hash": file_hash.lower()})
        resp = self._check(resp, "ThreatFox search_hash", allow_no_results=True)
        return [self._tf_record(r) for r in resp.get("data", []) if r.get("ioc")]

    # -- MalwareBazaar ---------------------------------------------------------
    @staticmethod
    def _mb_records(raw: dict, source: str = "malwarebazaar") -> list:
        sig = str(raw.get("signature") or raw.get("malware") or "")
        out = []
        for itype, field in (("md5", "md5_hash"), ("sha1", "sha1_hash"), ("sha256", "sha256_hash")):
            val = raw.get(field)
            if val:
                out.append(IOCRecord(
                    source=source,
                    value=str(val),
                    ioc_type=itype,
                    malware=sig,
                    malware_printable=sig,
                    threat_type="malware_sample",
                    threat_desc="Known malware sample on MalwareBazaar",
                    confidence=85,
                    first_seen=raw.get("first_seen"),
                    tags=[raw.get("file_type_mime") or ""] if raw.get("file_type_mime") else [],
                    reference=f"https://bazaar.abuse.ch/sample/{raw.get('sha256_hash','')}/" if raw.get("sha256_hash") else None,
                ))
        return out

    def malwarebazaar_recent_detections(self, hours: int = 48) -> list:
        hours = max(1, min(168, int(hours)))
        resp = self._post_form(MALWAREBAZAAR_URL, {"query": "recent_detections", "hours": str(hours)})
        resp = self._check(resp, "MalwareBazaar recent_detections")
        out = []
        for r in resp.get("data", []):
            out.extend(self._mb_records(r))
        return out

    def malwarebazaar_get_imphash(self, imphash: str, limit: int = 20) -> list:
        """Raw sample dicts sharing this imphash (fuzzy-variant evidence)."""
        resp = self._post_form(MALWAREBAZAAR_URL, {"query": "get_imphash",
                                                   "imphash": imphash.lower(),
                                                   "limit": str(max(1, min(1000, int(limit))))})
        resp = self._check(resp, "MalwareBazaar get_imphash", allow_no_results=True)
        return [r for r in resp.get("data", []) if isinstance(r, dict)]

    def malwarebazaar_get_tlsh(self, tlsh_hash: str, limit: int = 20) -> list:
        """Raw sample dicts associated with this TLSH (server-side similarity)."""
        resp = self._post_form(MALWAREBAZAAR_URL, {"query": "get_tlsh",
                                                   "tlsh": tlsh_hash.upper(),
                                                   "limit": str(max(1, min(1000, int(limit))))})
        resp = self._check(resp, "MalwareBazaar get_tlsh", allow_no_results=True)
        return [r for r in resp.get("data", []) if isinstance(r, dict)]

    def malwarebazaar_get_info(self, file_hash: str) -> list:
        resp = self._post_form(MALWAREBAZAAR_URL, {"query": "get_info", "hash": file_hash.lower()})
        resp = self._check(resp, "MalwareBazaar get_info", allow_no_results=True)
        out = []
        for r in resp.get("data", []) or []:
            out.extend(self._mb_records(r))
        return out

    # -- URLhaus ---------------------------------------------------------------
    def urlhaus_recent_urls(self, limit: int = 1000) -> list:
        limit = max(1, min(1000, int(limit)))
        resp = self._get_json(f"{URLHAUS_BASE}/urls/recent/limit/{limit}/")
        resp = self._check(resp, "URLhaus urls/recent")
        out = []
        for r in resp.get("urls", []):
            url = r.get("url")
            if not url:
                continue
            sig = ""
            payloads = r.get("payloads") or []
            if payloads:
                sig = str(payloads[0].get("signature") or "")
            out.append(IOCRecord(
                source="urlhaus",
                source_id=str(r.get("id", "")),
                value=str(url),
                ioc_type="url",
                malware=sig,
                malware_printable=sig,
                threat_type=str(r.get("threat") or "malware_download"),
                threat_desc="URLhaus malware URL",
                confidence=75,
                first_seen=r.get("date_added"),
                tags=r.get("tags") or [],
                reference=r.get("urlhaus_reference"),
            ))
        return out

    def urlhaus_recent_payloads(self, limit: int = 1000) -> list:
        limit = max(1, min(1000, int(limit)))
        resp = self._get_json(f"{URLHAUS_BASE}/payloads/recent/limit/{limit}/")
        resp = self._check(resp, "URLhaus payloads/recent")
        out = []
        for r in resp.get("payloads", []):
            out.extend(self._mb_records(r, source="urlhaus"))
        return out

    def urlhaus_host(self, host: str) -> list:
        resp = self._post_form(f"{URLHAUS_BASE}/host/", {"host": host})
        resp = self._check(resp, "URLhaus host", allow_no_results=True)
        out = []
        if resp.get("host"):
            out.append(IOCRecord(
                source="urlhaus", value=str(resp["host"]), ioc_type="domain",
                threat_type="payload_delivery", threat_desc="URLhaus host with malware URLs",
                confidence=60, first_seen=resp.get("firstseen"),
                reference=resp.get("urlhaus_reference"),
                tags=[f"url_count:{resp.get('url_count','')}"] if resp.get("url_count") else [],
            ))
        for r in resp.get("urls", []) or []:
            if r.get("url"):
                out.append(IOCRecord(
                    source="urlhaus", source_id=str(r.get("id", "")), value=str(r["url"]),
                    ioc_type="url", threat_type=str(r.get("threat") or "malware_download"),
                    threat_desc="URLhaus malware URL", confidence=75,
                    first_seen=r.get("date_added"), tags=r.get("tags") or [],
                    reference=r.get("urlhaus_reference"),
                ))
        return out

    def urlhaus_url(self, url: str) -> list:
        resp = self._post_form(f"{URLHAUS_BASE}/url/", {"url": url})
        resp = self._check(resp, "URLhaus url", allow_no_results=True)
        if not resp.get("url"):
            return []
        sig = ""
        for p in resp.get("payloads", []) or []:
            sig = str(p.get("signature") or sig)
        return [IOCRecord(
            source="urlhaus", source_id=str(resp.get("id", "")), value=str(resp["url"]),
            ioc_type="url", malware=sig, malware_printable=sig,
            threat_type=str(resp.get("threat") or "malware_download"),
            threat_desc="URLhaus malware URL", confidence=75,
            first_seen=resp.get("date_added"), tags=resp.get("tags") or [],
            reference=resp.get("urlhaus_reference"),
        )]

    def urlhaus_payload(self, file_hash: str) -> list:
        if len(file_hash) != 64:
            return []  # URLhaus payload lookup requires a SHA-256 hash
        resp = self._post_form(f"{URLHAUS_BASE}/payload/", {"sha256_hash": file_hash.lower()})
        resp = self._check(resp, "URLhaus payload", allow_no_results=True)
        return self._mb_records(resp, source="urlhaus") if resp.get("sha256_hash") else []

    # -- Hunting: false-positive list -------------------------------------------
    def hunting_fplist(self) -> list:
        """Return [(entry_type, entry_value), ...]. Dict-shaped JSON, ~12k entries."""
        resp = self._post_json(HUNTING_URL, {"query": "get_fplist", "format": "json"})
        # Hunting replies with the list itself (no query_status wrapper).
        entries = []
        if isinstance(resp, dict):
            items = resp.values() if resp and all(isinstance(v, dict) for v in resp.values()) else [resp]
            for e in items:
                if isinstance(e, dict) and e.get("entry_value"):
                    entries.append((str(e.get("entry_type", "")), str(e["entry_value"])))
        return entries

    def ping_fplist_count(self) -> int:
        return len(self.hunting_fplist())
