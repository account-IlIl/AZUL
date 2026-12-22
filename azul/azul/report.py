"""Report generation: machine JSON, human text summary, self-contained HTML."""
from __future__ import annotations

import copy
import html
import json
import re
from pathlib import Path

from . import __version__
from .models import ScanResult, utcnow_iso
from .severity import severity_label, why_flagged


def security_suggestions(result: ScanResult, feed_stats: dict, threats: list | None = None) -> list:
    threats = threats if threats is not None else result.threats
    suggestions: list[str] = []
    by_sev = result.threats_by_severity()

    _status = getattr(result, "status", "complete") or "complete"
    if _status == "cancelled":
        suggestions.append("This scan was cancelled before completion — findings cover only the files checked. Re-run the scan for full coverage.")
    elif _status == "failed":
        suggestions.append("This scan failed — treat its results as unreliable and re-run it.")
    elif _status == "partial":
        suggestions.append("Coverage was incomplete (some checks errored) — treat a clean result with caution and consider re-running.")

    total_iocs = feed_stats.get("total_iocs", 0)
    if total_iocs == 0:
        suggestions.append("Threat feed is EMPTY — this scan matched against nothing. Run `azul feed` with a valid Auth-Key before trusting a clean result.")
    if not feed_stats.get("last_feed_at"):
        suggestions.append("Feed has never been updated. Run `azul feed` (or scan with feed update enabled) so detections use current intelligence.")

    hay = " ".join(
        [t.malware.lower() + " " + t.threat_type.lower() for t in threats]
        + [" ".join(feed_stats.get("by_threat_type", {}).keys()).lower()]
    )
    if "ransom" in hay:
        suggestions.append("Ransomware families are active in current intelligence: maintain offline/immutable backups (3-2-1 rule), test restores, and patch remote-access services first.")
    if "stealer" in hay or "credential" in hay:
        suggestions.append("Stealer/credential-theft indicators are trending: enforce MFA (passkeys preferred), rotate reused passwords, and consider a password manager so browser-stored secrets are minimized.")
    if "payload_delivery" in hay or "malware_download" in hay:
        suggestions.append("Payload-delivery infrastructure is heavily represented: only install signed software from vendor sites, keep browsers updated, and treat unexpected script/Office-macro downloads as hostile.")
    if "botnet_cc" in hay:
        suggestions.append("Botnet C2 indicators are common in the feed: block flagged ip:port/domain indicators at the firewall or DNS filter, and check autostart entries and services after any network hit.")
    if "phishing" in hay:
        suggestions.append("Phishing indicators are present: prefer passkeys/hardware MFA for email and banking, and verify sender domains before entering credentials.")
    if any(t.kind == "network_connection" for t in threats):
        suggestions.append("A live connection to a known indicator was observed: isolate that host, identify the owning process, and hunt for persistence before reconnecting it.")

    top = feed_stats.get("top_malware") or []
    if top:
        names = ", ".join(f"{m['name']} ({m['count']})" for m in top[:5])
        suggestions.append(f"Most-tracked families in the current feed: {names}. Review your exposure (e.g. unpatched edge services, exposed RDP) against these families' known entry vectors.")

    suggestions.extend([
        "Keep the feed fresh: enable continuous monitoring (`azul monitor` / GUI Monitor) so new IoCs are matched against already-scanned files.",
        "Run AZUL as a second opinion alongside your realtime AV (e.g. Microsoft Defender) — IoC/hash matching complements, but does not replace, behavioral AV/EDR.",
        "Run daily work as a standard (non-admin) user, keep the OS fully patched, and keep Windows Firewall / macOS firewall enabled.",
        "Before dismissing a detection, check the abuse.ch false-positive list note in the report and verify the file's publisher/signature.",
    ])
    if by_sev.get("high"):
        suggestions.insert(0, f"Immediate: {by_sev['high']} high-severity detection(s) require quarantine and password rotation from a clean device before normal use resumes.")
    return suggestions


def build_report(result: ScanResult, feed_stats: dict | None = None) -> dict:
    feed_stats = feed_stats or {}
    report = {
        "tool": "AZUL",
        "version": __version__,
        "generated_at": utcnow_iso(),
        "disclaimer": (
            "AZUL matches files/processes/connections against abuse.ch threat intelligence (hashes and IoCs). "
            "A clean result means 'no matches against the current feed', not a guarantee of safety. "
            "AZUL complements — never replaces — a realtime antivirus/EDR."
        ),
        "scan": result.to_dict(),
        "feed": feed_stats,
        "security_suggestions": security_suggestions(result, feed_stats),
    }
    return report


def write_json_report(report: dict, path: str | Path) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return p


def render_text(report: dict) -> str:
    s = report["scan"]
    sev = s["threats_by_severity"]
    _skipped_seg = f", self-excluded: {s['files_skipped']}" if s.get("files_skipped") else ""
    _status = s.get("status") or "complete"
    _checked = s["files_scanned"] + s["files_cached"]
    _disc = s.get("files_discovered") or 0
    _status_seg = ""
    _cov = f"{_checked} of {_disc} files checked" if _disc > _checked else f"{_checked} files checked"
    if _status != "complete":
        _status_seg = f" · {_cov}"
    lines = [
        "=" * 72,
        f"AZUL v{report['version']} — scan report ({report['generated_at']})",
        "=" * 72,
        f"Status                   : {_status.upper()}{_status_seg}",
        f"Roots scanned            : {', '.join(s['roots']) or '(none)'}",
        f"Files scanned (hashed)   : {s['files_scanned']}   (from cache: {s['files_cached']}, errors: {s['files_errored']}{_skipped_seg})",
        f"Processes scanned        : {s['processes_scanned']}",
        f"Network conns. checked   : {s['connections_scanned']}",
        *([f"Persistence entries      : {s['persistence_entries_scanned']}"] if s.get("persistence_entries_scanned") else []),
        *([f"YARA files scanned       : {s['yara_files_scanned']}"] if s.get("yara_files_scanned") else []),
        *([f"ClamAV flagged files     : {s['clamav_files_flagged']}"] if s.get("clamav_files_flagged") else []),
        f"Bytes hashed             : {s['bytes_scanned']:,}",
        f"Duration                 : {s['duration_seconds']}s",
        f"Threats detected         : {s['threat_count']}  (high {sev.get('high',0)}, medium {sev.get('medium',0)}, low {sev.get('low',0)})",
        f"Feed indicators in DB    : {report['feed'].get('total_iocs','?')}  (last updated: {report['feed'].get('last_feed_at') or 'never'})",
        *([f"Feed sources             : {', '.join(f'{k}={v}' for k, v in report['feed']['by_source'].items())}"] if report['feed'].get('by_source') else []),
    ]
    if _status == "cancelled":
        lines.append(f"\n🟠 Scan cancelled — results are incomplete ({_cov}). Findings below cover only the checked portion.")
    elif _status == "failed":
        lines.append("\n🔴 Scan failed — no reliable results. See errors below.")
    elif s["threat_count"] == 0 and _status == "partial":
        lines.append(f"\n🟠 No threats matched in the checked portion — coverage incomplete (errors present, {_cov}).")
    elif s["threat_count"] == 0:
        lines.append("\n🔵 No threats matched the current abuse.ch feed.")
        if report["feed"].get("total_iocs", 0) == 0:
            lines.append("WARNING: feed is empty — treat this result as inconclusive.")
    for i, t in enumerate(s["threats"], 1):
        lines += [
            "",
            f"[{i}] [{severity_label(t['severity'], heuristic=(t.get('source') == 'heuristic'))} score={t['score']}] {t['title']}",
            f"    kind={t['kind']} malware={t['malware'] or '?'} threat_type={t['threat_type'] or '?'} confidence={t['confidence']}%",
            f"    indicator: {t['indicator']}",
        ]
        if t.get("path"):
            lines.append(f"    path     : {t['path']}")
        if t.get("pid"):
            lines.append(f"    process  : {t.get('process_name') or ''} (pid {t['pid']})")
        if t.get("remote"):
            lines.append(f"    remote   : {t['remote']}")
        if t.get("hashes"):
            lines.append(f"    sha256   : {t['hashes'].get('sha256','')}")
        lines.append(f"    why flagged: {why_flagged(t)}")
        lines.append(f"    impact   : {t['impact']}")
        lines.append("    remediation:")
        for step in t["remediation"]:
            lines.append(f"      - {step}")
        for n in t.get("notes", []):
            lines.append(f"    note     : {n}")
        if t.get("reference"):
            lines.append(f"    reference: {t['reference']}")
    if s.get("errors_sample"):
        lines += ["", f"Scan errors / warnings ({len(s['errors_sample'])} shown):"]
        for err in s["errors_sample"]:
            lines.append(f"  ! {err}")
    lines += ["", "Security suggestions:"]
    for sug in report["security_suggestions"]:
        lines.append(f"  * {sug}")
    lines += ["", report["disclaimer"]]
    return "\n".join(lines) + "\n"


def render_html(report: dict) -> str:
    s = report["scan"]
    sev = s["threats_by_severity"]
    feed = report["feed"]
    e = html.escape

    def sev_badge(level, heuristic=False):
        colors = {"high": "#b3261e", "medium": "#b26a00", "low": "#3f6212"}
        c = "#c05621" if heuristic else colors.get(level, "#555")
        return f'<span class="badge" style="background:{c}">{e(severity_label(level, heuristic=heuristic))}</span>'

    rows = []
    for i, t in enumerate(s["threats"], 1):
        hashes = t.get("hashes") or {}
        meta = []
        if t.get("path"):
            meta.append(f"<b>Path:</b> <code>{e(t['path'])}</code>")
        if t.get("pid"):
            meta.append(f"<b>Process:</b> {e(t.get('process_name') or '')} (pid {e(str(t['pid']))})")
        if t.get("remote"):
            meta.append(f"<b>Remote:</b> <code>{e(t['remote'])}</code>")
        if hashes.get("sha256"):
            meta.append(f"<b>SHA-256:</b> <code>{e(hashes['sha256'])}</code>")
        if t.get("reference"):
            meta.append(f'<b>Reference:</b> <a href="{e(t["reference"])}">{e(t["reference"])}</a>')
        rems = "".join(f"<li>{e(r)}</li>" for r in t["remediation"])
        notes = "".join(f'<p class="note">{e(n)}</p>' for n in t.get("notes", []))
        rows.append(f"""
        <article class="threat sev-{e(t['severity'])}">
          <header>{sev_badge(t['severity'], heuristic=(t.get('source') == 'heuristic'))} <h2>#{i} {e(t['title'])}</h2>
            <span class="score">score {e(str(t['score']))}/100</span></header>
          <p><b>Malware:</b> {e(t['malware'] or 'unknown')} &middot; <b>Type:</b> {e(t['kind'])} &middot;
             <b>Threat type:</b> {e(t['threat_type'] or '?')} &middot; <b>Confidence:</b> {e(str(t['confidence']))}% &middot;
             <b>Source:</b> {e(t['source'] or '?')}</p>
          <p><b>Indicator:</b> <code>{e(t['indicator'])}</code></p>
          {'<p>' + '<br>'.join(meta) + '</p>' if meta else ''}
          <p><b>Why flagged:</b> {e(why_flagged(t))}</p>
          <p><b>Potential impact:</b> {e(t['impact'])}</p>
          <p><b>Recommended actions:</b></p><ul>{rems}</ul>{notes}
        </article>""")

    top_mal = "".join(
        f"<li>{e(m['name'])} — {e(str(m['count']))} indicators</li>" for m in (feed.get("top_malware") or [])
    ) or "<li>n/a</li>"
    suggestions = "".join(f"<li>{e(x)}</li>" for x in report["security_suggestions"])
    _status = s.get("status") or "complete"
    _checked = s["files_scanned"] + s["files_cached"]
    _disc = s.get("files_discovered") or 0
    if _status == "cancelled":
        verdict = "🟠 SCAN CANCELLED — INCOMPLETE RESULTS"
    elif _status == "failed":
        verdict = "🔴 SCAN FAILED — NO RELIABLE RESULTS"
    elif s["threat_count"]:
        verdict = "🔴 THREATS DETECTED" + (" (PARTIAL COVERAGE)" if _status == "partial" else "")
    elif _status == "partial":
        verdict = "🟠 PARTIAL SCAN — NO MATCHES IN CHECKED PORTION"
    else:
        verdict = "🟠 FEED EMPTY — INCONCLUSIVE" if feed.get("total_iocs", 0) == 0 else "🔵 NO MATCHES IN CURRENT FEED"
    _cov_html = (f"{_checked} of {_disc} files checked" if _disc > _checked else f"{_checked} files checked")
    _status_html = (f" &middot; Status: {e(_status.upper())}" +
                    (f" &middot; {_cov_html}" if _status != "complete" else ""))

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>AZUL scan report</title>
<style>
 body{{font-family:Segoe UI,system-ui,sans-serif;margin:2rem auto;max-width:1000px;color:#17202b;background:#eef3f8;padding:0 1rem}}
 h1{{margin-bottom:.2rem}} .sub{{color:#52606d;margin-top:0}}
 .cards{{display:flex;gap:1rem;flex-wrap:wrap}} .card{{background:#fff;border-radius:10px;padding:1rem 1.2rem;min-width:150px;box-shadow:0 1px 4px #0002}}
 .card b{{display:block;font-size:1.6rem}} .card span{{color:#52606d;font-size:.85rem}}
 .verdict{{background:#fff;border-left:8px solid #b3261e;border-radius:8px;padding:.8rem 1rem;margin:1rem 0;font-weight:600}}
 .threat{{background:#fff;border-radius:10px;padding:1rem 1.2rem;margin:1rem 0;box-shadow:0 1px 4px #0002}}
 .threat.sev-high{{border-left:8px solid #b3261e}} .threat.sev-medium{{border-left:8px solid #d97706}} .threat.sev-low{{border-left:8px solid #65a30d}}
 .badge{{color:#fff;border-radius:999px;padding:.15rem .6rem;font-size:.75rem;font-weight:700}}
 .threat header{{display:flex;align-items:center;gap:.7rem}} .threat h2{{display:inline;font-size:1.05rem;margin:0}}
 .score{{margin-left:auto;color:#52606d}} code{{background:#eef3f8;padding:.1rem .3rem;border-radius:4px;word-break:break-all}}
 .note{{background:#fef9c3;border-radius:6px;padding:.5rem .7rem}} a{{color:#1d4ed8}}
 footer{{color:#52606d;font-size:.85rem;margin-top:2rem}}
</style></head><body>
<h1>AZUL antivirus scan report</h1>
<p class="sub">v{e(report['version'])} &middot; generated {e(report['generated_at'])} &middot; data: abuse.ch (ThreatFox / MalwareBazaar / URLhaus / Hunting)</p>
<div class="cards">
 <div class="card"><b>{e(str(s['files_scanned'] + s['files_cached']))}</b><span>files scanned</span></div>
 <div class="card"><b>{e(str(s['threat_count']))}</b><span>threats detected</span></div>
 <div class="card"><b>{e(str(sev.get('high',0)))}</b><span>high</span></div>
 <div class="card"><b>{e(str(sev.get('medium',0)))}</b><span>medium</span></div>
 <div class="card"><b>{e(str(sev.get('low',0)))}</b><span>low</span></div>
 <div class="card"><b>{e(str(s['processes_scanned']))}</b><span>processes</span></div>
 <div class="card"><b>{e(str(feed.get('total_iocs','?')))}</b><span>feed indicators</span></div>
</div>
<div class="verdict">Verdict: {e(verdict)}{_status_html} &middot; feed last updated: {e(str(feed.get('last_feed_at') or 'never'))} &middot; duration {e(str(s['duration_seconds']))}s</div>
{''.join(rows) if rows else ('<p>Scan cancelled — results are incomplete.</p>' if _status == 'cancelled' else ('<p>Scan failed — no reliable results.</p>' if _status == 'failed' else ('<p>No threats matched in the checked portion — coverage incomplete.</p>' if _status == 'partial' else '<p>🔵 No threats matched the current feed.</p>')))}
{('<h2>Scan errors / warnings</h2><ul>' + ''.join(f'<li>{e(x)}</li>' for x in s.get('errors_sample', [])) + '</ul>') if s.get('errors_sample') else ''}
<h2>Security suggestions (trend-based)</h2><ul>{suggestions}</ul>
<h2>Top malware families in feed</h2><ul>{top_mal}</ul>
<footer>{e(report['disclaimer'])}<br>Roots: {e(', '.join(s['roots']))}</footer>
</body></html>
"""


# -- redacted support reports ---------------------------------------------------
# A support report is for sharing (issue threads, screenshots): it keeps the
# useful structure — counts, kinds, families, coverage, errors — but removes
# personal paths/usernames, PIDs and full hashes, and strips anything that
# looks like a credential. The full local report stays separate and complete.

_WIN_USER_RE = re.compile(r"[A-Za-z]:\\Users\\[^\\]+")
_POSIX_USER_RE = re.compile(r"/(?:home|Users)/[^/]+")


def _redact_text(text: str, home: str | None) -> str:
    if not text:
        return text
    out = text
    if home:
        out = out.replace(home, "~")
    out = _WIN_USER_RE.sub(r"<user-home>", out)
    out = _POSIX_USER_RE.sub(r"<user-home>", out)
    return out


def _redact_path(path, home: str | None) -> str:
    if not path:
        return path
    text = _redact_text(str(path), home)
    # last two components survive (folder/file type context); hide the rest
    parts = [p for p in re.split(r"[\\/]+", text) if p and p not in ("~", "<user-home>")]
    if len(parts) <= 2:
        return text
    return "<redacted>/" + "/".join(parts[-2:])


def _trunc_hash(value) -> str:
    v = str(value or "")
    return (v[:8] + "…") if len(v) > 8 else v


def redact_report(report: dict, home: str | None = None) -> tuple[dict, list]:
    """Return (redacted_copy, preview_lines). The input is not modified.

    Preview lines describe every class of change so the user can see exactly
    what a support report would contain before sharing it.
    """
    red = copy.deepcopy(report)
    home = home or str(Path.home())
    preview: list[str] = [
        "Redacted support report — full local report is unchanged and kept separate.",
        "Paths: home/user directories hidden (last two components kept).",
        "Hashes truncated to 8 chars; PIDs removed; credential-like keys stripped.",
    ]
    scan = red.get("scan") or {}
    if scan.get("roots"):
        scan["roots"] = [_redact_path(r, home) for r in scan["roots"]]
        preview.append(f"roots: {len(scan['roots'])} path(s) redacted")
    for i, t in enumerate(scan.get("threats") or [], 1):
        if t.get("path"):
            t["path"] = _redact_path(t["path"], home)
        if t.get("indicator") and ("\\" in str(t["indicator"]) or "/" in str(t["indicator"])):
            t["indicator"] = _redact_path(t["indicator"], home)
        if t.get("pid"):
            t["pid"] = None
        hashes = t.get("hashes") or {}
        for k in ("md5", "sha1", "sha256"):
            if hashes.get(k):
                hashes[k] = _trunc_hash(hashes[k])
        if t.get("process_name"):
            t["process_name"] = Path(str(t["process_name"])).name
        preview.append(
            f"threat {i}: path/indicator redacted, hashes truncated"
            + (", pid removed" if True else ""))
    if scan.get("errors_sample"):
        scan["errors_sample"] = [_redact_text(str(e), home) for e in scan["errors_sample"]]
        preview.append(f"errors: {len(scan['errors_sample'])} line(s) — user paths hidden")
    for sel in scan.get("deep_check_selection") or []:
        if isinstance(sel, dict):
            if sel.get("path"):
                sel["path"] = _redact_path(sel["path"], home)
            if sel.get("sha256"):
                sel["sha256"] = _trunc_hash(sel["sha256"])

    def _strip(obj):
        if isinstance(obj, dict):
            return {k: _strip(v) for k, v in obj.items()
                    if not any(s in k.lower() for s in ("api_key", "auth_key", "apikey", "secret"))}
        if isinstance(obj, list):
            return [_strip(v) for v in obj]
        return obj

    red = _strip(red)
    red["redacted"] = True
    red["redaction_note"] = ("Support copy: paths are shortened, hashes truncated, PIDs removed. "
                             "Use the full local report for exact evidence.")
    preview.append("credential-like keys: stripped (none expected in a report)")
    return red, preview
