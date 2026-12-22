"""Threat classification: match kind + IOC confidence -> severity, impact, remediation.

Scoring is deliberately transparent (0-100):
  base by match kind, + confidence/2, + threat-type modifier, clamped.
  >=70 high, >=40 medium, else low.
An IOC present on the abuse.ch false-positive list is downgraded to low
with an explanatory note rather than silently hidden.
"""
from __future__ import annotations

SEVERITY_EMOJI = {"high": "🔴", "medium": "🟡", "low": "🟢"}
HEURISTIC_EMOJI = "🟠"
INFO_EMOJI = "🔵"


def severity_label(severity: str, *, heuristic: bool = False) -> str:
    """Display label like '🔴 HIGH', or '🟠 HIGH' for heuristic-only
    detections (unconfirmed leads vs IoC-confirmed matches). Emoji + text,
    so it stays readable even where emoji fonts are unavailable."""
    sev = (severity or "low").lower()
    emoji = HEURISTIC_EMOJI if heuristic else SEVERITY_EMOJI.get(sev, "⚪")
    return f"{emoji} {sev.upper()}"


def threat_severity_label(threat) -> str:
    return severity_label(threat.severity,
                          heuristic=(getattr(threat, "source", "") == "heuristic"))


def why_flagged(threat) -> str:
    """One short, honest explanation of why a finding was raised.

    Accepts a Threat object or a report dict. Confirmed IoC/hash matches
    are worded differently from heuristic leads so the two are never
    confused: heuristics state the pattern that fired and that it is not
    proof on its own.
    """
    def _get(name, default=""):
        if isinstance(threat, dict):
            return threat.get(name, default) or default
        return getattr(threat, name, default) or default

    kind = (_get("kind") or "").lower()
    source = (_get("source") or "").lower()
    malware = _get("malware") or "unknown family"
    confidence = _get("confidence", 0)
    title = _get("title") or ""
    notes = _get("notes") or []
    confirmed = "Confirmed match" if source != "heuristic" else "Heuristic lead"

    if kind in ("file_hash", "process_hash", "persistence_hash"):
        scope = {"file_hash": "This file's hash",
                 "process_hash": "This process executable's hash",
                 "persistence_hash": "This autostart entry's target hash"}[kind]
        return (f"{confirmed}: {scope} exactly matches a known-bad hash in the abuse.ch feed "
                f"({malware}, feed confidence {confidence}%).")
    if kind == "deep_online":
        detail = next((n for n in notes if "Online deep-check" in n), "exact hash match")
        return (f"{confirmed}: online deep-check found an exact hash record for this file "
                f"({malware}, {detail})")
    if kind == "fuzzy_match":
        detail = notes[0] if notes else "shared fuzzy fingerprint with a known sample"
        return f"Heuristic lead (weak evidence): {detail}"
    if kind == "yara_match":
        return (f"Heuristic lead: file content matched YARA rule for {malware} — "
                "a pattern match, not an IoC verdict; corroborate before acting.")
    if kind == "clamav_match":
        return (f"{confirmed}: ClamAV signature match ({malware}) from the secondary engine.")
    if kind == "network_connection":
        return (f"{confirmed}: a live connection to a known-bad remote indicator was observed "
                f"({malware}, feed confidence {confidence}%).")
    if kind == "content_indicator":
        return (f"{confirmed}: scanned text content references a known-bad indicator "
                f"({malware}, feed confidence {confidence}%).")
    if kind == "unsigned_executable" or (source == "heuristic" and "unsigned" in title.lower()):
        detail = notes[0] if notes else "unsigned executable in a user-writable location"
        return f"Heuristic lead: {detail}"
    if kind == "persistence":
        detail = notes[0] if notes else "unusual persistence entry"
        return f"Heuristic lead: {detail}"
    if notes:
        return f"{confirmed}: {notes[0]}"
    return f"{confirmed}: {title or kind or 'detection'} ({malware})."


BASE = {
    "file_hash": 40,
    "process_hash": 40,
    "network_connection": 30,
    "content_indicator": 15,
    "persistence": 35,
    "persistence_hash": 45,
    "unsigned_executable": 10,
    "yara_match": 35,
    "clamav_match": 35,
    "deep_online": 40,
    "fuzzy_match": 25,
}

# (substring match against threat_type / malware / tags, bonus)
MODIFIERS = [
    ("ransom", 25),
    ("stealer", 15),
    ("credential", 15),
    ("botnet_cc", 15),
    ("c2", 15),
    ("payload", 10),  # covers both TF "payload_delivery" and URLhaus "payload"
    ("malware_download", 10),
    ("dropper", 10),
    ("loader", 10),
    ("phishing", 5),
    ("cc_skimming", 10),
]

IMPACT_BY_TYPE = {
    "botnet_cc": "The host may be communicating with a botnet command-and-control server, risking remote control, data theft and further payload downloads.",
    "payload_delivery": "This indicator is associated with malware distribution. Contact with it can lead to a download-and-execute infection chain.",
    "payload": "This indicator is associated with malware distribution. Contact with it can lead to a download-and-execute infection chain.",
    "malware_download": "This indicator is associated with malware distribution. Contact with it can lead to a download-and-execute infection chain.",
    "ransomware": "Ransomware can encrypt files and demand payment. Treat as urgent: isolate, preserve evidence, and check backups before touching anything else.",
    "stealer": "Stealer malware typically exfiltrates browser credentials, cookies, wallets and session tokens. Assume saved passwords on this machine are compromised.",
    "phishing": "This indicator is associated with phishing. Do not enter credentials; if you already did, rotate them from a clean device.",
    "cc_skimming": "This indicator is associated with credit-card skimming infrastructure (e.g. Magecart-style attacks).",
    "persistence": "This entry launches a program automatically at logon or boot. Persistence is how malware survives reboots — a hostile entry here means continued execution until it is removed.",
    "unsigned": "Heuristic: an unsigned executable in a user-writable location. This alone does not prove maliciousness — many legitimate portable/dev tools are unsigned.",
    "yara": "Heuristic YARA rule match against file content — a pattern-based lead that can false-positive on admin/developer scripts. Corroborate before acting.",
    "clamav": "Independent ClamAV signature match. Treat with the same seriousness as a hash detection until a second engine clears it.",
}

GENERIC_IMPACT = (
    "This artifact matches a known indicator of compromise from abuse.ch threat intelligence. "
    "Exact impact depends on the malware family; treat the match as a confirmed infection lead until disproven."
)

REMEDIATION_COMMON = [
    "Do not run the file/process again. Disconnect from the network if the match is high severity.",
    "Quarantine the file with AZUL (`azul quarantine <path>`) or move it into an isolated evidence folder; do not delete before noting its SHA-256.",
    "Run a full scan with a second, independent anti-malware engine (e.g. Microsoft Defender) and review autostart entries (Task Scheduler, Run keys, Startup folder).",
    "Change important passwords from a clean device and enable MFA, starting with email and banking.",
]

REMEDIATION_BY_TYPE = {
    "botnet_cc": [
        "Block the remote IP/domain at the firewall/proxy and hunt for the beaconing process.",
        "Check for persistence (services, scheduled tasks, Run keys) created around the file's first-seen time.",
    ],
    "payload_delivery": [
        "Block the URL/domain at the firewall/proxy/DNS filter.",
        "Identify what downloaded the payload (browser history, mail gateway, PowerShell logs) and remove that entry point.",
    ],
    "malware_download": [
        "Block the URL/domain at the firewall/proxy/DNS filter.",
        "Identify what downloaded the payload (browser history, mail gateway, PowerShell logs) and remove that entry point.",
    ],
    "payload": [
        "Block the URL/domain at the firewall/proxy/DNS filter.",
        "Identify what downloaded the payload (browser history, mail gateway, PowerShell logs) and remove that entry point.",
    ],
    "ransomware": [
        "Isolate the machine from the network immediately; do not pay any ransom.",
        "Check backups (prefer offline/immutable copies) and verify restore points that predate the encryption.",
        "Preserve a forensic image / the ransom note before remediation if the organisation requires it.",
    ],
    "stealer": [
        "Rotate passwords and revoke sessions/cookies from a clean device; assume browser-stored secrets are stolen.",
        "Check email forwarding rules and newly created accounts for attacker persistence.",
    ],
    "phishing": [
        "Do not visit the URL. If credentials were entered, rotate them from a clean device and review sign-in logs.",
    ],
    "cc_skimming": [
        "Take affected web properties offline for review and inspect injected scripts/tags.",
    ],
    "persistence": [
        "Verify the entry (Autoruns, Task Scheduler, services.msc, registry Run keys). If unrecognised, remove/disable it and quarantine its target file.",
        "Check neighbouring entries created around the same time for a persistence cluster.",
    ],
    "unsigned": [
        "Verify the publisher and original download source. If unrecognised, quarantine the file and re-scan with a second engine.",
    ],
    "yara": [
        "Inspect the flagged file manually (scripts: open in a text editor) and judge it against the rule description before quarantining.",
    ],
    "clamav": [
        "Quarantine the file, then confirm with a second independent engine before any cleanup.",
    ],
}


def _modifier_points(threat_type: str, malware: str, tags: list) -> int:
    hay = " ".join([threat_type or "", malware or "", " ".join(tags or [])]).lower()
    pts = 0
    for needle, bonus in MODIFIERS:
        if needle in hay:
            pts += bonus
    return pts


def _impact(threat_type: str, malware: str) -> str:
    hay = f"{threat_type} {malware}".lower()
    for key, text in IMPACT_BY_TYPE.items():
        if key in hay:
            return text
    return GENERIC_IMPACT


def _remediation(threat_type: str, malware: str, kind: str, is_process: bool) -> list:
    steps = []
    if is_process:
        steps.append("Identify the process owner first (parent process, command line, signed path). Terminate it only if it is the malicious binary, then quarantine the executable.")
    hay = f"{threat_type} {malware}".lower()
    for key, extra in REMEDIATION_BY_TYPE.items():
        if key in hay:
            steps.extend(extra)
            break
    steps.extend(REMEDIATION_COMMON)
    if kind == "network_connection":
        steps = [
            "Block the remote indicator at the firewall/proxy/DNS filter and re-scan for the process that opened the connection.",
        ] + steps
    # de-dup, preserve order
    seen, out = set(), []
    for s in steps:
        if s not in seen:
            seen.add(s)
            out.append(s)
    return out


def classify(
    *,
    kind: str,
    ioc_type: str,
    threat_type: str = "",
    malware: str = "",
    tags: list | None = None,
    confidence: int = 50,
    is_false_positive: bool = False,
) -> tuple[str, int, str, list, list]:
    """Return (severity, score, impact, remediation, notes)."""
    tags = tags or []
    score = BASE.get(kind, 20) + int(confidence or 50) // 2
    score += _modifier_points(threat_type, malware, tags)

    # Exact file-hash matches of known samples are inherently strong evidence.
    if kind in ("file_hash", "process_hash") and ioc_type in ("md5", "sha1", "sha256"):
        score += 10

    score = max(0, min(100, score))
    severity = "high" if score >= 70 else "medium" if score >= 40 else "low"

    notes = []
    if is_false_positive:
        notes.append(
            "This indicator also appears on the abuse.ch consolidated False Positive List; "
            "severity downgraded to low — verify legitimacy before acting."
        )
        severity = "low"

    impact = _impact(threat_type, malware)
    remediation = _remediation(threat_type, malware, kind, kind == "process_hash")
    return severity, score, impact, remediation, notes
