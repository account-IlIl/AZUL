<!-- Release notes source of truth (used by .github/workflows/release.yml).
     Update the version heading + version-history line for each release. -->

# AZUL v1.3.9

AZUL is a Windows malware scanner powered by live [abuse.ch](https://hunting.abuse.ch/api/) threat intelligence (ThreatFox, MalwareBazaar, URLhaus, plus the Hunting false-positive list). This is the current cumulative build and the only published release; older builds are archived as pre-releases.

## Features

### Detection

- **File/process/network matching** — MD5/SHA-1/SHA-256 hashes, running-process executables, and live connections checked against ~23k live IoCs (parallel hashing)
- **Persistence hunting** — Run keys, Startup folders, scheduled tasks, services (Windows); autostart/systemd units (Linux); LaunchAgents (macOS)
- **Heuristics** — unsigned-executable checks (Authenticode, with system-binary masquerade escalation) and text-content IoC extraction from scripts/documents
- **Secondary engines** — YARA (bundled starter ruleset, extensible) and ClamAV when `clamscan` is available
- **Online deep-check** — exact-hash reverification (MalwareBazaar/ThreatFox/URLhaus) plus fuzzy variants by imphash/TLSH for unknown files; results cached 30 days
- **Severity** — transparent 0–100 score → low/medium/high with impact and remediation steps per detection; 🔴🟡🟢 for IoC-confirmed matches, 🟠 for heuristic-only detections, 🔵 for clean status
- **False-positive suppression** — abuse.ch consolidated FP list downgrades matches with an explanatory note (never silently hidden)
- **Self-exclusion** — AZUL never flags its own files, processes, or autostart entries

### Interface & background running

- **Dark mode by default** (light toggle), new shield branding throughout (GUI, tray, exe, installer, shortcuts)
- **Close-to-tray background mode** — closing the window keeps monitoring running; tray menu: Open / Toggle monitoring / Scan now / Quit
- **Start with Windows** — optional logon autostart, optionally minimized straight to the tray; single-instance enforcement (relaunching brings the existing window forward)
- **Desktop notifications** — high severity always; medium/low when the GUI is unfocused or hidden
- **Community link** — an always-visible footer button ("ox0n.cloud — Join our Discord") in the GUI and tray menus, linking to https://ox0n.cloud/
- **Real-time watching** — Windows `ReadDirectoryChangesW` / Linux inotify with debouncing, polling fallback elsewhere
- **Auto-update** — launch-time check against GitHub Releases (ETag-revalidated), checksum-verified download, silent in-place upgrade or portable self-replace; opt out per-check or entirely

### Response & history

- **Quarantine** — hash-verified, reversible, never automatic; GUI manager (restore/purge), CLI `--list`/`--restore`
- **Kill malicious process** — explicit, identity-checked termination from the GUI
- **Scan history & alerts** — persisted locally (GUI History tab, `azul history [--clear]`), including monitor alerts
- **Reports** — HTML, JSON, and text reports with trend-based security suggestions, exported to `~/.azul/reports` by default
- **Clear controls** — clear the threat list, activity log, and recorded history from the GUI or CLI

## Installation

| Asset | Use |
|---|---|
| `AZUL-Setup.exe` | Recommended installer (Start-menu + optional desktop shortcuts, in-place upgrades, clean uninstall) |
| `AZUL.exe` | Portable GUI build — double-click to open, no console window |
| `AZUL-CLI.exe` | Console build for terminal/script/daemon/service use (the python/pythonw pairing) |
| `SHA256SUMS.txt` | SHA-256 checksums for the assets above |

Notes:

- The builds are not code-signed, so SmartScreen may warn on first run: **More info → Run anyway**
- Requires 64-bit Windows 10/11
- Your data (feeds, history, settings, quarantine, reports) lives in `%USERPROFILE%\.azul` regardless of install method and is preserved across updates and uninstalls

## Commands

- `azul scan [paths…]` — feed update (unless `--offline`), all checks, reports + history; `--deep-online`, `--clamav`, `--content-scan`, `--json`, `--fail-on-threat` available
- `azul feed` — refresh the local threat-intel DB (`--stats`, `--import-json` for air-gapped use)
- `azul monitor [paths…]` — continuous real-time monitoring with desktop notifications
- `azul deep-check <files…>` — online exact + fuzzy-variant check
- `azul lookup <hash|ip|domain|url> [--online]` — indicator lookup
- `azul check-file <file> [--online]` — hash and match a single file
- `azul update [--check|--apply|--portable]` — check for and install the latest release
- `azul tray [paths…]` — system-tray mode
- `azul daemon start|stop|status` — detached background monitor (PID file + log)
- `azul service install|start|stop|remove|status` — Windows service mode (SCM, elevated prompt)
- `azul quarantine <file> [--restore|--list]` — quarantine management
- `azul history [--clear|--json]` — recorded scans and detections
- `azul gui` — desktop interface (`--background` starts minimized to tray)

## Scope & known limitations

- AZUL is an IoC/hash-matching scanner: a clean result means **no matches against the current feed**, not a guarantee of safety. Run it alongside a realtime AV/EDR (e.g. Microsoft Defender), never instead of one
- Heuristic detections (unsigned executables, persistence leads, YARA/ClamAV, fuzzy variants) are labelled as such — leads to verify, not verdicts, and they can false-positive on legitimate admin/developer tooling
- TLSH hashing needs the native `tlsh` library, whose PyPI wheel is empty on some Windows setups; exact-hash and imphash paths work regardless
- macOS file watching uses the polling fallback (Windows/Linux are native real-time)
- Malware samples are never downloaded — only metadata and hashes

## Version history (condensed)

- **v1.3.9** — always-visible Discord footer button (ox0n.cloud)
- **v1.3.8** — column layout defaults from reported widths + persisted column positions
- **v1.3.7** — reports export to `~/.azul/reports` by default; export failures surfaced
- **v1.3.6** — UI text cleanup (capitalization, spelling, sentence consistency)
- **v1.3.5** — clear controls for threats, activity log, and history
- **v1.3.4** — 🟠 heuristic vs 🔴🟡🟢 confirmed severity colors (🔵 clean status); AZUL never flags itself; grouped Checks panel and UI polish
- **v1.3.3** — severity emojis 🔴🟡🟢 across GUI, CLI, reports, and notifications
- **v1.3.2** — repository reorganized: all source in the top-level `azul/` folder (KYRO-style root)
- **v1.3.1** — installer cleanup: plain “AZUL” name in Programs & Features, force-close upgrades over tray instances, exe version metadata
- **v1.3.0** — start-with-Windows (optionally minimized), single-instance enforcement, ETag update revalidation, lower background usage, `.lnk` persistence resolution
- **v1.2.1** — internal PowerShell subprocesses no longer flash console windows
- **v1.2.0** — GitHub auto-update (check on launch, checksum-verified download, silent install or portable self-replace); `azul update` CLI

**Full commit history:** https://github.com/account-IlIl/AZUL/commits/main/
