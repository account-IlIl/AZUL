<!-- Release notes source of truth (used by .github/workflows/release.yml).
     Update the version heading + "What's new" section for each release. -->

# AZUL v1.3.8

AZUL is a Windows malware scanner powered by live [abuse.ch](https://hunting.abuse.ch/api/) threat intelligence (ThreatFox, MalwareBazaar, URLhaus, plus the Hunting false-positive list) — this release is the current, cumulative build.

## 📐 What's new in v1.3.8

- **Column layout defaults** — Threats and History tables now use wider Malware/Severity/Type columns (Indicator stretches) so headers and values no longer overlap or clip at the default window size; column widths are also remembered across launches (`ui_columns.json`), so your own drags persist

## 📁 What's new in v1.3.7

- **Reports now export to `~/.azul/reports` by default** — previously they went to `./reports` relative to wherever the app was launched from (and the installed GUI could fail silently trying to write under `Program Files`). Explicit `--output-dir` still overrides; export failures are now shown instead of silent

## ✍️ What's new in v1.3.6

- **UI text cleanup** — consistent sentence-case capitalization across all labels, buttons, checkboxes, headings (incl. `SHA-256`), status bar, and detail pane; US spelling standardized (`minimized`, `behavioral`, `artifact`, `Canceling`); clearer footer note and report suggestion wording

## 🧹 What's new in v1.3.5

- **Clear controls everywhere** — “Clear threats” (Threats tab), “Clear log” (Activity log), and “Clear history…” (History tab, with confirmation) in the GUI, plus `azul history --clear [--yes]` in the CLI; history clearing deletes recorded scans/detections from the local DB (feed, quarantine, and settings are unaffected)

## 🟠 What's new in v1.3.4

- **Heuristic vs confirmed severity colors** — 🟠 orange marks heuristic-only detections (YARA, unsigned-exe, persistence heuristics, fuzzy variants) while 🔴🟡🟢 stay reserved for IoC-confirmed severities; 🔵 marks clean/informational status (e.g. “no threats matched”)
- **AZUL never flags itself** — its own package, install directory, extraction temp dir, and data directory (`~/.azul`) are excluded from scans, process checks, persistence checks, and watched-folder rescans
- **UI polish** — grouped Checks panel, capitalized stat cards, startup log summary
- **Bug fix** — emoji in CLI output no longer crashes on legacy cp1252 consoles (UTF-8 stdio reconfiguration)

## 🎨 What's new in v1.3.3

- **Severity emojis everywhere** — 🔴 high · 🟡 medium · 🟢 low in the GUI threat/history tables (colored dot indicators), activity log, CLI and monitor output, HTML/text reports, and desktop notifications (text labels always retained alongside)

## 🧹 What's new in v1.3.2

- **Repository reorganization** — all source now lives in the top-level `azul/` folder (mirroring the KYRO repo layout); the repo root contains only `README.md`, `LICENSE`, and `.github/`. No functional changes

## 🔧 What's new in v1.3.1

- **Installer cleanup** — Programs & Features now lists the app simply as “AZUL” (previously “AZUL version …” from Inno's default `AppVerName`), with proper version/company metadata on both the setup and the exes
- **Upgrades reliably replace a running tray instance** — setup now force-closes a background AZUL that would previously intercept the close request and keep the old binary locked
- **Icon cache refresh** after install, so the new shield logo shows in Start menu / taskbar / Apps immediately instead of a stale cached icon

## 🆕 What's new in v1.3.0

- **Start with Windows** — optional logon autostart (HKCU Run key, no admin needed), optionally **minimized straight to the tray**; both are toggles in the Threats tab and persist between launches
- **Single-instance enforcement** — launching AZUL again while it's already running (including hidden in the tray) brings the existing window to the front instead of opening a duplicate
- **Update checks you can trust** — launch checks now revalidate with GitHub via ETag every launch (304 responses are free), so a release published minutes ago is offered immediately instead of after a cache window
- **Lower background usage** — process/persistence scans reuse the file-hash cache instead of re-reading executables every cycle; persistence checks run on a slower cadence; feed re-matching is scoped to watched folders
- **Bug fixes** — portable self-update targets the correct binaries when invoked via `AZUL-CLI.exe`; daemon stop verifies the PID still belongs to AZUL before terminating; `.lnk` persistence shortcuts are resolved to their real targets before checking

## 🔧 What's new in v1.2.1

- **No more flashing PowerShell windows** — internal subprocesses (persistence enumeration, Authenticode checks, process listing, ClamAV, notifications) now run fully hidden (`CREATE_NO_WINDOW`); previously the GUI could flash a black console during scans and periodic background checks

## ✨ What's new in v1.2.0 — Auto-update

- On GUI launch, AZUL checks GitHub for a newer release and offers: **Download & Install**, **Portable EXE instead** (installed builds), **Skip this version**, or **Later**
- Downloads are verified against the release `SHA256SUMS.txt` before anything is applied
- Installed builds upgrade silently in place via the Inno Setup installer; portable builds self-replace and relaunch
- Checks are cached (12h) and can be opted out via the “check for updates” toggle or `AZUL_NO_UPDATE_CHECK=1`
- CLI equivalent: `azul update [--check|--apply|--portable]`
- Your data in `%USERPROFILE%\.azul` (feeds, history, settings, quarantine) is preserved across updates

## 🛡️ Detection

- **File hash matching** — MD5/SHA-1/SHA-256 against ~22k live IoCs, with parallel hashing (`--workers`, GUI uses 4)
- **Running-process matching** — hashes of process executables checked against known malware
- **Network matching** — live connections checked against malicious IP / IP:port indicators
- **Persistence hunting** — Run keys, Startup folders, scheduled tasks, services (Windows); autostart/systemd units (Linux); LaunchAgents (macOS). Known-malware targets are high severity; unsigned or interpreter-abuse entries in user-writable locations are labelled heuristics
- **Unsigned-executable heuristic** — Authenticode batch checks; system-binary masquerades in user-writable paths escalate
- **Text-content scanning** (`--content-scan`) — URLs/IPs/domains extracted from scripts and documents and matched to IoCs
- **YARA** — bundled starter ruleset (`azul/rules/`), extensible via `~/.azul/rules/`; auto-enabled when `yara-python` is present (`--no-yara` to skip)
- **ClamAV bridge** (`--clamav`) — second-engine pass when `clamscan` is available
- **Online deep-check** (`azul deep-check`, `azul scan --deep-online`) — exact-hash reverification on MalwareBazaar/ThreatFox/URLhaus, then fuzzy variants by **imphash** (stdlib PE parser, pefile-compatible) and **TLSH** where the native library is available; validly-signed PEs skip fuzzy by design; results cached 30 days
- **False-positive suppression** — abuse.ch consolidated FP list downgrades matches to low with an explanatory note (never silently hidden)
- **Severity scoring** — transparent 0–100 score → low/medium/high, each detection with malware family, potential impact, and concrete remediation steps

## 🖥️ Interface & background running

- **New shield logo branding** — GUI header + window icon, tray icon, exe/installer/shortcut icons
- **Dark mode by default** (light theme toggle in Scan setup)
- **Runs in the background**: closing the window hides AZUL to the system tray and monitoring continues; tray menu offers Open / Toggle monitoring / Scan now / Quit (uncheck “tray when closed” to quit on close)
- **Desktop notifications** for detections — high severity always, medium/low when the GUI is unfocused or hidden (`azul monitor --no-notify` disables CLI notifications)
- **Real-time file watching** — Windows `ReadDirectoryChangesW` / Linux inotify with debouncing, polling fallback elsewhere (`azul monitor --no-realtime` to force polling)
- **Continuous monitoring** — feed refresh re-matches already-cached files against new IoCs without re-reading them

## 🧰 Response & history

- **Quarantine** — hash-verified move (never auto-deletes), reversible; GUI quarantine manager (restore/purge) and `azul quarantine [--list|--restore]`
- **Kill malicious process** — explicit, PID-reuse-checked termination from the GUI
- **Scan history & alerts** — every scan and monitor alert is persisted (GUI History tab, `azul history [--json]`)
- **Reports** — self-contained HTML, JSON, and text reports with trend-based security suggestions, generated per scan

## 📦 Installation

| Asset | Use |
|---|---|
| `AZUL-Setup.exe` | Recommended installer (Start-menu + optional desktop shortcuts, in-place upgrades, clean uninstall) |
| `AZUL.exe` | Portable GUI build — double-click to open, no console window |
| `AZUL-CLI.exe` | Console build for terminal/script/daemon/service use (the python/pythonw pairing) |
| `SHA256SUMS.txt` | SHA-256 checksums for the assets above |

Notes:

- The builds are not code-signed, so SmartScreen may warn on first run: **More info → Run anyway**
- Requires 64-bit Windows 10/11
- Preferred over downloading older releases: this is the only published release

## ⌨️ Commands

- `azul scan [paths…]` — feed update (unless `--offline`), file/process/network/persistence/heuristic checks, reports + history
- `azul feed` — refresh the local threat-intel DB (`--stats`, `--import-json` for air-gapped use)
- `azul monitor [paths…]` — continuous real-time monitoring with desktop notifications
- `azul deep-check <files…>` — online exact + fuzzy-variant check
- `azul lookup <hash|ip|domain|url> [--online]` — indicator lookup
- `azul check-file <file> [--online]` — hash and match a single file
- `azul update [--check|--apply|--portable]` — check for and install the latest release
- `azul tray` — system-tray mode
- `azul daemon start|stop|status` — detached background monitor with PID file + log
- `azul service install|start|stop|remove|status` — Windows service mode (SCM)
- `azul quarantine <file> [--restore|--list]` — quarantine management
- `azul history [--json]` — recorded scans and detections
- `azul gui` — desktop interface

## ⚠️ Scope & known limitations

- AZUL is an IoC/hash-matching scanner: a clean result means **no matches against the current feed**, not a guarantee of safety. Run it alongside a realtime AV/EDR (e.g. Microsoft Defender), never instead of one
- Heuristic detections (unsigned executables, persistence leads, YARA/ClamAV, fuzzy variants) are labelled as heuristics — leads to verify, not verdicts, and they can false-positive on legitimate admin/dev tooling
- TLSH hashing needs the native `tlsh` library, whose PyPI wheel is empty on some Windows setups; exact-hash and imphash paths work regardless
- macOS file watching uses the polling fallback (Windows/Linux are native real-time)
- Malware samples are never downloaded — only metadata and hashes

**Full commit history:** https://github.com/account-IlIl/AZUL/commits/main/
