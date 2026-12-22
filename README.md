
<p align="center">
  <img width="540" height="540" alt="icon" src="https://github.com/user-attachments/assets/ae65305b-d6b9-44f1-8c5d-d6b09e4c1ec2">
</p>

# AZUL — abuse.ch threat-intelligence malware scanner

AZUL scans local files, running processes and network connections against
live threat intelligence from [abuse.ch](https://hunting.abuse.ch/api/)
(ThreatFox, MalwareBazaar, URLhaus, and the Hunting false-positive list),
classifies matches by severity, and produces text/HTML/JSON reports with
remediation steps. Continuous monitoring keeps the feed fresh and rechecks
new/changed files as they appear.

Made by ox0n · [Discord support · ox0n.cloud](https://ox0n.cloud/)

> **Honest scope:** AZUL is an IoC/hash-matching scanner. A "clean" result
> means *no matches against the current feed* — not a guarantee of safety.
> Run it alongside a realtime AV/EDR (e.g. Microsoft Defender), never
> instead of one. AZUL never deletes files automatically; quarantine is an
> explicit, reversible user action.

## Screenshots

| Scan results | History & detections |
|:---:|:---:|
| ![AZUL main window with scan threats](azul/docs/main-window.png) | ![AZUL history tab with recorded scans and detections](azul/docs/history.png) |
| **Update prompt** | **Quarantine manager** |
| ![AZUL update available dialog](azul/docs/update-dialog.png) | ![AZUL quarantine manager](azul/docs/quarantine.png) |

_Demo data shown._

## How it works

```
 abuse.ch community APIs (same Auth-Key)          local machine
 ─────────────────────────────────────────        ─────────────────────────
 ThreatFox  get_iocs (hashes/IPs/domains/URLs) ─┐
 MalwareBazaar recent_detections (MD5/SHA1/256) ─┤   ┌─ files ── SHA-256/MD5/SHA-1 ──┐
 URLhaus recent URLs + payload hashes           ─┼─► │ SQLite IoC store (~/.azul)    │
 Hunting get_fplist (false positives)           ─┘   └─ processes ── exe hash ───────┤─► matches ─► severity scoring ─► report / alerts
                                                       └─ connections ── IP:port ────┘   (impact + remediation)
                                                       └─ text content ── URL/IP/domain ─┘ (opt-in)
```

Feed datasets are stored locally in SQLite (`~/.azul/azul.db`, override with
`--data-dir` / `AZUL_DATA_DIR`). Scans are read-only. File hashes are cached
by (path, size, mtime) so rescans and monitor rechecks are fast.

### API note (important)
`https://hunting.abuse.ch/api/` documents only `get_fplist` and
`create_collection` on the Hunting API itself. The bulk IoC datasets live on
the abuse.ch *community* APIs — ThreatFox, MalwareBazaar, URLhaus — which
accept the same `Auth-Key` header. AZUL queries those directly and uses the
Hunting API for the consolidated false-positive list (matches there are
downgraded to *low* with an explanatory note, never silently hidden).
Malware **samples are never downloaded** — only metadata/hashes.

## Quick start

```powershell
# 1. install from the azul/ source folder (optional deps psutil+certifi;
#    AZUL still runs without them)
pip install -e ./azul

# 2. configure your free Auth-Key (https://auth.abuse.ch/) — pick ONE:
$env:ABUSECH_API_KEY = "<your-key>"          # this session (PowerShell)
# …or copy .env.example to .env and set ABUSECH_API_KEY there
# …or:  azul feed --save-key <your-key>      # stored in ~/.azul/config.json

# 3. pull the latest intelligence, then scan
azul feed
azul scan C:\Users\you\Downloads
azul scan                                   # quick scan: Downloads+Desktop+Documents
```

### Installer / standalone exe (Windows, recommended)

Download **`AZUL-Setup.exe`** (or the standalone exes) from the
[latest GitHub Release](https://github.com/account-IlIl/AZUL/releases) and
run it — no Python needed. Double-clicking `AZUL.exe` opens the GUI (no
console window); for terminal use, `AZUL-CLI.exe` is the console build
(`AZUL-CLI.exe scan ...`, `monitor`, `daemon`, `service`, …) — same
python/pythonw pairing as CPython. The build is
not code-signed, so SmartScreen may warn: *More info → Run anyway*.
Your data/feeds live in `%USERPROFILE%\.azul` regardless of install method,
and uninstalling leaves that folder intact. **v1.3.9 is the current
release**; older builds are kept on the Releases page as archived
pre-releases if you ever need one.

No install? Everything also works uninstalled:

```powershell
cd azul
python -m azul scan ~/Downloads
python azul.py gui
```

## Commands

| Command | What it does |
|---|---|
| `azul scan [paths…]` | Update feed (unless `--offline`), hash files (parallel, `--workers`), check processes + network connections, hunt persistence points and flag unsigned executables (disable with `--no-persistence`/`--no-heuristics`), run YARA when installed (`--no-yara` to skip, `--yara-rules` for extra rules) and ClamAV with `--clamav`. Writes reports to `reports/` and records history. `--content-scan` also extracts URLs/IPs/domains from text files. `--json` prints the report to stdout; `--fail-on-threat` exits 2 on detections (CI/scripts). |
| `azul feed` | Refresh ThreatFox (7d) + MalwareBazaar (48h) + URLhaus recent + Hunting FP list into the local DB. `--stats` prints DB statistics; `--import-json file.json` imports ThreatFox-shaped JSON (air-gapped/demo). |
| `azul check-file <path> [--online]` | Hash one file; match locally, optionally query MalwareBazaar/ThreatFox/URLhaus by hash (only the hash leaves the machine — never the file). |
| `azul lookup <hash\|ip\|domain\|url> [--online]` | Look up one indicator locally / online. |
| `azul monitor [paths…]` | Continuous monitoring with **real-time file watching** (Windows `ReadDirectoryChangesW`, Linux inotify, debounced; polling fallback with `--no-realtime`), recheck processes/network/persistence periodically, refresh feed hourly and re-match cached file hashes against new IoCs. Alerts persist to history. Ctrl+C stops and can write an alert report. |
| `azul deep-check <files…>` | Online reverification of file(s): exact hash on MalwareBazaar/ThreatFox/URLhaus, then fuzzy variants (shared **imphash** via stdlib PE parser, **TLSH** when the native lib is available). Validly-signed PEs skip fuzzy. Results cached 30 days (`--force` bypasses). Also available during scans via `azul scan --deep-online [--deep-max N]`. |
| `azul tray [paths…]` | System-tray mode (optional `pip install 'azul-av[tray]'`): toggle monitoring, scan now with balloon notifications, open GUI, quit. |
| `azul daemon start\|stop\|status [paths…]` | Detached background monitor (survives terminal close) with PID file + `~/.azul/monitor.log`. |
| `azul service install\|start\|stop\|remove\|status` | True Windows service via SCM (optional `pip install 'azul-av[service]'`, elevated prompt; watch paths from `~/.azul/service_paths.json`). |
| `azul quarantine <file>` | Move a file to `~/.azul/quarantine/` with a JSON sidecar (hash-verified before/after). `--restore` reverses it; `--list` shows quarantined files. |
| `azul history [--json]` | Show recorded scans/detections from the local DB (CLI scans, GUI scans and monitor alerts are all recorded, de-duplicated). |
| `azul gui` | Desktop interface (Tkinter): paths, options, live log, colour-coded threat table, detail pane, export, quarantine, monitor toggle. |

## Severity scoring (transparent, `azul/severity.py`)

Score 0–100 = match-kind base (file/process hash 40, network 30, content 15)
+ IoC confidence/2 + threat-type modifiers (ransomware +25, botnet C2 /
stealer / credential +15, payload delivery +10, …) + 10 for exact hash
matches. **≥70 high · 40–69 medium · <40 low.** Each detection carries the
malware family, potential impact and concrete remediation steps.

## Privacy

- Scanning is entirely local: hashes and IoCs are compared against the
  local DB. Nothing is uploaded by scanning.
- Feed refresh sends only your `Auth-Key` header in HTTPS requests.
- `--online` lookups send a single hash/indicator you explicitly ask about.
- **Deep online checks** (`--deep-online` / GUI "Deep online check") are
  opt-in and send file-derived identifiers to abuse.ch: the file's
  **SHA-256** for exact lookup, and — only when there is no exact match
  and the file is not validly signed — its **imphash** (PE import profile)
  and **TLSH** for fuzzy lookups. The selection is previewed/logged before
  checks run, results are cached locally by SHA-256 for 30 days, and file
  *contents* are never uploaded. Scan/`deep-check` with `--local-only`
  (GUI: "Local-only preset") disables all of this — matching then uses
  only the local feed database.
- The API key is never written into reports or logs (only a masked form).
  Saved keys are DPAPI-encrypted on Windows (`~/.azul/config.json` holds
  an `api_key_dpapi` blob, removable with `azul feed --forget-key` or the
  GUI Forget button); plaintext is only a legacy/non-Windows fallback.
  Keep `.env` / `~/.azul/config.json` private; both are git-ignored here.
- Network checks read local connection tables (psutil, or `netstat` /
  PowerShell CIM on Windows); no traffic is captured.

## Safety & fair use

- Read-only by default; symlinks aren't followed; locked files are counted
  as errors, not crashes.
- Quarantine moves (never deletes) and verifies SHA-256 around the move.
- Respect abuse.ch rate limits/fair-use: default refresh cadences are
  conservative (feed ≥5 min apart server-side; AZUL's monitor refreshes
  hourly). High-volume/commercial use should use the commercial abuse.ch
  API from Spamhaus — see https://www.spamhaus.com/data-access/abusech-api/
- Network IoCs older than 180 days are pruned (ThreatFox expires them at
  ~6 months; recycled IPs cause false positives). Hash IoCs are retained.

## GUI

```powershell
azul gui        # or: python -m azul gui
```

Add paths, tick options, **Scan now**. The window is split into separate
**Scan**, **Monitor**, **Quarantine**, **History** and **Settings** views:
scan results lead with coverage/status and a "Why flagged" explanation per
finding (confirmed IoC matches kept distinct from heuristic leads);
Monitor shows continuous-monitoring status and alerts with their own
export; Quarantine lists quarantined files (RECOVERY = metadata missing);
History shows recorded scans, detections and **changes since the last
equivalent scan** (new / recurring / resolved / unchecked). Credentials
live in Settings. A **Local-only preset** turns off feed updates and deep
online checks, and **Redacted support report…** previews a shareable
report (shortened paths, truncated hashes) separate from the full local
export. Buttons also cover feed update, monitor on/off, quarantine,
**killing a malicious process** (identity-checked) and restore/purge.
Closing the window keeps AZUL running in the **system tray** by default
(uncheck “tray when closed” to quit on close; tray menu:
open / toggle monitoring / scan now / quit), and detections raise **desktop
notifications** (always for high severity, otherwise when the GUI isn't
focused). `azul monitor` notifications can be disabled with `--no-notify`.
Optional **start-with-Windows minimized-to-tray** autostart and
**single-instance** enforcement (relaunching AZUL brings the existing
window forward) are available in the Settings tab.
The interface uses a **dark theme by default** (toggle it off in the Scan
setup panel for the light theme).

## Development

```powershell
cd azul
python -m unittest discover -s tests   # 55 offline tests, no key needed
```

Stdlib-only core; `psutil` (process/connection enumeration) and `certifi`
(CA bundle — stock Windows Python often lacks a usable CA path) are the
only core dependencies, with fallbacks when absent. Install the optional
YARA engine with `pip install -e "./azul[engines]"`, tray mode with
`pip install -e "./azul[tray]"`, Windows service with `pip install -e "./azul[service]"`,
and ClamAV works from any `clamscan` on PATH (`azul scan --clamav`).
Heuristic detections (unsigned executables, persistence leads, YARA/ClamAV,
fuzzy imphash/TLSH variants) are clearly labelled as such — they are leads
to verify, not IoC verdicts. TLSH hashing needs the native `tlsh` library
(`pip install -e "./azul[fuzzy]"`; its wheel is empty on some Windows setups, in
which case exact-hash and imphash paths still work).

## Layout

```
azul/                        <- source folder (repo root: README.md, LICENSE, .github/ only)
  azul/                      <- python package
    abusech.py   client: ThreatFox / MalwareBazaar / URLhaus / Hunting fplist
    config.py    Auth-Key resolution (env → .env → config.json), masking
    feed.py      refresh orchestration + JSON import
    store.py     SQLite IoC store, FP list, file-hash cache, scan history, trends/stats
    scanner.py   file hashing (parallel), process/network enumeration, content scan,
                 persistence + unsigned-exe heuristics, quarantine, process termination
    heuristics.py  target extraction, user-writable checks, Authenticode batch,
                   masquerade/interpreter-abuse heuristics (pure logic)
    persistence.py autostart enumeration: Run keys, Startup, tasks, services (Win);
                   .desktop/systemd user units (Linux); LaunchAgents (macOS)
    engines.py   optional YARA (yara-python, rules in azul/rules/) + ClamAV bridge
    watcher.py   real-time watching: ReadDirectoryChangesW (Win) / inotify (Linux)
                 with debounce + polling fallback (macOS/other)
    peimports.py stdlib PE import parser → imphash (pefile-compatible incl.
                 ordinal resolution; prefers real pefile when installed)
    fuzzy.py     TLSH compute/distance (optional native lib) + confidence policy
    daemon.py    detached monitor process management (PID file, log)
    tray.py      systray UI (optional pystray/Pillow); service.py Windows SCM service (optional pywin32)
    severity.py  score → low/medium/high + impact/remediation text
    report.py    JSON/text/HTML reports + trend-based security suggestions
    monitor.py   realtime watcher + cadence loops (dirs, processes, network, persistence, feed)
    cli.py  ui.py  runtime.py  notify.py  updater.py  autostart.py  single_instance.py
  tests/test_azul.py       (.github/workflows/tests.yml runs them on Win/Linux)
  packaging/               PyInstaller spec, Inno script, entry shim, icons, release notes
  pyproject.toml  requirements.txt  azul.py  "AZUL GUI.bat"  icon.png  .env.example
```

MIT licensed. Not affiliated with abuse.ch / Spamhaus.
