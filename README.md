# AZUL — abuse.ch threat-intelligence malware scanner

AZUL scans local files, running processes and network connections against
live threat intelligence from [abuse.ch](https://hunting.abuse.ch/api/)
(ThreatFox, MalwareBazaar, URLhaus, and the Hunting false-positive list),
classifies matches by severity, and produces text/HTML/JSON reports with
remediation steps. Continuous monitoring keeps the feed fresh and rechecks
new/changed files as they appear.

> **Honest scope:** AZUL is an IoC/hash-matching scanner. A "clean" result
> means *no matches against the current feed* — not a guarantee of safety.
> Run it alongside a realtime AV/EDR (e.g. Microsoft Defender), never
> instead of one. AZUL never deletes files automatically; quarantine is an
> explicit, reversible user action.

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
# 1. install (optional deps psutil+certifi; AZUL still runs without them)
pip install -e .

# 2. configure your free Auth-Key (https://auth.abuse.ch/) — pick ONE:
$env:ABUSECH_API_KEY = "<your-key>"          # this session (PowerShell)
# …or copy .env.example to .env and set ABUSECH_API_KEY there
# …or:  azul feed --save-key <your-key>      # stored in ~/.azul/config.json

# 3. pull the latest intelligence, then scan
azul feed
azul scan C:\Users\you\Downloads
azul scan                                   # quick scan: Downloads+Desktop+Documents
```

No install? Everything also works uninstalled:

```powershell
python -m azul scan ~/Downloads
python azul.py gui
```

## Commands

| Command | What it does |
|---|---|
| `azul scan [paths…]` | Update feed (unless `--offline`), hash files, check processes + network connections, write reports to `reports/` (`--format txt,html,json`). `--content-scan` also extracts URLs/IPs/domains from text files. `--fail-on-threat` exits 2 on detections (CI/scripts). |
| `azul feed` | Refresh ThreatFox (7d) + MalwareBazaar (48h) + URLhaus recent + Hunting FP list into the local DB. `--stats` prints DB statistics; `--import-json file.json` imports ThreatFox-shaped JSON (air-gapped/demo). |
| `azul check-file <path> [--online]` | Hash one file; match locally, optionally query MalwareBazaar/ThreatFox/URLhaus by hash (only the hash leaves the machine — never the file). |
| `azul lookup <hash\|ip\|domain\|url> [--online]` | Look up one indicator locally / online. |
| `azul monitor [paths…]` | Continuous monitoring: poll watched dirs (default 10s), recheck processes/network (60s), refresh feed hourly and re-match cached file hashes against new IoCs. Ctrl+C stops and can write an alert report. |
| `azul quarantine <file>` | Move a file to `~/.azul/quarantine/` with a JSON sidecar (hash-verified before/after). `--restore` reverses it. |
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
- The API key is never written into reports or logs (only a masked form).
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

Add paths, tick options, **Scan now**. Threats are colour-coded
(red/amber/green); select one for impact + remediation detail. Buttons also
cover feed update, monitor on/off, report export and quarantine.
The interface uses a **dark theme by default** (toggle it off in the Scan
setup panel for the light theme).

## Development

```powershell
python -m unittest discover -s tests   # 13 offline tests, no key needed
```

Stdlib-only core; `psutil` (process/connection enumeration) and `certifi`
(CA bundle — stock Windows Python often lacks a usable CA path) are the
only optional dependencies, with fallbacks when absent.

## Layout

```
azul/
  abusech.py   client: ThreatFox / MalwareBazaar / URLhaus / Hunting fplist
  config.py    Auth-Key resolution (env → .env → config.json), masking
  feed.py      refresh orchestration + JSON import
  store.py     SQLite IoC store, FP list, file-hash cache, trends/stats
  scanner.py   file hashing, process/network enumeration, content scan, quarantine
  severity.py  score → low/medium/high + impact/remediation text
  report.py    JSON/text/HTML reports + trend-based security suggestions
  monitor.py   polling watcher (dirs, processes, network, feed cadence)
  cli.py  ui.py
tests/test_azul.py
```

MIT licensed. Not affiliated with abuse.ch / Spamhaus.
