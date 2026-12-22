"""AZUL command-line interface.

Examples:
  azul scan ~/Downloads --output-dir reports
  azul scan                      # quick scan: Downloads/Desktop/Documents
  azul feed --stats
  azul check-file suspicious.exe --online
  azul lookup 1.2.3.4 --online
  azul monitor ~/Downloads ~/Documents
  azul quarantine C:\\path\\bad.exe
  azul gui
Set ABUSECH_API_KEY in the environment (or .env) — never commit it.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import sys
import time
from pathlib import Path

from . import __version__
from .abusech import AbuseChClient, AbuseChError
from .config import (db_path, default_data_dir, forget_api_key, mask_key, reports_dir,
                     resolve_api_key, save_api_key)
from .feed import import_iocs_json, refresh_feed
from .models import utcnow_iso
from .severity import severity_label
from .monitor import Monitor
from .report import (build_report, redact_report, render_html, render_text,
                     write_json_report)
from .scanner import Scanner, hash_file, quarantine_file, restore_quarantined
from .store import IOCStore


def _data_dir(args) -> Path:
    return Path(args.data_dir).expanduser() if getattr(args, "data_dir", None) else default_data_dir()


def _store(args) -> IOCStore:
    return IOCStore(db_path(_data_dir(args)))


def _client(args) -> AbuseChClient:
    key = resolve_api_key(getattr(args, "api_key", None), _data_dir(args))
    if not key:
        raise SystemExit(
            "No abuse.ch Auth-Key configured.\n"
            "  export ABUSECH_API_KEY=<key>   (PowerShell: $env:ABUSECH_API_KEY='<key>')\n"
            "  or create a .env file (see .env.example), or pass --api-key.\n"
            "Get a free key at https://auth.abuse.ch/"
        )
    return AbuseChClient(key, insecure_ssl=getattr(args, "insecure_ssl", False))


def _default_roots() -> list:
    home = Path.home()
    roots = [home / d for d in ("Downloads", "Desktop", "Documents") if (home / d).exists()]
    return roots or [Path.cwd()]


def _print_feed_summary(summary: dict):
    print("\nFeed update:")
    for name, s in summary.get("sources", {}).items():
        print(f"  {name:<18} fetched {s['fetched']:>7}  (db rows changed {s['db_changed_rows']})")
    for name, err in summary.get("errors", {}).items():
        print(f"  {name:<18} ERROR: {err}", file=sys.stderr)
    st = summary.get("store", {})
    print(f"  {'TOTAL':<18} {st.get('total_iocs', '?')} indicators  "
          f"({', '.join(f'{k}={v}' for k, v in st.get('by_type', {}).items())})")


def cmd_feed(args) -> int:
    store = _store(args)
    if args.import_json:
        out = import_iocs_json(args.import_json, store)
        print(f"Imported {out['imported']} indicators ({out['changed_rows']} db rows changed).")
        print(f"Total indicators in DB: {store.stats()['total_iocs']}")
        return 0
    if args.stats:
        print(json.dumps(store.stats(), indent=2))
        return 0
    if args.save_key:
        p = save_api_key(args.save_key, _data_dir(args))
        print(f"Saved Auth-Key {mask_key(args.save_key)} to {p} (keep this file private).")
        return 0
    if getattr(args, "forget_key", False):
        removed = forget_api_key(_data_dir(args))
        print("Saved Auth-Key forgotten." if removed else "No saved Auth-Key found.")
        return 0
    client = _client(args)
    summary = refresh_feed(
        client, store,
        threatfox_days=args.days, mb_hours=args.hours, urlhaus_limit=args.urlhaus_limit,
        update_fplist=not args.no_fplist,
        progress_cb=lambda m: print(f"  {m}"),
    )
    _print_feed_summary(summary)
    return 1 if summary.get("errors") and not summary.get("sources") else 0


def _do_scan(args, paths) -> int:
    store = _store(args)
    feed_stats = store.stats()
    local_only = bool(getattr(args, "local_only", False))
    if local_only:
        print("[preset] local-only: no feed update, no deep online checks — local DB only.")
    if not args.offline and not local_only:
        try:
            client = _client(args)
            summary = refresh_feed(
                client, store, threatfox_days=args.feed_days, mb_hours=args.feed_hours,
                urlhaus_limit=args.urlhaus_limit, update_fplist=not args.no_fplist,
                progress_cb=lambda m: print(f"  {m}"),
            )
            _print_feed_summary(summary)
            feed_stats = summary.get("store", store.stats())
        except SystemExit:
            raise
        except Exception as e:
            print(f"Feed update failed ({e}); scanning against local DB only.", file=sys.stderr)
    elif store.stats()["total_iocs"] == 0:
        print("WARNING: offline/local-only with an empty local feed — scan will match nothing.", file=sys.stderr)

    from . import engines as _engines
    scanner = Scanner(store)
    scanner.check_persistence = not args.no_persistence
    scanner.heuristics = not args.no_heuristics
    scanner.yara_enabled = (not args.no_yara) and _engines.YARA_AVAILABLE
    scanner.yara_dirs = [args.yara_rules] if args.yara_rules else None
    scanner.clamav_enabled = bool(args.clamav)
    scanner.clamav_path = args.clamav_path
    scanner.deep_enabled = bool(args.deep_online) and not local_only
    exts = None
    if args.extensions:
        exts = {e.strip() for e in args.extensions.split(",") if e.strip()}
    max_size = int(args.max_size_mb * 1024 * 1024) if args.max_size_mb else None

    def progress(fp, res):
        n = res.files_scanned + res.files_cached
        if n % 200 == 0:
            print(f"\r  scanned {n} files...", end="", flush=True)

    result = scanner.scan_paths(
        paths,
        scan_processes_flag=not args.no_processes,
        scan_network_flag=not args.no_network,
        content_scan=args.content_scan,
        max_file_size=max_size,
        extensions=exts,
        progress_cb=progress,
        persistence_flag=scanner.check_persistence,
        heuristics_flag=scanner.heuristics,
        yara_flag=scanner.yara_enabled,
        clamav_flag=scanner.clamav_enabled,
        deep_flag=scanner.deep_enabled,
        deep_max=args.deep_max,
        workers=args.workers,
    )
    print()
    result.feed_stats = feed_stats
    result.scan_settings = {
        "offline": bool(getattr(args, "offline", False)) or local_only,
        "local_only": local_only, "deep_online": bool(scanner.deep_enabled),
        "processes": not args.no_processes, "network": not args.no_network,
        "content_scan": bool(args.content_scan), "persistence": bool(scanner.check_persistence),
        "heuristics": bool(scanner.heuristics), "yara": bool(scanner.yara_enabled),
        "clamav": bool(scanner.clamav_enabled), "workers": int(args.workers),
    }
    try:
        store.record_scan(result, source="cli scan")
    except Exception as e:
        print(f"(history record failed: {e})", file=sys.stderr)
    report = build_report(result, feed_stats)
    if getattr(args, "json", False):
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(render_text(report))

    out_dir = Path(args.output_dir) if args.output_dir else reports_dir(_data_dir(args))
    stamp = time.strftime("%Y%m%d-%H%M%S")
    formats = {f.strip().lower() for f in (args.format or "txt,html,json").split(",")}
    written = []
    if "json" in formats:
        written.append(write_json_report(report, out_dir / f"azul-report-{stamp}.json"))
    if "html" in formats:
        p = out_dir / f"azul-report-{stamp}.html"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(render_html(report), encoding="utf-8")
        written.append(p)
    if "txt" in formats:
        p = out_dir / f"azul-report-{stamp}.txt"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(render_text(report), encoding="utf-8")
        written.append(p)
    for p in written:
        print(f"Report written: {p}")
    if getattr(args, "redacted_support", False):
        red, preview = redact_report(report)
        for line in preview:
            print(f"  [support] {line}")
        sp_txt = out_dir / f"azul-support-{stamp}.txt"
        sp_txt.parent.mkdir(parents=True, exist_ok=True)
        sp_txt.write_text(
            "REDACTED SUPPORT REPORT (paths shortened, hashes truncated)\n\n"
            + render_text(red), encoding="utf-8")
        sp_json = write_json_report(red, out_dir / f"azul-support-{stamp}.json")
        print(f"Redacted support report written: {sp_txt}")
        print(f"Redacted support report written: {sp_json}")
    if getattr(result, "status", "complete") == "cancelled":
        return 130
    if getattr(result, "status", "complete") == "failed":
        return 1
    if args.fail_on_threat and result.threats:
        return 2
    return 0


def cmd_scan(args) -> int:
    paths = args.paths or _default_roots()
    print(f"AZUL v{__version__} scanning: {', '.join(str(p) for p in paths)}")
    return _do_scan(args, paths)


def cmd_check_file(args) -> int:
    store = _store(args)
    path = Path(args.path)
    if not path.is_file():
        print(f"Not a file: {path}", file=sys.stderr)
        return 1
    hashes = hash_file(path)
    print(f"File: {path} ({path.stat().st_size} bytes)")
    for k in ("md5", "sha1", "sha256"):
        print(f"  {k:<7} {hashes[k]}")
    local = store.match_hashes(hashes["md5"], hashes["sha1"], hashes["sha256"])
    if local:
        for ioc in local:
            print(f"LOCAL MATCH: {ioc.family} ({ioc.threat_type}, confidence {ioc.confidence}%, source {ioc.source})")
    else:
        print(f"Local DB: no match ({store.stats()['total_iocs']} indicators; last feed: {store.last_feed_at or 'never'}).")
    if args.online:
        client = _client(args)
        found = []
        for label, fn in (("MalwareBazaar get_info", lambda: client.malwarebazaar_get_info(hashes["sha256"])),
                          ("ThreatFox search_hash", lambda: client.threatfox_search_hash(hashes["sha256"])),
                          ("URLhaus payload", lambda: client.urlhaus_payload(hashes["sha256"]))):
            try:
                recs = fn()
                if recs:
                    print(f"{label}: {len(recs)} record(s)")
                    found.extend(recs)
            except Exception as e:
                print(f"{label}: ERROR {e}", file=sys.stderr)
        if not found:
            print("Online: no abuse.ch record for this hash (hash-only lookup; file was not uploaded).")
    return 0


def _classify_indicator(term: str) -> str:
    t = term.strip().lower()
    if re.fullmatch(r"[0-9a-f]{32}", t):
        return "md5"
    if re.fullmatch(r"[0-9a-f]{40}", t):
        return "sha1"
    if re.fullmatch(r"[0-9a-f]{64}", t):
        return "sha256"
    if "://" in t:
        return "url"
    try:
        ipaddress.ip_address(t)
        return "ip"
    except ValueError:
        pass
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}:\d+", t):
        return "ip_port"
    return "domain"


def cmd_lookup(args) -> int:
    store = _store(args)
    term = args.indicator
    itype = _classify_indicator(term)
    print(f"Indicator: {term}  (type: {itype})")
    local: list = []
    if itype in ("md5", "sha1", "sha256"):
        local = store.get_ioc(itype, term)
    elif itype == "ip":
        local = store.match_ip(term)
    elif itype == "ip_port":
        ip, _, port = term.partition(":")
        local = store.match_ip(ip, int(port) if port.isdigit() else None)
    elif itype == "url":
        local = store.match_url(term)
    else:
        local = store.match_domain(term)
    if local:
        for ioc in local:
            print(f"LOCAL MATCH: {ioc.ioc_type}={ioc.value} malware={ioc.family} "
                  f"threat={ioc.threat_type} confidence={ioc.confidence}% source={ioc.source} "
                  f"first_seen={ioc.first_seen} ref={ioc.reference or '-'}")
    else:
        print(f"Local DB: no match ({store.stats()['total_iocs']} indicators).")
    if args.online:
        client = _client(args)
        if itype in ("md5", "sha1", "sha256"):
            calls = [("ThreatFox search_hash", lambda: client.threatfox_search_hash(term)),
                     ("MalwareBazaar get_info", lambda: client.malwarebazaar_get_info(term)),
                     ("URLhaus payload", lambda: client.urlhaus_payload(term))]
        elif itype == "url":
            calls = [("ThreatFox search_ioc", lambda: client.threatfox_search_ioc(term)),
                     ("URLhaus url", lambda: client.urlhaus_url(term))]
        else:
            host = term.partition(":")[0]
            calls = [("ThreatFox search_ioc", lambda: client.threatfox_search_ioc(term))]
            if itype in ("domain", "ip"):
                calls.append(("URLhaus host", lambda: client.urlhaus_host(host)))
        recs = []
        for label, fn in calls:
            try:
                recs.extend(fn())
            except Exception as e:
                print(f"  {label}: ERROR {e}", file=sys.stderr)
        if recs:
            print(f"ONLINE: {len(recs)} record(s)")
            for ioc in recs[:20]:
                print(f"  {ioc.source}: {ioc.ioc_type}={ioc.value} malware={ioc.family} "
                      f"threat={ioc.threat_type} confidence={ioc.confidence}% ref={ioc.reference or '-'}")
        else:
            print("ONLINE: no abuse.ch record found.")
    return 0


def cmd_monitor(args) -> int:
    paths = args.paths or _default_roots()
    store = _store(args)
    client_holder = {}

    def do_feed():
        client = client_holder.get("c") or _client(args)
        client_holder["c"] = client
        summary = refresh_feed(client, store, threatfox_days=args.feed_days,
                               mb_hours=args.feed_hours, urlhaus_limit=args.urlhaus_limit,
                               progress_cb=lambda m: print(f"[feed] {m}", flush=True))
        _print_feed_summary(summary)

    if not args.offline:
        try:
            do_feed()
        except Exception as e:
            print(f"Initial feed update failed ({e}); monitoring with local DB.", file=sys.stderr)
    from . import engines as _engines
    import threading as _threading
    stop_event = _threading.Event()
    from .notify import Notifier
    notifier = Notifier(on_quit=lambda: stop_event.set(),
                        log_cb=lambda m: print(m, flush=True))

    def _alert(t):
        print(f"\n!!! [{severity_label(t.severity, heuristic=(t.source == 'heuristic'))}] {t.title}\n    {t.indicator} malware={t.malware} "
              f"score={t.score}\n    impact: {t.impact}", flush=True)
        if not args.no_notify:
            notifier.notify(f"[{severity_label(t.severity, heuristic=(t.source == 'heuristic'))}] {t.malware or 'Threat'} detected",
                            f"{t.indicator}\n{t.title}", t.severity)

    scanner = Scanner(store)
    scanner.check_persistence = not args.no_persistence
    scanner.heuristics = not args.no_heuristics
    scanner.yara_enabled = (not args.no_yara) and _engines.YARA_AVAILABLE
    scanner.yara_dirs = [args.yara_rules] if args.yara_rules else None
    monitor = Monitor(
        paths, store, scanner,
        poll_interval=args.interval, process_interval=args.process_interval,
        feed_interval=args.feed_interval, content_scan=args.content_scan,
        realtime=not args.no_realtime,
        feed_refresh_cb=(None if args.offline else do_feed),
        on_alert=_alert,
        on_log=lambda m: print(m, flush=True),
    )
    print(f"Monitoring {', '.join(str(p) for p in paths)} — Ctrl+C to stop.")
    print(f"  poll {args.interval}s | processes/network {args.process_interval}s | "
          f"feed {args.feed_interval}s | feed indicators: {store.stats()['total_iocs']}")
    import signal as _signal
    # stop_event created above (shared with the notifier's tray Quit item)

    def _on_signal(signum, frame):
        stop_event.set()

    for sig in (getattr(_signal, "SIGINT", None), getattr(_signal, "SIGTERM", None),
                getattr(_signal, "SIGBREAK", None)):
        if sig is not None:
            try:
                _signal.signal(sig, _on_signal)
            except (ValueError, OSError):
                pass  # not main thread etc.; KeyboardInterrupt fallback below
    monitor.start()
    for _ in range(20):  # watcher mode settles after the baseline poll
        if monitor.watcher_mode != "pending":
            break
        time.sleep(0.1)
    print(f"  watcher: {monitor.watcher_mode}")
    try:
        while not stop_event.wait(0.5):
            pass
    except KeyboardInterrupt:
        pass
    finally:
        print("\nStopping monitor...")
        monitor.stop()
    print(f"Monitor alerts: {len(monitor.alerts)}")
    if monitor.alerts:
        out_dir = Path(args.output_dir) if args.output_dir else reports_dir(_data_dir(args))
        from .models import ScanResult
        res = ScanResult(started_at=monitor.alerts[0].detected_at, threats=list(monitor.alerts))
        report = build_report(res, store.stats())
        stamp = time.strftime("%Y%m%d-%H%M%S")
        p = write_json_report(report, out_dir / f"azul-monitor-{stamp}.json")
        print(f"Alert report: {p}")
    return 0


def cmd_history(args) -> int:
    store = _store(args)
    if getattr(args, "clear", False):
        st = store.detection_stats()
        if not args.yes:
            try:
                ans = input(f"Delete all history ({st['total_scans']} scans, "
                            f"{st['total_detections']} detections)? [y/N] ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                ans = ""
            if ans not in ("y", "yes"):
                print("Aborted — nothing deleted.")
                return 0
        counts = store.clear_history()
        print(f"Cleared history: {counts['scans']} scan(s), {counts['detections']} detection(s) deleted.")
        return 0
    if args.json:
        print(json.dumps({"stats": store.detection_stats(), "scans": store.list_scans(args.limit),
                          "detections": store.recent_detections(args.limit),
                          "changes": store.scan_changes()}, indent=2))
        return 0
    if getattr(args, "changes", False):
        ch = store.scan_changes()
        if ch["current_scan_id"] is None:
            print("No scans recorded yet.")
        elif not ch["equivalent"]:
            print(f"Changes since last scan: no previous equivalent scan (same roots) "
                  f"for scan #{ch['current_scan_id']}.")
            for label in ("new", "recurring"):
                for it in ch[label]:
                    print(f"  {label.upper():<10} [{it['severity']}] {it['kind']} "
                          f"{it['malware'] or '?'} :: {it['indicator']}")
        else:
            print(f"Changes since last scan (#{ch['previous_scan_id']} -> #{ch['current_scan_id']}): "
                  f"{len(ch['new'])} new, {len(ch['recurring'])} recurring, "
                  f"{len(ch['resolved'])} resolved, {len(ch['unchecked'])} unchecked")
            for label in ("new", "recurring", "resolved", "unchecked"):
                for it in ch[label]:
                    print(f"  {label.upper():<10} [{it['severity']}] {it['kind']} "
                          f"{it['malware'] or '?'} :: {it['path'] or it['indicator']}")
        return 0
    st = store.detection_stats()
    print(f"Scans recorded: {st['total_scans']}  Detections: {st['total_detections']} "
          f"(last 30d: {st['detections_last_30d']}, by severity: {st['by_severity']})")
    if st["top_malware_detected"]:
        print("Top detected malware: " + ", ".join(
            f"{m['name']} ({m['count']})" for m in st["top_malware_detected"]))
    print("\nRecent scans:")
    for s in store.list_scans(args.limit):
        print(f"  #{s['id']} [{s['finished_at'] or s['started_at']}] {s['source']} "
              f"files={s['files_scanned']} proc={s['processes_scanned']} "
              f"threats={s['threats_total']} (H{s['threats_high']}/M{s['threats_medium']}/L{s['threats_low']}) "
              f"{s['duration_seconds']}s status={(s.get('status') or 'complete').upper()} "
              f"roots={', '.join(json.loads(s['roots'] or '[]'))}")
    print("\nRecent detections:")
    for d in store.recent_detections(args.limit):
        print(f"  [{d['detected_at']}] [{severity_label(d['severity'] or 'low', heuristic=(d.get('source') == 'heuristic'))}] {d['kind']} "
              f"{d['malware'] or '?'} :: {d['indicator']}")
    return 0


def cmd_quarantine(args) -> int:
    qdir = Path(args.quarantine_dir)
    if getattr(args, "list_entries", False):
        from .scanner import list_quarantine_entries
        entries = list_quarantine_entries(qdir)
        if not entries:
            print(f"(quarantine is empty: {qdir})")
        for e in entries:
            print(f"{e.get('quarantined_at', '?')}  sha256={e.get('sha256', '?')[:16]}…  "
                  f"{'<missing>' if not e.get('exists') else ''}\n"
                  f"  from: {e.get('original_path')}\n  to:   {e.get('quarantined_path')}")
        return 0
    if args.restore:
        out = restore_quarantined(args.path)
        print(f"Restored to {out}")
        return 0
    meta = quarantine_file(args.path, qdir)
    print(f"Quarantined:\n  from: {meta['original_path']}\n  to:   {meta['quarantined_path']}\n  sha256: {meta['sha256']}")
    print("Restore later with: azul quarantine <quarantined-path> --restore")
    return 0


def cmd_deep_check(args) -> int:
    store = _store(args)
    client = _client(args)  # exits with guidance when no Auth-Key
    scanner = Scanner(store)
    scanner.online_client = client
    print(f"Deep-check preview: {len(args.paths)} file(s) will be looked up online.")
    print("  Sent per file: SHA-256 (exact lookup). If unknown and not validly signed, "
          "imphash/TLSH are also sent for fuzzy lookup. File contents are never uploaded.")
    total = 0
    had_error = False
    for pstr in args.paths:
        path = Path(pstr)
        if not path.is_file():
            print(f"Not a file: {path}", file=sys.stderr)
            had_error = True
            continue
        hashes = hash_file(path)
        print(f"\n{path}\n  sha256 {hashes['sha256']}")
        try:
            threats = scanner.deep_check_file(path, hashes, client=client, force=args.force)
        except Exception as e:
            print(f"  ERROR: {e}", file=sys.stderr)
            had_error = True
            continue
        if not threats:
            print("  no exact online record; no fuzzy match above threshold "
                  "(validly-signed files skip fuzzy by design).")
        for t in threats:
            print(f"  [{severity_label(t.severity, heuristic=(t.source == 'heuristic'))} score={t.score}] {t.kind}: {t.title}")
            print(f"      malware={t.malware or '?'} confidence={t.confidence}% source={t.source}")
            for n in t.notes:
                print(f"      note: {n}")
        total += len(threats)
    print(f"\nDeep-check complete: {total} finding(s) across {len(args.paths)} file(s).")
    return 1 if had_error else 0


def cmd_tray(args) -> int:
    from .tray import main as tray_main
    return tray_main(data_dir=_data_dir(args), api_key=getattr(args, "api_key", None),
                     paths=args.paths or None)


def cmd_daemon(args) -> int:
    from . import daemon as _daemon
    data_dir = _data_dir(args)
    if args.action == "status":
        running, pid = _daemon.daemon_status(data_dir)
        print(f"monitor daemon: {'RUNNING' if running else 'not running'}"
              + (f" (pid {pid})" if pid else "")
              + f"  pidfile={_daemon.pidfile_path(data_dir)}  log={_daemon.logfile_path(data_dir)}")
        return 0
    if args.action == "stop":
        ok, msg = _daemon.stop_daemon(data_dir)
        print(msg)
        return 0 if ok else 1
    paths = args.paths or _default_roots()
    try:
        pid, log = _daemon.start_daemon(paths, data_dir)
    except RuntimeError as e:
        print(str(e))
        return 1
    print(f"monitor daemon started (pid {pid}) watching: {', '.join(map(str, paths))}")
    print(f"  log: {log}\n  stop with: azul daemon stop")
    return 0


def cmd_service(args) -> int:
    from . import service as _service
    return _service.main(["azul-service", args.action])


def cmd_update(args) -> int:
    from . import __version__ as _ver
    from . import updater, runtime as _runtime
    data_dir = _data_dir(args)
    info, latest, err = updater.check_for_update(_ver, data_dir, force=True)
    if err and not info:
        print(f"Update check failed: {err}", file=sys.stderr)
        return 1
    if not info:
        print(f"AZUL {_ver} is up to date." + (f" (latest release: {latest})" if latest else ""))
        return 0
    print(f"Update available: AZUL {_ver} -> {info.version} ({info.name})")
    print(f"  {info.html_url}")
    if args.check:
        return 0
    if not args.apply:
        try:
            ans = input("Download and install now? [y/N] ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            ans = ""
        if ans not in ("y", "yes"):
            print("Skipped. Re-run with --apply to install, or `azul update` later.")
            return 0

    installed = updater.is_installed()
    mode = "portable" if args.portable else ("setup" if installed else "portable")
    if mode == "portable" and not _runtime.is_frozen():
        print("Portable self-replace needs the frozen AZUL.exe; "
              "use the Setup installer instead (re-run without --portable).", file=sys.stderr)
        return 1

    import tempfile as _tf
    tmpdir = Path(_tf.mkdtemp(prefix="azul-update-"))
    try:
        sums = updater.fetch_sums(info)
    except Exception as e:
        print(f"Could not fetch release checksums: {e}", file=sys.stderr)
        return 1

    def grab(asset_name):
        asset = info.assets.get(asset_name)
        if not asset:
            raise RuntimeError(f"release has no {asset_name} asset")
        dest = tmpdir / asset_name
        print(f"Downloading {asset_name} ({asset['size'] / 1e6:.1f} MB)…")
        sha = updater.download_asset(
            asset["url"], dest,
            progress_cb=lambda d, t: print(f"\r  {d / 1e6:.1f} MB" + (f" / {t / 1e6:.1f} MB" if t else ""), end="", flush=True))
        print()
        expected = sums.get(asset_name)
        if expected and sha.lower() != expected.lower():
            raise RuntimeError(f"checksum mismatch for {asset_name} — aborting install")
        print(f"  verified SHA-256 ✓")
        return dest

    try:
        if mode == "setup":
            setup_path = grab("AZUL-Setup.exe")
            print("Launching installer (elevated, silent in-place upgrade)… "
                  "approve the UAC prompt if shown. AZUL will restart via the installer finish page.")
            ok = updater.launch_setup_installer(setup_path)
            print("Installer launched." if ok else "Installer launch FAILED.")
            return 0 if ok else 1
        # portable self-replace (frozen exe only)
        main_new = grab("AZUL.exe")
        targets = updater.portable_targets()
        new_files = {main_new: targets["AZUL.exe"]}
        if targets["AZUL-CLI.exe"].exists():
            new_files[grab("AZUL-CLI.exe")] = targets["AZUL-CLI.exe"]
        script = updater.portable_replace(new_files, os.getpid(), targets["AZUL.exe"])
        print(f"Update staged ({script}). AZUL will close now, replace its exe, and relaunch.")
        return 0
    except Exception as e:
        print(f"Update failed: {e}", file=sys.stderr)
        return 1


def cmd_gui(args) -> int:
    from .ui import main as gui_main
    return gui_main(data_dir=_data_dir(args), api_key=getattr(args, "api_key", None),
                    start_minimized=bool(getattr(args, "background", False)))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="azul", description="AZUL — abuse.ch threat-intelligence malware scanner")
    p.add_argument("--api-key", default=None, help="abuse.ch Auth-Key (prefer ABUSECH_API_KEY env or .env)")
    p.add_argument("--data-dir", default=None, help=f"data directory (default: {default_data_dir()})")
    p.add_argument("--insecure-ssl", action="store_true", help="disable TLS verification (NOT recommended)")
    p.add_argument("--background", action="store_true",
                   help="start the GUI minimized to the system tray (used by autostart)")
    p.add_argument("--version", action="version", version=f"AZUL {__version__}")
    sub = p.add_subparsers(dest="command")

    def common(sp):
        sp.add_argument("--api-key", default=argparse.SUPPRESS)
        sp.add_argument("--data-dir", default=argparse.SUPPRESS)
        sp.add_argument("--insecure-ssl", action="store_true", default=argparse.SUPPRESS)

    sp = sub.add_parser("scan", help="scan files/processes/network against the feed")
    common(sp)
    sp.add_argument("paths", nargs="*", help="files/dirs to scan (default: Downloads, Desktop, Documents)")
    sp.add_argument("--offline", action="store_true", help="do not update the feed; use local DB only")
    sp.add_argument("--local-only", action="store_true",
                    help="local-only preset: offline + no deep online checks (identifiers stay on this PC)")
    sp.add_argument("--redacted-support", action="store_true",
                    help="also write a redacted support report (shortened paths, truncated hashes) and print a preview")
    sp.add_argument("--feed-days", type=int, default=7, help="ThreatFox lookback days (1-7)")
    sp.add_argument("--feed-hours", type=int, default=48, help="MalwareBazaar lookback hours (1-168)")
    sp.add_argument("--urlhaus-limit", type=int, default=1000)
    sp.add_argument("--no-fplist", action="store_true", help="skip false-positive list update")
    sp.add_argument("--no-processes", action="store_true")
    sp.add_argument("--no-network", action="store_true")
    sp.add_argument("--content-scan", action="store_true", help="also extract URLs/IPs/domains from text files")
    sp.add_argument("--max-size-mb", type=float, default=512, help="skip files larger than this (0 = unlimited)")
    sp.add_argument("--extensions", default=None, help="comma list, e.g. exe,dll,ps1 (default: all files)")
    sp.add_argument("--output-dir", default=None,
                    help="report output directory (default: ~/.azul/reports)")
    sp.add_argument("--format", default="txt,html,json")
    sp.add_argument("--fail-on-threat", action="store_true", help="exit code 2 when threats found (for scripts/CI)")
    sp.add_argument("--no-persistence", action="store_true", help="skip autostart/persistence hunting")
    sp.add_argument("--no-heuristics", action="store_true", help="skip unsigned-executable heuristic")
    sp.add_argument("--no-yara", action="store_true", help="disable YARA (auto-on when yara-python installed)")
    sp.add_argument("--yara-rules", default=None, help="extra YARA rules file/dir (default: bundled rules/ + ~/.azul/rules)")
    sp.add_argument("--clamav", action="store_true", help="also run clamscan if installed (secondary engine)")
    sp.add_argument("--clamav-path", default=None, help="explicit clamscan binary path")
    sp.add_argument("--workers", type=int, default=4, help="parallel hashing workers (1 = sequential)")
    sp.add_argument("--deep-online", action="store_true",
                    help="deep-check unknown PEs online (exact hash + imphash/TLSH fuzzy; needs Auth-Key, results cached 30d)")
    sp.add_argument("--deep-max", type=int, default=100, help="max unknown PEs to deep-check per scan")
    sp.add_argument("--json", action="store_true", help="print the JSON report to stdout (files still written per --format)")
    sp.set_defaults(func=cmd_scan)

    sp = sub.add_parser("feed", help="update / inspect the local threat-intel DB")
    common(sp)
    sp.add_argument("--days", type=int, default=7)
    sp.add_argument("--hours", type=int, default=48)
    sp.add_argument("--urlhaus-limit", type=int, default=1000)
    sp.add_argument("--no-fplist", action="store_true")
    sp.add_argument("--stats", action="store_true", help="print DB statistics as JSON and exit")
    sp.add_argument("--import-json", default=None, help="import ThreatFox-shaped JSON (air-gapped/demo use)")
    sp.add_argument("--save-key", default=None, metavar="KEY", help="save Auth-Key to <data-dir>/config.json and exit")
    sp.add_argument("--forget-key", action="store_true", help="delete the saved Auth-Key from <data-dir>/config.json and exit")
    sp.set_defaults(func=cmd_feed)

    sp = sub.add_parser("check-file", help="hash one file and match it (local DB, optionally online)")
    common(sp)
    sp.add_argument("path")
    sp.add_argument("--online", action="store_true", help="query MalwareBazaar/ThreatFox/URLhaus by hash (hash only is sent)")
    sp.set_defaults(func=cmd_check_file)

    sp = sub.add_parser("lookup", help="look up a hash/IP/domain/URL indicator")
    common(sp)
    sp.add_argument("indicator")
    sp.add_argument("--online", action="store_true")
    sp.set_defaults(func=cmd_lookup)

    sp = sub.add_parser("monitor", help="continuous monitoring: watch dirs, processes, network + feed")
    common(sp)
    sp.add_argument("paths", nargs="*")
    sp.add_argument("--offline", action="store_true")
    sp.add_argument("--feed-days", type=int, default=7)
    sp.add_argument("--feed-hours", type=int, default=48)
    sp.add_argument("--urlhaus-limit", type=int, default=1000)
    sp.add_argument("--interval", type=float, default=10, help="directory poll seconds")
    sp.add_argument("--process-interval", type=float, default=60)
    sp.add_argument("--feed-interval", type=float, default=3600)
    sp.add_argument("--content-scan", action="store_true")
    sp.add_argument("--no-realtime", action="store_true",
                    help="use snapshot polling instead of OS real-time watching (Win: ReadDirectoryChangesW, Linux: inotify)")
    sp.add_argument("--no-notify", action="store_true", help="disable desktop notifications for monitor alerts")
    sp.add_argument("--no-persistence", action="store_true", help="skip periodic persistence checks")
    sp.add_argument("--no-heuristics", action="store_true")
    sp.add_argument("--no-yara", action="store_true")
    sp.add_argument("--yara-rules", default=None)
    sp.add_argument("--output-dir", default=None,
                    help="report output directory (default: ~/.azul/reports)")
    sp.set_defaults(func=cmd_monitor)

    sp = sub.add_parser("quarantine", help="move a file to quarantine (explicit action; AZUL never deletes)")
    common(sp)
    sp.add_argument("path")
    sp.add_argument("--quarantine-dir", default=str(Path.home() / ".azul" / "quarantine"))
    sp.add_argument("--restore", action="store_true")
    sp.add_argument("--list", dest="list_entries", action="store_true", help="list quarantined files and exit")
    sp.set_defaults(func=cmd_quarantine)

    sp = sub.add_parser("history", help="show recorded scan history + recent detections")
    common(sp)
    sp.add_argument("--limit", type=int, default=20)
    sp.add_argument("--json", action="store_true")
    sp.add_argument("--changes", action="store_true",
                    help="show new/recurring/resolved/unchecked findings vs the previous equivalent scan")
    sp.add_argument("--clear", action="store_true", help="delete all recorded scan history + detections")
    sp.add_argument("--yes", action="store_true", help="skip the clear confirmation prompt")
    sp.set_defaults(func=cmd_history)

    sp = sub.add_parser("deep-check", help="online exact + fuzzy (imphash/TLSH) check of file(s)")
    common(sp)
    sp.add_argument("paths", nargs="+")
    sp.add_argument("--force", action="store_true", help="ignore the 30-day deep-check cache")
    sp.set_defaults(func=cmd_deep_check)

    sp = sub.add_parser("tray", help="run in the system tray (optional: pip install 'azul-av[tray]')")
    common(sp)
    sp.add_argument("paths", nargs="*", help="paths to monitor (default: Downloads/Desktop/Documents)")
    sp.set_defaults(func=cmd_tray)

    sp = sub.add_parser("daemon", help="background monitor daemon: start|stop|status")
    common(sp)
    sp.add_argument("action", choices=["start", "stop", "status"])
    sp.add_argument("paths", nargs="*")
    sp.set_defaults(func=cmd_daemon)

    sp = sub.add_parser("service", help="Windows service mode (optional: pip install 'azul-av[service]', elevated prompt)")
    common(sp)
    sp.add_argument("action", choices=["install", "start", "stop", "remove", "status"])
    sp.set_defaults(func=cmd_service)

    sp = sub.add_parser("update", help="check GitHub for the latest AZUL release and optionally install it")
    common(sp)
    sp.add_argument("--check", action="store_true", help="only report whether an update exists")
    sp.add_argument("--apply", action="store_true", help="download + install without prompting")
    sp.add_argument("--portable", action="store_true", help="replace the running exe(s) in place instead of using the Setup installer")
    sp.set_defaults(func=cmd_update)

    sp = sub.add_parser("gui", help="launch the AZUL desktop interface")
    common(sp)
    sp.set_defaults(func=cmd_gui)
    return p


def main(argv=None) -> int:
    # Emoji labels (🔴🟡🟢🟠🔵) must never crash on legacy cp1252 consoles/pipes
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="backslashreplace")
        except Exception:
            pass
    parser = build_parser()
    args = parser.parse_args(argv)
    # subparser SUPPRESS defaults mean flags must be honoured on the main
    # parser too; normalise missing attrs.
    for attr, default in (("insecure_ssl", False), ("api_key", None),
                          ("data_dir", None), ("background", False)):
        if not hasattr(args, attr):
            setattr(args, attr, default)
    if getattr(args, "background", False) and getattr(args, "command", None) in (None, "gui"):
        from .ui import main as gui_main
        return gui_main(data_dir=_data_dir(args), api_key=args.api_key, start_minimized=True)
    if not getattr(args, "command", None):
        parser.print_help()
        return 2
    try:
        return args.func(args)
    except AbuseChError as e:
        print(f"abuse.ch API error: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
