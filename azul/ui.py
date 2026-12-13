"""AZUL desktop interface (Tkinter, standard library only).

Layout:
  header  — AZUL title, feed status pill
  left    — Auth-Key, scan paths, options, action buttons
  centre  — stat cards + threats table
  bottom  — selected-threat detail (impact / remediation) + activity log

All long-running work runs on worker threads; results return to the Tk
thread through a queue polled with `after()`.
"""
from __future__ import annotations

import queue
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from . import __version__
from .abusech import AbuseChClient
from .config import db_path, mask_key, resolve_api_key, save_api_key
from .feed import refresh_feed
from .models import Threat, utcnow_iso
from .monitor import Monitor
from .report import build_report, render_html, render_text, write_json_report
from .scanner import Scanner, quarantine_file
from .store import IOCStore

SEV_COLORS = {"high": "#f8d7da", "medium": "#fff3cd", "low": "#e2efda"}


class AzulApp:
    def __init__(self, root: tk.Tk, data_dir=None, api_key=None):
        self.root = root
        self.data_dir = Path(data_dir) if data_dir else None
        from .config import default_data_dir
        self.data_dir = self.data_dir or default_data_dir()
        self.store = IOCStore(db_path(self.data_dir))
        self.q: queue.Queue = queue.Queue()
        self.cancel = threading.Event()
        self.scanner = Scanner(self.store, cancel=self.cancel, log_cb=lambda m: self.q.put(("log", m)))
        self.monitor: Monitor | None = None
        self._threats: list[Threat] = []
        self._busy = False

        root.title(f"AZUL v{__version__} — abuse.ch malware scanner")
        root.geometry("1180x760")
        root.minsize(900, 560)
        self._build()
        self._refresh_stats()
        self.root.after(120, self._poll_queue)
        root.protocol("WM_DELETE_WINDOW", self._on_close)

    # -- layout ---------------------------------------------------------------
    def _build(self):
        root = self.root
        header = ttk.Frame(root, padding=(12, 8))
        header.pack(fill="x")
        ttk.Label(header, text="AZUL", font=("Segoe UI", 22, "bold")).pack(side="left")
        ttk.Label(header, text="  abuse.ch threat-intelligence scanner",
                  font=("Segoe UI", 10), foreground="#52606d").pack(side="left")
        self.status_var = tk.StringVar(value="")
        ttk.Label(header, textvariable=self.status_var, font=("Segoe UI", 9),
                  foreground="#1d4ed8").pack(side="right")

        body = ttk.PanedWindow(root, orient="horizontal")
        body.pack(fill="both", expand=True, padx=8, pady=4)

        left = ttk.LabelFrame(body, text="Scan setup", padding=10)
        body.add(left, weight=1)
        right = ttk.Frame(body)
        body.add(right, weight=3)

        ttk.Label(left, text="abuse.ch Auth-Key").pack(anchor="w")
        key_row = ttk.Frame(left)
        key_row.pack(fill="x", pady=(2, 6))
        self.key_var = tk.StringVar(value=resolve_api_key(None, self.data_dir))
        self.key_entry = ttk.Entry(key_row, textvariable=self.key_var, show="*")
        self.key_entry.pack(side="left", fill="x", expand=True)
        self.show_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(key_row, text="show", variable=self.show_var,
                        command=lambda: self.key_entry.config(show="" if self.show_var.get() else "*")).pack(side="left")
        self.remember_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(left, text="remember key on this machine", variable=self.remember_var).pack(anchor="w")
        ttk.Label(left, text="Get a free key: https://auth.abuse.ch/", foreground="#52606d").pack(anchor="w", pady=(0, 8))

        ttk.Label(left, text="Paths to scan").pack(anchor="w")
        self.paths_list = tk.Listbox(left, height=7, selectmode="extended")
        self.paths_list.pack(fill="x", pady=(2, 4))
        for p in self._default_paths():
            self.paths_list.insert("end", str(p))
        prow = ttk.Frame(left)
        prow.pack(fill="x")
        ttk.Button(prow, text="Add path…", command=self._add_path).pack(side="left")
        ttk.Button(prow, text="Remove", command=self._remove_path).pack(side="left", padx=4)
        ttk.Button(prow, text="Clear", command=lambda: self.paths_list.delete(0, "end")).pack(side="left")

        self.opt_feed = tk.BooleanVar(value=True)
        self.opt_proc = tk.BooleanVar(value=True)
        self.opt_net = tk.BooleanVar(value=True)
        self.opt_content = tk.BooleanVar(value=False)
        for var, label in ((self.opt_feed, "update feed before scan"),
                           (self.opt_proc, "scan running processes"),
                           (self.opt_net, "check network connections"),
                           (self.opt_content, "scan text-file content for IoCs")):
            ttk.Checkbutton(left, text=label, variable=var).pack(anchor="w", pady=(6, 0))

        self.scan_btn = ttk.Button(left, text="▶  Scan now", command=self._on_scan)
        self.scan_btn.pack(fill="x", pady=(14, 4))
        self.cancel_btn = ttk.Button(left, text="■  Cancel", command=self._on_cancel, state="disabled")
        self.cancel_btn.pack(fill="x")
        self.feed_btn = ttk.Button(left, text="Update threat feed", command=self._on_feed)
        self.feed_btn.pack(fill="x", pady=(4, 0))
        self.monitor_btn = ttk.Button(left, text="Start continuous monitoring",
                                      command=self._on_monitor_toggle)
        self.monitor_btn.pack(fill="x", pady=(4, 0))
        self.export_btn = ttk.Button(left, text="Export report (HTML/JSON/TXT)", command=self._on_export)
        self.export_btn.pack(fill="x", pady=(4, 0))
        self.quar_btn = ttk.Button(left, text="Quarantine selected file…", command=self._on_quarantine)
        self.quar_btn.pack(fill="x", pady=(4, 0))

        self.progress = ttk.Progressbar(left, mode="indeterminate")
        self.progress.pack(fill="x", pady=(12, 0))
        ttk.Label(left, text="AZUL never deletes files automatically.\nQuarantine is always an explicit action.",
                  foreground="#52606d", justify="left").pack(anchor="w", pady=(8, 0))

        cards = ttk.Frame(right)
        cards.pack(fill="x")
        self.card_vars = {}
        for key, label in (("total_iocs", "feed indicators"), ("files", "files scanned"),
                           ("threats", "threats"), ("high", "high"), ("medium", "medium"), ("low", "low")):
            f = ttk.LabelFrame(cards, text=label, padding=6)
            f.pack(side="left", expand=True, fill="x", padx=3)
            v = tk.StringVar(value="—")
            ttk.Label(f, textvariable=v, font=("Segoe UI", 16, "bold")).pack()
            self.card_vars[key] = v

        cols = ("severity", "malware", "type", "indicator", "confidence")
        self.tree = ttk.Treeview(right, columns=cols, show="headings", height=12)
        for col, w in (("severity", 80), ("malware", 170), ("type", 130), ("indicator", 380), ("confidence", 90)):
            self.tree.heading(col, text=col.capitalize())
            self.tree.column(col, width=w)
        self.tree.tag_configure("high", background=SEV_COLORS["high"])
        self.tree.tag_configure("medium", background=SEV_COLORS["medium"])
        self.tree.tag_configure("low", background=SEV_COLORS["low"])
        sb = ttk.Scrollbar(right, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(fill="both", expand=True, pady=(8, 0))
        self.tree.bind("<<TreeviewSelect>>", self._on_select)

        ttk.Label(right, text="Selected threat — impact & remediation").pack(anchor="w", pady=(6, 0))
        self.detail = tk.Text(right, height=7, wrap="word", state="disabled",
                              font=("Segoe UI", 9))
        self.detail.pack(fill="x")
        ttk.Label(right, text="Activity log").pack(anchor="w", pady=(6, 0))
        self.log = tk.Text(right, height=7, wrap="word", state="disabled", font=("Consolas", 9))
        self.log.pack(fill="both", expand=True, pady=(0, 6))

    def _default_paths(self):
        home = Path.home()
        return [home / d for d in ("Downloads", "Desktop", "Documents") if (home / d).exists()] or [Path.cwd()]

    # -- helpers ---------------------------------------------------------------
    def _paths(self) -> list:
        return [self.paths_list.get(i) for i in self.paths_list.curselection()] or \
               [self.paths_list.get(i) for i in range(self.paths_list.size())]

    def _log(self, msg):
        self.log.config(state="normal")
        self.log.insert("end", f"{msg}\n")
        self.log.see("end")
        self.log.config(state="disabled")

    def _refresh_stats(self, result=None):
        st = self.store.stats()
        self.card_vars["total_iocs"].set(str(st["total_iocs"]))
        if result is not None:
            self.card_vars["files"].set(str(result.files_scanned + result.files_cached))
            by = result.threats_by_severity()
            self.card_vars["threats"].set(str(len(result.threats)))
            self.card_vars["high"].set(str(by.get("high", 0)))
            self.card_vars["medium"].set(str(by.get("medium", 0)))
            self.card_vars["low"].set(str(by.get("low", 0)))
        self.status_var.set(
            f"feed: {st['total_iocs']} IoCs · updated {st['last_feed_at'] or 'never'}"
            f" · key {mask_key(self.key_var.get() or resolve_api_key(None, self.data_dir))}"
        )

    def _client(self) -> AbuseChClient:
        key = (self.key_var.get() or "").strip()
        if self.remember_var.get() and key:
            save_api_key(key, self.data_dir)
        return AbuseChClient(key)

    def _set_busy(self, busy: bool):
        self._busy = busy
        self.scan_btn.config(state="disabled" if busy else "normal")
        self.feed_btn.config(state="disabled" if busy else "normal")
        self.cancel_btn.config(state="normal" if busy else "disabled")
        if busy:
            self.progress.start(12)
        else:
            self.progress.stop()

    # -- actions ---------------------------------------------------------------
    def _add_path(self):
        p = filedialog.askdirectory() or filedialog.askopenfilename()
        if p and p not in [self.paths_list.get(i) for i in range(self.paths_list.size())]:
            self.paths_list.insert("end", p)

    def _remove_path(self):
        for i in reversed(self.paths_list.curselection()):
            self.paths_list.delete(i)

    def _on_cancel(self):
        self.cancel.set()
        self._log("Cancelling…")

    def _on_feed(self):
        if self._busy:
            return
        self._set_busy(True)

        def work():
            try:
                summary = refresh_feed(self._client(), self.store,
                                       progress_cb=lambda m: self.q.put(("log", m)))
                self.q.put(("feed_done", summary))
            except Exception as e:
                self.q.put(("error", f"Feed update failed: {e}"))

        threading.Thread(target=work, daemon=True).start()

    def _on_scan(self):
        if self._busy:
            return
        paths = self._paths()
        if not paths:
            messagebox.showwarning("AZUL", "Add at least one path to scan.")
            return
        self._set_busy(True)
        self.cancel.clear()
        self.tree.delete(*self.tree.get_children())
        self._threats = []
        update_feed = self.opt_feed.get()
        scan_proc, scan_net = self.opt_proc.get(), self.opt_net.get()
        content = self.opt_content.get()

        def work():
            try:
                if update_feed:
                    summary = refresh_feed(self._client(), self.store,
                                           progress_cb=lambda m: self.q.put(("log", m)))
                    for name, err in summary.get("errors", {}).items():
                        self.q.put(("log", f"[feed] {name}: ERROR {err}"))
                    self.q.put(("log", f"Feed ready: {summary.get('store', {}).get('total_iocs', '?')} indicators"))
                result = self.scanner.scan_paths(
                    paths, scan_processes_flag=scan_proc, scan_network_flag=scan_net,
                    content_scan=content)
                self.q.put(("scan_done", result))
            except Exception as e:
                self.q.put(("error", f"Scan failed: {e}"))

        threading.Thread(target=work, daemon=True).start()

    def _on_monitor_toggle(self):
        if self.monitor and self.monitor.running:
            self.monitor.stop()
            self.scanner.cancel = self.cancel  # restore scan-owned cancel event
            self.cancel.clear()
            self.monitor_btn.config(text="Start continuous monitoring")
            self._log("[monitor] stopped")
            return
        paths = self._paths()
        if not paths:
            messagebox.showwarning("AZUL", "Add at least one path to monitor.")
            return

        def feed_cb():
            refresh_feed(self._client(), self.store,
                         progress_cb=lambda m: self.q.put(("log", f"[feed] {m}")))

        self.monitor = Monitor(
            paths, self.store, self.scanner,
            poll_interval=10, process_interval=60, feed_interval=3600,
            content_scan=self.opt_content.get(),
            feed_refresh_cb=feed_cb if self.opt_feed.get() else None,
            on_alert=lambda t: self.q.put(("threat", t)),
            on_log=lambda m: self.q.put(("log", m)),
        )
        self.scanner.cancel = self.monitor._stop  # share stop event with monitor
        self.monitor.start()
        self.monitor_btn.config(text="Stop monitoring")
        self._log(f"[monitor] watching {', '.join(paths)} (poll 10s, feed 1h)")

    def _on_export(self):
        if not self._threats and not messagebox.askyesno(
                "AZUL", "No threats/scan loaded yet. Export an (empty) summary report anyway?"):
            return
        from .models import ScanResult
        res = ScanResult(roots=self._paths(), threats=list(self._threats))
        report = build_report(res, self.store.stats())
        out_dir = Path("reports")
        stamp = time.strftime("%Y%m%d-%H%M%S")
        paths = [write_json_report(report, out_dir / f"azul-report-{stamp}.json")]
        for name, content in ((f"azul-report-{stamp}.html", render_html(report)),
                              (f"azul-report-{stamp}.txt", render_text(report))):
            p = out_dir / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
            paths.append(p)
        self._log("Reports written: " + ", ".join(str(p) for p in paths))
        messagebox.showinfo("AZUL", "Reports written:\n" + "\n".join(str(p) for p in paths))

    def _on_quarantine(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showwarning("AZUL", "Select a file threat first.")
            return
        t = self._threats[int(sel[0])]
        if t.kind not in ("file_hash", "process_hash") or not t.path or not Path(t.path).exists():
            messagebox.showwarning("AZUL", "Only file/process detections with an existing path can be quarantined.")
            return
        if not messagebox.askyesno("AZUL", f"Quarantine this file?\n\n{t.path}\n\nIt will be moved (not deleted) and can be restored with `azul quarantine <path> --restore`."):
            return
        try:
            meta = quarantine_file(t.path, self.data_dir / "quarantine")
            self._log(f"Quarantined {meta['original_path']} -> {meta['quarantined_path']}")
            messagebox.showinfo("AZUL", f"Quarantined to:\n{meta['quarantined_path']}")
        except Exception as e:
            messagebox.showerror("AZUL", f"Quarantine failed: {e}")

    def _on_select(self, _event=None):
        sel = self.tree.selection()
        if not sel:
            return
        t = self._threats[int(sel[0])]
        txt = [f"{t.title}  [{t.severity.upper()} score={t.score}]",
               f"Malware: {t.malware or 'unknown'} · threat type: {t.threat_type or '?'} · confidence: {t.confidence}%",
               f"Indicator: {t.indicator}"]
        if t.path:
            txt.append(f"Path: {t.path}")
        if t.pid:
            txt.append(f"Process: {t.process_name or ''} (pid {t.pid})")
        if t.remote:
            txt.append(f"Remote: {t.remote}")
        if t.hashes.get("sha256"):
            txt.append(f"SHA-256: {t.hashes['sha256']}")
        txt += ["", "Impact:", t.impact, "", "Recommended actions:"]
        txt += [f"  - {r}" for r in t.remediation]
        txt += [f"\nNote: {n}" for n in t.notes]
        if t.reference:
            txt.append(f"\nReference: {t.reference}")
        self.detail.config(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("end", "\n".join(txt))
        self.detail.config(state="disabled")

    # -- queue pump --------------------------------------------------------------
    def _add_threat_row(self, t: Threat):
        idx = len(self._threats)
        self._threats.append(t)
        self.tree.insert("", "end", iid=str(idx), text=str(idx),
                         values=(t.severity.upper(), t.malware or "unknown", t.kind,
                                 t.indicator, f"{t.confidence}%"),
                         tags=(t.severity,))

    def _poll_queue(self):
        try:
            while True:
                kind, payload = self.q.get_nowait()
                if kind == "log":
                    self._log(str(payload))
                elif kind == "threat":
                    self._add_threat_row(payload)
                    self._log(f"!!! [{payload.severity.upper()}] {payload.title}: {payload.indicator}")
                    by = {"high": 0, "medium": 0, "low": 0}
                    for t in self._threats:
                        by[t.severity] = by.get(t.severity, 0) + 1
                    self.card_vars["threats"].set(str(len(self._threats)))
                    self.card_vars["high"].set(str(by.get("high", 0)))
                    self.card_vars["medium"].set(str(by.get("medium", 0)))
                    self.card_vars["low"].set(str(by.get("low", 0)))
                    self._refresh_stats()
                elif kind == "scan_done":
                    for t in payload.threats:
                        self._add_threat_row(t)
                    self._set_busy(False)
                    self._refresh_stats(payload)
                    self._log(f"Scan complete: {payload.files_scanned + payload.files_cached} files, "
                              f"{payload.processes_scanned} processes, {len(payload.threats)} threat(s) "
                              f"({payload.threats_by_severity()}) in {payload.duration_seconds:.1f}s")
                    if not payload.threats:
                        self._log("No matches against the current feed. (Clean ≠ guaranteed safe — see report caveats.)")
                elif kind == "feed_done":
                    self._set_busy(False)
                    self._refresh_stats()
                    for name, err in payload.get("errors", {}).items():
                        self._log(f"[feed] {name}: ERROR {err}")
                    self._log(f"Feed updated: {payload.get('store', {}).get('total_iocs', '?')} indicators")
                elif kind == "error":
                    self._set_busy(False)
                    self._log(str(payload))
                    messagebox.showerror("AZUL", str(payload))
        except queue.Empty:
            pass
        if self.root.winfo_exists():
            self.root.after(120, self._poll_queue)

    def _on_close(self):
        if self.monitor:
            self.monitor.stop(timeout=2)
        self.cancel.set()
        try:
            self.store.close()
        except Exception:
            pass
        self.root.destroy()


def main(data_dir=None, api_key=None) -> int:
    root = tk.Tk()
    try:
        app = AzulApp(root, data_dir=data_dir, api_key=api_key)
    except tk.TclError as e:
        print(f"Cannot start GUI (no display?): {e}\nUse the CLI instead:  azul scan --help")
        return 1
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
