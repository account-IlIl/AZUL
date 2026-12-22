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

import json
import os
import queue
import sys
import tempfile
import threading
import time
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from . import __version__, engines, updater
from . import autostart as _autostart
from . import tray as tray_mod
from .notify import Notifier
from .severity import severity_label, why_flagged
from .single_instance import AlreadyRunningError, SingleInstance
from .abusech import AbuseChClient
from .config import db_path, forget_api_key, mask_key, resolve_api_key, save_api_key
from .feed import refresh_feed
from .models import Threat, utcnow_iso
from .monitor import Monitor
from .report import (build_report, redact_report, render_html, render_text,
                     write_json_report)
from .scanner import (Scanner, hash_file, list_quarantine_entries, quarantine_file,
                      reconcile_quarantine, restore_quarantined, terminate_process)
from .store import IOCStore

# --- colour themes (dark is the default; toggle in the Scan setup panel) ---
DARK_PALETTE = {
    "bg": "#11151c", "panel": "#171c24", "raised": "#212a36", "field": "#0b0e13",
    "fg": "#e8ecf1", "muted": "#9aa7b8", "accent": "#2f7df6", "accent_soft": "#1d4ed8",
    "accent_text": "#7db3ff", "border": "#2e3947",
    "sev": {"high": ("#571f24", "#ffb3b3"), "medium": ("#5c430f", "#ffd97a"),
            "low": ("#274018", "#b7e39a")},
}
LIGHT_PALETTE = {
    "bg": "#eef1f5", "panel": "#f5f7fa", "raised": "#e3e8ef", "field": "#ffffff",
    "fg": "#17202b", "muted": "#52606d", "accent": "#2563eb", "accent_soft": "#1d4ed8",
    "accent_text": "#1d4ed8", "border": "#c3ccd6",
    "sev": {"high": ("#f8d7da", "#17202b"), "medium": ("#fff3cd", "#17202b"),
            "low": ("#e2efda", "#17202b")},
}
SEV_COLORS = {k: v[0] for k, v in LIGHT_PALETTE["sev"].items()}  # backwards-compatible alias

DISCORD_URL = "https://ox0n.cloud/"


class AzulApp:
    def __init__(self, root: tk.Tk, data_dir=None, api_key=None, start_minimized: bool = False):
        self.root = root
        self.data_dir = Path(data_dir) if data_dir else None
        from .config import default_data_dir
        self.data_dir = self.data_dir or default_data_dir()
        self._start_minimized_param = bool(start_minimized)
        self._single = SingleInstance(self.data_dir)
        if not self._single.acquire():
            raise AlreadyRunningError("AZUL GUI is already running")
        self._prefs = self._load_prefs()
        self._col_widths = self._load_column_widths()
        self.store = IOCStore(db_path(self.data_dir))
        self.q: queue.Queue = queue.Queue()
        self.cancel = threading.Event()
        self.scanner = Scanner(self.store, cancel=self.cancel, log_cb=lambda m: self.q.put(("log", m)))
        self.monitor: Monitor | None = None
        self._threats: list[Threat] = []
        self._busy = False
        self._last_scan_result = None
        self._last_scan_feed = None
        self._monitor_threats: list = []
        self._monitor_roots: list = []
        self._really_quit = False
        self._tray_icon = None
        self._tray_thread: threading.Thread | None = None
        self._poll_tick = 0
        self.notifier = Notifier(log_cb=lambda m: self.q.put(("log", m)))
        self._sev_images = self._make_severity_images()

        root.title(f"AZUL v{__version__} — abuse.ch malware scanner")
        root.geometry("1180x760")
        root.minsize(900, 560)
        self._build()
        self._refresh_stats()
        try:
            _st = self.store.stats()
            self._log(f"AZUL v{__version__} ready — {_st['total_iocs']} IoCs loaded "
                      f"(feed updated {_st['last_feed_at'] or 'never'}).")
            if not _st["total_iocs"]:
                self._log("Tip: click 'Update threat feed' (or run `azul feed`) to load intelligence.")
        except Exception:
            pass
        try:
            _rec = reconcile_quarantine(self.data_dir / "quarantine")
            if _rec["finalized"] or _rec["discarded"] or _rec["problems"] or _rec["unindexed"]:
                self._log(f"[quarantine] recovery check: finalized={_rec['finalized']} "
                          f"discarded={_rec['discarded']} problems={len(_rec['problems'])} "
                          f"unindexed={len(_rec['unindexed'])}")
        except Exception:
            pass
        self.root.after(120, self._poll_queue)
        minimized = self._start_minimized_param or self._prefs.get("start_minimized", False)
        tray_ok = self._start_tray_icon() if (self.opt_background.get() or minimized) else False
        if minimized and tray_ok:
            root.withdraw()
            self._log("[startup] started minimized in the system tray")
        elif minimized:
            self._log("[startup] start-minimized requested but tray unavailable — window shown")
        self._update_dialog = None
        self._update_cancel = threading.Event()
        root.after(2500, self._check_updates_async)
        root.protocol("WM_DELETE_WINDOW", self._on_close)

    # -- theme -------------------------------------------------------------------
    def _apply_theme(self):
        """Apply the dark (default) or light palette to every widget."""
        dark = bool(getattr(self, "dark_var", None) and self.dark_var.get())
        p = DARK_PALETTE if dark else LIGHT_PALETTE
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")  # fully colourable on Windows (vista ignores most colours)
        except tk.TclError:
            pass

        def cfg(name_or_style, **kw):
            try:
                style.configure(name_or_style, **kw)
            except tk.TclError:
                pass

        cfg(".", background=p["panel"], foreground=p["fg"], font=("Segoe UI", 10),
            bordercolor=p["border"], lightcolor=p["border"], darkcolor=p["border"])
        cfg("TFrame", background=p["panel"])
        cfg("TLabel", background=p["panel"], foreground=p["fg"])
        cfg("Muted.TLabel", background=p["panel"], foreground=p["muted"])
        cfg("Accent.TLabel", background=p["panel"], foreground=p["accent_text"])
        cfg("TLabelframe", background=p["panel"], bordercolor=p["border"])
        cfg("TLabelframe.Label", background=p["panel"], foreground=p["fg"])
        cfg("TButton", background=p["raised"], foreground=p["fg"], bordercolor=p["border"],
            lightcolor=p["border"], darkcolor=p["border"], padding=(8, 3))
        cfg("Accent.TButton", background=p["accent"], foreground="#ffffff",
            bordercolor=p["accent"], lightcolor=p["accent"], darkcolor=p["accent"], padding=(8, 5))
        cfg("Footer.TButton", background=p["accent"], foreground="#ffffff",
            bordercolor=p["accent"], lightcolor=p["accent"], darkcolor=p["accent"], padding=(8, 2))
        cfg("TEntry", fieldbackground=p["field"], foreground=p["fg"], insertcolor=p["fg"],
            bordercolor=p["border"], lightcolor=p["border"], darkcolor=p["border"])
        cfg("TCheckbutton", background=p["panel"], foreground=p["fg"])
        cfg("Treeview", background=p["field"], fieldbackground=p["field"], foreground=p["fg"],
            bordercolor=p["border"], rowheight=22)
        cfg("Treeview.Heading", background=p["raised"], foreground=p["fg"], bordercolor=p["border"],
            font=("Segoe UI", 10, "bold"))
        cfg("TScrollbar", background=p["raised"], troughcolor=p["field"],
            bordercolor=p["border"], arrowcolor=p["fg"])
        cfg("TProgressbar", background=p["accent"], troughcolor=p["field"], bordercolor=p["border"])
        cfg("TNotebook", background=p["bg"], bordercolor=p["border"])
        cfg("TNotebook.Tab", background=p["raised"], foreground=p["fg"], bordercolor=p["border"],
            padding=(12, 4))
        try:
            style.map("TButton", background=[("active", p["accent_soft"]), ("pressed", p["accent"]),
                                             ("disabled", p["raised"])],
                      foreground=[("disabled", p["muted"])])
            style.map("Accent.TButton", background=[("active", p["accent_soft"]),
                                                    ("pressed", p["accent_soft"]),
                                                    ("disabled", p["field"])],
                      foreground=[("disabled", p["muted"]), ("active", "#ffffff")])
            style.map("Footer.TButton", background=[("active", p["accent_soft"]),
                                                    ("pressed", p["accent_soft"]),
                                                    ("disabled", p["field"])],
                      foreground=[("disabled", p["muted"]), ("active", "#ffffff")])
            style.map("Treeview", background=[("selected", p["accent"])],
                      foreground=[("selected", "#ffffff")])
            style.map("Treeview.Heading", background=[("active", p["border"])])
            style.map("TNotebook.Tab", background=[("selected", p["panel"])],
                      foreground=[("selected", p["accent_text"])])
            style.map("TCheckbutton", background=[("disabled", p["panel"])],
                      foreground=[("disabled", p["muted"])])
        except tk.TclError:
            pass

        self.root.configure(bg=p["bg"])
        if getattr(self, "logo_label", None) is not None:
            try:
                self.logo_label.configure(bg=p["panel"])
            except Exception:
                pass
        # Listbox (no -insertbackground option) vs Text widgets (caret colour)
        if getattr(self, "paths_list", None) is not None:
            self.paths_list.configure(bg=p["field"], fg=p["fg"],
                                      selectbackground=p["accent"], selectforeground="#ffffff",
                                      highlightbackground=p["border"], highlightcolor=p["border"],
                                      relief="flat", borderwidth=0)
        for w in (getattr(self, "detail", None), getattr(self, "log", None)):
            if w is not None:
                w.configure(bg=p["field"], fg=p["fg"], insertbackground=p["fg"],
                            selectbackground=p["accent"], selectforeground="#ffffff",
                            highlightbackground=p["border"], highlightcolor=p["border"],
                            relief="flat", borderwidth=0)
        if getattr(self, "paths_list", None) is not None:
            try:
                self.paths_list.configure(activestyle="none")
            except tk.TclError:
                pass
        for tree_attr in ("tree", "det_tree", "monitor_tree", "changes_tree"):
            tree = getattr(self, tree_attr, None)
            if tree is not None:
                for sev, (bgc, fgc) in p["sev"].items():
                    try:
                        tree.tag_configure(sev, background=bgc, foreground=fgc)
                    except tk.TclError:
                        pass

    def _make_severity_images(self) -> dict:
        """Colored 🔴/🟡/🟢 dots as tree item images (Tk/GDI renders the
        emoji codepoints monochrome, so draw real colored circles)."""
        try:
            from PIL import Image, ImageDraw, ImageTk
            colors = {"high": (224, 49, 49), "medium": (245, 179, 1), "low": (47, 191, 113),
                      "heuristic": (237, 125, 49)}
            out = {}
            for sev, rgb in colors.items():
                img = Image.new("RGBA", (16, 16), (0, 0, 0, 0))
                d = ImageDraw.Draw(img)
                d.ellipse([1, 1, 14, 14], fill=rgb + (255,), outline=(0, 0, 0, 90), width=1)
                out[sev] = ImageTk.PhotoImage(img)
            return out
        except Exception:
            return {}

    # -- layout ---------------------------------------------------------------
    def _build(self):
        root = self.root
        self.dark_var = tk.BooleanVar(value=True)  # dark mode by default
        header = ttk.Frame(root, padding=(12, 3))
        header.pack(fill="x")
        self.logo_label = None
        self._logo_photo = None
        try:
            from PIL import ImageTk
            self._logo_photo = ImageTk.PhotoImage(tray_mod.make_icon_image(36))
            self.logo_label = tk.Label(header, image=self._logo_photo, borderwidth=0)
            self.logo_label.pack(side="left", padx=(0, 8))
            try:
                root.iconphoto(False, self._logo_photo)
            except Exception:
                pass
        except Exception:
            self.logo_label = None
            self._logo_photo = None
        ttk.Label(header, text="AZUL", font=("Segoe UI", 22, "bold"), style="Accent.TLabel").pack(side="left")
        ttk.Label(header, text="  abuse.ch threat-intelligence scanner",
                  font=("Segoe UI", 10), style="Muted.TLabel").pack(side="left")
        self.status_var = tk.StringVar(value="")
        ttk.Label(header, textvariable=self.status_var, font=("Segoe UI", 9),
                  style="Accent.TLabel").pack(side="right")

        # Always-visible footer watermark / community button. Packed BEFORE
        # the expanding body so it always gets its bottom parcel.
        footer = ttk.Frame(root, padding=(10, 3))
        footer.pack(side="bottom", fill="x")
        ttk.Label(footer, text="AZUL by ox0n", style="Muted.TLabel").pack(side="left")
        self.discord_btn = ttk.Button(
            footer, text="ox0n.cloud — Join our Discord ↗", style="Footer.TButton",
            command=lambda: webbrowser.open(DISCORD_URL))
        self.discord_btn.pack(side="right")

        body = ttk.PanedWindow(root, orient="horizontal")
        body.pack(fill="both", expand=True, padx=8, pady=4)

        left = ttk.LabelFrame(body, text="Scan setup", padding=10)
        body.add(left, weight=1)
        right = ttk.Frame(body)
        body.add(right, weight=3)

        # Credential controls live in the Settings tab (built below with the
        # notebook); this panel is scan setup only.
        ttk.Label(left, text="Paths to scan").pack(anchor="w")
        self.paths_list = tk.Listbox(left, height=1, selectmode="extended")
        self.paths_list.pack(fill="x", pady=(2, 4))
        for p in self._default_paths():
            self.paths_list.insert("end", str(p))
        prow = ttk.Frame(left)
        prow.pack(fill="x")
        ttk.Button(prow, text="Add path…", command=self._add_path).pack(side="left")
        ttk.Button(prow, text="Remove", command=self._remove_path).pack(side="left", padx=4)
        ttk.Button(prow, text="Clear", command=lambda: self.paths_list.delete(0, "end")).pack(side="left")

        checks = ttk.LabelFrame(left, text="Checks", padding=(6, 1))
        checks.pack(fill="x", pady=(5, 0))
        self.opt_feed = tk.BooleanVar(value=True)
        self.opt_proc = tk.BooleanVar(value=True)
        self.opt_net = tk.BooleanVar(value=True)
        self.opt_content = tk.BooleanVar(value=False)
        for var, label in ((self.opt_feed, "Update feed before scan"),
                           (self.opt_proc, "Scan running processes"),
                           (self.opt_net, "Check network connections"),
                           (self.opt_content, "Scan text-file content for IoCs")):
            ttk.Checkbutton(checks, text=label, variable=var).pack(anchor="w", pady=(0, 0))

        self.opt_persist = tk.BooleanVar(value=True)
        self.opt_heur = tk.BooleanVar(value=True)
        self.opt_yara = tk.BooleanVar(value=engines.YARA_AVAILABLE)
        self.opt_clamav = tk.BooleanVar(value=False)
        ttk.Checkbutton(checks, text="Check persistence points", variable=self.opt_persist).pack(anchor="w", pady=(1, 0))
        ttk.Checkbutton(checks, text="Flag unsigned executables (heuristic)", variable=self.opt_heur).pack(anchor="w", pady=(1, 0))
        yara_label = "YARA rules (heuristic)" + ("" if engines.YARA_AVAILABLE else " — install: pip install 'azul-av[engines]'")
        yara_cb = ttk.Checkbutton(checks, text=yara_label, variable=self.opt_yara)
        yara_cb.pack(anchor="w", pady=(0, 0))
        if not engines.YARA_AVAILABLE:
            yara_cb.state(["disabled"])
        clam_label = "ClamAV second engine" + ("" if engines.clamav_binary() else " — clamscan not found")
        clam_cb = ttk.Checkbutton(checks, text=clam_label, variable=self.opt_clamav)
        clam_cb.pack(anchor="w", pady=(0, 0))
        if not engines.clamav_binary():
            clam_cb.state(["disabled"])

        self.scan_btn = ttk.Button(left, text="▶  Scan now", command=self._on_scan, style="Accent.TButton")
        self.scan_btn.pack(fill="x", pady=(4, 2))
        self.cancel_btn = ttk.Button(left, text="■  Cancel", command=self._on_cancel, state="disabled")
        self.cancel_btn.pack(fill="x")
        self.feed_btn = ttk.Button(left, text="Update threat feed", command=self._on_feed)
        self.feed_btn.pack(fill="x", pady=(3, 0))
        self.monitor_btn = ttk.Button(left, text="Start continuous monitoring",
                                      command=self._on_monitor_toggle)
        self.monitor_btn.pack(fill="x", pady=(3, 0))
        self.export_btn = ttk.Button(left, text="Export report (HTML/JSON/TXT)", command=self._on_export)
        self.export_btn.pack(fill="x", pady=(3, 0))
        self.support_btn = ttk.Button(left, text="Redacted support report…", command=self._on_export_support)
        self.support_btn.pack(fill="x", pady=(3, 0))
        self.local_only_btn = ttk.Button(left, text="Local-only preset", command=self._on_local_only_preset)
        self.local_only_btn.pack(fill="x", pady=(3, 0))
        # Quarantine / Kill / Manage buttons live in the Threats tab (see below)
        # to keep this panel within the default window height.

        self.progress = ttk.Progressbar(left, mode="indeterminate")
        self.progress.pack(fill="x", pady=(3, 0))
        ttk.Label(left, text="Never deletes automatically — quarantine is explicit.",
                  style="Muted.TLabel", justify="left").pack(anchor="w", pady=(3, 0))

        cards = ttk.Frame(right)
        cards.pack(fill="x")
        self.card_vars = {}
        for key, label in (("total_iocs", "Feed indicators"), ("files", "Files scanned"),
                           ("threats", "Threats"), ("high", "High"), ("medium", "Medium"), ("low", "Low")):
            f = ttk.LabelFrame(cards, text=label, padding=6)
            f.pack(side="left", expand=True, fill="x", padx=3)
            v = tk.StringVar(value="—")
            ttk.Label(f, textvariable=v, font=("Segoe UI", 16, "bold")).pack()
            self.card_vars[key] = v

        self.notebook = ttk.Notebook(right)
        self.notebook.pack(fill="both", expand=True, pady=(8, 0))
        tab_scan = ttk.Frame(self.notebook, padding=4)
        self.tab_scan = tab_scan
        self.notebook.add(tab_scan, text="Scan")
        tab_mon = ttk.Frame(self.notebook, padding=4)
        self.tab_monitor = tab_mon
        self.notebook.add(tab_mon, text="Monitor")
        tab_quar = ttk.Frame(self.notebook, padding=4)
        self.tab_quarantine = tab_quar
        self.notebook.add(tab_quar, text="Quarantine")
        tab_hist = ttk.Frame(self.notebook, padding=4)
        self.tab_history = tab_hist
        self.notebook.add(tab_hist, text="History")
        tab_set = ttk.Frame(self.notebook, padding=4)
        self.tab_settings = tab_set
        self.notebook.add(tab_set, text="Settings")

        cols = ("severity", "malware", "type", "indicator", "confidence")
        self.tree = ttk.Treeview(tab_scan, columns=cols, show="tree headings", height=8)
        self.tree.column("#0", width=30, minwidth=22, stretch=False)
        self.tree.heading("#0", text="")
        for col, w in (("severity", 95), ("malware", 250), ("type", 140), ("indicator", 212), ("confidence", 85)):
            self.tree.heading(col, text=col.capitalize())
            self.tree.column(col, width=w, stretch=(col == "indicator"))
        self._apply_saved_widths("threats", self.tree, ("#0",) + cols)
        self.tree.bind("<ButtonRelease-1>", lambda _e: self._save_column_widths())
        # severity row colours are set by _apply_theme() (dark/light aware)
        sb = ttk.Scrollbar(tab_scan, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(fill="both", expand=True, pady=(8, 0))
        self.tree.bind("<<TreeviewSelect>>", self._on_select)

        btn_row = ttk.Frame(tab_scan)
        btn_row.pack(fill="x", pady=(4, 0))
        self.quar_btn = ttk.Button(btn_row, text="Quarantine selected file…", command=self._on_quarantine)
        self.quar_btn.pack(side="left")
        self.kill_btn = ttk.Button(btn_row, text="Kill selected process…", command=self._on_kill)
        self.kill_btn.pack(side="left", padx=6)
        self.qmgr_btn = ttk.Button(btn_row, text="Open Quarantine tab…", command=self._on_quarantine_manager)
        self.qmgr_btn.pack(side="left")
        self.clear_threats_btn = ttk.Button(btn_row, text="Clear threats", command=self._clear_threats)
        self.clear_threats_btn.pack(side="left", padx=6)

        opt_row = ttk.Frame(tab_scan)
        opt_row.pack(fill="x", pady=(2, 0))
        self.opt_deep = tk.BooleanVar(value=False)
        ttk.Checkbutton(opt_row, text="Deep online check (API key) — sends SHA-256/imphash/TLSH of unknown PEs",
                        variable=self.opt_deep).pack(side="left")

        ttk.Label(tab_scan, text="Selected threat — impact & remediation").pack(anchor="w", pady=(6, 0))
        self.detail = tk.Text(tab_scan, height=6, wrap="word", state="disabled",
                              font=("Segoe UI", 9))
        self.detail.pack(fill="x")
        log_row = ttk.Frame(tab_scan)
        log_row.pack(fill="x", pady=(6, 0))
        ttk.Label(log_row, text="Activity log").pack(side="left")
        ttk.Button(log_row, text="Clear log", command=self._clear_activity_log).pack(side="right")
        self.log = tk.Text(tab_scan, height=5, wrap="word", state="disabled", font=("Consolas", 9))
        self.log.pack(fill="both", expand=True, pady=(0, 6))

        # --- Monitor tab: continuous monitoring status + alerts ---
        self.monitor_status_var = tk.StringVar(value="Monitoring is stopped.")
        ttk.Label(tab_mon, textvariable=self.monitor_status_var).pack(anchor="w")
        mon_row = ttk.Frame(tab_mon)
        mon_row.pack(fill="x", pady=(4, 2))
        self.monitor_btn_tab = ttk.Button(mon_row, text="Start continuous monitoring",
                                          command=self._on_monitor_toggle)
        self.monitor_btn_tab.pack(side="left")
        self.opt_rt = tk.BooleanVar(value=True)
        ttk.Checkbutton(mon_row, text="Real-time watching", variable=self.opt_rt).pack(side="left", padx=12)
        ttk.Button(mon_row, text="Export monitor alerts…", command=self._on_export_monitor).pack(side="left")
        self.monitor_paths_var = tk.StringVar(value="")
        ttk.Label(tab_mon, textvariable=self.monitor_paths_var, style="Muted.TLabel").pack(anchor="w", pady=(2, 4))
        ttk.Label(tab_mon, text="Monitor alerts").pack(anchor="w")
        mon_cols = ("severity", "malware", "type", "indicator", "confidence")
        self.monitor_tree = ttk.Treeview(tab_mon, columns=mon_cols, show="tree headings", height=8)
        self.monitor_tree.column("#0", width=30, minwidth=22, stretch=False)
        self.monitor_tree.heading("#0", text="")
        for col, w in (("severity", 95), ("malware", 250), ("type", 140), ("indicator", 212), ("confidence", 85)):
            self.monitor_tree.heading(col, text=col.capitalize())
            self.monitor_tree.column(col, width=w, stretch=(col == "indicator"))
        mon_sb = ttk.Scrollbar(tab_mon, orient="vertical", command=self.monitor_tree.yview)
        self.monitor_tree.configure(yscrollcommand=mon_sb.set)
        self.monitor_tree.pack(fill="both", expand=True, pady=(2, 4))
        ttk.Label(tab_mon, text="Alerts also appear in the Scan tab threat list. "
                                "Monitor exports are separate from scan reports.",
                  style="Muted.TLabel").pack(anchor="w")

        # --- Quarantine tab: quarantined files + recovery state ---
        self.quar_dir_label_var = tk.StringVar(value=f"Quarantine folder: {self.data_dir / 'quarantine'}")
        ttk.Label(tab_quar, textvariable=self.quar_dir_label_var, style="Muted.TLabel").pack(anchor="w")
        quar_cols = ("original", "sha256", "when", "exists")
        self.quar_tree = ttk.Treeview(tab_quar, columns=quar_cols, show="headings", height=12)
        for col, w in (("original", 380), ("sha256", 180), ("when", 150), ("exists", 70)):
            self.quar_tree.heading(col, text=col.capitalize())
            self.quar_tree.column(col, width=w)
        self.quar_tree.heading("sha256", text="SHA-256")
        self.quar_tree.pack(fill="both", expand=True, padx=2, pady=4)
        quar_btns = ttk.Frame(tab_quar)
        quar_btns.pack(fill="x", pady=(0, 4))
        ttk.Button(quar_btns, text="Restore selected", command=self._on_quar_restore).pack(side="left")
        ttk.Button(quar_btns, text="Purge selected…", command=self._on_quar_purge).pack(side="left", padx=6)
        ttk.Button(quar_btns, text="Refresh", command=self._refresh_quarantine_tab).pack(side="left")
        ttk.Label(tab_quar, text="RECOVERY means the file is in quarantine but has no metadata record — "
                                 "restore it manually from the folder above.",
                  style="Muted.TLabel").pack(anchor="w")

        # --- Settings tab: credentials + app behaviour ---
        ttk.Label(tab_set, text="abuse.ch Auth-Key").pack(anchor="w")
        key_row = ttk.Frame(tab_set)
        key_row.pack(fill="x", pady=(2, 6))
        self.key_var = tk.StringVar(value=resolve_api_key(None, self.data_dir))
        self.key_entry = ttk.Entry(key_row, textvariable=self.key_var, show="*")
        self.key_entry.pack(side="left", fill="x", expand=True)
        self.show_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(key_row, text="Show", variable=self.show_var,
                        command=lambda: self.key_entry.config(show="" if self.show_var.get() else "*")).pack(side="left")
        ttk.Button(key_row, text="Forget", command=self._on_forget_key).pack(side="left", padx=(4, 0))
        self.remember_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(tab_set, text="Remember key on this machine (DPAPI-protected on Windows)",
                        variable=self.remember_var).pack(anchor="w")
        ttk.Label(tab_set, text="Get a free key: https://auth.abuse.ch/", style="Muted.TLabel").pack(anchor="w", pady=(0, 8))
        self.opt_background = tk.BooleanVar(value=True)
        ttk.Checkbutton(tab_set, text="Keep running in tray when the window is closed",
                        variable=self.opt_background).pack(anchor="w")
        self.opt_update = tk.BooleanVar(value=True)
        ttk.Checkbutton(tab_set, text="Check for updates", variable=self.opt_update).pack(anchor="w")
        self.opt_startmin = tk.BooleanVar(value=bool(self._prefs.get("start_minimized", False)))
        self.opt_autostart = tk.BooleanVar(value=_autostart.is_enabled())
        ttk.Checkbutton(tab_set, text="Start minimized to tray",
                        variable=self.opt_startmin, command=self._on_startmin_toggle).pack(anchor="w")
        auto_cb = ttk.Checkbutton(tab_set, text="Start with Windows",
                                  variable=self.opt_autostart, command=self._on_autostart_toggle)
        auto_cb.pack(anchor="w")
        if sys.platform != "win32":
            auto_cb.state(["disabled"])
        ttk.Checkbutton(tab_set, text="Dark mode", variable=self.dark_var,
                        command=self._apply_theme).pack(anchor="w", pady=(2, 0))

        # --- History tab: recorded scans + detections (persistent DB) ---
        self.hist_stats_var = tk.StringVar(value="")
        ttk.Label(tab_hist, textvariable=self.hist_stats_var, style="Muted.TLabel").pack(anchor="w")
        ttk.Label(tab_hist, text="Recent scans").pack(anchor="w", pady=(8, 2))
        scan_cols = ("when", "source", "files", "processes", "threats", "status", "duration")
        self.scan_tree = ttk.Treeview(tab_hist, columns=scan_cols, show="headings", height=5)
        for col, w in (("when", 165), ("source", 105), ("files", 65), ("processes", 95),
                       ("threats", 140), ("status", 95), ("duration", 90)):
            self.scan_tree.heading(col, text=col.capitalize())
            self.scan_tree.column(col, width=w, stretch=(col == "duration"))
        self._apply_saved_widths("scans", self.scan_tree, scan_cols)
        self.scan_tree.bind("<ButtonRelease-1>", lambda _e: self._save_column_widths())
        self.scan_tree.pack(fill="x")
        ttk.Label(tab_hist, text="Recent detections").pack(anchor="w", pady=(8, 2))
        det_cols = ("when", "severity", "malware", "kind", "indicator")
        self.det_tree = ttk.Treeview(tab_hist, columns=det_cols, show="tree headings", height=7)
        self.det_tree.column("#0", width=26, minwidth=22, stretch=False)
        self.det_tree.heading("#0", text="")
        for col, w in (("when", 165), ("severity", 100), ("malware", 215), ("kind", 145), ("indicator", 180)):
            self.det_tree.heading(col, text=col.capitalize())
            self.det_tree.column(col, width=w, stretch=(col == "indicator"))
        self._apply_saved_widths("detections", self.det_tree, ("#0",) + det_cols)
        self.det_tree.bind("<ButtonRelease-1>", lambda _e: self._save_column_widths())
        det_sb = ttk.Scrollbar(tab_hist, orient="vertical", command=self.det_tree.yview)
        self.det_tree.configure(yscrollcommand=det_sb.set)
        self.det_tree.pack(fill="both", expand=True)
        ttk.Label(tab_hist, text="Changes since last scan").pack(anchor="w", pady=(8, 2))
        self.changes_var = tk.StringVar(value="")
        ttk.Label(tab_hist, textvariable=self.changes_var, style="Muted.TLabel").pack(anchor="w")
        ch_cols = ("change", "severity", "malware", "kind", "indicator")
        self.changes_tree = ttk.Treeview(tab_hist, columns=ch_cols, show="headings", height=5)
        for col, w in (("change", 105), ("severity", 90), ("malware", 200), ("kind", 130), ("indicator", 260)):
            self.changes_tree.heading(col, text=col.capitalize())
            self.changes_tree.column(col, width=w, stretch=(col == "indicator"))
        self.changes_tree.pack(fill="both", expand=True, pady=(2, 0))
        hist_btns = ttk.Frame(tab_hist)
        hist_btns.pack(fill="x", pady=(6, 0))
        ttk.Button(hist_btns, text="Refresh history", command=self._refresh_history).pack(side="left")
        ttk.Button(hist_btns, text="Clear history…", command=self._clear_history).pack(side="right")
        self.notebook.bind("<<NotebookTabChanged>>", self._on_tab_changed)

        self._apply_theme()  # dark by default; also colours the tk widgets above
        self._refresh_history()
        self._refresh_quarantine_tab()

    def _load_column_widths(self) -> dict:
        try:
            return json.loads((self.data_dir / "ui_columns.json").read_text(encoding="utf-8"))
        except Exception:
            return {}

    def _apply_saved_widths(self, key, tree, cols):
        saved = (getattr(self, "_col_widths", {}) or {}).get(key) or {}
        for c in cols:
            if c in saved:
                try:
                    tree.column(c, width=int(saved[c]))
                except Exception:
                    pass

    def _save_column_widths(self):
        data = {}
        for key, attr in (("threats", "tree"), ("detections", "det_tree"), ("scans", "scan_tree")):
            tree = getattr(self, attr, None)
            if tree is None:
                continue
            try:
                cols = {"#0": int(tree.column("#0", "width"))}
                for c in tree["columns"]:
                    cols[c] = int(tree.column(c, "width"))
                data[key] = cols
            except Exception:
                pass
        if data == getattr(self, "_col_widths", None):
            return  # unchanged (plain clicks) — avoid disk writes
        self._col_widths = data
        try:
            (self.data_dir / "ui_columns.json").write_text(
                json.dumps(data, indent=2), encoding="utf-8")
        except OSError:
            pass

    def _load_prefs(self) -> dict:
        try:
            return json.loads((self.data_dir / "startup_prefs.json").read_text(encoding="utf-8"))
        except Exception:
            return {}

    def _save_prefs(self):
        prefs = {"start_minimized": bool(self.opt_startmin.get())}
        self._prefs = prefs
        try:
            (self.data_dir / "startup_prefs.json").write_text(
                json.dumps(prefs, indent=2), encoding="utf-8")
        except OSError:
            pass

    def _on_startmin_toggle(self):
        self._save_prefs()
        if _autostart.is_enabled():
            try:
                _autostart.set_enabled(True, start_minimized=self.opt_startmin.get())
            except Exception as e:
                self._log(f"[startup] failed to update autostart entry: {e}")

    def _on_autostart_toggle(self):
        enabled = self.opt_autostart.get()
        try:
            _autostart.set_enabled(enabled, start_minimized=self.opt_startmin.get())
            self._save_prefs()
            self._log(f"[startup] start-with-Windows {'enabled' if enabled else 'disabled'}")
        except Exception as e:
            messagebox.showerror("AZUL", f"Could not update autostart entry:\n{e}")
            self.opt_autostart.set(not enabled)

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
        _dot = "●" if st["total_iocs"] else "○"
        self.status_var.set(
            f"{_dot} Feed: {st['total_iocs']} IoCs · Updated: {st['last_feed_at'] or 'never'}"
            f" · Key: {mask_key(self.key_var.get() or resolve_api_key(None, self.data_dir))}"
        )

    def _on_forget_key(self):
        removed = forget_api_key(self.data_dir)
        self.key_var.set("")
        self._log("[key] saved key forgotten" if removed else "[key] no saved key found")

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
        self._log("Canceling…")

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
        persist = self.opt_persist.get()
        heur = self.opt_heur.get()
        yara_on = self.opt_yara.get() and engines.YARA_AVAILABLE
        clam_on = self.opt_clamav.get() and engines.clamav_binary() is not None
        deep_on = self.opt_deep.get()
        scan_settings = {
            "update_feed": update_feed, "processes": scan_proc, "network": scan_net,
            "content_scan": content, "persistence": persist, "heuristics": heur,
            "yara": bool(yara_on), "clamav": bool(clam_on), "deep_online": bool(deep_on),
            "workers": 4,
        }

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
                    content_scan=content, persistence_flag=persist, heuristics_flag=heur,
                    yara_flag=yara_on, clamav_flag=clam_on, deep_flag=deep_on, workers=4)
                result.scan_settings = dict(scan_settings)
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
            if getattr(self, "monitor_btn_tab", None) is not None:
                self.monitor_btn_tab.config(text="Start continuous monitoring")
            if getattr(self, "monitor_status_var", None) is not None:
                self.monitor_status_var.set("Monitoring is stopped.")
            self._log("[monitor] stopped")
            return
        paths = self._paths()
        if not paths:
            messagebox.showwarning("AZUL", "Add at least one path to monitor.")
            return

        self.scanner.check_persistence = self.opt_persist.get()
        self.scanner.heuristics = self.opt_heur.get()
        self.scanner.yara_enabled = self.opt_yara.get() and engines.YARA_AVAILABLE
        self.scanner.clamav_enabled = self.opt_clamav.get() and engines.clamav_binary() is not None

        def feed_cb():
            refresh_feed(self._client(), self.store,
                         progress_cb=lambda m: self.q.put(("log", f"[feed] {m}")))

        self._monitor_roots = list(paths)
        self.monitor = Monitor(
            paths, self.store, self.scanner,
            poll_interval=10, process_interval=120, feed_interval=3600,
            content_scan=self.opt_content.get(),
            realtime=self.opt_rt.get(),
            feed_refresh_cb=feed_cb if self.opt_feed.get() else None,
            on_alert=lambda t: self.q.put(("threat", t)),
            on_log=lambda m: self.q.put(("log", m)),
        )
        self.scanner.cancel = self.monitor._stop  # share stop event with monitor
        self.monitor.start()
        self.monitor_btn.config(text="Stop monitoring")
        if getattr(self, "monitor_btn_tab", None) is not None:
            self.monitor_btn_tab.config(text="Stop monitoring")
        if getattr(self, "monitor_status_var", None) is not None:
            self.monitor_status_var.set(f"Monitoring — {', '.join(str(p) for p in paths)}")
        if getattr(self, "monitor_paths_var", None) is not None:
            self.monitor_paths_var.set("Watching: " + ", ".join(str(p) for p in paths))
        self._log(f"[monitor] watching {', '.join(paths)} (poll 10s, feed 1h)")

    def _report_source(self, monitor_only: bool = False):
        """(ScanResult, feed_stats) to export, or None if the user declined
        the empty-summary prompt. Scan exports always use the completed
        snapshot; monitor exports are their own separate result."""
        from .models import ScanResult
        if monitor_only:
            if not getattr(self, "_monitor_threats", None):
                messagebox.showinfo("AZUL", "No monitor alerts to export yet.")
                return None
            res = ScanResult(roots=list(getattr(self, "_monitor_roots", []) or self._paths()),
                             threats=list(self._monitor_threats))
            res.errors.append("Monitor alerts export — not a completed scan (no file coverage).")
            res.status = "partial"
            return res, self.store.stats()
        snapshot = getattr(self, "_last_scan_result", None)
        if snapshot is not None:
            # faithful export of the completed scan as it ran (roots, counts,
            # timestamps, errors, findings, feed snapshot) — form changes
            # after the scan must not rewrite history
            res = snapshot
            feed = getattr(snapshot, "feed_stats", None) or getattr(self, "_last_scan_feed", None) \
                or self.store.stats()
            return res, feed
        if getattr(self, "_monitor_threats", None):
            # monitor alerts have their own export when no scan snapshot exists
            return self._report_source(monitor_only=True)
        if not getattr(self, "_threats", None) and not messagebox.askyesno(
                "AZUL", "No threats/scan loaded yet. Export an (empty) summary report anyway?"):
            return None
        res = ScanResult(roots=self._paths(), threats=list(self._threats))
        return res, self.store.stats()

    def _write_report_files(self, report, prefix: str = "azul-report") -> list:
        out_dir = self.data_dir / "reports"
        stamp = time.strftime("%Y%m%d-%H%M%S")
        paths = [write_json_report(report, out_dir / f"{prefix}-{stamp}.json")]
        for name, content in ((f"{prefix}-{stamp}.html", render_html(report)),
                              (f"{prefix}-{stamp}.txt", render_text(report))):
            p = out_dir / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
            paths.append(p)
        return paths

    def _write_support_files(self, redacted_report) -> list:
        out_dir = self.data_dir / "reports"
        stamp = time.strftime("%Y%m%d-%H%M%S")
        txt_path = out_dir / f"azul-support-{stamp}.txt"
        txt_path.parent.mkdir(parents=True, exist_ok=True)
        txt_path.write_text(
            "REDACTED SUPPORT REPORT (paths shortened, hashes truncated)\n\n"
            + render_text(redacted_report), encoding="utf-8")
        json_path = write_json_report(redacted_report, out_dir / f"azul-support-{stamp}.json")
        return [txt_path, json_path]

    def _on_export(self):
        src = self._report_source()
        if src is None:
            return
        res, feed = src
        report = build_report(res, feed)
        try:
            paths = self._write_report_files(report)
        except Exception as e:
            self._log(f"[export] failed: {e}")
            messagebox.showerror("AZUL", f"Could not write reports to {self.data_dir / 'reports'}:\n{e}")
            return
        self._log("Reports written: " + ", ".join(str(p) for p in paths))
        messagebox.showinfo("AZUL", "Reports written:\n" + "\n".join(str(p) for p in paths))

    def _on_export_monitor(self):
        src = self._report_source(monitor_only=True)
        if src is None:
            return
        res, feed = src
        report = build_report(res, feed)
        try:
            paths = self._write_report_files(report, prefix="azul-monitor")
        except Exception as e:
            self._log(f"[export] monitor export failed: {e}")
            messagebox.showerror("AZUL", f"Could not write monitor export:\n{e}")
            return
        self._log("Monitor alert report written: " + ", ".join(str(p) for p in paths))
        messagebox.showinfo("AZUL", "Monitor alert report written:\n" + "\n".join(str(p) for p in paths))

    def _on_export_support(self):
        """Redacted support export with a preview dialog. The full local
        report is a separate, unredacted export (Export report button)."""
        src = self._report_source()
        if src is None:
            return
        res, feed = src
        report = build_report(res, feed)
        red, preview = redact_report(report, home=str(Path.home()))
        win = tk.Toplevel(self.root)
        self._support_preview_win = win
        win.title("AZUL — redacted support report preview")
        win.geometry("640x420")
        win.transient(self.root)
        ttk.Label(win, text="This is exactly what the support report will say. "
                            "The full local report stays separate and unchanged.",
                  style="Muted.TLabel", wraplength=600, justify="left").pack(anchor="w", padx=10, pady=(8, 4))
        body = tk.Text(win, wrap="word", font=("Consolas", 9), height=16)
        body.pack(fill="both", expand=True, padx=10, pady=(0, 6))
        body.insert("end", "\n".join(preview) + "\n\n---\n\n" + render_text(red)[:6000])
        body.config(state="disabled")
        btns = ttk.Frame(win)
        btns.pack(fill="x", padx=10, pady=(0, 10))

        def do_write():
            try:
                paths = self._write_support_files(red)
            except Exception as e:
                self._log(f"[support] export failed: {e}")
                messagebox.showerror("AZUL", f"Could not write support report:\n{e}", parent=win)
                return
            self._log("Redacted support report written: " + ", ".join(str(p) for p in paths))
            try:
                win.destroy()
            except Exception:
                pass
            messagebox.showinfo("AZUL", "Redacted support report written:\n" + "\n".join(str(p) for p in paths))

        self._support_write_btn = ttk.Button(btns, text="Write redacted support report",
                                             style="Accent.TButton", command=do_write)
        self._support_write_btn.pack(side="right")
        ttk.Button(btns, text="Cancel", command=win.destroy).pack(side="right", padx=6)

    def _on_local_only_preset(self):
        self.opt_feed.set(False)
        self.opt_deep.set(False)
        self._log("[preset] local-only: feed updates and deep online checks off — "
                  "scans use the local database only, no identifiers leave this PC.")

    def _clear_activity_log(self):
        self.log.config(state="normal")
        self.log.delete("1.0", "end")
        self.log.config(state="disabled")
        self._log("[log] activity log cleared")

    def _clear_threats(self):
        self.tree.delete(*self.tree.get_children())
        self._threats = []
        try:
            self.detail.config(state="normal")
            self.detail.delete("1.0", "end")
            self.detail.config(state="disabled")
        except Exception:
            pass
        for k in ("threats", "high", "medium", "low"):
            self.card_vars[k].set("—")
        self._log("[threats] threat list cleared (recorded history kept — "
                  "use the History tab to clear it)")

    def _clear_history(self):
        try:
            stats = self.store.detection_stats()
        except Exception as e:
            messagebox.showerror("AZUL", f"Could not read history: {e}")
            return
        if not stats["total_scans"] and not stats["total_detections"]:
            messagebox.showinfo("AZUL", "History is already empty.")
            return
        if not messagebox.askyesno(
                "AZUL", f"Permanently delete all recorded history?\n\n"
                        f"{stats['total_scans']} scan(s) and {stats['total_detections']} detection(s) "
                        f"will be removed.\nThis cannot be undone. Feed, quarantine and settings are unaffected."):
            return
        counts = self.store.clear_history()
        self._refresh_history()
        self._log(f"[history] cleared {counts['scans']} scan(s), {counts['detections']} detection(s)")

    def _refresh_history(self):
        if getattr(self, "scan_tree", None) is None:
            return
        try:
            stats = self.store.detection_stats()
            scans = self.store.list_scans(50)
            dets = self.store.recent_detections(100)
        except Exception as e:
            self._log(f"history refresh failed: {e}")
            return
        top = ", ".join(f"{m['name']} ({m['count']})" for m in stats["top_malware_detected"][:3]) or "—"
        self.hist_stats_var.set(
            f"Scans recorded: {stats['total_scans']} · detections: {stats['total_detections']} "
            f"(last 30d: {stats['detections_last_30d']}) · top detected: {top}")
        self.scan_tree.delete(*self.scan_tree.get_children())
        for s in scans:
            try:
                roots = ", ".join(json.loads(s.get("roots") or "[]"))
            except (ValueError, TypeError):
                roots = ""
            self.scan_tree.insert("", "end", values=(
                (s.get("finished_at") or s.get("started_at") or "")[:19],
                s.get("source") or "", s.get("files_scanned"), s.get("processes_scanned"),
                f"{s.get('threats_total', 0)} (H{s.get('threats_high', 0)}/M{s.get('threats_medium', 0)}/L{s.get('threats_low', 0)})",
                (s.get("status") or "complete").upper(),
                f"{s.get('duration_seconds', 0)}s"))
        self.det_tree.delete(*self.det_tree.get_children())
        for d in dets:
            sev = (d.get("severity") or "low")
            _heur = (d.get("source") == "heuristic")
            self.det_tree.insert("", "end", image=self._sev_image_for(sev, _heur), values=(
                (d.get("detected_at") or "")[:19],
                (sev.upper() if self._sev_images else severity_label(sev, heuristic=_heur)),
                d.get("malware") or "unknown",
                d.get("kind") or "", d.get("indicator") or ""), tags=(sev,))
        # --- changes since last equivalent scan ---
        ch_tree = getattr(self, "changes_tree", None)
        if ch_tree is not None:
            ch_tree.delete(*ch_tree.get_children())
            try:
                ch = self.store.scan_changes()
            except Exception:
                ch = None
            if ch and ch.get("current_scan_id") is not None:
                if ch.get("equivalent"):
                    self.changes_var.set(
                        f"Scan #{ch['previous_scan_id']} → #{ch['current_scan_id']}: "
                        f"{len(ch['new'])} new · {len(ch['recurring'])} recurring · "
                        f"{len(ch['resolved'])} resolved · {len(ch['unchecked'])} unchecked")
                else:
                    self.changes_var.set(
                        f"No previous equivalent scan (same roots) for scan "
                        f"#{ch['current_scan_id']} — current findings shown as New.")
                for label in ("new", "recurring", "resolved", "unchecked"):
                    for it in ch.get(label, []):
                        sev = (it.get("severity") or "low")
                        _heur = (it.get("source") == "heuristic")
                        ch_tree.insert("", "end", values=(
                            label.upper(),
                            (sev.upper() if self._sev_images else severity_label(sev, heuristic=_heur)),
                            it.get("malware") or "unknown",
                            it.get("kind") or "",
                            it.get("path") or it.get("indicator") or ""), tags=(sev,))
            else:
                self.changes_var.set("No scans recorded yet.")

    def _on_tab_changed(self, _event=None):
        try:
            cur = self.notebook.select()
            tab = self.notebook.nametowidget(cur) if cur else None
        except Exception:
            tab = None
        if tab is getattr(self, "tab_history", None):
            self._refresh_history()
        elif tab is getattr(self, "tab_quarantine", None):
            self._refresh_quarantine_tab()

    def _on_kill(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showwarning("AZUL", "Select a threat with a process first.")
            return
        t = self._threats[int(sel[0])]
        if not t.pid:
            messagebox.showwarning("AZUL", "The selected threat has no associated process (pid).")
            return
        if t.pid <= 4 or t.pid == os.getpid():
            messagebox.showwarning("AZUL", "Refusing to terminate a system/AZUL process.")
            return
        if not messagebox.askyesno(
                "AZUL", f"Terminate process {t.process_name or ''} (pid {t.pid})?\n\n"
                        "Unsaved data in that process may be lost. This also protects against PID reuse by re-checking the process name."):
            return
        ok, msg = terminate_process(t.pid, t.process_name)
        self._log(f"[kill] {msg}")
        if ok:
            messagebox.showinfo("AZUL", msg)
        else:
            messagebox.showerror("AZUL", msg)

    def _on_quarantine_manager(self):
        # Quarantine is a first-class tab now (no popup): switch to it and refresh.
        try:
            self.notebook.select(self.tab_quarantine)
        except Exception:
            pass
        self._refresh_quarantine_tab()

    def _refresh_quarantine_tab(self):
        tree = getattr(self, "quar_tree", None)
        if tree is None:
            return
        qdir = self.data_dir / "quarantine"
        self._quar_entries = list_quarantine_entries(qdir)
        tree.delete(*tree.get_children())
        for i, e in enumerate(self._quar_entries):
            exists_txt = "RECOVERY" if e.get("unindexed") else ("yes" if e.get("exists") else "MISSING")
            tree.insert("", "end", iid=str(i), values=(
                e.get("original_path", ""), (e.get("sha256", "") or "")[:16] + "...",
                e.get("quarantined_at", "")[:19], exists_txt))

    def _selected_quar_entry(self):
        tree = getattr(self, "quar_tree", None)
        sel = tree.selection() if tree is not None else []
        entries = getattr(self, "_quar_entries", []) or []
        return entries[int(sel[0])] if sel and int(sel[0]) < len(entries) else None

    def _on_quar_restore(self):
        e = self._selected_quar_entry()
        if not e:
            messagebox.showwarning("AZUL", "Select an entry first.")
            return
        if e.get("unindexed"):
            messagebox.showwarning(
                "AZUL", "This file needs recovery: it is in quarantine but has no metadata record.\n"
                        "Restore it manually from the quarantine folder.")
            return
        try:
            out = restore_quarantined(e["quarantined_path"])
            self._log(f"[quarantine] restored {e['quarantined_path']} -> {out}")
            self._refresh_quarantine_tab()
        except Exception as ex:
            messagebox.showerror("AZUL", f"Restore failed: {ex}")

    def _on_quar_purge(self):
        e = self._selected_quar_entry()
        if not e:
            messagebox.showwarning("AZUL", "Select an entry first.")
            return
        if e.get("unindexed"):
            messagebox.showwarning(
                "AZUL", "This file needs recovery: it is in quarantine but has no metadata record.\n"
                        "Restore it manually from the quarantine folder.")
            return
        if not messagebox.askyesno(
                "AZUL", f"PERMANENTLY delete this quarantined file?\n\n{e['quarantined_path']}\n\n"
                        "This cannot be undone."):
            return
        try:
            hashes = hash_file(e["quarantined_path"])
            if hashes["sha256"] != e.get("sha256"):
                raise RuntimeError("hash mismatch vs sidecar record - refusing to purge")
            Path(e["quarantined_path"]).unlink()
            Path(e["sidecar_path"]).unlink(missing_ok=True)
            self._log(f"[quarantine] purged {e['quarantined_path']}")
            self._refresh_quarantine_tab()
        except Exception as ex:
            messagebox.showerror("AZUL", f"Purge failed: {ex}")

    def _on_quarantine(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showwarning("AZUL", "Select a file threat first.")
            return
        t = self._threats[int(sel[0])]
        if t.kind not in ("file_hash", "process_hash") or not t.path or not Path(t.path).exists():
            messagebox.showwarning("AZUL", "Only file/process detections with an existing path can be quarantined.")
            return
        # bind the action to the scan-time identity: recheck before moving
        expected_sha = (t.hashes or {}).get("sha256")
        if expected_sha:
            try:
                current_sha = hash_file(t.path)["sha256"]
            except Exception as e:
                messagebox.showerror("AZUL", f"Could not read the file to verify it:\n{e}")
                return
            if current_sha.lower() != expected_sha.lower():
                messagebox.showerror(
                    "AZUL", "This file has changed since the scan (SHA-256 mismatch).\n"
                            "Re-run the scan before quarantining it.")
                self._log("[quarantine] aborted: file changed since scan")
                return
        if not messagebox.askyesno("AZUL", f"Quarantine this file?\n\n{t.path}\n\nIt will be moved (not deleted) and can be restored with `azul quarantine <path> --restore`."):
            return
        try:
            meta = quarantine_file(
                t.path, self.data_dir / "quarantine",
                meta_extra={"threat_kind": t.kind, "threat_severity": t.severity,
                            "threat_malware": t.malware, "threat_score": t.score,
                            "threat_source": t.source})
            self._log(f"Quarantined {meta['original_path']} -> {meta['quarantined_path']}")
            messagebox.showinfo("AZUL", f"Quarantined to:\n{meta['quarantined_path']}")
        except Exception as e:
            messagebox.showerror("AZUL", f"Quarantine failed: {e}")

    def _on_select(self, _event=None):
        sel = self.tree.selection()
        if not sel:
            return
        t = self._threats[int(sel[0])]
        txt = [f"{t.title}  [{severity_label(t.severity, heuristic=(t.source == 'heuristic'))} score={t.score}]",
               f"Malware: {t.malware or 'unknown'} · Threat type: {t.threat_type or '?'} · Confidence: {t.confidence}%",
               f"Indicator: {t.indicator}"]
        if t.path:
            txt.append(f"Path: {t.path}")
        if t.pid:
            txt.append(f"Process: {t.process_name or ''} (pid {t.pid})")
        if t.remote:
            txt.append(f"Remote: {t.remote}")
        if t.hashes.get("sha256"):
            txt.append(f"SHA-256: {t.hashes['sha256']}")
        txt += ["", f"Why flagged: {why_flagged(t)}", "", "Impact:", t.impact, "", "Recommended actions:"]
        txt += [f"  - {r}" for r in t.remediation]
        txt += [f"\nNote: {n}" for n in t.notes]
        if t.reference:
            txt.append(f"\nReference: {t.reference}")
        self.detail.config(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("end", "\n".join(txt))
        self.detail.config(state="disabled")

    # -- queue pump --------------------------------------------------------------
    def _sev_image_for(self, severity, heuristic=False):
        if heuristic:
            return self._sev_images.get("heuristic")
        return self._sev_images.get(severity)

    def _add_threat_row(self, t: Threat):
        idx = len(self._threats)
        self._threats.append(t)
        heur = (t.source == "heuristic")
        self.tree.insert("", "end", iid=str(idx), text=str(idx),
                         image=self._sev_image_for(t.severity, heur),
                         values=((t.severity.upper() if self._sev_images
                                  else severity_label(t.severity, heuristic=heur)),
                                 t.malware or "unknown", t.kind,
                                 t.indicator, f"{t.confidence}%"),
                         tags=(t.severity,))

    def _add_monitor_row(self, t: Threat):
        tree = getattr(self, "monitor_tree", None)
        if tree is None:
            return
        idx = len(getattr(self, "_monitor_threats", []) or [])
        heur = (t.source == "heuristic")
        try:
            tree.insert("", "end", iid=f"m{idx}", text=str(idx),
                        image=self._sev_image_for(t.severity, heur),
                        values=((t.severity.upper() if self._sev_images
                                 else severity_label(t.severity, heuristic=heur)),
                                t.malware or "unknown", t.kind,
                                t.indicator, f"{t.confidence}%"),
                        tags=(t.severity,))
        except Exception:
            pass

    def _poll_queue(self):
        try:
            while True:
                kind, payload = self.q.get_nowait()
                if kind == "log":
                    self._log(str(payload))
                elif kind == "threat":
                    try:
                        self._monitor_threats.append(payload)
                    except AttributeError:
                        self._monitor_threats = [payload]
                    self._add_threat_row(payload)
                    self._add_monitor_row(payload)
                    self._log(f"!!! [{severity_label(payload.severity, heuristic=(payload.source == 'heuristic'))}] {payload.title}: {payload.indicator}")
                    self._maybe_notify(payload)
                    by = {"high": 0, "medium": 0, "low": 0}
                    for t in self._threats:
                        by[t.severity] = by.get(t.severity, 0) + 1
                    self.card_vars["threats"].set(str(len(self._threats)))
                    self.card_vars["high"].set(str(by.get("high", 0)))
                    self.card_vars["medium"].set(str(by.get("medium", 0)))
                    self.card_vars["low"].set(str(by.get("low", 0)))
                    self._refresh_stats()
                elif kind == "tray_open":
                    self.root.deiconify()
                    self.root.lift()
                    self.root.focus_force()
                elif kind == "toggle_monitor":
                    self._on_monitor_toggle()
                elif kind == "tray_scan":
                    if not self._busy:
                        self._on_scan()
                elif kind == "quit_app":
                    self._final_close()
                elif kind == "update_available":
                    self._show_update_dialog(payload)
                elif kind == "update_progress":
                    win = getattr(self, "_update_dialog", None)
                    if win is not None:
                        try:
                            done, total = payload
                            pb = win._pb
                            pb.configure(maximum=total or 100, value=done)
                            win._status_var.set(
                                f"Downloading… {done / 1e6:.1f} MB"
                                + (f" / {total / 1e6:.1f} MB" if total else ""))
                        except Exception:
                            pass
                elif kind == "update_error":
                    win = getattr(self, "_update_dialog", None)
                    if win is not None:
                        try:
                            win._status_var.set(f"Update failed: {payload}")
                            for b in getattr(win, "_buttons", []):
                                b.config(state="normal")
                        except Exception:
                            pass
                    self._log(f"[update] failed: {payload}")
                elif kind == "update_ready":
                    mode, main_path, cli_path = payload
                    self._apply_update(mode, main_path, cli_path)
                elif kind == "scan_done":
                    # snapshot: export/history use THIS result + feed state at
                    # completion time, never the (possibly since-changed) form
                    try:
                        payload.feed_stats = self.store.stats()
                    except Exception:
                        pass
                    self._last_scan_result = payload
                    self._last_scan_feed = getattr(payload, "feed_stats", None)
                    for t in payload.threats:
                        self._add_threat_row(t)
                    self._set_busy(False)
                    self._refresh_stats(payload)
                    try:
                        self.store.record_scan(payload, source="gui scan")
                    except Exception as e:
                        self._log(f"history record failed: {e}")
                    self._refresh_history()
                    _st = getattr(payload, "status", "complete") or "complete"
                    _checked = payload.files_scanned + payload.files_cached
                    _disc = getattr(payload, "files_discovered", 0) or _checked
                    if _st == "cancelled":
                        self._log(f"Cancelled · {_checked} of {_disc} files checked — findings shown are partial.")
                    elif _st == "failed":
                        self._log("Scan failed — see errors in the report.")
                    elif _st == "partial":
                        self._log(f"Scan finished with incomplete coverage ({_checked} of {_disc} files checked, errors present) — see report.")
                    else:
                        self._log(f"Scan complete: {_checked} files, "
                                  f"{payload.processes_scanned} processes, {len(payload.threats)} threat(s) "
                                  f"({payload.threats_by_severity()}) in {payload.duration_seconds:.1f}s")
                        if not payload.threats:
                            self._log("🔵 No matches against the current feed. (Clean ≠ guaranteed safe — see report caveats.)")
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
        # second-launch activation signal (checked ~1x/sec)
        self._poll_tick = getattr(self, "_poll_tick", 0) + 1
        if self._poll_tick % 8 == 0:
            try:
                if self._single.activation_requested():
                    self.root.deiconify()
                    self.root.lift()
                    self.root.focus_force()
                    self._log("[startup] activated by another launch")
            except Exception:
                pass
        try:
            if self.root.winfo_exists():
                self.root.after(120, self._poll_queue)
        except Exception:
            pass  # window destroyed (quit path)

    def _start_tray_icon(self) -> bool:
        """Start the background tray icon (daemon thread). Returns success."""
        if self._tray_icon is not None:
            return True
        if not tray_mod.TRAY_AVAILABLE:
            self._log("[background] tray unavailable — install the tray extra: "
                      "pip install 'azul-av[tray]' (background mode disabled)")
            return False
        try:
            import pystray
            menu = pystray.Menu(
                pystray.MenuItem("Open AZUL", lambda i, it: self.q.put(("tray_open", None)),
                                 default=True),
                pystray.MenuItem("Toggle monitoring",
                                 lambda i, it: self.q.put(("toggle_monitor", None)),
                                 checked=lambda item: bool(self.monitor and self.monitor.running)),
                pystray.MenuItem("Scan now", lambda i, it: self.q.put(("tray_scan", None))),
                pystray.MenuItem("Join our Discord ↗",
                                 lambda i, it: webbrowser.open(DISCORD_URL)),
                pystray.Menu.SEPARATOR,
                pystray.MenuItem("Quit AZUL", lambda i, it: self.q.put(("quit_app", None))),
            )
            icon = pystray.Icon("azul", tray_mod.make_icon_image(),
                                "AZUL — abuse.ch malware scanner", menu)
            self._tray_icon = icon
            self._tray_thread = threading.Thread(target=icon.run, daemon=True, name="azul-tray")
            self._tray_thread.start()
            self.notifier.set_icon(icon)
            self._log("[background] tray icon active — closing the window keeps AZUL running")
            return True
        except Exception as e:
            self._log(f"[background] tray icon failed to start: {e}")
            self._tray_icon = None
            return False

    def _maybe_notify(self, t: Threat):
        """Desktop notification for a detection: always for high severity,
        otherwise only when the GUI window isn't focused/visible."""
        try:
            focused = (self.root.winfo_exists() and self.root.state() == "normal"
                       and self.root.focus_displayof() is not None)
        except Exception:
            focused = False
        if t.severity == "high" or not focused:
            self.notifier.notify(f"[{severity_label(t.severity, heuristic=(t.source == 'heuristic'))}] {t.malware or 'Threat'} detected",
                                 f"{t.title}\n{t.indicator}", t.severity)

    # -- auto-update ------------------------------------------------------------
    def _check_updates_async(self):
        if not getattr(self, "opt_update", None) or not self.opt_update.get():
            return
        if os.environ.get("AZUL_NO_UPDATE_CHECK"):
            return

        def work():
            try:
                # force=True: every launch revalidates via ETag (304 = free),
                # so a release published minutes ago is still offered.
                info, _latest, err = updater.check_for_update(__version__, self.data_dir, force=True)
            except Exception:
                return
            if err:
                self.q.put(("log", f"[update] check failed: {err}"))
            elif info:
                self.q.put(("update_available", info))

        threading.Thread(target=work, daemon=True, name="azul-update-check").start()

    def _show_update_dialog(self, info):
        if getattr(self, "_update_dialog", None) is not None:
            try:
                self._update_dialog.lift()
                return
            except Exception:
                self._update_dialog = None
        win = tk.Toplevel(self.root)
        self._update_dialog = win
        win.configure(bg=(DARK_PALETTE if self.dark_var.get() else LIGHT_PALETTE)["panel"])
        win.title("AZUL update available")
        win.transient(self.root)
        win.resizable(False, False)
        installed = updater.is_installed()
        primary_text = "Download & Install" if installed else "Download & Replace"
        ttk.Label(win, text=f"AZUL {__version__} → {info.version} is available",
                  font=("Segoe UI", 12, "bold")).pack(anchor="w", padx=14, pady=(12, 2))
        ttk.Label(win, text=info.name or info.tag).pack(anchor="w", padx=14)
        size_txt = ""
        asset = info.assets.get("AZUL-Setup.exe") or info.assets.get("AZUL.exe")
        if asset and asset.get("size"):
            size_txt = f"Download size: {asset['size'] / 1e6:.1f} MB. "
        ttk.Label(win, text=f"{size_txt}Your scans, history and settings are kept. "
                            "AZUL restarts to finish updating.",
                  style="Muted.TLabel", wraplength=420, justify="left").pack(anchor="w", padx=14, pady=(4, 8))
        status_var = tk.StringVar(value="")
        ttk.Label(win, textvariable=status_var, wraplength=420, justify="left").pack(anchor="w", padx=14)
        pb = ttk.Progressbar(win, mode="determinate", length=420)
        pb.pack(fill="x", padx=14, pady=(6, 2))
        pb.pack_forget()
        btns = ttk.Frame(win)
        btns.pack(fill="x", padx=14, pady=(10, 12))
        buttons = []

        def close_dialog():
            self._update_dialog = None
            try:
                win.destroy()
            except Exception:
                pass

        def start(mode):
            for b in buttons:
                b.config(state="disabled")
            pb.pack(fill="x", padx=14, pady=(6, 2))
            status_var.set("Downloading…")
            self._start_update_download(info, mode, status_var)

        primary = ttk.Button(btns, text=primary_text, style="Accent.TButton",
                             command=lambda: start("setup" if installed else "portable"))
        primary.pack(side="left")
        buttons.append(primary)
        if installed:
            alt = ttk.Button(btns, text="Portable EXE instead", command=lambda: start("portable"))
            alt.pack(side="left", padx=6)
            buttons.append(alt)

        def skip():
            updater.skip_version(self.data_dir, info.version)
            close_dialog()

        skip_btn = ttk.Button(btns, text="Skip this version", command=skip)
        skip_btn.pack(side="left", padx=6)
        buttons.append(skip_btn)
        later_btn = ttk.Button(btns, text="Later", command=close_dialog)
        later_btn.pack(side="right")
        buttons.append(later_btn)
        win._pb = pb
        win._status_var = status_var
        win._buttons = buttons
        win.protocol("WM_DELETE_WINDOW", close_dialog)
        win.lift()
        try:
            win.focus_force()
        except Exception:
            pass

    def _start_update_download(self, info, mode, status_var=None):
        self._update_cancel.clear()

        def work():
            try:
                sums = updater.fetch_sums(info)
                tmpdir = Path(tempfile.mkdtemp(prefix="azul-update-"))

                def grab(name):
                    asset = info.assets.get(name)
                    if not asset:
                        raise RuntimeError(f"release has no {name} asset")
                    dest = tmpdir / name
                    sha = updater.download_asset(
                        asset["url"], dest, cancel=self._update_cancel,
                        progress_cb=lambda d, t: self.q.put(("update_progress", (d, t))))
                    expected = sums.get(name)
                    if expected and sha.lower() != expected.lower():
                        raise RuntimeError(f"checksum mismatch for {name} — download aborted")
                    return dest

                if mode == "setup":
                    dest = grab("AZUL-Setup.exe")
                    self.q.put(("update_ready", (mode, str(dest), None)))
                else:
                    main_dest = grab("AZUL.exe")
                    cli_dest = None
                    from . import runtime as _rt
                    if _rt.is_frozen():
                        cli_target = Path(sys.executable).with_name("AZUL-CLI.exe")
                        if cli_target.exists():
                            cli_dest = grab("AZUL-CLI.exe")
                    self.q.put(("update_ready", (mode, str(main_dest),
                                                 str(cli_dest) if cli_dest else None)))
            except InterruptedError:
                self.q.put(("update_error", "download cancelled"))
            except Exception as e:
                self.q.put(("update_error", str(e)))

        threading.Thread(target=work, daemon=True, name="azul-update-download").start()

    def _apply_update(self, mode, main_path, cli_path):
        win = getattr(self, "_update_dialog", None)
        self._update_dialog = None
        if win is not None:
            try:
                win.destroy()
            except Exception:
                pass
        if mode == "setup":
            self._log("[update] closing AZUL to launch the installer (silent upgrade)…")
            self._final_close()
            ok = updater.launch_setup_installer(main_path)
            self._log(f"[update] installer launched: {ok}")
        else:
            targets = updater.portable_targets()
            new_files = {Path(main_path): targets["AZUL.exe"]}
            if cli_path:
                new_files[Path(cli_path)] = targets["AZUL-CLI.exe"]
            try:
                updater.portable_replace(new_files, os.getpid(), targets["AZUL.exe"])
            except Exception as e:
                self._log(f"[update] portable replace failed to stage: {e}")
            self._final_close()

    def _on_close(self):
        # Window X / Alt-F4: with background mode on, hide to tray instead of
        # quitting (monitor keeps running). Real quit = tray menu Quit, or
        # uncheck the option and close.
        if (not self._really_quit and getattr(self, "opt_background", None) is not None
                and self.opt_background.get()):
            if self._start_tray_icon():
                self._save_column_widths()
                self.root.withdraw()
                self._log("[background] AZUL keeps running in the system tray — "
                          "right-click its icon to open or quit.")
                return
            if self.monitor and self.monitor.running:
                if not messagebox.askyesno(
                        "AZUL", "Background tray mode is unavailable (install the tray extra).\n"
                                "Stop monitoring and quit?"):
                    return
        self._final_close()

    def _final_close(self):
        self._really_quit = True
        self._save_column_widths()
        if self._tray_icon is not None:
            try:
                self._tray_icon.stop()
            except Exception:
                pass
            self._tray_icon = None
        if self.monitor:
            self.monitor.stop(timeout=2)
        self.cancel.set()
        try:
            self.store.close()
        except Exception:
            pass
        try:
            self._single.release()
        except Exception:
            pass
        self.root.destroy()


def main(data_dir=None, api_key=None, start_minimized: bool = False) -> int:
    root = tk.Tk()
    try:
        app = AzulApp(root, data_dir=data_dir, api_key=api_key,
                      start_minimized=start_minimized)
    except AlreadyRunningError:
        from .config import default_data_dir as _default_data_dir
        from .single_instance import request_activation_for
        request_activation_for(Path(data_dir) if data_dir else _default_data_dir())
        try:
            root.withdraw()
            messagebox.showinfo("AZUL", "AZUL is already running.\n"
                                       "Its window has been brought to the front.")
        except Exception:
            pass
        try:
            root.destroy()
        except Exception:
            pass
        return 0
    except tk.TclError as e:
        print(f"Cannot start GUI (no display?): {e}\nUse the CLI instead:  azul scan --help")
        return 1
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
