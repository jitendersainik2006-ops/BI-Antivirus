"""
BI Antivirus - Protection Shield View
Comprehensive protection hub providing Real-Time Filesystem Guard,
Web & URL Reputation filtering, Firewall & Network defense, and EDR threat hunting.
"""

import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from pathlib import Path
from typing import Optional

from bi_antivirus.config import THEME, load_settings, save_settings
from bi_antivirus.ui.views.firewall_view import FirewallView
from bi_antivirus.ui.views.edr_view import EDRView
from bi_antivirus.ui.views.reports_view import ReportsView


class ProtectionView(tk.Frame):
    """Integrated multi-layer protection console organizing Real-Time, Web, Firewall, and EDR."""

    def __init__(self, parent, engine, **kwargs):
        super().__init__(parent, bg=THEME["bg_darkest"], **kwargs)
        self.engine = engine
        self._build_ui()

    def _build_ui(self) -> None:
        header_frame = tk.Frame(self, bg=THEME["bg_panel"], padx=20, pady=16)
        header_frame.pack(fill="x", padx=20, pady=(20, 12))
        header_frame.configure(highlightbackground=THEME["border"], highlightthickness=1)

        title_lbl = tk.Label(
            header_frame,
            text="PROTECTION SHIELDS & DEFENSE",
            bg=THEME["bg_panel"],
            fg=THEME["text_primary"],
            font=(THEME["font_family"], 14, "bold"),
            anchor="w",
        )
        title_lbl.pack(fill="x")

        desc_lbl = tk.Label(
            header_frame,
            text="Review the live status of file monitoring and the available web, firewall, and process-analysis tools.",
            bg=THEME["bg_panel"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 10),
            anchor="w",
        )
        desc_lbl.pack(fill="x", pady=(2, 0))

        # Notebook for Protection Subsystems
        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=20, pady=(0, 20))

        # 1. Tab 1: Real-Time & Web Shield
        self.tab_realtime = tk.Frame(self.notebook, bg=THEME["bg_darkest"], padx=10, pady=10)
        self.notebook.add(self.tab_realtime, text="  🛡️ Real-Time & Web  ")
        self._build_realtime_tab(self.tab_realtime)

        # 2. Tab 2: Firewall & Network Shield
        self.firewall_view = FirewallView(self.notebook, engine=self.engine)
        self.notebook.add(self.firewall_view, text="  🔥 Firewall & Network  ")

        # 3. Tab 3: EDR & Exploit Shield
        self.edr_view = EDRView(self.notebook, engine=self.engine)
        self.notebook.add(self.edr_view, text="  🧠 Advanced Defense (EDR)  ")

        # 4. Tab 4: Security Reports
        self.reports_view = ReportsView(self.notebook, engine=self.engine)
        self.notebook.add(self.reports_view, text="  📊 Security Reports  ")

    def _build_realtime_tab(self, parent: tk.Frame) -> None:
        content_frame = tk.Frame(parent, bg=THEME["bg_darkest"])
        content_frame.pack(fill="both", expand=True)

        # Left Column - Real-Time Sentinel & Folders
        left_col = tk.Frame(content_frame, bg=THEME["bg_panel"], padx=16, pady=16)
        left_col.pack(side="left", fill="both", expand=True, padx=(0, 8))
        left_col.configure(highlightbackground=THEME["border"], highlightthickness=1)

        rt_hdr = tk.Label(
            left_col,
            text="REAL-TIME FILE GUARD",
            bg=THEME["bg_panel"],
            fg=THEME["text_primary"],
            font=(THEME["font_family"], 11, "bold"),
            anchor="w",
        )
        rt_hdr.pack(fill="x")

        rt_explain = tk.Label(
            left_col,
            text="Watches selected folders for new or changed files and checks them after writes finish.",
            bg=THEME["bg_panel"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 9),
            anchor="w",
        )
        rt_explain.pack(fill="x", pady=(2, 6))

        self.rt_status_lbl = tk.Label(
            left_col,
            text="Status: ACTIVE (Filesystem Sentinel Guarding)",
            bg=THEME["bg_panel"],
            fg=THEME["status_safe"],
            font=(THEME["font_family"], 9, "bold"),
            anchor="w",
        )
        self.rt_status_lbl.pack(fill="x", pady=(2, 10))

        # Toggle Button
        self.btn_toggle_rt = ttk.Button(
            left_col,
            text="Pause Guard",
            style="Secondary.TButton",
            command=self._on_toggle_realtime,
        )
        self.btn_toggle_rt.pack(anchor="w", pady=(0, 12))

        folders_lbl = tk.Label(
            left_col,
            text="MONITORED FOLDERS",
            bg=THEME["bg_panel"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 9, "bold"),
            anchor="w",
        )
        folders_lbl.pack(fill="x", pady=(0, 4))

        # Listbox for Monitored Folders
        self.folders_listbox = tk.Listbox(
            left_col,
            bg=THEME["bg_input"],
            fg=THEME["text_primary"],
            selectbackground=THEME["border_highlight"],
            font=(THEME["font_mono"], 9),
            height=5,
            borderwidth=0,
            highlightthickness=1,
            highlightbackground=THEME["border"],
        )
        self.folders_listbox.pack(fill="both", expand=True)

        folder_btns = tk.Frame(left_col, bg=THEME["bg_panel"])
        folder_btns.pack(fill="x", pady=(6, 10))

        btn_add = ttk.Button(folder_btns, text="Add Folder...", style="Primary.TButton", command=self._on_add_folder)
        btn_add.pack(side="left", padx=(0, 6))

        btn_remove = ttk.Button(folder_btns, text="Remove", style="Secondary.TButton", command=self._on_remove_folder)
        btn_remove.pack(side="left")

        # Active Defense Sentinels Telemetry Box
        sentinels_frame = tk.Frame(left_col, bg=THEME["bg_input"], padx=10, pady=8)
        sentinels_frame.pack(fill="x")
        sentinels_frame.configure(highlightbackground=THEME["border"], highlightthickness=1)

        st_title = tk.Label(
            sentinels_frame,
            text="ACTIVE DEFENSE SENTINELS",
            bg=THEME["bg_input"],
            fg=THEME["accent_cyan"],
            font=(THEME["font_family"], 9, "bold"),
            anchor="w",
        )
        st_title.pack(fill="x", pady=(0, 3))

        self.sentinel_rows = {}
        for s_key, s_name in [
            ("behavioral", "Behavioral Process Monitor"),
            ("ransomware", "Ransomware Honeypot Shield"),
            ("usb", "Removable USB Sentinel"),
            ("authenticode", "Authenticode WinTrust Verifier"),
        ]:
            s_row = tk.Label(
                sentinels_frame,
                text=f"● {s_name}: ACTIVE",
                bg=THEME["bg_input"],
                fg=THEME["status_safe"],
                font=(THEME["font_family"], 8),
                anchor="w",
            )
            s_row.pack(fill="x", pady=1)
            self.sentinel_rows[s_key] = s_row

        # Right Column - Web Protection Tester
        right_col = tk.Frame(content_frame, bg=THEME["bg_panel"], padx=16, pady=16)
        right_col.pack(side="right", fill="both", expand=True, padx=(8, 0))
        right_col.configure(highlightbackground=THEME["border"], highlightthickness=1)

        web_hdr = tk.Label(
            right_col,
            text="WEB & DOMAIN REPUTATION SHIELD",
            bg=THEME["bg_panel"],
            fg=THEME["text_primary"],
            font=(THEME["font_family"], 11, "bold"),
            anchor="w",
        )
        web_hdr.pack(fill="x")

        web_desc = tk.Label(
            right_col,
            text="Audit any web link or domain for phishing, credential harvesters, or malware distribution.",
            bg=THEME["bg_panel"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 9),
            anchor="w",
            wraplength=340,
            justify="left",
        )
        web_desc.pack(fill="x", pady=(2, 10))

        url_lbl = tk.Label(
            right_col,
            text="URL / DOMAIN TO INSPECT:",
            bg=THEME["bg_panel"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 9, "bold"),
            anchor="w",
        )
        url_lbl.pack(fill="x", pady=(0, 4))

        self.url_entry = tk.Entry(
            right_col,
            bg=THEME["bg_input"],
            fg=THEME["text_primary"],
            insertbackground=THEME["text_primary"],
            font=(THEME["font_mono"], 10),
            highlightbackground=THEME["border"],
            highlightthickness=1,
            relief="flat",
        )
        self.url_entry.pack(fill="x", ipady=6, pady=(0, 8))

        btn_check = ttk.Button(right_col, text="Check Web Reputation", style="Primary.TButton", command=self._on_check_url)
        btn_check.pack(anchor="w", pady=(0, 12))

        # Result Card Box
        self.web_result_frame = tk.Frame(right_col, bg=THEME["bg_input"], padx=12, pady=12)
        self.web_result_frame.pack(fill="both", expand=True)
        self.web_result_frame.configure(highlightbackground=THEME["border"], highlightthickness=1)

        self.web_result_title = tk.Label(
            self.web_result_frame,
            text="Ready to inspect URL",
            bg=THEME["bg_input"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 10, "bold"),
            anchor="w",
        )
        self.web_result_title.pack(fill="x")

        self.web_result_details = tk.Label(
            self.web_result_frame,
            text="Enter a domain or web address above to query reputation and heuristic risk parameters.",
            bg=THEME["bg_input"],
            fg=THEME["text_muted"],
            font=(THEME["font_family"], 9),
            anchor="w",
            wraplength=240,
            justify="left",
        )
        self.web_result_details.pack(fill="x", pady=(4, 0))

        self.refresh_data()

    def refresh_data(self) -> None:
        """Refresh monitored directories list and real-time guard state."""
        settings = load_settings()
        self.folders_listbox.delete(0, tk.END)
        for folder in settings.get("monitored_directories", []):
            self.folders_listbox.insert(tk.END, folder)

        is_guard_active = self.engine.realtime_guard.is_running
        if is_guard_active:
            self.rt_status_lbl.config(text="Status: ACTIVE (Filesystem Sentinel Guarding)", fg=THEME["status_safe"])
            self.btn_toggle_rt.config(text="Pause Guard")
        else:
            self.rt_status_lbl.config(text="Status: INACTIVE (Guard Paused)", fg=THEME["status_warning"])
            self.btn_toggle_rt.config(text="Start Guard")

        if hasattr(self, "sentinel_rows"):
            b_act = self.engine.behavioral_monitor.is_running
            self.sentinel_rows["behavioral"].config(
                text=f"● Behavioral Process Monitor: {'ACTIVE' if b_act else 'STANDBY'}",
                fg=THEME["status_safe"] if b_act else THEME["text_muted"],
            )
            r_act = self.engine.ransomware_shield.is_running
            c_cnt = len(self.engine.ransomware_shield.canaries)
            self.sentinel_rows["ransomware"].config(
                text=f"● Ransomware Honeypot Shield: {'ACTIVE' if r_act else 'STANDBY'} ({c_cnt} Canaries)",
                fg=THEME["status_safe"] if r_act else THEME["text_muted"],
            )
            u_act = self.engine.usb_sentinel.is_running
            self.sentinel_rows["usb"].config(
                text=f"● Removable USB Sentinel: {'ACTIVE' if u_act else 'STANDBY'}",
                fg=THEME["status_safe"] if u_act else THEME["text_muted"],
            )
            self.sentinel_rows["authenticode"].config(
                text="● Authenticode WinTrust checks: Available when a file is inspected",
                fg=THEME["text_secondary"],
            )

        if hasattr(self, "firewall_view") and hasattr(self.firewall_view, "refresh_data"):
            self.firewall_view.refresh_data()
        if hasattr(self, "edr_view") and hasattr(self.edr_view, "refresh_data"):
            self.edr_view.refresh_data()

    def _on_toggle_realtime(self) -> None:
        if self.engine.realtime_guard.is_running:
            self.engine.realtime_guard.stop()
        else:
            self.engine.realtime_guard.start()
        settings = load_settings()
        settings["realtime_protection_enabled"] = bool(self.engine.realtime_guard.is_running)
        save_settings(settings)
        self.refresh_data()
        self.engine._update_system_status()

    def _on_add_folder(self) -> None:
        new_dir = filedialog.askdirectory(title="Select Folder to Monitor in Real-Time")
        if new_dir:
            settings = load_settings()
            dirs = settings.get("monitored_directories", [])
            if new_dir not in dirs:
                dirs.append(new_dir)
                settings["monitored_directories"] = dirs
                save_settings(settings)
                self.engine.realtime_guard.update_monitored_paths()
                self.refresh_data()

    def _on_remove_folder(self) -> None:
        selected = self.folders_listbox.curselection()
        if not selected:
            return
        folder = self.folders_listbox.get(selected[0])
        settings = load_settings()
        dirs = settings.get("monitored_directories", [])
        if folder in dirs:
            dirs.remove(folder)
            settings["monitored_directories"] = dirs
            save_settings(settings)
            self.engine.realtime_guard.update_monitored_paths()
            self.refresh_data()

    def _on_check_url(self) -> None:
        url = self.url_entry.get().strip()
        if not url:
            return

        res = self.engine.web_shield.check_url(url)
        if res.get("is_threat"):
            self.web_result_title.config(text=f"⚠️ BLOCKED: {res.get('threat_name')}", fg=THEME["status_threat"])
            self.web_result_details.config(
                text=f"Severity: {res.get('severity')}\nRisk Score: {res.get('risk_score', 0)}/100\nReason: {res.get('reason')}",
                fg=THEME["text_primary"],
            )
        else:
            verdict = str(res.get("verdict", "UNKNOWN")).upper()
            reason = str(res.get("reason", "No reliable offline verdict is available."))
            score = res.get("risk_score", "Unknown")
            if verdict == "SUSPICIOUS":
                title, color = "⚠️ SUSPICIOUS URL PATTERN", THEME["status_warning"]
            elif verdict == "SAFE":
                title, color = "NO KNOWN OFFLINE INDICATORS", THEME["status_safe"]
                reason += " This offline result does not verify the destination or guarantee safety."
            else:
                title, color = "UNKNOWN URL STATUS", THEME["status_warning"]
            self.web_result_title.config(text=title, fg=color)
            self.web_result_details.config(
                text=f"Verdict: {verdict}\nReason: {reason}\nOffline risk score: {score}/100",
                fg=THEME["text_secondary"],
            )
