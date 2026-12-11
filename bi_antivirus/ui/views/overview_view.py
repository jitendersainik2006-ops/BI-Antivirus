"""
BI Antivirus - Overview View (Dashboard Home)
Displays main protection status shield, telemetry metrics, and scan launch cards.
"""

import json
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from pathlib import Path
from typing import Callable, Optional

from bi_antivirus.config import THEME, APP_NAME, APP_SUBTITLE, DATA_DIR
from bi_antivirus.ui.widgets.cards import StatusShield, StatCard, ActionCard


class OverviewView(tk.Frame):
    """Primary dashboard view showing protection health, quick metrics, and scan launch cards."""

    def __init__(
        self,
        parent,
        engine,
        on_start_quick_scan: Callable[[], None],
        on_start_full_scan: Callable[[], None],
        on_start_custom_scan: Callable[[Path], None],
        on_navigate: Optional[Callable[[str], None]] = None,
        **kwargs,
    ):
        super().__init__(parent, bg=THEME["bg_darkest"], **kwargs)
        self.engine = engine
        self.on_start_quick_scan = on_start_quick_scan
        self.on_start_full_scan = on_start_full_scan
        self.on_start_custom_scan = on_start_custom_scan
        self.on_navigate = on_navigate

        self._build_ui()

    def _navigate(self, target: str) -> None:
        if self.on_navigate:
            self.on_navigate(target)

    def _open_membership(self) -> None:
        self._navigate("scan")
        top = self.winfo_toplevel()
        if hasattr(top, "views") and "scan" in top.views:
            scan_v = top.views["scan"]
            if hasattr(scan_v, "_open_activation_dialog"):
                self.after(50, scan_v._open_activation_dialog)

    def _open_rocket_boost(self) -> None:
        from bi_antivirus.ui.views.rocket_boost_view import RocketBoostDialog
        RocketBoostDialog(self, self.engine)

    def _open_performance_center(self) -> None:
        from bi_antivirus.ui.views.performance_center_view import PerformanceCenterDialog
        PerformanceCenterDialog(self, self.engine)

    def _open_privacy_advisor(self) -> None:
        from bi_antivirus.ui.views.privacy_advisor_view import PrivacyAdvisorDialog
        PrivacyAdvisorDialog(self, self.engine, on_navigate=self.on_navigate)

    def _build_ui(self) -> None:
        # 0. Welcome & Membership Header Strip
        welcome_bar = tk.Frame(self, bg=THEME["bg_darkest"])
        welcome_bar.pack(fill="x", padx=20, pady=(14, 8))

        w_left = tk.Frame(welcome_bar, bg=THEME["bg_darkest"])
        w_left.pack(side="left", fill="x", expand=True)

        tk.Label(
            w_left,
            text="Welcome to BI Antivirus",
            bg=THEME["bg_darkest"],
            fg=THEME["accent_primary"],
            font=(THEME["font_family"], 13, "bold"),
            anchor="w",
        ).pack(fill="x")

        tk.Label(
            w_left,
            text="All-in-One PC Security Overview  •  Black Intel Cyber Defense",
            bg=THEME["bg_darkest"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 9),
            anchor="w",
        ).pack(fill="x")

        w_right = tk.Frame(welcome_bar, bg=THEME["bg_darkest"])
        w_right.pack(side="right")

        self.membership_pill = tk.Label(
            w_right,
            text="FREE EDITION",
            bg=THEME["bg_panel"],
            fg=THEME["accent_primary"],
            font=(THEME["font_family"], 8, "bold"),
            padx=10,
            pady=5,
            highlightbackground=THEME["border_gold"],
            highlightthickness=1,
        )
        self.membership_pill.pack(side="left", padx=(0, 8))

        self.btn_privacy_advisor = ttk.Button(
            w_right,
            text="🛡️ Privacy Advisor",
            style="Secondary.TButton",
            command=self._open_privacy_advisor,
        )
        self.btn_privacy_advisor.pack(side="left", padx=(0, 8))

        self.btn_performance_center = ttk.Button(
            w_right,
            text="⚡ Performance Center",
            style="Secondary.TButton",
            command=self._open_performance_center,
        )
        self.btn_performance_center.pack(side="left", padx=(0, 8))

        self.btn_membership = ttk.Button(
            w_right,
            text="👑 Membership",
            style="Secondary.TButton",
            command=self._open_membership,
        )
        self.btn_membership.pack(side="left")

        # 1. Main Protection Hero Banner
        hero_frame = tk.Frame(self, bg=THEME["bg_panel"], padx=20, pady=14)
        hero_frame.pack(fill="x", padx=20, pady=(0, 10))
        hero_frame.configure(highlightbackground=THEME["border_gold"], highlightthickness=1)

        self.shield = StatusShield(hero_frame, size=86, status="PROTECTED")
        self.shield.pack(side="left", padx=(0, 18))

        text_frame = tk.Frame(hero_frame, bg=THEME["bg_panel"])
        text_frame.pack(side="left", fill="both", expand=True)

        self.status_title = tk.Label(
            text_frame,
            text="YOU ARE PROTECTED",
            bg=THEME["bg_panel"],
            fg=THEME["status_safe"],
            font=(THEME["font_family"], 16, "bold"),
            anchor="w",
        )
        self.status_title.pack(fill="x")

        self.status_desc = tk.Label(
            text_frame,
            text="Real-time protection and malware definitions are keeping your PC safe.",
            bg=THEME["bg_panel"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 10),
            anchor="w",
        )
        self.status_desc.pack(fill="x", pady=(2, 4))

        self.status_meta = tk.Label(
            text_frame,
            text="Definitions: Up to Date | Last Scan: Never | Quarantine: 0 Items",
            bg=THEME["bg_panel"],
            fg=THEME["text_muted"],
            font=(THEME["font_family"], 9),
            anchor="w",
        )
        self.status_meta.pack(fill="x")

        hero_action = tk.Frame(hero_frame, bg=THEME["bg_panel"])
        hero_action.pack(side="right", padx=(16, 0))

        self.btn_hero_quick_scan = ttk.Button(
            hero_action,
            text="⚡ Quick Scan",
            style="Primary.TButton",
            command=self.on_start_quick_scan,
        )
        self.btn_hero_quick_scan.pack(fill="x", pady=(0, 4))

        quick_sub = tk.Label(
            hero_action,
            text="Check key PC areas",
            bg=THEME["bg_panel"],
            fg=THEME["text_muted"],
            font=(THEME["font_family"], 8),
            wraplength=130,
            justify="center",
            anchor="center",
        )
        quick_sub.pack(fill="x", pady=(0, 6))

        self.btn_hero_rocket_boost = ttk.Button(
            hero_action,
            text="🚀 Rocket Boost",
            style="Secondary.TButton",
            command=self._open_rocket_boost,
        )
        self.btn_hero_rocket_boost.pack(fill="x")

        # 2. Metric Stat Cards Grid (Black & Gold)
        stats_grid = tk.Frame(self, bg=THEME["bg_darkest"])
        stats_grid.pack(fill="x", padx=20, pady=(0, 10))
        for col_i in range(4):
            stats_grid.columnconfigure(col_i, weight=1)

        self.card_signatures = StatCard(
            stats_grid,
            title="Signatures Active",
            value="Loading...",
            subtext="Verified Threat Rules",
            accent=THEME["accent_primary"],
        )
        self.card_signatures.grid(row=0, column=0, sticky="nsew", padx=(0, 8))

        self.card_scanned = StatCard(
            stats_grid,
            title="Files Scanned",
            value="0",
            subtext="Total Files Checked",
            accent=THEME["accent_primary"],
        )
        self.card_scanned.grid(row=0, column=1, sticky="nsew", padx=4)

        self.card_threats = StatCard(
            stats_grid,
            title="Threats Found",
            value="0",
            subtext="Detected & Logged",
            accent=THEME["status_threat"],
        )
        self.card_threats.grid(row=0, column=2, sticky="nsew", padx=4)

        self.card_vault = StatCard(
            stats_grid,
            title="Quarantine Vault",
            value="0",
            subtext="Safely Isolated",
            accent=THEME["border_gold"],
        )
        self.card_vault.grid(row=0, column=3, sticky="nsew", padx=(8, 0))

        # 3. Protection Overview & System Security Mode (2 Balanced Cards)
        mid_grid = tk.Frame(self, bg=THEME["bg_darkest"])
        mid_grid.pack(fill="x", padx=20, pady=(0, 10))
        mid_grid.columnconfigure(0, weight=1)
        mid_grid.columnconfigure(1, weight=1)

        # Left: Protection Status Card
        prot_card = tk.Frame(mid_grid, bg=THEME["bg_panel"], padx=16, pady=10)
        prot_card.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        prot_card.configure(highlightbackground=THEME["border"], highlightthickness=1)

        tk.Label(
            prot_card,
            text="PROTECTION STATUS",
            bg=THEME["bg_panel"],
            fg=THEME["accent_primary"],
            font=(THEME["font_family"], 9, "bold"),
            anchor="w",
        ).pack(fill="x", pady=(0, 6))

        sent_row = tk.Frame(prot_card, bg=THEME["bg_panel"])
        sent_row.pack(fill="x")
        sent_row.columnconfigure(0, weight=1)
        sent_row.columnconfigure(1, weight=1)

        self.sentinel_labels = {}
        sentinel_configs = [
            ("realtime", "● Real-Time Guard: ACTIVE", 0, 0),
            ("behavioral", "● Behavioral Guard: ACTIVE", 0, 1),
            ("ransomware", "● Ransomware Shield: ACTIVE", 1, 0),
            ("usb", "● USB Sentinel: ACTIVE", 1, 1),
        ]
        for key, text, r_i, c_i in sentinel_configs:
            lbl = tk.Label(
                sent_row,
                text=text,
                bg=THEME["bg_panel"],
                fg=THEME["status_safe"],
                font=(THEME["font_family"], 8, "bold"),
                anchor="w",
            )
            lbl.grid(row=r_i, column=c_i, sticky="w", pady=2, padx=(0, 8))
            self.sentinel_labels[key] = lbl

        # Right: System Security & Mode Card
        self.enforcement_frame = tk.Frame(mid_grid, bg=THEME["bg_panel"], padx=16, pady=10)
        self.enforcement_frame.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
        self.enforcement_frame.configure(highlightbackground=THEME["border"], highlightthickness=1)

        self.enforcement_title = tk.Label(
            self.enforcement_frame,
            text="STANDARD PROTECTION MODE",
            bg=THEME["bg_panel"],
            fg=THEME["accent_primary"],
            font=(THEME["font_family"], 9, "bold"),
            anchor="w",
        )
        self.enforcement_title.pack(fill="x")

        self.enforcement_subtext = tk.Label(
            self.enforcement_frame,
            text="Scanning, quarantine, and history work normally.",
            bg=THEME["bg_panel"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 8),
            wraplength=360,
            justify="left",
            anchor="w",
        )
        self.enforcement_subtext.pack(fill="x", pady=(2, 6))

        diag_btns = tk.Frame(self.enforcement_frame, bg=THEME["bg_panel"])
        diag_btns.pack(fill="x")

        self.btn_priv_details = ttk.Button(
            diag_btns,
            text="Permissions",
            style="Secondary.TButton",
            command=self._show_privilege_details_dialog,
        )
        self.btn_priv_details.pack(side="left", padx=(0, 8))

        self.btn_system_diag = ttk.Button(
            diag_btns,
            text="System Health",
            style="Secondary.TButton",
            command=self._show_system_diagnostics_dialog,
        )
        self.btn_system_diag.pack(side="left")

        # 4. Action Cards Grid (Scan Options)
        section_lbl = tk.Label(
            self,
            text="SCAN YOUR COMPUTER",
            bg=THEME["bg_darkest"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 9, "bold"),
            anchor="w",
        )
        section_lbl.pack(fill="x", padx=20, pady=(2, 6))

        actions_grid = tk.Frame(self, bg=THEME["bg_darkest"])
        actions_grid.pack(fill="both", expand=True, padx=20, pady=(0, 10))
        actions_grid.columnconfigure(0, weight=1)
        actions_grid.columnconfigure(1, weight=1)
        actions_grid.columnconfigure(2, weight=1)

        card_quick = ActionCard(
            actions_grid,
            title="Quick Scan",
            description="Quickly check important areas of your PC, including Downloads, Desktop, and startup items.",
            button_text="Start Quick Scan",
            on_click=self.on_start_quick_scan,
            accent=THEME["accent_primary"],
        )
        card_quick.grid(row=0, column=0, sticky="nsew", padx=(0, 8))

        card_full = ActionCard(
            actions_grid,
            title="Full System Scan",
            description="Check accessible files and folders across your computer for hidden threats.",
            button_text="Start System Scan",
            on_click=self.on_start_full_scan,
            accent=THEME["border_gold"],
        )
        card_full.grid(row=0, column=1, sticky="nsew", padx=4)

        card_custom = ActionCard(
            actions_grid,
            title="Custom Scan",
            description="Choose a specific file, folder, or USB drive on your PC to check.",
            button_text="Choose Folder...",
            on_click=self._prompt_custom_scan,
            accent=THEME["accent_secondary"],
        )
        card_custom.grid(row=0, column=2, sticky="nsew", padx=(8, 0))

        # 5. Organized Feature Shortcuts
        shortcuts_lbl = tk.Label(
            self,
            text="QUICK SHORTCUTS",
            bg=THEME["bg_darkest"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 9, "bold"),
            anchor="w",
        )
        shortcuts_lbl.pack(fill="x", padx=20, pady=(2, 6))

        shortcuts_grid = tk.Frame(self, bg=THEME["bg_darkest"])
        shortcuts_grid.pack(fill="x", padx=20, pady=(0, 14))
        for col_i in range(4):
            shortcuts_grid.columnconfigure(col_i, weight=1)

        self.btn_nav_quarantine = ttk.Button(
            shortcuts_grid,
            text="📦 Quarantine Vault",
            style="Secondary.TButton",
            command=lambda: self._navigate("quarantine"),
        )
        self.btn_nav_quarantine.grid(row=0, column=0, sticky="ew", padx=(0, 5))

        self.btn_nav_protection = ttk.Button(
            shortcuts_grid,
            text="🌐 Protection Shields",
            style="Secondary.TButton",
            command=lambda: self._navigate("protection"),
        )
        self.btn_nav_protection.grid(row=0, column=1, sticky="ew", padx=5)

        self.btn_nav_history = ttk.Button(
            shortcuts_grid,
            text="📜 Threat History",
            style="Secondary.TButton",
            command=lambda: self._navigate("history"),
        )
        self.btn_nav_history.grid(row=0, column=2, sticky="ew", padx=5)

        self.btn_nav_settings = ttk.Button(
            shortcuts_grid,
            text="⚙️ Settings & Schedule",
            style="Secondary.TButton",
            command=lambda: self._navigate("settings"),
        )
        self.btn_nav_settings.grid(row=0, column=3, sticky="ew", padx=(5, 0))

        self.refresh_data()

    def _prompt_custom_scan(self) -> None:
        """Open folder dialog to select custom scan target."""
        folder = filedialog.askdirectory(title="Select Folder to Scan with BI Antivirus")
        if folder:
            self.on_start_custom_scan(Path(folder))

    def refresh_data(self) -> None:
        """Update metrics and shield state."""
        summary = self.engine.get_dashboard_summary()
        status = summary["status"]

        if status == "PROTECTED":
            self.status_title.config(text="YOU ARE PROTECTED", fg=THEME["status_safe"])
            self.shield.set_status("PROTECTED")
        elif status == "THREAT_DETECTED":
            self.status_title.config(text="ACTION REQUIRED - THREAT DETECTED", fg=THEME["status_threat"])
            self.shield.set_status("THREAT_DETECTED")
        elif status == "SCANNING":
            self.status_title.config(text="SCANNING SYSTEM IN PROGRESS", fg=THEME["status_warning"])
            self.shield.set_status("SCANNING")
        else:
            self.status_title.config(text="ATTENTION NEEDED", fg=THEME["status_warning"])
            self.shield.set_status("WARNING")

        self.status_meta.config(
            text=f"Definitions: {summary['definition_version']} | Last Scan: {summary['last_scan_time']} | Vault: {summary['quarantined_items_count']} Items"
        )

        self.card_signatures.update_value(str(summary["total_signatures"]))
        self.card_scanned.update_value(f"{summary['total_files_scanned']:,}")
        self.card_threats.update_value(str(summary["total_threats_found"]))
        self.card_vault.update_value(str(summary["quarantined_items_count"]))

        # Update Membership Pill
        if hasattr(self, "membership_pill") and hasattr(self.engine, "licensing"):
            lic = self.engine.licensing.get_status_summary()
            if lic.get("is_premium"):
                self.membership_pill.config(
                    text=f"👑 PREMIUM ({lic.get('plan_type', 'ACTIVE')})",
                    fg=THEME["accent_primary"],
                    highlightbackground=THEME["accent_primary"],
                )
            else:
                rem = lic.get("remaining_scans", 5)
                mx = lic.get("max_free_scans_per_day", 5)
                self.membership_pill.config(
                    text=f"FREE EDITION • {rem}/{mx} Scans Left",
                    fg=THEME["text_secondary"],
                    highlightbackground=THEME["border"],
                )

        # Update Protection Status rows
        if hasattr(self, "sentinel_labels"):
            rt_act = self.engine.realtime_guard.is_running
            self.sentinel_labels["realtime"].config(
                text=f"● Real-Time: {'ON' if rt_act else 'OFF'}",
                fg=THEME["status_safe"] if rt_act else THEME["status_warning"],
            )
            bh_act = bool(summary.get("behavioral_active"))
            self.sentinel_labels["behavioral"].config(
                text=f"● Behavioral: {'ACTIVE' if bh_act else 'STANDBY'}",
                fg=THEME["status_safe"] if bh_act else THEME["text_muted"],
            )
            rn_act = bool(summary.get("ransomware_shield_active"))
            self.sentinel_labels["ransomware"].config(
                text=f"● Ransomware: {'ACTIVE' if rn_act else 'STANDBY'}",
                fg=THEME["status_safe"] if rn_act else THEME["text_muted"],
            )
            usb_act = bool(summary.get("usb_sentinel_active"))
            self.sentinel_labels["usb"].config(
                text=f"● USB Guard: {'ACTIVE' if usb_act else 'STANDBY'}",
                fg=THEME["status_safe"] if usb_act else THEME["text_muted"],
            )

        # Update Operating Mode & Enforcement Banner
        enf = summary.get("enforcement_details", {})
        if enf and hasattr(self, "enforcement_title"):
            is_adm = enf.get("is_admin", False)
            title_text = "🛡️ Full Windows Protection Active (Administrator)" if is_adm else "ℹ️ Standard Protection Mode (Standard User)"
            self.enforcement_title.config(
                text=title_text,
                fg=enf.get("status_color", THEME["status_safe"]),
            )
            sub = (
                "All scanning, quarantine, and Windows-wide controls are active."
                if is_adm
                else "Scanning, quarantine, and history work normally. Firewall edits need Admin."
            )
            self.enforcement_subtext.config(text=sub)
            border_color = enf.get("status_color", THEME["border"])
            self.enforcement_frame.configure(highlightbackground=border_color)

    def _show_privilege_details_dialog(self) -> None:
        """Display dialog explaining permission state, available vs audit-only capabilities."""
        summary = self.engine.get_dashboard_summary()
        enf = summary.get("enforcement_details", {})
        if not enf:
            from bi_antivirus.core.privilege_manager import PrivilegeManager
            enf = PrivilegeManager.get_enforcement_details()

        dialog = tk.Toplevel(self)
        dialog.title("Operating Privilege & Host Enforcement Details")
        dialog.geometry("720x520")
        dialog.configure(bg=THEME["bg_dark"])
        dialog.transient(self)
        dialog.grab_set()

        hdr = tk.Frame(dialog, bg=THEME["bg_panel"], padx=16, pady=12)
        hdr.pack(fill="x", padx=14, pady=14)
        tk.Label(
            hdr,
            text=enf.get("mode_title", "Privilege State"),
            font=(THEME["font_family"], 12, "bold"),
            bg=THEME["bg_panel"],
            fg=enf.get("status_color", THEME["text_primary"]),
        ).pack(anchor="w")
        tk.Label(
            hdr,
            text=f"Process Security Token: {enf.get('integrity_level', 'Unknown')}",
            font=(THEME["font_family"], 9),
            bg=THEME["bg_panel"],
            fg=THEME["text_secondary"],
        ).pack(anchor="w", pady=(2, 0))

        expl_frame = tk.Frame(dialog, bg=THEME["bg_dark"], padx=14)
        expl_frame.pack(fill="x")
        tk.Label(
            expl_frame,
            text=enf.get("explanation", ""),
            font=(THEME["font_family"], 9),
            bg=THEME["bg_dark"],
            fg=THEME["text_primary"],
            wraplength=680,
            justify="left",
        ).pack(anchor="w", pady=(0, 10))

        tree_frame = tk.Frame(dialog, bg=THEME["bg_dark"], padx=14)
        tree_frame.pack(fill="both", expand=True)

        columns = ("feature", "state", "enforcement", "elevation")
        tree = ttk.Treeview(tree_frame, columns=columns, show="headings", height=8)
        tree.heading("feature", text="Security Subsystem")
        tree.heading("state", text="Operational State")
        tree.heading("enforcement", text="Enforcement Mode")
        tree.heading("elevation", text="Admin Required?")

        tree.column("feature", width=220)
        tree.column("state", width=120)
        tree.column("enforcement", width=230)
        tree.column("elevation", width=110)

        for fid, f in enf.get("features", {}).items():
            tree.insert("", "end", values=(
                f["name"],
                f["state"],
                f["enforcement"],
                "Yes" if f["requires_elevation"] else "No",
            ))

        tree.pack(fill="both", expand=True)

        btn_box = tk.Frame(dialog, bg=THEME["bg_dark"], padx=14, pady=12)
        btn_box.pack(fill="x")
        ttk.Button(btn_box, text="Close", command=dialog.destroy).pack(side="right")

    def _show_system_diagnostics_dialog(self) -> None:
        """Open master Windows host environment compatibility and diagnostics dialog."""
        from bi_antivirus.core.windows_compat import WindowsCompatibilityAuditor
        auditor = WindowsCompatibilityAuditor()
        report = auditor.run_full_audit()

        dialog = tk.Toplevel(self)
        dialog.title("Windows Host Environment & Pre-Flight Diagnostics")
        dialog.geometry("740x540")
        dialog.configure(bg=THEME["bg_dark"])
        dialog.transient(self)
        dialog.grab_set()

        hdr = tk.Frame(dialog, bg=THEME["bg_panel"], padx=16, pady=12)
        hdr.pack(fill="x", padx=14, pady=14)
        
        status_color = THEME["status_safe"] if report["overall_readiness"] == "READY" else THEME["status_warning"]
        tk.Label(
            hdr,
            text=f"System Readiness: {report['overall_readiness']}",
            font=(THEME["font_family"], 13, "bold"),
            bg=THEME["bg_panel"],
            fg=status_color,
        ).pack(anchor="w")

        tk.Label(
            hdr,
            text=f"{report['app_name']} v{report['app_version']} | Engine: {report['engine_version']}",
            font=(THEME["font_family"], 9),
            bg=THEME["bg_panel"],
            fg=THEME["text_secondary"],
        ).pack(anchor="w", pady=(2, 0))

        # Detail Table
        tree_frame = tk.Frame(dialog, bg=THEME["bg_dark"], padx=14)
        tree_frame.pack(fill="both", expand=True)

        columns = ("component", "status", "detail")
        tree = ttk.Treeview(tree_frame, columns=columns, show="headings", height=10)
        tree.heading("component", text="Component / Subsystem")
        tree.heading("status", text="Verification Status")
        tree.heading("detail", text="Diagnostic Finding")

        tree.column("component", width=180)
        tree.column("status", width=110, anchor="center")
        tree.column("detail", width=410)

        checks = report.get("checks", {})
        
        # Python
        py = checks.get("python", {})
        tree.insert("", "end", values=("Python Runtime", py.get("status", "N/A"), f"v{py.get('version')} (64-bit={py.get('is_64bit')})"))
        
        # Windows
        win = checks.get("windows", {})
        tree.insert("", "end", values=("Windows OS", win.get("status", "N/A"), f"{win.get('release')} Build {win.get('build')} ({win.get('edition')})"))
        
        # Privileges
        priv = checks.get("privileges", {})
        tree.insert("", "end", values=("Token Integrity", "ACTIVE", f"{priv.get('enforcement_mode')} ({priv.get('full_enforcement_subsystems')} active, {priv.get('audit_only_subsystems')} audit)"))
        
        # Storage
        st = checks.get("storage", {})
        tree.insert("", "end", values=("Storage Target", st.get("status", "N/A"), f"{st.get('drive')} drive ({st.get('free_space_gb')} GB free, write=OK)"))
        
        # SQLite
        sq = checks.get("sqlite", {})
        tree.insert("", "end", values=("SQLite Databases", sq.get("status", "N/A"), f"v{sq.get('sqlite_version')} - All databases verified intact with WAL mode"))
        
        # Crypto
        cr = checks.get("cryptography", {})
        tree.insert("", "end", values=("Native DPAPI/CNG", cr.get("status", "N/A"), cr.get("note", "DPAPI available")))
        
        # Defender
        df = checks.get("defender_coexistence", {})
        tree.insert("", "end", values=("Windows Defender", df.get("status", "N/A"), df.get("details", "Mutual coexistence active")))

        tree.pack(fill="both", expand=True)

        # Footer Buttons
        btn_box = tk.Frame(dialog, bg=THEME["bg_dark"], padx=14, pady=12)
        btn_box.pack(fill="x")

        def _export():
            out_p = DATA_DIR / "system_diagnostics.json"
            with open(out_p, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2)
            messagebox.showinfo("Export Diagnostics", f"Diagnostic report exported to:\n{out_p}")

        ttk.Button(btn_box, text="Export JSON", command=_export).pack(side="left")
        ttk.Button(btn_box, text="Close", command=dialog.destroy).pack(side="right")


