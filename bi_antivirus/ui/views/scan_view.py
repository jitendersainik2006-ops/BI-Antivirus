"""
BI Antivirus - Scan View
Real-time scanning dashboard with progress bars, live file ticker, telemetry,
quick scan launchers, understandable completion summaries, and threat resolution.
"""

import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from pathlib import Path
from typing import Dict, Any, Optional, Callable

from bi_antivirus.config import (
    THEME,
    SCAN_TYPE_DEEP,
    SCAN_TYPE_QUICK,
    SCAN_TYPE_FULL,
    SCAN_TYPE_CUSTOM,
    EDITION_FREE,
    EDITION_PREMIUM,
)
from bi_antivirus.ui.widgets.cards import CircularScanRing


class ScanView(tk.Frame):
    """Active scan progress monitor, scan launcher, and real-time threat resolution view."""

    def __init__(
        self,
        parent,
        engine,
        on_start_quick_scan: Optional[Callable[[], None]] = None,
        on_start_full_scan: Optional[Callable[[], None]] = None,
        on_start_custom_scan: Optional[Callable[[Path], None]] = None,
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
        self._update_quota_display()

    def _build_ui(self) -> None:
        # 1. Header & Launch Controls Box
        header_frame = tk.Frame(self, bg=THEME["bg_panel"], padx=20, pady=16)
        header_frame.pack(fill="x", padx=20, pady=(20, 12))
        header_frame.configure(highlightbackground=THEME["border"], highlightthickness=1)

        # Header Title Row
        title_row = tk.Frame(header_frame, bg=THEME["bg_panel"])
        title_row.pack(fill="x")

        self.scan_title_lbl = tk.Label(
            title_row,
            text="SCAN CENTER",
            bg=THEME["bg_panel"],
            fg=THEME["text_primary"],
            font=(THEME["font_family"], 14, "bold"),
            anchor="w",
        )
        self.scan_title_lbl.pack(side="left")

        # Scan Launcher Quick Buttons
        launch_btns = tk.Frame(title_row, bg=THEME["bg_panel"])
        launch_btns.pack(side="right")

        self.btn_run_quick = ttk.Button(
            launch_btns,
            text="⚡ Quick Scan",
            style="Primary.TButton",
            command=self._launch_quick,
        )
        self.btn_run_quick.pack(side="left", padx=(0, 6))

        self.btn_run_full = ttk.Button(
            launch_btns,
            text="🛡️ System Scan",
            style="Secondary.TButton",
            command=self._launch_full,
        )
        self.btn_run_full.pack(side="left", padx=(0, 6))

        self.btn_run_deep = ttk.Button(
            launch_btns,
            text="💎 Deep Scan",
            style="Secondary.TButton",
            command=self._launch_deep,
        )
        self.btn_run_deep.pack(side="left", padx=(0, 6))

        self.btn_run_custom = ttk.Button(
            launch_btns,
            text="📁 Custom Scan...",
            style="Secondary.TButton",
            command=self._launch_custom,
        )
        self.btn_run_custom.pack(side="left")

        # Specialized Security Tools Row (Vulnerability Scan, Rescue Environment, Schedule & Right-Click)
        tools_row = tk.Frame(header_frame, bg=THEME["bg_panel"])
        tools_row.pack(fill="x", pady=(8, 0))

        self.btn_run_vuln = ttk.Button(
            tools_row,
            text="🔎 Vulnerability Scan",
            style="Secondary.TButton",
            command=self._open_vulnerability_dialog,
        )
        self.btn_run_vuln.pack(side="left", padx=(0, 8))

        self.btn_rescue_env = ttk.Button(
            tools_row,
            text="🚑 Rescue Environment",
            style="Secondary.TButton",
            command=self._open_rescue_dialog,
        )
        self.btn_rescue_env.pack(side="left", padx=(0, 8))

        self.btn_rocket_boost = ttk.Button(
            tools_row,
            text="🚀 Smart Scan + Rocket Boost",
            style="Primary.TButton",
            command=self._open_rocket_boost_dialog,
        )
        self.btn_rocket_boost.pack(side="left", padx=(0, 8))

        if self.on_navigate:
            self.btn_sched_shortcut = ttk.Button(
                tools_row,
                text="🕒 Scheduled & Right-Click Scan",
                style="Secondary.TButton",
                command=lambda: self.on_navigate("settings"),
            )
            self.btn_sched_shortcut.pack(side="left")

        tools_hint = tk.Label(
            header_frame,
            text=(
                "Quick Scan: important areas  •  System Scan: accessible files across your PC  •  "
                "Vulnerability Scan: Windows security settings  •  Rescue: offline recovery"
            ),
            bg=THEME["bg_panel"],
            fg=THEME["text_muted"],
            font=(THEME["font_family"], 8),
            anchor="w",
        )
        tools_hint.pack(fill="x", pady=(6, 0))

        # Edition & Scan Allowance Quota Banner
        self.quota_frame = tk.Frame(header_frame, bg=THEME["bg_panel"])
        self.quota_frame.pack(fill="x", pady=(10, 4))

        self.quota_badge = tk.Label(
            self.quota_frame,
            text="[FREE EDITION]",
            bg="#222530",
            fg=THEME["accent_primary"],
            font=(THEME["font_family"], 9, "bold"),
            padx=8,
            pady=2,
        )
        self.quota_badge.pack(side="left", padx=(0, 8))

        self.quota_text = tk.Label(
            self.quota_frame,
            text="Checking scan allowance...",
            bg=THEME["bg_panel"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 9),
        )
        self.quota_text.pack(side="left")

        self.btn_activate_prem = tk.Button(
            self.quota_frame,
            text="Upgrade to Premium 💎",
            bg=THEME["bg_panel"],
            fg=THEME["accent_primary"],
            activebackground=THEME["bg_panel_hover"],
            activeforeground=THEME["accent_hover"],
            font=(THEME["font_family"], 9, "underline"),
            bd=0,
            cursor="hand2",
            command=self._open_activation_dialog,
        )
        self.btn_activate_prem.pack(side="right")

        self.scan_desc_lbl = tk.Label(
            header_frame,
            text="Ready when you are. Scans start only when you click a button above.",
            bg=THEME["bg_panel"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 10),
            anchor="w",
        )
        self.scan_desc_lbl.pack(fill="x", pady=(8, 10))

        # Progress bar + Circular Scan Ring
        prog_row = tk.Frame(header_frame, bg=THEME["bg_panel"])
        prog_row.pack(fill="x", pady=(0, 10))

        self.scan_ring = CircularScanRing(prog_row, size=40)
        self.scan_ring.pack(side="left", padx=(0, 10))

        self.progress_bar = ttk.Progressbar(
            prog_row,
            style="Cyber.Horizontal.TProgressbar",
            mode="indeterminate",
        )
        self.progress_bar.pack(side="left", fill="x", expand=True)

        # Current File Ticker
        ticker_frame = tk.Frame(header_frame, bg=THEME["bg_input"], padx=10, pady=6)
        ticker_frame.pack(fill="x")

        self.current_file_lbl = tk.Label(
            ticker_frame,
            text="Current File: Idle",
            bg=THEME["bg_input"],
            fg=THEME["text_muted"],
            font=(THEME["font_mono"], 8),
            anchor="w",
        )
        self.current_file_lbl.pack(fill="x")

        # Telemetry metrics row
        telemetry_row = tk.Frame(header_frame, bg=THEME["bg_panel"])
        telemetry_row.pack(fill="x", pady=(12, 0))

        self.metric_scanned = tk.Label(
            telemetry_row,
            text="Files Scanned: 0",
            bg=THEME["bg_panel"],
            fg=THEME["text_primary"],
            font=(THEME["font_family"], 9, "bold"),
        )
        self.metric_scanned.pack(side="left", padx=(0, 20))

        self.metric_threats = tk.Label(
            telemetry_row,
            text="Threats Found: 0",
            bg=THEME["bg_panel"],
            fg=THEME["status_safe"],
            font=(THEME["font_family"], 9, "bold"),
        )
        self.metric_threats.pack(side="left", padx=(0, 20))

        self.metric_skipped = tk.Label(
            telemetry_row,
            text="Skipped: 0",
            bg=THEME["bg_panel"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 9),
        )
        self.metric_skipped.pack(side="left", padx=(0, 20))

        self.metric_rate = tk.Label(
            telemetry_row,
            text="Speed: 0.0 f/s",
            bg=THEME["bg_panel"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 9),
        )
        self.metric_rate.pack(side="left", padx=(0, 20))

        self.metric_duration = tk.Label(
            telemetry_row,
            text="Duration: 0.0s",
            bg=THEME["bg_panel"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 9),
        )
        self.metric_duration.pack(side="left")

        # Control Buttons
        self.btn_cancel = ttk.Button(
            telemetry_row,
            text="Stop Scan",
            style="Danger.TButton",
            command=self._on_cancel,
        )
        self.btn_cancel.pack(side="right")

        self.btn_pause_resume = ttk.Button(
            telemetry_row,
            text="⏸ Pause",
            style="Secondary.TButton",
            command=self._on_toggle_pause,
        )
        self.btn_pause_resume.pack(side="right", padx=(0, 8))

        # 2. Completion Summary Card (Hidden when idle/scanning, shown on finish)
        self.summary_frame = tk.Frame(self, bg=THEME["bg_panel"], padx=16, pady=12)
        self.summary_frame.configure(highlightbackground=THEME["border"], highlightthickness=1)

        self.summary_icon = tk.Label(
            self.summary_frame,
            text="✓",
            bg=THEME["bg_panel"],
            fg=THEME["status_safe"],
            font=(THEME["font_family"], 18, "bold"),
        )
        self.summary_icon.pack(side="left", padx=(0, 12))

        summary_text_col = tk.Frame(self.summary_frame, bg=THEME["bg_panel"])
        summary_text_col.pack(side="left", fill="both", expand=True)

        self.summary_title = tk.Label(
            summary_text_col,
            text="Scan Finished: No Threats Found!",
            bg=THEME["bg_panel"],
            fg=THEME["status_safe"],
            font=(THEME["font_family"], 11, "bold"),
            anchor="w",
        )
        self.summary_title.pack(fill="x")

        self.summary_detail = tk.Label(
            summary_text_col,
            text="All scanned files passed signature and heuristic analysis. Your system is safe.",
            bg=THEME["bg_panel"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 9),
            anchor="w",
        )
        self.summary_detail.pack(fill="x", pady=(2, 0))

        # 3. Detected Threats Table Section
        threats_section = tk.Frame(self, bg=THEME["bg_darkest"])
        threats_section.pack(fill="both", expand=True, padx=20, pady=(0, 20))

        section_hdr = tk.Label(
            threats_section,
            text="DETECTED THREATS IN ACTIVE SESSION",
            bg=THEME["bg_darkest"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 10, "bold"),
            anchor="w",
        )
        section_hdr.pack(fill="x", pady=(5, 6))

        # Table container
        table_frame = tk.Frame(threats_section, bg=THEME["bg_input"])
        table_frame.pack(fill="both", expand=True)

        columns = ("severity", "threat_name", "family", "risk", "file_path")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings", selectmode="browse")

        self.tree.heading("severity", text="RISK LEVEL")
        self.tree.heading("threat_name", text="THREAT NAME")
        self.tree.heading("family", text="CATEGORY")
        self.tree.heading("risk", text="SCORE")
        self.tree.heading("file_path", text="FILE LOCATION")

        self.tree.column("severity", width=90, minwidth=75, anchor="center")
        self.tree.column("threat_name", width=190, minwidth=140)
        self.tree.column("family", width=110, minwidth=90)
        self.tree.column("risk", width=65, minwidth=50, anchor="center")
        self.tree.column("file_path", width=300, minwidth=180)

        scrollbar = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)

        self.tree.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        # Threat Action Controls & Plain-English Explanations
        action_bar = tk.Frame(threats_section, bg=THEME["bg_darkest"])
        action_bar.pack(fill="x", pady=(10, 0))

        self.btn_quarantine = ttk.Button(
            action_bar,
            text="📦 Quarantine Selected Threat",
            style="Primary.TButton",
            command=self._on_quarantine_selected,
        )
        self.btn_quarantine.pack(side="left", padx=(0, 8))

        self.btn_threat_details = ttk.Button(
            action_bar,
            text="🔍 View Threat Details",
            style="Secondary.TButton",
            command=self._on_view_threat_details,
        )
        self.btn_threat_details.pack(side="left", padx=(0, 14))
        self.tree.bind("<Double-1>", lambda _e: self._on_view_threat_details())

        self.help_lbl = tk.Label(
            action_bar,
            text="💡 Quarantining safely locks away the threat in an encrypted vault so it cannot harm your PC.",
            bg=THEME["bg_darkest"],
            fg=THEME["text_muted"],
            font=(THEME["font_family"], 9),
            anchor="w",
        )
        self.help_lbl.pack(side="left", fill="x", expand=True)

    def _update_quota_display(self) -> None:
        """Update quota badge and remaining scans display."""
        if not hasattr(self.engine, "licensing"):
            return
        summary = self.engine.licensing.get_status_summary()
        edition = summary.get("edition", "FREE")
        if edition == "PREMIUM":
            self.quota_badge.config(text="[PREMIUM ACTIVATED]", bg="#183020", fg=THEME["status_safe"])
            self.quota_text.config(text="Unlimited Deep Defense & Real-Time Monitoring active")
            self.btn_activate_prem.config(text="Subscription Details ℹ️")
        else:
            remaining = summary.get("remaining_scans", 0)
            max_s = summary.get("max_free_scans_per_day", 5)
            reset_txt = summary.get("reset_time_text", "midnight")
            self.quota_badge.config(text="[FREE EDITION]", bg="#222530", fg=THEME["accent_primary"])
            self.quota_text.config(text=f"{remaining} of {max_s} daily scans remaining (resets in {reset_txt})")
            self.btn_activate_prem.config(text="Upgrade to Premium 💎")

    def _launch_quick(self) -> None:
        if hasattr(self.engine, "licensing"):
            allowed, msg = self.engine.licensing.can_perform_scan(SCAN_TYPE_QUICK)
            if not allowed:
                messagebox.showwarning("Free Edition Scan Allowance", msg)
                self._open_activation_dialog()
                return

        if self.on_start_quick_scan:
            self.on_start_quick_scan()
        else:
            self.engine.start_quick_scan(progress_cb=self.update_progress)
        self._update_quota_display()

    def _launch_full(self) -> None:
        if hasattr(self.engine, "licensing"):
            allowed, msg = self.engine.licensing.can_perform_scan(SCAN_TYPE_FULL)
            if not allowed:
                messagebox.showwarning("Free Edition Scan Allowance", msg)
                self._open_activation_dialog()
                return

        if self.on_start_full_scan:
            self.on_start_full_scan()
        else:
            self.engine.start_full_scan(progress_cb=self.update_progress)
        self._update_quota_display()

    def _launch_deep(self) -> None:
        if hasattr(self.engine, "licensing"):
            allowed, msg = self.engine.licensing.can_perform_scan(SCAN_TYPE_DEEP)
            if not allowed:
                messagebox.showinfo("BI Antivirus Premium Feature", msg)
                self._open_activation_dialog()
                return

        self.engine.start_deep_scan(progress_cb=self.update_progress)
        self._update_quota_display()

    def _launch_custom(self) -> None:
        if hasattr(self.engine, "licensing"):
            allowed, msg = self.engine.licensing.can_perform_scan(SCAN_TYPE_CUSTOM)
            if not allowed:
                messagebox.showwarning("Free Edition Scan Allowance", msg)
                self._open_activation_dialog()
                return

        folder = filedialog.askdirectory(title="Select Folder to Scan with BI Antivirus")
        if folder:
            p = Path(folder)
            if self.on_start_custom_scan:
                self.on_start_custom_scan(p)
            else:
                self.engine.start_custom_scan(p, progress_cb=self.update_progress)
            self._update_quota_display()

    def _open_activation_dialog(self) -> None:
        """Open Premium Membership, Plan Comparison, Payment Verification, and Signed Token Activation Dialog."""
        dialog = tk.Toplevel(self)
        dialog.title("BI Antivirus Enterprise — Premium Membership & Activation")
        dialog.geometry("760x720")
        dialog.configure(bg=THEME["bg_darkest"])
        dialog.transient(self)
        dialog.grab_set()

        summary = self.engine.licensing.get_status_summary() if hasattr(self.engine, "licensing") else {}
        is_prem = summary.get("is_premium", False)

        # Dialog Header
        d_hdr = tk.Frame(dialog, bg=THEME["bg_panel"], padx=20, pady=14)
        d_hdr.pack(fill="x", padx=16, pady=(14, 8))
        d_hdr.configure(highlightbackground=THEME["border_highlight"] if is_prem else THEME["border"], highlightthickness=1)

        tk.Label(
            d_hdr,
            text="BI ANTIVIRUS ENTERPRISE — MEMBERSHIP & PLANS",
            bg=THEME["bg_panel"],
            fg=THEME["accent_primary"],
            font=(THEME["font_family"], 13, "bold"),
            anchor="w",
        ).pack(fill="x")

        if is_prem:
            rem_d = summary.get("remaining_days", -1)
            rem_txt = f"{rem_d} days remaining" if rem_d >= 0 else "Perpetual"
            status_txt = (
                f"Active Plan: {summary.get('edition')} ({summary.get('plan_type')})  |  "
                f"Activated: {summary.get('activated_date_text')}  |  "
                f"Expires: {summary.get('expiry_date_text')} ({rem_txt})"
            )
        else:
            status_txt = (
                f"Active Plan: FREE EDITION  |  "
                f"Daily Scans Remaining: {summary.get('remaining_scans', 5)}/{summary.get('max_free_scans_per_day', 5)}  |  "
                f"Resets in: {summary.get('reset_time_text', 'N/A')}"
            )
        tk.Label(
            d_hdr,
            text=status_txt,
            bg=THEME["bg_panel"],
            fg=THEME["status_safe"] if is_prem else THEME["text_secondary"],
            font=(THEME["font_family"], 9, "bold" if is_prem else "normal"),
            anchor="w",
        ).pack(fill="x", pady=(4, 0))

        # Plan Cards (Free vs Premium)
        plans_row = tk.Frame(dialog, bg=THEME["bg_darkest"])
        plans_row.pack(fill="x", padx=16, pady=4)

        free_card = tk.Frame(plans_row, bg=THEME["bg_panel"], padx=14, pady=10)
        free_card.pack(side="left", fill="both", expand=True, padx=(0, 6))
        free_card.configure(highlightbackground=THEME["border"], highlightthickness=1)
        tk.Label(free_card, text="FREE EDITION", bg=THEME["bg_panel"], fg=THEME["text_primary"], font=(THEME["font_family"], 10, "bold"), anchor="w").pack(fill="x")
        tk.Label(
            free_card,
            text="• Quick Scan & Basic Protection\n• 5 On-Demand Scans / Day\n• Encrypted AES-256 Quarantine\n• Vulnerability & Posture Audit",
            bg=THEME["bg_panel"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 8),
            justify="left",
            anchor="w",
        ).pack(fill="x", pady=(4, 0))

        prem_card = tk.Frame(plans_row, bg=THEME["bg_panel"], padx=14, pady=10)
        prem_card.pack(side="left", fill="both", expand=True, padx=(6, 0))
        prem_card.configure(highlightbackground=THEME["border_highlight"], highlightthickness=1)
        tk.Label(prem_card, text="PREMIUM EDITION (Monthly / Yearly)", bg=THEME["bg_panel"], fg=THEME["accent_primary"], font=(THEME["font_family"], 10, "bold"), anchor="w").pack(fill="x")
        tk.Label(
            prem_card,
            text="• Unlimited Quick, System & Custom Scans\n• Premium Deep Scan (PE & Ransomware)\n• Advanced Behavioral & Canary Shield\n• Priority Signed Definitions & Reports",
            bg=THEME["bg_panel"],
            fg=THEME["status_safe"],
            font=(THEME["font_family"], 8),
            justify="left",
            anchor="w",
        ).pack(fill="x", pady=(4, 0))

        # Server-Side Payment Verification Section (No Client-Side Bypass)
        pay_frame = tk.Frame(dialog, bg=THEME["bg_panel"], padx=16, pady=10)
        pay_frame.pack(fill="x", padx=16, pady=6)
        pay_frame.configure(highlightbackground=THEME["border"], highlightthickness=1)

        tk.Label(
            pay_frame,
            text="SECURE SUBSCRIPTION & PAYMENT VERIFICATION",
            bg=THEME["bg_panel"],
            fg=THEME["text_primary"],
            font=(THEME["font_family"], 10, "bold"),
            anchor="w",
        ).pack(fill="x")

        backend_ok = summary.get("payment_backend_configured", False)
        pay_state_txt = (
            "Payment Gateway: Connected (HTTPS Receipt Verification Active)"
            if backend_ok
            else "Payment Gateway: Integration-Ready Offline Mode (Server verification required; client-side unlock disabled)"
        )
        tk.Label(
            pay_frame,
            text=pay_state_txt,
            bg=THEME["bg_panel"],
            fg=THEME["status_safe"] if backend_ok else THEME["status_warning"],
            font=(THEME["font_family"], 8),
            anchor="w",
        ).pack(fill="x", pady=(2, 6))

        pay_ctrl = tk.Frame(pay_frame, bg=THEME["bg_panel"])
        pay_ctrl.pack(fill="x")
        plan_var = tk.StringVar(value="monthly")
        ttk.Combobox(pay_ctrl, textvariable=plan_var, values=["monthly", "yearly"], state="readonly", width=10).pack(side="left", padx=(0, 8))
        receipt_entry = tk.Entry(pay_ctrl, bg=THEME["bg_input"], fg=THEME["text_primary"], insertbackground=THEME["text_primary"], font=(THEME["font_mono"], 9), width=32)
        receipt_entry.pack(side="left", fill="x", expand=True, padx=(0, 8), ipady=3)
        receipt_entry.insert(0, "Enter verified order/receipt ID")

        def _do_verify_payment():
            res = self.engine.licensing.payment_client.verify_receipt(plan_var.get(), receipt_entry.get())
            if res.get("verified") and res.get("license_token"):
                ok, msg = self.engine.licensing.activate(res["license_token"])
                if ok:
                    messagebox.showinfo("Subscription Activated", msg)
                    self._update_quota_display()
                    dialog.destroy()
                    return
            messagebox.showinfo("Payment Verification Status", f"[{res.get('status')}]\n\n{res.get('message')}")

        ttk.Button(pay_ctrl, text="Verify Receipt", style="Secondary.TButton", command=_do_verify_payment).pack(side="left")

        # Signed License Token Activation Frame
        act_frame = tk.Frame(dialog, bg=THEME["bg_panel"], padx=16, pady=10)
        act_frame.pack(fill="x", padx=16, pady=4)
        act_frame.configure(highlightbackground=THEME["border"], highlightthickness=1)

        tk.Label(
            act_frame,
            text="ACTIVATE WITH SIGNED LICENSE TOKEN (RSA-2048)",
            bg=THEME["bg_panel"],
            fg=THEME["accent_primary"],
            font=(THEME["font_family"], 10, "bold"),
            anchor="w",
        ).pack(fill="x")

        tk.Label(
            act_frame,
            text="Format: BI-LIC-V2.<payload>.<rsa_signature>  (Unsigned legacy keys are rejected)",
            bg=THEME["bg_panel"],
            fg=THEME["text_muted"],
            font=(THEME["font_family"], 8),
            anchor="w",
        ).pack(fill="x", pady=(2, 6))

        key_row = tk.Frame(act_frame, bg=THEME["bg_panel"])
        key_row.pack(fill="x")

        key_entry = tk.Entry(
            key_row,
            bg=THEME["bg_input"],
            fg=THEME["accent_primary"],
            insertbackground=THEME["accent_primary"],
            font=(THEME["font_mono"], 10),
            bd=1,
            relief="solid",
            highlightthickness=1,
            highlightcolor=THEME["border_highlight"],
        )
        key_entry.pack(side="left", fill="x", expand=True, padx=(0, 10), ipady=4)

        if is_prem:
            key_entry.insert(0, summary.get("license_key") or "")

        def _do_activate():
            k = key_entry.get().strip()
            ok, msg = self.engine.licensing.activate(k)
            if ok:
                messagebox.showinfo("Activation Successful", msg)
                self._update_quota_display()
                dialog.destroy()
            else:
                messagebox.showerror("Activation Failed", msg)

        def _do_deactivate():
            ok, msg = self.engine.licensing.deactivate()
            messagebox.showinfo("License Status", msg)
            self._update_quota_display()
            dialog.destroy()

        btn_act = ttk.Button(key_row, text="Activate Token", style="Primary.TButton", command=_do_activate)
        btn_act.pack(side="left", padx=(0, 6))

        if is_prem:
            btn_deact = ttk.Button(key_row, text="Deactivate", style="Secondary.TButton", command=_do_deactivate)
            btn_deact.pack(side="left")

        # Membership History Frame
        hist_frame = tk.Frame(dialog, bg=THEME["bg_panel"], padx=16, pady=10)
        hist_frame.pack(fill="both", expand=True, padx=16, pady=(4, 14))
        hist_frame.configure(highlightbackground=THEME["border"], highlightthickness=1)

        tk.Label(
            hist_frame,
            text="MEMBERSHIP HISTORY",
            bg=THEME["bg_panel"],
            fg=THEME["text_primary"],
            font=(THEME["font_family"], 9, "bold"),
            anchor="w",
        ).pack(fill="x", pady=(0, 4))

        hist_list = tk.Listbox(
            hist_frame,
            bg=THEME["bg_input"],
            fg=THEME["text_secondary"],
            font=(THEME["font_mono"], 8),
            height=5,
            borderwidth=0,
            highlightthickness=1,
            highlightbackground=THEME["border"],
        )
        hist_list.pack(fill="both", expand=True)
        history_items = summary.get("membership_history", [])
        if not history_items:
            hist_list.insert("end", "No membership activation or renewal events recorded yet.")
        else:
            for item in history_items[:20]:
                hist_list.insert("end", f"[{item.get('date')}] {item.get('event')} ({item.get('edition')}) - {item.get('details')}")

    def _open_vulnerability_dialog(self) -> None:
        """Open Vulnerability Scan Assessment Dialog wired to engine.run_vulnerability_audit()."""
        dialog = tk.Toplevel(self)
        dialog.title("BI Antivirus — System Vulnerability Scan")
        dialog.geometry("760x540")
        dialog.configure(bg=THEME["bg_darkest"])
        dialog.transient(self)
        dialog.grab_set()

        hdr = tk.Frame(dialog, bg=THEME["bg_panel"], padx=20, pady=14)
        hdr.pack(fill="x", padx=16, pady=(16, 10))
        hdr.configure(highlightbackground=THEME["border"], highlightthickness=1)

        tk.Label(
            hdr,
            text="SYSTEM VULNERABILITY & SECURITY POSTURE SCAN",
            bg=THEME["bg_panel"],
            fg=THEME["accent_primary"],
            font=(THEME["font_family"], 12, "bold"),
            anchor="w",
        ).pack(fill="x")

        score_lbl = tk.Label(
            hdr,
            text="Running read-only security posture audit (UAC, SMBv1, RDP/NLA, Firewall)...",
            bg=THEME["bg_panel"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 9),
            anchor="w",
        )
        score_lbl.pack(fill="x", pady=(4, 0))

        txt = tk.Text(
            dialog,
            bg=THEME["bg_input"],
            fg=THEME["text_primary"],
            font=(THEME["font_mono"], 9),
            wrap="word",
            padx=12,
            pady=12,
            borderwidth=0,
            highlightthickness=1,
            highlightbackground=THEME["border"],
        )
        txt.pack(fill="both", expand=True, padx=16, pady=(0, 12))

        def _run_audit():
            report = self.engine.run_vulnerability_audit()
            def _render():
                if not dialog.winfo_exists():
                    return
                score = report.get("posture_score", 0)
                rating = report.get("posture_rating", "UNKNOWN")
                vulns = report.get("vulnerabilities_found", 0)
                score_lbl.config(
                    text=f"Posture Score: {score}/100 ({rating})  |  Issues Found: {vulns}  |  Read-Only Audit",
                    fg=THEME["status_safe"] if vulns == 0 else THEME["status_warning"],
                )
                txt.delete("1.0", "end")
                for chk in report.get("checks", []):
                    txt.insert(
                        "end",
                        f"[{chk.get('status')}] {chk.get('check')} (Severity: {chk.get('severity')})\n"
                        f"  Value:  {chk.get('value')}\n"
                        f"  Detail: {chk.get('details')}\n"
                        f"  Action: {chk.get('recommendation')}\n\n",
                    )
            self.after(0, _render)

        import threading
        threading.Thread(target=_run_audit, daemon=True).start()

        ttk.Button(dialog, text="Close", style="Secondary.TButton", command=dialog.destroy).pack(pady=(0, 14))

    def _open_rocket_boost_dialog(self) -> None:
        """Open the Smart Scan + Rocket Boost window."""
        from bi_antivirus.ui.views.rocket_boost_view import RocketBoostDialog
        RocketBoostDialog(self, self.engine)

    def _open_rescue_dialog(self) -> None:
        """Open Windows Rescue Environment Diagnostics & Offline Media Preparation Dialog."""
        from bi_antivirus.core.rescue_env import get_winre_status, list_removable_drives, prepare_rescue_bundle

        dialog = tk.Toplevel(self)
        dialog.title("BI Antivirus — Windows Rescue Environment")
        dialog.geometry("720x520")
        dialog.configure(bg=THEME["bg_darkest"])
        dialog.transient(self)
        dialog.grab_set()

        hdr = tk.Frame(dialog, bg=THEME["bg_panel"], padx=20, pady=14)
        hdr.pack(fill="x", padx=16, pady=(16, 10))
        hdr.configure(highlightbackground=THEME["border"], highlightthickness=1)

        tk.Label(
            hdr,
            text="WINDOWS RESCUE ENVIRONMENT & OFFLINE RECOVERY",
            bg=THEME["bg_panel"],
            fg=THEME["accent_primary"],
            font=(THEME["font_family"], 12, "bold"),
            anchor="w",
        ).pack(fill="x")

        tk.Label(
            hdr,
            text=(
                "Inspects Windows Recovery Environment (WinRE) and prepares a non-destructive offline scanner bundle.\n"
                "Note: Does NOT alter boot configuration (BCD), partition tables, or perform pre-boot firmware removal."
            ),
            bg=THEME["bg_panel"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 8),
            justify="left",
            anchor="w",
        ).pack(fill="x", pady=(4, 0))

        body = tk.Frame(dialog, bg=THEME["bg_panel"], padx=16, pady=14)
        body.pack(fill="both", expand=True, padx=16, pady=(0, 12))
        body.configure(highlightbackground=THEME["border"], highlightthickness=1)

        winre = get_winre_status()
        drives = list_removable_drives()

        tk.Label(
            body,
            text=f"WinRE Status: {winre.get('status')} — {winre.get('details')}",
            bg=THEME["bg_panel"],
            fg=THEME["status_safe"] if winre.get("winre_enabled") else THEME["status_warning"],
            font=(THEME["font_family"], 9, "bold"),
            wraplength=650,
            justify="left",
            anchor="w",
        ).pack(fill="x", pady=(0, 8))

        drv_txt = ", ".join(f"{d['drive']} ({d['free_gb']} GB free)" for d in drives) if drives else "No removable USB drives detected."
        tk.Label(
            body,
            text=f"Removable USB Media: {drv_txt}",
            bg=THEME["bg_panel"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 9),
            anchor="w",
        ).pack(fill="x", pady=(0, 12))

        guide = (
            "Safe Mode / Offline Rescue Steps:\n"
            "1. Click 'Prepare Offline Rescue Bundle...' to export a portable scanner + latest signatures.\n"
            "2. Restart Windows into Safe Mode or WinRE Command Prompt (Shift + Restart -> Troubleshoot).\n"
            "3. Run 'Run_Offline_Rescue_Scan.bat' from the prepared rescue folder."
        )
        tk.Label(
            body,
            text=guide,
            bg=THEME["bg_input"],
            fg=THEME["text_primary"],
            font=(THEME["font_mono"], 8),
            justify="left",
            anchor="w",
            padx=12,
            pady=10,
        ).pack(fill="x", pady=(0, 14))

        def _prepare():
            folder = filedialog.askdirectory(title="Select Destination Folder or USB Drive for Rescue Bundle")
            if not folder:
                return
            confirm = messagebox.askyesno(
                "Confirm Rescue Bundle Creation",
                f"Create BI Antivirus Offline Rescue Bundle inside:\n{folder}\\BI_Antivirus_Rescue\n\n"
                "Existing user files and boot partitions will NOT be modified.",
            )
            if not confirm:
                return
            res = prepare_rescue_bundle(Path(folder), confirmed=True)
            if res.get("success"):
                messagebox.showinfo("Rescue Bundle Ready", res.get("message", "Rescue bundle created."))
            else:
                messagebox.showerror("Rescue Error", res.get("error", "Failed preparing rescue bundle."))

        btns = tk.Frame(body, bg=THEME["bg_panel"])
        btns.pack(fill="x")
        ttk.Button(btns, text="Prepare Offline Rescue Bundle...", style="Primary.TButton", command=_prepare).pack(side="left", padx=(0, 8))
        ttk.Button(btns, text="Close", style="Secondary.TButton", command=dialog.destroy).pack(side="right")

    def update_progress(self, p: Dict[str, Any]) -> None:
        """Called by scanner worker callback."""
        is_scanning = p.get("is_scanning", False)
        scan_type = p.get("scan_type", "Standard")
        threats_n = p.get("threats_count", 0)

        if hasattr(self, "scan_ring"):
            self.scan_ring.set_state(is_scanning=is_scanning and not p.get("is_paused", False), threats=threats_n)

        if is_scanning:
            self.summary_frame.pack_forget()
            is_paused = p.get("is_paused", False)
            if str(self.progress_bar.cget("mode")) != "indeterminate":
                self.progress_bar.config(mode="indeterminate")
            if not is_paused:
                self.progress_bar.step(3)
                self.scan_desc_lbl.config(text=f"Scanning in progress ({scan_type} Scan)...")
                if hasattr(self, "btn_pause_resume"):
                    self.btn_pause_resume.config(text="⏸ Pause")
            else:
                self.scan_desc_lbl.config(text=f"Scan paused ({scan_type} Scan) — Click Resume to continue.")
                if hasattr(self, "btn_pause_resume"):
                    self.btn_pause_resume.config(text="▶ Resume")
            self.btn_run_quick.state(["disabled"])
            self.btn_run_full.state(["disabled"])
            self.btn_run_deep.state(["disabled"])
            self.btn_run_custom.state(["disabled"])
        else:
            self.progress_bar.stop()
            self.btn_run_quick.state(["!disabled"])
            self.btn_run_full.state(["!disabled"])
            self.btn_run_deep.state(["!disabled"])
            self.btn_run_custom.state(["!disabled"])
            if hasattr(self, "btn_pause_resume"):
                self.btn_pause_resume.config(text="⏸ Pause")
            self._update_quota_display()

            # Show completion summary
            self.summary_frame.pack(fill="x", padx=20, pady=(0, 10), before=self.tree.master.master)
            if threats_n > 0:
                self.scan_desc_lbl.config(text=f"Scan completed: {threats_n} threat(s) detected. Please review below.")
                self.summary_icon.config(text="⚠️", fg=THEME["status_threat"])
                self.summary_title.config(
                    text=f"Scan Finished: {threats_n} Threat(s) Found!",
                    fg=THEME["status_threat"],
                )
                self.summary_detail.config(
                    text="Select the detected items below and click 'Quarantine Selected Threat' to neutralize them.",
                    fg=THEME["text_primary"],
                )
            else:
                arch_n = p.get("archives_inspected", 0)
                cache_n = p.get("cached_hits", 0)
                extra = []
                if arch_n:
                    extra.append(f"{arch_n} archive(s) inspected")
                if cache_n:
                    extra.append(f"{cache_n} unchanged cached")
                extra_txt = f" ({', '.join(extra)})" if extra else ""
                self.scan_desc_lbl.config(text=f"Scan completed: All {p.get('files_scanned', 0):,} files evaluated clean. Zero threats detected.")
                self.summary_icon.config(text="✓", fg=THEME["status_safe"])
                self.summary_title.config(
                    text="Scan Finished: No Threats Found!",
                    fg=THEME["status_safe"],
                )
                self.summary_detail.config(
                    text=f"Evaluated {p.get('files_scanned', 0):,} files{extra_txt} in {p.get('elapsed_seconds', 0.0):.1f}s. Your computer is clean and safe.",
                    fg=THEME["text_secondary"],
                )

        file_disp = p.get("current_file", "")
        if len(file_disp) > 80:
            file_disp = "..." + file_disp[-77:]
        if hasattr(self, "scan_ring"):
            self.scan_ring.set_state(is_scanning=is_scanning and not p.get("is_paused", False), threats=threats_n)

        if is_scanning:
            self.current_file_lbl.config(text=f"Scanning: {file_disp}")
        else:
            self.current_file_lbl.config(text=f"Status: Scan complete ({p.get('files_scanned', 0):,} files evaluated)")

        self.metric_scanned.config(text=f"Files Scanned: {p.get('files_scanned', 0):,}")
        if threats_n > 0:
            self.metric_threats.config(text=f"Threats Found: {threats_n}", fg=THEME["status_threat"])
        else:
            self.metric_threats.config(text="Threats Found: 0", fg=THEME["status_safe"])

        if hasattr(self, "metric_skipped"):
            self.metric_skipped.config(text=f"Skipped: {p.get('skipped_files', 0):,}")
        self.metric_rate.config(text=f"Speed: {p.get('scan_rate_fps', 0.0):.1f} f/s")
        self.metric_duration.config(text=f"Duration: {p.get('elapsed_seconds', 0.0):.1f}s")

        # Refresh threats in table
        current_threats = self.engine.scanner.threats_found
        existing_items = self.tree.get_children()
        if len(existing_items) != len(current_threats):
            self.tree.delete(*existing_items)
            for t in current_threats:
                self.tree.insert(
                    "",
                    "end",
                    values=(
                        t.get("severity", "HIGH"),
                        t.get("threat_name", "Unknown"),
                        t.get("threat_family", "Generic"),
                        f"{t.get('risk_score', 0)}%",
                        t.get("file_path", ""),
                    ),
                )

    def refresh_data(self) -> None:
        """Refresh detected threats from engine scanner session if present."""
        current_threats = getattr(self.engine.scanner, "threats_found", [])
        existing_items = self.tree.get_children()
        if len(existing_items) != len(current_threats):
            self.tree.delete(*existing_items)
            for t in current_threats:
                self.tree.insert(
                    "",
                    "end",
                    values=(
                        t.get("severity", "HIGH"),
                        t.get("threat_name", "Unknown"),
                        t.get("threat_family", "Generic"),
                        f"{t.get('risk_score', 0)}%",
                        t.get("file_path", ""),
                    ),
                )
        if current_threats:
            self.metric_threats.config(text=f"Threats Found: {len(current_threats)}", fg=THEME["status_threat"])
        else:
            self.metric_threats.config(text="Threats Found: 0", fg=THEME["status_safe"])

    def _on_toggle_pause(self) -> None:
        scanner = getattr(self.engine, "scanner", None)
        if not scanner or not getattr(scanner, "is_scanning", False):
            return
        if getattr(scanner, "is_paused", False):
            scanner.resume_scan()
            self.btn_pause_resume.config(text="⏸ Pause")
            self.scan_desc_lbl.config(text="Scan resumed.")
        else:
            scanner.pause_scan()
            self.btn_pause_resume.config(text="▶ Resume")
            self.scan_desc_lbl.config(text="Scan paused — Click Resume to continue.")

    def _on_cancel(self) -> None:
        if messagebox.askyesno("Stop Scan", "Are you sure you want to stop the current scan?"):
            self.engine.cancel_scan()
            self.scan_desc_lbl.config(text="Scan cancellation requested.")

    def _on_quarantine_selected(self) -> None:
        selected = self.tree.selection()
        if not selected:
            messagebox.showinfo("Quarantine", "Please select a detected threat from the table to quarantine.")
            return

        item = self.tree.item(selected[0])
        values = item.get("values", [])
        if not values:
            return

        file_path_str = values[4]
        threat_name = values[1]

        # Confirmation before action (never auto-delete or silently move)
        confirm = messagebox.askyesno(
            "Confirm Quarantine",
            f"Are you sure you want to quarantine this file?\n\n"
            f"File: {file_path_str}\n"
            f"Threat: {threat_name}\n\n"
            "The file will be encrypted and safely moved to the Quarantine Vault.\n"
            "You can safely restore it at any time if needed.",
        )
        if not confirm:
            return

        # Locate matching threat in engine scanner
        target_threat = None
        for t in self.engine.scanner.threats_found:
            if t.get("file_path") == file_path_str:
                target_threat = t
                break

        if not target_threat:
            target_threat = {
                "file_path": file_path_str,
                "threat_name": values[1],
                "threat_family": values[2],
                "severity": values[0],
            }

        res = self.engine.quarantine_threat(target_threat)
        if res.get("success"):
            messagebox.showinfo(
                "Quarantine Successful",
                f"Threat has been safely isolated in the encrypted vault.\n\nQuarantine ID: {res['quarantine_id']}\nFile: {target_threat['threat_name']}",
            )
            self.tree.delete(selected[0])
        else:
            messagebox.showerror("Quarantine Error", f"Failed isolating threat: {res.get('error')}")

    def _on_view_threat_details(self) -> None:
        selected = self.tree.selection()
        if not selected:
            messagebox.showinfo("Threat Details", "Please select a detected threat row to inspect its details.")
            return
        values = self.tree.item(selected[0]).get("values", [])
        if not values:
            return
        file_path_str = values[4]
        target = next(
            (t for t in getattr(self.engine.scanner, "threats_found", []) if t.get("file_path") == file_path_str),
            None,
        )
        if not target:
            target = {
                "threat_name": values[1],
                "threat_family": values[2],
                "severity": values[0],
                "file_path": file_path_str,
                "classification": "SUSPICIOUS",
                "confidence": 75,
                "evidence": ["Flagged during scan session"],
                "recommended_action": "Quarantine this file if unrecognized.",
            }

        dlg = tk.Toplevel(self)
        dlg.title(f"Threat Report — {target.get('threat_name', 'Unknown')}")
        dlg.geometry("620x460")
        dlg.configure(bg=THEME["bg_darkest"])
        dlg.transient(self)
        dlg.grab_set()

        hdr = tk.Frame(dlg, bg=THEME["bg_panel"], padx=16, pady=12)
        hdr.pack(fill="x", padx=14, pady=(14, 8))
        hdr.configure(highlightbackground=THEME["border_highlight"], highlightthickness=1)
        tk.Label(
            hdr,
            text=target.get("threat_name", "Unknown Threat"),
            bg=THEME["bg_panel"],
            fg=THEME["status_threat"],
            font=(THEME["font_family"], 12, "bold"),
            anchor="w",
        ).pack(fill="x")
        tk.Label(
            hdr,
            text=(
                f"Classification: {target.get('classification', 'MALICIOUS')}  |  "
                f"Severity: {target.get('severity', 'HIGH')}  |  "
                f"Confidence: {target.get('confidence', target.get('risk_score', 0))}%"
            ),
            bg=THEME["bg_panel"],
            fg=THEME["accent_primary"],
            font=(THEME["font_family"], 9, "bold"),
            anchor="w",
        ).pack(fill="x", pady=(4, 0))

        body = tk.Frame(dlg, bg=THEME["bg_panel"], padx=16, pady=12)
        body.pack(fill="both", expand=True, padx=14, pady=4)
        ev_lines = "\n".join(f"• {e}" for e in (target.get("evidence") or target.get("heuristic_flags") or ["Signature/heuristic match"]))
        detail_txt = (
            f"Location:\n{target.get('file_path', 'N/A')}\n\n"
            f"SHA-256:\n{target.get('file_hash', 'N/A')}\n\n"
            f"Detection Evidence:\n{ev_lines}\n\n"
            f"Recommended Action:\n{target.get('recommended_action', 'Quarantine this file immediately.')}"
        )
        tk.Label(
            body,
            text=detail_txt,
            bg=THEME["bg_panel"],
            fg=THEME["text_primary"],
            font=(THEME["font_family"], 9),
            justify="left",
            anchor="nw",
            wraplength=560,
        ).pack(fill="both", expand=True)

        btns = tk.Frame(dlg, bg=THEME["bg_darkest"], padx=14, pady=10)
        btns.pack(fill="x")
        ttk.Button(btns, text="Close", style="Secondary.TButton", command=dlg.destroy).pack(side="right")
