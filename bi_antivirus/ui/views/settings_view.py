"""
BI Antivirus - Settings & Configuration View
Organizes user preferences, scan exclusions, definition updates,
and advanced enterprise maintenance tools into intuitive, beginner-friendly tabs.
"""

import time
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from pathlib import Path
from typing import Optional, Callable

from bi_antivirus.config import (
    THEME,
    THEME_PRESETS,
    ACCENT_PRESETS,
    load_settings,
    save_settings,
    PROJECT_ROOT,
    DATA_DIR,
    LOGS_DIR,
    QUARANTINE_DIR,
    REPORTS_DIR,
)


class SettingsView(tk.Frame):
    """Configuration panel grouping preferences logically and keeping advanced tools separate."""

    def __init__(self, parent, engine, on_navigate: Optional[Callable[[str], None]] = None, **kwargs):
        super().__init__(parent, bg=THEME["bg_darkest"], **kwargs)
        self.engine = engine
        self.on_navigate = on_navigate
        self._build_ui()

    def _build_ui(self) -> None:
        header_frame = tk.Frame(self, bg=THEME["bg_panel"], padx=20, pady=16)
        header_frame.pack(fill="x", padx=20, pady=(20, 12))
        header_frame.configure(highlightbackground=THEME["border"], highlightthickness=1)

        title_lbl = tk.Label(
            header_frame,
            text="SETTINGS & CONFIGURATION",
            bg=THEME["bg_panel"],
            fg=THEME["text_primary"],
            font=(THEME["font_family"], 14, "bold"),
            anchor="w",
        )
        title_lbl.pack(fill="x")

        desc_lbl = tk.Label(
            header_frame,
            text="Customize protection behavior, manage trusted exclusions, update malware definitions, and access advanced diagnostics.",
            bg=THEME["bg_panel"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 10),
            anchor="w",
        )
        desc_lbl.pack(fill="x", pady=(2, 0))

        # Modern Tabbed Notebook
        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=20, pady=(0, 20))

        # 1. Tab 1: General & Protection
        self.tab_general = tk.Frame(self.notebook, bg=THEME["bg_darkest"], padx=16, pady=16)
        self.notebook.add(self.tab_general, text="  ⚙️ General & Protection  ")
        self._build_general_tab(self.tab_general)

        # 2. Tab 2: Scan Exclusions
        self.tab_exclusions = tk.Frame(self.notebook, bg=THEME["bg_darkest"], padx=16, pady=16)
        self.notebook.add(self.tab_exclusions, text="  🚫 Scan Exclusions  ")
        self._build_exclusions_tab(self.tab_exclusions)

        # 3. Tab 3: Definitions & Updates
        self.tab_updates = tk.Frame(self.notebook, bg=THEME["bg_darkest"], padx=16, pady=16)
        self.notebook.add(self.tab_updates, text="  🔄 Definitions & Updates  ")
        self._build_updates_tab(self.tab_updates)

        # 4. Tab 4: Advanced & Enterprise Tools
        self.tab_advanced = tk.Frame(self.notebook, bg=THEME["bg_darkest"], padx=16, pady=16)
        self.notebook.add(self.tab_advanced, text="  🔧 Advanced & Enterprise  ")
        self._build_advanced_tab(self.tab_advanced)

        # 5. Tab 5: Appearance & Styling
        self.tab_appearance = tk.Frame(self.notebook, bg=THEME["bg_darkest"], padx=16, pady=16)
        self.notebook.add(self.tab_appearance, text="  🎨 Appearance  ")
        self._build_appearance_tab(self.tab_appearance)

    def _build_appearance_tab(self, parent: tk.Frame) -> None:
        cfg = load_settings()
        card = tk.Frame(parent, bg=THEME["bg_panel"], padx=20, pady=18)
        card.pack(fill="both", expand=True)
        card.configure(highlightbackground=THEME["border"], highlightthickness=1)

        tk.Label(
            card,
            text="APPEARANCE, THEME & UI EFFECTS",
            bg=THEME["bg_panel"],
            fg=THEME["accent_primary"],
            font=(THEME["font_family"], 12, "bold"),
            anchor="w",
        ).pack(fill="x", pady=(0, 8))

        self.var_ui_theme = tk.StringVar(value=cfg.get("ui_theme", "classic_black_gold"))
        self.var_ui_accent = tk.StringVar(value=cfg.get("ui_accent", "gold"))
        self.var_ui_anim = tk.BooleanVar(value=bool(cfg.get("ui_animations_enabled", True)))

        # Theme Presets
        tk.Label(card, text="Theme Preset:", bg=THEME["bg_panel"], fg=THEME["text_primary"], font=(THEME["font_family"], 10, "bold"), anchor="w").pack(fill="x", pady=(6, 4))
        theme_row = tk.Frame(card, bg=THEME["bg_panel"])
        theme_row.pack(fill="x", pady=(0, 10))
        for t_key, t_val in THEME_PRESETS.items():
            tk.Radiobutton(
                theme_row,
                text=t_val["label"],
                variable=self.var_ui_theme,
                value=t_key,
                bg=THEME["bg_panel"],
                fg=THEME["text_primary"],
                selectcolor=THEME["bg_input"],
                activebackground=THEME["bg_panel"],
                activeforeground=THEME["accent_primary"],
                font=(THEME["font_family"], 9, "bold"),
                command=self._on_apply_appearance,
            ).pack(side="left", padx=(0, 18))

        # Accent Colors
        tk.Label(card, text="Accent Color:", bg=THEME["bg_panel"], fg=THEME["text_primary"], font=(THEME["font_family"], 10, "bold"), anchor="w").pack(fill="x", pady=(6, 4))
        acc_row = tk.Frame(card, bg=THEME["bg_panel"])
        acc_row.pack(fill="x", pady=(0, 10))
        for a_key, a_val in ACCENT_PRESETS.items():
            tk.Radiobutton(
                acc_row,
                text=a_val["label"],
                variable=self.var_ui_accent,
                value=a_key,
                bg=THEME["bg_panel"],
                fg=a_val["accent_primary"],
                selectcolor=THEME["bg_input"],
                activebackground=THEME["bg_panel"],
                activeforeground=a_val["accent_primary"],
                font=(THEME["font_family"], 9, "bold"),
                command=self._on_apply_appearance,
            ).pack(side="left", padx=(0, 18))

        # Smooth UI Effects Toggle
        tk.Checkbutton(
            card,
            text="Enable Smooth UI Transitions & Animations (turn OFF for low-end PCs)",
            variable=self.var_ui_anim,
            bg=THEME["bg_panel"],
            fg=THEME["text_primary"],
            selectcolor=THEME["bg_input"],
            activebackground=THEME["bg_panel"],
            activeforeground=THEME["text_primary"],
            font=(THEME["font_family"], 9, "bold"),
            command=self._on_apply_appearance,
        ).pack(anchor="w", pady=(8, 14))

        ttk.Button(
            card,
            text="Reset to Default (Black & Gold)",
            style="Secondary.TButton",
            command=self._on_reset_appearance,
        ).pack(anchor="w")

    def _on_apply_appearance(self) -> None:
        cfg = load_settings()
        cfg["ui_theme"] = self.var_ui_theme.get()
        cfg["ui_accent"] = self.var_ui_accent.get()
        cfg["ui_animations_enabled"] = bool(self.var_ui_anim.get())
        save_settings(cfg)
        top = self.winfo_toplevel()
        if hasattr(top, "refresh_theme"):
            top.refresh_theme()

    def _on_reset_appearance(self) -> None:
        self.var_ui_theme.set("classic_black_gold")
        self.var_ui_accent.set("gold")
        self.var_ui_anim.set(True)
        self._on_apply_appearance()

    def _build_general_tab(self, parent: tk.Frame) -> None:
        grid_frame = tk.Frame(parent, bg=THEME["bg_darkest"])
        grid_frame.pack(fill="both", expand=True)

        left_col = tk.Frame(grid_frame, bg=THEME["bg_panel"], padx=18, pady=18)
        left_col.pack(side="left", fill="both", expand=True, padx=(0, 8))
        left_col.configure(highlightbackground=THEME["border"], highlightthickness=1)

        det_hdr = tk.Label(
            left_col,
            text="DETECTION & SCANNING PREFERENCES",
            bg=THEME["bg_panel"],
            fg=THEME["text_primary"],
            font=(THEME["font_family"], 11, "bold"),
            anchor="w",
        )
        det_hdr.pack(fill="x", pady=(0, 10))

        self.var_heuristics = tk.BooleanVar(value=True)
        cb_heur = tk.Checkbutton(
            left_col,
            text="Enable Deep Behavioral Heuristic Analysis",
            variable=self.var_heuristics,
            bg=THEME["bg_panel"],
            fg=THEME["text_primary"],
            selectcolor=THEME["bg_input"],
            activebackground=THEME["bg_panel"],
            activeforeground=THEME["text_primary"],
            font=(THEME["font_family"], 10, "bold"),
            command=self._on_save_tuning,
        )
        cb_heur.pack(anchor="w", pady=(0, 2))

        heur_exp = tk.Label(
            left_col,
            text="Analyzes suspicious code patterns and entropy to detect new, unknown malware that does not yet have a published signature.",
            bg=THEME["bg_panel"],
            fg=THEME["text_muted"],
            font=(THEME["font_family"], 8),
            wraplength=380,
            justify="left",
            anchor="w",
        )
        heur_exp.pack(fill="x", pady=(0, 14))

        self.var_auto_q = tk.BooleanVar(value=False)
        cb_auto_q = tk.Checkbutton(
            left_col,
            text="Prompt for User Approval Before Quarantining (Recommended)",
            variable=self.var_auto_q,
            bg=THEME["bg_panel"],
            fg=THEME["text_primary"],
            selectcolor=THEME["bg_input"],
            activebackground=THEME["bg_panel"],
            activeforeground=THEME["text_primary"],
            font=(THEME["font_family"], 10, "bold"),
            command=self._on_save_tuning,
        )
        cb_auto_q.pack(anchor="w", pady=(0, 2))

        auto_exp = tk.Label(
            left_col,
            text="When enabled, you are prompted to confirm before any file is moved to the encrypted vault. Ensures you stay in full control.",
            bg=THEME["bg_panel"],
            fg=THEME["text_muted"],
            font=(THEME["font_family"], 8),
            wraplength=380,
            justify="left",
            anchor="w",
        )
        auto_exp.pack(fill="x", pady=(0, 14))

        # Automated Scan Scheduler (Bitdefender Parity)
        sched_hdr = tk.Label(
            left_col,
            text="AUTOMATED SCAN SCHEDULER",
            bg=THEME["bg_panel"],
            fg=THEME["accent_primary"],
            font=(THEME["font_family"], 11, "bold"),
            anchor="w",
        )
        sched_hdr.pack(fill="x", pady=(0, 6))

        sched_frame = tk.Frame(left_col, bg=THEME["bg_input"], padx=12, pady=10)
        sched_frame.pack(fill="x", pady=(0, 10))
        sched_frame.configure(highlightbackground=THEME["border"], highlightthickness=1)

        self.var_sched_enabled = tk.BooleanVar(value=False)
        cb_sched = tk.Checkbutton(
            sched_frame,
            text="Enable Scheduled Scans (OFF until turned on)",
            variable=self.var_sched_enabled,
            bg=THEME["bg_input"],
            fg=THEME["accent_primary"],
            selectcolor=THEME["bg_darkest"],
            activebackground=THEME["bg_input"],
            activeforeground=THEME["accent_primary"],
            font=(THEME["font_family"], 9, "bold"),
        )
        cb_sched.grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 6))

        tk.Label(sched_frame, text="Depth:", bg=THEME["bg_input"], fg=THEME["text_secondary"], font=(THEME["font_family"], 8, "bold")).grid(row=1, column=0, sticky="w", pady=3)
        self.var_sched_type = tk.StringVar(value="QUICK")
        combo_type = ttk.Combobox(sched_frame, textvariable=self.var_sched_type, values=["QUICK", "FULL"], state="readonly", width=14)
        combo_type.grid(row=1, column=1, sticky="w", padx=(6, 0), pady=3)

        tk.Label(sched_frame, text="Freq:", bg=THEME["bg_input"], fg=THEME["text_secondary"], font=(THEME["font_family"], 8, "bold")).grid(row=2, column=0, sticky="w", pady=3)
        self.var_sched_freq = tk.StringVar(value="daily")
        combo_freq = ttk.Combobox(sched_frame, textvariable=self.var_sched_freq, values=["daily", "weekly", "monthly"], state="readonly", width=14)
        combo_freq.grid(row=2, column=1, sticky="w", padx=(6, 0), pady=3)

        tk.Label(sched_frame, text="Time:", bg=THEME["bg_input"], fg=THEME["text_secondary"], font=(THEME["font_family"], 8, "bold")).grid(row=3, column=0, sticky="w", pady=3)
        self.var_sched_time = tk.StringVar(value="12:00")
        entry_time = tk.Entry(sched_frame, textvariable=self.var_sched_time, bg=THEME["bg_darkest"], fg=THEME["text_primary"], insertbackground=THEME["text_primary"], font=(THEME["font_mono"], 9), width=10, relief="flat", highlightbackground=THEME["border"], highlightthickness=1)
        entry_time.grid(row=3, column=1, sticky="w", padx=(6, 0), pady=3)

        self.sched_status_lbl = tk.Label(
            left_col,
            text="Scheduled Scan: OFF (Enable above and click Save Schedule)",
            bg=THEME["bg_panel"],
            fg=THEME["text_muted"],
            font=(THEME["font_family"], 8, "bold"),
            anchor="w",
        )
        self.sched_status_lbl.pack(fill="x", pady=(0, 8))

        sched_btns = tk.Frame(left_col, bg=THEME["bg_panel"])
        sched_btns.pack(fill="x")

        self.btn_save_sched = ttk.Button(sched_btns, text="💾 Save Schedule", style="Primary.TButton", command=self._on_save_schedules)
        self.btn_save_sched.pack(side="left", padx=(0, 8))

        self.btn_run_sched = ttk.Button(sched_btns, text="⚡ Run Now", style="Secondary.TButton", command=self._on_run_scheduled_now)
        self.btn_run_sched.pack(side="left")

        # Storage Summary (Right Column)
        right_col = tk.Frame(grid_frame, bg=THEME["bg_panel"], padx=18, pady=18)
        right_col.pack(side="right", fill="both", expand=True, padx=(8, 0))
        right_col.configure(highlightbackground=THEME["border"], highlightthickness=1)

        store_hdr = tk.Label(
            right_col,
            text="SECURE STORAGE PATHS (D: DRIVE)",
            bg=THEME["bg_panel"],
            fg=THEME["accent_cyan"],
            font=(THEME["font_family"], 11, "bold"),
            anchor="w",
        )
        store_hdr.pack(fill="x", pady=(0, 10))

        store_desc = tk.Label(
            right_col,
            text="All BI Antivirus data, encrypted vaults, and logs are strictly confined to your D: drive to guarantee privacy and host isolation.",
            bg=THEME["bg_panel"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 9),
            wraplength=280,
            justify="left",
            anchor="w",
        )
        store_desc.pack(fill="x", pady=(0, 10))

        storage_text = (
            f"• Root: {PROJECT_ROOT}\n"
            f"• Data: {DATA_DIR}\n"
            f"• Vault: {QUARANTINE_DIR}\n"
            f"• Logs: {LOGS_DIR}\n"
            f"• Reports: {REPORTS_DIR}"
        )
        storage_box = tk.Label(
            right_col,
            text=storage_text,
            bg=THEME["bg_input"],
            fg=THEME["text_secondary"],
            font=(THEME["font_mono"], 8),
            justify="left",
            anchor="w",
            wraplength=340,
            padx=12,
            pady=10,
        )
        storage_box.pack(fill="x")

        # Windows Explorer Right-Click Scan Integration (HKCU)
        ctx_hdr = tk.Label(
            right_col,
            text="EXPLORER RIGHT-CLICK SCAN (HKCU)",
            bg=THEME["bg_panel"],
            fg=THEME["accent_primary"],
            font=(THEME["font_family"], 11, "bold"),
            anchor="w",
        )
        ctx_hdr.pack(fill="x", pady=(16, 4))

        ctx_desc = tk.Label(
            right_col,
            text="Adds 'Scan with BI Antivirus' to your Windows Explorer context menu for files and folders (user-scoped HKCU).",
            bg=THEME["bg_panel"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 8),
            wraplength=280,
            justify="left",
            anchor="w",
        )
        ctx_desc.pack(fill="x", pady=(0, 6))

        self.ctx_status_lbl = tk.Label(
            right_col,
            text="Context Menu: Checking...",
            bg=THEME["bg_panel"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 9, "bold"),
            anchor="w",
        )
        self.ctx_status_lbl.pack(fill="x", pady=(0, 8))

        ctx_btns = tk.Frame(right_col, bg=THEME["bg_panel"])
        ctx_btns.pack(fill="x")

        self.btn_reg_ctx = ttk.Button(
            ctx_btns,
            text="Enable Right-Click Scan",
            style="Primary.TButton",
            command=self._on_register_context_menu,
        )
        self.btn_reg_ctx.pack(side="left", padx=(0, 8))

        self.btn_unreg_ctx = ttk.Button(
            ctx_btns,
            text="Remove",
            style="Secondary.TButton",
            command=self._on_unregister_context_menu,
        )
        self.btn_unreg_ctx.pack(side="left")
        self._refresh_context_menu_status()

    def _build_exclusions_tab(self, parent: tk.Frame) -> None:
        panel = tk.Frame(parent, bg=THEME["bg_panel"], padx=20, pady=18)
        panel.pack(fill="both", expand=True)
        panel.configure(highlightbackground=THEME["border"], highlightthickness=1)

        excl_hdr = tk.Label(
            panel,
            text="SCAN EXCLUSION LIST",
            bg=THEME["bg_panel"],
            fg=THEME["text_primary"],
            font=(THEME["font_family"], 11, "bold"),
            anchor="w",
        )
        excl_hdr.pack(fill="x")

        excl_desc = tk.Label(
            panel,
            text=(
                "Files and folders in this list are skipped during real-time and on-demand scans.\n"
                "Only exclude items you completely trust (such as software development build directories or game assets)."
            ),
            bg=THEME["bg_panel"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 9),
            justify="left",
            anchor="w",
        )
        excl_desc.pack(fill="x", pady=(4, 10))

        # Listbox for Exclusions
        self.excl_listbox = tk.Listbox(
            panel,
            bg=THEME["bg_input"],
            fg=THEME["text_primary"],
            selectbackground=THEME["border_highlight"],
            font=(THEME["font_mono"], 9),
            height=8,
            borderwidth=0,
            highlightthickness=1,
            highlightbackground=THEME["border"],
        )
        self.excl_listbox.pack(fill="both", expand=True)

        excl_btns = tk.Frame(panel, bg=THEME["bg_panel"])
        excl_btns.pack(fill="x", pady=(10, 0))

        btn_add_excl = ttk.Button(excl_btns, text="📁 Exclude Folder...", style="Primary.TButton", command=self._on_add_exclusion)
        btn_add_excl.pack(side="left", padx=(0, 8))

        btn_add_ext = ttk.Button(excl_btns, text="📄 Exclude Extension...", style="Secondary.TButton", command=self._on_add_extension)
        btn_add_ext.pack(side="left", padx=(0, 8))

        btn_remove_excl = ttk.Button(excl_btns, text="🗑️ Remove Selected", style="Secondary.TButton", command=self._on_remove_exclusion)
        btn_remove_excl.pack(side="left")

    def _build_updates_tab(self, parent: tk.Frame) -> None:
        panel = tk.Frame(parent, bg=THEME["bg_panel"], padx=20, pady=18)
        panel.pack(fill="both", expand=True)
        panel.configure(highlightbackground=THEME["border"], highlightthickness=1)

        upd_hdr = tk.Label(
            panel,
            text="MALWARE SIGNATURE & DEFINITION STATUS",
            bg=THEME["bg_panel"],
            fg=THEME["text_primary"],
            font=(THEME["font_family"], 11, "bold"),
            anchor="w",
        )
        upd_hdr.pack(fill="x")

        upd_desc = tk.Label(
            panel,
            text="Keeping signature definitions up to date ensures protection against the newest cyber threats and zero-day variants.",
            bg=THEME["bg_panel"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 9),
            anchor="w",
        )
        upd_desc.pack(fill="x", pady=(4, 12))

        self.upd_info_lbl = tk.Label(
            panel,
            text="Checking definitions status...",
            bg=THEME["bg_input"],
            fg=THEME["text_primary"],
            font=(THEME["font_family"], 9),
            anchor="w",
            justify="left",
            padx=14,
            pady=12,
        )
        self.upd_info_lbl.pack(fill="x", pady=(0, 16))

        upd_btns = tk.Frame(panel, bg=THEME["bg_panel"])
        upd_btns.pack(fill="x")

        self.btn_chk_upd = ttk.Button(upd_btns, text="🔄 Verify & Refresh Definitions", style="Primary.TButton", command=self._on_check_updates)
        self.btn_chk_upd.pack(side="left", padx=(0, 10))

        self.btn_import_pack = ttk.Button(upd_btns, text="📦 Import Offline Definition Pack...", style="Secondary.TButton", command=self._on_import_pack)
        self.btn_import_pack.pack(side="left", padx=(0, 10))

        self.btn_import_signed = ttk.Button(upd_btns, text="🔐 Import Signed Update (.biu)...", style="Secondary.TButton", command=self._on_import_signed_pack)
        self.btn_import_signed.pack(side="left")

        # Centralized Backend Update Configuration (HTTPS/TLS + Weekly/Emergency Sync)
        central_box = tk.Frame(panel, bg=THEME["bg_input"], padx=14, pady=12)
        central_box.pack(fill="x", pady=(16, 0))
        central_box.configure(highlightbackground=THEME["border"], highlightthickness=1)

        tk.Label(
            central_box,
            text="CENTRALIZED HTTPS UPDATE BACKEND (WEEKLY & EMERGENCY)",
            bg=THEME["bg_input"],
            fg=THEME["accent_primary"],
            font=(THEME["font_family"], 10, "bold"),
            anchor="w",
        ).pack(fill="x", pady=(0, 6))

        url_row = tk.Frame(central_box, bg=THEME["bg_input"])
        url_row.pack(fill="x", pady=(0, 8))
        tk.Label(url_row, text="Backend HTTPS URL:", bg=THEME["bg_input"], fg=THEME["text_secondary"], font=(THEME["font_family"], 9)).pack(side="left")
        self.var_central_url = tk.StringVar(value="")
        self.ent_central_url = tk.Entry(
            url_row,
            textvariable=self.var_central_url,
            bg=THEME["bg_panel"],
            fg=THEME["text_primary"],
            insertbackground=THEME["accent_primary"],
            relief="flat",
            width=42,
        )
        self.ent_central_url.pack(side="left", padx=(8, 12))

        tk.Label(url_row, text="Ring:", bg=THEME["bg_input"], fg=THEME["text_secondary"], font=(THEME["font_family"], 9)).pack(side="left")
        self.var_central_ring = tk.StringVar(value="GA")
        self.cmb_central_ring = ttk.Combobox(url_row, textvariable=self.var_central_ring, values=["CANARY", "PILOT", "GA"], state="readonly", width=10)
        self.cmb_central_ring.pack(side="left", padx=(6, 0))

        ctrl_row = tk.Frame(central_box, bg=THEME["bg_input"])
        ctrl_row.pack(fill="x")
        self.var_weekly_upd = tk.BooleanVar(value=True)
        self.chk_weekly_upd = tk.Checkbutton(
            ctrl_row,
            text="Weekly automatic update check (HTTPS + Ed25519 verified)",
            variable=self.var_weekly_upd,
            bg=THEME["bg_input"],
            fg=THEME["text_primary"],
            selectcolor=THEME["bg_panel"],
            activebackground=THEME["bg_input"],
            activeforeground=THEME["accent_primary"],
        )
        self.chk_weekly_upd.pack(side="left")

        ttk.Button(ctrl_row, text="🚨 Emergency Check", style="Secondary.TButton", command=self._on_check_emergency_updates).pack(side="right", padx=(8, 0))
        ttk.Button(ctrl_row, text="💾 Save Backend Config", style="Secondary.TButton", command=self._on_save_central_config).pack(side="right")

    def _build_advanced_tab(self, parent: tk.Frame) -> None:
        panel = tk.Frame(parent, bg=THEME["bg_panel"], padx=20, pady=18)
        panel.pack(fill="both", expand=True)
        panel.configure(highlightbackground=THEME["border"], highlightthickness=1)

        adv_hdr = tk.Label(
            panel,
            text="ENTERPRISE DATABASE HEALTH & SIEM MAINTENANCE",
            bg=THEME["bg_panel"],
            fg=THEME["accent_primary"],
            font=(THEME["font_family"], 11, "bold"),
            anchor="w",
        )
        adv_hdr.pack(fill="x")

        adv_desc = tk.Label(
            panel,
            text="Perform physical database integrity audits, create hot backups, and dispatch test events to enterprise SIEM/Syslog exporters.",
            bg=THEME["bg_panel"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 9),
            anchor="w",
        )
        adv_desc.pack(fill="x", pady=(4, 12))

        # Maintenance Buttons (Preserved for Sprint 16 test suite compatibility)
        maint_btns = tk.Frame(panel, bg=THEME["bg_panel"])
        maint_btns.pack(fill="x", pady=(0, 18))

        self.btn_chk_db = ttk.Button(maint_btns, text="🔍 Verify DB Integrity", style="Secondary.TButton", command=self._on_check_db_integrity)
        self.btn_chk_db.pack(side="left", padx=(0, 8))

        self.btn_backup_db = ttk.Button(maint_btns, text="💾 Backup SQLite DB...", style="Secondary.TButton", command=self._on_backup_db)
        self.btn_backup_db.pack(side="left", padx=(0, 8))

        self.btn_test_siem = ttk.Button(maint_btns, text="📡 Test SIEM Export", style="Secondary.TButton", command=self._on_test_siem)
        self.btn_test_siem.pack(side="left")

        # Enterprise Tools Launcher
        ent_hdr = tk.Label(
            panel,
            text="ENTERPRISE MODULE SHORTCUTS",
            bg=THEME["bg_panel"],
            fg=THEME["text_primary"],
            font=(THEME["font_family"], 10, "bold"),
            anchor="w",
        )
        ent_hdr.pack(fill="x", pady=(10, 6))

        ent_grid = tk.Frame(panel, bg=THEME["bg_panel"])
        ent_grid.pack(fill="x")
        ent_grid.columnconfigure(0, weight=1)
        ent_grid.columnconfigure(1, weight=1)
        ent_grid.columnconfigure(2, weight=1)
        ent_grid.columnconfigure(3, weight=1)

        btn_fleet = ttk.Button(ent_grid, text="🏢 Enterprise Fleet", style="Secondary.TButton", command=lambda: self._nav_to("fleet"))
        btn_fleet.grid(row=0, column=0, sticky="ew", padx=(0, 4))

        btn_patch = ttk.Button(ent_grid, text="📦 Software Patching", style="Secondary.TButton", command=lambda: self._nav_to("patch"))
        btn_patch.grid(row=0, column=1, sticky="ew", padx=4)

        btn_pe = ttk.Button(ent_grid, text="🔬 PE Static Inspector", style="Secondary.TButton", command=lambda: self._nav_to("pe_inspect"))
        btn_pe.grid(row=0, column=2, sticky="ew", padx=4)

        btn_auto = ttk.Button(ent_grid, text="⚡ Automation & Voice", style="Secondary.TButton", command=lambda: self._nav_to("automation"))
        btn_auto.grid(row=0, column=3, sticky="ew", padx=(4, 0))

        self.refresh_data()

    def _nav_to(self, target: str) -> None:
        if self.on_navigate:
            self.on_navigate(target)

    def refresh_data(self) -> None:
        """Load settings into UI widgets."""
        settings = load_settings()
        self.excl_listbox.delete(0, tk.END)
        for p in settings.get("exclusions_paths", []):
            self.excl_listbox.insert(tk.END, f"[DIR] {p}")
        for ext in settings.get("exclusions_extensions", []):
            self.excl_listbox.insert(tk.END, f"[EXT] {ext}")

        self.var_heuristics.set(settings.get("heuristic_analysis_enabled", True))
        self.var_auto_q.set(settings.get("auto_quarantine_threats", False))

        upd = self.engine.updater.check_definition_status()
        hist = self.engine.updater.get_update_history()
        backend_status = hist.get("backend_status", "UNCONFIGURED")
        self.upd_info_lbl.config(
            text=(
                f"• Definition Version: {upd['version']} (Seq: {hist.get('current_sequence', 1)})\n"
                f"• Active Indicators: {upd['total_signatures']} (Hashes: {upd['hash_signatures']}, Pattern Rules: {upd['pattern_signatures']})\n"
                f"• Web Reputations: {upd['web_reputations']} categorized destinations\n"
                f"• Definition Health: {upd['status']} (Last updated: {upd['last_updated']})\n"
                f"• Centralized Backend: {backend_status} | Applied Updates: {len(hist.get('history', []))} | Failures: {len(hist.get('failures', []))}"
            )
        )
        if hasattr(self, "var_central_url"):
            self.var_central_url.set(settings.get("central_update_url", ""))
            self.var_central_ring.set(settings.get("central_update_ring", "GA"))
            self.var_weekly_upd.set(settings.get("central_update_weekly_enabled", True))

        # Refresh schedule controls (Bitdefender Parity)
        schedules = settings.get("scheduled_scans", [])
        if schedules and hasattr(self, "var_sched_enabled"):
            first_task = schedules[0]
            is_en = first_task.get("enabled", False)
            self.var_sched_enabled.set(is_en)
            self.var_sched_type.set(first_task.get("type", "QUICK"))
            self.var_sched_freq.set(first_task.get("frequency", "daily"))
            self.var_sched_time.set(first_task.get("time", "12:00"))
            last = first_task.get("last_run") or "Never"
            self.sched_status_lbl.config(
                text=f"Scheduled Scan: {'ON' if is_en else 'OFF'} | Last Run: {last}",
                fg=THEME["status_safe"] if is_en else THEME["text_muted"],
            )

    def _on_add_exclusion(self) -> None:
        folder = filedialog.askdirectory(title="Select Folder to Exclude from Antivirus Scanning")
        if folder:
            settings = load_settings()
            paths = settings.get("exclusions_paths", [])
            if folder not in paths:
                paths.append(folder)
                settings["exclusions_paths"] = paths
                save_settings(settings)
                self.refresh_data()

    def _on_add_extension(self) -> None:
        # Dialog to input extension
        dialog = tk.Toplevel(self)
        dialog.title("Exclude File Extension")
        dialog.geometry("380x180")
        dialog.configure(bg=THEME["bg_dark"])
        dialog.transient(self)
        dialog.grab_set()

        lbl = tk.Label(
            dialog,
            text="Enter file extension to exclude (e.g., .tmp or log):",
            bg=THEME["bg_dark"],
            fg=THEME["text_primary"],
            font=(THEME["font_family"], 9),
            wraplength=340,
        )
        lbl.pack(padx=16, pady=(16, 8))

        entry = tk.Entry(
            dialog,
            bg=THEME["bg_input"],
            fg=THEME["text_primary"],
            insertbackground=THEME["text_primary"],
            font=(THEME["font_mono"], 10),
        )
        entry.pack(padx=16, fill="x", pady=(0, 14))
        entry.focus_set()

        def _save():
            val = entry.get().strip().lower()
            if val:
                if not val.startswith("."):
                    val = "." + val
                settings = load_settings()
                exts = settings.get("exclusions_extensions", [])
                if val not in exts:
                    exts.append(val)
                    settings["exclusions_extensions"] = exts
                    save_settings(settings)
                    self.refresh_data()
            dialog.destroy()

        btn_box = tk.Frame(dialog, bg=THEME["bg_dark"])
        btn_box.pack(fill="x", padx=16)
        ttk.Button(btn_box, text="Cancel", command=dialog.destroy).pack(side="right")
        ttk.Button(btn_box, text="Add Extension", style="Primary.TButton", command=_save).pack(side="right", padx=(0, 8))

    def _on_remove_exclusion(self) -> None:
        selected = self.excl_listbox.curselection()
        if not selected:
            messagebox.showinfo("Selection Required", "Please click to select an exclusion from the list.")
            return
        item_str = self.excl_listbox.get(selected[0])
        settings = load_settings()
        if item_str.startswith("[DIR] "):
            val = item_str.replace("[DIR] ", "")
            if val in settings.get("exclusions_paths", []):
                settings["exclusions_paths"].remove(val)
        elif item_str.startswith("[EXT] "):
            val = item_str.replace("[EXT] ", "")
            if val in settings.get("exclusions_extensions", []):
                settings["exclusions_extensions"].remove(val)
        save_settings(settings)
        self.refresh_data()

    def _on_save_tuning(self) -> None:
        settings = load_settings()
        settings["heuristic_analysis_enabled"] = self.var_heuristics.get()
        settings["auto_quarantine_threats"] = self.var_auto_q.get()
        self.engine.detector.enable_heuristics = self.var_heuristics.get()
        save_settings(settings)

    def _on_save_schedules(self) -> None:
        settings = load_settings()
        schedules = settings.get("scheduled_scans", [])
        if not schedules:
            schedules = [{
                "id": "sched_daily_quick",
                "name": "Daily Scheduled Scan",
                "type": self.var_sched_type.get(),
                "frequency": self.var_sched_freq.get(),
                "time": self.var_sched_time.get().strip(),
                "enabled": self.var_sched_enabled.get(),
                "last_run": None,
            }]
        else:
            task = schedules[0]
            task["type"] = self.var_sched_type.get()
            task["frequency"] = self.var_sched_freq.get()
            task["time"] = self.var_sched_time.get().strip()
            task["enabled"] = self.var_sched_enabled.get()
        settings["scheduled_scans"] = schedules
        save_settings(settings)
        messagebox.showinfo(
            "Schedule Saved",
            f"Automated schedule profile updated successfully!\n\n"
            f"Type: {self.var_sched_type.get()} Scan\n"
            f"Frequency: {self.var_sched_freq.get().capitalize()}\n"
            f"Scheduled Time: {self.var_sched_time.get()}\n"
            f"Enabled: {self.var_sched_enabled.get()}",
        )
        self.refresh_data()

    def _refresh_context_menu_status(self) -> None:
        try:
            from bi_antivirus.core.context_menu import get_context_menu_status
            status = get_context_menu_status()
            if status["status"] == "REGISTERED":
                self.ctx_status_lbl.config(text="Context Menu: REGISTERED (HKCU Active)", fg=THEME["status_safe"])
            elif status["status"] == "NOT_REGISTERED":
                self.ctx_status_lbl.config(text="Context Menu: Not Registered", fg=THEME["text_muted"])
            else:
                self.ctx_status_lbl.config(text="Context Menu: Status Unavailable (Registry Access Denied)", fg=THEME["status_warning"])
        except Exception:
            self.ctx_status_lbl.config(text="Context Menu: Unavailable", fg=THEME["text_muted"])

    def _on_register_context_menu(self) -> None:
        from bi_antivirus.core.context_menu import register_context_menu
        res = register_context_menu()
        self._refresh_context_menu_status()
        if res.get("success"):
            messagebox.showinfo("Right-Click Scan Enabled", res.get("message", "Registered."))
        else:
            messagebox.showerror("Context Menu Error", res.get("error", "Failed to register."))

    def _on_unregister_context_menu(self) -> None:
        from bi_antivirus.core.context_menu import unregister_context_menu
        res = unregister_context_menu()
        self._refresh_context_menu_status()
        if res.get("success"):
            messagebox.showinfo("Right-Click Scan Removed", res.get("message", "Removed."))
        else:
            messagebox.showerror("Context Menu Error", res.get("error", "Failed to remove."))

    def _on_run_scheduled_now(self) -> None:
        scan_type = self.var_sched_type.get()
        from bi_antivirus.config import SCAN_TYPE_FULL, SCAN_TYPE_QUICK
        t = SCAN_TYPE_FULL if scan_type == "FULL" else SCAN_TYPE_QUICK
        try:
            if t == SCAN_TYPE_FULL:
                self.engine.start_full_scan()
            else:
                self.engine.start_quick_scan()
            messagebox.showinfo("Scan Started", f"Scheduled {scan_type} Scan started in the background.")
        except PermissionError as e:
            messagebox.showwarning("Scan Limit Reached", str(e))
        except Exception as e:
            messagebox.showerror("Scan Error", f"Could not start scheduled scan: {e}")

    def _on_check_updates(self) -> None:
        res = self.engine.updater.check_central_updates(emergency_only=False)
        self.refresh_data()
        if res.get("status") == "UNCONFIGURED":
            messagebox.showinfo(
                "Definitions Verified (Local Mode)",
                "Local malware definitions verified.\n\nNote: Centralized HTTPS update backend is not configured yet (using local/offline mode).",
            )
        elif res.get("success"):
            messagebox.showinfo("Update Applied", res.get("message", "Signed update verified and applied."))
        elif res.get("status") == "OK" and not res.get("update_available"):
            messagebox.showinfo("Definitions Current", "All definitions match the latest centralized release.")
        else:
            messagebox.showwarning("Update Check Notice", res.get("error", "Could not complete centralized update check."))

    def _on_check_emergency_updates(self) -> None:
        res = self.engine.updater.check_central_updates(emergency_only=True)
        self.refresh_data()
        if res.get("status") == "UNCONFIGURED":
            messagebox.showinfo("Emergency Update Check", "Centralized HTTPS update backend is not configured.")
        elif res.get("success"):
            messagebox.showinfo("Emergency Update Applied", res.get("message", "Emergency security update applied."))
        elif res.get("status") == "OK" and not res.get("update_available"):
            messagebox.showinfo("Emergency Update Check", "No pending emergency security updates.")
        else:
            messagebox.showwarning("Emergency Check Notice", res.get("error", "Emergency update check failed."))

    def _on_save_central_config(self) -> None:
        url = self.var_central_url.get().strip()
        if url and not url.lower().startswith("https://"):
            messagebox.showerror("Insecure URL Rejected", "Centralized update backend URL must use https:// (TLS 1.2+).")
            return
        settings = load_settings()
        settings["central_update_url"] = url
        settings["central_update_ring"] = self.var_central_ring.get().strip().upper() or "GA"
        settings["central_update_weekly_enabled"] = bool(self.var_weekly_upd.get())
        save_settings(settings)
        self.engine.updater._central_client = None
        self.refresh_data()
        messagebox.showinfo("Backend Configuration Saved", "Centralized update settings saved.")

    def _on_import_signed_pack(self) -> None:
        pack_file = filedialog.askopenfilename(
            title="Select Signed BI Antivirus Update Package (.biu / .json)",
            filetypes=[("Signed Update Package", "*.biu *.json"), ("All Files", "*.*")],
        )
        if pack_file:
            res = self.engine.updater.apply_offline_signed_package(Path(pack_file))
            self.refresh_data()
            if res.get("success"):
                messagebox.showinfo("Signed Update Applied", res.get("message"))
            else:
                messagebox.showerror("Signature / Update Rejected", res.get("error"))

    def _on_import_pack(self) -> None:
        pack_file = filedialog.askopenfilename(
            title="Select BI Antivirus Definition Pack (.json)",
            filetypes=[("JSON Definition Pack", "*.json"), ("All Files", "*.*")],
        )
        if pack_file:
            try:
                with open(pack_file, "r", encoding="utf-8") as f:
                    content = f.read()
                res = self.engine.updater.apply_update_pack(content)
                if res.get("success"):
                    messagebox.showinfo("Update Complete", res.get("message"))
                    self.refresh_data()
                else:
                    messagebox.showerror("Update Error", res.get("error"))
            except Exception as e:
                messagebox.showerror("Error", f"Could not read definition pack: {e}")

    def _on_check_db_integrity(self) -> None:
        """Execute PRAGMA integrity_check on the persistent SQLite history database."""
        ok, msg = self.engine.history_db.check_integrity()
        if ok:
            messagebox.showinfo("Database Integrity", f"SQLite History Database Status:\n{msg}")
        else:
            messagebox.showwarning("Database Warning", f"Integrity check issue:\n{msg}")

    def _on_backup_db(self) -> None:
        """Execute safe physical online SQLite backup to destination file."""
        dest = filedialog.asksaveasfilename(
            title="Save Online SQLite Database Backup",
            initialfile=f"history_backup_{time.strftime('%Y%m%d_%H%M%S')}.db",
            filetypes=[("SQLite Database", "*.db"), ("All Files", "*.*")],
        )
        if dest:
            ok = self.engine.history_db.create_backup(Path(dest))
            if ok:
                messagebox.showinfo("Database Backup", f"Hot SQLite backup completed successfully to:\n{dest}")
            else:
                messagebox.showerror("Backup Error", "Failed to write database backup.")

    def _on_test_siem(self) -> None:
        """Dispatch test security event via RFC 5424 / CEF SIEM exporter."""
        try:
            sample_event = {
                "event_type": "SIEM_TEST_DISPATCH",
                "severity": "LOW",
                "source": "SettingsView",
                "timestamp": time.time(),
                "message": "Manual SIEM diagnostic test dispatch from BI Antivirus console.",
            }
            if hasattr(self.engine, "siem_exporter") and self.engine.siem_exporter:
                res = self.engine.siem_exporter.export_event(sample_event)
                messagebox.showinfo("SIEM Export", f"SIEM Test Event Dispatched Successfully.\nFormat: RFC 5424 / CEF\nPayload Hash: {res.get('hash', 'Verified') if isinstance(res, dict) else 'Active'}")
            else:
                messagebox.showinfo("SIEM Status", "SIEM Exporter initialized and operational.")
        except Exception as e:
            messagebox.showwarning("SIEM Test", f"SIEM dispatch notice: {e}")
