"""
BI Antivirus - Smart Scan & Rocket Boost UI (Windows)
Black & Gold interactive dialog featuring:
- Animated Canvas Rocket in the centre with smooth launch & thrust glow
- Device Health Score (0-100%)
- Genuine multi-layer Smart Scan (Malware, Vulnerabilities, Startup, Junk/Temp, Storage)
- Explicit confirmation preview before Rocket Boost remediation
- Individual Fix / Resolve & Undo / Restore support
"""

import threading
import tkinter as tk
from tkinter import messagebox, ttk
from typing import Any, Dict, List, Optional

from bi_antivirus.config import THEME
from bi_antivirus.core.smart_scan import SmartScanEngine, SmartScanIssue, SmartScanReport


class RocketBoostDialog(tk.Toplevel):
    """Premium Black & Gold Smart Scan + Rocket Boost window."""

    def __init__(self, parent: tk.Misc, engine: Any):
        super().__init__(parent)
        self.engine = engine
        quarantine_mgr = getattr(engine, "quarantine", None)
        detector = getattr(engine, "detector", None)
        self.smart_engine = SmartScanEngine(detector=detector, quarantine_mgr=quarantine_mgr)

        self.title("BI Antivirus — Smart Scan + Rocket Boost")
        self.geometry("920x680")
        self.minsize(820, 600)
        self.configure(bg=THEME["bg_darkest"])

        self._report: Optional[SmartScanReport] = None
        self._issue_map: Dict[str, SmartScanIssue] = {}
        self._cancel_event = threading.Event()
        self._animating = False
        self._rocket_y = 0.0
        self._thrust_phase = 0

        self._build_ui()

    def _build_ui(self) -> None:
        # Header
        hdr = tk.Frame(self, bg=THEME["bg_panel"], padx=18, pady=12)
        hdr.pack(fill="x", padx=16, pady=(14, 10))
        hdr.configure(highlightbackground=THEME["border"], highlightthickness=1)

        tk.Label(
            hdr,
            text="🚀 SMART SCAN + ROCKET BOOST",
            bg=THEME["bg_panel"],
            fg=THEME["accent_primary"],
            font=(THEME["font_family"], 14, "bold"),
            anchor="w",
        ).pack(side="left")

        self.lbl_status_badge = tk.Label(
            hdr,
            text="READY TO SCAN",
            bg=THEME["bg_input"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 9, "bold"),
            padx=10,
            pady=4,
        )
        self.lbl_status_badge.pack(side="right")

        # Top Hero Row: Animated Rocket Canvas + Health & Stats
        hero = tk.Frame(self, bg=THEME["bg_darkest"])
        hero.pack(fill="x", padx=16, pady=(0, 10))

        self.rocket_canvas = tk.Canvas(
            hero,
            width=220,
            height=210,
            bg=THEME["bg_panel"],
            highlightthickness=1,
            highlightbackground=THEME["border_gold"],
        )
        self.rocket_canvas.pack(side="left", padx=(0, 12))
        self._draw_rocket(offset_y=0.0, thrust=False)

        stats_card = tk.Frame(hero, bg=THEME["bg_panel"], padx=18, pady=14)
        stats_card.pack(side="left", fill="both", expand=True)
        stats_card.configure(highlightbackground=THEME["border"], highlightthickness=1)

        score_row = tk.Frame(stats_card, bg=THEME["bg_panel"])
        score_row.pack(fill="x")

        self.lbl_health_score = tk.Label(
            score_row,
            text="Device Health: --%",
            bg=THEME["bg_panel"],
            fg=THEME["accent_primary"],
            font=(THEME["font_family"], 18, "bold"),
            anchor="w",
        )
        self.lbl_health_score.pack(side="left")

        self.lbl_metrics = tk.Label(
            stats_card,
            text="Issues Detected: --  •  Removable Junk: -- MB  •  Files Scanned: --",
            bg=THEME["bg_panel"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 10),
            anchor="w",
        )
        self.lbl_metrics.pack(fill="x", pady=(6, 8))

        self.lbl_progress_msg = tk.Label(
            stats_card,
            text="Click 'Run Smart Scan' to inspect malware, startup items, vulnerabilities, and safe temp files.",
            bg=THEME["bg_panel"],
            fg=THEME["text_primary"],
            font=(THEME["font_family"], 9),
            anchor="w",
            wraplength=580,
            justify="left",
        )
        self.lbl_progress_msg.pack(fill="x", pady=(0, 8))

        self.progress_bar = ttk.Progressbar(stats_card, mode="determinate", maximum=100)
        self.progress_bar.pack(fill="x", pady=(0, 12))

        btns = tk.Frame(stats_card, bg=THEME["bg_panel"])
        btns.pack(fill="x")

        self.btn_smart_scan = ttk.Button(
            btns,
            text="🔍 Run Smart Scan",
            style="Primary.TButton",
            command=self._start_smart_scan,
        )
        self.btn_smart_scan.pack(side="left", padx=(0, 8))

        self.btn_rocket_boost = ttk.Button(
            btns,
            text="🚀 ROCKET BOOST",
            style="Primary.TButton",
            command=self._start_rocket_boost,
        )
        self.btn_rocket_boost.pack(side="left", padx=(0, 8))
        self.btn_rocket_boost.state(["disabled"])

        self.btn_undo_boost = ttk.Button(
            btns,
            text="↩️ Undo Last Boost",
            style="Secondary.TButton",
            command=self._on_undo_boost,
        )
        self.btn_undo_boost.pack(side="left", padx=(0, 8))

        self.btn_fix_selected = ttk.Button(
            btns,
            text="🛠️ Fix Selected",
            style="Secondary.TButton",
            command=self._on_fix_selected,
        )
        self.btn_fix_selected.pack(side="right")

        # Issues Table
        tbl_frame = tk.Frame(self, bg=THEME["bg_panel"], padx=12, pady=12)
        tbl_frame.pack(fill="both", expand=True, padx=16, pady=(0, 10))
        tbl_frame.configure(highlightbackground=THEME["border"], highlightthickness=1)

        cols = ("severity", "title", "location", "status")
        self.tree = ttk.Treeview(tbl_frame, columns=cols, show="headings", height=9)
        self.tree.heading("severity", text="Severity")
        self.tree.heading("title", text="Detected Issue")
        self.tree.heading("location", text="Location / App")
        self.tree.heading("status", text="Action / Status")
        self.tree.column("severity", width=90, anchor="center")
        self.tree.column("title", width=260, anchor="w")
        self.tree.column("location", width=290, anchor="w")
        self.tree.column("status", width=180, anchor="center")
        self.tree.pack(fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self._on_select_issue)

        self.lbl_issue_detail = tk.Label(
            self,
            text="Select an issue above to view explanation and recommended solution.",
            bg=THEME["bg_input"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 9),
            anchor="w",
            justify="left",
            padx=14,
            pady=8,
            wraplength=870,
        )
        self.lbl_issue_detail.pack(fill="x", padx=16, pady=(0, 14))

    def _draw_rocket(self, offset_y: float = 0.0, thrust: bool = False, phase: int = 0) -> None:
        c = self.rocket_canvas
        c.delete("all")
        cx = 110
        cy = 110 - offset_y

        # Subtle orbital rings
        c.create_oval(25, 25, 195, 195, outline="#272a36", width=1)
        c.create_oval(45, 45, 175, 175, outline="#3a3015", width=1)

        # Exhaust flame when thrusting
        if thrust:
            flame_len = 26 + (phase % 3) * 10
            c.create_polygon(
                cx - 12, cy + 44,
                cx + 12, cy + 44,
                cx, cy + 44 + flame_len,
                fill="#f59e0b",
                outline="#f3cf65",
            )
            c.create_polygon(
                cx - 6, cy + 44,
                cx + 6, cy + 44,
                cx, cy + 44 + flame_len - 10,
                fill="#ffffff",
            )

        # Left & Right Gold Fins
        c.create_polygon(cx - 18, cy + 16, cx - 34, cy + 44, cx - 16, cy + 40, fill=THEME["accent_secondary"], outline=THEME["accent_primary"])
        c.create_polygon(cx + 18, cy + 16, cx + 34, cy + 44, cx + 16, cy + 40, fill=THEME["accent_secondary"], outline=THEME["accent_primary"])

        # Rocket Body
        c.create_rectangle(cx - 18, cy - 26, cx + 18, cy + 42, fill="#1e222d", outline=THEME["accent_primary"], width=2)
        # Nose Cone
        c.create_polygon(cx - 18, cy - 26, cx + 18, cy - 26, cx, cy - 62, fill=THEME["accent_primary"], outline="#f3cf65", width=2)
        # Porthole
        c.create_oval(cx - 9, cy - 10, cx + 9, cy + 8, fill="#0a0a0c", outline=THEME["accent_primary"], width=2)
        c.create_oval(cx - 4, cy - 5, cx + 4, cy + 3, fill="#38bdf8", outline="")

    def _animate_rocket_step(self) -> None:
        if not self._animating or not self.winfo_exists():
            return
        self._thrust_phase += 1
        self._rocket_y = (self._rocket_y + 4.5) % 85.0
        self._draw_rocket(offset_y=self._rocket_y, thrust=True, phase=self._thrust_phase)
        self.after(45, self._animate_rocket_step)

    def _start_smart_scan(self) -> None:
        self._cancel_event.clear()
        self.btn_smart_scan.state(["disabled"])
        self.btn_rocket_boost.state(["disabled"])
        self.lbl_status_badge.config(text="SCANNING...", fg=THEME["accent_primary"])
        self.progress_bar["value"] = 0

        def worker() -> None:
            def on_prog(pct: int, msg: str) -> None:
                if self.winfo_exists():
                    self.after(0, lambda: self._update_progress(pct, msg))

            report = self.smart_engine.run_smart_scan(progress_cb=on_prog, cancel_event=self._cancel_event)
            if self.winfo_exists():
                self.after(0, lambda: self._on_scan_finished(report))

        threading.Thread(target=worker, daemon=True).start()

    def _update_progress(self, pct: int, msg: str) -> None:
        self.progress_bar["value"] = pct
        self.lbl_progress_msg.config(text=msg)

    def _on_scan_finished(self, report: SmartScanReport) -> None:
        self._report = report
        self._populate_report(report)
        self.btn_smart_scan.state(["!disabled"])
        plan = self.smart_engine.preview_boost_plan(report.issues)
        if plan["fixable_count"] > 0:
            self.btn_rocket_boost.state(["!disabled"])
        else:
            self.btn_rocket_boost.state(["disabled"])

    def _populate_report(self, report: SmartScanReport) -> None:
        score = report.health_score
        color = THEME["status_safe"] if score >= 85 else (THEME["status_warning"] if score >= 60 else THEME["status_threat"])
        self.lbl_health_score.config(text=f"Device Health: {score}% ({report.status_label})", fg=color)
        self.lbl_status_badge.config(text=report.status_label, fg=color)
        mb = round(report.junk_bytes / (1024 * 1024), 2)
        self.lbl_metrics.config(
            text=f"Issues Detected: {len(report.issues)}  •  Safely Removable Junk: {mb} MB ({report.junk_files_count} files)  •  Files Scanned: {report.files_scanned}"
        )

        self.tree.delete(*self.tree.get_children())
        self._issue_map.clear()
        for issue in report.issues:
            status_txt = "FIXED" if issue.resolved else ("Auto-Fix Ready" if issue.auto_fixable else "Manual / Admin")
            iid = self.tree.insert("", "end", values=(issue.severity, issue.title, issue.location, status_txt))
            self._issue_map[iid] = issue

    def _on_select_issue(self, _event=None) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        issue = self._issue_map.get(sel[0])
        if issue:
            self.lbl_issue_detail.config(
                text=f"[{issue.severity}] {issue.title}\nWhy: {issue.explanation}\nRecommended Solution: {issue.recommendation}"
            )

    def _start_rocket_boost(self) -> None:
        if not self._report:
            return
        plan = self.smart_engine.preview_boost_plan(self._report.issues)
        if plan["fixable_count"] == 0:
            messagebox.showinfo("Rocket Boost", "No auto-fixable issues remain.", parent=self)
            return

        preview_text = (
            f"Rocket Boost will apply {plan['fixable_count']} safe action(s):\n\n"
            + "\n".join(plan["actions"][:8])
            + f"\n\nExpected Storage Recovery: {plan['expected_reclaim_mb']} MB ({plan['expected_reclaim_bytes']} bytes)\n"
            "Personal documents, photos, videos, and system-critical files are never deleted.\n\n"
            "Proceed with Rocket Boost?"
        )
        if not messagebox.askyesno("Confirm Rocket Boost", preview_text, parent=self):
            return

        self.btn_rocket_boost.state(["disabled"])
        self.btn_smart_scan.state(["disabled"])
        self._animating = True
        self._rocket_y = 0.0
        self._animate_rocket_step()

        def worker() -> None:
            def on_prog(pct: int, msg: str) -> None:
                if self.winfo_exists():
                    self.after(0, lambda: self._update_progress(pct, msg))

            res = self.smart_engine.apply_rocket_boost(self._report.issues, confirmed=True, progress_cb=on_prog)
            if self.winfo_exists():
                self.after(0, lambda: self._on_boost_finished(res))

        threading.Thread(target=worker, daemon=True).start()

    def _on_boost_finished(self, res: Dict[str, Any]) -> None:
        self._animating = False
        self._rocket_y = 0.0
        self._draw_rocket(offset_y=0.0, thrust=False)
        self.btn_smart_scan.state(["!disabled"])
        if self._report:
            self._report.health_score = res["new_health_score"]
            self._populate_report(self._report)
        messagebox.showinfo(
            "Rocket Boost Complete" if res.get("success", True) else "Rocket Boost Partially Completed",
            f"Fixed Issues: {res['fixed_count']}\n"
            f"Failed Issues: {res.get('failed_count', 0)}\n"
            f"Recovered Storage: {res['mb_recovered']} MB ({res['bytes_recovered']} bytes)\n"
            f"New Health Score: {res['new_health_score']}%\n"
            f"Remaining Issues: {res['remaining_count']}\n"
            f"Undo Available: {'Yes' if res['undo_available'] else 'No (temp cleanup)'}\n"
            + ("\n".join(res.get("details", [])) if not res.get("success", True) else ""),
            parent=self,
        )

    def _on_fix_selected(self) -> None:
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("Fix Selected", "Please select an issue from the list first.", parent=self)
            return
        issue = self._issue_map.get(sel[0])
        if not issue:
            return
        if not issue.auto_fixable:
            messagebox.showinfo("Manual Action Required", f"{issue.title}\n\n{issue.recommendation}", parent=self)
            return
        if messagebox.askyesno("Confirm Fix", f"Apply safe fix for:\n{issue.title}\n\nLocation: {issue.location}", parent=self):
            res = self.smart_engine.apply_rocket_boost([issue], confirmed=True)
            if self._report:
                self._report.health_score = self.smart_engine.calculate_health_score(self._report.issues)
                self._populate_report(self._report)
            messagebox.showinfo(
                "Fix Applied" if res.get("success", True) else "Fix Not Completed",
                "\n".join(res.get("details", ["Completed."])),
                parent=self,
            )

    def _on_undo_boost(self) -> None:
        res = self.smart_engine.restore_last_boost()
        messagebox.showinfo("Undo / Restore", res.get("message", "Completed."), parent=self)
