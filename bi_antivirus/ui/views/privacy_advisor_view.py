"""
BI Antivirus v2.6.0 — Privacy & Security Advisor + Offline Threat Intelligence Dialog (Windows).
"""

import tkinter as tk
from tkinter import ttk, messagebox
from typing import Any, Callable, Optional

from bi_antivirus.config import THEME
from bi_antivirus.core.privacy_advisor import PrivacySecurityAdvisor
from bi_antivirus.core.threat_intel import ThreatIntelEngine


class PrivacyAdvisorDialog(tk.Toplevel):
    """Read-only Privacy & Security Advisor and Offline Threat Intelligence status dialog."""

    def __init__(
        self,
        parent,
        engine: Any = None,
        on_navigate: Optional[Callable[[str], None]] = None,
    ):
        super().__init__(parent)
        self.engine = engine
        self.on_navigate = on_navigate
        self.advisor = PrivacySecurityAdvisor()
        self.intel = ThreatIntelEngine(
            history_db=getattr(engine, "history_db", None),
            sig_db=getattr(engine, "signature_db", None),
        )

        self.title("BI Antivirus — Privacy & Security Advisor")
        self.geometry("780x640")
        self.minsize(680, 560)
        self.configure(bg=THEME["bg_darkest"])
        self.transient(parent)

        self._build_ui()
        self.refresh_audit()

    def _risk_color(self, risk: str) -> str:
        if risk == "HIGH":
            return THEME["status_threat"]
        if risk == "MEDIUM":
            return THEME["status_warning"]
        return THEME["status_safe"]

    def _build_ui(self) -> None:
        hdr = tk.Frame(self, bg=THEME["bg_panel"], padx=20, pady=14)
        hdr.pack(fill="x", padx=18, pady=(16, 10))
        hdr.configure(highlightbackground=THEME["border_gold"], highlightthickness=1)

        tk.Label(
            hdr,
            text="🛡️ PRIVACY & SECURITY ADVISOR",
            bg=THEME["bg_panel"],
            fg=THEME["accent_primary"],
            font=(THEME["font_family"], 14, "bold"),
            anchor="w",
        ).pack(fill="x")
        tk.Label(
            hdr,
            text="Read-only security & privacy recommendations plus verified Offline Threat Intelligence status.",
            bg=THEME["bg_panel"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 9),
            anchor="w",
        ).pack(fill="x", pady=(2, 0))

        # Offline Threat Intelligence Card
        intel_card = tk.Frame(self, bg=THEME["bg_panel"], padx=16, pady=12)
        intel_card.pack(fill="x", padx=18, pady=(0, 10))
        intel_card.configure(highlightbackground=THEME["border"], highlightthickness=1)

        tk.Label(
            intel_card,
            text="📡 OFFLINE THREAT INTELLIGENCE DATABASE",
            bg=THEME["bg_panel"],
            fg=THEME["accent_primary"],
            font=(THEME["font_family"], 10, "bold"),
            anchor="w",
        ).pack(fill="x")
        self.lbl_intel_meta = tk.Label(
            intel_card,
            text="Checking offline database integrity...",
            bg=THEME["bg_panel"],
            fg=THEME["text_primary"],
            font=(THEME["font_family"], 9),
            anchor="w",
            justify="left",
        )
        self.lbl_intel_meta.pack(fill="x", pady=(4, 0))

        # Summary & Actions Bar
        bar = tk.Frame(self, bg=THEME["bg_darkest"])
        bar.pack(fill="x", padx=18, pady=(0, 8))
        self.lbl_summary = tk.Label(
            bar,
            text="Running privacy & security audit...",
            bg=THEME["bg_darkest"],
            fg=THEME["text_primary"],
            font=(THEME["font_family"], 10, "bold"),
            anchor="w",
        )
        self.lbl_summary.pack(side="left", fill="x", expand=True)

        ttk.Button(bar, text="↻ Re-check", style="Secondary.TButton", command=self.refresh_audit).pack(side="right")

        # Scrollable Findings Container
        list_frame = tk.Frame(self, bg=THEME["bg_panel"])
        list_frame.pack(fill="both", expand=True, padx=18, pady=(0, 14))
        list_frame.configure(highlightbackground=THEME["border"], highlightthickness=1)

        self.canvas = tk.Canvas(list_frame, bg=THEME["bg_panel"], highlightthickness=0)
        scrollbar = ttk.Scrollbar(list_frame, orient="vertical", command=self.canvas.yview)
        self.findings_inner = tk.Frame(self.canvas, bg=THEME["bg_panel"], padx=12, pady=10)
        self.findings_inner.bind(
            "<Configure>",
            lambda e: self.canvas.configure(scrollregion=self.canvas.bbox("all")),
        )
        self.canvas.create_window((0, 0), window=self.findings_inner, anchor="nw")
        self.canvas.configure(yscrollcommand=scrollbar.set)
        self.canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

    def refresh_audit(self) -> None:
        meta = self.intel.verify_offline_database_integrity()
        status_txt = "VERIFIED & READY (Offline Mode Supported)" if meta.get("integrity_verified") else "NEEDS ATTENTION"
        sha_short = (meta.get("sha256") or "")[:16]
        self.lbl_intel_meta.config(
            text=(
                f"Version: {meta.get('version')}  |  Signatures: {meta.get('signature_count')}  |  "
                f"Updated: {meta.get('updated_at') or 'N/A'}\n"
                f"Integrity: {status_txt}  |  SHA-256: {sha_short}..."
            ),
            fg=THEME["status_safe"] if meta.get("integrity_verified") else THEME["status_warning"],
        )

        report = self.advisor.run_audit()
        self.lbl_summary.config(
            text=(
                f"Findings: {report['total_findings']}  "
                f"(High: {report['high_risk_count']} | Medium: {report['medium_risk_count']} | Low: {report['low_risk_count']})"
            )
        )

        for w in self.findings_inner.winfo_children():
            w.destroy()

        for item in report["findings"]:
            card = tk.Frame(self.findings_inner, bg=THEME["bg_input"], padx=12, pady=10)
            card.pack(fill="x", pady=(0, 8))
            card.configure(highlightbackground=THEME["border"], highlightthickness=1)

            top = tk.Frame(card, bg=THEME["bg_input"])
            top.pack(fill="x")
            tk.Label(
                top,
                text=item["title"],
                bg=THEME["bg_input"],
                fg=THEME["text_primary"],
                font=(THEME["font_family"], 10, "bold"),
                anchor="w",
            ).pack(side="left", fill="x", expand=True)
            tk.Label(
                top,
                text=item["risk_level"],
                bg=THEME["bg_input"],
                fg=self._risk_color(item["risk_level"]),
                font=(THEME["font_family"], 9, "bold"),
            ).pack(side="right")

            tk.Label(
                card,
                text=f"{item['explanation']}\nRecommendation: {item['recommendation']}",
                bg=THEME["bg_input"],
                fg=THEME["text_secondary"],
                font=(THEME["font_family"], 9),
                anchor="w",
                justify="left",
                wraplength=670,
            ).pack(fill="x", pady=(4, 0))

            hint = item.get("action_hint", "none")
            if hint in ("open_settings", "open_protection") and self.on_navigate:
                target = "settings" if hint == "open_settings" else "protection"
                ttk.Button(
                    card,
                    text=f"Review in {target.title()}",
                    style="Secondary.TButton",
                    command=lambda t=target: self._confirm_and_navigate(t),
                ).pack(anchor="e", pady=(6, 0))

    def _confirm_and_navigate(self, target: str) -> None:
        if messagebox.askyesno(
            "Open Settings",
            f"Open BI Antivirus {target.title()} so you can review and change this setting manually?",
            parent=self,
        ):
            self.on_navigate(target)
            self.destroy()
