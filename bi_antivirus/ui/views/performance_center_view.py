"""
BI Antivirus v2.5.0 — Device Performance Center Dialog
Provides Smart CPU Cooling, Smart Battery Saver, live CPU/RAM/Battery metrics,
and One-Tap Optimize with genuine before/after readings.
"""

import tkinter as tk
from tkinter import ttk, messagebox
from typing import Any, Optional

from bi_antivirus.config import THEME
from bi_antivirus.core.device_performance import DevicePerformanceMonitor


class PerformanceCenterDialog(tk.Toplevel):
    """Modal/floating Device Performance Center window styled with the active BI Antivirus theme."""

    def __init__(self, parent, engine: Any = None, monitor: Optional[DevicePerformanceMonitor] = None):
        super().__init__(parent)
        self.engine = engine
        self.monitor = monitor or DevicePerformanceMonitor(engine=engine)
        self.title("BI Antivirus — Device Performance Center")
        self.geometry("760x620")
        self.minsize(680, 560)
        self.configure(bg=THEME["bg_darkest"])
        self.transient(parent)

        self.var_cooling = tk.BooleanVar(value=self.monitor.is_cooling_mode_enabled())
        self.var_battery_saver = tk.BooleanVar(value=self.monitor.is_battery_saver_enabled())

        self._build_ui()
        self.refresh_metrics()

    def _level_color(self, level: str) -> str:
        if level == "High":
            return THEME["status_threat"]
        if level == "Normal":
            return THEME["status_warning"]
        if level == "Good":
            return THEME["status_safe"]
        return THEME["text_secondary"]

    def _build_ui(self) -> None:
        # Header
        hdr = tk.Frame(self, bg=THEME["bg_panel"], padx=20, pady=14)
        hdr.pack(fill="x", padx=18, pady=(16, 10))
        hdr.configure(highlightbackground=THEME["border_gold"], highlightthickness=1)

        tk.Label(
            hdr,
            text="⚡ DEVICE PERFORMANCE CENTER",
            bg=THEME["bg_panel"],
            fg=THEME["accent_primary"],
            font=(THEME["font_family"], 14, "bold"),
            anchor="w",
        ).pack(fill="x")
        tk.Label(
            hdr,
            text="Monitor CPU, memory, and power status, and safely reduce app-side resource load.",
            bg=THEME["bg_panel"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 9),
            anchor="w",
        ).pack(fill="x", pady=(2, 0))

        # Warning Banner (hidden unless High CPU or Low Battery)
        self.warn_banner = tk.Label(
            self,
            text="",
            bg=THEME["bg_panel"],
            fg=THEME["status_warning"],
            font=(THEME["font_family"], 9, "bold"),
            padx=14,
            pady=8,
            anchor="w",
            wraplength=700,
        )

        # Metrics Row (CPU, RAM, Battery)
        metrics_row = tk.Frame(self, bg=THEME["bg_darkest"])
        metrics_row.pack(fill="x", padx=18, pady=(0, 10))
        for col in range(3):
            metrics_row.grid_columnconfigure(col, weight=1, uniform="perf_metric")

        # CPU Card
        cpu_card = tk.Frame(metrics_row, bg=THEME["bg_panel"], padx=14, pady=12)
        cpu_card.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        cpu_card.configure(highlightbackground=THEME["border"], highlightthickness=1)
        tk.Label(cpu_card, text="CPU USAGE", bg=THEME["bg_panel"], fg=THEME["text_secondary"], font=(THEME["font_family"], 8, "bold"), anchor="w").pack(fill="x")
        self.lbl_cpu_val = tk.Label(cpu_card, text="--%", bg=THEME["bg_panel"], fg=THEME["text_primary"], font=(THEME["font_family"], 18, "bold"), anchor="w")
        self.lbl_cpu_val.pack(fill="x", pady=(4, 2))
        self.lbl_cpu_level = tk.Label(cpu_card, text="Status: --", bg=THEME["bg_panel"], fg=THEME["status_safe"], font=(THEME["font_family"], 9, "bold"), anchor="w")
        self.lbl_cpu_level.pack(fill="x")
        self.lbl_cpu_temp = tk.Label(cpu_card, text="Temp: Checking...", bg=THEME["bg_panel"], fg=THEME["text_muted"], font=(THEME["font_family"], 8), anchor="w", wraplength=200, justify="left")
        self.lbl_cpu_temp.pack(fill="x", pady=(4, 0))

        # RAM Card
        ram_card = tk.Frame(metrics_row, bg=THEME["bg_panel"], padx=14, pady=12)
        ram_card.grid(row=0, column=1, sticky="nsew", padx=3)
        ram_card.configure(highlightbackground=THEME["border"], highlightthickness=1)
        tk.Label(ram_card, text="MEMORY (RAM)", bg=THEME["bg_panel"], fg=THEME["text_secondary"], font=(THEME["font_family"], 8, "bold"), anchor="w").pack(fill="x")
        self.lbl_ram_val = tk.Label(ram_card, text="--%", bg=THEME["bg_panel"], fg=THEME["text_primary"], font=(THEME["font_family"], 18, "bold"), anchor="w")
        self.lbl_ram_val.pack(fill="x", pady=(4, 2))
        self.lbl_ram_level = tk.Label(ram_card, text="Status: --", bg=THEME["bg_panel"], fg=THEME["status_safe"], font=(THEME["font_family"], 9, "bold"), anchor="w")
        self.lbl_ram_level.pack(fill="x")
        self.lbl_ram_detail = tk.Label(ram_card, text="-- MB used", bg=THEME["bg_panel"], fg=THEME["text_muted"], font=(THEME["font_family"], 8), anchor="w")
        self.lbl_ram_detail.pack(fill="x", pady=(4, 0))

        # Battery Card
        bat_card = tk.Frame(metrics_row, bg=THEME["bg_panel"], padx=14, pady=12)
        bat_card.grid(row=0, column=2, sticky="nsew", padx=(6, 0))
        bat_card.configure(highlightbackground=THEME["border"], highlightthickness=1)
        tk.Label(bat_card, text="BATTERY / POWER", bg=THEME["bg_panel"], fg=THEME["text_secondary"], font=(THEME["font_family"], 8, "bold"), anchor="w").pack(fill="x")
        self.lbl_bat_val = tk.Label(bat_card, text="--", bg=THEME["bg_panel"], fg=THEME["text_primary"], font=(THEME["font_family"], 16, "bold"), anchor="w")
        self.lbl_bat_val.pack(fill="x", pady=(4, 2))
        self.lbl_bat_detail = tk.Label(bat_card, text="Checking power source...", bg=THEME["bg_panel"], fg=THEME["text_secondary"], font=(THEME["font_family"], 8), anchor="w", wraplength=200, justify="left")
        self.lbl_bat_detail.pack(fill="x")

        # Controls Section: Smart CPU Cooling + Smart Battery Saver
        ctrl_card = tk.Frame(self, bg=THEME["bg_panel"], padx=16, pady=14)
        ctrl_card.pack(fill="x", padx=18, pady=(0, 10))
        ctrl_card.configure(highlightbackground=THEME["border"], highlightthickness=1)

        # Smart CPU Cooling row
        cool_row = tk.Frame(ctrl_card, bg=THEME["bg_panel"])
        cool_row.pack(fill="x", pady=(0, 10))
        cool_txt = tk.Frame(cool_row, bg=THEME["bg_panel"])
        cool_txt.pack(side="left", fill="x", expand=True)
        tk.Label(cool_txt, text="❄️ Smart CPU Cooling Mode", bg=THEME["bg_panel"], fg=THEME["text_primary"], font=(THEME["font_family"], 11, "bold"), anchor="w").pack(fill="x")
        tk.Label(
            cool_txt,
            text="Reduces BI Antivirus background refresh & scan concurrency to lower CPU workload. (Software cannot directly change fan speed.)",
            bg=THEME["bg_panel"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 8),
            anchor="w",
            wraplength=540,
            justify="left",
        ).pack(fill="x", pady=(2, 0))
        self.chk_cooling = ttk.Checkbutton(
            cool_row,
            text="Enabled",
            variable=self.var_cooling,
            command=self._on_toggle_cooling,
        )
        self.chk_cooling.pack(side="right", padx=(10, 0))

        ttk.Separator(ctrl_card, orient="horizontal").pack(fill="x", pady=6)

        # Smart Battery Saver row
        bat_row = tk.Frame(ctrl_card, bg=THEME["bg_panel"])
        bat_row.pack(fill="x", pady=(6, 0))
        bat_txt = tk.Frame(bat_row, bg=THEME["bg_panel"])
        bat_txt.pack(side="left", fill="x", expand=True)
        tk.Label(bat_txt, text="🔋 Smart Battery Saver Mode", bg=THEME["bg_panel"], fg=THEME["text_primary"], font=(THEME["font_family"], 11, "bold"), anchor="w").pack(fill="x")
        tk.Label(
            bat_txt,
            text="Lowers nonessential UI refreshes and paces scans to save power on laptops/tablets without killing other apps.",
            bg=THEME["bg_panel"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 8),
            anchor="w",
            wraplength=540,
            justify="left",
        ).pack(fill="x", pady=(2, 0))
        self.chk_battery = ttk.Checkbutton(
            bat_row,
            text="Enabled",
            variable=self.var_battery_saver,
            command=self._on_toggle_battery_saver,
        )
        self.chk_battery.pack(side="right", padx=(10, 0))

        # One-Tap Optimize + Before/After Results
        opt_card = tk.Frame(self, bg=THEME["bg_panel"], padx=16, pady=14)
        opt_card.pack(fill="both", expand=True, padx=18, pady=(0, 14))
        opt_card.configure(highlightbackground=THEME["border"], highlightthickness=1)

        opt_hdr = tk.Frame(opt_card, bg=THEME["bg_panel"])
        opt_hdr.pack(fill="x")
        tk.Label(opt_hdr, text="🚀 ONE-TAP OPTIMIZE", bg=THEME["bg_panel"], fg=THEME["accent_primary"], font=(THEME["font_family"], 11, "bold"), anchor="w").pack(side="left")

        btn_bar = tk.Frame(opt_hdr, bg=THEME["bg_panel"])
        btn_bar.pack(side="right")
        ttk.Button(btn_bar, text="↻ Refresh", style="Secondary.TButton", command=self.refresh_metrics).pack(side="left", padx=(0, 8))
        self.btn_optimize = ttk.Button(btn_bar, text="⚡ Optimize Now", style="Primary.TButton", command=self._on_optimize_now)
        self.btn_optimize.pack(side="left")

        self.lbl_opt_result = tk.Label(
            opt_card,
            text="Click 'Optimize Now' to safely reclaim unused BI Antivirus memory, trim scan caches, and show real before/after readings.",
            bg=THEME["bg_input"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 9),
            anchor="nw",
            justify="left",
            padx=12,
            pady=10,
            wraplength=680,
        )
        self.lbl_opt_result.pack(fill="both", expand=True, pady=(10, 0))

    def refresh_metrics(self) -> None:
        snap = self.monitor.get_snapshot()
        self.lbl_cpu_val.config(text=f"{snap.cpu_percent:.1f}%" if snap.cpu_percent is not None else "Unavailable")
        self.lbl_cpu_level.config(text=f"Status: {snap.cpu_level}", fg=self._level_color(snap.cpu_level))
        self.lbl_cpu_temp.config(text=f"Temp: {snap.temperature_note}")

        self.lbl_ram_val.config(text=f"{snap.ram_percent:.1f}%" if snap.ram_percent is not None else "Unavailable")
        self.lbl_ram_level.config(text=f"Status: {snap.ram_level}", fg=self._level_color(snap.ram_level))
        self.lbl_ram_detail.config(
            text=f"{snap.ram_used_mb:.0f} / {snap.ram_total_mb:.0f} MB used"
            if snap.ram_used_mb is not None and snap.ram_total_mb is not None
            else "Memory metrics unavailable"
        )

        if snap.battery.supported and snap.battery.percent is not None:
            self.lbl_bat_val.config(text=f"{snap.battery.percent}%")
        else:
            self.lbl_bat_val.config(text="AC / Desktop" if "Desktop" in snap.battery.status_label else "Unavailable")
        self.lbl_bat_detail.config(
            text=snap.battery.status_label,
            fg=THEME["status_warning"] if snap.battery.low_battery_warning else THEME["text_secondary"],
        )

        warnings = []
        if snap.high_cpu_warning:
            warnings.append(f"⚠️ High CPU usage detected ({snap.cpu_percent:.1f}%). Enable Smart CPU Cooling Mode to lower BI Antivirus workload.")
        if snap.battery.low_battery_warning:
            warnings.append(f"🔋 Low battery ({snap.battery.percent}%). Enable Smart Battery Saver Mode to reduce scan power draw.")
        if warnings:
            self.warn_banner.config(text="  |  ".join(warnings))
            self.warn_banner.pack(fill="x", padx=18, pady=(0, 10), before=self.lbl_cpu_val.master.master)
        else:
            self.warn_banner.pack_forget()

    def _on_toggle_cooling(self) -> None:
        res = self.monitor.set_cooling_mode(self.var_cooling.get())
        self.lbl_opt_result.config(text=res["note"], fg=THEME["text_primary"])

    def _on_toggle_battery_saver(self) -> None:
        res = self.monitor.set_battery_saver_mode(self.var_battery_saver.get())
        self.lbl_opt_result.config(text=res["note"], fg=THEME["text_primary"])

    def _on_optimize_now(self) -> None:
        ok = messagebox.askyesno(
            "Confirm Optimization",
            "BI Antivirus will safely release unused in-memory objects, trim scan caches, "
            "and optimize working-set memory without closing your apps or deleting personal files.\n\nProceed?",
            parent=self,
        )
        if not ok:
            return
        res = self.monitor.optimize_now()
        self.refresh_metrics()
        before = res["before"]
        after = res["after"]
        actions_txt = "\n".join(f"• {a}" for a in res["actions_taken"])
        def fmt(value):
            return f"{value:.1f}%" if value is not None else "Unavailable"

        report = (
            f"{res['summary']}\n\n"
            f"Before: CPU {fmt(before['cpu_percent'])} ({before['cpu_level']}) | "
            f"RAM {fmt(before['ram_percent'])} ({before['ram_level']})\n"
            f"After:  CPU {fmt(after['cpu_percent'])} ({after['cpu_level']}) | "
            f"RAM {fmt(after['ram_percent'])} ({after['ram_level']})\n\n"
            f"Actions Performed:\n{actions_txt}"
        )
        self.lbl_opt_result.config(text=report, fg=THEME["status_safe"])
