"""
BI Antivirus v2.5.0 — Smart CPU Cooling, Smart Battery Saver, and Device Performance Center Tests.
"""

import shutil
import tempfile
import tkinter as tk
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from bi_antivirus.config import APP_VERSION, DEFAULT_SETTINGS
from bi_antivirus.core.device_performance import (
    BatteryStatusInfo,
    DevicePerformanceMonitor,
    classify_usage_level,
)
from bi_antivirus.core.scanner import FileScanner
from bi_antivirus.ui.views.performance_center_view import PerformanceCenterDialog


class TestV250PerformanceCenter(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="bi_v250_perf_"))

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_version_and_default_settings(self):
        self.assertEqual(APP_VERSION, "2.7.5")
        self.assertFalse(DEFAULT_SETTINGS["smart_cooling_enabled"])
        self.assertFalse(DEFAULT_SETTINGS["smart_battery_saver_enabled"])

    def test_classify_usage_level(self):
        self.assertEqual(classify_usage_level(25.0), "Good")
        self.assertEqual(classify_usage_level(59.9), "Good")
        self.assertEqual(classify_usage_level(60.0), "Normal")
        self.assertEqual(classify_usage_level(79.9), "Normal")
        self.assertEqual(classify_usage_level(80.0), "High")
        self.assertEqual(classify_usage_level(None), "Unknown")

    def test_real_cpu_ram_battery_snapshot_and_optimize(self):
        scanner = SimpleNamespace(_scan_cache={"a": 1, "b": 2}, resource_throttle_ms=0)
        engine = SimpleNamespace(scanner=scanner)
        store = dict(DEFAULT_SETTINGS)

        with patch("bi_antivirus.core.device_performance.load_settings", side_effect=lambda: dict(store)), \
             patch("bi_antivirus.core.device_performance.save_settings", side_effect=lambda d: store.update(d)):
            mon = DevicePerformanceMonitor(engine=engine)
            snap = mon.get_snapshot()

            self.assertGreaterEqual(snap.cpu_percent, 0.0)
            self.assertLessEqual(snap.cpu_percent, 100.0)
            self.assertIn(snap.cpu_level, ("Good", "Normal", "High"))
            self.assertGreater(snap.ram_total_mb, 0.0)
            self.assertIn(snap.ram_level, ("Good", "Normal", "High"))
            self.assertIsNone(snap.cpu_temperature_c)
            self.assertIn("Unavailable", snap.temperature_note)

            # Cooling & Battery Saver persistence + scanner throttling
            res_cool = mon.set_cooling_mode(True)
            self.assertTrue(res_cool["enabled"])
            self.assertTrue(store["smart_cooling_enabled"])
            self.assertEqual(scanner.resource_throttle_ms, 6)

            res_bat = mon.set_battery_saver_mode(True)
            self.assertTrue(res_bat["enabled"])
            self.assertTrue(store["smart_battery_saver_enabled"])
            self.assertEqual(scanner.resource_throttle_ms, 12)

            # Optimize returns real before/after readings and clears cache
            opt = mon.optimize_now()
            self.assertIn("before", opt)
            self.assertIn("after", opt)
            self.assertGreaterEqual(len(opt["actions_taken"]), 1)
            self.assertEqual(len(scanner._scan_cache), 0)

    def test_battery_desktop_and_low_battery_warning_states(self):
        mon = DevicePerformanceMonitor()
        # Desktop / no battery
        with patch.object(
            mon,
            "get_battery_status",
            return_value=BatteryStatusInfo(
                supported=False,
                percent=None,
                charging=None,
                os_battery_saver=False,
                low_battery_warning=False,
                status_label="Desktop / AC-Only (No Battery Detected)",
            ),
        ), patch.object(mon, "get_cpu_usage_percent", return_value=85.0):
            snap = mon.get_snapshot()
            self.assertFalse(snap.battery.supported)
            self.assertIn("Desktop", snap.battery.status_label)
            self.assertTrue(snap.high_cpu_warning)
            self.assertEqual(snap.cpu_level, "High")

    def test_unavailable_cpu_and_ram_are_not_reported_as_zero(self):
        mon = DevicePerformanceMonitor()
        with patch.object(mon, "get_cpu_usage_percent", return_value=None), \
             patch.object(mon, "get_ram_status", return_value=None):
            snap = mon.get_snapshot()
        self.assertIsNone(snap.cpu_percent)
        self.assertEqual(snap.cpu_level, "Unknown")
        self.assertIsNone(snap.ram_percent)
        self.assertEqual(snap.ram_level, "Unknown")
        self.assertIsNone(snap.ram_total_mb)

    def test_scanner_applies_performance_center_pacing(self):
        detector = MagicMock()
        detector.sig_db.get_stats.return_value = {"version": "test"}
        detector.analyze_file.return_value = {"is_threat": False, "error": None, "file_path": ""}
        scanner = FileScanner(detector=detector, history_db=MagicMock(), settings={"scan_archive_contents": False})
        scanner.resource_throttle_ms = 6
        target = self.tmp_dir / "sample.txt"
        target.write_text("sample", encoding="utf-8")
        with patch("bi_antivirus.core.scanner.time.sleep") as sleep:
            result = scanner.scan_path(target)
        self.assertEqual(result["files_scanned"], 1)
        sleep.assert_any_call(0.006)

    def test_performance_center_dialog_ui(self):
        root = tk.Tk()
        root.withdraw()
        try:
            store = dict(DEFAULT_SETTINGS)
            with patch("bi_antivirus.core.device_performance.load_settings", side_effect=lambda: dict(store)), \
                 patch("bi_antivirus.core.device_performance.save_settings", side_effect=lambda d: store.update(d)):
                dlg = PerformanceCenterDialog(root, engine=MagicMock())
                self.assertIn("%", dlg.lbl_cpu_val.cget("text"))
                self.assertIn("%", dlg.lbl_ram_val.cget("text"))
                dlg.var_cooling.set(True)
                dlg._on_toggle_cooling()
                self.assertTrue(store["smart_cooling_enabled"])
                dlg.destroy()
        finally:
            root.destroy()


if __name__ == "__main__":
    unittest.main()
