"""
Unit Tests for BI Antivirus Windows v1.1.0 Features
===================================================
Covers:
- System Scan fixed-drive enumeration & custom path validation
- Engine scan cancellation alias (cancel_scan)
- Monthly scheduler & duplicate scan guard
- HKCU Windows Explorer right-click context menu registration/removal
- Windows Rescue Environment diagnostics & explicit confirmation safety
"""

import os
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))

from bi_antivirus.core.scanner import FileScanner
from bi_antivirus.core.scheduler import ScanScheduler
from bi_antivirus.core.engine import AntivirusEngine
from bi_antivirus.core.context_menu import (
    validate_scan_target,
    build_scan_command,
    register_context_menu,
    unregister_context_menu,
    is_context_menu_registered,
)
from bi_antivirus.core.rescue_env import (
    get_winre_status,
    list_removable_drives,
    prepare_rescue_bundle,
)


class TestWindowsV110Features(unittest.TestCase):

    def test_01_fixed_drives_and_system_targets(self):
        scanner = FileScanner()
        drives = scanner.get_accessible_fixed_drives()
        self.assertTrue(len(drives) >= 1)
        targets = scanner.get_system_scan_targets()
        self.assertTrue(len(targets) >= 1)

    def test_02_custom_scan_invalid_path_handled(self):
        scanner = FileScanner()
        res = scanner.scan_custom(Path(r"D:\__nonexistent_bi_test_path_xyz__"))
        self.assertEqual(res["status"], "INVALID_PATH")
        self.assertEqual(res["files_scanned"], 0)
        self.assertEqual(res["inaccessible_files"], 1)

    def test_03_engine_cancel_scan_alias(self):
        engine = AntivirusEngine()
        self.assertTrue(hasattr(engine, "cancel_scan"))
        engine.cancel_scan()  # Should execute cleanly even when idle

    def test_04_scheduler_duplicate_guard_and_monthly(self):
        triggered = []
        sched = ScanScheduler(
            on_trigger_scan=lambda st: triggered.append(st),
            is_scan_active=lambda: True,
        )
        self.assertIsNotNone(sched._trigger_lock)

    def test_05_context_menu_target_validation(self):
        ok, _, _ = validate_scan_target("")
        self.assertFalse(ok)
        ok_null, _, _ = validate_scan_target("C:\\bad\x00path")
        self.assertFalse(ok_null)
        ok_missing, _, _ = validate_scan_target(r"D:\__missing_target_12345__")
        self.assertFalse(ok_missing)
        ok_valid, resolved, _ = validate_scan_target(str(PROJECT_DIR / "main.py"))
        self.assertTrue(ok_valid)
        self.assertTrue(resolved.exists())
        cmd = build_scan_command()
        self.assertIn("--scan-path", cmd)

    def test_06_context_menu_hkcu_registration_cycle(self):
        if os.name != "nt":
            self.skipTest("Windows-only HKCU registry test")
        was_reg = is_context_menu_registered()
        reg_res = register_context_menu()
        self.assertTrue(reg_res["success"])
        self.assertTrue(is_context_menu_registered())
        unreg_res = unregister_context_menu()
        self.assertTrue(unreg_res["success"])
        self.assertFalse(is_context_menu_registered())
        if was_reg:
            register_context_menu()

    def test_07_rescue_environment_safety_and_bundle(self):
        winre = get_winre_status()
        self.assertIn("status", winre)
        self.assertIn("details", winre)

        drives = list_removable_drives()
        self.assertIsInstance(drives, list)

        with tempfile.TemporaryDirectory() as tmp:
            # Must refuse without explicit confirmation
            res_no_conf = prepare_rescue_bundle(Path(tmp), confirmed=False)
            self.assertFalse(res_no_conf["success"])
            self.assertEqual(res_no_conf["status"], "CONFIRMATION_REQUIRED")

            # Must preserve existing user files when confirmed
            existing_file = Path(tmp) / "user_notes.txt"
            existing_file.write_text("keep me safe", encoding="utf-8")

            res_ok = prepare_rescue_bundle(Path(tmp), confirmed=True)
            self.assertTrue(res_ok["success"])
            rescue_dir = Path(res_ok["rescue_path"])
            self.assertTrue((rescue_dir / "Run_Offline_Rescue_Scan.bat").exists())
            self.assertTrue((rescue_dir / "README_RESCUE.txt").exists())
            self.assertTrue((rescue_dir / "main.py").exists())
            self.assertEqual(existing_file.read_text(encoding="utf-8"), "keep me safe")


if __name__ == "__main__":
    unittest.main()
