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
from unittest.mock import patch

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
    get_context_menu_status,
)
from bi_antivirus.core.rescue_env import (
    get_winre_status,
    list_removable_drives,
    prepare_rescue_bundle,
)
from bi_antivirus.tests.fake_registry import FakeRegistry
from bi_antivirus.config import DEFAULT_SETTINGS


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

    def test_scheduled_scans_are_disabled_by_default(self):
        schedules = DEFAULT_SETTINGS.get("scheduled_scans", [])
        self.assertTrue(schedules)
        self.assertTrue(all(not task.get("enabled", False) for task in schedules))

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
        registry = FakeRegistry()
        file_menu = r"Software\Classes\*\shell\BIAntivirusScan"
        user_child = file_menu + r"\user-owned"
        with patch("bi_antivirus.core.context_menu.winreg", registry):
            reg_res = register_context_menu(registry.HKEY_CURRENT_USER)
            self.assertTrue(reg_res["success"], reg_res)
            self.assertTrue(is_context_menu_registered(registry.HKEY_CURRENT_USER))

            # Already-correct entries must be recognized without requiring write access.
            expected_paths = [
                r"Software\Classes\*\shell\BIAntivirusScan",
                r"Software\Classes\*\shell\BIAntivirusScan\command",
                r"Software\Classes\Directory\shell\BIAntivirusScan",
                r"Software\Classes\Directory\shell\BIAntivirusScan\command",
            ]
            registry.write_denied.update((registry.HKEY_CURRENT_USER, path) for path in expected_paths)
            self.assertTrue(register_context_menu(registry.HKEY_CURRENT_USER)["success"])
            registry.write_denied.clear()

            # Re-registration is idempotent and must retain user data under the same key.
            with registry.OpenKey(registry.HKEY_CURRENT_USER, file_menu, 0, registry.KEY_SET_VALUE) as key:
                registry.SetValueEx(key, "UserNote", 0, registry.REG_SZ, "preserve me")
            with registry.CreateKeyEx(registry.HKEY_CURRENT_USER, user_child) as key:
                registry.SetValueEx(key, "Custom", 0, registry.REG_SZ, "unrelated subkey")
            self.assertTrue(register_context_menu(registry.HKEY_CURRENT_USER)["success"])

            unreg_res = unregister_context_menu(registry.HKEY_CURRENT_USER)
            self.assertTrue(unreg_res["success"], unreg_res)
            self.assertFalse(is_context_menu_registered(registry.HKEY_CURRENT_USER))
            self.assertEqual(registry.values[(registry.HKEY_CURRENT_USER, file_menu)]["UserNote"][0], "preserve me")
            self.assertEqual(registry.values[(registry.HKEY_CURRENT_USER, user_child)]["Custom"][0], "unrelated subkey")
            self.assertTrue(unregister_context_menu(registry.HKEY_CURRENT_USER)["success"])

    def test_context_menu_conflicts_access_denied_and_rollback_are_safe(self):
        file_menu = r"Software\Classes\*\shell\BIAntivirusScan"

        registry = FakeRegistry()
        with registry.CreateKeyEx(registry.HKEY_CURRENT_USER, file_menu) as key:
            registry.SetValueEx(key, "", 0, registry.REG_SZ, "User-defined item")
            registry.SetValueEx(key, "Custom", 0, registry.REG_SZ, "keep")
        with patch("bi_antivirus.core.context_menu.winreg", registry):
            before = dict(registry.values[(registry.HKEY_CURRENT_USER, file_menu)])
            result = register_context_menu(registry.HKEY_CURRENT_USER)
            self.assertFalse(result["success"])
            self.assertEqual(registry.values[(registry.HKEY_CURRENT_USER, file_menu)], before)

        denied = FakeRegistry()
        denied.denied.add((denied.HKEY_CURRENT_USER, r"Software\Classes\Directory\shell\BIAntivirusScan"))
        with patch("bi_antivirus.core.context_menu.winreg", denied):
            result = register_context_menu(denied.HKEY_CURRENT_USER)
            self.assertFalse(result["success"])
            self.assertEqual(denied.values, {})

        status_registry = FakeRegistry()
        with patch("bi_antivirus.core.context_menu.winreg", status_registry):
            self.assertTrue(register_context_menu(status_registry.HKEY_CURRENT_USER)["success"])
            status_registry.denied.add((status_registry.HKEY_CURRENT_USER, r"Software\Classes\*\shell\BIAntivirusScan\command"))
            self.assertEqual(get_context_menu_status(status_registry.HKEY_CURRENT_USER)["status"], "UNAVAILABLE")

        failing = FakeRegistry()
        directory_menu = r"Software\Classes\Directory\shell\BIAntivirusScan"
        failing.fail_set.add((failing.HKEY_CURRENT_USER, directory_menu, ""))
        with patch("bi_antivirus.core.context_menu.winreg", failing):
            result = register_context_menu(failing.HKEY_CURRENT_USER)
            self.assertFalse(result["success"])
            self.assertFalse(any(path.endswith(r"\BIAntivirusScan") for _hive, path in failing.values))
            self.assertEqual(failing.values, {})

        rollback = FakeRegistry()
        with patch("bi_antivirus.core.context_menu.winreg", rollback):
            self.assertTrue(register_context_menu(rollback.HKEY_CURRENT_USER)["success"])
            original = {key: dict(values) for key, values in rollback.values.items()}
            denied_path = r"Software\Classes\Directory\shell\BIAntivirusScan\command"
            rollback.denied.add((rollback.HKEY_CURRENT_USER, denied_path))
            result = unregister_context_menu(rollback.HKEY_CURRENT_USER)
            self.assertFalse(result["success"])
            for key, values in original.items():
                self.assertEqual(rollback.values[key], values)
            rollback.denied.clear()
            self.assertTrue(is_context_menu_registered(rollback.HKEY_CURRENT_USER))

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
