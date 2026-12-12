"""
BI Antivirus - Smart Scan & Rocket Boost Tests (Windows)
Verifies:
- Genuine malware detection & safe temp file detection
- Personal files (Documents/Pictures) never deleted
- Explicit user confirmation requirement before Boost
- HKCU startup suspicious item detection, disable, and Undo/Restore
- RocketBoostDialog UI instantiation
"""

import secrets
import shutil
import unittest
from pathlib import Path
from unittest.mock import patch

from bi_antivirus.config import SCRATCH_DIR
from bi_antivirus.core.detector import ThreatDetector
from bi_antivirus.core.quarantine import QuarantineManager
from bi_antivirus.core.smart_scan import SmartScanEngine
from bi_antivirus.tests.fake_registry import FakeRegistry


class TestSmartScanBoost(unittest.TestCase):

    def setUp(self):
        self.test_dir = SCRATCH_DIR / f"smart_boost_{secrets.token_hex(4)}"
        self.test_dir.mkdir(parents=True, exist_ok=True)
        self.scan_dir = self.test_dir / "scan_target"
        self.scan_dir.mkdir(exist_ok=True)
        self.temp_dir = self.test_dir / "temp_cleanup"
        self.temp_dir.mkdir(exist_ok=True)
        self.docs_dir = self.test_dir / "Documents"
        self.docs_dir.mkdir(exist_ok=True)

        self.q_mgr = QuarantineManager(
            vault_dir=self.test_dir / "vault",
            db_path=self.test_dir / "quarantine.db",
            key_path=self.test_dir / "vault.dpapi",
        )
        self.engine = SmartScanEngine(
            detector=ThreatDetector(),
            quarantine_mgr=self.q_mgr,
            undo_path=self.test_dir / "boost_undo.json",
        )

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_01_smart_scan_detects_threat_and_temp_files_without_touching_personal_docs(self):
        # Harmless heuristic test file (double-extension + ransomware CLI string, won't trip Defender lock)
        threat_file = self.scan_dir / "invoice_payload.pdf.exe"
        threat_file.write_bytes(b"MZ" + b"\x00" * 64 + b"vssadmin.exe delete shadows /all /quiet")

        junk1 = self.temp_dir / "stale_cache.tmp"
        junk1.write_bytes(b"A" * 2048)

        personal = self.docs_dir / "personal_tax.tmp"
        personal.write_text("KEEP_PERSONAL_DATA", encoding="utf-8")

        report = self.engine.run_smart_scan(
            scan_dirs=[self.scan_dir],
            temp_dirs=[self.temp_dir, self.docs_dir],
            include_startup=False,
            include_vuln=False,
        )
        self.assertLess(report.health_score, 100)
        self.assertEqual(report.junk_files_count, 1)
        self.assertEqual(report.junk_bytes, 2048)
        self.assertTrue(personal.exists())

        # Must refuse without explicit confirmation
        with self.assertRaises(ValueError):
            self.engine.apply_rocket_boost(report.issues, confirmed=False)

        # Confirmed Rocket Boost cleans temp + quarantines threat, never touches Documents
        res = self.engine.apply_rocket_boost(report.issues, confirmed=True)
        self.assertTrue(res["success"])
        self.assertGreaterEqual(res["fixed_count"], 2)
        self.assertFalse(junk1.exists())
        self.assertFalse(threat_file.exists())
        self.assertTrue(personal.exists())

    def test_02_hkcu_startup_disable_and_undo_restore(self):
        registry = FakeRegistry()
        test_val_name = f"BI_Test_Startup_{secrets.token_hex(3)}"
        test_val_data = r"C:\Users\Public\AppData\Local\Temp\suspicious_helper.vbs"
        subkey = r"Software\Microsoft\Windows\CurrentVersion\Run"
        with registry.CreateKeyEx(registry.HKEY_CURRENT_USER, subkey) as key:
            registry.SetValueEx(key, test_val_name, 0, registry.REG_SZ, test_val_data)

        with patch("bi_antivirus.core.smart_scan.winreg", registry):
            report = self.engine.run_smart_scan(
                scan_dirs=[],
                temp_dirs=[],
                include_startup=True,
                include_vuln=False,
            )
            matching = [i for i in report.issues if i.metadata.get("value_name") == test_val_name]
            self.assertEqual(len(matching), 1)
            self.assertTrue(matching[0].auto_fixable)

            boost_res = self.engine.apply_rocket_boost(matching, confirmed=True)
            self.assertTrue(boost_res["undo_available"])

            # Verify the isolated HKCU value was removed.
            with registry.OpenKey(registry.HKEY_CURRENT_USER, subkey) as key:
                with self.assertRaises(FileNotFoundError):
                    registry.QueryValueEx(key, test_val_name)

            # Undo restores the original value and is safe to repeat.
            undo_res = self.engine.restore_last_boost()
            self.assertTrue(undo_res["success"])
            self.assertEqual(undo_res["restored_count"], 1)
            with registry.OpenKey(registry.HKEY_CURRENT_USER, subkey) as key:
                val, kind = registry.QueryValueEx(key, test_val_name)
                self.assertEqual(val, test_val_data)
                self.assertEqual(kind, registry.REG_SZ)
            self.assertFalse(self.engine.undo_path.exists())
            self.assertFalse(self.engine.restore_last_boost()["success"])

    def test_startup_scan_handles_missing_key_and_access_denied_without_mutation(self):
        registry = FakeRegistry()
        notes = []
        with patch("bi_antivirus.core.smart_scan.winreg", registry):
            self.assertEqual(self.engine._inspect_startup_items(notes), [])
            self.assertEqual(notes, [])

            subkey = r"Software\Microsoft\Windows\CurrentVersion\Run"
            with registry.CreateKeyEx(registry.HKEY_CURRENT_USER, subkey) as key:
                registry.SetValueEx(key, "TempScript", 0, registry.REG_SZ, r"C:\Temp\script.vbs")
            registry.denied.add((registry.HKEY_CURRENT_USER, subkey))
            report = self.engine.run_smart_scan(scan_dirs=[], temp_dirs=[], include_startup=True, include_vuln=False)
            self.assertFalse(any(i.category == "STARTUP" for i in report.issues))
            self.assertTrue(any("Access denied reading HKCU startup" in note for note in report.access_notes))
            self.assertEqual(registry.values[(registry.HKEY_CURRENT_USER, subkey)]["TempScript"][0], r"C:\Temp\script.vbs")

    def test_startup_disable_refuses_stale_value_and_preserves_failed_undo(self):
        registry = FakeRegistry()
        subkey = r"Software\Microsoft\Windows\CurrentVersion\Run"
        with registry.CreateKeyEx(registry.HKEY_CURRENT_USER, subkey) as key:
            registry.SetValueEx(key, "TempScript", 0, registry.REG_SZ, r"C:\Temp\old.vbs")
        with patch("bi_antivirus.core.smart_scan.winreg", registry):
            report = self.engine.run_smart_scan(scan_dirs=[], temp_dirs=[], include_startup=True, include_vuln=False)
            issue = next(i for i in report.issues if i.category == "STARTUP")
            with registry.OpenKey(registry.HKEY_CURRENT_USER, subkey, 0, registry.KEY_SET_VALUE) as key:
                registry.SetValueEx(key, "TempScript", 0, registry.REG_SZ, r"C:\Temp\new.vbs")
            result = self.engine.apply_rocket_boost([issue], confirmed=True)
            self.assertEqual(result["fixed_count"], 0)
            self.assertEqual(registry.values[(registry.HKEY_CURRENT_USER, subkey)]["TempScript"][0], r"C:\Temp\new.vbs")

            self.engine.undo_path.write_text(
                __import__("json").dumps({"timestamp": 1, "entries": [{
                    "type": "HKCU_STARTUP", "subkey": subkey, "value_name": "TempScript",
                    "value_data": r"C:\Temp\old.vbs", "value_type": registry.REG_SZ
                }]}), encoding="utf-8"
            )
            registry.denied.add((registry.HKEY_CURRENT_USER, subkey))
            restored = self.engine.restore_last_boost()
            self.assertFalse(restored["success"])
            self.assertTrue(self.engine.undo_path.exists())
            self.assertEqual(registry.values[(registry.HKEY_CURRENT_USER, subkey)]["TempScript"][0], r"C:\Temp\new.vbs")

    def test_startup_disable_reports_access_denied_and_restore_creates_missing_run_key(self):
        registry = FakeRegistry()
        subkey = r"Software\Microsoft\Windows\CurrentVersion\Run"
        with registry.CreateKeyEx(registry.HKEY_CURRENT_USER, subkey) as key:
            registry.SetValueEx(key, "TempScript", 0, registry.REG_SZ, r"C:\Temp\script.vbs")
        with patch("bi_antivirus.core.smart_scan.winreg", registry):
            report = self.engine.run_smart_scan(scan_dirs=[], temp_dirs=[], include_startup=True, include_vuln=False)
            issue = next(i for i in report.issues if i.category == "STARTUP")
            registry.denied.add((registry.HKEY_CURRENT_USER, subkey))
            result = self.engine.apply_rocket_boost([issue], confirmed=True)
            self.assertFalse(result["success"])
            self.assertEqual(result["failed_count"], 1)
            self.assertEqual(result["fixed_count"], 0)
            self.assertIn("Access is denied", issue.resolution_note)
            self.assertEqual(registry.values[(registry.HKEY_CURRENT_USER, subkey)]["TempScript"][0], r"C:\Temp\script.vbs")
            self.assertFalse(self.engine.undo_path.exists())

            # A restore can recreate a missing Run key, without needing all-access rights.
            registry.denied.clear()
            del registry.values[(registry.HKEY_CURRENT_USER, subkey)]
            payload = {"timestamp": 1, "entries": [{
                "type": "HKCU_STARTUP", "subkey": subkey, "value_name": "Recovered",
                "value_data": r"C:\Temp\recovered.vbs", "value_type": registry.REG_SZ
            }]}
            import json
            self.engine.undo_path.write_text(json.dumps(payload), encoding="utf-8")
            restored = self.engine.restore_last_boost()
            self.assertTrue(restored["success"], restored)
            self.assertEqual(registry.values[(registry.HKEY_CURRENT_USER, subkey)]["Recovered"], (r"C:\Temp\recovered.vbs", registry.REG_SZ))

    def test_03_rocket_boost_dialog_ui_widgets(self):
        import tkinter as tk
        from bi_antivirus.ui.views.rocket_boost_view import RocketBoostDialog

        class DummyEngine:
            detector = ThreatDetector()
            quarantine = None

        root = tk.Tk()
        root.withdraw()
        try:
            dlg = RocketBoostDialog(root, DummyEngine())
            dlg.update_idletasks()
            self.assertIsNotNone(dlg.rocket_canvas)
            self.assertIsNotNone(dlg.btn_smart_scan)
            self.assertIsNotNone(dlg.btn_rocket_boost)
            self.assertIsNotNone(dlg.btn_undo_boost)
            self.assertIsNotNone(dlg.tree)
            dlg.destroy()
            root.update_idletasks()
        finally:
            root.destroy()
            import gc
            gc.collect()


if __name__ == "__main__":
    unittest.main()
