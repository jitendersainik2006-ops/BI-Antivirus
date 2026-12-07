"""
BI Antivirus - Smart Scan & Rocket Boost Tests (Windows)
Verifies:
- Genuine malware detection & safe temp file detection
- Personal files (Documents/Pictures) never deleted
- Explicit user confirmation requirement before Boost
- HKCU startup suspicious item detection, disable, and Undo/Restore
- RocketBoostDialog UI instantiation
"""

import os
import secrets
import shutil
import unittest
from pathlib import Path

from bi_antivirus.config import SCRATCH_DIR
from bi_antivirus.core.detector import ThreatDetector
from bi_antivirus.core.quarantine import QuarantineManager
from bi_antivirus.core.smart_scan import SmartScanEngine

if os.name == "nt":
    import winreg
else:
    winreg = None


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
        if os.name != "nt" or winreg is None:
            self.skipTest("Windows registry test only")

        test_val_name = f"BI_Test_Startup_{secrets.token_hex(3)}"
        test_val_data = r"C:\Users\Public\AppData\Local\Temp\suspicious_helper.vbs"
        subkey = r"Software\Microsoft\Windows\CurrentVersion\Run"

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_ALL_ACCESS) as key:
            winreg.SetValueEx(key, test_val_name, 0, winreg.REG_SZ, test_val_data)

        try:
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

            # Verify removed from HKCU Run
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_READ) as key:
                with self.assertRaises(FileNotFoundError):
                    winreg.QueryValueEx(key, test_val_name)

            # Verify Undo restores it cleanly
            undo_res = self.engine.restore_last_boost()
            self.assertTrue(undo_res["success"])
            self.assertEqual(undo_res["restored_count"], 1)
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_READ) as key:
                val, _ = winreg.QueryValueEx(key, test_val_name)
                self.assertEqual(val, test_val_data)
        finally:
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_ALL_ACCESS) as key:
                    winreg.DeleteValue(key, test_val_name)
            except Exception:
                pass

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
