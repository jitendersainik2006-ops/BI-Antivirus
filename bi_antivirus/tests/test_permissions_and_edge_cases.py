"""
BI Antivirus - Windows Permission, Edge-Case & Onboarding Audit Tests
"""

import secrets
import shutil
import stat
import unittest
from pathlib import Path

from bi_antivirus.config import SCRATCH_DIR
from bi_antivirus.core.central_update_client import CentralUpdateClient
from bi_antivirus.core.detector import ThreatDetector
from bi_antivirus.core.licensing import PaymentVerificationClient
from bi_antivirus.core.privilege_manager import PrivilegeManager
from bi_antivirus.core.scanner import FileScanner


class TestPermissionsAndEdgeCases(unittest.TestCase):

    def setUp(self):
        self.test_dir = SCRATCH_DIR / f"perm_edge_{secrets.token_hex(4)}"
        self.test_dir.mkdir(parents=True, exist_ok=True)
        self.detector = ThreatDetector()

    def tearDown(self):
        for p in self.test_dir.rglob("*"):
            try:
                p.chmod(stat.S_IWRITE | stat.S_IREAD)
            except Exception:
                pass
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_01_privilege_manager_and_non_admin_graceful_handling(self):
        status = PrivilegeManager.get_enforcement_details()
        self.assertIn("is_admin", status)
        self.assertIn("mode_title", status)
        self.assertIsInstance(status["is_admin"], bool)

    def test_02_empty_corrupted_readonly_and_missing_files(self):
        empty_f = self.test_dir / "empty.bin"
        empty_f.write_bytes(b"")
        res_empty = self.detector.analyze_file(empty_f)
        self.assertFalse(res_empty["is_threat"])

        corrupt_pe = self.test_dir / "corrupt.exe"
        corrupt_pe.write_bytes(b"MZ\x00\x00CORRUPTED_TRUNCATED_HEADER")
        res_corrupt = self.detector.analyze_file(corrupt_pe)
        self.assertIn("is_threat", res_corrupt)

        ro_file = self.test_dir / "readonly.txt"
        ro_file.write_text("Read-only safe content", encoding="utf-8")
        ro_file.chmod(stat.S_IREAD)
        res_ro = self.detector.analyze_file(ro_file)
        self.assertFalse(res_ro["is_threat"])

        missing = self.test_dir / "does_not_exist.exe"
        res_missing = self.detector.analyze_file(missing)
        self.assertFalse(res_missing["is_threat"])

    def test_03_scanner_handles_invalid_directory_and_offline_timeouts(self):
        scanner = FileScanner()
        invalid_dir = self.test_dir / "nonexistent_dir"
        summary = scanner.scan_custom(invalid_dir)
        self.assertEqual(summary.get("files_scanned", 0), 0)

        # Offline / unreachable backend fails gracefully without crashing
        client = CentralUpdateClient(backend_url="https://127.0.0.1:1", timeout_seconds=0.5, state_path=self.test_dir / "st.json")
        res = client.check_for_updates()
        self.assertIn(res["status"], ("CONNECTION_ERROR", "ERROR"))
        self.assertFalse(res["update_available"])

        pay = PaymentVerificationClient(endpoint_url="https://127.0.0.1:1", transactions_path=self.test_dir / "tx.json")
        pay_res = pay.verify_receipt("monthly", "RCPT-OFFLINE")
        self.assertEqual(pay_res["status"], "BACKEND_UNAVAILABLE")
        self.assertFalse(pay_res["verified"])

    def test_04_first_run_wizard_instantiation_and_no_auto_scan(self):
        import gc
        import tkinter as tk
        from bi_antivirus.ui.first_run_wizard import FirstRunWizard

        root = tk.Tk()
        root.withdraw()
        try:
            wiz = FirstRunWizard(root)
            wiz.update_idletasks()
            self.assertFalse(wiz.var_quick_scan.get())
            wiz.destroy()
            root.update_idletasks()
        finally:
            root.destroy()
            gc.collect()


if __name__ == "__main__":
    unittest.main()
