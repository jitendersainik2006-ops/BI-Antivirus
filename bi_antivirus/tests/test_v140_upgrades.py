"""
BI Antivirus v1.4.0 — Next-Level Security Upgrade Tests
"""

import gc
import shutil
import tempfile
import tkinter as tk
import unittest
from pathlib import Path

from bi_antivirus.core.detector import ThreatDetector
from bi_antivirus.core.engine import AntivirusEngine
from bi_antivirus.database.history import HistoryDatabase
from bi_antivirus.database.signatures import SignatureDatabase
from bi_antivirus.monitors.realtime import RealTimeGuard
from bi_antivirus.ui.views.scan_view import ScanView


class TestV140Upgrades(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="bi_v140_test_"))
        self.sig_db = SignatureDatabase(db_path=self.tmp_dir / "sigs.db")
        self.hist_db = HistoryDatabase(db_path=self.tmp_dir / "hist.db")
        self.detector = ThreatDetector(signature_db=self.sig_db)

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_python_obfuscation_and_persistence_detection(self):
        py_sample = self.tmp_dir / "obf.py"
        py_sample.write_text("import base64\nexec(base64.b64decode('aGVsbG8='))\n", encoding="utf-8")
        res = self.detector.analyze_file(py_sample)
        self.assertTrue(res["is_threat"])
        self.assertIn("Heuristic.Python.ObfuscatedExec", res["heuristic_flags"])

        bat_sample = self.tmp_dir / "persist.bat"
        bat_sample.write_text(
            "schtasks /create /tn Updater /tr evil.exe /sc onlogon\n"
            "net user backdoor Pass123! /add\n",
            encoding="utf-8",
        )
        res2 = self.detector.analyze_file(bat_sample)
        self.assertTrue(res2["is_threat"])
        self.assertIn("Heuristic.Persistence.ScheduledTask", res2["heuristic_flags"])
        self.assertIn("Heuristic.PrivEsc.AccountCreation", res2["heuristic_flags"])

    def test_realtime_diagnostics_structure(self):
        rt = RealTimeGuard(detector=self.detector, history_db=self.hist_db)
        diag = rt.get_diagnostics()
        self.assertIn("watcher_mode", diag)
        self.assertIn("monitored_paths", diag)
        self.assertIn("inaccessible_paths", diag)

    def test_scan_view_has_threat_details_button(self):
        root = tk.Tk()
        root.withdraw()
        try:
            eng = AntivirusEngine()
            sv = ScanView(root, eng)
            self.assertTrue(hasattr(sv, "btn_threat_details"))
            self.assertTrue(hasattr(sv, "_on_view_threat_details"))
        finally:
            root.destroy()
            gc.collect()


if __name__ == "__main__":
    unittest.main()
