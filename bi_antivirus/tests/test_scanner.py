"""
Test Suite: File Scanner and Scan History Recording
"""

import unittest
import tempfile
import threading
import time
from unittest.mock import patch
from pathlib import Path
from bi_antivirus.core.scanner import FileScanner
from bi_antivirus.core.detector import ThreatDetector
from bi_antivirus.database.history import HistoryDatabase

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
TEST_HIST_DB = Path(__file__).resolve().parent.parent.parent / "data" / "test_scanner_history.db"

class TestFileScanner(unittest.TestCase):

    def setUp(self):
        self.detector = ThreatDetector()
        self.history_db = HistoryDatabase(db_path=TEST_HIST_DB)
        self.scanner = FileScanner(detector=self.detector, history_db=self.history_db)

    def test_custom_folder_scan(self):
        progress_events = []
        def on_progress(p):
            progress_events.append(p)

        res = self.scanner.scan_path(FIXTURES_DIR, progress_cb=on_progress)
        self.assertEqual(res["status"], "COMPLETED")
        self.assertGreater(res["files_scanned"], 0)
        self.assertGreater(res["threats_count"], 0)
        self.assertTrue(len(progress_events) > 0)

        # Check detected threats
        threat_names = [t["threat_name"] for t in res["threats"]]
        self.assertTrue(any("BI-Standard-Validation-Test-Signature" in name or "Ransomware" in name for name in threat_names))

    def test_scan_custom_method(self):
        """Verify FileScanner.scan_custom alias works identically for custom folders."""
        res = self.scanner.scan_custom(FIXTURES_DIR)
        self.assertEqual(res["status"], "COMPLETED")
        self.assertGreater(res["files_scanned"], 0)
        self.assertGreater(res["threats_count"], 0)

    def test_scan_history_recorded(self):
        sessions = self.history_db.get_recent_scans(limit=1)
        self.assertTrue(len(sessions) > 0)
        latest = sessions[0]
        self.assertEqual(latest["status"], "COMPLETED")
        self.assertGreater(latest["files_scanned"], 0)

    def test_exclusion_filtering(self):
        excl_paths = ["fixtures"]
        excl_exts = [".pdf"]
        is_excl_1 = self.scanner._is_excluded(Path(r"D:\test\sample.pdf"), [], excl_exts)
        self.assertTrue(is_excl_1)

        is_excl_2 = self.scanner._is_excluded(FIXTURES_DIR / "clean.txt", excl_paths, [])
        self.assertTrue(is_excl_2)

    def test_pause_and_resume_hold_scan_between_files(self):
        started = threading.Event()
        release = threading.Event()
        results = []
        calls = []
        def analyze(path):
            calls.append(path)
            if len(calls) == 1:
                started.set()
                release.wait(5)
            return {"is_threat": False, "error": None, "file_path": str(path)}

        with tempfile.TemporaryDirectory(prefix="bi_scan_pause_") as tmp:
            target = Path(tmp)
            (target / "a.txt").write_text("a", encoding="utf-8")
            (target / "b.txt").write_text("b", encoding="utf-8")
            with patch.object(self.detector, "analyze_file", side_effect=analyze):
                worker = threading.Thread(target=lambda: results.append(self.scanner.scan_path(target)), daemon=True)
                worker.start()
                self.assertTrue(started.wait(5), "scanner never reached first file")
                self.scanner.pause_scan()
                release.set()
                time.sleep(0.1)
                self.assertEqual(len(calls), 1, "scanner should wait before the second file while paused")
                self.scanner.resume_scan()
                worker.join(5)
                self.assertFalse(worker.is_alive(), "scanner did not finish after resume")
        self.assertEqual(results[0]["status"], "COMPLETED")
        self.assertEqual(results[0]["files_scanned"], 2)

    def test_cancel_stops_before_next_file(self):
        started = threading.Event()
        release = threading.Event()
        results = []
        calls = []
        def analyze(path):
            calls.append(path)
            if len(calls) == 1:
                started.set()
                release.wait(5)
            return {"is_threat": False, "error": None, "file_path": str(path)}

        with tempfile.TemporaryDirectory(prefix="bi_scan_cancel_") as tmp:
            target = Path(tmp)
            (target / "a.txt").write_text("a", encoding="utf-8")
            (target / "b.txt").write_text("b", encoding="utf-8")
            with patch.object(self.detector, "analyze_file", side_effect=analyze):
                worker = threading.Thread(target=lambda: results.append(self.scanner.scan_path(target)), daemon=True)
                worker.start()
                self.assertTrue(started.wait(5), "scanner never reached first file")
                self.scanner.cancel_scan()
                release.set()
                worker.join(5)
                self.assertFalse(worker.is_alive(), "scanner did not stop after cancellation")
        self.assertEqual(results[0]["status"], "CANCELLED")
        self.assertEqual(results[0]["files_scanned"], 1)
        self.assertEqual(len(calls), 1)

if __name__ == "__main__":
    unittest.main()
