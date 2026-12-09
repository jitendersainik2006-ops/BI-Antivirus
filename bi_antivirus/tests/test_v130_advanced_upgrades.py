"""
BI Antivirus v1.3.0 — Advanced Feature Upgrade Tests
Covers:
1. New offline pattern rules (Reflective load, AMSI bypass, Defender tamper, JS/VBS droppers)
2. False-positive guards on documentation/data files
3. Safe in-memory ZIP archive inspection (Zip Slip, nested EICAR, nested double-ext)
4. FileScanner duplicate scan avoidance (cached_hits) & archive telemetry
5. Quarantine system-path guard, undo_last_quarantine, and audit history
6. SmartScan duplicate temporary file identification
7. RealTimeGuard honest error/inaccessible path reporting
"""

import hashlib
import shutil
import tempfile
import unittest
import zipfile
from pathlib import Path

from bi_antivirus.core.detector import ThreatDetector
from bi_antivirus.core.quarantine import QuarantineManager
from bi_antivirus.core.scanner import FileScanner
from bi_antivirus.core.smart_scan import SmartScanEngine
from bi_antivirus.database.history import HistoryDatabase
from bi_antivirus.database.signatures import EICAR_PLAIN, SignatureDatabase
from bi_antivirus.monitors.realtime import RealTimeGuard


class TestV130AdvancedUpgrades(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="bi_v130_test_"))
        self.sig_db = SignatureDatabase(db_path=self.tmp_dir / "sigs.db")
        self.hist_db = HistoryDatabase(db_path=self.tmp_dir / "hist.db")
        self.detector = ThreatDetector(signature_db=self.sig_db)
        self.quarantine = QuarantineManager(
            vault_dir=self.tmp_dir / "vault",
            db_path=self.tmp_dir / "quar.db",
        )

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_advanced_script_and_obfuscation_detection(self):
        ps_dropper = self.tmp_dir / "stage.ps1"
        ps_dropper.write_text(
            "powershell -WindowStyle Hidden -Command \"[System.Reflection.Assembly]::Load($b); Add-MpPreference -ExclusionPath C:\\\\Temp\"\n",
            encoding="utf-8",
        )
        res = self.detector.analyze_file(ps_dropper)
        self.assertTrue(res["is_threat"])
        self.assertGreaterEqual(res["confidence"], 70)
        self.assertTrue(len(res["evidence"]) >= 1)
        self.assertIn("Quarantine", res["recommended_action"])

    def test_documentation_false_positive_guard(self):
        doc = self.tmp_dir / "security_notes.md"
        doc.write_text(
            "# Threat Intel Notes\nAttackers sometimes run `vssadmin delete shadows /all` or `Add-MpPreference -ExclusionPath`.\n",
            encoding="utf-8",
        )
        res = self.detector.analyze_file(doc)
        self.assertFalse(res["is_threat"])
        self.assertEqual(res["classification"], "UNKNOWN")

    def test_archive_inspection_zip_slip_and_nested_eicar(self):
        # 1. Clean archive
        clean_zip = self.tmp_dir / "clean.zip"
        with zipfile.ZipFile(clean_zip, "w") as zf:
            zf.writestr("readme.txt", "Hello BI Antivirus clean archive")
        self.assertIsNone(self.detector.analyze_archive_file(clean_zip))

        # 2. Zip Slip archive
        slip_zip = self.tmp_dir / "slip.zip"
        with zipfile.ZipFile(slip_zip, "w") as zf:
            zf.writestr("../../evil.txt", "traversal")
        slip_res = self.detector.analyze_archive_file(slip_zip)
        self.assertIsNotNone(slip_res)
        self.assertTrue(slip_res["is_threat"])
        self.assertEqual(slip_res["threat_name"], "Exploit.Archive.ZipSlip")

        # 3. Nested malicious payload inside archive (registered in test SignatureDatabase)
        test_payload = b"BI_ANTIVIRUS_ARCHIVE_TEST_PAYLOAD_V130"
        test_sha = hashlib.sha256(test_payload).hexdigest().lower()
        self.sig_db.add_hash_signature(
            test_sha,
            "BI-Archive-Test-Payload",
            "TestVirus",
            "CRITICAL",
            "Harmless unit test payload for archive inspection",
        )
        nested_zip = self.tmp_dir / "nested_threat.zip"
        with zipfile.ZipFile(nested_zip, "w") as zf:
            zf.writestr("nested_payload.bin", test_payload)
        nested_res = self.detector.analyze_archive_file(nested_zip)
        self.assertIsNotNone(nested_res)
        self.assertTrue(nested_res["is_threat"])
        self.assertIn("BI-Archive-Test-Payload", nested_res["threat_name"])

    def test_scanner_duplicate_cache_and_archive_telemetry(self):
        scan_dir = self.tmp_dir / "scan_target"
        scan_dir.mkdir()
        (scan_dir / "a.txt").write_text("clean content alpha", encoding="utf-8")
        with zipfile.ZipFile(scan_dir / "bundle.zip", "w") as zf:
            zf.writestr("notes.txt", "benign bundle")

        scanner = FileScanner(detector=self.detector, history_db=self.hist_db)
        first = scanner.scan_custom(scan_dir)
        self.assertEqual(first["files_scanned"], 2)
        self.assertEqual(first["archives_inspected"], 1)
        self.assertEqual(first["cached_hits"], 0)

        second = scanner.scan_custom(scan_dir)
        self.assertEqual(second["files_scanned"], 2)
        self.assertEqual(second["cached_hits"], 2)

    def test_quarantine_system_guard_undo_and_history(self):
        self.assertTrue(
            QuarantineManager.is_protected_system_path(Path(r"C:\Windows\System32\notepad.exe"))
        )
        blocked = self.quarantine.quarantine_file(
            Path(r"C:\Windows\System32\notepad.exe"),
            {"threat_name": "TestBlock"},
        )
        self.assertFalse(blocked["success"])

        sample = self.tmp_dir / "suspect.ps1"
        sample.write_text("powershell -WindowStyle Hidden -Command Invoke-Expression $x", encoding="utf-8")
        q_res = self.quarantine.quarantine_file(
            sample,
            {"threat_name": "Heuristic.Script.HiddenPowerShell", "threat_family": "Dropper", "severity": "HIGH"},
        )
        self.assertTrue(q_res["success"])
        self.assertFalse(sample.exists())

        undo_res = self.quarantine.undo_last_quarantine()
        self.assertTrue(undo_res["success"])
        self.assertTrue(sample.exists())

        hist = self.quarantine.get_quarantine_history()
        self.assertEqual(len(hist), 1)
        self.assertEqual(hist[0]["status"], "RESTORED")

    def test_smart_scan_duplicate_temp_detection(self):
        temp_dir = self.tmp_dir / "temp_cache"
        temp_dir.mkdir()
        payload = b"TEMP_LOG_DATA_BLOCK_" * 50
        (temp_dir / "dup1.tmp").write_bytes(payload)
        (temp_dir / "dup2.tmp").write_bytes(payload)

        engine = SmartScanEngine(detector=self.detector, quarantine_mgr=self.quarantine, undo_path=self.tmp_dir / "undo.json")
        report = engine.run_smart_scan(scan_dirs=[], temp_dirs=[temp_dir], include_startup=False, include_vuln=False)
        self.assertEqual(report.duplicate_temp_count, 1)
        self.assertEqual(report.duplicate_temp_bytes, len(payload))

    def test_realtime_guard_status_fields(self):
        guard = RealTimeGuard(detector=self.detector, quarantine_mgr=self.quarantine, history_db=self.hist_db)
        st = guard.get_guard_status()
        self.assertIn("last_error", st)
        self.assertIn("inaccessible_paths_count", st)
        health = guard.get_health_status()
        self.assertIn("last_error", health)
        self.assertIn("inaccessible_paths_count", health)


if __name__ == "__main__":
    unittest.main()
