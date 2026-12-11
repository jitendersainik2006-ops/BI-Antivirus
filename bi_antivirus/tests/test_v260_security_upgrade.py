"""
BI Antivirus v2.6.0 — Offline Threat Intelligence, Deep Scan Authenticode & Privacy Advisor Tests.
"""

import shutil
import tempfile
import tkinter as tk
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from bi_antivirus.config import APP_VERSION, DEFAULT_SETTINGS
from bi_antivirus.core.detector import ThreatDetector
from bi_antivirus.core.privacy_advisor import PrivacySecurityAdvisor
from bi_antivirus.core.threat_intel import ThreatIntelEngine
from bi_antivirus.ui.views.privacy_advisor_view import PrivacyAdvisorDialog


class TestV260SecurityUpgrade(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="bi_v260_sec_"))

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_offline_threat_intel_integrity_and_metadata(self):
        self.assertEqual(APP_VERSION, "2.6.0")
        intel = ThreatIntelEngine(data_dir=self.tmp_dir)
        meta = intel.verify_offline_database_integrity()
        self.assertTrue(meta["offline_ready"])
        self.assertTrue(meta["integrity_verified"])
        self.assertGreater(meta["signature_count"], 0)
        self.assertIsNotNone(meta["sha256"])
        self.assertIsNotNone(meta["updated_at"])

        # Missing DB fails closed
        bad_meta = intel.verify_offline_database_integrity(self.tmp_dir / "missing.db")
        self.assertFalse(bad_meta["offline_ready"])
        self.assertFalse(bad_meta["integrity_verified"])

    def test_unknown_file_not_flagged_malicious(self):
        unknown_file = self.tmp_dir / "unknown_notes.txt"
        unknown_file.write_text("Quarterly budget notes and normal project summary.", encoding="utf-8")
        detector = ThreatDetector()
        res = detector.analyze_file(unknown_file)
        self.assertFalse(res["is_threat"])

    def test_privacy_security_advisor_findings_and_dialog(self):
        cfg = dict(DEFAULT_SETTINGS)
        cfg["realtime_protection_enabled"] = False
        cfg["web_protection_enabled"] = False
        cfg["auto_quarantine_threats"] = True

        mock_vuln = MagicMock()
        mock_vuln.run_audit.return_value = {
            "findings": [
                {
                    "id": "UAC_CHECK",
                    "title": "User Account Control (UAC)",
                    "severity": "LOW",
                    "description": "UAC is enabled.",
                    "recommendation": "Keep UAC enabled.",
                }
            ]
        }

        with patch("bi_antivirus.core.privacy_advisor.load_settings", return_value=cfg):
            advisor = PrivacySecurityAdvisor(vuln_auditor=mock_vuln)
            report = advisor.run_audit()
            self.assertTrue(report["read_only"])
            self.assertGreaterEqual(report["high_risk_count"], 1)
            self.assertGreaterEqual(report["medium_risk_count"], 2)
            self.assertGreaterEqual(report["low_risk_count"], 1)

        root = tk.Tk()
        root.withdraw()
        try:
            with patch("bi_antivirus.core.privacy_advisor.load_settings", return_value=cfg):
                dlg = PrivacyAdvisorDialog(root, engine=MagicMock())
                self.assertIn("Findings:", dlg.lbl_summary.cget("text"))
                self.assertIn("VERIFIED", dlg.lbl_intel_meta.cget("text"))
                dlg.destroy()
        finally:
            root.destroy()


if __name__ == "__main__":
    unittest.main()
