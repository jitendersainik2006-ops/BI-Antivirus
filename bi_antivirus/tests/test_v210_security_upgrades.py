"""
BI Antivirus v2.1.0 — Security Health Center, Document Inspection & URL Protection Tests
"""

import shutil
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import MagicMock

from bi_antivirus.core.detector import ThreatDetector
from bi_antivirus.core.quarantine import QuarantineManager
from bi_antivirus.core.security_health import SecurityHealthCenter
from bi_antivirus.core.updater import UpdateManager
from bi_antivirus.database.history import HistoryDatabase
from bi_antivirus.database.signatures import SignatureDatabase
from bi_antivirus.monitors.realtime import RealTimeGuard
from bi_antivirus.monitors.web_protection import WebProtection
from bi_antivirus.ui.views.protection_view import ProtectionView


class TestV210SecurityUpgrades(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="bi_v210_test_"))
        self.sig_db = SignatureDatabase(db_path=self.tmp_dir / "sigs.db")
        self.hist_db = HistoryDatabase(db_path=self.tmp_dir / "hist.db")
        self.detector = ThreatDetector(signature_db=self.sig_db)
        self.quarantine = QuarantineManager(
            vault_dir=self.tmp_dir / "vault",
            db_path=self.tmp_dir / "quar.db",
        )

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_pdf_and_ooxml_macro_detection_without_false_positives(self):
        clean_pdf = self.tmp_dir / "report.pdf"
        clean_pdf.write_bytes(b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n")
        self.assertFalse(self.detector.analyze_file(clean_pdf)["is_threat"])

        bad_pdf = self.tmp_dir / "invoice.pdf"
        bad_pdf.write_bytes(b"%PDF-1.7\n/OpenAction << /S /JavaScript /JS (app.launchURL('http://192.0.2.1')) >>\n")
        res_pdf = self.detector.analyze_file(bad_pdf)
        self.assertTrue(res_pdf["is_threat"])
        self.assertIn("Heuristic.Document.SuspiciousPDFAction", res_pdf["heuristic_flags"])

        clean_docx = self.tmp_dir / "clean.docx"
        with zipfile.ZipFile(clean_docx, "w") as zf:
            zf.writestr("word/document.xml", "<w:document/>")
        self.assertFalse(self.detector.analyze_file(clean_docx)["is_threat"])

        macro_docx = self.tmp_dir / "macro_disguised.docx"
        with zipfile.ZipFile(macro_docx, "w") as zf:
            zf.writestr("word/document.xml", "<w:document/>")
            zf.writestr("word/vbaProject.bin", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")
        res_docx = self.detector.analyze_file(macro_docx)
        self.assertTrue(res_docx["is_threat"])
        self.assertIn("Heuristic.Document.EmbeddedVBAMacro", res_docx["heuristic_flags"])

    def test_web_protection_redirect_and_offline_disclaimer(self):
        wp = WebProtection(signature_db=self.sig_db)
        redir = wp.check_url("https://example.org/auth?redirect=https://evil-login.top/steal")
        self.assertEqual(redir["verdict"], "SUSPICIOUS")
        self.assertGreaterEqual(redir["risk_score"], 40)

        safe = wp.check_url("https://example.org/docs")
        self.assertEqual(safe["verdict"], "SAFE")
        self.assertIn("offline check only", safe["reason"].lower())

    def test_protection_view_does_not_claim_url_is_verified(self):
        view = object.__new__(ProtectionView)
        view.url_entry = MagicMock()
        view.url_entry.get.return_value = "https://example.test/path"
        view.web_result_title = MagicMock()
        view.web_result_details = MagicMock()
        view.engine = MagicMock()
        view.engine.web_shield.check_url.return_value = {
            "is_threat": False, "verdict": "SUSPICIOUS", "reason": "Pattern match", "risk_score": 45
        }
        view._on_check_url()
        title = view.web_result_title.config.call_args.kwargs["text"]
        self.assertIn("SUSPICIOUS", title)
        self.assertNotIn("CLEAN", title)

        view.engine.web_shield.check_url.return_value = {
            "is_threat": False, "verdict": "SAFE", "reason": "Offline check only", "risk_score": 0
        }
        view._on_check_url()
        title = view.web_result_title.config.call_args.kwargs["text"]
        details = view.web_result_details.config.call_args.kwargs["text"]
        self.assertIn("NO KNOWN OFFLINE INDICATORS", title)
        self.assertIn("does not verify the destination", details)

    def test_security_health_center_summary(self):
        rt = RealTimeGuard(detector=self.detector, quarantine_mgr=self.quarantine, history_db=self.hist_db)
        upd = UpdateManager(sig_db=self.sig_db)
        hc = SecurityHealthCenter(
            realtime_guard=rt,
            update_manager=upd,
            quarantine_mgr=self.quarantine,
            history_db=self.hist_db,
        )
        summary = hc.get_health_summary()
        self.assertFalse(summary["protection_active"])
        self.assertIn("database_status", summary)
        self.assertIn("startup_posture", summary)
        self.assertTrue(len(summary["recommendations"]) >= 1)


if __name__ == "__main__":
    unittest.main()
