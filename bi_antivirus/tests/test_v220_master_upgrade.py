"""
BI Antivirus v2.2.0 — Final Master Upgrade Tests
Covers duplicate quarantine prevention, StatusShield/CircularScanRing widgets, and version bump.
"""

import shutil
import tempfile
import tkinter as tk
import unittest
from pathlib import Path

from bi_antivirus.config import APP_VERSION
from bi_antivirus.core.quarantine import QuarantineManager
from bi_antivirus.ui.widgets.cards import CircularScanRing, StatusShield


class TestV220MasterUpgrade(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="bi_v220_test_"))
        self.quarantine = QuarantineManager(
            vault_dir=self.tmp_dir / "vault",
            db_path=self.tmp_dir / "quar.db",
        )

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_version_is_2_4_0(self):
        self.assertEqual(APP_VERSION, "2.4.0")

    def test_duplicate_quarantine_prevention(self):
        sample = self.tmp_dir / "dup_threat.ps1"
        content = "powershell -WindowStyle Hidden -Command Invoke-Expression $x"
        sample.write_text(content, encoding="utf-8")

        res1 = self.quarantine.quarantine_file(sample, {"threat_name": "Test.Dropper"})
        self.assertTrue(res1["success"])
        qid1 = res1["quarantine_id"]

        # Recreate identical file at same path and quarantine again without restore
        sample.write_text(content, encoding="utf-8")
        res2 = self.quarantine.quarantine_file(sample, {"threat_name": "Test.Dropper"})
        self.assertTrue(res2["success"])
        self.assertTrue(res2.get("duplicate_prevented"))
        self.assertEqual(res2["quarantine_id"], qid1)
        self.assertEqual(len(self.quarantine.list_quarantine(status="QUARANTINED")), 1)

    def test_status_shield_and_circular_scan_ring_widgets(self):
        root = tk.Tk()
        root.withdraw()
        try:
            shield = StatusShield(root, size=90, status="PROTECTED")
            shield.set_status("SCANNING")
            ring = CircularScanRing(root, size=40)
            ring.set_state(is_scanning=True, threats=0)
            ring.set_state(is_scanning=False, threats=0)
        finally:
            root.destroy()


if __name__ == "__main__":
    unittest.main()
