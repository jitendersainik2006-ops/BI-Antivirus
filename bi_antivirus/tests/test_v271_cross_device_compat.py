"""
BI Antivirus — Cross-Device Standard-User Runtime Fallback & Launcher Compatibility Tests.
"""

import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from bi_antivirus.config import APP_VERSION, _is_writable_dir, resolve_runtime_root


class TestCrossDeviceCompat(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="bi_xdev_"))

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_writable_project_root_uses_project_root(self):
        resolved = resolve_runtime_root(self.tmp_dir)
        self.assertEqual(resolved, self.tmp_dir)

    def test_readonly_project_root_falls_back_to_localappdata(self):
        ro_root = self.tmp_dir / "ProgramFilesReadOnly"
        ro_root.mkdir(parents=True, exist_ok=True)
        fake_local = self.tmp_dir / "LocalAppData"

        with patch("bi_antivirus.config._is_writable_dir", return_value=False), \
             patch.dict("os.environ", {"LOCALAPPDATA": str(fake_local)}):
            resolved = resolve_runtime_root(ro_root)
            self.assertEqual(resolved, fake_local / "BI Antivirus")
            self.assertTrue(resolved.exists())

    def test_write_probe_preserves_existing_same_named_user_file(self):
        data_dir = self.tmp_dir / "data"
        data_dir.mkdir()
        sentinel = data_dir / ".bi_write_probe"
        sentinel.write_text("user data", encoding="utf-8")

        self.assertTrue(_is_writable_dir(data_dir))
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "user data")
        self.assertEqual(list(data_dir.glob(".bi_write_probe_*")), [])

    def test_version_preserved(self):
        self.assertEqual(APP_VERSION, "2.7.5")

    def test_exclusion_uses_path_boundary_not_substring(self):
        from bi_antivirus.core.scanner import FileScanner
        scanner = FileScanner()
        excl = [str(self.tmp_dir / "test")]
        # Exact child inside excluded dir -> excluded
        self.assertTrue(scanner._is_excluded(self.tmp_dir / "test" / "file.txt", excl, []))
        # Sibling dir sharing prefix ("testing") -> NOT excluded
        self.assertFalse(scanner._is_excluded(self.tmp_dir / "testing" / "malware.exe", excl, []))


if __name__ == "__main__":
    unittest.main()
