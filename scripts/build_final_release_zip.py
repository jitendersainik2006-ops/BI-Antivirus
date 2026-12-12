#!/usr/bin/env python3
"""
BI Antivirus v2.7.3 — Final Portable Release Packager
Outputs: D:/BI-Antivirus/release/BI_Antivirus_Windows_v2.7.3_Portable.zip
Strictly excludes secrets, .env, .key, .pem, .jks, tests, caches, and user data files.
"""

import hashlib
import zipfile
from pathlib import Path

ROOT = Path(r"D:\BI-Antivirus")
RELEASE_DIR = ROOT / "release"
RELEASE_DIR.mkdir(parents=True, exist_ok=True)
ZIP_PATH = RELEASE_DIR / "BI_Antivirus_Windows_v2.7.3_Portable.zip"

INCLUDE_FILES = [
    "main.py",
    "Launch_BIAntivirus.bat",
    "Launch_BIAntivirus.vbs",
    "run_gui.bat",
    "run_cli.bat",
    "run_demo.bat",
    "requirements.txt",
    "README.md",
    "WINDOWS_INSTALLATION.md",
    "installer_script.iss",
    "setup_windows.bat",
    "uninstall_windows.bat",
]

INCLUDE_DIRS = [
    "bi_antivirus",
    "docs",
    "shared",
]

DATA_FILES = [
    "data/signatures.db",
]

EXCLUDED_NAMES_OR_PARTS = (
    "__pycache__",
    ".pyc",
    ".pyo",
    "v273_emulator_dashboard.png",
    ".git",
    ".log",
    ".tmp",
    ".env",
    ".key",
    ".pem",
    ".jks",
    "biantivirus-release",
    "secure_credentials_vault",
    "test_vault",
    "settings.json",
    "license_entitlement.json",
    "api_key",
    "secret",
    "credential",
)


def is_excluded(rel_path: Path) -> bool:
    parts_low = [p.lower() for p in rel_path.parts]
    rel_str = str(rel_path).lower()
    # Exclude test directories and test files inside bi_antivirus/tests
    if "tests" in parts_low:
        return True
    for pat in EXCLUDED_NAMES_OR_PARTS:
        if pat in rel_str:
            return True
    return False


def main() -> int:
    print(f"Building Final Portable Release ZIP: {ZIP_PATH}")
    file_count = 0
    with zipfile.ZipFile(ZIP_PATH, "w", zipfile.ZIP_DEFLATED) as zf:
        for fname in INCLUDE_FILES:
            src = ROOT / fname
            if src.exists() and src.is_file():
                zf.write(src, arcname=fname)
                file_count += 1

        for df in DATA_FILES:
            src = ROOT / df
            if src.exists() and src.is_file():
                zf.write(src, arcname=df)
                file_count += 1

        for dname in INCLUDE_DIRS:
            src_dir = ROOT / dname
            if not src_dir.exists():
                continue
            for p in src_dir.rglob("*"):
                if not p.is_file():
                    continue
                rel = p.relative_to(ROOT)
                if is_excluded(rel):
                    continue
                zf.write(p, arcname=str(rel))
                file_count += 1

        # Include clear portable installation & launch instructions at root
        install_txt = (
            "BI ANTIVIRUS ENTERPRISE v2.7.3 — PORTABLE INSTALLATION & LAUNCH GUIDE\r\n"
            "========================================================================\r\n\r\n"
            "1. INSTALLATION (FRESH OR UPGRADE):\r\n"
            "   - Extract this ZIP to a folder on your D: drive (e.g. D:\\BI-Antivirus).\r\n"
            "   - If upgrading an existing installation, your user settings, schedules,\r\n"
            "     membership data, quarantine vault, and history are preserved.\r\n"
            "   - Run 'setup_windows.bat' once to verify Python 3.10+ (3.12 x64) and\r\n"
            "     install 'psutil' from requirements.txt.\r\n\r\n"
            "2. LAUNCHING BI ANTIVIRUS:\r\n"
            "   - Desktop GUI: Double-click 'Launch_BIAntivirus.vbs' or run 'run_gui.bat'\r\n"
            "                  (or 'python main.py').\r\n"
            "   - CLI Mode:    Run 'run_cli.bat' or 'python main.py status'.\r\n\r\n"
            "3. SAFE DEFAULTS:\r\n"
            "   - Fresh installs start with Scheduled Scans OFF and no auto-scan on startup.\r\n"
            "   - See 'docs\\WINDOWS_SETUP.md' for full documentation.\r\n"
        )
        zf.writestr("INSTALL_AND_LAUNCH.txt", install_txt)
        file_count += 1

    sha256 = hashlib.sha256(ZIP_PATH.read_bytes()).hexdigest().upper()
    size = ZIP_PATH.stat().st_size
    print(f"Created: {ZIP_PATH}")
    print(f"Files:   {file_count}")
    print(f"Size:    {size:,} bytes")
    print(f"SHA-256: {sha256}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
