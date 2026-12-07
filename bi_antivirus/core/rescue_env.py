"""
BI Antivirus - Windows Rescue Environment Diagnostics & Offline Media Preparation
=================================================================================
Provides genuine, transparent Windows Recovery Environment (WinRE) diagnostics
and safe offline rescue bundle preparation.

SAFETY & HONESTY GUARANTEES:
  - Strictly read-only WinRE inspection via `reagentc /info` (no boot/BCD/partition edits).
  - Never claims pre-boot kernel/UEFI malware removal (not implemented without signed WinPE/ELAM).
  - Requires explicit user confirmation (`confirmed=True`) before writing rescue files.
  - Preserves all existing user data on target directories/drives.
"""

import os
import sys
import shutil
import subprocess
import time
from pathlib import Path
from typing import Dict, Any, List, Optional

from bi_antivirus.config import PROJECT_ROOT, DATA_DIR, SIGNATURES_DB_PATH, APP_VERSION


def get_winre_status() -> Dict[str, Any]:
    """
    Inspect Windows Recovery Environment (WinRE) status via `reagentc /info`.
    Honesty guarantee: reports REQUIRES_ELEVATION if run without Administrator rights.
    """
    if os.name != "nt":
        return {
            "supported": False,
            "status": "NON_WINDOWS",
            "winre_enabled": None,
            "details": "Windows Recovery Environment is only available on Windows.",
        }

    try:
        proc = subprocess.run(
            ["reagentc", "/info"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        output = (proc.stdout or "") + "\n" + (proc.stderr or "")
        low = output.lower()

        if proc.returncode != 0:
            if "administrator" in low or "privilege" in low or "elevation" in low or "access is denied" in low:
                return {
                    "supported": True,
                    "status": "REQUIRES_ELEVATION",
                    "winre_enabled": None,
                    "details": "Administrator privileges are required to query WinRE status via reagentc.",
                    "raw_output": output.strip(),
                }
            return {
                "supported": True,
                "status": "UNAVAILABLE",
                "winre_enabled": False,
                "details": f"reagentc returned code {proc.returncode}: {output.strip()}",
                "raw_output": output.strip(),
            }

        enabled = "enabled" in low and "disabled" not in low.split("windows re status:")[-1].splitlines()[0] if "windows re status:" in low else ("enabled" in low)
        return {
            "supported": True,
            "status": "ENABLED" if enabled else "DISABLED",
            "winre_enabled": enabled,
            "details": "Windows Recovery Environment (WinRE) is active and ready for Safe Mode / recovery boot." if enabled else "WinRE appears disabled on this system.",
            "raw_output": output.strip(),
        }
    except FileNotFoundError:
        return {
            "supported": False,
            "status": "TOOL_MISSING",
            "winre_enabled": None,
            "details": "reagentc.exe was not found in System32.",
        }
    except Exception as e:
        return {
            "supported": True,
            "status": "ERROR",
            "winre_enabled": None,
            "details": f"Unable to query WinRE status: {e}",
        }


def list_removable_drives() -> List[Dict[str, Any]]:
    """Enumerate removable USB drives (DRIVE_REMOVABLE = 2) suitable for rescue media."""
    drives: List[Dict[str, Any]] = []
    if os.name != "nt":
        return drives
    try:
        import ctypes
        bitmask = ctypes.windll.kernel32.GetLogicalDrives()
        for idx in range(26):
            if bitmask & (1 << idx):
                letter = chr(65 + idx)
                root_str = f"{letter}:\\"
                dtype = ctypes.windll.kernel32.GetDriveTypeW(root_str)
                if dtype == 2:  # DRIVE_REMOVABLE
                    p = Path(root_str)
                    if p.exists():
                        usage = shutil.disk_usage(p)
                        drives.append({
                            "drive": root_str,
                            "free_gb": round(usage.free / (1024 ** 3), 2),
                            "total_gb": round(usage.total / (1024 ** 3), 2),
                        })
    except Exception:
        pass
    return drives


def prepare_rescue_bundle(target_dir: Path, confirmed: bool = False) -> Dict[str, Any]:
    """
    Prepare a non-destructive BI Antivirus Offline Rescue Scanner bundle
    in `target_dir/BI_Antivirus_Rescue` for Safe Mode / WinRE command-line recovery.
    Requires explicit `confirmed=True` and never formats or modifies boot sectors.
    """
    if not confirmed:
        return {
            "success": False,
            "status": "CONFIRMATION_REQUIRED",
            "error": "Explicit user confirmation is required before creating rescue media.",
        }

    if target_dir is None:
        return {"success": False, "status": "INVALID_TARGET", "error": "Target directory cannot be None."}

    target_base = Path(target_dir)
    if not target_base.exists() or not target_base.is_dir():
        return {
            "success": False,
            "status": "INVALID_TARGET",
            "error": f"Target directory does not exist: {target_base}",
        }

    rescue_root = target_base / "BI_Antivirus_Rescue"
    try:
        rescue_root.mkdir(parents=True, exist_ok=True)
        # Copy core package, launcher, and signatures DB without touching existing user files
        pkg_dest = rescue_root / "bi_antivirus"
        if pkg_dest.exists():
            shutil.rmtree(pkg_dest)
        shutil.copytree(
            PROJECT_ROOT / "bi_antivirus",
            pkg_dest,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "tests", "*.log"),
        )
        shutil.copy2(PROJECT_ROOT / "main.py", rescue_root / "main.py")

        data_dest = rescue_root / "data"
        data_dest.mkdir(parents=True, exist_ok=True)
        if SIGNATURES_DB_PATH.exists():
            shutil.copy2(SIGNATURES_DB_PATH, data_dest / "signatures.db")

        bat_content = (
            "@echo off\r\n"
            "title BI Antivirus Offline Rescue Scanner\r\n"
            "cd /d \"%~dp0\"\r\n"
            "echo ========================================================================\r\n"
            "echo   BI ANTIVIRUS ENTERPRISE - SAFE MODE / OFFLINE RESCUE SCANNER\r\n"
            "echo ========================================================================\r\n"
            "python main.py scan --full\r\n"
            "pause\r\n"
        )
        (rescue_root / "Run_Offline_Rescue_Scan.bat").write_text(bat_content, encoding="utf-8")

        readme = (
            f"BI Antivirus Enterprise v{APP_VERSION} - Offline Rescue Bundle\n"
            f"Generated: {time.strftime('%Y-%m-%d %H:%M:%S')}\n\n"
            "CAPABILITIES & LIMITATIONS:\n"
            "1. This bundle allows running BI Antivirus offline from Windows Safe Mode\n"
            "   or a WinRE Command Prompt where Python 3.10+ is accessible.\n"
            "2. It does NOT modify boot configuration (BCD), partition tables, or UEFI firmware.\n"
            "3. Pre-boot / kernel-level rootkit removal is NOT performed by this user-mode bundle.\n"
            "4. Run 'Run_Offline_Rescue_Scan.bat' inside Safe Mode to scan and quarantine threats.\n"
        )
        (rescue_root / "README_RESCUE.txt").write_text(readme, encoding="utf-8")

        return {
            "success": True,
            "status": "READY",
            "rescue_path": str(rescue_root),
            "message": f"Offline Rescue Bundle prepared safely at {rescue_root} (existing user files preserved).",
        }
    except Exception as e:
        return {"success": False, "status": "ERROR", "error": f"Failed preparing rescue bundle: {e}"}
