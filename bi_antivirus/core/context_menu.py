"""
BI Antivirus - Windows Explorer Right-Click Context Menu Integration
====================================================================
Provides safe, user-scoped (HKCU) Windows Explorer shell integration for
scanning individual files and folders without modifying HKLM system-wide keys.
"""

import os
import sys
from pathlib import Path
from typing import Dict, Any, Optional, Tuple

try:
    import winreg
except ImportError:
    winreg = None

from bi_antivirus.config import PROJECT_ROOT, APP_NAME

SHELL_KEY_NAME = "BIAntivirusScan"
MENU_LABEL = "Scan with BI Antivirus"
REG_PATHS = [
    rf"Software\Classes\*\shell\{SHELL_KEY_NAME}",
    rf"Software\Classes\Directory\shell\{SHELL_KEY_NAME}",
]


def validate_scan_target(target_path: str) -> Tuple[bool, Optional[Path], str]:
    """
    Safely validate a user-selected or Explorer-supplied target path.
    Never executes the target file; rejects null bytes, empty strings, and missing paths.
    """
    if not target_path or not isinstance(target_path, str):
        return False, None, "Empty or invalid target path."
    if "\x00" in target_path:
        return False, None, "Target path contains invalid null characters."

    cleaned = target_path.strip().strip('"').strip("'")
    if not cleaned:
        return False, None, "Target path is empty after trimming."

    try:
        resolved = Path(cleaned).resolve()
    except Exception as e:
        return False, None, f"Unable to resolve target path: {e}"

    if not resolved.exists():
        return False, None, f"Target path does not exist: {resolved}"

    return True, resolved, ""


def build_scan_command(python_exe: Optional[str] = None, main_script: Optional[Path] = None) -> str:
    """Build the safe shell command invoked by Windows Explorer context menu."""
    py = python_exe or sys.executable
    main_py = main_script or (PROJECT_ROOT / "main.py")
    return f'"{py}" "{main_py}" --scan-path "%1"'


def is_context_menu_registered(hkey_root: Any = None) -> bool:
    """Check whether both file (*) and folder (Directory) HKCU shell entries exist."""
    if winreg is None:
        return False
    root = hkey_root or winreg.HKEY_CURRENT_USER
    try:
        for sub in REG_PATHS:
            with winreg.OpenKey(root, f"{sub}\\command", 0, winreg.KEY_READ):
                pass
        return True
    except Exception:
        return False


def register_context_menu(hkey_root: Any = None) -> Dict[str, Any]:
    """
    Register 'Scan with BI Antivirus' in HKCU Windows Explorer context menu
    for files (*) and folders (Directory).
    """
    if winreg is None:
        return {"success": False, "error": "winreg is only available on Windows."}

    root = hkey_root or winreg.HKEY_CURRENT_USER
    ico_path = PROJECT_ROOT / "bi_antivirus" / "resources" / "bi_antivirus.ico"
    cmd_str = build_scan_command()

    try:
        for sub in REG_PATHS:
            with winreg.CreateKey(root, sub) as key:
                winreg.SetValueEx(key, "", 0, winreg.REG_SZ, MENU_LABEL)
                if ico_path.exists():
                    winreg.SetValueEx(key, "Icon", 0, winreg.REG_SZ, str(ico_path))
            with winreg.CreateKey(root, f"{sub}\\command") as cmd_key:
                winreg.SetValueEx(cmd_key, "", 0, winreg.REG_SZ, cmd_str)

        return {
            "success": True,
            "scope": "HKEY_CURRENT_USER",
            "menu_label": MENU_LABEL,
            "command": cmd_str,
            "message": "Explorer right-click scan registered safely under HKCU.",
        }
    except Exception as e:
        return {"success": False, "error": f"Failed to register context menu: {e}"}


def unregister_context_menu(hkey_root: Any = None) -> Dict[str, Any]:
    """Remove 'Scan with BI Antivirus' from HKCU Windows Explorer context menu."""
    if winreg is None:
        return {"success": False, "error": "winreg is only available on Windows."}

    root = hkey_root or winreg.HKEY_CURRENT_USER
    removed = 0
    try:
        for sub in REG_PATHS:
            for key_path in (f"{sub}\\command", sub):
                try:
                    winreg.DeleteKey(root, key_path)
                    removed += 1
                except FileNotFoundError:
                    pass
        return {
            "success": True,
            "removed_keys": removed,
            "message": "Explorer right-click scan entries removed cleanly.",
        }
    except Exception as e:
        return {"success": False, "error": f"Failed to remove context menu: {e}"}
