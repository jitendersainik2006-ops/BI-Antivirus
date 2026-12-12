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


def get_context_menu_status(hkey_root: Any = None) -> Dict[str, Any]:
    """Return REGISTERED, NOT_REGISTERED, or UNAVAILABLE without changing HKCU."""
    if winreg is None:
        return {"status": "UNAVAILABLE", "error": "winreg is only available on Windows."}
    root = hkey_root or winreg.HKEY_CURRENT_USER
    try:
        expected = build_scan_command()
        for sub in REG_PATHS:
            try:
                with winreg.OpenKey(root, f"{sub}\\command", 0, winreg.KEY_READ) as key:
                    command, _kind = winreg.QueryValueEx(key, "")
            except FileNotFoundError:
                return {"status": "NOT_REGISTERED"}
            if command != expected:
                return {"status": "NOT_REGISTERED"}
        return {"status": "REGISTERED"}
    except PermissionError as e:
        return {"status": "UNAVAILABLE", "error": str(e)}
    except OSError as e:
        return {"status": "UNAVAILABLE", "error": str(e)}


def is_context_menu_registered(hkey_root: Any = None) -> bool:
    """Boolean compatibility wrapper; use get_context_menu_status for diagnostics."""
    return get_context_menu_status(hkey_root).get("status") == "REGISTERED"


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

    expected_by_path = {}
    for sub in REG_PATHS:
        menu_values = {"": MENU_LABEL}
        if ico_path.exists():
            menu_values["Icon"] = str(ico_path)
        expected_by_path[sub] = menu_values
        expected_by_path[f"{sub}\\command"] = {"": cmd_str}

    existed = {}
    to_write = []
    try:
        all_paths = set()
        for path in expected_by_path:
            current_path = path
            while current_path:
                all_paths.add(current_path)
                current_path = current_path.rpartition("\\")[0]
        missing_paths = set()
        for path in sorted(all_paths, key=lambda value: (value.count("\\"), value)):
            try:
                with winreg.OpenKey(root, path, 0, winreg.KEY_READ):
                    pass
            except FileNotFoundError:
                missing_paths.add(path)

        # Read every existing target and reject conflicts before making any changes.
        for path, expected_values in expected_by_path.items():
            try:
                with winreg.OpenKey(root, path, 0, winreg.KEY_READ) as key:
                    existed[path] = True
                    current = {}
                    for name, wanted in expected_values.items():
                        try:
                            current[name] = winreg.QueryValueEx(key, name)[0]
                        except FileNotFoundError:
                            current[name] = None
            except FileNotFoundError:
                existed[path] = False
                current = {name: None for name in expected_values}
            for name, wanted in expected_values.items():
                if current[name] is not None and current[name] != wanted:
                    return {
                        "success": False,
                        "error": f"Existing registry value {path}\\{name} conflicts with BI Antivirus; it was left unchanged.",
                    }
                if current[name] is None:
                    to_write.append((path, name, wanted))

        written = []
        created_paths = sorted(missing_paths, key=lambda value: (value.count("\\"), value))
        try:
            for path, name, value in to_write:
                if not existed[path]:
                    with winreg.CreateKeyEx(root, path, 0, winreg.KEY_SET_VALUE | winreg.KEY_QUERY_VALUE):
                        pass
                with winreg.OpenKey(root, path, 0, winreg.KEY_SET_VALUE) as key:
                    winreg.SetValueEx(key, name, 0, winreg.REG_SZ, value)
                written.append((path, name, value))
        except Exception:
            for path, name, value in reversed(written):
                try:
                    with winreg.OpenKey(root, path, 0, winreg.KEY_SET_VALUE | winreg.KEY_QUERY_VALUE) as key:
                        if winreg.QueryValueEx(key, name)[0] == value:
                            winreg.DeleteValue(key, name)
                except Exception:
                    pass
            for path in reversed(created_paths):
                try:
                    winreg.DeleteKey(root, path)
                except Exception:
                    pass
            raise

        return {
            "success": True,
            "scope": "HKEY_CURRENT_USER",
            "menu_label": MENU_LABEL,
            "command": cmd_str,
            "message": "Explorer right-click scan registered safely under HKCU." if written else "Explorer right-click scan was already registered.",
        }
    except Exception as e:
        return {"success": False, "error": f"Failed to register context menu: {e}"}


def unregister_context_menu(hkey_root: Any = None) -> Dict[str, Any]:
    """Remove 'Scan with BI Antivirus' from HKCU Windows Explorer context menu."""
    if winreg is None:
        return {"success": False, "error": "winreg is only available on Windows."}

    root = hkey_root or winreg.HKEY_CURRENT_USER
    removed = 0
    removed_key_count = 0
    removed_values = []
    deleted_keys = []
    preserved = []
    ico_path = PROJECT_ROOT / "bi_antivirus" / "resources" / "bi_antivirus.ico"
    expected_by_path = {}
    for sub in REG_PATHS:
        values = {"": MENU_LABEL}
        if ico_path.exists():
            values["Icon"] = str(ico_path)
        expected_by_path[sub] = values
        expected_by_path[f"{sub}\\command"] = {"": build_scan_command()}
    try:
        for key_path, expected_values in expected_by_path.items():
            try:
                with winreg.OpenKey(root, key_path, 0, winreg.KEY_QUERY_VALUE | winreg.KEY_SET_VALUE) as key:
                    for name, expected in expected_values.items():
                        try:
                            current, _kind = winreg.QueryValueEx(key, name)
                        except FileNotFoundError:
                            continue
                        if current != expected:
                            preserved.append(f"{key_path}\\{name}")
                            continue
                        winreg.DeleteValue(key, name)
                        removed_values.append((key_path, name, current, _kind))
                        removed += 1
            except FileNotFoundError:
                continue

        # Delete only empty keys owned by this feature; preserve unrelated values/subkeys.
        for key_path in reversed(list(expected_by_path)):
            try:
                with winreg.OpenKey(root, key_path, 0, winreg.KEY_QUERY_VALUE) as key:
                    subkeys, value_count, _stamp = winreg.QueryInfoKey(key)
                if subkeys == 0 and value_count == 0:
                    winreg.DeleteKey(root, key_path)
                    deleted_keys.append(key_path)
                    removed_key_count += 1
            except FileNotFoundError:
                pass
        return {
            "success": not preserved,
            "removed_keys": removed_key_count,
            "removed_values": removed,
            "preserved_entries": preserved,
            "message": "Explorer right-click scan entries removed cleanly." if not preserved else "Customized or conflicting registry values were preserved.",
        }
    except Exception as e:
        # Restore only the exact BI Antivirus values removed during this attempt.
        for key_path in reversed(deleted_keys):
            try:
                with winreg.CreateKeyEx(root, key_path, 0, winreg.KEY_SET_VALUE):
                    pass
            except Exception:
                pass
        for key_path, name, value, value_type in reversed(removed_values):
            try:
                with winreg.CreateKeyEx(root, key_path, 0, winreg.KEY_SET_VALUE | winreg.KEY_QUERY_VALUE) as key:
                    try:
                        current, _kind = winreg.QueryValueEx(key, name)
                    except FileNotFoundError:
                        winreg.SetValueEx(key, name, 0, value_type, value)
                    else:
                        if current != value:
                            preserved.append(f"{key_path}\\{name} (changed during rollback)")
            except Exception:
                preserved.append(f"{key_path}\\{name} (rollback failed)")
        return {
            "success": False,
            "error": f"Failed to remove context menu; changed values were rolled back where possible: {e}",
            "preserved_entries": preserved,
        }
