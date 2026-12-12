"""
BI Antivirus - Smart Scan & Rocket Boost Engine (Windows)
Performs genuine multi-layer device health & security inspection:
1. Malware & suspicious files (via ThreatDetector)
2. Windows security vulnerabilities (via VulnerabilityAuditor)
3. Suspicious startup items (HKCU / HKLM Run registry inspection)
4. Safe temporary & junk file analysis (never touches personal files)
5. Storage & memory health telemetry

Provides explicit-confirmation Rocket Boost remediation with Undo/Restore
for HKCU startup entries and reversible Quarantine for threats.
"""

import ctypes
import hashlib
import json
import logging
import os
import shutil
import tempfile
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from bi_antivirus.config import (
    DATA_DIR,
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
)
from bi_antivirus.core.detector import ThreatDetector
from bi_antivirus.core.vulnerability import VulnerabilityAuditor

logger = logging.getLogger("bi_antivirus.core.smart_scan")

if os.name == "nt":
    import winreg
else:
    winreg = None

_SUSPICIOUS_STARTUP_TOKENS = (
    "\\temp\\",
    "\\appdata\\local\\temp\\",
    "powershell",
    "mshta",
    "wscript",
    "cscript",
    "cmd.exe /c",
    "rundll32",
)

_PROTECTED_PERSONAL_FOLDERS = ("documents", "pictures", "photos", "videos", "music", "desktop", "downloads")


@dataclass
class SmartScanIssue:
    issue_id: str
    title: str
    category: str
    severity: str
    location: str
    explanation: str
    recommendation: str
    auto_fixable: bool = False
    reclaimable_bytes: int = 0
    fix_action: str = "MANUAL_ONLY"
    metadata: Dict[str, Any] = field(default_factory=dict)
    resolved: bool = False
    resolution_note: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SmartScanReport:
    scan_id: str
    timestamp: float
    health_score: int
    status_label: str
    issues: List[SmartScanIssue]
    junk_files_count: int
    junk_bytes: int
    files_scanned: int
    storage_summary: Dict[str, Any]
    memory_summary: Dict[str, Any]
    access_notes: List[str] = field(default_factory=list)
    cancelled: bool = False
    duplicate_temp_count: int = 0
    duplicate_temp_bytes: int = 0


class SmartScanEngine:
    """Genuine Smart Scan & safe Rocket Boost remediation engine."""

    def __init__(
        self,
        detector: Optional[ThreatDetector] = None,
        quarantine_mgr: Optional[Any] = None,
        undo_path: Optional[Path] = None,
    ):
        self.detector = detector or ThreatDetector()
        self.quarantine_mgr = quarantine_mgr
        self.vuln_auditor = VulnerabilityAuditor()
        self.undo_path = Path(undo_path or (DATA_DIR / "boost_undo.json"))

    @staticmethod
    def _is_safe_temp_dir(path: Path) -> bool:
        low = str(path.resolve()).lower()
        for protected in _PROTECTED_PERSONAL_FOLDERS:
            if low.endswith(f"\\{protected}") or f"\\{protected}\\" in low:
                return False
        if low in ("c:\\", "c:\\windows", "c:\\windows\\system32", "d:\\"):
            return False
        return "temp" in low or "scratch" in low or "cache" in low

    @staticmethod
    def _get_memory_summary() -> Dict[str, Any]:
        if os.name != "nt":
            return {"total_mb": 0, "available_mb": 0, "percent_used": 0}
        try:
            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            stat = MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                return {
                    "total_mb": round(stat.ullTotalPhys / (1024 * 1024)),
                    "available_mb": round(stat.ullAvailPhys / (1024 * 1024)),
                    "percent_used": int(stat.dwMemoryLoad),
                }
        except Exception:
            pass
        return {"total_mb": 0, "available_mb": 0, "percent_used": 0}

    @staticmethod
    def _get_storage_summary() -> Dict[str, Any]:
        summary: Dict[str, Any] = {}
        for drive in ("C:\\", "D:\\"):
            if os.path.exists(drive):
                try:
                    usage = shutil.disk_usage(drive)
                    free_pct = round((usage.free / usage.total) * 100, 1) if usage.total else 0.0
                    summary[drive[:2]] = {
                        "total_gb": round(usage.total / (1024 ** 3), 1),
                        "free_gb": round(usage.free / (1024 ** 3), 1),
                        "free_percent": free_pct,
                    }
                except Exception:
                    pass
        return summary

    @staticmethod
    def calculate_health_score(issues: List[SmartScanIssue]) -> int:
        score = 100
        for issue in issues:
            if issue.resolved:
                continue
            sev = issue.severity.upper()
            if sev == SEVERITY_CRITICAL:
                score -= 25
            elif sev == SEVERITY_HIGH:
                score -= 15
            elif sev == SEVERITY_MEDIUM:
                score -= 7
            elif sev == SEVERITY_LOW:
                score -= 3
        return max(0, min(100, score))

    def _inspect_startup_items(self, access_notes: Optional[List[str]] = None) -> List[SmartScanIssue]:
        issues: List[SmartScanIssue] = []
        if os.name != "nt" or winreg is None:
            return issues

        hives = [
            (winreg.HKEY_CURRENT_USER, "HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run", True),
            (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run", False),
        ]
        for hive, hive_name, subkey, is_hkcu in hives:
            try:
                with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as key:
                    idx = 0
                    while True:
                        try:
                            name, val, val_type = winreg.EnumValue(key, idx)
                            idx += 1
                            val_str = str(val)
                            low = val_str.lower()
                            if any(tok in low for tok in _SUSPICIOUS_STARTUP_TOKENS):
                                issues.append(
                                    SmartScanIssue(
                                        issue_id=f"START-{uuid.uuid4().hex[:8].upper()}",
                                        title=f"Suspicious Startup Entry: {name}",
                                        category="STARTUP",
                                        severity=SEVERITY_MEDIUM,
                                        location=f"{hive_name}\\{subkey}\\{name}",
                                        explanation=f"Startup command runs from a script or temporary path: {val_str}",
                                        recommendation="Disable this startup entry if you do not recognize it.",
                                        auto_fixable=is_hkcu,
                                        fix_action="DISABLE_HKCU_STARTUP" if is_hkcu else "MANUAL_ONLY",
                                        metadata={
                                            "hive": hive_name,
                                            "subkey": subkey,
                                            "value_name": name,
                                            "value_data": val_str,
                                            "value_type": val_type,
                                        },
                                    )
                                )
                        except OSError as e:
                            if getattr(e, "winerror", None) == 259 or getattr(e, "errno", None) == 259:
                                break
                            if access_notes is not None:
                                access_notes.append(f"Limited access reading {hive_name} startup entries: {e}")
                            break
            except FileNotFoundError:
                continue
            except PermissionError as e:
                if access_notes is not None:
                    access_notes.append(f"Access denied reading {hive_name} startup entries: {e}")
            except OSError as e:
                if access_notes is not None:
                    access_notes.append(f"Could not read {hive_name} startup entries: {e}")
            except Exception as e:
                if access_notes is not None:
                    access_notes.append(f"Could not read {hive_name} startup entries: {e}")
        return issues

    def _read_undo_data(self) -> Dict[str, Any]:
        if not self.undo_path.exists():
            return {"timestamp": time.time(), "entries": []}
        data = json.loads(self.undo_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
            raise ValueError("Invalid startup undo data")
        return data

    def _write_undo_data(self, data: Dict[str, Any]) -> None:
        self.undo_path.parent.mkdir(parents=True, exist_ok=True)
        temp_name = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=self.undo_path.parent,
                prefix=f".{self.undo_path.name}.", suffix=".tmp", delete=False
            ) as temp:
                temp_name = temp.name
                json.dump(data, temp, indent=2)
                temp.flush()
                os.fsync(temp.fileno())
            os.replace(temp_name, self.undo_path)
        finally:
            if temp_name and os.path.exists(temp_name):
                try:
                    os.unlink(temp_name)
                except OSError:
                    pass

    def run_smart_scan(
        self,
        progress_cb: Optional[Callable[[int, str], None]] = None,
        cancel_event: Optional[threading.Event] = None,
        scan_dirs: Optional[List[Path]] = None,
        temp_dirs: Optional[List[Path]] = None,
        include_startup: bool = True,
        include_vuln: bool = True,
    ) -> SmartScanReport:
        """Execute a genuine multi-category Smart Scan across accessible targets."""
        issues: List[SmartScanIssue] = []
        access_notes: List[str] = []
        files_scanned = 0
        junk_files: List[Dict[str, Any]] = []
        junk_bytes = 0
        dup_temp_count = 0
        dup_temp_bytes = 0
        seen_temp_hashes: Dict[tuple, str] = {}

        def report_prog(pct: int, msg: str) -> None:
            if progress_cb:
                progress_cb(pct, msg)

        # 1. Malware & Suspicious File Scan (targeted accessible dirs)
        report_prog(10, "Scanning accessible high-risk directories for malware...")
        if scan_dirs is None:
            default_scan = []
            dl = Path(os.path.expanduser(r"~\Downloads"))
            if dl.exists():
                default_scan.append(dl)
            scan_targets = default_scan
        else:
            scan_targets = [Path(p) for p in scan_dirs]

        for target_dir in scan_targets:
            if cancel_event and cancel_event.is_set():
                break
            if not target_dir.exists():
                access_notes.append(f"Skipped missing directory: {target_dir}")
                continue
            try:
                candidates = [p for p in target_dir.iterdir() if p.is_file()][:120]
                for fpath in candidates:
                    if cancel_event and cancel_event.is_set():
                        break
                    files_scanned += 1
                    res = self.detector.analyze_file(fpath)
                    if res.get("is_threat") or res.get("verdict") in ("THREAT_DETECTED", "SUSPICIOUS"):
                        sev = res.get("severity", SEVERITY_HIGH)
                        issues.append(
                            SmartScanIssue(
                                issue_id=f"MAL-{uuid.uuid4().hex[:8].upper()}",
                                title=f"Threat Detected: {res.get('threat_name', fpath.name)}",
                                category="MALWARE",
                                severity=sev if sev in (SEVERITY_CRITICAL, SEVERITY_HIGH, SEVERITY_MEDIUM, SEVERITY_LOW) else SEVERITY_HIGH,
                                location=str(fpath),
                                explanation=res.get("description", "File matched malware signature or heuristic rules."),
                                recommendation="Quarantine this file immediately into the encrypted vault.",
                                auto_fixable=self.quarantine_mgr is not None,
                                fix_action="QUARANTINE_FILE" if self.quarantine_mgr is not None else "MANUAL_ONLY",
                                metadata={"file_path": str(fpath), "threat_name": res.get("threat_name", fpath.name), "threat_info": res},
                            )
                        )
            except PermissionError:
                access_notes.append(f"Permission denied accessing {target_dir}")
            except Exception as e:
                access_notes.append(f"Could not scan {target_dir}: {e}")

        # 2. Temporary & Junk File Inspection
        if not (cancel_event and cancel_event.is_set()):
            report_prog(40, "Analyzing temporary and safely removable junk files...")
            if temp_dirs is None:
                env_temp = Path(os.environ.get("TEMP", ""))
                candidate_temps = [p for p in (env_temp, DATA_DIR / "crypto_test_scratch") if str(p)]
            else:
                candidate_temps = [Path(p) for p in temp_dirs]

            for tdir in candidate_temps:
                if not tdir.exists() or not self._is_safe_temp_dir(tdir):
                    continue
                try:
                    for item in list(tdir.iterdir())[:250]:
                        if item.is_file() and item.suffix.lower() in (".tmp", ".bak", ".log", ".old", ".cache") or (
                            item.is_file() and item.name.startswith("~")
                        ):
                            try:
                                sz = item.stat().st_size
                                junk_bytes += sz
                                junk_files.append({"path": str(item), "size": sz})
                                if 0 < sz <= 10 * 1024 * 1024:
                                    with open(item, "rb") as tf:
                                        sig = (sz, hashlib.sha256(tf.read(65536)).hexdigest())
                                    if sig in seen_temp_hashes:
                                        dup_temp_count += 1
                                        dup_temp_bytes += sz
                                    else:
                                        seen_temp_hashes[sig] = str(item)
                            except Exception:
                                pass
                except PermissionError:
                    access_notes.append(f"Limited access to temp folder: {tdir}")

            if junk_files:
                mb = round(junk_bytes / (1024 * 1024), 2)
                issues.append(
                    SmartScanIssue(
                        issue_id=f"JUNK-{uuid.uuid4().hex[:8].upper()}",
                        title=f"Removable Temporary & Junk Files ({len(junk_files)} files)",
                        category="JUNK_TEMP",
                        severity=SEVERITY_LOW,
                        location=", ".join(str(p) for p in candidate_temps[:2]),
                        explanation=f"Found {len(junk_files)} temporary files occupying {mb} MB ({junk_bytes} bytes). Personal documents and media are never included.",
                        recommendation="Clean safely removable temporary files with Rocket Boost.",
                        auto_fixable=True,
                        reclaimable_bytes=junk_bytes,
                        fix_action="CLEAN_TEMP",
                        metadata={"files": junk_files},
                    )
                )

        # 3. Startup Items Inspection
        if include_startup and not (cancel_event and cancel_event.is_set()):
            report_prog(65, "Auditing Windows startup applications...")
            issues.extend(self._inspect_startup_items(access_notes))

        # 4. Windows Security Vulnerability Audit
        if include_vuln and not (cancel_event and cancel_event.is_set()):
            report_prog(80, "Checking Windows security posture & vulnerabilities...")
            try:
                vuln_res = self.vuln_auditor.run_full_audit()
                for chk in vuln_res.get("checks", []):
                    if chk.get("status") in ("VULNERABLE", "WARNING"):
                        issues.append(
                            SmartScanIssue(
                                issue_id=f"VULN-{uuid.uuid4().hex[:8].upper()}",
                                title=chk.get("name", "Security Configuration Issue"),
                                category="VULNERABILITY",
                                severity=chk.get("severity", SEVERITY_MEDIUM),
                                location="Windows OS Security Policy",
                                explanation=chk.get("description", "Security setting requires attention."),
                                recommendation=chk.get("recommendation", "Review Windows Security settings."),
                                auto_fixable=False,
                                fix_action="MANUAL_ONLY",
                            )
                        )
            except Exception as e:
                access_notes.append(f"Vulnerability audit note: {e}")

        # 5. Storage & Memory Telemetry
        report_prog(92, "Checking storage and memory health...")
        storage = self._get_storage_summary()
        memory = self._get_memory_summary()
        for drv, info in storage.items():
            if info.get("free_percent", 100.0) < 10.0:
                issues.append(
                    SmartScanIssue(
                        issue_id=f"STOR-{drv[0]}",
                        title=f"Low Disk Space on {drv}",
                        category="STORAGE",
                        severity=SEVERITY_MEDIUM,
                        location=drv,
                        explanation=f"Only {info['free_gb']} GB ({info['free_percent']}%) free space remaining.",
                        recommendation="Free up temporary files or uninstall unused applications.",
                        auto_fixable=False,
                        fix_action="MANUAL_ONLY",
                    )
                )

        if memory.get("percent_used", 0) >= 88:
            issues.append(
                SmartScanIssue(
                    issue_id="MEM-HIGH-USAGE",
                    title=f"High Memory Usage ({memory['percent_used']}%)",
                    category="PERFORMANCE",
                    severity=SEVERITY_LOW,
                    location="System RAM",
                    explanation=f"Available RAM is {memory.get('available_mb', 0)} MB of {memory.get('total_mb', 0)} MB.",
                    recommendation="Close unused browser tabs or background apps; BI Antivirus will never terminate system processes automatically.",
                    auto_fixable=False,
                    fix_action="MANUAL_ONLY",
                )
            )

        cancelled = bool(cancel_event and cancel_event.is_set())
        score = self.calculate_health_score(issues)
        status_label = "OPTIMAL" if score >= 85 else ("ATTENTION NEEDED" if score >= 60 else "AT RISK")
        report_prog(100, "Smart Scan complete." if not cancelled else "Smart Scan cancelled by user.")

        return SmartScanReport(
            scan_id=f"SMART-{uuid.uuid4().hex[:8].upper()}",
            timestamp=time.time(),
            health_score=score,
            status_label=status_label,
            issues=issues,
            junk_files_count=len(junk_files),
            junk_bytes=junk_bytes,
            files_scanned=files_scanned,
            storage_summary=storage,
            memory_summary=memory,
            access_notes=access_notes,
            cancelled=cancelled,
            duplicate_temp_count=dup_temp_count,
            duplicate_temp_bytes=dup_temp_bytes,
        )

    @staticmethod
    def preview_boost_plan(issues: List[SmartScanIssue]) -> Dict[str, Any]:
        """Summarize exact changes and expected storage recovery prior to user confirmation."""
        fixable = [i for i in issues if i.auto_fixable and not i.resolved]
        reclaim_bytes = sum(i.reclaimable_bytes for i in fixable)
        actions = [f"• {i.title} ({i.fix_action})" for i in fixable]
        return {
            "fixable_count": len(fixable),
            "expected_reclaim_bytes": reclaim_bytes,
            "expected_reclaim_mb": round(reclaim_bytes / (1024 * 1024), 2),
            "actions": actions,
        }

    def apply_rocket_boost(
        self,
        issues: List[SmartScanIssue],
        confirmed: bool = False,
        progress_cb: Optional[Callable[[int, str], None]] = None,
    ) -> Dict[str, Any]:
        """Apply safe, confirmed remediations and return detailed outcome + undo availability."""
        if not confirmed:
            raise ValueError("Explicit user confirmation is required before running Rocket Boost.")

        fixable = [i for i in issues if i.auto_fixable and not i.resolved]
        fixed_count = 0
        bytes_recovered = 0
        details: List[str] = []
        undo_entries: List[Dict[str, Any]] = []

        total = max(1, len(fixable))
        for idx, issue in enumerate(fixable, start=1):
            if progress_cb:
                progress_cb(int((idx / total) * 90), f"Applying safe fix: {issue.title}")

            if issue.fix_action == "CLEAN_TEMP":
                deleted_files = 0
                for fmeta in issue.metadata.get("files", []):
                    fpath = Path(fmeta["path"])
                    if fpath.exists() and self._is_safe_temp_dir(fpath.parent):
                        try:
                            sz = fpath.stat().st_size
                            fpath.unlink()
                            deleted_files += 1
                            bytes_recovered += sz
                        except Exception:
                            pass
                issue.resolved = True
                issue.resolution_note = f"Removed {deleted_files} temporary files ({bytes_recovered} bytes)."
                fixed_count += 1
                details.append(issue.resolution_note)

            elif issue.fix_action == "DISABLE_HKCU_STARTUP" and os.name == "nt" and winreg is not None:
                meta = issue.metadata
                try:
                    with winreg.OpenKey(
                        winreg.HKEY_CURRENT_USER, meta["subkey"], 0,
                        winreg.KEY_QUERY_VALUE | winreg.KEY_SET_VALUE
                    ) as key:
                        current_value, current_type = winreg.QueryValueEx(key, meta["value_name"])
                        if str(current_value) != str(meta["value_data"]) or int(current_type) != int(meta["value_type"]):
                            issue.resolution_note = "Startup entry changed after the scan; it was left unchanged."
                            details.append(issue.resolution_note)
                            continue

                        entry = {
                        "type": "HKCU_STARTUP",
                        "subkey": meta["subkey"],
                        "value_name": meta["value_name"],
                        "value_data": meta["value_data"],
                        "value_type": meta["value_type"],
                        }
                        # Persist undo data before mutating the registry so a crash cannot
                        # leave a disabled startup entry without a recovery record.
                        undo_data = self._read_undo_data()
                        if not any(
                            e.get("type") == entry["type"]
                            and e.get("subkey") == entry["subkey"]
                            and e.get("value_name") == entry["value_name"]
                            for e in undo_data["entries"] if isinstance(e, dict)
                        ):
                            undo_data["entries"].append(entry)
                            self._write_undo_data(undo_data)
                        winreg.DeleteValue(key, meta["value_name"])
                    undo_entries.append(entry)
                    issue.resolved = True
                    issue.resolution_note = f"Disabled HKCU startup entry '{meta['value_name']}' (reversible via Undo)."
                    fixed_count += 1
                    details.append(issue.resolution_note)
                except Exception as e:
                    issue.resolution_note = f"Could not disable startup entry: {e}"
                    details.append(issue.resolution_note)

            elif issue.fix_action == "QUARANTINE_FILE" and self.quarantine_mgr is not None:
                fpath = Path(issue.metadata["file_path"])
                if fpath.exists():
                    t_info = issue.metadata.get("threat_info") or {"threat_name": issue.metadata.get("threat_name", "SmartScanThreat"), "severity": issue.severity}
                    q_res = self.quarantine_mgr.quarantine_file(fpath, t_info)
                    if isinstance(q_res, dict) and q_res.get("success"):
                        issue.resolved = True
                        issue.resolution_note = f"Quarantined {fpath.name} into encrypted vault."
                        fixed_count += 1
                    else:
                        err = q_res.get("error", str(q_res)) if isinstance(q_res, dict) else str(q_res)
                        issue.resolution_note = f"Quarantine failed: {err}"
                    details.append(issue.resolution_note)

        if progress_cb:
            progress_cb(100, "Rocket Boost complete.")

        remaining = [i for i in issues if not i.resolved]
        new_score = self.calculate_health_score(issues)
        all_fixes_succeeded = all(issue.resolved for issue in fixable)
        return {
            "success": all_fixes_succeeded,
            "failed_count": sum(1 for issue in fixable if not issue.resolved),
            "fixed_count": fixed_count,
            "bytes_recovered": bytes_recovered,
            "mb_recovered": round(bytes_recovered / (1024 * 1024), 2),
            "remaining_count": len(remaining),
            "new_health_score": new_score,
            "undo_available": bool(undo_entries) or self.undo_path.exists(),
            "details": details,
        }

    def restore_last_boost(self) -> Dict[str, Any]:
        """Restore reversible HKCU startup entries backed up during the last Rocket Boost."""
        if not self.undo_path.exists():
            return {"success": False, "restored_count": 0, "message": "No reversible Rocket Boost backup found."}
        try:
            data = self._read_undo_data()
        except Exception as e:
            return {"success": False, "restored_count": 0, "message": f"Failed reading undo backup: {e}"}

        restored = 0
        remaining = []
        errors = []
        if os.name == "nt" and winreg is not None:
            for entry in data.get("entries", []):
                if not isinstance(entry, dict) or entry.get("type") != "HKCU_STARTUP":
                    remaining.append(entry)
                    continue
                created_run_key = False
                try:
                    try:
                        key_cm = winreg.OpenKey(
                            winreg.HKEY_CURRENT_USER, entry["subkey"], 0,
                            winreg.KEY_QUERY_VALUE | winreg.KEY_SET_VALUE
                        )
                    except FileNotFoundError:
                        key_cm = winreg.CreateKeyEx(
                            winreg.HKEY_CURRENT_USER, entry["subkey"], 0, winreg.KEY_SET_VALUE
                        )
                        created_run_key = True
                    with key_cm as key:
                        try:
                            current_value, current_type = winreg.QueryValueEx(key, entry["value_name"])
                        except FileNotFoundError:
                            current_value = current_type = None
                        if current_value is not None:
                            if str(current_value) == str(entry["value_data"]) and int(current_type) == int(entry["value_type"]):
                                # The original value is already present; treat this as an idempotent restore.
                                restored += 1
                            else:
                                errors.append(f"{entry.get('value_name')}: current value differs; left unchanged")
                                remaining.append(entry)
                            continue
                        winreg.SetValueEx(
                            key, entry["value_name"], 0,
                            int(entry["value_type"]), entry["value_data"]
                        )
                        restored += 1
                except Exception as e:
                    if created_run_key:
                        try:
                            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, entry["subkey"], 0, winreg.KEY_QUERY_VALUE) as key:
                                subkeys, values, _stamp = winreg.QueryInfoKey(key)
                            if subkeys == 0 and values == 0:
                                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, entry["subkey"])
                        except Exception:
                            pass
                    errors.append(f"{entry.get('value_name', 'startup entry')}: {e}")
                    remaining.append(entry)
        else:
            remaining = list(data.get("entries", []))
            errors.append("Windows registry access is unavailable; the undo backup was retained")

        backup_cleanup_error = None
        if remaining:
            data["entries"] = remaining
            try:
                self._write_undo_data(data)
            except Exception as e:
                errors.append(f"Could not update undo backup: {e}")
        else:
            try:
                self.undo_path.unlink(missing_ok=True)
            except OSError as e:
                backup_cleanup_error = f"Could not remove completed undo backup: {e}"
                errors.append(backup_cleanup_error)
        return {
            "success": not remaining and restored > 0 and backup_cleanup_error is None,
            "restored_count": restored,
            "message": (
                f"Restored or confirmed {restored} startup item(s)."
                if not remaining and restored > 0 and backup_cleanup_error is None
                else "; ".join(errors) if errors else "Nothing could be restored."
            ),
        }
