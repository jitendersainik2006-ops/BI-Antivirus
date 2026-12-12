"""
BI Antivirus - Multi-Threaded File Scanner
Supports Quick Scan, Full Scan, and Custom Folder/File Scans.
Implements streaming inspection, exclusions, cancellation, and live progress reporting.
Safely catches locked or inaccessible files without interrupting the scan.
"""

import os
import sys
import time
import uuid
import threading
from pathlib import Path
from typing import List, Dict, Any, Optional, Callable, Set
from concurrent.futures import ThreadPoolExecutor

from bi_antivirus.config import (
    PROJECT_ROOT,
    SCAN_TYPE_QUICK,
    SCAN_TYPE_FULL,
    SCAN_TYPE_CUSTOM,
    SCAN_TYPE_DEEP,
    load_settings,
)
from bi_antivirus.core.detector import ThreatDetector
from bi_antivirus.database.signatures import SignatureDatabase
from bi_antivirus.database.history import HistoryDatabase


class FileScanner:
    """Orchestrates file discovery, multi-threaded scanning, and threat reporting."""

    def __init__(
        self,
        detector: Optional[ThreatDetector] = None,
        history_db: Optional[HistoryDatabase] = None,
        settings: Optional[Dict[str, Any]] = None,
    ):
        self.detector = detector or ThreatDetector()
        self.history_db = history_db or HistoryDatabase()
        self.settings = settings or load_settings()

        self.is_scanning = False
        self.is_paused = False
        self._cancel_requested = False

        # Live Scan State
        self.current_session_id = ""
        self.scan_type = SCAN_TYPE_QUICK
        self.files_scanned = 0
        self.threats_found: List[Dict[str, Any]] = []
        self.current_file = ""
        self.start_time = 0.0
        self.end_time = 0.0
        self.total_bytes_scanned = 0
        self.skipped_files_count = 0
        self.archives_inspected = 0
        self.cached_hits = 0
        self._file_scan_cache: Dict[str, Any] = {}  # path -> (size, mtime_ns, db_version)
        # Optional app-side pacing set by the Performance Center (milliseconds per file).
        self.resource_throttle_ms = 0

        # Progress Callback: fn(progress_dict)
        self.progress_callback: Optional[Callable[[Dict[str, Any]], None]] = None

    def cancel_scan(self) -> None:
        """Signal scanner to safely stop current scan."""
        self._cancel_requested = True
        self.is_paused = False

    def pause_scan(self) -> None:
        """Pause active scan."""
        self.is_paused = True

    def resume_scan(self) -> None:
        """Resume paused scan."""
        self.is_paused = False

    def _notify_progress(self) -> None:
        if self.progress_callback:
            elapsed = time.time() - self.start_time if self.start_time > 0 else 0
            rate = round(self.files_scanned / max(elapsed, 0.1), 1)
            try:
                self.progress_callback({
                    "session_id": self.current_session_id,
                    "scan_type": self.scan_type,
                    "files_scanned": self.files_scanned,
                    "threats_count": len(self.threats_found),
                    "skipped_files": self.skipped_files_count,
                    "archives_inspected": self.archives_inspected,
                    "cached_hits": self.cached_hits,
                    "current_file": self.current_file,
                    "elapsed_seconds": round(elapsed, 1),
                    "scan_rate_fps": rate,
                    "total_bytes": self.total_bytes_scanned,
                    "is_scanning": self.is_scanning,
                    "is_paused": self.is_paused,
                })
            except Exception:
                pass

    def _is_excluded(self, file_path: Path, exclusions_paths: List[str], exclusions_exts: List[str]) -> bool:
        """Check whether the path or extension is on the exclusion list using path-boundary matching."""
        ext = file_path.suffix.lower()
        norm_exts = {e.lower() if e.startswith(".") else f".{e.lower()}" for e in exclusions_exts if e}
        if ext in norm_exts:
            return True

        try:
            norm_file = os.path.normcase(os.path.abspath(str(file_path)))
        except Exception:
            norm_file = str(file_path).lower()

        file_parts_lower = [part.lower() for part in Path(norm_file).parts]

        for excl in exclusions_paths:
            if not excl:
                continue
            excl_clean = excl.strip().rstrip("\\/")
            if not excl_clean:
                continue
            # Bare folder/file name (e.g. "fixtures", "node_modules"): match exact path component only,
            # so "test" matches ".../test/a.txt" but never ".../testing/a.txt".
            if "\\" not in excl_clean and "/" not in excl_clean and ":" not in excl_clean:
                if excl_clean.lower() in file_parts_lower:
                    return True
                continue
            try:
                norm_excl = os.path.normcase(os.path.abspath(excl_clean)).rstrip("\\/")
                if norm_file == norm_excl or norm_file.startswith(norm_excl + os.sep):
                    return True
            except Exception:
                if excl_clean.lower() in norm_file:
                    return True

        return False

    def get_quick_scan_targets(self) -> List[Path]:
        """Collect critical security hotspot directories and files for Quick Scan."""
        targets: List[Path] = []

        # User Profile Hotspots
        user_home = Path(os.path.expanduser("~"))
        hotspots = [
            user_home / "Downloads",
            user_home / "Desktop",
            user_home / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup",
            user_home / "AppData" / "Local" / "Temp",
        ]

        # System Temp
        sys_temp = os.environ.get("TEMP") or os.environ.get("TMP")
        if sys_temp:
            hotspots.append(Path(sys_temp))

        # ProgramData Startup
        prog_data = os.environ.get("PROGRAMDATA")
        if prog_data:
            hotspots.append(Path(prog_data) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup")

        for p in hotspots:
            if p.exists() and p.is_dir():
                targets.append(p)

        # Include workspace test directory for immediate verification
        workspace_test = PROJECT_ROOT / "bi_antivirus" / "tests" / "fixtures"
        if workspace_test.exists():
            targets.append(workspace_test)

        return targets

    def get_accessible_fixed_drives(self) -> List[Path]:
        """Safely enumerate accessible fixed local drives on Windows (DRIVE_FIXED = 3)."""
        drives: List[Path] = []
        if os.name == "nt":
            try:
                import ctypes
                bitmask = ctypes.windll.kernel32.GetLogicalDrives()
                for idx in range(26):
                    if bitmask & (1 << idx):
                        letter = chr(65 + idx)
                        root_str = f"{letter}:\\"
                        dtype = ctypes.windll.kernel32.GetDriveTypeW(root_str)
                        if dtype == 3:  # DRIVE_FIXED
                            p = Path(root_str)
                            if p.exists():
                                drives.append(p)
            except Exception:
                pass
        if not drives:
            sys_drive = os.environ.get("SystemDrive", "C:") + "\\"
            if Path(sys_drive).exists():
                drives.append(Path(sys_drive))
        return drives

    def get_system_scan_targets(self) -> List[Path]:
        """Collect comprehensive System Scan targets: user libraries, ProgramData, Windows Temp, and fixed-drive hotspots."""
        targets: List[Path] = []
        seen: Set[str] = set()

        def _add(p: Path) -> None:
            key = str(p).lower()
            if p.exists() and key not in seen:
                seen.add(key)
                targets.append(p)

        user_home = Path(os.path.expanduser("~"))
        if user_home.exists():
            for sub in ["Documents", "Downloads", "Desktop", "Pictures", "AppData\\Local\\Temp"]:
                _add(user_home / sub)
            _add(user_home / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup")

        prog_data = os.environ.get("PROGRAMDATA")
        if prog_data:
            _add(Path(prog_data) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup")

        win_dir = Path(os.environ.get("SystemRoot", r"C:\Windows"))
        _add(win_dir / "Temp")

        # Enumerate accessible fixed drives and include top-level non-OS directories/files
        for drv in self.get_accessible_fixed_drives():
            try:
                for entry in drv.iterdir():
                    name_low = entry.name.lower()
                    if name_low in ("windows", "$recycle.bin", "system volume information", "program files", "program files (x86)", "recovery"):
                        continue
                    if entry.is_file():
                        _add(entry)
            except (PermissionError, OSError):
                continue

        if PROJECT_ROOT.exists():
            _add(PROJECT_ROOT)

        return targets

    def scan_path(
        self,
        target_path: Path,
        scan_type: str = SCAN_TYPE_CUSTOM,
        progress_cb: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> Dict[str, Any]:
        """
        Execute scan on a specific file or folder.
        """
        target = Path(target_path)
        if not target.exists():
            return {
                "session_id": f"SCAN-{time.strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:4]}",
                "scan_type": scan_type,
                "status": "INVALID_PATH",
                "error": f"Target path does not exist or is inaccessible: {target}",
                "duration_seconds": 0.0,
                "files_scanned": 0,
                "total_examined": 0,
                "threats_count": 0,
                "threats": [],
                "bytes_scanned": 0,
                "skipped_files": 0,
                "inaccessible_files": 1,
                "unsupported_files": 0,
                "suspicious_files": 0,
                "confirmed_detections": 0,
            }
        return self._run_scan_pipeline([target], scan_type=scan_type, progress_cb=progress_cb)

    def scan_custom(
        self,
        target_path: Path,
        progress_cb: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> Dict[str, Any]:
        """
        Execute scan on a custom folder or file path.
        """
        return self.scan_path(target_path, scan_type=SCAN_TYPE_CUSTOM, progress_cb=progress_cb)

    def scan_quick(
        self,
        progress_cb: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> Dict[str, Any]:
        """Execute fast Quick Scan of critical Windows hotspots."""
        targets = self.get_quick_scan_targets()
        return self._run_scan_pipeline(targets, scan_type=SCAN_TYPE_QUICK, progress_cb=progress_cb)

    def scan_full(
        self,
        progress_cb: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> Dict[str, Any]:
        """Execute comprehensive System Scan across user directories, Windows/ProgramData hotspots, and fixed drives."""
        targets = self.get_system_scan_targets()
        return self._run_scan_pipeline(targets, scan_type=SCAN_TYPE_FULL, progress_cb=progress_cb)

    def scan_deep(
        self,
        progress_cb: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> Dict[str, Any]:
        """
        Execute Premium Deep Scan.
        Deep recursive inspection across user libraries, startup locations,
        and system binaries with full heuristic analysis and PE structure profiling.
        """
        targets = []
        user_home = Path(os.path.expanduser("~"))
        if user_home.exists():
            for folder in ["Documents", "Downloads", "Desktop", "Pictures", "Videos", "Music"]:
                p = user_home / folder
                if p.exists():
                    targets.append(p)
            targets.append(user_home / "AppData" / "Local" / "Temp")
            targets.append(user_home / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup")

        if PROJECT_ROOT.exists():
            targets.append(PROJECT_ROOT)

        win_temp = Path(r"C:\Windows\Temp")
        if win_temp.exists():
            targets.append(win_temp)

        return self._run_scan_pipeline(targets, scan_type=SCAN_TYPE_DEEP, progress_cb=progress_cb)

    def _run_scan_pipeline(
        self,
        targets: List[Path],
        scan_type: str,
        progress_cb: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> Dict[str, Any]:
        """Core multi-threaded scan execution pipeline."""
        self.is_scanning = True
        self.is_paused = False
        self._cancel_requested = False
        if not self.current_session_id:
            self.current_session_id = f"SCAN-{time.strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:4]}"
        self.scan_type = scan_type
        self.files_scanned = 0
        self.threats_found = []
        self.skipped_files_count = 0
        self.inaccessible_files_count = 0
        self.unsupported_files_count = 0
        self.suspicious_files_count = 0
        self.confirmed_detections_count = 0
        self.total_bytes_scanned = 0
        self.archives_inspected = 0
        self.cached_hits = 0
        self.start_time = time.time()
        self.progress_callback = progress_cb

        # Load exclusions and archive / cache options
        settings = load_settings()
        excl_paths = [str(p).lower() for p in settings.get("exclusions_paths", [])]
        excl_exts = [e.lower() for e in settings.get("exclusions_extensions", [])]
        max_file_size = settings.get("max_file_size_scan_mb", 150) * 1024 * 1024
        scan_archives = bool(settings.get("scan_archive_contents", True))
        db_version = str(self.detector.sig_db.get_stats().get("version", "1"))

        all_file_paths: List[Path] = []

        # Discover all target files
        for target in targets:
            target = Path(target)
            if not target.exists():
                continue
            if target.is_file():
                all_file_paths.append(target)
            elif target.is_dir():
                try:
                    for root, dirs, files in os.walk(target):
                        if self._cancel_requested:
                            break
                        # Prune hidden or system volume dirs
                        dirs[:] = [d for d in dirs if not d.startswith("$") and d.lower() != "system volume information"]
                        for f in files:
                            file_p = Path(root) / f
                            if not self._is_excluded(file_p, excl_paths, excl_exts):
                                all_file_paths.append(file_p)
                except Exception:
                    pass

        # Scan files sequentially or in bounded pool
        for file_path in all_file_paths:
            if self._cancel_requested:
                break

            throttle_ms = max(0, min(int(self.resource_throttle_ms), 1000))
            if throttle_ms:
                time.sleep(throttle_ms / 1000.0)

            while self.is_paused and not self._cancel_requested:
                time.sleep(0.2)

            self.current_file = str(file_path)
            self._notify_progress()

            try:
                # Check size limit
                st = file_path.stat()
                if st.st_size > max_file_size:
                    self.skipped_files_count += 1
                    continue

                # Duplicate scan avoidance for unchanged clean files under same signature DB version
                cache_key = str(file_path)
                cache_sig = (st.st_size, getattr(st, "st_mtime_ns", int(st.st_mtime)), db_version)
                if self._file_scan_cache.get(cache_key) == cache_sig:
                    self.cached_hits += 1
                    self.files_scanned += 1
                    self.total_bytes_scanned += st.st_size
                    continue

                # Run Threat Detection
                result = self.detector.analyze_file(file_path)
                if (
                    not result.get("is_threat")
                    and scan_archives
                    and file_path.suffix.lower() == ".zip"
                    and st.st_size <= 25 * 1024 * 1024
                ):
                    self.archives_inspected += 1
                    arch_res = self.detector.analyze_archive_file(file_path)
                    if arch_res and arch_res.get("is_threat"):
                        result = arch_res

                self.files_scanned += 1
                self.total_bytes_scanned += st.st_size

                if not result.get("is_threat") and not result.get("error"):
                    self._file_scan_cache[cache_key] = cache_sig
                else:
                    self._file_scan_cache.pop(cache_key, None)

                if result.get("is_threat"):
                    self.threats_found.append(result)
                    method = str(result.get("detection_method", ""))
                    sev = str(result.get("severity", ""))
                    if "SIG:" in method or sev == "CRITICAL":
                        self.confirmed_detections_count += 1
                    else:
                        self.suspicious_files_count += 1

                    # Record in History Database
                    self.history_db.record_threat(
                        session_id=self.current_session_id,
                        file_path=result["file_path"],
                        file_hash=result.get("file_hash", ""),
                        file_size=result.get("file_size", 0),
                        threat_name=result.get("threat_name", "Unknown Threat"),
                        threat_family=result.get("threat_family", "Generic"),
                        severity=result.get("severity", "HIGH"),
                        action_taken="FLAGGED",
                        details=result.get("description", ""),
                    )

            except (PermissionError, FileNotFoundError, OSError):
                self.skipped_files_count += 1
                self.inaccessible_files_count += 1
                continue
            except Exception:
                self.skipped_files_count += 1
                continue

            # Periodically notify UI
            if self.files_scanned % 5 == 0 or self.threats_found:
                self._notify_progress()

        self.end_time = time.time()
        duration = round(self.end_time - self.start_time, 2)
        status = "CANCELLED" if self._cancel_requested else "COMPLETED"

        # Record scan session summary
        target_summary = str(targets[0]) if targets else "Multiple Locations"
        self.history_db.record_scan_session(
            session_id=self.current_session_id,
            scan_type=self.scan_type,
            target_path=target_summary,
            files_scanned=self.files_scanned,
            threats_found=len(self.threats_found),
            duration_seconds=duration,
            status=status,
        )

        self.is_scanning = False
        self._notify_progress()

        return {
            "session_id": self.current_session_id,
            "scan_type": self.scan_type,
            "status": status,
            "duration_seconds": duration,
            "files_scanned": self.files_scanned,
            "total_examined": len(all_file_paths),
            "threats_count": len(self.threats_found),
            "threats": self.threats_found,
            "bytes_scanned": self.total_bytes_scanned,
            "skipped_files": self.skipped_files_count,
            "inaccessible_files": self.inaccessible_files_count,
            "unsupported_files": self.unsupported_files_count,
            "suspicious_files": self.suspicious_files_count,
            "confirmed_detections": self.confirmed_detections_count,
            "archives_inspected": self.archives_inspected,
            "cached_hits": self.cached_hits,
        }
