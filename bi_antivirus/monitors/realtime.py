"""
BI Antivirus - Real-Time Filesystem Guard
Monitors critical folders (Downloads, Desktop, Temp, custom paths) in background.
Intercepts newly created or modified files, evaluates threats via ThreatDetector,
and triggers instant alerts and quarantine isolation without blocking the OS.
"""

import os
import time
import threading
import logging
from pathlib import Path
from typing import List, Dict, Any, Optional, Callable, Set

from bi_antivirus.config import (
    load_settings,
    DATA_DIR,
    LOGS_DIR,
    QUARANTINE_DIR,
    QUARANTINE_VAULT_DIR,
    PROJECT_ROOT,
)
from bi_antivirus.core.detector import ThreatDetector
from bi_antivirus.core.quarantine import QuarantineManager
import hashlib
from bi_antivirus.database.history import HistoryDatabase
from bi_antivirus.core.ml_engine import LocalMLEngine

logger = logging.getLogger("bi_antivirus.realtime")


class ProtectionState:
    STOPPED = "STOPPED"
    RUNNING = "RUNNING"
    PAUSED = "PAUSED"


class FileReputationCache:
    """
    In-memory LRU cache for file hashes and safe reputation status.
    Avoids redundant expensive disk I/O and static analysis on repeated access
    to known-clean or previously audited files.
    """

    def __init__(self, max_entries: int = 5000, ttl_seconds: float = 3600.0):
        self.max_entries = max_entries
        self.ttl_seconds = ttl_seconds
        self._cache: Dict[str, Tuple[str, float]] = {}  # sha256 -> (reputation, timestamp)
        self._lock = threading.Lock()
        self.hits = 0
        self.misses = 0

    def get_reputation(self, sha256: str) -> Optional[str]:
        """Look up reputation for a given SHA-256 hash if within TTL."""
        if not sha256:
            return None
        now = time.time()
        with self._lock:
            entry = self._cache.get(sha256)
            if not entry:
                self.misses += 1
                return None
            rep, ts = entry
            if now - ts > self.ttl_seconds:
                del self._cache[sha256]
                self.misses += 1
                return None
            self.hits += 1
            return rep

    def set_reputation(self, sha256: str, reputation: str) -> None:
        """Store or update reputation for a hash."""
        if not sha256:
            return
        now = time.time()
        with self._lock:
            if len(self._cache) >= self.max_entries and sha256 not in self._cache:
                oldest_key = min(self._cache.keys(), key=lambda k: self._cache[k][1])
                del self._cache[oldest_key]
            self._cache[sha256] = (reputation, now)

    def clear(self) -> None:
        with self._lock:
            self._cache.clear()
            self.hits = 0
            self.misses = 0

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            total = self.hits + self.misses
            ratio = round((self.hits / total) * 100, 2) if total > 0 else 0.0
            return {
                "entries": len(self._cache),
                "hits": self.hits,
                "misses": self.misses,
                "hit_ratio_percent": ratio,
            }


class RealTimeGuard:
    """
    Background filesystem sentinel monitoring critical folders for threat activity.
    Features:
    - Event Debouncing: Buffers rapid successive writes to ensure complete file writes before analysis.
    - Priority Scanning: High-priority queue for volatile ingress directories (%TEMP%, Downloads).
    - Safe File Reputation: LRU hash cache bypassing repeat analysis of verified benign files.
    - Protection State Lifecycle: RUNNING, PAUSED, and STOPPED states with health monitoring.
    - Self-Event Suppression: Suppresses internal file I/O from logs, quarantine, and database writes.
    - Local ML Static Classification: Leverages on-device ML model on dropped Windows PE binaries.
    """

    def __init__(
        self,
        detector: Optional[ThreatDetector] = None,
        quarantine_mgr: Optional[QuarantineManager] = None,
        history_db: Optional[HistoryDatabase] = None,
        ml_engine: Optional[LocalMLEngine] = None,
        on_threat_detected: Optional[Callable[[Dict[str, Any]], None]] = None,
        debounce_window: float = 0.35,
    ):
        self.detector = detector or ThreatDetector()
        self.quarantine_mgr = quarantine_mgr or QuarantineManager()
        self.history_db = history_db or HistoryDatabase()
        self.ml_engine = ml_engine or LocalMLEngine()
        self.on_threat_detected = on_threat_detected
        self.debounce_window = debounce_window

        self.is_running = False
        self.state = ProtectionState.STOPPED
        self.start_time: float = 0.0
        self.last_scan_time: float = 0.0
        self.error_count: int = 0
        self.reputation_cache = FileReputationCache()

        self._stop_event = threading.Event()
        self._worker_thread: Optional[threading.Thread] = None
        self._known_file_states: Dict[str, float] = {}  # filepath -> mtime
        self.monitored_paths: List[Path] = []
        self.priority_paths: List[Path] = []
        self._processed_hashes: Set[str] = set()

        # Debounce tracking: filepath -> (first_seen, last_seen, last_size)
        self._debounce_queue: Dict[str, Tuple[float, float, int]] = {}
        self._lock = threading.Lock()

        # Telemetry metrics
        self.events_processed = 0
        self.threats_detected = 0
        self.suppressed_self_events = 0
        self.last_error: Optional[str] = None
        self.inaccessible_paths: List[str] = []
        self._watcher_threads: List[threading.Thread] = []
        self.win32_watchers_active: int = 0

        # Self-event suppression prefixes
        self._suppressed_prefixes = [
            DATA_DIR.resolve(),
            LOGS_DIR.resolve(),
            QUARANTINE_DIR.resolve(),
            QUARANTINE_VAULT_DIR.resolve(),
            (PROJECT_ROOT / ".git").resolve(),
        ]

    def _is_self_event(self, path: Path) -> bool:
        """Check if file event is generated internally by BI Antivirus."""
        try:
            resolved = path.resolve()
            res_str = str(resolved).lower()
            for prefix in self._suppressed_prefixes:
                if res_str.startswith(str(prefix).lower()):
                    return True
        except Exception:
            pass
        return False

    def update_monitored_paths(self) -> None:
        """Refresh directories to watch from settings and identify priority tiers."""
        settings = load_settings()
        paths = []
        prio = []

        # Standard system ingress paths
        user_home = Path.home()
        standard_ingress = [
            user_home / "Downloads",
            Path(os.environ.get("TEMP", r"C:\Windows\Temp")),
            user_home / "AppData" / "Local" / "Temp",
        ]

        raw_dirs = settings.get("monitored_directories", [])
        for p in raw_dirs:
            try:
                path_obj = Path(p).resolve()
                if path_obj.exists() and path_obj.is_dir() and not self._is_self_event(path_obj):
                    paths.append(path_obj)
            except Exception:
                pass

        # Identify priority paths (%TEMP% and Downloads)
        for p in paths:
            p_str = str(p).lower()
            if "download" in p_str or "temp" in p_str:
                prio.append(p)

        self.monitored_paths = paths
        self.priority_paths = prio

    def start(self) -> bool:
        """Start background real-time guard thread."""
        if self.is_running:
            return True

        self.update_monitored_paths()
        self._stop_event.clear()
        self.is_running = True
        self.state = ProtectionState.RUNNING
        self.start_time = time.time()

        # Initial baseline snapshot of directory files
        self._build_baseline()

        self._worker_thread = threading.Thread(target=self._monitor_loop, daemon=True, name="BI-RealTimeGuard")
        self._worker_thread.start()
        if os.name == "nt":
            self._start_win32_watchers()
        logger.info(f"Real-Time Guard active, monitoring {len(self.monitored_paths)} folders ({len(self.priority_paths)} priority, {self.win32_watchers_active} Win32 watchers).")
        return True

    def pause(self) -> bool:
        """Temporarily pause real-time filesystem event processing."""
        if not self.is_running or self.state != ProtectionState.RUNNING:
            return False
        self.state = ProtectionState.PAUSED
        logger.info("Real-Time Guard paused.")
        return True

    def resume(self) -> bool:
        """Resume real-time filesystem event processing."""
        if not self.is_running or self.state != ProtectionState.PAUSED:
            return False
        self.state = ProtectionState.RUNNING
        logger.info("Real-Time Guard resumed.")
        return True

    def stop(self) -> None:
        """Stop background real-time guard."""
        if not self.is_running:
            return
        self.is_running = False
        self.state = ProtectionState.STOPPED
        self._stop_event.set()
        if self._worker_thread and self._worker_thread.is_alive():
            self._worker_thread.join(timeout=1.0)
        self._watcher_threads.clear()
        self.win32_watchers_active = 0
        logger.info("Real-Time Guard stopped.")

    @staticmethod
    def read_zone_identifier(file_path: Path) -> Optional[Dict[str, Any]]:
        """
        Inspect NTFS Zone.Identifier Alternate Data Stream (ADS) for internet ingress metadata.
        ZoneId:
          0 = Local Machine (URLZONE_LOCAL_MACHINE)
          1 = Intranet (URLZONE_INTRANET)
          2 = Trusted Sites (URLZONE_TRUSTED)
          3 = Internet / Untrusted download (URLZONE_INTERNET)
          4 = Restricted Sites (URLZONE_UNTRUSTED)

        Note: Internet provenance (ZoneId=3/4) is an environmental risk indicator and
        provenance factor, not an automatic proof or declaration of malware.
        """
        if os.name != "nt":
            return None

        try:
            p = Path(file_path)
            # Ensure path exists and is a file before querying stream
            if not p.exists() or not p.is_file():
                return None

            ads_path = Path(str(p) + ":Zone.Identifier")
            # Filesystem check: on non-NTFS volumes or without stream permissions, exists() may fail
            try:
                if not ads_path.exists():
                    return None
            except (OSError, ValueError):
                # Volume does not support ADS (e.g., FAT32/exFAT) or invalid filename
                return None

            try:
                content = ads_path.read_text(encoding="utf-8", errors="ignore")
            except (OSError, IOError, PermissionError):
                return None

            zone_id = -1
            host_url = ""
            referrer_url = ""

            for line in content.splitlines():
                line = line.strip()
                if line.startswith("ZoneId="):
                    try:
                        val = int(line.split("=", 1)[1].strip())
                        if 0 <= val <= 4:
                            zone_id = val
                    except (ValueError, IndexError):
                        zone_id = -1
                elif line.startswith("HostUrl="):
                    host_url = line.split("=", 1)[1].strip()
                elif line.startswith("ReferrerUrl="):
                    referrer_url = line.split("=", 1)[1].strip()

            if zone_id == -1:
                return None

            zone_names = {
                0: "Local Machine",
                1: "Local Intranet",
                2: "Trusted Sites",
                3: "Internet",
                4: "Restricted Sites",
            }

            return {
                "zone_id": zone_id,
                "zone_description": zone_names.get(zone_id, "Unknown"),
                "is_untrusted": zone_id in (3, 4),
                "host_url": host_url[:512],
                "referrer_url": referrer_url[:512],
                "raw": content[:1024],
                "filesystem_supported": True,
            }
        except Exception:
            return None

    def _start_win32_watchers(self) -> None:
        """Spawn asynchronous Win32 ReadDirectoryChangesW listener threads for priority folders."""
        if os.name != "nt":
            return
        self._watcher_threads.clear()
        target_dirs = self.priority_paths or self.monitored_paths[:3]
        for p_dir in target_dirs:
            if p_dir.exists() and p_dir.is_dir():
                t = threading.Thread(
                    target=self._watch_directory_win32,
                    args=(p_dir,),
                    daemon=True,
                    name=f"BI-Win32Watcher-{p_dir.name}",
                )
                self._watcher_threads.append(t)
                t.start()
        self.win32_watchers_active = len(self._watcher_threads)

    def _watch_directory_win32(self, dir_path: Path) -> None:
        """Event-driven Win32 ReadDirectoryChangesW notification loop."""
        if os.name != "nt":
            return
        try:
            import ctypes
            from ctypes import wintypes
            k32 = ctypes.windll.kernel32

            FILE_LIST_DIRECTORY = 0x0001
            FILE_SHARE_READ = 0x00000001
            FILE_SHARE_WRITE = 0x00000002
            FILE_SHARE_DELETE = 0x00000004
            OPEN_EXISTING = 3
            FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
            filter_flags = 0x00000001 | 0x00000008 | 0x00000010  # FILE_NAME | SIZE | LAST_WRITE

            h_dir = k32.CreateFileW(
                str(dir_path),
                FILE_LIST_DIRECTORY,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                None,
            )
            if h_dir == -1 or not h_dir:
                return

            buf = ctypes.create_string_buffer(32768)
            bytes_ret = wintypes.DWORD(0)
            retries = 0

            while not self._stop_event.is_set() and self.is_running:
                success = k32.ReadDirectoryChangesW(
                    h_dir,
                    buf,
                    len(buf),
                    True,  # bWatchSubtree
                    filter_flags,
                    ctypes.byref(bytes_ret),
                    None,
                    None,
                )
                if not success or bytes_ret.value == 0:
                    retries += 1
                    if retries > 3:
                        break
                    time.sleep(0.1)
                    continue

                retries = 0
                offset = 0
                while offset < bytes_ret.value:
                    next_off = int.from_bytes(buf[offset:offset+4], "little")
                    name_len = int.from_bytes(buf[offset+8:offset+12], "little")
                    name_raw = buf[offset+12:offset+12+name_len]
                    try:
                        rel = name_raw.decode("utf-16le")
                        target = dir_path / rel
                        if target.is_file() and not self._is_self_event(target):
                            st = target.stat()
                            self._enqueue_event(target, st.st_mtime, st.st_size)
                    except Exception:
                        pass
                    if next_off == 0:
                        break
                    offset += next_off
            k32.CloseHandle(h_dir)
        except Exception as e:
            logger.debug(f"Win32 ReadDirectoryChangesW loop exited for {dir_path}: {e}")

    def _build_baseline(self) -> None:
        """Snapshot current directory files so only new/modified files trigger scans."""
        self._known_file_states.clear()
        for directory in self.monitored_paths:
            try:
                for root, _, files in os.walk(directory):
                    for f in files:
                        fp = Path(root) / f
                        if self._is_self_event(fp):
                            continue
                        try:
                            self._known_file_states[str(fp)] = fp.stat().st_mtime
                        except Exception:
                            pass
            except Exception:
                pass

    def _enqueue_event(self, file_path: Path, mtime: float, size: int) -> None:
        """Enqueue or update an event in the debounce queue."""
        fp_str = str(file_path)
        now = time.time()
        with self._lock:
            if fp_str in self._debounce_queue:
                first_seen, _, _ = self._debounce_queue[fp_str]
                self._debounce_queue[fp_str] = (first_seen, now, size)
            else:
                self._debounce_queue[fp_str] = (now, now, size)

    def _process_debounce_queue(self) -> None:
        """Drain files that have settled (no writes within debounce window)."""
        now = time.time()
        ready_files = []

        with self._lock:
            for fp_str, (first_seen, last_seen, last_size) in list(self._debounce_queue.items()):
                if now - last_seen >= self.debounce_window:
                    p = Path(fp_str)
                    try:
                        curr_size = p.stat().st_size if p.exists() else -1
                        if curr_size == last_size:
                            ready_files.append(p)
                            del self._debounce_queue[fp_str]
                        else:
                            # Still changing size: postpone
                            self._debounce_queue[fp_str] = (first_seen, now, curr_size)
                    except Exception:
                        del self._debounce_queue[fp_str]

        for p in ready_files:
            self._handle_file_event(p)

    def _monitor_loop(self) -> None:
        """Continuous polling loop detecting newly dropped or changed files."""
        while not self._stop_event.is_set():
            if self.state == ProtectionState.PAUSED:
                time.sleep(0.5)
                continue

            try:
                # 1. Process priority paths first (Downloads, Temp)
                ordered_dirs = self.priority_paths + [p for p in self.monitored_paths if p not in self.priority_paths]

                for directory in ordered_dirs:
                    if self._stop_event.is_set():
                        break
                    if not directory.exists():
                        continue

                    try:
                        for entry in os.scandir(directory):
                            if self._stop_event.is_set():
                                break
                            if entry.is_file():
                                fp = Path(entry.path)
                                if self._is_self_event(fp):
                                    self.suppressed_self_events += 1
                                    continue

                                try:
                                    st = entry.stat()
                                    mtime = st.st_mtime
                                    size = st.st_size
                                    fp_str = str(fp)

                                    if fp_str not in self._known_file_states or self._known_file_states[fp_str] < mtime:
                                        self._known_file_states[fp_str] = mtime
                                        self._enqueue_event(fp, mtime, size)
                                except (PermissionError, FileNotFoundError, OSError):
                                    continue
                    except Exception:
                        continue

                # 2. Drain debounce queue
                self._process_debounce_queue()

            except Exception as e:
                self.error_count += 1
                logger.error(f"Error in real-time monitor loop: {e}")

            # Sleep between survey cycles
            time.sleep(0.5)

    def _handle_file_event(self, file_path: Path) -> None:
        """Inspect and handle new or modified file."""
        if not file_path.exists() or not file_path.is_file():
            return

        if self._is_self_event(file_path):
            self.suppressed_self_events += 1
            return

        self.last_scan_time = time.time()
        fast_hash = ""

        # Check reputation cache before reading full file or analyzing
        try:
            with open(file_path, "rb") as f_peek:
                peek_data = f_peek.read(65536)
            fast_hash = hashlib.sha256(peek_data).hexdigest()
            cached_rep = self.reputation_cache.get_reputation(fast_hash)
            if cached_rep == "CLEAN":
                self.events_processed += 1
                return
        except Exception:
            pass

        self.events_processed += 1

        # Analyze file safely
        try:
            result = self.detector.analyze_file(file_path)
            is_threat = result.get("is_threat", False)

            # Ingress Zone.Identifier Alternate Data Stream (ADS) inspection
            zone_info = self.read_zone_identifier(file_path)
            if zone_info and zone_info.get("is_untrusted"):
                result["zone_transfer"] = zone_info
                result["untrusted_ingress"] = True

            # Static ML evaluation for PE binaries or untrusted internet downloads
            ext = file_path.suffix.lower()
            if not is_threat and (ext in (".exe", ".dll", ".sys") or (zone_info and zone_info.get("is_untrusted") and ext in (".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".scr"))):
                try:
                    ml_pred = self.ml_engine.predict(file_path=file_path)
                    # Provenance modifier: internet ingress files undergo elevated scrutiny, but require substantive suspicion
                    prob_threshold = 0.70 if (zone_info and zone_info.get("is_untrusted")) else 0.85
                    if ml_pred.verdict == "MALICIOUS" or ml_pred.probability >= prob_threshold:
                        is_threat = True
                        result["is_threat"] = True
                        tag = "UntrustedIngress" if (zone_info and zone_info.get("is_untrusted")) else "SuspiciousPE"
                        result["threat_name"] = f"ML.Heuristics.{tag}.{ml_pred.model_version}"
                        result["threat_family"] = "MachineLearning"
                        result["severity"] = "HIGH" if ml_pred.probability >= 0.85 or ml_pred.verdict == "MALICIOUS" else "MEDIUM"
                        zone_desc = zone_info.get("zone_description", "Local") if zone_info else "Local"
                        result["description"] = (
                            f"Local ML inference flagged file (prob={ml_pred.probability:.2f}, verdict={ml_pred.verdict}, "
                            f"provenance={zone_desc}; heuristic indicator only)"
                        )
                except Exception as ex:
                    logger.debug(f"Real-time ML evaluation skipped: {ex}")

            if is_threat:
                if fast_hash:
                    self.reputation_cache.set_reputation(fast_hash, "THREAT")
                self.threats_detected += 1
                logger.warning(f"REAL-TIME THREAT DETECTED: {result['threat_name']} in {file_path}")

                settings = load_settings()
                action_taken = "FLAGGED"

                if settings.get("auto_quarantine_threats", False):
                    q_res = self.quarantine_mgr.quarantine_file(file_path, result)
                    if q_res.get("success"):
                        action_taken = "QUARANTINED"

                # Record in persistent history database
                self.history_db.record_threat(
                    session_id="REALTIME-GUARD",
                    file_path=str(file_path),
                    file_hash=result.get("file_hash", ""),
                    file_size=result.get("file_size", 0),
                    threat_name=result.get("threat_name", "Unknown Threat"),
                    threat_family=result.get("threat_family", "Generic"),
                    severity=result.get("severity", "HIGH"),
                    action_taken=action_taken,
                    details=f"Real-Time intercept: {result.get('description', '')}",
                )

                # Callback for UI / notifications
                if self.on_threat_detected:
                    try:
                        self.on_threat_detected(result)
                    except Exception:
                        pass
            else:
                if fast_hash:
                    self.reputation_cache.set_reputation(fast_hash, "CLEAN")

        except PermissionError as pe:
            self.error_count += 1
            self.last_error = f"Permission denied: {pe}"
            if str(file_path) not in self.inaccessible_paths:
                self.inaccessible_paths.append(str(file_path))
            logger.debug(f"Permission denied analyzing file in real-time guard: {pe}")
        except Exception as e:
            self.error_count += 1
            self.last_error = str(e)
            logger.debug(f"Failed analyzing file in real-time guard: {e}")

    def get_guard_status(self) -> Dict[str, Any]:
        """Return diagnostic metrics of the real-time guard."""
        return {
            "is_running": self.is_running,
            "state": self.state,
            "monitored_paths_count": len(self.monitored_paths),
            "priority_paths_count": len(self.priority_paths),
            "win32_watchers_active": getattr(self, "win32_watchers_active", 0),
            "events_processed": self.events_processed,
            "threats_detected": self.threats_detected,
            "suppressed_self_events": self.suppressed_self_events,
            "debounce_queue_size": len(self._debounce_queue),
            "known_files_count": len(self._known_file_states),
            "cache_stats": self.reputation_cache.stats(),
            "last_error": self.last_error,
            "inaccessible_paths_count": len(self.inaccessible_paths),
        }

    def get_health_status(self) -> Dict[str, Any]:
        """Return comprehensive health and operational indicators for the service."""
        uptime = round(time.time() - self.start_time, 1) if self.start_time > 0 and self.is_running else 0.0
        return {
            "healthy": self.is_running and self.state == ProtectionState.RUNNING,
            "state": self.state,
            "uptime_seconds": uptime,
            "last_scan_timestamp": self.last_scan_time,
            "monitored_paths_count": len(self.monitored_paths),
            "priority_paths_count": len(self.priority_paths),
            "win32_watchers_active": getattr(self, "win32_watchers_active", 0),
            "events_processed": self.events_processed,
            "threats_detected": self.threats_detected,
            "suppressed_self_events": self.suppressed_self_events,
            "error_count": self.error_count,
            "last_error": self.last_error,
            "inaccessible_paths_count": len(self.inaccessible_paths),
            "reputation_cache": self.reputation_cache.stats(),
        }

    def get_diagnostics(self) -> Dict[str, Any]:
        """Return detailed protection diagnostics without interfering with Windows Defender."""
        health = self.get_health_status()
        health["monitored_paths"] = [str(p) for p in self.monitored_paths]
        health["priority_paths"] = [str(p) for p in self.priority_paths]
        health["inaccessible_paths"] = list(self.inaccessible_paths)
        health["watcher_mode"] = (
            "WIN32_READ_DIRECTORY_CHANGES"
            if getattr(self, "win32_watchers_active", 0) > 0
            else "SAFE_POLLING"
        )
        return health
