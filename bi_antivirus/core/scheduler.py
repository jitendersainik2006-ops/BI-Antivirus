"""
BI Antivirus - Scan Scheduler
Schedules automated recurring scans (Daily, Weekly, Hourly) and triggers
background scan worker jobs.
"""

import time
import threading
from datetime import datetime
from typing import Dict, Any, Optional, Callable, List

from bi_antivirus.config import (
    load_settings,
    save_settings,
    SCAN_TYPE_QUICK,
    SCAN_TYPE_FULL,
)


class ScanScheduler:
    """Background scheduler monitoring configured automated scan triggers (daily, weekly, monthly)."""

    def __init__(
        self,
        on_trigger_scan: Optional[Callable[[str], None]] = None,
        is_scan_active: Optional[Callable[[], bool]] = None,
        on_weekly_update_check: Optional[Callable[[], None]] = None,
    ):
        self.on_trigger_scan = on_trigger_scan
        self.is_scan_active = is_scan_active
        self.on_weekly_update_check = on_weekly_update_check
        self.is_running = False
        self._stop_event = threading.Event()
        self._worker_thread: Optional[threading.Thread] = None
        self._trigger_lock = threading.Lock()

    def start(self) -> None:
        """Start scheduler worker loop."""
        if self.is_running:
            return
        self._stop_event.clear()
        self.is_running = True
        self._worker_thread = threading.Thread(target=self._scheduler_loop, daemon=True, name="BI-ScanScheduler")
        self._worker_thread.start()

    def stop(self) -> None:
        """Stop scheduler worker loop."""
        if not self.is_running:
            return
        self.is_running = False
        self._stop_event.set()
        if self._worker_thread and self._worker_thread.is_alive():
            self._worker_thread.join(timeout=2.0)

    def _scheduler_loop(self) -> None:
        """Check scheduled tasks every 30 seconds."""
        while not self._stop_event.is_set():
            try:
                settings = load_settings()
                schedules = settings.get("scheduled_scans", [])
                now = datetime.now()
                now_time_str = now.strftime("%H:%M")
                today_str = now.strftime("%Y-%m-%d")

                modified = False
                for task in schedules:
                    if not task.get("enabled", False):
                        continue

                    scan_type = task.get("type", SCAN_TYPE_QUICK)
                    frequency = task.get("frequency", "daily")
                    target_time = task.get("time", "12:00")
                    last_run = task.get("last_run")

                    should_run = False
                    if frequency == "daily":
                        # Run if time matches and hasn't run today
                        if now_time_str == target_time:
                            if not last_run or not last_run.startswith(today_str):
                                should_run = True
                    elif frequency == "weekly":
                        # Run weekly (default day 6 = Sunday)
                        target_day = int(task.get("day_of_week", 6))
                        if now.weekday() == target_day and now_time_str == target_time:
                            if not last_run or not last_run.startswith(today_str):
                                should_run = True
                    elif frequency == "monthly":
                        # Run monthly on configured day_of_month (1..28, default 1)
                        target_dom = max(1, min(28, int(task.get("day_of_month", 1))))
                        month_prefix = now.strftime("%Y-%m")
                        if now.day == target_dom and now_time_str == target_time:
                            if not last_run or not last_run.startswith(month_prefix):
                                should_run = True

                    # Catch-up for missed scheduled scans
                    if task.get("catch_up_missed", False) and not should_run:
                        if frequency == "monthly":
                            month_prefix = now.strftime("%Y-%m")
                            target_dom = max(1, min(28, int(task.get("day_of_month", 1))))
                            if (now.day > target_dom or (now.day == target_dom and now_time_str > target_time)) and (
                                not last_run or not last_run.startswith(month_prefix)
                            ):
                                should_run = True
                        elif not last_run or not last_run.startswith(today_str):
                            if now_time_str > target_time:
                                should_run = True

                    if should_run:
                        if self.is_scan_active and self.is_scan_active():
                            continue
                        with self._trigger_lock:
                            task["last_run"] = now.strftime("%Y-%m-%d %H:%M:%S")
                            modified = True
                            if self.on_trigger_scan:
                                threading.Thread(target=self.on_trigger_scan, args=(scan_type,), daemon=True).start()

                if modified:
                    save_settings(settings)

                if (
                    self.on_weekly_update_check
                    and settings.get("central_update_weekly_enabled", True)
                    and settings.get("central_update_url", "").strip()
                ):
                    from bi_antivirus.core.central_update_client import CentralUpdateClient
                    if CentralUpdateClient(backend_url=settings.get("central_update_url", "")).is_weekly_check_due():
                        threading.Thread(target=self.on_weekly_update_check, daemon=True, name="BI-WeeklyUpdateCheck").start()

            except Exception:
                pass

            # Wait 30 seconds or until stopped
            self._stop_event.wait(30.0)

    def run_task_now(self, task_id: Optional[str] = None) -> bool:
        """Immediately trigger a scheduled scan task."""
        settings = load_settings()
        schedules = settings.get("scheduled_scans", [])
        for task in schedules:
            if not task_id or task.get("id") == task_id:
                scan_type = task.get("type", SCAN_TYPE_QUICK)
                task["last_run"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                save_settings(settings)
                if self.on_trigger_scan:
                    threading.Thread(target=self.on_trigger_scan, args=(scan_type,), daemon=True).start()
                return True
        return False

    @staticmethod
    def get_configured_schedules() -> List[Dict[str, Any]]:
        """Retrieve current scheduled tasks."""
        settings = load_settings()
        return settings.get("scheduled_scans", [])

    @staticmethod
    def set_schedule_enabled(task_id: str, enabled: bool) -> bool:
        """Enable or disable a specific scheduled task."""
        settings = load_settings()
        schedules = settings.get("scheduled_scans", [])
        for task in schedules:
            if task.get("id") == task_id:
                task["enabled"] = enabled
                save_settings(settings)
                return True
        return False
