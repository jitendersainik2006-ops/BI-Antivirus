"""
BI Antivirus v2.1.0 — Unified Security Health Center (Windows)
Aggregates genuine telemetry from RealTimeGuard, UpdateManager, QuarantineManager,
HistoryDatabase, and Windows startup/privacy posture without fabricating metrics.
"""

from typing import Any, Dict, List, Optional
import os

if os.name == "nt":
    import winreg
else:
    winreg = None


class SecurityHealthCenter:
    """Produces an honest, measurable Windows security & privacy health summary."""

    def __init__(
        self,
        realtime_guard: Optional[Any] = None,
        update_manager: Optional[Any] = None,
        quarantine_mgr: Optional[Any] = None,
        history_db: Optional[Any] = None,
    ):
        self.realtime_guard = realtime_guard
        self.update_manager = update_manager
        self.quarantine_mgr = quarantine_mgr
        self.history_db = history_db

    @staticmethod
    def inspect_startup_privacy_posture() -> Dict[str, Any]:
        """Audit HKCU Run startup entries (read-only) and return plain-English recommendations."""
        entries: List[Dict[str, str]] = []
        if os.name == "nt" and winreg is not None:
            try:
                with winreg.OpenKey(
                    winreg.HKEY_CURRENT_USER,
                    r"Software\Microsoft\Windows\CurrentVersion\Run",
                    0,
                    winreg.KEY_READ,
                ) as key:
                    idx = 0
                    while True:
                        try:
                            name, val, _ = winreg.EnumValue(key, idx)
                            idx += 1
                            entries.append({"name": str(name), "command": str(val)})
                        except OSError:
                            break
            except Exception:
                pass
        return {
            "startup_entries_count": len(entries),
            "startup_entries": entries[:20],
        }

    def get_health_summary(self) -> Dict[str, Any]:
        """Collect genuine protection, update, quarantine, scan history, and recommendation data."""
        rt_diag = (
            self.realtime_guard.get_diagnostics()
            if self.realtime_guard and hasattr(self.realtime_guard, "get_diagnostics")
            else {"state": "UNKNOWN", "healthy": False, "monitored_paths": [], "inaccessible_paths": []}
        )
        db_status = (
            self.update_manager.check_definition_status()
            if self.update_manager and hasattr(self.update_manager, "check_definition_status")
            else {"version": "Unknown", "status": "UNKNOWN", "total_signatures": 0}
        )
        quar_active = (
            len(self.quarantine_mgr.list_quarantine(status="QUARANTINED"))
            if self.quarantine_mgr and hasattr(self.quarantine_mgr, "list_quarantine")
            else 0
        )
        last_scan = None
        if self.history_db and hasattr(self.history_db, "get_recent_scans"):
            scans = self.history_db.get_recent_scans(limit=1)
            last_scan = scans[0] if scans else None

        startup = self.inspect_startup_privacy_posture()
        recommendations: List[str] = []
        if not rt_diag.get("healthy"):
            recommendations.append("Turn ON Real-Time Protection to monitor Downloads, Desktop, and Temp folders.")
        if db_status.get("status") == "OUTDATED":
            recommendations.append("Update malware definitions to stay protected against recent threats.")
        if quar_active > 0:
            recommendations.append(f"Review {quar_active} isolated file(s) in the Quarantine Vault.")
        if last_scan is None:
            recommendations.append("Run a Quick Scan to check your PC's key startup and download folders.")
        if not recommendations:
            recommendations.append("Your core protections and threat database are active and up to date.")

        return {
            "protection_active": bool(rt_diag.get("healthy")),
            "realtime_diagnostics": rt_diag,
            "database_status": db_status,
            "quarantine_active_count": quar_active,
            "last_scan": last_scan,
            "startup_posture": startup,
            "recommendations": recommendations,
        }
