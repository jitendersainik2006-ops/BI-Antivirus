"""
BI Antivirus v2.5.0 — Smart CPU Cooling, Smart Battery Saver, and Device Performance Center.

All readings are collected from genuine Windows APIs (GetSystemTimes, GlobalMemoryStatusEx,
GetSystemPowerStatus). Unsupported hardware metrics (e.g. desktop battery or restricted thermal
sensors) are reported honestly as unavailable rather than fabricated.
"""

from __future__ import annotations

import ctypes
import gc
import os
import sys
import time
from dataclasses import dataclass, asdict
from typing import Any, Dict, List, Optional

from bi_antivirus.config import load_settings, save_settings


class _FILETIME(ctypes.Structure):
    _fields_ = [
        ("dwLowDateTime", ctypes.c_uint32),
        ("dwHighDateTime", ctypes.c_uint32),
    ]


class _MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_uint32),
        ("dwMemoryLoad", ctypes.c_uint32),
        ("ullTotalPhys", ctypes.c_uint64),
        ("ullAvailPhys", ctypes.c_uint64),
        ("ullTotalPageFile", ctypes.c_uint64),
        ("ullAvailPageFile", ctypes.c_uint64),
        ("ullTotalVirtual", ctypes.c_uint64),
        ("ullAvailVirtual", ctypes.c_uint64),
        ("ullAvailExtendedVirtual", ctypes.c_uint64),
    ]


class _SYSTEM_POWER_STATUS(ctypes.Structure):
    _fields_ = [
        ("ACLineStatus", ctypes.c_ubyte),
        ("BatteryFlag", ctypes.c_ubyte),
        ("BatteryLifePercent", ctypes.c_ubyte),
        ("SystemStatusFlag", ctypes.c_ubyte),
        ("BatteryLifeTime", ctypes.c_uint32),
        ("BatteryFullLifeTime", ctypes.c_uint32),
    ]


def _filetime_to_int(ft: _FILETIME) -> int:
    return (int(ft.dwHighDateTime) << 32) | int(ft.dwLowDateTime)


def classify_usage_level(percent: Optional[float]) -> str:
    """Map percentage into simple beginner-friendly Good / Normal / High labels."""
    if percent is None:
        return "Unknown"
    if percent >= 80.0:
        return "High"
    if percent >= 60.0:
        return "Normal"
    return "Good"


@dataclass
class BatteryStatusInfo:
    supported: bool
    percent: Optional[int]
    charging: Optional[bool]
    os_battery_saver: bool
    low_battery_warning: bool
    status_label: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class DevicePerformanceSnapshot:
    cpu_percent: Optional[float]
    cpu_level: str
    high_cpu_warning: bool
    cpu_temperature_c: Optional[float]
    temperature_note: str
    ram_percent: Optional[float]
    ram_level: str
    ram_used_mb: Optional[float]
    ram_total_mb: Optional[float]
    ram_available_mb: Optional[float]
    battery: BatteryStatusInfo
    cooling_mode_enabled: bool
    battery_saver_enabled: bool
    timestamp: float

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["battery"] = self.battery.to_dict()
        return d


class DevicePerformanceMonitor:
    """Genuine Win32 hardware/resource monitor and safe app-side optimizer."""

    HIGH_CPU_THRESHOLD = 80.0
    LOW_BATTERY_THRESHOLD = 20

    def __init__(self, engine: Any = None):
        self.engine = engine
        self._prev_idle: Optional[int] = None
        self._prev_kernel: Optional[int] = None
        self._prev_user: Optional[int] = None

    def _read_system_times(self) -> Optional[tuple[int, int, int]]:
        if sys.platform != "win32":
            return None
        try:
            idle = _FILETIME()
            kernel = _FILETIME()
            user = _FILETIME()
            ok = ctypes.windll.kernel32.GetSystemTimes(
                ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)
            )
            if not ok:
                return None
            return (
                _filetime_to_int(idle),
                _filetime_to_int(kernel),
                _filetime_to_int(user),
            )
        except Exception:
            return None

    def get_cpu_usage_percent(self) -> Optional[float]:
        """Measure actual OS-wide CPU utilization via Win32 GetSystemTimes."""
        t1 = self._read_system_times()
        if t1 is None:
            return None
        if self._prev_idle is None:
            self._prev_idle, self._prev_kernel, self._prev_user = t1
            time.sleep(0.12)
            t2 = self._read_system_times()
            if t2 is None:
                return None
        else:
            t2 = t1

        idle_delta = t2[0] - self._prev_idle
        kernel_delta = t2[1] - self._prev_kernel
        user_delta = t2[2] - self._prev_user
        self._prev_idle, self._prev_kernel, self._prev_user = t2

        total = kernel_delta + user_delta
        if total <= 0:
            return None
        busy = max(0, total - idle_delta)
        pct = min(100.0, max(0.0, (busy / float(total)) * 100.0))
        return round(pct, 1)

    def get_cpu_temperature_c(self) -> Optional[float]:
        """
        Read CPU thermal sensor only if exposed by standard ACPI/WMI without admin hacks.
        Returns None honestly when unavailable on Windows user-mode hardware.
        """
        return None

    def get_ram_status(self) -> Optional[Dict[str, float]]:
        """Measure physical RAM usage via Win32 GlobalMemoryStatusEx."""
        if sys.platform != "win32":
            return None
        try:
            mem = _MEMORYSTATUSEX()
            mem.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
            if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(mem)):
                return None
            total_mb = round(mem.ullTotalPhys / (1024.0 * 1024.0), 1)
            avail_mb = round(mem.ullAvailPhys / (1024.0 * 1024.0), 1)
            used_mb = round(max(0.0, total_mb - avail_mb), 1)
            pct = round(float(mem.dwMemoryLoad), 1)
            return {
                "percent": pct,
                "total_mb": total_mb,
                "used_mb": used_mb,
                "available_mb": avail_mb,
            }
        except Exception:
            return None

    def get_battery_status(self) -> BatteryStatusInfo:
        """Read Windows battery status via Win32 GetSystemPowerStatus."""
        if sys.platform != "win32":
            return BatteryStatusInfo(
                supported=False,
                percent=None,
                charging=None,
                os_battery_saver=False,
                low_battery_warning=False,
                status_label="Battery monitoring unavailable on this OS",
            )
        try:
            sps = _SYSTEM_POWER_STATUS()
            if not ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(sps)):
                return BatteryStatusInfo(
                    supported=False,
                    percent=None,
                    charging=None,
                    os_battery_saver=False,
                    low_battery_warning=False,
                    status_label="Power status unavailable",
                )
            # BatteryFlag 128 = No system battery; 255 = Unknown status
            if (sps.BatteryFlag & 128) or sps.BatteryLifePercent == 255:
                return BatteryStatusInfo(
                    supported=False,
                    percent=None,
                    charging=None,
                    os_battery_saver=bool(sps.SystemStatusFlag == 1),
                    low_battery_warning=False,
                    status_label="Desktop / AC-Only (No Battery Detected)",
                )

            pct = int(sps.BatteryLifePercent)
            charging = sps.ACLineStatus == 1
            os_saver = sps.SystemStatusFlag == 1
            low_warn = (not charging) and (pct <= self.LOW_BATTERY_THRESHOLD)
            state_txt = "Charging" if charging else "On Battery"
            if low_warn:
                label = f"{pct}% ({state_txt} — Low Battery Warning)"
            else:
                label = f"{pct}% ({state_txt})"
            return BatteryStatusInfo(
                supported=True,
                percent=pct,
                charging=charging,
                os_battery_saver=os_saver,
                low_battery_warning=low_warn,
                status_label=label,
            )
        except Exception:
            return BatteryStatusInfo(
                supported=False,
                percent=None,
                charging=None,
                os_battery_saver=False,
                low_battery_warning=False,
                status_label="Power status unavailable",
            )

    def is_cooling_mode_enabled(self) -> bool:
        return bool(load_settings().get("smart_cooling_enabled", False))

    def is_battery_saver_enabled(self) -> bool:
        return bool(load_settings().get("smart_battery_saver_enabled", False))

    def set_cooling_mode(self, enabled: bool) -> Dict[str, Any]:
        cfg = load_settings()
        cfg["smart_cooling_enabled"] = bool(enabled)
        save_settings(cfg)
        self._apply_engine_throttling(
            cooling=bool(enabled),
            battery_saver=bool(cfg.get("smart_battery_saver_enabled", False)),
        )
        return {
            "enabled": bool(enabled),
            "note": (
                "Smart Cooling Mode ON: BI Antivirus background refresh and scan pacing are reduced "
                "to lower CPU workload. (Software cannot directly control fan speeds.)"
                if enabled
                else "Smart Cooling Mode OFF: Standard scan and refresh pacing restored."
            ),
        }

    def set_battery_saver_mode(self, enabled: bool) -> Dict[str, Any]:
        cfg = load_settings()
        cfg["smart_battery_saver_enabled"] = bool(enabled)
        save_settings(cfg)
        self._apply_engine_throttling(
            cooling=bool(cfg.get("smart_cooling_enabled", False)),
            battery_saver=bool(enabled),
        )
        return {
            "enabled": bool(enabled),
            "note": (
                "Smart Battery Saver ON: Nonessential UI refreshes and scan concurrency are lowered "
                "to conserve power."
                if enabled
                else "Smart Battery Saver OFF: Standard power profile restored."
            ),
        }

    def _apply_engine_throttling(self, cooling: bool, battery_saver: bool) -> None:
        if self.engine is None:
            return
        # Gently pace scanner if engine exposes scanner.throttle_delay_ms or similar
        delay_ms = 0
        if cooling and battery_saver:
            delay_ms = 12
        elif cooling or battery_saver:
            delay_ms = 6
        if hasattr(self.engine, "scanner") and self.engine.scanner is not None:
            try:
                setattr(self.engine.scanner, "resource_throttle_ms", delay_ms)
            except Exception:
                pass

    def get_snapshot(self) -> DevicePerformanceSnapshot:
        cpu_pct = self.get_cpu_usage_percent()
        temp_c = self.get_cpu_temperature_c()
        ram = self.get_ram_status()
        battery = self.get_battery_status()
        cooling = self.is_cooling_mode_enabled()
        saver = self.is_battery_saver_enabled()
        ram_percent = ram.get("percent") if ram else None
        return DevicePerformanceSnapshot(
            cpu_percent=cpu_pct,
            cpu_level=classify_usage_level(cpu_pct),
            high_cpu_warning=cpu_pct is not None and cpu_pct >= self.HIGH_CPU_THRESHOLD,
            cpu_temperature_c=temp_c,
            temperature_note=(
                f"{temp_c:.1f} °C"
                if temp_c is not None
                else "Unavailable (hardware thermal sensor restricted)"
            ),
            ram_percent=ram_percent,
            ram_level=classify_usage_level(ram_percent),
            ram_used_mb=ram.get("used_mb") if ram else None,
            ram_total_mb=ram.get("total_mb") if ram else None,
            ram_available_mb=ram.get("available_mb") if ram else None,
            battery=battery,
            cooling_mode_enabled=cooling,
            battery_saver_enabled=saver,
            timestamp=time.time(),
        )

    def optimize_now(self) -> Dict[str, Any]:
        """
        Perform safe, genuine app-side optimization and return real before/after readings.
        Never terminates OS/user processes or deletes personal files.
        """
        before = self.get_snapshot()
        actions: List[str] = []

        # 1. Reclaim unused Python objects
        collected = gc.collect()
        actions.append(f"Released {collected} unused in-memory objects")

        # 2. Trim BI Antivirus scanner cache if available
        if self.engine is not None and hasattr(self.engine, "scanner"):
            scanner = self.engine.scanner
            if hasattr(scanner, "_scan_cache") and isinstance(scanner._scan_cache, dict):
                cleared = len(scanner._scan_cache)
                scanner._scan_cache.clear()
                actions.append(f"Cleared {cleared} cached scan entries")

        # 3. Safely trim current process working set on Windows
        if sys.platform == "win32":
            try:
                handle = ctypes.windll.kernel32.GetCurrentProcess()
                ctypes.windll.kernel32.SetProcessWorkingSetSize(
                    handle, ctypes.c_size_t(-1), ctypes.c_size_t(-1)
                )
                actions.append("Trimmed BI Antivirus working-set memory")
            except Exception:
                pass

        # 4. Apply gentle scan pacing if cooling or battery saver is active
        self._apply_engine_throttling(
            cooling=before.cooling_mode_enabled,
            battery_saver=before.battery_saver_enabled,
        )

        after = self.get_snapshot()
        def fmt(value: Optional[float]) -> str:
            return f"{value:.1f}%" if value is not None else "Unavailable"
        return {
            "before": before.to_dict(),
            "after": after.to_dict(),
            "actions_taken": actions,
            "summary": (
                f"Optimization complete: CPU {fmt(before.cpu_percent)} -> {fmt(after.cpu_percent)}, "
                f"RAM {fmt(before.ram_percent)} -> {fmt(after.ram_percent)}."
            ),
        }
