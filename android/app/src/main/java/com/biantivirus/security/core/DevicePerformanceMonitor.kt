package com.biantivirus.security.core

import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import android.os.Build
import android.os.PowerManager
import com.biantivirus.security.storage.PreferencesManager
import java.io.File
import kotlin.math.max
import kotlin.math.min
import kotlin.math.roundToInt

data class AndroidBatteryStatus(
    val supported: Boolean,
    val percent: Int?,
    val charging: Boolean?,
    val temperatureC: Double?,
    val lowBatteryWarning: Boolean,
    val statusLabel: String,
    val healthLabel: String? = null
)

data class AndroidPerformanceSnapshot(
    val cpuPercent: Double?,
    val cpuLevel: String,
    val highCpuWarning: Boolean,
    val cpuTemperatureC: Double?,
    val temperatureNote: String,
    val ramPercent: Double?,
    val ramLevel: String,
    val ramUsedMb: Long?,
    val ramTotalMb: Long?,
    val ramAvailableMb: Long?,
    val battery: AndroidBatteryStatus,
    val coolingModeEnabled: Boolean,
    val batterySaverEnabled: Boolean,
    val ramSupported: Boolean = true,
    val systemBatterySaverEnabled: Boolean? = null,
    val thermalStatusLabel: String = "Unavailable"
)

data class AndroidOptimizeResult(
    val before: AndroidPerformanceSnapshot,
    val after: AndroidPerformanceSnapshot,
    val actionsTaken: List<String>,
    val summary: String
)

/**
 * Genuine Android resource & power monitor.
 * Never fabricates temperatures or battery readings; reports restricted sensors honestly.
 */
class DevicePerformanceMonitor(
    private val context: Context,
    private val prefs: PreferencesManager,
    private val onScanPacingChanged: (Long) -> Unit = {}
) {
    companion object {
        const val HIGH_CPU_THRESHOLD = 80.0
        const val LOW_BATTERY_THRESHOLD = 20

        fun thermalStatusLabel(status: Int): String = when (status) {
            PowerManager.THERMAL_STATUS_NONE -> "Normal"
            PowerManager.THERMAL_STATUS_LIGHT -> "Light"
            PowerManager.THERMAL_STATUS_MODERATE -> "Moderate"
            PowerManager.THERMAL_STATUS_SEVERE -> "Severe"
            PowerManager.THERMAL_STATUS_CRITICAL -> "Critical"
            PowerManager.THERMAL_STATUS_EMERGENCY -> "Emergency"
            PowerManager.THERMAL_STATUS_SHUTDOWN -> "Shutdown imminent"
            else -> "Unknown"
        }

        fun classifyUsageLevel(percent: Double?): String {
            if (percent == null) return "Unknown"
            return when {
                percent >= 80.0 -> "High"
                percent >= 60.0 -> "Normal"
                else -> "Good"
            }
        }
    }

    private var prevTotalCpuTicks: Long? = null
    private var prevIdleCpuTicks: Long? = null

    init {
        updateScanPacing()
    }

    fun readCpuUsagePercent(): Double? {
        // Attempt system-wide /proc/stat deltas. Android does not expose another
        // supported system-wide CPU counter to ordinary apps; report unavailable otherwise.
        try {
            val firstLine = File("/proc/stat").bufferedReader().use { it.readLine() }
            if (firstLine != null && firstLine.startsWith("cpu ")) {
                val parts = firstLine.trim().split(Regex("\\s+")).drop(1).mapNotNull { it.toLongOrNull() }
                if (parts.size >= 4) {
                    val idle = parts[3] + (parts.getOrNull(4) ?: 0L)
                    val total = parts.sum()
                    val pTotal = prevTotalCpuTicks
                    val pIdle = prevIdleCpuTicks
                    prevTotalCpuTicks = total
                    prevIdleCpuTicks = idle
                    if (pTotal != null && pIdle != null && total > pTotal) {
                        val dt = (total - pTotal).toDouble()
                        val di = max(0L, idle - pIdle).toDouble()
                        val pct = ((dt - di) / dt) * 100.0
                        return ((min(100.0, max(0.0, pct)) * 10.0).roundToInt()) / 10.0
                    }
                }
            }
        } catch (_: Exception) {
            // Restricted on Android 8+ without root
        }

        return null
    }

    fun readCpuTemperatureC(): Double? {
        // Public Android thermal APIs expose throttling status, not CPU temperature.
        return null
    }

    fun readRamStatus(): Triple<Long, Long, Double>? {
        return try {
            val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
            val memInfo = ActivityManager.MemoryInfo()
            if (am != null) {
                am.getMemoryInfo(memInfo)
                val totalMb = max(1L, memInfo.totalMem / (1024L * 1024L))
                val availMb = max(0L, memInfo.availMem / (1024L * 1024L))
                val usedMb = max(0L, totalMb - availMb)
                val pct = (((usedMb.toDouble() / totalMb.toDouble()) * 100.0) * 10.0).roundToInt() / 10.0
                Triple(usedMb, totalMb, pct)
            } else null
        } catch (_: Exception) {
            null
        }
    }

    fun readSystemBatterySaverEnabled(): Boolean? = try {
        (context.getSystemService(Context.POWER_SERVICE) as? PowerManager)?.isPowerSaveMode
    } catch (_: Exception) {
        null
    }

    fun readThermalStatusLabel(): String {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return "Unavailable on this Android version"
        return try {
            val manager = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
                ?: return "Unavailable"
            thermalStatusLabel(manager.currentThermalStatus)
        } catch (_: Exception) {
            "Unavailable"
        }
    }

    fun readBatteryStatus(): AndroidBatteryStatus {
        return try {
            val intent = context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
                ?: return AndroidBatteryStatus(
                    supported = false,
                    percent = null,
                    charging = null,
                    temperatureC = null,
                    lowBatteryWarning = false,
                    statusLabel = "Battery status unavailable"
                )
            val level = intent.getIntExtra(BatteryManager.EXTRA_LEVEL, -1)
            val scale = intent.getIntExtra(BatteryManager.EXTRA_SCALE, -1)
            if (level < 0 || scale <= 0) {
                return AndroidBatteryStatus(
                    supported = false,
                    percent = null,
                    charging = null,
                    temperatureC = null,
                    lowBatteryWarning = false,
                    statusLabel = "Battery telemetry unavailable"
                )
            }
            val pct = ((level * 100f) / scale.toFloat()).roundToInt().coerceIn(0, 100)
            val status = intent.getIntExtra(BatteryManager.EXTRA_STATUS, -1)
            val charging = status == BatteryManager.BATTERY_STATUS_CHARGING ||
                status == BatteryManager.BATTERY_STATUS_FULL
            val tempTenths = intent.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, -1)
            val tempC = if (tempTenths > 0) ((tempTenths / 10.0) * 10.0).roundToInt() / 10.0 else null
            val lowWarn = !charging && pct <= LOW_BATTERY_THRESHOLD
            val stateStr = if (charging) "Charging" else "On Battery"
            val healthLabel = when (intent.getIntExtra(BatteryManager.EXTRA_HEALTH, BatteryManager.BATTERY_HEALTH_UNKNOWN)) {
                BatteryManager.BATTERY_HEALTH_GOOD -> "Good"
                BatteryManager.BATTERY_HEALTH_OVERHEAT -> "Overheating"
                BatteryManager.BATTERY_HEALTH_DEAD -> "Failed"
                BatteryManager.BATTERY_HEALTH_OVER_VOLTAGE -> "Over-voltage"
                BatteryManager.BATTERY_HEALTH_UNSPECIFIED_FAILURE -> "Unspecified issue"
                BatteryManager.BATTERY_HEALTH_COLD -> "Cold"
                else -> "Unknown"
            }
            val label = if (lowWarn) {
                "$pct% ($stateStr — Low Battery Warning)"
            } else {
                "$pct% ($stateStr)"
            }
            AndroidBatteryStatus(
                supported = true,
                percent = pct,
                charging = charging,
                temperatureC = tempC,
                lowBatteryWarning = lowWarn,
                statusLabel = label,
                healthLabel = healthLabel
            )
        } catch (_: Exception) {
            AndroidBatteryStatus(
                supported = false,
                percent = null,
                charging = null,
                temperatureC = null,
                lowBatteryWarning = false,
                statusLabel = "Battery status unavailable"
            )
        }
    }

    fun getSnapshot(): AndroidPerformanceSnapshot {
        val cpuPct = readCpuUsagePercent()
        val cpuTemp = readCpuTemperatureC()
        val ramStatus = readRamStatus()
        val usedMb = ramStatus?.first
        val totalMb = ramStatus?.second
        val ramPct = ramStatus?.third
        val availMb = if (totalMb != null && usedMb != null) max(0L, totalMb - usedMb) else null
        val battery = readBatteryStatus()
        val cooling = prefs.isCoolingModeEnabled()
        val saver = prefs.isBatterySaverEnabled()
        val highCpu = cpuPct?.let { it >= HIGH_CPU_THRESHOLD } ?: false

        return AndroidPerformanceSnapshot(
            cpuPercent = cpuPct,
            cpuLevel = classifyUsageLevel(cpuPct),
            highCpuWarning = highCpu,
            cpuTemperatureC = cpuTemp,
            temperatureNote = if (cpuTemp != null) {
                "$cpuTemp °C"
            } else {
                "CPU temperature not exposed by Android"
            },
            ramPercent = ramPct,
            ramLevel = classifyUsageLevel(ramStatus?.third),
            ramUsedMb = usedMb,
            ramTotalMb = totalMb,
            ramAvailableMb = availMb,
            battery = battery,
            coolingModeEnabled = cooling,
            batterySaverEnabled = saver,
            ramSupported = ramStatus != null,
            systemBatterySaverEnabled = readSystemBatterySaverEnabled(),
            thermalStatusLabel = readThermalStatusLabel()
        )
    }

    fun setCoolingMode(enabled: Boolean): String {
        prefs.setCoolingModeEnabled(enabled)
        updateScanPacing()
        return if (enabled) {
            "Smart Cooling Mode ON: BI Antivirus scans are paced more gently. This cannot control hardware fans or guarantee lower temperatures."
        } else {
            "Smart Cooling Mode OFF: Standard scan pacing restored."
        }
    }

    fun setBatterySaverMode(enabled: Boolean): String {
        prefs.setBatterySaverEnabled(enabled)
        updateScanPacing()
        return if (enabled) {
            "Smart Battery Saver ON: App animations are reduced and BI Antivirus scans are paced more gently. Android system Battery Saver remains controlled by Android Settings."
        } else {
            "Smart Battery Saver OFF: Standard power profile restored."
        }
    }

    private fun updateScanPacing() {
        val delayMs = when {
            prefs.isCoolingModeEnabled() && prefs.isBatterySaverEnabled() -> 12L
            prefs.isCoolingModeEnabled() || prefs.isBatterySaverEnabled() -> 6L
            else -> 0L
        }
        onScanPacingChanged(delayMs)
    }

    fun optimizeNow(): AndroidOptimizeResult {
        val before = getSnapshot()
        val actions = mutableListOf<String>()

        System.gc()
        actions.add("Requested JVM memory reclamation (System.gc)")

        try {
            val cacheDir = context.cacheDir
            var removed = 0
            if (cacheDir != null && cacheDir.exists()) {
                cacheDir.listFiles()?.forEach { f ->
                    if (f.isFile && f.name.endsWith(".tmp") && f.delete()) {
                        removed++
                    }
                }
            }
            actions.add("Cleaned $removed temporary BI Antivirus cache files")
        } catch (_: Exception) {
        }

        if (before.coolingModeEnabled || before.batterySaverEnabled) {
            actions.add("Maintained gentle scan resource pacing")
        }

        val after = getSnapshot()
        val cpuBefore = before.cpuPercent?.let { "$it%" } ?: "Restricted"
        val cpuAfter = after.cpuPercent?.let { "$it%" } ?: "Restricted"
        return AndroidOptimizeResult(
            before = before,
            after = after,
            actionsTaken = actions,
            summary = "Optimization complete: CPU $cpuBefore -> $cpuAfter, RAM ${if (before.ramSupported) "${before.ramPercent}%" else "Unavailable"} -> ${if (after.ramSupported) "${after.ramPercent}%" else "Unavailable"}."
        )
    }
}
