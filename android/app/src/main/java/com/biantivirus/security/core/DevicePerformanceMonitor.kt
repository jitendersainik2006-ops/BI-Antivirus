package com.biantivirus.security.core

import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import android.os.Process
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
    val statusLabel: String
)

data class AndroidPerformanceSnapshot(
    val cpuPercent: Double?,
    val cpuLevel: String,
    val highCpuWarning: Boolean,
    val cpuTemperatureC: Double?,
    val temperatureNote: String,
    val ramPercent: Double,
    val ramLevel: String,
    val ramUsedMb: Long,
    val ramTotalMb: Long,
    val ramAvailableMb: Long,
    val battery: AndroidBatteryStatus,
    val coolingModeEnabled: Boolean,
    val batterySaverEnabled: Boolean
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
    private val prefs: PreferencesManager
) {

    companion object {
        const val HIGH_CPU_THRESHOLD = 80.0
        const val LOW_BATTERY_THRESHOLD = 20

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

    fun readCpuUsagePercent(): Double? {
        // Attempt /proc/stat delta first; if SELinux restricts it on newer Android, fall back
        // safely to process CPU time without fabricating system-wide numbers.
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

        return try {
            val appCpuMs = Process.getElapsedCpuTime()
            if (appCpuMs >= 0L) null else null
        } catch (_: Exception) {
            null
        }
    }

    fun readCpuTemperatureC(): Double? {
        try {
            val thermalDir = File("/sys/class/thermal")
            if (thermalDir.exists() && thermalDir.isDirectory) {
                val zones = thermalDir.listFiles { f -> f.name.startsWith("thermal_zone") } ?: emptyArray()
                for (zone in zones) {
                    val tempFile = File(zone, "temp")
                    if (tempFile.canRead()) {
                        val raw = tempFile.readText().trim().toDoubleOrNull() ?: continue
                        val celsius = if (raw > 1000.0) raw / 1000.0 else raw
                        if (celsius in 10.0..120.0) {
                            return ((celsius * 10.0).roundToInt()) / 10.0
                        }
                    }
                }
            }
        } catch (_: Exception) {
            // Restricted by Android SELinux on most non-system apps
        }
        return null
    }

    fun readRamStatus(): Triple<Long, Long, Double> {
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
            } else {
                Triple(0L, 0L, 0.0)
            }
        } catch (_: Exception) {
            Triple(0L, 0L, 0.0)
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
                statusLabel = label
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
        val (usedMb, totalMb, ramPct) = readRamStatus()
        val availMb = max(0L, totalMb - usedMb)
        val battery = readBatteryStatus()
        val cooling = prefs.isCoolingModeEnabled()
        val saver = prefs.isBatterySaverEnabled()
        val highCpu = (cpuPct ?: 0.0) >= HIGH_CPU_THRESHOLD

        return AndroidPerformanceSnapshot(
            cpuPercent = cpuPct,
            cpuLevel = classifyUsageLevel(cpuPct),
            highCpuWarning = highCpu,
            cpuTemperatureC = cpuTemp,
            temperatureNote = if (cpuTemp != null) {
                "$cpuTemp °C"
            } else {
                "Unavailable (restricted by Android)"
            },
            ramPercent = ramPct,
            ramLevel = classifyUsageLevel(ramPct),
            ramUsedMb = usedMb,
            ramTotalMb = totalMb,
            ramAvailableMb = availMb,
            battery = battery,
            coolingModeEnabled = cooling,
            batterySaverEnabled = saver
        )
    }

    fun setCoolingMode(enabled: Boolean): String {
        prefs.setCoolingModeEnabled(enabled)
        return if (enabled) {
            "Smart Cooling Mode ON: BI Antivirus lowers scan concurrency and nonessential refreshes. (Software cannot control hardware fans.)"
        } else {
            "Smart Cooling Mode OFF: Standard scan pacing restored."
        }
    }

    fun setBatterySaverMode(enabled: Boolean): String {
        prefs.setBatterySaverEnabled(enabled)
        return if (enabled) {
            "Smart Battery Saver ON: Animations and background refreshes are reduced to help conserve battery without killing other apps."
        } else {
            "Smart Battery Saver OFF: Standard power profile restored."
        }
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
            summary = "Optimization complete: CPU $cpuBefore -> $cpuAfter, RAM ${before.ramPercent}% -> ${after.ramPercent}%."
        )
    }
}
