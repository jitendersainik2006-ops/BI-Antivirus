package com.biantivirus.security.core

import android.app.usage.UsageStatsManager
import android.content.Context
import java.util.concurrent.TimeUnit

data class AppUsageSummary(
    val packageName: String,
    val totalForegroundMinutes: Long,
    val lastTimeUsedMs: Long
)

data class UsageAccessReport(
    val permissionGranted: Boolean,
    val recentApps: List<AppUsageSummary>,
    val statusMessage: String
)

/**
 * Optional on-demand UsageStats analyzer.
 * Queries only the last 24 hours of aggregate foreground time when requested by the user.
 * Never uploads usage history and never monitors continuously without user action.
 */
class UsageAccessManager(private val context: Context) {

    fun queryRecentAppActivity(limit: Int = 15): UsageAccessReport {
        if (!PermissionHelper.isUsageAccessGranted(context)) {
            return UsageAccessReport(
                permissionGranted = false,
                recentApps = emptyList(),
                statusMessage = "Usage Access is not granted. Core scanning works without it; enable in Android Settings only if you want optional app-activity review."
            )
        }

        return try {
            val usm = context.getSystemService(Context.USAGE_STATS_SERVICE) as UsageStatsManager
            val end = System.currentTimeMillis()
            val start = end - TimeUnit.HOURS.toMillis(24)
            val stats = usm.queryUsageStats(UsageStatsManager.INTERVAL_DAILY, start, end).orEmpty()
            val summaries = stats
                .filter { it.totalTimeInForeground > 0L }
                .groupBy { it.packageName }
                .map { (pkg, entries) ->
                    AppUsageSummary(
                        packageName = pkg,
                        totalForegroundMinutes = TimeUnit.MILLISECONDS.toMinutes(entries.sumOf { it.totalTimeInForeground }),
                        lastTimeUsedMs = entries.maxOf { it.lastTimeUsed }
                    )
                }
                .sortedByDescending { it.totalForegroundMinutes }
                .take(limit)

            UsageAccessReport(
                permissionGranted = true,
                recentApps = summaries,
                statusMessage = "Analyzed ${summaries.size} active apps from the last 24 hours locally on device."
            )
        } catch (e: Exception) {
            UsageAccessReport(
                permissionGranted = true,
                recentApps = emptyList(),
                statusMessage = "Unable to read usage stats on this device: ${e.message ?: "restricted"}"
            )
        }
    }
}
