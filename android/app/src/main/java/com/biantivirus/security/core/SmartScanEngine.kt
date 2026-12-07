package com.biantivirus.security.core

import android.content.Context
import android.os.Environment
import android.os.StatFs
import com.biantivirus.security.model.CheckStatus
import com.biantivirus.security.model.ScanVerdict
import com.biantivirus.security.model.ThreatSeverity
import com.biantivirus.security.posture.DevicePostureAuditor
import java.io.File
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean

enum class SmartFixAction {
    CLEAN_APP_CACHE,
    UNINSTALL_APP,
    OPEN_SECURITY_SETTINGS,
    OPEN_STORAGE_SETTINGS,
    MANUAL_ONLY
}

data class SmartScanIssue(
    val issueId: String,
    val title: String,
    val category: String,
    val severity: ThreatSeverity,
    val location: String,
    val explanation: String,
    val recommendation: String,
    val autoFixable: Boolean = false,
    val reclaimableBytes: Long = 0L,
    val fixAction: SmartFixAction = SmartFixAction.MANUAL_ONLY,
    val packageName: String? = null,
    val resolved: Boolean = false,
    val resolutionNote: String = ""
)

data class SmartScanReport(
    val scanId: String,
    val healthScore: Int,
    val statusLabel: String,
    val issues: List<SmartScanIssue>,
    val cacheBytesReclaimable: Long,
    val cacheFilesCount: Int,
    val appsScanned: Int,
    val freeStorageGb: Double,
    val totalStorageGb: Double,
    val cancelled: Boolean = false
)

data class BoostPreview(
    val fixableCount: Int,
    val expectedReclaimBytes: Long,
    val actions: List<String>
)

data class BoostResult(
    val fixedCount: Int,
    val bytesRecovered: Long,
    val newHealthScore: Int,
    val remainingCount: Int,
    val details: List<String>
)

/**
 * User-initiated Android Smart Scan & Safe Rocket Boost Engine.
 * Strictly obeys Android's sandbox & auto-scan policy:
 * - Never starts automatically on startup, boot, install, or background.
 * - Never touches other apps' private data or personal photos/videos/documents.
 */
class SmartScanEngine(
    private val context: Context?,
    private val appScannerEngine: AppScannerEngine,
    private val postureAuditor: DevicePostureAuditor?
) {
    private val cancelRequested = AtomicBoolean(false)

    fun cancelScan() {
        cancelRequested.set(true)
        appScannerEngine.cancelScan()
    }

    fun isScanCancelled(): Boolean = cancelRequested.get()

    fun calculateHealthScore(issues: List<SmartScanIssue>): Int {
        var score = 100
        for (issue in issues) {
            if (issue.resolved) continue
            score -= when (issue.severity) {
                ThreatSeverity.CRITICAL -> 25
                ThreatSeverity.HIGH -> 15
                ThreatSeverity.MEDIUM -> 7
                ThreatSeverity.LOW -> 3
                ThreatSeverity.NONE -> 0
            }
        }
        return score.coerceIn(0, 100)
    }

    fun runSmartScan(
        cacheDirsOverride: List<File>? = null,
        onProgress: ((Int, String) -> Unit)? = null
    ): SmartScanReport {
        cancelRequested.set(false)
        val issues = mutableListOf<SmartScanIssue>()

        // 1. Installed App Security & Update Integrity Scan
        onProgress?.invoke(15, "Analyzing installed applications & update integrity...")
        val appResults = if (context != null) {
            appScannerEngine.scanAllApps(includeSystemApps = false) { prog ->
                val pct = 15 + (prog.percentage * 45).toInt()
                onProgress?.invoke(pct, "Checking ${prog.currentAppName}...")
            }
        } else {
            emptyList()
        }

        for (appThreat in appResults) {
            if (appThreat.verdict == ScanVerdict.THREAT_DETECTED || appThreat.verdict == ScanVerdict.SUSPICIOUS) {
                issues.add(
                    SmartScanIssue(
                        issueId = "APP-${UUID.randomUUID().toString().take(8).uppercase()}",
                        title = "${appThreat.appName}: ${appThreat.threatName ?: "Suspicious App"}",
                        category = "APP_SECURITY",
                        severity = appThreat.severity,
                        location = appThreat.packageName,
                        explanation = appThreat.explainableReason,
                        recommendation = "Review app permissions or uninstall if unrecognized.",
                        autoFixable = false,
                        fixAction = SmartFixAction.UNINSTALL_APP,
                        packageName = appThreat.packageName
                    )
                )
            }
        }

        // 2. Safe App Cache & Temp Inspection (only this app's cache dirs)
        onProgress?.invoke(70, "Checking safely removable application cache...")
        val cacheDirs = cacheDirsOverride ?: listOfNotNull(context?.cacheDir, context?.externalCacheDir)
        var cacheBytes = 0L
        var cacheCount = 0
        for (dir in cacheDirs) {
            if (cancelRequested.get()) break
            if (dir.exists() && dir.isDirectory) {
                dir.walkTopDown().filter { it.isFile }.forEach { f ->
                    cacheBytes += f.length()
                    cacheCount++
                }
            }
        }
        if (cacheCount > 0) {
            issues.add(
                SmartScanIssue(
                    issueId = "CACHE-${UUID.randomUUID().toString().take(8).uppercase()}",
                    title = "App Temporary Cache ($cacheCount files)",
                    category = "JUNK_CACHE",
                    severity = ThreatSeverity.LOW,
                    location = "App Sandbox Cache",
                    explanation = "Temporary cache files occupying ${cacheBytes / 1024} KB can be safely cleared without affecting user files.",
                    recommendation = "Clear safe application cache using Rocket Boost.",
                    autoFixable = true,
                    reclaimableBytes = cacheBytes,
                    fixAction = SmartFixAction.CLEAN_APP_CACHE
                )
            )
        }

        // 3. Device Security Posture Audit
        onProgress?.invoke(85, "Checking Android device security posture...")
        if (postureAuditor != null && !cancelRequested.get()) {
            try {
                val posture = postureAuditor.auditPosture()
                for (chk in posture.checks) {
                    if (chk.status == CheckStatus.FAIL || chk.status == CheckStatus.WARN) {
                        issues.add(
                            SmartScanIssue(
                                issueId = "POSTURE-${chk.checkId}",
                                title = chk.name,
                                category = "DEVICE_SECURITY",
                                severity = if (chk.status == CheckStatus.FAIL) ThreatSeverity.HIGH else ThreatSeverity.MEDIUM,
                                location = chk.category,
                                explanation = chk.details,
                                recommendation = chk.recommendation,
                                autoFixable = false,
                                fixAction = SmartFixAction.OPEN_SECURITY_SETTINGS
                            )
                        )
                    }
                }
            } catch (_: Exception) {
            }
        }

        // 4. Storage Telemetry
        onProgress?.invoke(95, "Checking available device storage...")
        var freeGb = 0.0
        var totalGb = 0.0
        try {
            val stat = StatFs(Environment.getDataDirectory().path)
            val avail = stat.availableBytes
            val total = stat.totalBytes
            freeGb = Math.round((avail / (1024.0 * 1024.0 * 1024.0)) * 10.0) / 10.0
            totalGb = Math.round((total / (1024.0 * 1024.0 * 1024.0)) * 10.0) / 10.0
            if (total > 0 && (avail.toDouble() / total.toDouble()) < 0.10) {
                issues.add(
                    SmartScanIssue(
                        issueId = "STORAGE-LOW",
                        title = "Low Internal Storage (${freeGb} GB free)",
                        category = "STORAGE",
                        severity = ThreatSeverity.MEDIUM,
                        location = "Internal Storage",
                        explanation = "Less than 10% storage space remains, which can slow down Android updates and apps.",
                        recommendation = "Open Android Storage Settings to review large unused apps or downloads.",
                        autoFixable = false,
                        fixAction = SmartFixAction.OPEN_STORAGE_SETTINGS
                    )
                )
            }
        } catch (_: Exception) {
        }

        val score = calculateHealthScore(issues)
        val status = when {
            score >= 85 -> "OPTIMAL"
            score >= 60 -> "ATTENTION NEEDED"
            else -> "AT RISK"
        }
        onProgress?.invoke(100, if (cancelRequested.get()) "Smart Scan cancelled." else "Smart Scan complete.")

        return SmartScanReport(
            scanId = "SMART-${UUID.randomUUID().toString().take(8).uppercase()}",
            healthScore = score,
            statusLabel = status,
            issues = issues,
            cacheBytesReclaimable = cacheBytes,
            cacheFilesCount = cacheCount,
            appsScanned = appResults.size,
            freeStorageGb = freeGb,
            totalStorageGb = totalGb,
            cancelled = cancelRequested.get()
        )
    }

    fun previewBoostPlan(issues: List<SmartScanIssue>): BoostPreview {
        val fixable = issues.filter { it.autoFixable && !it.resolved }
        return BoostPreview(
            fixableCount = fixable.size,
            expectedReclaimBytes = fixable.sumOf { it.reclaimableBytes },
            actions = fixable.map { "• ${it.title}" }
        )
    }

    fun applyRocketBoost(
        issues: List<SmartScanIssue>,
        confirmed: Boolean,
        cacheDirsOverride: List<File>? = null
    ): Pair<List<SmartScanIssue>, BoostResult> {
        require(confirmed) { "Explicit user confirmation is required before running Rocket Boost." }

        var fixed = 0
        var recovered = 0L
        val details = mutableListOf<String>()
        val cacheDirs = cacheDirsOverride ?: listOfNotNull(context?.cacheDir, context?.externalCacheDir)

        val updated = issues.map { issue ->
            if (issue.autoFixable && !issue.resolved && issue.fixAction == SmartFixAction.CLEAN_APP_CACHE) {
                var removedBytes = 0L
                var removedFiles = 0
                for (dir in cacheDirs) {
                    if (dir.exists() && dir.isDirectory) {
                        dir.walkBottomUp().forEach { f ->
                            if (f != dir && f.isFile) {
                                val sz = f.length()
                                if (f.delete()) {
                                    removedBytes += sz
                                    removedFiles++
                                }
                            }
                        }
                    }
                }
                fixed++
                recovered += removedBytes
                val note = "Cleared $removedFiles safe cache file(s) (${removedBytes / 1024} KB)."
                details.add(note)
                issue.copy(resolved = true, resolutionNote = note)
            } else {
                issue
            }
        }

        val newScore = calculateHealthScore(updated)
        val remaining = updated.count { !it.resolved }
        return Pair(
            updated,
            BoostResult(
                fixedCount = fixed,
                bytesRecovered = recovered,
                newHealthScore = newScore,
                remainingCount = remaining,
                details = details
            )
        )
    }
}
