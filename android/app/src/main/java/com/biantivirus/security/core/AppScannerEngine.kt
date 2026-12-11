package com.biantivirus.security.core

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import com.biantivirus.security.model.ScanResult
import com.biantivirus.security.model.ScanVerdict
import com.biantivirus.security.model.ThreatSeverity
import com.biantivirus.security.storage.ScanHistoryDatabase
import java.io.File
import java.io.FileInputStream
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import java.util.zip.ZipFile

enum class AppClassification {
    VERIFIED,
    UNKNOWN,
    SUSPICIOUS,
    MALICIOUS
}

data class InstalledAppThreat(
    val packageName: String,
    val appName: String,
    val versionName: String,
    val versionCode: Long,
    val apkPath: String,
    val apkSize: Long,
    val isSystemApp: Boolean,
    val sha256: String,
    val md5: String,
    val verdict: ScanVerdict,
    val threatName: String?,
    val threatFamily: String?,
    val severity: ThreatSeverity,
    val matchedRules: List<String>,
    val suspiciousPermissions: List<String>,
    val confidenceScore: Int = 0,
    val explainableReason: String = "",
    val signingCertSha256: String = "",
    val classification: AppClassification = AppClassification.UNKNOWN,
    val evidence: List<String> = emptyList(),
    val recommendedAction: String = "No action required."
)

data class AppScanProgress(
    val currentAppName: String,
    val currentPackageName: String,
    val scannedCount: Int,
    val totalCount: Int,
    val threatCount: Int,
    val percentage: Float
)

class AppScannerEngine(
    private val context: Context? = null,
    private val signatureDb: SignatureDatabase,
    private val historyDb: ScanHistoryDatabase? = null
) {

    private val DANGEROUS_PERMISSIONS = setOf(
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.BIND_DEVICE_ADMIN",
        "android.permission.REQUEST_INSTALL_PACKAGES",
        "android.permission.RECEIVE_SMS",
        "android.permission.READ_SMS",
        "android.permission.SEND_SMS",
        "android.permission.RECORD_AUDIO",
        "android.permission.CAMERA",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.ACCESS_BACKGROUND_LOCATION",
        "android.permission.READ_CALL_LOG",
        "android.permission.WRITE_CALL_LOG",
        "android.permission.PROCESS_OUTGOING_CALLS"
    )

    private val cancelRequested = AtomicBoolean(false)
    private val pauseRequested = AtomicBoolean(false)

    fun cancelScan() {
        cancelRequested.set(true)
        pauseRequested.set(false)
    }

    fun pauseScan() {
        pauseRequested.set(true)
    }

    fun resumeScan() {
        pauseRequested.set(false)
    }

    fun isPaused(): Boolean = pauseRequested.get()

    fun isScanCancelled(): Boolean = cancelRequested.get()

    fun scanAllApps(
        includeSystemApps: Boolean = false,
        selectedPackages: Set<String>? = null,
        onProgress: ((AppScanProgress) -> Unit)? = null
    ): List<InstalledAppThreat> {
        cancelRequested.set(false)
        val ctx = context ?: return emptyList()
        val pm = ctx.packageManager
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            PackageManager.GET_PERMISSIONS or PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            @Suppress("DEPRECATION")
            PackageManager.GET_PERMISSIONS or PackageManager.GET_SIGNATURES
        }

        val allPackages = try {
            pm.getInstalledPackages(flags)
        } catch (e: Exception) {
            emptyList<PackageInfo>()
        }

        // Filter: selected packages if specified, otherwise prioritize third-party apps
        val targetPackages = allPackages.filter { pkg ->
            if (selectedPackages != null) {
                pkg.packageName in selectedPackages
            } else {
                val isSystem = (pkg.applicationInfo?.flags?.and(ApplicationInfo.FLAG_SYSTEM) ?: 0) != 0
                includeSystemApps || !isSystem
            }
        }

        val total = targetPackages.size
        var scanned = 0
        var threatsFound = 0
        val results = mutableListOf<InstalledAppThreat>()

        for (pkg in targetPackages) {
            if (Thread.currentThread().isInterrupted || cancelRequested.get()) {
                break
            }
            while (pauseRequested.get() && !cancelRequested.get() && !Thread.currentThread().isInterrupted) {
                try {
                    Thread.sleep(150)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    break
                }
            }
            if (Thread.currentThread().isInterrupted || cancelRequested.get()) {
                break
            }
            val appInfo = pkg.applicationInfo ?: continue
            val appName = try {
                pm.getApplicationLabel(appInfo).toString()
            } catch (_: Exception) {
                pkg.packageName
            }

            scanned++
            val progressPercent = if (total > 0) scanned.toFloat() / total.toFloat() else 1.0f
            onProgress?.invoke(
                AppScanProgress(
                    currentAppName = appName,
                    currentPackageName = pkg.packageName,
                    scannedCount = scanned,
                    totalCount = total,
                    threatCount = threatsFound,
                    percentage = progressPercent
                )
            )

            val threat = scanPackage(pkg, appName)
            if (threat.verdict == ScanVerdict.THREAT_DETECTED || threat.verdict == ScanVerdict.SUSPICIOUS) {
                threatsFound++
                results.add(threat)
            } else {
                results.add(threat)
            }
        }

        return results
    }

    fun scanPackage(pkg: PackageInfo, appName: String): InstalledAppThreat {
        val appInfo = pkg.applicationInfo
        val isSystem = (appInfo?.flags?.and(ApplicationInfo.FLAG_SYSTEM) ?: 0) != 0
        val apkPath = appInfo?.sourceDir ?: ""
        val apkFile = File(apkPath)
        val apkSize = if (apkFile.exists()) apkFile.length() else 0L

        val vCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            pkg.longVersionCode
        } else {
            @Suppress("DEPRECATION")
            pkg.versionCode.toLong()
        }
        val vName = pkg.versionName ?: "1.0"

        // Calculate APK digests (read streaming safely up to 32MB for quick analysis)
        var sha256 = ""
        var md5 = ""
        if (apkFile.exists() && apkFile.canRead()) {
            try {
                val hashes = calculateApkHashes(apkFile)
                sha256 = hashes.first
                md5 = hashes.second
            } catch (_: Exception) {
                // Fallback if permissions restrict reading
            }
        }

        // 1. Signature Database Lookup
        val sigMatch = if (sha256.isNotEmpty()) signatureDb.findBySha256(sha256) else null
            ?: if (md5.isNotEmpty()) signatureDb.findByMd5(md5) else null

        if (sigMatch != null) {
            val threat = InstalledAppThreat(
                packageName = pkg.packageName,
                appName = appName,
                versionName = vName,
                versionCode = vCode,
                apkPath = apkPath,
                apkSize = apkSize,
                isSystemApp = isSystem,
                sha256 = sha256,
                md5 = md5,
                verdict = ScanVerdict.THREAT_DETECTED,
                threatName = sigMatch.name,
                threatFamily = sigMatch.family,
                severity = sigMatch.severity,
                matchedRules = listOf("SIG:EXACT_HASH_MATCH (${sigMatch.id})"),
                suspiciousPermissions = emptyList(),
                confidenceScore = 99,
                explainableReason = "Exact cryptographic hash match found in Black Intel threat intelligence database (${sigMatch.id}). Confirmed malicious package signature."
            )
            recordThreatInHistory(threat)
            return threat
        }

        // 2. Permission Profiling & Anomaly Detection
        val requested = pkg.requestedPermissions?.toList() ?: emptyList()
        val suspiciousPerms = requested.filter { it in DANGEROUS_PERMISSIONS }

        val hasAccessibility = "android.permission.BIND_ACCESSIBILITY_SERVICE" in requested
        val hasOverlay = "android.permission.SYSTEM_ALERT_WINDOW" in requested
        val hasSms = "android.permission.RECEIVE_SMS" in requested || "android.permission.READ_SMS" in requested
        val hasDeviceAdmin = "android.permission.BIND_DEVICE_ADMIN" in requested
        val hasInstallPackages = "android.permission.REQUEST_INSTALL_PACKAGES" in requested

        val matchedRules = mutableListOf<String>()
        var verdict = ScanVerdict.CLEAN
        var threatName: String? = null
        var threatFamily: String? = null
        var severity = ThreatSeverity.NONE
        var confidence = 5
        var reason = "No known malicious signatures or hazardous permission abuse combinations detected."

        // Heuristic Banking Trojan Pattern: Accessibility + Overlay + SMS
        if (hasAccessibility && (hasOverlay || hasSms)) {
            verdict = ScanVerdict.THREAT_DETECTED
            threatName = "Trojan.AndroidOS.Banker.Heur"
            threatFamily = "BankingTrojan"
            severity = ThreatSeverity.CRITICAL
            confidence = 85
            matchedRules.add("HEUR:BANKING_TROJAN_PROFILE (Accessibility + Overlay/SMS intercept)")
            reason = "Application requests Accessibility Service (BIND_ACCESSIBILITY_SERVICE) combined with SYSTEM_ALERT_WINDOW or SMS access. This behavior is strongly characteristic of overlay banking trojans and credential harvesting."
        } else if (hasOverlay && hasInstallPackages && !isSystem) {
            verdict = ScanVerdict.SUSPICIOUS
            threatName = "Dropper.AndroidOS.Generic"
            threatFamily = "Dropper"
            severity = ThreatSeverity.HIGH
            confidence = 70
            matchedRules.add("HEUR:DROPPER_PROFILE (Overlay + RequestInstallPackages)")
            reason = "Application requests permission to overlay system windows and trigger APK installations, matching known dropper/loader staging patterns."
        } else if (hasDeviceAdmin && hasSms && !isSystem) {
            verdict = ScanVerdict.SUSPICIOUS
            threatName = "Spyware.AndroidOS.SmsStealer"
            threatFamily = "Spyware"
            severity = ThreatSeverity.HIGH
            confidence = 75
            matchedRules.add("HEUR:SMS_STEALER_PROFILE (DeviceAdmin + SMS Access)")
            reason = "Application requests Device Administrator privileges alongside SMS interception capabilities, characteristic of persistent SMS spyware."
        } else if (suspiciousPerms.size >= 5 && !isSystem) {
            verdict = ScanVerdict.SUSPICIOUS
            threatName = "Heuristic.HighRiskPermissions"
            threatFamily = "PrivilegeAbuse"
            severity = ThreatSeverity.MEDIUM
            confidence = 45
            matchedRules.add("HEUR:EXCESSIVE_DANGEROUS_PERMISSIONS (${suspiciousPerms.size} high-risk)")
            reason = "Application requests ${suspiciousPerms.size} high-risk permissions without matching a specific known malware family. User review recommended before granting runtime privileges."
        }

        // 3. App Update Security Checks (Installer Source, Debuggable Flag, Target SDK)
        val isDebuggable = (appInfo?.flags?.and(ApplicationInfo.FLAG_DEBUGGABLE) ?: 0) != 0
        val targetSdk = appInfo?.targetSdkVersion ?: 34
        val installerPkg = getInstallerPackage(pkg.packageName)

        if (!isSystem && isDebuggable) {
            matchedRules.add("UPDATE_SEC:DEBUGGABLE_APK")
            if (verdict == ScanVerdict.CLEAN) {
                verdict = ScanVerdict.SUSPICIOUS
                threatName = "Security.DebuggableBuild"
                threatFamily = "UpdateIntegrity"
                severity = ThreatSeverity.MEDIUM
                confidence = 55
                reason = "Application is built with FLAG_DEBUGGABLE enabled, which weakens runtime isolation and update integrity."
            }
        }
        if (!isSystem && targetSdk in 1..27) {
            matchedRules.add("UPDATE_SEC:OUTDATED_TARGET_SDK ($targetSdk)")
            if (verdict == ScanVerdict.CLEAN) {
                reason = "$reason Note: targets older Android SDK $targetSdk."
            }
        }
        if (!isSystem && installerPkg == null && context != null) {
            matchedRules.add("UPDATE_SEC:UNKNOWN_INSTALL_SOURCE")
        }

        // 4. Signing Certificate Identity & Repackaging / Clone Check
        val certSha256 = extractSigningCertSha256(pkg)
        val trustedExpected = TRUSTED_OFFICIAL_SIGNERS[pkg.packageName]
        val evidence = mutableListOf<String>()
        evidence.addAll(matchedRules)

        var classification = when (verdict) {
            ScanVerdict.THREAT_DETECTED -> AppClassification.MALICIOUS
            ScanVerdict.SUSPICIOUS -> AppClassification.SUSPICIOUS
            else -> AppClassification.UNKNOWN
        }

        if (trustedExpected != null && certSha256.isNotEmpty()) {
            if (!certSha256.equals(trustedExpected, ignoreCase = true)) {
                verdict = ScanVerdict.THREAT_DETECTED
                classification = AppClassification.MALICIOUS
                threatName = "Trojan.AndroidOS.RepackagedClone"
                threatFamily = "RepackagedApp"
                severity = ThreatSeverity.CRITICAL
                confidence = 95
                val cloneRule = "SIG:REPACKAGED_CLONE_CERT_MISMATCH"
                matchedRules.add(cloneRule)
                evidence.add(cloneRule)
                reason = "Package '${pkg.packageName}' signing certificate ($certSha256) does not match the official publisher signature. Likely repackaged or cloned."
            } else if (verdict == ScanVerdict.CLEAN) {
                classification = AppClassification.VERIFIED
                confidence = 95
                evidence.add("CERT:OFFICIAL_PUBLISHER_VERIFIED")
            }
        } else if (isSystem && verdict == ScanVerdict.CLEAN) {
            classification = AppClassification.VERIFIED
            evidence.add("SYSTEM_SIGNED_PACKAGE")
        }

        // 5. Static APK Archive Inspection (embedded payloads in assets/, X.509 cert & DEX bytecode)
        if (apkFile.exists() && apkFile.canRead()) {
            val certAudit = CertificateInspector.inspectApkSigningBlock(apkFile)
            if (certAudit.parsed && certAudit.findings.isNotEmpty() && !isSystem) {
                matchedRules.addAll(certAudit.findings)
                evidence.add("X509_SUBJECT:${certAudit.subjectDn}")
                if (certAudit.isDebugCert && verdict == ScanVerdict.CLEAN) {
                    verdict = ScanVerdict.SUSPICIOUS
                    classification = AppClassification.SUSPICIOUS
                    threatName = "Security.DebugSignedApplication"
                    threatFamily = "CertificateAnomaly"
                    severity = ThreatSeverity.MEDIUM
                    confidence = 65
                    reason = "Application is signed with an Android Debug certificate (${certAudit.subjectDn}), unsuitable for production release."
                }
            }

            val embeddedPayloads = inspectApkEmbeddedPayloads(apkFile)
            if (embeddedPayloads.isNotEmpty()) {
                matchedRules.add("STATIC:EMBEDDED_APK_OR_DEX_IN_ASSETS (${embeddedPayloads.joinToString()})")
                evidence.addAll(embeddedPayloads.map { "EMBEDDED_ASSET:$it" })
                if (verdict == ScanVerdict.CLEAN) {
                    verdict = ScanVerdict.SUSPICIOUS
                    classification = AppClassification.SUSPICIOUS
                    threatName = "Dropper.AndroidOS.EmbeddedPayload"
                    threatFamily = "Dropper"
                    severity = ThreatSeverity.HIGH
                    confidence = 75
                    reason = "APK contains hidden executable/DEX/APK payloads inside assets/: ${embeddedPayloads.joinToString()}"
                }
            }

            if (!isSystem) {
                val dexAudit = DexBytecodeAnalyzer.analyzeApkFile(apkFile)
                if (dexAudit.dexFound && dexAudit.riskScore >= 50) {
                    matchedRules.addAll(dexAudit.indicators)
                    evidence.addAll(dexAudit.evidence)
                    if (verdict == ScanVerdict.CLEAN) {
                        verdict = ScanVerdict.SUSPICIOUS
                        classification = AppClassification.SUSPICIOUS
                        threatName = "Heuristic.AndroidOS.DexRiskProfile"
                        threatFamily = "SuspiciousBytecode"
                        severity = ThreatSeverity.HIGH
                        confidence = dexAudit.riskScore.coerceIn(50, 90)
                        reason = "Dalvik bytecode analysis detected risky behaviors: ${dexAudit.evidence.take(2).joinToString("; ")}"
                    }
                }
            }
        }

        val recommendedAction = when (classification) {
            AppClassification.MALICIOUS -> "Uninstall this application immediately and avoid granting permissions."
            AppClassification.SUSPICIOUS -> "Review permissions and verify the install source before continuing to use this app."
            AppClassification.VERIFIED -> "Verified official package. No action required."
            AppClassification.UNKNOWN -> "No malicious indicators found (unverified third-party signer). Keep app updated from trusted stores."
        }

        val result = InstalledAppThreat(
            packageName = pkg.packageName,
            appName = appName,
            versionName = vName,
            versionCode = vCode,
            apkPath = apkPath,
            apkSize = apkSize,
            isSystemApp = isSystem,
            sha256 = sha256,
            md5 = md5,
            verdict = verdict,
            threatName = threatName,
            threatFamily = threatFamily,
            severity = severity,
            matchedRules = matchedRules,
            suspiciousPermissions = suspiciousPerms,
            confidenceScore = confidence,
            explainableReason = reason,
            signingCertSha256 = certSha256,
            classification = classification,
            evidence = evidence,
            recommendedAction = recommendedAction
        )

        if (verdict != ScanVerdict.CLEAN) {
            recordThreatInHistory(result)
        }

        return result
    }

    private fun calculateApkHashes(apkFile: File): Pair<String, String> {
        val sha256Digest = MessageDigest.getInstance("SHA-256")
        val md5Digest = MessageDigest.getInstance("MD5")
        val buffer = ByteArray(65536)

        FileInputStream(apkFile).use { input ->
            var bytesRead: Int
            while (input.read(buffer).also { bytesRead = it } != -1) {
                sha256Digest.update(buffer, 0, bytesRead)
                md5Digest.update(buffer, 0, bytesRead)
            }
        }

        val sha256 = sha256Digest.digest().joinToString("") { "%02x".format(it) }
        val md5 = md5Digest.digest().joinToString("") { "%02x".format(it) }
        return Pair(sha256, md5)
    }

    private fun recordThreatInHistory(threat: InstalledAppThreat) {
        historyDb?.recordScan(
            ScanResult(
                scanId = "APP-" + UUID.randomUUID().toString().substring(0, 8).uppercase(),
                fileName = "${threat.appName} (${threat.packageName})",
                filePath = threat.apkPath,
                fileSize = threat.apkSize,
                sha256 = threat.sha256,
                md5 = threat.md5,
                entropy = 0.0,
                verdict = threat.verdict,
                threatName = threat.threatName,
                threatFamily = threat.threatFamily,
                severity = threat.severity,
                matchedRules = threat.matchedRules
            )
        )
    }

    private fun getInstallerPackage(packageName: String): String? {
        val pm = context?.packageManager ?: return null
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                pm.getInstallSourceInfo(packageName).installingPackageName
            } else {
                @Suppress("DEPRECATION")
                pm.getInstallerPackageName(packageName)
            }
        } catch (_: Exception) {
            null
        }
    }

    fun extractSigningCertSha256(pkg: PackageInfo): String {
        return try {
            val sigBytes = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                pkg.signingInfo?.apkContentsSigners?.firstOrNull()?.toByteArray()
            } else {
                @Suppress("DEPRECATION")
                pkg.signatures?.firstOrNull()?.toByteArray()
            } ?: return ""
            val digest = MessageDigest.getInstance("SHA-256").digest(sigBytes)
            digest.joinToString("") { "%02x".format(it) }
        } catch (_: Exception) {
            ""
        }
    }

    fun inspectApkEmbeddedPayloads(apkFile: File): List<String> {
        val findings = mutableListOf<String>()
        try {
            ZipFile(apkFile).use { zip ->
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    val name = entry.name.lowercase()
                    if (name.startsWith("assets/") && (name.endsWith(".apk") || name.endsWith(".dex") || name.endsWith(".elf"))) {
                        findings.add(entry.name)
                    }
                }
            }
        } catch (_: Exception) {
        }
        return findings
    }

    companion object {
        const val SANDBOX_LIMITATION_NOTICE =
            "Android sandboxing protects private data directories of other apps. BI Antivirus inspects " +
                "accessible installed APKs, manifests, DEX bytecode, signing certificates, and user-selected files."
        val TRUSTED_OFFICIAL_SIGNERS: Map<String, String> = mapOf(
            "com.biantivirus.security" to "246a5726817e1afb96b3f107ca00e88a76636f62c3d50109ad9f0e1109641917"
        )
    }
}
