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

enum class AppProvenance(val label: String) {
    PLAY_STORE("Google Play Store"),
    RECOGNIZED_STORE("Recognized App Store"),
    SYSTEM_PRELOAD("System / Preinstalled"),
    SIDELOADED("Sideloaded / Package Installer"),
    UNKNOWN("Unknown Install Source")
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
    val recommendedAction: String = "No action required.",
    val provenance: AppProvenance = AppProvenance.UNKNOWN,
    val signingHistoryCount: Int = 0,
    val inspectedComponents: List<String> = emptyList(),
    val uninspectedNotes: String? = null,
    val suspiciousComponent: String? = null,
    val confidenceMeaning: String = ""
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
    private val historyDb: ScanHistoryDatabase? = null,
    private val installerLookup: ((String) -> String?)? = null
) {

    @Volatile
    var resourceThrottleMs: Long = 0L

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
            val delayMs = resourceThrottleMs.coerceIn(0L, 1000L)
            if (delayMs > 0L) {
                try {
                    Thread.sleep(delayMs)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    break
                }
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
                classification = AppClassification.MALICIOUS,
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

        // 2. Application Provenance, Permissions & Multi-Indicator Behavioral Profiling
        val installerPkg = getInstallerPackage(pkg.packageName)
        val provenance = classifyProvenance(installerPkg, isSystem)
        val isTrustedStoreOrSystem = provenance == AppProvenance.PLAY_STORE ||
            provenance == AppProvenance.RECOGNIZED_STORE ||
            provenance == AppProvenance.SYSTEM_PRELOAD

        val requested = pkg.requestedPermissions?.toList() ?: emptyList()
        val suspiciousPerms = requested.filter { it in DANGEROUS_PERMISSIONS }

        val hasAccessibility = "android.permission.BIND_ACCESSIBILITY_SERVICE" in requested
        val hasOverlay = "android.permission.SYSTEM_ALERT_WINDOW" in requested
        val hasSms = "android.permission.RECEIVE_SMS" in requested || "android.permission.READ_SMS" in requested
        val hasDeviceAdmin = "android.permission.BIND_DEVICE_ADMIN" in requested
        val hasInstallPackages = "android.permission.REQUEST_INSTALL_PACKAGES" in requested

        val matchedRules = mutableListOf<String>()
        val inspectedComponents = mutableListOf<String>()
        var uninspectedNotes: String? = if (!apkFile.exists() || !apkFile.canRead()) {
            "Base APK is unreadable under current Android sandbox permissions; only package metadata was inspected."
        } else {
            null
        }
        inspectedComponents.add("Manifest & Permissions (${requested.size} declared)")

        var verdict = ScanVerdict.CLEAN
        var threatName: String? = null
        var threatFamily: String? = null
        var severity = ThreatSeverity.NONE
        var confidence = 0
        var suspiciousComponent: String? = null
        var reason = "No known malware signatures or multi-indicator malicious behaviors detected."

        // Sideloaded / Unverified-Source Multi-Permission Abuse Profiles
        // Play Store, Recognized Store, and System apps are NOT flagged by permissions alone.
        if (!isTrustedStoreOrSystem) {
            if (hasAccessibility && (hasOverlay || hasSms)) {
                verdict = ScanVerdict.THREAT_DETECTED
                threatName = "Trojan.AndroidOS.Banker.Heur"
                threatFamily = "BankingTrojan"
                severity = ThreatSeverity.CRITICAL
                confidence = 85
                suspiciousComponent = "AndroidManifest.xml (Accessibility + Overlay/SMS)"
                matchedRules.add("HEUR:BANKING_TROJAN_PROFILE (Accessibility + Overlay/SMS intercept)")
                reason = "Unverified-source application requests Accessibility Service combined with Overlay or SMS access, matching overlay banking trojan profiles."
            } else if (hasOverlay && hasInstallPackages) {
                verdict = ScanVerdict.SUSPICIOUS
                threatName = "Dropper.AndroidOS.Generic"
                threatFamily = "Dropper"
                severity = ThreatSeverity.HIGH
                confidence = 70
                suspiciousComponent = "AndroidManifest.xml (Overlay + RequestInstallPackages)"
                matchedRules.add("HEUR:DROPPER_PROFILE (Overlay + RequestInstallPackages)")
                reason = "Unverified-source application requests permission to overlay system windows and trigger APK installations, matching dropper staging patterns."
            } else if (hasDeviceAdmin && hasSms) {
                verdict = ScanVerdict.SUSPICIOUS
                threatName = "Spyware.AndroidOS.SmsStealer"
                threatFamily = "Spyware"
                severity = ThreatSeverity.HIGH
                confidence = 75
                suspiciousComponent = "AndroidManifest.xml (DeviceAdmin + SMS)"
                matchedRules.add("HEUR:SMS_STEALER_PROFILE (DeviceAdmin + SMS Access)")
                reason = "Unverified-source application requests Device Administrator privileges alongside SMS interception capabilities."
            }
        }

        // 3. App Update Security Checks (Debuggable Flag, Target SDK, Provenance)
        val isDebuggable = (appInfo?.flags?.and(ApplicationInfo.FLAG_DEBUGGABLE) ?: 0) != 0
        val targetSdk = appInfo?.targetSdkVersion ?: 34

        if (!isSystem && isDebuggable && !isTrustedStoreOrSystem) {
            matchedRules.add("UPDATE_SEC:DEBUGGABLE_APK")
            if (verdict == ScanVerdict.CLEAN) {
                verdict = ScanVerdict.SUSPICIOUS
                threatName = "Security.DebuggableBuild"
                threatFamily = "UpdateIntegrity"
                severity = ThreatSeverity.MEDIUM
                confidence = 60
                suspiciousComponent = "AndroidManifest.xml (FLAG_DEBUGGABLE)"
                reason = "Sideloaded application has FLAG_DEBUGGABLE enabled, which weakens runtime isolation."
            }
        }
        if (!isSystem && targetSdk in 1..27) {
            matchedRules.add("UPDATE_SEC:OUTDATED_TARGET_SDK ($targetSdk)")
        }

        // 4. Signing Certificate Identity, History & Repackaging Check
        val certSha256 = extractSigningCertSha256(pkg)
        val certHistoryCount = extractSigningHistoryCount(pkg)
        inspectedComponents.add("Signing Certificate (${if (certSha256.isNotEmpty()) certSha256.take(12) + "..." else "Unavailable"})")
        val trustedExpected = TRUSTED_OFFICIAL_SIGNERS[pkg.packageName]
        val evidence = mutableListOf<String>()
        evidence.add("PROVENANCE:${provenance.label}")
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
                suspiciousComponent = "APK Signing Certificate"
                val cloneRule = "SIG:REPACKAGED_CLONE_CERT_MISMATCH"
                matchedRules.add(cloneRule)
                evidence.add(cloneRule)
                reason = "Package '${pkg.packageName}' signing certificate ($certSha256) does not match the official publisher signature. Likely repackaged or cloned."
            } else if (verdict == ScanVerdict.CLEAN) {
                classification = AppClassification.VERIFIED
                confidence = 95
                evidence.add("CERT:OFFICIAL_PUBLISHER_VERIFIED")
            }
        } else if (isSystem && certSha256.isNotEmpty() && verdict == ScanVerdict.CLEAN) {
            classification = AppClassification.VERIFIED
            confidence = 85
            evidence.add("SYSTEM_SIGNED_PACKAGE")
        } else if (isTrustedStoreOrSystem && verdict == ScanVerdict.CLEAN) {
            // Provenance alone does NOT prove publisher identity; preserve UNKNOWN when unpinned
            classification = AppClassification.UNKNOWN
            evidence.add("STORE_PROVENANCE:${provenance.name}")
        }

        // 5. Multi-Layer Static APK, Split APK, Native Libs, X.509 Cert & Multi-DEX Analysis
        val splitDirs = appInfo?.splitSourceDirs?.toList().orEmpty()
        var accessibleSplits = 0
        var unreadableSplits = 0
        for (sp in splitDirs) {
            val sf = File(sp)
            if (sf.exists() && sf.canRead()) accessibleSplits++ else unreadableSplits++
        }
        if (splitDirs.isNotEmpty()) {
            inspectedComponents.add("Split APKs ($accessibleSplits/${splitDirs.size} accessible)")
            if (unreadableSplits > 0 && uninspectedNotes == null) {
                uninspectedNotes = "$unreadableSplits split APK(s) could not be read under sandbox permissions."
            }
        }

        if (apkFile.exists() && apkFile.canRead()) {
            inspectedComponents.add("Base APK Archive")
            val nativeLibCount = countNativeLibraries(apkFile)
            if (nativeLibCount > 0) {
                inspectedComponents.add("Native Libraries ($nativeLibCount .so entries)")
            }

            val certAudit = CertificateInspector.inspectApkSigningBlock(apkFile).let { v1 ->
                if (v1.parsed) v1 else (extractSigningCertBytes(pkg)?.let { CertificateInspector.inspectX509Bytes(it) } ?: v1)
            }
            if (certAudit.parsed && certAudit.findings.isNotEmpty() && !isTrustedStoreOrSystem) {
                matchedRules.addAll(certAudit.findings)
                evidence.add("X509_SUBJECT:${certAudit.subjectDn}")
                if (certAudit.isDebugCert && verdict == ScanVerdict.CLEAN) {
                    verdict = ScanVerdict.SUSPICIOUS
                    classification = AppClassification.SUSPICIOUS
                    threatName = "Security.DebugSignedApplication"
                    threatFamily = "CertificateAnomaly"
                    severity = ThreatSeverity.MEDIUM
                    confidence = 70
                    suspiciousComponent = "X.509 Signing Block"
                    reason = "Non-store application is signed with an Android Debug certificate (${certAudit.subjectDn}), unsuitable for production release."
                }
            }

            val embeddedPayloads = inspectApkEmbeddedPayloads(apkFile)
            val dexAudit = if (!isSystem) DexBytecodeAnalyzer.analyzeApkFile(apkFile) else DexAnalysisResult(dexFound = false)
            if (dexAudit.dexFound) {
                inspectedComponents.add("Multi-DEX (${dexAudit.dexFilesAnalyzed.size} DEX files, ${dexAudit.classCount} classes)")
            }

            // Corroborated Behavioral + DEX Rules (require multiple independent indicators; never a single API/permission)
            val hasMaliciousDexCombo = dexAudit.dexFound && dexAudit.apiCombinations.isNotEmpty()
            val hasHighDexRisk = dexAudit.dexFound && dexAudit.riskScore >= 60

            if (hasMaliciousDexCombo && hasAccessibility && (hasOverlay || hasSms)) {
                verdict = ScanVerdict.THREAT_DETECTED
                classification = AppClassification.MALICIOUS
                threatName = "Trojan.AndroidOS.Banker.MultiLayer"
                threatFamily = "BankingTrojan"
                severity = ThreatSeverity.CRITICAL
                confidence = maxOf(85, dexAudit.riskScore)
                suspiciousComponent = "DEX Bytecode + Accessibility/Overlay/SMS Permissions"
                matchedRules.add("HEUR:CORROBORATED_BANKING_TROJAN")
                matchedRules.addAll(dexAudit.apiCombinations)
                evidence.addAll(dexAudit.evidence)
                reason = "Corroborated multi-layer detection: high-risk DEX API combination (${dexAudit.apiCombinations.joinToString()}) paired with Accessibility and Overlay/SMS permissions."
            } else if (hasMaliciousDexCombo && hasDeviceAdmin && hasSms) {
                verdict = ScanVerdict.THREAT_DETECTED
                classification = AppClassification.MALICIOUS
                threatName = "Spyware.AndroidOS.SmsStealer.MultiLayer"
                threatFamily = "Spyware"
                severity = ThreatSeverity.CRITICAL
                confidence = maxOf(85, dexAudit.riskScore)
                suspiciousComponent = "DEX Bytecode + DeviceAdmin/SMS"
                matchedRules.add("HEUR:CORROBORATED_SMS_STEALER")
                matchedRules.addAll(dexAudit.apiCombinations)
                evidence.addAll(dexAudit.evidence)
                reason = "Corroborated multi-layer detection: malicious DEX combination paired with DeviceAdmin and SMS access."
            } else if (hasMaliciousDexCombo || (hasHighDexRisk && !isTrustedStoreOrSystem)) {
                matchedRules.addAll(dexAudit.indicators)
                matchedRules.addAll(dexAudit.apiCombinations)
                evidence.addAll(dexAudit.evidence)
                if (verdict == ScanVerdict.CLEAN) {
                    verdict = ScanVerdict.SUSPICIOUS
                    classification = AppClassification.SUSPICIOUS
                    threatName = "Heuristic.AndroidOS.CorroboratedDexRisk"
                    threatFamily = "SuspiciousBytecode"
                    severity = ThreatSeverity.HIGH
                    confidence = dexAudit.riskScore.coerceIn(60, 90)
                    suspiciousComponent = dexAudit.dexFilesAnalyzed.joinToString()
                    reason = "Multi-indicator Dalvik bytecode analysis detected correlated risk patterns: ${dexAudit.evidence.take(2).joinToString("; ")}"
                }
            } else if (embeddedPayloads.isNotEmpty() && !isTrustedStoreOrSystem && dexAudit.riskScore >= 25) {
                matchedRules.add("STATIC:CORROBORATED_EMBEDDED_PAYLOAD (${embeddedPayloads.joinToString()})")
                evidence.addAll(embeddedPayloads.map { "EMBEDDED_ASSET:$it" })
                if (verdict == ScanVerdict.CLEAN) {
                    verdict = ScanVerdict.SUSPICIOUS
                    classification = AppClassification.SUSPICIOUS
                    threatName = "Dropper.AndroidOS.EmbeddedPayload"
                    threatFamily = "Dropper"
                    severity = ThreatSeverity.HIGH
                    confidence = 75
                    suspiciousComponent = "assets/${embeddedPayloads.first()}"
                    reason = "Sideloaded APK contains hidden executable/DEX/APK payloads inside assets/ alongside suspicious bytecode indicators: ${embeddedPayloads.joinToString()}"
                }
            }
        }

        val confidenceMeaning = when {
            classification == AppClassification.MALICIOUS -> "High confidence ($confidence%): Strong multi-indicator or cryptographic evidence of malware/tampering."
            classification == AppClassification.SUSPICIOUS -> "Moderate confidence ($confidence%): Multiple independent risk indicators require manual review."
            classification == AppClassification.VERIFIED -> "Verified ($confidence%): Publisher/store provenance and signing integrity checked with zero malicious indicators."
            else -> "Informational: Insufficient evidence to verify publisher, and zero malicious indicators detected."
        }

        val recommendedAction = when (classification) {
            AppClassification.MALICIOUS -> "Uninstall this application manually via Android Settings and do not grant sensitive permissions."
            AppClassification.SUSPICIOUS -> "Review permissions, verify the install source, or rescan manually before continuing to use this app."
            AppClassification.VERIFIED -> "Verified package. No action required."
            AppClassification.UNKNOWN -> "No malicious indicators found (unverified third-party signer). Keep app updated from trusted sources."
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
            recommendedAction = recommendedAction,
            provenance = provenance,
            signingHistoryCount = certHistoryCount,
            inspectedComponents = inspectedComponents,
            uninspectedNotes = uninspectedNotes,
            suspiciousComponent = suspiciousComponent,
            confidenceMeaning = confidenceMeaning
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
        if (installerLookup != null) {
            return installerLookup.invoke(packageName)
        }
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

    private fun extractSigningCertBytes(pkg: PackageInfo): ByteArray? {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                pkg.signingInfo?.apkContentsSigners?.firstOrNull()?.toByteArray()
            } else {
                @Suppress("DEPRECATION")
                pkg.signatures?.firstOrNull()?.toByteArray()
            }
        } catch (_: Exception) {
            null
        }
    }

    fun extractSigningCertSha256(pkg: PackageInfo): String {
        return try {
            val sigBytes = extractSigningCertBytes(pkg) ?: return ""
            val digest = MessageDigest.getInstance("SHA-256").digest(sigBytes)
            digest.joinToString("") { "%02x".format(it) }
        } catch (_: Exception) {
            ""
        }
    }

    fun classifyProvenance(installerPkg: String?, isSystem: Boolean): AppProvenance {
        if (isSystem) return AppProvenance.SYSTEM_PRELOAD
        return when (installerPkg) {
            "com.android.vending" -> AppProvenance.PLAY_STORE
            "com.sec.android.app.samsungapps",
            "com.amazon.venezia",
            "com.huawei.appmarket",
            "com.xiaomi.market",
            "com.oppo.market",
            "com.heytap.market",
            "com.vivo.appstore",
            "com.oneplus.market" -> AppProvenance.RECOGNIZED_STORE
            "com.google.android.packageinstaller",
            "com.android.packageinstaller",
            "com.android.shell" -> AppProvenance.SIDELOADED
            null -> AppProvenance.UNKNOWN
            else -> AppProvenance.SIDELOADED
        }
    }

    fun extractSigningHistoryCount(pkg: PackageInfo): Int {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                pkg.signingInfo?.signingCertificateHistory?.size
                    ?: pkg.signingInfo?.apkContentsSigners?.size ?: 0
            } else {
                @Suppress("DEPRECATION")
                pkg.signatures?.size ?: 0
            }
        } catch (_: Exception) {
            0
        }
    }

    fun countNativeLibraries(apkFile: File): Int {
        var count = 0
        try {
            ZipFile(apkFile).use { zip ->
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    val name = entry.name.lowercase()
                    if (name.startsWith("lib/") && name.endsWith(".so")) {
                        count++
                    }
                }
            }
        } catch (_: Exception) {
        }
        return count
    }

    fun reportFalsePositiveLocally(threat: InstalledAppThreat, userNote: String = ""): Boolean {
        val ctx = context ?: return false
        return try {
            val outFile = File(ctx.filesDir, "false_positive_reports.jsonl")
            val json = org.json.JSONObject().apply {
                put("package", threat.packageName)
                put("verdict", threat.verdict.name)
                put("classification", threat.classification.name)
                put("sha256", threat.sha256)
                put("note", userNote)
                put("ts", System.currentTimeMillis())
            }
            outFile.appendText(json.toString() + "\n")
            true
        } catch (_: Exception) {
            false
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
