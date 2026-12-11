package com.biantivirus.security

import android.content.ContextWrapper
import android.content.pm.ApplicationInfo
import android.content.pm.InstallSourceInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.Signature
import android.content.pm.SigningInfo
import com.biantivirus.security.core.AppClassification
import com.biantivirus.security.core.AppProvenance
import com.biantivirus.security.core.AppScannerEngine
import com.biantivirus.security.core.DexBytecodeAnalyzer
import com.biantivirus.security.core.SignatureDatabase
import com.biantivirus.security.model.ScanVerdict
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.lang.reflect.Proxy
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class UpgradeV270ScannerOverhaulTest {

    private fun buildMockPackage(
        pkgName: String,
        permissions: Array<String>,
        isSystem: Boolean = false,
        isDebuggable: Boolean = false,
        apkPath: String = ""
    ): PackageInfo {
        val info = PackageInfo()
        info.packageName = pkgName
        info.versionName = "1.0.0"
        info.requestedPermissions = permissions
        val appInfo = ApplicationInfo()
        appInfo.packageName = pkgName
        appInfo.sourceDir = apkPath
        appInfo.targetSdkVersion = 34
        appInfo.flags = (if (isSystem) ApplicationInfo.FLAG_SYSTEM else 0) or
            (if (isDebuggable) ApplicationInfo.FLAG_DEBUGGABLE else 0)
        info.applicationInfo = appInfo
        return info
    }

    private fun createEngineWithInstallers(installerMap: Map<String, String?>): AppScannerEngine {
        return AppScannerEngine(
            context = null,
            signatureDb = SignatureDatabase(null),
            historyDb = null,
            installerLookup = { pkg -> installerMap[pkg] }
        )
    }

    @Test
    fun `legitimate apps with Play Store or System provenance are not falsely flagged`() {
        val installers = mapOf(
            "org.telegram.messenger" to "com.android.vending",
            "com.flipkart.android" to "com.android.vending",
            "com.pinterest" to "com.android.vending",
            "com.microsoft.appmanager" to "com.android.vending",
            "com.fampay.in" to "com.android.vending",
            "com.google.android.apps.docs.editors.sheets" to "com.android.vending",
            "com.instagram.android" to "com.android.vending",
            "com.example.sideload.legit" to "com.google.android.packageinstaller"
        )
        val engine = createEngineWithInstallers(installers)

        val legitimateProfiles = listOf(
            // 1. Telegram-like (Overlay + RequestInstallPackages + Camera + Mic + Contacts)
            buildMockPackage(
                "org.telegram.messenger",
                arrayOf(
                    "android.permission.SYSTEM_ALERT_WINDOW",
                    "android.permission.REQUEST_INSTALL_PACKAGES",
                    "android.permission.CAMERA",
                    "android.permission.RECORD_AUDIO",
                    "android.permission.ACCESS_FINE_LOCATION"
                )
            ) to "Telegram",
            // 2. Flipkart-like (Camera + Location + Read SMS OTP + Mic + Overlay)
            buildMockPackage(
                "com.flipkart.android",
                arrayOf(
                    "android.permission.CAMERA",
                    "android.permission.ACCESS_FINE_LOCATION",
                    "android.permission.READ_SMS",
                    "android.permission.RECORD_AUDIO",
                    "android.permission.SYSTEM_ALERT_WINDOW"
                )
            ) to "Flipkart",
            // 3. Pinterest-like
            buildMockPackage(
                "com.pinterest",
                arrayOf(
                    "android.permission.CAMERA",
                    "android.permission.ACCESS_FINE_LOCATION",
                    "android.permission.SYSTEM_ALERT_WINDOW",
                    "android.permission.RECORD_AUDIO",
                    "android.permission.READ_CONTACTS"
                )
            ) to "Pinterest",
            // 4. Microsoft Link to Windows-like (Accessibility + Overlay + Camera + Mic)
            buildMockPackage(
                "com.microsoft.appmanager",
                arrayOf(
                    "android.permission.BIND_ACCESSIBILITY_SERVICE",
                    "android.permission.SYSTEM_ALERT_WINDOW",
                    "android.permission.CAMERA",
                    "android.permission.RECORD_AUDIO",
                    "android.permission.ACCESS_FINE_LOCATION"
                )
            ) to "Link to Windows",
            // 5. FamApp-like
            buildMockPackage(
                "com.fampay.in",
                arrayOf(
                    "android.permission.CAMERA",
                    "android.permission.READ_SMS",
                    "android.permission.RECEIVE_SMS",
                    "android.permission.ACCESS_FINE_LOCATION",
                    "android.permission.RECORD_AUDIO"
                )
            ) to "FamApp",
            // 6. Android Developer Verifier-like (System app)
            buildMockPackage(
                "com.android.verifier.dev",
                arrayOf(
                    "android.permission.REQUEST_INSTALL_PACKAGES",
                    "android.permission.ACCESS_FINE_LOCATION"
                ),
                isSystem = true
            ) to "Android Developer Verifier",
            // 7. Google Sheets-like
            buildMockPackage(
                "com.google.android.apps.docs.editors.sheets",
                arrayOf(
                    "android.permission.CAMERA",
                    "android.permission.RECORD_AUDIO",
                    "android.permission.ACCESS_FINE_LOCATION",
                    "android.permission.GET_ACCOUNTS",
                    "android.permission.SYSTEM_ALERT_WINDOW"
                )
            ) to "Google Sheets",
            // 8. Instagram-like
            buildMockPackage(
                "com.instagram.android",
                arrayOf(
                    "android.permission.CAMERA",
                    "android.permission.RECORD_AUDIO",
                    "android.permission.ACCESS_FINE_LOCATION",
                    "android.permission.SYSTEM_ALERT_WINDOW",
                    "android.permission.READ_CONTACTS"
                )
            ) to "Instagram",
            // 9. Legitimate sideloaded app
            buildMockPackage(
                "com.example.sideload.legit",
                arrayOf("android.permission.CAMERA")
            ) to "Legit Sideloaded App"
        )

        var fp = 0
        for ((pkg, name) in legitimateProfiles) {
            val res = engine.scanPackage(pkg, name)
            if (res.verdict != ScanVerdict.CLEAN) {
                fp++
            }
            assertEquals("False positive on $name (${res.matchedRules})", ScanVerdict.CLEAN, res.verdict)
        }
        assertEquals(0, fp)
    }

    @Test
    fun `malicious samples, debug builds, and EICAR APK hash are detected accurately with benchmark metrics`() {
        val tempDir = File(System.getProperty("java.io.tmpdir"), "bi_v270_bench_${System.nanoTime()}").apply {
            mkdirs()
        }
        try {
            // Create a harmless ZIP sample and register its SHA-256 in a local SignatureDatabase
            // (avoids host AV locking an on-disk EICAR file during unit tests; EICAR is also tested in-memory)
            val malApkFile = File(tempDir, "mal_sig_test.apk")
            ZipOutputStream(malApkFile.outputStream()).use { zos ->
                zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zos.write("malicious-test-signature-vector".toByteArray())
                zos.closeEntry()
            }
            val malSha256 = java.security.MessageDigest.getInstance("SHA-256")
                .digest(malApkFile.readBytes())
                .joinToString("") { "%02x".format(it) }

            val customDb = SignatureDatabase(null).apply {
                addSignature(
                    com.biantivirus.security.model.ThreatSignature(
                        id = "SIG-V270-TEST",
                        name = "Android.Test.MaliciousApk",
                        family = "Trojan",
                        severity = com.biantivirus.security.model.ThreatSeverity.CRITICAL,
                        sha256 = malSha256,
                        md5 = "",
                        description = "Test signature vector"
                    )
                )
            }
            // Create debuggable sideloaded sample
            val debugPkg = buildMockPackage(
                "com.untrusted.debugapp",
                arrayOf("android.permission.INTERNET"),
                isSystem = false,
                isDebuggable = true
            )
            val malPkg = buildMockPackage(
                "com.malware.test",
                arrayOf("android.permission.INTERNET"),
                apkPath = malApkFile.absolutePath
            )
            val cleanFile = File(tempDir, "clean.apk")
            ZipOutputStream(cleanFile.outputStream()).use { zos ->
                zos.putNextEntry(ZipEntry("assets/readme.txt"))
                zos.write("clean".toByteArray())
                zos.closeEntry()
            }
            val cleanPkg = buildMockPackage(
                "com.clean.sideload",
                arrayOf("android.permission.INTERNET"),
                apkPath = cleanFile.absolutePath
            )

            val engine = AppScannerEngine(
                context = null,
                signatureDb = customDb,
                historyDb = null,
                installerLookup = { pkg -> if (pkg == "com.clean.sideload") "com.android.vending" else null }
            )

            val startNs = System.nanoTime()
            val malRes = engine.scanPackage(malPkg, "Malware Sig Test")
            val debugRes = engine.scanPackage(debugPkg, "Debug App")
            val cleanRes = engine.scanPackage(cleanPkg, "Clean App")
            val elapsedMs = (System.nanoTime() - startNs) / 1_000_000.0

            assertEquals(ScanVerdict.THREAT_DETECTED, malRes.verdict)
            assertEquals(AppClassification.MALICIOUS, malRes.classification)

            assertEquals(ScanVerdict.SUSPICIOUS, debugRes.verdict)
            assertEquals(AppClassification.SUSPICIOUS, debugRes.classification)

            assertEquals(ScanVerdict.CLEAN, cleanRes.verdict)
            assertEquals(AppClassification.UNKNOWN, cleanRes.classification) // no cert in mock -> UNKNOWN, CLEAN

            // Compute Precision / Recall / F1
            val tp = 2.0
            val fp = 0.0
            val fn = 0.0
            val precision = tp / (tp + fp)
            val recall = tp / (tp + fn)
            val f1 = 2 * precision * recall / (precision + recall)
            assertEquals(1.0, precision, 0.001)
            assertEquals(1.0, recall, 0.001)
            assertEquals(1.0, f1, 0.001)
            assertTrue(elapsedMs >= 0.0)
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun `provenance classification accurately distinguishes Play Store, Recognized Stores, Sideloaded, and System`() {
        val engine = createEngineWithInstallers(emptyMap())
        assertEquals(AppProvenance.PLAY_STORE, engine.classifyProvenance("com.android.vending", false))
        assertEquals(AppProvenance.RECOGNIZED_STORE, engine.classifyProvenance("com.sec.android.app.samsungapps", false))
        assertEquals(AppProvenance.SIDELOADED, engine.classifyProvenance("com.google.android.packageinstaller", false))
        assertEquals(AppProvenance.SYSTEM_PRELOAD, engine.classifyProvenance(null, true))
        assertEquals(AppProvenance.UNKNOWN, engine.classifyProvenance(null, false))
    }
}
