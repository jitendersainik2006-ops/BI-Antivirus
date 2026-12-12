package com.biantivirus.security

import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import com.biantivirus.security.core.AppScannerEngine
import com.biantivirus.security.core.SignatureDatabase
import com.biantivirus.security.core.WebReputationAuditor
import com.biantivirus.security.core.WebVerdict
import com.biantivirus.security.model.ScanVerdict
import org.junit.Assert.*
import org.junit.Test
import java.io.File

class AutoScanPolicyAndUpdateSecurityTest {

    @Test
    fun manifestContainsNoAutoScanBootReceiverOrBackgroundService() {
        val manifestCandidates = listOf(
            File("src/main/AndroidManifest.xml"),
            File("app/src/main/AndroidManifest.xml")
        )
        val manifestFile = manifestCandidates.firstOrNull { it.exists() }
        assertNotNull("AndroidManifest.xml should exist", manifestFile)
        val xml = manifestFile!!.readText()

        assertFalse("Must not register BOOT_COMPLETED", xml.contains("BOOT_COMPLETED"))
        assertFalse("Must not register <receiver> auto-scan triggers", xml.contains("<receiver"))
        assertFalse("Must not register PACKAGE_ADDED receiver", xml.contains("PACKAGE_ADDED"))
        assertTrue("Services must be non-exported", xml.contains("android:exported=\"false\""))
    }

    @Test
    fun appScannerSupportsExplicitUserCancellation() {
        val engine = AppScannerEngine(context = null, signatureDb = SignatureDatabase(null))
        assertFalse(engine.isScanCancelled())
        engine.cancelScan()
        assertTrue(engine.isScanCancelled())
    }

    @Test
    fun appScannerFlagsDebuggableBuildInUpdateSecurityCheck() {
        val engine = AppScannerEngine(context = null, signatureDb = SignatureDatabase(null))
        val pkg = PackageInfo().apply {
            packageName = "com.example.debugapp"
            versionName = "1.0"
            applicationInfo = ApplicationInfo().apply {
                flags = ApplicationInfo.FLAG_DEBUGGABLE
                targetSdkVersion = 26
            }
        }
        val res = engine.scanPackage(pkg, "Debug Test App")
        assertTrue(res.matchedRules.any { it.contains("UPDATE_SEC:DEBUGGABLE_APK") })
        assertTrue(res.matchedRules.any { it.contains("UPDATE_SEC:OUTDATED_TARGET_SDK") })
        assertEquals(ScanVerdict.SUSPICIOUS, res.verdict)
    }

    @Test
    fun webReputationAuditorDetectsPhishingAndAllowsSafeDomain() {
        val auditor = WebReputationAuditor()
        val phishing = auditor.auditUrl("https://secure-banking.login-verify.tk/auth")
        assertTrue(phishing.verdict == WebVerdict.PHISHING || phishing.verdict == WebVerdict.SUSPICIOUS)
        assertTrue(phishing.riskScore >= 60)

        val safe = auditor.auditUrl("https://www.google.com")
        assertEquals(WebVerdict.SAFE, safe.verdict)
    }
}
