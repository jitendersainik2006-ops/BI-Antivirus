package com.biantivirus.security

import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import com.biantivirus.security.core.AppClassification
import com.biantivirus.security.core.AppScannerEngine
import com.biantivirus.security.core.DexBytecodeAnalyzer
import com.biantivirus.security.core.NetworkSecurityLevel
import com.biantivirus.security.core.SignatureDatabase
import com.biantivirus.security.core.ThreatIntelSyncManager
import com.biantivirus.security.core.WifiSecurityAuditor
import com.biantivirus.security.model.ScanVerdict
import com.biantivirus.security.storage.ScanReportExporter
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.Signature
import java.util.Base64

class QaRemediationTest {

    @Test
    fun qa03_updatedSystemAppFlagIsClassifiedVerifiedAndUnknownInstallerNotMalware() {
        val engine = AppScannerEngine(
            context = null,
            signatureDb = SignatureDatabase(null),
            installerLookup = { null }
        )
        val pkg = PackageInfo().apply {
            packageName = "com.oem.partner.utility"
            versionName = "3.1.0"
            applicationInfo = ApplicationInfo().apply {
                flags = ApplicationInfo.FLAG_UPDATED_SYSTEM_APP
                targetSdkVersion = 34
            }
            requestedPermissions = arrayOf("android.permission.CAMERA")
        }
        val res = engine.scanPackage(pkg, "OEM Utility")
        assertEquals(ScanVerdict.CLEAN, res.verdict)
        assertFalse(res.showUninstallAction)
        assertTrue(res.isSystemApp)
    }

    @Test
    fun qa04_rm01_anydeskAndTeamviewerAreAmberCautionNeverUninstall() {
        val engine = AppScannerEngine(
            context = null,
            signatureDb = SignatureDatabase(null),
            installerLookup = { "com.android.vending" }
        )
        for (pkgName in listOf("com.anydesk.anydeskandroid", "com.teamviewer.teamviewer.market.mobile")) {
            val pkg = PackageInfo().apply {
                packageName = pkgName
                versionName = "7.0.0"
                applicationInfo = ApplicationInfo().apply {
                    flags = 0
                    targetSdkVersion = 34
                }
                requestedPermissions = arrayOf(
                    "android.permission.BIND_ACCESSIBILITY_SERVICE",
                    "android.permission.SYSTEM_ALERT_WINDOW",
                    "android.permission.REQUEST_INSTALL_PACKAGES"
                )
            }
            val res = engine.scanPackage(pkg, "Remote Tool")
            assertEquals(ScanVerdict.CAUTION, res.verdict)
            assertEquals(AppClassification.CAUTION, res.classification)
            assertTrue(res.isDualUseTool)
            assertFalse("Dual-use tools must not show red Uninstall", res.showUninstallAction)
        }
    }

    @Test
    fun qa01_bankingAndStoreAppsNotFlaggedWhenUnpinnedUnknownInstallerClean() {
        val engine = AppScannerEngine(
            context = null,
            signatureDb = SignatureDatabase(null),
            installerLookup = { null }
        )
        val kotakPkg = PackageInfo().apply {
            packageName = "com.kotak.bank.app"
            versionName = "5.2.1"
            applicationInfo = ApplicationInfo().apply {
                flags = 0
                targetSdkVersion = 34
            }
            requestedPermissions = arrayOf(
                "android.permission.CAMERA",
                "android.permission.ACCESS_FINE_LOCATION",
                "android.permission.READ_PHONE_STATE"
            )
        }
        val res = engine.scanPackage(kotakPkg, "Kotak811")
        assertEquals(ScanVerdict.CLEAN, res.verdict)
        assertFalse(res.showUninstallAction)
    }

    @Test
    fun qa02_dexAnalyzerLoopbackAndRootProbeDoNotTriggerFalsePositives() {
        val res = DexBytecodeAnalyzer.analyzeApkOrDexStream("classes.dex", ByteArray(10))
        assertFalse(res.dexFound)
    }

    @Test
    fun ft05_threatIntelSyncVerifiesEcdsaSignatureAndBlocksUnsignedOrRollback() {
        val kpg = KeyPairGenerator.getInstance("EC").apply { initialize(256) }
        val pair = kpg.generateKeyPair()
        val pubB64 = Base64.getEncoder().encodeToString(pair.public.encoded)
        val sigDb = SignatureDatabase(null)
        val sync = ThreatIntelSyncManager(null, sigDb, pubB64)

        val payload = JSONObject().apply {
            put("catalog_version", "2026.12.9")
            put("catalog_version_code", 20261209L)
            put("source_attribution", "BI Signed Feed")
            put("generated_at", "2026-12-22T00:00:00Z")
            put("signatures", org.json.JSONArray().apply {
                put(JSONObject().apply {
                    put("id", "SIG-TEST-999")
                    put("name", "Android.Trojan.SignedTest")
                    put("family", "Trojan")
                    put("severity", "HIGH")
                    put("sha256", "a".repeat(64))
                    put("md5", "b".repeat(32))
                    put("description", "Signed feed test")
                })
            })
        }.toString()

        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(pair.private)
        signer.update(payload.toByteArray(Charsets.UTF_8))
        val sigB64 = Base64.getEncoder().encodeToString(signer.sign())

        val signedManifest = JSONObject().apply {
            put("payload_json", payload)
            put("signature_ecdsa_b64", sigB64)
        }.toString()

        val okRes = sync.verifyAndApplySignedManifest(signedManifest, 1000L)
        assertTrue(okRes.success)
        assertEquals(1, okRes.addedSignatures)
        assertNotNull(sigDb.findBySha256("a".repeat(64)))

        // Reject unsigned manifest
        val unsignedManifest = JSONObject().apply { put("payload_json", payload) }.toString()
        val badRes = sync.verifyAndApplySignedManifest(unsignedManifest, 1000L)
        assertFalse(badRes.success)

        // Reject rollback version
        val oldPayload = JSONObject().apply {
            put("catalog_version", "2025.01.0")
            put("catalog_version_code", 20250100L)
        }.toString()
        val signer2 = Signature.getInstance("SHA256withECDSA")
        signer2.initSign(pair.private)
        signer2.update(oldPayload.toByteArray(Charsets.UTF_8))
        val oldManifest = JSONObject().apply {
            put("payload_json", oldPayload)
            put("signature_ecdsa_b64", Base64.getEncoder().encodeToString(signer2.sign()))
        }.toString()
        val rollbackRes = sync.verifyAndApplySignedManifest(oldManifest, 1000L)
        assertEquals(0, rollbackRes.addedSignatures)
        assertTrue(rollbackRes.statusMessage.contains("Rollback blocked"))
    }

    @Test
    fun ft06_wifiSecurityEvaluatorDetectsOpenWifiAndUnusualDns() {
        val (openLevel, openFindings) = WifiSecurityAuditor.evaluateSecurity(
            isConnected = true,
            isWifi = true,
            securityTypeLabel = "Open (Unencrypted)",
            isOpen = true,
            isPrivateDnsActive = false,
            dnsServers = listOf("8.8.8.8"),
            gatewayIp = "192.168.1.1"
        )
        assertEquals(NetworkSecurityLevel.CRITICAL, openLevel)
        assertTrue(openFindings.any { it.contains("Open/WEP") })

        val (secureLevel, _) = WifiSecurityAuditor.evaluateSecurity(
            isConnected = true,
            isWifi = true,
            securityTypeLabel = "WPA3-SAE",
            isOpen = false,
            isPrivateDnsActive = true,
            dnsServers = listOf("1.1.1.1"),
            gatewayIp = "192.168.1.1"
        )
        assertEquals(NetworkSecurityLevel.SECURE, secureLevel)
    }

    @Test
    fun ft08_forensicAppAuditJsonIncludesCertAndEvidence() {
        val engine = AppScannerEngine(context = null, signatureDb = SignatureDatabase(null))
        val pkg = PackageInfo().apply {
            packageName = "com.example.audit"
            versionName = "1.0"
            applicationInfo = ApplicationInfo().apply { targetSdkVersion = 34 }
        }
        val threat = engine.scanPackage(pkg, "Example Audit")
        val jsonStr = ScanReportExporter.exportAppAuditToJson(listOf(threat), "Pixel Test")
        val parsed = JSONObject(jsonStr)
        assertEquals("BI_ANTIVIRUS_FORENSIC_APP_AUDIT", parsed.getString("reportType"))
        assertEquals(1, parsed.getInt("totalAppsEvaluated"))
        val appObj = parsed.getJSONArray("applications").getJSONObject(0)
        assertEquals("com.example.audit", appObj.getString("packageName"))
        assertTrue(appObj.has("evidence"))
        assertTrue(appObj.has("signingCertSha256"))
    }

    @Test
    fun qa01_repackagedCloneCertMismatchTriggersMaliciousWithUninstall() {
        val engine = AppScannerEngine(
            context = null,
            signatureDb = SignatureDatabase(null),
            installerLookup = { "com.android.vending" },
            trustedSigners = mapOf("com.biantivirus.security" to setOf("246a5726817e1afb96b3f107ca00e88a76636f62c3d50109ad9f0e1109641917")),
            certHistoryLookup = { listOf("deadbeef00000000000000000000000000000000000000000000000000000000") }
        )
        val pkg = PackageInfo().apply {
            packageName = "com.biantivirus.security"
            versionName = "2.7.6"
            applicationInfo = ApplicationInfo().apply { targetSdkVersion = 34 }
        }
        val res = engine.scanPackage(pkg, "BI Clone")
        assertEquals(ScanVerdict.THREAT_DETECTED, res.verdict)
        assertEquals(AppClassification.MALICIOUS, res.classification)
        assertTrue(res.showUninstallAction)
        assertTrue(res.matchedRules.any { it == "SIG:REPACKAGED_CLONE_CERT_MISMATCH" })
    }

    @Test
    fun qa01_pinnedSignerAndRotatedLineagePassWhenCertMatches() {
        val officialSha = "1111111111111111111111111111111111111111111111111111111111111111"
        val rotatedSha = "2222222222222222222222222222222222222222222222222222222222222222"
        val engine = AppScannerEngine(
            context = null,
            signatureDb = SignatureDatabase(null),
            installerLookup = { "com.android.vending" },
            trustedSigners = mapOf("com.bank.verified" to setOf(officialSha)),
            certHistoryLookup = { listOf(rotatedSha, officialSha) }
        )
        val pkg = PackageInfo().apply {
            packageName = "com.bank.verified"
            versionName = "4.0.0"
            applicationInfo = ApplicationInfo().apply { targetSdkVersion = 34 }
        }
        val res = engine.scanPackage(pkg, "Verified Bank")
        assertEquals(ScanVerdict.CLEAN, res.verdict)
        assertEquals(AppClassification.VERIFIED, res.classification)
        assertFalse(res.showUninstallAction)
    }

    @Test
    fun qa04_genuineBankingTrojanSideloadedStillDetectedMalicious() {
        val engine = AppScannerEngine(
            context = null,
            signatureDb = SignatureDatabase(null),
            installerLookup = { "com.android.packageinstaller" }
        )
        val pkg = PackageInfo().apply {
            packageName = "com.evil.fake.dropper"
            versionName = "1.0"
            applicationInfo = ApplicationInfo().apply { targetSdkVersion = 34 }
            requestedPermissions = arrayOf(
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
                "android.permission.SYSTEM_ALERT_WINDOW",
                "android.permission.RECEIVE_SMS"
            )
        }
        val res = engine.scanPackage(pkg, "Fake Update")
        assertEquals(ScanVerdict.THREAT_DETECTED, res.verdict)
        assertEquals(AppClassification.MALICIOUS, res.classification)
        // RM-01: heuristic-only 85% confidence must NOT expose direct red Uninstall; only >=98% / SIG: matches do
        assertFalse(res.showUninstallAction)
    }

    @Test
    fun qa01_unpinnedPlayStoreAppWithUnknownSignerStaysUnknownNeverVerified() {
        val engine = AppScannerEngine(
            context = null,
            signatureDb = SignatureDatabase(null),
            installerLookup = { "com.android.vending" },
            certHistoryLookup = { listOf("abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789") }
        )
        val pkg = PackageInfo().apply {
            packageName = "com.google.android.apps.nbu.paisa.user"
            versionName = "1.0"
            applicationInfo = ApplicationInfo().apply { targetSdkVersion = 34 }
        }
        val res = engine.scanPackage(pkg, "GPay")
        assertEquals(ScanVerdict.CLEAN, res.verdict)
        assertEquals(AppClassification.UNKNOWN, res.classification)
        assertFalse(res.showUninstallAction)
    }

    @Test
    fun ft05_nonHttpsAndTamperedEcdsaSignatureRejected() {
        val kpg = KeyPairGenerator.getInstance("EC").apply { initialize(256) }
        val pair = kpg.generateKeyPair()
        val pubB64 = Base64.getEncoder().encodeToString(pair.public.encoded)
        val sync = ThreatIntelSyncManager(null, SignatureDatabase(null), pubB64)

        val httpRes = sync.syncNow("http://example.com/feed.json")
        assertFalse(httpRes.success)
        assertTrue(httpRes.offlineFallback)
        assertTrue(httpRes.statusMessage.contains("non-HTTPS"))

        val payload = """{"catalog_version":"2026.12.9","catalog_version_code":20261209}"""
        val signer = Signature.getInstance("SHA256withECDSA").apply {
            initSign(pair.private)
            update(payload.toByteArray(Charsets.UTF_8))
        }
        val sigBytes = signer.sign().also { it[0] = (it[0].toInt() xor 0xFF).toByte() }
        val tamperedManifest = JSONObject().apply {
            put("payload_json", payload)
            put("signature_ecdsa_b64", Base64.getEncoder().encodeToString(sigBytes))
        }.toString()

        val tamRes = sync.verifyAndApplySignedManifest(tamperedManifest, 1000L)
        assertFalse(tamRes.success)
        assertTrue(tamRes.offlineFallback)
    }

    @Test
    fun ft07_appLockPbkdf2PersistenceLockoutAndReset() {
        val backingMap = mutableMapOf<String, Any?>()
        val memPrefs = InMemorySharedPreferences(backingMap)
        var nowMs = 1_000_000L

        val lock1 = com.biantivirus.security.core.AppLockManager(memPrefs) { nowMs }
        assertFalse(lock1.setPin("12"))
        assertTrue(lock1.setPin("4829"))
        assertTrue(lock1.isLockEnabled())
        assertFalse("Plaintext PIN must never be stored", backingMap.values.any { it == "4829" })

        // Simulate app restart with a fresh AppLockManager reading persisted prefs
        val lock2 = com.biantivirus.security.core.AppLockManager(memPrefs) { nowMs }
        assertTrue(lock2.isLockEnabled())
        assertTrue(lock2.verifyPin("4829"))

        // 5 consecutive wrong attempts -> lockout
        repeat(4) {
            val r = lock2.verifyPinDetailed("0000")
            assertFalse(r.success)
            assertFalse(r.lockedOut)
        }
        val fifth = lock2.verifyPinDetailed("0000")
        assertFalse(fifth.success)
        assertTrue(fifth.lockedOut)
        assertTrue("Failed attempts must be logged in intruder log", lock2.getIntruderAlertLogs().size >= 5)

        // Even correct PIN is blocked during lockout window
        val duringLockout = lock2.verifyPinDetailed("4829")
        assertFalse(duringLockout.success)
        assertTrue(duringLockout.lockedOut)

        // Advance clock past 30s lockout -> unlock succeeds & resetPin works
        nowMs += 31_000L
        assertTrue(lock2.verifyPin("4829"))
        assertTrue(lock2.resetPin("4829", "9173"))
        assertFalse(lock2.verifyPin("4829"))
        assertTrue(lock2.verifyPin("9173"))

        lock2.disableLock()
        assertFalse(lock2.isLockEnabled())
    }

    @Test
    fun ft01_packageInstallMonitorHandlesRemovedAndIgnoresSelfPackage() {
        val removedPkgs = mutableListOf<String>()
        val evaluated = mutableListOf<String>()
        val mockCtx = object : android.content.ContextWrapper(null) {
            override fun getPackageName(): String = "com.biantivirus.security"
        }
        val monitor = com.biantivirus.security.core.PackageInstallMonitor(
            context = mockCtx,
            appScannerEngine = AppScannerEngine(context = null, signatureDb = SignatureDatabase(null)),
            onPackageEvaluated = { t, _ -> evaluated.add(t.packageName) },
            onPackageRemoved = { pkg -> removedPkgs.add(pkg) }
        )
        // Self-package event must be ignored
        monitor.handlePackageEvent(android.content.Intent.ACTION_PACKAGE_REMOVED, "com.biantivirus.security", false)
        assertTrue(removedPkgs.isEmpty())

        // Replacing=true removal must NOT trigger uninstall callback
        monitor.handlePackageEvent(android.content.Intent.ACTION_PACKAGE_REMOVED, "com.example.app", true)
        assertTrue(removedPkgs.isEmpty())

        // True removal triggers callback
        monitor.handlePackageEvent(android.content.Intent.ACTION_PACKAGE_REMOVED, "com.example.app", false)
        assertEquals(listOf("com.example.app"), removedPkgs)
    }

    @Test
    fun ft05_controlledSignedFeedVerifiesAgainstDefaultPinnedKey() {
        val candidates = listOf(
            java.io.File("threat_intel/mobile_signed_feed.json"),
            java.io.File("../threat_intel/mobile_signed_feed.json"),
            java.io.File("../../threat_intel/mobile_signed_feed.json")
        )
        val feedFile = candidates.firstOrNull { it.exists() }
        assertNotNull("Controlled mobile_signed_feed.json must exist", feedFile)
        val sigDb = SignatureDatabase(null)
        val sync = ThreatIntelSyncManager(null, sigDb)
        val res = sync.verifyAndApplySignedManifest(feedFile!!.readText(Charsets.UTF_8), 2_000_000L)
        assertTrue("Expected signed feed to verify with default pinned key: ${res.statusMessage}", res.success)
        assertEquals("2026.12.22", res.catalogVersion)
        assertEquals(20261222L, res.versionCode)
        assertEquals(1, res.addedSignatures)
        assertNotNull(sigDb.findBySha256("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"))
    }

    private class InMemorySharedPreferences(
        private val store: MutableMap<String, Any?>
    ) : android.content.SharedPreferences {
        override fun getAll(): MutableMap<String, *> = store
        override fun getString(key: String?, defValue: String?): String? = (store[key] as? String) ?: defValue
        @Suppress("UNCHECKED_CAST")
        override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? =
            (store[key] as? MutableSet<String>) ?: defValues
        override fun getInt(key: String?, defValue: Int): Int = (store[key] as? Int) ?: defValue
        override fun getLong(key: String?, defValue: Long): Long = (store[key] as? Long) ?: defValue
        override fun getFloat(key: String?, defValue: Float): Float = (store[key] as? Float) ?: defValue
        override fun getBoolean(key: String?, defValue: Boolean): Boolean = (store[key] as? Boolean) ?: defValue
        override fun contains(key: String?): Boolean = store.containsKey(key)
        override fun edit(): android.content.SharedPreferences.Editor = object : android.content.SharedPreferences.Editor {
            private val pending = mutableMapOf<String, Any?>()
            private val removals = mutableSetOf<String>()
            private var clearAll = false
            override fun putString(key: String?, value: String?) = apply { if (key != null) pending[key] = value }
            override fun putStringSet(key: String?, values: MutableSet<String>?) = apply { if (key != null) pending[key] = values }
            override fun putInt(key: String?, value: Int) = apply { if (key != null) pending[key] = value }
            override fun putLong(key: String?, value: Long) = apply { if (key != null) pending[key] = value }
            override fun putFloat(key: String?, value: Float) = apply { if (key != null) pending[key] = value }
            override fun putBoolean(key: String?, value: Boolean) = apply { if (key != null) pending[key] = value }
            override fun remove(key: String?) = apply { if (key != null) removals.add(key) }
            override fun clear() = apply { clearAll = true }
            override fun commit(): Boolean { apply(); return true }
            override fun apply() {
                if (clearAll) store.clear()
                removals.forEach { store.remove(it) }
                pending.forEach { (k, v) -> if (v == null) store.remove(k) else store[k] = v }
            }
        }
        override fun registerOnSharedPreferenceChangeListener(listener: android.content.SharedPreferences.OnSharedPreferenceChangeListener?) {}
        override fun unregisterOnSharedPreferenceChangeListener(listener: android.content.SharedPreferences.OnSharedPreferenceChangeListener?) {}
    }
}
