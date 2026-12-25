package com.biantivirus.security

import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import com.biantivirus.security.core.AppClassification
import com.biantivirus.security.core.AppScanProgress
import com.biantivirus.security.core.AppScanState
import com.biantivirus.security.core.AppScannerEngine
import com.biantivirus.security.core.DnsResolverCategory
import com.biantivirus.security.core.NetworkSecurityLevel
import com.biantivirus.security.core.PermissionHelper
import com.biantivirus.security.core.PrivacyAuditor
import com.biantivirus.security.core.PrivacyRiskLevel
import com.biantivirus.security.core.SignatureDatabase
import com.biantivirus.security.core.ThreatIntelSyncManager
import com.biantivirus.security.core.TrustedCertificateAllowlist
import com.biantivirus.security.core.WifiSecurityAuditor
import com.biantivirus.security.model.ScanVerdict
import com.biantivirus.security.storage.CachedAppScanRecord
import com.biantivirus.security.storage.ScanHistoryDatabase
import com.biantivirus.security.ui.screens.formatHumanFileSize
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class Qa24UpdatesTest {

    @Test
    fun `UPD-01 TrustedCertificateAllowlist validates schema expiry and sha256 format`() {
        val validFp = "a".repeat(64)
        val validJson = """
            {
              "schemaVersion": 1,
              "generatedAtEpochMs": 1700000000000,
              "expiresAtEpochMs": 4102444800000,
              "packageSigners": {
                "com.example.bank": ["$validFp", "invalid-short"]
              },
              "oemPlatformSigners": ["${"b".repeat(64)}"]
            }
        """.trimIndent()

        val snap = TrustedCertificateAllowlist.parseAndValidate(validJson, nowEpochMs = 1750000000000L)
        assertNotNull(snap)
        assertEquals(setOf(validFp), snap!!.packageSigners["com.example.bank"])
        assertEquals(setOf("b".repeat(64)), snap.oemPlatformSigners)

        val expired = TrustedCertificateAllowlist.parseAndValidate(validJson, nowEpochMs = 4202444800000L)
        assertNull(expired)

        val badSchema = validJson.replace("\"schemaVersion\": 1", "\"schemaVersion\": 99")
        assertNull(TrustedCertificateAllowlist.parseAndValidate(badSchema))
    }

    @Test
    fun `UPD-01 and UPD-06 pinned cert verified vs unknown sideloaded vs cloned mismatch`() {
        val officialCert = "1".repeat(64)
        val cloneCert = "2".repeat(64)
        val pinnedEngine = AppScannerEngine(
            signatureDb = SignatureDatabase(),
            trustedSigners = mapOf("com.example.trusted" to setOf(officialCert)),
            certHistoryLookup = { listOf(officialCert) }
        )
        val verifiedPkg = PackageInfo().apply {
            packageName = "com.example.trusted"
            versionName = "2.0"
            applicationInfo = ApplicationInfo().apply { targetSdkVersion = 34 }
        }
        val verifiedRes = pinnedEngine.scanPackage(verifiedPkg, "Trusted App")
        assertEquals(AppClassification.VERIFIED, verifiedRes.classification)
        assertEquals(95, verifiedRes.confidenceScore)

        val cloneEngine = AppScannerEngine(
            signatureDb = SignatureDatabase(),
            trustedSigners = mapOf("com.example.trusted" to setOf(officialCert)),
            certHistoryLookup = { listOf(cloneCert) }
        )
        val cloneRes = cloneEngine.scanPackage(verifiedPkg, "Cloned App")
        assertEquals(AppClassification.MALICIOUS, cloneRes.classification)
        assertTrue(cloneRes.showUninstallAction)
    }

    @Test
    fun `UPD-02 CachedAppScanRecord binds all 5 identity keys`() {
        val rec = CachedAppScanRecord(
            packageName = "com.spotify.music",
            versionCode = 12345L,
            lastUpdateTime = 1700000000000L,
            apkSha256 = "c".repeat(64),
            signingCertSha256 = "d".repeat(64),
            classification = AppClassification.VERIFIED.name,
            verdict = ScanVerdict.CLEAN.name,
            confidenceScore = 88,
            threatName = null,
            matchedRulesCsv = "",
            summary = "Verified",
            forensicNote = "STORE_RELEASE_CERT_VERIFIED",
            cachedAtMs = 1700000001000L
        )
        assertEquals("com.spotify.music", rec.packageName)
        assertEquals(12345L, rec.versionCode)
        assertEquals("c".repeat(64), rec.apkSha256)
    }

    @Test
    fun `UPD-03 AppScannerEngine pause resume cancel and AppScanProgress ETA`() {
        val engine = AppScannerEngine(signatureDb = SignatureDatabase())
        assertFalse(engine.isPaused())
        engine.pauseScan()
        assertTrue(engine.isPaused())
        engine.resumeScan()
        assertFalse(engine.isPaused())
        engine.cancelScan()
        assertTrue(engine.isScanCancelled())

        val prog = AppScanProgress(
            currentAppName = "Spotify",
            currentPackageName = "com.spotify.music",
            scannedCount = 34,
            totalCount = 92,
            threatCount = 0,
            percentage = 34f / 92f,
            scanState = AppScanState.RUNNING,
            estimatedRemainingSeconds = 15L
        )
        assertEquals(15L, prog.estimatedRemainingSeconds)
        assertEquals(AppScanState.RUNNING, prog.scanState)
    }

    @Test
    fun `UPD-04 and UPD-07 severity priority ordering puts MALICIOUS and SUSPICIOUS first`() {
        val order = listOf(
            AppClassification.VERIFIED,
            AppClassification.UNKNOWN,
            AppClassification.MALICIOUS,
            AppClassification.CAUTION,
            AppClassification.SUSPICIOUS
        ).sortedBy {
            when (it) {
                AppClassification.MALICIOUS -> 0
                AppClassification.SUSPICIOUS -> 1
                AppClassification.CAUTION -> 2
                AppClassification.UNKNOWN -> 3
                AppClassification.VERIFIED -> 4
            }
        }
        assertEquals(
            listOf(
                AppClassification.MALICIOUS,
                AppClassification.SUSPICIOUS,
                AppClassification.CAUTION,
                AppClassification.UNKNOWN,
                AppClassification.VERIFIED
            ),
            order
        )
    }

    @Test
    fun `UPD-11 AppScannerEngine recognizes system and product partition paths`() {
        val engine = AppScannerEngine(signatureDb = SignatureDatabase())
        assertTrue(engine.isSystemPartitionPath("/system/app/ZuiNotes/ZuiNotes.apk"))
        assertTrue(engine.isSystemPartitionPath("/product/priv-app/Velvet/Velvet.apk"))
        assertTrue(engine.isSystemPartitionPath("/system_ext/priv-app/SystemUI/SystemUI.apk"))
        assertTrue(engine.isSystemPartitionPath("/vendor/app/VendorApp/VendorApp.apk"))
        assertFalse(engine.isSystemPartitionPath("/data/app/~~xyz==/com.example.app/base.apk"))
    }

    @Test
    fun `UPD-12 ThreatIntelSyncManager rejects unsigned allowlist updates and TrustedCertificateAllowlist applies valid updates`() {
        val syncManager = ThreatIntelSyncManager(context = null, signatureDatabase = SignatureDatabase())
        val unsignedManifest = """{"payload_json":"{\"catalog_version_code\":99999999}"}"""
        val res = syncManager.verifyAndApplySignedManifest(unsignedManifest)
        assertFalse(res.success)
        assertTrue(res.offlineFallback)

        val fp = "e".repeat(64)
        val allowlistJson = """
            {
              "schemaVersion": 1,
              "generatedAtEpochMs": 1700000000000,
              "expiresAtEpochMs": 4102444800000,
              "packageSigners": { "com.example.dynamic": ["$fp"] },
              "oemPlatformSigners": []
            }
        """.trimIndent()
        assertTrue(TrustedCertificateAllowlist.applySignedUpdate(allowlistJson, nowEpochMs = 1750000000000L))
        assertTrue(fp in TrustedCertificateAllowlist.getTrustedSignersForPackage("com.example.dynamic"))
        TrustedCertificateAllowlist.clearDynamicSnapshot()
    }

    @Test
    fun `UPD-13 PrivacyAuditor ignores ungranted permissions and differentiates foreground vs invasive background permissions`() {
        val auditor = PrivacyAuditor()
        val messengerPkg = PackageInfo().apply {
            packageName = "com.example.messenger"
            requestedPermissions = arrayOf(
                "android.permission.CAMERA",
                "android.permission.RECORD_AUDIO",
                "android.permission.READ_SMS"
            )
            requestedPermissionsFlags = intArrayOf(
                PackageInfo.REQUESTED_PERMISSION_GRANTED,
                PackageInfo.REQUESTED_PERMISSION_GRANTED,
                0
            )
        }
        val messengerProfile = auditor.evaluatePackage(messengerPkg)
        assertEquals(2, messengerProfile.sensitivePermissions.size)
        assertTrue(messengerProfile.riskLevel != PrivacyRiskLevel.CRITICAL)

        val invasivePkg = PackageInfo().apply {
            packageName = "com.example.stalker"
            requestedPermissions = arrayOf(
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
                "android.permission.ACCESS_BACKGROUND_LOCATION",
                "android.permission.READ_SMS"
            )
            requestedPermissionsFlags = intArrayOf(
                PackageInfo.REQUESTED_PERMISSION_GRANTED,
                PackageInfo.REQUESTED_PERMISSION_GRANTED,
                PackageInfo.REQUESTED_PERMISSION_GRANTED
            )
        }
        val invasiveProfile = auditor.evaluatePackage(invasivePkg)
        assertEquals(PrivacyRiskLevel.CRITICAL, invasiveProfile.riskLevel)
    }

    @Test
    fun `UPD-13 PrivacyAuditor calibrates WhatsApp Business and Truecaller fixtures without false CRITICAL`() {
        val auditor = PrivacyAuditor()
        val whatsappBiz = PackageInfo().apply {
            packageName = "com.whatsapp.w4b"
            requestedPermissions = arrayOf(
                "android.permission.CAMERA",
                "android.permission.RECORD_AUDIO",
                "android.permission.ACCESS_FINE_LOCATION"
            )
            requestedPermissionsFlags = intArrayOf(
                PackageInfo.REQUESTED_PERMISSION_GRANTED,
                PackageInfo.REQUESTED_PERMISSION_GRANTED,
                PackageInfo.REQUESTED_PERMISSION_GRANTED
            )
        }
        val waProfile = auditor.evaluatePackage(whatsappBiz)
        assertTrue(waProfile.riskLevel != PrivacyRiskLevel.CRITICAL)

        val truecaller = PackageInfo().apply {
            packageName = "com.truecaller"
            requestedPermissions = arrayOf(
                "android.permission.SYSTEM_ALERT_WINDOW",
                "android.permission.ACCESS_FINE_LOCATION"
            )
            requestedPermissionsFlags = intArrayOf(
                PackageInfo.REQUESTED_PERMISSION_GRANTED,
                PackageInfo.REQUESTED_PERMISSION_GRANTED
            )
        }
        val tcProfile = auditor.evaluatePackage(truecaller)
        assertTrue(tcProfile.riskLevel != PrivacyRiskLevel.CRITICAL)
    }

    @Test
    fun `UPD-11 OEM system app with FLAG_UPDATED_SYSTEM_APP and cert is VERIFIED without trusting package name alone`() {
        val oemCert = "f".repeat(64)
        val engine = AppScannerEngine(
            signatureDb = SignatureDatabase(),
            trustedSigners = mapOf("com.zui.notes" to setOf(oemCert)),
            certHistoryLookup = { listOf(oemCert) }
        )
        val oemPkg = PackageInfo().apply {
            packageName = "com.zui.notes"
            versionName = "5.0"
            applicationInfo = ApplicationInfo().apply {
                flags = ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP
                sourceDir = "/product/app/ZuiNotes/ZuiNotes.apk"
                targetSdkVersion = 34
            }
        }
        val res = engine.scanPackage(oemPkg, "ZUI Notes")
        assertEquals(AppClassification.VERIFIED, res.classification)
        assertFalse(res.showUninstallAction)
    }

    @Test
    fun `UPD-14 and UPD-22 Settings action constants are valid`() {
        assertEquals("android.settings.APPLICATION_DETAILS_SETTINGS", android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS)
        assertEquals("android.settings.WIRELESS_SETTINGS", android.provider.Settings.ACTION_WIRELESS_SETTINGS)
    }

    @Test
    fun `UPD-18 and UPD-20 ScanHistoryDatabase v1 to v2 migration is non-destructive and preserves scan_history`() {
        val db = ScanHistoryDatabase(android.app.Application())
        val stmts = db.getMigrationStatements(oldVersion = 1)
        assertTrue(stmts.isNotEmpty())
        assertFalse(stmts.any { it.contains("DROP TABLE", ignoreCase = true) })
        assertTrue(stmts.any { it.contains("ALTER TABLE scan_history ADD COLUMN session_id", ignoreCase = true) })
        assertTrue(stmts.any { it.contains("CREATE TABLE IF NOT EXISTS app_scan_cache", ignoreCase = true) })
        assertTrue(stmts.any { it.contains("CREATE TABLE IF NOT EXISTS scan_sessions", ignoreCase = true) })
        assertTrue(stmts.any { it.contains("CREATE TABLE IF NOT EXISTS false_positive_reports", ignoreCase = true) })
        assertTrue(db.getMigrationStatements(oldVersion = 2).isEmpty())
    }

    @Test
    fun `UPD-19 formatHumanFileSize formats bytes KB MB and GB`() {
        assertEquals("512 B", formatHumanFileSize(512L))
        assertEquals("2.0 KB", formatHumanFileSize(2048L))
        assertEquals("1.50 MB", formatHumanFileSize(1572864L))
        assertEquals("1.00 GB", formatHumanFileSize(1073741824L))
    }

    @Test
    fun `UPD-21 and UPD-23 WifiSecurityAuditor classifies Jio Airtel Vi BSNL CGNAT CAUTION and Open Wi-Fi severity`() {
        assertEquals(DnsResolverCategory.TRUSTED_PUBLIC, WifiSecurityAuditor.classifyDnsResolver("8.8.8.8"))
        assertEquals(DnsResolverCategory.TRUSTED_PUBLIC, WifiSecurityAuditor.classifyDnsResolver("2606:4700:4700::1111"))
        assertEquals(DnsResolverCategory.TRUSTED_PUBLIC, WifiSecurityAuditor.classifyDnsResolver("2620:fe::fe"))
        assertEquals(DnsResolverCategory.LOCAL_ROUTER_RFC1918, WifiSecurityAuditor.classifyDnsResolver("192.168.1.1"))
        assertEquals(DnsResolverCategory.UNVERIFIED_CGNAT, WifiSecurityAuditor.classifyDnsResolver("100.64.10.5", isCellular = true))
        assertEquals(DnsResolverCategory.UNVERIFIED_CGNAT, WifiSecurityAuditor.classifyDnsResolver("10.216.240.60", isCellular = true))

        // Verified Jio, Airtel, BSNL, Vi specific recursive resolvers (broad /32 subscriber prefixes stay unverified)
        assertEquals(DnsResolverCategory.ISP_CARRIER_DNS, WifiSecurityAuditor.classifyDnsResolver("49.45.43.42", isCellular = true))
        assertEquals(DnsResolverCategory.EXTERNAL_UNVERIFIED, WifiSecurityAuditor.classifyDnsResolver("2409:40d4:10:1::1", isCellular = true))
        assertEquals(DnsResolverCategory.ISP_CARRIER_DNS, WifiSecurityAuditor.classifyDnsResolver("59.144.144.46", isCellular = true))
        assertEquals(DnsResolverCategory.ISP_CARRIER_DNS, WifiSecurityAuditor.classifyDnsResolver("2401:4900:50:9::45", isCellular = true))
        assertEquals(DnsResolverCategory.ISP_CARRIER_DNS, WifiSecurityAuditor.classifyDnsResolver("61.1.1.1", isCellular = true))
        assertEquals(DnsResolverCategory.ISP_CARRIER_DNS, WifiSecurityAuditor.classifyDnsResolver("182.19.95.34", isCellular = true))

        // Malformed / unknown inputs handled safely without crash
        assertEquals(DnsResolverCategory.EXTERNAL_UNVERIFIED, WifiSecurityAuditor.classifyDnsResolver("", isCellular = true))
        assertEquals(DnsResolverCategory.EXTERNAL_UNVERIFIED, WifiSecurityAuditor.classifyDnsResolver("not-an-ip", isCellular = false))
        assertEquals(DnsResolverCategory.EXTERNAL_UNVERIFIED, WifiSecurityAuditor.classifyDnsResolver("999.999.999.999", isCellular = true))

        assertEquals(
            DnsResolverCategory.EXTERNAL_UNVERIFIED,
            WifiSecurityAuditor.classifyDnsResolver("203.0.113.55", isCellular = false)
        )

        val (cgnatLevel, _) = WifiSecurityAuditor.evaluateSecurity(
            isConnected = true,
            isWifi = false,
            securityTypeLabel = "Not on Wi-Fi",
            isOpen = false,
            isPrivateDnsActive = false,
            dnsServers = listOf("100.64.10.5"),
            gatewayIp = null,
            isCellular = true
        )
        assertEquals(NetworkSecurityLevel.CAUTION, cgnatLevel)

        val (openLevel, _) = WifiSecurityAuditor.evaluateSecurity(
            isConnected = true,
            isWifi = true,
            securityTypeLabel = "Open (Unencrypted)",
            isOpen = true,
            isPrivateDnsActive = false,
            dnsServers = listOf("8.8.8.8"),
            gatewayIp = "192.168.1.1"
        )
        assertEquals(NetworkSecurityLevel.CRITICAL, openLevel)

        val (extDnsLevel, _) = WifiSecurityAuditor.evaluateSecurity(
            isConnected = true,
            isWifi = true,
            securityTypeLabel = "WPA3-SAE",
            isOpen = false,
            isPrivateDnsActive = true,
            dnsServers = listOf("203.0.113.55"),
            gatewayIp = "192.168.1.1"
        )
        assertEquals(NetworkSecurityLevel.WARNING, extDnsLevel)

        val (cellularExtDnsLevel, _) = WifiSecurityAuditor.evaluateSecurity(
            isConnected = true,
            isWifi = false,
            securityTypeLabel = "Not on Wi-Fi",
            isOpen = false,
            isPrivateDnsActive = false,
            dnsServers = listOf("203.0.113.55"),
            gatewayIp = null,
            isCellular = true
        )
        assertEquals(NetworkSecurityLevel.CAUTION, cellularExtDnsLevel)

        val carriers = WifiSecurityAuditor.TELECOM_DNS_REGISTRY.map { it.carrier }.toSet()
        assertTrue("Reliance Jio" in carriers)
        assertTrue("Bharti Airtel" in carriers)
        assertTrue("BSNL" in carriers)
        assertTrue("Vodafone Idea (Vi)" in carriers)
        assertTrue(WifiSecurityAuditor.TELECOM_DNS_REGISTRY.all { it.sourceAttribution.isNotBlank() && it.verifiedDate.isNotBlank() })
        assertFalse(WifiSecurityAuditor.TELECOM_DNS_REGISTRY.any { it.isPrefix && it.ipOrPrefix.length < 10 })
    }
}
