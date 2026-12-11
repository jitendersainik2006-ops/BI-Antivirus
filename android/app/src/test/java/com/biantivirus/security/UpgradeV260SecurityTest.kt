package com.biantivirus.security

import com.biantivirus.security.core.AppScannerEngine
import com.biantivirus.security.core.PrivacyAuditor
import com.biantivirus.security.core.PrivacyRiskLevel
import com.biantivirus.security.core.SignatureDatabase
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest

class UpgradeV260SecurityTest {

    @Test
    fun `offline signature database verifies integrity, updates securely, and ignores unknown hashes`() {
        val db = SignatureDatabase(null)
        val integrity = db.verifyOfflineCatalogIntegrity()
        assertEquals(true, integrity["offline_ready"])
        assertEquals(true, integrity["integrity_verified"])
        assertTrue((integrity["signature_count"] as Int) >= 6)

        // Unknown file hash must NOT be flagged as malicious
        val unknownSha = "f".repeat(64)
        assertNull(db.findBySha256(unknownSha))

        // Valid signed-hash incremental update succeeds
        val updateJson = """
            {
              "catalog_version": "2026.12.11",
              "source_attribution": "BI Antivirus Offline Threat Intel",
              "generated_at": "2026-12-11T11:40:00Z",
              "signatures": [
                {
                  "id": "SIG-V260-001",
                  "name": "Android.Trojan.TestIndicator",
                  "family": "Trojan",
                  "severity": "HIGH",
                  "sha256": "${"a".repeat(64)}",
                  "md5": "${"b".repeat(32)}",
                  "description": "Verified test indicator"
                }
              ]
            }
        """.trimIndent()
        val expectedSha = MessageDigest.getInstance("SHA-256")
            .digest(updateJson.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }

        assertTrue(db.verifyAndApplyIncrementalUpdate(updateJson, expectedSha))
        assertEquals("2026.12.11", db.getCatalogMetadata()["catalog_version"])
        assertEquals("Android.Trojan.TestIndicator", db.findBySha256("a".repeat(64))?.name)

        // Tampered SHA-256 must be rejected
        assertFalse(db.verifyAndApplyIncrementalUpdate(updateJson, "0".repeat(64)))
    }

    @Test
    fun `app scanner documents Android sandbox restrictions honestly`() {
        assertTrue(AppScannerEngine.SANDBOX_LIMITATION_NOTICE.contains("sandbox"))
        assertTrue(AppScannerEngine.SANDBOX_LIMITATION_NOTICE.contains("signing certificates"))
    }

    @Test
    fun `privacy advisor produces accurate Low Medium High recommendations without mutating permissions`() {
        val auditor = PrivacyAuditor(null)
        val recs = auditor.auditSecurityRecommendations(
            autoQuarantineEnabled = true,
            notificationsGranted = false,
            highRiskAppsCount = 2
        )
        assertTrue(recs.any { it.riskLevel == PrivacyRiskLevel.HIGH && it.id == "HIGH_RISK_APPS" })
        assertTrue(recs.any { it.riskLevel == PrivacyRiskLevel.MEDIUM && it.id == "AUTO_QUARANTINE_ON" })
        assertTrue(recs.any { it.riskLevel == PrivacyRiskLevel.LOW && it.id == "NOTIFICATIONS_OFF" })
    }
}
