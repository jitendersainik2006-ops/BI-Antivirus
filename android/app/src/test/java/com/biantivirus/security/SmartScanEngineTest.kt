package com.biantivirus.security

import com.biantivirus.security.core.AppScannerEngine
import com.biantivirus.security.core.SignatureDatabase
import com.biantivirus.security.core.SmartFixAction
import com.biantivirus.security.core.SmartScanEngine
import com.biantivirus.security.core.SmartScanIssue
import com.biantivirus.security.model.ThreatSeverity
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import kotlin.io.path.createTempDirectory

class SmartScanEngineTest {

    @Test
    fun smartScanDetectsSafeCacheAndCleansOnlyAfterConfirmation() {
        val tempDir = createTempDirectory("bi_smart_cache_test").toFile()
        val personalDir = createTempDirectory("bi_personal_docs").toFile()
        try {
            val cacheFile = File(tempDir, "temp_thumb.cache").apply { writeText("CACHED_BYTES_12345") }
            val personalFile = File(personalDir, "family_photo.jpg").apply { writeText("DO_NOT_DELETE") }

            val engine = SmartScanEngine(
                context = null,
                appScannerEngine = AppScannerEngine(null, SignatureDatabase(null)),
                postureAuditor = null
            )

            val report = engine.runSmartScan(cacheDirsOverride = listOf(tempDir))
            assertTrue(report.cacheFilesCount >= 1)
            assertTrue(report.cacheBytesReclaimable > 0L)
            assertTrue(report.healthScore in 0..100)

            val preview = engine.previewBoostPlan(report.issues)
            assertEquals(1, preview.fixableCount)

            // Must throw if confirmed=false
            var threw = false
            try {
                engine.applyRocketBoost(report.issues, confirmed = false, cacheDirsOverride = listOf(tempDir))
            } catch (_: IllegalArgumentException) {
                threw = true
            }
            assertTrue("Must refuse boost without confirmation", threw)
            assertTrue(cacheFile.exists())

            // Confirmed boost deletes cache file, never personal file
            val (updated, result) = engine.applyRocketBoost(report.issues, confirmed = true, cacheDirsOverride = listOf(tempDir))
            assertEquals(1, result.fixedCount)
            assertTrue(result.bytesRecovered > 0L)
            assertFalse(cacheFile.exists())
            assertTrue(personalFile.exists())
            assertTrue(updated.any { it.resolved })
        } finally {
            tempDir.deleteRecursively()
            personalDir.deleteRecursively()
        }
    }

    @Test
    fun smartScanCancellationFlagWorks() {
        val engine = SmartScanEngine(
            context = null,
            appScannerEngine = AppScannerEngine(null, SignatureDatabase(null)),
            postureAuditor = null
        )
        assertFalse(engine.isScanCancelled())
        engine.cancelScan()
        assertTrue(engine.isScanCancelled())
    }

    @Test
    fun healthScoreDeductsBySeverity() {
        val engine = SmartScanEngine(null, AppScannerEngine(null, SignatureDatabase(null)), null)
        val issues = listOf(
            SmartScanIssue("1", "Crit", "MALWARE", ThreatSeverity.CRITICAL, "x", "e", "r", fixAction = SmartFixAction.MANUAL_ONLY),
            SmartScanIssue("2", "Med", "POSTURE", ThreatSeverity.MEDIUM, "y", "e", "r", fixAction = SmartFixAction.OPEN_SECURITY_SETTINGS)
        )
        assertEquals(68, engine.calculateHealthScore(issues))
    }
}
