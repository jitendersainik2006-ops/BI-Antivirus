package com.biantivirus.security

import com.biantivirus.security.core.ScannerEngine
import com.biantivirus.security.core.SignatureDatabase
import com.biantivirus.security.model.ScanVerdict
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class UpgradeV200BenchmarkTest {

    @Test
    fun `incremental threat intel update verifies sha256 integrity and metadata`() {
        val db = SignatureDatabase()
        val sampleBytes = "BI_V200_INCREMENTAL_SAMPLE".toByteArray()
        val sampleSha = MessageDigest.getInstance("SHA-256").digest(sampleBytes).joinToString("") { "%02x".format(it) }
        val payload = """
            {
              "catalog_version": "2026.12.09.2",
              "source_attribution": "BI Antivirus Offline Threat Intel",
              "generated_at": "2026-12-09T14:00:00Z",
              "signatures": [
                {
                  "id": "SIG-V200-1",
                  "name": "Android.Test.IncrementalV200",
                  "family": "TestVirus",
                  "severity": "HIGH",
                  "sha256": "$sampleSha",
                  "description": "Incremental verification test"
                }
              ]
            }
        """.trimIndent()
        val payloadSha = MessageDigest.getInstance("SHA-256").digest(payload.toByteArray()).joinToString("") { "%02x".format(it) }

        assertFalse(db.verifyAndApplyIncrementalUpdate(payload, "0".repeat(64)))
        assertTrue(db.verifyAndApplyIncrementalUpdate(payload, payloadSha))
        val meta = db.getCatalogMetadata()
        assertEquals("2026.12.09.2", meta["catalog_version"])
        assertEquals("BI Antivirus Offline Threat Intel", meta["source_attribution"])
    }

    @Test
    fun `android v200 detection benchmark across safe threat and clean corpus`() {
        val scanner = ScannerEngine(SignatureDatabase())

        // Suspicious APK with banker permissions + hidden DEX
        val apkBaos = ByteArrayOutputStream()
        ZipOutputStream(apkBaos).use { zos ->
            zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
            zos.write("android.permission.BIND_ACCESSIBILITY_SERVICE\u0000android.permission.SYSTEM_ALERT_WINDOW".toByteArray())
            zos.closeEntry()
            zos.putNextEntry(ZipEntry("assets/stage2.dex"))
            zos.write(byteArrayOf(0x64, 0x65, 0x78, 0x0A))
            zos.closeEntry()
        }

        // Zip Slip archive
        val slipBaos = ByteArrayOutputStream()
        ZipOutputStream(slipBaos).use { zos ->
            zos.putNextEntry(ZipEntry("../../evil.sh"))
            zos.write("echo pwned".toByteArray())
            zos.closeEntry()
        }

        val samples = listOf(
            Triple("eicar.txt", "X5O!P%@AP[4\\PZX54(P^)7CC)7}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H+H*".toByteArray(), true),
            Triple("obf.js", "eval(atob('YWxlcnQoMSk='))".toByteArray(), true),
            Triple("avatar.png", byteArrayOf(0x7F, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte(), 0x02), true),
            Triple("banker.apk", apkBaos.toByteArray(), true),
            Triple("slip.zip", slipBaos.toByteArray(), true),
            Triple("readme.md", "# Docs\nchmod 777 and eval(atob()) example".toByteArray(), false),
            Triple("clean.txt", "Hello BI Antivirus v2.0.0".toByteArray(), false)
        )

        var threatDetected = 0
        var threatTotal = 0
        var falsePositives = 0
        var cleanTotal = 0

        for ((name, bytes, isThreatSample) in samples) {
            val res = scanner.scanStream(name, "/tmp/$name", bytes.size.toLong(), ByteArrayInputStream(bytes))
            val flagged = (res.verdict == ScanVerdict.THREAT_DETECTED || res.verdict == ScanVerdict.SUSPICIOUS)
            if (isThreatSample) {
                threatTotal++
                if (flagged) threatDetected++
            } else {
                cleanTotal++
                if (flagged) falsePositives++
            }
        }

        println("ANDROID_BENCHMARK threats=$threatDetected/$threatTotal fp=$falsePositives/$cleanTotal")
        assertEquals(threatTotal, threatDetected)
        assertEquals(0, falsePositives)
    }
}
