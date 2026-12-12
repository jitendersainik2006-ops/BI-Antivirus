package com.biantivirus.security

import com.biantivirus.security.core.AppScannerEngine
import com.biantivirus.security.core.CertificateInspector
import com.biantivirus.security.core.DexBytecodeAnalyzer
import com.biantivirus.security.core.SignatureDatabase
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File
import java.security.MessageDigest

/**
 * Inspects real downloaded official APKs on disk (F-Droid.apk, Telegram_Official.apk,
 * BI_Antivirus_Android_v2.7.0.apk) when present in D:\BI-Antivirus\build\real_apk_samples\.
 * Never fabricates or substitutes simulated profiles.
 */
class RealApkInspectionTest {

    private fun sha256File(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buf = ByteArray(65536)
            var n: Int
            while (input.read(buf).also { n = it } != -1) {
                digest.update(buf, 0, n)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    @Test
    fun `inspect real downloaded official APKs without false positives`() {
        val samples = listOf(
            File("D:\\BI-Antivirus\\build\\real_apk_samples\\F-Droid.apk"),
            File("D:\\BI-Antivirus\\build\\real_apk_samples\\Telegram_Official.apk"),
            File("D:\\BI-Antivirus\\release\\BI_Antivirus_Android_v2.7.0.apk")
        )
        val present = samples.filter { it.exists() && it.canRead() }
        assumeTrue("Real APK samples not present on this host", present.isNotEmpty())

        val sigDb = SignatureDatabase(null)
        val engine = AppScannerEngine(null, sigDb, null)

        for (apk in present) {
            val sha = sha256File(apk)
            val sigMatch = sigDb.findBySha256(sha)
            val cert = CertificateInspector.inspectApkSigningBlock(apk)
            val dex = DexBytecodeAnalyzer.analyzeApkFile(apk)
            val nativeCount = engine.countNativeLibraries(apk)
            val embedded = engine.inspectApkEmbeddedPayloads(apk)

            println(
                "REAL_APK_AUDIT | file=${apk.name} | size=${apk.length()} | sha256=$sha | " +
                    "sigMatch=${sigMatch?.name ?: "NONE"} | certParsed=${cert.parsed} | " +
                    "isDebugCert=${cert.isDebugCert} | subject=${cert.subjectDn} | " +
                    "dexFound=${dex.dexFound} | dexFiles=${dex.dexFilesAnalyzed.size} | " +
                    "classes=${dex.classCount} | methods=${dex.methodCount} | " +
                    "dexRisk=${dex.riskScore} | combos=${dex.apiCombinations} | " +
                    "indicators=${dex.indicators} | nativeLibs=$nativeCount | embedded=$embedded"
            )

            assertTrue("Expected DEX files inside ${apk.name}", dex.dexFound)
            assertFalse("Debug cert should not be present on release ${apk.name}", cert.isDebugCert)
            assertTrue("No malware signature should match ${apk.name}", sigMatch == null)
            assertTrue("No malicious DEX combos should fire on ${apk.name}: ${dex.apiCombinations}", dex.apiCombinations.isEmpty())
        }
    }

    @Test
    fun `corrupt and truncated APK files are handled safely without crashing`() {
        val tmpCorrupt = File(System.getProperty("java.io.tmpdir"), "bi_corrupt_${System.nanoTime()}.apk")
        try {
            tmpCorrupt.writeBytes(byteArrayOf(0x50, 0x4B, 0x03, 0x04, 0x00, 0x11, 0x22, 0x33))
            val cert = CertificateInspector.inspectApkSigningBlock(tmpCorrupt)
            val dex = DexBytecodeAnalyzer.analyzeApkFile(tmpCorrupt)
            assertFalse("Corrupt APK must not report valid cert", cert.parsed)
            assertFalse("Corrupt APK must not report valid DEX", dex.dexFound)
        } finally {
            tmpCorrupt.delete()
        }
    }
}
