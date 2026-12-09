package com.biantivirus.security

import com.biantivirus.security.core.ApkManifestInspector
import com.biantivirus.security.core.CertificateInspector
import com.biantivirus.security.core.DexBytecodeAnalyzer
import com.biantivirus.security.core.ScannerEngine
import com.biantivirus.security.core.SignatureDatabase
import com.biantivirus.security.model.ScanVerdict
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.util.Date
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class AdvancedUpgradeV140Test {

    @Test
    fun `apk manifest inspector detects hidden payload and banker permission combo`() {
        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zos ->
            zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
            zos.write(
                "android.permission.BIND_ACCESSIBILITY_SERVICE\u0000android.permission.SYSTEM_ALERT_WINDOW".toByteArray()
            )
            zos.closeEntry()
            zos.putNextEntry(ZipEntry("assets/hidden_stage2.dex"))
            zos.write(byteArrayOf(0x64, 0x65, 0x78, 0x0A))
            zos.closeEntry()
        }

        val audit = ApkManifestInspector.inspectApkStream(baos.toByteArray())
        assertTrue(audit.manifestFound)
        assertTrue(audit.hiddenEmbeddedPayloads.contains("assets/hidden_stage2.dex"))
        assertTrue(audit.findings.contains("MANIFEST:ACCESSIBILITY_OVERLAY_BANKER_PROFILE"))
        assertTrue(audit.riskScore >= 75)
    }

    @Test
    fun `expired self-signed rsa2048 certificate does not trigger malware finding`() {
        val kpg = KeyPairGenerator.getInstance("RSA")
        kpg.initialize(2048)
        val kp = kpg.generateKeyPair()
        val dn = X500Name("CN=Legitimate Offline Publisher, O=Acme, C=US")
        val now = System.currentTimeMillis()
        val builder = JcaX509v3CertificateBuilder(
            dn,
            BigInteger.TEN,
            Date(now - 200_000_000L),
            Date(now - 10_000L),
            dn,
            kp.public
        )
        val signer = JcaContentSignerBuilder("SHA256withRSA").build(kp.private)
        val cert = JcaX509CertificateConverter().getCertificate(builder.build(signer))

        val info = CertificateInspector.inspectX509Bytes(cert.encoded)
        assertTrue(info.parsed)
        assertTrue(info.isExpired)
        assertTrue(info.isSelfSigned)
        assertFalse(info.isDebugCert)
        assertFalse(info.isWeakKey)
        assertTrue(info.findings.isEmpty())
    }

    @Test
    fun `multi dex analyzer handles malformed dex buffers safely without crashing`() {
        val res = DexBytecodeAnalyzer.analyzeMultipleDexBuffers(
            listOf(
                "classes.dex" to byteArrayOf(0x00, 0x01, 0x02),
                "classes2.dex" to ByteArray(64) { 0x41 }
            )
        )
        assertFalse(res.dexFound)
    }

    @Test
    fun `real multi-dex debug apk and clean release apk audit`() {
        val debugApk = File("build/outputs/apk/debug/app-debug.apk")
        val releaseApk = File("build/outputs/apk/release/app-release.apk")
        if (debugApk.exists()) {
            val dexRes = DexBytecodeAnalyzer.analyzeApkFile(debugApk)
            assertTrue("Expected dexFound on app-debug.apk", dexRes.dexFound)
            assertTrue("Expected classes2.dex in dexFilesAnalyzed: ${dexRes.dexFilesAnalyzed}", dexRes.dexFilesAnalyzed.contains("classes2.dex"))
            assertTrue("Expected multiple DEX files analyzed, got ${dexRes.dexFilesAnalyzed.size}", dexRes.dexFilesAnalyzed.size >= 2)
            println("AUDIT_REAL_MULTIDEX: count=${dexRes.dexFilesAnalyzed.size} files=${dexRes.dexFilesAnalyzed} classes=${dexRes.classCount} methods=${dexRes.methodCount}")
        }
        if (releaseApk.exists()) {
            val relBytes = releaseApk.readBytes()
            val manifestAudit = ApkManifestInspector.inspectApkStream(relBytes)
            assertTrue(manifestAudit.manifestFound)
            assertTrue("Expected no hidden payloads in clean release APK", manifestAudit.hiddenEmbeddedPayloads.isEmpty())
            val scanner = ScannerEngine(SignatureDatabase())
            val scanRes = scanner.scanStream(
                fileName = "app-release.apk",
                filePath = releaseApk.absolutePath,
                fileSize = relBytes.size.toLong(),
                inputStream = ByteArrayInputStream(relBytes)
            )
            assertEquals("Clean release APK must not false-positive", ScanVerdict.CLEAN, scanRes.verdict)
            println("AUDIT_CLEAN_RELEASE_APK: verdict=${scanRes.verdict} sha256=${scanRes.sha256}")
        }
    }

    @Test
    fun `scanner detects eicar and suspicious apk without false positives`() {
        val scanner = ScannerEngine(SignatureDatabase())
        val eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H+H*".toByteArray()
        val eicarRes = scanner.scanStream("eicar.txt", "/tmp/eicar.txt", eicar.size.toLong(), ByteArrayInputStream(eicar))
        assertEquals(ScanVerdict.THREAT_DETECTED, eicarRes.verdict)

        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zos ->
            zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
            zos.write("android.permission.BIND_ACCESSIBILITY_SERVICE\u0000android.permission.SYSTEM_ALERT_WINDOW".toByteArray())
            zos.closeEntry()
            zos.putNextEntry(ZipEntry("assets/hidden_stage2.dex"))
            zos.write(byteArrayOf(0x64, 0x65, 0x78, 0x0A))
            zos.closeEntry()
        }
        val suspBytes = baos.toByteArray()
        val suspRes = scanner.scanStream("suspect.apk", "/tmp/suspect.apk", suspBytes.size.toLong(), ByteArrayInputStream(suspBytes))
        assertEquals(ScanVerdict.SUSPICIOUS, suspRes.verdict)
        assertTrue(suspRes.matchedRules.any { it.contains("ACCESSIBILITY_OVERLAY_BANKER_PROFILE") })
    }
}
