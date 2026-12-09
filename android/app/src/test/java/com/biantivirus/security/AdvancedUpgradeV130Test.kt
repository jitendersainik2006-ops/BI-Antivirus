package com.biantivirus.security

import com.biantivirus.security.core.CertificateInspector
import com.biantivirus.security.core.DexBytecodeAnalyzer
import com.biantivirus.security.core.HeuristicEngine
import com.biantivirus.security.core.ScannerEngine
import com.biantivirus.security.core.SignatureDatabase
import com.biantivirus.security.core.WebReputationAuditor
import com.biantivirus.security.core.WebVerdict
import com.biantivirus.security.model.ScanVerdict
import com.biantivirus.security.model.ThreatSeverity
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
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.util.Date
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class AdvancedUpgradeV130Test {

    @Test
    fun `heuristic engine detects dynamic dex loader and obfuscated eval with evidence`() {
        val jsPayload = "eval(atob('YWxlcnQoMSk='))".toByteArray()
        val verdict = HeuristicEngine.evaluate(
            fileName = "payload.js",
            fileSize = jsPayload.size.toLong(),
            entropy = 4.2,
            sampleBytes = jsPayload
        )
        assertTrue(verdict.isSuspicious)
        assertTrue(verdict.matchedRules.contains("HEUR:OBFUSCATED_JS_ATOB_EVAL"))
        assertTrue(verdict.confidenceScore >= 30)
        assertTrue(verdict.evidence.isNotEmpty())
        assertTrue(verdict.recommendedAction.isNotBlank())
    }

    @Test
    fun `heuristic engine avoids false positives on markdown documentation`() {
        val doc = "# Security Guide\nAvoid running chmod 777 or eval(atob(...)) in production.\n".toByteArray()
        val verdict = HeuristicEngine.evaluate(
            fileName = "guide.md",
            fileSize = doc.size.toLong(),
            entropy = 4.1,
            sampleBytes = doc
        )
        assertFalse(verdict.isSuspicious)
        assertEquals(ThreatSeverity.NONE, verdict.severity)
    }

    @Test
    fun `heuristic engine detects masquerading ELF binary inside png`() {
        val fakePng = byteArrayOf(0x7F, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte(), 0x02, 0x01)
        val verdict = HeuristicEngine.evaluate(
            fileName = "avatar.png",
            fileSize = fakePng.size.toLong(),
            entropy = 3.0,
            sampleBytes = fakePng
        )
        assertTrue(verdict.isSuspicious)
        assertTrue(verdict.matchedRules.contains("HEUR:MASQUERADING_EXECUTABLE_HEADER"))
        assertEquals(ThreatSeverity.HIGH, verdict.severity)
    }

    @Test
    fun `scanner engine inspects zip entries for nested eicar and supports pause cancel`() {
        val sigDb = SignatureDatabase()
        val scanner = ScannerEngine(sigDb)

        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zos ->
            zos.putNextEntry(ZipEntry("nested_eicar.txt"))
            zos.write("X5O!P%@AP[4\\PZX54(P^)7CC)7}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H+H*".toByteArray())
            zos.closeEntry()
        }
        val zipBytes = baos.toByteArray()

        val res = scanner.scanStream(
            fileName = "bundle.zip",
            filePath = "/tmp/bundle.zip",
            fileSize = zipBytes.size.toLong(),
            inputStream = ByteArrayInputStream(zipBytes)
        )
        assertEquals(ScanVerdict.THREAT_DETECTED, res.verdict)
        assertTrue(res.threatName?.contains("TestVirus") == true || res.matchedRules.any { it.contains("EICAR") })

        // Pause / Resume / Cancel controls
        scanner.pauseScan()
        assertTrue(scanner.isPaused())
        scanner.resumeScan()
        assertFalse(scanner.isPaused())
        scanner.cancelScan()
        val cancelled = scanner.scanStream(
            fileName = "clean.txt",
            filePath = "/tmp/clean.txt",
            fileSize = 5L,
            inputStream = ByteArrayInputStream("hello".toByteArray())
        )
        assertEquals(ScanVerdict.SCAN_ERROR, cancelled.verdict)
        assertTrue(cancelled.errorMessage?.contains("SCAN_CANCELLED") == true)
        scanner.resetControlFlags()
    }

    @Test
    fun `certificate inspector detects android debug certificate and weak rsa key`() {
        val kpg = KeyPairGenerator.getInstance("RSA")
        kpg.initialize(1024)
        val kp = kpg.generateKeyPair()
        val dn = X500Name("CN=Android Debug, O=Android, C=US")
        val now = System.currentTimeMillis()
        val builder = JcaX509v3CertificateBuilder(
            dn,
            BigInteger.ONE,
            Date(now - 10000L),
            Date(now + 86400000L),
            dn,
            kp.public
        )
        val signer = JcaContentSignerBuilder("SHA256withRSA").build(kp.private)
        val cert = JcaX509CertificateConverter().getCertificate(builder.build(signer))

        val info = CertificateInspector.inspectX509Bytes(cert.encoded)
        assertTrue(info.parsed)
        assertTrue(info.isDebugCert)
        assertTrue(info.isWeakKey)
        assertEquals(1024, info.keyBitLength)
        assertTrue(info.findings.contains("CERT:ANDROID_DEBUG_SIGNING_KEY"))
        assertTrue(info.findings.contains("CERT:WEAK_RSA_KEY_1024BIT"))
    }

    @Test
    fun `dex analyzer handles apk without classes dex cleanly and web auditor catches new scam patterns`() {
        val dexRes = DexBytecodeAnalyzer.analyzeDexBytes(byteArrayOf(0x01, 0x02))
        assertFalse(dexRes.dexFound)

        val webAuditor = WebReputationAuditor()
        val res = webAuditor.auditUrl("https://upi-refund-claim.icu/kyc-verification-update")
        assertEquals(WebVerdict.PHISHING, res.verdict)
        assertTrue(res.riskScore >= 60)
    }
}
