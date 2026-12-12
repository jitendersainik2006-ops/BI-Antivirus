package com.biantivirus.security

import com.biantivirus.security.core.QuarantineManager
import com.biantivirus.security.core.RestoreResult
import com.biantivirus.security.core.ScannerEngine
import com.biantivirus.security.core.SignatureDatabase
import com.biantivirus.security.model.ScanVerdict
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File
import java.nio.file.Files
import java.security.MessageDigest

class GapFixesTest {

    @Test
    fun quarantineRestoreSanitizesPathTraversalFilename() {
        val tempRoot = Files.createTempDirectory("bi_quarantine_gap_test").toFile()
        val vaultDir = File(tempRoot, "vault")
        val restoreDir = File(tempRoot, "restore")
        val qm = QuarantineManager(vaultDir)
        val payload = "EICAR-TEST-PAYLOAD".toByteArray()
        val sha256 = MessageDigest.getInstance("SHA-256").digest(payload).joinToString("") { "%02x".format(it) }

        val record = qm.quarantineBytes(
            fileName = "../../escaped.txt",
            originalPath = "/tmp/../../escaped.txt",
            bytes = payload,
            threatName = "Test.Threat",
            sha256 = sha256
        )

        val res = qm.restoreQuarantinedFile(record.id, restoreDir, allowOverwrite = true)
        assertTrue("Expected RestoreResult.Success, got $res", res is RestoreResult.Success)
        val restored = (res as RestoreResult.Success).restoredFile
        assertTrue(
            "Restored file must stay inside restoreDir",
            restored.canonicalPath.startsWith(restoreDir.canonicalPath + File.separator)
        )
        assertEquals("escaped.txt", restored.name)
        tempRoot.deleteRecursively()
    }

    @Test
    fun scannerStreamsWithoutOomOnLargeInput() {
        val scanner = ScannerEngine(SignatureDatabase(null))
        // 34 MB zeroed stream (> 32 MB deep-inspect cap)
        val total = 34 * 1024 * 1024
        val stream = object : java.io.InputStream() {
            var remaining = total
            override fun read(): Int {
                if (remaining <= 0) return -1
                remaining--
                return 0
            }
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                if (remaining <= 0) return -1
                val n = minOf(len, remaining)
                java.util.Arrays.fill(b, off, off + n, 0.toByte())
                remaining -= n
                return n
            }
        }
        val res = scanner.scanStream("large_video.bin", "/saf/large_video.bin", total.toLong(), stream)
        assertEquals(ScanVerdict.CLEAN, res.verdict)
        assertEquals(total.toLong(), res.fileSize)
        assertTrue(res.sha256.length == 64)
    }

    @Test
    fun certificateInspectorBoundedReaderEnforcesCapAcrossApiLevels() {
        val raw = ByteArray(100_000) { (it % 127).toByte() }
        val bounded = com.biantivirus.security.core.CertificateInspector.readStreamBounded(
            ByteArrayInputStream(raw),
            32_768
        )
        assertEquals(32_768, bounded.size)
        assertArrayEquals(raw.copyOfRange(0, 32_768), bounded)
    }
}
