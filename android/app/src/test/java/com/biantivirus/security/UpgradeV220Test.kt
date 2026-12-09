package com.biantivirus.security

import com.biantivirus.security.core.QuarantineManager
import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.File

class UpgradeV220Test {

    @Test
    fun `quarantine manager prevents duplicate active records for same path and hash`() {
        val tempDir = File(System.getProperty("java.io.tmpdir"), "bi_v220_q_${System.nanoTime()}")
        tempDir.mkdirs()
        try {
            val qm = QuarantineManager(tempDir)

            val payload = "malicious-test-bytes".toByteArray()
            val sha = "a".repeat(64)
            val r1 = qm.quarantineBytes("bad.apk", "/tmp/bad.apk", payload, "Test.Dropper", sha)
            val r2 = qm.quarantineBytes("bad.apk", "/tmp/bad.apk", payload, "Test.Dropper", sha)

            assertEquals(r1.id, r2.id)
            assertEquals(1, qm.listQuarantinedItems().size)
        } finally {
            tempDir.deleteRecursively()
        }
    }
}
