package com.biantivirus.security

import com.biantivirus.security.core.ScannerEngine
import com.biantivirus.security.core.SignatureDatabase
import com.biantivirus.security.core.WebReputationAuditor
import com.biantivirus.security.core.WebVerdict
import com.biantivirus.security.model.ScanVerdict
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class UpgradeV210Test {

    @Test
    fun `scanner detects pdf active script and ooxml embedded macro without false positives`() {
        val scanner = ScannerEngine(SignatureDatabase())

        val cleanPdf = "%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n".toByteArray()
        assertEquals(
            ScanVerdict.CLEAN,
            scanner.scanStream("clean.pdf", "/tmp/clean.pdf", cleanPdf.size.toLong(), ByteArrayInputStream(cleanPdf)).verdict
        )

        val badPdf = "%PDF-1.7\n/OpenAction << /S /JavaScript /JS (app.alert(1)) >>\n".toByteArray()
        val pdfRes = scanner.scanStream("bad.pdf", "/tmp/bad.pdf", badPdf.size.toLong(), ByteArrayInputStream(badPdf))
        assertEquals(ScanVerdict.SUSPICIOUS, pdfRes.verdict)
        assertTrue(pdfRes.matchedRules.any { it.contains("SUSPICIOUS_PDF_ACTIVE_SCRIPT") })

        val cleanDocx = ByteArrayOutputStream().apply {
            ZipOutputStream(this).use { zos ->
                zos.putNextEntry(ZipEntry("word/document.xml"))
                zos.write("<w:document/>".toByteArray())
                zos.closeEntry()
            }
        }.toByteArray()
        assertEquals(
            ScanVerdict.CLEAN,
            scanner.scanStream("clean.docx", "/tmp/clean.docx", cleanDocx.size.toLong(), ByteArrayInputStream(cleanDocx)).verdict
        )

        val macroDocx = ByteArrayOutputStream().apply {
            ZipOutputStream(this).use { zos ->
                zos.putNextEntry(ZipEntry("word/document.xml"))
                zos.write("<w:document/>".toByteArray())
                zos.closeEntry()
                zos.putNextEntry(ZipEntry("word/vbaProject.bin"))
                zos.write(byteArrayOf(0xD0.toByte(), 0xCF.toByte(), 0x11, 0xE0.toByte()))
                zos.closeEntry()
            }
        }.toByteArray()
        val docxRes = scanner.scanStream("macro.docx", "/tmp/macro.docx", macroDocx.size.toLong(), ByteArrayInputStream(macroDocx))
        assertEquals(ScanVerdict.SUSPICIOUS, docxRes.verdict)
        assertTrue(docxRes.matchedRules.any { it.contains("EMBEDDED_VBA_MACRO") })
    }

    @Test
    fun `web auditor detects open redirect parameters and handles unknown and safe disclaimers`() {
        val auditor = WebReputationAuditor()

        val redir = auditor.auditUrl("https://trusted.org/go?redirect=https://evil.top/login")
        assertTrue(redir.verdict == WebVerdict.SUSPICIOUS || redir.verdict == WebVerdict.PHISHING)
        assertTrue(redir.reasons.any { it.contains("redirect", ignoreCase = true) })

        val unknown = auditor.auditUrl("not-a-valid-host")
        assertEquals(WebVerdict.UNKNOWN, unknown.verdict)

        val safe = auditor.auditUrl("https://example.org/help")
        assertEquals(WebVerdict.SAFE, safe.verdict)
        assertTrue(safe.reasons.isEmpty())
    }
}
