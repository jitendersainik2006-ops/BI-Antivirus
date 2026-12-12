package com.biantivirus.security

import com.biantivirus.security.core.QrThreatAnalyzer
import com.biantivirus.security.core.QrThreatVerdict
import org.junit.Assert.*
import org.junit.Test

class QrThreatAnalyzerTest {

    private val analyzer = QrThreatAnalyzer()

    @Test
    fun normalHttpsWebsiteIsSafe() {
        val report = analyzer.analyzePayload("https://github.com/jitendersainik2006-ops/BI-Antivirus")
        assertEquals(QrThreatVerdict.SAFE, report.verdict)
        assertEquals("https://github.com/jitendersainik2006-ops/BI-Antivirus", report.destinationUrl)
    }

    @Test
    fun unlistedHttpsWebsiteIsUnknownNotMalicious() {
        val report = analyzer.analyzePayload("https://unlisted-random-site-99887.org/info")
        assertEquals(QrThreatVerdict.UNKNOWN, report.verdict)
    }

    @Test
    fun controlledSuspiciousUrlIsFlaggedSuspiciousOrMalicious() {
        val suspiciousHttp = analyzer.analyzePayload("http://promo-offer.top/claim")
        assertEquals(QrThreatVerdict.SUSPICIOUS, suspiciousHttp.verdict)

        val apkPhish = analyzer.analyzePayload("http://192.168.1.50/login-verify/update.apk")
        assertEquals(QrThreatVerdict.MALICIOUS, apkPhish.verdict)
    }

    @Test
    fun plainTextAndInvalidOrMalformedQrAreHandledSafely() {
        val plain = analyzer.analyzePayload("BI Antivirus Offline Security Note")
        assertEquals(QrThreatVerdict.UNKNOWN, plain.verdict)
        assertNull(plain.destinationUrl)

        val empty = analyzer.analyzePayload("   ")
        assertEquals(QrThreatVerdict.UNKNOWN, empty.verdict)

        val malformed = analyzer.analyzePayload("htp://bad url with spaces")
        assertEquals(QrThreatVerdict.UNKNOWN, malformed.verdict)
    }

    @Test
    fun javascriptUriSchemeIsMalicious() {
        val xss = analyzer.analyzePayload("javascript:alert(1)")
        assertEquals(QrThreatVerdict.MALICIOUS, xss.verdict)
    }
}
