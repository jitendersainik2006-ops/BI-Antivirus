package com.biantivirus.security.core

import java.net.URI
import java.util.Locale

enum class QrThreatVerdict {
    SAFE,
    UNKNOWN,
    SUSPICIOUS,
    MALICIOUS
}

data class QrAnalysisReport(
    val rawContent: String,
    val contentType: String,
    val destinationUrl: String?,
    val verdict: QrThreatVerdict,
    val riskScore: Int,
    val threatReason: String,
    val evidence: List<String>,
    val recommendedAction: String
)

/**
 * On-device QR payload security analyzer connected to WebReputationAuditor.
 * Never auto-opens scanned links. Unknown payloads are never auto-classified as malicious.
 */
class QrThreatAnalyzer(
    private val webAuditor: WebReputationAuditor = WebReputationAuditor(null)
) {

    private val verifiedHttpsDomains = setOf(
        "github.com", "www.github.com",
        "developer.android.com", "play.google.com", "support.google.com",
        "www.wikipedia.org", "en.wikipedia.org",
        "f-droid.org", "www.f-droid.org",
        "mas.owasp.org", "owasp.org",
        "www.microsoft.com", "learn.microsoft.com"
    )

    fun analyzePayload(rawPayload: String?): QrAnalysisReport {
        val raw = rawPayload?.trim().orEmpty()
        if (raw.isEmpty()) {
            return QrAnalysisReport(
                rawContent = "",
                contentType = "Invalid / Empty QR",
                destinationUrl = null,
                verdict = QrThreatVerdict.UNKNOWN,
                riskScore = 0,
                threatReason = "QR payload is empty or unreadable.",
                evidence = listOf("Zero characters decoded from QR symbol."),
                recommendedAction = "Rescan a valid QR code or discard."
            )
        }

        val lower = raw.lowercase(Locale.ROOT)

        // Dangerous script / intent / file schemes
        if (lower.startsWith("javascript:") || lower.startsWith("data:") || lower.startsWith("vbscript:")) {
            return QrAnalysisReport(
                rawContent = raw,
                contentType = "Executable / Script URI",
                destinationUrl = null,
                verdict = QrThreatVerdict.MALICIOUS,
                riskScore = 95,
                threatReason = "QR payload contains an executable script URI scheme.",
                evidence = listOf("Dangerous URI scheme detected (${lower.substringBefore(":")}:)."),
                recommendedAction = "Do NOT execute or paste this payload into a browser."
            )
        }

        if (lower.startsWith("intent:") || lower.startsWith("file://")) {
            return QrAnalysisReport(
                rawContent = raw,
                contentType = "System Intent / Local File URI",
                destinationUrl = raw,
                verdict = QrThreatVerdict.SUSPICIOUS,
                riskScore = 65,
                threatReason = "QR payload attempts to invoke an Android intent or local file URI.",
                evidence = listOf("Non-web scheme (${lower.substringBefore(":")}:) can trigger unintended app actions."),
                recommendedAction = "Avoid opening unless you explicitly trust the source."
            )
        }

        // URL inspection (http:// or https://)
        if (lower.startsWith("http://") || lower.startsWith("https://")) {
            return analyzeWebUrl(raw, lower)
        }

        // Check for malformed URL attempt (e.g., "htp://..." or "http:///bad" or domain-like with spaces)
        if (lower.contains("://") || (lower.contains(".") && lower.contains(" ") && lower.contains("/"))) {
            return QrAnalysisReport(
                rawContent = raw,
                contentType = "Malformed URI",
                destinationUrl = null,
                verdict = QrThreatVerdict.UNKNOWN,
                riskScore = 10,
                threatReason = "Malformed or unsupported URI structure.",
                evidence = listOf("Payload could not be parsed as a valid HTTP/HTTPS URL."),
                recommendedAction = "Verify the printed link manually before visiting."
            )
        }

        // Plain text
        return QrAnalysisReport(
            rawContent = raw,
            contentType = "Plain Text",
            destinationUrl = null,
            verdict = QrThreatVerdict.UNKNOWN,
            riskScore = 0,
            threatReason = "Plain text QR payload (not a web link).",
            evidence = listOf("No executable scheme or web URL detected."),
            recommendedAction = "Review the text safely; no link will be opened."
        )
    }

    private fun analyzeWebUrl(raw: String, lower: String): QrAnalysisReport {
        val uri = try {
            URI(raw)
        } catch (_: Exception) {
            return QrAnalysisReport(
                rawContent = raw,
                contentType = "Malformed URL",
                destinationUrl = raw,
                verdict = QrThreatVerdict.UNKNOWN,
                riskScore = 15,
                threatReason = "URL syntax is malformed and cannot be safely parsed.",
                evidence = listOf("URI parser rejected the link format."),
                recommendedAction = "Do not open malformed QR links."
            )
        }

        val host = uri.host?.lowercase(Locale.ROOT).orEmpty()
        if (host.isBlank() || !host.contains(".")) {
            return QrAnalysisReport(
                rawContent = raw,
                contentType = "Malformed URL",
                destinationUrl = raw,
                verdict = QrThreatVerdict.UNKNOWN,
                riskScore = 15,
                threatReason = "URL is missing a valid domain host.",
                evidence = listOf("Parsed host '$host' is invalid."),
                recommendedAction = "Do not open unverified or malformed links."
            )
        }

        val webResult = webAuditor.auditUrl(raw)
        val evidence = webResult.reasons.toMutableList()
        var score = webResult.riskScore

        if (lower.startsWith("http://")) {
            score = (score + 25).coerceAtMost(100)
            evidence.add("Unencrypted HTTP connection (no TLS transport security).")
        }

        if (lower.endsWith(".apk") || lower.contains(".apk?")) {
            score = (score + 40).coerceAtMost(100)
            evidence.add("Direct APK package download link detected.")
        }

        val verdict = when {
            webResult.verdict == WebVerdict.PHISHING || webResult.verdict == WebVerdict.MALICIOUS || score >= 70 ->
                QrThreatVerdict.MALICIOUS
            webResult.verdict == WebVerdict.SUSPICIOUS || score >= 25 ->
                QrThreatVerdict.SUSPICIOUS
            verifiedHttpsDomains.contains(host) && score == 0 ->
                QrThreatVerdict.SAFE
            else ->
                QrThreatVerdict.UNKNOWN
        }

        val reason = when (verdict) {
            QrThreatVerdict.MALICIOUS -> "High-risk phishing or malicious URL indicators detected."
            QrThreatVerdict.SUSPICIOUS -> "Suspicious URL attributes detected (treat with caution)."
            QrThreatVerdict.SAFE -> "Verified HTTPS domain with zero offline threat indicators."
            QrThreatVerdict.UNKNOWN -> "Unlisted HTTPS domain with no offline threat matches (cannot guarantee safety offline)."
        }

        val action = when (verdict) {
            QrThreatVerdict.MALICIOUS -> "Do NOT open this link. Delete or ignore the QR code."
            QrThreatVerdict.SUSPICIOUS -> "Avoid opening unless you independently verify the destination."
            QrThreatVerdict.SAFE -> "No offline threats found. You may inspect or open manually if trusted."
            QrThreatVerdict.UNKNOWN -> "Domain is not in the offline trusted list. Verify before visiting."
        }

        return QrAnalysisReport(
            rawContent = raw,
            contentType = if (lower.startsWith("https://")) "HTTPS URL" else "HTTP URL",
            destinationUrl = raw,
            verdict = verdict,
            riskScore = score,
            threatReason = reason,
            evidence = if (evidence.isEmpty()) listOf("Offline domain & heuristic inspection completed.") else evidence,
            recommendedAction = action
        )
    }
}
