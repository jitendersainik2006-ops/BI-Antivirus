package com.biantivirus.security.core

import android.content.Context
import org.json.JSONObject
import java.net.URI
import java.util.Locale

enum class WebVerdict {
    SAFE,
    SUSPICIOUS,
    PHISHING,
    MALICIOUS,
    UNKNOWN
}

data class WebReputationResult(
    val url: String,
    val domain: String,
    val verdict: WebVerdict,
    val riskScore: Int,
    val reasons: List<String>
)

/**
 * On-Device Privacy-Preserving Web & URL Security Auditor.
 * Loads offline threat intelligence from phishing_scam_intel.json when Context is available,
 * and evaluates suspicious domains, homograph patterns, and phishing heuristics without outbound telemetry.
 */
class WebReputationAuditor(private val context: Context? = null) {

    private val suspiciousTlds = mutableSetOf(
        "top", "xyz", "buzz", "click", "rest", "cam", "fit", "work", "tk", "ml", "ga", "cf", "gq",
        "icu", "cyou", "cfd", "sbs"
    )

    private val phishingKeywords = mutableSetOf(
        "login-verify", "account-update", "secure-banking", "recover-wallet",
        "confirm-identity", "password-reset-alert", "auth-token-claim", "signin-service",
        "kyc-verification-update", "upi-refund-claim", "apk-update-required"
    )

    private val knownScamDomains = mutableSetOf<String>()

    init {
        loadOfflineIntel()
    }

    private fun loadOfflineIntel() {
        val ctx = context ?: return
        try {
            ctx.assets.open("phishing_scam_intel.json").use { stream ->
                val obj = JSONObject(stream.bufferedReader().readText())
                obj.optJSONArray("suspicious_tlds")?.let { arr ->
                    for (i in 0 until arr.length()) suspiciousTlds.add(arr.getString(i).lowercase(Locale.ROOT))
                }
                obj.optJSONArray("phishing_keywords")?.let { arr ->
                    for (i in 0 until arr.length()) phishingKeywords.add(arr.getString(i).lowercase(Locale.ROOT))
                }
                obj.optJSONArray("known_scam_domains")?.let { arr ->
                    for (i in 0 until arr.length()) knownScamDomains.add(arr.getString(i).lowercase(Locale.ROOT))
                }
            }
        } catch (_: Exception) {
            // Keep built-in defaults if asset unavailable in pure JVM unit tests
        }
    }

    private fun matchesKnownScamDomain(domain: String): Boolean {
        val clean = domain.trim().lowercase(Locale.ROOT)
        if (clean.isEmpty()) return false
        if (knownScamDomains.contains(clean)) return true
        return knownScamDomains.any { blocked -> clean.endsWith(".$blocked") }
    }

    fun isMaliciousDomain(domain: String): Boolean {
        val clean = domain.trim().lowercase(Locale.ROOT)
        if (clean.isEmpty()) return false
        if (matchesKnownScamDomain(clean)) return true
        val result = auditUrl("https://$clean")
        return result.verdict == WebVerdict.PHISHING || result.verdict == WebVerdict.MALICIOUS
    }

    fun auditUrl(urlString: String): WebReputationResult {
        val cleanUrl = urlString.trim()
        val reasons = mutableListOf<String>()
        var score = 0

        val domain: String = try {
            val uri = if (!cleanUrl.startsWith("http://") && !cleanUrl.startsWith("https://")) {
                URI("https://$cleanUrl")
            } else {
                URI(cleanUrl)
            }
            uri.host?.lowercase(Locale.ROOT) ?: cleanUrl
        } catch (e: Exception) {
            cleanUrl.lowercase(Locale.ROOT)
        }

        if (matchesKnownScamDomain(domain)) {
            score += 80
            reasons.add("Domain matches offline phishing/scam blocklist ($domain)")
        }

        // 1. IP Address Host Check (Common in malicious C2 / phishing)
        val ipPattern = Regex("""^(\d{1,3}\.){3}\d{1,3}$""")
        if (ipPattern.matches(domain)) {
            score += 35
            reasons.add("Raw IP address used instead of verified domain name")
        }

        // 2. Suspicious TLD check
        val parts = domain.split(".")
        if (parts.size >= 2) {
            val tld = parts.last()
            if (suspiciousTlds.contains(tld)) {
                score += 25
                reasons.add("Domain uses high-abuse top-level domain (.$tld)")
            }
        }

        // 3. Excessive Subdomains (Domain shadowing / Fast-flux indicator)
        if (parts.size > 4) {
            score += 20
            reasons.add("Excessive subdomain depth (${parts.size} levels)")
        }

        // 4. Phishing Keywords in Hostname or Path
        for (kw in phishingKeywords) {
            if (cleanUrl.lowercase(Locale.ROOT).contains(kw)) {
                score += 40
                reasons.add("Contains known phishing credential-harvesting token: '$kw'")
            }
        }

        // 5. Homoglyph / Punycode International Domain Name check (xn--)
        if (domain.startsWith("xn--") || domain.contains(".xn--")) {
            score += 35
            reasons.add("Punycode encoded domain (potential homograph impersonation attack)")
        }

        // 6. Open-Redirect / Embedded URL Parameter Check
        val redirectRegex = Regex("""(?i)(redirect|url|next|target|redir|return_to)=https?(://|%3a)""")
        if (redirectRegex.containsMatchIn(cleanUrl)) {
            score += 40
            reasons.add("Suspicious external redirect parameter detected in URL query")
        }

        if (cleanUrl.isBlank() || !domain.contains(".")) {
            if (score == 0) {
                return WebReputationResult(
                    url = cleanUrl,
                    domain = domain,
                    verdict = WebVerdict.UNKNOWN,
                    riskScore = 0,
                    reasons = listOf("URL format could not be verified offline; treat unlisted or malformed links with caution.")
                )
            }
        }

        val verdict = when {
            score >= 60 -> WebVerdict.PHISHING
            score >= 35 -> WebVerdict.SUSPICIOUS
            else -> WebVerdict.SAFE
        }

        return WebReputationResult(
            url = cleanUrl,
            domain = domain,
            verdict = verdict,
            riskScore = score.coerceIn(0, 100),
            reasons = reasons
        )
    }
}
