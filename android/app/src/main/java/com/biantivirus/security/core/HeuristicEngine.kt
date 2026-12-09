package com.biantivirus.security.core

import com.biantivirus.security.model.ThreatSeverity

data class HeuristicVerdict(
    val isSuspicious: Boolean,
    val matchedRules: List<String>,
    val threatFamily: String? = null,
    val severity: ThreatSeverity = ThreatSeverity.NONE,
    val confidenceScore: Int = 0,
    val evidence: List<String> = emptyList(),
    val recommendedAction: String = "No action required."
)

object HeuristicEngine {

    const val DEFAULT_ENTROPY_THRESHOLD = 7.2

    private val SUSPICIOUS_DOUBLE_EXTENSIONS = listOf(
        ".pdf.apk", ".jpg.apk", ".png.apk", ".doc.apk", ".docx.apk",
        ".pdf.dex", ".xlsx.apk", ".mp4.apk", ".txt.apk", ".pdf.ipa"
    )

    private val SUSPICIOUS_STRINGS = listOf(
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H+H*",
        "su -c ",
        "/system/xbin/su",
        "/system/bin/su"
    )

    private val ADVANCED_SCRIPT_RULES = listOf(
        Pair("DexClassLoader", "HEUR:DYNAMIC_DEX_LOADING"),
        Pair("Runtime.getRuntime().exec", "HEUR:RUNTIME_SHELL_EXECUTION"),
        Pair("eval(atob(", "HEUR:OBFUSCATED_JS_ATOB_EVAL"),
        Pair("eval(unescape(", "HEUR:OBFUSCATED_JS_UNESCAPE_EVAL"),
        Pair("chmod 777", "HEUR:DANGEROUS_CHMOD_777")
    )

    private val BASE64_BLOB_REGEX = Regex("[A-Za-z0-9+/=]{120,}")

    fun evaluate(
        fileName: String,
        fileSize: Long,
        entropy: Double,
        sampleBytes: ByteArray? = null
    ): HeuristicVerdict {
        val matchedRules = mutableListOf<String>()
        val evidence = mutableListOf<String>()
        var score = 0

        // 1. Double extension anomaly check
        val lowerName = fileName.lowercase()
        for (doubleExt in SUSPICIOUS_DOUBLE_EXTENSIONS) {
            if (lowerName.endsWith(doubleExt)) {
                matchedRules.add("HEUR:SUSPICIOUS_DOUBLE_EXTENSION ($doubleExt)")
                evidence.add("Filename uses misleading double extension: $doubleExt")
                score += 65
                break
            }
        }

        // 2. High Shannon entropy threshold check (skip naturally compressed containers like .apk/.zip/.jpg/.png)
        val compressedContainers = setOf(".apk", ".zip", ".jar", ".png", ".jpg", ".jpeg", ".gif", ".mp4", ".pdf", ".docx", ".xlsx")
        val isCompressedContainer = compressedContainers.any { lowerName.endsWith(it) }
        if (!isCompressedContainer && entropy >= DEFAULT_ENTROPY_THRESHOLD && fileSize > 1024) {
            matchedRules.add("HEUR:HIGH_SHANNON_ENTROPY (${entropy} >= ${DEFAULT_ENTROPY_THRESHOLD})")
            evidence.add("High Shannon entropy ($entropy) suggests packing or encryption")
            score += 35
        }

        // 3. Known suspicious string & payload inspection
        if (sampleBytes != null && sampleBytes.isNotEmpty()) {
            val sampleText = String(sampleBytes, Charsets.ISO_8859_1)
            for (suspicious in SUSPICIOUS_STRINGS) {
                if (sampleText.contains(suspicious)) {
                    if (suspicious.startsWith("X5O!P%@AP")) {
                        matchedRules.add("HEUR:EICAR_PATTERN_DETECTED")
                        evidence.add("Standard EICAR antivirus test payload detected")
                        score += 100
                    } else {
                        matchedRules.add("HEUR:SUSPICIOUS_ROOT_EXEC_STRING ($suspicious)")
                        evidence.add("Suspicious privilege escalation string: $suspicious")
                        score += 45
                    }
                }
            }

            // Skip script pattern alerts for plain documentation files
            val isPlainDoc = lowerName.endsWith(".md") || lowerName.endsWith(".txt") || lowerName.endsWith(".rst")
            if (!isPlainDoc) {
                for ((token, ruleId) in ADVANCED_SCRIPT_RULES) {
                    if (sampleText.contains(token, ignoreCase = true)) {
                        matchedRules.add(ruleId)
                        evidence.add("Detected risky execution/obfuscation indicator: $token")
                        score += 35
                    }
                }
                val isScriptExt = lowerName.endsWith(".js") || lowerName.endsWith(".sh") ||
                    lowerName.endsWith(".ps1") || lowerName.endsWith(".vbs") || lowerName.endsWith(".bat")
                if (isScriptExt && BASE64_BLOB_REGEX.containsMatchIn(sampleText)) {
                    matchedRules.add("HEUR:OBFUSCATED_BASE64_PAYLOAD")
                    evidence.add("Script contains large base64-encoded payload block (>=120 chars)")
                    score += 30
                }
            }

            // Embedded ELF binary masquerading inside non-executable image/doc extension
            val nonExecExts = listOf(".png", ".jpg", ".jpeg", ".gif", ".pdf", ".json")
            if (nonExecExts.any { lowerName.endsWith(it) } && sampleBytes.size >= 4) {
                val isElf = sampleBytes[0] == 0x7F.toByte() && sampleBytes[1] == 'E'.code.toByte() &&
                    sampleBytes[2] == 'L'.code.toByte() && sampleBytes[3] == 'F'.code.toByte()
                val isPe = sampleBytes[0] == 'M'.code.toByte() && sampleBytes[1] == 'Z'.code.toByte()
                if (isElf || isPe) {
                    matchedRules.add("HEUR:MASQUERADING_EXECUTABLE_HEADER")
                    evidence.add("Non-executable file extension contains native ELF/PE executable header")
                    score += 80
                }
            }

            // PDF active script / launch action inspection
            if (lowerName.endsWith(".pdf") && sampleText.startsWith("%PDF")) {
                val hasLaunch = sampleText.contains("/Launch")
                val hasJs = sampleText.contains("/JavaScript") || sampleText.contains("/JS")
                val hasOpen = sampleText.contains("/OpenAction")
                if (hasLaunch || (hasJs && hasOpen)) {
                    matchedRules.add("HEUR:SUSPICIOUS_PDF_ACTIVE_SCRIPT")
                    evidence.add("PDF contains active /Launch or /JavaScript + /OpenAction trigger")
                    score += 55
                }
            }
        }

        if (matchedRules.isEmpty()) {
            return HeuristicVerdict(
                isSuspicious = false,
                matchedRules = emptyList(),
                confidenceScore = 10,
                evidence = listOf("No heuristic anomalies or suspicious patterns detected."),
                recommendedAction = "No action required."
            )
        }

        val isEicar = matchedRules.any { it.contains("EICAR") }
        val severity = when {
            isEicar -> ThreatSeverity.CRITICAL
            matchedRules.size >= 2 || score >= 70 -> ThreatSeverity.HIGH
            else -> ThreatSeverity.MEDIUM
        }

        val family = when {
            isEicar -> "TestVirus"
            lowerName.endsWith(".apk") -> "Android.Heuristic.Dropper"
            else -> "SuspiciousHeuristic"
        }

        return HeuristicVerdict(
            isSuspicious = true,
            matchedRules = matchedRules,
            threatFamily = family,
            severity = severity,
            confidenceScore = score.coerceIn(30, 99),
            evidence = evidence,
            recommendedAction = if (severity == ThreatSeverity.CRITICAL || severity == ThreatSeverity.HIGH) {
                "Quarantine or remove this file immediately and avoid opening it."
            } else {
                "Review file source carefully before opening."
            }
        )
    }
}
