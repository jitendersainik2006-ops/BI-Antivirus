package com.biantivirus.security.core

import java.io.ByteArrayInputStream
import java.util.zip.ZipInputStream

data class ApkManifestAuditResult(
    val manifestFound: Boolean,
    val suspiciousPermissions: List<String> = emptyList(),
    val hiddenEmbeddedPayloads: List<String> = emptyList(),
    val findings: List<String> = emptyList(),
    val riskScore: Int = 0
)

/**
 * Inspects AndroidManifest.xml binary string pools and archive asset/raw entries
 * inside APK streams without executing or extracting to disk.
 */
object ApkManifestInspector {

    private val HIGH_RISK_PERM_TOKENS = listOf(
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
        "android.permission.BIND_DEVICE_ADMIN",
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.REQUEST_INSTALL_PACKAGES",
        "android.permission.RECEIVE_SMS",
        "android.permission.READ_SMS"
    )

    fun inspectApkStream(rawBytes: ByteArray): ApkManifestAuditResult {
        if (rawBytes.isEmpty()) return ApkManifestAuditResult(manifestFound = false)
        var manifestFound = false
        val permsFound = linkedSetOf<String>()
        val hiddenPayloads = mutableListOf<String>()
        val findings = mutableListOf<String>()
        var riskScore = 0

        try {
            ZipInputStream(ByteArrayInputStream(rawBytes)).use { zis ->
                var entry = zis.nextEntry
                var entryCount = 0
                while (entry != null && entryCount < 250) {
                    entryCount++
                    val name = entry.name
                    val lower = name.lowercase()
                    if (!entry.isDirectory) {
                        if (name == "AndroidManifest.xml") {
                            manifestFound = true
                            val mBytes = CertificateInspector.readStreamBounded(zis, 2 * 1024 * 1024)
                            // Extract both UTF-8 and UTF-16LE ASCII-printable substrings from binary AXML
                            val utf8Text = String(mBytes, Charsets.ISO_8859_1)
                            val utf16Text = String(mBytes, Charsets.UTF_16LE)
                            for (perm in HIGH_RISK_PERM_TOKENS) {
                                if (utf8Text.contains(perm) || utf16Text.contains(perm)) {
                                    permsFound.add(perm)
                                }
                            }
                        } else if ((lower.startsWith("assets/") || lower.startsWith("res/raw/")) &&
                            (lower.endsWith(".apk") || lower.endsWith(".dex") || lower.endsWith(".jar"))
                        ) {
                            hiddenPayloads.add(name)
                            findings.add("MANIFEST_ARCHIVE:HIDDEN_PAYLOAD ($name)")
                            riskScore += 35
                        }
                    }
                    entry = zis.nextEntry
                }
            }
        } catch (_: Exception) {
            return ApkManifestAuditResult(manifestFound = manifestFound)
        }

        if ("android.permission.BIND_ACCESSIBILITY_SERVICE" in permsFound &&
            ("android.permission.SYSTEM_ALERT_WINDOW" in permsFound || "android.permission.RECEIVE_SMS" in permsFound)
        ) {
            findings.add("MANIFEST:ACCESSIBILITY_OVERLAY_BANKER_PROFILE")
            riskScore += 45
        }
        if ("android.permission.SYSTEM_ALERT_WINDOW" in permsFound &&
            "android.permission.REQUEST_INSTALL_PACKAGES" in permsFound
        ) {
            findings.add("MANIFEST:DROPPER_INSTALLER_PROFILE")
            riskScore += 30
        }

        return ApkManifestAuditResult(
            manifestFound = manifestFound,
            suspiciousPermissions = permsFound.toList(),
            hiddenEmbeddedPayloads = hiddenPayloads,
            findings = findings,
            riskScore = riskScore.coerceIn(0, 100)
        )
    }
}
