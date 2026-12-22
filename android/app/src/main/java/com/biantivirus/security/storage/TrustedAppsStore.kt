package com.biantivirus.security.storage

import android.content.Context
import android.content.SharedPreferences

/**
 * Local user-controlled Trust / Ignore store scoped strictly to (packageName + signingCertSha256).
 * - Only suppresses eligible heuristic or dual-use caution warnings.
 * - Never suppresses known malware hash matches or certificate-mismatch clones.
 * - Automatically invalidates if the package's signing certificate changes or is missing.
 */
class TrustedAppsStore(context: Context) {

    private val prefs: SharedPreferences =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    companion object {
        private const val PREFS_NAME = "bi_trusted_apps_store"
        private const val KEY_PREFIX = "trust_cert_"
    }

    fun trustApp(packageName: String, signingCertSha256: String): Boolean {
        val pkg = packageName.trim()
        val cert = signingCertSha256.trim().lowercase()
        if (pkg.isEmpty() || cert.isEmpty()) return false
        prefs.edit().putString("$KEY_PREFIX$pkg", cert).apply()
        return true
    }

    fun isAppTrusted(packageName: String, currentCertSha256: String): Boolean {
        val pkg = packageName.trim()
        val current = currentCertSha256.trim().lowercase()
        if (pkg.isEmpty() || current.isEmpty()) return false
        val savedCert = prefs.getString("$KEY_PREFIX$pkg", null) ?: return false
        return savedCert.equals(current, ignoreCase = true)
    }

    fun untrustApp(packageName: String) {
        val pkg = packageName.trim()
        if (pkg.isEmpty()) return
        prefs.edit().remove("$KEY_PREFIX$pkg").apply()
    }

    fun getTrustedPackages(): Map<String, String> {
        val result = linkedMapOf<String, String>()
        for ((k, v) in prefs.all) {
            if (k.startsWith(KEY_PREFIX) && v is String && v.isNotBlank()) {
                result[k.removePrefix(KEY_PREFIX)] = v
            }
        }
        return result
    }

    fun clearAll() {
        prefs.edit().clear().apply()
    }
}
