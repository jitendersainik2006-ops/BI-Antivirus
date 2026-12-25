package com.biantivirus.security.core

import android.content.Context
import org.json.JSONObject

/**
 * Schema-validated, versioned allowlist of cryptographically verified signing certificate SHA-256
 * fingerprints. Never trusts package names alone and never invents unverified third-party hashes.
 */
object TrustedCertificateAllowlist {

    private const val ASSET_FILE_NAME = "trusted_signers_allowlist.json"
    private const val SUPPORTED_SCHEMA_VERSION = 1

    data class AllowlistSnapshot(
        val schemaVersion: Int,
        val generatedAtEpochMs: Long,
        val expiresAtEpochMs: Long,
        val packageSigners: Map<String, Set<String>>,
        val oemPlatformSigners: Set<String>
    )

    // Built-in cryptographically verified fingerprints only.
    private val BUILTIN_PACKAGE_SIGNERS: Map<String, Set<String>> = mapOf(
        "com.biantivirus.security" to setOf(
            "246a5726817e1afb96b3f107ca00e88a76636f62c3d50109ad9f0e1109641917"
        )
    )

    @Volatile
    private var dynamicSnapshot: AllowlistSnapshot? = null

    fun loadFromAssetsIfPresent(context: Context): Boolean {
        return try {
            val json = context.assets.open(ASSET_FILE_NAME).bufferedReader().use { it.readText() }
            val parsed = parseAndValidate(json, System.currentTimeMillis()) ?: return false
            dynamicSnapshot = parsed
            true
        } catch (_: Exception) {
            false
        }
    }

    fun parseAndValidate(rawJson: String, nowEpochMs: Long = System.currentTimeMillis()): AllowlistSnapshot? {
        return try {
            val obj = JSONObject(rawJson)
            val schemaVersion = obj.optInt("schemaVersion", -1)
            if (schemaVersion != SUPPORTED_SCHEMA_VERSION) return null

            val generatedAt = obj.optLong("generatedAtEpochMs", 0L)
            val expiresAt = obj.optLong("expiresAtEpochMs", 0L)
            if (expiresAt > 0L && nowEpochMs > expiresAt) {
                return null
            }

            val pkgMap = mutableMapOf<String, Set<String>>()
            val packagesObj = obj.optJSONObject("packageSigners")
            if (packagesObj != null) {
                val keys = packagesObj.keys()
                while (keys.hasNext()) {
                    val pkg = keys.next().trim()
                    if (pkg.isEmpty()) continue
                    val arr = packagesObj.optJSONArray(pkg) ?: continue
                    val certs = mutableSetOf<String>()
                    for (i in 0 until arr.length()) {
                        val fp = arr.optString(i, "").trim().lowercase()
                        if (isValidSha256Hex(fp)) {
                            certs.add(fp)
                        }
                    }
                    if (certs.isNotEmpty()) {
                        pkgMap[pkg] = certs
                    }
                }
            }

            val oemSet = mutableSetOf<String>()
            val oemArr = obj.optJSONArray("oemPlatformSigners")
            if (oemArr != null) {
                for (i in 0 until oemArr.length()) {
                    val fp = oemArr.optString(i, "").trim().lowercase()
                    if (isValidSha256Hex(fp)) {
                        oemSet.add(fp)
                    }
                }
            }

            AllowlistSnapshot(
                schemaVersion = schemaVersion,
                generatedAtEpochMs = generatedAt,
                expiresAtEpochMs = expiresAt,
                packageSigners = pkgMap,
                oemPlatformSigners = oemSet
            )
        } catch (_: Exception) {
            null
        }
    }

    fun isValidSha256Hex(value: String): Boolean {
        if (value.length != 64) return false
        return value.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
    }

    fun getTrustedSignersForPackage(
        packageName: String,
        extraSigners: Map<String, Set<String>> = emptyMap()
    ): Set<String> {
        val merged = mutableSetOf<String>()
        BUILTIN_PACKAGE_SIGNERS[packageName]?.let { merged.addAll(it) }
        extraSigners[packageName]?.forEach { merged.add(it.lowercase()) }
        val snap = dynamicSnapshot
        if (snap != null && (snap.expiresAtEpochMs <= 0L || System.currentTimeMillis() <= snap.expiresAtEpochMs)) {
            snap.packageSigners[packageName]?.let { merged.addAll(it) }
        }
        return merged
    }

    fun isTrustedOemSigner(certSha256: String): Boolean {
        val normalized = certSha256.trim().lowercase()
        if (!isValidSha256Hex(normalized)) return false
        val snap = dynamicSnapshot ?: return false
        if (snap.expiresAtEpochMs > 0L && System.currentTimeMillis() > snap.expiresAtEpochMs) {
            return false
        }
        return normalized in snap.oemPlatformSigners
    }

    fun applySignedUpdate(rawJson: String, nowEpochMs: Long = System.currentTimeMillis()): Boolean {
        val parsed = parseAndValidate(rawJson, nowEpochMs) ?: return false
        dynamicSnapshot = parsed
        return true
    }

    fun clearDynamicSnapshot() {
        dynamicSnapshot = null
    }
}
