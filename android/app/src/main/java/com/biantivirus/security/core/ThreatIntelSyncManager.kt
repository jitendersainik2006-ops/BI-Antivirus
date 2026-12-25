package com.biantivirus.security.core

import android.content.Context
import android.content.SharedPreferences
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

data class ThreatSyncResult(
    val success: Boolean,
    val offlineFallback: Boolean,
    val catalogVersion: String,
    val versionCode: Long,
    val addedSignatures: Int,
    val statusMessage: String,
    val syncedAtMs: Long
)

/**
 * FT-05: Secure HTTPS Signed Threat Intelligence Sync Manager.
 * - Verifies ECDSA (SHA256withECDSA) signature over canonical manifest payload.
 * - Enforces monotonic version rollback protection (rejects older catalog_version_code).
 * - Never accepts unsigned or arbitrary threat rules.
 * - Falls back safely to built-in offline catalog when network is unavailable.
 */
class ThreatIntelSyncManager(
    context: Context?,
    private val signatureDatabase: SignatureDatabase,
    private val pinnedPublicKeyBase64: String = DEFAULT_PINNED_ECDSA_PUBKEY_B64
) {
    private val prefs: SharedPreferences? =
        context?.getSharedPreferences("bi_threat_intel_sync", Context.MODE_PRIVATE)

    companion object {
        const val DEFAULT_FEED_URL =
            "https://raw.githubusercontent.com/jitendersainik2006-ops/BI-Antivirus/main/threat_intel/mobile_signed_feed.json"
        // Controlled X.509 SPKI ECDSA P-256 public key (Base64) matching threat_intel/mobile_signed_feed.json
        const val DEFAULT_PINNED_ECDSA_PUBKEY_B64 =
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAERhYJ/eUM++pJk4c6pbZbH7s2lpQgv6WeHj5Autcsfp4UlucO4Udb/48U+t78BGFBhUCbJQ7S9scxgCMLqU8CRg=="
        private const val KEY_LAST_VERSION_CODE = "last_version_code"
        private const val KEY_LAST_VERSION_NAME = "last_version_name"
        private const val KEY_LAST_SYNC_MS = "last_sync_ms"
        private const val KEY_LAST_STATUS = "last_status"
    }

    fun getLastSyncTimestampMs(): Long = prefs?.getLong(KEY_LAST_SYNC_MS, 0L) ?: 0L

    fun getLastSyncedVersionCode(): Long = prefs?.getLong(KEY_LAST_VERSION_CODE, 20261200L) ?: 20261200L

    fun getLastSyncedVersionName(): String =
        prefs?.getString(KEY_LAST_VERSION_NAME, signatureDatabase.getCatalogMetadata()["catalog_version"] ?: "2026.12.0")
            ?: "2026.12.0"

    fun getLastSyncStatus(): String =
        prefs?.getString(
            KEY_LAST_STATUS,
            "Built-in offline catalog active (live cloud feed pending server-side signing key & hosted manifest)"
        ) ?: "Built-in offline catalog active (live cloud feed pending server-side signing key & hosted manifest)"

    fun syncNow(feedUrl: String = DEFAULT_FEED_URL): ThreatSyncResult {
        val now = System.currentTimeMillis()
        var conn: HttpURLConnection? = null
        return try {
            val url = URL(feedUrl)
            if (!url.protocol.equals("https", ignoreCase = true)) {
                return recordFailure(now, "Insecure non-HTTPS feed URL rejected; offline catalog retained.")
            }
            conn = (url.openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 8000
                readTimeout = 8000
                setRequestProperty("Accept", "application/json")
            }
            val code = conn.responseCode
            if (code !in 200..299) {
                return recordFailure(now, "Threat-intel server returned HTTP $code; offline catalog retained.")
            }
            val body = BufferedReader(InputStreamReader(conn.inputStream, Charsets.UTF_8)).use { it.readText() }
            verifyAndApplySignedManifest(body, now)
        } catch (e: Exception) {
            recordFailure(now, "Network unreachable (${e.javaClass.simpleName}); operating safely with offline catalog.")
        } finally {
            try { conn?.disconnect() } catch (_: Exception) {}
        }
    }

    fun verifyAndApplySignedManifest(
        manifestJson: String,
        nowMs: Long = System.currentTimeMillis()
    ): ThreatSyncResult {
        return try {
            val root = JSONObject(manifestJson)
            val sigB64 = root.optString("signature_ecdsa_b64", "")
            val payloadStr = root.optString("payload_json", "")
            if (sigB64.isBlank() || payloadStr.isBlank()) {
                return recordFailure(nowMs, "Unsigned threat-intel manifest rejected (missing signature).")
            }
            if (!verifyEcdsaSignature(payloadStr.toByteArray(Charsets.UTF_8), sigB64)) {
                return recordFailure(nowMs, "Cryptographic signature verification failed; manifest rejected.")
            }

            val payload = JSONObject(payloadStr)
            val newVersionCode = payload.optLong("catalog_version_code", 0L)
            val newVersionName = payload.optString("catalog_version", "unknown")
            val currentCode = getLastSyncedVersionCode()
            if (newVersionCode <= currentCode) {
                return ThreatSyncResult(
                    success = true,
                    offlineFallback = false,
                    catalogVersion = getLastSyncedVersionName(),
                    versionCode = currentCode,
                    addedSignatures = 0,
                    statusMessage = if (newVersionCode < currentCode) {
                        "Rollback blocked: manifest version ($newVersionCode) is older than installed ($currentCode)."
                    } else {
                        "Threat intelligence is already up to date ($newVersionName)."
                    },
                    syncedAtMs = nowMs
                )
            }

            val expectedSha = MessageDigest.getInstance("SHA-256")
                .digest(payloadStr.toByteArray(Charsets.UTF_8))
                .joinToString("") { "%02x".format(it) }
            val beforeCount = signatureDatabase.getSignatureCount()
            val applied = signatureDatabase.verifyAndApplyIncrementalUpdate(payloadStr, expectedSha)
            if (!applied) {
                return recordFailure(nowMs, "Failed applying verified threat-intel payload.")
            }
            payload.optJSONObject("trusted_signers_allowlist")?.let { allowlistObj ->
                TrustedCertificateAllowlist.applySignedUpdate(allowlistObj.toString(), nowMs)
            }
            val added = (signatureDatabase.getSignatureCount() - beforeCount).coerceAtLeast(0)
            prefs?.edit()
                ?.putLong(KEY_LAST_VERSION_CODE, newVersionCode)
                ?.putString(KEY_LAST_VERSION_NAME, newVersionName)
                ?.putLong(KEY_LAST_SYNC_MS, nowMs)
                ?.putString(KEY_LAST_STATUS, "Synced $newVersionName (+$added signatures)")
                ?.apply()

            ThreatSyncResult(
                success = true,
                offlineFallback = false,
                catalogVersion = newVersionName,
                versionCode = newVersionCode,
                addedSignatures = added,
                statusMessage = "Signed catalog $newVersionName verified & applied (+$added signatures).",
                syncedAtMs = nowMs
            )
        } catch (e: Exception) {
            recordFailure(nowMs, "Invalid threat-intel manifest (${e.javaClass.simpleName}); offline catalog retained.")
        }
    }

    internal fun verifyEcdsaSignature(data: ByteArray, signatureBase64: String): Boolean {
        return try {
            val pubBytes = Base64.getDecoder().decode(pinnedPublicKeyBase64)
            val sigBytes = Base64.getDecoder().decode(signatureBase64)
            val keySpec = X509EncodedKeySpec(pubBytes)
            val pubKey = KeyFactory.getInstance("EC").generatePublic(keySpec)
            val verifier = Signature.getInstance("SHA256withECDSA")
            verifier.initVerify(pubKey)
            verifier.update(data)
            verifier.verify(sigBytes)
        } catch (_: Exception) {
            false
        }
    }

    private fun recordFailure(nowMs: Long, msg: String): ThreatSyncResult {
        prefs?.edit()?.putString(KEY_LAST_STATUS, msg)?.apply()
        return ThreatSyncResult(
            success = false,
            offlineFallback = true,
            catalogVersion = getLastSyncedVersionName(),
            versionCode = getLastSyncedVersionCode(),
            addedSignatures = 0,
            statusMessage = msg,
            syncedAtMs = nowMs
        )
    }
}
