package com.biantivirus.security.core

import android.content.Context
import android.content.SharedPreferences
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

data class PinVerifyResult(
    val success: Boolean,
    val lockedOut: Boolean = false,
    val lockoutRemainingSeconds: Long = 0L,
    val remainingAttempts: Int = AppLockManager.MAX_FAILED_ATTEMPTS,
    val message: String = ""
)

/**
 * FT-07: Policy-compliant In-App PIN Lock Manager.
 * - Uses PBKDF2WithHmacSHA256 (120,000 iterations, 256-bit key, unique 16-byte SecureRandom salt).
 * - Never stores plaintext PINs.
 * - Enforces rate-limiting lockout (30s after 5 consecutive failures).
 */
class AppLockManager(
    private val prefs: SharedPreferences,
    private val clockMs: () -> Long = { System.currentTimeMillis() }
) {
    constructor(context: Context) : this(
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    )

    companion object {
        private const val PREFS_NAME = "bi_app_lock_prefs"
        private const val KEY_ENABLED = "app_lock_enabled"
        private const val KEY_PIN_HASH = "app_lock_pin_hash"
        private const val KEY_PIN_SALT = "app_lock_pin_salt"
        private const val KEY_FAILED_ATTEMPTS = "app_lock_failed_attempts"
        private const val KEY_LOCKOUT_UNTIL_MS = "app_lock_until_ms"
        private const val KEY_INTRUDER_LOG = "app_lock_intruder_log"

        const val PBKDF2_ITERATIONS = 120_000
        const val PBKDF2_KEY_BITS = 256
        const val MAX_FAILED_ATTEMPTS = 5
        const val LOCKOUT_DURATION_MS = 30_000L
    }

    fun isLockEnabled(): Boolean =
        prefs.getBoolean(KEY_ENABLED, false) && !prefs.getString(KEY_PIN_HASH, null).isNullOrBlank()

    fun setPin(pin: String): Boolean {
        val clean = pin.trim()
        if (clean.length !in 4..8 || !clean.all { it.isDigit() }) return false
        val saltBytes = ByteArray(16).also { SecureRandom().nextBytes(it) }
        val saltB64 = Base64.getEncoder().encodeToString(saltBytes)
        val hashB64 = derivePbkdf2Hash(clean, saltBytes)
        prefs.edit()
            .putString(KEY_PIN_SALT, saltB64)
            .putString(KEY_PIN_HASH, hashB64)
            .putBoolean(KEY_ENABLED, true)
            .putInt(KEY_FAILED_ATTEMPTS, 0)
            .putLong(KEY_LOCKOUT_UNTIL_MS, 0L)
            .apply()
        return true
    }

    fun verifyPin(pin: String): Boolean = verifyPinDetailed(pin).success

    fun verifyPinDetailed(pin: String): PinVerifyResult {
        val now = clockMs()
        val lockoutUntil = prefs.getLong(KEY_LOCKOUT_UNTIL_MS, 0L)
        if (lockoutUntil > now) {
            val remSec = ((lockoutUntil - now + 999L) / 1000L).coerceAtLeast(1L)
            return PinVerifyResult(
                success = false,
                lockedOut = true,
                lockoutRemainingSeconds = remSec,
                remainingAttempts = 0,
                message = "Too many incorrect attempts. Try again in ${remSec}s."
            )
        }

        val saltB64 = prefs.getString(KEY_PIN_SALT, null) ?: return PinVerifyResult(false, message = "PIN not configured.")
        val expectedB64 = prefs.getString(KEY_PIN_HASH, null) ?: return PinVerifyResult(false, message = "PIN not configured.")
        val saltBytes = try {
            Base64.getDecoder().decode(saltB64)
        } catch (_: Exception) {
            return PinVerifyResult(false, message = "Invalid PIN metadata.")
        }

        val actualB64 = derivePbkdf2Hash(pin.trim(), saltBytes)
        val matches = MessageDigest.isEqual(
            actualB64.toByteArray(Charsets.UTF_8),
            expectedB64.toByteArray(Charsets.UTF_8)
        )

        if (matches) {
            prefs.edit()
                .putInt(KEY_FAILED_ATTEMPTS, 0)
                .putLong(KEY_LOCKOUT_UNTIL_MS, 0L)
                .apply()
            return PinVerifyResult(success = true, remainingAttempts = MAX_FAILED_ATTEMPTS, message = "Unlocked.")
        }

        val newFails = prefs.getInt(KEY_FAILED_ATTEMPTS, 0) + 1
        recordIntruderAlert(now, "Failed unlock attempt #$newFails")
        return if (newFails >= MAX_FAILED_ATTEMPTS) {
            val until = now + LOCKOUT_DURATION_MS
            prefs.edit()
                .putInt(KEY_FAILED_ATTEMPTS, 0)
                .putLong(KEY_LOCKOUT_UNTIL_MS, until)
                .apply()
            PinVerifyResult(
                success = false,
                lockedOut = true,
                lockoutRemainingSeconds = LOCKOUT_DURATION_MS / 1000L,
                remainingAttempts = 0,
                message = "Too many incorrect attempts. Locked for ${LOCKOUT_DURATION_MS / 1000L}s."
            )
        } else {
            val rem = MAX_FAILED_ATTEMPTS - newFails
            prefs.edit().putInt(KEY_FAILED_ATTEMPTS, newFails).apply()
            PinVerifyResult(
                success = false,
                lockedOut = false,
                remainingAttempts = rem,
                message = "Incorrect PIN ($rem attempt(s) remaining)."
            )
        }
    }

    fun resetPin(currentPin: String, newPin: String): Boolean {
        val check = verifyPinDetailed(currentPin)
        if (!check.success) return false
        return setPin(newPin)
    }

    fun disableLock() {
        prefs.edit()
            .putBoolean(KEY_ENABLED, false)
            .remove(KEY_PIN_HASH)
            .remove(KEY_PIN_SALT)
            .putInt(KEY_FAILED_ATTEMPTS, 0)
            .putLong(KEY_LOCKOUT_UNTIL_MS, 0L)
            .apply()
    }

    fun getIntruderAlertLogs(): List<String> {
        val raw = prefs.getString(KEY_INTRUDER_LOG, "") ?: ""
        return raw.split("\n").filter { it.isNotBlank() }
    }

    fun clearIntruderAlertLogs() {
        prefs.edit().remove(KEY_INTRUDER_LOG).apply()
    }

    private fun recordIntruderAlert(tsMs: Long, detail: String) {
        val existing = getIntruderAlertLogs().toMutableList()
        val entry = "${java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss", java.util.Locale.US).format(java.util.Date(tsMs))} — $detail"
        existing.add(0, entry)
        prefs.edit().putString(KEY_INTRUDER_LOG, existing.take(20).joinToString("\n")).apply()
    }

    private fun derivePbkdf2Hash(pin: String, salt: ByteArray): String {
        val spec = PBEKeySpec(pin.toCharArray(), salt, PBKDF2_ITERATIONS, PBKDF2_KEY_BITS)
        return try {
            val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
            val encoded = factory.generateSecret(spec).encoded
            Base64.getEncoder().encodeToString(encoded)
        } finally {
            spec.clearPassword()
        }
    }
}
