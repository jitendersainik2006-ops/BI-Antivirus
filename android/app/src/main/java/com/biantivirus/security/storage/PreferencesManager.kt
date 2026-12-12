package com.biantivirus.security.storage

import android.content.Context
import android.content.SharedPreferences

class PreferencesManager(context: Context) {

    private val prefs: SharedPreferences = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    companion object {
        private const val PREFS_NAME = "bi_antivirus_preferences"
        private const val KEY_FIRST_RUN_COMPLETED = "first_run_completed"
        private const val KEY_NOTIFICATION_PERMISSION_REQUESTED = "notification_permission_requested"
        private const val KEY_CAMERA_PERMISSION_REQUESTED = "camera_permission_requested"
        private const val KEY_HEURISTIC_ENABLED = "heuristic_enabled"
        private const val KEY_ENTROPY_THRESHOLD = "entropy_threshold"
        private const val KEY_AUTO_QUARANTINE = "auto_quarantine"
        private const val KEY_NOTIFY_THREATS_ONLY = "notify_threats_only"
        private const val KEY_UI_THEME = "ui_theme"
        private const val KEY_UI_ACCENT = "ui_accent"
        private const val KEY_UI_ANIMATIONS_ENABLED = "ui_animations_enabled"
        private const val KEY_COOLING_MODE_ENABLED = "smart_cooling_enabled"
        private const val KEY_BATTERY_SAVER_ENABLED = "smart_battery_saver_enabled"

        const val THEME_CLASSIC_BLACK_GOLD = "classic_black_gold"
        const val THEME_MIDNIGHT_DARK = "midnight_dark"
        const val THEME_CLEAN_LIGHT = "clean_light"

        const val ACCENT_GOLD = "gold"
        const val ACCENT_BLUE = "blue"
        const val ACCENT_PURPLE = "purple"
        const val ACCENT_GREEN = "green"
    }

    var isFirstRunCompleted: Boolean
        get() = prefs.getBoolean(KEY_FIRST_RUN_COMPLETED, false)
        set(value) = prefs.edit().putBoolean(KEY_FIRST_RUN_COMPLETED, value).apply()

    var hasRequestedNotificationPermission: Boolean
        get() = prefs.getBoolean(KEY_NOTIFICATION_PERMISSION_REQUESTED, false)
        set(value) = prefs.edit().putBoolean(KEY_NOTIFICATION_PERMISSION_REQUESTED, value).apply()

    var hasRequestedCameraPermission: Boolean
        get() = prefs.getBoolean(KEY_CAMERA_PERMISSION_REQUESTED, false)
        set(value) = prefs.edit().putBoolean(KEY_CAMERA_PERMISSION_REQUESTED, value).apply()

    var isHeuristicEnabled: Boolean
        get() = prefs.getBoolean(KEY_HEURISTIC_ENABLED, true)
        set(value) = prefs.edit().putBoolean(KEY_HEURISTIC_ENABLED, value).apply()

    var entropyThreshold: Float
        get() = prefs.getFloat(KEY_ENTROPY_THRESHOLD, 7.2f)
        set(value) = prefs.edit().putFloat(KEY_ENTROPY_THRESHOLD, value).apply()

    var isAutoQuarantine: Boolean
        get() = prefs.getBoolean(KEY_AUTO_QUARANTINE, false) // Default false for safety
        set(value) = prefs.edit().putBoolean(KEY_AUTO_QUARANTINE, value).apply()

    var notifyThreatsOnly: Boolean
        get() = prefs.getBoolean(KEY_NOTIFY_THREATS_ONLY, false)
        set(value) = prefs.edit().putBoolean(KEY_NOTIFY_THREATS_ONLY, value).apply()

    fun getUiTheme(): String = prefs.getString(KEY_UI_THEME, THEME_CLASSIC_BLACK_GOLD) ?: THEME_CLASSIC_BLACK_GOLD

    fun setUiTheme(themeKey: String) {
        val normalized = when (themeKey) {
            THEME_CLASSIC_BLACK_GOLD, THEME_MIDNIGHT_DARK, THEME_CLEAN_LIGHT -> themeKey
            else -> THEME_CLASSIC_BLACK_GOLD
        }
        prefs.edit().putString(KEY_UI_THEME, normalized).apply()
    }

    fun getUiAccent(): String = prefs.getString(KEY_UI_ACCENT, ACCENT_GOLD) ?: ACCENT_GOLD

    fun setUiAccent(accentKey: String) {
        val normalized = when (accentKey) {
            ACCENT_GOLD, ACCENT_BLUE, ACCENT_PURPLE, ACCENT_GREEN -> accentKey
            else -> ACCENT_GOLD
        }
        prefs.edit().putString(KEY_UI_ACCENT, normalized).apply()
    }

    fun isAnimationsEnabled(): Boolean = prefs.getBoolean(KEY_UI_ANIMATIONS_ENABLED, true)

    fun setAnimationsEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_UI_ANIMATIONS_ENABLED, enabled).apply()
    }

    fun resetAppearanceToDefault() {
        prefs.edit()
            .putString(KEY_UI_THEME, THEME_CLASSIC_BLACK_GOLD)
            .putString(KEY_UI_ACCENT, ACCENT_GOLD)
            .putBoolean(KEY_UI_ANIMATIONS_ENABLED, true)
            .apply()
    }

    fun isCoolingModeEnabled(): Boolean = prefs.getBoolean(KEY_COOLING_MODE_ENABLED, false)

    fun setCoolingModeEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_COOLING_MODE_ENABLED, enabled).apply()
    }

    fun isBatterySaverEnabled(): Boolean = prefs.getBoolean(KEY_BATTERY_SAVER_ENABLED, false)

    fun setBatterySaverEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_BATTERY_SAVER_ENABLED, enabled).apply()
    }
}
