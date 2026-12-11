package com.biantivirus.security.ui.theme

import androidx.compose.runtime.Immutable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.Color
import com.biantivirus.security.storage.PreferencesManager

/**
 * Black Intel Cyber Defense Platform Official Dynamic Palette (v2.4.0)
 * Supports 3 Theme Presets (Classic Black & Gold, Midnight Dark, Clean Light)
 * and 4 Accent Presets (Gold, Blue, Purple, Green).
 */
@Immutable
data class BIThemePalette(
    val isLight: Boolean,
    val bgDarkest: Color,
    val bgCard: Color,
    val bgCardHover: Color,
    val borderSubtle: Color,
    val accentPrimary: Color,
    val accentBright: Color,
    val textPrimary: Color,
    val textSecondary: Color,
    val textMuted: Color
)

fun resolveBIThemePalette(
    themeKey: String = PreferencesManager.THEME_CLASSIC_BLACK_GOLD,
    accentKey: String = PreferencesManager.ACCENT_GOLD
): BIThemePalette {
    val (accentPrimary, accentBright) = when (accentKey) {
        PreferencesManager.ACCENT_BLUE -> Color(0xFF3B82F6) to Color(0xFF60A5FA)
        PreferencesManager.ACCENT_PURPLE -> Color(0xFF8B5CF6) to Color(0xFFA78BFA)
        PreferencesManager.ACCENT_GREEN -> Color(0xFF10B981) to Color(0xFF34D399)
        else -> Color(0xFFD4AF37) to Color(0xFFF3CF65)
    }

    return when (themeKey) {
        PreferencesManager.THEME_MIDNIGHT_DARK -> BIThemePalette(
            isLight = false,
            bgDarkest = Color(0xFF070B14),
            bgCard = Color(0xFF111A2E),
            bgCardHover = Color(0xFF1A2642),
            borderSubtle = Color(0xFF1E293B),
            accentPrimary = accentPrimary,
            accentBright = accentBright,
            textPrimary = Color(0xFFF1F5F9),
            textSecondary = Color(0xFF94A3B8),
            textMuted = Color(0xFF64748B)
        )
        PreferencesManager.THEME_CLEAN_LIGHT -> BIThemePalette(
            isLight = true,
            bgDarkest = Color(0xFFF3F4F6),
            bgCard = Color(0xFFFFFFFF),
            bgCardHover = Color(0xFFE5E7EB),
            borderSubtle = Color(0xFFD1D5DB),
            accentPrimary = accentPrimary,
            accentBright = accentBright,
            textPrimary = Color(0xFF111827),
            textSecondary = Color(0xFF4B5563),
            textMuted = Color(0xFF6B7280)
        )
        else -> BIThemePalette(
            isLight = false,
            bgDarkest = Color(0xFF0A0A0C),
            bgCard = Color(0xFF181A22),
            bgCardHover = Color(0xFF222530),
            borderSubtle = Color(0xFF272A36),
            accentPrimary = accentPrimary,
            accentBright = accentBright,
            textPrimary = Color(0xFFFFFFFF),
            textSecondary = Color(0xFF9CA3AF),
            textMuted = Color(0xFF6B7280)
        )
    }
}

var activeThemePalette by mutableStateOf(resolveBIThemePalette())
    internal set

val BgDarkest: Color get() = activeThemePalette.bgDarkest
val BgCard: Color get() = activeThemePalette.bgCard
val BgCardHover: Color get() = activeThemePalette.bgCardHover
val BorderSubtle: Color get() = activeThemePalette.borderSubtle
val GoldAccent: Color get() = activeThemePalette.accentPrimary
val GoldBright: Color get() = activeThemePalette.accentBright
val StatusSafe = Color(0xFF10B981)
val StatusWarning = Color(0xFFF59E0B)
val StatusThreat = Color(0xFFEF4444)
val StatusDanger = StatusThreat
val BgElevated: Color get() = activeThemePalette.bgCardHover
val TextPrimary: Color get() = activeThemePalette.textPrimary
val TextSecondary: Color get() = activeThemePalette.textSecondary
val TextMuted: Color get() = activeThemePalette.textMuted
