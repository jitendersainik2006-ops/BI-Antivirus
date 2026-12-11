package com.biantivirus.security.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.biantivirus.security.storage.PreferencesManager

val LocalBIAnimationsEnabled = compositionLocalOf { true }

val BITypography = Typography(
    titleLarge = TextStyle(fontSize = 20.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.5.sp),
    titleMedium = TextStyle(fontSize = 17.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 0.2.sp),
    titleSmall = TextStyle(fontSize = 14.sp, fontWeight = FontWeight.SemiBold),
    bodyMedium = TextStyle(fontSize = 13.sp, lineHeight = 19.sp),
    bodySmall = TextStyle(fontSize = 12.sp, lineHeight = 17.sp),
    labelMedium = TextStyle(fontSize = 12.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 0.8.sp)
)

val BIShapes = Shapes(
    small = RoundedCornerShape(8.dp),
    medium = RoundedCornerShape(12.dp),
    large = RoundedCornerShape(16.dp)
)

@Composable
fun BIAntivirusTheme(
    themeKey: String = PreferencesManager.THEME_CLASSIC_BLACK_GOLD,
    accentKey: String = PreferencesManager.ACCENT_GOLD,
    animationsEnabled: Boolean = true,
    content: @Composable () -> Unit
) {
    val palette = resolveBIThemePalette(themeKey = themeKey, accentKey = accentKey)
    activeThemePalette = palette

    val colorScheme = if (palette.isLight) {
        lightColorScheme(
            primary = palette.accentPrimary,
            onPrimary = palette.bgCard,
            primaryContainer = palette.bgCard,
            onPrimaryContainer = palette.accentPrimary,
            secondary = StatusSafe,
            onSecondary = palette.bgCard,
            background = palette.bgDarkest,
            onBackground = palette.textPrimary,
            surface = palette.bgCard,
            onSurface = palette.textPrimary,
            surfaceVariant = palette.bgCardHover,
            onSurfaceVariant = palette.textSecondary,
            outline = palette.borderSubtle,
            error = StatusThreat,
            onError = palette.bgCard
        )
    } else {
        darkColorScheme(
            primary = palette.accentPrimary,
            onPrimary = palette.bgDarkest,
            primaryContainer = palette.bgCard,
            onPrimaryContainer = palette.accentBright,
            secondary = StatusSafe,
            onSecondary = palette.bgDarkest,
            background = palette.bgDarkest,
            onBackground = palette.textPrimary,
            surface = palette.bgCard,
            onSurface = palette.textPrimary,
            surfaceVariant = palette.bgCardHover,
            onSurfaceVariant = palette.textSecondary,
            outline = palette.borderSubtle,
            error = StatusThreat,
            onError = palette.textPrimary
        )
    }

    CompositionLocalProvider(LocalBIAnimationsEnabled provides animationsEnabled) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = BITypography,
            shapes = BIShapes,
            content = content
        )
    }
}
