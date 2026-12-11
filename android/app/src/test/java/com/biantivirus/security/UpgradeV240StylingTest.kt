package com.biantivirus.security

import android.content.ContextWrapper
import android.content.SharedPreferences
import androidx.compose.ui.graphics.Color
import com.biantivirus.security.storage.PreferencesManager
import com.biantivirus.security.ui.theme.resolveBIThemePalette
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.lang.reflect.Proxy

class UpgradeV240StylingTest {

    @Test
    fun `resolveBIThemePalette returns expected colors for all 3 themes and 4 accents`() {
        val classicGold = resolveBIThemePalette(
            PreferencesManager.THEME_CLASSIC_BLACK_GOLD,
            PreferencesManager.ACCENT_GOLD
        )
        assertFalse(classicGold.isLight)
        assertEquals(Color(0xFF0A0A0C), classicGold.bgDarkest)
        assertEquals(Color(0xFFD4AF37), classicGold.accentPrimary)

        val midnightBlue = resolveBIThemePalette(
            PreferencesManager.THEME_MIDNIGHT_DARK,
            PreferencesManager.ACCENT_BLUE
        )
        assertFalse(midnightBlue.isLight)
        assertEquals(Color(0xFF070B14), midnightBlue.bgDarkest)
        assertEquals(Color(0xFF3B82F6), midnightBlue.accentPrimary)

        val lightPurple = resolveBIThemePalette(
            PreferencesManager.THEME_CLEAN_LIGHT,
            PreferencesManager.ACCENT_PURPLE
        )
        assertTrue(lightPurple.isLight)
        assertEquals(Color(0xFFF3F4F6), lightPurple.bgDarkest)
        assertEquals(Color(0xFF111827), lightPurple.textPrimary)
        assertEquals(Color(0xFF8B5CF6), lightPurple.accentPrimary)

        val fallbackGreen = resolveBIThemePalette("unknown_theme", PreferencesManager.ACCENT_GREEN)
        assertFalse(fallbackGreen.isLight)
        assertEquals(Color(0xFF0A0A0C), fallbackGreen.bgDarkest)
        assertEquals(Color(0xFF10B981), fallbackGreen.accentPrimary)
    }

    @Test
    fun `preferencesManager persists theme accent animations and resets to default`() {
        val store = mutableMapOf<String, Any?>()

        val editorProxy = Proxy.newProxyInstance(
            SharedPreferences.Editor::class.java.classLoader,
            arrayOf(SharedPreferences.Editor::class.java)
        ) { proxy, method, args ->
            when (method.name) {
                "putString" -> {
                    store[args[0] as String] = args[1]
                    proxy
                }
                "putBoolean" -> {
                    store[args[0] as String] = args[1]
                    proxy
                }
                "putFloat" -> {
                    store[args[0] as String] = args[1]
                    proxy
                }
                "apply", "commit" -> null
                else -> proxy
            }
        } as SharedPreferences.Editor

        val prefsProxy = Proxy.newProxyInstance(
            SharedPreferences::class.java.classLoader,
            arrayOf(SharedPreferences::class.java)
        ) { _, method, args ->
            when (method.name) {
                "getString" -> store[args[0] as String] as? String ?: args[1] as? String
                "getBoolean" -> store[args[0] as String] as? Boolean ?: (args[1] as Boolean)
                "getFloat" -> store[args[0] as String] as? Float ?: (args[1] as Float)
                "edit" -> editorProxy
                else -> null
            }
        } as SharedPreferences

        val contextProxy = object : ContextWrapper(null) {
            override fun getSharedPreferences(name: String?, mode: Int): SharedPreferences = prefsProxy
        }

        val pm = PreferencesManager(contextProxy)
        assertEquals(PreferencesManager.THEME_CLASSIC_BLACK_GOLD, pm.getUiTheme())
        assertEquals(PreferencesManager.ACCENT_GOLD, pm.getUiAccent())
        assertTrue(pm.isAnimationsEnabled())

        pm.setUiTheme(PreferencesManager.THEME_MIDNIGHT_DARK)
        pm.setUiAccent(PreferencesManager.ACCENT_BLUE)
        pm.setAnimationsEnabled(false)
        assertEquals(PreferencesManager.THEME_MIDNIGHT_DARK, pm.getUiTheme())
        assertEquals(PreferencesManager.ACCENT_BLUE, pm.getUiAccent())
        assertFalse(pm.isAnimationsEnabled())

        // Unknown values normalize safely
        pm.setUiTheme("invalid")
        pm.setUiAccent("invalid")
        assertEquals(PreferencesManager.THEME_CLASSIC_BLACK_GOLD, pm.getUiTheme())
        assertEquals(PreferencesManager.ACCENT_GOLD, pm.getUiAccent())

        pm.setUiTheme(PreferencesManager.THEME_CLEAN_LIGHT)
        pm.setUiAccent(PreferencesManager.ACCENT_GREEN)
        pm.setAnimationsEnabled(false)
        pm.resetAppearanceToDefault()
        assertEquals(PreferencesManager.THEME_CLASSIC_BLACK_GOLD, pm.getUiTheme())
        assertEquals(PreferencesManager.ACCENT_GOLD, pm.getUiAccent())
        assertTrue(pm.isAnimationsEnabled())
    }
}
