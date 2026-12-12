package com.biantivirus.security

import android.content.ContextWrapper
import android.content.SharedPreferences
import com.biantivirus.security.core.DevicePerformanceMonitor
import com.biantivirus.security.storage.PreferencesManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.lang.reflect.Proxy

class UpgradeV250PerformanceTest {

    private fun createInMemoryPrefs(): Pair<ContextWrapper, PreferencesManager> {
        val store = mutableMapOf<String, Any?>()
        val tempCache = File(System.getProperty("java.io.tmpdir"), "bi_v250_cache_${System.nanoTime()}").apply {
            mkdirs()
        }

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

        val contextWrapper = object : ContextWrapper(null) {
            override fun getSharedPreferences(name: String?, mode: Int): SharedPreferences = prefsProxy
            override fun getCacheDir(): File = tempCache
            override fun getSystemService(name: String): Any? = null
            override fun registerReceiver(
                receiver: android.content.BroadcastReceiver?,
                filter: android.content.IntentFilter?
            ): android.content.Intent? = null
        }

        return contextWrapper to PreferencesManager(contextWrapper)
    }

    @Test
    fun `camera and notification request history persists`() {
        val (ctx, prefs) = createInMemoryPrefs()
        try {
            prefs.hasRequestedCameraPermission = true
            prefs.hasRequestedNotificationPermission = true
            assertTrue(prefs.hasRequestedCameraPermission)
            assertTrue(prefs.hasRequestedNotificationPermission)
        } finally {
            ctx.cacheDir.deleteRecursively()
        }
    }

    @Test
    fun `classifyUsageLevel returns Good Normal High Unknown accurately`() {
        assertEquals("Good", DevicePerformanceMonitor.classifyUsageLevel(20.0))
        assertEquals("Normal", DevicePerformanceMonitor.classifyUsageLevel(65.0))
        assertEquals("High", DevicePerformanceMonitor.classifyUsageLevel(85.0))
        assertEquals("Unknown", DevicePerformanceMonitor.classifyUsageLevel(null))
    }

    @Test
    fun `cooling mode, battery saver, and optimizeNow work safely and persist`() {
        val (ctx, prefs) = createInMemoryPrefs()
        try {
            val pacing = mutableListOf<Long>()
            val monitor = DevicePerformanceMonitor(ctx, prefs) { pacing += it }
            assertEquals(0L, pacing.last())
            assertFalse(prefs.isCoolingModeEnabled())
            assertFalse(prefs.isBatterySaverEnabled())

            val coolMsg = monitor.setCoolingMode(true)
            assertTrue(prefs.isCoolingModeEnabled())
            assertTrue(coolMsg.contains("cannot control hardware fans"))
            assertEquals(6L, pacing.last())

            val batMsg = monitor.setBatterySaverMode(true)
            assertTrue(prefs.isBatterySaverEnabled())
            assertTrue(batMsg.contains("Smart Battery Saver ON"))
            assertEquals(12L, pacing.last())
            monitor.setCoolingMode(false)
            assertEquals(6L, pacing.last())
            monitor.setBatterySaverMode(false)
            assertEquals(0L, pacing.last())
            monitor.setCoolingMode(true)
            monitor.setBatterySaverMode(true)

            val tmpFile = File(ctx.cacheDir, "scan_scratch.tmp").apply { writeText("temp") }
            assertTrue(tmpFile.exists())

            val result = monitor.optimizeNow()
            assertFalse(tmpFile.exists())
            assertTrue(result.before.coolingModeEnabled)
            assertTrue(result.before.batterySaverEnabled)
            assertTrue(result.actionsTaken.isNotEmpty())
            assertTrue(result.summary.contains("Optimization complete"))
        } finally {
            ctx.cacheDir.deleteRecursively()
        }
    }
}
