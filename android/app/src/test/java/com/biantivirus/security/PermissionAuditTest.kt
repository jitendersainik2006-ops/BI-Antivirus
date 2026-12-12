package com.biantivirus.security

import com.biantivirus.security.core.PermissionCategory
import com.biantivirus.security.core.PermissionHelper
import com.biantivirus.security.core.PermissionState
import org.junit.Assert.*
import org.junit.Test
import java.io.File

class PermissionAuditTest {
    private fun buildPermissionItems(notificationState: PermissionState) = PermissionHelper.buildPermissionItems(
        notificationState = notificationState,
        cameraState = PermissionState.NOT_REQUIRED,
        usageAccessGranted = false,
        vpnPrepared = false
    )

    @Test
    fun notificationPermissionLifecycleStatesAreAccurate() {
        // Android < 13 does not require runtime POST_NOTIFICATIONS
        assertEquals(
            PermissionState.NOT_REQUIRED,
            PermissionHelper.evaluateNotificationState(sdkInt = 31, isGranted = false, wasRequestedBefore = false, shouldShowRationale = false)
        )

        // Android 13+ granted
        assertEquals(
            PermissionState.GRANTED,
            PermissionHelper.evaluateNotificationState(sdkInt = 34, isGranted = true, wasRequestedBefore = true, shouldShowRationale = false)
        )

        // Android 13+ denied first time -> can still request
        val deniedState = PermissionHelper.evaluateNotificationState(sdkInt = 34, isGranted = false, wasRequestedBefore = false, shouldShowRationale = true)
        assertEquals(PermissionState.DENIED, deniedState)
        assertTrue(buildPermissionItems(deniedState).first { it.id == "notifications" }.canRequestRuntime)

        // Android 13+ permanently denied -> must guide user to Android Settings
        val permDenied = PermissionHelper.evaluateNotificationState(sdkInt = 34, isGranted = false, wasRequestedBefore = true, shouldShowRationale = false)
        assertEquals(PermissionState.PERMANENTLY_DENIED, permDenied)
        assertFalse(buildPermissionItems(permDenied).first { it.id == "notifications" }.canRequestRuntime)
        // Persisted requested-before state is what keeps a denial permanent after process recreation.
        assertEquals(
            PermissionState.PERMANENTLY_DENIED,
            PermissionHelper.evaluateRuntimePermissionState(false, wasRequestedBefore = true, shouldShowRationale = false)
        )
    }

    @Test
    fun manifestRequestsNoInvasivePermissionsOrAutoScanReceivers() {
        val manifest = listOf(File("src/main/AndroidManifest.xml"), File("app/src/main/AndroidManifest.xml")).first { it.exists() }.readText()
        assertFalse("Must not request MANAGE_EXTERNAL_STORAGE", manifest.contains("MANAGE_EXTERNAL_STORAGE"))
        assertFalse("Must not request BIND_ACCESSIBILITY_SERVICE", manifest.contains("BIND_ACCESSIBILITY_SERVICE"))
        assertFalse("Must not request BIND_DEVICE_ADMIN", manifest.contains("BIND_DEVICE_ADMIN"))
        assertFalse("Must not request RECORD_AUDIO", manifest.contains("RECORD_AUDIO"))
        assertFalse("Must not request READ_CONTACTS", manifest.contains("READ_CONTACTS"))
        assertFalse("Must not request READ_SMS", manifest.contains("READ_SMS"))
        assertFalse("Must not request ACCESS_FINE_LOCATION", manifest.contains("ACCESS_FINE_LOCATION"))
        assertFalse("Must not register BOOT_COMPLETED", manifest.contains("BOOT_COMPLETED"))
        assertFalse("Must not register <receiver> auto-scan triggers", manifest.contains("<receiver"))
        assertTrue("Optional ScanForegroundService must be non-exported", manifest.contains("ScanForegroundService") && manifest.contains("android:exported=\"false\""))
        assertTrue("Optional LocalWebVpnService must require BIND_VPN_SERVICE", manifest.contains("BIND_VPN_SERVICE"))
    }

    @Test
    fun permissionDashboardIncludesAllFiveCategoriesAndCameraState() {
        val items = PermissionHelper.buildPermissionItems(
            notificationState = PermissionState.GRANTED,
            cameraState = PermissionState.DENIED,
            usageAccessGranted = false,
            vpnPrepared = false
        )
        val categories = items.map { it.category }.toSet()
        assertEquals(PermissionCategory.values().toSet(), categories)
        val cam = items.first { it.id == "camera_qr" }
        assertTrue(cam.canRequestRuntime)
        assertEquals(PermissionCategory.RUNTIME, cam.category)
        val usage = items.first { it.id == "usage_access" }
        assertEquals(PermissionCategory.SPECIAL_ACCESS, usage.category)
        assertEquals(PermissionState.NOT_REQUIRED, items.first { it.id == "saf_storage" }.state)
        assertEquals(PermissionState.NOT_REQUIRED, items.first { it.id == "network_intel" }.state)
    }
}
