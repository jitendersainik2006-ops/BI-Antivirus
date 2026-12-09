package com.biantivirus.security

import com.biantivirus.security.core.PermissionHelper
import com.biantivirus.security.core.PermissionState
import org.junit.Assert.*
import org.junit.Test
import java.io.File

class PermissionAuditTest {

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
        assertTrue(PermissionHelper.buildPermissionItems(deniedState).first { it.id == "notifications" }.canRequestRuntime)

        // Android 13+ permanently denied -> must guide user to Android Settings
        val permDenied = PermissionHelper.evaluateNotificationState(sdkInt = 34, isGranted = false, wasRequestedBefore = true, shouldShowRationale = false)
        assertEquals(PermissionState.PERMANENTLY_DENIED, permDenied)
        assertFalse(PermissionHelper.buildPermissionItems(permDenied).first { it.id == "notifications" }.canRequestRuntime)
    }

    @Test
    fun manifestRequestsNoInvasivePermissionsOrAutoScanReceivers() {
        val manifest = listOf(File("src/main/AndroidManifest.xml"), File("app/src/main/AndroidManifest.xml")).first { it.exists() }.readText()
        assertFalse("Must not request MANAGE_EXTERNAL_STORAGE", manifest.contains("MANAGE_EXTERNAL_STORAGE"))
        assertFalse("Must not request BIND_ACCESSIBILITY_SERVICE", manifest.contains("BIND_ACCESSIBILITY_SERVICE"))
        assertFalse("Must not request BIND_DEVICE_ADMIN", manifest.contains("BIND_DEVICE_ADMIN"))
        assertFalse("Must not register BOOT_COMPLETED", manifest.contains("BOOT_COMPLETED"))
        assertFalse("Must not declare background <service>", manifest.contains("<service"))
    }
}
