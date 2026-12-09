package com.biantivirus.security.core

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.ContextCompat

enum class PermissionState {
    GRANTED,
    DENIED,
    PERMANENTLY_DENIED,
    NOT_REQUIRED
}

data class PermissionAuditItem(
    val id: String,
    val title: String,
    val explanation: String,
    val featureUsedBy: String,
    val state: PermissionState,
    val canRequestRuntime: Boolean
)

object PermissionHelper {

    fun evaluateNotificationState(
        sdkInt: Int,
        isGranted: Boolean,
        wasRequestedBefore: Boolean,
        shouldShowRationale: Boolean
    ): PermissionState {
        if (sdkInt < Build.VERSION_CODES.TIRAMISU) {
            return PermissionState.NOT_REQUIRED
        }
        if (isGranted) {
            return PermissionState.GRANTED
        }
        return if (wasRequestedBefore && !shouldShowRationale) {
            PermissionState.PERMANENTLY_DENIED
        } else {
            PermissionState.DENIED
        }
    }

    fun getNotificationState(
        context: Context,
        wasRequestedBefore: Boolean,
        shouldShowRationale: Boolean
    ): PermissionState {
        val granted = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
        } else {
            true
        }
        return evaluateNotificationState(Build.VERSION.SDK_INT, granted, wasRequestedBefore, shouldShowRationale)
    }

    fun buildPermissionItems(notificationState: PermissionState): List<PermissionAuditItem> {
        return listOf(
            PermissionAuditItem(
                id = "notifications",
                title = "Scan Progress Notifications (Android 13+)",
                explanation = "Optional alert to show live progress when you manually start a scan.",
                featureUsedBy = "App Scanner & Smart Scan",
                state = notificationState,
                canRequestRuntime = notificationState == PermissionState.DENIED
            ),
            PermissionAuditItem(
                id = "saf_storage",
                title = "Storage Access Framework (On-Demand)",
                explanation = "BI Antivirus only inspects files or folders you explicitly choose.",
                featureUsedBy = "File & Folder Scan",
                state = PermissionState.GRANTED,
                canRequestRuntime = false
            ),
            PermissionAuditItem(
                id = "app_query",
                title = "Installed App Security Inspection",
                explanation = "Reads public app metadata & signing certificates when you press Scan Apps.",
                featureUsedBy = "App Security & Privacy Audit",
                state = PermissionState.GRANTED,
                canRequestRuntime = false
            )
        )
    }

    fun createAppSettingsIntent(packageName: String): Intent {
        return Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
            data = Uri.fromParts("package", packageName, null)
            flags = Intent.FLAG_ACTIVITY_NEW_TASK
        }
    }
}
