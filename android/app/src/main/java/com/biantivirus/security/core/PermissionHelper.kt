package com.biantivirus.security.core

import android.Manifest
import android.app.AppOpsManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Process
import android.provider.Settings
import androidx.core.content.ContextCompat

enum class PermissionState {
    GRANTED,
    DENIED,
    PERMANENTLY_DENIED,
    NOT_REQUIRED
}

enum class PermissionCategory(val label: String) {
    NORMAL_INSTALL_TIME("1. Normal / Install-Time Permissions"),
    RUNTIME("2. Runtime Permissions"),
    SPECIAL_ACCESS("3. Special & On-Demand OS Access"),
    OPTIONAL_FEATURE("4. Optional Feature Access"),
    NOT_REQUIRED("5. Permissions Not Required")
}

data class PermissionAuditItem(
    val id: String,
    val title: String,
    val explanation: String,
    val featureUsedBy: String,
    val state: PermissionState,
    val canRequestRuntime: Boolean,
    val category: PermissionCategory = PermissionCategory.RUNTIME,
    val actionLabel: String? = null
)

object PermissionHelper {

    fun evaluateRuntimePermissionState(
        isGranted: Boolean,
        wasRequestedBefore: Boolean,
        shouldShowRationale: Boolean
    ): PermissionState {
        if (isGranted) {
            return PermissionState.GRANTED
        }
        return if (wasRequestedBefore && !shouldShowRationale) {
            PermissionState.PERMANENTLY_DENIED
        } else {
            PermissionState.DENIED
        }
    }

    fun evaluateNotificationState(
        sdkInt: Int,
        isGranted: Boolean,
        wasRequestedBefore: Boolean,
        shouldShowRationale: Boolean
    ): PermissionState {
        if (sdkInt < Build.VERSION_CODES.TIRAMISU) {
            return PermissionState.NOT_REQUIRED
        }
        return evaluateRuntimePermissionState(isGranted, wasRequestedBefore, shouldShowRationale)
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

    fun getCameraState(
        context: Context,
        wasRequestedBefore: Boolean,
        shouldShowRationale: Boolean
    ): PermissionState {
        val granted = ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
        return evaluateRuntimePermissionState(granted, wasRequestedBefore, shouldShowRationale)
    }

    fun getDeclaredPermissionState(context: Context, permission: String): PermissionState =
        if (ContextCompat.checkSelfPermission(context, permission) == PackageManager.PERMISSION_GRANTED) {
            PermissionState.GRANTED
        } else {
            PermissionState.DENIED
        }

    fun isUsageAccessGranted(context: Context): Boolean {
        return try {
            val appOps = context.getSystemService(Context.APP_OPS_SERVICE) as AppOpsManager
            val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                appOps.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), context.packageName)
            } else {
                @Suppress("DEPRECATION")
                appOps.checkOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), context.packageName)
            }
            mode == AppOpsManager.MODE_ALLOWED
        } catch (_: Exception) {
            false
        }
    }

    fun isVpnPrepared(context: Context): Boolean {
        return try {
            VpnService.prepare(context) == null
        } catch (_: Exception) {
            false
        }
    }

    fun buildPermissionItems(
        notificationState: PermissionState,
        cameraState: PermissionState,
        usageAccessGranted: Boolean,
        vpnPrepared: Boolean,
        networkPermissionsState: PermissionState = PermissionState.NOT_REQUIRED,
        installedAppsVisibilityState: PermissionState = PermissionState.NOT_REQUIRED,
        deletePackagesPermissionState: PermissionState = PermissionState.NOT_REQUIRED,
        foregroundServicePermissionsState: PermissionState = PermissionState.NOT_REQUIRED
    ): List<PermissionAuditItem> {
        return listOf(
            // Category 1 — Normal / Install-Time Permissions
            PermissionAuditItem(
                id = "network_intel",
                title = "INTERNET & ACCESS_NETWORK_STATE",
                explanation = "Install-time permissions used only when you manually check signed threat-intel updates or use local DNS forwarding in Web Shield. Offline scanning works without internet.",
                featureUsedBy = "Signed Threat Intel Updates & Local Web Shield",
                state = networkPermissionsState,
                canRequestRuntime = false,
                category = PermissionCategory.NORMAL_INSTALL_TIME
            ),
            // Category 2 — Runtime Permissions
            PermissionAuditItem(
                id = "notifications",
                title = "POST_NOTIFICATIONS (Android 13+)",
                explanation = "Optional runtime permission to display live progress alerts when you manually start a scan or foreground scan.",
                featureUsedBy = "App Scanner, Smart Scan & Foreground Scan",
                state = notificationState,
                canRequestRuntime = notificationState == PermissionState.DENIED,
                category = PermissionCategory.RUNTIME,
                actionLabel = if (notificationState == PermissionState.DENIED) "Allow Notifications" else null
            ),
            PermissionAuditItem(
                id = "camera_qr",
                title = "CAMERA (QR Security Scanner)",
                explanation = "Requested only when you open QR Security Scanner and tap Start Scanner. Never records, saves photos, or runs in background.",
                featureUsedBy = "Camera QR Code Security Scanner",
                state = cameraState,
                canRequestRuntime = cameraState == PermissionState.DENIED,
                category = PermissionCategory.RUNTIME,
                actionLabel = if (cameraState == PermissionState.DENIED) "Allow Camera" else null
            ),
            // Category 3 — Special / On-Demand OS Access
            PermissionAuditItem(
                id = "app_query",
                title = "QUERY_ALL_PACKAGES (Manifest Visibility)",
                explanation = "Declared in AndroidManifest so BI Antivirus can inspect installed app metadata, permissions, and signing certificates when you tap Scan Apps. Not a runtime popup.",
                featureUsedBy = "App Security & Privacy Audit",
                state = installedAppsVisibilityState,
                canRequestRuntime = false,
                category = PermissionCategory.SPECIAL_ACCESS
            ),
            PermissionAuditItem(
                id = "saf_storage",
                title = "SAF Storage Access (ACTION_OPEN_DOCUMENT)",
                explanation = "No standing storage permission is required. Android grants access per selected file or folder; broad MANAGE_EXTERNAL_STORAGE is not requested.",
                featureUsedBy = "File & Folder Scan",
                state = PermissionState.NOT_REQUIRED,
                canRequestRuntime = false,
                category = PermissionCategory.SPECIAL_ACCESS
            ),
            PermissionAuditItem(
                id = "usage_access",
                title = "Usage Access (PACKAGE_USAGE_STATS)",
                explanation = "Special OS setting for optional app-activity anomaly review. Opens Android Usage Access Settings; no usage history leaves your device.",
                featureUsedBy = "Optional App Activity Security Analysis",
                state = if (usageAccessGranted) PermissionState.GRANTED else PermissionState.DENIED,
                canRequestRuntime = false,
                category = PermissionCategory.SPECIAL_ACCESS,
                actionLabel = if (usageAccessGranted) "Manage Usage Access" else "Open Usage Access Settings"
            ),
            PermissionAuditItem(
                id = "pkg_uninstall",
                title = "REQUEST_DELETE_PACKAGES",
                explanation = "Opens Android's system uninstall confirmation dialog only when you tap Uninstall on a flagged app.",
                featureUsedBy = "App Threat Remediation",
                state = deletePackagesPermissionState,
                canRequestRuntime = false,
                category = PermissionCategory.SPECIAL_ACCESS
            ),
            // Category 4 — Optional Feature Access
            PermissionAuditItem(
                id = "local_vpn",
                title = "Local VPN Web Protection (VpnService)",
                explanation = "Optional on-device DNS-only domain filter using Android's VPN consent dialog. Does not route traffic externally or inspect passwords/messages.",
                featureUsedBy = "Web Shield Local DNS Filter",
                state = if (vpnPrepared) PermissionState.GRANTED else PermissionState.DENIED,
                canRequestRuntime = false,
                category = PermissionCategory.OPTIONAL_FEATURE,
                actionLabel = "Open Web Shield"
            ),
            PermissionAuditItem(
                id = "foreground_scan",
                title = "Foreground Scan Service (FOREGROUND_SERVICE_DATA_SYNC)",
                explanation = "Allows a scan you manually started to continue with a persistent progress notification and Cancel button if you switch apps. Never auto-starts scans.",
                featureUsedBy = "User-Initiated Background Scan",
                state = foregroundServicePermissionsState,
                canRequestRuntime = false,
                category = PermissionCategory.OPTIONAL_FEATURE
            ),
            PermissionAuditItem(
                id = "oem_shield",
                title = "Optional OEM Battery / Autostart Exemption",
                explanation = "Optional OS setting to prevent aggressive OEM task killing during long user-initiated scans.",
                featureUsedBy = "OEM Shield",
                state = PermissionState.NOT_REQUIRED,
                canRequestRuntime = false,
                category = PermissionCategory.OPTIONAL_FEATURE,
                actionLabel = "Open OEM Shield"
            ),
            // Category 5 — Permissions Not Required
            PermissionAuditItem(
                id = "not_required_mic_contacts_sms_loc",
                title = "Microphone, Contacts, SMS, Location, Accessibility, All-Files Access",
                explanation = "Never declared or requested. BI Antivirus does not need audio, contacts, SMS, GPS, Accessibility Services, or MANAGE_EXTERNAL_STORAGE.",
                featureUsedBy = "None (Zero Invasive Access)",
                state = PermissionState.NOT_REQUIRED,
                canRequestRuntime = false,
                category = PermissionCategory.NOT_REQUIRED
            )
        )
    }

    fun createAppSettingsIntent(packageName: String): Intent {
        return Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
            data = Uri.fromParts("package", packageName, null)
            flags = Intent.FLAG_ACTIVITY_NEW_TASK
        }
    }

    fun createUsageAccessSettingsIntent(): Intent {
        return Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK
        }
    }
}
