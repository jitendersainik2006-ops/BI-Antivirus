package com.biantivirus.security.core

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.content.ContextCompat

enum class PackageEventType {
    NEW_INSTALL,
    UPDATED_OR_REPLACED,
    REMOVED
}

/**
 * FT-01: Foreground-lifecycle-safe Post-Install Package Monitor.
 * Dynamically listens for ACTION_PACKAGE_ADDED, ACTION_PACKAGE_REPLACED, and ACTION_PACKAGE_REMOVED
 * while BI Antivirus is active in the foreground.
 *
 * Platform disclosure:
 * - Android 8+ restricts implicit manifest PACKAGE_ADDED receivers; background/closed-app installs are
 *   discovered via user-triggered Recent Installs Check (startRecentInstallsScan).
 * - Universal pre-install interception of third-party installers is restricted to OS/Play Protect.
 */
class PackageInstallMonitor(
    private val context: Context,
    private val appScannerEngine: AppScannerEngine,
    private val onPackageEvaluated: (InstalledAppThreat, PackageEventType) -> Unit = { _, _ -> },
    private val onPackageRemoved: (String) -> Unit = {}
) {
    private var receiver: BroadcastReceiver? = null

    fun createReceiver(): BroadcastReceiver = object : BroadcastReceiver() {
        override fun onReceive(ctx: Context?, intent: Intent?) {
            val action = intent?.action ?: return
            val pkgName = intent.data?.schemeSpecificPart ?: return
            val isReplacing = intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)
            handlePackageEvent(action, pkgName, isReplacing)
        }
    }

    internal fun handlePackageEvent(action: String, pkgName: String, isReplacing: Boolean) {
        if (pkgName.isBlank() || pkgName == context.packageName) return

        if (action == Intent.ACTION_PACKAGE_REMOVED) {
            if (!isReplacing) {
                onPackageRemoved(pkgName)
            }
            return
        }

        if (action == Intent.ACTION_PACKAGE_ADDED || action == Intent.ACTION_PACKAGE_REPLACED) {
            val eventType = if (action == Intent.ACTION_PACKAGE_REPLACED || isReplacing) {
                PackageEventType.UPDATED_OR_REPLACED
            } else {
                PackageEventType.NEW_INSTALL
            }
            try {
                val pm = context.packageManager
                val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    PackageManager.GET_PERMISSIONS or PackageManager.GET_SIGNING_CERTIFICATES
                } else {
                    @Suppress("DEPRECATION")
                    PackageManager.GET_PERMISSIONS or PackageManager.GET_SIGNATURES
                }
                val pkgInfo = pm.getPackageInfo(pkgName, flags)
                val label = pkgInfo.applicationInfo?.let { pm.getApplicationLabel(it).toString() } ?: pkgName
                val threat = appScannerEngine.scanPackage(pkgInfo, label)
                onPackageEvaluated(threat, eventType)
            } catch (_: Exception) {
            }
        }
    }

    fun register() {
        if (receiver != null) return
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED)
            addAction(Intent.ACTION_PACKAGE_REPLACED)
            addAction(Intent.ACTION_PACKAGE_REMOVED)
            addDataScheme("package")
        }
        val r = createReceiver()
        ContextCompat.registerReceiver(context, r, filter, ContextCompat.RECEIVER_EXPORTED)
        receiver = r
    }

    fun unregister() {
        receiver?.let {
            try {
                context.unregisterReceiver(it)
            } catch (_: Exception) {
            }
        }
        receiver = null
    }
}
