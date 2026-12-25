package com.biantivirus.security.ui

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.animation.Crossfade
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.compose.animation.core.tween
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.runtime.*
import androidx.lifecycle.lifecycleScope
import com.biantivirus.security.BIAntivirusApp
import com.biantivirus.security.core.AppScanProgress
import com.biantivirus.security.core.InstalledAppThreat
import com.biantivirus.security.core.OEMBackgroundStatus
import com.biantivirus.security.core.PrivacyAuditReport
import com.biantivirus.security.core.QuarantineRecord
import com.biantivirus.security.core.RestoreResult
import com.biantivirus.security.core.SecurityScoreReport
import com.biantivirus.security.model.DevicePosture
import com.biantivirus.security.model.ScanResult
import com.biantivirus.security.model.ScanVerdict
import com.biantivirus.security.posture.DevicePostureAuditor
import com.biantivirus.security.ui.screens.*
import com.biantivirus.security.ui.theme.BIAntivirusTheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

enum class CurrentScreen {
    ONBOARDING,
    DASHBOARD,
    SCANNER,
    POSTURE,
    QUARANTINE,
    HISTORY,
    SETTINGS,
    PRIVACY,
    OEM_SHIELD,
    LICENSE,
    WEB_SHIELD,
    ROCKET_BOOST,
    PERFORMANCE_CENTER,
    QR_SCANNER,
    WIFI_SECURITY
}

class MainActivity : FragmentActivity() {

    private val app by lazy { application as BIAntivirusApp }
    private val postureAuditor by lazy { DevicePostureAuditor(this) }
    private val webAuditor by lazy { com.biantivirus.security.core.WebReputationAuditor(this) }
    private val qrAnalyzer by lazy { com.biantivirus.security.core.QrThreatAnalyzer(webAuditor) }
    private val usageAccessManager by lazy { com.biantivirus.security.core.UsageAccessManager(this) }
    private val wifiAuditor by lazy { com.biantivirus.security.core.WifiSecurityAuditor(this) }
    private val threatIntelSync by lazy {
        com.biantivirus.security.core.ThreatIntelSyncManager(this, app.signatureDatabase)
    }
    private val appLockManager by lazy { com.biantivirus.security.core.AppLockManager(this) }
    private val packageInstallMonitor by lazy {
        com.biantivirus.security.core.PackageInstallMonitor(
            context = this,
            appScannerEngine = app.appScannerEngine,
            onPackageEvaluated = { threat, eventType ->
                runOnUiThread {
                    val prefix = if (eventType == com.biantivirus.security.core.PackageEventType.UPDATED_OR_REPLACED) {
                        "App Updated"
                    } else {
                        "New Install"
                    }
                    val msg = if (threat.verdict == ScanVerdict.THREAT_DETECTED || threat.verdict == ScanVerdict.SUSPICIOUS) {
                        "Install Shield ($prefix) Alert: ${threat.appName} flagged (${threat.classification.name})."
                    } else {
                        "Install Shield ($prefix) checked ${threat.appName}: ${threat.classification.name}."
                    }
                    Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
                }
            }
        )
    }
    private val performanceMonitor by lazy {
        com.biantivirus.security.core.DevicePerformanceMonitor(this, app.preferencesManager) { delayMs ->
            app.scannerEngine.resourceThrottleMs = delayMs
            app.appScannerEngine.resourceThrottleMs = delayMs
        }
    }
    private val smartScanEngine by lazy {
        com.biantivirus.security.core.SmartScanEngine(
            context = this,
            appScannerEngine = app.appScannerEngine,
            postureAuditor = postureAuditor
        )
    }

    private var smartReport by mutableStateOf<com.biantivirus.security.core.SmartScanReport?>(null)
    private var isSmartScanning by mutableStateOf(false)
    private var isRocketBoosting by mutableStateOf(false)
    private var smartProgressPercent by mutableIntStateOf(0)
    private var smartProgressMessage by mutableStateOf("")
    private var lastBoostResult by mutableStateOf<com.biantivirus.security.core.BoostResult?>(null)

    private var permissionItems by mutableStateOf<List<com.biantivirus.security.core.PermissionAuditItem>>(emptyList())
    private var notificationGranted by mutableStateOf(true)
    private var notificationRequestedBefore by mutableStateOf(false)
    private var cameraState by mutableStateOf(com.biantivirus.security.core.PermissionState.DENIED)
    private var cameraRequestedBefore by mutableStateOf(false)
    private var usageAccessReport by mutableStateOf<com.biantivirus.security.core.UsageAccessReport?>(null)
    private var uiTheme by mutableStateOf(com.biantivirus.security.storage.PreferencesManager.THEME_CLASSIC_BLACK_GOLD)
    private var uiAccent by mutableStateOf(com.biantivirus.security.storage.PreferencesManager.ACCENT_GOLD)
    private var uiAnimationsEnabled by mutableStateOf(true)

    private val requestNotificationLauncher = registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        notificationRequestedBefore = true
        app.preferencesManager.hasRequestedNotificationPermission = true
        refreshPermissions()
        val msg = if (granted) {
            "Scan progress notifications enabled."
        } else {
            "Notifications not granted. You can still use all scanning features in limited alert mode."
        }
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
    }

    private val requestCameraLauncher = registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        cameraRequestedBefore = true
        app.preferencesManager.hasRequestedCameraPermission = true
        refreshPermissions()
        val msg = if (granted) {
            "Camera access enabled for on-demand QR Security Scanner."
        } else {
            "Camera access denied. Other antivirus features remain active."
        }
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
    }

    private val vpnConsentLauncher = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == RESULT_OK) {
            startLocalVpnService()
        } else {
            Toast.makeText(this, "Local VPN consent was declined. Web Shield remains in manual link-check mode.", Toast.LENGTH_SHORT).show()
        }
        refreshPermissions()
    }

    private fun refreshPermissions() {
        val shouldShowNotif = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            shouldShowRequestPermissionRationale(android.Manifest.permission.POST_NOTIFICATIONS)
        } else {
            false
        }
        val notifState = com.biantivirus.security.core.PermissionHelper.getNotificationState(
            context = this,
            wasRequestedBefore = notificationRequestedBefore,
            shouldShowRationale = shouldShowNotif
        )
        notificationGranted = (notifState == com.biantivirus.security.core.PermissionState.GRANTED || notifState == com.biantivirus.security.core.PermissionState.NOT_REQUIRED)

        val shouldShowCam = shouldShowRequestPermissionRationale(android.Manifest.permission.CAMERA)
        cameraState = com.biantivirus.security.core.PermissionHelper.getCameraState(
            context = this,
            wasRequestedBefore = cameraRequestedBefore,
            shouldShowRationale = shouldShowCam
        )

        val usageGranted = com.biantivirus.security.core.PermissionHelper.isUsageAccessGranted(this)
        val vpnPrepared = com.biantivirus.security.core.PermissionHelper.isVpnPrepared(this)
        permissionItems = com.biantivirus.security.core.PermissionHelper.buildPermissionItems(
            notificationState = notifState,
            cameraState = cameraState,
            usageAccessGranted = usageGranted,
            vpnPrepared = vpnPrepared,
            networkPermissionsState = if (listOf(
                android.Manifest.permission.INTERNET,
                android.Manifest.permission.ACCESS_NETWORK_STATE
            ).all { com.biantivirus.security.core.PermissionHelper.getDeclaredPermissionState(this, it) == com.biantivirus.security.core.PermissionState.GRANTED }) com.biantivirus.security.core.PermissionState.GRANTED else com.biantivirus.security.core.PermissionState.DENIED,
            installedAppsVisibilityState = com.biantivirus.security.core.PermissionHelper.getDeclaredPermissionState(this, android.Manifest.permission.QUERY_ALL_PACKAGES),
            deletePackagesPermissionState = com.biantivirus.security.core.PermissionHelper.getDeclaredPermissionState(this, android.Manifest.permission.REQUEST_DELETE_PACKAGES),
            foregroundServicePermissionsState = if (listOf(
                android.Manifest.permission.FOREGROUND_SERVICE,
                android.Manifest.permission.FOREGROUND_SERVICE_DATA_SYNC
            ).all { com.biantivirus.security.core.PermissionHelper.getDeclaredPermissionState(this, it) == com.biantivirus.security.core.PermissionState.GRANTED }) com.biantivirus.security.core.PermissionState.GRANTED else com.biantivirus.security.core.PermissionState.DENIED
        )
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            notificationRequestedBefore = true
            app.preferencesManager.hasRequestedNotificationPermission = true
            requestNotificationLauncher.launch(android.Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    private fun requestCameraPermissionForQr() {
        cameraRequestedBefore = true
        app.preferencesManager.hasRequestedCameraPermission = true
        requestCameraLauncher.launch(android.Manifest.permission.CAMERA)
    }

    private fun toggleLocalVpn() {
        if (com.biantivirus.security.service.LocalWebVpnService.isRunning.value) {
            val stopIntent = Intent(this, com.biantivirus.security.service.LocalWebVpnService::class.java).apply {
                action = com.biantivirus.security.service.LocalWebVpnService.ACTION_STOP
            }
            startService(stopIntent)
            refreshPermissions()
        } else {
            val prepareIntent = android.net.VpnService.prepare(this)
            if (prepareIntent != null) {
                vpnConsentLauncher.launch(prepareIntent)
            } else {
                startLocalVpnService()
            }
        }
    }

    private fun startLocalVpnService() {
        val startIntent = Intent(this, com.biantivirus.security.service.LocalWebVpnService::class.java).apply {
            action = com.biantivirus.security.service.LocalWebVpnService.ACTION_START
        }
        startService(startIntent)
        refreshPermissions()
    }

    private var currentScreen by mutableStateOf(CurrentScreen.DASHBOARD)
    private val navigationStack = mutableStateListOf<CurrentScreen>()
    private var showExitConfirmDialog by mutableStateOf(false)

    private fun navigateTo(screen: CurrentScreen) {
        if (currentScreen != screen) {
            if (currentScreen != CurrentScreen.ONBOARDING) {
                navigationStack.add(currentScreen)
            }
            currentScreen = screen
        }
    }

    private fun navigateBack() {
        when {
            navigationStack.isNotEmpty() -> {
                currentScreen = navigationStack.removeAt(navigationStack.lastIndex)
            }
            currentScreen != CurrentScreen.DASHBOARD && currentScreen != CurrentScreen.ONBOARDING -> {
                currentScreen = CurrentScreen.DASHBOARD
            }
            else -> {
                showExitConfirmDialog = true
            }
        }
    }
    private var lastScanResult by mutableStateOf<ScanResult?>(null)
    private var isScanning by mutableStateOf(false)
    private var currentPosture by mutableStateOf<DevicePosture?>(null)

    // App Scanner States
    private var isAppScanning by mutableStateOf(false)
    private var appScanState by mutableStateOf(com.biantivirus.security.core.AppScanState.IDLE)
    private var appScanProgress by mutableStateOf<AppScanProgress?>(null)
    private var appScanResults by mutableStateOf<List<InstalledAppThreat>>(emptyList())

    // Threat Intel, App Lock & Export Consent States
    private var intelVersion by mutableStateOf("2026.12.0")
    private var intelLastStatus by mutableStateOf("Built-in offline catalog active")
    private var isSyncingIntel by mutableStateOf(false)
    private var appLockEnabled by mutableStateOf(false)
    private var isAppUnlocked by mutableStateOf(true)
    private var appLockPinInput by mutableStateOf("")
    private var appLockError by mutableStateOf<String?>(null)
    private var trustedAppsCount by mutableIntStateOf(0)
    private var pendingExportIsJson by mutableStateOf<Boolean?>(null)
    private var lastExportedReportFile by mutableStateOf<File?>(null)

    private fun canUseBiometricUnlock(): Boolean {
        val mgr = BiometricManager.from(this)
        val authenticators = BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL
        return mgr.canAuthenticate(authenticators) == BiometricManager.BIOMETRIC_SUCCESS
    }

    private fun launchBiometricPrompt() {
        val executor = ContextCompat.getMainExecutor(this)
        val prompt = BiometricPrompt(
            this,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    isAppUnlocked = true
                    appLockPinInput = ""
                    appLockError = null
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    appLockError = errString.toString()
                }
            }
        )
        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Unlock BI Antivirus")
            .setSubtitle("Authenticate using biometrics or device credential")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL)
            .build()
        prompt.authenticate(promptInfo)
    }

    // Privacy & OEM States
    private var privacyReport by mutableStateOf<PrivacyAuditReport?>(null)
    private var isPrivacyAuditing by mutableStateOf(false)
    private var oemStatus by mutableStateOf<OEMBackgroundStatus?>(null)
    private var securityScoreReport by mutableStateOf<SecurityScoreReport?>(null)
    private var licenseSummary by mutableStateOf<com.biantivirus.security.core.LicenseStatusSummary?>(null)

    // Quarantine States
    private var quarantineRecords by mutableStateOf<List<QuarantineRecord>>(emptyList())

    // SAF Document Picker (Single File)
    private val openDocumentLauncher = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri != null) {
            currentScreen = CurrentScreen.SCANNER
            scanDocumentUri(uri)
        }
    }

    // SAF Directory Picker (Folder / Tree Scan)
    private val openDocumentTreeLauncher = registerForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri: Uri? ->
        if (uri != null) {
            currentScreen = CurrentScreen.SCANNER
            scanDocumentTree(uri)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        notificationRequestedBefore = app.preferencesManager.hasRequestedNotificationPermission
        cameraRequestedBefore = app.preferencesManager.hasRequestedCameraPermission

        // Pre-load active quarantine items & permissions
        quarantineRecords = app.quarantineManager.getActiveQuarantinedItems()
        oemStatus = app.oemBackgroundManager.getBackgroundStatus()
        licenseSummary = app.licenseManager.getStatusSummary()
        uiTheme = app.preferencesManager.getUiTheme()
        uiAccent = app.preferencesManager.getUiAccent()
        uiAnimationsEnabled = app.preferencesManager.isAnimationsEnabled() && !app.preferencesManager.isBatterySaverEnabled()
        intelVersion = threatIntelSync.getLastSyncedVersionName()
        intelLastStatus = threatIntelSync.getLastSyncStatus()
        appLockEnabled = appLockManager.isLockEnabled()
        isAppUnlocked = !appLockEnabled
        trustedAppsCount = app.trustedAppsStore.getTrustedPackages().size
        refreshPermissions()

        // Initial security health score calculation
        refreshSecurityScore()

        // Show onboarding if not yet completed
        if (!app.preferencesManager.isFirstRunCompleted) {
            currentScreen = CurrentScreen.ONBOARDING
        }

        setContent {
            BIAntivirusTheme(
                themeKey = uiTheme,
                accentKey = uiAccent,
                animationsEnabled = uiAnimationsEnabled
            ) {
                BackHandler(enabled = true) {
                    navigateBack()
                }

                Crossfade(
                    targetState = currentScreen,
                    animationSpec = tween(durationMillis = if (uiAnimationsEnabled) 220 else 0),
                    label = "screenTransition"
                ) { activeScreen ->
                    when (activeScreen) {
                    CurrentScreen.ONBOARDING -> OnboardingScreen(
                        onActivateProtection = {
                            app.preferencesManager.isFirstRunCompleted = true
                            navigationStack.clear()
                            currentScreen = CurrentScreen.DASHBOARD
                        },
                        notificationPermissionGranted = notificationGranted,
                        cameraPermissionStatus = when (cameraState) {
                            com.biantivirus.security.core.PermissionState.GRANTED -> "Granted"
                            com.biantivirus.security.core.PermissionState.PERMANENTLY_DENIED -> "Denied; manage in Settings"
                            else -> "Not requested yet"
                        },
                        showNotificationPrompt = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU,
                        onAllowNotificationsClick = { requestNotificationPermissionIfNeeded() }
                    )

                    CurrentScreen.DASHBOARD -> DashboardScreen(
                        scoreReport = securityScoreReport,
                        licenseSummary = licenseSummary,
                        onScanAllAppsClick = {
                            navigateTo(CurrentScreen.SCANNER)
                            startAppScan()
                        },
                        onScanDocumentClick = { openDocumentLauncher.launch(arrayOf("*/*")) },
                        onScanDirectoryClick = { openDocumentTreeLauncher.launch(null) },
                        onAuditPostureClick = {
                            currentPosture = postureAuditor.auditPosture()
                            refreshSecurityScore()
                            navigateTo(CurrentScreen.POSTURE)
                        },
                        onPrivacyClick = {
                            navigateTo(CurrentScreen.PRIVACY)
                            runPrivacyAudit()
                        },
                        onOEMShieldClick = {
                            oemStatus = app.oemBackgroundManager.getBackgroundStatus()
                            navigateTo(CurrentScreen.OEM_SHIELD)
                        },
                        onQuarantineClick = {
                            quarantineRecords = app.quarantineManager.getActiveQuarantinedItems()
                            navigateTo(CurrentScreen.QUARANTINE)
                        },
                        onHistoryClick = { navigateTo(CurrentScreen.HISTORY) },
                        onLicenseClick = {
                            licenseSummary = app.licenseManager.getStatusSummary()
                            navigateTo(CurrentScreen.LICENSE)
                        },
                        onSettingsClick = { navigateTo(CurrentScreen.SETTINGS) },
                        onWebShieldClick = { navigateTo(CurrentScreen.WEB_SHIELD) },
                        onRocketBoostClick = { navigateTo(CurrentScreen.ROCKET_BOOST) },
                        onPerformanceCenterClick = { navigateTo(CurrentScreen.PERFORMANCE_CENTER) },
                        onQrScannerClick = { navigateTo(CurrentScreen.QR_SCANNER) },
                        onWifiSecurityClick = { navigateTo(CurrentScreen.WIFI_SECURITY) }
                    )

                    CurrentScreen.SCANNER -> ScannerScreen(
                        scanResult = lastScanResult,
                        isScanning = isScanning,
                        onPickFileClick = { openDocumentLauncher.launch(arrayOf("*/*")) },
                        onQuarantineClick = { result -> quarantineThreat(result) },
                        onBackClick = { navigateBack() },
                        isAppScanning = isAppScanning,
                        appScanState = appScanState,
                        appScanProgress = appScanProgress,
                        appScanResults = appScanResults,
                        onStartAppScanClick = { startAppScan() },
                        onPauseResumeAppScanClick = {
                            if (app.appScannerEngine.isPaused()) {
                                app.appScannerEngine.resumeScan()
                                appScanState = com.biantivirus.security.core.AppScanState.RUNNING
                            } else {
                                app.appScannerEngine.pauseScan()
                                appScanState = com.biantivirus.security.core.AppScanState.PAUSED
                            }
                        },
                        onUninstallAppClick = { pkgName -> uninstallThreatApp(pkgName) },
                        onReviewAppSettingsClick = { pkgName ->
                            try {
                                startActivity(com.biantivirus.security.core.PermissionHelper.createAppSettingsIntent(pkgName))
                            } catch (e: Exception) {
                                Toast.makeText(this, "Cannot open App Settings: ${e.message}", Toast.LENGTH_SHORT).show()
                            }
                        },
                        onStopAppScanClick = {
                            app.appScannerEngine.cancelScan()
                            appScanState = com.biantivirus.security.core.AppScanState.CANCELLED
                            isAppScanning = false
                            if (notificationGranted) {
                                try {
                                    com.biantivirus.security.service.ScanForegroundService.stopScanNotification(this)
                                } catch (_: Exception) {}
                            }
                        },
                        onReportFalsePositiveClick = { threat ->
                            app.appScannerEngine.reportFalsePositiveLocally(threat, "User-flagged false positive")
                            Toast.makeText(this, "False-positive report saved locally for review.", Toast.LENGTH_SHORT).show()
                        },
                        onTrustAppClick = { threat ->
                            val saved = app.trustedAppsStore.trustApp(threat.packageName, threat.signingCertSha256)
                            if (saved) {
                                app.historyDatabase.invalidateAppScanCache(threat.packageName)
                                trustedAppsCount = app.trustedAppsStore.getTrustedPackages().size
                                appScanResults = appScanResults.map { item ->
                                    if (item.packageName == threat.packageName) {
                                        try {
                                            val pInfo = packageManager.getPackageInfo(
                                                item.packageName,
                                                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) android.content.pm.PackageManager.GET_PERMISSIONS or android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES else @Suppress("DEPRECATION") (android.content.pm.PackageManager.GET_PERMISSIONS or android.content.pm.PackageManager.GET_SIGNATURES)
                                            )
                                            app.appScannerEngine.scanPackage(pInfo, item.appName)
                                        } catch (_: Exception) {
                                            item.copy(userTrusted = true, verdict = ScanVerdict.CLEAN)
                                        }
                                    } else item
                                }
                                refreshSecurityScore()
                                Toast.makeText(this, "Trusted ${threat.appName} for this signing certificate.", Toast.LENGTH_SHORT).show()
                            } else {
                                Toast.makeText(this, "Cannot trust app: signing certificate unavailable.", Toast.LENGTH_SHORT).show()
                            }
                        },
                        onUntrustAppClick = { threat ->
                            app.trustedAppsStore.untrustApp(threat.packageName)
                            app.historyDatabase.invalidateAppScanCache(threat.packageName)
                            trustedAppsCount = app.trustedAppsStore.getTrustedPackages().size
                            appScanResults = appScanResults.map { item ->
                                if (item.packageName == threat.packageName) {
                                    try {
                                        val pInfo = packageManager.getPackageInfo(
                                            item.packageName,
                                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) android.content.pm.PackageManager.GET_PERMISSIONS or android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES else @Suppress("DEPRECATION") (android.content.pm.PackageManager.GET_PERMISSIONS or android.content.pm.PackageManager.GET_SIGNATURES)
                                        )
                                        app.appScannerEngine.scanPackage(pInfo, item.appName)
                                    } catch (_: Exception) {
                                        item.copy(userTrusted = false)
                                    }
                                } else item
                            }
                            refreshSecurityScore()
                            Toast.makeText(this, "Revoked local trust for ${threat.appName}.", Toast.LENGTH_SHORT).show()
                        },
                        onCheckRecentInstallsClick = { startRecentInstallsScan() },
                        onExportAuditClick = { isJson -> pendingExportIsJson = isJson }
                    )

                    CurrentScreen.POSTURE -> {
                        val posture = currentPosture ?: postureAuditor.auditPosture().also { currentPosture = it }
                        PostureScreen(
                            posture = posture,
                            onBackClick = { navigateBack() }
                        )
                    }

                    CurrentScreen.PRIVACY -> {
                        val report = privacyReport ?: PrivacyAuditReport(
                            totalAppsAudited = 0,
                            highRiskAppsCount = 0,
                            privacyScore = 100,
                            profiles = emptyList(),
                            categorizedApps = emptyMap()
                        )
                        PrivacyScreen(
                            report = report,
                            isAuditing = isPrivacyAuditing,
                            onRefreshAudit = { runPrivacyAudit() },
                            onManageApp = { pkg ->
                                val intent = app.privacyAuditor.createAppDetailsIntent(pkg)
                                startActivity(intent)
                            },
                            onBackClick = { navigateBack() },
                            recommendations = app.privacyAuditor.auditSecurityRecommendations(
                                autoQuarantineEnabled = app.preferencesManager.isAutoQuarantine,
                                notificationsGranted = notificationGranted,
                                highRiskAppsCount = report.highRiskAppsCount
                            ),
                            offlineIntelMetadata = app.signatureDatabase.getCatalogMetadata(),
                            usageAccessReport = usageAccessReport,
                            onAnalyzeUsageClick = {
                                usageAccessReport = usageAccessManager.queryRecentAppActivity()
                            },
                            onOpenUsageSettingsClick = {
                                try {
                                    startActivity(com.biantivirus.security.core.PermissionHelper.createUsageAccessSettingsIntent())
                                } catch (e: Exception) {
                                    Toast.makeText(this, "Cannot open Usage Access settings: ${e.message}", Toast.LENGTH_SHORT).show()
                                }
                            }
                        )
                    }

                    CurrentScreen.OEM_SHIELD -> {
                        val status = oemStatus ?: app.oemBackgroundManager.getBackgroundStatus()
                        OEMShieldScreen(
                            status = status,
                            onConfigureClick = {
                                val intent = app.oemBackgroundManager.createOptimizationIntent()
                                try {
                                    startActivity(intent)
                                } catch (e: Exception) {
                                    Toast.makeText(this, "Cannot launch settings: ${e.message}", Toast.LENGTH_SHORT).show()
                                }
                            },
                            onBackClick = { navigateBack() }
                        )
                    }

                    CurrentScreen.QUARANTINE -> QuarantineScreen(
                        records = quarantineRecords,
                        onRestoreRecord = { record -> restoreQuarantinedRecord(record) },
                        onDeleteRecord = { record -> deleteQuarantinedRecord(record) },
                        onBackClick = { navigateBack() }
                    )

                    CurrentScreen.HISTORY -> HistoryScreen(
                        scans = app.historyDatabase.getRecentScans(),
                        sessions = app.historyDatabase.getScanSessions(),
                        onClearHistoryClick = {
                            app.historyDatabase.clearHistory()
                            Toast.makeText(this, "History cleared.", Toast.LENGTH_SHORT).show()
                        },
                        onBackClick = { navigateBack() }
                    )

                    CurrentScreen.SETTINGS -> SettingsScreen(
                        prefs = app.preferencesManager,
                        onBackClick = { navigateBack() },
                        permissionItems = permissionItems,
                        onRequestPermissionClick = { id ->
                            when (id) {
                                "notifications" -> requestNotificationPermissionIfNeeded()
                                "camera_qr" -> requestCameraPermissionForQr()
                                "usage_access" -> {
                                    try {
                                        startActivity(com.biantivirus.security.core.PermissionHelper.createUsageAccessSettingsIntent())
                                    } catch (e: Exception) {
                                        Toast.makeText(this, "Cannot open Usage Access settings: ${e.message}", Toast.LENGTH_SHORT).show()
                                    }
                                }
                                "local_vpn" -> navigateTo(CurrentScreen.WEB_SHIELD)
                                "oem_shield" -> {
                                    oemStatus = app.oemBackgroundManager.getBackgroundStatus()
                                    navigateTo(CurrentScreen.OEM_SHIELD)
                                }
                            }
                        },
                        onOpenSystemSettingsClick = {
                            try {
                                startActivity(com.biantivirus.security.core.PermissionHelper.createAppSettingsIntent(packageName))
                            } catch (e: Exception) {
                                Toast.makeText(this, "Cannot open settings: ${e.message}", Toast.LENGTH_SHORT).show()
                            }
                        },
                        onAppearanceChanged = { themeKey, accentKey, animEnabled ->
                            uiTheme = themeKey
                            uiAccent = accentKey
                            uiAnimationsEnabled = animEnabled
                        },
                        intelVersion = intelVersion,
                        intelLastStatus = intelLastStatus,
                        isSyncingIntel = isSyncingIntel,
                        onSyncIntelClick = {
                            if (!isSyncingIntel) {
                                isSyncingIntel = true
                                lifecycleScope.launch(Dispatchers.IO) {
                                    val syncRes = threatIntelSync.syncNow()
                                    withContext(Dispatchers.Main) {
                                        isSyncingIntel = false
                                        intelVersion = syncRes.catalogVersion
                                        intelLastStatus = syncRes.statusMessage
                                        Toast.makeText(this@MainActivity, syncRes.statusMessage, Toast.LENGTH_LONG).show()
                                    }
                                }
                            }
                        },
                        appLockEnabled = appLockEnabled,
                        onConfigureAppLockClick = { newPin ->
                            if (newPin != null) {
                                if (appLockManager.setPin(newPin)) {
                                    appLockEnabled = true
                                    Toast.makeText(this, "App Lock PIN enabled.", Toast.LENGTH_SHORT).show()
                                }
                            } else {
                                appLockManager.disableLock()
                                appLockEnabled = false
                                Toast.makeText(this, "App Lock disabled.", Toast.LENGTH_SHORT).show()
                            }
                        },
                        trustedAppsCount = trustedAppsCount,
                        onClearTrustedAppsClick = {
                            app.trustedAppsStore.clearAll()
                            trustedAppsCount = 0
                            Toast.makeText(this, "Local trust exceptions cleared.", Toast.LENGTH_SHORT).show()
                        }
                    )

                    CurrentScreen.LICENSE -> {
                        val summary = licenseSummary ?: app.licenseManager.getStatusSummary()
                        LicenseScreen(
                            status = summary,
                            onActivateKey = { key ->
                                val res = app.licenseManager.activate(key)
                                licenseSummary = app.licenseManager.getStatusSummary()
                                res
                            },
                            onDeactivate = {
                                app.licenseManager.deactivate()
                                licenseSummary = app.licenseManager.getStatusSummary()
                            },
                            onBackClick = { navigateBack() }
                        )
                    }

                    CurrentScreen.WEB_SHIELD -> {
                        val vpnRunning by com.biantivirus.security.service.LocalWebVpnService.isRunning.collectAsState()
                        val vpnBlockedCount by com.biantivirus.security.service.LocalWebVpnService.blockedDomainsCount.collectAsState()
                        val vpnLastBlocked by com.biantivirus.security.service.LocalWebVpnService.lastBlockedDomain.collectAsState()
                        WebShieldScreen(
                            auditor = webAuditor,
                            vpnRunning = vpnRunning,
                            vpnBlockedCount = vpnBlockedCount,
                            vpnLastBlockedDomain = vpnLastBlocked,
                            onToggleLocalVpn = { toggleLocalVpn() },
                            onOpenQrScanner = { navigateTo(CurrentScreen.QR_SCANNER) },
                            onBackClick = { navigateBack() }
                        )
                    }

                    CurrentScreen.QR_SCANNER -> QrScannerScreen(
                        cameraState = cameraState,
                        analyzer = qrAnalyzer,
                        onRequestCameraPermission = { requestCameraPermissionForQr() },
                        onOpenSettings = {
                            try {
                                startActivity(com.biantivirus.security.core.PermissionHelper.createAppSettingsIntent(packageName))
                            } catch (e: Exception) {
                                Toast.makeText(this, "Cannot open settings: ${e.message}", Toast.LENGTH_SHORT).show()
                            }
                        },
                        onBackClick = { navigateBack() }
                    )

                    CurrentScreen.ROCKET_BOOST -> RocketBoostScreen(
                        report = smartReport,
                        isScanning = isSmartScanning,
                        isBoosting = isRocketBoosting,
                        progressPercent = smartProgressPercent,
                        progressMessage = smartProgressMessage,
                        boostPreview = smartReport?.let { smartScanEngine.previewBoostPlan(it.issues) },
                        lastBoostResult = lastBoostResult,
                        onStartSmartScan = { startSmartScan() },
                        onStopSmartScan = {
                            smartScanEngine.cancelScan()
                            isSmartScanning = false
                        },
                        onConfirmRocketBoost = { runRocketBoost() },
                        onIssueActionClick = { issue -> handleSmartIssueAction(issue) },
                        onBackClick = { navigateBack() }
                    )

                    CurrentScreen.PERFORMANCE_CENTER -> PerformanceCenterScreen(
                        monitor = performanceMonitor,
                        onBatterySaverToggled = { saverEnabled ->
                            uiAnimationsEnabled = app.preferencesManager.isAnimationsEnabled() && !saverEnabled
                        },
                        onBackClick = { navigateBack() }
                    )

                    CurrentScreen.WIFI_SECURITY -> WifiSecurityScreen(
                        auditor = wifiAuditor,
                        onBackClick = { navigateBack() }
                    )
                }
                }

                // FT-08: Explicit Consent Dialog before Forensic Export
                pendingExportIsJson?.let { exportJson ->
                    AlertDialog(
                        onDismissRequest = { pendingExportIsJson = null },
                        containerColor = com.biantivirus.security.ui.theme.BgCard,
                        titleContentColor = com.biantivirus.security.ui.theme.GoldAccent,
                        textContentColor = com.biantivirus.security.ui.theme.TextPrimary,
                        title = { Text("Export Forensic Security Report?") },
                        text = {
                            Text("This report includes installed package names, SHA-256 hashes, signing certificate fingerprints, permissions, and device model metadata saved locally to app storage.")
                        },
                        confirmButton = {
                            Button(
                                onClick = {
                                    pendingExportIsJson = null
                                    lifecycleScope.launch(Dispatchers.IO) {
                                        val file = if (exportJson) {
                                            val json = com.biantivirus.security.storage.ScanReportExporter.exportAppAuditToJson(appScanResults)
                                            com.biantivirus.security.storage.ScanReportExporter.saveReportToStorage(this@MainActivity, json, isJson = true)
                                        } else {
                                            com.biantivirus.security.storage.ScanReportExporter.exportForensicPdf(
                                                this@MainActivity,
                                                app.historyDatabase.getRecentScans(),
                                                appScanResults,
                                                posture = currentPosture ?: postureAuditor.auditPosture(),
                                                quarantineCount = quarantineRecords.size
                                            )
                                        }
                                        withContext(Dispatchers.Main) {
                                            lastExportedReportFile = file
                                            Toast.makeText(this@MainActivity, "Report saved: ${file.name}", Toast.LENGTH_LONG).show()
                                        }
                                    }
                                },
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = com.biantivirus.security.ui.theme.GoldAccent,
                                    contentColor = com.biantivirus.security.ui.theme.BgDarkest
                                )
                            ) { Text("Export") }
                        },
                        dismissButton = {
                            TextButton(onClick = { pendingExportIsJson = null }) {
                                Text("Cancel", color = com.biantivirus.security.ui.theme.TextSecondary)
                            }
                        }
                    )
                }

                // FT-08: Share Exported Report Dialog
                lastExportedReportFile?.let { reportFile ->
                    AlertDialog(
                        onDismissRequest = { lastExportedReportFile = null },
                        containerColor = com.biantivirus.security.ui.theme.BgCard,
                        titleContentColor = com.biantivirus.security.ui.theme.GoldAccent,
                        textContentColor = com.biantivirus.security.ui.theme.TextPrimary,
                        title = { Text("Forensic Report Ready") },
                        text = { Text("Saved locally as ${reportFile.name}. Would you like to share it using an Android app?") },
                        confirmButton = {
                            Button(
                                onClick = {
                                    lastExportedReportFile = null
                                    try {
                                        val shareIntent = com.biantivirus.security.storage.ScanReportExporter.createShareIntent(this@MainActivity, reportFile)
                                        startActivity(Intent.createChooser(shareIntent, "Share Forensic Report"))
                                    } catch (e: Exception) {
                                        Toast.makeText(this@MainActivity, "Share failed: ${e.message}", Toast.LENGTH_SHORT).show()
                                    }
                                },
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = com.biantivirus.security.ui.theme.GoldAccent,
                                    contentColor = com.biantivirus.security.ui.theme.BgDarkest
                                )
                            ) { Text("Share") }
                        },
                        dismissButton = {
                            TextButton(onClick = { lastExportedReportFile = null }) {
                                Text("Close", color = com.biantivirus.security.ui.theme.TextSecondary)
                            }
                        }
                    )
                }

                // FT-07: In-App PIN + Biometric Lock Gate when enabled by user
                if (appLockEnabled && !isAppUnlocked) {
                    val logs = remember(appLockError) { appLockManager.getIntruderAlertLogs() }
                    AlertDialog(
                        onDismissRequest = {},
                        containerColor = com.biantivirus.security.ui.theme.BgCard,
                        titleContentColor = com.biantivirus.security.ui.theme.GoldAccent,
                        textContentColor = com.biantivirus.security.ui.theme.TextPrimary,
                        title = { Text("BI Antivirus Locked") },
                        text = {
                            androidx.compose.foundation.layout.Column {
                                Text("Enter your App Lock PIN or use Biometrics to continue.")
                                OutlinedTextField(
                                    value = appLockPinInput,
                                    onValueChange = { if (it.length <= 8 && it.all { c -> c.isDigit() }) appLockPinInput = it },
                                    label = { Text("PIN") },
                                    visualTransformation = PasswordVisualTransformation(),
                                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                                    singleLine = true
                                )
                                appLockError?.let { err ->
                                    Text(err, color = com.biantivirus.security.ui.theme.StatusDanger)
                                }
                                if (logs.isNotEmpty()) {
                                    Text("Recent failed attempt: ${logs.first()}", color = com.biantivirus.security.ui.theme.GoldAccent)
                                }
                            }
                        },
                        confirmButton = {
                            Button(
                                onClick = {
                                    val verifyRes = appLockManager.verifyPinDetailed(appLockPinInput)
                                    if (verifyRes.success) {
                                        isAppUnlocked = true
                                        appLockPinInput = ""
                                        appLockError = null
                                    } else {
                                        appLockError = verifyRes.message
                                    }
                                },
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = com.biantivirus.security.ui.theme.GoldAccent,
                                    contentColor = com.biantivirus.security.ui.theme.BgDarkest
                                )
                            ) { Text("Unlock") }
                        },
                        dismissButton = {
                            if (canUseBiometricUnlock()) {
                                TextButton(onClick = { launchBiometricPrompt() }) {
                                    Text("Biometrics", color = com.biantivirus.security.ui.theme.GoldAccent)
                                }
                            }
                        }
                    )
                }

                if (showExitConfirmDialog) {
                    AlertDialog(
                        onDismissRequest = { showExitConfirmDialog = false },
                        containerColor = com.biantivirus.security.ui.theme.BgCard,
                        titleContentColor = com.biantivirus.security.ui.theme.GoldAccent,
                        textContentColor = com.biantivirus.security.ui.theme.TextPrimary,
                        title = { Text("Exit BI Antivirus?") },
                        text = { Text("Are you sure you want to close BI Antivirus? Any active user-initiated scan will stop.") },
                        confirmButton = {
                            Button(
                                onClick = {
                                    showExitConfirmDialog = false
                                    finish()
                                },
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = com.biantivirus.security.ui.theme.GoldAccent,
                                    contentColor = com.biantivirus.security.ui.theme.BgDarkest
                                )
                            ) { Text("Exit") }
                        },
                        dismissButton = {
                            TextButton(onClick = { showExitConfirmDialog = false }) {
                                Text("Stay", color = com.biantivirus.security.ui.theme.TextSecondary)
                            }
                        }
                    )
                }
            }
        }
    }

    override fun onStart() {
        super.onStart()
        packageInstallMonitor.register()
    }

    override fun onStop() {
        packageInstallMonitor.unregister()
        super.onStop()
    }

    override fun onResume() {
        super.onResume()
        refreshPermissions()
    }

    private fun refreshSecurityScore() {
        val threatCount = appScanResults.count { it.verdict == ScanVerdict.THREAT_DETECTED }
        val suspiciousCount = appScanResults.count { it.verdict == ScanVerdict.SUSPICIOUS }
        val posture = currentPosture ?: try { postureAuditor.auditPosture().also { currentPosture = it } } catch (_: Exception) { null }
        val privReport = privacyReport
        val sigCount = try { app.signatureDatabase.getSignatureCount() } catch (_: Exception) { 1 }

        securityScoreReport = app.securityScoreEngine.calculateScore(
            threatCount = threatCount,
            suspiciousCount = suspiciousCount,
            posture = posture,
            privacyReport = privReport,
            signatureCount = sigCount
        )
    }

    private fun runPrivacyAudit() {
        if (isPrivacyAuditing) return
        isPrivacyAuditing = true

        lifecycleScope.launch(Dispatchers.IO) {
            val report = app.privacyAuditor.auditPrivacy(includeSystemApps = false)
            withContext(Dispatchers.Main) {
                privacyReport = report
                isPrivacyAuditing = false
                refreshSecurityScore()
            }
        }
    }

    private fun startAppScan() {
        val (allowed, reason) = app.licenseManager.canPerformScan(isDeepScan = false)
        if (!allowed) {
            Toast.makeText(this@MainActivity, reason, Toast.LENGTH_LONG).show()
            licenseSummary = app.licenseManager.getStatusSummary()
            currentScreen = CurrentScreen.LICENSE
            return
        }

        if (isAppScanning) return
        isAppScanning = true
        appScanState = com.biantivirus.security.core.AppScanState.RUNNING
        appScanResults = emptyList()
        appScanProgress = null
        app.licenseManager.recordScanPerformed(isDeepScan = false)
        licenseSummary = app.licenseManager.getStatusSummary()

        if (notificationGranted) {
            try {
                com.biantivirus.security.service.ScanForegroundService.startScanNotification(
                    this,
                    "Inspecting installed apps..."
                )
            } catch (_: Exception) {}
        }

        lifecycleScope.launch(Dispatchers.IO) {
            val results = app.appScannerEngine.scanAllApps(
                includeSystemApps = false
            ) { progress ->
                if (com.biantivirus.security.service.ScanForegroundService.cancelRequested.value) {
                    app.appScannerEngine.cancelScan()
                }
                appScanProgress = progress
                appScanState = progress.scanState
                if (notificationGranted && progress.totalCount > 0) {
                    val pct = (progress.scannedCount * 100) / progress.totalCount
                    try {
                        com.biantivirus.security.service.ScanForegroundService.updateProgress(
                            this@MainActivity,
                            pct,
                            "Scanning ${progress.currentAppName} (${progress.scannedCount}/${progress.totalCount})"
                        )
                    } catch (_: Exception) {}
                }
            }

            if (notificationGranted) {
                try {
                    com.biantivirus.security.service.ScanForegroundService.stopScanNotification(this@MainActivity)
                } catch (_: Exception) {}
            }

            withContext(Dispatchers.Main) {
                appScanResults = results
                isAppScanning = false
                val cancelled = app.appScannerEngine.isScanCancelled()
                appScanState = if (cancelled) {
                    com.biantivirus.security.core.AppScanState.CANCELLED
                } else {
                    com.biantivirus.security.core.AppScanState.COMPLETED
                }
                val threats = results.count { it.verdict == ScanVerdict.THREAT_DETECTED || it.verdict == ScanVerdict.SUSPICIOUS }
                val cautions = results.count { it.verdict == ScanVerdict.CAUTION }
                val totalBytes = results.sumOf { it.apkSize }
                val nowMs = System.currentTimeMillis()
                try {
                    app.historyDatabase.recordScanSession(
                        com.biantivirus.security.storage.ScanSessionRecord(
                            sessionId = "APP-SCAN-$nowMs",
                            startedAt = nowMs,
                            completedAt = nowMs,
                            scanType = "Device Application Audit",
                            status = if (cancelled) "CANCELLED" else "COMPLETED",
                            totalItems = appScanProgress?.totalCount ?: results.size,
                            scannedItems = results.size,
                            threatCount = threats,
                            cautionCount = cautions,
                            totalBytes = totalBytes
                        )
                    )
                } catch (_: Exception) {}
                refreshSecurityScore()
                val msg = if (cancelled) {
                    "Scan stopped: ${results.size} apps scanned ($threats alerts)."
                } else if (threats > 0) {
                    "Audit finished: $threats alert(s) detected across ${results.size} apps!"
                } else {
                    "All ${results.size} installed applications verified clean."
                }
                Toast.makeText(this@MainActivity, msg, Toast.LENGTH_LONG).show()
            }
        }
    }

    private fun startRecentInstallsScan() {
        if (isAppScanning) return
        val sevenDaysAgo = System.currentTimeMillis() - (7L * 24L * 60L * 60L * 1000L)
        val recentPkgs = try {
            packageManager.getInstalledPackages(0)
                .filter { it.firstInstallTime >= sevenDaysAgo || it.lastUpdateTime >= sevenDaysAgo }
                .map { it.packageName }
                .toSet()
        } catch (_: Exception) {
            emptySet()
        }
        if (recentPkgs.isEmpty()) {
            Toast.makeText(this, "No recently installed/updated apps found in last 7 days.", Toast.LENGTH_SHORT).show()
            return
        }
        isAppScanning = true
        appScanState = com.biantivirus.security.core.AppScanState.RUNNING
        appScanResults = emptyList()
        appScanProgress = null
        lifecycleScope.launch(Dispatchers.IO) {
            val results = app.appScannerEngine.scanAllApps(
                includeSystemApps = false,
                selectedPackages = recentPkgs
            ) { progress ->
                appScanProgress = progress
            }
            withContext(Dispatchers.Main) {
                appScanResults = results
                isAppScanning = false
                appScanState = com.biantivirus.security.core.AppScanState.COMPLETED
                refreshSecurityScore()
                Toast.makeText(this@MainActivity, "Checked ${results.size} recently installed/updated app(s).", Toast.LENGTH_SHORT).show()
            }
        }
    }

    private fun scanDocumentUri(uri: Uri) {
        val (allowed, reason) = app.licenseManager.canPerformScan(isDeepScan = false)
        if (!allowed) {
            Toast.makeText(this@MainActivity, reason, Toast.LENGTH_LONG).show()
            licenseSummary = app.licenseManager.getStatusSummary()
            currentScreen = CurrentScreen.LICENSE
            return
        }
        app.licenseManager.recordScanPerformed(isDeepScan = false)
        licenseSummary = app.licenseManager.getStatusSummary()

        isScanning = true
        lifecycleScope.launch(Dispatchers.IO) {
            var fileName = "document"
            var fileSize = 0L

            contentResolver.query(uri, null, null, null, null)?.use { cursor ->
                val nameIndex = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                val sizeIndex = cursor.getColumnIndex(OpenableColumns.SIZE)
                if (cursor.moveToFirst()) {
                    if (nameIndex != -1) fileName = cursor.getString(nameIndex)
                    if (sizeIndex != -1) fileSize = cursor.getLong(sizeIndex)
                }
            }

            try {
                contentResolver.openInputStream(uri)?.use { stream ->
                    val result = app.scannerEngine.scanStream(
                        fileName = fileName,
                        filePath = uri.toString(),
                        fileSize = fileSize,
                        inputStream = stream
                    )
                    withContext(Dispatchers.Main) {
                        lastScanResult = result
                        isScanning = false
                        refreshSecurityScore()
                    }
                } ?: run {
                    withContext(Dispatchers.Main) {
                        isScanning = false
                        Toast.makeText(this@MainActivity, "Unable to read document stream.", Toast.LENGTH_SHORT).show()
                    }
                }
            } catch (e: Exception) {
                withContext(Dispatchers.Main) {
                    isScanning = false
                    Toast.makeText(this@MainActivity, "Scan error: ${e.message}", Toast.LENGTH_SHORT).show()
                }
            }
        }
    }

    private fun scanDocumentTree(treeUri: Uri) {
        val (allowed, reason) = app.licenseManager.canPerformScan(isDeepScan = false)
        if (!allowed) {
            Toast.makeText(this@MainActivity, reason, Toast.LENGTH_LONG).show()
            licenseSummary = app.licenseManager.getStatusSummary()
            currentScreen = CurrentScreen.LICENSE
            return
        }
        app.licenseManager.recordScanPerformed(isDeepScan = false)
        licenseSummary = app.licenseManager.getStatusSummary()

        isScanning = true
        lifecycleScope.launch(Dispatchers.IO) {
            try {
                val childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(
                    treeUri,
                    DocumentsContract.getTreeDocumentId(treeUri)
                )

                var scannedFiles = 0
                var threatsFound = 0
                contentResolver.query(childrenUri, arrayOf(
                    DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                    DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                    DocumentsContract.Document.COLUMN_MIME_TYPE,
                    DocumentsContract.Document.COLUMN_SIZE
                ), null, null, null)?.use { cursor ->
                    val idCol = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_DOCUMENT_ID)
                    val nameCol = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_DISPLAY_NAME)
                    val mimeCol = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_MIME_TYPE)
                    val sizeCol = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_SIZE)

                    while (cursor.moveToNext()) {
                        val docId = cursor.getString(idCol)
                        val name = cursor.getString(nameCol) ?: "unknown"
                        val mime = cursor.getString(mimeCol) ?: ""
                        val size = if (sizeCol != -1) cursor.getLong(sizeCol) else 0L

                        if (mime != DocumentsContract.Document.MIME_TYPE_DIR) {
                            val fileUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, docId)
                            try {
                                contentResolver.openInputStream(fileUri)?.use { stream ->
                                    val result = app.scannerEngine.scanStream(name, fileUri.toString(), size, stream)
                                    scannedFiles++
                                    if (result.verdict == ScanVerdict.THREAT_DETECTED || result.verdict == ScanVerdict.SUSPICIOUS) {
                                        threatsFound++
                                        withContext(Dispatchers.Main) {
                                            lastScanResult = result
                                        }
                                    }
                                }
                            } catch (_: Exception) {}
                        }
                    }
                }

                withContext(Dispatchers.Main) {
                    isScanning = false
                    refreshSecurityScore()
                    Toast.makeText(
                        this@MainActivity,
                        "Folder sweep finished: $scannedFiles files inspected, $threatsFound threats.",
                        Toast.LENGTH_LONG
                    ).show()
                }
            } catch (e: Exception) {
                withContext(Dispatchers.Main) {
                    isScanning = false
                    Toast.makeText(this@MainActivity, "Tree scan error: ${e.message}", Toast.LENGTH_SHORT).show()
                }
            }
        }
    }

    private fun quarantineThreat(result: ScanResult) {
        lifecycleScope.launch(Dispatchers.IO) {
            try {
                val uri = Uri.parse(result.filePath)
                val maxQuarantineBytes = 32 * 1024 * 1024
                val bytes = contentResolver.openInputStream(uri)?.use { stream ->
                    com.biantivirus.security.core.CertificateInspector.readStreamBounded(stream, maxQuarantineBytes + 1)
                }
                if (bytes != null && bytes.size > maxQuarantineBytes) {
                    withContext(Dispatchers.Main) {
                        Toast.makeText(this@MainActivity, "File exceeds 32 MB mobile quarantine vault limit; delete manually.", Toast.LENGTH_LONG).show()
                    }
                    return@launch
                }
                if (bytes != null) {
                    app.quarantineManager.quarantineBytes(
                        fileName = result.fileName,
                        originalPath = result.filePath,
                        bytes = bytes,
                        threatName = result.threatName ?: "Threat",
                        sha256 = result.sha256
                    )

                    // Safely delete original infected file from device storage
                    try {
                        DocumentsContract.deleteDocument(contentResolver, uri)
                    } catch (_: Exception) {
                        try {
                            contentResolver.delete(uri, null, null)
                        } catch (_: Exception) {
                            try {
                                val f = File(result.filePath)
                                if (f.exists()) f.delete()
                            } catch (_: Exception) {}
                        }
                    }

                    withContext(Dispatchers.Main) {
                        quarantineRecords = app.quarantineManager.getActiveQuarantinedItems()
                        refreshSecurityScore()
                        Toast.makeText(this@MainActivity, "Threat isolated in AES-GCM vault & purged from storage.", Toast.LENGTH_LONG).show()
                        currentScreen = CurrentScreen.QUARANTINE
                    }
                }
            } catch (e: Exception) {
                withContext(Dispatchers.Main) {
                    Toast.makeText(this@MainActivity, "Quarantine failed: ${e.message}", Toast.LENGTH_SHORT).show()
                }
            }
        }
    }

    private fun restoreQuarantinedRecord(record: QuarantineRecord) {
        lifecycleScope.launch(Dispatchers.IO) {
            val restoreDir = getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS)
                ?: getExternalFilesDir(null)
                ?: filesDir

            val result = app.quarantineManager.restoreQuarantinedFile(
                id = record.id,
                targetDirectory = restoreDir,
                allowOverwrite = true
            )

            withContext(Dispatchers.Main) {
                when (result) {
                    is RestoreResult.Success -> {
                        quarantineRecords = app.quarantineManager.getActiveQuarantinedItems()
                        refreshSecurityScore()
                        Toast.makeText(
                            this@MainActivity,
                            "File restored: ${result.restoredFile.name}\nLocation: ${result.restoredFile.parent}",
                            Toast.LENGTH_LONG
                        ).show()
                    }
                    is RestoreResult.TamperDetected -> {
                        Toast.makeText(this@MainActivity, "SECURITY ERROR: ${result.reason}", Toast.LENGTH_LONG).show()
                    }
                    is RestoreResult.Error -> {
                        Toast.makeText(this@MainActivity, "Restore error: ${result.message}", Toast.LENGTH_SHORT).show()
                    }
                    is RestoreResult.DestinationExists -> {
                        Toast.makeText(this@MainActivity, "Destination file already exists.", Toast.LENGTH_SHORT).show()
                    }
                    is RestoreResult.RecordNotFound -> {
                        Toast.makeText(this@MainActivity, "Quarantine record not found.", Toast.LENGTH_SHORT).show()
                    }
                }
            }
        }
    }

    private fun deleteQuarantinedRecord(record: QuarantineRecord) {
        val deleted = app.quarantineManager.deleteQuarantinedItem(record.id)
        quarantineRecords = app.quarantineManager.getActiveQuarantinedItems()
        refreshSecurityScore()
        if (deleted) {
            Toast.makeText(this, "Threat permanently purged from vault.", Toast.LENGTH_SHORT).show()
        }
    }

    private fun uninstallThreatApp(packageName: String) {
        try {
            val intent = Intent(Intent.ACTION_DELETE).apply {
                data = Uri.parse("package:$packageName")
                flags = Intent.FLAG_ACTIVITY_NEW_TASK
            }
            startActivity(intent)
        } catch (_: Exception) {
            try {
                @Suppress("DEPRECATION")
                val fallbackIntent = Intent(Intent.ACTION_UNINSTALL_PACKAGE).apply {
                    data = Uri.parse("package:$packageName")
                    putExtra(Intent.EXTRA_RETURN_RESULT, true)
                }
                startActivity(fallbackIntent)
            } catch (e: Exception) {
                Toast.makeText(this, "Cannot prompt uninstall: ${e.message}", Toast.LENGTH_SHORT).show()
            }
        }
    }

    private fun startSmartScan() {
        val (allowed, reason) = app.licenseManager.canPerformScan(isDeepScan = false)
        if (!allowed) {
            Toast.makeText(this, reason, Toast.LENGTH_LONG).show()
            licenseSummary = app.licenseManager.getStatusSummary()
            currentScreen = CurrentScreen.LICENSE
            return
        }
        if (isSmartScanning) return
        isSmartScanning = true
        lastBoostResult = null
        smartProgressPercent = 0
        smartProgressMessage = "Starting user-initiated Smart Scan..."
        app.licenseManager.recordScanPerformed(isDeepScan = false)
        licenseSummary = app.licenseManager.getStatusSummary()

        lifecycleScope.launch(Dispatchers.IO) {
            val res = smartScanEngine.runSmartScan { pct, msg ->
                lifecycleScope.launch(Dispatchers.Main) {
                    smartProgressPercent = pct
                    smartProgressMessage = msg
                }
            }
            withContext(Dispatchers.Main) {
                smartReport = res
                isSmartScanning = false
                refreshSecurityScore()
            }
        }
    }

    private fun runRocketBoost() {
        val current = smartReport ?: return
        if (isRocketBoosting) return
        isRocketBoosting = true
        smartProgressPercent = 40
        smartProgressMessage = "Applying safe Rocket Boost cleanup..."

        lifecycleScope.launch(Dispatchers.IO) {
            val (updatedIssues, result) = smartScanEngine.applyRocketBoost(current.issues, confirmed = true)
            withContext(Dispatchers.Main) {
                smartReport = current.copy(
                    issues = updatedIssues,
                    healthScore = result.newHealthScore,
                    cacheBytesReclaimable = 0L,
                    cacheFilesCount = 0
                )
                lastBoostResult = result
                smartProgressPercent = 100
                smartProgressMessage = "Rocket Boost finished."
                isRocketBoosting = false
            }
        }
    }

    private fun handleSmartIssueAction(issue: com.biantivirus.security.core.SmartScanIssue) {
        when (issue.fixAction) {
            com.biantivirus.security.core.SmartFixAction.CLEAN_APP_CACHE -> runRocketBoost()
            com.biantivirus.security.core.SmartFixAction.UNINSTALL_APP -> {
                issue.packageName?.let { pkg ->
                    startActivity(app.privacyAuditor.createAppDetailsIntent(pkg))
                }
            }
            com.biantivirus.security.core.SmartFixAction.OPEN_SECURITY_SETTINGS -> {
                try {
                    startActivity(Intent(android.provider.Settings.ACTION_SECURITY_SETTINGS))
                } catch (_: Exception) {
                    startActivity(Intent(android.provider.Settings.ACTION_SETTINGS))
                }
            }
            com.biantivirus.security.core.SmartFixAction.OPEN_STORAGE_SETTINGS -> {
                try {
                    startActivity(Intent(android.provider.Settings.ACTION_INTERNAL_STORAGE_SETTINGS))
                } catch (_: Exception) {
                    startActivity(Intent(android.provider.Settings.ACTION_SETTINGS))
                }
            }
            com.biantivirus.security.core.SmartFixAction.MANUAL_ONLY -> {
                Toast.makeText(this, issue.recommendation, Toast.LENGTH_LONG).show()
            }
        }
    }
}
