package com.biantivirus.security.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.graphics.drawable.toBitmap
import com.biantivirus.security.core.AppClassification
import com.biantivirus.security.core.AppScanProgress
import com.biantivirus.security.core.AppScanState
import com.biantivirus.security.core.InstalledAppThreat
import com.biantivirus.security.model.ScanResult
import com.biantivirus.security.model.ScanVerdict
import com.biantivirus.security.ui.theme.*

@Composable
fun ScannerScreen(
    scanResult: ScanResult?,
    isScanning: Boolean,
    onPickFileClick: () -> Unit,
    onQuarantineClick: (ScanResult) -> Unit,
    onBackClick: () -> Unit,
    isAppScanning: Boolean = false,
    appScanState: AppScanState = AppScanState.IDLE,
    appScanProgress: AppScanProgress? = null,
    appScanResults: List<InstalledAppThreat> = emptyList(),
    onStartAppScanClick: () -> Unit = {},
    onPauseResumeAppScanClick: () -> Unit = {},
    onUninstallAppClick: (String) -> Unit = {},
    onReviewAppSettingsClick: (String) -> Unit = {},
    onStopAppScanClick: () -> Unit = {},
    onReportFalsePositiveClick: (InstalledAppThreat) -> Unit = {},
    onTrustAppClick: (InstalledAppThreat) -> Unit = {},
    onUntrustAppClick: (InstalledAppThreat) -> Unit = {},
    onCheckRecentInstallsClick: () -> Unit = {},
    onExportAuditClick: (Boolean) -> Unit = {}
) {
    var selectedTab by remember { mutableIntStateOf(0) } // 0: App Scanner, 1: File Scanner

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(BgDarkest)
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .widthIn(max = 840.dp)
                .align(Alignment.TopCenter)
                .padding(16.dp)
        ) {
            // Top Bar
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            IconButton(onClick = onBackClick) {
                Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back", tint = GoldAccent)
            }
            Spacer(modifier = Modifier.width(8.dp))
            Text(
                text = "Threat Scanner",
                color = TextPrimary,
                fontSize = 18.sp,
                style = MaterialTheme.typography.titleMedium
            )
        }

        Spacer(modifier = Modifier.height(16.dp))

        // Tab Selector (Bitdefender-style App Scanner vs Storage File Scanner)
        TabRow(
            selectedTabIndex = selectedTab,
            containerColor = BgCard,
            contentColor = GoldAccent,
            modifier = Modifier
                .clip(RoundedCornerShape(8.dp))
                .border(1.dp, BorderSubtle, RoundedCornerShape(8.dp))
        ) {
            Tab(
                selected = selectedTab == 0,
                onClick = { selectedTab = 0 },
                text = { Text("Installed Apps", fontSize = 13.sp) }
            )
            Tab(
                selected = selectedTab == 1,
                onClick = { selectedTab = 1 },
                text = { Text("File & Storage", fontSize = 13.sp) }
            )
        }

        Spacer(modifier = Modifier.height(16.dp))

        if (selectedTab == 0) {
            // TAB 0: INSTALLED APPS SCANNER (Bitdefender Mobile Parity)
            Column(modifier = Modifier.fillMaxSize()) {
                // Scan trigger card
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(BgCard)
                        .border(1.dp, BorderSubtle, RoundedCornerShape(12.dp))
                        .padding(16.dp)
                ) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(modifier = Modifier.weight(1f).padding(end = 10.dp)) {
                                Text(
                                    text = "Device Application Inspection",
                                    color = TextPrimary,
                                    fontSize = 15.sp,
                                    style = MaterialTheme.typography.titleSmall
                                )
                                Text(
                                    text = "Full heuristic & signature audit of installed APKs",
                                    color = TextSecondary,
                                    fontSize = 11.sp
                                )
                            }
                            if (isAppScanning) {
                                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    OutlinedButton(
                                        onClick = onPauseResumeAppScanClick,
                                        shape = RoundedCornerShape(8.dp),
                                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                                    ) {
                                        Text(
                                            text = if (appScanState == AppScanState.PAUSED) "Resume" else "Pause",
                                            color = GoldAccent,
                                            fontSize = 11.sp,
                                            maxLines = 1,
                                            softWrap = false
                                        )
                                    }
                                    Button(
                                        onClick = onStopAppScanClick,
                                        colors = ButtonDefaults.buttonColors(
                                            containerColor = StatusDanger,
                                            contentColor = TextPrimary
                                        ),
                                        shape = RoundedCornerShape(8.dp),
                                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                                    ) {
                                        Text("Stop", fontSize = 11.sp, maxLines = 1, softWrap = false)
                                    }
                                }
                            } else {
                                Button(
                                    onClick = onStartAppScanClick,
                                    colors = ButtonDefaults.buttonColors(
                                        containerColor = GoldAccent,
                                        contentColor = BgDarkest
                                    ),
                                    shape = RoundedCornerShape(8.dp)
                                ) {
                                    Icon(Icons.Default.Search, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Text("Scan Apps", fontSize = 12.sp, maxLines = 1, softWrap = false)
                                }
                            }
                        }

                        if (!isAppScanning) {
                            Spacer(modifier = Modifier.height(8.dp))
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                OutlinedButton(
                                    onClick = onCheckRecentInstallsClick,
                                    modifier = Modifier.weight(1f),
                                    shape = RoundedCornerShape(8.dp)
                                ) {
                                    Text("Recent Installs Check", color = GoldAccent, fontSize = 11.sp, maxLines = 1, softWrap = false)
                                }
                                if (appScanResults.isNotEmpty()) {
                                    OutlinedButton(
                                        onClick = { onExportAuditClick(false) },
                                        shape = RoundedCornerShape(8.dp)
                                    ) {
                                        Text("Export PDF", color = TextSecondary, fontSize = 11.sp, maxLines = 1, softWrap = false)
                                    }
                                    OutlinedButton(
                                        onClick = { onExportAuditClick(true) },
                                        shape = RoundedCornerShape(8.dp)
                                    ) {
                                        Text("JSON", color = TextSecondary, fontSize = 11.sp, maxLines = 1, softWrap = false)
                                    }
                                }
                            }
                            Spacer(modifier = Modifier.height(6.dp))
                            Text(
                                text = "User-triggered check (Android restricts third-party universal real-time pre-install interception). Use File & Storage -> Scan File before installing sideloaded APKs.",
                                color = TextMuted,
                                fontSize = 10.sp
                            )
                        }

                        // Live scanning progress bar (UPD-03: Accurate count, ETA, state, and threat tally)
                        AnimatedVisibility(visible = isAppScanning && appScanProgress != null) {
                            appScanProgress?.let { prog ->
                                val isPausedState = prog.scanState == AppScanState.PAUSED
                                val etaSuffix = prog.estimatedRemainingSeconds?.let { " • ~${it}s left" } ?: ""
                                val statusLine = if (isPausedState) {
                                    "Paused ${prog.scannedCount} / ${prog.totalCount}: ${prog.currentAppName}"
                                } else {
                                    "Scanning ${prog.scannedCount} / ${prog.totalCount}: ${prog.currentAppName}$etaSuffix"
                                }
                                Column(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(top = 14.dp)
                                ) {
                                    LinearProgressIndicator(
                                        progress = { prog.percentage },
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .height(6.dp)
                                            .clip(RoundedCornerShape(3.dp)),
                                        color = GoldAccent,
                                        trackColor = BgDarkest
                                    )
                                    Spacer(modifier = Modifier.height(8.dp))
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Text(
                                            text = statusLine,
                                            color = GoldBright,
                                            fontSize = 11.sp,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                            modifier = Modifier.weight(1f).padding(end = 8.dp)
                                        )
                                        Text(
                                            text = "${(prog.percentage * 100).toInt()}% • ${prog.threatCount} alerts",
                                            color = TextSecondary,
                                            fontSize = 11.sp
                                        )
                                    }
                                }
                            }
                        }
                    }
                }

                Spacer(modifier = Modifier.height(16.dp))

                // Scan Results List (QA-05: Never display final audit results while scanning is in progress)
                if (isAppScanning) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .weight(1f)
                            .clip(RoundedCornerShape(10.dp))
                            .background(BgCard)
                            .border(1.dp, BorderSubtle, RoundedCornerShape(10.dp))
                            .padding(24.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Column(horizontalAlignment = Alignment.CenterHorizontally) {
                            CircularProgressIndicator(color = GoldAccent, modifier = Modifier.size(36.dp))
                            Spacer(modifier = Modifier.height(12.dp))
                            Text(
                                text = if (appScanState == AppScanState.PAUSED) "Application Audit Paused" else "Inspecting Installed Applications...",
                                color = TextPrimary,
                                fontSize = 14.sp
                            )
                            Text(
                                text = "Results will appear once scanning completes or is stopped.",
                                color = TextSecondary,
                                fontSize = 12.sp,
                                textAlign = androidx.compose.ui.text.style.TextAlign.Center
                            )
                        }
                    }
                } else if (appScanResults.isEmpty()) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .weight(1f)
                            .clip(RoundedCornerShape(10.dp))
                            .background(BgCard)
                            .border(1.dp, BorderSubtle, RoundedCornerShape(10.dp))
                            .padding(24.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Column(horizontalAlignment = Alignment.CenterHorizontally) {
                            Icon(
                                Icons.Default.Security,
                                contentDescription = null,
                                tint = TextSecondary,
                                modifier = Modifier.size(40.dp)
                            )
                            Spacer(modifier = Modifier.height(10.dp))
                            Text("Ready to Audit Applications", color = TextPrimary, fontSize = 14.sp)
                            Text(
                                "Tap 'Scan Apps' to verify all installed packages for banking trojans, spyware, and signature anomalies.",
                                color = TextSecondary,
                                fontSize = 12.sp,
                                modifier = Modifier.padding(horizontal = 24.dp),
                                textAlign = androidx.compose.ui.text.style.TextAlign.Center
                            )
                        }
                    }
                } else {
                    // UPD-04: Pin Alerts and Suspicious at the top + live filter pills
                    val sortedResults = remember(appScanResults) {
                        appScanResults.sortedWith(
                            compareBy<InstalledAppThreat> {
                                when (it.classification) {
                                    AppClassification.MALICIOUS -> 0
                                    AppClassification.SUSPICIOUS -> 1
                                    AppClassification.CAUTION -> 2
                                    AppClassification.UNKNOWN -> 3
                                    AppClassification.VERIFIED -> 4
                                }
                            }.thenByDescending { it.confidenceScore }
                                .thenBy { it.appName.lowercase() }
                        )
                    }
                    val alertCount = sortedResults.count { it.classification == AppClassification.MALICIOUS }
                    val suspiciousCount = sortedResults.count {
                        it.classification == AppClassification.SUSPICIOUS || it.classification == AppClassification.CAUTION
                    }
                    val verifiedCount = sortedResults.count { it.classification == AppClassification.VERIFIED }
                    val statusTag = if (appScanState == AppScanState.CANCELLED) "CANCELLED (PARTIAL)" else "COMPLETED"

                    var selectedFilter by remember { mutableStateOf("ALL") }
                    val filteredResults = remember(sortedResults, selectedFilter) {
                        when (selectedFilter) {
                            "ALERTS" -> sortedResults.filter { it.classification == AppClassification.MALICIOUS }
                            "SUSPICIOUS" -> sortedResults.filter {
                                it.classification == AppClassification.SUSPICIOUS || it.classification == AppClassification.CAUTION
                            }
                            "VERIFIED" -> sortedResults.filter { it.classification == AppClassification.VERIFIED }
                            else -> sortedResults
                        }
                    }

                    val listState = rememberLazyListState()
                    val headerCollapsed by remember {
                        derivedStateOf { listState.firstVisibleItemIndex > 0 || listState.firstVisibleItemScrollOffset > 40 }
                    }

                    // UPD-09: Collapsible top summary bar on scroll
                    AnimatedVisibility(visible = !headerCollapsed) {
                        Column {
                            Text(
                                text = "$statusTag: ${sortedResults.size} APPS SCANNED • $alertCount ALERTS • $suspiciousCount SUSPICIOUS/CAUTION",
                                color = if (alertCount > 0) StatusThreat else if (suspiciousCount > 0) StatusWarning else StatusSafe,
                                fontSize = 11.sp,
                                style = MaterialTheme.typography.labelMedium
                            )
                            Spacer(modifier = Modifier.height(8.dp))
                        }
                    }

                    val filterChips = listOf(
                        "ALL" to "All (${sortedResults.size})",
                        "ALERTS" to "Alerts ($alertCount)",
                        "SUSPICIOUS" to "Suspicious ($suspiciousCount)",
                        "VERIFIED" to "Verified ($verifiedCount)"
                    )
                    LazyRow(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        items(filterChips) { (key, label) ->
                            val isSelected = selectedFilter == key
                            Box(
                                modifier = Modifier
                                    .clip(RoundedCornerShape(16.dp))
                                    .background(if (isSelected) GoldAccent else BgCard)
                                    .border(1.dp, if (isSelected) GoldAccent else BorderSubtle, RoundedCornerShape(16.dp))
                                    .clickable { selectedFilter = key }
                                    .padding(horizontal = 12.dp, vertical = 6.dp)
                            ) {
                                Text(
                                    text = label,
                                    color = if (isSelected) BgDarkest else TextPrimary,
                                    fontSize = 11.sp,
                                    maxLines = 1,
                                    softWrap = false
                                )
                            }
                        }
                    }

                    Spacer(modifier = Modifier.height(8.dp))

                    LazyColumn(
                        state = listState,
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        items(filteredResults, key = { it.packageName }) { app ->
                            var showForensicDetails by remember(app.packageName) { mutableStateOf(false) }
                            val isMalicious = app.classification == AppClassification.MALICIOUS
                            val isSuspicious = app.classification == AppClassification.SUSPICIOUS
                            val isCaution = app.classification == AppClassification.CAUTION
                            val isAlert = isMalicious || isSuspicious || isCaution
                            // UPD-07: Consistent severity colors (Alert=Red, Suspicious/Caution=Amber, Verified=Green, Unknown=Neutral)
                            val itemBorder = when (app.classification) {
                                AppClassification.MALICIOUS -> StatusThreat
                                AppClassification.SUSPICIOUS, AppClassification.CAUTION -> StatusWarning
                                AppClassification.VERIFIED -> StatusSafe.copy(alpha = 0.45f)
                                AppClassification.UNKNOWN -> BorderSubtle
                            }
                            val badgeColor = when (app.classification) {
                                AppClassification.VERIFIED -> StatusSafe
                                AppClassification.UNKNOWN -> TextSecondary
                                AppClassification.CAUTION -> StatusWarning
                                AppClassification.SUSPICIOUS -> StatusWarning
                                AppClassification.MALICIOUS -> StatusThreat
                            }

                            Box(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(8.dp))
                                    .background(BgCard)
                                    .border(1.dp, itemBorder, RoundedCornerShape(8.dp))
                                    .padding(12.dp)
                            ) {
                                Column {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Row(
                                            modifier = Modifier.weight(1f).padding(end = 8.dp),
                                            verticalAlignment = Alignment.CenterVertically
                                        ) {
                                            AppIconBadge(
                                                packageName = app.packageName,
                                                fallbackIcon = when {
                                                    isMalicious -> Icons.Default.Dangerous
                                                    isSuspicious || isCaution -> Icons.Default.Warning
                                                    else -> Icons.Default.CheckCircle
                                                },
                                                fallbackTint = badgeColor
                                            )
                                            Spacer(modifier = Modifier.width(8.dp))
                                            Column(modifier = Modifier.weight(1f)) {
                                                Text(
                                                    text = app.appName,
                                                    color = TextPrimary,
                                                    fontSize = 13.sp,
                                                    maxLines = 2,
                                                    overflow = TextOverflow.Ellipsis,
                                                    style = MaterialTheme.typography.titleSmall
                                                )
                                                Text(
                                                    text = app.packageName,
                                                    color = TextSecondary,
                                                    fontSize = 10.sp,
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis
                                                )
                                            }
                                        }

                                        Surface(
                                            color = badgeColor.copy(alpha = 0.15f),
                                            shape = RoundedCornerShape(4.dp)
                                        ) {
                                            Text(
                                                text = app.classification.name,
                                                color = badgeColor,
                                                fontSize = 10.sp,
                                                maxLines = 1,
                                                softWrap = false,
                                                modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                                            )
                                        }
                                    }

                                    Spacer(modifier = Modifier.height(4.dp))
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Text(
                                            text = "Source: ${app.provenance.label}" + if (app.userTrusted) " • Local Trust Active" else "",
                                            color = TextMuted,
                                            fontSize = 10.sp
                                        )
                                        if (app.userTrusted) {
                                            TextButton(
                                                onClick = { onUntrustAppClick(app) },
                                                contentPadding = PaddingValues(horizontal = 6.dp, vertical = 0.dp)
                                            ) {
                                                Text("Revoke Trust", color = GoldAccent, fontSize = 10.sp)
                                            }
                                        }
                                    }

                                    if (isAlert) {
                                        Spacer(modifier = Modifier.height(6.dp))
                                        Text(
                                            text = app.explainableReason,
                                            color = TextSecondary,
                                            fontSize = 11.sp,
                                            lineHeight = 14.sp
                                        )
                                        Spacer(modifier = Modifier.height(4.dp))
                                        Text(
                                            text = "Recommended: ${app.recommendedAction}",
                                            color = badgeColor,
                                            fontSize = 10.sp
                                        )
                                        Spacer(modifier = Modifier.height(8.dp))
                                        Row(
                                            modifier = Modifier.fillMaxWidth(),
                                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                                        ) {
                                            if (app.showUninstallAction) {
                                                Button(
                                                    onClick = { onUninstallAppClick(app.packageName) },
                                                    colors = ButtonDefaults.buttonColors(
                                                        containerColor = StatusThreat,
                                                        contentColor = TextPrimary
                                                    ),
                                                    shape = RoundedCornerShape(6.dp),
                                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                                                ) {
                                                    Icon(Icons.Default.Delete, contentDescription = null, modifier = Modifier.size(14.dp))
                                                    Spacer(modifier = Modifier.width(4.dp))
                                                    Text("Uninstall", fontSize = 11.sp, maxLines = 1, softWrap = false)
                                                }
                                            } else {
                                                OutlinedButton(
                                                    onClick = { onReviewAppSettingsClick(app.packageName) },
                                                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp)
                                                ) {
                                                    Text("Review Permissions", color = GoldAccent, fontSize = 10.sp, maxLines = 1, softWrap = false)
                                                }
                                            }

                                            val canLocalTrust = !app.matchedRules.any { it.startsWith("SIG:") } && app.signingCertSha256.isNotBlank()
                                            if (canLocalTrust) {
                                                OutlinedButton(
                                                    onClick = { onTrustAppClick(app) },
                                                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp)
                                                ) {
                                                    Text("Trust App", color = StatusSafe, fontSize = 10.sp, maxLines = 1, softWrap = false)
                                                }
                                            }
                                            OutlinedButton(
                                                onClick = { onReportFalsePositiveClick(app) },
                                                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp)
                                            ) {
                                                Text("Report FP", color = TextSecondary, fontSize = 10.sp, maxLines = 1, softWrap = false)
                                            }
                                        }
                                    }

                                    // QA-06: Collapsible Technical Details / Forensic View (collapsed by default)
                                    TextButton(
                                        onClick = { showForensicDetails = !showForensicDetails },
                                        contentPadding = PaddingValues(horizontal = 0.dp, vertical = 2.dp)
                                    ) {
                                        Text(
                                            text = if (showForensicDetails) "Hide Technical Details ▲" else "Technical Details / Forensic View ▼",
                                            color = GoldAccent,
                                            fontSize = 10.sp
                                        )
                                    }
                                    AnimatedVisibility(visible = showForensicDetails) {
                                        val forensicScroll = rememberScrollState()
                                        Column(
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .heightIn(max = 180.dp)
                                                .clip(RoundedCornerShape(6.dp))
                                                .background(BgDarkest.copy(alpha = 0.6f))
                                                .verticalScroll(forensicScroll)
                                                .padding(8.dp),
                                            verticalArrangement = Arrangement.spacedBy(2.dp)
                                        ) {
                                            Text("Inspected: ${app.inspectedComponents.joinToString(", ")}", color = TextSecondary, fontSize = 10.sp)
                                            Text("SHA-256: ${app.sha256.ifBlank { "Unavailable" }}", color = TextMuted, fontSize = 9.sp)
                                            Text("Signer Cert: ${app.signingCertSha256.ifBlank { "Unavailable" }}", color = TextMuted, fontSize = 9.sp)
                                            app.uninspectedNotes?.let { Text("Sandbox: $it", color = GoldAccent, fontSize = 9.sp) }
                                            app.matchedRules.forEach { rule ->
                                                Text("• $rule", color = GoldBright, fontSize = 9.sp)
                                            }
                                            if (app.suspiciousPermissions.isNotEmpty()) {
                                                Text("Sensitive Perms: ${app.suspiciousPermissions.joinToString(", ") { it.substringAfterLast('.') }}", color = TextSecondary, fontSize = 9.sp)
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } else {
            // TAB 1: FILE & STORAGE SCANNER (SAF Scoped Document Scanner)
            val scrollState = rememberScrollState()
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .verticalScroll(scrollState)
            ) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(BgCard)
                        .border(1.dp, BorderSubtle, RoundedCornerShape(12.dp))
                        .padding(20.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Icon(
                            imageVector = Icons.Default.FolderOpen,
                            contentDescription = "Folder",
                            tint = GoldAccent,
                            modifier = Modifier.size(48.dp)
                        )
                        Spacer(modifier = Modifier.height(12.dp))
                        Text(
                            text = "Storage Access Framework",
                            color = TextPrimary,
                            fontSize = 16.sp,
                            style = MaterialTheme.typography.titleSmall
                        )
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            text = "Explicit user-selected file scanning with zero invasive permissions.",
                            color = TextSecondary,
                            fontSize = 12.sp,
                            textAlign = androidx.compose.ui.text.style.TextAlign.Center
                        )
                        Spacer(modifier = Modifier.height(16.dp))
                        Button(
                            onClick = onPickFileClick,
                            enabled = !isScanning,
                            colors = ButtonDefaults.buttonColors(
                                containerColor = GoldAccent,
                                contentColor = BgDarkest
                            ),
                            shape = RoundedCornerShape(8.dp)
                        ) {
                            if (isScanning) {
                                CircularProgressIndicator(
                                    modifier = Modifier.size(18.dp),
                                    color = BgDarkest,
                                    strokeWidth = 2.dp
                                )
                                Spacer(modifier = Modifier.width(8.dp))
                                Text("Analyzing File...")
                            } else {
                                Icon(Icons.Default.UploadFile, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(modifier = Modifier.width(8.dp))
                                Text("Select File to Scan")
                            }
                        }
                    }
                }

                Spacer(modifier = Modifier.height(24.dp))

                if (scanResult != null) {
                    val (verdictColor, verdictIcon) = when (scanResult.verdict) {
                        ScanVerdict.CLEAN -> Pair(StatusSafe, Icons.Default.CheckCircle)
                        ScanVerdict.CAUTION -> Pair(GoldAccent, Icons.Default.Info)
                        ScanVerdict.SUSPICIOUS -> Pair(StatusWarning, Icons.Default.Warning)
                        ScanVerdict.THREAT_DETECTED -> Pair(StatusThreat, Icons.Default.Dangerous)
                        ScanVerdict.UNSUPPORTED -> Pair(TextSecondary, Icons.Default.Info)
                        ScanVerdict.SCAN_ERROR -> Pair(StatusThreat, Icons.Default.Error)
                    }

                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(BgCard)
                            .border(1.dp, verdictColor, RoundedCornerShape(12.dp))
                            .padding(16.dp)
                    ) {
                        Column {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Icon(verdictIcon, contentDescription = null, tint = verdictColor, modifier = Modifier.size(24.dp))
                                    Spacer(modifier = Modifier.width(8.dp))
                                    Text(
                                        text = scanResult.verdict.name,
                                        color = verdictColor,
                                        fontSize = 16.sp,
                                        style = MaterialTheme.typography.titleMedium
                                    )
                                }
                                if (scanResult.severity.name != "NONE") {
                                    Text(
                                        text = scanResult.severity.name,
                                        color = verdictColor,
                                        fontSize = 12.sp,
                                        style = MaterialTheme.typography.labelSmall
                                    )
                                }
                            }

                            Spacer(modifier = Modifier.height(12.dp))
                            HorizontalDivider(color = BorderSubtle)
                            Spacer(modifier = Modifier.height(12.dp))

                            Text("File: ${scanResult.fileName}", color = TextPrimary, fontSize = 13.sp)
                            Spacer(modifier = Modifier.height(4.dp))
                            Text("Size: ${scanResult.fileSize} bytes", color = TextSecondary, fontSize = 12.sp)
                            Spacer(modifier = Modifier.height(4.dp))
                            Text("Entropy: ${scanResult.entropy} / 8.0", color = TextSecondary, fontSize = 12.sp)
                            Spacer(modifier = Modifier.height(4.dp))
                            Text("SHA-256: ${scanResult.sha256}", color = TextSecondary, fontSize = 11.sp)

                            if (scanResult.threatName != null) {
                                Spacer(modifier = Modifier.height(8.dp))
                                Text(
                                    text = "Threat: ${scanResult.threatName}",
                                    color = StatusThreat,
                                    fontSize = 13.sp,
                                    style = MaterialTheme.typography.titleSmall
                                )
                            }

                            if (scanResult.matchedRules.isNotEmpty()) {
                                Spacer(modifier = Modifier.height(6.dp))
                                Text("Matched Rules:", color = TextSecondary, fontSize = 11.sp)
                                scanResult.matchedRules.forEach { rule ->
                                    Text(" • $rule", color = GoldBright, fontSize = 11.sp)
                                }
                            }

                            if (scanResult.verdict == ScanVerdict.THREAT_DETECTED || scanResult.verdict == ScanVerdict.SUSPICIOUS) {
                                Spacer(modifier = Modifier.height(16.dp))
                                Button(
                                    onClick = { onQuarantineClick(scanResult) },
                                    colors = ButtonDefaults.buttonColors(
                                        containerColor = StatusThreat,
                                        contentColor = TextPrimary
                                    ),
                                    shape = RoundedCornerShape(8.dp),
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Icon(Icons.Default.Lock, contentDescription = null, modifier = Modifier.size(18.dp))
                                    Spacer(modifier = Modifier.width(8.dp))
                                    Text("Quarantine to Isolated Vault")
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
}

@Composable
private fun AppIconBadge(
    packageName: String,
    fallbackIcon: ImageVector,
    fallbackTint: Color
) {
    val context = LocalContext.current
    val bitmap = remember(packageName) {
        try {
            context.packageManager.getApplicationIcon(packageName).toBitmap(64, 64).asImageBitmap()
        } catch (_: Exception) {
            null
        }
    }
    if (bitmap != null) {
        Image(
            bitmap = bitmap,
            contentDescription = packageName,
            modifier = Modifier
                .size(28.dp)
                .clip(RoundedCornerShape(6.dp))
        )
    } else {
        Icon(
            imageVector = fallbackIcon,
            contentDescription = null,
            tint = fallbackTint,
            modifier = Modifier.size(24.dp)
        )
    }
}
