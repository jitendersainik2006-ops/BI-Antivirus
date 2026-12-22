package com.biantivirus.security.ui.screens

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.biantivirus.security.R
import com.biantivirus.security.core.PermissionAuditItem
import com.biantivirus.security.core.PermissionState
import com.biantivirus.security.storage.PreferencesManager
import com.biantivirus.security.ui.theme.*

@Composable
fun SettingsScreen(
    prefs: PreferencesManager,
    onBackClick: () -> Unit,
    permissionItems: List<PermissionAuditItem> = emptyList(),
    onRequestPermissionClick: (String) -> Unit = {},
    onOpenSystemSettingsClick: () -> Unit = {},
    onAppearanceChanged: (String, String, Boolean) -> Unit = { _, _, _ -> },
    intelVersion: String = "2026.12.0",
    intelLastStatus: String = "Built-in offline catalog active",
    isSyncingIntel: Boolean = false,
    onSyncIntelClick: () -> Unit = {},
    appLockEnabled: Boolean = false,
    onConfigureAppLockClick: (String?) -> Unit = {},
    trustedAppsCount: Int = 0,
    onClearTrustedAppsClick: () -> Unit = {}
) {
    var heuristicEnabled by remember { mutableStateOf(prefs.isHeuristicEnabled) }
    var autoQuarantine by remember { mutableStateOf(prefs.isAutoQuarantine) }
    var selectedTheme by remember { mutableStateOf(prefs.getUiTheme()) }
    var selectedAccent by remember { mutableStateOf(prefs.getUiAccent()) }
    var animationsEnabled by remember { mutableStateOf(prefs.isAnimationsEnabled()) }
    val scrollState = rememberScrollState()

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
                .verticalScroll(scrollState)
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
                    text = "Security & Privacy Settings",
                    color = TextPrimary,
                    fontSize = 18.sp,
                    style = MaterialTheme.typography.titleMedium
                )
            }

            Spacer(modifier = Modifier.height(16.dp))

            // Settings Card
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(BgCard)
                    .border(1.dp, BorderSubtle, RoundedCornerShape(12.dp))
                    .padding(16.dp)
            ) {
                Column {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Heuristic Threat Analysis", color = TextPrimary, fontSize = 14.sp)
                            Text("Inspects Shannon entropy & double extensions", color = TextSecondary, fontSize = 11.sp)
                        }
                        Switch(
                            checked = heuristicEnabled,
                            onCheckedChange = {
                                heuristicEnabled = it
                                prefs.isHeuristicEnabled = it
                            },
                            colors = SwitchDefaults.colors(checkedThumbColor = GoldAccent, checkedTrackColor = BgCardHover)
                        )
                    }

                    Spacer(modifier = Modifier.height(16.dp))
                    HorizontalDivider(color = BorderSubtle)
                    Spacer(modifier = Modifier.height(16.dp))

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Automatic Threat Vaulting", color = TextPrimary, fontSize = 14.sp)
                            Text("Requires explicit approval by default", color = TextSecondary, fontSize = 11.sp)
                        }
                        Switch(
                            checked = autoQuarantine,
                            onCheckedChange = {
                                autoQuarantine = it
                                prefs.isAutoQuarantine = it
                            },
                            colors = SwitchDefaults.colors(checkedThumbColor = GoldAccent, checkedTrackColor = BgCardHover)
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.height(24.dp))

            Text(
                text = "APPEARANCE & STYLING",
                color = TextSecondary,
                fontSize = 12.sp,
                style = MaterialTheme.typography.labelMedium
            )

            Spacer(modifier = Modifier.height(12.dp))

            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(BgCard)
                    .border(1.dp, BorderSubtle, RoundedCornerShape(12.dp))
                    .padding(16.dp)
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text("Theme Preset", color = TextPrimary, fontSize = 14.sp)
                    val themeOptions = listOf(
                        PreferencesManager.THEME_CLASSIC_BLACK_GOLD to "Classic Black & Gold",
                        PreferencesManager.THEME_MIDNIGHT_DARK to "Midnight Dark",
                        PreferencesManager.THEME_CLEAN_LIGHT to "Clean Light"
                    )
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        themeOptions.forEach { (key, label) ->
                            val isSelected = selectedTheme == key
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(8.dp))
                                    .background(if (isSelected) BgCardHover else BgDarkest.copy(alpha = 0.4f))
                                    .border(
                                        width = if (isSelected) 1.5.dp else 1.dp,
                                        color = if (isSelected) GoldAccent else BorderSubtle,
                                        shape = RoundedCornerShape(8.dp)
                                    )
                                    .clickable {
                                        selectedTheme = key
                                        prefs.setUiTheme(key)
                                        onAppearanceChanged(selectedTheme, selectedAccent, animationsEnabled)
                                    }
                                    .padding(horizontal = 12.dp, vertical = 10.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(label, color = TextPrimary, fontSize = 13.sp)
                                if (isSelected) {
                                    Text("ACTIVE", color = GoldAccent, fontSize = 11.sp)
                                }
                            }
                        }
                    }

                    HorizontalDivider(color = BorderSubtle)

                    Text("Accent Color", color = TextPrimary, fontSize = 14.sp)
                    val accentOptions = listOf(
                        Triple(PreferencesManager.ACCENT_GOLD, "Gold", androidx.compose.ui.graphics.Color(0xFFD4AF37)),
                        Triple(PreferencesManager.ACCENT_BLUE, "Blue", androidx.compose.ui.graphics.Color(0xFF3B82F6)),
                        Triple(PreferencesManager.ACCENT_PURPLE, "Purple", androidx.compose.ui.graphics.Color(0xFF8B5CF6)),
                        Triple(PreferencesManager.ACCENT_GREEN, "Green", androidx.compose.ui.graphics.Color(0xFF10B981))
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        accentOptions.forEach { (key, label, swatch) ->
                            val isSelected = selectedAccent == key
                            Row(
                                modifier = Modifier
                                    .weight(1f)
                                    .clip(RoundedCornerShape(8.dp))
                                    .background(if (isSelected) BgCardHover else BgDarkest.copy(alpha = 0.4f))
                                    .border(
                                        width = if (isSelected) 1.5.dp else 1.dp,
                                        color = if (isSelected) swatch else BorderSubtle,
                                        shape = RoundedCornerShape(8.dp)
                                    )
                                    .clickable {
                                        selectedAccent = key
                                        prefs.setUiAccent(key)
                                        onAppearanceChanged(selectedTheme, selectedAccent, animationsEnabled)
                                    }
                                    .padding(horizontal = 8.dp, vertical = 8.dp),
                                horizontalArrangement = Arrangement.Center,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(10.dp)
                                        .clip(CircleShape)
                                        .background(swatch)
                                )
                                Spacer(modifier = Modifier.width(6.dp))
                                Text(label, color = TextPrimary, fontSize = 11.sp)
                            }
                        }
                    }

                    HorizontalDivider(color = BorderSubtle)

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Smooth UI Effects", color = TextPrimary, fontSize = 14.sp)
                            Text("Turn off for faster transitions on low-end devices", color = TextSecondary, fontSize = 11.sp)
                        }
                        Switch(
                            checked = animationsEnabled,
                            onCheckedChange = {
                                animationsEnabled = it
                                prefs.setAnimationsEnabled(it)
                                onAppearanceChanged(selectedTheme, selectedAccent, animationsEnabled)
                            },
                            colors = SwitchDefaults.colors(checkedThumbColor = GoldAccent, checkedTrackColor = BgCardHover)
                        )
                    }

                    OutlinedButton(
                        onClick = {
                            prefs.resetAppearanceToDefault()
                            selectedTheme = prefs.getUiTheme()
                            selectedAccent = prefs.getUiAccent()
                            animationsEnabled = prefs.isAnimationsEnabled()
                            onAppearanceChanged(selectedTheme, selectedAccent, animationsEnabled)
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Reset to Default", color = GoldAccent, fontSize = 12.sp)
                    }
                }
            }

            Spacer(modifier = Modifier.height(24.dp))

            // Threat Intelligence Sync & App Lock & Trusted Apps (FT-05, FT-07, QA-07)
            Text(
                text = "THREAT INTEL, APP LOCK & TRUST RULES",
                color = TextSecondary,
                fontSize = 12.sp,
                style = MaterialTheme.typography.labelMedium
            )
            Spacer(modifier = Modifier.height(10.dp))
            var pinInput by remember { mutableStateOf("") }
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(BgCard)
                    .border(1.dp, BorderSubtle, RoundedCornerShape(12.dp))
                    .padding(16.dp)
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text("Signed Threat Intelligence Sync", color = TextPrimary, fontSize = 14.sp)
                    Text("Catalog: $intelVersion • $intelLastStatus", color = TextSecondary, fontSize = 11.sp)
                    OutlinedButton(
                        onClick = onSyncIntelClick,
                        enabled = !isSyncingIntel,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = if (isSyncingIntel) "Syncing..." else "Sync Signed Threat Intel Now",
                            color = GoldAccent,
                            fontSize = 12.sp
                        )
                    }

                    HorizontalDivider(color = BorderSubtle)

                    Text("App Lock (In-App PIN)", color = TextPrimary, fontSize = 14.sp)
                    Text(
                        text = if (appLockEnabled) "Enabled (protects BI Antivirus entry)" else "Disabled",
                        color = if (appLockEnabled) StatusSafe else TextSecondary,
                        fontSize = 11.sp
                    )
                    if (!appLockEnabled) {
                        OutlinedTextField(
                            value = pinInput,
                            onValueChange = { if (it.length <= 8 && it.all { c -> c.isDigit() }) pinInput = it },
                            label = { Text("Enter 4-8 digit PIN", fontSize = 12.sp) },
                            visualTransformation = PasswordVisualTransformation(),
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        Button(
                            onClick = {
                                if (pinInput.length >= 4) {
                                    onConfigureAppLockClick(pinInput)
                                    pinInput = ""
                                }
                            },
                            colors = ButtonDefaults.buttonColors(containerColor = GoldAccent, contentColor = BgDarkest)
                        ) {
                            Text("Enable PIN Lock", fontSize = 12.sp)
                        }
                    } else {
                        OutlinedButton(onClick = { onConfigureAppLockClick(null) }) {
                            Text("Disable PIN Lock", color = StatusDanger, fontSize = 12.sp)
                        }
                    }

                    HorizontalDivider(color = BorderSubtle)

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Local Trusted Apps ($trustedAppsCount)", color = TextPrimary, fontSize = 14.sp)
                            Text("Certificate-pinned heuristic exceptions", color = TextSecondary, fontSize = 11.sp)
                        }
                        if (trustedAppsCount > 0) {
                            OutlinedButton(onClick = onClearTrustedAppsClick) {
                                Text("Clear", color = GoldAccent, fontSize = 11.sp)
                            }
                        }
                    }
                }
            }

            Spacer(modifier = Modifier.height(24.dp))

            Text(
                text = "SOVEREIGN PRIVACY COMMITMENT",
                color = TextSecondary,
                fontSize = 12.sp,
                style = MaterialTheme.typography.labelMedium
            )

            Spacer(modifier = Modifier.height(12.dp))

            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(BgCard)
                    .border(1.dp, BorderSubtle, RoundedCornerShape(12.dp))
                    .padding(16.dp)
            ) {
                Row(verticalAlignment = Alignment.Top) {
                    Image(
                        painter = painterResource(id = R.drawable.ic_black_intel_emblem),
                        contentDescription = "Black Intel Eagle Emblem",
                        modifier = Modifier
                            .size(48.dp)
                            .clip(RoundedCornerShape(10.dp))
                    )
                    Spacer(modifier = Modifier.width(14.dp))
                    Column {
                        Text(
                            text = "Black Intel Cyber Defense",
                            color = GoldAccent,
                            fontSize = 15.sp,
                            style = MaterialTheme.typography.titleMedium
                        )
                        Text(
                            text = "Zero Cloud Telemetry Leakage • Enterprise v1.1.0",
                            color = TextMuted,
                            fontSize = 11.sp
                        )
                        Spacer(modifier = Modifier.height(6.dp))
                        Text(
                            text = "BI Antivirus runs 100% locally on your device. No document contents, hashes, filenames, or identity metrics are uploaded to external clouds. The engine operates entirely offline.",
                            color = TextSecondary,
                            fontSize = 12.sp
                        )
                    }
                }
            }

            if (permissionItems.isNotEmpty()) {
                Spacer(modifier = Modifier.height(24.dp))
                Text(
                    text = "PERMISSIONS & ACCESS REVIEW",
                    color = TextSecondary,
                    fontSize = 12.sp,
                    style = MaterialTheme.typography.labelMedium
                )
                Spacer(modifier = Modifier.height(10.dp))
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(BgCard)
                        .border(1.dp, BorderSubtle, RoundedCornerShape(12.dp))
                        .padding(16.dp)
                ) {
                    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        val grouped = permissionItems.groupBy { it.category }
                        grouped.forEach { (category, itemsInCat) ->
                            Text(category.label, color = GoldAccent, fontSize = 11.sp)
                            itemsInCat.forEach { item ->
                                val statusColor = when (item.state) {
                                    PermissionState.GRANTED, PermissionState.NOT_REQUIRED -> StatusSafe
                                    PermissionState.DENIED -> GoldAccent
                                    PermissionState.PERMANENTLY_DENIED -> StatusDanger
                                }
                                Column {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Text(item.title, color = TextPrimary, fontSize = 13.sp, modifier = Modifier.weight(1f))
                                        Text(item.state.name, color = statusColor, fontSize = 11.sp)
                                    }
                                    Text("${item.explanation} (Feature: ${item.featureUsedBy})", color = TextSecondary, fontSize = 11.sp)
                                    if (item.state == PermissionState.DENIED && item.canRequestRuntime) {
                                        Spacer(modifier = Modifier.height(6.dp))
                                        OutlinedButton(onClick = { onRequestPermissionClick(item.id) }) {
                                            Text(item.actionLabel ?: "Allow Permission", color = GoldAccent, fontSize = 11.sp)
                                        }
                                    } else if (item.state == PermissionState.PERMANENTLY_DENIED) {
                                        Spacer(modifier = Modifier.height(6.dp))
                                        Text("Permission was denied permanently. Open Android Settings to enable it manually.", color = StatusDanger, fontSize = 11.sp)
                                        Spacer(modifier = Modifier.height(4.dp))
                                        OutlinedButton(onClick = onOpenSystemSettingsClick) {
                                            Text("Open Android Settings", color = GoldAccent, fontSize = 11.sp)
                                        }
                                    } else if (item.actionLabel != null) {
                                        Spacer(modifier = Modifier.height(6.dp))
                                        OutlinedButton(onClick = { onRequestPermissionClick(item.id) }) {
                                            Text(item.actionLabel, color = GoldAccent, fontSize = 11.sp)
                                        }
                                    }
                                }
                            }
                            HorizontalDivider(color = BorderSubtle)
                        }
                    }
                }
            }
        }
    }
}
