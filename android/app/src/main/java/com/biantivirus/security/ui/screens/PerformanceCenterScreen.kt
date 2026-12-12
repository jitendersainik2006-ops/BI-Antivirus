package com.biantivirus.security.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.biantivirus.security.core.AndroidOptimizeResult
import com.biantivirus.security.core.DevicePerformanceMonitor
import com.biantivirus.security.ui.theme.*

@Composable
fun PerformanceCenterScreen(
    monitor: DevicePerformanceMonitor,
    onCoolingToggled: (Boolean) -> Unit = {},
    onBatterySaverToggled: (Boolean) -> Unit = {},
    onBackClick: () -> Unit
) {
    var snapshot by remember { mutableStateOf(monitor.getSnapshot()) }
    var coolingEnabled by remember { mutableStateOf(snapshot.coolingModeEnabled) }
    var batterySaverEnabled by remember { mutableStateOf(snapshot.batterySaverEnabled) }
    var statusMessage by remember { mutableStateOf("Tap 'Optimize Now' to safely reclaim BI Antivirus memory and clean temporary app caches.") }
    var lastOptimize by remember { mutableStateOf<AndroidOptimizeResult?>(null) }
    var showConfirmDialog by remember { mutableStateOf(false) }
    val scrollState = rememberScrollState()

    fun levelColor(level: String): Color = when (level) {
        "High" -> StatusThreat
        "Normal" -> StatusWarning
        "Good" -> StatusSafe
        else -> TextSecondary
    }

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
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                IconButton(onClick = onBackClick) {
                    Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back", tint = GoldAccent)
                }
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = "Device Performance Center",
                    color = TextPrimary,
                    fontSize = 18.sp,
                    style = MaterialTheme.typography.titleMedium
                )
            }

            Spacer(modifier = Modifier.height(12.dp))

            if (snapshot.highCpuWarning || snapshot.battery.lowBatteryWarning) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .background(BgCard)
                        .border(1.dp, StatusWarning, RoundedCornerShape(10.dp))
                        .padding(12.dp)
                ) {
                    val warnings = buildList {
                        if (snapshot.highCpuWarning) {
                            add("High CPU usage detected (${snapshot.cpuPercent}%). Enable Smart CPU Cooling Mode to lower BI Antivirus workload.")
                        }
                        if (snapshot.battery.lowBatteryWarning) {
                            add("Low battery (${snapshot.battery.percent}%). Enable Smart Battery Saver to conserve power.")
                        }
                    }
                    Text(warnings.joinToString("\n"), color = StatusWarning, fontSize = 12.sp)
                }
                Spacer(modifier = Modifier.height(12.dp))
            }

            // Live Metrics Cards
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .clip(RoundedCornerShape(12.dp))
                        .background(BgCard)
                        .border(1.dp, BorderSubtle, RoundedCornerShape(12.dp))
                        .padding(14.dp)
                ) {
                    Column {
                        Text("CPU USAGE", color = TextSecondary, fontSize = 11.sp)
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            text = snapshot.cpuPercent?.let { "$it%" } ?: "Unavailable",
                            color = TextPrimary,
                            fontSize = 18.sp,
                            style = MaterialTheme.typography.titleMedium
                        )
                        Text(
                            text = "Level: ${snapshot.cpuLevel}",
                            color = levelColor(snapshot.cpuLevel),
                            fontSize = 12.sp
                        )
                        Spacer(modifier = Modifier.height(4.dp))
                        Text("Temp: ${snapshot.temperatureNote}", color = TextMuted, fontSize = 10.sp)
                    }
                }

                Box(
                    modifier = Modifier
                        .weight(1f)
                        .clip(RoundedCornerShape(12.dp))
                        .background(BgCard)
                        .border(1.dp, BorderSubtle, RoundedCornerShape(12.dp))
                        .padding(14.dp)
                ) {
                    Column {
                        Text("MEMORY (RAM)", color = TextSecondary, fontSize = 11.sp)
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            text = if (snapshot.ramSupported) "${snapshot.ramPercent}%" else "Unavailable",
                            color = TextPrimary,
                            fontSize = 18.sp,
                            style = MaterialTheme.typography.titleMedium
                        )
                        Text(
                            text = "Level: ${snapshot.ramLevel}",
                            color = levelColor(snapshot.ramLevel),
                            fontSize = 12.sp
                        )
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(if (snapshot.ramSupported) "${snapshot.ramUsedMb} / ${snapshot.ramTotalMb} MB" else "Memory metrics unavailable", color = TextMuted, fontSize = 10.sp)
                    }
                }
            }

            Spacer(modifier = Modifier.height(10.dp))

            // Battery Card
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(BgCard)
                    .border(1.dp, BorderSubtle, RoundedCornerShape(12.dp))
                    .padding(14.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("BATTERY STATUS", color = TextSecondary, fontSize = 11.sp)
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(snapshot.battery.statusLabel, color = TextPrimary, fontSize = 14.sp)
                        val batTemp = snapshot.battery.temperatureC?.let { "$it °C" } ?: "Unavailable"
                        Text("Battery Temp: $batTemp", color = TextMuted, fontSize = 11.sp)
                        Text("Battery Health: ${snapshot.battery.healthLabel ?: "Unavailable"}", color = TextMuted, fontSize = 11.sp)
                        Text("Android Battery Saver: ${snapshot.systemBatterySaverEnabled?.let { if (it) "On" else "Off" } ?: "Unavailable"}", color = TextMuted, fontSize = 11.sp)
                        Text("Thermal status: ${snapshot.thermalStatusLabel}", color = TextMuted, fontSize = 11.sp)
                    }
                    Text(
                        text = snapshot.battery.percent?.let { "$it%" } ?: "--",
                        color = if (snapshot.battery.lowBatteryWarning) StatusWarning else GoldAccent,
                        fontSize = 20.sp,
                        style = MaterialTheme.typography.titleLarge
                    )
                }
            }

            Spacer(modifier = Modifier.height(16.dp))

            // Cooling & Battery Saver Controls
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
                            Text("Smart CPU Cooling Mode", color = TextPrimary, fontSize = 14.sp)
                            Text(
                                "Paces BI Antivirus scans more gently. Software cannot control hardware fans or guarantee lower temperatures.",
                                color = TextSecondary,
                                fontSize = 11.sp
                            )
                        }
                        Switch(
                            checked = coolingEnabled,
                            onCheckedChange = {
                                coolingEnabled = it
                                statusMessage = monitor.setCoolingMode(it)
                                onCoolingToggled(it)
                                snapshot = monitor.getSnapshot()
                            },
                            colors = SwitchDefaults.colors(checkedThumbColor = GoldAccent, checkedTrackColor = BgCardHover)
                        )
                    }

                    Spacer(modifier = Modifier.height(14.dp))
                    HorizontalDivider(color = BorderSubtle)
                    Spacer(modifier = Modifier.height(14.dp))

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Smart Battery Saver Mode", color = TextPrimary, fontSize = 14.sp)
                            Text(
                                "Reduces app animations and gently paces BI Antivirus scans; Android system Battery Saver stays under Android control.",
                                color = TextSecondary,
                                fontSize = 11.sp
                            )
                        }
                        Switch(
                            checked = batterySaverEnabled,
                            onCheckedChange = {
                                batterySaverEnabled = it
                                statusMessage = monitor.setBatterySaverMode(it)
                                onBatterySaverToggled(it)
                                snapshot = monitor.getSnapshot()
                            },
                            colors = SwitchDefaults.colors(checkedThumbColor = GoldAccent, checkedTrackColor = BgCardHover)
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.height(16.dp))

            // One-Tap Optimize
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedButton(
                    onClick = { snapshot = monitor.getSnapshot() },
                    modifier = Modifier.weight(1f)
                ) {
                    Text("Refresh", color = GoldAccent)
                }
                Button(
                    onClick = { showConfirmDialog = true },
                    modifier = Modifier.weight(2f),
                    colors = ButtonDefaults.buttonColors(containerColor = GoldAccent, contentColor = BgDarkest)
                ) {
                    Text("Optimize Now")
                }
            }

            Spacer(modifier = Modifier.height(14.dp))

            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(BgCard)
                    .border(1.dp, BorderSubtle, RoundedCornerShape(12.dp))
                    .padding(14.dp)
            ) {
                Column {
                    Text(statusMessage, color = TextPrimary, fontSize = 12.sp)
                    lastOptimize?.let { opt ->
                        Spacer(modifier = Modifier.height(8.dp))
                        opt.actionsTaken.forEach { action ->
                            Text("• $action", color = TextSecondary, fontSize = 11.sp)
                        }
                    }
                }
            }
        }

        if (showConfirmDialog) {
            AlertDialog(
                onDismissRequest = { showConfirmDialog = false },
                containerColor = BgCard,
                titleContentColor = GoldAccent,
                textContentColor = TextPrimary,
                title = { Text("Optimize Device Performance?") },
                text = {
                    Text(
                        "BI Antivirus will safely reclaim unused app memory and clean temporary app cache files. " +
                            "No personal files or other apps will be modified."
                    )
                },
                confirmButton = {
                    Button(
                        onClick = {
                            showConfirmDialog = false
                            val res = monitor.optimizeNow()
                            lastOptimize = res
                            snapshot = res.after
                            statusMessage = res.summary
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = GoldAccent, contentColor = BgDarkest)
                    ) {
                        Text("Confirm")
                    }
                },
                dismissButton = {
                    TextButton(onClick = { showConfirmDialog = false }) {
                        Text("Cancel", color = TextSecondary)
                    }
                }
            )
        }
    }
}
