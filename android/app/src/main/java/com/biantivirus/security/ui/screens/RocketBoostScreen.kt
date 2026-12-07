package com.biantivirus.security.ui.screens

import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.RocketLaunch
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.biantivirus.security.core.BoostPreview
import com.biantivirus.security.core.BoostResult
import com.biantivirus.security.core.SmartFixAction
import com.biantivirus.security.core.SmartScanIssue
import com.biantivirus.security.core.SmartScanReport
import com.biantivirus.security.model.ThreatSeverity
import com.biantivirus.security.ui.theme.*

@Composable
fun RocketBoostScreen(
    report: SmartScanReport?,
    isScanning: Boolean,
    isBoosting: Boolean,
    progressPercent: Int,
    progressMessage: String,
    boostPreview: BoostPreview?,
    lastBoostResult: BoostResult?,
    onStartSmartScan: () -> Unit,
    onStopSmartScan: () -> Unit,
    onConfirmRocketBoost: () -> Unit,
    onIssueActionClick: (SmartScanIssue) -> Unit,
    onBackClick: () -> Unit
) {
    var showConfirmDialog by remember { mutableStateOf(false) }

    val rocketLift by animateFloatAsState(
        targetValue = if (isBoosting) 36f else 0f,
        animationSpec = tween(durationMillis = 600),
        label = "rocketLift"
    )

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
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                IconButton(onClick = onBackClick) {
                    Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back", tint = GoldAccent)
                }
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = "Smart Scan + Rocket Boost",
                    color = TextPrimary,
                    fontSize = 18.sp,
                    style = MaterialTheme.typography.titleMedium
                )
            }

            Spacer(modifier = Modifier.height(12.dp))

            // Hero Rocket + Health Card
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(BgCard)
                    .border(1.dp, GoldAccent, RoundedCornerShape(14.dp))
                    .padding(16.dp)
            ) {
                Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.fillMaxWidth()) {
                    // Animated Rocket Canvas
                    Canvas(modifier = Modifier.size(120.dp)) {
                        val cx = size.width / 2f
                        val cy = (size.height / 2f) - rocketLift

                        drawCircle(color = Color(0xFF272A36), radius = size.minDimension * 0.45f)
                        if (isBoosting) {
                            val flamePath = Path().apply {
                                moveTo(cx - 12f, cy + 28f)
                                lineTo(cx + 12f, cy + 28f)
                                lineTo(cx, cy + 62f)
                                close()
                            }
                            drawPath(flamePath, color = Color(0xFFF59E0B))
                        }

                        // Fins
                        val leftFin = Path().apply {
                            moveTo(cx - 14f, cy + 8f)
                            lineTo(cx - 28f, cy + 28f)
                            lineTo(cx - 14f, cy + 24f)
                            close()
                        }
                        val rightFin = Path().apply {
                            moveTo(cx + 14f, cy + 8f)
                            lineTo(cx + 28f, cy + 28f)
                            lineTo(cx + 14f, cy + 24f)
                            close()
                        }
                        drawPath(leftFin, color = Color(0xFFAA8C2C))
                        drawPath(rightFin, color = Color(0xFFAA8C2C))

                        // Body & Nose
                        drawRoundRect(
                            color = Color(0xFF1E222D),
                            topLeft = Offset(cx - 14f, cy - 18f),
                            size = Size(28f, 46f),
                            cornerRadius = CornerRadius(6f, 6f)
                        )
                        val nose = Path().apply {
                            moveTo(cx - 14f, cy - 18f)
                            lineTo(cx + 14f, cy - 18f)
                            lineTo(cx, cy - 44f)
                            close()
                        }
                        drawPath(nose, color = GoldAccent)
                        drawCircle(color = Color(0xFF38BDF8), radius = 6f, center = Offset(cx, cy - 2f))
                    }

                    Spacer(modifier = Modifier.height(6.dp))
                    val scoreTxt = report?.let { "${it.healthScore}% (${it.statusLabel})" } ?: "--%"
                    Text("Device Health Score: $scoreTxt", color = GoldAccent, fontSize = 16.sp)
                    Spacer(modifier = Modifier.height(4.dp))
                    val summaryTxt = report?.let {
                        "Issues: ${it.issues.size} • Removable Cache: ${it.cacheBytesReclaimable / 1024} KB • Free Storage: ${it.freeStorageGb} GB"
                    } ?: "Tap 'Run Smart Scan' to audit apps, storage, security posture, and safe cache."
                    Text(summaryTxt, color = TextSecondary, fontSize = 12.sp)

                    if (isScanning || isBoosting) {
                        Spacer(modifier = Modifier.height(10.dp))
                        LinearProgressIndicator(
                            progress = { (progressPercent.coerceIn(0, 100)) / 100f },
                            modifier = Modifier.fillMaxWidth().height(6.dp),
                            color = GoldAccent,
                            trackColor = BgDarkest
                        )
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(progressMessage, color = TextSecondary, fontSize = 11.sp)
                    }

                    Spacer(modifier = Modifier.height(12.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Button(
                            onClick = if (isScanning) onStopSmartScan else onStartSmartScan,
                            colors = ButtonDefaults.buttonColors(
                                containerColor = if (isScanning) StatusDanger else GoldAccent,
                                contentColor = if (isScanning) TextPrimary else BgDarkest
                            ),
                            shape = RoundedCornerShape(8.dp)
                        ) {
                            Icon(Icons.Default.Search, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(if (isScanning) "Stop Scan" else "Run Smart Scan", fontSize = 13.sp)
                        }

                        Button(
                            onClick = { showConfirmDialog = true },
                            enabled = !isScanning && !isBoosting && (boostPreview?.fixableCount ?: 0) > 0,
                            colors = ButtonDefaults.buttonColors(containerColor = StatusSafe, contentColor = BgDarkest),
                            shape = RoundedCornerShape(8.dp)
                        ) {
                            Icon(Icons.Default.RocketLaunch, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("ROCKET BOOST", fontSize = 13.sp)
                        }
                    }

                    lastBoostResult?.let { res ->
                        Spacer(modifier = Modifier.height(8.dp))
                        Text(
                            "Boost Complete: Fixed ${res.fixedCount}, Recovered ${res.bytesRecovered / 1024} KB, Remaining ${res.remainingCount}",
                            color = StatusSafe,
                            fontSize = 12.sp
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.height(12.dp))

            val issues = report?.issues ?: emptyList()
            LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxSize()) {
                items(issues) { issue ->
                    val sevColor = when (issue.severity) {
                        ThreatSeverity.CRITICAL, ThreatSeverity.HIGH -> StatusDanger
                        ThreatSeverity.MEDIUM -> GoldAccent
                        ThreatSeverity.LOW, ThreatSeverity.NONE -> StatusSafe
                    }
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(BgCard)
                            .border(1.dp, if (issue.resolved) StatusSafe else BorderSubtle, RoundedCornerShape(10.dp))
                            .padding(12.dp)
                    ) {
                        Column {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text("[${issue.severity.name}] ${issue.title}", color = sevColor, fontSize = 13.sp, modifier = Modifier.weight(1f))
                                if (!issue.resolved) {
                                    OutlinedButton(onClick = { onIssueActionClick(issue) }) {
                                        val label = when (issue.fixAction) {
                                            SmartFixAction.CLEAN_APP_CACHE -> "Clean Cache"
                                            SmartFixAction.UNINSTALL_APP -> "App Info"
                                            SmartFixAction.OPEN_SECURITY_SETTINGS, SmartFixAction.OPEN_STORAGE_SETTINGS -> "Open Settings"
                                            SmartFixAction.MANUAL_ONLY -> "Details"
                                        }
                                        Text(label, color = GoldAccent, fontSize = 11.sp)
                                    }
                                } else {
                                    Text("RESOLVED", color = StatusSafe, fontSize = 11.sp)
                                }
                            }
                            Spacer(modifier = Modifier.height(4.dp))
                            Text("Location: ${issue.location}", color = TextPrimary, fontSize = 11.sp)
                            Text(issue.explanation, color = TextSecondary, fontSize = 11.sp)
                            Text("Recommended: ${issue.recommendation}", color = GoldAccent, fontSize = 11.sp)
                        }
                    }
                }
            }
        }

        if (showConfirmDialog && boostPreview != null) {
            AlertDialog(
                onDismissRequest = { showConfirmDialog = false },
                containerColor = BgCard,
                titleContentColor = GoldAccent,
                textContentColor = TextPrimary,
                title = { Text("Confirm Rocket Boost") },
                text = {
                    Text(
                        "Rocket Boost will perform ${boostPreview.fixableCount} safe action(s):\n" +
                            boostPreview.actions.joinToString("\n") +
                            "\n\nExpected recovery: ${boostPreview.expectedReclaimBytes / 1024} KB.\n" +
                            "Personal photos, videos, documents, and other apps' private data are never touched."
                    )
                },
                confirmButton = {
                    Button(
                        onClick = {
                            showConfirmDialog = false
                            onConfirmRocketBoost()
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = GoldAccent, contentColor = BgDarkest)
                    ) { Text("Proceed") }
                },
                dismissButton = {
                    TextButton(onClick = { showConfirmDialog = false }) { Text("Cancel", color = TextSecondary) }
                }
            )
        }
    }
}
