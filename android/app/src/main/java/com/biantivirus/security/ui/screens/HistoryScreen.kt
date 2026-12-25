package com.biantivirus.security.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.biantivirus.security.model.ScanResult
import com.biantivirus.security.model.ScanVerdict
import com.biantivirus.security.storage.ScanSessionRecord
import com.biantivirus.security.ui.theme.*
import java.text.SimpleDateFormat
import java.util.*

fun formatHumanFileSize(bytes: Long): String {
    if (bytes < 1024L) return "$bytes B"
    val kb = bytes / 1024.0
    if (kb < 1024.0) return String.format(Locale.US, "%.1f KB", kb)
    val mb = kb / 1024.0
    if (mb < 1024.0) return String.format(Locale.US, "%.2f MB", mb)
    val gb = mb / 1024.0
    return String.format(Locale.US, "%.2f GB", gb)
}

@Composable
fun HistoryScreen(
    scans: List<ScanResult>,
    sessions: List<ScanSessionRecord> = emptyList(),
    onClearHistoryClick: () -> Unit,
    onBackClick: () -> Unit
) {
    val dateFormat = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault())
    var filterThreatsOnly by remember { mutableStateOf(false) }
    var showClearConfirm by remember { mutableStateOf(false) }
    var expandedSessionId by remember { mutableStateOf<String?>(null) }

    val filteredScans = remember(scans, filterThreatsOnly) {
        if (filterThreatsOnly) {
            scans.filter {
                it.verdict == ScanVerdict.THREAT_DETECTED ||
                    it.verdict == ScanVerdict.SUSPICIOUS ||
                    it.verdict == ScanVerdict.CAUTION
            }
        } else {
            scans
        }
    }
    val filteredSessions = remember(sessions, filterThreatsOnly) {
        if (filterThreatsOnly) {
            sessions.filter { it.threatCount > 0 || it.cautionCount > 0 }
        } else {
            sessions
        }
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
        ) {
            // Top Bar
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    IconButton(onClick = onBackClick) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back", tint = GoldAccent)
                    }
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = "Scan History",
                        color = TextPrimary,
                        fontSize = 18.sp,
                        style = MaterialTheme.typography.titleMedium
                    )
                }
                if (scans.isNotEmpty() || sessions.isNotEmpty()) {
                    IconButton(onClick = { showClearConfirm = true }) {
                        Icon(Icons.Default.DeleteSweep, contentDescription = "Clear History", tint = TextSecondary)
                    }
                }
            }

            Spacer(modifier = Modifier.height(10.dp))

            // UPD-20: Filter Pills (All Scans / Threats Only)
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                val allSelected = !filterThreatsOnly
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(16.dp))
                        .background(if (allSelected) GoldAccent else BgCard)
                        .border(1.dp, if (allSelected) GoldAccent else BorderSubtle, RoundedCornerShape(16.dp))
                        .clickable { filterThreatsOnly = false }
                        .padding(horizontal = 12.dp, vertical = 6.dp)
                ) {
                    Text(
                        text = "All Scans (${scans.size + sessions.size})",
                        color = if (allSelected) BgDarkest else TextPrimary,
                        fontSize = 11.sp
                    )
                }
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(16.dp))
                        .background(if (!allSelected) GoldAccent else BgCard)
                        .border(1.dp, if (!allSelected) GoldAccent else BorderSubtle, RoundedCornerShape(16.dp))
                        .clickable { filterThreatsOnly = true }
                        .padding(horizontal = 12.dp, vertical = 6.dp)
                ) {
                    Text(
                        text = "Threats Only",
                        color = if (!allSelected) BgDarkest else TextPrimary,
                        fontSize = 11.sp
                    )
                }
            }

            Spacer(modifier = Modifier.height(12.dp))

            if (filteredScans.isEmpty() && filteredSessions.isEmpty()) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .background(BgCard)
                        .border(1.dp, BorderSubtle, RoundedCornerShape(10.dp))
                        .padding(32.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = if (filterThreatsOnly) "No threats recorded in scan history." else "No scan events recorded.",
                        color = TextSecondary,
                        fontSize = 13.sp
                    )
                }
            } else {
                LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    // UPD-18: Grouped Expandable Scan Session Cards
                    if (filteredSessions.isNotEmpty()) {
                        items(filteredSessions, key = { it.sessionId }) { session ->
                            val isExpanded = expandedSessionId == session.sessionId
                            val sessionColor = when {
                                session.threatCount > 0 -> StatusThreat
                                session.cautionCount > 0 -> StatusWarning
                                session.status == "CANCELLED" -> GoldAccent
                                else -> StatusSafe
                            }
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(10.dp))
                                    .background(BgCard)
                                    .border(1.dp, sessionColor.copy(alpha = 0.5f), RoundedCornerShape(10.dp))
                                    .clickable {
                                        expandedSessionId = if (isExpanded) null else session.sessionId
                                    }
                                    .padding(12.dp)
                            ) {
                                Column {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
                                            Icon(
                                                imageVector = if (session.threatCount > 0) Icons.Default.Warning else Icons.Default.VerifiedUser,
                                                contentDescription = null,
                                                tint = sessionColor,
                                                modifier = Modifier.size(18.dp)
                                            )
                                            Spacer(modifier = Modifier.width(8.dp))
                                            Column {
                                                Text(session.scanType, color = TextPrimary, fontSize = 13.sp)
                                                Text(
                                                    text = "${dateFormat.format(Date(session.startedAt))} • ${session.status}",
                                                    color = TextSecondary,
                                                    fontSize = 10.sp
                                                )
                                            }
                                        }
                                        Text(
                                            text = if (isExpanded) "▲" else "▼",
                                            color = GoldAccent,
                                            fontSize = 11.sp
                                        )
                                    }
                                    Spacer(modifier = Modifier.height(6.dp))
                                    Text(
                                        text = "${session.scannedItems}/${session.totalItems} items • ${session.threatCount} alerts • ${formatHumanFileSize(session.totalBytes)}",
                                        color = sessionColor,
                                        fontSize = 11.sp
                                    )
                                    AnimatedVisibility(visible = isExpanded) {
                                        Column(modifier = Modifier.padding(top = 8.dp)) {
                                            HorizontalDivider(color = BorderSubtle)
                                            Spacer(modifier = Modifier.height(6.dp))
                                            Text(
                                                text = "Session ID: ${session.sessionId}",
                                                color = TextMuted,
                                                fontSize = 10.sp
                                            )
                                            Text(
                                                text = "Caution items: ${session.cautionCount} • Total inspected: ${formatHumanFileSize(session.totalBytes)}",
                                                color = TextSecondary,
                                                fontSize = 11.sp
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Individual File / Threat Scan Entries
                    items(filteredScans, key = { it.scanId }) { scan ->
                        val (vColor, vIcon) = when (scan.verdict) {
                            ScanVerdict.CLEAN -> Pair(StatusSafe, Icons.Default.CheckCircle)
                            ScanVerdict.CAUTION -> Pair(StatusWarning, Icons.Default.Info)
                            ScanVerdict.SUSPICIOUS -> Pair(StatusWarning, Icons.Default.Warning)
                            ScanVerdict.THREAT_DETECTED -> Pair(StatusThreat, Icons.Default.Dangerous)
                            ScanVerdict.UNSUPPORTED -> Pair(TextSecondary, Icons.Default.Info)
                            ScanVerdict.SCAN_ERROR -> Pair(StatusThreat, Icons.Default.Error)
                        }

                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .background(BgCard)
                                .border(1.dp, BorderSubtle, RoundedCornerShape(10.dp))
                                .padding(12.dp)
                        ) {
                            Column {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        modifier = Modifier.weight(1f).padding(end = 8.dp)
                                    ) {
                                        Icon(vIcon, contentDescription = scan.verdict.name, tint = vColor, modifier = Modifier.size(16.dp))
                                        Spacer(modifier = Modifier.width(6.dp))
                                        Text(scan.fileName, color = TextPrimary, fontSize = 13.sp, maxLines = 1)
                                    }
                                    Text(scan.verdict.name, color = vColor, fontSize = 11.sp)
                                }
                                Spacer(modifier = Modifier.height(4.dp))
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Text(dateFormat.format(Date(scan.timestamp)), color = TextSecondary, fontSize = 10.sp)
                                    Text(formatHumanFileSize(scan.fileSize), color = TextSecondary, fontSize = 10.sp)
                                }
                            }
                        }
                    }
                }
            }
        }

        // UPD-20: Clear History confirmation dialog
        if (showClearConfirm) {
            AlertDialog(
                onDismissRequest = { showClearConfirm = false },
                containerColor = BgCard,
                titleContentColor = GoldAccent,
                textContentColor = TextPrimary,
                title = { Text("Clear Scan History?", fontSize = 16.sp) },
                text = {
                    Text(
                        "This permanently removes all recorded scan sessions and file scan logs from this device.",
                        fontSize = 13.sp,
                        color = TextSecondary
                    )
                },
                confirmButton = {
                    Button(
                        onClick = {
                            showClearConfirm = false
                            onClearHistoryClick()
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = StatusDanger, contentColor = TextPrimary)
                    ) {
                        Text("Clear All", fontSize = 12.sp)
                    }
                },
                dismissButton = {
                    TextButton(onClick = { showClearConfirm = false }) {
                        Text("Cancel", color = TextSecondary, fontSize = 12.sp)
                    }
                }
            )
        }
    }
}
