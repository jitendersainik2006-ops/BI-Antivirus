package com.biantivirus.security.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material.icons.filled.WifiLock
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.biantivirus.security.core.NetworkSecurityLevel
import com.biantivirus.security.core.WifiSecurityAuditor
import com.biantivirus.security.ui.theme.*

@Composable
fun WifiSecurityScreen(
    auditor: WifiSecurityAuditor,
    onBackClick: () -> Unit
) {
    var report by remember { mutableStateOf(auditor.auditCurrentNetwork()) }
    val scrollState = rememberScrollState()

    val statusColor = when (report.securityLevel) {
        NetworkSecurityLevel.SECURE -> StatusSafe
        NetworkSecurityLevel.CAUTION -> GoldAccent
        NetworkSecurityLevel.WARNING -> StatusThreat
        NetworkSecurityLevel.OFFLINE -> TextSecondary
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
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    IconButton(onClick = onBackClick) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back", tint = GoldAccent)
                    }
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = "Wi-Fi & Network Security",
                        color = TextPrimary,
                        fontSize = 18.sp,
                        style = MaterialTheme.typography.titleMedium
                    )
                }
                IconButton(onClick = { report = auditor.auditCurrentNetwork() }) {
                    Icon(Icons.Default.Refresh, contentDescription = "Refresh Network Audit", tint = GoldAccent)
                }
            }

            Spacer(modifier = Modifier.height(14.dp))

            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(BgCard)
                    .border(1.dp, statusColor, RoundedCornerShape(12.dp))
                    .padding(16.dp)
            ) {
                Column {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = if (report.isOpenNetwork) Icons.Default.Wifi else Icons.Default.WifiLock,
                            contentDescription = null,
                            tint = statusColor,
                            modifier = Modifier.size(28.dp)
                        )
                        Spacer(modifier = Modifier.width(12.dp))
                        Column {
                            Text(
                                text = "NETWORK STATUS: ${report.securityLevel.name}",
                                color = statusColor,
                                fontSize = 14.sp,
                                style = MaterialTheme.typography.titleSmall
                            )
                            Text(
                                text = "Transport: ${report.transportType}",
                                color = TextSecondary,
                                fontSize = 12.sp
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(12.dp))
                    HorizontalDivider(color = BorderSubtle)
                    Spacer(modifier = Modifier.height(10.dp))

                    Text("Wi-Fi Encryption: ${report.encryptionType}", color = TextPrimary, fontSize = 12.sp)
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "Private DNS (DoT): ${
                            when (report.isPrivateDnsActive) {
                                true -> "Active (${report.privateDnsServer ?: "Automatic"})"
                                false -> "Off"
                                null -> "Unavailable"
                            }
                        }",
                        color = TextPrimary,
                        fontSize = 12.sp
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "DNS Resolvers: ${if (report.dnsServers.isEmpty()) "None" else report.dnsServers.joinToString(", ")}",
                        color = TextSecondary,
                        fontSize = 12.sp
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "Default Gateway: ${report.gatewayIp ?: "Unavailable"}",
                        color = TextSecondary,
                        fontSize = 12.sp
                    )
                }
            }

            Spacer(modifier = Modifier.height(14.dp))

            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(BgCard)
                    .border(1.dp, BorderSubtle, RoundedCornerShape(12.dp))
                    .padding(16.dp)
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("SECURITY FINDINGS", color = GoldAccent, fontSize = 12.sp, style = MaterialTheme.typography.labelMedium)
                    report.findings.forEach { finding ->
                        Text("• $finding", color = TextPrimary, fontSize = 12.sp)
                    }
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(report.unsupportedChecksNote, color = TextMuted, fontSize = 11.sp)
                }
            }
        }
    }
}
