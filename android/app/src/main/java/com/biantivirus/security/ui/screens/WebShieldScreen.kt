package com.biantivirus.security.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.biantivirus.security.core.WebReputationAuditor
import com.biantivirus.security.core.WebReputationResult
import com.biantivirus.security.core.WebVerdict
import com.biantivirus.security.ui.theme.*

@Composable
fun WebShieldScreen(
    auditor: WebReputationAuditor,
    vpnRunning: Boolean = false,
    vpnBlockedCount: Int = 0,
    vpnLastBlockedDomain: String? = null,
    onToggleLocalVpn: () -> Unit = {},
    onOpenQrScanner: () -> Unit = {},
    onBackClick: () -> Unit
) {
    var inputUrl by remember { mutableStateOf("") }
    var result by remember { mutableStateOf<WebReputationResult?>(null) }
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
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                IconButton(onClick = onBackClick) {
                    Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back", tint = GoldAccent)
                }
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = "Web & Scam Protection",
                    color = TextPrimary,
                    fontSize = 18.sp,
                    style = MaterialTheme.typography.titleMedium
                )
            }

            Spacer(modifier = Modifier.height(14.dp))

            // Optional Local DNS-Only VPN Web Protection Card
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(BgCard)
                    .border(1.dp, if (vpnRunning) StatusSafe else BorderSubtle, RoundedCornerShape(12.dp))
                    .padding(16.dp)
            ) {
                Column {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "Optional Local DNS Web Shield (VPN)",
                            color = GoldAccent,
                            fontSize = 14.sp,
                            style = MaterialTheme.typography.titleSmall
                        )
                        Text(
                            text = if (vpnRunning) "ACTIVE" else "OFF",
                            color = if (vpnRunning) StatusSafe else TextMuted,
                            fontSize = 12.sp
                        )
                    }
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = "Uses Android's local VpnService to filter only DNS domain queries on your device (10.0.0.2/32). Never routes traffic through external servers and never inspects passwords or message contents.",
                        color = TextSecondary,
                        fontSize = 12.sp
                    )
                    if (vpnRunning || vpnBlockedCount > 0) {
                        Spacer(modifier = Modifier.height(6.dp))
                        Text(
                            text = "Blocked malicious queries: $vpnBlockedCount" + (vpnLastBlockedDomain?.let { " (Last: $it)" } ?: ""),
                            color = GoldAccent,
                            fontSize = 11.sp
                        )
                    }
                    Spacer(modifier = Modifier.height(10.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Button(
                            onClick = onToggleLocalVpn,
                            colors = ButtonDefaults.buttonColors(
                                containerColor = if (vpnRunning) StatusDanger else GoldAccent,
                                contentColor = if (vpnRunning) TextPrimary else BgDarkest
                            ),
                            shape = RoundedCornerShape(8.dp)
                        ) {
                            Text(if (vpnRunning) "Disconnect VPN" else "Enable Local DNS Shield", fontSize = 12.sp)
                        }
                        OutlinedButton(
                            onClick = onOpenQrScanner,
                            shape = RoundedCornerShape(8.dp)
                        ) {
                            Text("QR Link Scanner", color = GoldAccent, fontSize = 12.sp)
                        }
                    }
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
                Column {
                    Text(
                        text = "On-Demand Link & Phishing Checker",
                        color = GoldAccent,
                        fontSize = 14.sp,
                        style = MaterialTheme.typography.titleSmall
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "Paste any suspicious website URL, SMS link, or payment domain to inspect it locally for phishing, homograph impersonation, and scam indicators without sending browsing data externally.",
                        color = TextSecondary,
                        fontSize = 12.sp
                    )
                    Spacer(modifier = Modifier.height(12.dp))

                    OutlinedTextField(
                        value = inputUrl,
                        onValueChange = { inputUrl = it },
                        label = { Text("Enter URL or domain (e.g. https://example.com)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = GoldAccent,
                            unfocusedBorderColor = BorderSubtle,
                            focusedTextColor = TextPrimary,
                            unfocusedTextColor = TextPrimary
                        )
                    )

                    Spacer(modifier = Modifier.height(12.dp))

                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Button(
                            onClick = {
                                if (inputUrl.isNotBlank()) {
                                    result = auditor.auditUrl(inputUrl)
                                }
                            },
                            enabled = inputUrl.isNotBlank(),
                            colors = ButtonDefaults.buttonColors(containerColor = GoldAccent, contentColor = BgDarkest),
                            shape = RoundedCornerShape(8.dp)
                        ) {
                            Icon(Icons.Default.Language, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Check Link Safety", fontSize = 13.sp)
                        }

                        OutlinedButton(
                            onClick = {
                                inputUrl = ""
                                result = null
                            },
                            shape = RoundedCornerShape(8.dp)
                        ) {
                            Text("Clear", color = TextSecondary, fontSize = 13.sp)
                        }
                    }
                }
            }

            result?.let { res ->
                Spacer(modifier = Modifier.height(16.dp))
                val verdictColor = when (res.verdict) {
                    WebVerdict.SAFE -> StatusSafe
                    WebVerdict.SUSPICIOUS -> GoldAccent
                    WebVerdict.PHISHING, WebVerdict.MALICIOUS -> StatusDanger
                    WebVerdict.UNKNOWN -> TextSecondary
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
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                imageVector = if (res.verdict == WebVerdict.SAFE) Icons.Default.Shield else Icons.Default.Warning,
                                contentDescription = null,
                                tint = verdictColor
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(
                                text = "Verdict: ${res.verdict.name} (Risk Score: ${res.riskScore}/100)",
                                color = verdictColor,
                                fontSize = 15.sp,
                                style = MaterialTheme.typography.titleSmall
                            )
                        }
                        Spacer(modifier = Modifier.height(6.dp))
                        Text("Domain: ${res.domain}", color = TextPrimary, fontSize = 12.sp)
                        Spacer(modifier = Modifier.height(8.dp))
                        if (res.reasons.isEmpty()) {
                            Text("No phishing, suspicious TLD, or homograph indicators detected.", color = TextSecondary, fontSize = 12.sp)
                        } else {
                            res.reasons.forEach { r ->
                                Text("• $r", color = TextSecondary, fontSize = 12.sp)
                            }
                        }
                        Spacer(modifier = Modifier.height(10.dp))
                        val actionHint = when (res.verdict) {
                            WebVerdict.SAFE -> "Recommended Action: No offline indicators found (unlisted URLs are not guaranteed safe)."
                            WebVerdict.SUSPICIOUS -> "Recommended Action: Avoid entering passwords or payment details on this domain."
                            WebVerdict.PHISHING, WebVerdict.MALICIOUS -> "Recommended Action: Do NOT open this link or enter credentials. Delete the message immediately."
                            WebVerdict.UNKNOWN -> "Recommended Action: URL could not be parsed or verified offline; proceed with caution."
                        }
                        Text(actionHint, color = GoldAccent, fontSize = 12.sp)
                    }
                }
            }
        }
    }
}
