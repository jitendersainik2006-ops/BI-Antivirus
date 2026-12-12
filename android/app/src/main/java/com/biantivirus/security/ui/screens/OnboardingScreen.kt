package com.biantivirus.security.ui.screens

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Shield
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.biantivirus.security.R
import com.biantivirus.security.ui.theme.*

@Composable
fun OnboardingScreen(
    onActivateProtection: () -> Unit,
    notificationPermissionGranted: Boolean = true,
    cameraPermissionStatus: String = "Requested only when QR scanning starts",
    showNotificationPrompt: Boolean = false,
    onAllowNotificationsClick: () -> Unit = {}
) {
    val scrollState = rememberScrollState()
    var revealed by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) { revealed = true }
    val crestScale by animateFloatAsState(targetValue = if (revealed) 1f else 0.72f, animationSpec = tween(550), label = "crestScale")
    val crestAlpha by animateFloatAsState(targetValue = if (revealed) 1f else 0f, animationSpec = tween(550), label = "crestAlpha")

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(BgDarkest)
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .widthIn(max = 720.dp)
                .align(Alignment.TopCenter)
                .padding(24.dp)
                .verticalScroll(scrollState),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.SpaceBetween
        ) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            modifier = Modifier.fillMaxWidth()
        ) {
            Spacer(modifier = Modifier.height(24.dp))

            // Brand Crest Icon - Official Black Intel Eagle Emblem with Opening Animation
            Box(
                modifier = Modifier
                    .size(96.dp)
                    .scale(crestScale)
                    .alpha(crestAlpha)
                    .clip(RoundedCornerShape(24.dp))
                    .background(BgCard)
                    .border(2.dp, GoldAccent, RoundedCornerShape(24.dp))
                    .padding(8.dp),
                contentAlignment = Alignment.Center
            ) {
                Image(
                    painter = painterResource(id = R.drawable.ic_black_intel_emblem),
                    contentDescription = "Black Intel Eagle Emblem",
                    modifier = Modifier.fillMaxSize()
                )
            }

            Spacer(modifier = Modifier.height(20.dp))

            Text(
                text = "BI ANTIVIRUS",
                color = GoldAccent,
                fontSize = 24.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = 1.sp
            )

            Text(
                text = "BLACK INTEL CYBER DEFENSE",
                color = TextSecondary,
                fontSize = 11.sp,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = 1.5.sp
            )

            Spacer(modifier = Modifier.height(24.dp))

            Text(
                text = "Simple, Sovereign Mobile Security",
                color = TextPrimary,
                fontSize = 18.sp,
                fontWeight = FontWeight.SemiBold,
                textAlign = TextAlign.Center
            )

            Spacer(modifier = Modifier.height(8.dp))

            Text(
                text = "Next-generation endpoint protection engineered to guard your Android device against malware, phishing, and spyware with zero tracking.",
                color = TextSecondary,
                fontSize = 13.sp,
                textAlign = TextAlign.Center,
                lineHeight = 18.sp
            )

            Spacer(modifier = Modifier.height(28.dp))

            // Feature Highlights
            OnboardingFeatureCard(
                icon = Icons.Default.Security,
                title = "Private On-Device Inspection",
                description = "All hash matching and entropy analysis run locally on your phone. No files leave your device."
            )

            Spacer(modifier = Modifier.height(12.dp))

            OnboardingFeatureCard(
                icon = Icons.Default.Lock,
                title = "Authenticated Threat Vault",
                description = "Malicious or suspicious files are neutralized with military-grade AES-256-GCM encryption."
            )

            Spacer(modifier = Modifier.height(12.dp))

            OnboardingFeatureCard(
                icon = Icons.Default.CheckCircle,
                title = "Zero Invasive Permissions",
                description = "Uses Android's Storage Access Framework. The app only accesses documents you explicitly select."
            )

            Spacer(modifier = Modifier.height(12.dp))

            OnboardingFeatureCard(
                icon = Icons.Default.Shield,
                title = "Transparent Permission Controls",
                description = if (showNotificationPrompt) {
                    "Camera, app discovery, file selection, and Web Shield access are requested only when you use those features. Scan notifications are optional below or anytime in Settings."
                } else {
                    "Camera, app discovery, file selection, and Web Shield access are requested only when you use those features. No runtime notification prompt is required on this Android version."
                }
            )

            Spacer(modifier = Modifier.height(18.dp))
            Text(
                text = "PERMISSION OVERVIEW",
                color = GoldAccent,
                fontSize = 13.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = 1.sp,
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(modifier = Modifier.height(8.dp))
            PermissionSetupRow("Camera", "QR scanner only", cameraPermissionStatus)
            PermissionSetupRow("Photos & files", "Android picker; selected items only", "Available when you choose a file")
            PermissionSetupRow("Installed apps", "App security scan", "Used only when you start an app scan")
            PermissionSetupRow("Web Protection", "Optional local VPN filter", "Android consent shown when enabled")
            PermissionSetupRow("Notifications", "Manual scan progress", if (notificationPermissionGranted) "Allowed or not required" else "Optional; choose below or later in Settings")
        }

        Spacer(modifier = Modifier.height(24.dp))

        if (showNotificationPrompt && !notificationPermissionGranted) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(BgCard)
                    .border(1.dp, GoldAccent, RoundedCornerShape(12.dp))
                    .padding(14.dp)
            ) {
                Column {
                    Text(
                        text = "Optional Permission: Scan Notifications",
                        color = GoldAccent,
                        fontSize = 14.sp,
                        fontWeight = FontWeight.Bold
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "Used only to show progress alerts when you manually run a scan. You can choose Not Now and still use all scanning features.",
                        color = TextSecondary,
                        fontSize = 12.sp
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Button(
                            onClick = onAllowNotificationsClick,
                            colors = ButtonDefaults.buttonColors(containerColor = GoldAccent, contentColor = BgDarkest),
                            shape = RoundedCornerShape(8.dp)
                        ) { Text("Allow", fontSize = 12.sp, fontWeight = FontWeight.Bold) }
                        OutlinedButton(
                            onClick = onActivateProtection,
                            shape = RoundedCornerShape(8.dp)
                        ) { Text("Not Now", color = TextSecondary, fontSize = 12.sp) }
                    }
                }
            }
            Spacer(modifier = Modifier.height(14.dp))
        }

        // Activation Button
        Button(
            onClick = onActivateProtection,
            modifier = Modifier
                .fillMaxWidth()
                .height(54.dp),
            colors = ButtonDefaults.buttonColors(containerColor = GoldAccent),
            shape = RoundedCornerShape(12.dp)
        ) {
            Text(
                text = "Activate Protection 🚀",
                color = BgDarkest,
                fontSize = 16.sp,
                fontWeight = FontWeight.Bold
            )
        }

        Spacer(modifier = Modifier.height(16.dp))
    }
}
}

@Composable
private fun PermissionSetupRow(title: String, purpose: String, status: String) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp)
            .clip(RoundedCornerShape(10.dp))
            .background(BgCard)
            .border(1.dp, BorderSubtle, RoundedCornerShape(10.dp))
            .padding(horizontal = 12.dp, vertical = 10.dp)
    ) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            Text(title, color = TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
            Text(status, color = GoldAccent, fontSize = 10.sp, textAlign = TextAlign.End, modifier = Modifier.widthIn(max = 190.dp))
        }
        Text(purpose, color = TextSecondary, fontSize = 11.sp)
    }
}

@Composable
private fun OnboardingFeatureCard(
    icon: ImageVector,
    title: String,
    description: String
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(BgCard)
            .border(1.dp, BorderSubtle, RoundedCornerShape(12.dp))
            .padding(16.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            modifier = Modifier
                .size(40.dp)
                .clip(RoundedCornerShape(10.dp))
                .background(BgCardHover),
            contentAlignment = Alignment.Center
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = GoldAccent,
                modifier = Modifier.size(22.dp)
            )
        }

        Spacer(modifier = Modifier.width(14.dp))

        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                color = TextPrimary,
                fontSize = 14.sp,
                fontWeight = FontWeight.SemiBold
            )
            Spacer(modifier = Modifier.height(2.dp))
            Text(
                text = description,
                color = TextSecondary,
                fontSize = 12.sp,
                lineHeight = 16.sp
            )
        }
    }
}
