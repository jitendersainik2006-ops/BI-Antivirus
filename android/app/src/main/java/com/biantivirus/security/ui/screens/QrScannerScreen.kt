package com.biantivirus.security.ui.screens

import android.content.Intent
import android.net.Uri
import android.util.Size
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import com.biantivirus.security.core.PermissionState
import com.biantivirus.security.core.QrAnalysisReport
import com.biantivirus.security.core.QrThreatAnalyzer
import com.biantivirus.security.core.QrThreatVerdict
import com.biantivirus.security.ui.theme.*
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import java.util.concurrent.Executors

@Composable
fun QrScannerScreen(
    cameraState: PermissionState,
    analyzer: QrThreatAnalyzer,
    onRequestCameraPermission: () -> Unit,
    onOpenSettings: () -> Unit,
    onBackClick: () -> Unit
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val scrollState = rememberScrollState()

    var scannerActive by remember { mutableStateOf(false) }
    var lastReport by remember { mutableStateOf<QrAnalysisReport?>(null) }
    var cameraError by remember { mutableStateOf<String?>(null) }

    // Ensure camera is stopped if permission is revoked
    LaunchedEffect(cameraState) {
        if (cameraState != PermissionState.GRANTED) {
            scannerActive = false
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
                .verticalScroll(scrollState)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                IconButton(onClick = {
                    scannerActive = false
                    onBackClick()
                }) {
                    Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Close", tint = GoldAccent)
                }
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = "QR Code Security Scanner",
                    color = TextPrimary,
                    fontSize = 18.sp,
                    fontWeight = FontWeight.Bold
                )
            }

            Spacer(modifier = Modifier.height(12.dp))

            // Camera Privacy Notice Card
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(BgCard)
                    .border(1.dp, BorderSubtle, RoundedCornerShape(12.dp))
                    .padding(14.dp)
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Default.QrCodeScanner, contentDescription = null, tint = GoldAccent)
                    Spacer(modifier = Modifier.width(12.dp))
                    Column {
                        Text("On-Device QR Link Inspection", color = GoldAccent, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                        Text(
                            "Camera activates only when you tap Start Scanner, decodes QR payloads in memory without saving photos, and releases immediately when stopped.",
                            color = TextSecondary,
                            fontSize = 12.sp
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.height(14.dp))

            when (cameraState) {
                PermissionState.PERMANENTLY_DENIED -> {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(BgCard)
                            .border(1.dp, StatusDanger, RoundedCornerShape(12.dp))
                            .padding(16.dp)
                    ) {
                        Column {
                            Text("Camera Permission Permanently Denied", color = StatusDanger, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                            Spacer(modifier = Modifier.height(6.dp))
                            Text(
                                "BI Antivirus cannot open the QR scanner until Camera permission is enabled in Android Settings.",
                                color = TextSecondary,
                                fontSize = 12.sp
                            )
                            Spacer(modifier = Modifier.height(12.dp))
                            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                Button(
                                    onClick = onOpenSettings,
                                    colors = ButtonDefaults.buttonColors(containerColor = GoldAccent, contentColor = BgDarkest)
                                ) { Text("Open Android Settings", fontWeight = FontWeight.Bold) }
                                OutlinedButton(onClick = onBackClick) {
                                    Text("Close", color = TextSecondary)
                                }
                            }
                        }
                    }
                }
                PermissionState.DENIED -> {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(BgCard)
                            .border(1.dp, GoldAccent, RoundedCornerShape(12.dp))
                            .padding(16.dp)
                    ) {
                        Column {
                            Text("Camera Access Required for QR Scanning", color = GoldAccent, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                            Spacer(modifier = Modifier.height(6.dp))
                            Text(
                                "Allow Camera access to inspect QR code URLs for phishing and malicious redirects before opening them. Choosing Not Now keeps all other antivirus features working.",
                                color = TextSecondary,
                                fontSize = 12.sp
                            )
                            Spacer(modifier = Modifier.height(12.dp))
                            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                Button(
                                    onClick = onRequestCameraPermission,
                                    colors = ButtonDefaults.buttonColors(containerColor = GoldAccent, contentColor = BgDarkest)
                                ) { Text("Allow Camera", fontWeight = FontWeight.Bold) }
                                OutlinedButton(onClick = onBackClick) {
                                    Text("Not Now", color = TextSecondary)
                                }
                            }
                        }
                    }
                }
                else -> {
                    // Camera Preview when explicitly started
                    if (scannerActive) {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(260.dp)
                                .clip(RoundedCornerShape(14.dp))
                                .border(2.dp, GoldAccent, RoundedCornerShape(14.dp))
                        ) {
                            CameraQrPreview(
                                onQrDecoded = { payload ->
                                    scannerActive = false
                                    lastReport = analyzer.analyzePayload(payload)
                                },
                                onCameraError = { err ->
                                    cameraError = err
                                    scannerActive = false
                                }
                            )
                        }
                        Spacer(modifier = Modifier.height(12.dp))
                    }

                    if (cameraError != null) {
                        Text(
                            text = "Camera unavailable: $cameraError",
                            color = StatusDanger,
                            fontSize = 12.sp
                        )
                        Spacer(modifier = Modifier.height(8.dp))
                    }

                    // Explicit User Controls: Start Scanner / Stop Scanner / Scan Again / Close
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        if (!scannerActive) {
                            Button(
                                onClick = {
                                    cameraError = null
                                    lastReport = null
                                    scannerActive = true
                                },
                                modifier = Modifier.weight(1f),
                                colors = ButtonDefaults.buttonColors(containerColor = GoldAccent, contentColor = BgDarkest)
                            ) {
                                Text(if (lastReport == null) "Start Scanner" else "Scan Again", fontWeight = FontWeight.Bold)
                            }
                        } else {
                            Button(
                                onClick = { scannerActive = false },
                                modifier = Modifier.weight(1f),
                                colors = ButtonDefaults.buttonColors(containerColor = StatusDanger, contentColor = TextPrimary)
                            ) {
                                Text("Stop Scanner", fontWeight = FontWeight.Bold)
                            }
                        }
                        OutlinedButton(
                            onClick = {
                                scannerActive = false
                                onBackClick()
                            },
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("Close", color = TextSecondary)
                        }
                    }
                }
            }

            // QR Analysis Result Card
            lastReport?.let { report ->
                Spacer(modifier = Modifier.height(16.dp))
                val verdictColor = when (report.verdict) {
                    QrThreatVerdict.SAFE -> StatusSafe
                    QrThreatVerdict.UNKNOWN -> GoldAccent
                    QrThreatVerdict.SUSPICIOUS -> StatusWarning
                    QrThreatVerdict.MALICIOUS -> StatusDanger
                }
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(BgCard)
                        .border(1.5.dp, verdictColor, RoundedCornerShape(12.dp))
                        .padding(16.dp)
                ) {
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text("Verdict: ${report.verdict.name}", color = verdictColor, fontSize = 16.sp, fontWeight = FontWeight.Bold)
                            Text("Risk: ${report.riskScore}/100", color = verdictColor, fontSize = 12.sp)
                        }
                        Text("Type: ${report.contentType}", color = TextMuted, fontSize = 12.sp)
                        Text("Original Content: ${report.rawContent}", color = TextPrimary, fontSize = 12.sp)
                        if (report.destinationUrl != null) {
                            Text("Destination URL: ${report.destinationUrl}", color = GoldAccent, fontSize = 12.sp)
                        }
                        Text("Reason: ${report.threatReason}", color = TextSecondary, fontSize = 12.sp)
                        Text("Evidence:", color = TextPrimary, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                        report.evidence.forEach { ev ->
                            Text("• $ev", color = TextSecondary, fontSize = 11.sp)
                        }
                        Text("Recommended Action: ${report.recommendedAction}", color = verdictColor, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)

                        if (report.destinationUrl != null &&
                            (report.verdict == QrThreatVerdict.SAFE || report.verdict == QrThreatVerdict.UNKNOWN)
                        ) {
                            Spacer(modifier = Modifier.height(6.dp))
                            OutlinedButton(onClick = {
                                try {
                                    context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(report.destinationUrl)))
                                } catch (_: Exception) {
                                }
                            }) {
                                Text("Open Link Manually", color = GoldAccent, fontSize = 12.sp)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun CameraQrPreview(
    onQrDecoded: (String) -> Unit,
    onCameraError: (String) -> Unit
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val cameraExecutor = remember { Executors.newSingleThreadExecutor() }
    val previewView = remember { PreviewView(context) }

    DisposableEffect(lifecycleOwner) {
        val cameraProviderFuture = ProcessCameraProvider.getInstance(context)
        val mainExecutor = ContextCompat.getMainExecutor(context)
        var boundProvider: ProcessCameraProvider? = null

        cameraProviderFuture.addListener({
            try {
                val cameraProvider = cameraProviderFuture.get()
                boundProvider = cameraProvider
                val preview = Preview.Builder().build().also {
                    it.setSurfaceProvider(previewView.surfaceProvider)
                }
                val reader = MultiFormatReader().apply {
                    setHints(mapOf(DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE)))
                }
                var handled = false
                @Suppress("DEPRECATION")
                val analysis = ImageAnalysis.Builder()
                    .setTargetResolution(Size(1280, 720))
                    .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                    .build()
                    .also { imageAnalysis ->
                        imageAnalysis.setAnalyzer(cameraExecutor) { imageProxy ->
                            if (!handled) {
                                val decoded = decodeQrFromProxy(imageProxy, reader)
                                if (decoded != null) {
                                    handled = true
                                    mainExecutor.execute { onQrDecoded(decoded) }
                                }
                            }
                            imageProxy.close()
                        }
                    }

                cameraProvider.unbindAll()
                cameraProvider.bindToLifecycle(
                    lifecycleOwner,
                    CameraSelector.DEFAULT_BACK_CAMERA,
                    preview,
                    analysis
                )
            } catch (e: Exception) {
                onCameraError(e.message ?: "Unable to initialize camera")
            }
        }, mainExecutor)

        onDispose {
            try {
                boundProvider?.unbindAll()
            } catch (_: Exception) {
            }
            cameraExecutor.shutdown()
        }
    }

    AndroidView(
        factory = { previewView },
        modifier = Modifier.fillMaxSize()
    )
}

private fun decodeQrFromProxy(imageProxy: ImageProxy, reader: MultiFormatReader): String? {
    return try {
        val plane = imageProxy.planes.firstOrNull() ?: return null
        val crop = imageProxy.cropRect
        val data = copyLumaPlane(
            buffer = plane.buffer,
            imageWidth = imageProxy.width,
            imageHeight = imageProxy.height,
            rowStride = plane.rowStride,
            pixelStride = plane.pixelStride,
            cropLeft = crop.left,
            cropTop = crop.top,
            cropWidth = crop.width(),
            cropHeight = crop.height()
        ) ?: return null
        val source = PlanarYUVLuminanceSource(
            data,
            crop.width(),
            crop.height(),
            0,
            0,
            crop.width(),
            crop.height(),
            false
        )
        val bitmap = BinaryBitmap(HybridBinarizer(source))
        reader.decodeWithState(bitmap)?.text
    } catch (_: Exception) {
        null
    } finally {
        reader.reset()
    }
}
