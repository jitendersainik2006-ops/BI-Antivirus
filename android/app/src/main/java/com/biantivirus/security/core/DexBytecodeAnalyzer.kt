package com.biantivirus.security.core

import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.dexbacked.DexBackedDexFile
import org.jf.dexlib2.iface.instruction.ReferenceInstruction
import org.jf.dexlib2.iface.reference.MethodReference
import org.jf.dexlib2.iface.reference.StringReference
import java.io.ByteArrayInputStream
import java.io.File
import java.util.zip.ZipFile
import java.util.zip.ZipInputStream

data class DexAnalysisResult(
    val dexFound: Boolean,
    val dexFilesAnalyzed: List<String> = emptyList(),
    val classCount: Int = 0,
    val methodCount: Int = 0,
    val indicators: List<String> = emptyList(),
    val apiCombinations: List<String> = emptyList(),
    val evidence: List<String> = emptyList(),
    val riskScore: Int = 0,
    val error: String? = null
)

/**
 * On-Device Multi-DEX Dalvik Bytecode Static Analyzer powered by dexlib2.
 * Safely disassembles ALL classes*.dex files inside APK/DEX files in a bounded
 * single-pass without executing any untrusted code.
 */
object DexBytecodeAnalyzer {

    private const val MAX_SINGLE_DEX_BYTES = 20 * 1024 * 1024
    private const val MAX_TOTAL_DEX_BYTES = 40 * 1024 * 1024
    private const val MAX_DEX_FILES = 16
    private val DEX_NAME_REGEX = Regex("""^classes\d*\.dex$""", RegexOption.IGNORE_CASE)
    private val RAW_IP_URL_REGEX = Regex("""https?://(?!127\.0\.0\.1\b|0\.0\.0\.0\b|10\.0\.2\.2\b|169\.254\.)\d{1,3}(?:\.\d{1,3}){3}[:/]""")

    // Standard Android/Kotlin/GMS/Networking SDK prefixes whose legitimate reflection, WebView,
    // or root-check patterns must not inflate heuristic threat scores for banking/Play apps.
    private val BENIGN_SDK_PREFIXES = listOf(
        "Landroidx/", "Lkotlin/", "Lkotlinx/", "Landroid/support/",
        "Lcom/google/android/gms/", "Lcom/google/android/play/",
        "Lcom/google/firebase/", "Lcom/google/gson/", "Lcom/google/protobuf/",
        "Lokhttp3/", "Lokio/", "Lretrofit2/", "Lcom/squareup/",
        "Lio/reactivex/", "Lorg/apache/", "Lorg/json/"
    )

    private fun isStandardSdkClass(classDescriptor: String): Boolean {
        return BENIGN_SDK_PREFIXES.any { classDescriptor.startsWith(it) }
    }

    fun analyzeApkOrDexStream(fileName: String, rawBytes: ByteArray): DexAnalysisResult {
        val lower = fileName.lowercase()
        if (!lower.endsWith(".apk") && !lower.endsWith(".dex")) {
            return DexAnalysisResult(dexFound = false)
        }
        return try {
            if (lower.endsWith(".dex")) {
                if (rawBytes.size > MAX_SINGLE_DEX_BYTES) {
                    return DexAnalysisResult(dexFound = false, error = "DEX exceeds 20MB analysis cap")
                }
                analyzeMultipleDexBuffers(listOf(fileName to rawBytes))
            } else {
                val dexBuffers = mutableListOf<Pair<String, ByteArray>>()
                var totalBytes = 0
                ZipInputStream(ByteArrayInputStream(rawBytes)).use { zis ->
                    var entry = zis.nextEntry
                    while (entry != null && dexBuffers.size < MAX_DEX_FILES && totalBytes < MAX_TOTAL_DEX_BYTES) {
                        val entryBase = entry.name.substringAfterLast('/')
                        if (!entry.isDirectory && DEX_NAME_REGEX.matches(entryBase)) {
                            val dexBytes = CertificateInspector.readStreamBounded(zis, MAX_SINGLE_DEX_BYTES)
                            if (dexBytes.isNotEmpty()) {
                                totalBytes += dexBytes.size
                                dexBuffers.add(entry.name to dexBytes)
                            }
                        }
                        entry = zis.nextEntry
                    }
                }
                if (dexBuffers.isEmpty()) DexAnalysisResult(dexFound = false)
                else analyzeMultipleDexBuffers(dexBuffers)
            }
        } catch (e: Exception) {
            DexAnalysisResult(dexFound = false, error = e.localizedMessage)
        }
    }

    fun analyzeApkFile(apkFile: File): DexAnalysisResult {
        if (!apkFile.exists() || !apkFile.canRead() || apkFile.length() > 250L * 1024L * 1024L) {
            return DexAnalysisResult(dexFound = false)
        }
        return try {
            val dexBuffers = mutableListOf<Pair<String, ByteArray>>()
            var totalBytes = 0
            ZipFile(apkFile).use { zip ->
                val dexEntries = zip.entries().asSequence()
                    .filter { !it.isDirectory && DEX_NAME_REGEX.matches(it.name.substringAfterLast('/')) }
                    .sortedBy { entry ->
                        val numPart = entry.name.substringAfterLast('/').removePrefix("classes").removeSuffix(".dex")
                        if (numPart.isEmpty()) 1 else (numPart.toIntOrNull() ?: 999)
                    }
                    .toList()
                for (entry in dexEntries) {
                    if (dexBuffers.size >= MAX_DEX_FILES || totalBytes >= MAX_TOTAL_DEX_BYTES) break
                    val dexBytes = zip.getInputStream(entry).use { CertificateInspector.readStreamBounded(it, MAX_SINGLE_DEX_BYTES) }
                    if (dexBytes.isNotEmpty()) {
                        totalBytes += dexBytes.size
                        dexBuffers.add(entry.name to dexBytes)
                    }
                }
            }
            if (dexBuffers.isEmpty()) DexAnalysisResult(dexFound = false)
            else analyzeMultipleDexBuffers(dexBuffers)
        } catch (e: Exception) {
            DexAnalysisResult(dexFound = false, error = e.localizedMessage)
        }
    }

    fun analyzeDexBytes(dexBytes: ByteArray): DexAnalysisResult =
        analyzeMultipleDexBuffers(listOf("classes.dex" to dexBytes))

    fun analyzeMultipleDexBuffers(dexBuffers: List<Pair<String, ByteArray>>): DexAnalysisResult {
        val analyzedNames = mutableListOf<String>()
        val indicators = linkedSetOf<String>()
        val combinations = linkedSetOf<String>()
        val evidence = linkedSetOf<String>()
        var totalClasses = 0
        var totalMethods = 0
        var riskScore = 0
        var hasReflectionInvoke = false
        var hasClassForName = false
        var hasClipboardRead = false
        var hasSurveillanceCapture = false
        var hasBulkCipher = false

        var utilityApiScore = 0
        val MAX_UTILITY_API_SCORE = 15

        fun addUtilityScore(points: Int) {
            val allowed = (MAX_UTILITY_API_SCORE - utilityApiScore).coerceAtLeast(0)
            val added = minOf(points, allowed)
            utilityApiScore += added
            riskScore += added
        }

        for ((dexName, dexBytes) in dexBuffers) {
            if (dexBytes.size < 32) continue
            val dexFile = try {
                DexBackedDexFile.fromInputStream(Opcodes.getDefault(), ByteArrayInputStream(dexBytes))
            } catch (_: Exception) {
                continue
            }

            analyzedNames.add(dexName)
            val classes = dexFile.classes
            totalClasses += classes.size

            var inspectedClasses = 0
            for (cls in classes) {
                inspectedClasses++
                if (inspectedClasses > 4000) break
                val isSdkClass = isStandardSdkClass(cls.type)

                val superCls = cls.superclass ?: ""
                if (superCls == "Landroid/accessibilityservice/AccessibilityService;") {
                    if (indicators.add("DEX:ACCESSIBILITY_SERVICE_IMPL")) {
                        evidence.add("[$dexName] Implements Android AccessibilityService (${cls.type})")
                        riskScore += 10
                    }
                } else if (superCls == "Landroid/app/admin/DeviceAdminReceiver;") {
                    if (indicators.add("DEX:DEVICE_ADMIN_RECEIVER")) {
                        evidence.add("[$dexName] Implements DeviceAdminReceiver (${cls.type})")
                        riskScore += 10
                    }
                }

                for (method in cls.methods) {
                    totalMethods++
                    val impl = method.implementation ?: continue
                    for (instr in impl.instructions) {
                        if (instr is ReferenceInstruction) {
                            when (val ref = instr.reference) {
                                is MethodReference -> {
                                    val target = "${ref.definingClass}->${ref.name}"
                                    when {
                                        !isSdkClass && (target.startsWith("Ldalvik/system/DexClassLoader;") ||
                                            target.startsWith("Ldalvik/system/InMemoryDexClassLoader;")) -> {
                                            if (indicators.add("DEX:DYNAMIC_CODE_LOADER")) {
                                                evidence.add("[$dexName] Calls dynamic DEX loader: $target")
                                                riskScore += 10
                                            }
                                        }
                                        !isSdkClass && (target == "Ljava/lang/Runtime;->exec" ||
                                            target.startsWith("Ljava/lang/ProcessBuilder;->start")) -> {
                                            if (indicators.add("DEX:RUNTIME_SHELL_EXEC")) {
                                                evidence.add("[$dexName] Invokes shell execution: $target")
                                                riskScore += 10
                                            }
                                        }
                                        target.startsWith("Landroid/telephony/SmsManager;->send") -> {
                                            if (indicators.add("DEX:SILENT_SMS_SEND")) {
                                                evidence.add("[$dexName] Invokes SmsManager SMS sending API ($target)")
                                                riskScore += 20
                                            }
                                        }
                                        target == "Landroid/app/admin/DevicePolicyManager;->wipeData" ||
                                            target == "Landroid/app/admin/DevicePolicyManager;->lockNow" -> {
                                            if (indicators.add("DEX:DEVICE_ADMIN_CONTROL")) {
                                                evidence.add("[$dexName] Invokes sensitive DevicePolicyManager API: $target")
                                                riskScore += 15
                                            }
                                        }
                                        !isSdkClass && target == "Ljava/lang/Class;->forName" -> hasClassForName = true
                                        !isSdkClass && target == "Ljava/lang/reflect/Method;->invoke" -> hasReflectionInvoke = true
                                        !isSdkClass && target.startsWith("Landroid/content/ClipboardManager;->getPrimaryClip") -> {
                                            hasClipboardRead = true
                                            if (indicators.add("DEX:CLIPBOARD_MONITOR")) {
                                                evidence.add("[$dexName] Reads system clipboard via ClipboardManager")
                                                addUtilityScore(5)
                                            }
                                        }
                                        !isSdkClass && (target.startsWith("Landroid/media/MediaRecorder;->start") ||
                                            target.startsWith("Landroid/hardware/Camera;->open")) -> {
                                            hasSurveillanceCapture = true
                                            if (indicators.add("DEX:AUDIO_CAMERA_CAPTURE")) {
                                                evidence.add("[$dexName] Invokes audio/camera capture ($target)")
                                                addUtilityScore(5)
                                            }
                                        }
                                        !isSdkClass && target.startsWith("Landroid/webkit/WebView;->addJavascriptInterface") -> {
                                            if (indicators.add("DEX:WEBVIEW_JS_BRIDGE")) {
                                                evidence.add("[$dexName] Exposes Java object to WebView JS bridge")
                                                addUtilityScore(5)
                                            }
                                        }
                                        target.startsWith("Ljavax/crypto/Cipher;->getInstance") -> {
                                            hasBulkCipher = true
                                        }
                                    }
                                }
                                is StringReference -> {
                                    if (!isSdkClass) {
                                        val s = ref.string
                                        if (s.length in 12..180 && RAW_IP_URL_REGEX.containsMatchIn(s)) {
                                            if (indicators.add("DEX:HARDCODED_RAW_IP_URL")) {
                                                evidence.add("[$dexName] Hardcoded raw IP URL in bytecode: ${s.take(64)}")
                                                riskScore += 15
                                            }
                                        } else if (s.contains("/system/xbin/su") || s.contains("/system/bin/su")) {
                                            // Root detection is common in banking/UPI apps; log as forensic note only (0 risk score)
                                            if (indicators.add("DEX:ROOT_BINARY_PROBE")) {
                                                evidence.add("[$dexName] Bytecode probes for su root binary (common in banking root checks)")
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

        if (analyzedNames.isEmpty()) {
            return DexAnalysisResult(dexFound = false, error = "No valid DEX headers found")
        }

        // Cross-indicator YARA-style multi-condition API combination correlation
        if ("DEX:SILENT_SMS_SEND" in indicators && "DEX:DYNAMIC_CODE_LOADER" in indicators) {
            combinations.add("COMBO:DROPPER_SMS_LOADER")
            evidence.add("API combination: Dynamic DEX loading paired with silent SMS sending")
            riskScore += 40
        }
        if ("DEX:ACCESSIBILITY_SERVICE_IMPL" in indicators && "DEX:RUNTIME_SHELL_EXEC" in indicators) {
            combinations.add("COMBO:SPYWARE_ACCESSIBILITY_EXEC")
            evidence.add("API combination: AccessibilityService paired with shell command execution")
            riskScore += 45
        }
        if (hasClassForName && hasReflectionInvoke && "DEX:DYNAMIC_CODE_LOADER" in indicators && "DEX:HARDCODED_RAW_IP_URL" in indicators) {
            combinations.add("COMBO:REFLECTIVE_DYNAMIC_LOADER")
            evidence.add("API combination: Reflection invoke + Class.forName + DexClassLoader + Raw IP URL")
            riskScore += 35
        }
        if (hasClipboardRead && "DEX:HARDCODED_RAW_IP_URL" in indicators && "DEX:DYNAMIC_CODE_LOADER" in indicators) {
            combinations.add("COMBO:CRYPTO_CLIPPER")
            evidence.add("API combination: Clipboard access paired with raw IP C2 and dynamic loader")
            riskScore += 45
        }
        if (hasSurveillanceCapture && (
                ("DEX:SILENT_SMS_SEND" in indicators && ("DEX:DYNAMIC_CODE_LOADER" in indicators || "DEX:HARDCODED_RAW_IP_URL" in indicators)) ||
                    ("DEX:ACCESSIBILITY_SERVICE_IMPL" in indicators && "DEX:HARDCODED_RAW_IP_URL" in indicators)
                )
        ) {
            combinations.add("COMBO:SURVEILLANCE_SPYWARE")
            evidence.add("API combination: Audio/Camera capture paired with covert SMS/Accessibility and dynamic loader or raw IP C2")
            riskScore += 45
        }
        if (hasBulkCipher && ("DEX:DEVICE_ADMIN_CONTROL" in indicators || "DEX:DEVICE_ADMIN_RECEIVER" in indicators)) {
            combinations.add("COMBO:RANSOMWARE_FILE_LOCKER")
            evidence.add("API combination: Cryptographic Cipher paired with DeviceAdmin lock/wipe control")
            riskScore += 45
        }

        return DexAnalysisResult(
            dexFound = true,
            dexFilesAnalyzed = analyzedNames,
            classCount = totalClasses,
            methodCount = totalMethods,
            indicators = indicators.toList(),
            apiCombinations = combinations.toList(),
            evidence = evidence.toList(),
            riskScore = riskScore.coerceIn(0, 100)
        )
    }
}
