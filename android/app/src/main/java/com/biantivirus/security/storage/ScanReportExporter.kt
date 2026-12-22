package com.biantivirus.security.storage

import android.content.Context
import com.biantivirus.security.model.ScanResult
import com.biantivirus.security.model.ScanVerdict
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

object ScanReportExporter {

    private val dateFormat = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US)

    fun exportToJson(
        scanResults: List<ScanResult>,
        scanDurationMs: Long,
        deviceInfo: String = "Android Endpoint"
    ): String {
        val root = JSONObject()
        root.put("reportVersion", "1.0.0")
        root.put("generatedAt", dateFormat.format(Date()))
        root.put("deviceInfo", deviceInfo)
        root.put("scanDurationMs", scanDurationMs)
        root.put("totalFilesScanned", scanResults.size)
        root.put("threatsDetectedCount", scanResults.count { it.verdict == ScanVerdict.THREAT_DETECTED })
        root.put("suspiciousCount", scanResults.count { it.verdict == ScanVerdict.SUSPICIOUS })
        root.put("cleanCount", scanResults.count { it.verdict == ScanVerdict.CLEAN })
        root.put("unsupportedCount", scanResults.count { it.verdict == ScanVerdict.UNSUPPORTED })
        root.put("scanErrorCount", scanResults.count { it.verdict == ScanVerdict.SCAN_ERROR })

        val items = JSONArray()
        for (res in scanResults) {
            val item = JSONObject()
            item.put("fileName", res.fileName)
            item.put("filePath", res.filePath)
            item.put("fileSize", res.fileSize)
            item.put("sha256", res.sha256)
            item.put("md5", res.md5)
            item.put("entropy", res.entropy)
            item.put("verdict", res.verdict.name)
            item.put("threatName", res.threatName ?: JSONObject.NULL)
            item.put("threatFamily", res.threatFamily ?: JSONObject.NULL)
            item.put("severity", res.severity.name)
            item.put("matchedRules", JSONArray(res.matchedRules))
            item.put("errorMessage", res.errorMessage ?: JSONObject.NULL)
            items.put(item)
        }
        root.put("results", items)
        return root.toString(2)
    }

    fun exportToMarkdown(
        scanResults: List<ScanResult>,
        scanDurationMs: Long,
        deviceInfo: String = "Android Endpoint"
    ): String {
        val sb = StringBuilder()
        sb.append("# BI Antivirus Enterprise — Mobile Security Audit Report\n\n")
        sb.append("**Generated At:** ").append(dateFormat.format(Date())).append("\n")
        sb.append("**Device Info:** ").append(deviceInfo).append("\n")
        sb.append("**Scan Duration:** ").append(scanDurationMs).append(" ms\n")
        sb.append("**Total Items Evaluated:** ").append(scanResults.size).append("\n\n")

        val threats = scanResults.count { it.verdict == ScanVerdict.THREAT_DETECTED }
        val suspicious = scanResults.count { it.verdict == ScanVerdict.SUSPICIOUS }
        val clean = scanResults.count { it.verdict == ScanVerdict.CLEAN }
        val unsupported = scanResults.count { it.verdict == ScanVerdict.UNSUPPORTED }
        val errors = scanResults.count { it.verdict == ScanVerdict.SCAN_ERROR }

        sb.append("### Summary\n")
        sb.append("- **Threats Detected:** ").append(threats).append("\n")
        sb.append("- **Suspicious Items:** ").append(suspicious).append("\n")
        sb.append("- **Clean Items:** ").append(clean).append("\n")
        sb.append("- **Unsupported Formats:** ").append(unsupported).append("\n")
        sb.append("- **Scan / File Errors:** ").append(errors).append("\n\n")

        sb.append("### Detailed Findings\n\n")
        sb.append("| File Name | Verdict | Severity | Threat / Rule | SHA-256 |\n")
        sb.append("| :--- | :---: | :---: | :--- | :--- |\n")

        for (item in scanResults) {
            val rule = item.threatName ?: item.matchedRules.firstOrNull() ?: item.errorMessage ?: "None"
            val hashPrefix = if (item.sha256.length >= 12) item.sha256.take(12) + "..." else item.sha256
            sb.append("| `").append(item.fileName).append("` | ")
                .append(item.verdict.name).append(" | ")
                .append(item.severity.name).append(" | ")
                .append(rule).append(" | `")
                .append(hashPrefix).append("` |\n")
        }

        return sb.toString()
    }

    fun saveReportToStorage(context: Context, content: String, isJson: Boolean = true): File {
        val reportsDir = File(context.filesDir, "reports")
        if (!reportsDir.exists()) {
            reportsDir.mkdirs()
        }
        val ext = if (isJson) "json" else "md"
        val timestamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
        val file = File(reportsDir, "scan_report_$timestamp.$ext")
        file.writeText(content, Charsets.UTF_8)
        return file
    }

    fun exportAppAuditToJson(
        appThreats: List<com.biantivirus.security.core.InstalledAppThreat>,
        deviceInfo: String = "${android.os.Build.MANUFACTURER} ${android.os.Build.MODEL} (Android ${android.os.Build.VERSION.RELEASE})"
    ): String {
        val root = JSONObject()
        root.put("reportType", "BI_ANTIVIRUS_FORENSIC_APP_AUDIT")
        root.put("reportVersion", "2.7.6")
        root.put("generatedAt", dateFormat.format(Date()))
        root.put("deviceContext", deviceInfo)
        root.put("totalAppsEvaluated", appThreats.size)
        val arr = JSONArray()
        for (app in appThreats) {
            val obj = JSONObject()
            obj.put("appName", app.appName)
            obj.put("packageName", app.packageName)
            obj.put("versionName", app.versionName)
            obj.put("sha256", app.sha256)
            obj.put("signingCertSha256", app.signingCertSha256)
            obj.put("classification", app.classification.name)
            obj.put("verdict", app.verdict.name)
            obj.put("provenance", app.provenance.label)
            obj.put("suspiciousPermissions", JSONArray(app.suspiciousPermissions))
            obj.put("evidence", JSONArray(app.evidence))
            arr.put(obj)
        }
        root.put("applications", arr)
        return root.toString(2)
    }

    fun exportForensicPdf(
        context: Context,
        scanResults: List<ScanResult>,
        appThreats: List<com.biantivirus.security.core.InstalledAppThreat> = emptyList(),
        posture: com.biantivirus.security.model.DevicePosture? = null,
        quarantineCount: Int = 0,
        deviceInfo: String = "${android.os.Build.MANUFACTURER} ${android.os.Build.MODEL} (Android ${android.os.Build.VERSION.RELEASE})"
    ): File {
        val reportsDir = File(context.filesDir, "reports")
        if (!reportsDir.exists()) reportsDir.mkdirs()
        val timestamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
        val pdfFile = File(reportsDir, "forensic_report_$timestamp.pdf")

        val doc = android.graphics.pdf.PdfDocument()
        val bannerPaint = android.graphics.Paint().apply {
            color = android.graphics.Color.rgb(10, 10, 12)
            style = android.graphics.Paint.Style.FILL
        }
        val brandPaint = android.graphics.Paint().apply {
            textSize = 15f
            isFakeBoldText = true
            color = android.graphics.Color.rgb(212, 175, 55)
        }
        val titlePaint = android.graphics.Paint().apply {
            textSize = 12f
            isFakeBoldText = true
            color = android.graphics.Color.BLACK
        }
        val bodyPaint = android.graphics.Paint().apply {
            textSize = 9.5f
            color = android.graphics.Color.DKGRAY
        }

        var pageNumber = 1
        var page = doc.startPage(android.graphics.pdf.PdfDocument.PageInfo.Builder(595, 842, pageNumber).create())
        var canvas = page.canvas
        var y = 70f

        fun drawHeader(pNum: Int) {
            canvas.drawRect(0f, 0f, 595f, 52f, bannerPaint)
            canvas.drawText("BLACK INTEL • BI ANTIVIRUS FORENSIC REPORT (Page $pNum)", 36f, 32f, brandPaint)
        }

        fun ensureSpace(needed: Float) {
            if (y + needed > 800f) {
                doc.finishPage(page)
                pageNumber++
                page = doc.startPage(android.graphics.pdf.PdfDocument.PageInfo.Builder(595, 842, pageNumber).create())
                canvas = page.canvas
                drawHeader(pageNumber)
                y = 74f
            }
        }

        drawHeader(pageNumber)
        canvas.drawText("Generated: ${dateFormat.format(Date())} | Device: $deviceInfo", 40f, y, bodyPaint)
        y += 16f
        canvas.drawText("File Scans: ${scanResults.size} | App Audits: ${appThreats.size} | Quarantined Items: $quarantineCount", 40f, y, bodyPaint)
        y += 18f

        posture?.let { p ->
            ensureSpace(44f)
            canvas.drawText("Device Security Posture", 40f, y, titlePaint)
            y += 14f
            canvas.drawText(
                "Score: ${p.overallScore}/100 (${p.statusText}) | OS: ${p.osVersion} | Checks: ${p.checks.size}",
                40f,
                y,
                bodyPaint
            )
            y += 18f
        }

        if (appThreats.isNotEmpty()) {
            ensureSpace(22f)
            canvas.drawText("Installed Application Security Findings", 40f, y, titlePaint)
            y += 16f
        }
        for (app in appThreats) {
            ensureSpace(32f)
            canvas.drawText(
                "${app.appName} (${app.packageName}) — ${app.classification.name} [${app.provenance.label}]",
                40f,
                y,
                bodyPaint
            )
            y += 13f
            canvas.drawText(
                "  SHA-256: ${app.sha256.take(24)}... | Cert: ${app.signingCertSha256.take(20)}...",
                40f,
                y,
                bodyPaint
            )
            y += 16f
        }

        if (scanResults.isNotEmpty()) {
            ensureSpace(22f)
            canvas.drawText("File & Storage Scan Findings", 40f, y, titlePaint)
            y += 16f
        }
        for (scan in scanResults) {
            ensureSpace(18f)
            canvas.drawText(
                "File: ${scan.fileName} — ${scan.verdict.name} (${scan.severity.name}) | ${scan.sha256.take(20)}...",
                40f,
                y,
                bodyPaint
            )
            y += 14f
        }

        doc.finishPage(page)
        pdfFile.outputStream().use { doc.writeTo(it) }
        doc.close()
        return pdfFile
    }

    fun createShareIntent(context: Context, reportFile: File): android.content.Intent {
        val uri = androidx.core.content.FileProvider.getUriForFile(
            context,
            "${context.packageName}.fileprovider",
            reportFile
        )
        val mime = if (reportFile.extension.equals("pdf", ignoreCase = true)) "application/pdf" else "application/json"
        return android.content.Intent(android.content.Intent.ACTION_SEND).apply {
            type = mime
            putExtra(android.content.Intent.EXTRA_STREAM, uri)
            putExtra(android.content.Intent.EXTRA_SUBJECT, "BI Antivirus Forensic Security Report")
            addFlags(android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
    }
}
