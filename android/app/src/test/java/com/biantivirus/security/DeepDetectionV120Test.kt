package com.biantivirus.security

import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import com.biantivirus.security.core.AppClassification
import com.biantivirus.security.core.AppScannerEngine
import com.biantivirus.security.core.SignatureDatabase
import com.biantivirus.security.model.ScanVerdict
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.io.FileOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.io.path.createTempDirectory

class DeepDetectionV120Test {

    @Test
    fun benignThirdPartyAppClassifiedUnknownAndCleanNotFalsePositive() {
        val engine = AppScannerEngine(context = null, signatureDb = SignatureDatabase(null))
        val pkg = PackageInfo().apply {
            packageName = "com.example.cleanutility"
            versionName = "2.1.0"
            applicationInfo = ApplicationInfo().apply {
                flags = 0
                targetSdkVersion = 34
            }
        }
        val res = engine.scanPackage(pkg, "Clean Utility")
        assertEquals(ScanVerdict.CLEAN, res.verdict)
        assertEquals(AppClassification.UNKNOWN, res.classification)
    }

    @Test
    fun embeddedApkInAssetsDetectedAsSuspiciousPayload() {
        val tmp = createTempDirectory("bi_apk_static_test").toFile()
        try {
            val fakeApk = File(tmp, "sample.apk")
            ZipOutputStream(FileOutputStream(fakeApk)).use { zos ->
                zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zos.write("manifest".toByteArray())
                zos.closeEntry()
                zos.putNextEntry(ZipEntry("assets/hidden_dropper.apk"))
                zos.write("PK_EMBEDDED".toByteArray())
                zos.closeEntry()
            }
            val engine = AppScannerEngine(context = null, signatureDb = SignatureDatabase(null))
            val embedded = engine.inspectApkEmbeddedPayloads(fakeApk)
            assertTrue(embedded.contains("assets/hidden_dropper.apk"))
        } finally {
            tmp.deleteRecursively()
        }
    }

    @Test
    fun mainActivityImplementsBackHandlerAndExitConfirmation() {
        val candidates = listOf(
            File("src/main/java/com/biantivirus/security/ui/MainActivity.kt"),
            File("app/src/main/java/com/biantivirus/security/ui/MainActivity.kt")
        )
        val mainAct = candidates.firstOrNull { it.exists() }
        assertNotNull("MainActivity.kt must exist", mainAct)
        val src = mainAct!!.readText()
        assertTrue("MainActivity must implement BackHandler", src.contains("BackHandler"))
        assertTrue("MainActivity must maintain navigationStack", src.contains("navigationStack"))
        assertTrue("MainActivity must show exit confirmation dialog", src.contains("showExitConfirmDialog"))
    }
}
