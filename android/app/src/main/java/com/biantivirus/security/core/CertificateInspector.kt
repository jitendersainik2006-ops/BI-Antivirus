package com.biantivirus.security.core

import org.bouncycastle.cert.X509CertificateHolder
import org.bouncycastle.cms.CMSSignedData
import org.bouncycastle.crypto.params.RSAKeyParameters
import org.bouncycastle.crypto.util.PublicKeyFactory
import java.io.ByteArrayInputStream
import java.io.File
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Date
import java.util.zip.ZipInputStream

data class CertificateAuditInfo(
    val parsed: Boolean,
    val subjectDn: String = "",
    val issuerDn: String = "",
    val sha256Fingerprint: String = "",
    val keyAlgorithm: String = "",
    val keyBitLength: Int = 0,
    val isDebugCert: Boolean = false,
    val isSelfSigned: Boolean = false,
    val isWeakKey: Boolean = false,
    val isExpired: Boolean = false,
    val findings: List<String> = emptyList()
)

/**
 * Real X.509 & PKCS#7 APK Signing Certificate Inspector powered by BouncyCastle.
 * Extracts issuer, subject, key strength, debug-cert status, and SHA-256 fingerprint.
 * Note: An expired certificate alone is never treated as proof of malware.
 */
object CertificateInspector {

    fun inspectX509Bytes(certBytes: ByteArray): CertificateAuditInfo {
        if (certBytes.isEmpty()) return CertificateAuditInfo(parsed = false)
        return try {
            val cf = CertificateFactory.getInstance("X.509")
            val x509 = cf.generateCertificate(ByteArrayInputStream(certBytes)) as X509Certificate
            val holder = X509CertificateHolder(x509.encoded)

            val sha256 = MessageDigest.getInstance("SHA-256")
                .digest(x509.encoded)
                .joinToString("") { "%02x".format(it) }

            val subject = x509.subjectX500Principal?.name ?: ""
            val issuer = x509.issuerX500Principal?.name ?: ""
            val isDebug = subject.contains("CN=Android Debug", ignoreCase = true) ||
                issuer.contains("CN=Android Debug", ignoreCase = true)
            val isSelfSigned = subject.isNotEmpty() && subject.equals(issuer, ignoreCase = true)

            val pubParam = PublicKeyFactory.createKey(holder.subjectPublicKeyInfo)
            val keyBits = if (pubParam is RSAKeyParameters) pubParam.modulus.bitLength() else 0
            val keyAlg = x509.publicKey?.algorithm ?: ""
            val isWeak = keyAlg.equals("RSA", ignoreCase = true) && keyBits in 1..1024

            val now = Date()
            val isExpired = now.after(x509.notAfter)

            val findings = mutableListOf<String>()
            if (isDebug) findings.add("CERT:ANDROID_DEBUG_SIGNING_KEY")
            if (isWeak) findings.add("CERT:WEAK_RSA_KEY_${keyBits}BIT")

            CertificateAuditInfo(
                parsed = true,
                subjectDn = subject,
                issuerDn = issuer,
                sha256Fingerprint = sha256,
                keyAlgorithm = keyAlg,
                keyBitLength = keyBits,
                isDebugCert = isDebug,
                isSelfSigned = isSelfSigned,
                isWeakKey = isWeak,
                isExpired = isExpired,
                findings = findings
            )
        } catch (_: Exception) {
            CertificateAuditInfo(parsed = false)
        }
    }

    internal fun readStreamBounded(input: java.io.InputStream, maxBytes: Int): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val buf = ByteArray(16384)
        var remaining = maxBytes
        while (remaining > 0) {
            val read = input.read(buf, 0, minOf(buf.size, remaining))
            if (read <= 0) break
            out.write(buf, 0, read)
            remaining -= read
        }
        return out.toByteArray()
    }

    fun inspectApkSigningBlock(apkFile: File): CertificateAuditInfo {
        if (!apkFile.exists() || !apkFile.canRead() || apkFile.length() > 250L * 1024L * 1024L) {
            return CertificateAuditInfo(parsed = false)
        }
        return try {
            apkFile.inputStream().use { fis ->
                ZipInputStream(fis).use { zis ->
                    var entry = zis.nextEntry
                    while (entry != null) {
                        val name = entry.name.uppercase()
                        if (!entry.isDirectory && name.startsWith("META-INF/") &&
                            (name.endsWith(".RSA") || name.endsWith(".DSA") || name.endsWith(".EC"))
                        ) {
                            val pkcs7Bytes = readStreamBounded(zis, 256 * 1024)
                            val cms = CMSSignedData(pkcs7Bytes)
                            val certs = cms.certificates.getMatches(null)
                            val first = certs.firstOrNull() as? X509CertificateHolder
                            if (first != null) {
                                return inspectX509Bytes(first.encoded)
                            }
                        }
                        entry = zis.nextEntry
                    }
                }
            }
            CertificateAuditInfo(parsed = false)
        } catch (_: Exception) {
            CertificateAuditInfo(parsed = false)
        }
    }
}
