package com.biantivirus.security.core

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build

enum class NetworkSecurityLevel {
    SECURE,
    CAUTION,
    WARNING,
    OFFLINE
}

data class WifiSecurityReport(
    val transportType: String,
    val isConnected: Boolean,
    val isWifi: Boolean,
    val encryptionType: String,
    val isOpenNetwork: Boolean,
    val isPrivateDnsActive: Boolean?,
    val privateDnsServer: String?,
    val dnsServers: List<String>,
    val gatewayIp: String?,
    val securityLevel: NetworkSecurityLevel,
    val findings: List<String>,
    val unsupportedChecksNote: String
)

/**
 * FT-06: Feasible Android-supported Wi-Fi & Network Security Auditor.
 * Uses ConnectivityManager + LinkProperties + WifiInfo without location permission or fake ARP/SSL checks.
 */
class WifiSecurityAuditor(private val context: Context) {

    companion object {
        private val TRUSTED_PUBLIC_DNS = setOf(
            "8.8.8.8", "8.8.4.4",
            "1.1.1.1", "1.0.0.1",
            "9.9.9.9", "149.112.112.112",
            "208.67.222.222", "208.67.220.220"
        )

        fun isPrivateOrLocalIp(ip: String): Boolean {
            return ip.startsWith("192.168.") ||
                ip.startsWith("10.") ||
                ip.startsWith("172.16.") || ip.startsWith("172.17.") || ip.startsWith("172.18.") ||
                ip.startsWith("172.19.") || ip.startsWith("172.2") || ip.startsWith("172.30.") ||
                ip.startsWith("172.31.") || ip == "127.0.0.1" || ip.startsWith("fe80:") || ip.startsWith("fd")
        }

        fun evaluateSecurity(
            isConnected: Boolean,
            isWifi: Boolean,
            securityTypeLabel: String,
            isOpen: Boolean,
            isPrivateDnsActive: Boolean?,
            dnsServers: List<String>,
            gatewayIp: String?,
            previousGatewayIp: String? = null
        ): Pair<NetworkSecurityLevel, List<String>> {
            if (!isConnected) {
                return NetworkSecurityLevel.OFFLINE to listOf("Device is currently offline.")
            }
            val findings = mutableListOf<String>()
            var level = NetworkSecurityLevel.SECURE

            if (isWifi && isOpen) {
                level = NetworkSecurityLevel.WARNING
                findings.add("Connected to an unencrypted Open/WEP Wi-Fi network ($securityTypeLabel). Avoid banking or sensitive logins.")
            } else if (isWifi && securityTypeLabel.startsWith("WPA")) {
                findings.add("Wi-Fi encryption active ($securityTypeLabel).")
            } else if (isWifi) {
                findings.add("Wi-Fi encryption details: $securityTypeLabel")
            }

            if (isPrivateDnsActive == true) {
                findings.add("Android Private DNS (DNS-over-TLS) is active.")
            } else if (isPrivateDnsActive == false && isWifi) {
                if (level == NetworkSecurityLevel.SECURE) level = NetworkSecurityLevel.CAUTION
                findings.add("Private DNS (DNS-over-TLS) is not active; DNS queries may be visible on local Wi-Fi.")
            }

            val suspiciousDns = dnsServers.filter { it !in TRUSTED_PUBLIC_DNS && !isPrivateOrLocalIp(it) }
            if (suspiciousDns.isNotEmpty()) {
                level = NetworkSecurityLevel.WARNING
                findings.add("Unusual external DNS resolver detected: ${suspiciousDns.joinToString()}")
            }

            if (!previousGatewayIp.isNullOrBlank() && !gatewayIp.isNullOrBlank() && previousGatewayIp != gatewayIp) {
                if (level == NetworkSecurityLevel.SECURE) level = NetworkSecurityLevel.CAUTION
                findings.add("Default gateway changed since last check ($previousGatewayIp -> $gatewayIp).")
            }

            if (findings.isEmpty()) {
                findings.add("Network connection parameters appear normal.")
            }
            return level to findings
        }
    }

    private var lastObservedGateway: String? = null

    fun auditCurrentNetwork(): WifiSecurityReport {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val activeNetwork = cm?.activeNetwork
        val caps = if (activeNetwork != null) cm.getNetworkCapabilities(activeNetwork) else null
        val linkProps = if (activeNetwork != null) cm.getLinkProperties(activeNetwork) else null

        val isConnected = caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        val isWifi = caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
        val isVpn = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        val transportType = when {
            !isConnected -> "Offline"
            isWifi && isVpn -> "Wi-Fi + VPN"
            isWifi -> "Wi-Fi"
            caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true -> "Mobile Cellular"
            isVpn -> "VPN"
            caps?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true -> "Ethernet"
            else -> "Connected"
        }

        val (encLabel, isOpen) = inspectWifiEncryption(isWifi, caps)
        val dnsList = linkProps?.dnsServers?.mapNotNull { it.hostAddress }.orEmpty()
        val privateDnsActive = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) linkProps?.isPrivateDnsActive else null
        val privateDnsServer = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) linkProps?.privateDnsServerName else null
        val gatewayIp = linkProps?.routes?.firstOrNull { it.isDefaultRoute && it.gateway != null }?.gateway?.hostAddress

        val (level, findings) = evaluateSecurity(
            isConnected = isConnected,
            isWifi = isWifi,
            securityTypeLabel = encLabel,
            isOpen = isOpen,
            isPrivateDnsActive = privateDnsActive,
            dnsServers = dnsList,
            gatewayIp = gatewayIp,
            previousGatewayIp = lastObservedGateway
        )
        if (!gatewayIp.isNullOrBlank()) {
            lastObservedGateway = gatewayIp
        }

        return WifiSecurityReport(
            transportType = transportType,
            isConnected = isConnected,
            isWifi = isWifi,
            encryptionType = encLabel,
            isOpenNetwork = isOpen,
            isPrivateDnsActive = privateDnsActive,
            privateDnsServer = privateDnsServer,
            dnsServers = dnsList,
            gatewayIp = gatewayIp,
            securityLevel = level,
            findings = findings,
            unsupportedChecksNote = "Platform limitation: Non-rooted Android does not allow raw ARP table inspection or third-party SSL-stripping packet capture."
        )
    }

    private fun inspectWifiEncryption(isWifi: Boolean, caps: NetworkCapabilities?): Pair<String, Boolean> {
        if (!isWifi) return "Not on Wi-Fi" to false
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            val info = caps?.transportInfo as? WifiInfo
                ?: (context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager)?.connectionInfo
            val secType = info?.currentSecurityType
            return when (secType) {
                WifiInfo.SECURITY_TYPE_OPEN -> "Open (Unencrypted)" to true
                WifiInfo.SECURITY_TYPE_WEP -> "WEP (Weak / Legacy)" to true
                WifiInfo.SECURITY_TYPE_PSK -> "WPA/WPA2-PSK" to false
                WifiInfo.SECURITY_TYPE_SAE -> "WPA3-SAE" to false
                WifiInfo.SECURITY_TYPE_EAP -> "WPA2/WPA3-Enterprise (EAP)" to false
                WifiInfo.SECURITY_TYPE_OWE -> "OWE (Enhanced Open)" to false
                else -> "Unavailable without Location permission" to false
            }
        }
        return "Unavailable on Android < 12 without Location permission" to false
    }
}
