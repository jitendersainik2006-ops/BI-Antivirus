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
    CRITICAL,
    OFFLINE
}

enum class DnsResolverCategory {
    TRUSTED_PUBLIC,
    LOCAL_ROUTER_RFC1918,
    UNVERIFIED_CGNAT,
    ISP_CARRIER_DNS,
    EXTERNAL_UNVERIFIED
}

data class TelecomDnsEntry(
    val carrier: String,
    val ipOrPrefix: String,
    val isPrefix: Boolean,
    val sourceAttribution: String,
    val verifiedDate: String
)

data class WifiSecurityReport(
    val transportType: String,
    val isConnected: Boolean,
    val isWifi: Boolean,
    val ssid: String? = null,
    val frequencyBand: String? = null,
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
            "208.67.222.222", "208.67.220.220",
            "2001:4860:4860::8888", "2001:4860:4860::8844",
            "2606:4700:4700::1111", "2606:4700:4700::1001",
            "2620:fe::fe", "2620:fe::9"
        )

        /**
         * Sourced Indian telecom recursive DNS resolver registry (narrow IPs/prefixes only; never entire ASNs).
         */
        val TELECOM_DNS_REGISTRY: List<TelecomDnsEntry> = listOf(
            // Reliance Jio (AS55836) — specific recursive resolver IPs only (no broad /32 subscriber blocks)
            TelecomDnsEntry("Reliance Jio", "49.45.43.42", false, "dnsinspect.com / AS55836 Jio recursive DNS", "2026-12-25"),
            TelecomDnsEntry("Reliance Jio", "49.45.43.43", false, "dnsinspect.com / AS55836 Jio recursive DNS", "2026-12-25"),
            // Bharti Airtel (AS24560 / AS45609) — specific regional recursive resolver IPs only
            TelecomDnsEntry("Bharti Airtel", "59.144.127.17", false, "broadband.forum / AS24560 Airtel Mumbai Fiber DNS", "2026-12-25"),
            TelecomDnsEntry("Bharti Airtel", "59.144.144.45", false, "broadband.forum / AS24560 Airtel Mumbai Fiber DNS", "2026-12-25"),
            TelecomDnsEntry("Bharti Airtel", "59.144.144.46", false, "broadband.forum / AS45609 Airtel Mumbai 4G DNS", "2026-12-25"),
            TelecomDnsEntry("Bharti Airtel", "59.144.127.117", false, "broadband.forum / AS45609 Airtel Mumbai 4G DNS", "2026-12-25"),
            TelecomDnsEntry("Bharti Airtel", "202.56.215.6", false, "broadband.forum / Airtel North DNS", "2026-12-25"),
            TelecomDnsEntry("Bharti Airtel", "59.144.144.100", false, "broadband.forum / Airtel North DNS", "2026-12-25"),
            TelecomDnsEntry("Bharti Airtel", "2401:4900:50:9::290", false, "broadband.forum / AS24560 Airtel IPv6 Fiber DNS", "2026-12-25"),
            TelecomDnsEntry("Bharti Airtel", "2401:4900:50:9::280", false, "broadband.forum / AS24560 Airtel IPv6 Fiber DNS", "2026-12-25"),
            TelecomDnsEntry("Bharti Airtel", "2401:4900:50:9::45", false, "broadband.forum / AS45609 Airtel IPv6 Mobile DNS", "2026-12-25"),
            TelecomDnsEntry("Bharti Airtel", "2401:4900:50:9::38", false, "broadband.forum / AS45609 Airtel IPv6 Mobile DNS", "2026-12-25"),
            TelecomDnsEntry("Bharti Airtel", "2404:a800:0:14::1:1010", false, "broadband.forum / Airtel North IPv6 DNS", "2026-12-25"),
            TelecomDnsEntry("Bharti Airtel", "2404:a800:0:14::1:1011", false, "broadband.forum / Airtel North IPv6 DNS", "2026-12-25"),
            // BSNL (AS9829) — specific zonal recursive resolver IPs only
            TelecomDnsEntry("BSNL", "61.1.1.1", false, "BSNL pan-India primary DNS", "2026-12-25"),
            TelecomDnsEntry("BSNL", "61.0.1.1", false, "BSNL North Zone DNS", "2026-12-25"),
            TelecomDnsEntry("BSNL", "61.0.2.2", false, "BSNL East Zone DNS", "2026-12-25"),
            TelecomDnsEntry("BSNL", "61.0.3.3", false, "BSNL South Zone DNS", "2026-12-25"),
            TelecomDnsEntry("BSNL", "218.248.112.49", false, "BSNL West Zone regional DNS", "2026-12-25"),
            // Vodafone Idea / Vi (AS55410 / AS45271) — specific regional recursive resolver IPs only
            TelecomDnsEntry("Vodafone Idea (Vi)", "182.19.95.34", false, "dnschecker.org / Vi mumvfdns.vodafone.ind.in", "2026-12-25"),
            TelecomDnsEntry("Vodafone Idea (Vi)", "182.19.95.98", false, "publicdnsserver.com / Vi Ahmedabad DNS", "2026-12-25"),
            TelecomDnsEntry("Vodafone Idea (Vi)", "122.15.192.21", false, "dnsspy.io / Vi regional DNS", "2026-12-25")
        )

        fun isCgnatIp(ip: String): Boolean {
            if (!ip.startsWith("100.")) return false
            val parts = ip.split(".")
            val second = parts.getOrNull(1)?.toIntOrNull() ?: return false
            return second in 64..127
        }

        fun isPrivateOrLocalIp(ip: String): Boolean {
            return ip.startsWith("192.168.") ||
                ip.startsWith("10.") ||
                ip.startsWith("172.16.") || ip.startsWith("172.17.") || ip.startsWith("172.18.") ||
                ip.startsWith("172.19.") || ip.startsWith("172.2") || ip.startsWith("172.30.") ||
                ip.startsWith("172.31.") || ip == "127.0.0.1" || ip == "::1" ||
                ip.startsWith("fe80:") || ip.startsWith("fd")
        }

        fun findTelecomEntry(ip: String): TelecomDnsEntry? {
            val normalized = ip.trim().lowercase()
            return TELECOM_DNS_REGISTRY.firstOrNull { entry ->
                if (entry.isPrefix) normalized.startsWith(entry.ipOrPrefix) else normalized == entry.ipOrPrefix
            }
        }

        fun classifyDnsResolver(ip: String, isCellular: Boolean = false): DnsResolverCategory {
            val normalized = ip.trim().lowercase()
            if (normalized in TRUSTED_PUBLIC_DNS) return DnsResolverCategory.TRUSTED_PUBLIC
            if (findTelecomEntry(normalized) != null) return DnsResolverCategory.ISP_CARRIER_DNS
            if (isCgnatIp(normalized)) return DnsResolverCategory.UNVERIFIED_CGNAT
            if (isPrivateOrLocalIp(normalized)) {
                return if (isCellular && normalized.startsWith("10.")) {
                    DnsResolverCategory.UNVERIFIED_CGNAT
                } else {
                    DnsResolverCategory.LOCAL_ROUTER_RFC1918
                }
            }
            return DnsResolverCategory.EXTERNAL_UNVERIFIED
        }

        fun evaluateSecurity(
            isConnected: Boolean,
            isWifi: Boolean,
            securityTypeLabel: String,
            isOpen: Boolean,
            isPrivateDnsActive: Boolean?,
            dnsServers: List<String>,
            gatewayIp: String?,
            previousGatewayIp: String? = null,
            isCellular: Boolean = false
        ): Pair<NetworkSecurityLevel, List<String>> {
            if (!isConnected) {
                return NetworkSecurityLevel.OFFLINE to listOf("Device is currently offline.")
            }
            val findings = mutableListOf<String>()
            var level = NetworkSecurityLevel.SECURE

            if (isWifi && isOpen) {
                level = NetworkSecurityLevel.CRITICAL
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

            val externalUnverified = mutableListOf<String>()
            val cgnatResolvers = mutableListOf<String>()
            val carrierResolvers = mutableListOf<String>()
            for (dns in dnsServers) {
                when (classifyDnsResolver(dns, isCellular = isCellular)) {
                    DnsResolverCategory.ISP_CARRIER_DNS -> {
                        val entry = findTelecomEntry(dns)
                        carrierResolvers.add(if (entry != null) "$dns (${entry.carrier})" else dns)
                    }
                    DnsResolverCategory.UNVERIFIED_CGNAT -> cgnatResolvers.add(dns)
                    DnsResolverCategory.EXTERNAL_UNVERIFIED -> externalUnverified.add(dns)
                    else -> {}
                }
            }
            if (carrierResolvers.isNotEmpty()) {
                findings.add("Verified ISP/carrier DNS resolver active: ${carrierResolvers.joinToString()}")
            }
            if (cgnatResolvers.isNotEmpty()) {
                if (level == NetworkSecurityLevel.SECURE) level = NetworkSecurityLevel.CAUTION
                findings.add("Unverified CGNAT/private DNS resolver (${cgnatResolvers.joinToString()}); consider enabling Private DNS.")
            }
            if (externalUnverified.isNotEmpty()) {
                if (isCellular) {
                    if (level == NetworkSecurityLevel.SECURE) level = NetworkSecurityLevel.CAUTION
                    findings.add("Unverified external DNS resolver on cellular link: ${externalUnverified.joinToString()} (Consider enabling Private DNS).")
                } else {
                    if (level != NetworkSecurityLevel.CRITICAL) level = NetworkSecurityLevel.WARNING
                    findings.add("Unusual external DNS resolver detected: ${externalUnverified.joinToString()}")
                }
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
        val isCellular = caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true
        val isVpn = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        val transportType = when {
            !isConnected -> "Offline"
            isWifi && isVpn -> "Wi-Fi + VPN"
            isWifi -> "Wi-Fi"
            isCellular -> "Mobile Cellular"
            isVpn -> "VPN"
            caps?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true -> "Ethernet"
            else -> "Connected"
        }

        val (encLabel, isOpen) = inspectWifiEncryption(isWifi, caps)
        val (ssidLabel, bandLabel) = inspectWifiSsidAndBand(isWifi, caps)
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
            previousGatewayIp = lastObservedGateway,
            isCellular = isCellular
        )
        if (!gatewayIp.isNullOrBlank()) {
            lastObservedGateway = gatewayIp
        }

        return WifiSecurityReport(
            transportType = transportType,
            isConnected = isConnected,
            isWifi = isWifi,
            ssid = ssidLabel,
            frequencyBand = bandLabel,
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

    private fun inspectWifiSsidAndBand(isWifi: Boolean, caps: NetworkCapabilities?): Pair<String?, String?> {
        if (!isWifi) return null to null
        return try {
            val info = (if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) caps?.transportInfo as? WifiInfo else null)
                ?: @Suppress("DEPRECATION") (context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager)?.connectionInfo
            val rawSsid = info?.ssid?.trim('"')
            val ssid = if (rawSsid.isNullOrBlank() || rawSsid == "<unknown ssid>") null else rawSsid
            val freqMhz = info?.frequency ?: 0
            val band = when {
                freqMhz in 2400..2500 -> "2.4 GHz ($freqMhz MHz)"
                freqMhz in 4900..5900 -> "5 GHz ($freqMhz MHz)"
                freqMhz in 5925..7125 -> "6 GHz ($freqMhz MHz)"
                else -> null
            }
            ssid to band
        } catch (_: Exception) {
            null to null
        }
    }

    private fun inspectWifiEncryption(isWifi: Boolean, caps: NetworkCapabilities?): Pair<String, Boolean> {
        if (!isWifi) return "Not on Wi-Fi" to false
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            @Suppress("DEPRECATION")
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
