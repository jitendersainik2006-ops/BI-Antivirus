package com.biantivirus.security.service

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import com.biantivirus.security.core.WebReputationAuditor
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Optional on-device DNS-only Local Web Protection VPN Service.
 * Routes ONLY virtual DNS server 10.0.0.2/32 through TUN so non-DNS traffic is untouched.
 * Inspects queried domain names against WebReputationAuditor offline intelligence,
 * blocks malicious/phishing domains with NXDOMAIN, and forwards safe DNS via protected UDP socket.
 */
class LocalWebVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.biantivirus.security.vpn.START"
        const val ACTION_STOP = "com.biantivirus.security.vpn.STOP"

        private val _isRunning = MutableStateFlow(false)
        val isRunning: StateFlow<Boolean> = _isRunning

        private val _blockedDomainsCount = MutableStateFlow(0)
        val blockedDomainsCount: StateFlow<Int> = _blockedDomainsCount

        private val _lastBlockedDomain = MutableStateFlow<String?>(null)
        val lastBlockedDomain: StateFlow<String?> = _lastBlockedDomain
    }

    private var vpnInterface: ParcelFileDescriptor? = null
    private val running = AtomicBoolean(false)
    private var workerThread: Thread? = null
    private val webAuditor by lazy { WebReputationAuditor(this) }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopVpn()
            return START_NOT_STICKY
        }
        startVpn()
        return START_STICKY
    }

    private fun startVpn() {
        if (running.get()) return
        try {
            val builder = Builder()
                .setSession("BI Antivirus Local DNS Shield")
                .addAddress("10.0.0.1", 32)
                .addDnsServer("10.0.0.2")
                .addRoute("10.0.0.2", 32)
                .setMtu(1500)

            vpnInterface = builder.establish() ?: return
            running.set(true)
            _isRunning.value = true

            workerThread = Thread({ runDnsLoop() }, "BI-LocalDnsVpn").apply { start() }
        } catch (_: Exception) {
            stopVpn()
        }
    }

    private fun runDnsLoop() {
        val pfd = vpnInterface ?: return
        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        val buffer = ByteArray(32767)
        val primaryDns = InetAddress.getByName("8.8.8.8")
        val fallbackDns = InetAddress.getByName("1.1.1.1")

        while (running.get()) {
            try {
                val len = input.read(buffer)
                if (len <= 0) {
                    Thread.sleep(10)
                    continue
                }
                val parsed = DnsPacketCodec.parseIpv4UdpDns(buffer, len) ?: continue
                val domain = parsed.queryDomain

                val dnsResponse: ByteArray = if (domain != null && webAuditor.isMaliciousDomain(domain)) {
                    _blockedDomainsCount.update { it + 1 }
                    _lastBlockedDomain.value = domain
                    DnsPacketCodec.buildNxDomainDnsPayload(parsed.dnsPayload)
                } else {
                    forwardDnsQuery(parsed.dnsPayload, primaryDns)
                        ?: forwardDnsQuery(parsed.dnsPayload, fallbackDns)
                        ?: continue
                }

                val responsePacket = DnsPacketCodec.wrapIpv4UdpPacket(
                    srcIp = parsed.dstIp,
                    dstIp = parsed.srcIp,
                    srcPort = parsed.dstPort,
                    dstPort = parsed.srcPort,
                    udpPayload = dnsResponse
                )
                output.write(responsePacket)
            } catch (_: Exception) {
                if (!running.get()) break
            }
        }
    }

    private fun forwardDnsQuery(query: ByteArray, upstream: InetAddress): ByteArray? {
        return try {
            DatagramSocket().use { socket ->
                if (!protect(socket)) throw IOException("Failed to protect upstream DNS socket from VPN routing")
                socket.soTimeout = 2500
                socket.send(DatagramPacket(query, query.size, upstream, 53))
                val respBuf = ByteArray(4096)
                val respPkt = DatagramPacket(respBuf, respBuf.size)
                socket.receive(respPkt)
                respBuf.copyOfRange(0, respPkt.length)
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun stopVpn() {
        running.set(false)
        _isRunning.value = false
        try {
            vpnInterface?.close()
        } catch (_: Exception) {
        }
        vpnInterface = null
        workerThread?.interrupt()
        workerThread = null
        stopSelf()
    }

    override fun onRevoke() {
        stopVpn()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpn()
        super.onDestroy()
    }
}
