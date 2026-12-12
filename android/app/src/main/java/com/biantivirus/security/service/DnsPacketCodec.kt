package com.biantivirus.security.service

/**
 * Pure Kotlin IPv4 + UDP + DNS packet parser and NXDOMAIN response builder
 * for on-device DNS-only Local Web Protection.
 * Zero external packet libraries required; fully unit-testable on JVM.
 */
object DnsPacketCodec {

    data class ParsedDnsPacket(
        val srcIp: ByteArray,
        val dstIp: ByteArray,
        val srcPort: Int,
        val dstPort: Int,
        val ipHeaderLen: Int,
        val dnsPayload: ByteArray,
        val queryDomain: String?
    )

    fun parseIpv4UdpDns(packet: ByteArray, length: Int): ParsedDnsPacket? {
        if (length < 28) return null
        val version = (packet[0].toInt() ushr 4) and 0x0F
        if (version != 4) return null
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl + 8 + 12) return null
        val protocol = packet[9].toInt() and 0xFF
        if (protocol != 17) return null // UDP only

        val srcIp = packet.copyOfRange(12, 16)
        val dstIp = packet.copyOfRange(16, 20)
        val srcPort = ((packet[ihl].toInt() and 0xFF) shl 8) or (packet[ihl + 1].toInt() and 0xFF)
        val dstPort = ((packet[ihl + 2].toInt() and 0xFF) shl 8) or (packet[ihl + 3].toInt() and 0xFF)
        if (dstPort != 53) return null

        val dnsStart = ihl + 8
        val dnsPayload = packet.copyOfRange(dnsStart, length)
        val domain = extractDnsQueryDomain(dnsPayload)

        return ParsedDnsPacket(
            srcIp = srcIp,
            dstIp = dstIp,
            srcPort = srcPort,
            dstPort = dstPort,
            ipHeaderLen = ihl,
            dnsPayload = dnsPayload,
            queryDomain = domain
        )
    }

    fun extractDnsQueryDomain(dns: ByteArray): String? {
        if (dns.size < 13) return null
        var idx = 12
        val labels = mutableListOf<String>()
        while (idx < dns.size) {
            val len = dns[idx].toInt() and 0xFF
            idx++
            if (len == 0) break
            if ((len and 0xC0) != 0) return null // compression pointer not expected in QNAME
            if (idx + len > dns.size) return null
            labels.add(String(dns, idx, len, Charsets.US_ASCII))
            idx += len
        }
        return if (labels.isEmpty()) null else labels.joinToString(".")
    }

    fun buildNxDomainDnsPayload(queryDns: ByteArray): ByteArray {
        val resp = queryDns.copyOf()
        if (resp.size >= 4) {
            // QR=1 (response), preserve OPCODE/RD, set RCODE=3 (NXDOMAIN)
            resp[2] = ((resp[2].toInt() and 0x79) or 0x80).toByte()
            resp[3] = ((resp[3].toInt() and 0xF0) or 0x03).toByte()
            if (resp.size >= 12) {
                // Zero out ANCOUNT, NSCOUNT, ARCOUNT
                for (i in 6 until 12) resp[i] = 0
            }
        }
        return resp
    }

    fun wrapIpv4UdpPacket(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        udpPayload: ByteArray
    ): ByteArray {
        val ipHeaderLen = 20
        val udpLen = 8 + udpPayload.size
        val totalLen = ipHeaderLen + udpLen
        val out = ByteArray(totalLen)

        // IPv4 Header
        out[0] = 0x45.toByte()
        out[1] = 0x00
        out[2] = ((totalLen ushr 8) and 0xFF).toByte()
        out[3] = (totalLen and 0xFF).toByte()
        out[4] = 0x00
        out[5] = 0x01
        out[6] = 0x40.toByte() // DF
        out[7] = 0x00
        out[8] = 64 // TTL
        out[9] = 17 // UDP
        // Checksum at 10..11 computed below
        System.arraycopy(srcIp, 0, out, 12, 4)
        System.arraycopy(dstIp, 0, out, 16, 4)

        val ipSum = computeChecksum(out, 0, ipHeaderLen)
        out[10] = ((ipSum ushr 8) and 0xFF).toByte()
        out[11] = (ipSum and 0xFF).toByte()

        // UDP Header (checksum 0 = optional in IPv4 UDP)
        out[20] = ((srcPort ushr 8) and 0xFF).toByte()
        out[21] = (srcPort and 0xFF).toByte()
        out[22] = ((dstPort ushr 8) and 0xFF).toByte()
        out[23] = (dstPort and 0xFF).toByte()
        out[24] = ((udpLen ushr 8) and 0xFF).toByte()
        out[25] = (udpLen and 0xFF).toByte()
        out[26] = 0
        out[27] = 0

        System.arraycopy(udpPayload, 0, out, 28, udpPayload.size)
        return out
    }

    private fun computeChecksum(buf: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        while (i < offset + length - 1) {
            val word = ((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        if (length % 2 == 1) {
            sum += ((buf[offset + length - 1].toInt() and 0xFF) shl 8)
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }
}
