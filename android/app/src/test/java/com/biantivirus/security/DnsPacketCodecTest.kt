package com.biantivirus.security

import com.biantivirus.security.service.DnsPacketCodec
import org.junit.Assert.*
import org.junit.Test

class DnsPacketCodecTest {

    @Test
    fun parsesIpv4UdpDnsQueryAndBuildsNxDomainResponse() {
        // Construct minimal DNS query for "phishing-test.top"
        val qname = byteArrayOf(
            13, 'p'.code.toByte(), 'h'.code.toByte(), 'i'.code.toByte(), 's'.code.toByte(),
            'h'.code.toByte(), 'i'.code.toByte(), 'n'.code.toByte(), 'g'.code.toByte(),
            '-'.code.toByte(), 't'.code.toByte(), 'e'.code.toByte(), 's'.code.toByte(), 't'.code.toByte(),
            3, 't'.code.toByte(), 'o'.code.toByte(), 'p'.code.toByte(),
            0
        )
        val dnsQuery = ByteArray(12 + qname.size + 4)
        dnsQuery[0] = 0x12; dnsQuery[1] = 0x34 // Transaction ID
        dnsQuery[2] = 0x01; dnsQuery[3] = 0x00 // Standard query RD=1
        dnsQuery[4] = 0x00; dnsQuery[5] = 0x01 // QDCOUNT = 1
        System.arraycopy(qname, 0, dnsQuery, 12, qname.size)
        dnsQuery[12 + qname.size + 1] = 1 // QTYPE A
        dnsQuery[12 + qname.size + 3] = 1 // QCLASS IN

        val pkt = DnsPacketCodec.wrapIpv4UdpPacket(
            srcIp = byteArrayOf(10, 0, 0, 1),
            dstIp = byteArrayOf(10, 0, 0, 2),
            srcPort = 54321,
            dstPort = 53,
            udpPayload = dnsQuery
        )

        val parsed = DnsPacketCodec.parseIpv4UdpDns(pkt, pkt.size)
        assertNotNull(parsed)
        assertEquals("phishing-test.top", parsed!!.queryDomain)
        assertEquals(53, parsed.dstPort)

        val nxPayload = DnsPacketCodec.buildNxDomainDnsPayload(parsed.dnsPayload)
        val rcode = nxPayload[3].toInt() and 0x0F
        val qr = (nxPayload[2].toInt() and 0x80) != 0
        assertTrue(qr)
        assertEquals(3, rcode) // NXDOMAIN
    }
}
