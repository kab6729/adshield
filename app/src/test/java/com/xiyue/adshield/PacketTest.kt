package com.xiyue.adshield

import com.xiyue.adshield.vpn.Ip4
import com.xiyue.adshield.vpn.Udp
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PacketTest {

    private val src = byteArrayOf(192.toByte(), 0, 2, 2)
    private val dst = byteArrayOf(192.toByte(), 0, 2, 1)
    private val payload = byteArrayOf(1, 2, 3, 4, 5)

    @Test
    fun buildThenParseRoundTrip() {
        val packet = Ip4.buildUdp(src, dst, 53, 44444, payload)

        assertEquals(20 + 8 + payload.size, packet.size)
        assertEquals(17, packet[9].toInt() and 0xFF)

        val ip = Ip4.parse(packet)
        assertNotNull(ip)
        ip!!
        assertEquals(17, ip.protocol)
        assertEquals(20, ip.headerLength)
        assertEquals(packet.size, ip.totalLength)
        assertTrue(ip.sourceAddress.contentEquals(src))
        assertTrue(ip.destAddress.contentEquals(dst))

        val udp = Udp.parse(packet, ip.headerLength, ip.totalLength)
        assertNotNull(udp)
        udp!!
        assertEquals(53, udp.sourcePort)
        assertEquals(44444, udp.destPort)
        assertTrue(udp.payload.contentEquals(payload))
    }

    /** IP 头校验和必须能验回 0（把校验和字段算进去后整段求和取反应为 0）。 */
    @Test
    fun ipChecksumVerifies() {
        val packet = Ip4.buildUdp(src, dst, 53, 44444, payload)
        assertEquals(0, Ip4.checksum(packet, 0, 20))
    }

    @Test
    fun rejectsIpv6AndShort() {
        assertNull(Ip4.parse(ByteArray(10)))
        val v6 = ByteArray(40)
        v6[0] = 0x60
        assertNull(Ip4.parse(v6))
    }
}
