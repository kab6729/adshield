package com.xiyue.adshield

import com.xiyue.adshield.vpn.Ip4
import com.xiyue.adshield.vpn.Udp
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class OffsetAndChecksumTest {

    private val src = byteArrayOf(192.toByte(), 0, 2, 2)
    private val dst = byteArrayOf(192.toByte(), 0, 2, 1)
    private val payload = byteArrayOf(9, 8, 7, 6, 5)

    @Test
    fun parsesPacketWithLeadingGarbage() {
        val packet = Ip4.buildUdp(src, dst, 53, 44444, payload)
        val padded = ByteArray(8) + packet

        val ip = Ip4.parse(padded, 8)
        assertNotNull(ip)
        ip!!

        val udp = Udp.parse(padded, ip.headerLength, ip.totalLength, 8)
        assertNotNull(udp)
        udp!!
        assertEquals(53, udp.sourcePort)
        assertEquals(44444, udp.destPort)
        assertArrayEquals(payload, udp.payload)
    }

    @Test
    fun rejectsBadHeaderChecksum() {
        val packet = Ip4.buildUdp(src, dst, 53, 44444, payload)
        packet[10] = (packet[10].toInt() xor 0xFF).toByte()
        assertNull(Ip4.parse(packet))
    }

    @Test
    fun rejectsReservedFlagBit() {
        val packet = Ip4.buildUdp(src, dst, 53, 44444, payload)
        packet[6] = (packet[6].toInt() or 0x80).toByte()
        assertNull(Ip4.parse(packet))
    }

    @Test
    fun rejectsNegativeOffset() {
        val packet = Ip4.buildUdp(src, dst, 53, 44444, payload)
        assertNull(Ip4.parse(packet, -1))
        assertNull(Udp.parse(packet, 20, packet.size, -1))
    }

    @Test
    fun rejectsOffsetBeyondBuffer() {
        val packet = Ip4.buildUdp(src, dst, 53, 44444, payload)
        assertNull(Ip4.parse(packet, packet.size + 1))
    }
}
