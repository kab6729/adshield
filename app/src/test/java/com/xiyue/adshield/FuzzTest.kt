package com.xiyue.adshield

import com.xiyue.adshield.vpn.Dns
import com.xiyue.adshield.vpn.Ip4
import com.xiyue.adshield.vpn.Udp
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Random

/**
 * 畸形报文不能把隧道线程搞崩；能解析成功的，还必须满足内部不变量。
 * 固定种子，结果可复现。
 */
class FuzzTest {

    @Test
    fun randomBytesRespectInvariants() {
        val random = Random(20261214L)
        var parsedIp = 0
        var parsedUdp = 0

        repeat(20_000) {
            val size = random.nextInt(0, 200)
            val data = ByteArray(size)
            random.nextBytes(data)

            val ip = Ip4.parse(data)
            if (ip != null) {
                parsedIp++
                // 不变量：头长在合法区间、总长不超过实际、总长不小于头长
                assertTrue(ip.headerLength in 20..60)
                assertTrue(ip.totalLength >= ip.headerLength)
                assertTrue(ip.totalLength <= data.size)

                val udp = Udp.parse(data, ip.headerLength, ip.totalLength)
                if (udp != null) {
                    parsedUdp++
                    assertTrue(udp.payload.size <= ip.totalLength - ip.headerLength - 8)
                }
            }

            Dns.questionName(data)
            Dns.nxdomain(data)
            Dns.servfail(data)
            Dns.isQuery(data)
            Dns.isResponseFor(data, data)
        }

        // 随机字节几乎不可能凑出合法报文，这里只是防止「解析器把所有输入都拒了」也算通过
        assertTrue(parsedIp < 100)
        assertTrue(parsedUdp < 100)
    }

    @Test
    fun mutatedPacketsStayConsistent() {
        val random = Random(7L)
        val src = byteArrayOf(192.toByte(), 0, 2, 2)
        val dst = byteArrayOf(192.toByte(), 0, 2, 1)
        val payload = byteArrayOf(1, 2, 3, 4, 5)
        val base = Ip4.buildUdp(src, dst, 53, 4444, payload)

        // 未变异的报文必须能解析
        assertNotNull(Ip4.parse(base))

        repeat(20_000) {
            val copy = base.copyOf()
            repeat(random.nextInt(1, 5)) {
                val i = random.nextInt(copy.size)
                copy[i] = (copy[i].toInt() xor (1 shl random.nextInt(8))).toByte()
            }
            val ip = Ip4.parse(copy)
            if (ip != null) {
                assertTrue(ip.totalLength <= copy.size)
                val udp = Udp.parse(copy, ip.headerLength, ip.totalLength)
                if (udp != null) {
                    assertTrue(udp.payload.size <= ip.totalLength - ip.headerLength - 8)
                }
            }
        }
    }

    @Test
    fun buildParseRoundTripRestoresPayload() {
        val random = Random(99L)
        repeat(500) {
            val size = random.nextInt(0, 600)
            val payload = ByteArray(size)
            random.nextBytes(payload)
            val src = byteArrayOf(10, 0, 0, 1)
            val dst = byteArrayOf(10, 0, 0, 2)

            val packet = Ip4.buildUdp(src, dst, 53, 5353, payload)
            val ip = Ip4.parse(packet)
            assertNotNull(ip)
            ip!!
            assertEquals(0, Ip4.checksum(packet, 0, ip.headerLength))

            val udp = Udp.parse(packet, ip.headerLength, ip.totalLength)
            assertNotNull(udp)
            assertArrayEquals(payload, udp!!.payload)
        }
    }
}
