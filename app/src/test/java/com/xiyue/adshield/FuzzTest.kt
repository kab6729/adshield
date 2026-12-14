package com.xiyue.adshield

import com.xiyue.adshield.vpn.Dns
import com.xiyue.adshield.vpn.Ip4
import com.xiyue.adshield.vpn.Udp
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Random

/**
 * 畸形报文不能把隧道线程搞崩：任何输入都不许抛异常、不许死循环。
 * 用固定种子保证可复现。
 */
class FuzzTest {

    @Test
    fun randomBytesNeverThrow() {
        val random = Random(20261214L)
        repeat(20_000) {
            val size = random.nextInt(0, 200)
            val data = ByteArray(size)
            random.nextBytes(data)

            val ip = Ip4.parse(data)
            if (ip != null) {
                Udp.parse(data, ip.headerLength, ip.totalLength)
            }
            Dns.questionName(data)
            Dns.nxdomain(data)
            Dns.servfail(data)
            Dns.isResponseFor(data, data, data.size)
        }
        assertTrue(true)
    }

    @Test
    fun mutatedValidPacketsNeverThrow() {
        val random = Random(7L)
        val src = byteArrayOf(192.toByte(), 0, 2, 2)
        val dst = byteArrayOf(192.toByte(), 0, 2, 1)
        val payload = byteArrayOf(1, 2, 3, 4, 5)
        val base = Ip4.buildUdp(src, dst, 53, 4444, payload)

        repeat(20_000) {
            val copy = base.copyOf()
            // 随机翻几个 bit
            repeat(random.nextInt(1, 5)) {
                val i = random.nextInt(copy.size)
                copy[i] = (copy[i].toInt() xor (1 shl random.nextInt(8))).toByte()
            }
            val ip = Ip4.parse(copy)
            if (ip != null) {
                Udp.parse(copy, ip.headerLength, ip.totalLength)
            }
        }
        assertTrue(true)
    }
}
