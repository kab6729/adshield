package com.xiyue.adshield

import com.xiyue.adshield.vpn.Dns
import com.xiyue.adshield.vpn.Ip4
import com.xiyue.adshield.vpn.Udp
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class PacketBoundsTest {

    private val src = byteArrayOf(192.toByte(), 0, 2, 2)
    private val dst = byteArrayOf(192.toByte(), 0, 2, 1)
    private val payload = byteArrayOf(1, 2, 3, 4)

    private fun good() = Ip4.buildUdp(src, dst, 53, 44444, payload)

    @Test
    fun validPacketStillParses() {
        assertNotNull(Ip4.parse(good()))
    }

    @Test
    fun rejectsTotalLengthBeyondActual() {
        val p = good()
        val bogus = p.size + 100
        p[2] = (bogus shr 8).toByte()
        p[3] = bogus.toByte()
        assertNull(Ip4.parse(p))
    }

    @Test
    fun rejectsTotalLengthSmallerThanHeader() {
        val p = good()
        p[2] = 0
        p[3] = 10
        assertNull(Ip4.parse(p))
    }

    @Test
    fun rejectsFragmentedPackets() {
        val moreFragments = good()
        moreFragments[6] = 0x20 // MF
        assertNull(Ip4.parse(moreFragments))

        val offset = good()
        offset[7] = 0x01 // fragment offset = 1
        assertNull(Ip4.parse(offset))
    }

    @Test
    fun rejectsShortUdpLength() {
        val p = good()
        p[24] = 0
        p[25] = 4 // UDP 长度小于 8
        val ip = Ip4.parse(p)
        assertNotNull(ip)
        assertNull(Udp.parse(p, ip!!.headerLength, ip.totalLength))
    }

    @Test
    fun rejectsUdpLengthBeyondIpPayload() {
        val p = good()
        p[24] = 0x7F
        p[25] = 0xFF.toByte()
        val ip = Ip4.parse(p)
        assertNotNull(ip)
        assertNull(Udp.parse(p, ip!!.headerLength, ip.totalLength))
    }

    @Test
    fun rejectsTruncatedPacket() {
        val p = good().copyOf(22)
        assertNull(Ip4.parse(p))
    }

    // ---------- DNS 严格性 ----------

    private fun dnsQuery(domain: String, qdcount: Int = 1): ByteArray {
        val labels = domain.split(".").filter { it.isNotEmpty() }
        val name = ByteArray(labels.sumOf { it.length + 1 } + 1)
        var p = 0
        for (l in labels) {
            name[p++] = l.length.toByte()
            l.toByteArray(Charsets.US_ASCII).copyInto(name, p)
            p += l.length
        }
        name[p] = 0
        val out = ByteArray(12 + name.size + 4)
        out[0] = 0x11; out[1] = 0x22
        out[4] = 0
        out[5] = qdcount.toByte()
        name.copyInto(out, 12)
        val t = 12 + name.size
        out[t + 1] = 0x01
        out[t + 3] = 0x01
        return out
    }

    @Test
    fun rejectsMultiQuestionQueries() {
        assertNull(Dns.questionName(dnsQuery("a.com", qdcount = 2)))
        assertNull(Dns.nxdomain(dnsQuery("a.com", qdcount = 2)))
    }

    @Test
    fun rejectsMissingTerminator() {
        // 造一个走到数组末尾都没遇到 0 的「域名」
        val q = ByteArray(18)
        q[4] = 0
        q[5] = 1
        for (i in 12 until 18) q[i] = 1
        assertNull(Dns.questionName(q))
    }

    @Test
    fun rejectsOverlongLabel() {
        val q = dnsQuery("a.com")
        q[12] = 64 // 标签长度 64 > 63
        assertNull(Dns.questionName(q))
    }

    @Test
    fun rejectsTruncatedQuestion() {
        val q = dnsQuery("ads.example.com").copyOf(15) // 截断在域名中间
        assertNull(Dns.questionName(q))
    }

    @Test
    fun upstreamResponseMustMatchIdAndQr() {
        val q = dnsQuery("a.com")
        val ok = q.copyOf()
        ok[2] = (ok[2].toInt() or 0x80).toByte()
        org.junit.Assert.assertTrue(Dns.isResponseFor(q, ok, ok.size))

        val wrongId = ok.copyOf()
        wrongId[0] = 0x77
        org.junit.Assert.assertFalse(Dns.isResponseFor(q, wrongId, wrongId.size))

        val notResponse = q.copyOf()
        org.junit.Assert.assertFalse(Dns.isResponseFor(q, notResponse, notResponse.size))
    }
}
