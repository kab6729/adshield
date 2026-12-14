package com.xiyue.adshield

import com.xiyue.adshield.vpn.Dns
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DnsTest {

    /** 手搓一个查询包：id=0x1234, RD=1, 问题 = ads.example.com A IN */
    private fun query(domain: String): ByteArray {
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
        out[0] = 0x12; out[1] = 0x34
        out[2] = 0x01; out[3] = 0x00   // RD
        out[4] = 0x00; out[5] = 0x01   // QDCOUNT = 1
        name.copyInto(out, 12)
        val t = 12 + name.size
        out[t] = 0x00; out[t + 1] = 0x01   // QTYPE A
        out[t + 2] = 0x00; out[t + 3] = 0x01 // QCLASS IN
        return out
    }

    @Test
    fun parsesQuestionName() {
        assertEquals("ads.example.com", Dns.questionName(query("ads.example.com")))
        assertEquals("a.b.c.cn", Dns.questionName(query("a.b.c.cn")))
    }

    @Test
    fun nxdomainSetsFlags() {
        val q = query("ads.example.com")
        val r = Dns.nxdomain(q)
        assertNotNull(r)
        r!!

        // QR = 1
        assertTrue((r[2].toInt() and 0x80) != 0)
        // RCODE = 3
        assertEquals(3, r[3].toInt() and 0x0F)
        // ANCOUNT / NSCOUNT / ARCOUNT = 0
        assertEquals(0, r[6].toInt())
        assertEquals(0, r[7].toInt())
        assertEquals(0, r[8].toInt())
        assertEquals(0, r[9].toInt())
        assertEquals(0, r[10].toInt())
        assertEquals(0, r[11].toInt())
        // 问题段保留、ID 不变
        assertEquals(q[0], r[0])
        assertEquals(q[1], r[1])
        assertEquals(12 + "ads.example.com".length + 2 + 4, r.size)
    }

    @Test
    fun rejectsGarbage() {
        assertNull(Dns.questionName(ByteArray(3)))
        assertNull(Dns.nxdomain(ByteArray(3)))
    }
}
