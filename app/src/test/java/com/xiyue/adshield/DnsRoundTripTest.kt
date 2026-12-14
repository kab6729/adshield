package com.xiyue.adshield

import com.xiyue.adshield.vpn.Dns
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DnsRoundTripTest {

    private fun query(domain: String = "ads.example.com"): ByteArray {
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
        out[2] = 0x01 // RD
        out[4] = 0x00; out[5] = 0x01
        name.copyInto(out, 12)
        val t = 12 + name.size
        out[t + 1] = 0x01
        out[t + 3] = 0x01
        return out
    }

    private fun qdCount(b: ByteArray) = ((b[4].toInt() and 0xFF) shl 8) or (b[5].toInt() and 0xFF)

    @Test
    fun nxdomainRoundTrip() {
        val q = query()
        val r = Dns.nxdomain(q)
        assertNotNull(r)
        r!!

        assertEquals(q[0], r[0])
        assertEquals(q[1], r[1])
        assertTrue((r[2].toInt() and 0x80) != 0)      // QR
        assertEquals(3, r[3].toInt() and 0x0F)        // RCODE
        assertEquals(1, qdCount(r))
        assertEquals(0, r[6].toInt() and 0xFF)        // ANCOUNT
        assertEquals(0, r[8].toInt() and 0xFF)        // NSCOUNT
        assertEquals(0, r[10].toInt() and 0xFF)       // ARCOUNT

        // Question 段与原请求一致
        val qq = Dns.parseQuestion(q)!!
        assertArrayEquals(q.copyOfRange(12, qq.endOffset), r.copyOfRange(12, qq.endOffset))

        // RD 保留，RA 置位，Z 清零
        assertTrue((r[2].toInt() and 0x01) != 0)
        assertTrue((r[3].toInt() and 0x80) != 0)
        assertEquals(0, r[3].toInt() and 0x70)
    }

    @Test
    fun servfailRoundTrip() {
        val r = Dns.servfail(query())!!
        assertEquals(2, r[3].toInt() and 0x0F)
    }

    @Test
    fun isResponseForAcceptsOurOwnAnswer() {
        val q = query()
        assertTrue(Dns.isResponseFor(q, Dns.nxdomain(q)!!))
    }

    @Test
    fun rejectsMismatchedQuestion() {
        val q = query("ads.example.com")
        val other = query("track.example.com")
        val response = Dns.nxdomain(other)!!
        assertFalse(Dns.isResponseFor(q, response))
    }

    @Test
    fun rejectsWrongOpcode() {
        val q = query()
        val r = Dns.nxdomain(q)!!
        r[2] = (r[2].toInt() or 0x08).toByte() // opcode 位被改
        assertFalse(Dns.isResponseFor(q, r))
    }

    @Test
    fun rejectsResponseWithZeroQdcount() {
        val q = query()
        val r = Dns.nxdomain(q)!!
        r[4] = 0; r[5] = 0
        assertFalse(Dns.isResponseFor(q, r))
    }

    private fun assertArrayEquals(a: ByteArray, b: ByteArray) {
        org.junit.Assert.assertArrayEquals(a, b)
    }
}
