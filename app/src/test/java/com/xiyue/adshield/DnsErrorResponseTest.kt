package com.xiyue.adshield

import com.xiyue.adshield.vpn.Dns
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DnsErrorResponseTest {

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
        out[0] = 0x55; out[1] = 0x66
        out[2] = 0x01
        out[4] = 0x00; out[5] = 0x01
        name.copyInto(out, 12)
        val t = 12 + name.size
        out[t + 1] = 0x01
        out[t + 3] = 0x01
        return out
    }

    @Test
    fun servfailCarriesRcode2() {
        val r = Dns.servfail(query("ads.example.com"))
        assertNotNull(r)
        r!!
        assertTrue((r[2].toInt() and 0x80) != 0)
        assertEquals(2, r[3].toInt() and 0x0F)
        assertEquals(0, r[6].toInt())
        assertEquals(0x55, r[0].toInt() and 0xFF)
    }

    @Test
    fun nxdomainStillRcode3() {
        val r = Dns.nxdomain(query("ads.example.com"))
        assertNotNull(r)
        assertEquals(3, r!![3].toInt() and 0x0F)
    }

    @Test
    fun garbageReturnsNull() {
        org.junit.Assert.assertNull(Dns.servfail(ByteArray(3)))
    }
}
