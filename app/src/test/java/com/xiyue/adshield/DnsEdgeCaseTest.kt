package com.xiyue.adshield

import com.xiyue.adshield.vpn.Dns
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DnsEdgeCaseTest {

    private fun rawQuery(nameBytes: ByteArray, qdcount: Int = 1): ByteArray {
        val out = ByteArray(12 + nameBytes.size + 4)
        out[4] = (qdcount shr 8).toByte()
        out[5] = qdcount.toByte()
        nameBytes.copyInto(out, 12)
        val t = 12 + nameBytes.size
        out[t + 1] = 0x01
        out[t + 3] = 0x01
        return out
    }

    /** 255 字节的域名（含根标签）是上限，256 必须拒。 */
    @Test
    fun nameLengthBoundary() {
        // 构造 4 个 63 字节标签：4*64 + 1 = 257，超限
        val labels = 4
        val bytes = ByteArray(labels * 64 + 1)
        var p = 0
        repeat(labels) {
            bytes[p++] = 63
            repeat(63) { bytes[p++] = 'a'.code.toByte() }
        }
        bytes[p] = 0
        assertNull(Dns.questionName(rawQuery(bytes)))
    }

    @Test
    fun normalNameStillWorks() {
        val bytes = byteArrayOf(
            3, 'a'.code.toByte(), 'b'.code.toByte(), 'c'.code.toByte(),
            3, 'c'.code.toByte(), 'o'.code.toByte(), 'm'.code.toByte(),
            0
        )
        val q = rawQuery(bytes)
        assertNotNull(Dns.questionName(q))
        assertTrue(Dns.isQuery(q))
    }

    @Test
    fun responsePacketIsNotTreatedAsQuery() {
        val bytes = byteArrayOf(1, 'a'.code.toByte(), 0)
        val q = rawQuery(bytes)
        assertTrue(Dns.isQuery(q))

        val r = q.copyOf()
        r[2] = (r[2].toInt() or 0x80).toByte()
        assertFalse(Dns.isQuery(r))
    }

    @Test
    fun qdcountZeroRejected() {
        val bytes = byteArrayOf(1, 'a'.code.toByte(), 0)
        assertNull(Dns.questionName(rawQuery(bytes, qdcount = 0)))
    }
}
