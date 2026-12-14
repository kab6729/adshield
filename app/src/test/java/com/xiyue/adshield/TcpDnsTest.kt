package com.xiyue.adshield

import com.xiyue.adshield.vpn.DnsLengthPrefixParser
import com.xiyue.adshield.vpn.Ip4
import com.xiyue.adshield.vpn.Tcp
import com.xiyue.adshield.vpn.TcpConnectionState
import com.xiyue.adshield.vpn.TcpDnsResponder
import com.xiyue.adshield.vpn.TcpFlags
import com.xiyue.adshield.vpn.frameDns
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TcpDnsTest {

    private val server = byteArrayOf(192.toByte(), 0, 2, 2)
    private val client = byteArrayOf(192.toByte(), 0, 2, 1)

    @Test
    fun tcpPacketRoundTripAndChecksum() {
        val payload = byteArrayOf(1, 2, 3, 4, 5)
        val pkt = Tcp.buildPacket(
            server, client, 53, 40000,
            seq = 100L, ack = 200L,
            flags = TcpFlags.ACK or TcpFlags.PSH,
            window = 65535, payload = payload,
        )

        val ip = Ip4.parse(pkt)
        assertNotNull(ip)
        assertEquals(6, ip!!.protocol)

        val seg = Tcp.parse(pkt, ip.headerLength, ip.totalLength)
        assertNotNull(seg)
        seg!!
        assertEquals(53, seg.srcPort)
        assertEquals(40000, seg.dstPort)
        assertEquals(100L, seg.seq)
        assertEquals(200L, seg.ack)
        assertEquals(TcpFlags.ACK or TcpFlags.PSH, seg.flags)
        assertArrayEquals(payload, seg.payload)
        assertTrue(Tcp.verifyChecksum(pkt))
    }

    @Test
    fun tcpChecksumDetectsCorruption() {
        val pkt = Tcp.buildPacket(server, client, 53, 40000, 1L, 2L, TcpFlags.ACK, 65535, byteArrayOf(9, 8, 7))
        assertTrue(Tcp.verifyChecksum(pkt))
        pkt[24] = (pkt[24].toInt() xor 0xFF).toByte()
        assertFalse(Tcp.verifyChecksum(pkt))
    }

    private fun sampleQuery(id: Int = 0x1234): ByteArray {
        val name = byteArrayOf(3, 'a'.code.toByte(), 'b'.code.toByte(), 'c'.code.toByte(), 0)
        val out = ByteArray(12 + name.size + 4)
        out[0] = ((id shr 8) and 0xFF).toByte()
        out[1] = (id and 0xFF).toByte()
        out[4] = 0; out[5] = 1
        name.copyInto(out, 12)
        val t = 12 + name.size
        out[t + 1] = 1
        out[t + 3] = 1
        return out
    }

    @Test
    fun lengthPrefixParserHandlesChunking() {
        val q = sampleQuery()
        val framed = frameDns(q)
        val parser = DnsLengthPrefixParser()

        // 逐字节喂入
        val got = ArrayList<ByteArray>()
        for (b in framed) {
            got.addAll(parser.feed(byteArrayOf(b)))
        }
        assertEquals(1, got.size)
        assertArrayEquals(q, got[0])

        // 两条消息粘在一起 + 一条不完整
        val parser2 = DnsLengthPrefixParser()
        val combined = frameDns(q) + frameDns(q) + framed.copyOfRange(0, 2)
        val got2 = parser2.feed(combined)
        assertEquals(2, got2.size)
        assertArrayEquals(q, got2[0])
        assertArrayEquals(q, got2[1])
        assertEquals(2, parser2.bufferedSize())
    }

    @Test
    fun connectionStateInOrderAndRetransmit() {
        val st = TcpConnectionState(initialClientSeq = 1001L, initialServerSeq = 5001L, nowMs = 0L)
        val q = sampleQuery()
        val framed = frameDns(q)

        val r1 = st.onSegment(1001L, TcpFlags.ACK or TcpFlags.PSH, framed, 10L)
        assertTrue(r1.ackNeeded)
        assertEquals(1, r1.queries.size)
        assertArrayEquals(q, r1.queries[0])
        assertEquals(1001L + framed.size, st.nextClientSeq)

        // 客户端重传同样的段：不能再次产出查询
        val r2 = st.onSegment(1001L, TcpFlags.ACK or TcpFlags.PSH, framed, 20L)
        assertTrue(r2.ackNeeded)
        assertTrue(r2.queries.isEmpty())

        // 乱序（seq 超前）：丢弃，不产出
        val r3 = st.onSegment(st.nextClientSeq + 100, TcpFlags.ACK, framed, 30L)
        assertTrue(r3.queries.isEmpty())
    }

    @Test
    fun connectionStateFinCloses() {
        val st = TcpConnectionState(initialClientSeq = 1001L, initialServerSeq = 5001L, nowMs = 0L)
        val r = st.onSegment(1001L, TcpFlags.FIN or TcpFlags.ACK, ByteArray(0), 10L)
        assertTrue(r.closed)
        assertTrue(r.ackNeeded)
        assertEquals(1002L, st.nextClientSeq)
    }

    @Test
    fun responderAnswersDnsOverTcp() {
        val sent = ArrayList<ByteArray>()
        var nowMs = 0L
        val responder = TcpDnsResponder(
            serverAddress = server,
            writer = { sent.add(it) },
            resolver = { q ->
                val r = q.copyOf()
                r[2] = (r[2].toInt() or 0x80).toByte()
                r
            },
            now = { nowMs },
        )
        val port = 40000

        // SYN
        responder.onPacket(client, port, 1000L, 0L, TcpFlags.SYN, ByteArray(0))
        assertEquals(1, sent.size)
        val synAckIp = Ip4.parse(sent[0])!!
        val synAck = Tcp.parse(sent[0], synAckIp.headerLength, synAckIp.totalLength)!!
        assertTrue((synAck.flags and TcpFlags.SYN) != 0)
        assertTrue((synAck.flags and TcpFlags.ACK) != 0)
        assertEquals(1001L, synAck.ack)
        val iss = synAck.seq

        // ACK + 数据
        val query = sampleQuery(0x4242)
        responder.onPacket(client, port, 1001L, iss + 1, TcpFlags.ACK or TcpFlags.PSH, frameDns(query))
        assertTrue(sent.size >= 2)
        // 应答器可能先发 PSH 数据段再补一个纯 ACK；找带载荷的那一段
        val dataSegments = sent.drop(1).mapNotNull { pkt ->
            val ip = Ip4.parse(pkt) ?: return@mapNotNull null
            Tcp.parse(pkt, ip.headerLength, ip.totalLength)
        }.filter { it.payload.isNotEmpty() }
        assertTrue(dataSegments.isNotEmpty())
        val resp = dataSegments.first()
        assertEquals(53, resp.srcPort)
        assertEquals(port, resp.dstPort)
        assertEquals(iss + 1, resp.seq)
        assertTrue((resp.flags and TcpFlags.PSH) != 0)
        val msgs = DnsLengthPrefixParser().feed(resp.payload)
        assertEquals(1, msgs.size)
        assertTrue(DnsHelper.isResponseFor(query, msgs[0]))

        // FIN
        val nextSeq = 1001L + frameDns(query).size
        responder.onPacket(client, port, nextSeq, iss + 1, TcpFlags.FIN or TcpFlags.ACK, ByteArray(0))
        assertEquals(0, responder.connectionCount())
    }

    @Test
    fun responderRejectsBeyondMaxConnections() {
        val sent = ArrayList<ByteArray>()
        val responder = TcpDnsResponder(
            serverAddress = server,
            maxConnections = 1,
            writer = { sent.add(it) },
            resolver = { it },
            now = { 0L },
        )
        responder.onPacket(client, 40000, 1L, 0L, TcpFlags.SYN, ByteArray(0))
        responder.onPacket(client, 40001, 1L, 0L, TcpFlags.SYN, ByteArray(0))
        assertEquals(1, responder.connectionCount())
        val last = sent.last()
        val ip = Ip4.parse(last)!!
        val seg = Tcp.parse(last, ip.headerLength, ip.totalLength)!!
        assertTrue((seg.flags and TcpFlags.RST) != 0)
    }

    @Test
    fun idleConnectionsAreReclaimed() {
        val sent = ArrayList<ByteArray>()
        var nowMs = 0L
        val responder = TcpDnsResponder(
            serverAddress = server,
            idleTimeoutMs = 1000L,
            writer = { sent.add(it) },
            resolver = { it },
            now = { nowMs },
        )
        responder.onPacket(client, 40000, 1L, 0L, TcpFlags.SYN, ByteArray(0))
        assertEquals(1, responder.connectionCount())
        nowMs = 5000L
        // 任意包触发清理
        responder.onPacket(client, 40001, 1L, 0L, TcpFlags.ACK, ByteArray(0))
        assertEquals(0, responder.connectionCount())
    }

    @Test
    fun tcpParseRejectsShortOrBadOffset() {
        assertNull(Tcp.parse(ByteArray(10), 20, 10))
        val pkt = Tcp.buildPacket(server, client, 53, 40000, 1L, 1L, TcpFlags.ACK, 65535, ByteArray(0))
        assertNull(Tcp.parse(pkt, 20, pkt.size, -1))
        // 数据偏移字段非法（< 5）
        pkt[20 + 12] = 0
        assertNull(Tcp.parse(pkt, 20, pkt.size))
    }

    /** 用 Dns 的校验逻辑做一次独立断言（避免测试里自己写一套）。 */
    private object DnsHelper {
        fun isResponseFor(query: ByteArray, response: ByteArray): Boolean = com.xiyue.adshield.vpn.Dns.isResponseFor(query, response)
    }
}