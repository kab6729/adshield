package com.xiyue.adshield.vpn

import java.io.ByteArrayOutputStream
import java.util.concurrent.ThreadLocalRandom

object TcpFlags {
    const val FIN = 0x01
    const val SYN = 0x02
    const val RST = 0x04
    const val PSH = 0x08
    const val ACK = 0x10
    const val URG = 0x20
}

/**
 * 最小 TCP 报文处理：解析 / 构造 IPv4+TCP（校验和正确）。
 * 只覆盖 DNS over TCP 需要的字段，不做选项、窗口缩放等。
 */
object Tcp {

    private const val MIN_HEADER = 20

    class Segment(
        val srcPort: Int,
        val dstPort: Int,
        val seq: Long,
        val ack: Long,
        val flags: Int,
        val window: Int,
        val payload: ByteArray,
    )

    fun parse(
        packet: ByteArray,
        ipHeaderLength: Int,
        ipTotalLength: Int,
        ipOffset: Int = 0,
    ): Segment? {
        if (ipOffset < 0 || ipOffset > packet.size) return null
        if (ipHeaderLength < 20) return null
        if (ipTotalLength < ipHeaderLength + MIN_HEADER) return null
        if (ipTotalLength > packet.size - ipOffset) return null

        val ipEnd = ipOffset + ipTotalLength
        val start = ipOffset + ipHeaderLength
        if (start + MIN_HEADER > ipEnd) return null

        val dataOffset = ((packet[start + 12].toInt() and 0xF0) shr 4) * 4
        if (dataOffset < MIN_HEADER) return null
        if (start + dataOffset > ipEnd) return null

        val sp = u16(packet, start)
        val dp = u16(packet, start + 2)
        val seq = u32(packet, start + 4)
        val ack = u32(packet, start + 8)
        val flags = packet[start + 13].toInt() and 0xFF
        val window = u16(packet, start + 14)
        val payload = packet.copyOfRange(start + dataOffset, ipEnd)
        return Segment(sp, dp, seq, ack, flags, window, payload)
    }

    fun buildPacket(
        srcAddress: ByteArray,
        dstAddress: ByteArray,
        srcPort: Int,
        dstPort: Int,
        seq: Long,
        ack: Long,
        flags: Int,
        window: Int,
        payload: ByteArray,
    ): ByteArray {
        val total = 20 + MIN_HEADER + payload.size
        val p = ByteArray(total)

        // IPv4 头
        p[0] = 0x45
        p[1] = 0
        p[2] = (total shr 8).toByte()
        p[3] = total.toByte()
        p[4] = 0
        p[5] = 0
        p[6] = 0x40
        p[7] = 0
        p[8] = 64
        p[9] = 6
        p[10] = 0
        p[11] = 0
        srcAddress.copyInto(p, 12)
        dstAddress.copyInto(p, 16)
        val ipSum = Ip4.checksum(p, 0, 20)
        p[10] = (ipSum shr 8).toByte()
        p[11] = ipSum.toByte()

        // TCP 头
        val t = 20
        p[t] = (srcPort shr 8).toByte()
        p[t + 1] = srcPort.toByte()
        p[t + 2] = (dstPort shr 8).toByte()
        p[t + 3] = dstPort.toByte()
        p[t + 4] = (seq ushr 24).toByte()
        p[t + 5] = (seq ushr 16).toByte()
        p[t + 6] = (seq ushr 8).toByte()
        p[t + 7] = seq.toByte()
        p[t + 8] = (ack ushr 24).toByte()
        p[t + 9] = (ack ushr 16).toByte()
        p[t + 10] = (ack ushr 8).toByte()
        p[t + 11] = ack.toByte()
        p[t + 12] = ((MIN_HEADER / 4) shl 4).toByte()
        p[t + 13] = flags.toByte()
        p[t + 14] = (window shr 8).toByte()
        p[t + 15] = window.toByte()
        p[t + 16] = 0
        p[t + 17] = 0
        payload.copyInto(p, t + MIN_HEADER)

        val tcpLen = MIN_HEADER + payload.size
        val raw = Ip4.transportChecksum(srcAddress, dstAddress, 6, p, t, tcpLen)
        val tcpSum = if (raw == 0) 0xFFFF else raw
        p[t + 16] = (tcpSum shr 8).toByte()
        p[t + 17] = tcpSum.toByte()
        return p
    }

    /** 校验一个完整 IPv4+TCP 包的 TCP 校验和（含校验和字段求和后应为 0）。 */
    fun verifyChecksum(packet: ByteArray, ipOffset: Int = 0): Boolean {
        val ip = Ip4.parse(packet, ipOffset) ?: return false
        val tcpStart = ipOffset + ip.headerLength
        val tcpLen = ip.totalLength - ip.headerLength
        if (tcpLen < MIN_HEADER) return false
        // 把校验和字段一起算：结果应为 0
        val sum = Ip4.transportChecksum(
            ip.sourceAddress, ip.destAddress, 6, packet, tcpStart, tcpLen
        )
        // transportChecksum 对含校验和字段的数据计算时：和为 0xFFFF → inv = 0
        return sum == 0
    }

    private fun u16(b: ByteArray, o: Int): Int =
        ((b[o].toInt() and 0xFF) shl 8) or (b[o + 1].toInt() and 0xFF)

    private fun u32(b: ByteArray, o: Int): Long =
        ((b[o].toLong() and 0xFF) shl 24) or
            ((b[o + 1].toLong() and 0xFF) shl 16) or
            ((b[o + 2].toLong() and 0xFF) shl 8) or
            (b[o + 3].toLong() and 0xFF)
}

/** DNS over TCP 的 2 字节长度前缀拆包器。 */
class DnsLengthPrefixParser(private val maxMessage: Int = 65535) {

    private val buffer = ByteArrayOutputStream()

    fun feed(bytes: ByteArray): List<ByteArray> {
        buffer.write(bytes)
        val data = buffer.toByteArray()
        buffer.reset()
        val out = ArrayList<ByteArray>()
        var pos = 0
        while (data.size - pos >= 2) {
            val len = ((data[pos].toInt() and 0xFF) shl 8) or (data[pos + 1].toInt() and 0xFF)
            if (len == 0) {
                pos += 2
                continue
            }
            if (len > maxMessage) {
                // 非法长度：丢弃已缓冲内容，等待连接被关闭/重建
                pos = data.size
                break
            }
            if (data.size - pos - 2 < len) break
            out.add(data.copyOfRange(pos + 2, pos + 2 + len))
            pos += 2 + len
        }
        if (pos < data.size) {
            buffer.write(data, pos, data.size - pos)
        }
        return out
    }

    fun reset() {
        buffer.reset()
    }

    fun bufferedSize(): Int = buffer.size()
}

fun frameDns(message: ByteArray): ByteArray {
    val size = message.size
    val out = ByteArray(2 + size)
    out[0] = ((size shr 8) and 0xFF).toByte()
    out[1] = (size and 0xFF).toByte()
    message.copyInto(out, 2)
    return out
}

/**
 * 单条 TCP 连接的状态：客户端/服务端的下一个序号、乱序容忍、长度前缀重组、FIN/RST。
 * 纯逻辑，不依赖 Android，可单测。
 */
class TcpConnectionState(
    initialClientSeq: Long,   // 收到 SYN 后，下一次期望的客户端序号 = SYN.seq + 1
    initialServerSeq: Long,   // SYN-ACK 已发出后，下一次要发的服务端序号 = iss + 1
    nowMs: Long,
) {
    /** 刚发出的 SYN 的序号（用于重传 SYN 时重发同一个 SYN-ACK）。 */
    val initialServerSeq: Long = initialServerSeq - 1
    var nextClientSeq: Long = initialClientSeq
    var nextServerSeq: Long = initialServerSeq
    var lastActivity: Long = nowMs
    var closed: Boolean = false
    val parser = DnsLengthPrefixParser()

    class Result(
        val ackNeeded: Boolean,
        val queries: List<ByteArray>,
        val closed: Boolean,
        val reset: Boolean,
    )

    fun onSegment(seq: Long, flags: Int, payload: ByteArray, nowMs: Long): Result {
        lastActivity = nowMs
        if (closed) return Result(false, emptyList(), true, false)
        if ((flags and TcpFlags.RST) != 0) {
            closed = true
            return Result(false, emptyList(), true, true)
        }

        val accepted: ByteArray = when {
            payload.isEmpty() -> ByteArray(0)
            seq == nextClientSeq -> {
                nextClientSeq += payload.size
                payload
            }
            seq < nextClientSeq -> {
                val skip = nextClientSeq - seq
                if (skip >= payload.size) {
                    ByteArray(0)
                } else {
                    val slice = payload.copyOfRange(skip.toInt(), payload.size)
                    nextClientSeq += slice.size
                    slice
                }
            }
            else -> ByteArray(0) // seq 超前：乱序/重叠，丢弃，等客户端重传
        }

        val queries = if (accepted.isNotEmpty()) parser.feed(accepted) else emptyList()
        val fin = (flags and TcpFlags.FIN) != 0
        if (fin) {
            nextClientSeq += 1
            closed = true
        }
        return Result(payload.isNotEmpty() || fin, queries, closed, false)
    }
}

/**
 * 面向 tun 的 TCP DNS 应答端。
 * 每个连接一个状态；全局连接数有界；空闲连接自动回收；
 * 同一个连接的状态在 conn 对象上同步；写包交给 writer（VpnTunnel 负责加锁写 tun）。
 */
class TcpDnsResponder(
    private val serverAddress: ByteArray,
    private val serverPort: Int = 53,
    private val maxConnections: Int = 32,
    private val idleTimeoutMs: Long = 10_000L,
    private val maxSegmentPayload: Int = 1400,
    private val writer: (ByteArray) -> Unit,
    private val resolver: (ByteArray) -> ByteArray?,
    private val now: () -> Long = { System.currentTimeMillis() },
) {

    private class Connection(
        val state: TcpConnectionState,
        val clientAddress: ByteArray,
        val clientPort: Int,
    )

    private val lock = Any()
    private val connections = LinkedHashMap<String, Connection>()

    private fun keyOf(clientAddress: ByteArray, clientPort: Int): String =
        clientPort.toString() + "/" + clientAddress.joinToString(".")

    fun onPacket(
        clientAddress: ByteArray,
        clientPort: Int,
        seq: Long,
        ack: Long,
        flags: Int,
        payload: ByteArray,
    ) {
        val key = keyOf(clientAddress, clientPort)
        val isSyn = (flags and TcpFlags.SYN) != 0 && (flags and TcpFlags.ACK) == 0
        if (isSyn) {
            onSyn(key, clientAddress, clientPort, seq)
            return
        }

        val nowMs = now()
        cleanup(nowMs)
        val conn = synchronized(lock) { connections[key] } ?: return

        val outPackets = ArrayList<ByteArray>()
        var remove = false
        synchronized(conn.state) {
            val st = conn.state
            val result = st.onSegment(seq, flags, payload, nowMs)
            remove = result.closed
            if (!result.reset) {
                // 先把已收到的查询应答完，再处理 FIN —— 客户端可能半关闭后才等响应
                for (q in result.queries) {
                    val resp = try {
                        resolver(q)
                    } catch (e: Exception) {
                        null
                    } ?: continue
                    val framed = frameDns(resp)
                    var off = 0
                    while (off < framed.size) {
                        val n = minOf(maxSegmentPayload, framed.size - off)
                        val chunk = framed.copyOfRange(off, off + n)
                        outPackets.add(
                            Tcp.buildPacket(
                                serverAddress, conn.clientAddress, serverPort, conn.clientPort,
                                st.nextServerSeq, st.nextClientSeq,
                                TcpFlags.ACK or TcpFlags.PSH, 65535, chunk
                            )
                        )
                        st.nextServerSeq += n
                        off += n
                    }
                }
                if (result.ackNeeded) {
                    val outFlags = if (result.closed) {
                        TcpFlags.FIN or TcpFlags.ACK
                    } else {
                        TcpFlags.ACK
                    }
                    outPackets.add(
                        Tcp.buildPacket(
                            serverAddress, conn.clientAddress, serverPort, conn.clientPort,
                            st.nextServerSeq, st.nextClientSeq, outFlags, 65535, ByteArray(0)
                        )
                    )
                    if (result.closed) st.nextServerSeq += 1
                }
            }
        }

        for (p in outPackets) writer(p)
        if (remove) {
            synchronized(lock) {
                if (connections[key] === conn) connections.remove(key)
            }
        }
        cleanup(now())
    }

    private fun onSyn(key: String, clientAddress: ByteArray, clientPort: Int, seq: Long) {
        val nowMs = now()
        cleanup(nowMs)
        val outPackets = ArrayList<ByteArray>()
        synchronized(lock) {
            val existing = connections[key]
            if (existing != null) {
                // 重传的 SYN：重发同一个 SYN-ACK
                synchronized(existing.state) {
                    outPackets.add(
                        Tcp.buildPacket(
                            serverAddress, clientAddress, serverPort, clientPort,
                            existing.state.initialServerSeq, existing.state.nextClientSeq,
                            TcpFlags.SYN or TcpFlags.ACK, 65535, ByteArray(0)
                        )
                    )
                }
            } else if (connections.size >= maxConnections) {
                // 连接数到上限：回 RST，不建状态
                outPackets.add(
                    Tcp.buildPacket(
                        serverAddress, clientAddress, serverPort, clientPort,
                        0L, seq + 1, TcpFlags.RST or TcpFlags.ACK, 0, ByteArray(0)
                    )
                )
            } else {
                val iss = ThreadLocalRandom.current().nextLong(1L, 0x7FFF_FFFFL)
                val state = TcpConnectionState(
                    initialClientSeq = seq + 1,
                    initialServerSeq = iss + 1,
                    nowMs = nowMs,
                )
                connections[key] = Connection(state, clientAddress.copyOf(), clientPort)
                outPackets.add(
                    Tcp.buildPacket(
                        serverAddress, clientAddress, serverPort, clientPort,
                        iss, seq + 1, TcpFlags.SYN or TcpFlags.ACK, 65535, ByteArray(0)
                    )
                )
            }
        }
        for (p in outPackets) writer(p)
    }

    private fun cleanup(nowMs: Long) {
        synchronized(lock) {
            val it = connections.entries.iterator()
            while (it.hasNext()) {
                val entry = it.next()
                val last = synchronized(entry.value.state) { entry.value.state.lastActivity }
                if (nowMs - last > idleTimeoutMs) {
                    it.remove()
                }
            }
        }
    }

    fun connectionCount(): Int = synchronized(lock) { connections.size }

    fun close() {
        synchronized(lock) {
            connections.clear()
        }
    }
}