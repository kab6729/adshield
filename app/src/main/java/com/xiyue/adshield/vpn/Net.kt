package com.xiyue.adshield.vpn

/**
 * 只处理 IPv4 + UDP + DNS 的最小实现。
 * 因为隧道里只有 DNS 流量（路由只有一个 /32），不需要 TCP 栈。
 */
object Ip4 {

    class Header(
        val sourceAddress: ByteArray,
        val destAddress: ByteArray,
        val protocol: Int,
        val headerLength: Int,
        val totalLength: Int,
    )

    fun parse(packet: ByteArray, offset: Int = 0): Header? {
        if (packet.size - offset < 20) return null
        val versionAndIhl = packet[offset].toInt() and 0xFF
        if ((versionAndIhl shr 4) != 4) return null
        val ihl = (versionAndIhl and 0x0F) * 4
        if (ihl < 20 || packet.size - offset < ihl) return null
        val total = ((packet[offset + 2].toInt() and 0xFF) shl 8) or
            (packet[offset + 3].toInt() and 0xFF)
        if (total < ihl) return null
        val proto = packet[offset + 9].toInt() and 0xFF
        return Header(
            sourceAddress = packet.copyOfRange(offset + 12, offset + 16),
            destAddress = packet.copyOfRange(offset + 16, offset + 20),
            protocol = proto,
            headerLength = ihl,
            totalLength = total,
        )
    }

    /** 组装一个 IPv4 + UDP 包，源/目的与来时相反。 */
    fun buildUdp(
        sourceAddress: ByteArray,
        destAddress: ByteArray,
        sourcePort: Int,
        destPort: Int,
        payload: ByteArray,
    ): ByteArray {
        val udpLength = 8 + payload.size
        val totalLength = 20 + udpLength
        val p = ByteArray(totalLength)

        p[0] = 0x45
        p[1] = 0
        p[2] = (totalLength shr 8).toByte()
        p[3] = totalLength.toByte()
        p[4] = 0
        p[5] = 0
        p[6] = 0x40
        p[7] = 0
        p[8] = 64
        p[9] = 17
        p[10] = 0
        p[11] = 0
        sourceAddress.copyInto(p, 12)
        destAddress.copyInto(p, 16)

        val ipChecksum = checksum(p, 0, 20)
        p[10] = (ipChecksum shr 8).toByte()
        p[11] = ipChecksum.toByte()

        val u = 20
        p[u] = (sourcePort shr 8).toByte()
        p[u + 1] = sourcePort.toByte()
        p[u + 2] = (destPort shr 8).toByte()
        p[u + 3] = destPort.toByte()
        p[u + 4] = (udpLength shr 8).toByte()
        p[u + 5] = udpLength.toByte()
        p[u + 6] = 0
        p[u + 7] = 0
        payload.copyInto(p, u + 8)

        val udpChecksum = udpChecksum(sourceAddress, destAddress, p, u, udpLength)
        p[u + 6] = (udpChecksum shr 8).toByte()
        p[u + 7] = udpChecksum.toByte()
        return p
    }

    fun checksum(buf: ByteArray, offset: Int, length: Int): Int {
        var sum = 0
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            sum += ((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < end) sum += (buf[i].toInt() and 0xFF) shl 8
        while ((sum shr 16) != 0) sum = (sum and 0xFFFF) + (sum shr 16)
        return sum.inv() and 0xFFFF
    }

    private fun udpChecksum(
        src: ByteArray,
        dst: ByteArray,
        packet: ByteArray,
        udpOffset: Int,
        udpLength: Int,
    ): Int {
        var sum = 0
        var i = 0
        while (i < 4) {
            sum += ((src[i].toInt() and 0xFF) shl 8) or (src[i + 1].toInt() and 0xFF)
            sum += ((dst[i].toInt() and 0xFF) shl 8) or (dst[i + 1].toInt() and 0xFF)
            i += 2
        }
        sum += 17
        sum += udpLength

        var j = udpOffset
        val end = udpOffset + udpLength
        while (j + 1 < end) {
            sum += ((packet[j].toInt() and 0xFF) shl 8) or (packet[j + 1].toInt() and 0xFF)
            j += 2
        }
        if (j < end) sum += (packet[j].toInt() and 0xFF) shl 8

        while ((sum shr 16) != 0) sum = (sum and 0xFFFF) + (sum shr 16)
        val result = sum.inv() and 0xFFFF
        return if (result == 0) 0xFFFF else result
    }
}

object Udp {

    class Datagram(
        val sourcePort: Int,
        val destPort: Int,
        val payload: ByteArray,
    )

    fun parse(packet: ByteArray, ipHeaderLength: Int, ipTotalLength: Int): Datagram? {
        if (packet.size < ipHeaderLength + 8) return null
        val sp = ((packet[ipHeaderLength].toInt() and 0xFF) shl 8) or
            (packet[ipHeaderLength + 1].toInt() and 0xFF)
        val dp = ((packet[ipHeaderLength + 2].toInt() and 0xFF) shl 8) or
            (packet[ipHeaderLength + 3].toInt() and 0xFF)
        val len = ((packet[ipHeaderLength + 4].toInt() and 0xFF) shl 8) or
            (packet[ipHeaderLength + 5].toInt() and 0xFF)
        val dataLength = len - 8
        if (dataLength <= 0) return null
        val start = ipHeaderLength + 8
        val end = start + dataLength
        if (end > packet.size) return null
        return Datagram(sp, dp, packet.copyOfRange(start, end))
    }
}

object Dns {

    private const val HEADER_SIZE = 12

    /** 取第一个问题的域名；不处理压缩指针（查询里本来也不该有）。 */
    fun questionName(query: ByteArray): String? {
        if (query.size < HEADER_SIZE + 5) return null
        val qdCount = ((query[4].toInt() and 0xFF) shl 8) or (query[5].toInt() and 0xFF)
        if (qdCount < 1) return null
        var i = HEADER_SIZE
        val sb = StringBuilder()
        while (i < query.size) {
            val len = query[i].toInt() and 0xFF
            if (len == 0) break
            if ((len and 0xC0) != 0) return null
            if (i + 1 + len > query.size) return null
            if (sb.isNotEmpty()) sb.append('.')
            sb.append(String(query, i + 1, len, Charsets.US_ASCII))
            i += 1 + len
        }
        if (sb.isEmpty()) return null
        return sb.toString().lowercase()
    }

    /** 队列拥堵时回 SERVFAIL，让客户端立刻重试，而不是干等到超时。 */
    fun servfail(query: ByteArray): ByteArray? = errorResponse(query, 2)

    /** 伪造 NXDOMAIN：保留问题段，清掉 answer/authority/additional。 */
    fun nxdomain(query: ByteArray): ByteArray? = errorResponse(query, 3)

    private fun errorResponse(query: ByteArray, rcode: Int): ByteArray? {
        // 重构时漏了这个长度检查，单元测试当场抓到（ByteArray(3) 会越界）
        if (query.size < HEADER_SIZE + 5) return null
        val qdCount = ((query[4].toInt() and 0xFF) shl 8) or (query[5].toInt() and 0xFF)
        if (qdCount < 1) return null

        var i = HEADER_SIZE
        while (i < query.size) {
            val len = query[i].toInt() and 0xFF
            if (len == 0) {
                i += 1
                break
            }
            if ((len and 0xC0) != 0) return null
            i += 1 + len
        }
        if (i + 4 > query.size) return null
        val questionEnd = i + 4

        val out = query.copyOf(questionEnd)
        out[2] = (query[2].toInt() or 0x80).toByte()
        out[3] = ((query[3].toInt() and 0x70) or 0x80 or (rcode and 0x0F)).toByte()
        out[6] = 0
        out[7] = 0
        out[8] = 0
        out[9] = 0
        out[10] = 0
        out[11] = 0
        return out
    }
}
