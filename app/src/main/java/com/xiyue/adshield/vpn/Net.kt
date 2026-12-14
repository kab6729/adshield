package com.xiyue.adshield.vpn

/**
 * 只处理 IPv4 + UDP + DNS 的最小实现。
 * 因为隧道里只有 DNS 流量（路由只有一个 /32），不需要 TCP 栈。
 *
 * 边界原则：任何声明长度都必须和实际数据长度互相校验，解析器不接受「可能对」的报文。
 */
object Ip4 {

    private const val MIN_HEADER = 20

    class Header(
        val sourceAddress: ByteArray,
        val destAddress: ByteArray,
        val protocol: Int,
        val headerLength: Int,
        val totalLength: Int,
    )

    fun parse(packet: ByteArray, offset: Int = 0): Header? {
        if (packet.size - offset < MIN_HEADER) return null
        val versionAndIhl = packet[offset].toInt() and 0xFF
        if ((versionAndIhl shr 4) != 4) return null

        val ihl = (versionAndIhl and 0x0F) * 4
        if (ihl < MIN_HEADER) return null
        if (packet.size - offset < ihl) return null

        val total = ((packet[offset + 2].toInt() and 0xFF) shl 8) or
            (packet[offset + 3].toInt() and 0xFF)
        if (total < ihl) return null
        // 声明的总长不能超过实际收到的字节数
        if (total > packet.size - offset) return null

        // 分片：MF 置位或片偏移非零一律拒绝（MVP 不做重组）
        val flagsAndOffset = ((packet[offset + 6].toInt() and 0xFF) shl 8) or
            (packet[offset + 7].toInt() and 0xFF)
        if ((flagsAndOffset and 0x2000) != 0) return null // MF
        if ((flagsAndOffset and 0x1FFF) != 0) return null // Fragment Offset

        return Header(
            sourceAddress = packet.copyOfRange(offset + 12, offset + 16),
            destAddress = packet.copyOfRange(offset + 16, offset + 20),
            protocol = packet[offset + 9].toInt() and 0xFF,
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
        val totalLength = MIN_HEADER + udpLength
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

        val ipChecksum = checksum(p, 0, MIN_HEADER)
        p[10] = (ipChecksum shr 8).toByte()
        p[11] = ipChecksum.toByte()

        val u = MIN_HEADER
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

    private const val HEADER = 8

    class Datagram(
        val sourcePort: Int,
        val destPort: Int,
        val payload: ByteArray,
    )

    fun parse(packet: ByteArray, ipHeaderLength: Int, ipTotalLength: Int): Datagram? {
        if (ipHeaderLength < 20) return null
        if (ipTotalLength < ipHeaderLength + HEADER) return null
        if (packet.size < ipTotalLength) return null
        if (packet.size < ipHeaderLength + HEADER) return null

        val sp = ((packet[ipHeaderLength].toInt() and 0xFF) shl 8) or
            (packet[ipHeaderLength + 1].toInt() and 0xFF)
        val dp = ((packet[ipHeaderLength + 2].toInt() and 0xFF) shl 8) or
            (packet[ipHeaderLength + 3].toInt() and 0xFF)
        val len = ((packet[ipHeaderLength + 4].toInt() and 0xFF) shl 8) or
            (packet[ipHeaderLength + 5].toInt() and 0xFF)

        if (len < HEADER) return null
        // UDP 长度不能超过 IP 载荷
        if (len > ipTotalLength - ipHeaderLength) return null

        val start = ipHeaderLength + HEADER
        val end = start + (len - HEADER)
        if (end > packet.size) return null
        if (end > ipTotalLength) return null

        return Datagram(sp, dp, packet.copyOfRange(start, end))
    }
}

object Dns {

    private const val HEADER_SIZE = 12
    private const val MAX_NAME = 255
    private const val MAX_LABEL = 63

    private fun qdCount(query: ByteArray): Int =
        ((query[4].toInt() and 0xFF) shl 8) or (query[5].toInt() and 0xFF)

    /**
     * 取第一个问题的域名。严格模式：
     * - 只接受 QDCOUNT == 1
     * - 必须有终止零字节，标签 <= 63，总长 <= 255
     * - 不接受压缩指针
     * - 问题段的 QTYPE / QCLASS 必须完整存在
     */
    fun questionName(query: ByteArray): String? {
        if (query.size < HEADER_SIZE + 5) return null
        if (qdCount(query) != 1) return null

        var i = HEADER_SIZE
        var nameLength = 0
        val sb = StringBuilder()
        var terminated = false

        while (i < query.size) {
            val len = query[i].toInt() and 0xFF
            if (len == 0) {
                terminated = true
                i += 1
                break
            }
            if ((len and 0xC0) != 0) return null
            if (len > MAX_LABEL) return null
            if (i + 1 + len > query.size) return null

            nameLength += len + 1
            if (nameLength > MAX_NAME) return null

            if (sb.isNotEmpty()) sb.append('.')
            sb.append(String(query, i + 1, len, Charsets.US_ASCII))
            i += 1 + len
        }

        if (!terminated) return null
        if (sb.isEmpty()) return null
        // QTYPE + QCLASS
        if (i + 4 > query.size) return null
        return sb.toString().lowercase()
    }

    /** 队列拥堵时回 SERVFAIL，让客户端立刻重试，而不是干等到超时。 */
    fun servfail(query: ByteArray): ByteArray? = errorResponse(query, 2)

    /** 伪造 NXDOMAIN：保留问题段，清掉 answer/authority/additional。 */
    fun nxdomain(query: ByteArray): ByteArray? = errorResponse(query, 3)

    /**
     * 上游响应是否是「对我们这条查询的回答」：
     * 长度足够、事务 ID 一致、QR 位为 1。
     */
    fun isResponseFor(query: ByteArray, response: ByteArray, length: Int): Boolean {
        if (length < HEADER_SIZE) return false
        if (query.size < 2) return false
        if (length > response.size) return false
        if (response[0] != query[0] || response[1] != query[1]) return false
        if ((response[2].toInt() and 0x80) == 0) return false
        return true
    }

    private fun errorResponse(query: ByteArray, rcode: Int): ByteArray? {
        if (query.size < HEADER_SIZE + 5) return null
        if (qdCount(query) != 1) return null

        var i = HEADER_SIZE
        var terminated = false
        while (i < query.size) {
            val len = query[i].toInt() and 0xFF
            if (len == 0) {
                terminated = true
                i += 1
                break
            }
            if ((len and 0xC0) != 0) return null
            if (len > MAX_LABEL) return null
            i += 1 + len
        }
        if (!terminated) return null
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
