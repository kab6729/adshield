package com.xiyue.adshield.vpn

/**
 * IPv4 + UDP + DNS 的最小解析器。
 * 设计原则：
 *  1. 任何声明长度都和实际数据互相校验；
 *  2. 解析器支持 offset，避免「前面有垃圾数据就解析错」；
 *  3. 域名问题段只有一份解析实现（Question），三个调用方共用。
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
        if (offset < 0 || offset > packet.size) return null
        if (packet.size - offset < MIN_HEADER) return null

        val versionAndIhl = packet[offset].toInt() and 0xFF
        if ((versionAndIhl shr 4) != 4) return null

        val ihl = (versionAndIhl and 0x0F) * 4
        if (ihl < MIN_HEADER) return null
        if (packet.size - offset < ihl) return null

        val total = ((packet[offset + 2].toInt() and 0xFF) shl 8) or
            (packet[offset + 3].toInt() and 0xFF)
        if (total < ihl) return null
        if (total > packet.size - offset) return null

        val flagsAndOffset = ((packet[offset + 6].toInt() and 0xFF) shl 8) or
            (packet[offset + 7].toInt() and 0xFF)
        if ((flagsAndOffset and 0x8000) != 0) return null // 保留位必须为 0
        if ((flagsAndOffset and 0x2000) != 0) return null // MF
        if ((flagsAndOffset and 0x1FFF) != 0) return null // 片偏移

        // 头校验和：把校验和字段一起算，结果应为 0
        if (checksum(packet, offset, ihl) != 0) return null

        return Header(
            sourceAddress = packet.copyOfRange(offset + 12, offset + 16),
            destAddress = packet.copyOfRange(offset + 16, offset + 20),
            protocol = packet[offset + 9].toInt() and 0xFF,
            headerLength = ihl,
            totalLength = total,
        )
    }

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

    /**
     * 通用传输层校验和（伪首部 + 段内容）。TCP 与 UDP 都用它，
     * 计算时把校验和字段当 0，返回值 0 时用 0xFFFF。
     */
    fun transportChecksum(
        sourceAddress: ByteArray,
        destAddress: ByteArray,
        protocol: Int,
        buf: ByteArray,
        offset: Int,
        length: Int,
    ): Int {
        var sum = 0
        var i = 0
        while (i < 4) {
            sum += ((sourceAddress[i].toInt() and 0xFF) shl 8) or (sourceAddress[i + 1].toInt() and 0xFF)
            sum += ((destAddress[i].toInt() and 0xFF) shl 8) or (destAddress[i + 1].toInt() and 0xFF)
            i += 2
        }
        sum += protocol
        sum += length

        var j = offset
        val end = offset + length
        while (j + 1 < end) {
            sum += ((buf[j].toInt() and 0xFF) shl 8) or (buf[j + 1].toInt() and 0xFF)
            j += 2
        }
        if (j < end) sum += (buf[j].toInt() and 0xFF) shl 8

        while ((sum shr 16) != 0) sum = (sum and 0xFFFF) + (sum shr 16)
        // 返回原始反码（可能为 0）；构造方需要把 0 写成 0xFFFF，验算方直接判 == 0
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

    /**
     * @param ipOffset IPv4 报文在数组里的起始位置（与 Ip4.parse 的 offset 一致）
     */
    fun parse(
        packet: ByteArray,
        ipHeaderLength: Int,
        ipTotalLength: Int,
        ipOffset: Int = 0,
    ): Datagram? {
        if (ipOffset < 0 || ipOffset > packet.size) return null
        if (ipHeaderLength < 20) return null
        if (ipTotalLength < ipHeaderLength + HEADER) return null
        if (ipTotalLength > packet.size - ipOffset) return null

        val ipEnd = ipOffset + ipTotalLength
        val udpStart = ipOffset + ipHeaderLength
        if (udpStart + HEADER > ipEnd) return null

        val sp = ((packet[udpStart].toInt() and 0xFF) shl 8) or
            (packet[udpStart + 1].toInt() and 0xFF)
        val dp = ((packet[udpStart + 2].toInt() and 0xFF) shl 8) or
            (packet[udpStart + 3].toInt() and 0xFF)
        val len = ((packet[udpStart + 4].toInt() and 0xFF) shl 8) or
            (packet[udpStart + 5].toInt() and 0xFF)

        if (len < HEADER) return null
        if (len > ipTotalLength - ipHeaderLength) return null

        val start = udpStart + HEADER
        val end = start + (len - HEADER)
        if (end > packet.size) return null
        if (end > ipEnd) return null

        return Datagram(sp, dp, packet.copyOfRange(start, end))
    }
}

object Dns {

    private const val HEADER_SIZE = 12
    private const val MAX_NAME = 255
    private const val MAX_LABEL = 63

    class Question(val name: String, val endOffset: Int)

    private fun qdCount(buf: ByteArray): Int =
        ((buf[4].toInt() and 0xFF) shl 8) or (buf[5].toInt() and 0xFF)

    /**
     * 唯一的域名解析实现。严格检查：
     * QDCOUNT == 1、终止零字节、标签 <= 63、总长 <= 255、不接受压缩指针、
     * QTYPE / QCLASS 完整存在。
     */
    fun parseQuestion(buf: ByteArray): Question? {
        if (buf.size < HEADER_SIZE + 5) return null
        if (qdCount(buf) != 1) return null

        var i = HEADER_SIZE
        var nameLength = 0
        val sb = StringBuilder()
        var terminated = false

        while (i < buf.size) {
            val len = buf[i].toInt() and 0xFF
            if (len == 0) {
                terminated = true
                i += 1
                break
            }
            if ((len and 0xC0) != 0) return null
            if (len > MAX_LABEL) return null
            if (i + 1 + len > buf.size) return null

            nameLength += len + 1
            if (nameLength > MAX_NAME) return null

            if (sb.isNotEmpty()) sb.append('.')
            sb.append(String(buf, i + 1, len, Charsets.US_ASCII))
            i += 1 + len
        }

        if (!terminated) return null
        // 线上编码长度包含最后的根标签 0 字节
        if (nameLength + 1 > MAX_NAME) return null
        if (sb.isEmpty()) return null
        if (i + 4 > buf.size) return null
        return Question(sb.toString().lowercase(), i + 4)
    }

    fun questionName(query: ByteArray): String? = parseQuestion(query)?.name

    /** 只有 QR=0 的才是查询；QR=1 的包走到这里说明成环了。 */
    fun isQuery(buf: ByteArray): Boolean =
        buf.size >= HEADER_SIZE && (buf[2].toInt() and 0x80) == 0

    fun servfail(query: ByteArray): ByteArray? = errorResponse(query, 2)

    fun nxdomain(query: ByteArray): ByteArray? = errorResponse(query, 3)

    /**
     * 上游响应必须和我们的查询对得上：ID、QR、Opcode、QDCOUNT、Question 段逐字节一致。
     */
    fun isResponseFor(query: ByteArray, response: ByteArray): Boolean {
        if (query.size < HEADER_SIZE || response.size < HEADER_SIZE) return false
        if (response.size > 65535) return false
        if (response[0] != query[0] || response[1] != query[1]) return false
        if ((response[2].toInt() and 0x80) == 0) return false
        if ((response[2].toInt() and 0x78) != (query[2].toInt() and 0x78)) return false
        if (qdCount(response) != 1) return false

        val asked = parseQuestion(query) ?: return false
        val answered = parseQuestion(response) ?: return false
        if (asked.endOffset != answered.endOffset) return false
        for (i in HEADER_SIZE until asked.endOffset) {
            if (query[i] != response[i]) return false
        }
        return true
    }

    private fun errorResponse(query: ByteArray, rcode: Int): ByteArray? {
        val question = parseQuestion(query) ?: return null
        val questionEnd = question.endOffset
        if (questionEnd > query.size) return null

        val out = query.copyOf(questionEnd)
        // QR=1，Opcode 原样保留，RD 原样保留，AA/TC 置 0
        val opcode = query[2].toInt() and 0x78
        val rd = query[2].toInt() and 0x01
        out[2] = (0x80 or opcode or rd).toByte()
        // RA=1，Z 位清零，RCODE 按需
        out[3] = (0x80 or (rcode and 0x0F)).toByte()
        out[6] = 0
        out[7] = 0
        out[8] = 0
        out[9] = 0
        out[10] = 0
        out[11] = 0
        return out
    }
}