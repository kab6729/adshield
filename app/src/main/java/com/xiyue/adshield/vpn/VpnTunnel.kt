package com.xiyue.adshield.vpn

import android.net.VpnService
import android.os.ParcelFileDescriptor
import com.xiyue.adshield.core.AppState
import com.xiyue.adshield.core.Prefs
import com.xiyue.adshield.core.RuleStore
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.RejectedExecutionHandler
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

class VpnTunnel(
    private val service: VpnService,
    private val pfd: ParcelFileDescriptor,
    private val generation: Int,
    private val onStarted: (Int) -> Unit,
    private val onExited: (Int, Boolean) -> Unit,
) : Thread("Xiyu-Tunnel") {

    @Volatile
    private var active = true

    /** 真正干净地停下来（shutdown 调用），而不是读到 IO 异常。 */
    @Volatile
    private var cleanStop = false

    private var input: FileInputStream? = null
    private var output: FileOutputStream? = null
    private val outputLock = Any()

    /** 虚拟 DNS 地址：192.0.2.2（只路由这一个 /32） */
    private val dnsServerAddress = byteArrayOf(192.toByte(), 0, 2, 2)

    /** TCP/53 的最小应答端（连接状态、序号、长度前缀重组都在 TcpDns.kt 里） */
    private val tcpDns = TcpDnsResponder(
        serverAddress = dnsServerAddress,
        writer = { packet -> writeRaw(packet) },
        resolver = { query -> resolveTcpQuery(query) },
    )

    /** 队列满时不再无声丢弃：计数一次，并回一个 SERVFAIL，客户端立刻重试。 */
    private val rejectionHandler = RejectedExecutionHandler { runnable, _ ->
        AppState.countDrop()
        if (runnable is QueryTask) {
            handleOverloaded(runnable.packet)
        }
    }

    private val pool = ThreadPoolExecutor(
        2, 8, 30, TimeUnit.SECONDS,
        LinkedBlockingQueue<Runnable>(128),
        rejectionHandler
    )

    override fun run() {
        var failed = false
        try {
            val inStream = FileInputStream(pfd.fileDescriptor)
            val outStream = FileOutputStream(pfd.fileDescriptor)
            input = inStream
            output = outStream
            onStarted(generation)

            val buffer = ByteArray(32768)
            while (active) {
                val n = try {
                    inStream.read(buffer)
                } catch (e: IOException) {
                    failed = true
                    break
                }
                if (n <= 0) continue
                val packet = buffer.copyOf(n)
                pool.execute(QueryTask(packet))
            }
        } catch (e: Exception) {
            failed = true
        } finally {
            try {
                pool.shutdownNow()
            } catch (ignored: Exception) {
            }
            try {
                pfd.close()
            } catch (ignored: Exception) {
            }
            try {
                input?.close()
            } catch (ignored: Exception) {
            }
            try {
                output?.close()
            } catch (ignored: Exception) {
            }
            onExited(generation, failed || !cleanStop)
        }
    }

    private inner class QueryTask(val packet: ByteArray) : Runnable {
        override fun run() = handle(packet)
    }

    /** 队列拥堵：我们能做的不是转出去，而是让客户端别干等。 */
    private fun handleOverloaded(packet: ByteArray) {
        val ip = Ip4.parse(packet) ?: return
        if (ip.protocol != 17) return
        val udp = Udp.parse(packet, ip.headerLength, ip.totalLength) ?: return
        if (udp.destPort != 53) return
        val response = Dns.servfail(udp.payload) ?: return
        writeBack(ip.destAddress, ip.sourceAddress, udp.destPort, udp.sourcePort, response)
    }

    private fun handle(packet: ByteArray) {
        val ip = Ip4.parse(packet) ?: return
        if (ip.protocol == 6) {
            val seg = Tcp.parse(packet, ip.headerLength, ip.totalLength) ?: return
            if (seg.dstPort != 53) return
            tcpDns.onPacket(
                clientAddress = ip.sourceAddress,
                clientPort = seg.srcPort,
                seq = seg.seq,
                ack = seg.ack,
                flags = seg.flags,
                payload = seg.payload,
            )
            return
        }
        if (ip.protocol != 17) return
        val udp = Udp.parse(packet, ip.headerLength, ip.totalLength) ?: return
        if (udp.destPort != 53) return

        val query = udp.payload
        if (!Dns.isQuery(query)) return
        val name = Dns.questionName(query)

        if (name != null && RuleStore.isBlocked(name)) {
            val response = Dns.nxdomain(query) ?: return
            Prefs.countBlocked()
            AppState.pushLog(name, System.currentTimeMillis())
            writeBack(ip.destAddress, ip.sourceAddress, udp.destPort, udp.sourcePort, response)
        } else {
            val response = forward(query)
            if (response != null) {
                writeBack(ip.destAddress, ip.sourceAddress, udp.destPort, udp.sourcePort, response)
            } else {
                // 上游超时/异常/校验失败：回 SERVFAIL，别让客户端干等到系统超时
                AppState.countDnsFailure()
                val sf = Dns.servfail(query) ?: return
                writeBack(ip.destAddress, ip.sourceAddress, udp.destPort, udp.sourcePort, sf)
            }
        }
    }

    private fun forward(query: ByteArray): ByteArray? {
        val host = Prefs.upstream()
        if (!com.xiyue.adshield.util.IpValidator.isValidIpv4(host)) return null
        val address = try {
            InetAddress.getByName(host)
        } catch (e: Exception) {
            return null
        }
        var socket: DatagramSocket? = null
        return try {
            socket = DatagramSocket()
            if (!service.protect(socket)) return null
            // connect 后只收这个上游的包，别把别人投来的报文当答案
            socket.connect(address, 53)
            socket.soTimeout = 3000
            socket.send(DatagramPacket(query, query.size))
            val buf = ByteArray(4096)
            val response = DatagramPacket(buf, buf.size)
            socket.receive(response)
            // 来源对了，内容也可能不是我们这条的：验 ID / QR / Opcode / Question
            val trimmed = buf.copyOf(response.length)
            if (!Dns.isResponseFor(query, trimmed)) return null
            trimmed
        } catch (e: Exception) {
            null
        } finally {
            try {
                socket?.close()
            } catch (ignored: Exception) {
            }
        }
    }

    /** TCP DNS 查询：命中规则回 NXDOMAIN，否则走上游（UDP，TC=1 时用 TCP 重查）。 */
    private fun resolveTcpQuery(query: ByteArray): ByteArray? {
        if (!Dns.isQuery(query)) return null
        val name = Dns.questionName(query)
        if (name != null && RuleStore.isBlocked(name)) {
            val response = Dns.nxdomain(query) ?: return null
            Prefs.countBlocked()
            AppState.pushLog(name, System.currentTimeMillis())
            return response
        }

        val response = forward(query)
        if (response != null) {
            if (!isTruncated(response)) return response
            // 上游 UDP 响应被截断：用 TCP 向上游重查同一条查询
            val full = forwardTcp(query)
            if (full != null && Dns.isResponseFor(query, full)) return full
        }
        AppState.countDnsFailure()
        return Dns.servfail(query)
    }

    private fun isTruncated(response: ByteArray): Boolean =
        response.size >= 12 && (response[2].toInt() and 0x02) != 0

    /** 上游 TCP 查询（同一上游 IP:53），先 protect 防止绕回自己的 VPN。 */
    private fun forwardTcp(query: ByteArray): ByteArray? {
        val host = Prefs.upstream()
        if (!com.xiyue.adshield.util.IpValidator.isValidIpv4(host)) return null
        val address = try {
            InetAddress.getByName(host)
        } catch (e: Exception) {
            return null
        }
        var socket: Socket? = null
        return try {
            socket = Socket()
            if (!service.protect(socket)) return null
            socket.soTimeout = 3000
            socket.connect(InetSocketAddress(address, 53), 3000)
            val out = socket.getOutputStream()
            out.write(frameDns(query))
            out.flush()
            val input = socket.getInputStream()
            val lenBytes = readFully(input, 2) ?: return null
            val len = ((lenBytes[0].toInt() and 0xFF) shl 8) or (lenBytes[1].toInt() and 0xFF)
            if (len <= 0) return null
            readFully(input, len)
        } catch (e: Exception) {
            null
        } finally {
            try {
                socket?.close()
            } catch (ignored: Exception) {
            }
        }
    }

    private fun readFully(input: InputStream, n: Int): ByteArray? {
        if (n <= 0 || n > 65535) return null
        val buf = ByteArray(n)
        var off = 0
        while (off < n) {
            val r = input.read(buf, off, n - off)
            if (r <= 0) return null
            off += r
        }
        return buf
    }

    private fun writeRaw(packet: ByteArray) {
        val out = output ?: return
        synchronized(outputLock) {
            try {
                out.write(packet)
                out.flush()
            } catch (e: IOException) {
                // 隧道已关
            }
        }
    }

    private fun writeBack(
        sourceAddress: ByteArray,
        destAddress: ByteArray,
        sourcePort: Int,
        destPort: Int,
        payload: ByteArray,
    ) {
        val out = output ?: return
        val packet = Ip4.buildUdp(sourceAddress, destAddress, sourcePort, destPort, payload)
        synchronized(outputLock) {
            try {
                out.write(packet)
                out.flush()
            } catch (e: IOException) {
                // 隧道已关
            }
        }
    }

    fun shutdown() {
        cleanStop = true
        active = false
        try {
            tcpDns.close()
        } catch (ignored: Exception) {
        }
        try {
            pfd.close()
        } catch (ignored: Exception) {
        }
        try {
            input?.close()
        } catch (ignored: Exception) {
        }
        interrupt()
    }
}