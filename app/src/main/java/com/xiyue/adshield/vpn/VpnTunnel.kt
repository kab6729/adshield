package com.xiyue.adshield.vpn

import android.net.VpnService
import android.os.ParcelFileDescriptor
import com.xiyue.adshield.core.AppState
import com.xiyue.adshield.core.Prefs
import com.xiyue.adshield.core.RuleStore
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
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