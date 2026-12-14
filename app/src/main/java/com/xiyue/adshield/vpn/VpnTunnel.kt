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
import java.util.concurrent.atomic.AtomicLong

class VpnTunnel(
    private val service: VpnService,
    private val pfd: ParcelFileDescriptor,
) : Thread("Xiyu-Tunnel") {

    @Volatile
    private var active = true

    private var input: FileInputStream? = null
    private var output: FileOutputStream? = null
    private val outputLock = Any()

    /** 隧道退出（正常或异常）时回调，让服务把状态清干净。 */
    @Volatile
    var onExit: (() -> Unit)? = null

    private val dropped = AtomicLong(0)

    private val rejectionHandler = RejectedExecutionHandler { _, _ ->
        // 队列满：不丢得无声无息，至少计数，UI 上能看到。
        dropped.incrementAndGet()
        AppState.countDrop()
    }

    private val pool = ThreadPoolExecutor(
        2, 8, 30, TimeUnit.SECONDS,
        LinkedBlockingQueue(128),
        rejectionHandler
    )

    override fun run() {
        try {
            val inStream = FileInputStream(pfd.fileDescriptor)
            val outStream = FileOutputStream(pfd.fileDescriptor)
            input = inStream
            output = outStream

            AdVpnService.running = true
            AppState.running.value = true
            AppState.status.value = com.xiyue.adshield.core.ProtectionStatus.RUNNING

            val buffer = ByteArray(32768)
            while (active) {
                val n = try {
                    inStream.read(buffer)
                } catch (e: IOException) {
                    break
                }
                if (n <= 0) continue
                val packet = buffer.copyOf(n)
                pool.execute { handle(packet) }
            }
        } finally {
            // 无论是正常停止还是读到 IO 异常退出，都要把状态收干净
            AdVpnService.running = false
            AppState.running.value = false
            if (AppState.status.value == com.xiyue.adshield.core.ProtectionStatus.RUNNING) {
                AppState.status.value = com.xiyue.adshield.core.ProtectionStatus.STOPPED
            }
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
            onExit?.invoke()
        }
    }

    private fun handle(packet: ByteArray) {
        val ip = Ip4.parse(packet) ?: return
        if (ip.protocol != 17) return
        val udp = Udp.parse(packet, ip.headerLength, ip.totalLength) ?: return
        if (udp.destPort != 53) return

        val query = udp.payload
        val name = Dns.questionName(query)

        if (name != null && RuleStore.isBlocked(name)) {
            val response = Dns.nxdomain(query) ?: return
            Prefs.countBlocked()
            AppState.pushLog(name, System.currentTimeMillis())
            writeBack(ip.destAddress, ip.sourceAddress, udp.destPort, udp.sourcePort, response)
        } else {
            val response = forward(query) ?: return
            writeBack(ip.destAddress, ip.sourceAddress, udp.destPort, udp.sourcePort, response)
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
            // protect 失败说明查询会绕回自己的 VPN，直接放弃，别造成回环
            if (!service.protect(socket)) return null
            socket.soTimeout = 3000
            socket.send(DatagramPacket(query, query.size, address, 53))
            val buf = ByteArray(4096)
            val response = DatagramPacket(buf, buf.size)
            socket.receive(response)
            buf.copyOf(response.length)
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
