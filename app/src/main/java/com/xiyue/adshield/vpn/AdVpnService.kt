package com.xiyue.adshield.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.xiyue.adshield.MainActivity
import com.xiyue.adshield.R
import com.xiyue.adshield.core.AppState
import com.xiyue.adshield.core.Prefs
import com.xiyue.adshield.core.ProtectionStatus
import com.xiyue.adshield.core.RuleStore
import com.xiyue.adshield.core.TunnelRegistry

class AdVpnService : VpnService() {

    companion object {
        const val ACTION_STOP = "com.xiyue.adshield.action.STOP"
        private const val CHANNEL_ID = "adshield_vpn"
        private const val NOTIFICATION_ID = 1001

        @Volatile
        var running: Boolean = false
            internal set

        fun start(context: Context) {
            val intent = Intent(context, AdVpnService::class.java)
            ContextCompat.startForegroundService(context, intent)
        }

        fun stop(context: Context) {
            val intent = Intent(context, AdVpnService::class.java).setAction(ACTION_STOP)
            try {
                context.startService(intent)
            } catch (ignored: Exception) {
            }
        }
    }

    /** 每个隧道实例一个代际号，旧实例的回调一律忽略。 */
    private val registry = TunnelRegistry()

    @Volatile
    private var tunnel: VpnTunnel? = null

    @Volatile
    private var userStopping = false

    /** configure() 失败的标记：onDestroy 的清理不能把 ERROR 覆盖成 STOPPED。 */
    @Volatile
    private var failedStart = false

    override fun onCreate() {
        super.onCreate()
        Prefs.init(this)
        RuleStore.init(this)
        createChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            userStopping = true
            shutdown()
            stopSelf()
            return START_NOT_STICKY
        }

        userStopping = false
        failedStart = false
        startInForeground()

        val current = tunnel
        if (current == null || !current.isAlive) {
            val descriptor = configure()
            if (descriptor == null) {
                failedStart = true
                AppState.status.value = ProtectionStatus.ERROR
                AppState.notice.value =
                    "VPN 启动失败：系统没能建立本地接口（可能被其他 VPN 占用，或权限被撤销）。"
                stopSelf()
                return START_NOT_STICKY
            }
            val generation = registry.next()
            AppState.status.value = ProtectionStatus.STARTING
            tunnel = VpnTunnel(
                this,
                descriptor,
                generation,
                ::onTunnelStarted,
                ::onTunnelExited,
            ).also { it.start() }
        }
        return START_STICKY
    }

    private fun onTunnelStarted(generation: Int) {
        // 校验与写状态必须在同一临界区，否则检查通过后仍可能被新隧道抢先
        registry.runIfCurrent(generation) {
            running = true
            AppState.running.value = true
            AppState.status.value = ProtectionStatus.RUNNING
        }
    }

    private fun onTunnelExited(generation: Int, error: Boolean) {
        registry.runIfCurrent(generation) {
            tunnel = null
            running = false
            AppState.running.value = false
            AppState.status.value =
                if (error) ProtectionStatus.ERROR else ProtectionStatus.STOPPED
        }
    }

    private fun configure(): ParcelFileDescriptor? {
        return try {
            val builder = Builder()
                .setSession("汐屿")
                .addAddress("192.0.2.1", 24)
                .addDnsServer("192.0.2.2")
                .addRoute("192.0.2.2", 32)

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false)
            }
            builder.establish()
        } catch (e: Exception) {
            null
        }
    }

    private fun startInForeground() {
        val notification = buildNotification()
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun buildNotification(): Notification {
        val contentIntent = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle(getString(R.string.notification_title))
            .setContentText(getString(R.string.notification_text))
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true)
            .setContentIntent(contentIntent)
            .build()
    }

    private fun createChannel() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val manager = getSystemService(NotificationManager::class.java) ?: return
        if (manager.getNotificationChannel(CHANNEL_ID) != null) return
        val channel = NotificationChannel(
            CHANNEL_ID,
            "汐屿",
            NotificationManager.IMPORTANCE_LOW
        )
        manager.createNotificationChannel(channel)
    }

    private fun shutdown() {
        registry.invalidate()
        tunnel?.shutdown()
        tunnel = null
        running = false
        AppState.running.value = false
        // 启动失败的 ERROR 是给用户看的真实原因，不被清理流程覆盖
        if (!failedStart) {
            AppState.status.value = ProtectionStatus.STOPPED
        }
    }

    override fun onRevoke() {
        userStopping = true
        shutdown()
        AppState.status.value = ProtectionStatus.ERROR
        AppState.notice.value = "VPN 被其他应用接管或被系统撤销，DNS 过滤已停止。无障碍跳过不受影响。"
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        shutdown()
        super.onDestroy()
    }
}
