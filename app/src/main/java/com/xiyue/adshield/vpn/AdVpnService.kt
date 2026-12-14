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

    @Volatile
    private var tunnel: VpnTunnel? = null

    @Volatile
    private var userStopping = false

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
        startInForeground()

        // 关键：不能只看 tunnel 是否为 null。线程异常退出后对象还在，但已经死了。
        val current = tunnel
        if (current == null || !current.isAlive) {
            val descriptor = configure()
            if (descriptor == null) {
                AppState.status.value = ProtectionStatus.ERROR
                stopSelf()
                return START_NOT_STICKY
            }
            AppState.status.value = ProtectionStatus.STARTING
            tunnel = VpnTunnel(this, descriptor).also { t ->
                t.onExit = { onTunnelExit(t) }
                t.start()
            }
        }
        return START_STICKY
    }

    private fun onTunnelExit(exited: VpnTunnel) {
        // 线程自己退出了：把引用清掉，下一次 onStartCommand 才能重建
        if (tunnel === exited) {
            tunnel = null
        }
        AppState.running.value = false
        if (!userStopping) {
            // 非用户主动停止：标记异常，UI 上提示重开
            AppState.status.value = ProtectionStatus.ERROR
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
        tunnel?.shutdown()
        tunnel = null
        running = false
        AppState.running.value = false
        AppState.status.value = ProtectionStatus.STOPPED
    }

    override fun onRevoke() {
        userStopping = true
        shutdown()
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        shutdown()
        super.onDestroy()
    }
}
