package com.xiyue.adshield

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import com.xiyue.adshield.core.Prefs
import com.xiyue.adshield.core.RuleStore
import com.xiyue.adshield.ui.App
import com.xiyue.adshield.ui.AdShieldTheme
import com.xiyue.adshield.vpn.AdVpnService

class MainActivity : ComponentActivity() {

    private val vpnPermission =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            if (result.resultCode == RESULT_OK) {
                AdVpnService.start(this)
            } else {
                // 用户拒绝授权：必须把 STARTING 收回来，否则开关卡死
                com.xiyue.adshield.core.AppState.running.value = false
                com.xiyue.adshield.core.AppState.status.value =
                    com.xiyue.adshield.core.ProtectionStatus.STOPPED
                com.xiyue.adshield.core.AppState.notice.value =
                    "VPN 授权未完成，DNS 过滤没有开启。"
            }
        }

    private val notificationPermission =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        Prefs.init(this)
        RuleStore.init(this)

        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
            != PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }

        setContent {
            AdShieldTheme {
                App(
                    onToggle = { wantOn -> toggleProtection(wantOn) }
                )
            }
        }
    }

    private fun toggleProtection(wantOn: Boolean) {
        if (!wantOn) {
            AdVpnService.stop(this)
            return
        }
        // Android 同一时刻只允许一个 VPN：别人占着隧道时不要硬抢
        if (otherVpnActive()) {
            com.xiyue.adshield.core.AppState.status.value =
                com.xiyue.adshield.core.ProtectionStatus.STOPPED
            com.xiyue.adshield.core.AppState.notice.value =
                "检测到其他 VPN 正在运行。Android 同一时间只允许一个 VPN，请先关掉它再开启 DNS 过滤。"
            return
        }
        com.xiyue.adshield.core.AppState.notice.value = ""
        com.xiyue.adshield.core.AppState.status.value =
            com.xiyue.adshield.core.ProtectionStatus.STARTING
        val intent = VpnService.prepare(this)
        if (intent != null) {
            vpnPermission.launch(intent)
        } else {
            AdVpnService.start(this)
        }
    }

    /** 系统里存在 VPN 传输、但不是我们自己在跑：多半是别的 VPN 占着。 */
    private fun otherVpnActive(): Boolean {
        val cm = getSystemService(android.net.ConnectivityManager::class.java) ?: return false
        val network = cm.activeNetwork ?: return false
        val caps = cm.getNetworkCapabilities(network) ?: return false
        return caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN) && !AdVpnService.running
    }
}
