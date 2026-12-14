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
        com.xiyue.adshield.core.AppState.status.value =
            com.xiyue.adshield.core.ProtectionStatus.STARTING
        val intent = VpnService.prepare(this)
        if (intent != null) {
            vpnPermission.launch(intent)
        } else {
            AdVpnService.start(this)
        }
    }
}
