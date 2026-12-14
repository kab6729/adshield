package com.xiyue.adshield.accessibility

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.AccessibilityServiceInfo
import android.content.ComponentName
import android.content.Context
import android.os.PowerManager
import android.os.SystemClock
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import com.xiyue.adshield.core.AppState
import com.xiyue.adshield.core.Prefs

class AdAccessibilityService : AccessibilityService() {

    companion object {
        @Volatile
        var connected: Boolean = false
            internal set

        /** 系统里这个无障碍服务是否被用户打开。 */
        fun isEnabled(context: Context): Boolean {
            val manager = context.getSystemService(android.view.accessibility.AccessibilityManager::class.java)
                ?: return false
            val component = ComponentName(context, AdAccessibilityService::class.java)
            return manager.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
                .any { info ->
                    val id = info.id ?: return@any false
                    id.contains(component.packageName) && id.contains(component.className)
                }
        }
    }

    private var lastActionAt = 0L
    private var lastLabel: String? = null
    private var lastPackage: String? = null

    override fun onServiceConnected() {
        super.onServiceConnected()
        connected = true
        AppState.skipConnected.value = true
        serviceInfo = serviceInfo?.apply {
            eventTypes = AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED or
                AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED
            feedbackType = AccessibilityServiceInfo.FEEDBACK_GENERIC
            notificationTimeout = 200
            flags = flags or AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS
        }
    }

    override fun onInterrupt() {
        // 不需要中断处理
    }

    override fun onDestroy() {
        connected = false
        AppState.skipConnected.value = false
        super.onDestroy()
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        val e = event ?: return
        if (e.eventType != AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED &&
            e.eventType != AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED
        ) return

        if (!Prefs.skipEnabled()) return
        if (!isScreenOn()) return

        val pkg = e.packageName?.toString() ?: return
        if (pkg == packageName) return

        val root = rootInActiveWindow ?: return
        val match = RuleEngine.find(root, pkg) ?: return

        // 同一个按钮 1.5 秒内不重复点
        val now = SystemClock.uptimeMillis()
        if (pkg == lastPackage && match.label == lastLabel && now - lastActionAt < 1500) return

        if (Prefs.skipDryRun()) {
            AppState.pushSkip(pkg, match.label, clicked = false)
            lastActionAt = now
            lastLabel = match.label
            lastPackage = pkg
            return
        }

        val ok = try {
            match.node.performAction(AccessibilityNodeInfo.ACTION_CLICK)
        } catch (ex: Exception) {
            false
        }
        if (ok) {
            lastActionAt = now
            lastLabel = match.label
            lastPackage = pkg
            AppState.pushSkip(pkg, match.label, clicked = true)
        }
    }

    private fun isScreenOn(): Boolean {
        val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return true
        return pm.isInteractive
    }
}
