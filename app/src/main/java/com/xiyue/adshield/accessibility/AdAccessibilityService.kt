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
        // 根节点的包名必须和事件一致：否则拿到的是过期或别的应用的节点树
        if (root.packageName?.toString() != pkg) return

        val excluded = Prefs.excludedPackages()
        val autoClickApps = Prefs.autoClickApps()
        val dryRun = Prefs.skipDryRun()

        val match = RuleEngine.find(root, pkg, excluded, autoClickApps)
        if (match != null) {
            val now = SystemClock.uptimeMillis()
            if (pkg == lastPackage && match.label == lastLabel && now - lastActionAt < 1500) return

            if (dryRun) {
                AppState.pushSkip(pkg, match.rule.id, match.label, "", clicked = false, reason = "Dry Run：仅记录")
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
            AppState.pushSkip(
                pkg, match.rule.id, match.label, match.node.viewIdResourceName,
                clicked = ok,
                reason = if (ok) match.reason else "点击失败（节点失效或不可点）"
            )
            if (ok) {
                lastActionAt = now
                lastLabel = match.label
                lastPackage = pkg
            }
            return
        }

        // 没有强匹配时，记下弱匹配，方便核对我到底看到了什么
        val weak = RuleEngine.describeAny(root, pkg, excluded, autoClickApps)
        if (weak != null) {
            val now = SystemClock.uptimeMillis()
            if (pkg == lastPackage && weak.label == lastLabel && now - lastActionAt < 3000) return
            AppState.pushSkip(pkg, weak.rule.id, weak.label, "", clicked = false, reason = weak.reason)
            lastActionAt = now
            lastLabel = weak.label
            lastPackage = pkg
        }
    }

    private fun isScreenOn(): Boolean {
        val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return true
        return pm.isInteractive
    }
}
