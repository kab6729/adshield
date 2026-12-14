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
    private var lastSignature: String? = null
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
            flags = flags or AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS or
                AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS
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

        val eventPackage = e.packageName?.toString()
        if (eventPackage == packageName) return

        val root = rootInActiveWindow
        val rootPackage = root?.packageName?.toString()
        val source = try {
            e.source
        } catch (ex: Exception) {
            null
        }

        val relation = when {
            root == null || rootPackage == null -> "ROOT_UNAVAILABLE"
            source == null -> {
                if (eventPackage == rootPackage) "EVENT_SOURCE_UNAVAILABLE"
                else "EVENT_ROOT_PACKAGE_MISMATCH"
            }
            eventPackage == rootPackage -> "EVENT_ROOT_PACKAGE_MATCH"
            else -> "EVENT_ROOT_PACKAGE_MISMATCH"
        }

        val excluded = Prefs.excludedPackages()
        val autoClickApps = Prefs.autoClickApps()
        val dryRun = Prefs.skipDryRun()
        val diagnosticMode = Prefs.diagnosticMode()

        val candidates = if (root != null && rootPackage != null) {
            RuleEngine.collect(root, eventPackage, excluded, autoClickApps)
        } else {
            emptyList()
        }

        // 没有任何候选、也不是包名不一致的情况，就不打日志（避免刷屏）
        if (candidates.isEmpty() && relation == "EVENT_ROOT_PACKAGE_MATCH") return
        if (candidates.isEmpty() && root == null && source == null) return

        val best = candidates.firstOrNull { c ->
            c.decision.rule.strength == RuleStrength.STRONG &&
                c.decision.autoClick &&
                c.visible &&
                c.target != null &&
                c.target.isEnabled &&
                c.target.isVisibleToUser &&
                c.target.packageName?.toString() == c.nodePackage
        }

        val nodePackage = best?.nodePackage ?: candidates.firstOrNull()?.nodePackage
        val (attribution, attributionReason) =
            AttributionResolver.classify(eventPackage, rootPackage, nodePackage)

        val now = SystemClock.uptimeMillis()
        val signature = listOf(
            eventPackage, rootPackage, nodePackage,
            best?.decision?.rule?.id ?: candidates.firstOrNull()?.decision?.rule?.id ?: "none",
            attribution.name
        ).joinToString("|")
        if (eventPackage == lastPackage && signature == lastSignature && now - lastActionAt < 1500) return

        var decision = "NO_MATCH"
        var actionTaken = "未点击"
        var reason = "没有可点击的强匹配"

        if (best != null) {
            when {
                !AttributionResolver.canAutoClick(attribution) -> {
                    decision = "ATTRIBUTION_" + attribution.name
                    reason = attributionReason + "：禁止点击"
                }
                diagnosticMode -> {
                    decision = "DRY_RUN_WOULD_CLICK"
                    actionTaken = "未执行（诊断优先模式）"
                    reason = "满足条件，但诊断优先模式暂停了真实点击"
                }
                dryRun -> {
                    decision = "DRY_RUN_WOULD_CLICK"
                    actionTaken = "未执行（Dry Run）"
                    reason = "满足条件，但 Dry Run 开启"
                }
                else -> {
                    val ok = try {
                        best.target!!.performAction(AccessibilityNodeInfo.ACTION_CLICK)
                    } catch (ex: Exception) {
                        false
                    }
                    decision = if (ok) "CLICK_SUCCESS" else "CLICK_FAILED"
                    actionTaken = if (ok) "已点击" else "点击失败"
                    reason = best.decision.reason
                    if (!ok) reason = "点击失败（节点失效或不可点）"
                }
            }
        } else if (candidates.isNotEmpty()) {
            val strong = candidates.firstOrNull { it.decision.rule.strength == RuleStrength.STRONG }
            if (strong != null) {
                decision = "STRONG_BLOCKED"
                reason = strong.toSummary().reason
            } else {
                decision = "WEAK_MATCH_ONLY"
                reason = candidates.first().decision.reason
            }
        } else {
            decision = when (relation) {
                "EVENT_ROOT_PACKAGE_MISMATCH" -> "PACKAGE_MISMATCH"
                "ROOT_UNAVAILABLE" -> "ROOT_UNAVAILABLE"
                else -> "NO_CANDIDATE"
            }
            reason = when (relation) {
                "EVENT_ROOT_PACKAGE_MISMATCH" -> "事件包名与根节点包名不一致，未扫描到候选"
                "ROOT_UNAVAILABLE" -> "当前没有可读取的根节点"
                else -> "未扫描到候选"
            }
        }

        val windows = collectWindows()
        val diagnostic = AccessibilityDiagnostic(
            time = System.currentTimeMillis(),
            eventType = eventTypeName(e.eventType),
            eventPackage = eventPackage,
            rootPackage = rootPackage,
            eventSourceAvailable = source != null,
            eventSourcePackage = source?.packageName?.toString(),
            eventSourceText = source?.text?.toString(),
            eventSourceViewId = source?.viewIdResourceName,
            relation = relation,
            attribution = attribution.name,
            attributionReason = attributionReason,
            windows = windows,
            candidates = candidates.map { it.toSummary() },
            decision = decision,
            actionTaken = actionTaken,
            reason = reason,
        )
        AppState.pushDiagnostic(diagnostic)

        // 用户可见的「最近动作」仍记录候选信息
        val primary = candidates.firstOrNull()
        if (primary != null) {
            AppState.pushSkip(
                pkg = best?.nodePackage ?: nodePackage ?: (eventPackage ?: "unknown"),
                ruleId = primary.decision.rule.id,
                label = primary.decision.label,
                viewId = primary.viewId ?: "",
                clicked = decision == "CLICK_SUCCESS",
                reason = reason,
            )
        }

        lastActionAt = now
        lastSignature = signature
        lastPackage = eventPackage
    }

    private fun collectWindows(): List<WindowSummary> {
        return try {
            windows.orEmpty().map { w ->
                WindowSummary(
                    id = w.id,
                    type = w.type,
                    layer = w.layer,
                    active = w.isActive,
                    focused = w.isFocused,
                    rootPackage = try {
                        w.root?.packageName?.toString()
                    } catch (ex: Exception) {
                        null
                    },
                )
            }
        } catch (ex: Exception) {
            emptyList()
        }
    }

    private fun eventTypeName(type: Int): String = when (type) {
        AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED -> "WINDOW_STATE_CHANGED"
        AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED -> "WINDOW_CONTENT_CHANGED"
        else -> "TYPE_$type"
    }

    private fun isScreenOn(): Boolean {
        val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return true
        return pm.isInteractive
    }
}
