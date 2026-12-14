package com.xiyue.adshield.accessibility

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.AccessibilityServiceInfo
import android.content.ComponentName
import android.content.Context
import android.os.PowerManager
import android.os.SystemClock
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import android.view.accessibility.AccessibilityWindowInfo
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

        val eventWindowId = e.windowId
        val source = try {
            e.source
        } catch (ex: Exception) {
            null
        }
        val sourceWindowId = try {
            source?.windowId ?: -1
        } catch (ex: Exception) {
            -1
        }

        // 交互窗口列表：既做诊断，也用来找「事件窗口」对应的根节点
        val windowInfos = try {
            windows.orEmpty()
        } catch (ex: Exception) {
            emptyList()
        }
        val windowSummaries = windowInfos.map { w ->
            val r = try {
                w.root
            } catch (ex: Exception) {
                null
            }
            WindowSummary(
                id = w.id,
                type = w.type,
                typeName = windowTypeName(w.type),
                layer = w.layer,
                active = w.isActive,
                focused = w.isFocused,
                rootPackage = try {
                    r?.packageName?.toString()
                } catch (ex: Exception) {
                    null
                },
                rootAvailable = r != null,
            )
        }

        val eventWindow = windowInfos.firstOrNull { it.id == eventWindowId }
        val selectedWindowId = eventWindow?.id ?: -1
        val selectedRoot = try {
            eventWindow?.root
        } catch (ex: Exception) {
            null
        }
        val activeRoot = try {
            rootInActiveWindow
        } catch (ex: Exception) {
            null
        }
        val rootWindowId = try {
            selectedRoot?.windowId ?: -1
        } catch (ex: Exception) {
            -1
        }
        val activeWindowId = try {
            activeRoot?.windowId ?: -1
        } catch (ex: Exception) {
            -1
        }

        var relation = when {
            eventWindow == null -> "EVENT_WINDOW_NOT_FOUND"
            selectedRoot == null -> "WINDOW_ROOT_UNAVAILABLE"
            rootWindowId != eventWindowId -> "EVENT_ROOT_MISMATCH"
            else -> "EVENT_WINDOW_FOUND"
        }
        if (activeWindowId != -1 && activeWindowId != eventWindowId) {
            relation += "|ACTIVE_WINDOW_DIFFERENT"
        }
        if (sourceWindowId != -1 && sourceWindowId != eventWindowId) {
            relation += "|SOURCE_WINDOW_MISMATCH"
        }
        if (sourceWindowId == eventWindowId) {
            relation += "|SOURCE_WINDOW_MATCH"
        }

        val rootPackage = try {
            selectedRoot?.packageName?.toString()
        } catch (ex: Exception) {
            null
        }

        val excluded = Prefs.excludedPackages()
        val autoClickApps = Prefs.autoClickApps()
        val dryRun = Prefs.skipDryRun()
        val diagnosticMode = Prefs.diagnosticMode()

        // 只扫描事件窗口的根节点；事件窗口不可读时报 UNKNOWN，绝不拿别的窗口顶替
        val outcome = if (selectedRoot != null) {
            RuleEngine.collect(selectedRoot, rootPackage ?: eventPackage, excluded, autoClickApps)
        } else {
            RuleEngine.ScanOutcome(emptyList(), null, 0, 0, 0, 0, false, "SCAN_COMPLETE", "")
        }
        val candidates = outcome.candidates

        if (candidates.isEmpty() && relation.startsWith("EVENT_WINDOW_FOUND") && !outcome.scanTruncated) {
            return
        }

        // 点击候选来自扫描期间的独立判断，不受 20 条 UI 候选上限影响
        val best = outcome.bestClickable

        val chosen = best ?: candidates.firstOrNull()
        val actualNodePkg = chosen?.actualNodePackage
        val allowlisted = actualNodePkg != null && actualNodePkg in autoClickApps
        val windowMatched = selectedWindowId != -1 && selectedWindowId == eventWindowId && rootWindowId == eventWindowId
        val sourceState = AttributionResolver.sourceWindowState(source != null, sourceWindowId, eventWindowId)
        val sourceWindowMatched = sourceState == SourceWindowState.MATCH
        val windowTypeAllowed = AttributionResolver.isWindowTypeAllowed(eventWindow?.type ?: -1)
        val nodeMatched = chosen != null && actualNodePkg != null && actualNodePkg == rootPackage
        val targetMatched = chosen?.target != null &&
            chosen.target.packageName?.toString() == actualNodePkg

        val attr = AttributionResolver.classify(
            eventPackage = eventPackage,
            rootPackage = rootPackage,
            actualNodePackage = actualNodePkg,
            nodePackageSource = chosen?.packageSource ?: PackageSource.UNAVAILABLE,
            allowlisted = allowlisted,
            windowMatched = windowMatched,
            windowTypeAllowed = windowTypeAllowed,
            nodeMatched = nodeMatched,
            targetMatched = targetMatched,
        )

        val now = SystemClock.uptimeMillis()
        val signature = listOf(
            eventPackage, rootPackage, actualNodePkg,
            chosen?.decision?.rule?.id ?: "none",
            attr.finalStatus.name, relation
        ).joinToString("|")
        if (eventPackage == lastPackage && signature == lastSignature && now - lastActionAt < 1500) return

        var decision = "NO_MATCH"
        var actionTaken = "未点击"
        var reason = "没有可点击的强匹配"

        if (best != null) {
            val blockedReason = when {
                attr.finalStatus == AttributionStatus.MISMATCH -> "PACKAGE_MISMATCH"
                attr.finalStatus == AttributionStatus.UNKNOWN -> "ATTRIBUTION_UNKNOWN"
                attr.finalStatus == AttributionStatus.SYSTEM_PACKAGE ||
                    attr.finalStatus == AttributionStatus.LAUNCHER_PACKAGE -> "WINDOW_NOT_TARGET"
                !allowlisted -> "PACKAGE_NOT_ALLOWED"
                sourceState == SourceWindowState.UNAVAILABLE -> "SOURCE_WINDOW_UNAVAILABLE"
                !sourceWindowMatched -> "SOURCE_WINDOW_MISMATCH"
                !windowMatched -> "WINDOW_MISMATCH"
                !windowTypeAllowed -> "WINDOW_TYPE_NOT_ALLOWED"
                !nodeMatched -> "NODE_PACKAGE_MISMATCH"
                !targetMatched -> "TARGET_PACKAGE_MISMATCH"
                else -> null
            }
            if (blockedReason != null) {
                decision = blockedReason
                reason = attr.reason
            } else if (diagnosticMode || dryRun) {
                decision = "DRY_RUN_WOULD_CLICK"
                actionTaken = if (diagnosticMode) "未执行（诊断优先模式）" else "未执行（Dry Run）"
                reason = if (diagnosticMode) "满足条件，但诊断优先模式暂停了真实点击"
                else "满足条件，但 Dry Run 开启"
            } else {
                val ok = try {
                    best.target!!.performAction(AccessibilityNodeInfo.ACTION_CLICK)
                } catch (ex: Exception) {
                    false
                }
                decision = if (ok) "CLICK_SUCCESS" else "CLICK_FAILED"
                actionTaken = if (ok) "已点击" else "点击失败"
                reason = if (ok) best.decision.reason else "点击失败（节点失效或不可点）"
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
            decision = when {
                relation.startsWith("EVENT_WINDOW_NOT_FOUND") -> "EVENT_WINDOW_NOT_FOUND"
                relation.startsWith("WINDOW_ROOT_UNAVAILABLE") -> "ROOT_UNAVAILABLE"
                outcome.scanTruncated -> "SCAN_TRUNCATED"
                else -> "NO_CANDIDATE"
            }
            reason = when {
                relation.startsWith("EVENT_WINDOW_NOT_FOUND") -> "事件窗口不在可访问窗口列表中"
                relation.startsWith("WINDOW_ROOT_UNAVAILABLE") -> "事件窗口没有可读取的根节点"
                outcome.scanTruncated -> outcome.truncationReason
                else -> "未扫描到候选"
            }
        }

        AppState.pushDiagnostic(
            AccessibilityDiagnostic(
                time = System.currentTimeMillis(),
                eventType = eventTypeName(e.eventType),
                eventPackage = eventPackage,
                rootPackage = rootPackage,
                eventWindowId = eventWindowId,
                eventSourceAvailable = source != null,
                eventSourcePackage = try {
                    source?.packageName?.toString()
                } catch (ex: Exception) {
                    null
                },
                eventSourceWindowId = sourceWindowId,
                eventSourceText = try {
                    source?.text?.toString()
                } catch (ex: Exception) {
                    null
                },
                eventSourceViewId = try {
                    source?.viewIdResourceName
                } catch (ex: Exception) {
                    null
                },
                eventSourceClassName = try {
                    source?.className?.toString()
                } catch (ex: Exception) {
                    null
                },
                eventSourceVisible = try {
                    source?.isVisibleToUser ?: false
                } catch (ex: Exception) {
                    false
                },
                eventSourceClickable = try {
                    source?.isClickable ?: false
                } catch (ex: Exception) {
                    false
                },
                eventSourceEnabled = try {
                    source?.isEnabled ?: false
                } catch (ex: Exception) {
                    false
                },
                rootWindowId = rootWindowId,
                selectedWindowId = selectedWindowId,
                windowRelation = relation,
                sourceWindowMatched = sourceWindowMatched,
                windowTypeAllowed = windowTypeAllowed,
                attribution = attr.finalStatus.name,
                attributionReason = attr.reason,
                windows = windowSummaries,
                candidates = candidates.map { it.toSummary() },
                visitedNodes = outcome.visitedNodes,
                strongCandidateCount = outcome.strongCount,
                weakCandidateCount = outcome.weakCount,
                displayedStrongCount = outcome.displayedStrongCount,
                displayedCandidateCount = candidates.size,
                scanTruncated = outcome.scanTruncated,
                truncationCode = outcome.truncationCode,
                truncationReason = outcome.truncationReason,
                decision = decision,
                actionTaken = actionTaken,
                reason = reason,
            )
        )

        if (chosen != null) {
            AppState.pushSkip(
                pkg = chosen.actualNodePackage ?: rootPackage ?: (eventPackage ?: "unknown"),
                ruleId = chosen.decision.rule.id,
                label = chosen.decision.label,
                viewId = chosen.viewId ?: "",
                clicked = decision == "CLICK_SUCCESS",
                reason = reason,
            )
        }

        lastActionAt = now
        lastSignature = signature
        lastPackage = eventPackage
    }

    private fun windowTypeName(type: Int): String = when (type) {
        AccessibilityWindowInfo.TYPE_APPLICATION -> "APPLICATION"
        AccessibilityWindowInfo.TYPE_INPUT_METHOD -> "INPUT_METHOD"
        AccessibilityWindowInfo.TYPE_SYSTEM -> "SYSTEM"
        AccessibilityWindowInfo.TYPE_ACCESSIBILITY_OVERLAY -> "ACCESSIBILITY_OVERLAY"
        AccessibilityWindowInfo.TYPE_MAGNIFICATION_OVERLAY -> "MAGNIFICATION_OVERLAY"
        else -> "TYPE_$type"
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