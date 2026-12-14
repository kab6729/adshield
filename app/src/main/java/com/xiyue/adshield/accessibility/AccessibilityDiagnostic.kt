package com.xiyue.adshield.accessibility

/** 节点包名是从哪来的：只有 NODE_REPORTED 才算真实证据。 */
enum class PackageSource {
    NODE_REPORTED,
    ROOT_FALLBACK,
    EVENT_FALLBACK,
    UNAVAILABLE,
}

data class WindowSummary(
    val id: Int,
    val type: Int,
    val typeName: String,
    val layer: Int,
    val active: Boolean,
    val focused: Boolean,
    val rootPackage: String?,
    val rootAvailable: Boolean,
)

data class CandidateSummary(
    /** 节点自己报告的包名，缺失就是 null，绝不拿别的包名来填。 */
    val actualNodePackage: String?,
    /** 规则匹配时实际使用的包名（actual 缺失时可能回退）。 */
    val effectiveRulePackage: String?,
    val packageSource: PackageSource,
    val text: String?,
    val description: String?,
    val viewId: String?,
    val className: String?,
    val visible: Boolean,
    val clickable: Boolean,
    val enabled: Boolean,
    val focusable: Boolean,
    val bounds: String,
    val labelSource: String,
    val label: String,
    val ruleId: String,
    val strength: String,
    val targetFound: Boolean,
    val targetPackage: String?,
    val reason: String,
)

data class AccessibilityDiagnostic(
    val time: Long,
    val eventType: String,
    val eventPackage: String?,
    val rootPackage: String?,
    val eventWindowId: Int,
    val eventSourceAvailable: Boolean,
    val eventSourcePackage: String?,
    val eventSourceWindowId: Int,
    val eventSourceText: String?,
    val eventSourceViewId: String?,
    val eventSourceClassName: String?,
    val eventSourceVisible: Boolean,
    val eventSourceClickable: Boolean,
    val eventSourceEnabled: Boolean,
    val rootWindowId: Int,
    val selectedWindowId: Int,
    val windowRelation: String,
    val sourceWindowMatched: Boolean,
    val windowTypeAllowed: Boolean,
    val attribution: String,
    val attributionReason: String,
    val windows: List<WindowSummary>,
    val candidates: List<CandidateSummary>,
    val visitedNodes: Int,
    val strongCandidateCount: Int,
    val weakCandidateCount: Int,
    val displayedStrongCount: Int,
    val displayedCandidateCount: Int,
    val scanTruncated: Boolean,
    val truncationCode: String,
    val truncationReason: String,
    val decision: String,
    val actionTaken: String,
    val reason: String,
)

enum class AttributionStatus {
    PACKAGE_CONSISTENT,
    ALLOWLISTED_PACKAGE,
    SYSTEM_PACKAGE,
    LAUNCHER_PACKAGE,
    UNKNOWN,
    MISMATCH,
}

/**
 * 归属判断：把「包名一致」「在用户白名单里」「系统/桌面窗口」「窗口关联」分开，
 * 不再用一个 VERIFIED_TARGET_APP 糊过去。
 */
class AttributionResult(
    val packageConsistency: String,
    val packageSource: PackageSource,
    val allowlisted: Boolean,
    val systemPackage: Boolean,
    val launcherPackage: Boolean,
    val windowMatched: Boolean,
    val windowTypeAllowed: Boolean,
    val nodeMatched: Boolean,
    val targetMatched: Boolean,
    val finalStatus: AttributionStatus,
    val reason: String,
) {
    /** 只有全部满足才允许进入点击流程。 */
    fun canAutoClick(): Boolean =
        finalStatus == AttributionStatus.ALLOWLISTED_PACKAGE &&
            packageConsistency == "CONSISTENT" &&
            packageSource == PackageSource.NODE_REPORTED &&
            allowlisted && windowMatched && windowTypeAllowed && nodeMatched && targetMatched
}

enum class SourceWindowState { MATCH, MISMATCH, UNAVAILABLE }

object AttributionResolver {

    /** 事件来源窗口与事件窗口的关系：只有 MATCH 才允许进入点击流程。 */
    fun sourceWindowState(
        sourceAvailable: Boolean,
        sourceWindowId: Int,
        eventWindowId: Int,
    ): SourceWindowState = when {
        !sourceAvailable || sourceWindowId <= 0 -> SourceWindowState.UNAVAILABLE
        sourceWindowId == eventWindowId -> SourceWindowState.MATCH
        else -> SourceWindowState.MISMATCH
    }

    /** 自动点击只允许 TYPE_APPLICATION 窗口；系统/输入法/悬浮层一律禁止。 */
    fun isWindowTypeAllowed(type: Int): Boolean =
        type == android.view.accessibility.AccessibilityWindowInfo.TYPE_APPLICATION

    private val SYSTEM_PACKAGES = setOf(
        "android", "com.android.systemui", "com.android.settings",
        "com.android.inputmethod.latin", "com.sohu.inputmethod.sogou",
    )

    fun classify(
        eventPackage: String?,
        rootPackage: String?,
        actualNodePackage: String?,
        nodePackageSource: PackageSource,
        allowlisted: Boolean,
        windowMatched: Boolean,
        windowTypeAllowed: Boolean = true,
        nodeMatched: Boolean,
        targetMatched: Boolean,
    ): AttributionResult {
        val missing = eventPackage.isNullOrBlank() ||
            rootPackage.isNullOrBlank() ||
            actualNodePackage.isNullOrBlank()
        val consistency = when {
            missing -> "UNKNOWN"
            eventPackage == rootPackage && rootPackage == actualNodePackage -> "CONSISTENT"
            else -> "MISMATCH"
        }
        val system = actualNodePackage != null && actualNodePackage in SYSTEM_PACKAGES
        val launcher = actualNodePackage != null && actualNodePackage.contains("launcher", ignoreCase = true)

        val status = when {
            consistency == "MISMATCH" -> AttributionStatus.MISMATCH
            consistency == "UNKNOWN" || nodePackageSource != PackageSource.NODE_REPORTED -> AttributionStatus.UNKNOWN
            system -> AttributionStatus.SYSTEM_PACKAGE
            launcher -> AttributionStatus.LAUNCHER_PACKAGE
            allowlisted -> AttributionStatus.ALLOWLISTED_PACKAGE
            else -> AttributionStatus.PACKAGE_CONSISTENT
        }

        val reason = when (status) {
            AttributionStatus.MISMATCH -> "事件/根节点/节点包名不一致"
            AttributionStatus.UNKNOWN -> "包名缺失或节点包名不是节点自己报告的，归属未知"
            AttributionStatus.SYSTEM_PACKAGE -> "系统窗口，不是广告目标应用"
            AttributionStatus.LAUNCHER_PACKAGE -> "桌面窗口（按包名启发式判断），不是广告目标应用"
            AttributionStatus.PACKAGE_CONSISTENT -> "包名一致，但应用未授权自动点击"
            AttributionStatus.ALLOWLISTED_PACKAGE ->
                if (windowMatched && windowTypeAllowed && nodeMatched && targetMatched) "包名一致且在白名单内"
                else "包名一致且在白名单内，但窗口类型/窗口/节点/目标校验未通过"
        }

        return AttributionResult(
            packageConsistency = consistency,
            packageSource = nodePackageSource,
            allowlisted = allowlisted,
            systemPackage = system,
            launcherPackage = launcher,
            windowMatched = windowMatched,
            windowTypeAllowed = windowTypeAllowed,
            nodeMatched = nodeMatched,
            targetMatched = targetMatched,
            finalStatus = status,
            reason = reason,
        )
    }
}