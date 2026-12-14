package com.xiyue.adshield.accessibility

/**
 * 诊断记录：解释「这条日志是从哪来的」。
 * 三个包名分开存，绝不合并成一个 packageName。
 */
data class WindowSummary(
    val id: Int,
    val type: Int,
    val layer: Int,
    val active: Boolean,
    val focused: Boolean,
    val rootPackage: String?,
)

data class CandidateSummary(
    val nodePackage: String?,
    val text: String?,
    val description: String?,
    val viewId: String?,
    val className: String?,
    val visible: Boolean,
    val clickable: Boolean,
    val enabled: Boolean,
    val focusable: Boolean,
    val bounds: String,
    val labelSource: String,   // text / description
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
    val eventSourceAvailable: Boolean,
    val eventSourcePackage: String?,
    val eventSourceText: String?,
    val eventSourceViewId: String?,
    val relation: String,        // EVENT_ROOT_PACKAGE_MATCH / MISMATCH / ROOT_UNAVAILABLE / EVENT_SOURCE_UNAVAILABLE
    val attribution: String,     // AttributionStatus.name
    val attributionReason: String,
    val windows: List<WindowSummary>,
    val candidates: List<CandidateSummary>,
    val decision: String,
    val actionTaken: String,
    val reason: String,
)

enum class AttributionStatus {
    VERIFIED_TARGET_APP,
    VERIFIED_OTHER_APP,
    SYSTEM_WINDOW,
    LAUNCHER_WINDOW,
    POSSIBLE_ASSOCIATED_APP,
    UNKNOWN,
    MISMATCH,
}

object AttributionResolver {

    private val SYSTEM_WINDOWS = setOf(
        "android", "com.android.systemui", "com.android.settings",
        "com.android.inputmethod.latin", "com.sohu.inputmethod.sogou",
    )

    /**
     * 纯逻辑归属判断，方便单元测试。
     * 三个包名不一致就是 MISMATCH；拿不到就是 UNKNOWN。
     * launcher 用「名字里带 launcher」这种明确启发式标记，只用于诊断，不会因此获得点击权限。
     */
    fun classify(eventPackage: String?, rootPackage: String?, nodePackage: String?): Pair<AttributionStatus, String> {
        if (eventPackage.isNullOrBlank() || rootPackage.isNullOrBlank() || nodePackage.isNullOrBlank()) {
            return AttributionStatus.UNKNOWN to "事件/根节点/匹配节点包名缺失，归属未知"
        }
        if (eventPackage != rootPackage) {
            return AttributionStatus.MISMATCH to "事件包名与根节点包名不一致"
        }
        if (rootPackage != nodePackage) {
            return AttributionStatus.MISMATCH to "根节点包名与匹配节点包名不一致"
        }
        if (nodePackage in SYSTEM_WINDOWS) {
            return AttributionStatus.SYSTEM_WINDOW to "系统窗口，不是广告目标应用"
        }
        if (nodePackage.contains("launcher", ignoreCase = true)) {
            return AttributionStatus.LAUNCHER_WINDOW to "桌面窗口（按包名启发式判断），不是广告目标应用"
        }
        return AttributionStatus.VERIFIED_TARGET_APP to "事件/根节点/节点包名一致"
    }

    /** 只有 VERIFIED_TARGET_APP 才允许进入自动点击验证。 */
    fun canAutoClick(status: AttributionStatus): Boolean =
        status == AttributionStatus.VERIFIED_TARGET_APP
}
