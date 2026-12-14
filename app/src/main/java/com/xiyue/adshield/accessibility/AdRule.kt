package com.xiyue.adshield.accessibility

enum class RuleAction {
    CLICK,
    BACK,
}

/**
 * 一条界面规则。设计原则：宁可不点，也别点错。
 * - packages 为空 = 所有应用
 * - texts 只允许命中「跳过 / 关闭」这一类词
 * - 支付、购买、确认、授权这类词永远不点（见 RuleEngine.FORBIDDEN）
 */
data class AdRule(
    val id: String,
    val packages: List<String> = emptyList(),
    val texts: List<String>,
    val viewIds: List<String> = emptyList(),
    val action: RuleAction = RuleAction.CLICK,
    val note: String = "",
) {
    fun matchesPackage(pkg: String): Boolean {
        if (packages.isEmpty()) return true
        return packages.any { pattern ->
            when {
                pattern == "*" -> true
                pattern.endsWith("*") -> pkg.startsWith(pattern.dropLast(1))
                else -> pkg == pattern
            }
        }
    }
}
