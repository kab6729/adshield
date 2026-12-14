package com.xiyue.adshield.accessibility

enum class RuleAction {
    CLICK,
    BACK,
}

/**
 * 规则强度：
 *  - STRONG：语义明确（「跳过广告」「关闭广告」），允许自动执行
 *  - WEAK：可能是正常操作（单独的「跳过」「关闭」），**只记录、不点击**
 */
enum class RuleStrength {
    STRONG,
    WEAK,
}

data class AdRule(
    val id: String,
    val packages: List<String> = emptyList(),
    val texts: List<String> = emptyList(),
    val viewIds: List<String> = emptyList(),
    val action: RuleAction = RuleAction.CLICK,
    val strength: RuleStrength = RuleStrength.WEAK,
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
