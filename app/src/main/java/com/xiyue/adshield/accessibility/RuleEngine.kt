package com.xiyue.adshield.accessibility

import android.view.accessibility.AccessibilityNodeInfo

object RuleEngine {

    /** 命中这些词一律不点：宁可漏拦，不能误触。 */
    private val FORBIDDEN = listOf(
        "支付", "购买", "确认", "允许", "同意", "安装", "下载", "领取",
        "开通", "充值", "订阅", "登录", "授权", "立即", "取消订单", "同意并",
        "pay", "buy", "confirm", "allow", "install", "subscribe",
    )

    /** 只认这几种标签，别的文字再像也不点。 */
    private val SAFE_TEXT = setOf(
        "跳过", "跳过广告", "跳过此广告", "关闭", "关闭广告", "关闭弹窗",
        "skip", "skip ad", "skip ads", "close", "x", "×",
    )

    const val MAX_NODES = 2000
    const val MAX_DEPTH = 30

    class Match(val rule: AdRule, val node: AccessibilityNodeInfo, val label: String)

    fun find(root: AccessibilityNodeInfo, packageName: String): Match? {
        val rules = builtInRules().filter { it.matchesPackage(packageName) }
        if (rules.isEmpty()) return null

        var visited = 0
        val queue = ArrayDeque<Pair<AccessibilityNodeInfo, Int>>()
        queue.add(root to 0)

        while (queue.isNotEmpty() && visited < MAX_NODES) {
            val (node, depth) = queue.removeFirst()
            visited++
            if (depth > MAX_DEPTH) continue

            val label = labelOf(node)
            if (label != null) {
                val rule = rules.firstOrNull { matchesText(it, label) }
                if (rule != null && isSafe(label)) {
                    val target = clickableSelfOrAncestor(node)
                    if (target != null) return Match(rule, target, label)
                }
            }

            for (i in 0 until node.childCount) {
                val child = try {
                    node.getChild(i)
                } catch (e: Exception) {
                    null
                } ?: continue
                queue.add(child to depth + 1)
            }
        }
        return null
    }

    private fun labelOf(node: AccessibilityNodeInfo): String? {
        val raw = node.text?.toString()?.trim()
            ?: node.contentDescription?.toString()?.trim()
            ?: return null
        if (raw.isEmpty() || raw.length > 24) return null
        return raw.lowercase()
    }

    private fun matchesText(rule: AdRule, label: String): Boolean =
        rule.texts.any { it.lowercase() == label }

    fun isSafe(label: String): Boolean {
        if (label !in SAFE_TEXT) return false
        return FORBIDDEN.none { label.contains(it) }
    }

    private fun clickableSelfOrAncestor(node: AccessibilityNodeInfo): AccessibilityNodeInfo? {
        var current: AccessibilityNodeInfo? = node
        var guard = 0
        while (current != null && guard < 6) {
            if (current.isClickable && current.isEnabled && current.isVisibleToUser) {
                return current
            }
            current = try {
                current.parent
            } catch (e: Exception) {
                null
            }
            guard++
        }
        return null
    }

    /** 内置规则：先覆盖最常见的「跳过广告 / 关闭广告」。 */
    fun builtInRules(): List<AdRule> = listOf(
        AdRule(
            id = "skip-ad-generic",
            texts = listOf("跳过", "跳过广告", "跳过此广告", "skip", "skip ad", "skip ads"),
            note = "开屏 / 视频前贴片的跳过按钮",
        ),
        AdRule(
            id = "close-ad-generic",
            texts = listOf("关闭", "关闭广告", "关闭弹窗", "close", "x", "×"),
            note = "广告弹窗的关闭按钮",
        ),
    )
}
