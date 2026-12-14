package com.xiyue.adshield.accessibility

import android.view.accessibility.AccessibilityNodeInfo

object RuleEngine {

    /** 命中这些词一律不点。 */
    private val FORBIDDEN = listOf(
        "支付", "购买", "确认", "允许", "同意", "安装", "下载", "领取",
        "开通", "充值", "订阅", "登录", "授权", "取消订单", "退出", "删除", "清除",
        "pay", "buy", "confirm", "allow", "install", "subscribe",
    )

    const val MAX_NODES = 2000
    const val MAX_DEPTH = 30

    class Decision(
        val rule: AdRule,
        val label: String,
        val autoClick: Boolean,
        val reason: String,
    )

    /** 纯逻辑判定：给定包名 / 文字 / viewId，返回是否该点、为什么。方便单测。 */
    fun decide(
        packageName: String,
        label: String,
        viewId: String?,
        excludedPackages: Set<String>,
        autoClickApps: Set<String> = emptySet(),
    ): Decision? {
        if (packageName in excludedPackages) return null

        val normalized = normalize(label) ?: return null
        if (!isSafe(normalized)) return null

        for (rule in builtInRules()) {
            if (!rule.matchesPackage(packageName)) continue
            val textHit = rule.texts.any { it.lowercase() == normalized }
            val idHit = viewId != null && rule.viewIds.any { id ->
                viewId.endsWith("/id/" + id) || viewId == id
            }
            if (!textHit && !idHit) continue

            val strongClickable = rule.strength == RuleStrength.STRONG &&
                rule.action == RuleAction.CLICK
            val appAllowed = packageName in autoClickApps
            val auto = strongClickable && appAllowed
            val reason = when {
                rule.strength != RuleStrength.STRONG -> "弱匹配，仅记录（可能是正常操作）"
                rule.action == RuleAction.BACK -> "BACK 动作尚未实现，仅记录"
                !appAllowed -> "强匹配「" + rule.id + "」，但该应用未授权自动点击，仅记录"
                else -> "强匹配「" + rule.id + "」，允许点击"
            }
            return Decision(rule, normalized, auto, reason)
        }
        return null
    }

    fun find(
        root: AccessibilityNodeInfo,
        packageName: String,
        excludedPackages: Set<String>,
        autoClickApps: Set<String> = emptySet(),
    ): Match? {
        if (packageName in excludedPackages) return null

        var visited = 0
        val queue = ArrayDeque<Pair<AccessibilityNodeInfo, Int>>()
        queue.add(root to 0)

        while (queue.isNotEmpty() && visited < MAX_NODES) {
            val (node, depth) = queue.removeFirst()
            visited++
            if (depth > MAX_DEPTH) continue

            val label = normalize(
                node.text?.toString(),
                node.contentDescription?.toString()
            )
            if (label != null) {
                val decision = decide(packageName, label, node.viewIdResourceName, excludedPackages, autoClickApps)
                if (decision != null && decision.autoClick && node.isVisibleToUser) {
                    val target = clickableSelfOrAncestor(node)
                    if (target != null && target.isEnabled && target.isVisibleToUser) {
                        return Match(decision.rule, target, decision.label, decision.reason)
                    }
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

    /** 只用于记日志：返回第一个不会自动点击的匹配（弱匹配 / 未授权应用 / 未实现动作）。 */
    fun describeAny(
        root: AccessibilityNodeInfo,
        packageName: String,
        excludedPackages: Set<String>,
        autoClickApps: Set<String> = emptySet(),
    ): Decision? {
        if (packageName in excludedPackages) return null
        var visited = 0
        val queue = ArrayDeque<Pair<AccessibilityNodeInfo, Int>>()
        queue.add(root to 0)

        while (queue.isNotEmpty() && visited < MAX_NODES) {
            val (node, depth) = queue.removeFirst()
            visited++
            if (depth > MAX_DEPTH) continue

            val label = normalize(node.text?.toString(), node.contentDescription?.toString())
            if (label != null) {
                val decision = decide(packageName, label, node.viewIdResourceName, excludedPackages, autoClickApps)
                if (decision != null && !decision.autoClick) return decision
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

    class Match(
        val rule: AdRule,
        val node: AccessibilityNodeInfo,
        val label: String,
        val reason: String,
    )

    /** text 可能非空但全是空白；此时要回退到 contentDescription。 */
    fun normalize(text: String?, contentDescription: String? = null): String? {
        val t = text?.trim()?.lowercase()
        if (!t.isNullOrEmpty()) return t
        val d = contentDescription?.trim()?.lowercase()
        if (!d.isNullOrEmpty()) return d
        return null
    }

    fun isSafe(label: String): Boolean {
        if (label.isEmpty() || label.length > 24) return false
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

    /** 内置规则。STRONG 才允许自动点击；其余只记录。 */
    fun builtInRules(): List<AdRule> = listOf(
        AdRule(
            id = "skip-ad-strong",
            texts = listOf("跳过广告", "跳过此广告", "skip ad", "skip ads"),
            strength = RuleStrength.STRONG,
            note = "带明确广告语义的跳过按钮",
        ),
        AdRule(
            id = "close-ad-strong",
            texts = listOf("关闭广告", "广告关闭"),
            strength = RuleStrength.STRONG,
            note = "带明确广告语义的关闭按钮",
        ),
        AdRule(
            id = "weak-generic",
            texts = listOf("跳过", "关闭", "close", "skip", "x", "×"),
            strength = RuleStrength.WEAK,
            note = "可能是正常操作，只记录不点击",
        ),
    )
}
