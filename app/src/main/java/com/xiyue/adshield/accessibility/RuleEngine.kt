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
    const val MAX_ANCESTOR_DEPTH = 6

    class Decision(
        val rule: AdRule,
        val label: String,
        val autoClick: Boolean,
        val reason: String,
    )

    /**
     * 扫描结果。
     * target != null 且 clickable == true 才表示「真的找到了可以点的控件」。
     * 强匹配识别到但点不了（不可见 / 没有可点击祖先 / 未授权）时，target 为 null，
     * reason 说明卡在哪一步——不能被更早的弱匹配日志盖掉。
     */
    class ScanResult(
        val decision: Decision,
        val target: AccessibilityNodeInfo?,
        val clickable: Boolean,
        val reason: String,
    )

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

    /**
     * 一次 BFS 同时产出「可点击的强匹配」和「不能点击的强匹配诊断」：
     *  - 强匹配 + 找到可点击目标 → 立刻返回，交给服务决定 Dry Run / 点击；
     *  - 强匹配 + 未授权 / 不可见 / 找不到可点击祖先 → 记为诊断结果（优先于弱匹配）；
     *  - 只有完全没有强匹配时，才退回弱匹配日志。
     */
    fun scan(
        root: AccessibilityNodeInfo,
        packageName: String,
        excludedPackages: Set<String>,
        autoClickApps: Set<String> = emptySet(),
    ): ScanResult? {
        if (packageName in excludedPackages) return null

        var strongBlocked: ScanResult? = null
        var weakMatch: ScanResult? = null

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
                val decision = decide(
                    packageName, label, node.viewIdResourceName,
                    excludedPackages, autoClickApps
                )
                if (decision != null) {
                    if (decision.rule.strength == RuleStrength.STRONG) {
                        if (decision.autoClick) {
                            if (!node.isVisibleToUser) {
                                if (strongBlocked == null) {
                                    strongBlocked = ScanResult(
                                        decision, null, false,
                                        "强匹配「" + decision.rule.id + "」，但节点不可见"
                                    )
                                }
                            } else {
                                val target = clickableSelfOrAncestor(node)
                                if (target == null || !target.isEnabled || !target.isVisibleToUser) {
                                    if (strongBlocked == null) {
                                        strongBlocked = ScanResult(
                                            decision, null, false,
                                            "强匹配「" + decision.rule.id + "」，但未找到可点击控件"
                                        )
                                    }
                                } else {
                                    return ScanResult(decision, target, true, decision.reason)
                                }
                            }
                        } else {
                            if (strongBlocked == null) {
                                strongBlocked = ScanResult(decision, null, false, decision.reason)
                            }
                        }
                    } else if (weakMatch == null) {
                        weakMatch = ScanResult(decision, null, false, decision.reason)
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
        return strongBlocked ?: weakMatch
    }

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
        while (current != null && guard < MAX_ANCESTOR_DEPTH) {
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
