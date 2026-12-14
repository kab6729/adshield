package com.xiyue.adshield.accessibility

import android.view.accessibility.AccessibilityNodeInfo

object RuleEngine {

    private val FORBIDDEN = listOf(
        "支付", "购买", "确认", "允许", "同意", "安装", "下载", "领取",
        "开通", "充值", "订阅", "登录", "授权", "取消订单", "退出", "删除", "清除",
        "pay", "buy", "confirm", "allow", "install", "subscribe",
    )

    const val MAX_NODES = 2000
    const val MAX_DEPTH = 30
    const val MAX_ANCESTOR_DEPTH = 6
    const val MAX_CANDIDATES = 20
    const val MAX_WEAK_CANDIDATES = 20

    class Decision(
        val rule: AdRule,
        val label: String,
        val autoClick: Boolean,
        val reason: String,
    )

    class Candidate(
        val node: AccessibilityNodeInfo,
        val target: AccessibilityNodeInfo?,
        val decision: Decision,
        val actualNodePackage: String?,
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
    ) {
        fun toSummary(): CandidateSummary = CandidateSummary(
            actualNodePackage = actualNodePackage,
            effectiveRulePackage = effectiveRulePackage,
            packageSource = packageSource,
            text = text,
            description = description,
            viewId = viewId,
            className = className,
            visible = visible,
            clickable = clickable,
            enabled = enabled,
            focusable = focusable,
            bounds = bounds,
            labelSource = labelSource,
            label = decision.label,
            ruleId = decision.rule.id,
            strength = decision.rule.strength.name,
            targetFound = target != null,
            targetPackage = target?.packageName?.toString(),
            reason = when {
                decision.rule.strength != RuleStrength.STRONG -> decision.reason
                !decision.autoClick -> decision.reason
                !visible -> "强匹配「" + decision.rule.id + "」，但节点不可见"
                target == null -> "强匹配「" + decision.rule.id + "」，但未找到可点击控件"
                else -> decision.reason
            },
        )
    }

    class ScanOutcome(
        val candidates: List<Candidate>,
        /** 独立于 UI 候选上限选出的「满足全部条件、可以点击」的强匹配 */
        val bestClickable: Candidate?,
        val visitedNodes: Int,
        val strongCount: Int,
        val weakCount: Int,
        val displayedStrongCount: Int,
        val scanTruncated: Boolean,
        val truncationCode: String,
        val truncationReason: String,
    )

    /** 纯逻辑：某个候选是否达到「可以点击」的全部条件（不含窗口/归属校验）。 */
    fun isClickEligible(
        strongRule: Boolean,
        clickAction: Boolean,
        allowlisted: Boolean,
        nodeReported: Boolean,
        visible: Boolean,
        targetFound: Boolean,
        targetEnabled: Boolean,
        targetVisible: Boolean,
    ): Boolean =
        strongRule && clickAction && allowlisted && nodeReported &&
            visible && targetFound && targetEnabled && targetVisible

    /** 纯逻辑：扫描截断判定，只有预算耗尽且还有待处理节点才算截断。 */
    fun truncationCode(
        visited: Int,
        maxNodes: Int,
        queueNotEmpty: Boolean,
        depthTruncated: Boolean,
    ): String = when {
        visited >= maxNodes && queueNotEmpty -> "NODE_BUDGET_EXHAUSTED"
        depthTruncated -> "MAX_DEPTH_EXCEEDED"
        else -> "SCAN_COMPLETE"
    }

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
     * 扫描整棵树（节点预算 2000），分别收集强/弱候选：
     *  - 弱匹配再多也不会让扫描提前停，强匹配优先保留；
     *  - 节点自己的包名缺失时，actualNodePackage 保持 null，规则匹配用 effectiveRulePackage 并标注来源；
     *  - 扫到预算上限或深度截断时明确报告 scanTruncated。
     */
    fun collect(
        root: AccessibilityNodeInfo,
        fallbackPackage: String?,
        excludedPackages: Set<String>,
        autoClickApps: Set<String> = emptySet(),
    ): ScanOutcome {
        val strongList = ArrayList<Candidate>()
        val weakList = ArrayList<Candidate>()
        var strongCount = 0
        var weakCount = 0
        var visited = 0
        var depthTruncated = false
        var bestClickable: Candidate? = null

        val queue = ArrayDeque<Pair<AccessibilityNodeInfo, Int>>()
        queue.add(root to 0)

        while (queue.isNotEmpty() && visited < MAX_NODES) {
            val (node, depth) = queue.removeFirst()
            visited++
            if (depth > MAX_DEPTH) {
                depthTruncated = true
                continue
            }

            val textRaw = node.text?.toString()
            val descRaw = node.contentDescription?.toString()
            val text = textRaw?.trim()?.takeIf { it.isNotEmpty() }
            val desc = descRaw?.trim()?.takeIf { it.isNotEmpty() }
            val label = normalize(text, desc)

            if (label != null) {
                val actualPkg = node.packageName?.toString()?.takeIf { it.isNotBlank() }
                val effectivePkg = actualPkg ?: fallbackPackage
                val source = when {
                    actualPkg != null -> PackageSource.NODE_REPORTED
                    fallbackPackage != null -> PackageSource.ROOT_FALLBACK
                    else -> PackageSource.UNAVAILABLE
                }
                if (effectivePkg != null) {
                    val decision = decide(
                        effectivePkg, label, node.viewIdResourceName,
                        excludedPackages, autoClickApps
                    )
                    if (decision != null) {
                        val visible = node.isVisibleToUser
                        val target = if (
                            decision.autoClick && visible &&
                            decision.rule.strength == RuleStrength.STRONG &&
                            source == PackageSource.NODE_REPORTED
                        ) clickableSelfOrAncestor(node) else null

                        val bounds = try {
                            val b = android.graphics.Rect()
                            node.getBoundsInScreen(b)
                            "${b.left},${b.top},${b.right},${b.bottom}"
                        } catch (e: Exception) {
                            ""
                        }

                        val candidate = Candidate(
                            node = node,
                            target = target,
                            decision = decision,
                            actualNodePackage = actualPkg,
                            effectiveRulePackage = effectivePkg,
                            packageSource = source,
                            text = text,
                            description = desc,
                            viewId = node.viewIdResourceName,
                            className = node.className?.toString(),
                            visible = visible,
                            clickable = node.isClickable,
                            enabled = node.isEnabled,
                            focusable = node.isFocusable,
                            bounds = bounds,
                            labelSource = if (text != null && label == text.lowercase()) "text" else "description",
                        )

                        if (decision.rule.strength == RuleStrength.STRONG) {
                            strongCount++
                            if (bestClickable == null && isClickEligible(
                                    strongRule = true,
                                    clickAction = decision.rule.action == RuleAction.CLICK,
                                    allowlisted = decision.autoClick,
                                    nodeReported = source == PackageSource.NODE_REPORTED,
                                    visible = visible,
                                    targetFound = target != null,
                                    targetEnabled = target?.isEnabled == true,
                                    targetVisible = target?.isVisibleToUser == true,
                                )
                            ) {
                                bestClickable = candidate
                            }
                            if (strongList.size < MAX_CANDIDATES) strongList.add(candidate)
                        } else {
                            weakCount++
                            if (weakList.size < MAX_WEAK_CANDIDATES) weakList.add(candidate)
                        }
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

        val code = truncationCode(visited, MAX_NODES, queue.isNotEmpty(), depthTruncated)
        val truncated = code != "SCAN_COMPLETE"
        val reason = when (code) {
            "NODE_BUDGET_EXHAUSTED" -> "达到节点扫描上限 ${MAX_NODES}，队列里还有未扫到的节点"
            "MAX_DEPTH_EXCEEDED" -> "超过最大深度 ${MAX_DEPTH}，深层子树未扫描"
            else -> "扫描完成，未截断"
        }

        val combined = ArrayList<Candidate>(strongList)
        for (w in weakList) {
            if (combined.size >= MAX_CANDIDATES) break
            combined.add(w)
        }

        return ScanOutcome(
            candidates = combined,
            bestClickable = bestClickable,
            visitedNodes = visited,
            strongCount = strongCount,
            weakCount = weakCount,
            displayedStrongCount = strongList.size,
            scanTruncated = truncated,
            truncationCode = code,
            truncationReason = reason,
        )
    }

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