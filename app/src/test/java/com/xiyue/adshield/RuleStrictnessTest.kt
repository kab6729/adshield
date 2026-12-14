package com.xiyue.adshield

import com.xiyue.adshield.accessibility.RuleEngine
import com.xiyue.adshield.accessibility.RuleStrength
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class RuleStrictnessTest {

    private val pkg = "com.leandom.dice"
    private val allowed = setOf(pkg)

    @Test
    fun strongLabels() {
        for (label in listOf("跳过广告", "跳过此广告", "Skip Ad", "skip ads", "关闭广告", "广告关闭")) {
            val d = RuleEngine.decide(pkg, label, null, emptySet(), allowed)
            assertNotNull("应强匹配: $label", d)
            assertEquals(RuleStrength.STRONG, d!!.rule.strength)
            assertTrue("白名单内应可点: $label", d.autoClick)
        }
    }

    @Test
    fun partialLabelsDoNotStrongMatch() {
        assertNull(RuleEngine.decide(pkg, "跳过广告 5s", null, emptySet(), allowed))
        assertNull(RuleEngine.decide(pkg, "Skip Ad 5", null, emptySet(), allowed))
        assertNull(RuleEngine.decide(pkg, "关闭广告 ×", null, emptySet(), allowed))
    }

    @Test
    fun weakLabelsNeverClick() {
        for (label in listOf("跳过", "x", "×", "skip", "close", "关闭")) {
            val d = RuleEngine.decide(pkg, label, null, emptySet(), allowed)
            assertNotNull(d)
            assertFalse(d!!.autoClick)
        }
    }

    @Test
    fun dangerousWordsRejected() {
        for (label in listOf("购买", "允许", "确认", "支付", "授权", "下载", "领取奖励")) {
            assertNull(RuleEngine.decide(pkg, label, null, emptySet(), allowed))
        }
    }
}
