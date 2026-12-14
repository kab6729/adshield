package com.xiyue.adshield

import com.xiyue.adshield.accessibility.RuleEngine
import com.xiyue.adshield.accessibility.RuleStrength
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class RuleEngineTest {

    private val pkg = "com.example.app"

    @Test
    fun strongAdLabelIsClickable() {
        val d = RuleEngine.decide(pkg, "跳过广告", null, emptySet())
        assertNotNull(d)
        d!!
        assertTrue(d.autoClick)
        assertEquals(RuleStrength.STRONG, d.rule.strength)
    }

    @Test
    fun genericLabelsAreLogOnly() {
        for (label in listOf("跳过", "关闭", "close", "skip", "x", "×")) {
            val d = RuleEngine.decide(pkg, label, null, emptySet())
            assertNotNull("应命中弱规则: $label", d)
            assertFalse("不应自动点击: $label", d!!.autoClick)
            assertEquals(RuleStrength.WEAK, d.rule.strength)
        }
    }

    @Test
    fun forbiddenWordsNeverMatch() {
        for (label in listOf("确认", "购买", "领取奖励", "允许", "下载", "登录", "退出", "删除数据")) {
            assertNull("危险词不应命中: $label", RuleEngine.decide(pkg, label, null, emptySet()))
        }
    }

    @Test
    fun excludedPackageNeverMatches() {
        assertNull(RuleEngine.decide(pkg, "跳过广告", null, setOf(pkg)))
        assertNotNull(RuleEngine.decide("com.other", "跳过广告", null, setOf(pkg)))
    }

    @Test
    fun normalizeFallsBackToDescription() {
        assertEquals("关闭广告", RuleEngine.normalize("   ", "关闭广告"))
        assertEquals("关闭广告", RuleEngine.normalize(null, " 关闭广告 "))
        assertEquals("跳过", RuleEngine.normalize(" 跳过 ", "别的东西"))
        assertNull(RuleEngine.normalize("", "  "))
        assertNull(RuleEngine.normalize(null, null))
    }

    @Test
    fun longLabelsRejected() {
        val longLabel = "a".repeat(100)
        assertNull(RuleEngine.decide(pkg, longLabel, null, emptySet()))
    }
}
