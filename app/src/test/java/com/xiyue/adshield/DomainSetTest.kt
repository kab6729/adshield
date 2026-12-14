package com.xiyue.adshield

import com.xiyue.adshield.rules.DomainSet
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DomainSetTest {

    private val set = DomainSet(listOf("ads.example.com", "doubleclick.net"))

    @Test
    fun matchesExact() {
        assertTrue(set.contains("ads.example.com"))
    }

    @Test
    fun matchesSubdomain() {
        assertTrue(set.contains("sub.ads.example.com"))
    }

    @Test
    fun doesNotMatchPartialLabel() {
        // 关键边界：notads 不能被 ads.example.com 命中
        assertFalse(set.contains("notads.example.com"))
        assertFalse(set.contains("myads.example.com"))
    }

    @Test
    fun matchesParentRule() {
        assertTrue(set.contains("ad.doubleclick.net"))
    }

    @Test
    fun doesNotMatchUnrelated() {
        assertFalse(set.contains("example.com"))
        assertFalse(set.contains("baidu.com"))
    }

    @Test
    fun normalizesInput() {
        assertTrue(set.contains("ADS.Example.COM."))
        assertTrue(set.contains("https://ads.example.com/path?q=1"))
    }
}
