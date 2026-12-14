package com.xiyue.adshield

import com.xiyue.adshield.rules.RuleSubscription
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class RuleSubscriptionTest {

    @Test
    fun parsesHostsFormat() {
        val text = """
            # comment line
            0.0.0.0 ads.example.com
            127.0.0.1 track.example.org # inline comment
            pure.example.net
        """.trimIndent()
        assertEquals(
            listOf("ads.example.com", "track.example.org", "pure.example.net"),
            RuleSubscription.parseDomainList(text)
        )
    }

    @Test
    fun ignoresEmptyAndInvalidLines() {
        val text = """
            localhost
            not a domain
            0.0.0.0
            # only comment
            bad_domain.com
            ::1
        """.trimIndent()
        assertTrue(RuleSubscription.parseDomainList(text).isEmpty())
    }

    @Test
    fun deduplicatesAndNormalizes() {
        val text = """
            0.0.0.0 Ads.Example.COM
            ads.example.com
            https://ads.example.com/path
        """.trimIndent()
        assertEquals(listOf("ads.example.com"), RuleSubscription.parseDomainList(text))
    }

    @Test
    fun respectsMaxDomains() {
        val text = (1..10).joinToString("\n") { "0.0.0.0 d$it.example.com" }
        val parsed = RuleSubscription.parseDomainList(text, maxDomains = 3)
        assertEquals(3, parsed.size)
        assertEquals(
            listOf("d1.example.com", "d2.example.com", "d3.example.com"),
            parsed
        )
    }

    @Test
    fun nonPositiveLimitReturnsEmpty() {
        val text = "0.0.0.0 ads.example.com\n"
        assertTrue(RuleSubscription.parseDomainList(text, maxDomains = 0).isEmpty())
        assertTrue(RuleSubscription.parseDomainList(text, maxDomains = -1).isEmpty())
    }

    @Test
    fun handlesBomAndWindowsNewlines() {
        val text = "\uFEFF0.0.0.0 a.example.com\r\n0.0.0.0 b.example.com\r\n"
        assertEquals(
            listOf("a.example.com", "b.example.com"),
            RuleSubscription.parseDomainList(text)
        )
    }

    @Test
    fun multipleDomainsOnOneLine() {
        val text = "0.0.0.0 a.example.com b.example.com\n"
        assertEquals(
            listOf("a.example.com", "b.example.com"),
            RuleSubscription.parseDomainList(text)
        )
    }

    @Test
    fun emptyTextReturnsEmpty() {
        assertTrue(RuleSubscription.parseDomainList("").isEmpty())
        assertTrue(RuleSubscription.parseDomainList("   \n\n").isEmpty())
    }
}