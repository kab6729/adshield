package com.xiyue.adshield

import android.view.accessibility.AccessibilityWindowInfo
import com.xiyue.adshield.accessibility.AttributionResolver
import com.xiyue.adshield.accessibility.RuleEngine
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class WindowAndScanRulesTest {

    @Test
    fun onlyApplicationWindowAllowed() {
        assertTrue(AttributionResolver.isWindowTypeAllowed(AccessibilityWindowInfo.TYPE_APPLICATION))
        assertFalse(AttributionResolver.isWindowTypeAllowed(AccessibilityWindowInfo.TYPE_SYSTEM))
        assertFalse(AttributionResolver.isWindowTypeAllowed(AccessibilityWindowInfo.TYPE_INPUT_METHOD))
        assertFalse(AttributionResolver.isWindowTypeAllowed(AccessibilityWindowInfo.TYPE_ACCESSIBILITY_OVERLAY))
        assertFalse(AttributionResolver.isWindowTypeAllowed(AccessibilityWindowInfo.TYPE_MAGNIFICATION_OVERLAY))
        assertFalse(AttributionResolver.isWindowTypeAllowed(-1))
    }

    @Test
    fun clickEligibilityRequiresEverything() {
        assertTrue(RuleEngine.isClickEligible(true, true, true, true, true, true, true, true))
        assertFalse(RuleEngine.isClickEligible(false, true, true, true, true, true, true, true))
        assertFalse(RuleEngine.isClickEligible(true, false, true, true, true, true, true, true))
        assertFalse(RuleEngine.isClickEligible(true, true, false, true, true, true, true, true))
        assertFalse(RuleEngine.isClickEligible(true, true, true, false, true, true, true, true))
        assertFalse(RuleEngine.isClickEligible(true, true, true, true, false, true, true, true))
        assertFalse(RuleEngine.isClickEligible(true, true, true, true, true, false, true, true))
        assertFalse(RuleEngine.isClickEligible(true, true, true, true, true, true, false, true))
        assertFalse(RuleEngine.isClickEligible(true, true, true, true, true, true, true, false))
    }

    @Test
    fun truncationOnlyWhenQueueRemains() {
        assertEquals("NODE_BUDGET_EXHAUSTED",
            RuleEngine.truncationCode(2000, 2000, queueNotEmpty = true, depthTruncated = false))
        assertEquals("SCAN_COMPLETE",
            RuleEngine.truncationCode(2000, 2000, queueNotEmpty = false, depthTruncated = false))
        assertEquals("MAX_DEPTH_EXCEEDED",
            RuleEngine.truncationCode(100, 2000, queueNotEmpty = false, depthTruncated = true))
        assertEquals("SCAN_COMPLETE",
            RuleEngine.truncationCode(100, 2000, queueNotEmpty = true, depthTruncated = false))
    }

    @Test
    fun sourceWindowStates() {
        assertEquals(
            com.xiyue.adshield.accessibility.SourceWindowState.UNAVAILABLE,
            com.xiyue.adshield.accessibility.AttributionResolver.sourceWindowState(false, 0, 5)
        )
        assertEquals(
            com.xiyue.adshield.accessibility.SourceWindowState.UNAVAILABLE,
            com.xiyue.adshield.accessibility.AttributionResolver.sourceWindowState(true, -1, 5)
        )
        assertEquals(
            com.xiyue.adshield.accessibility.SourceWindowState.MISMATCH,
            com.xiyue.adshield.accessibility.AttributionResolver.sourceWindowState(true, 6, 5)
        )
        assertEquals(
            com.xiyue.adshield.accessibility.SourceWindowState.MATCH,
            com.xiyue.adshield.accessibility.AttributionResolver.sourceWindowState(true, 5, 5)
        )
    }

    @Test
    fun sourceWindowMismatchBlocksAttribution() {
        val r = AttributionResolver.classify(
            eventPackage = "com.leandom.dice",
            rootPackage = "com.leandom.dice",
            actualNodePackage = "com.leandom.dice",
            nodePackageSource = com.xiyue.adshield.accessibility.PackageSource.NODE_REPORTED,
            allowlisted = true,
            windowMatched = true,
            windowTypeAllowed = true,
            nodeMatched = true,
            targetMatched = true,
        )
        assertTrue(r.canAutoClick())

        val bad = AttributionResolver.classify(
            eventPackage = "com.leandom.dice",
            rootPackage = "com.leandom.dice",
            actualNodePackage = "com.leandom.dice",
            nodePackageSource = com.xiyue.adshield.accessibility.PackageSource.NODE_REPORTED,
            allowlisted = true,
            windowMatched = true,
            windowTypeAllowed = false,
            nodeMatched = true,
            targetMatched = true,
        )
        assertFalse(bad.canAutoClick())
    }
}