package com.xiyue.adshield

import com.xiyue.adshield.accessibility.AttributionResolver
import com.xiyue.adshield.accessibility.AttributionStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AttributionResolverTest {

    @Test
    fun allSamePackageIsVerified() {
        val (s, _) = AttributionResolver.classify(
            "com.leandom.dice", "com.leandom.dice", "com.leandom.dice"
        )
        assertEquals(AttributionStatus.VERIFIED_TARGET_APP, s)
        assertTrue(AttributionResolver.canAutoClick(s))
    }

    @Test
    fun eventRootMismatchIsMismatch() {
        val (s, _) = AttributionResolver.classify(
            "com.leandom.dice", "com.bbk.launcher2", "com.bbk.launcher2"
        )
        assertEquals(AttributionStatus.MISMATCH, s)
        assertFalse(AttributionResolver.canAutoClick(s))
    }

    @Test
    fun rootNodeMismatchIsMismatch() {
        val (s, _) = AttributionResolver.classify(
            "com.leandom.dice", "com.leandom.dice", "com.bbk.launcher2"
        )
        assertEquals(AttributionStatus.MISMATCH, s)
    }

    @Test
    fun missingPackagesAreUnknown() {
        val (s, _) = AttributionResolver.classify(null, null, null)
        assertEquals(AttributionStatus.UNKNOWN, s)
        assertFalse(AttributionResolver.canAutoClick(s))
    }

    @Test
    fun launcherIsNotAutoClickable() {
        val (s, _) = AttributionResolver.classify(
            "com.bbk.launcher2", "com.bbk.launcher2", "com.bbk.launcher2"
        )
        assertEquals(AttributionStatus.LAUNCHER_WINDOW, s)
        assertFalse(AttributionResolver.canAutoClick(s))
    }

    @Test
    fun systemWindowIsNotAutoClickable() {
        val (s, _) = AttributionResolver.classify(
            "com.android.systemui", "com.android.systemui", "com.android.systemui"
        )
        assertEquals(AttributionStatus.SYSTEM_WINDOW, s)
        assertFalse(AttributionResolver.canAutoClick(s))
    }
}
