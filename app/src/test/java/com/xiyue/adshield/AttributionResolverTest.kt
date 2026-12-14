package com.xiyue.adshield

import com.xiyue.adshield.accessibility.AttributionResolver
import com.xiyue.adshield.accessibility.AttributionStatus
import com.xiyue.adshield.accessibility.PackageSource
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AttributionResolverTest {

    private fun classify(
        event: String? = "com.leandom.dice",
        root: String? = "com.leandom.dice",
        node: String? = "com.leandom.dice",
        source: PackageSource = PackageSource.NODE_REPORTED,
        allowlisted: Boolean = true,
        windowMatched: Boolean = true,
        nodeMatched: Boolean = true,
        targetMatched: Boolean = true,
    ) = AttributionResolver.classify(
        eventPackage = event,
        rootPackage = root,
        actualNodePackage = node,
        nodePackageSource = source,
        allowlisted = allowlisted,
        windowMatched = windowMatched,
        nodeMatched = nodeMatched,
        targetMatched = targetMatched,
    )

    @Test
    fun allConsistentAndAllowlistedCanClick() {
        val r = classify()
        assertEquals(AttributionStatus.ALLOWLISTED_PACKAGE, r.finalStatus)
        assertTrue(r.canAutoClick())
    }

    @Test
    fun consistentButNotAllowlisted() {
        val r = classify(allowlisted = false)
        assertEquals(AttributionStatus.PACKAGE_CONSISTENT, r.finalStatus)
        assertFalse(r.canAutoClick())
    }

    @Test
    fun eventRootMismatchIsMismatch() {
        val r = classify(event = "com.leandom.dice", root = "com.bbk.launcher2", node = "com.bbk.launcher2")
        assertEquals(AttributionStatus.MISMATCH, r.finalStatus)
        assertFalse(r.canAutoClick())
    }

    @Test
    fun nodeMismatchIsMismatch() {
        val r = classify(node = "com.bbk.launcher2")
        assertEquals(AttributionStatus.MISMATCH, r.finalStatus)
    }

    @Test
    fun nullNodePackageIsUnknown() {
        val r = classify(node = null)
        assertEquals(AttributionStatus.UNKNOWN, r.finalStatus)
        assertFalse(r.canAutoClick())
    }

    @Test
    fun fallbackPackageIsNotRealEvidence() {
        // 节点没有自己的包名，即使三个值看起来一致，也不能算已验证
        val r = classify(source = PackageSource.ROOT_FALLBACK)
        assertEquals(AttributionStatus.UNKNOWN, r.finalStatus)
        assertFalse(r.canAutoClick())
    }

    @Test
    fun launcherIsNotAutoClickable() {
        val p = "com.bbk.launcher2"
        val r = classify(event = p, root = p, node = p)
        assertEquals(AttributionStatus.LAUNCHER_PACKAGE, r.finalStatus)
        assertFalse(r.canAutoClick())
    }

    @Test
    fun systemWindowIsNotAutoClickable() {
        val p = "com.android.systemui"
        val r = classify(event = p, root = p, node = p)
        assertEquals(AttributionStatus.SYSTEM_PACKAGE, r.finalStatus)
        assertFalse(r.canAutoClick())
    }

    @Test
    fun windowNodeTargetChecksMustPass() {
        assertFalse(classify(windowMatched = false).canAutoClick())
        assertFalse(classify(nodeMatched = false).canAutoClick())
        assertFalse(classify(targetMatched = false).canAutoClick())
    }
}
