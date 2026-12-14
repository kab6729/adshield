package com.xiyue.adshield

import com.xiyue.adshield.core.TunnelRegistry
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TunnelRegistryTest {

    @Test
    fun newGenerationInvalidatesOld() {
        val registry = TunnelRegistry()
        val first = registry.next()
        assertTrue(registry.isCurrent(first))

        val second = registry.next()
        assertFalse("旧代际必须失效", registry.isCurrent(first))
        assertTrue(registry.isCurrent(second))
    }

    @Test
    fun invalidateKillsInFlightCallbacks() {
        val registry = TunnelRegistry()
        val gen = registry.next()
        registry.invalidate()
        assertFalse(registry.isCurrent(gen))
    }

    @Test
    fun generationsAreUnique() {
        val registry = TunnelRegistry()
        val a = registry.next()
        val b = registry.next()
        val c = registry.next()
        assertTrue(a != b && b != c && a != c)
    }
}
