package com.xiyue.adshield

import com.xiyue.adshield.util.IpValidator
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class IpValidatorTest {

    @Test
    fun acceptsNormalIpv4() {
        assertTrue(IpValidator.isValidIpv4("223.5.5.5"))
        assertTrue(IpValidator.isValidIpv4("8.8.8.8"))
        assertTrue(IpValidator.isValidIpv4(" 119.29.29.29 "))
        assertTrue(IpValidator.isValidIpv4("192.168.0.1"))
    }

    @Test
    fun rejectsOutOfRange() {
        assertFalse(IpValidator.isValidIpv4("256.1.1.1"))
        assertFalse(IpValidator.isValidIpv4("1.2.3.999"))
    }

    @Test
    fun rejectsHostnamesAndGarbage() {
        assertFalse(IpValidator.isValidIpv4("dns.google"))
        assertFalse(IpValidator.isValidIpv4("223.5.5"))
        assertFalse(IpValidator.isValidIpv4(""))
        assertFalse(IpValidator.isValidIpv4("1.2.3.4.5"))
        assertFalse(IpValidator.isValidIpv4("a.b.c.d"))
        assertFalse(IpValidator.isValidIpv4("1.2.3.-1"))
        assertFalse(IpValidator.isValidIpv4("1..2.3"))
    }
}
