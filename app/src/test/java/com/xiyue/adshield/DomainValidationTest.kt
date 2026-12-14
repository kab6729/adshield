package com.xiyue.adshield

import com.xiyue.adshield.rules.DomainSet
import org.junit.Assert.assertNull
import org.junit.Assert.assertNotNull
import org.junit.Test

class DomainValidationTest {

    @Test
    fun acceptsValidDomains() {
        assertNotNull(DomainSet.normalize("ads.example.com"))
        assertNotNull(DomainSet.normalize("xn--fiqs8s.cn"))
        assertNotNull(DomainSet.normalize("a-b.example.co.uk"))
        assertNotNull(DomainSet.normalize("HTTPS://Ads.Example.COM:443/path"))
    }

    @Test
    fun rejectsInvalid() {
        assertNull(DomainSet.normalize(""))
        assertNull(DomainSet.normalize("localhost"))
        assertNull(DomainSet.normalize("bad_domain.com"))
        assertNull(DomainSet.normalize("-bad.com"))
        assertNull(DomainSet.normalize("bad-.com"))
        assertNull(DomainSet.normalize("a..b.com"))
        assertNull(DomainSet.normalize("例子.com"))
        assertNull(DomainSet.normalize("foo bar.com"))
    }
}
