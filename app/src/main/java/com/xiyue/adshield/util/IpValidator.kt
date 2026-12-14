package com.xiyue.adshield.util

object IpValidator {

    /** 只接受点分十进制 IPv4，避免用户填域名导致自己再走一次 DNS。 */
    fun isValidIpv4(raw: String): Boolean {
        val s = raw.trim()
        if (s.isEmpty()) return false
        val parts = s.split('.')
        if (parts.size != 4) return false
        for (part in parts) {
            if (part.isEmpty() || part.length > 3) return false
            if (part.any { it !in '0'..'9' }) return false
            val value = part.toIntOrNull() ?: return false
            if (value > 255) return false
        }
        return true
    }
}
