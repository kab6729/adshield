package com.xiyue.adshield.rules

/**
 * 域名集合：每次去掉最左标签查一次，复杂度 O(标签数)，与规则总量无关。
 * 例：ads.example.com -> ads.example.com / example.com / com
 */
class DomainSet(domains: Collection<String>) {

    private val set: Set<String> = domains
        .asSequence()
        .mapNotNull { normalize(it) }
        .toHashSet()

    val size: Int get() = set.size

    fun contains(domain: String): Boolean {
        var d = normalize(domain) ?: return false
        while (true) {
            if (set.contains(d)) return true
            val i = d.indexOf('.')
            if (i < 0) return false
            d = d.substring(i + 1)
        }
    }

    fun toSortedList(): List<String> = set.sorted()

    companion object {
        fun normalize(raw: String): String? {
            var d = raw.trim().lowercase()
            if (d.isEmpty()) return null
            if (d.startsWith("http://")) d = d.removePrefix("http://")
            if (d.startsWith("https://")) d = d.removePrefix("https://")
            d = d.substringBefore('/')
            d = d.substringBefore(':')
            d = d.trimEnd('.')
            if (d.isEmpty()) return null
            if (!d.contains('.')) return null
            return d
        }
    }
}
