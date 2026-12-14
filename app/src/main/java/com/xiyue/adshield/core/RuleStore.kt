package com.xiyue.adshield.core

import android.content.Context
import com.xiyue.adshield.rules.DomainSet
import java.io.File

object RuleStore {

    private const val BLOCK_FILE = "blocklist.txt"
    private const val ALLOW_FILE = "allowlist.txt"

    /** 内置种子规则：保证一开始就有东西可拦。 */
    private val SEED = listOf(
        "doubleclick.net",
        "googleadservices.com",
        "googlesyndication.com",
        "google-analytics.com",
        "adservice.google.com",
        "pagead2.googlesyndication.com",
        "ads.yahoo.com",
        "adnxs.com",
        "rubiconproject.com",
        "pubmatic.com",
        "criteo.com",
        "criteo.net",
        "taboola.com",
        "outbrain.com",
        "scorecardresearch.com",
        "quantserve.com",
        "moatads.com",
        "adcolony.com",
        "applovin.com",
        "unityads.unity3d.com",
        "vungle.com",
        "chartboost.com",
        "inmobi.com",
        "mopub.com",
        "smaato.net",
        "startappservice.com",
        "tapjoy.com",
        "adjust.com",
        "appsflyer.com",
        "umeng.com",
        "cnzz.com",
        "gdt.qq.com",
        "pingma.qq.com",
        "ugdtimg.com",
        "tanx.com",
        "mmstat.com",
        "alimama.com",
        "simba.taobao.com",
        "log.mmstat.com",
    )

    @Volatile
    private var blocked: DomainSet = DomainSet(SEED)

    @Volatile
    private var allowed: DomainSet = DomainSet(emptyList())

    private var blockRaw: MutableList<String> = ArrayList(SEED)
    private var allowRaw: MutableList<String> = ArrayList()

    @Synchronized
    fun init(ctx: Context) {
        val dir = ctx.filesDir
        val bf = File(dir, BLOCK_FILE)
        val af = File(dir, ALLOW_FILE)
        if (bf.exists()) {
            blockRaw = bf.readLines().filter { it.isNotBlank() }.toMutableList()
        } else {
            bf.writeText(SEED.joinToString("\n"))
        }
        if (af.exists()) {
            allowRaw = af.readLines().filter { it.isNotBlank() }.toMutableList()
        }
        rebuild()
    }

    @Synchronized
    private fun rebuild() {
        blocked = DomainSet(blockRaw)
        allowed = DomainSet(allowRaw)
        AppState.ruleCount.value = blocked.size
    }

    fun isBlocked(domain: String): Boolean =
        !allowed.contains(domain) && blocked.contains(domain)

    @Synchronized
    fun addBlocked(ctx: Context, domain: String) {
        val d = domain.trim()
        if (d.isEmpty()) return
        blockRaw.add(d)
        File(ctx.filesDir, BLOCK_FILE).writeText(blockRaw.joinToString("\n"))
        rebuild()
    }

    @Synchronized
    fun addAllowed(ctx: Context, domain: String) {
        val d = domain.trim()
        if (d.isEmpty()) return
        allowRaw.add(d)
        File(ctx.filesDir, ALLOW_FILE).writeText(allowRaw.joinToString("\n"))
        rebuild()
    }

    @Synchronized
    fun removeBlocked(ctx: Context, domain: String) {
        blockRaw.removeAll { it.trim().equals(domain.trim(), ignoreCase = true) }
        File(ctx.filesDir, BLOCK_FILE).writeText(blockRaw.joinToString("\n"))
        rebuild()
    }

    @Synchronized
    fun removeAllowed(ctx: Context, domain: String) {
        allowRaw.removeAll { it.trim().equals(domain.trim(), ignoreCase = true) }
        File(ctx.filesDir, ALLOW_FILE).writeText(allowRaw.joinToString("\n"))
        rebuild()
    }

    fun blockedList(): List<String> = blocked.toSortedList().take(500)

    fun allowedList(): List<String> = allowed.toSortedList()
}
