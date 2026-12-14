package com.xiyue.adshield.core

import android.content.Context
import com.xiyue.adshield.rules.DomainSet
import com.xiyue.adshield.rules.RuleSubscription
import java.io.File

enum class RuleAddResult {
    SUCCESS,
    INVALID_DOMAIN,
    ALREADY_EXISTS,
    LIMIT_REACHED,
    WRITE_FAILED,
}

object RuleStore {

    private const val BLOCK_FILE = "blocklist.txt"
    private const val ALLOW_FILE = "allowlist.txt"
    private const val MAX_RULES = 50_000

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

    /** 订阅缓存里的域名（来自 RuleSubscription 的 sub_*.txt）。 */
    @Volatile
    private var subscriptionDomains: Set<String> = emptySet()

    @Synchronized
    fun init(ctx: Context) {
        val dir = ctx.filesDir
        val bf = File(dir, BLOCK_FILE)
        val af = File(dir, ALLOW_FILE)
        blockRaw = loadOrDefault(bf, SEED.toMutableList())
        allowRaw = loadOrDefault(af, ArrayList())
        subscriptionDomains = try {
            RuleSubscription.cachedDomains(ctx)
        } catch (e: Exception) {
            emptySet()
        }
        rebuild()
    }

    /** 订阅更新/删除后由 RuleSubscription 调用：重新读取缓存并合并。 */
    @Synchronized
    fun reloadSubscriptions(ctx: Context) {
        subscriptionDomains = try {
            RuleSubscription.cachedDomains(ctx)
        } catch (e: Exception) {
            emptySet()
        }
        rebuild()
    }

    /**
     * 读规则文件。读不出来（损坏/权限/编码）时：
     *  1. 把坏文件备份成 .corrupt 留证；
     *  2. 回到默认规则并原子写回，别让内置黑名单跟着一起失效。
     */
    private fun loadOrDefault(file: File, fallback: MutableList<String>): MutableList<String> {
        if (!file.exists()) {
            writeAtomic(file, fallback)
            return fallback
        }
        return try {
            val lines = file.readLines()
                .filter { DomainSet.normalize(it) != null }
                .toMutableList()
            if (lines.isEmpty() && fallback.isNotEmpty()) {
                // 空文件也视作损坏：可能是上次写盘中途被杀
                backupCorrupt(file)
                writeAtomic(file, fallback)
                fallback
            } else {
                lines
            }
        } catch (e: Exception) {
            backupCorrupt(file)
            writeAtomic(file, fallback)
            fallback
        }
    }

    private fun backupCorrupt(file: File) {
        try {
            if (file.exists()) {
                file.copyTo(File(file.parentFile, file.name + ".corrupt"), overwrite = true)
            }
        } catch (ignored: Exception) {
        }
    }

    /**
     * 用 Android 的 AtomicFile 做正式替换：
     * 先写临时文件，fsync，再原子改名；失败会回滚，不会留下半截文件。
     */
    private fun writeAtomic(file: File, lines: List<String>): Boolean {
        val atomic = android.util.AtomicFile(file)
        var stream: java.io.FileOutputStream? = null
        return try {
            stream = atomic.startWrite()
            stream.write(lines.joinToString("\n").toByteArray(Charsets.UTF_8))
            stream.flush()
            atomic.finishWrite(stream)
            true
        } catch (e: Exception) {
            if (stream != null) {
                try {
                    atomic.failWrite(stream)
                } catch (ignored: Exception) {
                }
            }
            false
        }
    }

    /**
     * 合并来源：用户黑名单（首次启动/损坏恢复时已含种子）+ 所有订阅缓存。
     * 种子不再每次强制并回，这样用户删掉的种子规则不会被复活。
     * 白名单仍然单独一份，isBlocked 里优先放行。
     */
    @Synchronized
    private fun rebuild() {
        val merged = LinkedHashSet<String>(blockRaw.size + subscriptionDomains.size)
        merged.addAll(blockRaw)
        merged.addAll(subscriptionDomains)
        blocked = DomainSet(merged)
        allowed = DomainSet(allowRaw)
        AppState.ruleCount.value = blocked.size
    }

    fun isBlocked(domain: String): Boolean =
        !allowed.contains(domain) && blocked.contains(domain)

    @Synchronized
    fun addBlocked(ctx: Context, input: String): RuleAddResult {
        val d = DomainSet.normalize(input) ?: return RuleAddResult.INVALID_DOMAIN
        if (blockRaw.any { it.equals(d, ignoreCase = true) }) return RuleAddResult.ALREADY_EXISTS
        if (blockRaw.size >= MAX_RULES) return RuleAddResult.LIMIT_REACHED
        blockRaw.add(d)
        if (!writeAtomic(File(ctx.filesDir, BLOCK_FILE), blockRaw)) {
            blockRaw.remove(d)
            return RuleAddResult.WRITE_FAILED
        }
        rebuild()
        return RuleAddResult.SUCCESS
    }

    @Synchronized
    fun addAllowed(ctx: Context, input: String): RuleAddResult {
        val d = DomainSet.normalize(input) ?: return RuleAddResult.INVALID_DOMAIN
        if (allowRaw.any { it.equals(d, ignoreCase = true) }) return RuleAddResult.ALREADY_EXISTS
        if (allowRaw.size >= MAX_RULES) return RuleAddResult.LIMIT_REACHED
        allowRaw.add(d)
        if (!writeAtomic(File(ctx.filesDir, ALLOW_FILE), allowRaw)) {
            allowRaw.remove(d)
            return RuleAddResult.WRITE_FAILED
        }
        rebuild()
        return RuleAddResult.SUCCESS
    }

    @Synchronized
    fun removeBlocked(ctx: Context, domain: String): Boolean {
        val snapshot = ArrayList(blockRaw)
        blockRaw.removeAll { it.trim().equals(domain.trim(), ignoreCase = true) }
        if (!writeAtomic(File(ctx.filesDir, BLOCK_FILE), blockRaw)) {
            // 写盘失败就回滚，否则重启后删掉的规则会自己回来
            blockRaw = snapshot
            rebuild()
            return false
        }
        rebuild()
        return true
    }

    @Synchronized
    fun removeAllowed(ctx: Context, domain: String): Boolean {
        val snapshot = ArrayList(allowRaw)
        allowRaw.removeAll { it.trim().equals(domain.trim(), ignoreCase = true) }
        if (!writeAtomic(File(ctx.filesDir, ALLOW_FILE), allowRaw)) {
            allowRaw = snapshot
            rebuild()
            return false
        }
        rebuild()
        return true
    }

    fun blockedList(): List<String> = blocked.toSortedList()

    fun allowedList(): List<String> = allowed.toSortedList()
}