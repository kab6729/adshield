package com.xiyue.adshield.rules

import android.content.Context
import android.util.AtomicFile
import com.xiyue.adshield.core.RuleStore
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.SocketTimeoutException
import java.net.URL
import java.security.MessageDigest
import java.util.zip.GZIPInputStream

data class SubscriptionInfo(
    val url: String,
    val domainCount: Int,
    val lastUpdated: Long,
    val lastStatus: String,
)

/**
 * 规则订阅：多个订阅地址 + 本地缓存 + 手动更新。
 *
 * 约定：公开的 update / add / remove 系列函数都是阻塞函数（网络/磁盘），
 * 调用方需在 IO 线程调用（例如 Dispatchers.IO 或普通后台线程）。
 *
 * 缓存文件：filesDir/sub_<url 的 sha1>.txt
 * 元数据：SharedPreferences "adshield_subs"
 */
object RuleSubscription {

    const val MAX_DOMAINS = 100_000
    private const val MAX_BYTES = 8 * 1024 * 1024
    private const val TIMEOUT_MS = 15_000
    private const val PREFS = "adshield_subs"
    private const val KEY_INDEX = "index"
    private const val CACHE_PREFIX = "sub_"
    private const val CACHE_SUFFIX = ".txt"

    const val STATUS_NOT_UPDATED = "未更新"
    const val STATUS_NOT_SUBSCRIBED = "未订阅"
    const val STATUS_INVALID_URL = "地址无效"

    private val IPV4 = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")

    private fun prefs(ctx: Context) =
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    /**
     * 纯函数：解析 txt 规则文件（hosts 格式或纯域名列表，一行一条）。
     * 支持：0.0.0.0 domain / 127.0.0.1 domain / 纯域名 / 一行多个域名；
     * 忽略 # 注释（含行内注释）与空行；用 DomainSet.normalize 校验；按出现顺序去重；
     * 最多 maxDomains 条。
     */
    fun parseDomainList(text: String, maxDomains: Int = MAX_DOMAINS): List<String> {
        val result = LinkedHashSet<String>()
        if (maxDomains <= 0) return emptyList()
        val lines = text.removePrefix("\uFEFF").lineSequence()
        for (rawLine in lines) {
            if (result.size >= maxDomains) break
            val line = rawLine.substringBefore('#').trim()
            if (line.isEmpty()) continue
            val tokens = line.split(WHITESPACE).filter { it.isNotEmpty() }
            if (tokens.isEmpty()) continue
            val firstIsIp = isIpLike(tokens[0])
            val candidates = if (firstIsIp && tokens.size > 1) tokens.drop(1) else tokens
            for (token in candidates) {
                if (result.size >= maxDomains) break
                // 纯 IP 不是域名（例如只有一行 0.0.0.0）
                if (isIpLike(token)) continue
                val domain = DomainSet.normalize(token) ?: continue
                result.add(domain)
            }
        }
        return result.toList()
    }

    private val WHITESPACE = Regex("\\s+")

    private fun isIpLike(token: String): Boolean =
        token.contains(':') || IPV4.matches(token)

    // ---------- 订阅列表管理 ----------

    /** 列出所有订阅（按 URL 排序）。 */
    fun subscriptions(ctx: Context): List<SubscriptionInfo> {
        val p = prefs(ctx)
        val index = p.getStringSet(KEY_INDEX, emptySet()) ?: emptySet()
        val list = ArrayList<SubscriptionInfo>(index.size)
        for (h in index) {
            val url = p.getString("url_$h", null) ?: continue
            list.add(
                SubscriptionInfo(
                    url = url,
                    domainCount = p.getInt("count_$h", 0),
                    lastUpdated = p.getLong("updated_$h", 0L),
                    lastStatus = p.getString("status_$h", STATUS_NOT_UPDATED) ?: STATUS_NOT_UPDATED,
                )
            )
        }
        return list.sortedBy { it.url }
    }

    /** 添加订阅地址；地址非法或已存在返回 false。此时还没有规则，需要调用 updateSubscription。 */
    @Synchronized
    fun addSubscription(ctx: Context, url: String): Boolean {
        val normalized = normalizeUrl(url) ?: return false
        val h = sha1(normalized)
        val p = prefs(ctx)
        val index = HashSet(p.getStringSet(KEY_INDEX, emptySet()) ?: emptySet())
        if (h in index) return false
        index.add(h)
        p.edit()
            .putStringSet(KEY_INDEX, index)
            .putString("url_$h", normalized)
            .putLong("updated_$h", 0L)
            .putInt("count_$h", 0)
            .putString("status_$h", STATUS_NOT_UPDATED)
            .apply()
        return true
    }

    /** 删除订阅：只删该订阅的缓存与元数据，不碰用户手动规则。 */
    @Synchronized
    fun removeSubscription(ctx: Context, url: String) {
        val normalized = url.trim()
        val h = sha1(normalized)
        val p = prefs(ctx)
        val index = HashSet(p.getStringSet(KEY_INDEX, emptySet()) ?: emptySet())
        if (!index.remove(h)) return
        p.edit()
            .putStringSet(KEY_INDEX, index)
            .remove("url_$h")
            .remove("updated_$h")
            .remove("count_$h")
            .remove("status_$h")
            .apply()
        try {
            cacheFile(ctx, normalized).delete()
        } catch (ignored: Exception) {
        }
        RuleStore.reloadSubscriptions(ctx)
    }

    // ---------- 更新 ----------

    /**
     * 下载并更新一个订阅。失败时保留上一份有效缓存，只更新 lastStatus。
     * @return 明确的状态文本（"成功：N 条" / "请求超时" / "HTTP 404" / "内容无效..." 等）
     */
    @Synchronized
    fun updateSubscription(ctx: Context, url: String): String {
        val normalized = normalizeUrl(url)
        if (normalized == null) {
            recordStatus(ctx, url.trim(), STATUS_INVALID_URL)
            return STATUS_INVALID_URL
        }
        val h = sha1(normalized)
        val p = prefs(ctx)
        val index = p.getStringSet(KEY_INDEX, emptySet()) ?: emptySet()
        if (h !in index) return STATUS_NOT_SUBSCRIBED

        val parsed: List<String>
        try {
            val text = download(normalized)
            parsed = parseDomainList(text)
        } catch (e: UpdateException) {
            return recordStatus(ctx, normalized, e.message ?: "下载失败")
        } catch (e: Exception) {
            return recordStatus(ctx, normalized, "下载失败：${e.javaClass.simpleName}")
        }

        if (parsed.isEmpty()) {
            return recordStatus(ctx, normalized, "内容无效：没有可用域名，保留旧规则")
        }
        if (!writeCache(cacheFile(ctx, normalized), parsed)) {
            return recordStatus(ctx, normalized, "写入失败，保留旧规则")
        }

        val okStatus = "成功：${parsed.size} 条"
        p.edit()
            .putInt("count_$h", parsed.size)
            .putLong("updated_$h", System.currentTimeMillis())
            .putString("status_$h", okStatus)
            .apply()
        RuleStore.reloadSubscriptions(ctx)
        return okStatus
    }

    /** 更新所有订阅，返回汇总文本。单个失败不影响其它订阅。 */
    @Synchronized
    fun updateAllSubscriptions(ctx: Context): String {
        val list = subscriptions(ctx)
        if (list.isEmpty()) return "没有订阅"
        var ok = 0
        var failed = 0
        for (s in list) {
            val status = updateSubscription(ctx, s.url)
            if (status.startsWith("成功")) ok++ else failed++
        }
        return "已更新：成功 $ok 个，失败 $failed 个"
    }

    // ---------- 缓存读取（供 RuleStore 合并） ----------

    /** 所有订阅缓存里的域名并集。读不出来的文件跳过，不影响其它订阅。 */
    fun cachedDomains(ctx: Context): Set<String> {
        val result = HashSet<String>()
        val files = try {
            ctx.filesDir.listFiles()
        } catch (e: Exception) {
            null
        } ?: return result
        for (f in files) {
            if (f == null || !f.isFile) continue
            if (!f.name.startsWith(CACHE_PREFIX) || !f.name.endsWith(CACHE_SUFFIX)) continue
            try {
                for (line in f.readLines()) {
                    if (result.size >= MAX_DOMAINS) return result
                    val d = DomainSet.normalize(line) ?: continue
                    result.add(d)
                }
            } catch (ignored: Exception) {
            }
        }
        return result
    }

    fun cacheFile(ctx: Context, url: String): File =
        File(ctx.filesDir, CACHE_PREFIX + sha1(url) + CACHE_SUFFIX)

    // ---------- 内部工具 ----------

    private fun normalizeUrl(raw: String): String? {
        val u = raw.trim()
        if (u.isEmpty()) return null
        if (!u.startsWith("http://", ignoreCase = true) &&
            !u.startsWith("https://", ignoreCase = true)
        ) return null
        return try {
            val url = URL(u)
            if (url.host.isNullOrBlank()) null else u
        } catch (e: Exception) {
            null
        }
    }

    private fun sha1(text: String): String {
        val digest = MessageDigest.getInstance("SHA-1").digest(text.toByteArray(Charsets.UTF_8))
        val sb = StringBuilder(digest.size * 2)
        for (b in digest) {
            val v = b.toInt() and 0xFF
            if (v < 16) sb.append('0')
            sb.append(v.toString(16))
        }
        return sb.toString()
    }

    private fun recordStatus(ctx: Context, url: String, status: String): String {
        val h = sha1(url)
        val p = prefs(ctx)
        val index = p.getStringSet(KEY_INDEX, emptySet()) ?: emptySet()
        if (h in index) {
            p.edit().putString("status_$h", status).apply()
        }
        return status
    }

    private class UpdateException(message: String) : Exception(message)

    private fun download(url: String): String {
        val conn = URL(url).openConnection() as HttpURLConnection
        try {
            conn.connectTimeout = TIMEOUT_MS
            conn.readTimeout = TIMEOUT_MS
            conn.requestMethod = "GET"
            conn.instanceFollowRedirects = true
            conn.setRequestProperty("User-Agent", "Xiyu/1.0 (adblock)")
            conn.setRequestProperty("Accept", "*/*")

            val code = conn.responseCode
            if (code !in 200..299) throw UpdateException("HTTP $code")
            if (conn.contentLengthLong > MAX_BYTES) throw UpdateException("文件过大")

            var stream: InputStream = conn.inputStream
            if ("gzip".equals(conn.contentEncoding, ignoreCase = true)) {
                stream = GZIPInputStream(stream)
            }
            val out = ByteArrayOutputStream()
            val buf = ByteArray(16 * 1024)
            var total = 0
            stream.use { input ->
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    total += n
                    if (total > MAX_BYTES) throw UpdateException("文件过大")
                    out.write(buf, 0, n)
                }
            }
            return String(out.toByteArray(), Charsets.UTF_8)
        } catch (e: SocketTimeoutException) {
            throw UpdateException("请求超时")
        } catch (e: UpdateException) {
            throw e
        } catch (e: IOException) {
            throw UpdateException("网络错误：${e.javaClass.simpleName}")
        } finally {
            try {
                conn.disconnect()
            } catch (ignored: Exception) {
            }
        }
    }

    private fun writeCache(file: File, domains: List<String>): Boolean {
        val atomic = AtomicFile(file)
        var stream: java.io.FileOutputStream? = null
        return try {
            stream = atomic.startWrite()
            stream.write(domains.joinToString("\n").toByteArray(Charsets.UTF_8))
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
}
