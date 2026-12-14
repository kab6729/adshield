package com.xiyue.adshield.core

import android.content.Context
import android.content.SharedPreferences
import com.xiyue.adshield.util.IpValidator

object Prefs {
    private const val NAME = "adshield"
    private const val KEY_UPSTREAM = "upstream"
    private const val KEY_TOTAL = "total_blocked"
    private const val KEY_DAY = "day"
    private const val KEY_DAY_COUNT = "day_count"
    private const val KEY_SKIP = "skip_enabled"
    private const val KEY_DRY = "skip_dry_run"
    private const val KEY_EXCLUDED = "excluded_packages"
    private const val KEY_AUTO_APPS = "auto_click_apps"
    private const val KEY_SCHEMA = "schema_version"
    private const val KEY_DIAGNOSTIC_MODE = "diagnostic_mode"
    private const val SCHEMA = 2

    private lateinit var sp: SharedPreferences

    /** 迁移写盘失败时，用内存兜底保持安全状态（不点击、只记录）。 */
    @Volatile
    private var migrationFailed: Boolean = false

    fun init(ctx: Context) {
        if (!::sp.isInitialized) {
            sp = ctx.getSharedPreferences(NAME, Context.MODE_PRIVATE)
            migrateIfNeeded()
            AppState.totalBlocked.value = sp.getLong(KEY_TOTAL, 0L)
            val today = dayKey()
            AppState.todayBlocked.value =
                if (sp.getString(KEY_DAY, "") == today) sp.getInt(KEY_DAY_COUNT, 0) else 0
        }
    }

    /**
     * SharedPreferences 改了默认值不会影响已存的旧值。
     * v0.2.0 存过 skip_enabled=true / skip_dry_run=false，升级后必须强制收回到安全状态一次。
     */
    private fun migrateIfNeeded() {
        val version = sp.getInt(KEY_SCHEMA, 1)
        if (version < SCHEMA) {
            val ok = sp.edit()
                .putBoolean(KEY_SKIP, false)
                .putBoolean(KEY_DRY, true)
                .putInt(KEY_SCHEMA, SCHEMA)
                .commit()
            // commit 返回 false 时旧 schema 保持原样，下次启动重试；
            // 同时内存里强制安全值，避免这次会话跑在旧配置上。
            migrationFailed = !ok
        } else {
            migrationFailed = false
        }
    }

    fun upstream(): String = sp.getString(KEY_UPSTREAM, "223.5.5.5") ?: "223.5.5.5"

    /** 默认关闭：用户明确开启前，什么都不做。 */
    fun skipEnabled(): Boolean =
        if (migrationFailed) false else sp.getBoolean(KEY_SKIP, false)

    fun setSkipEnabled(value: Boolean) {
        sp.edit().putBoolean(KEY_SKIP, value).apply()
    }

    /** 诊断优先模式：默认开。开着时无论 Dry Run 怎么设都绝不执行点击。 */
    fun diagnosticMode(): Boolean = sp.getBoolean(KEY_DIAGNOSTIC_MODE, true)

    fun setDiagnosticMode(value: Boolean) {
        sp.edit().putBoolean(KEY_DIAGNOSTIC_MODE, value).apply()
    }

    /** 默认开启：先只记录，确认规则没毛病再由用户关掉。 */
    fun skipDryRun(): Boolean =
        if (migrationFailed) true else sp.getBoolean(KEY_DRY, true)

    fun setSkipDryRun(value: Boolean) {
        sp.edit().putBoolean(KEY_DRY, value).apply()
    }

    /** 只接受合法 IPv4；返回 false 让 UI 提示，而不是悄悄存进去一个坏地址。 */
    /** 允许自动点击的应用白名单：默认空 = 所有应用只记录不点击。 */
    fun autoClickApps(): Set<String> =
        sp.getStringSet(KEY_AUTO_APPS, emptySet())?.toSet() ?: emptySet()

    fun addAutoClickApp(pkg: String): Boolean {
        val p = pkg.trim()
        if (p.isEmpty() || p.any { it.isWhitespace() }) return false
        val set = HashSet(autoClickApps())
        set.add(p)
        sp.edit().putStringSet(KEY_AUTO_APPS, set).apply()
        return true
    }

    fun removeAutoClickApp(pkg: String) {
        val set = HashSet(autoClickApps())
        set.remove(pkg)
        sp.edit().putStringSet(KEY_AUTO_APPS, set).apply()
    }

    /** 用户排除的应用：这些应用里任何规则都不生效。 */
    fun excludedPackages(): Set<String> =
        sp.getStringSet(KEY_EXCLUDED, emptySet())?.toSet() ?: emptySet()

    fun addExcluded(pkg: String): Boolean {
        val p = pkg.trim()
        if (p.isEmpty() || p.any { it.isWhitespace() }) return false
        val set = HashSet(excludedPackages())
        set.add(p)
        sp.edit().putStringSet(KEY_EXCLUDED, set).apply()
        return true
    }

    fun removeExcluded(pkg: String) {
        val set = HashSet(excludedPackages())
        set.remove(pkg)
        sp.edit().putStringSet(KEY_EXCLUDED, set).apply()
    }

    fun setUpstream(host: String): Boolean {
        val h = host.trim()
        if (!IpValidator.isValidIpv4(h)) return false
        sp.edit().putString(KEY_UPSTREAM, h).apply()
        return true
    }

    private fun dayKey(): String {
        val c = java.util.Calendar.getInstance()
        return "${c.get(java.util.Calendar.YEAR)}-${c.get(java.util.Calendar.DAY_OF_YEAR)}"
    }

    @Synchronized
    fun countBlocked() {
        val today = dayKey()
        var dayCount = if (sp.getString(KEY_DAY, "") == today) sp.getInt(KEY_DAY_COUNT, 0) else 0
        dayCount += 1
        val total = sp.getLong(KEY_TOTAL, 0L) + 1
        sp.edit()
            .putString(KEY_DAY, today)
            .putInt(KEY_DAY_COUNT, dayCount)
            .putLong(KEY_TOTAL, total)
            .apply()
        AppState.todayBlocked.value = dayCount
        AppState.totalBlocked.value = total
    }
}