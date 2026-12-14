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

    private lateinit var sp: SharedPreferences

    fun init(ctx: Context) {
        if (!::sp.isInitialized) {
            sp = ctx.getSharedPreferences(NAME, Context.MODE_PRIVATE)
            AppState.totalBlocked.value = sp.getLong(KEY_TOTAL, 0L)
            val today = dayKey()
            AppState.todayBlocked.value =
                if (sp.getString(KEY_DAY, "") == today) sp.getInt(KEY_DAY_COUNT, 0) else 0
        }
    }

    fun upstream(): String = sp.getString(KEY_UPSTREAM, "223.5.5.5") ?: "223.5.5.5"

    /** 只接受合法 IPv4；返回 false 让 UI 提示，而不是悄悄存进去一个坏地址。 */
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
