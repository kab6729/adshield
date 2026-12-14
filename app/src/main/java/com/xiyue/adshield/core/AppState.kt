package com.xiyue.adshield.core

import kotlinx.coroutines.flow.MutableStateFlow

/** 全局状态：服务线程写，UI 读。 */
object AppState {
    val running = MutableStateFlow(false)
    val todayBlocked = MutableStateFlow(0)
    val totalBlocked = MutableStateFlow(0L)
    val ruleCount = MutableStateFlow(0)
    val lastDomain = MutableStateFlow("")
    val recent = MutableStateFlow<List<Pair<String, Long>>>(emptyList())
    val logVersion = MutableStateFlow(0)

    fun pushLog(domain: String, ts: Long) {
        AppState.lastDomain.value = domain
        val list = ArrayList(AppState.recent.value)
        list.add(0, domain to ts)
        while (list.size > 200) list.removeAt(list.size - 1)
        AppState.recent.value = list
        AppState.logVersion.value = AppState.logVersion.value + 1
    }
}
