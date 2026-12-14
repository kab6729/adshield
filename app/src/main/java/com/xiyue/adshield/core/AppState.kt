package com.xiyue.adshield.core

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update

enum class ProtectionStatus {
    STOPPED,
    STARTING,
    RUNNING,
    ERROR,
}

/** 全局状态：服务线程写，UI 读。 */
object AppState {
    val running = MutableStateFlow(false)
    val status = MutableStateFlow(ProtectionStatus.STOPPED)

    val todayBlocked = MutableStateFlow(0)
    val totalBlocked = MutableStateFlow(0L)
    val dropped = MutableStateFlow(0L)
    val ruleCount = MutableStateFlow(0)

    val lastDomain = MutableStateFlow("")
    val recent = MutableStateFlow<List<Pair<String, Long>>>(emptyList())
    val logVersion = MutableStateFlow(0)

    /** pushLog 会被多个 DNS 工作线程同时调用，必须加锁 + 原子更新。 */
    private val logLock = Any()

    fun pushLog(domain: String, ts: Long) {
        synchronized(logLock) {
            lastDomain.value = domain
            recent.update { old ->
                val list = ArrayList<Pair<String, Long>>(old.size + 1)
                list.add(domain to ts)
                list.addAll(old)
                if (list.size > MAX_LOGS) {
                    list.subList(MAX_LOGS, list.size).clear()
                }
                list
            }
            logVersion.update { it + 1 }
        }
    }

    /** 队列满被丢弃的 DNS 请求数——宁可记下来，也不要假装都处理了。 */
    fun countDrop() {
        dropped.update { it + 1 }
    }

    private const val MAX_LOGS = 200
}
