package com.xiyue.adshield.core

import com.xiyue.adshield.accessibility.AccessibilityDiagnostic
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
    val dnsFailures = MutableStateFlow(0L)
    val ruleCount = MutableStateFlow(0)

    val skipConnected = MutableStateFlow(false)
    val skipRecent = MutableStateFlow<List<SkipEntry>>(emptyList())
    val diagnostics = MutableStateFlow<List<AccessibilityDiagnostic>>(emptyList())
    val notice = MutableStateFlow("")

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

    data class SkipEntry(
        val pkg: String,
        val ruleId: String,
        val label: String,
        val viewId: String,
        val clicked: Boolean,
        val reason: String,
        val ts: Long,
    )

    /** 无障碍的匹配/动作记录，只留最近 100 条；不记录页面其它内容。 */
    fun pushSkip(
        pkg: String,
        ruleId: String,
        label: String,
        viewId: String,
        clicked: Boolean,
        reason: String,
    ) {
        synchronized(logLock) {
            val list = ArrayList<SkipEntry>(skipRecent.value.size + 1)
            list.add(SkipEntry(pkg, ruleId, label, viewId, clicked, reason, System.currentTimeMillis()))
            list.addAll(skipRecent.value)
            if (list.size > 100) list.subList(100, list.size).clear()
            skipRecent.value = list
        }
    }

    fun clearSkipLog() {
        synchronized(logLock) {
            skipRecent.value = emptyList()
        }
    }

    /** 诊断记录（事件/根节点/节点包名、窗口、候选）只留最近 100 条，仅本地。 */
    fun pushDiagnostic(d: AccessibilityDiagnostic) {
        synchronized(logLock) {
            val list = ArrayList<AccessibilityDiagnostic>(diagnostics.value.size + 1)
            list.add(d)
            list.addAll(diagnostics.value)
            if (list.size > 100) list.subList(100, list.size).clear()
            diagnostics.value = list
        }
    }

    fun clearDiagnostics() {
        synchronized(logLock) {
            diagnostics.value = emptyList()
        }
    }

    /** 队列满被丢弃的 DNS 请求数——宁可记下来，也不要假装都处理了。 */
    fun countDrop() {
        dropped.update { it + 1 }
    }

    /** 上游 DNS 超时/异常/响应校验失败次数（已向客户端回 SERVFAIL）。 */
    fun countDnsFailure() {
        dnsFailures.update { it + 1 }
    }

    private const val MAX_LOGS = 200
}