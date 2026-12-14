package com.xiyue.adshield.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.clickable
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import android.content.Intent
import android.provider.Settings
import com.xiyue.adshield.accessibility.AdAccessibilityService
import com.xiyue.adshield.core.AppState
import com.xiyue.adshield.core.Prefs
import com.xiyue.adshield.core.ProtectionStatus
import com.xiyue.adshield.core.RuleAddResult
import com.xiyue.adshield.core.RuleStore
import com.xiyue.adshield.rules.RuleSubscription
import com.xiyue.adshield.rules.SubscriptionInfo
import com.xiyue.adshield.util.AppList
import com.xiyue.adshield.util.InstalledApp
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private val TABS = listOf("首页", "规则", "统计", "跳过", "设置")

@Composable
fun App(onToggle: (Boolean) -> Unit) {
    var tab by remember { mutableIntStateOf(0) }

    Scaffold(
        bottomBar = {
            NavigationBar {
                TABS.forEachIndexed { index, title ->
                    NavigationBarItem(
                        selected = tab == index,
                        onClick = { tab = index },
                        icon = { Text(title) },
                        label = null
                    )
                }
            }
        }
    ) { padding ->
        Box(Modifier.padding(padding).fillMaxSize()) {
            when (tab) {
                0 -> DashboardScreen(onToggle)
                1 -> RulesScreen()
                2 -> StatsScreen()
                3 -> SkipScreen()
                else -> SettingsScreen()
            }
        }
    }
}

@Composable
private fun DashboardScreen(onToggle: (Boolean) -> Unit) {
    val context = LocalContext.current
    val running by AppState.running.collectAsState()
    val status by AppState.status.collectAsState()
    val today by AppState.todayBlocked.collectAsState()
    val total by AppState.totalBlocked.collectAsState()
    val rules by AppState.ruleCount.collectAsState()
    val recent by AppState.recent.collectAsState()
    val notice by AppState.notice.collectAsState()

    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Text("汐屿", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
        Text(
            when (status) {
                ProtectionStatus.RUNNING -> "DNS 过滤运行中"
                ProtectionStatus.STARTING -> "正在启动…"
                ProtectionStatus.ERROR -> "异常退出了，请重新打开开关"
                ProtectionStatus.STOPPED -> "未开启"
            },
            style = MaterialTheme.typography.bodyMedium,
            color = if (status == ProtectionStatus.ERROR) {
                MaterialTheme.colorScheme.error
            } else {
                MaterialTheme.colorScheme.onSurfaceVariant
            }
        )

        if (notice.isNotEmpty()) {
            Text(
                notice,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error
            )
        }

        Card(Modifier.fillMaxWidth()) {
            Row(
                Modifier.fillMaxWidth().padding(18.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column {
                    Text("保护开关", style = MaterialTheme.typography.titleMedium)
                    Text(
                        "只接管 DNS，不影响其它流量",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Switch(
                    checked = running || status == ProtectionStatus.STARTING,
                    enabled = status != ProtectionStatus.STARTING,
                    onCheckedChange = { onToggle(it); Prefs.init(context) }
                )
            }
        }

        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            StatCard("今日拦截", today.toString(), Modifier.weight(1f))
            StatCard("累计拦截", total.toString(), Modifier.weight(1f))
            StatCard("规则数", rules.toString(), Modifier.weight(1f))
        }

        Text("最近拦截", style = MaterialTheme.typography.titleMedium)
        if (recent.isEmpty()) {
            Text(
                "还没有拦截记录。开关打开后去刷一会儿手机。",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        } else {
            recent.take(12).forEach { (domain, ts) ->
                Row(
                    Modifier.fillMaxWidth().padding(vertical = 6.dp),
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(domain, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
                    Text(
                        formatTime(ts),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                HorizontalDivider()
            }
        }
    }
}

@Composable
private fun StatCard(title: String, value: String, modifier: Modifier = Modifier) {
    Card(modifier) {
        Column(Modifier.padding(14.dp)) {
            Text(value, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
            Text(
                title,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
private fun RulesScreen() {
    val context = LocalContext.current
    var input by remember { mutableStateOf("") }
    var refresh by remember { mutableIntStateOf(0) }
    var message by remember { mutableStateOf("") }
    var query by remember { mutableStateOf("") }
    var subUrl by remember { mutableStateOf("") }
    var subs by remember { mutableStateOf<List<SubscriptionInfo>>(emptyList()) }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val blocked = remember(refresh) { RuleStore.blockedList() }
    val allowed = remember(refresh) { RuleStore.allowedList() }

    LaunchedEffect(refresh) {
        subs = withContext(Dispatchers.IO) { RuleSubscription.subscriptions(context) }
    }


    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text("规则", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)

        OutlinedTextField(
            value = input,
            onValueChange = { input = it },
            label = { Text("域名，例如 ads.example.com") },
            singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
            modifier = Modifier.fillMaxWidth()
        )
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Button(onClick = {
                message = when (RuleStore.addBlocked(context, input)) {
                    RuleAddResult.SUCCESS -> { input = ""; refresh++; "已加入黑名单" }
                    RuleAddResult.INVALID_DOMAIN -> "域名格式不正确"
                    RuleAddResult.ALREADY_EXISTS -> "这条规则已经有了"
                    RuleAddResult.LIMIT_REACHED -> "规则数量到上限了"
                    RuleAddResult.WRITE_FAILED -> "写入失败，检查存储空间"
                }
            }) { Text("加入黑名单") }
            TextButton(onClick = {
                message = when (RuleStore.addAllowed(context, input)) {
                    RuleAddResult.SUCCESS -> { input = ""; refresh++; "已加入白名单" }
                    RuleAddResult.INVALID_DOMAIN -> "域名格式不正确"
                    RuleAddResult.ALREADY_EXISTS -> "这条规则已经有了"
                    RuleAddResult.LIMIT_REACHED -> "规则数量到上限了"
                    RuleAddResult.WRITE_FAILED -> "写入失败，检查存储空间"
                }
            }) { Text("加入白名单") }
        }
        if (message.isNotEmpty()) {
            Text(message, style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
        }

        Text("规则订阅", style = MaterialTheme.typography.titleMedium)
        Text(
            "hosts 格式的广告域名列表。下载失败会保留上一份有效规则，不会清空。",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(
                value = subUrl,
                onValueChange = { subUrl = it },
                label = { Text("订阅地址 https://…") },
                singleLine = true,
                modifier = Modifier.weight(1f)
            )
            TextButton(enabled = !busy, onClick = {
                val url = subUrl.trim()
                scope.launch {
                    busy = true
                    val result = withContext(Dispatchers.IO) {
                        if (!RuleSubscription.addSubscription(context, url)) {
                            "地址无效（需要 http/https 链接）"
                        } else {
                            val st = RuleSubscription.updateSubscription(context, url)
                            st
                        }
                    }
                    message = result
                    if (result.startsWith("成功")) subUrl = ""
                    busy = false
                    refresh++
                }
            }) { Text("添加并更新") }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            TextButton(enabled = !busy && subs.isNotEmpty(), onClick = {
                scope.launch {
                    busy = true
                    message = withContext(Dispatchers.IO) { RuleSubscription.updateAllSubscriptions(context) }
                    busy = false
                    refresh++
                }
            }) { Text(if (busy) "更新中…" else "全部更新") }
        }
        subs.forEach { s ->
            Column(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
                Text(
                    s.url,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.fillMaxWidth()
                )
                Text(
                    s.domainCount.toString() + " 条 · " + s.lastStatus +
                        if (s.lastUpdated > 0) " · " + formatTime(s.lastUpdated) else "",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Row {
                    TextButton(enabled = !busy, onClick = {
                        scope.launch {
                            busy = true
                            message = withContext(Dispatchers.IO) {
                                RuleSubscription.updateSubscription(context, s.url)
                            }
                            busy = false
                            refresh++
                        }
                    }) { Text("更新") }
                    TextButton(enabled = !busy, onClick = {
                        scope.launch {
                            withContext(Dispatchers.IO) { RuleSubscription.removeSubscription(context, s.url) }
                            message = "已删除订阅（不影响手动规则）"
                            refresh++
                        }
                    }) { Text("删除") }
                }
            }
            HorizontalDivider()
        }

        OutlinedTextField(
            value = query,
            onValueChange = { query = it },
            label = { Text("搜索黑名单 / 白名单") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
        val q = query.trim().lowercase()
        val blockedShown = if (q.isEmpty()) blocked else blocked.filter { it.contains(q, ignoreCase = true) }
        val allowedShown = if (q.isEmpty()) allowed else allowed.filter { it.contains(q, ignoreCase = true) }

        Text(
            "黑名单 ${blockedShown.size} / ${blocked.size}" +
                if (blockedShown.size > 200) "（只显示前 200 条，可用搜索缩小）" else "",
            style = MaterialTheme.typography.titleMedium
        )
        blockedShown.take(200).forEach { domain ->
            Row(
                Modifier.fillMaxWidth().padding(vertical = 4.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(domain, style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f))
                TextButton(onClick = {
                    if (RuleStore.removeBlocked(context, domain)) {
                        message = "已删除"
                    } else {
                        message = "删除失败：写盘出错了"
                    }
                    refresh++
                }) { Text("删") }
            }
        }

        if (allowedShown.isNotEmpty()) {
            Text("白名单 ${allowedShown.size} / ${allowed.size}", style = MaterialTheme.typography.titleMedium)
            allowedShown.forEach { domain ->
                Row(
                    Modifier.fillMaxWidth().padding(vertical = 4.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(domain, style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f))
                    TextButton(onClick = {
                        if (RuleStore.removeAllowed(context, domain)) {
                            message = "已删除"
                        } else {
                            message = "删除失败：写盘出错了"
                        }
                        refresh++
                    }) { Text("删") }
                }
            }
        }
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
private fun StatsScreen() {
    val today by AppState.todayBlocked.collectAsState()
    val total by AppState.totalBlocked.collectAsState()
    val dropped by AppState.dropped.collectAsState()
    val dnsFailures by AppState.dnsFailures.collectAsState()
    val recent by AppState.recent.collectAsState()

    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Text("统计", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        Text("今日 ${today} 次 · 累计 ${total} 次", style = MaterialTheme.typography.bodyLarge)
        Text(
            "上游 DNS 故障 ${dnsFailures} 次（已向客户端回 SERVFAIL）",
            style = MaterialTheme.typography.bodySmall,
            color = if (dnsFailures > 0) MaterialTheme.colorScheme.error
            else MaterialTheme.colorScheme.onSurfaceVariant
        )
        Text(
            if (dropped == 0L) "队列过载 0 次（没堵过）"
            else "队列过载 ${dropped} 次——线程池满了，已回 SERVFAIL，和「拦截」是两回事",
            style = MaterialTheme.typography.bodySmall,
            color = if (dropped > 0) MaterialTheme.colorScheme.error
            else MaterialTheme.colorScheme.onSurfaceVariant
        )

        Text("拦截明细（只留内存里最近 200 条，不落盘）",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant)

        recent.take(100).forEach { (domain, ts) ->
            Row(
                Modifier.fillMaxWidth().padding(vertical = 5.dp),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(domain, style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f))
                Text(
                    formatTime(ts),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            HorizontalDivider()
        }
    }
}

@Composable
private fun SkipScreen() {
    val context = LocalContext.current
    var enabled by remember { mutableStateOf(Prefs.skipEnabled()) }
    var dryRun by remember { mutableStateOf(Prefs.skipDryRun()) }
    var serviceOn by remember { mutableStateOf(AdAccessibilityService.isEnabled(context)) }
    val recent by AppState.skipRecent.collectAsState()
    var excluded by remember { mutableStateOf(Prefs.excludedPackages()) }
    var autoApps by remember { mutableStateOf(Prefs.autoClickApps()) }
    var msg by remember { mutableStateOf("") }
    var pickerFor by remember { mutableStateOf("") }
    var installed by remember { mutableStateOf<List<InstalledApp>>(emptyList()) }
    var diagnosticMode by remember { mutableStateOf(Prefs.diagnosticMode()) }
    val diagnostics by AppState.diagnostics.collectAsState()
    var expandedDiag by remember { mutableStateOf(-1L) }

    LaunchedEffect(Unit) {
        while (true) {
            serviceOn = AdAccessibilityService.isEnabled(context)
            delay(1500)
        }
    }

    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text("跳过广告", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)

        if (diagnosticMode || dryRun) {
            Text(
                if (diagnosticMode) "仅记录，不执行操作（诊断优先模式）" else "仅记录，不执行操作（Dry Run）",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.primary
            )
        }

        Text(
            if (serviceOn) "无障碍服务已授权" else "无障碍服务未授权，点了也不会生效",
            style = MaterialTheme.typography.bodyMedium,
            color = if (serviceOn) MaterialTheme.colorScheme.onSurfaceVariant
            else MaterialTheme.colorScheme.error
        )

        if (!serviceOn) {
            Button(onClick = {
                val intent = Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)
                intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                context.startActivity(intent)
            }) { Text("去开启无障碍") }
            Text(
                "路径：设置 → 无障碍 → 已安装的服务 → 汐屿。侧载的 App 可能要先在应用信息里允许「受限设置」。",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }

        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(
                    Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text("自动跳过", style = MaterialTheme.typography.titleSmall)
                        Text(
                            "默认关闭。打开后才会开始识别",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(checked = enabled, onCheckedChange = {
                        enabled = it
                        Prefs.setSkipEnabled(it)
                    })
                }
                HorizontalDivider()
                Row(
                    Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text("只记录不点击", style = MaterialTheme.typography.titleSmall)
                        Text(
                            "默认开启。先看日志确认规则，再关掉它才会真的点",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(checked = dryRun, onCheckedChange = {
                        dryRun = it
                        Prefs.setSkipDryRun(it)
                    })
                }
            }
        }

        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(
                    Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text("诊断优先模式", style = MaterialTheme.typography.titleSmall)
                        Text(
                            "开启时暂停真实点击，只收集诊断。排查完再关",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(checked = diagnosticMode, onCheckedChange = {
                        diagnosticMode = it
                        Prefs.setDiagnosticMode(it)
                    })
                }
                HorizontalDivider()
                Text(
                    "白名单已授权应用：${autoApps.size} 个 · 自动跳过：${if (enabled) "开" else "关"} · " +
                        "Dry Run：${if (dryRun) "开" else "关"} · 自动点击：${if (!diagnosticMode && !dryRun && enabled) "开" else "暂停"}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        Row(
            Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text("最近诊断", style = MaterialTheme.typography.titleMedium)
            TextButton(onClick = { AppState.clearDiagnostics() }) { Text("清空") }
        }
        if (diagnostics.isEmpty()) {
            Text(
                "还没有诊断记录。开启无障碍后去触发一次开屏广告。",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        } else {
            diagnostics.take(8).forEach { d ->
                val expanded = expandedDiag == d.time
                val first = d.candidates.firstOrNull()
                Column(
                    Modifier.fillMaxWidth().padding(vertical = 6.dp)
                        .clickable { expandedDiag = if (expanded) -1L else d.time }
                ) {
                    Text(
                        formatTime(d.time) + " · " + d.decision + " · " + d.attribution,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Text(
                        "事件包 " + (d.eventPackage ?: "?") + " / 根 " + (d.rootPackage ?: "?"),
                        style = MaterialTheme.typography.bodySmall
                    )
                    Text(
                        "窗口 事件=" + d.eventWindowId + " → 选中=" + d.selectedWindowId +
                            " → 根=" + d.rootWindowId,
                        style = MaterialTheme.typography.bodySmall
                    )
                    Text(
                        "关系 " + d.windowRelation +
                            " · 来源窗口匹配=" + d.sourceWindowMatched +
                            " · 窗口类型允许=" + d.windowTypeAllowed,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    if (first != null) {
                        Text(
                            "首候选 " + (first.actualNodePackage ?: "null(来源 " + first.packageSource + ")") +
                                " · " + first.ruleId + " · text=" + (first.text ?: "-") +
                                " · desc=" + (first.description ?: "-"),
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                    Text(
                        "已展示候选=" + d.displayedCandidateCount +
                            " 强候选总数=" + d.strongCandidateCount +
                            "（展示 " + d.displayedStrongCount + "）" +
                            " 弱候选总数=" + d.weakCandidateCount +
                            " 扫描节点=" + d.visitedNodes +
                            " · " + d.truncationCode +
                            if (d.scanTruncated) "：" + d.truncationReason else "",
                        style = MaterialTheme.typography.bodySmall,
                        color = if (d.scanTruncated) MaterialTheme.colorScheme.error
                        else MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Text(
                        d.actionTaken + " · " + d.reason,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    if (expanded) {
                        Text(
                            "— 事件来源：可用=" + d.eventSourceAvailable +
                                " 包=" + (d.eventSourcePackage ?: "?") +
                                " 窗口=" + d.eventSourceWindowId +
                                " 可见=" + d.eventSourceVisible +
                                " 可点=" + d.eventSourceClickable +
                                " 启用=" + d.eventSourceEnabled,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Text(
                            "  文字=" + (d.eventSourceText ?: "-") +
                                " viewId=" + (d.eventSourceViewId ?: "-") +
                                " class=" + (d.eventSourceClassName ?: "-"),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        d.windows.forEach { w ->
                            Text(
                                "窗口 #" + w.id + " " + w.typeName + "(" + w.type + ") layer=" + w.layer +
                                    " active=" + w.active + " focused=" + w.focused +
                                    " root=" + (w.rootPackage ?: "?") +
                                    " rootAvail=" + w.rootAvailable,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        d.candidates.forEachIndexed { i, c ->
                            Text(
                                "候选#" + (i + 1) + " [" + c.strength + "] " + c.ruleId +
                                    " label=" + c.label + " 来源=" + c.labelSource,
                                style = MaterialTheme.typography.bodySmall
                            )
                            Text(
                                "  nodePkg=" + (c.actualNodePackage ?: "null") +
                                    " 规则用=" + (c.effectiveRulePackage ?: "-") +
                                    " 来源=" + c.packageSource,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Text(
                                "  text=" + (c.text ?: "-") + " desc=" + (c.description ?: "-"),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Text(
                                "  viewId=" + (c.viewId ?: "-") + " class=" + (c.className ?: "-"),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Text(
                                "  visible=" + c.visible + " clickable=" + c.clickable +
                                    " enabled=" + c.enabled + " focusable=" + c.focusable +
                                    " bounds=" + c.bounds,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Text(
                                "  targetFound=" + c.targetFound + " targetPkg=" + (c.targetPackage ?: "-") +
                                    " · " + c.reason,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Text(
                            "归属原因：" + d.attributionReason,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
                HorizontalDivider()
            }
        }

        Text("允许自动点击的应用", style = MaterialTheme.typography.titleMedium)
        Text(
            "默认所有应用都只记录、不点击。只有从下面选中的应用，强匹配才会真的点。",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Button(onClick = {
            if (installed.isEmpty()) installed = AppList.load(context)
            pickerFor = "allow"
        }) { Text("选择允许的应用") }
        autoApps.forEach { pkg ->
            val label = installed.firstOrNull { it.pkg == pkg }?.label
            Row(
                Modifier.fillMaxWidth().padding(vertical = 3.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(Modifier.weight(1f)) {
                    Text(label ?: pkg, style = MaterialTheme.typography.bodySmall)
                    if (label != null) {
                        Text(pkg, style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
                TextButton(onClick = {
                    Prefs.removeAutoClickApp(pkg)
                    autoApps = Prefs.autoClickApps()
                }) { Text("撤销") }
            }
        }

        Text("排除的应用", style = MaterialTheme.typography.titleMedium)
        Button(onClick = {
            if (installed.isEmpty()) installed = AppList.load(context)
            pickerFor = "exclude"
        }) { Text("选择要排除的应用") }
        excluded.forEach { pkg ->
            val label = installed.firstOrNull { it.pkg == pkg }?.label
            Row(
                Modifier.fillMaxWidth().padding(vertical = 3.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(Modifier.weight(1f)) {
                    Text(label ?: pkg, style = MaterialTheme.typography.bodySmall)
                    if (label != null) {
                        Text(pkg, style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
                TextButton(onClick = {
                    Prefs.removeExcluded(pkg)
                    excluded = Prefs.excludedPackages()
                }) { Text("恢复") }
            }
        }

        Text("安全边界", style = MaterialTheme.typography.titleMedium)
        Text(
            "强匹配只认「跳过广告 / 跳过此广告 / 关闭广告 / 广告关闭」这几个词；单独的「跳过」「关闭」「x」、" +
                "「关闭弹窗」等一律只记录不点击。" +
                "而且只有被允许的应用才会真的点。支付、购买、确认、授权、下载、领取这类按钮永远不会被点；认不出来就不动。",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )

        Row(
            Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text("最近动作", style = MaterialTheme.typography.titleMedium)
            TextButton(onClick = { AppState.clearSkipLog() }) { Text("清空") }
        }
        if (recent.isEmpty()) {
            Text(
                "还没有记录。去开个带开屏广告的 App 试试。",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        } else {
            recent.forEach { entry ->
                Column(Modifier.fillMaxWidth().padding(vertical = 6.dp)) {
                    Row(
                        Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(entry.pkg, style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f))
                        Text(
                            formatTime(entry.ts),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Text(
                        (if (entry.clicked) "已点击「" else "未点击「") + entry.label + "」 · " + entry.ruleId,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Text(
                        entry.reason + if (entry.viewId.isNotEmpty()) " · " + entry.viewId.substringAfterLast("/") else "",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                HorizontalDivider()
            }
        }
    }

    if (pickerFor.isNotEmpty()) {
        var query by remember(pickerFor) { mutableStateOf("") }
        val shown = installed.filter {
            it.label.contains(query, ignoreCase = true) ||
                it.pkg.contains(query, ignoreCase = true)
        }
        AlertDialog(
            onDismissRequest = { pickerFor = "" },
            confirmButton = {
                TextButton(onClick = { pickerFor = "" }) { Text("完成") }
            },
            title = { Text(if (pickerFor == "allow") "允许自动点击" else "排除应用") },
            text = {
                Column(Modifier.heightIn(max = 420.dp)) {
                    OutlinedTextField(
                        value = query,
                        onValueChange = { query = it },
                        label = { Text("搜索应用") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Column(Modifier.verticalScroll(rememberScrollState()).padding(top = 8.dp)) {
                        shown.take(200).forEach { app ->
                            val selected =
                                if (pickerFor == "allow") app.pkg in autoApps else app.pkg in excluded
                            Row(
                                Modifier.fillMaxWidth().padding(vertical = 4.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(Modifier.weight(1f)) {
                                    Text(app.label, style = MaterialTheme.typography.bodyMedium)
                                    Text(
                                        app.pkg,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                                TextButton(onClick = {
                                    if (pickerFor == "allow") {
                                        if (selected) Prefs.removeAutoClickApp(app.pkg)
                                        else Prefs.addAutoClickApp(app.pkg)
                                        autoApps = Prefs.autoClickApps()
                                    } else {
                                        if (selected) Prefs.removeExcluded(app.pkg)
                                        else Prefs.addExcluded(app.pkg)
                                        excluded = Prefs.excludedPackages()
                                    }
                                }) { Text(if (selected) "已选" else "选择") }
                            }
                        }
                    }
                }
            }
        )
    }
}

@Composable
private fun SettingsScreen() {
    var upstream by remember { mutableStateOf(Prefs.upstream()) }
    var saved by remember { mutableStateOf(false) }
    var invalid by remember { mutableStateOf(false) }

    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text("设置", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)

        OutlinedTextField(
            value = upstream,
            onValueChange = { upstream = it; saved = false; invalid = false },
            label = { Text("上游 DNS") },
            singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
            modifier = Modifier.fillMaxWidth()
        )
        Button(onClick = {
            val ok = Prefs.setUpstream(upstream)
            saved = ok
            invalid = !ok
        }) {
            Text(if (saved) "已保存" else "保存")
        }
        Text(
            when {
                invalid -> "只会接受 IPv4 地址，例如 223.5.5.5"
                else -> "默认 223.5.5.5，改完开关一次生效。"
            },
            style = MaterialTheme.typography.bodySmall,
            color = if (invalid) MaterialTheme.colorScheme.error
            else MaterialTheme.colorScheme.onSurfaceVariant
        )

        HorizontalDivider()
        Text("已知限制", style = MaterialTheme.typography.titleMedium)
        Text(
            "· 系统「私人 DNS」开着会绕过本应用，请改成自动或关闭\n" +
            "· App 自带 DoH 的解析拦不到\n" +
            "· 与正片同域名的视频贴片广告拦不到\n" +
            "· 只处理 IPv4 的 DNS 查询",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

private fun formatTime(ts: Long): String {
    val fmt = SimpleDateFormat("HH:mm:ss", Locale.getDefault())
    return fmt.format(Date(ts))
}