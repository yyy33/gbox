package com.gbox.android.ui.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.KeyboardArrowRight
import androidx.compose.material.icons.outlined.KeyboardArrowDown
import androidx.compose.material3.Icon
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.gbox.android.data.GboxUiState
import com.gbox.android.data.arrayOrEmpty
import com.gbox.android.data.asStringOrNull
import com.gbox.android.data.intOrNull
import com.gbox.android.data.objOrNull
import com.gbox.android.data.strOrNull
import com.gbox.android.ui.components.GboxActionPill
import com.gbox.android.ui.components.GboxFilledInput
import com.gbox.android.ui.components.PillTone
import com.gbox.android.ui.components.SectionGroupCard
import com.gbox.android.ui.components.SemanticWashChip
import com.gbox.android.ui.components.StickyModalSheet
import com.gbox.android.ui.components.SubtleDivider
import com.gbox.android.ui.components.TonalSegmentedTabs
import com.gbox.android.ui.theme.LocalGboxSemantic
import com.gbox.android.ui.theme.TabularNumberStyle
import kotlinx.serialization.json.JsonObject

@Composable
fun DiagnosticsScreen(
    uiState: GboxUiState,
    initialSubTab: Int,
    onTestRule: (String, Int, String?, (JsonObject) -> Unit) -> Unit,
    onResolveDns: (String, (JsonObject) -> Unit) -> Unit,
    onFlushDns: () -> Unit,
    onOpenDnsConfig: () -> Unit,
) {
    var subTab by remember(initialSubTab) { mutableIntStateOf(initialSubTab) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp),
    ) {
        Text("诊断", style = MaterialTheme.typography.headlineSmall)
        Spacer(Modifier.height(12.dp))
        TonalSegmentedTabs(
            options = listOf("检测", "连接", "日志"),
            selectedIndex = subTab,
            onSelect = { subTab = it },
        )
        Spacer(Modifier.height(14.dp))

        when (subTab) {
            0 -> DiagnosticsCheckPage(
                uiState = uiState,
                onTestRule = onTestRule,
                onResolveDns = onResolveDns,
                onFlushDns = onFlushDns,
                onOpenDnsConfig = onOpenDnsConfig,
            )
            1 -> DiagnosticsConnectionsPage(uiState = uiState)
            else -> DiagnosticsLogsPage(uiState = uiState)
        }
    }
}

@Composable
private fun DiagnosticsCheckPage(
    uiState: GboxUiState,
    onTestRule: (String, Int, String?, (JsonObject) -> Unit) -> Unit,
    onResolveDns: (String, (JsonObject) -> Unit) -> Unit,
    onFlushDns: () -> Unit,
    onOpenDnsConfig: () -> Unit,
) {
    val sem = LocalGboxSemantic.current
    var targetInput by remember { mutableStateOf("") }
    var testProfile by remember(uiState.activeProfile) { mutableStateOf(uiState.activeProfile) }
    var ruleResult by remember { mutableStateOf<JsonObject?>(null) }

    var dnsQuery by remember { mutableStateOf("") }
    var dnsResult by remember { mutableStateOf<JsonObject?>(null) }
    var showEffectiveSheet by remember { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(bottom = 32.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // 1. 分流测试卡
        SectionGroupCard {
            Column(modifier = Modifier.padding(16.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("分流测试", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Medium)
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceContainerHigh,
                        shape = CircleShape,
                        modifier = Modifier
                            .clip(CircleShape)
                            .clickable {
                                val names = uiState.profiles.map { it.name }
                                if (names.isNotEmpty()) {
                                    val nextIdx = (names.indexOf(testProfile) + 1) % names.size
                                    testProfile = names[nextIdx]
                                }
                            },
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 7.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = profileLabel(testProfile),
                                fontSize = 13.sp,
                                fontWeight = FontWeight.Medium,
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                            Spacer(Modifier.width(4.dp))
                            Icon(
                                imageVector = Icons.Outlined.KeyboardArrowDown,
                                contentDescription = null,
                                modifier = Modifier.size(16.dp),
                                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
                Spacer(Modifier.height(10.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    GboxFilledInput(
                        value = targetInput,
                        onValueChange = { targetInput = it },
                        placeholder = "域名或 IP，如 openai.com",
                        modifier = Modifier.weight(1f),
                    )
                    Spacer(Modifier.width(8.dp))
                    GboxActionPill(
                        text = "测试",
                        tone = PillTone.PRIMARY_SOLID,
                        enabled = targetInput.isNotBlank(),
                        onClick = { onTestRule(targetInput.trim(), 443, testProfile) { ruleResult = it } },
                        modifier = Modifier.defaultMinSize(minHeight = 42.dp),
                    )
                }
                ruleResult?.let { res ->
                    Spacer(Modifier.height(10.dp))
                    val action = res.strOrNull("action").orEmpty()
                    val matched = res.strOrNull("matched_rule").orEmpty()
                    Text(
                        text = "命中动作：$action · 匹配规则：$matched",
                        style = MaterialTheme.typography.bodySmall,
                        color = sem.primaryText,
                    )
                }
            }
        }

        // 2. 域名解析精简卡
        SectionGroupCard {
            Column(modifier = Modifier.padding(16.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("域名解析", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Medium)
                        val directUp = uiState.dnsStatus.objOrNull("direct").strOrNull("active_upstream")
                            ?: "默认直连上游"
                        val fakeAllocated = uiState.dnsStatus.objOrNull("fakeip").intOrNull("allocated_v4") ?: 0
                        Spacer(Modifier.height(2.dp))
                        Text(
                            text = directUp,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Text(
                            text = "智能解析 · 已缓存 $fakeAllocated 条",
                            style = MaterialTheme.typography.bodySmall.merge(TabularNumberStyle),
                            color = sem.inkSubtle,
                        )
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        GboxActionPill(text = "配置", tone = PillTone.NEUTRAL, onClick = onOpenDnsConfig)
                        GboxActionPill(text = "清空", tone = PillTone.PRIMARY_WASH, onClick = onFlushDns)
                    }
                }
                Spacer(Modifier.height(10.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    GboxFilledInput(
                        value = dnsQuery,
                        onValueChange = { dnsQuery = it },
                        placeholder = "输入域名进行解析测试",
                        modifier = Modifier.weight(1f),
                    )
                    Spacer(Modifier.width(8.dp))
                    GboxActionPill(
                        text = "解析",
                        tone = PillTone.PRIMARY_SOLID,
                        enabled = dnsQuery.isNotBlank(),
                        onClick = { onResolveDns(dnsQuery.trim()) { dnsResult = it } },
                        modifier = Modifier.defaultMinSize(minHeight = 42.dp),
                    )
                }
                dnsResult?.let { res ->
                    Spacer(Modifier.height(8.dp))
                    val ans = res.arrayOrEmpty("answers").joinToString(", ") {
                        it.asStringOrNull().orEmpty()
                    }
                    Text("结果：$ans", style = MaterialTheme.typography.bodySmall.merge(TabularNumberStyle))
                }
            }
        }

        // 3. 实际生效规则只读透视入口
        SectionGroupCard {
            ListItem(
                headlineContent = { Text("实际生效规则", fontWeight = FontWeight.Medium) },
                supportingContent = { Text("查看「${profileLabel(uiState.activeProfile)}」当前规则序列") },
                trailingContent = {
                    Icon(
                        Icons.AutoMirrored.Outlined.KeyboardArrowRight,
                        contentDescription = null,
                        tint = sem.inkSubtle,
                    )
                },
                modifier = Modifier.clickable { showEffectiveSheet = true },
                colors = ListItemDefaults.colors(containerColor = Color.Transparent),
            )
        }
    }

    if (showEffectiveSheet) {
        StickyModalSheet(
            title = "实际生效规则",
            onDismiss = { showEffectiveSheet = false },
            footer = {
                Surface(
                    color = MaterialTheme.colorScheme.primary,
                    shape = CircleShape,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                        .clip(CircleShape)
                        .clickable { showEffectiveSheet = false },
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        Text(
                            text = "关闭",
                            color = MaterialTheme.colorScheme.onPrimary,
                            fontSize = 14.sp,
                            fontWeight = FontWeight.Medium,
                        )
                    }
                }
            },
        ) {
            Text(
                text = "${profileLabel(uiState.activeProfile)} · ${uiState.activeTargetDisplayName}",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(bottom = 10.dp),
            )
            SectionGroupCard {
                if (uiState.activeRules.isEmpty()) {
                    Text(
                        text = "当前方案暂无生效规则",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(20.dp),
                    )
                } else {
                    uiState.activeRules.forEachIndexed { idx, r ->
                        val isBypassRule = r.action == "BYPASS"
                        val primaryTxt = if (r.conditions.isNotEmpty()) {
                            r.conditions.joinToString(" 且 ") { c ->
                                when (c.type) {
                                    "match", "final" -> "全部其余流量"
                                    "uid" -> c.value?.removePrefix("pkg:").orEmpty()
                                    else -> c.value ?: c.type
                                }
                            }
                        } else {
                            when (r.type) {
                                "match", "final", null -> "全部其余流量"
                                "uid" -> r.value?.removePrefix("pkg:").orEmpty()
                                else -> r.value ?: r.type
                            }
                        }
                        val subTxt = when {
                            r.conditions.isNotEmpty() -> "组合条件 (${r.conditions.size})"
                            r.type == "match" || r.type == "final" -> "兜底规则"
                            r.type == "uid" -> "应用 · ${r.value.orEmpty()}"
                            r.type == "rule-set" -> "规则集"
                            r.type == "domain-suffix" -> "域名后缀"
                            r.type == "domain" -> "完整域名"
                            r.type == "domain-keyword" -> "域名关键词"
                            r.type == "ip-cidr" -> "网段"
                            else -> r.type ?: "规则"
                        }
                        val numberedTitle = if (isBypassRule) primaryTxt else "${idx + 1}. $primaryTxt"
                        val (actLabel, fg, bg) = when {
                            isBypassRule -> Triple("绕过", sem.successText, sem.successWash)
                            r.action == "DIRECT" -> Triple("直连", sem.successText, sem.successWash)
                            r.action == "REJECT" -> Triple("拦截", sem.errorText, sem.errorWash)
                            else -> Triple(r.action.removePrefix("net:").removePrefix("node:"), sem.primaryText, sem.primaryWash)
                        }
                        ListItem(
                            headlineContent = { Text(numberedTitle, maxLines = 1, overflow = TextOverflow.Ellipsis, fontWeight = FontWeight.Medium) },
                            supportingContent = { Text(subTxt, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                            trailingContent = {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Text(
                                        text = if (isBypassRule) "内核" else "用户态",
                                        fontSize = 11.sp,
                                        fontWeight = FontWeight.Medium,
                                        color = if (isBypassRule) sem.successText else sem.inkSubtle,
                                        modifier = Modifier.padding(end = 6.dp),
                                    )
                                    SemanticWashChip(actLabel, fg, bg)
                                }
                            },
                            colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                        )
                        if (idx != uiState.activeRules.lastIndex) SubtleDivider()
                    }
                }
            }
        }
    }
}

@Composable
private fun DiagnosticsConnectionsPage(uiState: GboxUiState) {
    val sem = LocalGboxSemantic.current
    var filter by remember { mutableStateOf("") }
    var paused by remember { mutableStateOf(false) }
    val snapshot = remember(uiState.connections, paused) { uiState.connections }
    val list = remember(snapshot, filter) {
        val q = filter.trim().lowercase()
        if (q.isEmpty()) snapshot
        else snapshot.filter {
            it.dest.lowercase().contains(q) ||
                it.action.lowercase().contains(q) ||
                it.resolvedVia.lowercase().contains(q)
        }
    }

    Column(modifier = Modifier.fillMaxSize()) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            GboxFilledInput(
                value = filter,
                onValueChange = { filter = it },
                placeholder = "筛选域名或命中规则",
                shape = CircleShape,
                modifier = Modifier.weight(1f),
            )
            Spacer(Modifier.width(8.dp))
            GboxActionPill(
                text = if (paused) "继续" else "暂停",
                tone = if (paused) PillTone.PRIMARY_WASH else PillTone.NEUTRAL,
                onClick = { paused = !paused },
            )
        }
        Spacer(Modifier.height(10.dp))
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(bottom = 32.dp),
        ) {
            SectionGroupCard {
                if (list.isEmpty()) {
                    Text(
                        text = "暂无连接记录",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(20.dp),
                    )
                } else {
                    list.forEachIndexed { idx, c ->
                        val (actLabel, fg, bg) = when {
                            c.action == "DIRECT" -> Triple("直连", sem.successText, sem.successWash)
                            c.action == "REJECT" -> Triple("拦截", sem.errorText, sem.errorWash)
                            else -> Triple(c.action.removePrefix("node:").removePrefix("net:"), sem.primaryText, sem.primaryWash)
                        }
                        ListItem(
                            headlineContent = {
                                Text(
                                    c.dest,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    style = MaterialTheme.typography.bodyMedium.merge(TabularNumberStyle),
                                )
                            },
                            supportingContent = {
                                val uidTxt = c.uid?.let { " · UID $it" }.orEmpty()
                                val ruleTxt = c.matchedRule.ifBlank { c.resolvedVia }
                                Text(
                                    "${c.proto.uppercase()} · $ruleTxt$uidTxt",
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            },
                            trailingContent = {
                                if (actLabel.isNotBlank()) SemanticWashChip(actLabel, fg, bg)
                            },
                            colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                        )
                        if (idx != list.lastIndex) SubtleDivider()
                    }
                }
            }
        }
    }
}

@Composable
private fun DiagnosticsLogsPage(uiState: GboxUiState) {
    val sem = LocalGboxSemantic.current
    val clipboard = LocalClipboardManager.current
    var filter by remember { mutableStateOf("") }
    var paused by remember { mutableStateOf(false) }
    val snapshot = remember(uiState.logs, paused) { uiState.logs }
    val list = remember(snapshot, filter) {
        val q = filter.trim().lowercase()
        if (q.isEmpty()) snapshot
        else snapshot.filter { it.message.lowercase().contains(q) || it.source.lowercase().contains(q) }
    }

    Column(modifier = Modifier.fillMaxSize()) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            GboxFilledInput(
                value = filter,
                onValueChange = { filter = it },
                placeholder = "筛选日志关键词",
                shape = CircleShape,
                modifier = Modifier.weight(1f),
            )
            Spacer(Modifier.width(8.dp))
            GboxActionPill(
                text = if (paused) "继续" else "暂停",
                tone = if (paused) PillTone.PRIMARY_WASH else PillTone.NEUTRAL,
                onClick = { paused = !paused },
            )
        }
        Spacer(Modifier.height(10.dp))
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(bottom = 32.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            SectionGroupCard {
                if (list.isEmpty()) {
                    Text(
                        text = "暂无运行日志",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(20.dp),
                    )
                } else {
                    list.forEachIndexed { idx, l ->
                        val levelColor = when (l.level.lowercase()) {
                            "warn", "warning" -> sem.warningText
                            "error", "err" -> sem.errorText
                            else -> MaterialTheme.colorScheme.onSurfaceVariant
                        }
                        Column(modifier = Modifier.padding(horizontal = 16.dp, vertical = 10.dp)) {
                            Text(
                                text = "${l.time} [${l.level.uppercase()}] ${l.message}",
                                fontSize = 12.5.sp,
                                color = levelColor,
                                fontFamily = FontFamily.Monospace,
                            )
                        }
                        if (idx != list.lastIndex) SubtleDivider()
                    }
                }
            }
            Surface(
                color = MaterialTheme.colorScheme.surfaceContainerHigh,
                shape = CircleShape,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp)
                    .clip(CircleShape)
                    .clickable {
                        val text = list.joinToString("\n") { "${it.time} [${it.level}] ${it.source}: ${it.message}" }
                        clipboard.setText(AnnotatedString(text))
                    },
            ) {
                Box(contentAlignment = Alignment.Center) {
                    Text(
                        text = "复制运行日志",
                        fontSize = 14.sp,
                        fontWeight = FontWeight.Medium,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                }
            }
        }
    }
}
