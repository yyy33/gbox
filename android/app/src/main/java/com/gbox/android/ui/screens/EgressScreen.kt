package com.gbox.android.ui.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.KeyboardArrowRight
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.Bolt
import androidx.compose.material.icons.outlined.Check
import androidx.compose.material.icons.outlined.ExpandLess
import androidx.compose.material.icons.outlined.ExpandMore
import androidx.compose.material.icons.outlined.Tune
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.FloatingActionButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.gbox.android.data.GboxUiState
import com.gbox.android.data.GroupSummary
import com.gbox.android.data.NodeSummary
import com.gbox.android.data.arrayOrEmpty
import com.gbox.android.data.asJsonObjectOrNull
import com.gbox.android.data.asStringOrNull
import com.gbox.android.data.strOrNull
import com.gbox.android.ui.components.GboxFilledInput
import com.gbox.android.ui.components.GboxSheetButtons
import com.gbox.android.ui.components.GboxTonalFilterChip
import com.gbox.android.ui.components.InfoTooltipIcon
import com.gbox.android.ui.components.SectionGroupCard
import com.gbox.android.ui.components.SemanticWashChip
import com.gbox.android.ui.components.StickyModalSheet
import com.gbox.android.ui.components.SubtleDivider
import com.gbox.android.ui.components.TonalSegmentedTabs
import com.gbox.android.ui.components.latencyColor
import com.gbox.android.ui.theme.LocalGboxSemantic
import com.gbox.android.ui.theme.TabularNumberStyle
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

@Composable
fun EgressScreen(
    uiState: GboxUiState,
    onSelectMember: (String, String) -> Unit,
    onTestAll: () -> Unit,
    onSaveConfig: ((JsonObject) -> JsonObject) -> Unit,
) {
    val sem = LocalGboxSemantic.current
    var onlyAvailable by remember { mutableStateOf(false) }
    val expanded = remember { mutableStateMapOf<String, Boolean>() }
    var editingGroup by remember { mutableStateOf<GroupSummary?>(null) }
    var showCreateGroup by remember { mutableStateOf(false) }

    val nodeMap = remember(uiState.nodes) { uiState.nodes.associateBy { it.name } }

    Box(modifier = Modifier.fillMaxSize()) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp)
                .padding(bottom = 96.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("出口", style = MaterialTheme.typography.headlineSmall)
                GboxTonalFilterChip(
                    selected = onlyAvailable,
                    onClick = { onlyAvailable = !onlyAvailable },
                    label = "仅看可用",
                )
            }
            Spacer(Modifier.height(14.dp))

            if (uiState.groups.isEmpty()) {
                SectionGroupCard {
                    Text(
                        text = "暂无策略组，点击右下角 + 新建策略组",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(20.dp),
                    )
                }
            } else {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    uiState.groups.forEach { grp ->
                        val isExpanded = expanded[grp.name] ?: (uiState.groups.size <= 2)
                        val curNode = grp.current?.let { nodeMap[it] }
                        val curLatency = curNode?.latencyMs?.let { "$it ms" }

                        SectionGroupCard {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable { expanded[grp.name] = !isExpanded }
                                    .padding(horizontal = 16.dp, vertical = 14.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Row(verticalAlignment = Alignment.CenterVertically) {
                                        Text(grp.name, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Medium)
                                        Spacer(Modifier.width(8.dp))
                                        SemanticWashChip(
                                            text = strategyLabel(grp.strategy),
                                            fg = MaterialTheme.colorScheme.onSurfaceVariant,
                                            bg = MaterialTheme.colorScheme.surfaceContainerHigh,
                                        )
                                    }
                                    Spacer(Modifier.height(4.dp))
                                    val subTitle = listOfNotNull(
                                        grp.current?.removePrefix("net:") ?: "未选择",
                                        curLatency,
                                    ).joinToString(" · ")
                                    Text(
                                        text = subTitle,
                                        style = MaterialTheme.typography.bodySmall.merge(TabularNumberStyle),
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                                IconButton(onClick = onTestAll) {
                                    Icon(Icons.Outlined.Bolt, contentDescription = "测速", tint = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                                IconButton(onClick = { editingGroup = grp }) {
                                    Icon(Icons.Outlined.Tune, contentDescription = "管理", tint = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                                Icon(
                                    imageVector = if (isExpanded) Icons.Outlined.ExpandLess else Icons.Outlined.ExpandMore,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }

                            if (isExpanded) {
                                val members = grp.members.filter { m ->
                                    if (!onlyAvailable) true
                                    else nodeMap[m]?.circuitOpen != true
                                }
                                if (members.isEmpty()) {
                                    SubtleDivider()
                                    Text(
                                        text = "当前无可展示成员",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        modifier = Modifier.padding(16.dp),
                                    )
                                } else {
                                    members.forEach { memberId ->
                                        SubtleDivider()
                                        val node = nodeMap[memberId]
                                        val isMeshExit = memberId.startsWith("net:")
                                        val supported = isMeshExit || isNodeSupportedByTarget(node, uiState.capabilities)
                                        val selected = grp.current == memberId

                                        Surface(
                                            color = if (selected) sem.primaryWash else Color.Transparent,
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .alpha(if (supported) 1f else 0.55f)
                                                .clickable(enabled = supported) {
                                                    onSelectMember(grp.name, memberId)
                                                },
                                        ) {
                                            ListItem(
                                                headlineContent = {
                                                    Text(
                                                        text = if (isMeshExit) "${memberId.removePrefix("net:")} (组网节点)" else memberId,
                                                        maxLines = 1,
                                                        overflow = TextOverflow.Ellipsis,
                                                        fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                                                    )
                                                },
                                                supportingContent = {
                                                    val desc = if (isMeshExit) "组网节点公网出口" else node?.let { "${it.protocol.uppercase()} · ${it.transport}" } ?: "代理节点"
                                                    Text(desc)
                                                },
                                                trailingContent = {
                                                    Row(verticalAlignment = Alignment.CenterVertically) {
                                                        when {
                                                            !supported -> SemanticWashChip("设备不支持", MaterialTheme.colorScheme.onSurfaceVariant, MaterialTheme.colorScheme.surfaceContainerHigh)
                                                            node?.circuitOpen == true -> SemanticWashChip("不可用", sem.errorText, sem.errorWash)
                                                            node?.latencyMs != null -> Text(
                                                                "${node.latencyMs} ms",
                                                                color = latencyColor(node.latencyMs, sem),
                                                                fontSize = 13.sp,
                                                                fontWeight = FontWeight.Medium,
                                                                style = TabularNumberStyle,
                                                            )
                                                        }
                                                        if (selected) {
                                                            Spacer(Modifier.width(8.dp))
                                                            Icon(Icons.Outlined.Check, contentDescription = null, tint = sem.primaryText, modifier = Modifier.size(18.dp))
                                                        }
                                                    }
                                                },
                                                colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        ExtendedFloatingActionButton(
            onClick = { showCreateGroup = true },
            shape = RoundedCornerShape(16.dp),
            containerColor = MaterialTheme.colorScheme.primary,
            contentColor = MaterialTheme.colorScheme.onPrimary,
            elevation = FloatingActionButtonDefaults.elevation(defaultElevation = 4.dp),
            icon = { Icon(Icons.Outlined.Add, contentDescription = null) },
            text = { Text("新建策略组", fontWeight = FontWeight.SemiBold) },
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .padding(end = 16.dp, bottom = 16.dp),
        )
    }

    if (showCreateGroup) {
        GroupEditorSheet(
            uiState = uiState,
            existing = null,
            onSave = { name, strategy, members ->
                onSaveConfig { cfg ->
                    val arr = cfg.arrayOrEmpty("node_groups")
                    val item = buildJsonObject {
                        put("name", name)
                        put("strategy", strategy)
                        put("members", buildJsonArray { members.forEach { add(JsonPrimitive(it)) } })
                    }
                    JsonObject(cfg + ("node_groups" to JsonArray(arr + item)))
                }
            },
            onDelete = null,
            onDismiss = { showCreateGroup = false },
        )
    }

    editingGroup?.let { grp ->
        GroupEditorSheet(
            uiState = uiState,
            existing = grp,
            onSave = { newName, strategy, members ->
                onSaveConfig { cfg ->
                    val arr = cfg.arrayOrEmpty("node_groups").mapNotNull { el ->
                        val o = el.asJsonObjectOrNull() ?: return@mapNotNull null
                        if (o.strOrNull("name") == grp.name) {
                            JsonObject(
                                o + ("name" to JsonPrimitive(newName)) +
                                    ("strategy" to JsonPrimitive(strategy)) +
                                    ("members" to buildJsonArray { members.forEach { add(JsonPrimitive(it)) } }),
                            )
                        } else o
                    }
                    JsonObject(cfg + ("node_groups" to JsonArray(arr)))
                }
            },
            onDelete = {
                onSaveConfig { cfg ->
                    val arr = cfg.arrayOrEmpty("node_groups")
                        .filterNot { it.asJsonObjectOrNull().strOrNull("name") == grp.name }
                    JsonObject(cfg + ("node_groups" to JsonArray(arr)))
                }
            },
            onDismiss = { editingGroup = null },
        )
    }
}

@Composable
private fun GroupEditorSheet(
    uiState: GboxUiState,
    existing: GroupSummary?,
    onSave: (String, String, List<String>) -> Unit,
    onDelete: (() -> Unit)?,
    onDismiss: () -> Unit,
) {
    val sem = LocalGboxSemantic.current
    val rawMembers: List<String> = remember(uiState.configJson, existing) {
        if (existing == null) emptyList()
        else uiState.configJson.arrayOrEmpty("node_groups")
            .firstOrNull { it.asJsonObjectOrNull().strOrNull("name") == existing.name }
            .asJsonObjectOrNull()?.arrayOrEmpty("members")
            ?.mapNotNull { it.asStringOrNull() }
            ?: existing.members
    }

    var name by remember(existing) { mutableStateOf(existing?.name.orEmpty()) }
    var strategy by remember(existing) { mutableStateOf(existing?.strategy ?: "url_test") }
    var selectedSources by remember(rawMembers) { mutableStateOf(rawMembers.toSet()) }
    var showNodePicker by remember { mutableStateOf(false) }

    val subscriptions = uiState.configJson.arrayOrEmpty("subscriptions")
        .mapNotNull { it.asJsonObjectOrNull().strOrNull("name") }
    val allTags = uiState.nodes.flatMap { it.tags }.distinct().sorted()
    val netNames = uiState.networks.map { it.name }
    val selectedSingleNodes = selectedSources.filter {
        !it.startsWith("sub:") && !it.startsWith("tag:") && !it.startsWith("net:")
    }
    val strategies = listOf("url_test" to "自动测速", "fallback" to "故障切换", "select" to "手动选择")

    StickyModalSheet(
        title = if (existing == null) "新建策略组" else "管理「${existing.name}」",
        onDismiss = onDismiss,
        footer = {
            GboxSheetButtons(
                cancelText = "取消",
                confirmText = if (existing == null) "创建策略组" else "保存",
                confirmEnabled = name.isNotBlank() && selectedSources.isNotEmpty(),
                extraDangerText = if (onDelete != null) "删除策略组" else null,
                onExtraDanger = {
                    onDelete?.invoke()
                    onDismiss()
                },
                onCancel = onDismiss,
                onConfirm = {
                    onSave(name.trim(), strategy, selectedSources.toList())
                    onDismiss()
                },
            )
        },
    ) {
        Text("策略组名称", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(bottom = 6.dp))
        GboxFilledInput(
            value = name,
            onValueChange = { name = it },
            placeholder = "例如：流媒体专线",
            modifier = Modifier.fillMaxWidth(),
        )
        Spacer(Modifier.height(14.dp))
        Text("选路模式", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(bottom = 8.dp))
        TonalSegmentedTabs(
            options = strategies.map { it.second },
            selectedIndex = strategies.indexOfFirst { it.first == strategy }.coerceAtLeast(0),
            onSelect = { idx -> strategy = strategies[idx].first },
        )

        Spacer(Modifier.height(16.dp))
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            modifier = Modifier.padding(bottom = 8.dp),
        ) {
            Text("成员来源", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            InfoTooltipIcon("成员来源说明", "勾选的按订阅、按标签、虚拟网络出口与自选单节点按并集自动去重纳入。")
        }

        SectionGroupCard {
            var itemCount = 0
            subscriptions.forEach { sub ->
                if (itemCount++ > 0) SubtleDivider()
                val key = "sub:$sub"
                val checked = key in selectedSources
                val toggle = { selectedSources = if (checked) selectedSources - key else selectedSources + key }
                ListItem(
                    headlineContent = { Text("订阅 · $sub") },
                    trailingContent = {
                        Checkbox(
                            checked = checked,
                            onCheckedChange = { selectedSources = if (it) selectedSources + key else selectedSources - key },
                        )
                    },
                    modifier = Modifier.clickable { toggle() },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                )
            }
            allTags.forEach { tag ->
                if (itemCount++ > 0) SubtleDivider()
                val key = "tag:$tag"
                val checked = key in selectedSources
                val toggle = { selectedSources = if (checked) selectedSources - key else selectedSources + key }
                ListItem(
                    headlineContent = { Text("标签 · $tag") },
                    trailingContent = {
                        Checkbox(
                            checked = checked,
                            onCheckedChange = { selectedSources = if (it) selectedSources + key else selectedSources - key },
                        )
                    },
                    modifier = Modifier.clickable { toggle() },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                )
            }
            netNames.forEach { netName ->
                if (itemCount++ > 0) SubtleDivider()
                val key = "net:$netName"
                val checked = key in selectedSources
                val toggle = { selectedSources = if (checked) selectedSources - key else selectedSources + key }
                val peers = uiState.peersByNetwork[netName].orEmpty()
                val hasExit = peers.any { "public_egress" in it.effectiveCaps }
                ListItem(
                    headlineContent = { Text("组网节点 · $netName") },
                    supportingContent = if (!hasExit) {
                        { Text("当前无公网出口，开放后自动纳入") }
                    } else null,
                    trailingContent = {
                        Checkbox(
                            checked = checked,
                            onCheckedChange = { selectedSources = if (it) selectedSources + key else selectedSources - key },
                        )
                    },
                    modifier = Modifier.clickable { toggle() },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                )
            }
            if (itemCount > 0) SubtleDivider()
            ListItem(
                headlineContent = { Text("自选单节点") },
                trailingContent = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text("已选 ${selectedSingleNodes.size} 个", color = sem.primaryText, fontSize = 13.sp)
                        Icon(Icons.AutoMirrored.Outlined.KeyboardArrowRight, contentDescription = null, tint = sem.inkSubtle)
                    }
                },
                modifier = Modifier.clickable { showNodePicker = true },
                colors = ListItemDefaults.colors(containerColor = Color.Transparent),
            )
        }
    }

    if (showNodePicker) {
        var search by remember { mutableStateOf("") }
        val filtered = uiState.nodes.filter {
            search.isBlank() || it.name.contains(search, ignoreCase = true)
        }
        StickyModalSheet(title = "自选单节点", onDismiss = { showNodePicker = false }) {
            GboxFilledInput(
                value = search,
                onValueChange = { search = it },
                placeholder = "搜索节点名",
                shape = CircleShape,
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(10.dp))
            SectionGroupCard {
                filtered.forEachIndexed { idx, n ->
                    val checked = n.name in selectedSources
                    ListItem(
                        headlineContent = { Text(n.name) },
                        supportingContent = { Text("${n.protocol.uppercase()} · ${n.transport}") },
                        trailingContent = {
                            Checkbox(
                                checked = checked,
                                onCheckedChange = {
                                    selectedSources = if (it) selectedSources + n.name else selectedSources - n.name
                                },
                            )
                        },
                        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                    )
                    if (idx != filtered.lastIndex) SubtleDivider()
                }
            }
        }
    }
}

private fun strategyLabel(raw: String): String = when (raw) {
    "url_test" -> "自动测速"
    "fallback" -> "故障切换"
    "select" -> "手动选择"
    else -> raw
}

private fun isNodeSupportedByTarget(node: NodeSummary?, caps: Set<String>): Boolean {
    if (node == null || caps.isEmpty()) return true
    val protoFeature = when (node.protocol.lowercase()) {
        "ss", "shadowsocks" -> "proxy-ss"
        "vless" -> "proxy-vless"
        "trojan" -> "proxy-trojan"
        "hy2", "hysteria2" -> "proxy-hy2"
        else -> return true
    }
    if (protoFeature !in caps) return false
    return when (node.transport.lowercase()) {
        "tls" -> "transport-tls" in caps
        "ws" -> "transport-ws" in caps
        "reality" -> "transport-reality" in caps
        "quic" -> "transport-quic" in caps
        else -> true
    }
}
