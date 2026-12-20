package com.gbox.android.ui.screens

import androidx.compose.foundation.background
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
import androidx.compose.foundation.pager.HorizontalPager
import androidx.compose.foundation.pager.rememberPagerState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.KeyboardArrowRight
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.Folder
import androidx.compose.material.icons.outlined.QrCodeScanner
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
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.gbox.android.data.GboxUiState
import com.gbox.android.data.NodeSummary
import com.gbox.android.data.arrayOrEmpty
import com.gbox.android.data.asJsonObjectOrNull
import com.gbox.android.data.strOrNull
import com.gbox.android.ui.components.GboxActionPill
import com.gbox.android.ui.components.GboxFilledInput
import com.gbox.android.ui.components.GboxSheetButtons
import com.gbox.android.ui.components.GboxSwitch
import com.gbox.android.ui.components.PillTone
import com.gbox.android.ui.components.SectionGroupCard
import com.gbox.android.ui.components.StickyModalSheet
import com.gbox.android.ui.components.SubtleDivider
import com.gbox.android.ui.components.TonalSegmentedTabs
import com.gbox.android.ui.components.latencyColor
import com.gbox.android.ui.theme.LocalGboxSemantic
import com.gbox.android.ui.theme.TabularNumberStyle
import kotlinx.coroutines.launch
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

@Composable
fun ConnectionsScreen(
    uiState: GboxUiState,
    onOpenNetworkDetail: (String) -> Unit,
    onOpenSubscriptionDetail: (String) -> Unit,
    onToggleNetwork: (String, Boolean) -> Unit,
    onCreateNetwork: (String, String?) -> Unit,
    onJoinNetwork: (String) -> Unit,
    onOpenQrScanner: (String) -> Unit,
    onUpdateSubscription: (String?) -> Unit,
    onTestNode: (String?) -> Unit,
    onSaveConfig: ((JsonObject) -> JsonObject) -> Unit,
) {
    val pagerState = rememberPagerState(pageCount = { 2 })
    val scope = rememberCoroutineScope()
    var showNetFabSheet by remember { mutableStateOf(false) }
    var showNodeFabSheet by remember { mutableStateOf(false) }
    var selectedNode by remember { mutableStateOf<NodeSummary?>(null) }

    Column(modifier = Modifier.fillMaxSize()) {
        Column(modifier = Modifier.padding(horizontal = 16.dp)) {
            Text("连接", style = MaterialTheme.typography.headlineSmall)
            Spacer(Modifier.height(12.dp))
            TonalSegmentedTabs(
                options = listOf("虚拟网络", "代理节点"),
                selectedIndex = pagerState.currentPage,
                onSelect = { idx -> scope.launch { pagerState.animateScrollToPage(idx) } },
            )
            Spacer(Modifier.height(12.dp))
        }

        HorizontalPager(
            state = pagerState,
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f),
        ) { page ->
            when (page) {
                0 -> VirtualNetworksPage(
                    uiState = uiState,
                    onOpenDetail = onOpenNetworkDetail,
                    onToggleNetwork = onToggleNetwork,
                    onAddClick = { showNetFabSheet = true },
                )
                else -> ProxyNodesPage(
                    uiState = uiState,
                    onOpenSubscription = onOpenSubscriptionDetail,
                    onUpdateSubscription = onUpdateSubscription,
                    onTestNode = onTestNode,
                    onSelectNode = { selectedNode = it },
                    onAddClick = { showNodeFabSheet = true },
                )
            }
        }
    }

    if (showNetFabSheet) {
        JoinOrCreateNetworkSheet(
            onDismiss = { showNetFabSheet = false },
            onScanQr = {
                showNetFabSheet = false
                onOpenQrScanner("network")
            },
            onJoin = onJoinNetwork,
            onCreate = onCreateNetwork,
        )
    }

    if (showNodeFabSheet) {
        AddNodeOrSubSheet(
            onDismiss = { showNodeFabSheet = false },
            onScanQr = {
                showNodeFabSheet = false
                onOpenQrScanner("node")
            },
            onSaveConfig = onSaveConfig,
            onUpdateSub = onUpdateSubscription,
        )
    }

    selectedNode?.let { node ->
        NodeActionSheet(
            node = node,
            onTest = { onTestNode(node.name) },
            onDelete = {
                onSaveConfig { cfg ->
                    val arr = cfg.arrayOrEmpty("nodes")
                        .filterNot { it.asJsonObjectOrNull().strOrNull("name") == node.name }
                    JsonObject(cfg + ("nodes" to JsonArray(arr)))
                }
            },
            onUpdateTags = { newTags ->
                onSaveConfig { cfg ->
                    val arr = cfg.arrayOrEmpty("nodes").mapNotNull { el ->
                        val o = el.asJsonObjectOrNull() ?: return@mapNotNull null
                        if (o.strOrNull("name") == node.name) {
                            JsonObject(o + ("tags" to buildJsonArray { newTags.forEach { add(JsonPrimitive(it)) } }))
                        } else o
                    }
                    JsonObject(cfg + ("nodes" to JsonArray(arr)))
                }
            },
            onDismiss = { selectedNode = null },
        )
    }
}

@Composable
private fun VirtualNetworksPage(
    uiState: GboxUiState,
    onOpenDetail: (String) -> Unit,
    onToggleNetwork: (String, Boolean) -> Unit,
    onAddClick: () -> Unit,
) {
    val sem = LocalGboxSemantic.current
    Box(modifier = Modifier.fillMaxSize()) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp)
                .padding(bottom = 96.dp),
        ) {
            if (uiState.networks.isEmpty()) {
                SectionGroupCard {
                    Text(
                        text = "尚未加入任何虚拟网络，点击右下角 + 加入或创建",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(20.dp),
                    )
                }
            } else {
                SectionGroupCard {
                    uiState.networks.forEachIndexed { idx, net ->
                        val isUp = net.state == "up" || net.state == "ready"
                        val rowAlpha = if (net.state == "down") 0.58f else 1f
                        ListItem(
                            headlineContent = {
                                Text(
                                    net.name,
                                    fontWeight = FontWeight.Medium,
                                    modifier = Modifier.alpha(rowAlpha),
                                )
                            },
                            supportingContent = {
                                val ipTxt = net.virtualIpv4?.let { "$it/${net.prefixLen ?: 24}" } ?: "自动派生地址"
                                val peerTxt = when (net.state) {
                                    "up" -> "${net.peersTotal} 台在线"
                                    "ready" -> "已启用"
                                    else -> "已暂停"
                                }
                                Text(
                                    "$ipTxt · $peerTxt",
                                    style = MaterialTheme.typography.bodySmall.merge(TabularNumberStyle),
                                    modifier = Modifier.alpha(rowAlpha),
                                )
                            },
                            trailingContent = {
                                GboxSwitch(
                                    checked = isUp,
                                    onCheckedChange = { onToggleNetwork(net.name, it) },
                                )
                            },
                            modifier = Modifier.clickable { onOpenDetail(net.name) },
                            colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                        )
                        if (idx != uiState.networks.lastIndex) SubtleDivider()
                    }
                }
            }
        }

        ExtendedFloatingActionButton(
            onClick = onAddClick,
            shape = RoundedCornerShape(16.dp),
            containerColor = MaterialTheme.colorScheme.primary,
            contentColor = MaterialTheme.colorScheme.onPrimary,
            elevation = FloatingActionButtonDefaults.elevation(defaultElevation = 4.dp),
            icon = { Icon(Icons.Outlined.Add, contentDescription = null) },
            text = { Text("加入或创建", fontWeight = FontWeight.SemiBold) },
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .padding(end = 16.dp, bottom = 16.dp),
        )
    }
}

@Composable
private fun ProxyNodesPage(
    uiState: GboxUiState,
    onOpenSubscription: (String) -> Unit,
    onUpdateSubscription: (String?) -> Unit,
    onTestNode: (String?) -> Unit,
    onSelectNode: (NodeSummary) -> Unit,
    onAddClick: () -> Unit,
) {
    val sem = LocalGboxSemantic.current
    val subscriptions = uiState.configJson.arrayOrEmpty("subscriptions")
    val manualNodes = uiState.nodes.filter { !it.source.startsWith("sub:") }

    Box(modifier = Modifier.fillMaxSize()) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp)
                .padding(bottom = 96.dp),
        ) {
            if (subscriptions.isNotEmpty()) {
                Text(
                    text = "订阅源",
                    style = MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.Medium),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(start = 4.dp, bottom = 8.dp),
                )
                SectionGroupCard {
                    subscriptions.forEachIndexed { idx, el ->
                        val sub = el.asJsonObjectOrNull() ?: return@forEachIndexed
                        val subName = sub.strOrNull("name").orEmpty()
                        val subNodesCount = uiState.nodes.count { it.source == "sub:$subName" }
                        ListItem(
                            leadingContent = {
                                Box(
                                    contentAlignment = Alignment.Center,
                                    modifier = Modifier
                                        .size(40.dp)
                                        .clip(RoundedCornerShape(12.dp))
                                        .background(sem.primaryWash),
                                ) {
                                    Icon(
                                        Icons.Outlined.Folder,
                                        contentDescription = null,
                                        tint = sem.primaryText,
                                        modifier = Modifier.size(20.dp),
                                    )
                                }
                            },
                            headlineContent = { Text(subName, fontWeight = FontWeight.Medium) },
                            supportingContent = { Text("$subNodesCount 个可用节点", style = TabularNumberStyle) },
                            trailingContent = {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                ) {
                                    GboxActionPill(
                                        text = "更新",
                                        tone = PillTone.PRIMARY_WASH,
                                        onClick = { onUpdateSubscription(subName) },
                                    )
                                    Icon(
                                        Icons.AutoMirrored.Outlined.KeyboardArrowRight,
                                        contentDescription = null,
                                        tint = sem.inkSubtle,
                                    )
                                }
                            },
                            modifier = Modifier.clickable { onOpenSubscription(subName) },
                            colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                        )
                        if (idx != subscriptions.lastIndex) SubtleDivider()
                    }
                }
                Spacer(Modifier.height(18.dp))
            }

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 4.dp)
                    .padding(bottom = 8.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "手动节点",
                    style = MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.Medium),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                if (manualNodes.isNotEmpty()) {
                    GboxActionPill(
                        text = "测速",
                        tone = PillTone.NEUTRAL,
                        onClick = { onTestNode(null) },
                    )
                }
            }

            if (manualNodes.isEmpty()) {
                SectionGroupCard {
                    Text(
                        text = if (subscriptions.isEmpty()) "暂无订阅或节点，点击右下角 + 添加" else "暂无手动添加的散落节点",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(20.dp),
                    )
                }
            } else {
                SectionGroupCard {
                    manualNodes.forEachIndexed { idx, node ->
                        NodeRow(node = node, onClick = { onSelectNode(node) })
                        if (idx != manualNodes.lastIndex) SubtleDivider()
                    }
                }
            }
        }

        ExtendedFloatingActionButton(
            onClick = onAddClick,
            shape = RoundedCornerShape(16.dp),
            containerColor = MaterialTheme.colorScheme.primary,
            contentColor = MaterialTheme.colorScheme.onPrimary,
            elevation = FloatingActionButtonDefaults.elevation(defaultElevation = 4.dp),
            icon = { Icon(Icons.Outlined.Add, contentDescription = null) },
            text = { Text("添加", fontWeight = FontWeight.SemiBold) },
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .padding(end = 16.dp, bottom = 16.dp),
        )
    }
}

@Composable
fun NodeRow(node: NodeSummary, onClick: () -> Unit) {
    val sem = LocalGboxSemantic.current
    ListItem(
        headlineContent = {
            Text(node.name, maxLines = 1, overflow = TextOverflow.Ellipsis, fontWeight = FontWeight.Medium)
        },
        supportingContent = {
            val tagTxt = if (node.tags.isNotEmpty()) " · ${node.tags.joinToString(", ")}" else ""
            Text("${node.protocol.uppercase()} · ${node.transport}$tagTxt", maxLines = 1, overflow = TextOverflow.Ellipsis)
        },
        trailingContent = {
            val ms = node.latencyMs
            when {
                node.circuitOpen -> Text("不可用", color = sem.errorText, fontSize = 13.sp, fontWeight = FontWeight.Medium)
                ms != null -> Text(
                    "$ms ms",
                    color = latencyColor(ms, sem),
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Medium,
                    style = TabularNumberStyle,
                )
                else -> Text("--", color = sem.inkSubtle, fontSize = 13.sp)
            }
        },
        modifier = Modifier.clickable(onClick = onClick),
        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
    )
}

@Composable
private fun JoinOrCreateNetworkSheet(
    onDismiss: () -> Unit,
    onScanQr: () -> Unit,
    onJoin: (String) -> Unit,
    onCreate: (String, String?) -> Unit,
) {
    var mode by remember { mutableStateOf("menu") }
    var inviteUri by remember { mutableStateOf("") }
    var newName by remember { mutableStateOf("") }
    var newPrefix by remember { mutableStateOf("") }

    when (mode) {
        "menu" -> StickyModalSheet(title = "加入或创建虚拟网络", onDismiss = onDismiss) {
            SectionGroupCard {
                ListItem(
                    leadingContent = { Icon(Icons.Outlined.QrCodeScanner, contentDescription = null) },
                    headlineContent = { Text("扫码入网") },
                    supportingContent = { Text("扫描已有设备的邀请二维码") },
                    modifier = Modifier.clickable(onClick = onScanQr),
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                )
                SubtleDivider()
                ListItem(
                    headlineContent = { Text("粘贴邀请链接") },
                    supportingContent = { Text("输入 gbox://join?... 邀请凭证") },
                    modifier = Modifier.clickable { mode = "join" },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                )
                SubtleDivider()
                ListItem(
                    headlineContent = { Text("创建新虚拟网络") },
                    supportingContent = { Text("在本机生成独立根密钥与网段") },
                    modifier = Modifier.clickable { mode = "create" },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                )
            }
        }
        "join" -> StickyModalSheet(
            title = "粘贴邀请链接",
            onDismiss = onDismiss,
            footer = {
                GboxSheetButtons(
                    cancelText = "返回",
                    confirmText = "加入网络",
                    confirmEnabled = inviteUri.isNotBlank(),
                    onCancel = { mode = "menu" },
                    onConfirm = {
                        onJoin(inviteUri.trim())
                        onDismiss()
                    },
                )
            },
        ) {
            Text("邀请链接", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(bottom = 6.dp))
            GboxFilledInput(
                value = inviteUri,
                onValueChange = { inviteUri = it },
                placeholder = "gbox://join?v=2&p=...",
                singleLine = false,
                minLines = 2,
                modifier = Modifier.fillMaxWidth(),
            )
        }
        else -> StickyModalSheet(
            title = "创建新虚拟网络",
            onDismiss = onDismiss,
            footer = {
                GboxSheetButtons(
                    cancelText = "返回",
                    confirmText = "创建",
                    confirmEnabled = newName.isNotBlank(),
                    onCancel = { mode = "menu" },
                    onConfirm = {
                        onCreate(newName.trim(), newPrefix.trim().ifBlank { null })
                        onDismiss()
                    },
                )
            },
        ) {
            Text("网络名称", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(bottom = 6.dp))
            GboxFilledInput(
                value = newName,
                onValueChange = { newName = it },
                placeholder = "home",
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(10.dp))
            Text("自定义网段（可选，留空自动分配）", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(bottom = 6.dp))
            GboxFilledInput(
                value = newPrefix,
                onValueChange = { newPrefix = it },
                placeholder = "100.64.10.0/24",
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}

@Composable
private fun AddNodeOrSubSheet(
    onDismiss: () -> Unit,
    onScanQr: () -> Unit,
    onSaveConfig: ((JsonObject) -> JsonObject) -> Unit,
    onUpdateSub: (String?) -> Unit,
) {
    var mode by remember { mutableStateOf("menu") }
    var subName by remember { mutableStateOf("") }
    var subUrl by remember { mutableStateOf("") }
    var nodeName by remember { mutableStateOf("") }
    var nodeUri by remember { mutableStateOf("") }

    when (mode) {
        "menu" -> StickyModalSheet(title = "添加节点或订阅", onDismiss = onDismiss) {
            SectionGroupCard {
                ListItem(
                    leadingContent = { Icon(Icons.Outlined.QrCodeScanner, contentDescription = null) },
                    headlineContent = { Text("扫码导入节点") },
                    supportingContent = { Text("识别 ss:// / vless:// / trojan:// / hy2:// 二维码") },
                    modifier = Modifier.clickable(onClick = onScanQr),
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                )
                SubtleDivider()
                ListItem(
                    headlineContent = { Text("添加订阅链接") },
                    supportingContent = { Text("Clash / sing-box / 通用节点订阅") },
                    modifier = Modifier.clickable { mode = "sub" },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                )
                SubtleDivider()
                ListItem(
                    headlineContent = { Text("导入节点链接") },
                    supportingContent = { Text("粘贴单条代理节点 URI") },
                    modifier = Modifier.clickable { mode = "node" },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                )
            }
        }
        "sub" -> StickyModalSheet(
            title = "添加订阅链接",
            onDismiss = onDismiss,
            footer = {
                GboxSheetButtons(
                    cancelText = "返回",
                    confirmText = "保存并拉取",
                    confirmEnabled = subName.isNotBlank() && subUrl.isNotBlank(),
                    onCancel = { mode = "menu" },
                    onConfirm = {
                        val name = subName.trim()
                        val url = subUrl.trim()
                        onSaveConfig { cfg ->
                            val cur = cfg.arrayOrEmpty("subscriptions")
                            val item = buildJsonObject {
                                put("name", name)
                                put("url", url)
                                put("interval_sec", 43200)
                                put("auto_tags", true)
                            }
                            JsonObject(cfg + ("subscriptions" to JsonArray(cur + item)))
                        }
                        onUpdateSub(name)
                        onDismiss()
                    },
                )
            },
        ) {
            Text("订阅名称", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(bottom = 6.dp))
            GboxFilledInput(
                value = subName,
                onValueChange = { subName = it },
                placeholder = "主用节点订阅",
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(10.dp))
            Text("订阅链接", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(bottom = 6.dp))
            GboxFilledInput(
                value = subUrl,
                onValueChange = { subUrl = it },
                placeholder = "https://...",
                singleLine = false,
                minLines = 2,
                modifier = Modifier.fillMaxWidth(),
            )
        }
        else -> StickyModalSheet(
            title = "导入节点链接",
            onDismiss = onDismiss,
            footer = {
                GboxSheetButtons(
                    cancelText = "返回",
                    confirmText = "导入",
                    confirmEnabled = nodeName.isNotBlank() && nodeUri.isNotBlank(),
                    onCancel = { mode = "menu" },
                    onConfirm = {
                        val name = nodeName.trim()
                        val uri = nodeUri.trim()
                        onSaveConfig { cfg ->
                            val cur = cfg.arrayOrEmpty("nodes")
                            val item = buildJsonObject {
                                put("name", name)
                                put("uri", uri)
                            }
                            JsonObject(cfg + ("nodes" to JsonArray(cur + item)))
                        }
                        onDismiss()
                    },
                )
            },
        ) {
            Text("节点名称", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(bottom = 6.dp))
            GboxFilledInput(
                value = nodeName,
                onValueChange = { nodeName = it },
                placeholder = "hk-01",
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(10.dp))
            Text("节点 URI", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(bottom = 6.dp))
            GboxFilledInput(
                value = nodeUri,
                onValueChange = { nodeUri = it },
                placeholder = "vless://... / hy2://... / ss://... / trojan://...",
                singleLine = false,
                minLines = 2,
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}

@Composable
private fun NodeActionSheet(
    node: NodeSummary,
    onTest: () -> Unit,
    onDelete: () -> Unit,
    onUpdateTags: (List<String>) -> Unit,
    onDismiss: () -> Unit,
) {
    val sem = LocalGboxSemantic.current
    val clipboard = LocalClipboardManager.current
    var tagsText by remember(node.name) { mutableStateOf(node.tags.joinToString(", ")) }
    val isManual = !node.source.startsWith("sub:")

    StickyModalSheet(
        title = node.name,
        onDismiss = onDismiss,
        footer = {
            if (isManual) {
                GboxSheetButtons(
                    cancelText = "立即测速",
                    confirmText = "保存标签",
                    extraDangerText = "删除节点",
                    onExtraDanger = {
                        onDelete()
                        onDismiss()
                    },
                    onCancel = onTest,
                    onConfirm = {
                        val tags = tagsText.split(',').map { it.trim() }.filter { it.isNotEmpty() }
                        onUpdateTags(tags)
                        onDismiss()
                    },
                )
            } else {
                GboxSheetButtons(
                    cancelText = "关闭",
                    confirmText = "立即测速",
                    onCancel = onDismiss,
                    onConfirm = {
                        onTest()
                        onDismiss()
                    },
                )
            }
        },
    ) {
        Text(
            text = "${node.protocol.uppercase()} · ${node.transport} · ${node.server}:${node.port}",
            style = MaterialTheme.typography.bodyMedium.merge(TabularNumberStyle),
        )
        if (node.lastError != null) {
            Spacer(Modifier.height(6.dp))
            Text("最近异常: ${node.lastError}", color = sem.errorText, style = MaterialTheme.typography.bodySmall)
        }
        Spacer(Modifier.height(12.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("节点来源：${if (isManual) "手动添加" else node.source.removePrefix("sub:")}", style = MaterialTheme.typography.bodySmall)
            Spacer(Modifier.width(8.dp))
            IconButton(
                onClick = { clipboard.setText(AnnotatedString("${node.server}:${node.port}")) },
                modifier = Modifier.size(28.dp),
            ) {
                Icon(Icons.Outlined.ContentCopy, contentDescription = "复制地址", modifier = Modifier.size(16.dp))
            }
        }
        if (isManual) {
            Spacer(Modifier.height(12.dp))
            Text("节点标签（逗号分隔，供策略组按标签引用）", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(bottom = 6.dp))
            GboxFilledInput(
                value = tagsText,
                onValueChange = { tagsText = it },
                placeholder = "香港, 低延迟",
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}
