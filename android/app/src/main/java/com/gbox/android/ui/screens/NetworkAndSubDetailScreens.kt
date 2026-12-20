package com.gbox.android.ui.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.Bolt
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.MoreVert
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.gbox.android.data.DeviceTarget
import com.gbox.android.data.GboxUiState
import com.gbox.android.data.NodeSummary
import com.gbox.android.data.PeerInfo
import com.gbox.android.data.arrayOrEmpty
import com.gbox.android.data.asJsonObjectOrNull
import com.gbox.android.data.asStringOrNull
import com.gbox.android.data.boolOrNull
import com.gbox.android.data.intOrNull
import com.gbox.android.data.objOrEmpty
import com.gbox.android.data.objOrNull
import com.gbox.android.data.strOrNull
import com.gbox.android.ui.components.GboxActionPill
import com.gbox.android.ui.components.GboxFilledInput
import com.gbox.android.ui.components.GboxSheetButtons
import com.gbox.android.ui.components.GboxSwitch
import com.gbox.android.ui.components.InfoTooltipIcon
import com.gbox.android.ui.components.PillTone
import com.gbox.android.ui.components.QrCodeImage
import com.gbox.android.ui.components.SectionGroupCard
import com.gbox.android.ui.components.SemanticWashChip
import com.gbox.android.ui.components.StickyModalSheet
import com.gbox.android.ui.components.SubtleDivider
import com.gbox.android.ui.components.TonalSegmentedTabs
import com.gbox.android.ui.theme.LocalGboxSemantic
import com.gbox.android.ui.theme.TabularNumberStyle
import kotlinx.coroutines.launch
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

private val CAPABILITY_LABELS = listOf(
    "l3_mesh" to "虚拟网互通",
    "anchor_relay" to "作为中继",
    "subnet_export" to "共享本地网段",
    "public_egress" to "提供公网出口",
    "remote_dns" to "代解析内网域名",
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun NetworkDetailScreen(
    networkName: String,
    uiState: GboxUiState,
    onBack: () -> Unit,
    onToggleNetwork: (String, Boolean) -> Unit,
    onGetInvite: (String, (String) -> Unit) -> Unit,
    onGrantOrRevoke: (String, String, String?, String?) -> Unit,
    onSwitchRemoteDevice: (DeviceTarget.Remote) -> Unit,
    onSaveConfig: ((JsonObject) -> JsonObject) -> Unit,
) {
    val sem = LocalGboxSemantic.current
    val clipboard = LocalClipboardManager.current
    val pagerState = rememberPagerState(pageCount = { 3 })
    val scope = rememberCoroutineScope()

    val netSummary = uiState.networks.firstOrNull { it.name == networkName }
    val peers = uiState.peersByNetwork[networkName].orEmpty()
    val netConfigObj = uiState.configJson.arrayOrEmpty("networks")
        .firstOrNull { it.asJsonObjectOrNull().strOrNull("name") == networkName }
        .asJsonObjectOrNull()
    val isCreator = netConfigObj?.strOrNull("root_key_file") != null
    val isPaused = netSummary?.state == "down"

    var showMoreSheet by remember { mutableStateOf(false) }
    var showInviteSheet by remember { mutableStateOf(false) }
    var inviteUri by remember { mutableStateOf<String?>(null) }
    var showRenameSheet by remember { mutableStateOf(false) }
    var showDeleteConfirm by remember { mutableStateOf(false) }
    var selectedPeer by remember { mutableStateOf<PeerInfo?>(null) }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                title = { Text(networkName, style = MaterialTheme.typography.titleLarge) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = "返回")
                    }
                },
                actions = {
                    IconButton(onClick = { showMoreSheet = true }) {
                        Icon(Icons.Outlined.MoreVert, contentDescription = "更多")
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surface,
                ),
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
        ) {
            Column(modifier = Modifier.padding(horizontal = 16.dp)) {
                val localDomain = "${uiState.activeTargetDisplayName}.$networkName.vnt".lowercase()
                val ipCidr = netSummary?.virtualIpv4?.let { "$it/${netSummary.prefixLen ?: 24}" } ?: "自动分配中"
                SectionGroupCard {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(16.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier.clickable { clipboard.setText(AnnotatedString(localDomain)) },
                            ) {
                                Text(
                                    text = localDomain,
                                    color = sem.primaryText,
                                    style = MaterialTheme.typography.titleMedium,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                Spacer(Modifier.width(6.dp))
                                Icon(
                                    Icons.Outlined.ContentCopy,
                                    contentDescription = "复制域名",
                                    tint = sem.primaryText,
                                    modifier = Modifier.size(16.dp),
                                )
                            }
                            Spacer(Modifier.height(4.dp))
                            Text(
                                text = ipCidr,
                                style = MaterialTheme.typography.bodySmall.merge(TabularNumberStyle),
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        if (isPaused) {
                            SemanticWashChip("已暂停", MaterialTheme.colorScheme.onSurfaceVariant, MaterialTheme.colorScheme.surfaceContainerHigh)
                        }
                    }
                }
                Spacer(Modifier.height(12.dp))

                TonalSegmentedTabs(
                    options = listOf("成员", "权限", "网络设置"),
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
                    0 -> NetworkMembersPage(
                        peers = peers,
                        isCreator = isCreator,
                        onInviteClick = {
                            onGetInvite(networkName) {
                                inviteUri = it
                                showInviteSheet = true
                            }
                        },
                        onSelectPeer = { selectedPeer = it },
                    )
                    1 -> NetworkCapabilitiesPage(
                        networkName = networkName,
                        netConfig = netConfigObj,
                        onSaveConfig = onSaveConfig,
                    )
                    else -> NetworkSettingsPage(
                        networkName = networkName,
                        isRemote = uiState.isRemote,
                        netConfig = netConfigObj,
                        onSaveConfig = onSaveConfig,
                    )
                }
            }
        }
    }

    if (showMoreSheet) {
        StickyModalSheet(title = networkName, onDismiss = { showMoreSheet = false }) {
            SectionGroupCard {
                ListItem(
                    headlineContent = { Text(if (isPaused) "启用此网络" else "暂停此网络") },
                    modifier = Modifier.clickable {
                        onToggleNetwork(networkName, isPaused)
                        showMoreSheet = false
                    },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                )
                if (isCreator) {
                    SubtleDivider()
                    ListItem(
                        headlineContent = { Text("邀请新设备") },
                        modifier = Modifier.clickable {
                            showMoreSheet = false
                            onGetInvite(networkName) {
                                inviteUri = it
                                showInviteSheet = true
                            }
                        },
                        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                    )
                }
                SubtleDivider()
                ListItem(
                    headlineContent = { Text("重命名网络") },
                    modifier = Modifier.clickable {
                        showMoreSheet = false
                        showRenameSheet = true
                    },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                )
                SubtleDivider()
                ListItem(
                    headlineContent = { Text("退出并删除此网络", color = sem.errorText) },
                    modifier = Modifier.clickable {
                        showMoreSheet = false
                        showDeleteConfirm = true
                    },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                )
            }
        }
    }

    if (showInviteSheet && inviteUri != null) {
        StickyModalSheet(
            title = "邀请新设备加入「$networkName」",
            onDismiss = { showInviteSheet = false },
            footer = {
                GboxSheetButtons(
                    cancelText = "关闭",
                    confirmText = "复制邀请链接",
                    onCancel = { showInviteSheet = false },
                    onConfirm = { clipboard.setText(AnnotatedString(inviteUri.orEmpty())) },
                )
            },
        ) {
            Column(
                modifier = Modifier.fillMaxWidth(),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                QrCodeImage(content = inviteUri.orEmpty(), sizeDp = 210)
            }
        }
    }

    if (showRenameSheet) {
        var newName by remember(networkName) { mutableStateOf(networkName) }
        StickyModalSheet(
            title = "重命名网络",
            onDismiss = { showRenameSheet = false },
            footer = {
                GboxSheetButtons(
                    confirmText = "保存",
                    confirmEnabled = newName.isNotBlank() && newName.trim() != networkName,
                    onCancel = { showRenameSheet = false },
                    onConfirm = {
                        val targetName = newName.trim()
                        onSaveConfig { cfg ->
                            val arr = cfg.arrayOrEmpty("networks").mapNotNull { el ->
                                val o = el.asJsonObjectOrNull() ?: return@mapNotNull null
                                if (o.strOrNull("name") == networkName) {
                                    JsonObject(o + ("name" to JsonPrimitive(targetName)))
                                } else o
                            }
                            JsonObject(cfg + ("networks" to JsonArray(arr)))
                        }
                        showRenameSheet = false
                        onBack()
                    },
                )
            },
        ) {
            Text("网络名称", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(bottom = 6.dp))
            GboxFilledInput(
                value = newName,
                onValueChange = { newName = it },
                placeholder = "网络名称",
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }

    if (showDeleteConfirm) {
        StickyModalSheet(
            title = "退出并删除「$networkName」？",
            onDismiss = { showDeleteConfirm = false },
            footer = {
                GboxSheetButtons(
                    confirmText = "确认删除",
                    confirmDanger = true,
                    onCancel = { showDeleteConfirm = false },
                    onConfirm = {
                        onSaveConfig { cfg ->
                            val arr = cfg.arrayOrEmpty("networks")
                                .filterNot { it.asJsonObjectOrNull().strOrNull("name") == networkName }
                            JsonObject(cfg + ("networks" to JsonArray(arr)))
                        }
                        showDeleteConfirm = false
                        onBack()
                    },
                )
            },
        ) {
            Text("删除后本机将断开该网络，本地配置中的网络条目会被移除。", style = MaterialTheme.typography.bodyMedium)
        }
    }

    selectedPeer?.let { peer ->
        PeerDetailSheet(
            networkName = networkName,
            peer = peer,
            isCreator = isCreator,
            onSwitchRemote = {
                onSwitchRemoteDevice(
                    DeviceTarget.Remote(
                        name = peer.name.ifBlank { peer.virtualIpv4 },
                        networkName = networkName,
                        virtualIp = peer.virtualIpv4,
                        nodePub = peer.nodePub,
                    ),
                )
            },
            onGrant = { caps -> onGrantOrRevoke(networkName, peer.nodePub, caps, null) },
            onRevoke = { onGrantOrRevoke(networkName, peer.nodePub, null, "removed by owner") },
            onDismiss = { selectedPeer = null },
        )
    }
}

@Composable
private fun NetworkMembersPage(
    peers: List<PeerInfo>,
    isCreator: Boolean,
    onInviteClick: () -> Unit,
    onSelectPeer: (PeerInfo) -> Unit,
) {
    val sem = LocalGboxSemantic.current
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp)
            .padding(bottom = 32.dp),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 4.dp, vertical = 6.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = "在线设备",
                style = MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.Medium),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (isCreator) {
                GboxActionPill(text = "+ 邀请设备", tone = PillTone.PRIMARY_WASH, onClick = onInviteClick)
            }
        }
        Spacer(Modifier.height(4.dp))
        if (peers.isEmpty()) {
            SectionGroupCard {
                Text(
                    text = "暂无在线成员",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(20.dp),
                )
            }
        } else {
            SectionGroupCard {
                peers.forEachIndexed { idx, p ->
                    val direct = p.path == "p2p"
                    ListItem(
                        headlineContent = { Text(p.name.ifBlank { p.virtualIpv4 }, fontWeight = FontWeight.Medium) },
                        supportingContent = {
                            Column {
                                Text(p.virtualIpv4, style = MaterialTheme.typography.bodySmall.merge(TabularNumberStyle))
                                if (p.advertisedSubnets.isNotEmpty()) {
                                    Text(
                                        "共享 ${p.advertisedSubnets.joinToString(", ")}",
                                        style = MaterialTheme.typography.bodySmall.merge(TabularNumberStyle),
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                        },
                        trailingContent = {
                            val label = buildString {
                                append(if (direct) "直连" else "中继")
                                if (p.rttMs != null) append(" · ${p.rttMs} ms")
                            }
                            SemanticWashChip(
                                text = label,
                                fg = if (direct) sem.successText else sem.warningText,
                                bg = if (direct) sem.successWash else sem.warningWash,
                            )
                        },
                        modifier = Modifier.clickable { onSelectPeer(p) },
                        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                    )
                    if (idx != peers.lastIndex) SubtleDivider()
                }
            }
        }
    }
}

@Composable
private fun NetworkCapabilitiesPage(
    networkName: String,
    netConfig: JsonObject?,
    onSaveConfig: ((JsonObject) -> JsonObject) -> Unit,
) {
    val capsObj = netConfig.objOrNull("capabilities")
    val offerSet = capsObj.arrayOrEmpty("offer")
        .mapNotNull { it.asStringOrNull() }.toSet().ifEmpty { setOf("l3_mesh") }
    val acceptRaw = capsObj.arrayOrEmpty("accept")
        .mapNotNull { it.asStringOrNull() }.ifEmpty { listOf("all") }
    val acceptSet = if ("all" in acceptRaw) CAPABILITY_LABELS.map { it.first }.toSet() else acceptRaw.toSet()

    fun updateCaps(key: String, nextSet: Set<String>) {
        onSaveConfig { cfg ->
            val arr = cfg.arrayOrEmpty("networks").mapNotNull { el ->
                val o = el.asJsonObjectOrNull() ?: return@mapNotNull null
                if (o.strOrNull("name") == networkName) {
                    val curCaps = o.objOrEmpty("capabilities")
                    val nextCaps = JsonObject(
                        curCaps + (key to buildJsonArray { nextSet.forEach { add(JsonPrimitive(it)) } }),
                    )
                    JsonObject(o + ("capabilities" to nextCaps))
                } else o
            }
            JsonObject(cfg + ("networks" to JsonArray(arr)))
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp)
            .padding(bottom = 32.dp),
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            modifier = Modifier.padding(start = 4.dp, bottom = 8.dp),
        ) {
            Text("对外提供", style = MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.Medium), color = MaterialTheme.colorScheme.onSurfaceVariant)
            InfoTooltipIcon("对外提供", "本机向该网络其他成员开放的能力开关。")
        }
        SectionGroupCard {
            CAPABILITY_LABELS.forEachIndexed { idx, (id, label) ->
                ListItem(
                    headlineContent = { Text(label) },
                    trailingContent = {
                        GboxSwitch(
                            checked = id in offerSet,
                            onCheckedChange = { checked ->
                                val next = if (checked) offerSet + id else offerSet - id
                                updateCaps("offer", next)
                            },
                        )
                    },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                )
                if (idx != CAPABILITY_LABELS.lastIndex) SubtleDivider()
            }
        }

        Spacer(Modifier.height(18.dp))
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            modifier = Modifier.padding(start = 4.dp, bottom = 8.dp),
        ) {
            Text("接收对端", style = MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.Medium), color = MaterialTheme.colorScheme.onSurfaceVariant)
            InfoTooltipIcon("接收对端", "本机愿意信任并使用的该网络成员能力。")
        }
        SectionGroupCard {
            CAPABILITY_LABELS.forEachIndexed { idx, (id, label) ->
                ListItem(
                    headlineContent = { Text(label) },
                    trailingContent = {
                        GboxSwitch(
                            checked = id in acceptSet,
                            onCheckedChange = { checked ->
                                val next = if (checked) acceptSet + id else acceptSet - id
                                updateCaps("accept", next)
                            },
                        )
                    },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                )
                if (idx != CAPABILITY_LABELS.lastIndex) SubtleDivider()
            }
        }
    }
}

@Composable
private fun NetworkSettingsPage(
    networkName: String,
    isRemote: Boolean,
    netConfig: JsonObject?,
    onSaveConfig: ((JsonObject) -> JsonObject) -> Unit,
) {
    val subnetObj = netConfig.objOrNull("subnet")
    val exports = subnetObj.arrayOrEmpty("export").mapNotNull { it.asStringOrNull() }
    val autoConflict = subnetObj.boolOrNull("auto_conflict_nat") != false
    val p2pObj = netConfig.objOrNull("p2p")
    val peers = p2pObj.arrayOrEmpty("peers").mapNotNull { it.asStringOrNull() }
    val fec = p2pObj.boolOrNull("fec") == true
    val dnsObj = netConfig.objOrNull("dns")
    val lanHosts = dnsObj.objOrEmpty("lan_hosts")
    val portRules = netConfig.objOrNull("port_mapping").arrayOrEmpty("rules")
        .mapNotNull { it.asStringOrNull() }

    var showAddExport by remember { mutableStateOf(false) }
    var showAddPeer by remember { mutableStateOf(false) }
    var showAddHost by remember { mutableStateOf(false) }
    var showAddForward by remember { mutableStateOf(false) }

    fun mutateNet(transform: (JsonObject) -> JsonObject) {
        onSaveConfig { cfg ->
            val arr = cfg.arrayOrEmpty("networks").mapNotNull { el ->
                val o = el.asJsonObjectOrNull() ?: return@mapNotNull null
                if (o.strOrNull("name") == networkName) transform(o) else o
            }
            JsonObject(cfg + ("networks" to JsonArray(arr)))
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp)
            .padding(bottom = 32.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Column {
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 4.dp, vertical = 4.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("共享网段", style = MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.Medium), color = MaterialTheme.colorScheme.onSurfaceVariant)
                GboxActionPill(text = "+ 添加网段", tone = PillTone.PRIMARY_WASH, onClick = { showAddExport = true })
            }
            Spacer(Modifier.height(4.dp))
            SectionGroupCard {
                if (exports.isEmpty()) {
                    Text("暂未共享本地网段", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(16.dp))
                } else {
                    exports.forEachIndexed { idx, cidr ->
                        if (idx > 0) SubtleDivider()
                        ListItem(
                            headlineContent = { Text(cidr, style = MaterialTheme.typography.bodyMedium.merge(TabularNumberStyle)) },
                            trailingContent = {
                                GboxActionPill(
                                    text = "移除",
                                    tone = PillTone.DANGER_WASH,
                                    onClick = {
                                        mutateNet { o ->
                                            val sub = o.objOrEmpty("subnet")
                                            val next = exports.filterNot { it == cidr }
                                            JsonObject(o + ("subnet" to JsonObject(sub + ("export" to buildJsonArray { next.forEach { add(JsonPrimitive(it)) } }))))
                                        }
                                    },
                                )
                            },
                            colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                        )
                    }
                }
            }
        }

        Column {
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 4.dp, vertical = 4.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("内网主机名", style = MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.Medium), color = MaterialTheme.colorScheme.onSurfaceVariant)
                GboxActionPill(text = "+ 添加主机名", tone = PillTone.PRIMARY_WASH, onClick = { showAddHost = true })
            }
            Spacer(Modifier.height(4.dp))
            SectionGroupCard {
                if (lanHosts.isEmpty()) {
                    Text("暂无内网主机名", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(16.dp))
                } else {
                    lanHosts.entries.forEachIndexed { idx, (host, ipEl) ->
                        if (idx > 0) SubtleDivider()
                        ListItem(
                            headlineContent = { Text("$host → ${ipEl.asStringOrNull().orEmpty()}", style = TabularNumberStyle) },
                            trailingContent = {
                                GboxActionPill(
                                    text = "移除",
                                    tone = PillTone.DANGER_WASH,
                                    onClick = {
                                        mutateNet { o ->
                                            val d = o.objOrEmpty("dns")
                                            val nextHosts = JsonObject(lanHosts - host)
                                            JsonObject(o + ("dns" to JsonObject(d + ("lan_hosts" to nextHosts))))
                                        }
                                    },
                                )
                            },
                            colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                        )
                    }
                }
            }
        }

        Column {
            Text(
                text = "连接与路由选项",
                style = MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.Medium),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(start = 4.dp, bottom = 8.dp),
            )
            SectionGroupCard {
                ListItem(
                    headlineContent = { Text("自动地址冲突映射") },
                    supportingContent = { Text("撞网时自动分配安全映射网段") },
                    trailingContent = {
                        GboxSwitch(
                            checked = autoConflict,
                            onCheckedChange = { checked ->
                                mutateNet { o ->
                                    val sub = o.objOrEmpty("subnet")
                                    JsonObject(o + ("subnet" to JsonObject(sub + ("auto_conflict_nat" to JsonPrimitive(checked)))))
                                }
                            },
                        )
                    },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                )
                SubtleDivider()
                ListItem(
                    headlineContent = { Text("弱网抗丢包（FEC）") },
                    supportingContent = { Text("高丢包环境下增强连通稳定性") },
                    trailingContent = {
                        GboxSwitch(
                            checked = fec,
                            onCheckedChange = { checked ->
                                mutateNet { o ->
                                    val p = o.objOrEmpty("p2p")
                                    JsonObject(o + ("p2p" to JsonObject(p + ("fec" to JsonPrimitive(checked)))))
                                }
                            },
                        )
                    },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                )
            }
        }

        Column {
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 4.dp, vertical = 4.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("连接入口（种子节点）", style = MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.Medium), color = MaterialTheme.colorScheme.onSurfaceVariant)
                GboxActionPill(text = "+ 添加入口", tone = PillTone.PRIMARY_WASH, onClick = { showAddPeer = true })
            }
            Spacer(Modifier.height(4.dp))
            SectionGroupCard {
                if (peers.isEmpty()) {
                    Text("暂无种子入口", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(16.dp))
                } else {
                    peers.forEachIndexed { idx, addr ->
                        if (idx > 0) SubtleDivider()
                        ListItem(
                            headlineContent = { Text(addr, style = MaterialTheme.typography.bodySmall.merge(TabularNumberStyle), maxLines = 1, overflow = TextOverflow.Ellipsis) },
                            trailingContent = {
                                GboxActionPill(
                                    text = "移除",
                                    tone = PillTone.DANGER_WASH,
                                    onClick = {
                                        mutateNet { o ->
                                            val p = o.objOrEmpty("p2p")
                                            val next = peers.filterNot { it == addr }
                                            JsonObject(o + ("p2p" to JsonObject(p + ("peers" to buildJsonArray { next.forEach { add(JsonPrimitive(it)) } }))))
                                        }
                                    },
                                )
                            },
                            colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                        )
                    }
                }
            }
        }

        if (isRemote) {
            Column {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 4.dp, vertical = 4.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("端口转发", style = MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.Medium), color = MaterialTheme.colorScheme.onSurfaceVariant)
                    GboxActionPill(text = "+ 添加转发", tone = PillTone.PRIMARY_WASH, onClick = { showAddForward = true })
                }
                Spacer(Modifier.height(4.dp))
                SectionGroupCard {
                    if (portRules.isEmpty()) {
                        Text("暂无端口转发规则", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(16.dp))
                    } else {
                        portRules.forEachIndexed { idx, rule ->
                            if (idx > 0) SubtleDivider()
                            ListItem(
                                headlineContent = { Text(rule, style = MaterialTheme.typography.bodySmall.merge(TabularNumberStyle)) },
                                trailingContent = {
                                    GboxActionPill(
                                        text = "删除",
                                        tone = PillTone.DANGER_WASH,
                                        onClick = {
                                            mutateNet { o ->
                                                val pm = o.objOrEmpty("port_mapping")
                                                val next = portRules.filterNot { it == rule }
                                                JsonObject(o + ("port_mapping" to JsonObject(pm + ("rules" to buildJsonArray { next.forEach { add(JsonPrimitive(it)) } }))))
                                            }
                                        },
                                    )
                                },
                                colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                            )
                        }
                    }
                }
            }
        }
    }

    if (showAddExport) {
        SingleInputSheet(
            title = "添加共享网段",
            placeholder = "192.168.1.0/24",
            onConfirm = { cidr ->
                mutateNet { o ->
                    val sub = o.objOrEmpty("subnet")
                    val next = (exports + cidr).distinct()
                    JsonObject(o + ("subnet" to JsonObject(sub + ("export" to buildJsonArray { next.forEach { add(JsonPrimitive(it)) } }))))
                }
            },
            onDismiss = { showAddExport = false },
        )
    }
    if (showAddPeer) {
        SingleInputSheet(
            title = "添加连接入口",
            placeholder = "udp://example.com:29873",
            onConfirm = { addr ->
                mutateNet { o ->
                    val p = o.objOrEmpty("p2p")
                    val next = (peers + addr).distinct()
                    JsonObject(o + ("p2p" to JsonObject(p + ("peers" to buildJsonArray { next.forEach { add(JsonPrimitive(it)) } }))))
                }
            },
            onDismiss = { showAddPeer = false },
        )
    }
    if (showAddHost) {
        var hostName by remember { mutableStateOf("") }
        var hostIp by remember { mutableStateOf("") }
        StickyModalSheet(
            title = "添加内网主机名",
            onDismiss = { showAddHost = false },
            footer = {
                GboxSheetButtons(
                    confirmText = "添加",
                    confirmEnabled = hostName.isNotBlank() && hostIp.isNotBlank(),
                    onCancel = { showAddHost = false },
                    onConfirm = {
                        mutateNet { o ->
                            val d = o.objOrEmpty("dns")
                            val nextHosts = JsonObject(lanHosts + (hostName.trim() to JsonPrimitive(hostIp.trim())))
                            JsonObject(o + ("dns" to JsonObject(d + ("lan_hosts" to nextHosts))))
                        }
                        showAddHost = false
                    },
                )
            },
        ) {
            Text("主机名", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(bottom = 6.dp))
            GboxFilledInput(value = hostName, onValueChange = { hostName = it }, placeholder = "nas", modifier = Modifier.fillMaxWidth())
            Spacer(Modifier.height(10.dp))
            Text("目标 IP", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(bottom = 6.dp))
            GboxFilledInput(value = hostIp, onValueChange = { hostIp = it }, placeholder = "192.168.1.50", modifier = Modifier.fillMaxWidth())
        }
    }
    if (showAddForward) {
        SingleInputSheet(
            title = "添加端口转发",
            placeholder = "tcp://127.0.0.1:8080-100.64.10.2-10.10.10.50:80",
            onConfirm = { rule ->
                mutateNet { o ->
                    val pm = o.objOrEmpty("port_mapping")
                    val next = (portRules + rule).distinct()
                    JsonObject(o + ("port_mapping" to JsonObject(pm + ("rules" to buildJsonArray { next.forEach { add(JsonPrimitive(it)) } }))))
                }
            },
            onDismiss = { showAddForward = false },
        )
    }
}

@Composable
private fun SingleInputSheet(
    title: String,
    placeholder: String,
    onConfirm: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    var value by remember { mutableStateOf("") }
    StickyModalSheet(
        title = title,
        onDismiss = onDismiss,
        footer = {
            GboxSheetButtons(
                confirmText = "添加",
                confirmEnabled = value.isNotBlank(),
                onCancel = onDismiss,
                onConfirm = {
                    onConfirm(value.trim())
                    onDismiss()
                },
            )
        },
    ) {
        GboxFilledInput(
            value = value,
            onValueChange = { value = it },
            placeholder = placeholder,
            modifier = Modifier.fillMaxWidth(),
        )
    }
}

@Composable
private fun PeerDetailSheet(
    networkName: String,
    peer: PeerInfo,
    isCreator: Boolean,
    onSwitchRemote: () -> Unit,
    onGrant: (String) -> Unit,
    onRevoke: () -> Unit,
    onDismiss: () -> Unit,
) {
    val clipboard = LocalClipboardManager.current
    var selectedCaps by remember(peer.nodePub) { mutableStateOf(peer.effectiveCaps.toSet()) }

    StickyModalSheet(
        title = peer.name.ifBlank { peer.virtualIpv4 },
        onDismiss = onDismiss,
        footer = {
            GboxSheetButtons(
                cancelText = "操控此设备",
                confirmText = if (isCreator) "保存权限" else "关闭",
                extraDangerText = if (isCreator) "移出网络" else null,
                onExtraDanger = {
                    onRevoke()
                    onDismiss()
                },
                onCancel = {
                    onSwitchRemote()
                    onDismiss()
                },
                onConfirm = {
                    if (isCreator) {
                        onGrant(selectedCaps.joinToString(",").ifBlank { "none" })
                    }
                    onDismiss()
                },
            )
        },
    ) {
        val fqdn = "${peer.name}.$networkName.vnt".lowercase()
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(fqdn, style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
            IconButton(onClick = { clipboard.setText(AnnotatedString(fqdn)) }) {
                Icon(Icons.Outlined.ContentCopy, contentDescription = "复制域名", modifier = Modifier.size(18.dp))
            }
        }
        Text("虚拟 IP: ${peer.virtualIpv4}", style = MaterialTheme.typography.bodySmall.merge(TabularNumberStyle))
        if (peer.advertisedSubnets.isNotEmpty()) {
            Text("共享网段: ${peer.advertisedSubnets.joinToString(", ")}", style = MaterialTheme.typography.bodySmall.merge(TabularNumberStyle))
        }
        if (isCreator) {
            Spacer(Modifier.height(12.dp))
            Text("授予能力", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Spacer(Modifier.height(6.dp))
            SectionGroupCard {
                CAPABILITY_LABELS.forEachIndexed { idx, (id, label) ->
                    val checked = id in selectedCaps
                    val toggle = { selectedCaps = if (checked) selectedCaps - id else selectedCaps + id }
                    ListItem(
                        headlineContent = { Text(label) },
                        trailingContent = {
                            Checkbox(
                                checked = checked,
                                onCheckedChange = { selectedCaps = if (it) selectedCaps + id else selectedCaps - id },
                            )
                        },
                        modifier = Modifier.clickable { toggle() },
                        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                    )
                    if (idx != CAPABILITY_LABELS.lastIndex) SubtleDivider()
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SubscriptionDetailScreen(
    subName: String,
    uiState: GboxUiState,
    onBack: () -> Unit,
    onUpdateSubscription: (String) -> Unit,
    onTestAll: () -> Unit,
    onSaveConfig: ((JsonObject) -> JsonObject) -> Unit,
) {
    val sem = LocalGboxSemantic.current
    val clipboard = LocalClipboardManager.current
    val subObj = uiState.configJson.arrayOrEmpty("subscriptions")
        .firstOrNull { it.asJsonObjectOrNull().strOrNull("name") == subName }
        .asJsonObjectOrNull()
    val subUrl = subObj.strOrNull("url").orEmpty()
    val intervalSec = subObj.intOrNull("interval_sec") ?: 43200
    val autoTags = subObj.boolOrNull("auto_tags") != false
    val tags = subObj.arrayOrEmpty("tags").mapNotNull { it.asStringOrNull() }

    var search by remember { mutableStateOf("") }
    var sortMode by remember { mutableStateOf("default") }
    var showMoreSheet by remember { mutableStateOf(false) }
    var showEditSheet by remember { mutableStateOf(false) }
    var showSortSheet by remember { mutableStateOf(false) }
    var selectedNode by remember { mutableStateOf<NodeSummary?>(null) }

    val subNodes = remember(uiState.nodes, subName, search, sortMode) {
        val base = uiState.nodes.filter {
            it.source == "sub:$subName" &&
                (search.isBlank() || it.name.contains(search, ignoreCase = true) || it.protocol.contains(search, ignoreCase = true))
        }
        when (sortMode) {
            "latency" -> base.sortedBy { it.latencyMs ?: Int.MAX_VALUE }
            "name" -> base.sortedBy { it.name.lowercase() }
            else -> base
        }
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                title = { Text(subName, style = MaterialTheme.typography.titleLarge) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = "返回")
                    }
                },
                actions = {
                    IconButton(onClick = onTestAll) { Icon(Icons.Outlined.Bolt, contentDescription = "全部测速") }
                    IconButton(onClick = { onUpdateSubscription(subName) }) { Icon(Icons.Outlined.Refresh, contentDescription = "更新订阅") }
                    IconButton(onClick = { showMoreSheet = true }) { Icon(Icons.Outlined.MoreVert, contentDescription = "更多") }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surface,
                ),
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp)
                .padding(bottom = 32.dp),
        ) {
            SectionGroupCard {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text("${subNodes.size} 个可用节点", style = MaterialTheme.typography.titleMedium.merge(TabularNumberStyle))
                    if (tags.isNotEmpty()) {
                        Spacer(Modifier.height(8.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            tags.forEach { tag ->
                                SemanticWashChip(tag, MaterialTheme.colorScheme.onSurfaceVariant, MaterialTheme.colorScheme.surfaceContainerHigh)
                            }
                        }
                    }
                }
            }
            Spacer(Modifier.height(14.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                GboxFilledInput(
                    value = search,
                    onValueChange = { search = it },
                    placeholder = "搜索节点名称或协议",
                    shape = CircleShape,
                    modifier = Modifier.weight(1f),
                )
                Spacer(Modifier.width(8.dp))
                GboxActionPill(text = "排序", tone = PillTone.NEUTRAL, onClick = { showSortSheet = true })
            }
            Spacer(Modifier.height(12.dp))
            SectionGroupCard {
                if (subNodes.isEmpty()) {
                    Text("暂无匹配节点", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(20.dp))
                } else {
                    subNodes.forEachIndexed { idx, node ->
                        NodeRow(node = node, onClick = { selectedNode = node })
                        if (idx != subNodes.lastIndex) SubtleDivider()
                    }
                }
            }
        }
    }

    if (showMoreSheet) {
        StickyModalSheet(title = subName, onDismiss = { showMoreSheet = false }) {
            SectionGroupCard {
                ListItem(
                    headlineContent = { Text("编辑订阅") },
                    modifier = Modifier.clickable {
                        showMoreSheet = false
                        showEditSheet = true
                    },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                )
                SubtleDivider()
                ListItem(
                    headlineContent = { Text("复制订阅链接") },
                    modifier = Modifier.clickable {
                        clipboard.setText(AnnotatedString(subUrl))
                        showMoreSheet = false
                    },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                )
                SubtleDivider()
                ListItem(
                    headlineContent = { Text("删除订阅", color = sem.errorText) },
                    modifier = Modifier.clickable {
                        onSaveConfig { cfg ->
                            val arr = cfg.arrayOrEmpty("subscriptions")
                                .filterNot { it.asJsonObjectOrNull().strOrNull("name") == subName }
                            JsonObject(cfg + ("subscriptions" to JsonArray(arr)))
                        }
                        showMoreSheet = false
                        onBack()
                    },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                )
            }
        }
    }

    if (showSortSheet) {
        StickyModalSheet(title = "节点排序", onDismiss = { showSortSheet = false }) {
            SectionGroupCard {
                listOf("default" to "默认顺序", "latency" to "延迟从低到高", "name" to "按名称排序").forEachIndexed { idx, (id, label) ->
                    ListItem(
                        headlineContent = { Text(label) },
                        modifier = Modifier.clickable {
                            sortMode = id
                            showSortSheet = false
                        },
                        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                    )
                    if (idx < 2) SubtleDivider()
                }
            }
        }
    }

    if (showEditSheet) {
        var nameInput by remember(subName) { mutableStateOf(subName) }
        var urlInput by remember(subUrl) { mutableStateOf(subUrl) }
        var period by remember(intervalSec) { mutableStateOf(intervalSec) }
        var autoTagState by remember(autoTags) { mutableStateOf(autoTags) }
        var viaProxyPlaceholder by remember { mutableStateOf(false) }
        var tagsInput by remember(tags) { mutableStateOf(tags.joinToString(", ")) }

        StickyModalSheet(
            title = "编辑订阅",
            onDismiss = { showEditSheet = false },
            footer = {
                GboxSheetButtons(
                    confirmText = "保存",
                    confirmEnabled = nameInput.isNotBlank() && urlInput.isNotBlank(),
                    onCancel = { showEditSheet = false },
                    onConfirm = {
                        val nextTags = tagsInput.split(',').map { it.trim() }.filter { it.isNotEmpty() }
                        onSaveConfig { cfg ->
                            val arr = cfg.arrayOrEmpty("subscriptions").mapNotNull { el ->
                                val o = el.asJsonObjectOrNull() ?: return@mapNotNull null
                                if (o.strOrNull("name") == subName) {
                                    buildJsonObject {
                                        put("name", nameInput.trim())
                                        put("url", urlInput.trim())
                                        put("interval_sec", period)
                                        put("auto_tags", autoTagState)
                                        if (nextTags.isNotEmpty()) {
                                            put("tags", buildJsonArray { nextTags.forEach { add(JsonPrimitive(it)) } })
                                        }
                                    }
                                } else o
                            }
                            JsonObject(cfg + ("subscriptions" to JsonArray(arr)))
                        }
                        showEditSheet = false
                    },
                )
            },
        ) {
            Text("订阅名称", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(bottom = 6.dp))
            GboxFilledInput(value = nameInput, onValueChange = { nameInput = it }, placeholder = "订阅名称", modifier = Modifier.fillMaxWidth())
            Spacer(Modifier.height(10.dp))
            Text("订阅链接", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(bottom = 6.dp))
            GboxFilledInput(value = urlInput, onValueChange = { urlInput = it }, placeholder = "https://...", singleLine = false, minLines = 2, modifier = Modifier.fillMaxWidth())
            Spacer(Modifier.height(12.dp))
            Text("自动更新周期", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Spacer(Modifier.height(6.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf(0 to "关闭", 21600 to "6h", 43200 to "12h", 86400 to "24h").forEach { (sec, label) ->
                    val sel = period == sec
                    Surface(
                        color = if (sel) sem.primaryWash else MaterialTheme.colorScheme.surfaceContainerHigh,
                        shape = CircleShape,
                        modifier = Modifier.clip(CircleShape).clickable { period = sec },
                    ) {
                        Text(label, color = if (sel) sem.primaryText else MaterialTheme.colorScheme.onSurface, fontSize = 13.sp, modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp))
                    }
                }
            }
            Spacer(Modifier.height(10.dp))
            SectionGroupCard {
                ListItem(
                    headlineContent = { Text("自动提取地区与特性标签") },
                    supportingContent = { Text("从节点名自动识别地区与倍率") },
                    trailingContent = { GboxSwitch(checked = autoTagState, onCheckedChange = { autoTagState = it }) },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                )
                SubtleDivider()
                ListItem(
                    headlineContent = { Text("通过代理更新") },
                    supportingContent = { Text("使用当前代理拉取订阅链接") },
                    trailingContent = { GboxSwitch(checked = viaProxyPlaceholder, onCheckedChange = { viaProxyPlaceholder = it }) },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                )
            }
            Spacer(Modifier.height(10.dp))
            Text("自定义标签（逗号分隔）", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(bottom = 6.dp))
            GboxFilledInput(
                value = tagsInput,
                onValueChange = { tagsInput = it },
                placeholder = "主力, 低延迟",
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }

    selectedNode?.let { n ->
        StickyModalSheet(title = n.name, onDismiss = { selectedNode = null }) {
            Text("${n.protocol.uppercase()} · ${n.transport} · ${n.server}:${n.port}", style = TabularNumberStyle)
            if (n.tags.isNotEmpty()) {
                Spacer(Modifier.height(6.dp))
                Text("标签：${n.tags.joinToString(", ")}", style = MaterialTheme.typography.bodySmall)
            }
        }
    }
}
