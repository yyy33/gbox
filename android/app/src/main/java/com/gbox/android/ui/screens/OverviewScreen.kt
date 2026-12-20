package com.gbox.android.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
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
import androidx.compose.material.icons.outlined.Check
import androidx.compose.material.icons.outlined.PlayArrow
import androidx.compose.material.icons.outlined.Stop
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.FloatingActionButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.gbox.android.data.GboxUiState
import com.gbox.android.ui.components.GboxFilledInput
import com.gbox.android.ui.components.GboxSheetButtons
import com.gbox.android.ui.components.GboxSwitch
import com.gbox.android.ui.components.SectionGroupCard
import com.gbox.android.ui.components.StickyModalSheet
import com.gbox.android.ui.components.SubtleDivider
import com.gbox.android.ui.components.formatBytes
import com.gbox.android.ui.components.formatDuration
import com.gbox.android.ui.theme.LocalGboxSemantic
import com.gbox.android.ui.theme.TabularNumberStyle
import com.gbox.android.vpn.VpnRuntimeStatus
import com.gbox.android.vpn.VpnState
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

@Composable
fun OverviewScreen(
    uiState: GboxUiState,
    vpnStatus: VpnRuntimeStatus,
    onNavigateDiagnosticsConn: () -> Unit,
    onOpenNetworkDetail: (String) -> Unit,
    onToggleNetwork: (String, Boolean) -> Unit,
    onMutateProfile: (String, kotlinx.serialization.json.JsonObject) -> Unit,
    onNavigateEgress: () -> Unit,
) {
    val sem = LocalGboxSemantic.current
    var showProfileSheet by remember { mutableStateOf(false) }

    val running = if (uiState.isRemote) uiState.uptimeSec > 0L else vpnStatus.state == VpnState.RUNNING
    val reconnecting = !uiState.isRemote && vpnStatus.state == VpnState.RECONNECTING
    val starting = !uiState.isRemote && vpnStatus.state == VpnState.STARTING

    val cardBg = when {
        reconnecting || starting -> sem.warningWash
        running -> sem.primaryWash
        else -> MaterialTheme.colorScheme.surfaceContainerHigh
    }
    val cardFg = when {
        reconnecting || starting -> sem.warningText
        running -> sem.primaryText
        else -> MaterialTheme.colorScheme.onSurface
    }
    val statusText = when {
        uiState.isRemote && running -> "设备在线"
        uiState.isRemote -> "设备离线"
        reconnecting -> "重连中"
        starting -> "启动中"
        running -> "运行中"
        vpnStatus.state == VpnState.ERROR -> "连接异常"
        else -> "未运行"
    }

    val openCircuitCount = uiState.nodes.count { it.circuitOpen }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp)
            .padding(bottom = 96.dp),
    ) {
        // 1. 柔和洗底主状态卡（无大标题）
        Surface(
            color = cardBg,
            shape = RoundedCornerShape(20.dp),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(modifier = Modifier.padding(20.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = statusText,
                        style = MaterialTheme.typography.headlineSmall,
                        color = cardFg,
                    )
                    Text(
                        text = if (running) formatDuration(uiState.uptimeSec) else "--:--:--",
                        style = MaterialTheme.typography.titleMedium.merge(TabularNumberStyle),
                        color = cardFg.copy(alpha = 0.85f),
                    )
                }
                Spacer(Modifier.height(10.dp))
                Text(
                    text = if (running) {
                        "↑ ${formatBytes(uiState.traffic.upBps)}/s   ↓ ${formatBytes(uiState.traffic.downBps)}/s"
                    } else {
                        vpnStatus.message ?: "点击右下角启动单通道连接"
                    },
                    style = MaterialTheme.typography.bodyMedium.merge(TabularNumberStyle),
                    color = cardFg.copy(alpha = 0.9f),
                )
            }
        }

        Spacer(Modifier.height(16.dp))

        // 2. 2 列紧凑数据卡
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .height(IntrinsicSize.Max),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Surface(
                color = MaterialTheme.colorScheme.surfaceContainerLowest,
                shape = RoundedCornerShape(20.dp),
                modifier = Modifier
                    .weight(1f)
                    .fillMaxHeight(),
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text(
                        text = "本次流量",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = "↑ ${formatBytes(uiState.traffic.upBytes)}",
                        style = MaterialTheme.typography.titleMedium.merge(TabularNumberStyle),
                    )
                    Text(
                        text = "↓ ${formatBytes(uiState.traffic.downBytes)}",
                        style = MaterialTheme.typography.titleMedium.merge(TabularNumberStyle),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            Surface(
                color = MaterialTheme.colorScheme.surfaceContainerLowest,
                shape = RoundedCornerShape(20.dp),
                modifier = Modifier
                    .weight(1f)
                    .fillMaxHeight()
                    .clip(RoundedCornerShape(20.dp))
                    .clickable(onClick = onNavigateDiagnosticsConn),
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.SpaceBetween,
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = "活跃连接",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Icon(
                            imageVector = Icons.AutoMirrored.Outlined.KeyboardArrowRight,
                            contentDescription = null,
                            tint = sem.inkSubtle,
                            modifier = Modifier.size(16.dp),
                        )
                    }
                    Spacer(Modifier.height(10.dp))
                    Text(
                        text = uiState.traffic.activeConnections.toString(),
                        fontSize = 22.sp,
                        fontWeight = FontWeight.SemiBold,
                        style = TabularNumberStyle,
                    )
                }
            }
        }

        Spacer(Modifier.height(16.dp))

        // 3. 分流方案单行分组卡
        SectionGroupCard {
            ListItem(
                headlineContent = { Text("分流方案", fontWeight = FontWeight.Medium) },
                supportingContent = { Text(profileLabel(uiState.activeProfile)) },
                trailingContent = {
                    Icon(
                        imageVector = Icons.AutoMirrored.Outlined.KeyboardArrowRight,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                },
                modifier = Modifier.clickable { showProfileSheet = true },
                colors = ListItemDefaults.colors(containerColor = Color.Transparent),
            )
        }

        // 4. 按需异常/状态提示条
        if (openCircuitCount > 0) {
            Spacer(Modifier.height(12.dp))
            Surface(
                color = sem.warningWash,
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(16.dp))
                    .clickable(onClick = onNavigateEgress),
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(
                        Icons.Outlined.WarningAmber,
                        contentDescription = null,
                        tint = sem.warningText,
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(Modifier.width(10.dp))
                    Text(
                        text = "$openCircuitCount 个代理节点暂时不可用，已自动切换备用",
                        color = sem.warningText,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.weight(1f),
                    )
                }
            }
        }

        Spacer(Modifier.height(20.dp))

        // 5. 虚拟网络 2 列紧凑快捷卡
        val onlineNetCount = uiState.networks.count { it.state == "up" || it.state == "ready" }
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 4.dp)
                .padding(bottom = 8.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = "虚拟网络",
                style = MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.Medium),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (uiState.networks.isNotEmpty()) {
                Text(
                    text = "$onlineNetCount / ${uiState.networks.size} 在线",
                    style = MaterialTheme.typography.bodySmall.merge(TabularNumberStyle),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        if (uiState.networks.isEmpty()) {
            SectionGroupCard {
                Text(
                    text = "暂未加入虚拟网络，可在「连接」页扫码或创建",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(20.dp),
                )
            }
        } else {
            val rows = uiState.networks.chunked(2)
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                for (pair in rows) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        for (net in pair) {
                            val isUp = net.state == "up" || net.state == "ready"
                            Surface(
                                color = MaterialTheme.colorScheme.surfaceContainerLowest,
                                shape = RoundedCornerShape(20.dp),
                                modifier = Modifier
                                    .weight(1f)
                                    .clip(RoundedCornerShape(20.dp))
                                    .clickable { onOpenNetworkDetail(net.name) },
                            ) {
                                Column(
                                    modifier = Modifier.padding(start = 16.dp, end = 12.dp, top = 14.dp, bottom = 14.dp),
                                    verticalArrangement = Arrangement.spacedBy(12.dp),
                                ) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically,
                                    ) {
                                        Text(
                                            text = net.name,
                                            fontSize = 15.sp,
                                            fontWeight = FontWeight.SemiBold,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                            modifier = Modifier.weight(1f),
                                        )
                                        Spacer(Modifier.width(6.dp))
                                        GboxSwitch(
                                            checked = isUp,
                                            onCheckedChange = { onToggleNetwork(net.name, it) },
                                        )
                                    }
                                    val statusLabel = when {
                                        net.state == "up" -> "${net.peersTotal} 台在线"
                                        net.state == "ready" -> "已启用"
                                        else -> "已暂停"
                                    }
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                                    ) {
                                        Box(
                                            modifier = Modifier
                                                .size(7.dp)
                                                .clip(CircleShape)
                                                .alpha(if (isUp) 1f else 0.45f)
                                                .background(if (isUp) sem.successText else sem.inkSubtle),
                                        )
                                        Text(
                                            text = statusLabel,
                                            fontSize = 12.sp,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            style = TabularNumberStyle,
                                        )
                                    }
                                }
                            }
                        }
                        if (pair.size == 1) {
                            Spacer(Modifier.weight(1f))
                        }
                    }
                }
            }
        }
    }

    if (showProfileSheet) {
        ProfileManagerSheet(
            uiState = uiState,
            onMutate = onMutateProfile,
            onDismiss = { showProfileSheet = false },
        )
    }
}

@Composable
fun ProfileManagerSheet(
    uiState: GboxUiState,
    onMutate: (String, kotlinx.serialization.json.JsonObject) -> Unit,
    onDismiss: () -> Unit,
) {
    val sem = LocalGboxSemantic.current
    var showCreate by remember { mutableStateOf(false) }
    var newName by remember { mutableStateOf("") }
    var newTemplate by remember { mutableStateOf("default") }

    StickyModalSheet(
        title = "分流方案",
        onDismiss = onDismiss,
        footer = {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                OutlinedButton(
                    onClick = { onMutate("reset", buildJsonObject {}) },
                    shape = CircleShape,
                ) {
                    Text("恢复默认")
                }
                Button(
                    onClick = { showCreate = true },
                    shape = CircleShape,
                ) {
                    Text("+ 新建方案")
                }
            }
        },
    ) {
        SectionGroupCard {
            uiState.profiles.forEachIndexed { idx, prof ->
                ListItem(
                    headlineContent = { Text(profileLabel(prof.name), fontWeight = FontWeight.Medium) },
                    supportingContent = { Text("${prof.rulesCount} 条规则") },
                    trailingContent = {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            if (prof.active) {
                                Icon(Icons.Outlined.Check, contentDescription = null, tint = sem.primaryText)
                            } else if (uiState.profiles.size > 1) {
                                TextButton(onClick = {
                                    onMutate("remove", buildJsonObject { put("name", prof.name) })
                                }) {
                                    Text("删除", color = sem.errorText)
                                }
                            }
                        }
                    },
                    modifier = Modifier.clickable {
                        onMutate("use", buildJsonObject { put("name", prof.name) })
                        onDismiss()
                    },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                )
                if (idx != uiState.profiles.lastIndex) SubtleDivider()
            }
        }
    }

    if (showCreate) {
        StickyModalSheet(
            title = "新建方案",
            onDismiss = { showCreate = false },
            footer = {
                GboxSheetButtons(
                    confirmText = "创建",
                    confirmEnabled = newName.isNotBlank(),
                    onCancel = { showCreate = false },
                    onConfirm = {
                        onMutate(
                            "add",
                            buildJsonObject {
                                put("name", newName.trim())
                                put("template", newTemplate)
                            },
                        )
                        newName = ""
                        showCreate = false
                    },
                )
            },
        ) {
            GboxFilledInput(
                value = newName,
                onValueChange = { newName = it },
                placeholder = "方案名称",
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(14.dp))
            Text("初始模板", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Spacer(Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf("blank" to "空白", "default" to "默认", "direct" to "仅直连", "global" to "全局").forEach { (id, label) ->
                    val selected = newTemplate == id
                    Surface(
                        color = if (selected) sem.primaryWash else MaterialTheme.colorScheme.surfaceContainerHigh,
                        shape = CircleShape,
                        modifier = Modifier
                            .clip(CircleShape)
                            .clickable { newTemplate = id },
                    ) {
                        Text(
                            text = label,
                            color = if (selected) sem.primaryText else MaterialTheme.colorScheme.onSurface,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                        )
                    }
                }
            }
        }
    }
}

fun profileLabel(name: String): String = when (name) {
    "default" -> "默认"
    "direct" -> "仅直连"
    "global" -> "全局代理"
    else -> name
}

@Composable
fun OverviewPrimaryFab(
    running: Boolean,
    onToggle: () -> Unit,
) {
    val sem = LocalGboxSemantic.current
    ExtendedFloatingActionButton(
        onClick = onToggle,
        shape = RoundedCornerShape(16.dp),
        containerColor = if (running) sem.primaryWash else MaterialTheme.colorScheme.primary,
        contentColor = if (running) sem.primaryText else MaterialTheme.colorScheme.onPrimary,
        elevation = FloatingActionButtonDefaults.elevation(defaultElevation = 4.dp),
        icon = {
            Icon(
                imageVector = if (running) Icons.Outlined.Stop else Icons.Outlined.PlayArrow,
                contentDescription = null,
            )
        },
        text = { Text(if (running) "停止" else "启动", fontWeight = FontWeight.SemiBold) },
    )
}
