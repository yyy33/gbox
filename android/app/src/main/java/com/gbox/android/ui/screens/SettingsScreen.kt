package com.gbox.android.ui.screens

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.PowerManager
import android.provider.Settings
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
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
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.gbox.android.BuildConfig
import com.gbox.android.data.GboxUiState
import com.gbox.android.data.arrayOrEmpty
import com.gbox.android.data.asStringOrNull
import com.gbox.android.data.boolOrNull
import com.gbox.android.data.intOrNull
import com.gbox.android.data.objOrEmpty
import com.gbox.android.data.objOrNull
import com.gbox.android.data.strOrNull
import com.gbox.android.storage.ThemeMode
import com.gbox.android.ui.components.GboxActionPill
import com.gbox.android.ui.components.GboxFilledInput
import com.gbox.android.ui.components.GboxSheetButtons
import com.gbox.android.ui.components.GboxSwitch
import com.gbox.android.ui.components.PillTone
import com.gbox.android.ui.components.QrCodeImage
import com.gbox.android.ui.components.SectionGroupCard
import com.gbox.android.ui.components.StickyModalSheet
import com.gbox.android.ui.components.SubtleDivider
import com.gbox.android.ui.components.TonalSegmentedTabs
import com.gbox.android.ui.theme.LocalGboxSemantic
import com.gbox.android.ui.theme.TabularNumberStyle
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(
    uiState: GboxUiState,
    themeMode: ThemeMode,
    autoStartEnabled: Boolean,
    keepAliveReachable: Boolean,
    openDnsSheetInitially: Boolean,
    onThemeChange: (ThemeMode) -> Unit,
    onAutoStartChange: (Boolean) -> Unit,
    onKeepAliveChange: (Boolean) -> Unit,
    onSaveConfig: ((JsonObject) -> JsonObject) -> Unit,
    onApplyRawToml: (String) -> Unit,
    onBack: () -> Unit,
) {
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    val sem = LocalGboxSemantic.current

    val devObj = uiState.configJson.objOrNull("device")
    val deviceName = devObj.strOrNull("name") ?: uiState.activeTargetDisplayName
    val logLevel = devObj.strOrNull("log_level") ?: "info"
    val mtu = uiState.configJson.objOrNull("tun").intOrNull("mtu") ?: 1380
    val ctrlObj = uiState.configJson.objOrNull("control")
    val ctrlEnabled = ctrlObj.boolOrNull("enabled") != false
    val adminPeers = ctrlObj.arrayOrEmpty("admin_peers").mapNotNull { it.asStringOrNull() }
    val rollbackSec = ctrlObj.intOrNull("rollback_timeout_sec") ?: 30

    val dnsObj = uiState.configJson.objOrNull("dns")
    val upstreams = dnsObj.objOrNull("direct").arrayOrEmpty("upstreams")
        .mapNotNull { it.asStringOrNull() }
        .ifEmpty { listOf("https://dns.alidns.com/dns-query", "udp://223.5.5.5:53") }
    val hijack = dnsObj.boolOrNull("hijack_tun_53") != false

    var showRenameSheet by remember { mutableStateOf(false) }
    var showMtuSheet by remember { mutableStateOf(false) }
    var showDnsSheet by remember(openDnsSheetInitially) { mutableStateOf(openDnsSheetInitially) }
    var showPubQrSheet by remember { mutableStateOf(false) }
    var showAdminSheet by remember { mutableStateOf(false) }
    var showRollbackSheet by remember { mutableStateOf(false) }
    var advancedExpanded by remember { mutableStateOf(false) }
    var showP2pSheet by remember { mutableStateOf(false) }
    var showRawConfigSheet by remember { mutableStateOf(false) }
    var showAboutSheet by remember { mutableStateOf(false) }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                title = { Text("设置", style = MaterialTheme.typography.titleLarge) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = "返回")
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
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp)
                .padding(bottom = 32.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            // 1. 设备与外观
            Column {
                Text(
                    text = "设备与外观",
                    style = MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.Medium),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(start = 4.dp, bottom = 8.dp),
                )
                SectionGroupCard {
                    ListItem(
                        headlineContent = { Text("设备名称", fontWeight = FontWeight.Medium) },
                        supportingContent = { Text(deviceName) },
                        trailingContent = {
                            GboxActionPill(text = "修改", tone = PillTone.NEUTRAL, onClick = { showRenameSheet = true })
                        },
                        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                    )
                    SubtleDivider()
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 12.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text("外观主题", style = MaterialTheme.typography.titleMedium)
                            Text(
                                text = themeMode.label,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        Spacer(Modifier.height(10.dp))
                        val modes = ThemeMode.entries
                        TonalSegmentedTabs(
                            options = modes.map { it.label },
                            selectedIndex = modes.indexOf(themeMode).coerceAtLeast(0),
                            onSelect = { idx -> onThemeChange(modes[idx]) },
                        )
                    }
                }
            }

            // 2. 网络与连接
            Column {
                Text(
                    text = "网络与连接",
                    style = MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.Medium),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(start = 4.dp, bottom = 8.dp),
                )
                SectionGroupCard {
                    ListItem(
                        headlineContent = { Text("虚拟网卡 MTU", fontWeight = FontWeight.Medium) },
                        supportingContent = { Text(mtu.toString(), style = TabularNumberStyle) },
                        trailingContent = {
                            GboxActionPill(text = "调整", tone = PillTone.NEUTRAL, onClick = { showMtuSheet = true })
                        },
                        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                    )
                    SubtleDivider()
                    ListItem(
                        headlineContent = { Text("域名解析与防泄漏", fontWeight = FontWeight.Medium) },
                        supportingContent = {
                            Text(
                                upstreams.firstOrNull().orEmpty(),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        },
                        trailingContent = {
                            GboxActionPill(
                                text = if (hijack) "防泄漏已开" else "防泄漏已关",
                                tone = if (hijack) PillTone.SUCCESS_WASH else PillTone.NEUTRAL,
                                onClick = { showDnsSheet = true },
                            )
                        },
                        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                    )
                    if (!uiState.isRemote) {
                        SubtleDivider()
                        ListItem(
                            headlineContent = { Text("后台保持可达", fontWeight = FontWeight.Medium) },
                            supportingContent = { Text("锁屏后维持轻量心跳，便于其他设备随时连入") },
                            trailingContent = {
                                GboxSwitch(
                                    checked = keepAliveReachable,
                                    onCheckedChange = { enabled ->
                                        onKeepAliveChange(enabled)
                                        if (enabled) requestIgnoreBatteryOptimizations(context)
                                    },
                                )
                            },
                            colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                        )
                        SubtleDivider()
                        ListItem(
                            headlineContent = { Text("开机自启", fontWeight = FontWeight.Medium) },
                            supportingContent = { Text("设备重启后自动启动（支持锁屏前自启与系统始终开启 VPN）") },
                            trailingContent = {
                                GboxSwitch(checked = autoStartEnabled, onCheckedChange = onAutoStartChange)
                            },
                            colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                        )
                    }
                }
            }

            // 3. 远程管理
            Column {
                Text(
                    text = "远程管理",
                    style = MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.Medium),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(start = 4.dp, bottom = 8.dp),
                )
                SectionGroupCard {
                    ListItem(
                        headlineContent = { Text("允许远程管理本机", fontWeight = FontWeight.Medium) },
                        supportingContent = {
                            Text(if (ctrlEnabled) "已开启 · 仅白名单设备可连接" else "已关闭")
                        },
                        trailingContent = {
                            GboxSwitch(
                                checked = ctrlEnabled,
                                onCheckedChange = { enabled ->
                                    onSaveConfig { cfg ->
                                        val c = cfg.objOrEmpty("control")
                                        JsonObject(cfg + ("control" to JsonObject(c + ("enabled" to JsonPrimitive(enabled)))))
                                    }
                                },
                            )
                        },
                        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                    )
                    SubtleDivider()
                    ListItem(
                        headlineContent = { Text("本机身份公钥", fontWeight = FontWeight.Medium) },
                        supportingContent = {
                            val raw = uiState.localNodePub
                            val masked = if (raw.length > 16) "${raw.take(8)}…${raw.takeLast(6)}" else raw.ifBlank { "未生成" }
                            Text(
                                masked,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                style = MaterialTheme.typography.bodySmall.merge(TabularNumberStyle),
                            )
                        },
                        trailingContent = {
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                GboxActionPill(
                                    text = "复制",
                                    tone = PillTone.PRIMARY_WASH,
                                    onClick = { clipboard.setText(AnnotatedString(uiState.localNodePub)) },
                                )
                                GboxActionPill(
                                    text = "二维码",
                                    tone = PillTone.NEUTRAL,
                                    onClick = { showPubQrSheet = true },
                                )
                            }
                        },
                        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                    )
                    SubtleDivider()
                    ListItem(
                        headlineContent = { Text("已授权的管理员设备", fontWeight = FontWeight.Medium) },
                        supportingContent = {
                            Text(
                                if (adminPeers.isEmpty()) "仅允许当前设备管理" else "当前已授权 ${adminPeers.size} 台设备",
                                style = TabularNumberStyle,
                            )
                        },
                        trailingContent = {
                            GboxActionPill(text = "管理", tone = PillTone.NEUTRAL, onClick = { showAdminSheet = true })
                        },
                        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                    )
                    SubtleDivider()
                    ListItem(
                        headlineContent = { Text("防变砖自动回滚时长", fontWeight = FontWeight.Medium) },
                        supportingContent = { Text("${rollbackSec}s", style = TabularNumberStyle) },
                        trailingContent = {
                            GboxActionPill(text = "调整", tone = PillTone.NEUTRAL, onClick = { showRollbackSheet = true })
                        },
                        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                    )
                }
            }

            // 4. 其他 / 高级
            Column {
                Text(
                    text = "其他",
                    style = MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.Medium),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(start = 4.dp, bottom = 8.dp),
                )
                SectionGroupCard {
                    ListItem(
                        headlineContent = { Text("高级", fontWeight = FontWeight.Medium) },
                        supportingContent = { Text("配置文件导入导出与版本信息") },
                        trailingContent = {
                            GboxActionPill(
                                text = if (advancedExpanded) "收起" else "展开",
                                tone = PillTone.NEUTRAL,
                                onClick = { advancedExpanded = !advancedExpanded },
                            )
                        },
                        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                    )
                    if (advancedExpanded) {
                        SubtleDivider()
                        ListItem(
                            headlineContent = {
                                Text(
                                    "内核转发加速",
                                    modifier = Modifier.alpha(if (uiState.isRemote) 1f else 0.55f),
                                )
                            },
                            supportingContent = {
                                Text(if (uiState.isRemote) "由内核直接转发符合条件的直连与拦截流量" else "需要 Root 权限")
                            },
                            trailingContent = {
                                GboxSwitch(checked = false, enabled = false, onCheckedChange = {})
                            },
                            colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                        )
                        SubtleDivider()
                        ListItem(
                            headlineContent = { Text("直连穿透与端口") },
                            trailingContent = {
                                GboxActionPill(text = "配置", tone = PillTone.NEUTRAL, onClick = { showP2pSheet = true })
                            },
                            colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                        )
                        SubtleDivider()
                        ListItem(
                            headlineContent = { Text("日志级别") },
                            trailingContent = {
                                val levelText = when (logLevel) {
                                    "error" -> "错误"
                                    "warn" -> "警告"
                                    "debug", "trace" -> "调试"
                                    else -> "常规"
                                }
                                GboxActionPill(
                                    text = levelText,
                                    tone = PillTone.PRIMARY_WASH,
                                    onClick = {
                                        val next = when (logLevel) {
                                            "error" -> "warn"
                                            "warn" -> "info"
                                            "info" -> "debug"
                                            else -> "error"
                                        }
                                        onSaveConfig { cfg ->
                                            val d = cfg.objOrEmpty("device")
                                            JsonObject(cfg + ("device" to JsonObject(d + ("log_level" to JsonPrimitive(next)))))
                                        }
                                    },
                                )
                            },
                            colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                        )
                        SubtleDivider()
                        ListItem(
                            headlineContent = { Text("配置文件导入 / 导出") },
                            trailingContent = {
                                GboxActionPill(text = "查看", tone = PillTone.NEUTRAL, onClick = { showRawConfigSheet = true })
                            },
                            colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                        )
                        SubtleDivider()
                        ListItem(
                            headlineContent = { Text("关于 Gbox") },
                            supportingContent = { Text("v${BuildConfig.VERSION_NAME}", style = TabularNumberStyle) },
                            trailingContent = {
                                GboxActionPill(text = "详情", tone = PillTone.NEUTRAL, onClick = { showAboutSheet = true })
                            },
                            colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                        )
                    }
                }
            }
        }
    }

    if (showRenameSheet) {
        var nameInput by remember(deviceName) { mutableStateOf(deviceName) }
        StickyModalSheet(
            title = "修改设备名称",
            onDismiss = { showRenameSheet = false },
            footer = {
                GboxSheetButtons(
                    confirmText = "保存",
                    confirmEnabled = nameInput.isNotBlank(),
                    onCancel = { showRenameSheet = false },
                    onConfirm = {
                        onSaveConfig { cfg ->
                            val d = cfg.objOrEmpty("device")
                            JsonObject(cfg + ("device" to JsonObject(d + ("name" to JsonPrimitive(nameInput.trim())))))
                        }
                        showRenameSheet = false
                    },
                )
            },
        ) {
            GboxFilledInput(
                value = nameInput,
                onValueChange = { nameInput = it },
                placeholder = "设备名称",
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }

    if (showMtuSheet) {
        var mtuInput by remember(mtu) { mutableStateOf(mtu.toString()) }
        StickyModalSheet(
            title = "虚拟网卡 MTU",
            onDismiss = { showMtuSheet = false },
            footer = {
                GboxSheetButtons(
                    confirmText = "保存",
                    onCancel = { showMtuSheet = false },
                    onConfirm = {
                        val parsed = mtuInput.toIntOrNull()?.coerceIn(1280, 1500) ?: 1380
                        onSaveConfig { cfg ->
                            val t = cfg.objOrEmpty("tun")
                            JsonObject(cfg + ("tun" to JsonObject(t + ("mtu" to JsonPrimitive(parsed)))))
                        }
                        showMtuSheet = false
                    },
                )
            },
        ) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf(1280, 1380, 1420).forEach { preset ->
                    Surface(
                        color = if (mtuInput == preset.toString()) sem.primaryWash else MaterialTheme.colorScheme.surfaceContainerHigh,
                        shape = CircleShape,
                        modifier = Modifier.clip(CircleShape).clickable { mtuInput = preset.toString() },
                    ) {
                        Text(
                            text = preset.toString(),
                            color = if (mtuInput == preset.toString()) sem.primaryText else MaterialTheme.colorScheme.onSurface,
                            style = TabularNumberStyle,
                            modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
                        )
                    }
                }
            }
            Spacer(Modifier.height(12.dp))
            GboxFilledInput(
                value = mtuInput,
                onValueChange = { mtuInput = it },
                placeholder = "自定义 MTU (1280–1500)",
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }

    if (showDnsSheet) {
        val fakeEnabled = dnsObj.objOrNull("fakeip").boolOrNull("enabled") != false
        val sniffTls = dnsObj.objOrNull("sniffing").boolOrNull("tls") != false

        var upsText by remember(upstreams) { mutableStateOf(upstreams.joinToString("\n")) }
        var hijackState by remember(hijack) { mutableStateOf(hijack) }
        var fakeState by remember(fakeEnabled) { mutableStateOf(fakeEnabled) }
        var sniffState by remember(sniffTls) { mutableStateOf(sniffTls) }

        StickyModalSheet(
            title = "域名解析与防泄漏",
            onDismiss = { showDnsSheet = false },
            footer = {
                GboxSheetButtons(
                    confirmText = "保存",
                    onCancel = { showDnsSheet = false },
                    onConfirm = {
                        val nextUps = upsText.lines().map { it.trim() }.filter { it.isNotEmpty() }
                        onSaveConfig { cfg ->
                            val d = cfg.objOrEmpty("dns")
                            val dir = d.objOrEmpty("direct")
                            val fk = d.objOrEmpty("fakeip")
                            val sn = d.objOrEmpty("sniffing")
                            val nextDns = JsonObject(
                                d + ("hijack_tun_53" to JsonPrimitive(hijackState)) +
                                    ("direct" to JsonObject(dir + ("upstreams" to buildJsonArray { nextUps.forEach { add(JsonPrimitive(it)) } }))) +
                                    ("fakeip" to JsonObject(fk + ("enabled" to JsonPrimitive(fakeState)))) +
                                    ("sniffing" to JsonObject(sn + ("tls" to JsonPrimitive(sniffState)) + ("http" to JsonPrimitive(sniffState)))),
                            )
                            JsonObject(cfg + ("dns" to nextDns))
                        }
                        showDnsSheet = false
                    },
                )
            },
        ) {
            Text(
                text = "直连加密 DNS 上游（每行一个）",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(bottom = 6.dp),
            )
            GboxFilledInput(
                value = upsText,
                onValueChange = { upsText = it },
                placeholder = "https://dns.alidns.com/dns-query",
                singleLine = false,
                minLines = 2,
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(10.dp))
            SectionGroupCard {
                ListItem(
                    headlineContent = { Text("防泄漏 DNS 劫持") },
                    trailingContent = { GboxSwitch(checked = hijackState, onCheckedChange = { hijackState = it }) },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                )
                SubtleDivider()
                ListItem(
                    headlineContent = { Text("智能域名解析") },
                    trailingContent = { GboxSwitch(checked = fakeState, onCheckedChange = { fakeState = it }) },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                )
                SubtleDivider()
                ListItem(
                    headlineContent = { Text("域名识别（TLS / HTTP）") },
                    trailingContent = { GboxSwitch(checked = sniffState, onCheckedChange = { sniffState = it }) },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                )
            }
        }
    }

    if (showPubQrSheet) {
        StickyModalSheet(
            title = "本机身份公钥",
            onDismiss = { showPubQrSheet = false },
            footer = {
                GboxSheetButtons(
                    cancelText = "关闭",
                    confirmText = "复制公钥",
                    onCancel = { showPubQrSheet = false },
                    onConfirm = {
                        clipboard.setText(AnnotatedString(uiState.localNodePub))
                        showPubQrSheet = false
                    },
                )
            },
        ) {
            Column(modifier = Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) {
                QrCodeImage(content = uiState.localNodePub, sizeDp = 200)
                Spacer(Modifier.height(12.dp))
                Text(
                    text = uiState.localNodePub,
                    style = MaterialTheme.typography.bodySmall.copy(fontSize = 11.5.sp).merge(TabularNumberStyle),
                    maxLines = 1,
                )
            }
        }
    }

    if (showAdminSheet) {
        var manualKey by remember { mutableStateOf("") }
        val knownPeers = uiState.peersByNetwork.entries.flatMap { (net, list) ->
            list.map { p -> Triple(p.name.ifBlank { p.virtualIpv4 }, "$net · ${p.virtualIpv4}", p.nodePub) }
        }.filter { it.third !in adminPeers && it.third != uiState.localNodePub }

        StickyModalSheet(title = "已授权的管理员设备", onDismiss = { showAdminSheet = false }) {
            Text("已授权", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Spacer(Modifier.height(6.dp))
            SectionGroupCard {
                if (adminPeers.isEmpty()) {
                    Text(
                        text = "仅允许当前设备自身管理",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(16.dp),
                    )
                } else {
                    adminPeers.forEachIndexed { idx, pub ->
                        ListItem(
                            headlineContent = { Text(pub, maxLines = 1, overflow = TextOverflow.Ellipsis, style = TabularNumberStyle) },
                            trailingContent = {
                                GboxActionPill(
                                    text = "移除",
                                    tone = PillTone.DANGER_WASH,
                                    onClick = {
                                        onSaveConfig { cfg ->
                                            val c = cfg.objOrEmpty("control")
                                            val next = adminPeers.filterNot { it == pub }
                                            JsonObject(cfg + ("control" to JsonObject(c + ("admin_peers" to buildJsonArray { next.forEach { add(JsonPrimitive(it)) } }))))
                                        }
                                    },
                                )
                            },
                            colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                        )
                        if (idx != adminPeers.lastIndex) SubtleDivider()
                    }
                }
            }

            if (knownPeers.isNotEmpty()) {
                Spacer(Modifier.height(14.dp))
                Text("从虚拟网络添加", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.height(6.dp))
                SectionGroupCard {
                    knownPeers.forEachIndexed { idx, (name, sub, pub) ->
                        ListItem(
                            headlineContent = { Text(name) },
                            supportingContent = { Text(sub, style = TabularNumberStyle) },
                            trailingContent = {
                                GboxActionPill(
                                    text = "授权",
                                    tone = PillTone.PRIMARY_WASH,
                                    onClick = {
                                        onSaveConfig { cfg ->
                                            val c = cfg.objOrEmpty("control")
                                            val next = (adminPeers + pub).distinct()
                                            JsonObject(cfg + ("control" to JsonObject(c + ("admin_peers" to buildJsonArray { next.forEach { add(JsonPrimitive(it)) } }))))
                                        }
                                    },
                                )
                            },
                            colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                        )
                        if (idx != knownPeers.lastIndex) SubtleDivider()
                    }
                }
            }

            Spacer(Modifier.height(14.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                GboxFilledInput(
                    value = manualKey,
                    onValueChange = { manualKey = it },
                    placeholder = "+ 手动添加公钥",
                    modifier = Modifier.weight(1f),
                )
                Spacer(Modifier.width(8.dp))
                GboxActionPill(
                    text = "添加",
                    tone = PillTone.PRIMARY_SOLID,
                    enabled = manualKey.isNotBlank(),
                    onClick = {
                        val k = manualKey.trim()
                        onSaveConfig { cfg ->
                            val c = cfg.objOrEmpty("control")
                            val next = (adminPeers + k).distinct()
                            JsonObject(cfg + ("control" to JsonObject(c + ("admin_peers" to buildJsonArray { next.forEach { add(JsonPrimitive(it)) } }))))
                        }
                        manualKey = ""
                    },
                )
            }
        }
    }

    if (showRollbackSheet) {
        var secInput by remember(rollbackSec) { mutableStateOf(rollbackSec.toString()) }
        StickyModalSheet(
            title = "防变砖自动回滚时长",
            onDismiss = { showRollbackSheet = false },
            footer = {
                GboxSheetButtons(
                    confirmText = "保存",
                    onCancel = { showRollbackSheet = false },
                    onConfirm = {
                        val parsed = secInput.toIntOrNull()?.coerceIn(5, 600) ?: 30
                        onSaveConfig { cfg ->
                            val c = cfg.objOrEmpty("control")
                            JsonObject(cfg + ("control" to JsonObject(c + ("rollback_timeout_sec" to JsonPrimitive(parsed)))))
                        }
                        showRollbackSheet = false
                    },
                )
            },
        ) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf(15, 30, 60, 120).forEach { p ->
                    Surface(
                        color = if (secInput == p.toString()) sem.primaryWash else MaterialTheme.colorScheme.surfaceContainerHigh,
                        shape = CircleShape,
                        modifier = Modifier.clip(CircleShape).clickable { secInput = p.toString() },
                    ) {
                        Text(
                            text = "${p}s",
                            color = if (secInput == p.toString()) sem.primaryText else MaterialTheme.colorScheme.onSurface,
                            style = TabularNumberStyle,
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                        )
                    }
                }
            }
            Spacer(Modifier.height(12.dp))
            GboxFilledInput(
                value = secInput,
                onValueChange = { secInput = it },
                placeholder = "自定义秒数 (5–600)",
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }

    if (showP2pSheet) {
        val p2pObj = uiState.configJson.objOrNull("p2p")
        val listenAddrs = p2pObj.arrayOrEmpty("tunnel_addr").mapNotNull { it.asStringOrNull() }
            .ifEmpty { listOf("0.0.0.0:29873") }
        val stuns = p2pObj.arrayOrEmpty("udp_stun").mapNotNull { it.asStringOrNull() }
        var addrInput by remember(listenAddrs) { mutableStateOf(listenAddrs.joinToString(", ")) }
        var stunInput by remember(stuns) { mutableStateOf(stuns.joinToString("\n")) }

        StickyModalSheet(
            title = "直连穿透与端口",
            onDismiss = { showP2pSheet = false },
            footer = {
                GboxSheetButtons(
                    confirmText = "保存",
                    onCancel = { showP2pSheet = false },
                    onConfirm = {
                        val addrs = addrInput.split(',').map { it.trim() }.filter { it.isNotEmpty() }
                        val stunList = stunInput.lines().map { it.trim() }.filter { it.isNotEmpty() }
                        onSaveConfig { cfg ->
                            val p = cfg.objOrEmpty("p2p")
                            val nextP = JsonObject(
                                p + ("tunnel_addr" to buildJsonArray { addrs.forEach { add(JsonPrimitive(it)) } }) +
                                    ("udp_stun" to buildJsonArray { stunList.forEach { add(JsonPrimitive(it)) } }),
                            )
                            JsonObject(cfg + ("p2p" to nextP))
                        }
                        showP2pSheet = false
                    },
                )
            },
        ) {
            Text("隧道监听端点", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(bottom = 6.dp))
            GboxFilledInput(
                value = addrInput,
                onValueChange = { addrInput = it },
                placeholder = "0.0.0.0:29873",
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(10.dp))
            Text("STUN 服务器（每行一个）", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(bottom = 6.dp))
            GboxFilledInput(
                value = stunInput,
                onValueChange = { stunInput = it },
                placeholder = "stun.miwifi.com:3478",
                singleLine = false,
                minLines = 2,
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }

    if (showRawConfigSheet) {
        var editorText by remember(uiState.rawToml) { mutableStateOf(uiState.rawToml) }
        StickyModalSheet(
            title = "配置文件导入 / 导出",
            onDismiss = { showRawConfigSheet = false },
            footer = {
                GboxSheetButtons(
                    cancelText = "复制全文",
                    confirmText = "校验并应用",
                    confirmEnabled = editorText.isNotBlank(),
                    onCancel = { clipboard.setText(AnnotatedString(editorText)) },
                    onConfirm = {
                        onApplyRawToml(editorText)
                        showRawConfigSheet = false
                    },
                )
            },
        ) {
            GboxFilledInput(
                value = editorText,
                onValueChange = { editorText = it },
                placeholder = "# gbox.toml",
                singleLine = false,
                minLines = 10,
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }

    if (showAboutSheet) {
        StickyModalSheet(title = "关于 Gbox", onDismiss = { showAboutSheet = false }) {
            Text("版本：v${BuildConfig.VERSION_NAME} (Android 12+ 单通道平台)", style = MaterialTheme.typography.bodyMedium)
            Spacer(Modifier.height(8.dp))
            Text(
                "已启用能力：${uiState.capabilities.ifEmpty { setOf("l3_mesh", "proxy-ss", "proxy-vless", "proxy-trojan", "proxy-hy2") }.joinToString(", ")}",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

private fun requestIgnoreBatteryOptimizations(context: Context) {
    val pm = context.getSystemService(PowerManager::class.java) ?: return
    if (pm.isIgnoringBatteryOptimizations(context.packageName)) return
    val intent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
        data = Uri.parse("package:${context.packageName}")
        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    }
    runCatching { context.startActivity(intent) }
}
