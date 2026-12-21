package com.gbox.android.ui.components

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Check
import androidx.compose.material.icons.outlined.KeyboardArrowDown
import androidx.compose.material.icons.outlined.Router
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Smartphone
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.graphics.drawable.toBitmap
import com.gbox.android.data.DeviceTarget
import com.gbox.android.data.GboxUiState
import com.gbox.android.data.InstalledAppInfo
import com.gbox.android.data.RollbackInfo
import com.gbox.android.ui.theme.LocalGboxSemantic
import com.gbox.android.ui.theme.TabularNumberStyle

@Composable
fun GboxTopBar(
    uiState: GboxUiState,
    onOpenDeviceSwitcher: () -> Unit,
    onOpenSettings: () -> Unit,
) {
    val sem = LocalGboxSemantic.current
    val isRemote = uiState.isRemote
    val pillBg = if (isRemote) sem.warningWash else MaterialTheme.colorScheme.surfaceContainerHigh
    val pillFg = if (isRemote) sem.warningText else MaterialTheme.colorScheme.onSurface

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .height(60.dp)
            .padding(start = 16.dp, end = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Surface(
            color = pillBg,
            shape = CircleShape,
            modifier = Modifier
                .defaultMinSize(minHeight = 42.dp)
                .clip(CircleShape)
                .clickable(onClick = onOpenDeviceSwitcher),
        ) {
            Row(
                modifier = Modifier.padding(start = 11.dp, end = 12.dp, top = 6.dp, bottom = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(
                    imageVector = if (isRemote) Icons.Outlined.Router else Icons.Outlined.Smartphone,
                    contentDescription = null,
                    tint = pillFg,
                    modifier = Modifier.size(16.dp),
                )
                Spacer(Modifier.width(6.dp))
                Text(
                    text = uiState.activeTargetDisplayName,
                    color = pillFg,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Medium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Spacer(Modifier.width(4.dp))
                Icon(
                    imageVector = Icons.Outlined.KeyboardArrowDown,
                    contentDescription = null,
                    tint = pillFg,
                    modifier = Modifier.size(16.dp),
                )
            }
        }

        IconButton(
            onClick = onOpenSettings,
            modifier = Modifier.size(48.dp),
        ) {
            Icon(
                imageVector = Icons.Outlined.Settings,
                contentDescription = "设置",
                tint = MaterialTheme.colorScheme.onSurface,
            )
        }
    }
}

@Composable
fun RollbackBanner(
    rollback: RollbackInfo,
    onConfirm: () -> Unit,
    onRollback: () -> Unit,
) {
    if (!rollback.pending) return
    val sem = LocalGboxSemantic.current
    Surface(
        color = sem.warningWash,
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 4.dp),
    ) {
        Row(
            modifier = Modifier.padding(start = 14.dp, end = 12.dp, top = 10.dp, bottom = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text(
                text = "新设置生效中 · ${rollback.remainingSec}s 后自动恢复",
                color = sem.warningText,
                fontSize = 13.sp,
                fontWeight = FontWeight.Medium,
                style = TabularNumberStyle,
                modifier = Modifier.weight(1f),
            )
            TextButton(onClick = onRollback) {
                Text("撤销", color = sem.warningText, fontWeight = FontWeight.SemiBold)
            }
            Spacer(Modifier.width(4.dp))
            Surface(
                color = sem.warningText,
                shape = CircleShape,
                modifier = Modifier
                    .clip(CircleShape)
                    .clickable(onClick = onConfirm),
            ) {
                Text(
                    text = "保留",
                    color = MaterialTheme.colorScheme.surfaceContainerLowest,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                )
            }
        }
    }
}

@Composable
fun SectionGroupCard(
    modifier: Modifier = Modifier,
    content: @Composable ColumnScope.() -> Unit,
) {
    Surface(
        color = MaterialTheme.colorScheme.surfaceContainerLowest,
        shape = RoundedCornerShape(20.dp),
        modifier = modifier.fillMaxWidth(),
    ) {
        Column(modifier = Modifier.fillMaxWidth(), content = content)
    }
}

@Composable
fun SubtleDivider() {
    HorizontalDivider(
        modifier = Modifier.padding(horizontal = 16.dp),
        thickness = 1.dp,
        color = LocalGboxSemantic.current.dividerSubtle,
    )
}

@Composable
fun SemanticWashChip(
    text: String,
    fg: Color,
    bg: Color,
) {
    Surface(color = bg, shape = CircleShape) {
        Text(
            text = text,
            color = fg,
            style = MaterialTheme.typography.labelMedium,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
        )
    }
}

/**
 * 原型对齐：无边框洗底分段胶囊轨道 + 白色悬浮选中胶囊（无勾选 ✓）。
 */
@Composable
fun TonalSegmentedTabs(
    options: List<String>,
    selectedIndex: Int,
    onSelect: (Int) -> Unit,
    modifier: Modifier = Modifier,
) {
    if (options.isEmpty()) return
    val clampedIndex = selectedIndex.coerceIn(0, options.lastIndex)
    Surface(
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
        shape = CircleShape,
        modifier = modifier.fillMaxWidth(),
    ) {
        BoxWithConstraints(
            modifier = Modifier
                .fillMaxWidth()
                .padding(4.dp)
                .height(40.dp),
        ) {
            val gap = 4.dp
            val slotWidth = (maxWidth - gap * (options.size - 1)) / options.size
            val thumbOffset by animateDpAsState(
                targetValue = (slotWidth + gap) * clampedIndex,
                animationSpec = tween(durationMillis = 220, easing = FastOutSlowInEasing),
                label = "seg_thumb",
            )
            Box(
                modifier = Modifier
                    .offset(x = thumbOffset)
                    .width(slotWidth)
                    .fillMaxHeight()
                    .shadow(elevation = 1.dp, shape = CircleShape, clip = false)
                    .clip(CircleShape)
                    .background(MaterialTheme.colorScheme.surfaceContainerLowest),
            )
            Row(
                modifier = Modifier.fillMaxWidth().fillMaxHeight(),
                horizontalArrangement = Arrangement.spacedBy(gap),
            ) {
                options.forEachIndexed { idx, label ->
                    val selected = idx == clampedIndex
                    Box(
                        contentAlignment = Alignment.Center,
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxHeight()
                            .clip(CircleShape)
                            .clickable(
                                interactionSource = remember { MutableInteractionSource() },
                                indication = null,
                                onClick = { onSelect(idx) },
                            ),
                    ) {
                        Text(
                            text = label,
                            fontSize = 13.sp,
                            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                            color = if (selected) {
                                MaterialTheme.colorScheme.onSurface
                            } else {
                                MaterialTheme.colorScheme.onSurfaceVariant
                            },
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
            }
        }
    }
}

/**
 * 原型 `.md3-input` 对齐：无外框线 `#ECEFF4` 填充输入框，聚焦高亮 2dp 钴蓝内框。
 */
@Composable
fun GboxFilledInput(
    value: String,
    onValueChange: (String) -> Unit,
    placeholder: String,
    modifier: Modifier = Modifier,
    shape: Shape = RoundedCornerShape(14.dp),
    singleLine: Boolean = true,
    minLines: Int = 1,
    minHeight: Dp = 48.dp,
    keyboardOptions: KeyboardOptions = KeyboardOptions.Default,
    trailing: (@Composable () -> Unit)? = null,
) {
    val sem = LocalGboxSemantic.current
    var focused by remember { mutableStateOf(false) }
    val borderMod = if (focused) {
        Modifier.border(2.dp, MaterialTheme.colorScheme.primary, shape)
    } else {
        Modifier
    }

    Box(
        modifier = modifier
            .defaultMinSize(minHeight = minHeight)
            .clip(shape)
            .background(MaterialTheme.colorScheme.surfaceContainerHigh)
            .then(borderMod)
            .padding(horizontal = 14.dp, vertical = 10.dp),
        contentAlignment = if (singleLine) Alignment.CenterStart else Alignment.TopStart,
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(modifier = Modifier.weight(1f)) {
                if (value.isEmpty()) {
                    Text(
                        text = placeholder,
                        fontSize = 14.sp,
                        color = sem.inkSubtle,
                        maxLines = if (singleLine) 1 else 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                BasicTextField(
                    value = value,
                    onValueChange = onValueChange,
                    singleLine = singleLine,
                    minLines = minLines,
                    keyboardOptions = keyboardOptions,
                    cursorBrush = SolidColor(MaterialTheme.colorScheme.primary),
                    textStyle = MaterialTheme.typography.bodyMedium.copy(
                        color = MaterialTheme.colorScheme.onSurface,
                        fontSize = 14.sp,
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .onFocusChanged { focused = it.isFocused },
                )
            }
            if (trailing != null) {
                Spacer(Modifier.width(6.dp))
                trailing()
            }
        }
    }
}

/**
 * 原型 `.filter-chip` 对齐：无边框洗底胶囊筛选标签（无勾选 ✓）。
 */
@Composable
fun GboxTonalFilterChip(
    selected: Boolean,
    onClick: () -> Unit,
    label: String,
    modifier: Modifier = Modifier,
) {
    val sem = LocalGboxSemantic.current
    val bg by animateColorAsState(
        targetValue = if (selected) sem.primaryWash else MaterialTheme.colorScheme.surfaceContainerHigh,
        label = "chip_bg",
    )
    val fg = if (selected) sem.primaryText else MaterialTheme.colorScheme.onSurfaceVariant

    Surface(
        color = bg,
        shape = CircleShape,
        modifier = modifier
            .defaultMinSize(minHeight = 36.dp)
            .clip(CircleShape)
            .clickable(onClick = onClick),
    ) {
        Box(
            contentAlignment = Alignment.Center,
            modifier = Modifier.padding(horizontal = 13.dp, vertical = 7.dp),
        ) {
            Text(
                text = label,
                fontSize = 12.5.sp,
                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                color = fg,
            )
        }
    }
}

/**
 * 原型 `.md3-switch` 对齐：52x32dp 无边框胶囊开关（开=钴蓝实底+白大圆点，关=高阶浅灰+灰小圆点）。
 */
@Composable
fun GboxSwitch(
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
) {
    val sem = LocalGboxSemantic.current
    val trackColor by animateColorAsState(
        targetValue = if (checked) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.surfaceContainerHigh,
        label = "switch_track",
    )
    val thumbColor by animateColorAsState(
        targetValue = if (checked) MaterialTheme.colorScheme.onPrimary else sem.inkSubtle,
        label = "switch_thumb",
    )
    val thumbSize by animateDpAsState(
        targetValue = if (checked) 24.dp else 18.dp,
        label = "switch_size",
    )
    val thumbOffset by animateDpAsState(
        targetValue = if (checked) 24.dp else 7.dp,
        label = "switch_offset",
    )

    Box(
        modifier = modifier
            .alpha(if (enabled) 1f else 0.5f)
            .width(52.dp)
            .height(32.dp)
            .clip(CircleShape)
            .background(trackColor)
            .clickable(enabled = enabled) { onCheckedChange(!checked) },
        contentAlignment = Alignment.CenterStart,
    ) {
        Box(
            modifier = Modifier
                .offset(x = thumbOffset)
                .size(thumbSize)
                .clip(CircleShape)
                .background(thumbColor),
        )
    }
}

enum class PillTone { NEUTRAL, PRIMARY_WASH, PRIMARY_SOLID, SUCCESS_WASH, DANGER_WASH }

/**
 * 原型 `.md3-btn.sm` / 行内操作小胶囊（修改 / 调整 / 更新 / 复制 / 暂停 / 排序 / + 添加）。
 */
@Composable
fun GboxActionPill(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    tone: PillTone = PillTone.NEUTRAL,
    enabled: Boolean = true,
) {
    val sem = LocalGboxSemantic.current
    val (bg, fg) = when (tone) {
        PillTone.NEUTRAL -> MaterialTheme.colorScheme.surfaceContainerHigh to MaterialTheme.colorScheme.onSurface
        PillTone.PRIMARY_WASH -> sem.primaryWash to sem.primaryText
        PillTone.PRIMARY_SOLID -> MaterialTheme.colorScheme.primary to MaterialTheme.colorScheme.onPrimary
        PillTone.SUCCESS_WASH -> sem.successWash to sem.successText
        PillTone.DANGER_WASH -> sem.errorWash to sem.errorText
    }
    Surface(
        color = bg,
        shape = CircleShape,
        modifier = modifier
            .alpha(if (enabled) 1f else 0.45f)
            .defaultMinSize(minHeight = 34.dp)
            .clip(CircleShape)
            .clickable(enabled = enabled, onClick = onClick),
    ) {
        Box(
            contentAlignment = Alignment.Center,
            modifier = Modifier.padding(horizontal = 13.dp, vertical = 7.dp),
        ) {
            Text(
                text = text,
                color = fg,
                fontSize = 12.5.sp,
                fontWeight = FontWeight.Medium,
                maxLines = 1,
            )
        }
    }
}

/**
 * 原型 `.btn-row` 对齐：弹窗底部 50/50 等宽胶囊按钮栏。
 */
@Composable
fun GboxSheetButtons(
    cancelText: String = "取消",
    confirmText: String,
    confirmEnabled: Boolean = true,
    confirmDanger: Boolean = false,
    onCancel: () -> Unit,
    onConfirm: () -> Unit,
    extraDangerText: String? = null,
    onExtraDanger: (() -> Unit)? = null,
) {
    val sem = LocalGboxSemantic.current
    val confirmBg = if (confirmDanger) sem.errorWash else MaterialTheme.colorScheme.primary
    val confirmFg = if (confirmDanger) sem.errorText else MaterialTheme.colorScheme.onPrimary

    Column(modifier = Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        if (extraDangerText != null && onExtraDanger != null) {
            Surface(
                color = sem.errorWash,
                shape = CircleShape,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(44.dp)
                    .clip(CircleShape)
                    .clickable(onClick = onExtraDanger),
            ) {
                Box(contentAlignment = Alignment.Center) {
                    Text(extraDangerText, color = sem.errorText, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                }
            }
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Surface(
                color = MaterialTheme.colorScheme.surfaceContainerHigh,
                shape = CircleShape,
                modifier = Modifier
                    .weight(1f)
                    .height(48.dp)
                    .clip(CircleShape)
                    .clickable(onClick = onCancel),
            ) {
                Box(contentAlignment = Alignment.Center) {
                    Text(
                        text = cancelText,
                        color = MaterialTheme.colorScheme.onSurface,
                        fontSize = 14.sp,
                        fontWeight = FontWeight.Medium,
                    )
                }
            }
            Surface(
                color = confirmBg,
                shape = CircleShape,
                modifier = Modifier
                    .weight(1f)
                    .height(48.dp)
                    .alpha(if (confirmEnabled) 1f else 0.45f)
                    .clip(CircleShape)
                    .clickable(enabled = confirmEnabled, onClick = onConfirm),
            ) {
                Box(contentAlignment = Alignment.Center) {
                    Text(
                        text = confirmText,
                        color = confirmFg,
                        fontSize = 14.sp,
                        fontWeight = FontWeight.Medium,
                    )
                }
            }
        }
    }
}

@Composable
fun InfoTooltipIcon(title: String, body: String) {
    var open by remember { mutableStateOf(false) }
    Surface(
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
        shape = CircleShape,
        modifier = Modifier
            .size(22.dp)
            .clip(CircleShape)
            .clickable { open = true },
    ) {
        Box(contentAlignment = Alignment.Center) {
            Text(
                text = "i",
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
    if (open) {
        AlertDialog(
            onDismissRequest = { open = false },
            title = { Text(title) },
            text = { Text(body, style = MaterialTheme.typography.bodyMedium) },
            confirmButton = {
                TextButton(onClick = { open = false }) { Text("知道了") }
            },
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun StickyModalSheet(
    title: String,
    onDismiss: () -> Unit,
    footer: (@Composable () -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit,
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
        containerColor = MaterialTheme.colorScheme.surfaceContainer,
        dragHandle = {
            Box(
                modifier = Modifier
                    .padding(top = 12.dp, bottom = 10.dp)
                    .width(36.dp)
                    .height(4.dp)
                    .clip(CircleShape)
                    .background(LocalGboxSemantic.current.inkSubtle.copy(alpha = 0.38f)),
            )
        },
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .navigationBarsPadding()
                .imePadding(),
        ) {
            Text(
                text = title,
                fontSize = 18.sp,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier.padding(horizontal = 20.dp, vertical = 4.dp),
            )
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f, fill = false)
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 20.dp, vertical = 10.dp),
                content = content,
            )
            if (footer != null) {
                SubtleDivider()
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 20.dp, vertical = 12.dp),
                ) {
                    footer()
                }
            } else {
                Spacer(Modifier.height(16.dp))
            }
        }
    }
}

@Composable
fun DeviceSwitcherSheet(
    uiState: GboxUiState,
    onSelect: (DeviceTarget) -> Unit,
    onDismiss: () -> Unit,
) {
    val sem = LocalGboxSemantic.current
    val remotePeers = remember(uiState.peersByNetwork, uiState.localNodePub) {
        uiState.peersByNetwork.entries.flatMap { (net, peers) ->
            peers
                .filter { it.nodePub != uiState.localNodePub }
                .map { p ->
                    DeviceTarget.Remote(
                        name = p.name.ifBlank { p.virtualIpv4 },
                        networkName = net,
                        virtualIp = p.virtualIpv4,
                        nodePub = p.nodePub,
                    ) to p.rttMs
                }
        }.distinctBy { it.first.nodePub }
    }

    StickyModalSheet(title = "选择操控设备", onDismiss = onDismiss) {
        SectionGroupCard {
            val localSelected = uiState.target is DeviceTarget.Local
            Surface(
                color = if (localSelected) sem.primaryWash else Color.Transparent,
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable {
                        onSelect(DeviceTarget.Local)
                        onDismiss()
                    },
            ) {
                ListItem(
                    headlineContent = { Text(uiState.localDeviceName, fontWeight = FontWeight.Medium) },
                    supportingContent = { Text("Android · 本机") },
                    trailingContent = {
                        if (localSelected) {
                            Icon(Icons.Outlined.Check, contentDescription = null, tint = sem.primaryText)
                        }
                    },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                )
            }
            remotePeers.forEach { (remote, rtt) ->
                SubtleDivider()
                val selected = (uiState.target as? DeviceTarget.Remote)?.virtualIp == remote.virtualIp
                Surface(
                    color = if (selected) sem.primaryWash else Color.Transparent,
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable {
                            onSelect(remote)
                            onDismiss()
                        },
                ) {
                    ListItem(
                        headlineContent = { Text(remote.name, fontWeight = FontWeight.Medium) },
                        supportingContent = {
                            Text(
                                "${remote.networkName} · ${remote.virtualIp}",
                                style = MaterialTheme.typography.bodySmall.merge(TabularNumberStyle),
                            )
                        },
                        trailingContent = {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                if (rtt != null) {
                                    Text(
                                        text = "$rtt ms",
                                        style = MaterialTheme.typography.bodySmall.merge(TabularNumberStyle),
                                        color = latencyColor(rtt, sem),
                                    )
                                    Spacer(Modifier.width(8.dp))
                                }
                                if (selected) {
                                    Icon(Icons.Outlined.Check, contentDescription = null, tint = sem.primaryText)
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

@Composable
fun AppPickerSheet(
    apps: List<InstalledAppInfo>,
    onPick: (InstalledAppInfo) -> Unit,
    onDismiss: () -> Unit,
) {
    var query by remember { mutableStateOf("") }
    val filtered = remember(apps, query) {
        val q = query.trim().lowercase()
        if (q.isEmpty()) apps
        else apps.filter { it.label.lowercase().contains(q) || it.packageName.lowercase().contains(q) }
    }

    StickyModalSheet(title = "选择应用", onDismiss = onDismiss) {
        GboxFilledInput(
            value = query,
            onValueChange = { query = it },
            placeholder = "搜索应用名称或包名",
            shape = CircleShape,
            modifier = Modifier.fillMaxWidth(),
        )
        Spacer(Modifier.height(10.dp))
        SectionGroupCard {
            LazyColumn(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 420.dp),
            ) {
                items(filtered, key = { it.packageName }) { app ->
                    val bmp = remember(app.packageName) {
                        runCatching { app.icon?.toBitmap(72, 72)?.asImageBitmap() }.getOrNull()
                    }
                    ListItem(
                        headlineContent = { Text(app.label, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                        supportingContent = {
                            Text(
                                app.packageName,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                style = MaterialTheme.typography.bodySmall,
                            )
                        },
                        leadingContent = {
                            if (bmp != null) {
                                Image(
                                    bitmap = bmp,
                                    contentDescription = null,
                                    modifier = Modifier
                                        .size(36.dp)
                                        .clip(RoundedCornerShape(10.dp)),
                                )
                            } else {
                                Icon(Icons.Outlined.Smartphone, contentDescription = null, modifier = Modifier.size(32.dp))
                            }
                        },
                        modifier = Modifier.clickable {
                            onPick(app)
                            onDismiss()
                        },
                        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                    )
                    SubtleDivider()
                }
            }
        }
    }
}

fun latencyColor(ms: Int, sem: com.gbox.android.ui.theme.GboxSemanticPalette): Color = when {
    ms < 100 -> sem.successText
    ms <= 250 -> sem.warningText
    else -> sem.errorText
}

fun formatBytes(bytes: Long): String = when {
    bytes < 1024L -> "$bytes B"
    bytes < 1024L * 1024L -> String.format("%.1f KB", bytes / 1024.0)
    bytes < 1024L * 1024L * 1024L -> String.format("%.1f MB", bytes / (1024.0 * 1024.0))
    else -> String.format("%.2f GB", bytes / (1024.0 * 1024.0 * 1024.0))
}

fun formatDuration(sec: Long): String {
    val h = sec / 3600
    val m = (sec % 3600) / 60
    val s = sec % 60
    return String.format("%02d:%02d:%02d", h, m, s)
}
