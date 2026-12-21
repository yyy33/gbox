package com.gbox.android.ui.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectDragGesturesAfterLongPress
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
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.automirrored.outlined.KeyboardArrowRight
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.Check
import androidx.compose.material.icons.outlined.DragIndicator
import androidx.compose.material.icons.outlined.KeyboardArrowDown
import androidx.compose.material.icons.outlined.Layers
import androidx.compose.material.icons.outlined.MoreVert
import androidx.compose.material.icons.outlined.PushPin
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.FloatingActionButtonDefaults
import androidx.compose.material3.HorizontalDivider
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
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.zIndex
import com.gbox.android.data.GboxUiState
import com.gbox.android.data.InstalledAppInfo
import com.gbox.android.data.RuleConditionEntry
import com.gbox.android.data.RuleEntry
import com.gbox.android.data.arrayOrEmpty
import com.gbox.android.data.asJsonObjectOrNull
import com.gbox.android.data.strOrNull
import com.gbox.android.ui.components.AppPickerSheet
import com.gbox.android.ui.components.GboxActionPill
import com.gbox.android.ui.components.GboxFilledInput
import com.gbox.android.ui.components.GboxSheetButtons
import com.gbox.android.ui.components.PillTone
import com.gbox.android.ui.components.SectionGroupCard
import com.gbox.android.ui.components.SemanticWashChip
import com.gbox.android.ui.components.StickyModalSheet
import com.gbox.android.ui.components.SubtleDivider
import com.gbox.android.ui.theme.LocalGboxSemantic
import com.gbox.android.ui.theme.TabularNumberStyle
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

private val RULE_TYPES = listOf(
    "uid" to "应用 / UID",
    "domain-suffix" to "域名后缀",
    "domain" to "完整域名",
    "domain-keyword" to "域名关键词",
    "ip-cidr" to "网段",
    "rule-set" to "规则集",
    "match" to "兜底规则",
)

@Composable
fun RoutingScreen(
    uiState: GboxUiState,
    installedApps: List<InstalledAppInfo>,
    onSelectViewedProfile: (String) -> Unit,
    onMutateProfile: (String, JsonObject) -> Unit,
    onOpenRuleProviders: () -> Unit,
    onSaveConfig: ((JsonObject) -> JsonObject) -> Unit,
) {
    val sem = LocalGboxSemantic.current
    val viewedProfileName = uiState.viewedProfile ?: uiState.activeProfile
    val isViewingActive = viewedProfileName == uiState.activeProfile

    var showProfileSheet by remember { mutableStateOf(false) }
    var editingRuleIndex by remember { mutableStateOf<Int?>(null) }
    var showAddRuleSheet by remember { mutableStateOf(false) }

    val bypassRules = remember(uiState.viewedRules) { uiState.viewedRules.filter { it.isBypass } }
    val normalRules = remember(uiState.viewedRules) { uiState.viewedRules.filterNot { it.isBypass } }
    val orderedRules = remember(bypassRules, normalRules) { bypassRules + normalRules }

    fun persistRulesList(nextList: List<RuleEntry>) {
        val sorted = nextList.filter { it.isBypass } + nextList.filterNot { it.isBypass }
        val jsonRules = buildJsonArray {
            sorted.forEach { r ->
                add(
                    buildJsonObject {
                        if (r.conditions.isNotEmpty()) {
                            put(
                                "conditions",
                                buildJsonArray {
                                    r.conditions.forEach { c ->
                                        add(
                                            buildJsonObject {
                                                put("type", c.type)
                                                if (!c.value.isNullOrBlank()) put("value", c.value)
                                            },
                                        )
                                    }
                                },
                            )
                        } else {
                            put("type", r.type ?: "match")
                            if (!r.value.isNullOrBlank()) put("value", r.value)
                        }
                        put("action", r.action)
                    },
                )
            }
        }

        onSaveConfig { cfg ->
            val profs = cfg.arrayOrEmpty("profiles")
            var found = false
            val nextProfs = JsonArray(profs.mapNotNull { el ->
                val o = el.asJsonObjectOrNull() ?: return@mapNotNull null
                if (o.strOrNull("name") == viewedProfileName) {
                    found = true
                    JsonObject(o + ("rules" to jsonRules))
                } else o
            })
            if (found) {
                JsonObject(cfg + ("profiles" to nextProfs))
            } else {
                JsonObject(cfg + ("rules" to jsonRules))
            }
        }
    }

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
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier
                        .clip(RoundedCornerShape(12.dp))
                        .clickable { showProfileSheet = true }
                        .padding(vertical = 4.dp, horizontal = 4.dp),
                ) {
                    Text(profileLabel(viewedProfileName), style = MaterialTheme.typography.headlineSmall)
                    Spacer(Modifier.width(4.dp))
                    Icon(Icons.Outlined.KeyboardArrowDown, contentDescription = "切换查看方案")
                }

                Row(verticalAlignment = Alignment.CenterVertically) {
                    if (!isViewingActive) {
                        GboxActionPill(
                            text = "启用",
                            tone = PillTone.PRIMARY_WASH,
                            onClick = { onMutateProfile("use", buildJsonObject { put("name", viewedProfileName) }) },
                        )
                        Spacer(Modifier.width(6.dp))
                    }
                    IconButton(onClick = onOpenRuleProviders) {
                        Icon(Icons.Outlined.Layers, contentDescription = "规则集")
                    }
                }
            }

            Spacer(Modifier.height(12.dp))

            if (orderedRules.isEmpty()) {
                SectionGroupCard {
                    Text(
                        text = "当前方案暂无规则（默认直连放行），点击右下角 + 添加规则",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(20.dp),
                    )
                }
            } else {
                var draggingIdx by remember { mutableIntStateOf(-1) }
                var dragOffsetY by remember { mutableFloatStateOf(0f) }
                val bypassCount = bypassRules.size

                SectionGroupCard {
                    orderedRules.forEachIndexed { idx, rule ->
                        if (idx == bypassCount && bypassCount > 0 && normalRules.isNotEmpty()) {
                            HorizontalDivider(thickness = 2.dp, color = sem.primaryWash)
                        } else if (idx > 0) {
                            SubtleDivider()
                        }

                        val isDragging = draggingIdx == idx
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .zIndex(if (isDragging) 1f else 0f)
                                .graphicsLayer {
                                    translationY = if (isDragging) dragOffsetY else 0f
                                    scaleX = if (isDragging) 1.02f else 1f
                                    scaleY = if (isDragging) 1.02f else 1f
                                },
                        ) {
                            RuleListRow(
                                rule = rule,
                                installedApps = installedApps,
                                onClick = { editingRuleIndex = idx },
                                dragModifier = Modifier.pointerInput(orderedRules.size, bypassCount, idx) {
                                    val rowHeightPx = 160f
                                    detectDragGesturesAfterLongPress(
                                        onDragStart = {
                                            draggingIdx = idx
                                            dragOffsetY = 0f
                                        },
                                        onDragEnd = {
                                            if (draggingIdx in orderedRules.indices) {
                                                val steps = (dragOffsetY / rowHeightPx).toInt()
                                                val zoneStart = if (idx < bypassCount) 0 else bypassCount
                                                val zoneEnd = if (idx < bypassCount) bypassCount - 1 else orderedRules.lastIndex
                                                val targetIdx = (idx + steps).coerceIn(zoneStart, zoneEnd)
                                                if (targetIdx != idx) {
                                                    val mutable = orderedRules.toMutableList()
                                                    val moved = mutable.removeAt(idx)
                                                    mutable.add(targetIdx, moved)
                                                    persistRulesList(mutable)
                                                }
                                            }
                                            draggingIdx = -1
                                            dragOffsetY = 0f
                                        },
                                        onDragCancel = {
                                            draggingIdx = -1
                                            dragOffsetY = 0f
                                        },
                                        onDrag = { change, dragAmount ->
                                            change.consume()
                                            val zoneStart = if (idx < bypassCount) 0 else bypassCount
                                            val zoneEnd = if (idx < bypassCount) bypassCount - 1 else orderedRules.lastIndex
                                            val minDy = (zoneStart - idx) * rowHeightPx
                                            val maxDy = (zoneEnd - idx) * rowHeightPx
                                            dragOffsetY = (dragOffsetY + dragAmount.y).coerceIn(minDy, maxDy)
                                        },
                                    )
                                },
                            )
                        }
                    }
                }
            }
        }

        ExtendedFloatingActionButton(
            onClick = { showAddRuleSheet = true },
            shape = RoundedCornerShape(16.dp),
            containerColor = MaterialTheme.colorScheme.primary,
            contentColor = MaterialTheme.colorScheme.onPrimary,
            elevation = FloatingActionButtonDefaults.elevation(defaultElevation = 4.dp),
            icon = { Icon(Icons.Outlined.Add, contentDescription = null) },
            text = { Text("添加规则", fontWeight = FontWeight.SemiBold) },
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .padding(end = 16.dp, bottom = 16.dp),
        )
    }

    if (showProfileSheet) {
        RoutingProfilePickerSheet(
            uiState = uiState,
            viewedProfileName = viewedProfileName,
            onSelectViewed = onSelectViewedProfile,
            onMutate = onMutateProfile,
            onDismiss = { showProfileSheet = false },
        )
    }

    if (showAddRuleSheet) {
        RuleEditorSheet(
            uiState = uiState,
            installedApps = installedApps,
            existing = null,
            onSave = { created ->
                persistRulesList(orderedRules + created)
            },
            onDelete = null,
            onDismiss = { showAddRuleSheet = false },
        )
    }

    editingRuleIndex?.let { idx ->
        val existing = orderedRules.getOrNull(idx)
        if (existing != null) {
            RuleEditorSheet(
                uiState = uiState,
                installedApps = installedApps,
                existing = existing,
                onSave = { updated ->
                    val next = orderedRules.toMutableList()
                    next[idx] = updated
                    persistRulesList(next)
                },
                onDelete = {
                    val next = orderedRules.toMutableList()
                    next.removeAt(idx)
                    persistRulesList(next)
                },
                onDismiss = { editingRuleIndex = null },
            )
        }
    }
}

@Composable
private fun RuleListRow(
    rule: RuleEntry,
    installedApps: List<InstalledAppInfo>,
    onClick: () -> Unit,
    dragModifier: Modifier,
) {
    val sem = LocalGboxSemantic.current
    val appMap = remember(installedApps) { installedApps.associateBy { it.packageName } }
    val (title, subtitle) = remember(rule, appMap) {
        if (rule.conditions.isNotEmpty()) {
            val t = rule.conditions.joinToString(" 且 ") { formatConditionPrimary(it.type, it.value, appMap) }
            t to "组合条件 (${rule.conditions.size})"
        } else {
            val tp = rule.type ?: "match"
            formatConditionPrimary(tp, rule.value, appMap) to formatConditionSubtitle(tp, rule.value)
        }
    }

    val (actLabel, fg, bg) = when {
        rule.action == "BYPASS" -> Triple("系统直连", sem.successText, sem.successWash)
        rule.action == "MESH" -> Triple("虚拟网直通", sem.successText, sem.successWash)
        rule.action == "DIRECT" -> Triple("直连", sem.successText, sem.successWash)
        rule.action == "REJECT" -> Triple("拦截", sem.errorText, sem.errorWash)
        rule.action.startsWith("net:") -> Triple(rule.action.removePrefix("net:"), sem.primaryText, sem.primaryWash)
        else -> Triple(rule.action.removePrefix("node:"), sem.primaryText, sem.primaryWash)
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(start = 8.dp, end = 16.dp, top = 12.dp, bottom = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            contentAlignment = Alignment.Center,
            modifier = dragModifier.size(width = 34.dp, height = 42.dp),
        ) {
            Icon(
                imageVector = Icons.Outlined.DragIndicator,
                contentDescription = "长按排序",
                tint = sem.inkSubtle,
                modifier = Modifier.size(18.dp),
            )
        }
        Column(modifier = Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                if (rule.isBypass) {
                    Icon(
                        Icons.Outlined.PushPin,
                        contentDescription = "置顶",
                        tint = sem.primaryText,
                        modifier = Modifier.size(14.dp),
                    )
                    Spacer(Modifier.width(4.dp))
                }
                Text(
                    text = title,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Medium,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Spacer(Modifier.height(2.dp))
            Text(
                text = subtitle,
                fontSize = 12.5.sp,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                style = TabularNumberStyle,
            )
        }
        Spacer(Modifier.width(10.dp))
        SemanticWashChip(actLabel, fg, bg)
    }
}

private fun formatConditionPrimary(type: String, value: String?, appMap: Map<String, InstalledAppInfo>): String {
    if (type == "match" || type == "final") return "全部其余流量"
    if (type == "uid" && value != null) {
        if (value.startsWith("pkg:")) {
            val pkg = value.removePrefix("pkg:")
            return appMap[pkg]?.label ?: pkg
        }
        return "UID $value"
    }
    return value?.ifBlank { null } ?: (RULE_TYPES.firstOrNull { it.first == type }?.second ?: type)
}

private fun formatConditionSubtitle(type: String, value: String?): String {
    if (type == "match" || type == "final") return "兜底规则"
    if (type == "uid") {
        return if (value?.startsWith("pkg:") == true) "应用 · ${value.removePrefix("pkg:")}" else "应用 · UID"
    }
    return RULE_TYPES.firstOrNull { it.first == type }?.second ?: type
}

@Composable
private fun RoutingProfilePickerSheet(
    uiState: GboxUiState,
    viewedProfileName: String,
    onSelectViewed: (String) -> Unit,
    onMutate: (String, JsonObject) -> Unit,
    onDismiss: () -> Unit,
) {
    val sem = LocalGboxSemantic.current
    var actionTarget by remember { mutableStateOf<String?>(null) }
    var renameTarget by remember { mutableStateOf<String?>(null) }
    var showCreate by remember { mutableStateOf(false) }

    StickyModalSheet(
        title = "查看或编辑方案",
        onDismiss = onDismiss,
        footer = {
            GboxSheetButtons(
                cancelText = "恢复默认",
                confirmText = "+ 新建方案",
                onCancel = { onMutate("reset", buildJsonObject {}) },
                onConfirm = { showCreate = true },
            )
        },
    ) {
        SectionGroupCard {
            uiState.profiles.forEachIndexed { idx, prof ->
                ListItem(
                    headlineContent = {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(profileLabel(prof.name), fontWeight = FontWeight.Medium)
                            if (prof.active) {
                                Spacer(Modifier.width(8.dp))
                                SemanticWashChip("生效中", sem.successText, sem.successWash)
                            }
                        }
                    },
                    supportingContent = { Text("${prof.rulesCount} 条规则", style = TabularNumberStyle) },
                    trailingContent = {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            if (prof.name == viewedProfileName) {
                                Icon(Icons.Outlined.Check, contentDescription = null, tint = sem.primaryText)
                            }
                            IconButton(onClick = { actionTarget = prof.name }) {
                                Icon(Icons.Outlined.MoreVert, contentDescription = "更多")
                            }
                        }
                    },
                    modifier = Modifier.clickable {
                        onSelectViewed(prof.name)
                        onDismiss()
                    },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                )
                if (idx != uiState.profiles.lastIndex) SubtleDivider()
            }
        }
    }

    actionTarget?.let { name ->
        StickyModalSheet(title = profileLabel(name), onDismiss = { actionTarget = null }) {
            SectionGroupCard {
                ListItem(
                    headlineContent = { Text("设为当前生效") },
                    modifier = Modifier.clickable {
                        onMutate("use", buildJsonObject { put("name", name) })
                        actionTarget = null
                        onDismiss()
                    },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                )
                SubtleDivider()
                ListItem(
                    headlineContent = { Text("重命名") },
                    modifier = Modifier.clickable {
                        renameTarget = name
                        actionTarget = null
                    },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                )
                if (uiState.profiles.size > 1) {
                    SubtleDivider()
                    ListItem(
                        headlineContent = { Text("删除", color = sem.errorText) },
                        modifier = Modifier.clickable {
                            onMutate("remove", buildJsonObject { put("name", name) })
                            actionTarget = null
                        },
                        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                    )
                }
            }
        }
    }

    renameTarget?.let { oldName ->
        var nextName by remember(oldName) { mutableStateOf(oldName) }
        StickyModalSheet(
            title = "重命名方案",
            onDismiss = { renameTarget = null },
            footer = {
                GboxSheetButtons(
                    confirmText = "确定",
                    confirmEnabled = nextName.isNotBlank() && nextName.trim() != oldName,
                    onCancel = { renameTarget = null },
                    onConfirm = {
                        onMutate("add", buildJsonObject { put("name", nextName.trim()); put("template", "blank") })
                        renameTarget = null
                    },
                )
            },
        ) {
            Text("新名称", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(bottom = 6.dp))
            GboxFilledInput(
                value = nextName,
                onValueChange = { nextName = it },
                placeholder = "方案名称",
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }

    if (showCreate) {
        var newName by remember { mutableStateOf("") }
        var template by remember { mutableStateOf("default") }
        StickyModalSheet(
            title = "新建方案",
            onDismiss = { showCreate = false },
            footer = {
                GboxSheetButtons(
                    confirmText = "创建",
                    confirmEnabled = newName.isNotBlank(),
                    onCancel = { showCreate = false },
                    onConfirm = {
                        onMutate("add", buildJsonObject { put("name", newName.trim()); put("template", template) })
                        showCreate = false
                    },
                )
            },
        ) {
            Text("方案名称", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(bottom = 6.dp))
            GboxFilledInput(
                value = newName,
                onValueChange = { newName = it },
                placeholder = "例如：游戏低延迟",
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(12.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf("blank" to "空白", "default" to "默认", "direct" to "仅直连", "global" to "全局").forEach { (id, label) ->
                    val sel = template == id
                    Surface(
                        color = if (sel) sem.primaryWash else MaterialTheme.colorScheme.surfaceContainerHigh,
                        shape = CircleShape,
                        modifier = Modifier.clip(CircleShape).clickable { template = id },
                    ) {
                        Text(
                            text = label,
                            color = if (sel) sem.primaryText else MaterialTheme.colorScheme.onSurface,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.Medium,
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun RuleEditorSheet(
    uiState: GboxUiState,
    installedApps: List<InstalledAppInfo>,
    existing: RuleEntry?,
    onSave: (RuleEntry) -> Unit,
    onDelete: (() -> Unit)?,
    onDismiss: () -> Unit,
) {
    val sem = LocalGboxSemantic.current
    val initialConds = remember(existing) {
        when {
            existing == null -> listOf(RuleConditionEntry("domain-suffix", ""))
            existing.conditions.isNotEmpty() -> existing.conditions
            else -> listOf(RuleConditionEntry(existing.type ?: "match", existing.value))
        }
    }
    val conditions = remember(existing) { mutableStateListOf<RuleConditionEntry>().apply { addAll(initialConds) } }
    var action by remember(existing) { mutableStateOf(existing?.action ?: "DIRECT") }
    var showTypePickerFor by remember { mutableStateOf<Int?>(null) }
    var showAppPickerFor by remember { mutableStateOf<Int?>(null) }
    var showActionPicker by remember { mutableStateOf(false) }

    val appMap = remember(installedApps) { installedApps.associateBy { it.packageName } }

    StickyModalSheet(
        title = if (existing == null) "添加分流规则" else "编辑规则",
        onDismiss = onDismiss,
        footer = {
            GboxSheetButtons(
                confirmText = if (existing == null) "添加规则" else "保存",
                confirmEnabled = conditions.isNotEmpty() && conditions.all { it.type == "match" || !it.value.isNullOrBlank() },
                extraDangerText = if (onDelete != null) "删除规则" else null,
                onExtraDanger = {
                    onDelete?.invoke()
                    onDismiss()
                },
                onCancel = onDismiss,
                onConfirm = {
                    val result = if (conditions.size == 1) {
                        RuleEntry(
                            index = existing?.index ?: 0,
                            type = conditions[0].type,
                            value = conditions[0].value?.takeIf { conditions[0].type != "match" },
                            conditions = emptyList(),
                            action = action,
                            stage = if (action == "BYPASS") "bypass" else "normal",
                            hasUid = conditions[0].type == "uid",
                            androidOnly = conditions[0].value?.startsWith("pkg:") == true,
                        )
                    } else {
                        RuleEntry(
                            index = existing?.index ?: 0,
                            type = null,
                            value = null,
                            conditions = conditions.toList(),
                            action = action,
                            stage = if (action == "BYPASS") "bypass" else "normal",
                            hasUid = conditions.any { it.type == "uid" },
                            androidOnly = conditions.any { it.value?.startsWith("pkg:") == true },
                        )
                    }
                    onSave(result)
                    onDismiss()
                },
            )
        },
    ) {
        Text("匹配条件", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(bottom = 8.dp))

        conditions.forEachIndexed { idx, cond ->
            val typeLabel = RULE_TYPES.firstOrNull { it.first == cond.type }?.second ?: cond.type
            SectionGroupCard {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceContainerHigh,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(14.dp))
                            .clickable { showTypePickerFor = idx },
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 13.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(typeLabel, fontSize = 14.sp)
                            Icon(Icons.AutoMirrored.Outlined.KeyboardArrowRight, contentDescription = null, tint = sem.inkSubtle, modifier = Modifier.size(18.dp))
                        }
                    }
                    if (cond.type != "match") {
                        if (cond.type == "uid" && !uiState.isRemote) {
                            val pkg = cond.value?.removePrefix("pkg:").orEmpty()
                            val appLabel = appMap[pkg]?.label ?: pkg.ifBlank { "点击选择应用" }
                            Surface(
                                color = MaterialTheme.colorScheme.surfaceContainerHigh,
                                shape = RoundedCornerShape(14.dp),
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(14.dp))
                                    .clickable { showAppPickerFor = idx },
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 13.dp),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Text(appLabel, fontSize = 14.sp, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                                    Icon(Icons.AutoMirrored.Outlined.KeyboardArrowRight, contentDescription = null, tint = sem.inkSubtle, modifier = Modifier.size(18.dp))
                                }
                            }
                        } else {
                            GboxFilledInput(
                                value = cond.value.orEmpty(),
                                onValueChange = { v -> conditions[idx] = cond.copy(value = v) },
                                placeholder = "输入匹配内容",
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }
                    }
                }
            }
            Spacer(Modifier.height(8.dp))
        }

        Surface(
            color = sem.primaryWash,
            shape = CircleShape,
            modifier = Modifier
                .fillMaxWidth()
                .height(44.dp)
                .clip(CircleShape)
                .clickable { conditions.add(RuleConditionEntry("domain-suffix", "")) },
        ) {
            Box(contentAlignment = Alignment.Center) {
                Text("+ 添加条件（且）", color = sem.primaryText, fontSize = 13.5.sp, fontWeight = FontWeight.Medium)
            }
        }

        Spacer(Modifier.height(14.dp))
        Text("执行动作", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(bottom = 8.dp))
        val actionLabel = when (action) {
            "BYPASS" -> "系统直连（绕过）"
            "MESH" -> "虚拟网直通"
            "DIRECT" -> "直连"
            "REJECT" -> "拦截"
            else -> action.removePrefix("net:").removePrefix("node:")
        }
        Surface(
            color = MaterialTheme.colorScheme.surfaceContainerHigh,
            shape = RoundedCornerShape(14.dp),
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(14.dp))
                .clickable { showActionPicker = true },
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 14.dp, vertical = 14.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(actionLabel, fontSize = 14.sp)
                Icon(Icons.AutoMirrored.Outlined.KeyboardArrowRight, contentDescription = null, tint = sem.inkSubtle, modifier = Modifier.size(18.dp))
            }
        }
    }

    showTypePickerFor?.let { idx ->
        StickyModalSheet(title = "选择匹配类型", onDismiss = { showTypePickerFor = null }) {
            SectionGroupCard {
                RULE_TYPES.forEachIndexed { rIdx, (id, label) ->
                    ListItem(
                        headlineContent = { Text(label) },
                        modifier = Modifier.clickable {
                            conditions[idx] = RuleConditionEntry(id, if (id == "match") null else "")
                            showTypePickerFor = null
                        },
                        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                    )
                    if (rIdx != RULE_TYPES.lastIndex) SubtleDivider()
                }
            }
        }
    }

    showAppPickerFor?.let { idx ->
        AppPickerSheet(
            apps = installedApps,
            onPick = { app ->
                conditions[idx] = RuleConditionEntry("uid", "pkg:${app.packageName}")
            },
            onDismiss = { showAppPickerFor = null },
        )
    }

    if (showActionPicker) {
        StickyModalSheet(title = "选择执行动作", onDismiss = { showActionPicker = false }) {
            Text("基础动作", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Spacer(Modifier.height(6.dp))
            SectionGroupCard {
                val baseActions = listOf(
                    "BYPASS" to "系统直连（绕过）",
                    "MESH" to "虚拟网直通",
                    "DIRECT" to "直连",
                    "REJECT" to "拦截",
                )
                baseActions.forEachIndexed { i, (act, label) ->
                    ListItem(
                        headlineContent = { Text(label) },
                        modifier = Modifier.clickable {
                            action = act
                            showActionPicker = false
                        },
                        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                    )
                    if (i < baseActions.lastIndex) SubtleDivider()
                }
            }
            if (uiState.groups.isNotEmpty()) {
                Spacer(Modifier.height(12.dp))
                Text("策略组", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.height(6.dp))
                SectionGroupCard {
                    uiState.groups.forEachIndexed { i, g ->
                        ListItem(
                            headlineContent = { Text(g.name) },
                            modifier = Modifier.clickable {
                                action = g.name
                                showActionPicker = false
                            },
                            colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                        )
                        if (i != uiState.groups.lastIndex) SubtleDivider()
                    }
                }
            }
            if (uiState.networks.isNotEmpty()) {
                Spacer(Modifier.height(12.dp))
                Text("虚拟网络", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.height(6.dp))
                SectionGroupCard {
                    uiState.networks.forEachIndexed { i, n ->
                        val hasExit = uiState.peersByNetwork[n.name].orEmpty().any { "public_egress" in it.effectiveCaps }
                        ListItem(
                            headlineContent = { Text(n.name) },
                            supportingContent = if (!hasExit) { { Text("当前无出口") } } else null,
                            modifier = Modifier.clickable {
                                action = "net:${n.name}"
                                showActionPicker = false
                            },
                            colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                        )
                        if (i != uiState.networks.lastIndex) SubtleDivider()
                    }
                }
            }
            if (uiState.nodes.isNotEmpty()) {
                Spacer(Modifier.height(12.dp))
                Text("单个节点", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.height(6.dp))
                SectionGroupCard {
                    uiState.nodes.take(30).forEachIndexed { i, n ->
                        ListItem(
                            headlineContent = { Text(n.name) },
                            modifier = Modifier.clickable {
                                action = "node:${n.name}"
                                showActionPicker = false
                            },
                            colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                        )
                        if (i < minOf(uiState.nodes.size, 30) - 1) SubtleDivider()
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun RuleProvidersScreen(
    uiState: GboxUiState,
    onBack: () -> Unit,
    onUpdateProvider: (String?) -> Unit,
    onSaveConfig: ((JsonObject) -> JsonObject) -> Unit,
) {
    val sem = LocalGboxSemantic.current
    val providers = uiState.configJson.arrayOrEmpty("rule_providers")
    val statsMap = remember(uiState.ruleProviders) { uiState.ruleProviders.associateBy { it.name } }
    var showAddSheet by remember { mutableStateOf(false) }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                title = { Text("规则集", style = MaterialTheme.typography.titleLarge) },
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
        floatingActionButton = {
            ExtendedFloatingActionButton(
                onClick = { showAddSheet = true },
                shape = RoundedCornerShape(16.dp),
                containerColor = MaterialTheme.colorScheme.primary,
                contentColor = MaterialTheme.colorScheme.onPrimary,
                elevation = FloatingActionButtonDefaults.elevation(defaultElevation = 4.dp),
                icon = { Icon(Icons.Outlined.Add, contentDescription = null) },
                text = { Text("添加规则集", fontWeight = FontWeight.SemiBold) },
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp)
                .padding(bottom = 96.dp),
        ) {
            SectionGroupCard {
                val builtins = listOf(
                    Triple("builtin:mesh", "虚拟网络与子网", "已激活虚网、暴露子网、撞网映射与 *.vnt · 内置"),
                    Triple("builtin:private", "局域网私有地址", "RFC 1918 与保留地址 · 内置"),
                    Triple("builtin:cn-core", "国内直连规则集", "高频国内域名与网段 · 内置"),
                )
                builtins.forEachIndexed { bIdx, (id, title, defaultSub) ->
                    val st = statsMap[id]
                    val sub = if (st != null && (st.domainsExact + st.domainSuffixes + st.v4Cidrs + st.v6Cidrs > 0)) {
                        "域名 ${st.domainsExact + st.domainSuffixes} · 网段 ${st.v4Cidrs + st.v6Cidrs} · 内置"
                    } else {
                        defaultSub
                    }
                    ListItem(
                        headlineContent = { Text(title, fontWeight = FontWeight.Medium) },
                        supportingContent = { Text(sub, style = MaterialTheme.typography.bodySmall.merge(TabularNumberStyle)) },
                        trailingContent = {
                            GboxActionPill(
                                text = "更新",
                                tone = PillTone.PRIMARY_WASH,
                                onClick = { onUpdateProvider(id) },
                            )
                        },
                        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                    )
                    if (bIdx != builtins.lastIndex || providers.isNotEmpty()) SubtleDivider()
                }

                providers.forEachIndexed { idx, el ->
                    val p = el.asJsonObjectOrNull() ?: return@forEachIndexed
                    val name = p.strOrNull("name").orEmpty()
                    val st = statsMap[name]
                    val statTxt = if (st != null) {
                        "域名 ${st.domainsExact + st.domainSuffixes} · 网段 ${st.v4Cidrs + st.v6Cidrs}"
                    } else {
                        p.strOrNull("url") ?: "本地缓存"
                    }
                    ListItem(
                        headlineContent = { Text(name, fontWeight = FontWeight.Medium) },
                        supportingContent = {
                            Text(
                                statTxt,
                                style = MaterialTheme.typography.bodySmall.merge(TabularNumberStyle),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        },
                        trailingContent = {
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                GboxActionPill(
                                    text = "更新",
                                    tone = PillTone.PRIMARY_WASH,
                                    onClick = { onUpdateProvider(name) },
                                )
                                GboxActionPill(
                                    text = "删除",
                                    tone = PillTone.DANGER_WASH,
                                    onClick = {
                                        onSaveConfig { cfg ->
                                            val next = providers.filterNot { it.asJsonObjectOrNull().strOrNull("name") == name }
                                            JsonObject(cfg + ("rule_providers" to JsonArray(next)))
                                        }
                                    },
                                )
                            }
                        },
                        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                    )
                    if (idx != providers.lastIndex) SubtleDivider()
                }
            }
        }
    }

    if (showAddSheet) {
        var name by remember { mutableStateOf("") }
        var url by remember { mutableStateOf("") }
        StickyModalSheet(
            title = "添加规则集",
            onDismiss = { showAddSheet = false },
            footer = {
                GboxSheetButtons(
                    confirmText = "保存并拉取",
                    confirmEnabled = name.isNotBlank() && url.isNotBlank(),
                    onCancel = { showAddSheet = false },
                    onConfirm = {
                        val n = name.trim()
                        val u = url.trim()
                        onSaveConfig { cfg ->
                            val item = buildJsonObject {
                                put("name", n)
                                put("url", u)
                                put("format", "mrs-compat")
                                put("interval_sec", 604800)
                            }
                            JsonObject(cfg + ("rule_providers" to JsonArray(providers + item)))
                        }
                        onUpdateProvider(n)
                        showAddSheet = false
                    },
                )
            },
        ) {
            Text("规则集名称", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(bottom = 6.dp))
            GboxFilledInput(
                value = name,
                onValueChange = { name = it },
                placeholder = "例如：geosite-cn",
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(10.dp))
            Text("规则集 URL", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(bottom = 6.dp))
            GboxFilledInput(
                value = url,
                onValueChange = { url = it },
                placeholder = "https://...",
                singleLine = false,
                minLines = 2,
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}
