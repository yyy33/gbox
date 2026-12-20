package com.gbox.android

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.AltRoute
import androidx.compose.material.icons.outlined.Dashboard
import androidx.compose.material.icons.outlined.Hub
import androidx.compose.material.icons.outlined.MonitorHeart
import androidx.compose.material.icons.outlined.Public
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Snackbar
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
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
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.gbox.android.data.DeviceTarget
import com.gbox.android.data.GboxRepository
import com.gbox.android.data.InstalledAppInfo
import com.gbox.android.data.MainTab
import com.gbox.android.data.arrayOrEmpty
import com.gbox.android.storage.ThemeMode
import com.gbox.android.ui.components.DeviceSwitcherSheet
import com.gbox.android.ui.components.GboxTopBar
import com.gbox.android.ui.components.QrScannerScreen
import com.gbox.android.ui.components.RollbackBanner
import com.gbox.android.ui.screens.ConnectionsScreen
import com.gbox.android.ui.screens.DiagnosticsScreen
import com.gbox.android.ui.screens.EgressScreen
import com.gbox.android.ui.screens.NetworkDetailScreen
import com.gbox.android.ui.screens.OverviewPrimaryFab
import com.gbox.android.ui.screens.OverviewScreen
import com.gbox.android.ui.screens.RoutingScreen
import com.gbox.android.ui.screens.RuleProvidersScreen
import com.gbox.android.ui.screens.SettingsScreen
import com.gbox.android.ui.screens.SubscriptionDetailScreen
import com.gbox.android.ui.theme.GboxTheme
import com.gbox.android.ui.theme.LocalGboxSemantic
import com.gbox.android.vpn.GboxVpnService
import com.gbox.android.vpn.VpnState
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

sealed interface SecondaryRoute {
    data object None : SecondaryRoute
    data class NetworkDetail(val name: String) : SecondaryRoute
    data class SubscriptionDetail(val name: String) : SecondaryRoute
    data object RuleProviders : SecondaryRoute
    data class Settings(val openDns: Boolean = false) : SecondaryRoute
    data class QrScanner(val mode: String) : SecondaryRoute
}

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        val app = GboxApplication.instance
        val repo = GboxRepository(this)

        handleLaunchIntent(intent, repo)

        setContent {
            var themeMode by remember { mutableStateOf(app.storage.themeMode) }
            var autoStart by remember { mutableStateOf(app.storage.autoStartEnabled) }
            var keepAlive by remember { mutableStateOf(app.storage.keepAliveReachable) }
            val isDark = when (themeMode) {
                ThemeMode.SYSTEM -> isSystemInDarkTheme()
                ThemeMode.LIGHT -> false
                ThemeMode.DARK -> true
            }
            DisposableEffect(isDark) {
                enableEdgeToEdge(
                    statusBarStyle = SystemBarStyle.auto(
                        android.graphics.Color.TRANSPARENT,
                        android.graphics.Color.TRANSPARENT,
                    ) { isDark },
                    navigationBarStyle = SystemBarStyle.auto(
                        android.graphics.Color.TRANSPARENT,
                        android.graphics.Color.TRANSPARENT,
                    ) { isDark },
                )
                onDispose {}
            }

            GboxTheme(themeMode = themeMode) {
                GboxAppRoot(
                    repo = repo,
                    themeMode = themeMode,
                    autoStart = autoStart,
                    keepAlive = keepAlive,
                    onThemeChange = {
                        app.storage.themeMode = it
                        themeMode = it
                    },
                    onAutoStartChange = {
                        app.storage.autoStartEnabled = it
                        autoStart = it
                    },
                    onKeepAliveChange = {
                        app.storage.keepAliveReachable = it
                        keepAlive = it
                    },
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleLaunchIntent(intent, GboxRepository(this))
    }

    private fun handleLaunchIntent(intent: Intent?, repo: GboxRepository) {
        when (intent?.action) {
            ACTION_REQUEST_VPN_AND_START, ACTION_TOGGLE_VPN -> {
                val running = GboxVpnService.status.value.state == VpnState.RUNNING
                if (running) {
                    GboxVpnService.stop(this)
                } else if (VpnService.prepare(this) == null) {
                    GboxVpnService.start(this)
                }
            }
            ACTION_SWITCH_PROFILE -> {
                val prof = intent.getStringExtra(EXTRA_PROFILE_NAME) ?: return
                kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.Dispatchers.IO).launch {
                    repo.mutateProfile("use", buildJsonObject { put("name", prof) })
                }
            }
        }
    }

    companion object {
        const val ACTION_REQUEST_VPN_AND_START = "com.gbox.android.ACTION_REQUEST_VPN_AND_START"
        const val ACTION_TOGGLE_VPN = "com.gbox.android.ACTION_TOGGLE_VPN"
        const val ACTION_SWITCH_PROFILE = "com.gbox.android.ACTION_SWITCH_PROFILE"
        const val ACTION_TOGGLE_NETWORK = "com.gbox.android.ACTION_TOGGLE_NETWORK"
        const val EXTRA_PROFILE_NAME = "profile_name"
        const val EXTRA_NETWORK_NAME = "network_name"
    }
}

@Composable
private fun GboxAppRoot(
    repo: GboxRepository,
    themeMode: ThemeMode,
    autoStart: Boolean,
    keepAlive: Boolean,
    onThemeChange: (ThemeMode) -> Unit,
    onAutoStartChange: (Boolean) -> Unit,
    onKeepAliveChange: (Boolean) -> Unit,
) {
    val context = androidx.compose.ui.platform.LocalContext.current
    val scope = rememberCoroutineScope()
    val snackbarHostState = remember { SnackbarHostState() }

    val uiState by repo.state.collectAsState()
    val vpnStatus by GboxVpnService.status.collectAsState()

    var currentTab by remember { mutableStateOf(MainTab.OVERVIEW) }
    var diagSubTab by remember { mutableIntStateOf(0) }
    var secondaryRoute by remember { mutableStateOf<SecondaryRoute>(SecondaryRoute.None) }
    var showDeviceSwitcher by remember { mutableStateOf(false) }
    var installedApps by remember { mutableStateOf<List<InstalledAppInfo>>(emptyList()) }

    BackHandler(enabled = secondaryRoute != SecondaryRoute.None) {
        secondaryRoute = SecondaryRoute.None
    }

    val vpnPermLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            GboxVpnService.start(context)
        }
    }

    fun startOrStopVpn() {
        val active = vpnStatus.state == VpnState.RUNNING ||
            vpnStatus.state == VpnState.STARTING ||
            vpnStatus.state == VpnState.RECONNECTING
        if (active) {
            GboxVpnService.stop(context)
        } else {
            val prep = VpnService.prepare(context)
            if (prep != null) {
                vpnPermLauncher.launch(prep)
            } else {
                GboxVpnService.start(context)
            }
        }
    }

    fun showError(msg: String?) {
        if (!msg.isNullOrBlank()) {
            scope.launch { snackbarHostState.showSnackbar(msg) }
        }
    }

    LaunchedEffect(Unit) {
        installedApps = repo.loadInstalledApps()
        repo.refreshAll()
    }

    // 运行期按可见性轻量刷新状态（息屏/后台不空转）
    LaunchedEffect(vpnStatus.state, uiState.target) {
        while (true) {
            if (GboxVpnService.isScreenInteractive) {
                repo.refreshAll()
            }
            delay(if (vpnStatus.state == VpnState.RUNNING) 2000L else 5000L)
        }
    }

    val sem = LocalGboxSemantic.current
    Box(modifier = Modifier.fillMaxSize()) {
        Scaffold(
            containerColor = MaterialTheme.colorScheme.background,
            topBar = {
                Column {
                    GboxTopBar(
                        uiState = uiState,
                        onOpenDeviceSwitcher = { showDeviceSwitcher = true },
                        onOpenSettings = { secondaryRoute = SecondaryRoute.Settings(openDns = false) },
                    )
                    RollbackBanner(
                        rollback = uiState.rollback,
                        onConfirm = {
                            scope.launch { repo.confirmRemoteConfig().onFailure { showError(it.message) } }
                        },
                        onRollback = {
                            scope.launch { repo.rollbackRemoteConfig().onFailure { showError(it.message) } }
                        },
                    )
                }
            },
            floatingActionButton = {
                if (currentTab == MainTab.OVERVIEW && !uiState.isRemote && secondaryRoute == SecondaryRoute.None) {
                    val running = vpnStatus.state == VpnState.RUNNING ||
                        vpnStatus.state == VpnState.STARTING ||
                        vpnStatus.state == VpnState.RECONNECTING
                    OverviewPrimaryFab(running = running, onToggle = ::startOrStopVpn)
                }
            },
            bottomBar = {
                NavigationBar(
                    containerColor = MaterialTheme.colorScheme.surfaceContainer,
                    tonalElevation = 0.dp,
                ) {
                    val navColors = NavigationBarItemDefaults.colors(
                        selectedIconColor = sem.primaryText,
                        selectedTextColor = MaterialTheme.colorScheme.onSurface,
                        indicatorColor = sem.primaryWash,
                        unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant,
                        unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    MainTab.entries.forEach { tab ->
                        val selected = currentTab == tab
                        val icon = when (tab) {
                            MainTab.OVERVIEW -> Icons.Outlined.Dashboard
                            MainTab.CONNECTIONS -> Icons.Outlined.Hub
                            MainTab.EGRESS -> Icons.Outlined.Public
                            MainTab.ROUTING -> Icons.AutoMirrored.Outlined.AltRoute
                            MainTab.DIAGNOSTICS -> Icons.Outlined.MonitorHeart
                        }
                        NavigationBarItem(
                            selected = selected,
                            onClick = { currentTab = tab },
                            icon = { Icon(icon, contentDescription = tab.label) },
                            label = {
                                Text(
                                    text = tab.label,
                                    fontSize = 12.sp,
                                    fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                                )
                            },
                            colors = navColors,
                        )
                    }
                }
            },
        ) { innerPadding ->
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding),
            ) {
                when (currentTab) {
                    MainTab.OVERVIEW -> OverviewScreen(
                        uiState = uiState,
                        vpnStatus = vpnStatus,
                        onNavigateDiagnosticsConn = {
                            diagSubTab = 1
                            currentTab = MainTab.DIAGNOSTICS
                        },
                        onOpenNetworkDetail = { secondaryRoute = SecondaryRoute.NetworkDetail(it) },
                        onToggleNetwork = { n, en ->
                            scope.launch { repo.toggleNetwork(n, en).onFailure { showError(it.message) } }
                        },
                        onMutateProfile = { op, params ->
                            scope.launch { repo.mutateProfile(op, params).onFailure { showError(it.message) } }
                        },
                        onNavigateEgress = { currentTab = MainTab.EGRESS },
                    )
                    MainTab.CONNECTIONS -> ConnectionsScreen(
                        uiState = uiState,
                        onOpenNetworkDetail = { secondaryRoute = SecondaryRoute.NetworkDetail(it) },
                        onOpenSubscriptionDetail = { secondaryRoute = SecondaryRoute.SubscriptionDetail(it) },
                        onToggleNetwork = { n, en ->
                            scope.launch { repo.toggleNetwork(n, en).onFailure { showError(it.message) } }
                        },
                        onCreateNetwork = { name, prefix ->
                            scope.launch {
                                repo.createNetwork(name, prefix)
                                    .onSuccess { showError("已创建虚拟网络：$name") }
                                    .onFailure { showError(it.message) }
                            }
                        },
                        onJoinNetwork = { uri ->
                            scope.launch {
                                repo.joinNetwork(uri)
                                    .onSuccess { showError("已加入虚拟网络：$it") }
                                    .onFailure { showError(it.message) }
                            }
                        },
                        onOpenQrScanner = { mode -> secondaryRoute = SecondaryRoute.QrScanner(mode) },
                        onUpdateSubscription = { s ->
                            scope.launch { repo.updateSubscriptions(s).onFailure { showError(it.message) } }
                        },
                        onTestNode = { n ->
                            scope.launch { repo.testNodes(n).onFailure { showError(it.message) } }
                        },
                        onSaveConfig = { transform ->
                            scope.launch { repo.saveEditedConfig(transform).onFailure { showError(it.message) } }
                        },
                    )
                    MainTab.EGRESS -> EgressScreen(
                        uiState = uiState,
                        onSelectMember = { grp, mem ->
                            scope.launch { repo.selectGroupMember(grp, mem).onFailure { showError(it.message) } }
                        },
                        onTestAll = {
                            scope.launch { repo.testNodes().onFailure { showError(it.message) } }
                        },
                        onSaveConfig = { transform ->
                            scope.launch { repo.saveEditedConfig(transform).onFailure { showError(it.message) } }
                        },
                    )
                    MainTab.ROUTING -> RoutingScreen(
                        uiState = uiState,
                        installedApps = installedApps,
                        onSelectViewedProfile = { p -> scope.launch { repo.setViewedProfile(p) } },
                        onMutateProfile = { op, params ->
                            scope.launch { repo.mutateProfile(op, params).onFailure { showError(it.message) } }
                        },
                        onOpenRuleProviders = { secondaryRoute = SecondaryRoute.RuleProviders },
                        onSaveConfig = { transform ->
                            scope.launch { repo.saveEditedConfig(transform).onFailure { showError(it.message) } }
                        },
                    )
                    MainTab.DIAGNOSTICS -> DiagnosticsScreen(
                        uiState = uiState,
                        initialSubTab = diagSubTab,
                        onTestRule = { host, port, prof, cb ->
                            scope.launch {
                                repo.testRule(host, port, null, prof).onSuccess(cb).onFailure { showError(it.message) }
                            }
                        },
                        onResolveDns = { dom, cb ->
                            scope.launch {
                                repo.resolveDns(dom).onSuccess(cb).onFailure { showError(it.message) }
                            }
                        },
                        onFlushDns = {
                            scope.launch { repo.flushDns().onFailure { showError(it.message) } }
                        },
                        onOpenDnsConfig = { secondaryRoute = SecondaryRoute.Settings(openDns = true) },
                    )
                }
            }
        }

        when (val route = secondaryRoute) {
            is SecondaryRoute.NetworkDetail -> {
                NetworkDetailScreen(
                    networkName = route.name,
                    uiState = uiState,
                    onBack = { secondaryRoute = SecondaryRoute.None },
                    onToggleNetwork = { n, en ->
                        scope.launch { repo.toggleNetwork(n, en).onFailure { showError(it.message) } }
                    },
                    onGetInvite = { n, cb ->
                        scope.launch {
                            repo.getInviteUri(n).onSuccess(cb).onFailure { showError(it.message) }
                        }
                    },
                    onGrantOrRevoke = { n, pub, caps, reason ->
                        scope.launch {
                            repo.grantOrRevokePeer(n, pub, caps, reason).onFailure { showError(it.message) }
                        }
                    },
                    onSwitchRemoteDevice = { remote ->
                        secondaryRoute = SecondaryRoute.None
                        currentTab = MainTab.OVERVIEW
                        scope.launch { repo.switchTarget(remote) }
                    },
                    onSaveConfig = { transform ->
                        scope.launch { repo.saveEditedConfig(transform).onFailure { showError(it.message) } }
                    },
                )
            }
            is SecondaryRoute.SubscriptionDetail -> {
                SubscriptionDetailScreen(
                    subName = route.name,
                    uiState = uiState,
                    onBack = { secondaryRoute = SecondaryRoute.None },
                    onUpdateSubscription = { s ->
                        scope.launch { repo.updateSubscriptions(s).onFailure { showError(it.message) } }
                    },
                    onTestAll = {
                        scope.launch { repo.testNodes().onFailure { showError(it.message) } }
                    },
                    onSaveConfig = { transform ->
                        scope.launch { repo.saveEditedConfig(transform).onFailure { showError(it.message) } }
                    },
                )
            }
            is SecondaryRoute.RuleProviders -> {
                RuleProvidersScreen(
                    uiState = uiState,
                    onBack = { secondaryRoute = SecondaryRoute.None },
                    onUpdateProvider = { p ->
                        scope.launch { repo.updateRuleProviders(p).onFailure { showError(it.message) } }
                    },
                    onSaveConfig = { transform ->
                        scope.launch { repo.saveEditedConfig(transform).onFailure { showError(it.message) } }
                    },
                )
            }
            is SecondaryRoute.Settings -> {
                SettingsScreen(
                    uiState = uiState,
                    themeMode = themeMode,
                    autoStartEnabled = autoStart,
                    keepAliveReachable = keepAlive,
                    openDnsSheetInitially = route.openDns,
                    onThemeChange = onThemeChange,
                    onAutoStartChange = onAutoStartChange,
                    onKeepAliveChange = onKeepAliveChange,
                    onSaveConfig = { transform ->
                        scope.launch { repo.saveEditedConfig(transform).onFailure { showError(it.message) } }
                    },
                    onApplyRawToml = { raw ->
                        scope.launch { repo.applyRawToml(raw).onFailure { showError(it.message) } }
                    },
                    onBack = { secondaryRoute = SecondaryRoute.None },
                )
            }
            is SecondaryRoute.QrScanner -> {
                QrScannerScreen(
                    title = if (route.mode == "network") "扫码入网" else "扫码导入节点",
                    onResult = { scanned ->
                        secondaryRoute = SecondaryRoute.None
                        scope.launch {
                            if (scanned.startsWith("gbox://join")) {
                                repo.joinNetwork(scanned)
                                    .onSuccess { showError("已加入虚拟网络：$it") }
                                    .onFailure { showError(it.message) }
                            } else {
                                repo.saveEditedConfig { cfg ->
                                    val cur = cfg.arrayOrEmpty("nodes")
                                    val item = buildJsonObject {
                                        put("name", "node-${cur.size + 1}")
                                        put("uri", scanned)
                                    }
                                    JsonObject(cfg + ("nodes" to JsonArray(cur + item)))
                                }.onSuccess { showError("已导入节点") }.onFailure { showError(it.message) }
                            }
                        }
                    },
                    onBack = { secondaryRoute = SecondaryRoute.None },
                )
            }
            SecondaryRoute.None -> Unit
        }

        if (showDeviceSwitcher) {
            DeviceSwitcherSheet(
                uiState = uiState,
                onSelect = { target ->
                    scope.launch { repo.switchTarget(target) }
                },
                onDismiss = { showDeviceSwitcher = false },
            )
        }

        SnackbarHost(
            hostState = snackbarHostState,
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .navigationBarsPadding()
                .padding(horizontal = 16.dp, vertical = 12.dp),
        ) { data ->
            Snackbar(
                snackbarData = data,
                shape = CircleShape,
                containerColor = MaterialTheme.colorScheme.inverseSurface,
                contentColor = MaterialTheme.colorScheme.inverseOnSurface,
            )
        }
    }
}
