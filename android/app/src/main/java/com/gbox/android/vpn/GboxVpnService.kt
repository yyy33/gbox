package com.gbox.android.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.SystemClock
import com.gbox.android.GboxApplication
import com.gbox.android.MainActivity
import com.gbox.android.R
import com.gbox.android.data.arrayOrEmpty
import com.gbox.android.data.asJsonObjectOrNull
import com.gbox.android.data.asStringOrNull
import com.gbox.android.data.boolOrNull
import com.gbox.android.data.intOrNull
import com.gbox.android.data.objOrNull
import com.gbox.android.data.strOrNull
import com.gbox.android.nativebridge.GboxNative
import com.gbox.android.system.GboxTileService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.put

enum class VpnState {
    STOPPED,
    STARTING,
    RUNNING,
    RECONNECTING,
    ERROR,
}

data class VpnRuntimeStatus(
    val state: VpnState = VpnState.STOPPED,
    val message: String? = null,
    val startedAtElapsedMs: Long = 0L,
)

class GboxVpnService : VpnService() {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var activeTunPfd: ParcelFileDescriptor? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var screenReceiver: BroadcastReceiver? = null
    private var lastNetworkChangeMs: Long = 0L
    private val networkLock = Any()
    private val availableNetworks = LinkedHashMap<Network, NetworkCapabilities>()
    private var lastPrimaryNetwork: Network? = null

    override fun onCreate() {
        super.onCreate()
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpnInternal()
                return START_NOT_STICKY
            }
            ACTION_REBUILD -> {
                serviceScope.launch { rebuildTunInternal() }
                return START_STICKY
            }
            ACTION_START, null -> {
                // intent == null 对应 START_STICKY 重拉或系统 Always-on VPN 自动拉起
                startForegroundSafe()
                serviceScope.launch { startVpnInternal() }
                return START_STICKY
            }
            else -> return START_STICKY
        }
    }

    override fun onRevoke() {
        stopVpnInternal()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpnInternal()
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun startForegroundSafe() {
        val notification = buildNotification("正在建立连接…")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun ensureNotificationChannel() {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        val existing = nm.getNotificationChannel(CHANNEL_ID)
        if (existing == null) {
            val ch = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.vpn_channel_name),
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                setShowBadge(false)
            }
            nm.createNotificationChannel(ch)
        }
    }

    private fun buildNotification(text: String): Notification {
        val launchIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, GboxVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        return Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_gbox_tile)
            .setContentTitle(getString(R.string.vpn_notification_title))
            .setContentText(text)
            .setContentIntent(launchIntent)
            .setOngoing(true)
            .addAction(
                Notification.Action.Builder(
                    null,
                    "断开",
                    stopIntent,
                ).build(),
            )
            .build()
    }

    private fun updateNotification(text: String) {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        nm.notify(NOTIFICATION_ID, buildNotification(text))
    }

    @Synchronized
    private fun startVpnInternal() {
        if (_status.value.state == VpnState.RUNNING) return
        _status.value = VpnRuntimeStatus(VpnState.STARTING)
        GboxTileService.requestTileRefresh(this)

        try {
            val app = GboxApplication.instance
            val toml = app.storage.readConfigToml()
            val plan = GboxNative.configAction("extract_vpn_plan") {
                put("toml", toml)
            }.getOrThrow()

            val initialPfd = establishVpnBuilder(plan, geometry = null)
                ?: error("VPN 权限未授予或系统拒绝创建虚拟网卡")
            val detachedFd = initialPfd.detachFd()

            val startData = GboxNative.parseEnvelope(
                GboxNative.nativeStartKernel(toml, detachedFd),
            ).getOrThrow()

            val geom = startData.objOrNull("geometry")
            val nets = geom.arrayOrEmpty("networks")
            if (nets.isNotEmpty()) {
                val finalPfd = establishVpnBuilder(plan, geometry = geom)
                if (finalPfd != null) {
                    val newFd = finalPfd.detachFd()
                    GboxNative.parseEnvelope(GboxNative.nativeRebindTunFd(newFd)).getOrThrow()
                }
            }

            registerNetworkMonitor()
            registerScreenMonitor()
            _status.value = VpnRuntimeStatus(
                state = VpnState.RUNNING,
                startedAtElapsedMs = SystemClock.elapsedRealtime(),
            )
            val netCount = nets.size
            val modeText = if (app.storage.keepAliveReachable) " · 后台保持可达" else ""
            updateNotification("已连接 · $netCount 个虚拟网络$modeText")
            GboxTileService.requestTileRefresh(this)
        } catch (t: Throwable) {
            runCatching { GboxNative.nativeStopKernel() }
            _status.value = VpnRuntimeStatus(VpnState.ERROR, t.message ?: "启动失败")
            GboxTileService.requestTileRefresh(this)
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    @Synchronized
    private fun rebuildTunInternal() {
        if (_status.value.state != VpnState.RUNNING) return
        try {
            val app = GboxApplication.instance
            val toml = app.storage.readConfigToml()
            val plan = GboxNative.configAction("extract_vpn_plan") {
                put("toml", toml)
            }.getOrThrow()
            val geomResp = GboxNative.localRpc("daemon.status")
            val geom = if (geomResp.ok) {
                GboxNative.configAction("extract_vpn_plan") { put("toml", toml) }.getOrNull()
            } else {
                null
            }
            // 读取当前运行几何拓扑
            val activeGeom = fetchActiveGeometry() ?: geom
            val newPfd = establishVpnBuilder(plan, geometry = activeGeom) ?: return
            val newFd = newPfd.detachFd()
            GboxNative.parseEnvelope(GboxNative.nativeRebindTunFd(newFd)).getOrThrow()
        } catch (t: Throwable) {
            _status.value = VpnRuntimeStatus(VpnState.ERROR, t.message ?: "重建 VPN 失败")
        }
    }

    private fun fetchActiveGeometry(): JsonObject? {
        val netsResp = GboxNative.localRpc("net.list")
        val statusResp = GboxNative.localRpc("daemon.status")
        if (!netsResp.ok || !statusResp.ok) return null
        val nets = netsResp.data.asJsonObjectOrNull().arrayOrEmpty("networks")
        val upNets = nets.filter {
            it.asJsonObjectOrNull().strOrNull("state") == "up"
        }
        return kotlinx.serialization.json.buildJsonObject {
            put("networks", JsonArray(upNets.mapNotNull { el ->
                val obj = el.asJsonObjectOrNull() ?: return@mapNotNull null
                kotlinx.serialization.json.buildJsonObject {
                    obj["virtual_ipv4"]?.let { put("local_v4", it) }
                    obj["prefix_len"]?.let { put("prefix_len", it) }
                    obj["virtual_ipv6"]?.let { put("local_v6", it) }
                    obj["exported_subnets"]?.let { put("remote_subnets", it) }
                }
            }))
        }
    }

    private fun establishVpnBuilder(plan: JsonObject, geometry: JsonObject?): ParcelFileDescriptor? {
        val mtu = plan.intOrNull("mtu") ?: 1380
        val proxyEnabled = plan.boolOrNull("proxy_enabled") == true
        val hasNonDirect = plan.boolOrNull("has_non_direct_rules") == true
        val fakeipEnabled = plan.boolOrNull("fakeip_enabled") == true
        val hijackDns53 = plan.boolOrNull("hijack_tun_53") != false

        val builder = Builder()
            .setSession("Gbox")
            .setMtu(mtu)

        // 关键架构防环路：自身包名必须排除在 VPN 外，使 P2P/L4 物理出站套接字 100% 绕过 TUN；
        // 跨虚网远程控制由 KernelHub 经用户态 tcp_ip 虚拟通道直连。
        runCatching { builder.addDisallowedApplication(packageName) }

        val bypassPkgs = plan.arrayOrEmpty("bypass_packages")
        for (item in bypassPkgs) {
            val pkg = item.asStringOrNull()?.trim().orEmpty()
            if (pkg.isNotEmpty() && pkg != packageName) {
                try {
                    builder.addDisallowedApplication(pkg)
                } catch (_: PackageManager.NameNotFoundException) {
                    // 未安装应用安全跳过
                }
            }
        }

        val nets = geometry.arrayOrEmpty("networks")
        var hasV4Address = false
        var hasV6Address = false
        for (el in nets) {
            val n = el.asJsonObjectOrNull() ?: continue
            val v4 = n.strOrNull("local_v4")
            val prefix = n.intOrNull("prefix_len") ?: 24
            if (!v4.isNullOrBlank()) {
                builder.addAddress(v4, prefix)
                networkPrefixAddressV4(v4, prefix)?.let { builder.addRoute(it, prefix) }
                hasV4Address = true
            }
            val v6 = n.strOrNull("local_v6")
            if (!v6.isNullOrBlank()) {
                builder.addAddress(v6, 64)
                networkPrefixAddressV6(v6, 64)?.let { builder.addRoute(it, 64) }
                hasV6Address = true
            }
            val subnets = n.arrayOrEmpty("remote_subnets")
            for (sub in subnets) {
                val cidr = sub.asStringOrNull() ?: continue
                addCidrRoute(builder, cidr)
            }
        }

        if (!hasV4Address) {
            // Android VpnService.Builder 至少要求一个虚拟地址（纯代理模式兜底）
            builder.addAddress("100.64.255.2", 32)
        }

        // 所有接管网段完全由 Rust 规则编译器统一计算下发（零客户端静态硬编码）
        val compiledV4 = geometry?.arrayOrEmpty("routes_v4")?.takeIf { it.isNotEmpty() }
            ?: plan.arrayOrEmpty("routes_v4")
        val compiledV6 = geometry?.arrayOrEmpty("routes_v6")?.takeIf { it.isNotEmpty() }
            ?: plan.arrayOrEmpty("routes_v6")
        for (el in compiledV4) {
            val cidr = el.asStringOrNull() ?: continue
            addCidrRoute(builder, cidr)
        }
        if (hasV6Address) {
            for (el in compiledV6) {
                val cidr = el.asStringOrNull() ?: continue
                addCidrRoute(builder, cidr)
            }
        }
        // 冲突映射段仅在包含虚拟网直通路由时一并兜底覆盖
        if (hasV4Address) {
            builder.addRoute("100.124.0.0", 14)
        }

        if (hijackDns53) {
            builder.addDnsServer("198.18.0.2")
        }

        return builder.establish()?.also { newPfd ->
            activeTunPfd = null // fd 所有权已移交 native 层
        }
    }

    private fun addCidrRoute(builder: Builder, rawCidr: String) {
        val clean = rawCidr.substringBefore(',').trim()
        val parts = clean.split('/', limit = 2)
        if (parts.size != 2) return
        val ip = parts[0].trim()
        val prefix = parts[1].trim().toIntOrNull() ?: return
        runCatching { builder.addRoute(ip, prefix) }
    }

    private fun registerNetworkMonitor() {
        if (networkCallback != null) return
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val caps = cm.getNetworkCapabilities(network) ?: return
                handleUpstreamUpdate(network, caps, removed = false)
            }

            override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
                handleUpstreamUpdate(network, networkCapabilities, removed = false)
            }

            override fun onLost(network: Network) {
                handleUpstreamUpdate(network, null, removed = true)
            }
        }
        networkCallback = cb
        runCatching { cm.registerNetworkCallback(req, cb) }
    }

    private fun networkPriorityScore(caps: NetworkCapabilities): Int {
        val transportScore = when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> 300
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 200
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> 100
            else -> 50
        }
        val validatedBonus =
            if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) 10 else 0
        return transportScore + validatedBonus
    }

    private fun handleUpstreamUpdate(
        network: Network,
        caps: NetworkCapabilities?,
        removed: Boolean,
    ) {
        val (primary, previous) = synchronized(networkLock) {
            if (removed || caps == null || caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                availableNetworks.remove(network)
            } else {
                availableNetworks[network] = caps
            }
            val next = availableNetworks.entries
                .maxByOrNull { networkPriorityScore(it.value) }
                ?.key
            val prev = lastPrimaryNetwork
            if (next != null) {
                lastPrimaryNetwork = next
            }
            next to prev
        }

        if (primary == null) {
            if (_status.value.state == VpnState.RUNNING) {
                _status.value = _status.value.copy(state = VpnState.RECONNECTING)
                updateNotification("网络切换中，正在自动重连…")
                GboxTileService.requestTileRefresh(this)
            }
            return
        }

        if (previous != null && previous != primary) {
            notifyNetworkSwitch()
        } else if (_status.value.state == VpnState.RECONNECTING) {
            _status.value = _status.value.copy(state = VpnState.RUNNING)
            updateNotification("已连接")
            GboxTileService.requestTileRefresh(this)
        }
    }

    private fun notifyNetworkSwitch() {
        val now = SystemClock.elapsedRealtime()
        if (now - lastNetworkChangeMs < 500L) return
        lastNetworkChangeMs = now
        _status.value = _status.value.copy(state = VpnState.RECONNECTING)
        updateNotification("检测到网络切换，正在恢复连接…")
        GboxTileService.requestTileRefresh(this)
        serviceScope.launch {
            // 等待系统路由规则切换生效后再重建 P2P 探测与清除旧路径
            kotlinx.coroutines.delay(250L)
            runCatching { GboxNative.nativeOnNetworkChanged() }
            if (_status.value.state == VpnState.RECONNECTING) {
                _status.value = _status.value.copy(state = VpnState.RUNNING)
                updateNotification("已连接")
                GboxTileService.requestTileRefresh(this@GboxVpnService)
            }
        }
    }

    private fun registerScreenMonitor() {
        if (screenReceiver != null) return
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_SCREEN_ON)
        }
        val recv = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                val pm = getSystemService(PowerManager::class.java)
                val interactive = pm?.isInteractive ?: true
                isScreenInteractive = interactive
            }
        }
        screenReceiver = recv
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(recv, filter, RECEIVER_NOT_EXPORTED)
        } else {
            @Suppress("UnspecifiedRegisterReceiverFlag")
            registerReceiver(recv, filter)
        }
    }

    @Synchronized
    private fun stopVpnInternal() {
        networkCallback?.let { cb ->
            runCatching { getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb) }
        }
        networkCallback = null
        screenReceiver?.let { recv ->
            runCatching { unregisterReceiver(recv) }
        }
        screenReceiver = null
        synchronized(networkLock) {
            availableNetworks.clear()
            lastPrimaryNetwork = null
        }
        runCatching { GboxNative.nativeStopKernel() }
        runCatching { activeTunPfd?.close() }
        activeTunPfd = null
        _status.value = VpnRuntimeStatus(VpnState.STOPPED)
        GboxTileService.requestTileRefresh(this)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    companion object {
        const val ACTION_START = "com.gbox.android.vpn.START"
        const val ACTION_STOP = "com.gbox.android.vpn.STOP"
        const val ACTION_REBUILD = "com.gbox.android.vpn.REBUILD"
        private const val CHANNEL_ID = "gbox_vpn"
        private const val NOTIFICATION_ID = 1001

        private val _status = MutableStateFlow(VpnRuntimeStatus())
        val status: StateFlow<VpnRuntimeStatus> = _status.asStateFlow()

        @Volatile
        var isScreenInteractive: Boolean = true
            private set

        fun start(context: Context) {
            val intent = Intent(context, GboxVpnService::class.java).apply { action = ACTION_START }
            context.startForegroundService(intent)
        }

        fun stop(context: Context) {
            val intent = Intent(context, GboxVpnService::class.java).apply { action = ACTION_STOP }
            context.startService(intent)
        }

        fun rebuildIfRunning(context: Context) {
            if (_status.value.state == VpnState.RUNNING) {
                val intent = Intent(context, GboxVpnService::class.java).apply { action = ACTION_REBUILD }
                context.startService(intent)
            }
        }

        private fun networkPrefixAddressV4(ip: String, prefix: Int): String? {
            val parts = ip.split('.')
            if (parts.size != 4) return null
            var addr = 0L
            for (p in parts) {
                val v = p.toLongOrNull() ?: return null
                addr = (addr shl 8) or (v and 0xFF)
            }
            val mask = if (prefix <= 0) 0L else (-1L shl (32 - prefix)) and 0xFFFFFFFFL
            val net = addr and mask
            return "${(net shr 24) and 0xFF}.${(net shr 16) and 0xFF}.${(net shr 8) and 0xFF}.${net and 0xFF}"
        }

        private fun networkPrefixAddressV6(ip: String, prefix: Int): String? {
            return runCatching {
                val bytes = java.net.InetAddress.getByName(ip).address
                if (bytes.size != 16) return null
                var remaining = prefix
                for (i in bytes.indices) {
                    if (remaining >= 8) {
                        remaining -= 8
                    } else if (remaining > 0) {
                        val mask = (0xFF shl (8 - remaining)) and 0xFF
                        bytes[i] = (bytes[i].toInt() and mask).toByte()
                        remaining = 0
                    } else {
                        bytes[i] = 0
                    }
                }
                java.net.InetAddress.getByAddress(bytes).hostAddress
            }.getOrNull()
        }
    }
}
