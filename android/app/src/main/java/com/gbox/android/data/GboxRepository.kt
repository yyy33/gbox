package com.gbox.android.data

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import com.gbox.android.GboxApplication
import com.gbox.android.nativebridge.GboxNative
import com.gbox.android.nativebridge.RpcResponse
import com.gbox.android.system.ShortcutHelper
import com.gbox.android.vpn.GboxVpnService
import com.gbox.android.vpn.VpnState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

class GboxRepository(private val context: Context) {
    private val app get() = GboxApplication.instance
    private val json = Json { ignoreUnknownKeys = true; isLenient = true }

    private val _state = MutableStateFlow(GboxUiState())
    val state: StateFlow<GboxUiState> = _state.asStateFlow()

    private var prevUpBytes: Long = 0L
    private var prevDownBytes: Long = 0L
    private var prevSampleMs: Long = 0L

    private fun rpc(method: String, params: JsonObject = JsonObject(emptyMap())): RpcResponse {
        val resp = when (val t = _state.value.target) {
            is DeviceTarget.Local -> GboxNative.localRpc(method, params)
            is DeviceTarget.Remote -> GboxNative.remoteRpc(t.virtualIp, method, params)
        }
        return if (!resp.ok && resp.error?.contains("KernelHub is not running", ignoreCase = true) == true) {
            resp.copy(error = "请先在总览启动服务")
        } else {
            resp
        }
    }

    suspend fun switchTarget(target: DeviceTarget) {
        prevUpBytes = 0L
        prevDownBytes = 0L
        prevSampleMs = 0L
        _state.update {
            it.copy(
                target = target,
                uptimeSec = 0L,
                traffic = TrafficStats(),
                networks = emptyList(),
                peersByNetwork = emptyMap(),
                nodes = emptyList(),
                groups = emptyList(),
                profiles = emptyList(),
                activeRules = emptyList(),
                viewedProfile = null,
                viewedRules = emptyList(),
                ruleProviders = emptyList(),
                dnsStatus = null,
                connections = emptyList(),
                logs = emptyList(),
                capabilities = emptySet(),
                configJson = null,
                rawToml = "",
                rollback = RollbackInfo(),
                bannerMessage = null,
                isRefreshing = true,
            )
        }
        refreshAll()
    }

    suspend fun refreshAll() = withContext(Dispatchers.IO) {
        _state.update { it.copy(isRefreshing = true) }
        try {
            val keyRes = GboxNative.configAction("key_show").getOrNull()
            val localPub = keyRes.strOrNull("node_pub").orEmpty()
            val isRunning = GboxVpnService.status.value.state == VpnState.RUNNING ||
                GboxVpnService.status.value.state == VpnState.RECONNECTING

            if (!isRunning) {
                val currentToml: String
                val configObj: JsonObject?
                if (!_state.value.isRemote) {
                    currentToml = app.storage.readConfigToml()
                    configObj = GboxNative.configAction("toml_to_json") { put("toml", currentToml) }
                        .getOrNull().objOrNull("config")
                } else {
                    currentToml = ""
                    configObj = null
                }
                val offlineProfiles = parseOfflineProfiles(configObj)
                val activeProf = configObj.strOrNull("active_profile")
                    ?: offlineProfiles.firstOrNull()?.name ?: "default"
                val viewedProf = _state.value.viewedProfile ?: activeProf
                val snapshot = if (!_state.value.isRemote && currentToml.isNotBlank()) {
                    GboxNative.configAction("proxy_snapshot") {
                        put("toml", currentToml)
                        put("viewed_profile", viewedProf)
                    }.getOrNull()
                } else {
                    null
                }
                val activeRulesObj = snapshot.objOrNull("active_rules")
                val viewedRulesObj = snapshot.objOrNull("viewed_rules") ?: activeRulesObj
                val offlineNets = parseOfflineNetworks(configObj)
                val offlineNodes = parseNodes(snapshot)
                val offlineGroups = parseGroups(snapshot)
                val offlineProviders = parseProviders(activeRulesObj)
                val devName = configObj.objOrNull("device").strOrNull("name")
                    ?.takeIf { it.isNotBlank() && !it.equals("localhost", ignoreCase = true) }
                    ?: Build.MODEL
                _state.update {
                    it.copy(
                        localDeviceName = if (!it.isRemote) devName else it.localDeviceName,
                        localNodePub = localPub,
                        activeProfile = activeProf,
                        networks = offlineNets,
                        nodes = offlineNodes,
                        groups = offlineGroups,
                        profiles = offlineProfiles,
                        activeRules = parseRules(activeRulesObj),
                        viewedProfile = viewedProf,
                        viewedRules = parseRules(viewedRulesObj),
                        ruleProviders = offlineProviders,
                        configJson = configObj,
                        rawToml = currentToml,
                        traffic = TrafficStats(),
                        uptimeSec = 0L,
                        bannerMessage = if (it.isRemote) "请先在总览启动本机虚拟通道以连入远端设备" else null,
                        isRefreshing = false,
                    )
                }
                if (!_state.value.isRemote) {
                    ShortcutHelper.publishDynamicShortcuts(
                        context,
                        offlineProfiles.map { it.name },
                        offlineNets.map { it.name },
                    )
                }
                return@withContext
            }

            val statusResp = rpc("daemon.status")
            if (_state.value.isRemote && !statusResp.ok) {
                _state.update {
                    it.copy(
                        localNodePub = localPub,
                        uptimeSec = 0L,
                        traffic = TrafficStats(),
                        networks = emptyList(),
                        peersByNetwork = emptyMap(),
                        nodes = emptyList(),
                        groups = emptyList(),
                        profiles = emptyList(),
                        activeRules = emptyList(),
                        viewedRules = emptyList(),
                        ruleProviders = emptyList(),
                        dnsStatus = null,
                        connections = emptyList(),
                        logs = emptyList(),
                        capabilities = emptySet(),
                        configJson = null,
                        rawToml = "",
                        rollback = RollbackInfo(),
                        bannerMessage = statusResp.error ?: "无法连接远端设备",
                        isRefreshing = false,
                    )
                }
                return@withContext
            }

            val currentToml: String
            val configObj: JsonObject?
            if (!_state.value.isRemote) {
                currentToml = app.storage.readConfigToml()
                configObj = GboxNative.configAction("toml_to_json") { put("toml", currentToml) }
                    .getOrNull().objOrNull("config")
            } else {
                val pulled = rpc("config.pull")
                if (pulled.ok) {
                    currentToml = pulled.data.asJsonObjectOrNull().strOrNull("toml").orEmpty()
                    configObj = GboxNative.configAction("toml_to_json") { put("toml", currentToml) }
                        .getOrNull().objOrNull("config")
                } else {
                    currentToml = ""
                    configObj = null
                }
            }

            val netsResp = rpc("net.list")
            val nodesResp = rpc("node.list")
            val groupsResp = rpc("group.list")
            val profResp = rpc("profile.list")
            val dnsResp = rpc("dns.status")
            val connResp = rpc("daemon.conn", buildJsonObject { put("limit", 128) })
            val logResp = rpc("daemon.log", buildJsonObject { put("limit", 120) })

            val statusObj = if (statusResp.ok) statusResp.data.asJsonObjectOrNull() else null
            val activeProf = statusObj.strOrNull("active_profile")
                ?: _state.value.activeProfile
            val viewedProf = _state.value.viewedProfile ?: activeProf
            val activeRuleResp = rpc("rule.list", buildJsonObject { put("profile", activeProf) })
            val viewedRuleResp = if (viewedProf == activeProf) {
                activeRuleResp
            } else {
                rpc("rule.list", buildJsonObject { put("profile", viewedProf) })
            }

            val nets = if (netsResp.ok) parseNetworks(netsResp.data.asJsonObjectOrNull()) else emptyList()
            val peersMap = mutableMapOf<String, List<PeerInfo>>()
            for (n in nets.filter { it.state == "up" }) {
                val pr = rpc("net.peers", buildJsonObject { put("name", n.name) })
                if (pr.ok) {
                    peersMap[n.name] = parsePeers(pr.data.asJsonObjectOrNull())
                }
            }

            val traffic = computeTraffic(statusObj)
            val rbObj = statusObj.objOrNull("rollback")
            val rb = RollbackInfo(
                pending = rbObj.boolOrNull("pending") == true,
                remainingSec = rbObj.longOrNull("remaining_sec") ?: 0L,
            )
            val caps = statusObj.arrayOrEmpty("capabilities")
                .mapNotNull { it.asStringOrNull() }.toSet()
            val devName = statusObj.strOrNull("device_name")
                ?: _state.value.localDeviceName
            val profiles = if (profResp.ok) parseProfiles(profResp.data.asJsonObjectOrNull()) else emptyList()

            _state.update {
                it.copy(
                    localDeviceName = if (!it.isRemote) devName else it.localDeviceName,
                    localNodePub = localPub,
                    uptimeSec = statusObj.longOrNull("uptime_sec") ?: 0L,
                    activeProfile = activeProf,
                    traffic = traffic,
                    networks = nets,
                    peersByNetwork = peersMap,
                    nodes = if (nodesResp.ok) parseNodes(nodesResp.data.asJsonObjectOrNull()) else emptyList(),
                    groups = if (groupsResp.ok) parseGroups(groupsResp.data.asJsonObjectOrNull()) else emptyList(),
                    profiles = profiles,
                    activeRules = if (activeRuleResp.ok) parseRules(activeRuleResp.data.asJsonObjectOrNull()) else emptyList(),
                    viewedProfile = viewedProf,
                    viewedRules = if (viewedRuleResp.ok) parseRules(viewedRuleResp.data.asJsonObjectOrNull()) else emptyList(),
                    ruleProviders = if (activeRuleResp.ok) parseProviders(activeRuleResp.data.asJsonObjectOrNull()) else emptyList(),
                    dnsStatus = if (dnsResp.ok) dnsResp.data.asJsonObjectOrNull() else null,
                    connections = if (connResp.ok) parseConnections(connResp.data.asJsonObjectOrNull()) else emptyList(),
                    logs = if (logResp.ok) parseLogs(logResp.data.asJsonObjectOrNull()) else emptyList(),
                    capabilities = caps,
                    configJson = configObj ?: it.configJson,
                    rawToml = currentToml.ifEmpty { it.rawToml },
                    rollback = rb,
                    bannerMessage = if (!statusResp.ok) statusResp.error else null,
                    isRefreshing = false,
                )
            }

            if (!_state.value.isRemote) {
                ShortcutHelper.publishDynamicShortcuts(
                    context,
                    profiles.map { it.name },
                    nets.map { it.name },
                )
            }
        } catch (t: Throwable) {
            _state.update { it.copy(isRefreshing = false, bannerMessage = t.message) }
        }
    }

    private fun computeTraffic(statusObj: JsonObject?): TrafficStats {
        val tObj = statusObj.objOrNull("traffic") ?: return TrafficStats()
        val up = tObj.longOrNull("up_bytes") ?: 0L
        val down = tObj.longOrNull("down_bytes") ?: 0L
        val active = tObj.intOrNull("active_connections") ?: 0
        val now = System.currentTimeMillis()
        val (upRate, downRate) = if (prevSampleMs > 0L && now > prevSampleMs && up >= prevUpBytes && down >= prevDownBytes) {
            val dtMs = now - prevSampleMs
            (((up - prevUpBytes) * 1000L) / dtMs) to (((down - prevDownBytes) * 1000L) / dtMs)
        } else {
            0L to 0L
        }
        prevUpBytes = up
        prevDownBytes = down
        prevSampleMs = now
        return TrafficStats(up, down, upRate, downRate, active)
    }

    suspend fun setViewedProfile(name: String) {
        _state.update { it.copy(viewedProfile = name) }
        refreshAll()
    }

    suspend fun mutateProfile(op: String, params: JsonObject): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            val isRunning = GboxVpnService.status.value.state == VpnState.RUNNING
            if (!_state.value.isRemote && !isRunning) {
                GboxNative.configAction("profile_mutate") {
                    put("op", op)
                    put("params", params)
                }.getOrThrow()
            } else {
                val res = rpc("profile.$op", params)
                if (!res.ok) error(res.error ?: "分流方案变更失败")
                if (!_state.value.isRemote && op == "use") {
                    GboxVpnService.rebuildIfRunning(context)
                }
            }
            refreshAll()
            "ok"
        }
    }

    /**
     * 修改结构化配置（本机直接原子生效，远端走 `config.push` 启动 30s 防变砖确认条）。
     */
    suspend fun saveEditedConfig(transform: (JsonObject) -> JsonObject): Result<Unit> =
        withContext(Dispatchers.IO) {
            runCatching {
                val currentObj = _state.value.configJson ?: run {
                    val raw = if (!_state.value.isRemote) {
                        app.storage.readConfigToml()
                    } else {
                        val pulled = rpc("config.pull")
                        if (!pulled.ok) error(pulled.error ?: "读取远端配置失败")
                        pulled.data.asJsonObjectOrNull().strOrNull("toml").orEmpty()
                    }
                    GboxNative.configAction("toml_to_json") { put("toml", raw) }
                        .getOrThrow().objOrNull("config") ?: error("配置解析失败")
                }

                val updated = transform(currentObj)
                val renderedToml = GboxNative.configAction("json_to_toml") {
                    put("config", updated)
                    put("skip_fs_check", _state.value.isRemote)
                }.getOrThrow().strOrNull("toml") ?: error("生成 TOML 失败")

                applyRawToml(renderedToml).getOrThrow()
            }
        }

    suspend fun applyRawToml(rawToml: String): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            if (!_state.value.isRemote) {
                GboxNative.configAction("apply_local_toml") {
                    put("toml", rawToml)
                }.getOrThrow()
                GboxVpnService.rebuildIfRunning(context)
            } else {
                val res = rpc("config.push", buildJsonObject { put("toml", rawToml) })
                if (!res.ok) error(res.error ?: "推送远端配置失败")
            }
            refreshAll()
        }
    }

    suspend fun confirmRemoteConfig(): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            val res = rpc("config.confirm")
            if (!res.ok) error(res.error ?: "确认失败")
            refreshAll()
        }
    }

    suspend fun rollbackRemoteConfig(): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            val res = rpc("config.rollback")
            if (!res.ok) error(res.error ?: "撤销失败")
            refreshAll()
        }
    }

    suspend fun toggleNetwork(name: String, enable: Boolean): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            val isRunning = GboxVpnService.status.value.state == VpnState.RUNNING
            if (!_state.value.isRemote && !isRunning) {
                saveEditedConfig { cfg ->
                    val nets = cfg.arrayOrEmpty("networks")
                    val updatedNets = JsonArray(nets.mapNotNull { el ->
                        val o = el.asJsonObjectOrNull() ?: return@mapNotNull null
                        if (o.strOrNull("name").equals(name, ignoreCase = true)) {
                            JsonObject(o + ("enabled" to JsonPrimitive(enable)))
                        } else {
                            o
                        }
                    })
                    JsonObject(cfg + ("networks" to updatedNets))
                }.getOrThrow()
                return@runCatching
            }
            val res = rpc(if (enable) "net.up" else "net.down", buildJsonObject { put("name", name) })
            if (!res.ok) error(res.error ?: "切换网络失败")
            if (!_state.value.isRemote) GboxVpnService.rebuildIfRunning(context)
            refreshAll()
        }
    }

    suspend fun createNetwork(name: String, ipPrefix: String?): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            val data = GboxNative.configAction("net_create") {
                put("name", name)
                if (!ipPrefix.isNullOrBlank()) put("ip_prefix", ipPrefix)
            }.getOrThrow()
            val toml = data.strOrNull("toml")
            if (toml != null && GboxVpnService.status.value.state == VpnState.RUNNING) {
                GboxNative.configAction("apply_local_toml") { put("toml", toml) }.getOrThrow()
                GboxVpnService.rebuildIfRunning(context)
            }
            refreshAll()
            data.strOrNull("invite").orEmpty()
        }
    }

    suspend fun joinNetwork(uri: String): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            val data = GboxNative.configAction("net_join") { put("uri", uri) }.getOrThrow()
            val toml = data.strOrNull("toml")
            if (toml != null && GboxVpnService.status.value.state == VpnState.RUNNING) {
                GboxNative.configAction("apply_local_toml") { put("toml", toml) }.getOrThrow()
                GboxVpnService.rebuildIfRunning(context)
            }
            refreshAll()
            data.strOrNull("network_name").orEmpty()
        }
    }

    suspend fun getInviteUri(networkName: String): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            if (_state.value.isRemote) {
                val res = rpc("net.invite", buildJsonObject { put("name", networkName) })
                if (!res.ok) error(res.error ?: "远端无法签发邀请")
                res.data.asJsonObjectOrNull().strOrNull("invite").orEmpty()
            } else {
                val data = GboxNative.configAction("net_invite") { put("name", networkName) }.getOrThrow()
                data.strOrNull("invite").orEmpty()
            }
        }
    }

    suspend fun grantOrRevokePeer(
        networkName: String,
        nodePub: String,
        caps: String? = null,
        revokeReason: String? = null,
    ): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            if (revokeReason != null) {
                GboxNative.configAction("net_revoke") {
                    put("name", networkName)
                    put("node_pub", nodePub)
                    put("reason", revokeReason)
                }.getOrThrow()
            } else {
                GboxNative.configAction("net_grant") {
                    put("name", networkName)
                    put("node_pub", nodePub)
                    put("caps", caps ?: "l3_mesh")
                }.getOrThrow()
            }
            refreshAll()
        }
    }

    suspend fun selectGroupMember(group: String, member: String): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            val isRunning = GboxVpnService.status.value.state == VpnState.RUNNING ||
                GboxVpnService.status.value.state == VpnState.RECONNECTING
            if (!isRunning && !_state.value.isRemote) {
                error("服务未运行，请在总览启动后再切换当前出口节点")
            }
            val res = rpc("group.select", buildJsonObject {
                put("group", group)
                put("member", member)
            })
            if (!res.ok) error(res.error ?: "切换节点失败")
            refreshAll()
        }
    }

    suspend fun testNodes(name: String? = null): Result<JsonArray> = withContext(Dispatchers.IO) {
        runCatching {
            val res = rpc("node.test", buildJsonObject {
                if (name != null) put("name", name)
            })
            if (!res.ok) error(res.error ?: "测速失败")
            refreshAll()
            res.data.asJsonObjectOrNull()?.get("results").asJsonArray()
        }
    }

    suspend fun updateSubscriptions(name: String? = null): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            val isRunning = GboxVpnService.status.value.state == VpnState.RUNNING ||
                GboxVpnService.status.value.state == VpnState.RECONNECTING
            if (!isRunning && !_state.value.isRemote) {
                GboxNative.configAction("sub_update") {
                    if (name != null) put("name", name)
                }.getOrThrow()
            } else {
                val res = rpc("sub.update", buildJsonObject {
                    if (name != null) put("name", name)
                })
                if (!res.ok) error(res.error ?: "更新订阅失败")
            }
            refreshAll()
        }
    }

    suspend fun updateRuleProviders(name: String? = null): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            val isRunning = GboxVpnService.status.value.state == VpnState.RUNNING ||
                GboxVpnService.status.value.state == VpnState.RECONNECTING
            if (!isRunning && !_state.value.isRemote) {
                GboxNative.configAction("rule_update") {
                    if (name != null) put("name", name)
                }.getOrThrow()
            } else {
                val res = rpc("rule.update", buildJsonObject {
                    if (name != null) put("name", name)
                })
                if (!res.ok) error(res.error ?: "更新规则集失败")
            }
            refreshAll()
        }
    }

    suspend fun testRule(hostOrIp: String, port: Int, uid: Int?, profile: String?): Result<JsonObject> =
        withContext(Dispatchers.IO) {
            runCatching {
                val isRunning = GboxVpnService.status.value.state == VpnState.RUNNING ||
                    GboxVpnService.status.value.state == VpnState.RECONNECTING
                if (!isRunning && !_state.value.isRemote) {
                    GboxNative.configAction("rule_test") {
                        put("target", hostOrIp)
                        put("port", port)
                        if (uid != null) put("uid", uid)
                        if (!profile.isNullOrBlank()) put("profile", profile)
                    }.getOrThrow()
                } else {
                    val res = rpc("rule.test", buildJsonObject {
                        put("host_or_ip", hostOrIp)
                        put("port", port)
                        if (uid != null) put("uid", uid)
                        if (!profile.isNullOrBlank()) put("profile", profile)
                    })
                    if (!res.ok) error(res.error ?: "规则测试失败")
                    res.data.asJsonObjectOrNull() ?: JsonObject(emptyMap())
                }
            }
        }

    suspend fun resolveDns(domain: String, qtype: String = "A"): Result<JsonObject> =
        withContext(Dispatchers.IO) {
            runCatching {
                val res = rpc("dns.resolve", buildJsonObject {
                    put("domain", domain)
                    put("qtype", qtype)
                })
                if (!res.ok) error(res.error ?: "DNS 解析失败")
                res.data.asJsonObjectOrNull() ?: JsonObject(emptyMap())
            }
        }

    suspend fun flushDns(): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            val res = rpc("dns.flush")
            if (!res.ok) error(res.error ?: "清空 DNS 缓存失败")
            refreshAll()
        }
    }

    suspend fun loadInstalledApps(): List<InstalledAppInfo> = withContext(Dispatchers.IO) {
        val pm = context.packageManager
        val flags = PackageManager.GET_META_DATA
        pm.getInstalledApplications(flags)
            .asSequence()
            .filter { it.packageName != context.packageName }
            .map { info ->
                InstalledAppInfo(
                    packageName = info.packageName,
                    label = pm.getApplicationLabel(info)?.toString()?.ifBlank { info.packageName }
                        ?: info.packageName,
                    uid = info.uid,
                    icon = runCatching { pm.getApplicationIcon(info) }.getOrNull(),
                )
            }
            .sortedBy { it.label.lowercase() }
            .toList()
    }

    private fun parseNetworks(obj: JsonObject?): List<NetworkSummary> =
        obj.arrayOrEmpty("networks").mapNotNull { el ->
            val n = el.asJsonObjectOrNull() ?: return@mapNotNull null
            NetworkSummary(
                name = n.strOrNull("name").orEmpty(),
                state = n.strOrNull("state") ?: "down",
                virtualIpv4 = n.strOrNull("virtual_ipv4"),
                prefixLen = n.intOrNull("prefix_len"),
                virtualIpv6 = n.strOrNull("virtual_ipv6"),
                peersTotal = n.intOrNull("peers_total") ?: 0,
                peersDirect = n.intOrNull("peers_direct") ?: 0,
                deviceMode = n.strOrNull("device_mode") ?: "tun",
                exportedSubnets = n.arrayOrEmpty("exported_subnets").mapNotNull { it.asStringOrNull() },
            )
        }

    private fun parsePeers(obj: JsonObject?): List<PeerInfo> =
        obj.arrayOrEmpty("peers").mapNotNull { el ->
            val p = el.asJsonObjectOrNull() ?: return@mapNotNull null
            PeerInfo(
                name = p.strOrNull("name").orEmpty(),
                nodePub = p.strOrNull("node_pub").orEmpty(),
                virtualIpv4 = p.strOrNull("virtual_ipv4").orEmpty(),
                virtualIpv6 = p.strOrNull("virtual_ipv6"),
                path = p.strOrNull("path") ?: "relay",
                rttMs = p.intOrNull("rtt_ms"),
                lossRate = p["loss_rate"].asDoubleOrNull(),
                offeredCaps = p.arrayOrEmpty("offered_caps").mapNotNull { it.asStringOrNull() },
                effectiveCaps = p.arrayOrEmpty("effective_caps").mapNotNull { it.asStringOrNull() },
                advertisedSubnets = p.arrayOrEmpty("advertised_subnets").mapNotNull { it.asStringOrNull() },
            )
        }

    private fun parseNodes(obj: JsonObject?): List<NodeSummary> =
        obj.arrayOrEmpty("nodes").mapNotNull { el ->
            val n = el.asJsonObjectOrNull() ?: return@mapNotNull null
            NodeSummary(
                name = n.strOrNull("name").orEmpty(),
                server = n.strOrNull("server").orEmpty(),
                port = n.intOrNull("port") ?: 0,
                protocol = n.strOrNull("protocol").orEmpty(),
                transport = n.strOrNull("transport").orEmpty(),
                tags = n.arrayOrEmpty("tags").mapNotNull { it.asStringOrNull() },
                source = n.strOrNull("source") ?: "config",
                latencyMs = n.intOrNull("latency_ms"),
                circuitOpen = n.boolOrNull("circuit_open") == true,
                consecutiveFailures = n.intOrNull("consecutive_failures") ?: 0,
                lastError = n.strOrNull("last_error"),
            )
        }

    private fun parseGroups(obj: JsonObject?): List<GroupSummary> =
        obj.arrayOrEmpty("groups").mapNotNull { el ->
            val g = el.asJsonObjectOrNull() ?: return@mapNotNull null
            GroupSummary(
                name = g.strOrNull("name").orEmpty(),
                strategy = g.strOrNull("strategy") ?: "url_test",
                current = g.strOrNull("current"),
                members = g.arrayOrEmpty("members").mapNotNull { it.asStringOrNull() },
            )
        }

    private fun parseProfiles(obj: JsonObject?): List<ProfileSummary> =
        obj.arrayOrEmpty("profiles").mapNotNull { el ->
            val p = el.asJsonObjectOrNull() ?: return@mapNotNull null
            ProfileSummary(
                name = p.strOrNull("name").orEmpty(),
                active = p.boolOrNull("active") == true,
                rulesCount = p.intOrNull("rules_count") ?: 0,
                inheritsGlobalRules = p.boolOrNull("inherits_global_rules") == true,
            )
        }

    private fun parseRules(obj: JsonObject?): List<RuleEntry> =
        obj.arrayOrEmpty("rules").mapIndexedNotNull { idx, el ->
            val r = el.asJsonObjectOrNull() ?: return@mapIndexedNotNull null
            val conds = r.arrayOrEmpty("conditions").mapNotNull { c ->
                val co = c.asJsonObjectOrNull() ?: return@mapNotNull null
                RuleConditionEntry(
                    type = co.strOrNull("type").orEmpty(),
                    value = co.strOrNull("value"),
                )
            }
            RuleEntry(
                index = idx,
                type = r.strOrNull("type"),
                value = r.strOrNull("value"),
                conditions = conds,
                action = r.strOrNull("action") ?: "DIRECT",
                stage = r.strOrNull("stage") ?: "normal",
                hasUid = r.boolOrNull("has_uid") == true,
                androidOnly = r.boolOrNull("android_only") == true,
            )
        }

    private fun parseProviders(obj: JsonObject?): List<RuleProviderSummary> =
        obj.arrayOrEmpty("providers").mapNotNull { el ->
            val p = el.asJsonObjectOrNull() ?: return@mapNotNull null
            RuleProviderSummary(
                name = p.strOrNull("name").orEmpty(),
                domainsExact = p.intOrNull("domains_exact") ?: 0,
                domainSuffixes = p.intOrNull("domain_suffixes") ?: 0,
                v4Cidrs = p.intOrNull("v4_cidrs") ?: 0,
                v6Cidrs = p.intOrNull("v6_cidrs") ?: 0,
            )
        }

    private fun parseConnections(obj: JsonObject?): List<ConnEntry> =
        obj.arrayOrEmpty("connections").mapNotNull { el ->
            val c = el.asJsonObjectOrNull() ?: return@mapNotNull null
            ConnEntry(
                proto = c.strOrNull("proto").orEmpty(),
                src = c.strOrNull("src").orEmpty(),
                dest = c.strOrNull("dest").orEmpty(),
                matchedRule = c.strOrNull("matched_rule").orEmpty(),
                stage = c.strOrNull("stage").orEmpty(),
                uid = c.intOrNull("uid"),
                action = c.strOrNull("action").orEmpty(),
                resolvedVia = c.strOrNull("resolved_via").orEmpty(),
                timestampUnix = c.longOrNull("timestamp_unix") ?: 0L,
            )
        }.reversed()

    private fun parseLogs(obj: JsonObject?): List<LogEntry> =
        obj.arrayOrEmpty("logs").mapNotNull { el ->
            val l = el.asJsonObjectOrNull() ?: return@mapNotNull null
            LogEntry(
                source = l.strOrNull("source").orEmpty(),
                time = l.strOrNull("time").orEmpty(),
                level = l.strOrNull("level") ?: "info",
                message = l.strOrNull("message").orEmpty(),
            )
        }.reversed()

    private fun parseOfflineProfiles(cfg: JsonObject?): List<ProfileSummary> {
        val active = cfg.strOrNull("active_profile")
        val globalRulesLen = cfg.arrayOrEmpty("rules").size
        return cfg.arrayOrEmpty("profiles").mapNotNull { el ->
            val p = el.asJsonObjectOrNull() ?: return@mapNotNull null
            val name = p.strOrNull("name").orEmpty()
            val pRules = p["rules"] as? JsonArray
            ProfileSummary(
                name = name,
                active = active == name,
                rulesCount = pRules?.size ?: globalRulesLen,
                inheritsGlobalRules = pRules == null,
            )
        }
    }

    private fun parseOfflineNetworks(cfg: JsonObject?): List<NetworkSummary> =
        cfg.arrayOrEmpty("networks").mapNotNull { el ->
            val n = el.asJsonObjectOrNull() ?: return@mapNotNull null
            val enabled = n.boolOrNull("enabled") != false
            val ipStr = n.strOrNull("ip")
            NetworkSummary(
                name = n.strOrNull("name").orEmpty(),
                state = if (enabled) "ready" else "down",
                virtualIpv4 = ipStr?.substringBefore('/'),
                prefixLen = ipStr?.substringAfter('/', "")?.toIntOrNull(),
                virtualIpv6 = null,
                peersTotal = 0,
                peersDirect = 0,
                deviceMode = n.strOrNull("device_mode") ?: "tun",
                exportedSubnets = n.objOrNull("subnet").arrayOrEmpty("export").mapNotNull { it.asStringOrNull() },
            )
        }
}
