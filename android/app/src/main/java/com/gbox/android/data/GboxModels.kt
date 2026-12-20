package com.gbox.android.data

import android.graphics.drawable.Drawable
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject

enum class MainTab(val label: String) {
    OVERVIEW("总览"),
    CONNECTIONS("连接"),
    EGRESS("出口"),
    ROUTING("分流"),
    DIAGNOSTICS("诊断"),
}

sealed interface DeviceTarget {
    data object Local : DeviceTarget
    data class Remote(
        val name: String,
        val networkName: String,
        val virtualIp: String,
        val nodePub: String,
    ) : DeviceTarget
}

data class TrafficStats(
    val upBytes: Long = 0L,
    val downBytes: Long = 0L,
    val upBps: Long = 0L,
    val downBps: Long = 0L,
    val activeConnections: Int = 0,
)

data class NetworkSummary(
    val name: String,
    val state: String,
    val virtualIpv4: String?,
    val prefixLen: Int?,
    val virtualIpv6: String?,
    val peersTotal: Int,
    val peersDirect: Int,
    val deviceMode: String,
    val exportedSubnets: List<String>,
)

data class PeerInfo(
    val name: String,
    val nodePub: String,
    val virtualIpv4: String,
    val virtualIpv6: String?,
    val path: String,
    val rttMs: Int?,
    val lossRate: Double?,
    val offeredCaps: List<String>,
    val effectiveCaps: List<String>,
    val advertisedSubnets: List<String>,
)

data class NodeSummary(
    val name: String,
    val server: String,
    val port: Int,
    val protocol: String,
    val transport: String,
    val tags: List<String>,
    val source: String,
    val latencyMs: Int?,
    val circuitOpen: Boolean,
    val consecutiveFailures: Int,
    val lastError: String?,
)

data class GroupSummary(
    val name: String,
    val strategy: String,
    val current: String?,
    val members: List<String>,
)

data class ProfileSummary(
    val name: String,
    val active: Boolean,
    val rulesCount: Int,
    val inheritsGlobalRules: Boolean,
)

data class RuleConditionEntry(
    val type: String,
    val value: String?,
)

data class RuleEntry(
    val index: Int,
    val type: String?,
    val value: String?,
    val conditions: List<RuleConditionEntry>,
    val action: String,
    val stage: String,
    val hasUid: Boolean,
    val androidOnly: Boolean,
) {
    val isBypass: Boolean get() = action == "BYPASS"
}

data class RuleProviderSummary(
    val name: String,
    val domainsExact: Int,
    val domainSuffixes: Int,
    val v4Cidrs: Int,
    val v6Cidrs: Int,
)

data class ConnEntry(
    val proto: String,
    val src: String,
    val dest: String,
    val matchedRule: String,
    val stage: String,
    val uid: Int?,
    val action: String,
    val resolvedVia: String,
    val timestampUnix: Long,
)

data class LogEntry(
    val source: String,
    val time: String,
    val level: String,
    val message: String,
)

data class RollbackInfo(
    val pending: Boolean = false,
    val remainingSec: Long = 0L,
)

data class InstalledAppInfo(
    val packageName: String,
    val label: String,
    val uid: Int,
    val icon: Drawable?,
)

data class GboxUiState(
    val target: DeviceTarget = DeviceTarget.Local,
    val localDeviceName: String = "Android",
    val localNodePub: String = "",
    val uptimeSec: Long = 0L,
    val activeProfile: String = "default",
    val traffic: TrafficStats = TrafficStats(),
    val networks: List<NetworkSummary> = emptyList(),
    val peersByNetwork: Map<String, List<PeerInfo>> = emptyMap(),
    val nodes: List<NodeSummary> = emptyList(),
    val groups: List<GroupSummary> = emptyList(),
    val profiles: List<ProfileSummary> = emptyList(),
    val activeRules: List<RuleEntry> = emptyList(),
    val viewedProfile: String? = null,
    val viewedRules: List<RuleEntry> = emptyList(),
    val ruleProviders: List<RuleProviderSummary> = emptyList(),
    val dnsStatus: JsonObject? = null,
    val connections: List<ConnEntry> = emptyList(),
    val logs: List<LogEntry> = emptyList(),
    val capabilities: Set<String> = emptySet(),
    val configJson: JsonObject? = null,
    val rawToml: String = "",
    val rollback: RollbackInfo = RollbackInfo(),
    val bannerMessage: String? = null,
    val isRefreshing: Boolean = false,
) {
    val activeTargetDisplayName: String
        get() = when (target) {
            is DeviceTarget.Local -> localDeviceName
            is DeviceTarget.Remote -> target.name
        }

    val isRemote: Boolean get() = target is DeviceTarget.Remote
}
