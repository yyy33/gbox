use crate::capabilities::CapabilitySet;
use crate::context::config::{Config, punch_model_for};
use crate::context::nat::{MyNatInfo, PunchBackoff};
use crate::governance::GovernanceState;
use crate::identity::NetworkId;
use crate::nat::SubnetExternalRoute;
use crate::protocol::client_message::PunchInfo;
use crate::tunnel_core::p2p::node_info::NodeInfoMap;
use crate::tunnel_core::p2p::route_table::RouteTable;
use ipnet::{Ipv4Net, Ipv6Net};
use parking_lot::{Mutex, RwLock};
use rustp2p_core::nat::NatInfo;
use rustp2p_core::route_table::RouteKey;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
#[derive(Default)]
struct PingStats {
    sent: u64,
    received: u64,
}

#[derive(Default)]
struct TrafficCounter {
    tx_bytes: u64,
    rx_bytes: u64,
}

#[derive(Clone, Default)]
pub struct TrafficStats {
    inner: Arc<RwLock<HashMap<Ipv4Addr, Arc<Mutex<TrafficCounter>>>>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrafficInfo {
    pub ip: Ipv4Addr,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

impl TrafficStats {
    fn get_or_create(&self, ip: Ipv4Addr) -> Arc<Mutex<TrafficCounter>> {
        {
            let read = self.inner.read();
            if let Some(counter) = read.get(&ip) {
                return counter.clone();
            }
        }
        let mut write = self.inner.write();
        write
            .entry(ip)
            .or_insert_with(|| Arc::new(Mutex::new(TrafficCounter::default())))
            .clone()
    }

    pub fn record_tx(&self, ip: Ipv4Addr, bytes: u64) {
        let counter = self.get_or_create(ip);
        counter.lock().tx_bytes += bytes;
    }

    pub fn record_rx(&self, ip: Ipv4Addr, bytes: u64) {
        let counter = self.get_or_create(ip);
        counter.lock().rx_bytes += bytes;
    }

    pub fn get_traffic_info(&self, ip: &Ipv4Addr) -> Option<TrafficInfo> {
        let read = self.inner.read();
        read.get(ip).map(|counter| {
            let guard = counter.lock();
            TrafficInfo {
                ip: *ip,
                tx_bytes: guard.tx_bytes,
                rx_bytes: guard.rx_bytes,
            }
        })
    }

    pub fn get_all_traffic_info(&self) -> Vec<TrafficInfo> {
        let read = self.inner.read();
        read.iter()
            .map(|(ip, counter)| {
                let guard = counter.lock();
                TrafficInfo {
                    ip: *ip,
                    tx_bytes: guard.tx_bytes,
                    rx_bytes: guard.rx_bytes,
                }
            })
            .collect()
    }

    pub fn reset(&self, ip: &Ipv4Addr) {
        let read = self.inner.read();
        if let Some(counter) = read.get(ip) {
            *counter.lock() = TrafficCounter::default();
        }
    }

    pub fn reset_all(&self) {
        let read = self.inner.read();
        for counter in read.values() {
            *counter.lock() = TrafficCounter::default();
        }
    }

    pub fn clear(&self) {
        self.inner.write().clear();
    }
}

type PingStatsMap = HashMap<(Ipv4Addr, RouteKey), Arc<Mutex<PingStats>>>;

#[derive(Clone, Default)]
pub struct PacketLossStats {
    inner: Arc<RwLock<PingStatsMap>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PacketLossInfo {
    pub ip: Ipv4Addr,
    #[serde(skip)]
    pub route_key: Option<RouteKey>,
    pub sent: u64,
    pub received: u64,
    pub loss_rate: f64,
}

impl PacketLossStats {
    fn get_or_create(&self, ip: Ipv4Addr, route_key: RouteKey) -> Arc<Mutex<PingStats>> {
        {
            let read = self.inner.read();
            if let Some(stats) = read.get(&(ip, route_key)) {
                return stats.clone();
            }
        }
        let mut write = self.inner.write();
        write
            .entry((ip, route_key))
            .or_insert_with(|| Arc::new(Mutex::new(PingStats::default())))
            .clone()
    }

    pub fn record_sent(&self, ip: Ipv4Addr, route_key: RouteKey) {
        let stats = self.get_or_create(ip, route_key);
        stats.lock().sent += 1;
    }

    pub fn record_received(&self, ip: Ipv4Addr, route_key: RouteKey) -> f64 {
        let stats = self.get_or_create(ip, route_key);
        let mut guard = stats.lock();
        guard.received += 1;

        // 计算并返回丢包率
        if guard.sent > 0 {
            1.0 - (guard.received as f64 / guard.sent as f64)
        } else {
            0.0
        }
    }

    pub fn get_loss_info(&self, ip: &Ipv4Addr, route_key: &RouteKey) -> Option<PacketLossInfo> {
        let read = self.inner.read();
        read.get(&(*ip, *route_key)).map(|stats| {
            let guard = stats.lock();
            let loss_rate = if guard.sent > 0 {
                1.0 - (guard.received as f64 / guard.sent as f64)
            } else {
                0.0
            };
            PacketLossInfo {
                ip: *ip,
                route_key: Some(*route_key),
                sent: guard.sent,
                received: guard.received,
                loss_rate,
            }
        })
    }

    /// 获取指定 IP 的所有路由的丢包信息
    pub fn get_loss_info_by_ip(&self, ip: &Ipv4Addr) -> Vec<PacketLossInfo> {
        let read = self.inner.read();
        read.iter()
            .filter(|((addr, _), _)| addr == ip)
            .map(|((addr, route_key), stats)| {
                let guard = stats.lock();
                let loss_rate = if guard.sent > 0 {
                    1.0 - (guard.received as f64 / guard.sent as f64)
                } else {
                    0.0
                };
                PacketLossInfo {
                    ip: *addr,
                    route_key: Some(*route_key),
                    sent: guard.sent,
                    received: guard.received,
                    loss_rate,
                }
            })
            .collect()
    }

    /// 获取指定 IP 的聚合丢包信息（所有路由合并）
    pub fn get_aggregated_loss_info(&self, ip: &Ipv4Addr) -> Option<PacketLossInfo> {
        let read = self.inner.read();
        let mut total_sent = 0u64;
        let mut total_received = 0u64;
        let mut found = false;

        for ((addr, _), stats) in read.iter() {
            if addr == ip {
                found = true;
                let guard = stats.lock();
                total_sent += guard.sent;
                total_received += guard.received;
            }
        }

        if found {
            let loss_rate = if total_sent > 0 {
                1.0 - (total_received as f64 / total_sent as f64)
            } else {
                0.0
            };
            Some(PacketLossInfo {
                ip: *ip,
                route_key: None,
                sent: total_sent,
                received: total_received,
                loss_rate,
            })
        } else {
            None
        }
    }

    pub fn get_all_loss_info(&self) -> Vec<PacketLossInfo> {
        let read = self.inner.read();
        read.iter()
            .map(|((ip, route_key), stats)| {
                let guard = stats.lock();
                let loss_rate = if guard.sent > 0 {
                    1.0 - (guard.received as f64 / guard.sent as f64)
                } else {
                    0.0
                };
                PacketLossInfo {
                    ip: *ip,
                    route_key: Some(*route_key),
                    sent: guard.sent,
                    received: guard.received,
                    loss_rate,
                }
            })
            .collect()
    }

    pub fn reset(&self, ip: &Ipv4Addr, route_key: &RouteKey) {
        let read = self.inner.read();
        if let Some(stats) = read.get(&(*ip, *route_key)) {
            *stats.lock() = PingStats::default();
        }
    }

    pub fn remove(&self, ip: &Ipv4Addr, route_key: &RouteKey) {
        let mut write = self.inner.write();
        write.remove(&(*ip, *route_key));
    }

    pub fn remove_batch(&self, keys: &[(Ipv4Addr, RouteKey)]) {
        let mut write = self.inner.write();
        for key in keys {
            write.remove(key);
        }
    }

    pub fn reset_all(&self) {
        let read = self.inner.read();
        for stats in read.values() {
            *stats.lock() = PingStats::default();
        }
    }

    pub fn clear(&self) {
        self.inner.write().clear();
    }
}

pub mod config;
pub(crate) mod nat;

#[derive(Clone)]
pub(crate) struct AppState {
    config: Arc<Mutex<Option<Box<Config>>>>,
    pub(crate) network: SharedNetworkAddr,
    pub(crate) peer_map: PeerInfoMap,
    pub(crate) route_table: RouteTable,
    pub(crate) node_info_map: NodeInfoMap,
    pub(crate) subnet_route: SubnetExternalRoute,
    pub(crate) nat_info: MyNatInfo,
    pub(crate) punch_backoff: PunchBackoff,
    pub(crate) packet_loss_stats: PacketLossStats,
    pub(crate) traffic_stats: TrafficStats,
    pub(crate) governance: GovernanceState,
    pub(crate) consumer_trust: Arc<RwLock<CapabilitySet>>,
    p2p_listen_addrs: Arc<Mutex<Vec<TunnelListenAddr>>>,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            config: Arc::new(Mutex::new(None)),
            network: SharedNetworkAddr::default(),
            peer_map: PeerInfoMap::default(),
            route_table: RouteTable::default(),
            node_info_map: NodeInfoMap::default(),
            subnet_route: SubnetExternalRoute::default(),
            nat_info: MyNatInfo::default(),
            punch_backoff: PunchBackoff::default(),
            packet_loss_stats: PacketLossStats::default(),
            traffic_stats: TrafficStats::default(),
            governance: GovernanceState::new(NetworkId([0; 32]), None)
                .expect("in-memory default governance state cannot fail"),
            consumer_trust: Arc::new(RwLock::new(CapabilitySet::DEFAULT_TRUST)),
            p2p_listen_addrs: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl AppState {
    pub(crate) fn with_governance(
        governance: GovernanceState,
        consumer_trust: CapabilitySet,
    ) -> Self {
        Self {
            governance,
            consumer_trust: Arc::new(RwLock::new(consumer_trust)),
            ..Default::default()
        }
    }
}

/// A local P2P transport listener that was successfully bound at startup.
#[derive(Clone, Debug)]
pub struct TunnelListenAddr {
    pub protocol: &'static str,
    pub addr: SocketAddr,
}
#[derive(Debug, Clone, Default)]
pub(crate) struct SharedNetworkAddr {
    inner: Arc<Mutex<Option<NetworkAddr>>>,
}
impl SharedNetworkAddr {
    pub fn network(&self) -> Option<Ipv4Net> {
        self.inner.lock().as_ref().map(|v| v.network())
    }
    pub fn ip(&self) -> Option<Ipv4Addr> {
        self.inner.lock().map(|v| v.ip)
    }
    pub fn get(&self) -> Option<NetworkAddr> {
        *self.inner.lock()
    }
    pub fn set(&self, addr: NetworkAddr) {
        *self.inner.lock() = Some(addr);
    }
    pub fn clear(&self) {
        *self.inner.lock() = None;
    }
}

/// 网络路由封装，包含本地网络信息和子网路由
#[derive(Clone)]
pub(crate) struct NetworkRoute {
    pub network: SharedNetworkAddr,
    pub subnet_route: SubnetExternalRoute,
}

impl NetworkRoute {
    pub fn new(network: SharedNetworkAddr, subnet_route: SubnetExternalRoute) -> Self {
        Self {
            network,
            subnet_route,
        }
    }

    /// 检查 IP 是否在本地网络或子网路由中
    pub fn network_contains(&self, ip: &Ipv4Addr) -> bool {
        if let Some(network) = self.network.network()
            && network.contains(ip)
        {
            return true;
        }
        self.subnet_route.route(ip).is_some()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeerClientInfo {
    pub nat_info: Option<NatInfo>,
}

#[derive(Clone, Default)]
pub(crate) struct PeerInfoMap {
    inner: Arc<Mutex<HashMap<Ipv4Addr, PeerClientInfo>>>,
}

impl PeerInfoMap {
    pub fn get(&self, ip: &Ipv4Addr) -> Option<PeerClientInfo> {
        self.inner.lock().get(ip).cloned()
    }

    /// 更新对端 NAT 信息；返回 true 表示发生了“身份级”变化
    /// （网络切换/NAT 重启等，对称 NAT 的端口抖动不算）。
    pub fn update_nat_info(&self, ip: Ipv4Addr, nat_info: NatInfo) -> bool {
        let mut guard = self.inner.lock();
        if let Some(v) = guard.get_mut(&ip) {
            let changed = v
                .nat_info
                .as_ref()
                .is_some_and(|old| nat::nat_identity_changed(old, &nat_info));
            v.nat_info = Some(nat_info);
            return changed;
        }
        guard.insert(
            ip,
            PeerClientInfo {
                nat_info: Some(nat_info),
            },
        );
        false
    }

    pub fn clear(&self) {
        self.inner.lock().clear();
    }
}

#[derive(Copy, Clone, Debug)]
pub struct NetworkAddr {
    pub gateway: Option<Ipv4Addr>,
    pub broadcast: Ipv4Addr,
    pub ip: Ipv4Addr,
    pub prefix_len: u8,
    pub ipv6: Option<Ipv6Addr>,
    pub ipv6_prefix_len: u8,
}
impl NetworkAddr {
    pub fn with_ipv4(ip: Ipv4Addr, prefix_len: u8) -> Self {
        let net = Ipv4Net::new_assert(ip, prefix_len);
        Self {
            gateway: None,
            broadcast: net.broadcast(),
            ip,
            prefix_len,
            ipv6: None,
            ipv6_prefix_len: 64,
        }
    }
    pub fn network(&self) -> Ipv4Net {
        Ipv4Net::new_assert(self.ip, self.prefix_len)
    }
    pub fn ipv6_network(&self) -> Option<Ipv6Net> {
        self.ipv6.map(|addr| {
            let masked = Ipv6Net::new_assert(addr, self.ipv6_prefix_len).network();
            Ipv6Net::new_assert(masked, self.ipv6_prefix_len)
        })
    }
}

impl AppState {
    pub fn stop_network(&self) {
        self.network.clear();
        self.peer_map.clear();
        self.route_table.clear();
        self.node_info_map.clear();
        self.nat_info.clear();
        self.punch_backoff.clear();
        self.packet_loss_stats.clear();
        self.traffic_stats.clear();
        self.p2p_listen_addrs.lock().clear();
    }

    fn network(&self) -> Option<Ipv4Net> {
        self.network.network()
    }
    pub fn get_network(&self) -> Option<NetworkAddr> {
        self.network.get()
    }
    fn network_contains(&self, ip: &Ipv4Addr) -> bool {
        let Some(network) = self.network() else {
            return false;
        };
        if network.contains(ip) {
            return true;
        }
        self.subnet_route.route(ip).is_some()
    }
    pub fn get_peer_info(&self, ip: &Ipv4Addr) -> Option<PeerClientInfo> {
        self.peer_map.get(ip)
    }

    pub fn set_config(&self, config: Box<Config>) {
        *self.config.lock() = Some(config);
    }

    pub fn get_config(&self) -> Option<Box<Config>> {
        self.config.lock().clone()
    }
    pub(crate) fn set_p2p_listen_addrs(&self, addrs: Vec<TunnelListenAddr>) {
        *self.p2p_listen_addrs.lock() = addrs;
    }
    pub fn p2p_listen_addrs(&self) -> Vec<TunnelListenAddr> {
        self.p2p_listen_addrs.lock().clone()
    }
}
impl AppState {
    pub fn get_punch_info(&self, target: Ipv4Addr) -> Option<PunchInfo> {
        let punch_model = self
            .config
            .lock()
            .as_ref()
            .map(|config| punch_model_for(&config.punch_model, &target))
            .unwrap_or_else(rustp2p_core::punch::PunchPolicySet::all);
        self.nat_info.get().map(|info| PunchInfo {
            nat_info: self.filter_ip(info),
            punch_model,
        })
    }
    pub fn get_nat_info(&self) -> Option<NatInfo> {
        self.nat_info.get().map(|info| self.filter_ip(info))
    }
    pub fn filter_ip(&self, mut info: NatInfo) -> NatInfo {
        if self.network_contains(&info.local_ipv4) {
            info.local_ipv4 = Ipv4Addr::UNSPECIFIED;
        }
        info.local_ipv4s.retain(|ip| !self.network_contains(ip));
        info
    }
}
