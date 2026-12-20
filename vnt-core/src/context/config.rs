use crate::capabilities::CapabilitySet;
use crate::crypto::PacketCrypto;
use crate::identity::{
    InvitePayload, NETWORK_PSK_LEN, NetworkId, NetworkRootFile, NodeKeypair, NodePublicId,
    decode_psk, derive_network_v4_prefix, derive_network_v6_ula, derive_node_v4_with_probe,
    derive_node_v6_ula, encode_psk, normalize_network_name,
};
use crate::nat::{NetInput, SubnetMapping};
use crate::port_mapping::PortMapping;
use crate::utils::http_get;
use anyhow::{anyhow, bail};
use ipnet::{Ipv4Net, Ipv6Net};
use rustp2p_core::punch::{PunchPolicy, PunchPolicySet};
use rustp2p_core::route_table::Protocol;
use rustp2p_core::socket::LocalInterface;
use std::collections::{HashMap, HashSet};
use std::fmt::{Display, Formatter};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;

pub const MAX_NETWORK_NAME_LEN: usize = 32;
pub const MAX_DEVICE_ID_LEN: usize = 64;
pub const MAX_NAME_LEN: usize = 128;
pub const MAX_VERSION_LEN: usize = 32;
pub const MIN_MTU: u16 = 1280;
pub const DEFAULT_MTU: u16 = 1380;
pub const MAX_MTU: u16 = 1500;
pub const DEFAULT_TUN_NAME: &str = "gbox0";
pub const DEFAULT_DNS_LISTEN: &str = "127.0.0.1:53530";
pub const DEFAULT_CONTROL_LISTEN: &str = "127.0.0.1:53531";
pub const DEFAULT_CONTROL_ROLLBACK_TIMEOUT_SEC: u64 = 30;

/// A fixed overlay node address. Plain IPv4 values keep the historical
/// configuration shape and use /24 when no prefix is provided.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct VirtualIp {
    ip: Ipv4Addr,
    prefix_len: u8,
}

impl VirtualIp {
    pub fn new(ip: Ipv4Addr, prefix_len: u8) -> anyhow::Result<Self> {
        let net = Ipv4Net::new(ip, prefix_len)?;
        if prefix_len > 30 {
            bail!("virtual IP prefix must be between 0 and 30")
        }
        if ip == net.network() || ip == net.broadcast() {
            bail!("virtual IP {ip}/{prefix_len} cannot be the network or broadcast address")
        }
        Ok(Self { ip, prefix_len })
    }

    pub fn ip(self) -> Ipv4Addr {
        self.ip
    }

    pub fn prefix_len(self) -> u8 {
        self.prefix_len
    }

    pub fn network(self) -> Ipv4Net {
        Ipv4Net::new_assert(self.ip, self.prefix_len)
    }
}

impl FromStr for VirtualIp {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let value = value.trim();
        let (ip, prefix_len) = if let Some((ip, prefix)) = value.split_once('/') {
            (
                ip.parse::<Ipv4Addr>()
                    .map_err(|error| anyhow::anyhow!("invalid virtual IP '{value}': {error}"))?,
                prefix.parse::<u8>().map_err(|error| {
                    anyhow::anyhow!("invalid virtual IP prefix '{value}': {error}")
                })?,
            )
        } else {
            (
                value
                    .parse::<Ipv4Addr>()
                    .map_err(|error| anyhow::anyhow!("invalid virtual IP '{value}': {error}"))?,
                24,
            )
        };
        Self::new(ip, prefix_len)
    }
}

impl Display for VirtualIp {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.ip, self.prefix_len)
    }
}

impl serde::Serialize for VirtualIp {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> serde::Deserialize<'de> for VirtualIp {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = <String as serde::Deserialize>::deserialize(deserializer)?;
        value.parse().map_err(serde::de::Error::custom)
    }
}

const PUNCH_POLICIES: [PunchPolicy; 4] = [
    PunchPolicy::IPv4Tcp,
    PunchPolicy::IPv4Udp,
    PunchPolicy::IPv6Tcp,
    PunchPolicy::IPv6Udp,
];

#[derive(Debug, Clone)]
pub struct PunchRule {
    target: Ipv4Net,
    policies: PunchPolicySet,
}

impl PartialEq for PunchRule {
    fn eq(&self, other: &Self) -> bool {
        self.target == other.target
            && PUNCH_POLICIES
                .iter()
                .all(|policy| self.policies.is_match(*policy) == other.policies.is_match(*policy))
    }
}

impl PunchRule {
    pub fn target(&self) -> Ipv4Net {
        self.target
    }

    pub fn policies(&self) -> PunchPolicySet {
        self.policies.clone()
    }

    pub fn matches(&self, ip: &Ipv4Addr) -> bool {
        self.target.contains(ip)
    }

    fn merge(&mut self, other: &Self) {
        for policy in PUNCH_POLICIES {
            if other.policies.is_match(policy) {
                self.policies.or(policy);
            }
        }
    }
}

impl FromStr for PunchRule {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let parts = value.split(',').map(str::trim).collect::<Vec<_>>();
        if parts.len() < 2 || parts.iter().any(|part| part.is_empty()) {
            bail!("invalid punch model rule '{value}', expected target_ip_or_cidr,mode[,mode...]")
        }
        let target = if parts[0].contains('/') {
            parts[0]
                .parse::<Ipv4Net>()
                .map_err(|error| anyhow::anyhow!("invalid punch target '{}': {error}", parts[0]))?
        } else {
            let ip = parts[0]
                .parse::<Ipv4Addr>()
                .map_err(|error| anyhow::anyhow!("invalid punch target '{}': {error}", parts[0]))?;
            Ipv4Net::new(ip, 32)?
        };
        let mut policies = PunchPolicySet::empty();
        for value in &parts[1..] {
            policies.or(parse_punch_policy(value)?);
        }
        Ok(Self { target, policies })
    }
}

impl Display for PunchRule {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        if self.target.prefix_len() == 32 {
            write!(f, "{}", self.target.addr())?;
        } else {
            write!(f, "{}", self.target)?;
        }
        for policy in PUNCH_POLICIES {
            if self.policies.is_match(policy) {
                write!(f, ",{}", punch_policy_name(policy))?;
            }
        }
        Ok(())
    }
}

fn parse_punch_policy(value: &str) -> anyhow::Result<PunchPolicy> {
    let normalized = value.trim().to_ascii_lowercase().replace(['-', '_'], "");
    match normalized.as_str() {
        "ipv4tcp" => Ok(PunchPolicy::IPv4Tcp),
        "ipv4udp" => Ok(PunchPolicy::IPv4Udp),
        "ipv6tcp" => Ok(PunchPolicy::IPv6Tcp),
        "ipv6udp" => Ok(PunchPolicy::IPv6Udp),
        _ => bail!(
            "invalid punch mode '{value}', expected one of: IPv4Tcp, IPv4Udp, IPv6Tcp, IPv6Udp"
        ),
    }
}

fn punch_policy_name(policy: PunchPolicy) -> &'static str {
    match policy {
        PunchPolicy::IPv4Tcp => "IPv4Tcp",
        PunchPolicy::IPv4Udp => "IPv4Udp",
        PunchPolicy::IPv6Tcp => "IPv6Tcp",
        PunchPolicy::IPv6Udp => "IPv6Udp",
    }
}

pub fn punch_model_for(rules: &[PunchRule], target: &Ipv4Addr) -> PunchPolicySet {
    rules
        .iter()
        .filter(|rule| rule.matches(target))
        .max_by_key(|rule| rule.target.prefix_len())
        .map(PunchRule::policies)
        .unwrap_or_else(PunchPolicySet::all)
}

#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub struct TurnRule {
    target: Ipv4Net,
    turn_ip: Ipv4Addr,
}

impl TurnRule {
    pub fn target(&self) -> Ipv4Net {
        self.target
    }

    pub fn turn_ip(&self) -> Ipv4Addr {
        self.turn_ip
    }

    pub fn matches(&self, ip: &Ipv4Addr) -> bool {
        self.target.contains(ip)
    }
}

impl FromStr for TurnRule {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let parts = value.split(',').map(str::trim).collect::<Vec<_>>();
        if parts.len() != 2 {
            bail!("invalid turn rule '{value}', expected target_ip_or_cidr,turn_ip")
        }

        let target = if parts[0].contains('/') {
            parts[0]
                .parse::<Ipv4Net>()
                .map_err(|error| anyhow::anyhow!("invalid turn target '{}': {error}", parts[0]))?
        } else {
            let ip = parts[0]
                .parse::<Ipv4Addr>()
                .map_err(|error| anyhow::anyhow!("invalid turn target '{}': {error}", parts[0]))?;
            Ipv4Net::new(ip, 32)?
        };
        let turn_ip = parts[1]
            .parse::<Ipv4Addr>()
            .map_err(|error| anyhow::anyhow!("invalid turn IP '{}': {error}", parts[1]))?;

        Ok(Self { target, turn_ip })
    }
}

impl Display for TurnRule {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        if self.target.prefix_len() == 32 {
            write!(f, "{},{}", self.target.addr(), self.turn_ip)
        } else {
            write!(f, "{},{}", self.target, self.turn_ip)
        }
    }
}

pub fn turn_ip_for(rules: &[TurnRule], target: &Ipv4Addr) -> Option<Ipv4Addr> {
    rules
        .iter()
        .filter(|rule| rule.matches(target))
        .max_by_key(|rule| rule.target.prefix_len())
        .map(TurnRule::turn_ip)
}

pub fn is_turn_ip(rules: &[TurnRule], ip: &Ipv4Addr) -> bool {
    rules.iter().any(|rule| rule.turn_ip == *ip)
}

/// A configured relay remains punchable even when it is covered by a target rule.
pub fn allow_punch(rules: &[TurnRule], ip: &Ipv4Addr) -> bool {
    is_turn_ip(rules, ip) || turn_ip_for(rules, ip).is_none()
}

#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub enum PeerProtocol {
    Both,
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub struct PeerAddress {
    kind: PeerAddressKind,
}

#[derive(Debug, Clone, Eq, PartialEq, Hash)]
enum PeerAddressKind {
    Static {
        protocol: PeerProtocol,
        /// host 为 IP 字面量或域名；IPv6 存储时不含方括号。
        host: String,
        port: u16,
    },
    /// `dynamic://` 后的 DNS 域名或 HTTP(S) 地址列表 URL。
    Dynamic { source: String },
}

impl PeerAddress {
    pub fn protocol(&self) -> PeerProtocol {
        match &self.kind {
            PeerAddressKind::Static { protocol, .. } => *protocol,
            // 保持此公共方法的兼容性；动态地址实际协议由解析结果决定。
            PeerAddressKind::Dynamic { .. } => PeerProtocol::Both,
        }
    }

    pub fn is_dynamic(&self) -> bool {
        matches!(self.kind, PeerAddressKind::Dynamic { .. })
    }

    /// 解析动态地址列表。DNS TXT 或 HTTP(S) 响应的每个非空行均为一条普通
    /// peer_address；无效条目仅告警，不影响同一列表中的其他地址。
    pub async fn resolve_dynamic(
        &self,
        default_interface: &Option<LocalInterface>,
    ) -> anyhow::Result<Vec<Self>> {
        let PeerAddressKind::Dynamic { source } = &self.kind else {
            return Ok(vec![self.clone()]);
        };
        let entries: Vec<String> = if http_get::is_http_url(source) {
            http_get::http_get_text(source)
                .await?
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(str::to_owned)
                .collect()
        } else {
            crate::utils::dns_query::dns_query_txt(source, vec![], default_interface)
                .await?
                .into_iter()
                .flat_map(|entry| {
                    entry
                        .lines()
                        .map(str::trim)
                        .filter(|line| !line.is_empty())
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                })
                .collect()
        };

        let mut peers = Vec::new();
        for entry in entries {
            match entry.parse::<PeerAddress>() {
                Ok(peer) if !peer.is_dynamic() => peers.push(peer),
                Ok(_) => log::warn!(
                    "dynamic peer address {self} contains nested dynamic entry {entry:?}; skipping"
                ),
                Err(error) => log::warn!(
                    "invalid dynamic peer address entry {entry:?} from {self}: {error}; skipping"
                ),
            }
        }
        if peers.is_empty() {
            bail!("no valid peer addresses resolved for {self}")
        }
        Ok(peers)
    }

    /// 在使用时解析出实际地址：
    /// - IP 字面量直接使用
    /// - 域名通过 DNS 查询解析（A/AAAA），解析失败返回错误
    pub(crate) async fn endpoints(
        &self,
        default_interface: &Option<LocalInterface>,
    ) -> anyhow::Result<Vec<(Protocol, SocketAddr)>> {
        let PeerAddressKind::Static {
            protocol,
            host,
            port,
        } = &self.kind
        else {
            bail!("dynamic peer address {self} must be resolved before probing")
        };
        let addrs = if let Ok(ip) = host.parse::<IpAddr>() {
            vec![SocketAddr::new(ip, *port)]
        } else {
            crate::utils::dns_query::dns_query_all(host, &vec![], default_interface)
                .await?
                .into_iter()
                .map(|ip| SocketAddr::new(ip, *port))
                .collect::<Vec<_>>()
        };
        let mut endpoints = Vec::with_capacity(addrs.len() * 2);
        for addr in addrs {
            match protocol {
                PeerProtocol::Both => {
                    endpoints.push((Protocol::TCP, addr));
                    endpoints.push((Protocol::UDP, addr));
                }
                PeerProtocol::Tcp => endpoints.push((Protocol::TCP, addr)),
                PeerProtocol::Udp => endpoints.push((Protocol::UDP, addr)),
            }
        }
        Ok(endpoints)
    }
}

impl FromStr for PeerAddress {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let value = value.trim();
        let lower = value.to_ascii_lowercase();
        if lower.starts_with("dynamic://") {
            let source = value[10..].trim();
            if source.is_empty() {
                bail!("dynamic peer address source must not be empty")
            }
            return Ok(Self {
                kind: PeerAddressKind::Dynamic {
                    source: source.to_owned(),
                },
            });
        }
        let (protocol, address) = if lower.starts_with("tcp://") {
            (PeerProtocol::Tcp, &value[6..])
        } else if lower.starts_with("udp://") {
            (PeerProtocol::Udp, &value[6..])
        } else if value.contains("://") {
            bail!("invalid peer protocol in '{value}', expected tcp://, udp://, or dynamic://")
        } else {
            (PeerProtocol::Both, value)
        };
        let (host, port) = crate::utils::addr::split_host_port(address)
            .map_err(|error| anyhow!("invalid peer address '{value}': {error}"))?;
        if port == 0 {
            bail!("invalid peer address '{value}': port must not be 0")
        }
        Ok(Self {
            kind: PeerAddressKind::Static {
                protocol,
                host: host.to_string(),
                port,
            },
        })
    }
}

impl Display for PeerAddress {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match &self.kind {
            PeerAddressKind::Dynamic { source } => write!(f, "dynamic://{source}"),
            PeerAddressKind::Static {
                protocol,
                host,
                port,
            } => {
                let address = if host.contains(':') {
                    format!("[{host}]:{port}")
                } else {
                    format!("{host}:{port}")
                };
                match protocol {
                    PeerProtocol::Both => write!(f, "{address}"),
                    PeerProtocol::Tcp => write!(f, "tcp://{address}"),
                    PeerProtocol::Udp => write!(f, "udp://{address}"),
                }
            }
        }
    }
}

#[derive(Debug, Copy, Clone, Default, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceMode {
    No,
    #[default]
    Tun,
    Tap,
}

impl DeviceMode {
    pub fn has_device(self) -> bool {
        !matches!(self, Self::No)
    }
}

impl Display for DeviceMode {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::No => "no",
            Self::Tun => "tun",
            Self::Tap => "tap",
        })
    }
}

impl FromStr for DeviceMode {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.to_ascii_lowercase().as_str() {
            "no" => Ok(Self::No),
            "tun" => Ok(Self::Tun),
            "tap" => Ok(Self::Tap),
            _ => bail!("invalid device_mode '{value}', expected one of: no, tun, tap"),
        }
    }
}

/// 日志输出级别（对应 `[device].log_level`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Trace,
    Debug,
    #[default]
    Info,
    Warn,
    Error,
}

impl Display for LogLevel {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Trace => "trace",
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        })
    }
}

impl FromStr for LogLevel {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "trace" => Ok(Self::Trace),
            "debug" => Ok(Self::Debug),
            "info" => Ok(Self::Info),
            "warn" => Ok(Self::Warn),
            "error" => Ok(Self::Error),
            _ => bail!(
                "invalid log_level '{value}', expected one of: trace, debug, info, warn, error"
            ),
        }
    }
}

/// 控制接口配置（对应 `[control]` 区块）：默认仅绑定回环与已激活虚网 IP，严格公网零暴露。
#[derive(Debug, Clone)]
pub struct ControlConfig {
    pub enabled: bool,
    pub listen: Vec<SocketAddr>,
    pub admin_peers: Vec<NodePublicId>,
    pub rollback_timeout_sec: u64,
}

impl Default for ControlConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: vec![
                DEFAULT_CONTROL_LISTEN
                    .parse()
                    .expect("valid default control listen"),
            ],
            admin_peers: Vec::new(),
            rollback_timeout_sec: DEFAULT_CONTROL_ROLLBACK_TIMEOUT_SEC,
        }
    }
}

/// 校验 `[control].listen` 严格零公网暴露：禁止 `0.0.0.0`、`::` 与任何公网/非虚网非回环地址。
pub fn validate_control_listen_addr(addr: SocketAddr) -> anyhow::Result<()> {
    let ip = addr.ip();
    if ip.is_unspecified() {
        bail!(
            "[control].listen 禁止通配监听地址 {addr}（公网零暴露红线：仅允许回环或虚拟内网 IP）"
        );
    }
    if ip.is_loopback() {
        return Ok(());
    }
    let allowed_virtual = match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            // 100.64.0.0/10 虚拟内网池
            o[0] == 100 && (o[1] & 0b1100_0000) == 64
        }
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00, // RFC 4193 ULA fc00::/7
    };
    if !allowed_virtual {
        bail!(
            "[control].listen 地址 {addr} 不属于本机回环或虚拟内网（100.64.0.0/10 / ULA），拒绝潜在公网/物理网段暴露"
        );
    }
    Ok(())
}

/// 单内核守护进程共享的全局配置（对应 `[device]` / `[control]` / `[tun]` / `[p2p]` / `[dns]`）。
#[derive(Debug, Clone)]
pub struct KernelGlobalConfig {
    pub device_name: String,
    pub device_id: String,
    pub identity_file: Option<PathBuf>,
    pub governance_dir: Option<PathBuf>,
    pub outbound_interface: Option<String>,
    pub event_script: Option<String>,
    pub log_level: LogLevel,
    pub tun_name: Option<String>,
    pub mtu: Option<u16>,
    pub tunnel_addr: Vec<SocketAddr>,
    pub udp_stun: Vec<String>,
    pub tcp_stun: Vec<String>,
    pub dns_listen: Option<SocketAddr>,
    pub control: ControlConfig,
}

impl Default for KernelGlobalConfig {
    fn default() -> Self {
        Self {
            device_name: String::new(),
            device_id: String::new(),
            identity_file: None,
            governance_dir: None,
            outbound_interface: None,
            event_script: None,
            log_level: LogLevel::default(),
            tun_name: Some(DEFAULT_TUN_NAME.to_string()),
            mtu: Some(DEFAULT_MTU),
            tunnel_addr: Vec::new(),
            udp_stun: Vec::new(),
            tcp_stun: Vec::new(),
            dns_listen: Some(
                DEFAULT_DNS_LISTEN
                    .parse()
                    .expect("valid default dns_listen"),
            ),
            control: ControlConfig::default(),
        }
    }
}

/// 阶段 3 统一代理、三层 DNS 与规则引擎运行时配置。
#[derive(Debug, Clone)]
pub struct KernelProxyConfig {
    pub proxy_enabled: bool,
    pub active_profile: Option<String>,
    pub cache_dir: Option<PathBuf>,
    pub dns_hijack_tun_53: bool,
    pub dns_direct: crate::dns::direct::DirectDnsConfig,
    pub dns_fakeip: crate::dns::fakeip::FakeIpConfig,
    pub sniff: crate::proxy::stack::SniffConfig,
    pub nodes: Vec<crate::proxy::ProxyNodeConfig>,
    pub groups: Vec<crate::proxy::health::NodeGroupConfig>,
    pub subscriptions: Vec<crate::proxy::subscription::SubscriptionSource>,
    pub rule_providers: Vec<crate::rules::RuleProviderDef>,
    pub rules_mode: crate::rules::RulesMode,
    pub default_rule_action: crate::rules::RuleAction,
    pub rules: Vec<crate::rules::RuleItem>,
}

impl Default for KernelProxyConfig {
    fn default() -> Self {
        Self {
            proxy_enabled: false,
            active_profile: None,
            cache_dir: None,
            dns_hijack_tun_53: true,
            dns_direct: Default::default(),
            dns_fakeip: Default::default(),
            sniff: Default::default(),
            nodes: Vec::new(),
            groups: Vec::new(),
            subscriptions: Vec::new(),
            rule_providers: Vec::new(),
            rules_mode: crate::rules::RulesMode::Provider,
            default_rule_action: crate::rules::RuleAction::Direct,
            rules: Vec::new(),
        }
    }
}

/// 完整多虚拟网络守护配置（底座全局项 + `[[networks]]` + 阶段 3 统一代理/DNS/规则配置）。
#[derive(Debug, Clone, Default)]
pub struct KernelConfig {
    pub global: KernelGlobalConfig,
    pub networks: Vec<Config>,
    pub disabled_networks: Vec<Config>,
    pub proxy: KernelProxyConfig,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub peer_address: Vec<PeerAddress>,
    pub turn: Vec<TurnRule>,
    pub punch_model: Vec<PunchRule>,
    pub network_name: String,
    pub root_pub: Option<NetworkId>,
    pub network_psk: Option<[u8; NETWORK_PSK_LEN]>,
    pub root_key_file: Option<PathBuf>,
    pub invite: Option<String>,
    pub identity_file: Option<PathBuf>,
    pub governance_dir: Option<PathBuf>,
    pub device_id: String,
    pub device_name: String,
    pub tun_name: Option<String>,
    /// 绑定对外通信 Socket 的物理网卡名称。
    pub outbound_interface: Option<String>,
    pub ip: Option<VirtualIp>,
    pub ula_prefix: Option<Ipv6Net>,
    pub password: Option<String>,
    pub offer_capabilities: CapabilitySet,
    pub accept_capabilities: CapabilitySet,
    pub auto_conflict_nat: bool,
    pub private_dns_suffixes: Vec<String>,
    pub lan_hosts: HashMap<String, Ipv4Addr>,
    pub no_punch: bool,
    pub no_broadcast: bool,
    pub compress: bool,
    pub rtx: bool,
    pub fec: bool,
    pub input: Vec<NetInput>,
    pub subnet_mapping: Vec<SubnetMapping>,
    pub output: Vec<Ipv4Net>,
    pub auto_sync_subnet: bool,
    pub no_nat: bool,
    pub device_mode: DeviceMode,
    pub mtu: Option<u16>,
    pub port_mapping: Vec<PortMapping>,
    pub allow_port_mapping: bool,
    pub udp_stun: Vec<String>,
    pub tcp_stun: Vec<String>,
    /// P2P 隧道监听地址；每个地址族最多一个地址，且必须使用同一端口。
    pub tunnel_addr: Vec<SocketAddr>,
    /// 事件脚本路径/命令；网卡创建成功时以参数方式调用
    pub event_script: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            peer_address: Vec::new(),
            turn: Vec::new(),
            punch_model: Vec::new(),
            network_name: String::new(),
            root_pub: None,
            network_psk: None,
            root_key_file: None,
            invite: None,
            identity_file: None,
            governance_dir: None,
            device_id: String::new(),
            device_name: String::new(),
            tun_name: None,
            outbound_interface: None,
            ip: None,
            ula_prefix: None,
            password: None,
            offer_capabilities: CapabilitySet::DEFAULT_OFFER,
            accept_capabilities: CapabilitySet::DEFAULT_TRUST,
            auto_conflict_nat: true,
            private_dns_suffixes: Vec::new(),
            lan_hosts: HashMap::new(),
            no_punch: false,
            no_broadcast: false,
            compress: false,
            rtx: false,
            fec: false,
            input: Vec::new(),
            subnet_mapping: Vec::new(),
            output: Vec::new(),
            auto_sync_subnet: false,
            no_nat: false,
            device_mode: DeviceMode::default(),
            mtu: None,
            port_mapping: Vec::new(),
            allow_port_mapping: false,
            udp_stun: Vec::new(),
            tcp_stun: Vec::new(),
            tunnel_addr: Vec::new(),
            event_script: None,
        }
    }
}

impl Config {
    /// 生成测试专用最小可校验网络身份（随机 Ed25519 根密钥 + PSK），避免测试手写密码学样本。
    pub fn generate_identity_for_test(&mut self, network_name: &str) {
        let root = NetworkRootFile::generate(network_name, None).expect("generate test root");
        self.network_name = root.network_name.clone();
        self.root_pub = Some(root.root_pub);
        self.network_psk = Some(root.network_psk().expect("valid psk"));
        self.ula_prefix = Some(root.ula_prefix_v6);
    }

    /// 展开 `invite` / `root_key_file` 并完成确定性 IPv4/ULA_v6 派生（手动 `--ip` 优先级高于自动派生）。
    pub fn resolve_identity(
        &mut self,
        node_key: &NodeKeypair,
    ) -> anyhow::Result<(NetworkId, [u8; NETWORK_PSK_LEN], Ipv6Addr)> {
        if let Some(root_file_path) = &self.root_key_file {
            let root = NetworkRootFile::load(root_file_path)?;
            if self.network_name.is_empty() {
                self.network_name = root.network_name.clone();
            }
            if self.root_pub.is_none() {
                self.root_pub = Some(root.root_pub);
            }
            if self.network_psk.is_none() {
                self.network_psk = Some(root.network_psk()?);
            }
            if self.ula_prefix.is_none() {
                self.ula_prefix = Some(root.ula_prefix_v6);
            }
            if self.ip.is_none() {
                self.ip = Some(derive_node_v4_with_probe(
                    &root.root_pub.0,
                    &node_key.public_id().0,
                    root.ip_prefix_v4,
                    0,
                )?);
            }
        }
        if let Some(uri) = self.invite.clone() {
            let payload = InvitePayload::from_uri(&uri)?;
            if self.network_name.is_empty() {
                self.network_name = payload.network_name.clone();
            }
            if let Some(existing_root) = self.root_pub
                && existing_root != payload.root_pub
            {
                bail!("invite root_pub conflicts with configured root_pub");
            }
            self.root_pub = Some(payload.root_pub);
            let psk = payload.network_psk()?;
            if self.network_psk.is_none() {
                self.network_psk = Some(psk);
            }
            if self.ula_prefix.is_none() {
                self.ula_prefix = Some(payload.effective_v6_ula());
            }
            if self.peer_address.is_empty() {
                for raw in &payload.seed_peers {
                    self.peer_address.push(raw.parse()?);
                }
            }
            if self.ip.is_none() {
                let prefix_v4 = payload.effective_v4_prefix();
                self.ip = Some(derive_node_v4_with_probe(
                    &payload.root_pub.0,
                    &node_key.public_id().0,
                    prefix_v4,
                    0,
                )?);
            }
        }
        let root_pub = self.root_pub.ok_or_else(|| {
            anyhow!("missing root_pub (provide invite, root_key_file, or root_pub)")
        })?;
        let network_psk = self.network_psk.ok_or_else(|| {
            anyhow!("missing network_psk (provide invite, root_key_file, or network_psk)")
        })?;
        if self.network_name.trim().is_empty() {
            self.network_name = format!("net-{}", root_pub.short_hex());
        } else {
            self.network_name = normalize_network_name(&self.network_name)?;
        }
        let ula_prefix = self
            .ula_prefix
            .unwrap_or_else(|| derive_network_v6_ula(&root_pub.0));
        if ula_prefix.prefix_len() != 64 {
            bail!("ula_prefix must be /64, got /{}", ula_prefix.prefix_len());
        }
        self.ula_prefix = Some(ula_prefix);
        if self.ip.is_none() {
            let default_net = derive_network_v4_prefix(&root_pub.0);
            self.ip = Some(derive_node_v4_with_probe(
                &root_pub.0,
                &node_key.public_id().0,
                default_net,
                0,
            )?);
        }
        let node_v6 = derive_node_v6_ula(&root_pub.0, &node_key.public_id().0, ula_prefix);
        Ok((root_pub, network_psk, node_v6))
    }

    /// 序列化为配置文件（TOML）文本，用于查看单个网络当前生效配置。
    pub fn to_toml_string(&self) -> String {
        let mut table = toml::Table::new();
        table.insert("network_name".into(), self.network_name.clone().into());
        if let Some(root_pub) = self.root_pub {
            table.insert("root_pub".into(), root_pub.to_b64().into());
        }
        if let Some(psk) = self.network_psk {
            table.insert("network_psk".into(), encode_psk(&psk).into());
        }
        if !self.device_id.is_empty() {
            table.insert("device_id".into(), self.device_id.clone().into());
        }
        if !self.device_name.is_empty() {
            table.insert("device_name".into(), self.device_name.clone().into());
        }
        if let Some(ip) = &self.ip {
            table.insert("ip".into(), ip.to_string().into());
        }
        if let Some(ula) = &self.ula_prefix {
            table.insert("ula_prefix".into(), ula.to_string().into());
        }
        if self.offer_capabilities != CapabilitySet::DEFAULT_OFFER {
            table.insert(
                "offer_capabilities".into(),
                toml::Value::Array(
                    self.offer_capabilities
                        .names()
                        .into_iter()
                        .map(|s| toml::Value::String(s.to_string()))
                        .collect(),
                ),
            );
        }
        if self.accept_capabilities != CapabilitySet::DEFAULT_TRUST {
            table.insert(
                "accept_capabilities".into(),
                toml::Value::Array(
                    self.accept_capabilities
                        .names()
                        .into_iter()
                        .map(|s| toml::Value::String(s.to_string()))
                        .collect(),
                ),
            );
        }
        if !self.auto_conflict_nat {
            table.insert("auto_conflict_nat".into(), false.into());
        }
        insert_string_array(
            &mut table,
            "private_dns_suffixes",
            &self.private_dns_suffixes,
        );
        insert_string_array(&mut table, "peer_address", &self.peer_address);
        insert_string_array(&mut table, "turn", &self.turn);
        insert_string_array(&mut table, "punch_model", &self.punch_model);
        if let Some(password) = &self.password {
            table.insert("password".into(), password.clone().into());
        }
        if let Some(outbound_interface) = &self.outbound_interface {
            table.insert(
                "outbound_interface".into(),
                outbound_interface.clone().into(),
            );
        }
        if let Some(tun_name) = &self.tun_name {
            table.insert("tun_name".into(), tun_name.clone().into());
        }
        if self.device_mode != DeviceMode::default() {
            table.insert("device_mode".into(), self.device_mode.to_string().into());
        }
        if let Some(mtu) = self.mtu {
            table.insert("mtu".into(), i64::from(mtu).into());
        }
        insert_string_array(&mut table, "tunnel_addr", &self.tunnel_addr);
        insert_string_array(&mut table, "input", &self.input);
        insert_string_array(&mut table, "subnet_mapping", &self.subnet_mapping);
        insert_string_array(&mut table, "output", &self.output);
        insert_string_array(&mut table, "port_mapping", &self.port_mapping);
        insert_string_array(&mut table, "udp_stun", &self.udp_stun);
        insert_string_array(&mut table, "tcp_stun", &self.tcp_stun);
        for (key, value) in [
            ("no_punch", self.no_punch),
            ("no_broadcast", self.no_broadcast),
            ("rtx", self.rtx),
            ("compress", self.compress),
            ("fec", self.fec),
            ("auto_sync_subnet", self.auto_sync_subnet),
            ("no_nat", self.no_nat),
            ("allow_mapping", self.allow_port_mapping),
        ] {
            if value {
                table.insert(key.into(), value.into());
            }
        }
        if let Some(event_script) = &self.event_script {
            table.insert("event_script".into(), event_script.clone().into());
        }
        let mut text = toml::to_string(&table).unwrap_or_default();
        text.insert_str(0, "# 当前生效配置\n");
        text
    }

    pub fn normalize(&mut self) -> anyhow::Result<()> {
        let _ = decode_psk;
        if let Some(uri) = self.invite.clone()
            && (self.root_pub.is_none() || self.network_psk.is_none())
        {
            let payload = InvitePayload::from_uri(&uri)?;
            if self.network_name.is_empty() {
                self.network_name = payload.network_name.clone();
            }
            if self.root_pub.is_none() {
                self.root_pub = Some(payload.root_pub);
            }
            if self.network_psk.is_none() {
                self.network_psk = Some(payload.network_psk()?);
            }
            if self.ula_prefix.is_none() {
                self.ula_prefix = Some(payload.effective_v6_ula());
            }
            if self.peer_address.is_empty() {
                for raw in &payload.seed_peers {
                    self.peer_address.push(raw.parse()?);
                }
            }
        }
        self.check_turn_rules()?;
        self.check_tunnel_addr()?;
        let mut seen = HashSet::new();
        self.turn.retain(|rule| seen.insert(rule.clone()));
        let mut merged = Vec::<PunchRule>::new();
        for rule in self.punch_model.drain(..) {
            if let Some(existing) = merged.iter_mut().find(|item| item.target == rule.target) {
                existing.merge(&rule);
            } else {
                merged.push(rule);
            }
        }
        self.punch_model = merged;
        crate::nat::subnet_mapping::normalize_and_validate(&mut self.subnet_mapping, &self.output)?;
        Ok(())
    }

    fn check_tunnel_addr(&self) -> anyhow::Result<()> {
        let mut ipv4 = false;
        let mut ipv6 = false;
        let mut port = None;
        for addr in &self.tunnel_addr {
            let seen = match addr {
                SocketAddr::V4(_) => &mut ipv4,
                SocketAddr::V6(_) => &mut ipv6,
            };
            if *seen {
                bail!("tunnel_addr supports at most one address per IP family")
            }
            *seen = true;
            if let Some(expected) = port
                && expected != addr.port()
            {
                bail!("all tunnel_addr entries must use the same port")
            }
            port = Some(addr.port());
        }
        Ok(())
    }

    fn check_turn_rules(&self) -> anyhow::Result<()> {
        for (index, rule) in self.turn.iter().enumerate() {
            if let Some(conflict) = self.turn[index + 1..]
                .iter()
                .find(|other| other.target == rule.target && other.turn_ip != rule.turn_ip)
            {
                bail!(
                    "conflicting turn rules for {}: {} and {}",
                    rule.target,
                    rule.turn_ip,
                    conflict.turn_ip
                )
            }
        }
        Ok(())
    }

    pub fn check_transport_features(&self) -> anyhow::Result<()> {
        #[cfg(not(feature = "dynamic-http"))]
        for peer in &self.peer_address {
            if let PeerAddressKind::Dynamic { source } = &peer.kind
                && http_get::is_http_url(source)
            {
                bail!(http_get::DISABLED);
            }
        }
        #[cfg(not(feature = "quic"))]
        if self.rtx || !self.port_mapping.is_empty() || self.allow_port_mapping {
            bail!("rtx, port_mapping and allow_mapping require a build with QUIC enabled");
        }
        #[cfg(not(feature = "fec"))]
        if self.fec {
            bail!("FEC is disabled in this build; set fec = false");
        }
        Ok(())
    }

    pub fn check(&self) -> anyhow::Result<()> {
        self.check_transport_features()?;
        self.check_tunnel_addr()?;
        #[cfg(any(target_os = "android", target_os = "ios", target_os = "tvos"))]
        if self.device_mode == DeviceMode::Tap {
            bail!("TAP mode is not supported on mobile VPN interfaces");
        }
        if self.root_pub.is_none() || self.network_psk.is_none() {
            bail!("必须提供有效网络根身份与密钥（root_pub/network_psk 或 invite/root_key_file）");
        }
        if self.ip.is_none() {
            bail!("必须指定或派生虚拟 IP (ip)");
        }
        if let Some(ula) = self.ula_prefix
            && ula.prefix_len() != 64
        {
            bail!("ula_prefix 必须为 /64");
        }
        self.check_turn_rules()?;

        if self.network_name.len() > MAX_NETWORK_NAME_LEN {
            bail!(
                "network_name length exceeds {} characters (current: {})",
                MAX_NETWORK_NAME_LEN,
                self.network_name.len()
            )
        }

        if self.device_id.len() > MAX_DEVICE_ID_LEN {
            bail!(
                "device_id length exceeds {} characters (current: {})",
                MAX_DEVICE_ID_LEN,
                self.device_id.len()
            )
        }

        if self.device_name.len() > MAX_NAME_LEN {
            bail!(
                "name length exceeds {} characters (current: {})",
                MAX_NAME_LEN,
                self.device_name.len()
            )
        }
        if let Some(mtu) = self.mtu
            && !(MIN_MTU..=MAX_MTU).contains(&mtu)
        {
            bail!("MTU must be between {MIN_MTU} and {MAX_MTU} (got {mtu})")
        }
        Ok(())
    }
    pub fn key_sign(&self) -> Option<String> {
        self.password.as_ref().map(|p| PacketCrypto::key_sign(p))
    }
}

/// 把实现了 Display 的集合序列化为 TOML 字符串数组。
fn insert_string_array<T: std::fmt::Display>(table: &mut toml::Table, key: &str, values: &[T]) {
    if values.is_empty() {
        return;
    }
    table.insert(
        key.into(),
        toml::Value::Array(
            values
                .iter()
                .map(|value| toml::Value::String(value.to_string()))
                .collect(),
        ),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "dynamic-http")]
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[cfg(feature = "dynamic-http")]
    async fn spawn_http_server(response: String) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 2048];
            let _ = stream.read(&mut request).await.unwrap();
            stream.write_all(response.as_bytes()).await.unwrap();
        });
        address
    }

    #[test]
    fn virtual_ip_accepts_cidr_and_defaults_to_24() {
        let plain: VirtualIp = "10.26.0.2".parse().unwrap();
        assert_eq!(plain.ip(), Ipv4Addr::new(10, 26, 0, 2));
        assert_eq!(plain.prefix_len(), 24);
        assert_eq!(plain.to_string(), "10.26.0.2/24");

        let cidr: VirtualIp = "10.26.8.2/20".parse().unwrap();
        assert_eq!(cidr.prefix_len(), 20);
        assert!("10.26.0.0/24".parse::<VirtualIp>().is_err());
        assert!("10.26.0.255/24".parse::<VirtualIp>().is_err());
        assert!("10.26.0.2/31".parse::<VirtualIp>().is_err());
    }

    #[test]
    fn serverless_requires_root_identity_and_virtual_ip() {
        assert!(Config::default().check().is_err());
        let mut config = Config {
            ip: Some("10.26.0.2/24".parse().unwrap()),
            ..Default::default()
        };
        config.generate_identity_for_test("mesh-test");
        assert!(config.check().is_ok());
    }

    #[test]
    fn device_mode_parse_and_display() {
        for (text, mode) in [
            ("no", DeviceMode::No),
            ("tun", DeviceMode::Tun),
            ("tap", DeviceMode::Tap),
        ] {
            assert_eq!(text.parse::<DeviceMode>().unwrap(), mode);
            assert_eq!(mode.to_string(), text);
        }
        assert!("bridge".parse::<DeviceMode>().is_err());
        assert_eq!(DeviceMode::default(), DeviceMode::Tun);
    }

    #[test]
    fn tunnel_addr_validation_accepts_dual_stack_with_one_port() {
        let mut config = Config {
            tunnel_addr: vec![
                "192.168.1.10:29873".parse().unwrap(),
                "[2001:db8::10]:29873".parse().unwrap(),
            ],
            ..Default::default()
        };
        config.normalize().unwrap();
    }

    #[test]
    fn tunnel_addr_validation_rejects_ambiguous_bindings() {
        for addrs in [
            vec![
                "192.168.1.10:29873".parse().unwrap(),
                "192.168.1.11:29873".parse().unwrap(),
            ],
            vec![
                "192.168.1.10:29873".parse().unwrap(),
                "[2001:db8::10]:29874".parse().unwrap(),
            ],
        ] {
            let mut config = Config {
                tunnel_addr: addrs,
                ..Default::default()
            };
            assert!(config.normalize().is_err());
        }
    }

    #[test]
    fn fec_configuration_requires_the_fec_feature() {
        let config = Config {
            fec: true,
            ..Default::default()
        };
        if cfg!(feature = "fec") {
            assert!(config.check_transport_features().is_ok());
        } else {
            let error = config.check_transport_features().unwrap_err().to_string();
            assert!(error.contains("FEC is disabled"), "{error}");
        }
    }

    #[cfg(not(feature = "quic"))]
    #[test]
    fn quic_free_build_rejects_quic_configuration() {
        let mut config = Config {
            ip: Some("10.26.0.2/24".parse().unwrap()),
            rtx: true,
            ..Default::default()
        };
        config.generate_identity_for_test("quic-free");
        assert!(config.check().unwrap_err().to_string().contains("rtx"));
        config.rtx = false;
        config.allow_port_mapping = true;
        assert!(
            config
                .check()
                .unwrap_err()
                .to_string()
                .contains("allow_mapping")
        );
        config.allow_port_mapping = false;
        config.port_mapping = vec![
            "tcp://127.0.0.1:9000-10.26.0.2-127.0.0.1:9000"
                .parse()
                .unwrap(),
        ];
        assert!(
            config
                .check()
                .unwrap_err()
                .to_string()
                .contains("port_mapping")
        );
        config.port_mapping.clear();
        assert!(config.check().is_ok());
    }

    #[tokio::test]
    async fn peer_address_parse_and_display() {
        let both = " 127.0.0.1:29872 ".parse::<PeerAddress>().unwrap();
        assert_eq!(both.protocol(), PeerProtocol::Both);
        assert_eq!(both.to_string(), "127.0.0.1:29872");
        // IP 字面量在使用时直接构建 endpoint，无需 DNS
        let endpoints = both.endpoints(&None).await.unwrap();
        assert_eq!(endpoints.len(), 2);
        assert!(endpoints.iter().any(|(protocol, _)| protocol.is_tcp()));
        assert!(endpoints.iter().any(|(protocol, _)| protocol.is_udp()));

        let tcp = "TCP://127.0.0.1:29872".parse::<PeerAddress>().unwrap();
        assert_eq!(tcp.protocol(), PeerProtocol::Tcp);
        assert_eq!(tcp.to_string(), "tcp://127.0.0.1:29872");

        let udp = "udp://[::1]:29872".parse::<PeerAddress>().unwrap();
        assert_eq!(udp.protocol(), PeerProtocol::Udp);
        assert_eq!(udp.to_string(), "udp://[::1]:29872");

        let dynamic = "DYNAMIC://https://Example.com/Peers?token=AbC"
            .parse::<PeerAddress>()
            .unwrap();
        assert!(dynamic.is_dynamic());
        assert_eq!(dynamic.protocol(), PeerProtocol::Both);
        assert_eq!(
            dynamic.to_string(),
            "dynamic://https://Example.com/Peers?token=AbC"
        );
    }

    #[cfg(feature = "dynamic-http")]
    #[tokio::test]
    async fn dynamic_peer_address_http_skips_invalid_entries() {
        let body = "127.0.0.1:30001\ntcp://127.0.0.1:30002\nudp://[::1]:30003\nquic://127.0.0.1:30004\ndynamic://nested.example\n";
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let address = spawn_http_server(response).await;
        let dynamic: PeerAddress = format!("dynamic://http://{address}/peers").parse().unwrap();

        let peers = dynamic.resolve_dynamic(&None).await.unwrap();
        assert_eq!(
            peers.iter().map(ToString::to_string).collect::<Vec<_>>(),
            vec![
                "127.0.0.1:30001",
                "tcp://127.0.0.1:30002",
                "udp://[::1]:30003",
            ]
        );
    }

    #[cfg(not(feature = "dynamic-http"))]
    #[tokio::test]
    async fn dns_only_build_rejects_dynamic_http_sources() {
        let peer: PeerAddress = "dynamic://http://example.com/peers".parse().unwrap();
        let mut config = Config {
            ip: Some("10.26.0.2".parse().unwrap()),
            peer_address: vec![peer.clone()],
            ..Default::default()
        };
        config.generate_identity_for_test("dns-only");
        assert_eq!(config.check().unwrap_err().to_string(), http_get::DISABLED);
        assert_eq!(
            peer.resolve_dynamic(&None).await.unwrap_err().to_string(),
            http_get::DISABLED
        );
        config.peer_address = vec!["dynamic://peers.example.com".parse().unwrap()];
        assert!(config.check().is_ok());
    }

    #[test]
    fn peer_address_supports_domain_without_resolving() {
        // 域名只做 host:port 拆分，解析时不做 DNS
        let domain = "peer.example.com:29872".parse::<PeerAddress>().unwrap();
        assert_eq!(domain.protocol(), PeerProtocol::Both);
        assert_eq!(domain.to_string(), "peer.example.com:29872");

        let tcp = "tcp://peer.example.com:29873"
            .parse::<PeerAddress>()
            .unwrap();
        assert_eq!(tcp.to_string(), "tcp://peer.example.com:29873");
    }

    #[test]
    fn peer_address_rejects_invalid_values() {
        for value in [
            "quic://127.0.0.1:29872",
            "dynamic://",
            "127.0.0.1",
            "example.com",
            "127.0.0.1:0",
            "example.com:0",
        ] {
            assert!(
                value.parse::<PeerAddress>().is_err(),
                "{value} must be rejected"
            );
        }
    }

    #[test]
    fn punch_rule_parses_aliases_and_rejects_invalid_values() {
        let host = "10.26.0.2,ipv4-udp".parse::<PunchRule>().unwrap();
        assert_eq!(host.target().prefix_len(), 32);
        assert!(host.policies().is_match(PunchPolicy::IPv4Udp));
        assert_eq!(host.to_string(), "10.26.0.2,IPv4Udp");

        let cidr = "10.26.1.0/24,IPv4Tcp,ipv6_udp"
            .parse::<PunchRule>()
            .unwrap();
        assert!(cidr.policies().is_match(PunchPolicy::IPv4Tcp));
        assert!(cidr.policies().is_match(PunchPolicy::IPv6Udp));
        assert_eq!(cidr.to_string(), "10.26.1.0/24,IPv4Tcp,IPv6Udp");

        for value in ["10.26.0.2", "10.26.0.2,", "bad,IPv4Udp", "10.26.0.2,quic"] {
            assert!(value.parse::<PunchRule>().is_err(), "{value} must fail");
        }
    }

    #[test]
    fn punch_rules_merge_and_use_longest_prefix() {
        let mut config = Config {
            punch_model: vec![
                "10.26.0.0/16,IPv4Tcp".parse().unwrap(),
                "10.26.1.0/24,IPv4Udp".parse().unwrap(),
                "10.26.1.0/24,IPv6Tcp,IPv4Udp".parse().unwrap(),
            ],
            ..Default::default()
        };
        config.normalize().unwrap();
        assert_eq!(config.punch_model.len(), 2);

        let narrow = punch_model_for(&config.punch_model, &Ipv4Addr::new(10, 26, 1, 9));
        assert!(narrow.is_match(PunchPolicy::IPv4Udp));
        assert!(narrow.is_match(PunchPolicy::IPv6Tcp));
        assert!(!narrow.is_match(PunchPolicy::IPv4Tcp));

        let broad = punch_model_for(&config.punch_model, &Ipv4Addr::new(10, 26, 2, 9));
        assert!(broad.is_match(PunchPolicy::IPv4Tcp));
        assert!(!broad.is_match(PunchPolicy::IPv4Udp));

        let unmatched = punch_model_for(&config.punch_model, &Ipv4Addr::new(10, 27, 0, 1));
        for policy in PUNCH_POLICIES {
            assert!(unmatched.is_match(policy));
        }
    }

    #[test]
    fn turn_rule_parses_ip_and_cidr_and_uses_longest_prefix() {
        let host = "10.26.1.9,10.26.0.3".parse::<TurnRule>().unwrap();
        assert_eq!(host.target().prefix_len(), 32);
        assert_eq!(host.to_string(), "10.26.1.9,10.26.0.3");

        let broad = "10.26.0.0/16,10.26.0.2".parse::<TurnRule>().unwrap();
        let narrow = "10.26.1.0/24,10.26.0.4".parse::<TurnRule>().unwrap();
        let rules = vec![narrow, broad];
        assert_eq!(
            turn_ip_for(&rules, &Ipv4Addr::new(10, 26, 1, 8)),
            Some(Ipv4Addr::new(10, 26, 0, 4))
        );
        assert_eq!(
            turn_ip_for(&rules, &Ipv4Addr::new(10, 26, 2, 8)),
            Some(Ipv4Addr::new(10, 26, 0, 2))
        );
        assert_eq!(turn_ip_for(&rules, &Ipv4Addr::new(10, 27, 1, 8)), None);
    }

    #[test]
    fn turn_rule_rejects_invalid_values_and_conflicts() {
        for value in ["10.26.0.0/24", "bad,10.26.0.2", "10.26.0.1,bad"] {
            assert!(value.parse::<TurnRule>().is_err(), "{value} must fail");
        }

        let mut config = Config {
            turn: vec![
                "10.26.0.0/24,10.26.0.2".parse().unwrap(),
                "10.26.0.0/24,10.26.0.3".parse().unwrap(),
            ],
            ..Default::default()
        };
        assert!(config.normalize().is_err());

        config.turn = vec![
            "10.26.0.0/24,10.26.0.2".parse().unwrap(),
            "10.26.0.0/24,10.26.0.2".parse().unwrap(),
        ];
        config.normalize().unwrap();
        assert_eq!(config.turn.len(), 1);
    }

    #[test]
    fn configured_turn_ip_remains_punchable_inside_target_network() {
        let rules = vec!["10.26.0.0/16,10.26.0.2".parse().unwrap()];
        assert!(!allow_punch(&rules, &Ipv4Addr::new(10, 26, 0, 9)));
        assert!(allow_punch(&rules, &Ipv4Addr::new(10, 26, 0, 2)));
        assert!(allow_punch(&rules, &Ipv4Addr::new(10, 27, 0, 9)));
    }

    #[test]
    fn to_toml_string_emits_non_default_fields_and_identity() {
        let mut config = Config {
            device_id: "dev".to_string(),
            device_name: "node".to_string(),
            compress: true,
            mtu: Some(1380),
            peer_address: vec!["tcp://127.0.0.1:29873".parse().unwrap()],
            ..Config::default()
        };
        config.generate_identity_for_test("net");
        let text = config.to_toml_string();
        assert!(text.contains("network_name = \"net\""), "{text}");
        assert!(text.contains("root_pub = \""), "{text}");
        assert!(text.contains("network_psk = \""), "{text}");
        assert!(text.contains("device_id = \"dev\""), "{text}");
        assert!(text.contains("device_name = \"node\""), "{text}");
        assert!(
            text.contains("peer_address = [\"tcp://127.0.0.1:29873\"]"),
            "{text}"
        );
        assert!(text.contains("compress = true"), "{text}");
        assert!(text.contains("mtu = 1380"), "{text}");
        // 默认值字段不输出
        assert!(!text.contains("rtx"), "{text}");
        assert!(!text.contains("no_punch"), "{text}");
        assert!(!text.contains("password"), "{text}");
        // 输出本身是合法 TOML
        assert!(toml::from_str::<toml::Table>(&text).is_ok(), "{text}");
    }
}
