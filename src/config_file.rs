use crate::override_engine::apply_overrides;
use anyhow::{Context, anyhow, bail};
use ipnet::{Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use vnt_core::capabilities::CapabilitySet;
use vnt_core::context::config::{
    Config, ControlConfig, DEFAULT_CONTROL_LISTEN, DEFAULT_CONTROL_ROLLBACK_TIMEOUT_SEC,
    DEFAULT_DNS_LISTEN, DEFAULT_MTU, DEFAULT_TUN_NAME, DeviceMode, KernelConfig,
    KernelGlobalConfig, KernelProxyConfig, LogLevel, MAX_MTU, MIN_MTU, PeerAddress, PunchRule,
    TurnRule, VirtualIp, validate_control_listen_addr,
};
use vnt_core::dns::direct::DirectDnsConfig;
use vnt_core::dns::fakeip::FakeIpConfig;
use vnt_core::identity::{
    InvitePayload, NetworkId, NetworkRootFile, NodePublicId, decode_psk, normalize_network_name,
};
use vnt_core::nat::{NetInput, SubnetMapping};
use vnt_core::port_mapping::PortMapping;
use vnt_core::proxy::health::{GroupStrategy, NodeGroupConfig};
use vnt_core::proxy::stack::SniffConfig;
use vnt_core::proxy::subscription::SubscriptionSource;
use vnt_core::proxy::uri::{
    decode_32byte_b64, decode_hex_bytes, parse_proxy_uri, parse_uuid_bytes,
};
use vnt_core::proxy::{
    ProtocolConfig, ProxyNodeConfig, TransportConfig, TransportKind, check_node_compiled_features,
};
use vnt_core::rules::{RuleAction, RuleItem, RuleMatcher, RuleProviderDef, RulesMode};
use vnt_core::utils::paths;

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GboxFileConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_profile: Option<String>,
    #[serde(default)]
    pub device: DeviceSection,
    #[serde(default, skip_serializing_if = "ControlSection::is_empty")]
    pub control: ControlSection,
    #[serde(default)]
    pub tun: TunSection,
    #[serde(default)]
    pub p2p: P2pSection,
    #[serde(default)]
    pub networks: Vec<NetworkSection>,
    #[serde(default)]
    pub dns: DnsSection,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subscriptions: Vec<SubscriptionSection>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nodes: Vec<NodeSection>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub node_groups: Vec<NodeGroupSection>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_providers: Vec<RuleProviderSection>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<RuleSection>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profiles: Vec<ProfileSection>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceSection {
    pub name: Option<String>,
    pub id: Option<String>,
    pub identity_file: Option<PathBuf>,
    pub governance_dir: Option<PathBuf>,
    pub outbound_interface: Option<String>,
    pub event_script: Option<String>,
    pub log_level: Option<LogLevel>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ControlSection {
    pub enabled: Option<bool>,
    pub listen: Option<Vec<SocketAddr>>,
    pub admin_peers: Option<Vec<String>>,
    pub rollback_timeout_sec: Option<u64>,
}

impl ControlSection {
    pub fn is_empty(&self) -> bool {
        self.enabled.is_none()
            && self.listen.is_none()
            && self.admin_peers.is_none()
            && self.rollback_timeout_sec.is_none()
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TunSection {
    pub name: Option<String>,
    pub mtu: Option<u16>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct P2pSection {
    pub tunnel_addr: Option<Vec<SocketAddr>>,
    pub udp_stun: Option<Vec<String>>,
    pub tcp_stun: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DnsSection {
    pub listen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hijack_tun_53: Option<bool>,
    #[serde(default, skip_serializing_if = "DnsDirectSection::is_empty")]
    pub direct: DnsDirectSection,
    #[serde(default, skip_serializing_if = "DnsFakeIpSection::is_empty")]
    pub fakeip: DnsFakeIpSection,
    #[serde(default, skip_serializing_if = "DnsSniffingSection::is_empty")]
    pub sniffing: DnsSniffingSection,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DnsDirectSection {
    pub upstreams: Option<Vec<String>>,
    pub bootstrap_dns: Option<Vec<String>>,
    pub failover_threshold: Option<u32>,
    pub recovery_probe_sec: Option<u64>,
    pub timeout_ms: Option<u64>,
}

impl DnsDirectSection {
    pub fn is_empty(&self) -> bool {
        self.upstreams.is_none()
            && self.bootstrap_dns.is_none()
            && self.failover_threshold.is_none()
            && self.recovery_probe_sec.is_none()
            && self.timeout_ms.is_none()
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DnsFakeIpSection {
    pub enabled: Option<bool>,
    pub ipv4_cidr: Option<Ipv4Net>,
    pub ipv6_cidr: Option<Ipv6Net>,
    pub pool_size: Option<usize>,
    pub exclude_suffixes: Option<Vec<String>>,
}

impl DnsFakeIpSection {
    pub fn is_empty(&self) -> bool {
        self.enabled.is_none()
            && self.ipv4_cidr.is_none()
            && self.ipv6_cidr.is_none()
            && self.pool_size.is_none()
            && self.exclude_suffixes.is_none()
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DnsSniffingSection {
    pub tls: Option<bool>,
    pub http: Option<bool>,
    pub override_dest: Option<bool>,
    pub timeout_ms: Option<u64>,
}

impl DnsSniffingSection {
    pub fn is_empty(&self) -> bool {
        self.tls.is_none()
            && self.http.is_none()
            && self.override_dest.is_none()
            && self.timeout_ms.is_none()
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SubscriptionSection {
    pub name: String,
    pub url: String,
    pub interval_sec: Option<u64>,
    pub auto_tags: Option<bool>,
    pub tags: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NodeSection {
    pub name: String,
    pub uri: Option<String>,
    #[serde(rename = "type")]
    pub kind: Option<String>,
    pub server: Option<String>,
    pub port: Option<u16>,
    pub cipher: Option<String>,
    pub password: Option<String>,
    pub uuid: Option<String>,
    pub flow: Option<String>,
    pub transport: Option<String>,
    pub tls: Option<bool>,
    pub sni: Option<String>,
    pub alpn: Option<Vec<String>>,
    pub skip_cert_verify: Option<bool>,
    pub ws_path: Option<String>,
    pub ws_host: Option<String>,
    pub reality_pbk: Option<String>,
    pub reality_sid: Option<String>,
    pub obfs_password: Option<String>,
    pub up_mbps: Option<u64>,
    pub down_mbps: Option<u64>,
    pub udp: Option<bool>,
    pub tags: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NodeGroupSection {
    pub name: String,
    pub strategy: Option<String>,
    pub members: Vec<String>,
    pub probe_url: Option<String>,
    pub interval_sec: Option<u64>,
    pub tolerance_ms: Option<u32>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuleProviderSection {
    pub name: String,
    pub url: Option<String>,
    pub path: Option<PathBuf>,
    pub format: Option<String>,
    pub interval_sec: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RuleConditionSection {
    #[serde(rename = "type")]
    pub rule_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RuleSection {
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub rule_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conditions: Option<Vec<RuleConditionSection>>,
    pub action: String,
}

fn parse_rule_section(r: &RuleSection) -> anyhow::Result<RuleItem> {
    match (&r.rule_type, &r.conditions) {
        (Some(_), Some(_)) => bail!("[[rules]] 不能同时设置 'type' 和 'conditions'"),
        (None, None) => bail!("[[rules]] 必须设置 'type' 或 'conditions'"),
        (Some(rt), None) => RuleItem::from_config(rt, r.value.as_deref(), &r.action),
        (None, Some(conds)) => {
            if r.value.is_some() {
                bail!("[[rules]] 使用 'conditions' 多条件组合时不能同时设置顶层 'value'");
            }
            if conds.is_empty() {
                bail!("[[rules]].conditions 不能为空");
            }
            let mut matchers = Vec::with_capacity(conds.len());
            for c in conds {
                matchers.push(RuleMatcher::from_config(&c.rule_type, c.value.as_deref())?);
            }
            RuleItem::from_conditions(matchers, &r.action)
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProfileSection {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<Vec<RuleSection>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfilePreset {
    Blank,
    Default,
    Direct,
    Global,
}

impl ProfilePreset {
    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "blank" => Ok(Self::Blank),
            "default" | "" => Ok(Self::Default),
            "direct" => Ok(Self::Direct),
            "global" => Ok(Self::Global),
            other => bail!("未知分流方案模板: {other}（支持 blank / default / direct / global）"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Blank => "blank",
            Self::Default => "default",
            Self::Direct => "direct",
            Self::Global => "global",
        }
    }
}

pub fn preset_profile(name: impl Into<String>, preset: ProfilePreset) -> ProfileSection {
    let rules = match preset {
        ProfilePreset::Blank => Vec::new(),
        ProfilePreset::Default => vec![
            RuleSection {
                rule_type: Some("rule-set".to_string()),
                value: Some("builtin:cn-core".to_string()),
                conditions: None,
                action: "DIRECT".to_string(),
            },
            RuleSection {
                rule_type: Some("match".to_string()),
                value: None,
                conditions: None,
                action: "PROXY".to_string(),
            },
        ],
        ProfilePreset::Direct => vec![RuleSection {
            rule_type: Some("match".to_string()),
            value: None,
            conditions: None,
            action: "DIRECT".to_string(),
        }],
        ProfilePreset::Global => vec![RuleSection {
            rule_type: Some("match".to_string()),
            value: None,
            conditions: None,
            action: "PROXY".to_string(),
        }],
    };
    ProfileSection {
        name: name.into(),
        rules: Some(rules),
    }
}

pub fn default_preset_profiles() -> Vec<ProfileSection> {
    vec![
        preset_profile("default", ProfilePreset::Default),
        preset_profile("direct", ProfilePreset::Direct),
        preset_profile("global", ProfilePreset::Global),
    ]
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkSection {
    pub name: String,
    pub enabled: Option<bool>,
    pub device_name: Option<String>,
    pub invite: Option<String>,
    pub root_key_file: Option<PathBuf>,
    pub root_pub: Option<String>,
    pub network_psk: Option<String>,
    pub password: Option<String>,
    pub ip: Option<VirtualIp>,
    pub ula_prefix: Option<Ipv6Net>,
    pub device_mode: Option<DeviceMode>,
    pub tap_name: Option<String>,
    pub tap_mtu: Option<u16>,
    #[serde(default, skip_serializing_if = "NetworkP2pSection::is_empty")]
    pub p2p: NetworkP2pSection,
    #[serde(default, skip_serializing_if = "NetworkCapabilitiesSection::is_empty")]
    pub capabilities: NetworkCapabilitiesSection,
    #[serde(default, skip_serializing_if = "NetworkSubnetSection::is_empty")]
    pub subnet: NetworkSubnetSection,
    #[serde(default, skip_serializing_if = "NetworkPortMappingSection::is_empty")]
    pub port_mapping: NetworkPortMappingSection,
    #[serde(default, skip_serializing_if = "NetworkDnsSection::is_empty")]
    pub dns: NetworkDnsSection,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkP2pSection {
    pub peers: Option<Vec<String>>,
    pub turn: Option<Vec<String>>,
    pub punch_model: Option<Vec<String>>,
    pub no_punch: Option<bool>,
    pub no_broadcast: Option<bool>,
    pub compress: Option<bool>,
    pub fec: Option<bool>,
    pub rtx: Option<bool>,
}

impl NetworkP2pSection {
    pub fn is_empty(&self) -> bool {
        self.peers.is_none()
            && self.turn.is_none()
            && self.punch_model.is_none()
            && self.no_punch.is_none()
            && self.no_broadcast.is_none()
            && self.compress.is_none()
            && self.fec.is_none()
            && self.rtx.is_none()
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkCapabilitiesSection {
    pub offer: Option<Vec<String>>,
    pub accept: Option<Vec<String>>,
}

impl NetworkCapabilitiesSection {
    pub fn is_empty(&self) -> bool {
        self.offer.is_none() && self.accept.is_none()
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkSubnetSection {
    pub export: Option<Vec<Ipv4Net>>,
    pub import: Option<Vec<NetInput>>,
    pub auto_sync: Option<bool>,
    pub auto_conflict_nat: Option<bool>,
    pub manual_mapping: Option<Vec<SubnetMapping>>,
    pub no_nat: Option<bool>,
}

impl NetworkSubnetSection {
    pub fn is_empty(&self) -> bool {
        self.export.is_none()
            && self.import.is_none()
            && self.auto_sync.is_none()
            && self.auto_conflict_nat.is_none()
            && self.manual_mapping.is_none()
            && self.no_nat.is_none()
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkPortMappingSection {
    pub allow_export: Option<bool>,
    pub rules: Option<Vec<String>>,
}

impl NetworkPortMappingSection {
    pub fn is_empty(&self) -> bool {
        self.allow_export.is_none() && self.rules.is_none()
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkDnsSection {
    pub private_suffixes: Option<Vec<String>>,
    pub lan_hosts: Option<HashMap<String, Ipv4Addr>>,
}

impl NetworkDnsSection {
    pub fn is_empty(&self) -> bool {
        self.private_suffixes.is_none() && self.lan_hosts.is_none()
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedConfig {
    pub conf_path: PathBuf,
    pub conf_dir: PathBuf,
    pub effective_file: GboxFileConfig,
    pub kernel_config: KernelConfig,
    pub all_networks: Vec<NetworkSection>,
}

/// 按规范解析目标配置文件路径：`-c/--conf` > `GBOX_CONF`（由 clap 注入） > 固定默认路径。
pub fn resolve_config_path(cli_or_env_conf: Option<&Path>) -> anyhow::Result<PathBuf> {
    if let Some(p) = cli_or_env_conf {
        return Ok(p.to_path_buf());
    }
    paths::default_config_path()
}

/// 读取现有配置文件并应用纯内存 `-o` 覆盖（绝不触碰磁盘原文件）；文件缺失时清晰报错且绝不静默新建。
pub fn load_file_with_overrides(
    conf_path: &Path,
    overrides: &[String],
) -> anyhow::Result<(GboxFileConfig, PathBuf)> {
    if !conf_path.exists() {
        bail!(
            "配置文件不存在: {}（请先运行 'gbox config init' 创建配置，或通过 -c/--conf / GBOX_CONF 指定路径）",
            conf_path.display()
        );
    }
    let conf_dir = paths::config_base_dir(conf_path)?;
    let raw = std::fs::read_to_string(conf_path)
        .with_context(|| format!("读取配置文件 {} 失败", conf_path.display()))?;
    let mut doc: toml::Value = toml::from_str(&raw)
        .with_context(|| format!("解析 TOML 配置文件 {} 失败", conf_path.display()))?;
    apply_overrides(&mut doc, overrides)?;
    let file_cfg: GboxFileConfig = doc.try_into().with_context(|| {
        format!(
            "校验配置文件 {} 失败（严格 0 向下兼容）",
            conf_path.display()
        )
    })?;
    Ok((file_cfg, conf_dir))
}

/// 解析冷启动 / 配置存在的 `identity_file` 路径，遵循 `-c > GBOX_CONF > 固定默认路径` 与 `-o device.identity_file=...`。
pub fn resolve_identity_file_for_key_cmd(
    cli_or_env_conf: Option<&Path>,
    overrides: &[String],
) -> anyhow::Result<(PathBuf, PathBuf)> {
    let conf_path = resolve_config_path(cli_or_env_conf)?;
    let conf_dir = paths::config_base_dir(&conf_path)?;
    let file_cfg = if conf_path.exists() {
        load_file_with_overrides(&conf_path, overrides)?.0
    } else {
        let mut doc = toml::Value::Table(toml::Table::new());
        apply_overrides(&mut doc, overrides)?;
        doc.try_into::<GboxFileConfig>()
            .context("应用 -o 覆盖参数失败")?
    };
    let id_path = file_cfg
        .device
        .identity_file
        .map(|p| paths::resolve_relative_to(&conf_dir, &p))
        .unwrap_or_else(|| conf_dir.join("node.key"));
    Ok((conf_path, id_path))
}

/// 展开默认值、按 `conf_dir` 锚定相对路径并做完整语义/特性校验。
pub fn resolve_and_validate(
    file: &GboxFileConfig,
    conf_path: &Path,
    conf_dir: &Path,
    resolve_device_id: bool,
) -> anyhow::Result<ResolvedConfig> {
    let global = build_global_config(
        &file.device,
        &file.control,
        &file.tun,
        &file.p2p,
        &file.dns,
        conf_dir,
        resolve_device_id,
    )?;

    let mut seen_names = HashSet::new();
    let mut seen_roots = HashSet::new();
    let mut all_networks = Vec::with_capacity(file.networks.len());
    let mut active_configs = Vec::new();
    let mut disabled_configs = Vec::new();

    for section in &file.networks {
        let normalized_name = normalize_network_name(&section.name)?;
        if !seen_names.insert(normalized_name.clone()) {
            bail!("duplicate network name '{normalized_name}' in [[networks]]");
        }
        let mut mat = materialize_network_section(section, &normalized_name, &global, conf_dir);
        let cfg = network_section_to_config(&mat, &global, conf_dir)?;
        if let Some(root_pub) = infer_network_root_pub(&cfg)?
            && !seen_roots.insert(root_pub)
        {
            bail!("duplicate virtual network root_pub in [[networks]]: {root_pub}");
        }
        // `effective` 显示保留相对路径已展开后的最终生效字段
        if let Some(root_file) = &mat.root_key_file {
            mat.root_key_file = Some(paths::resolve_relative_to(conf_dir, root_file));
        }
        if mat.enabled.unwrap_or(true) {
            active_configs.push(cfg);
        } else {
            disabled_configs.push(cfg);
        }
        all_networks.push(mat);
    }

    let proxy = build_kernel_proxy_config(file, conf_dir, !active_configs.is_empty(), None)?;
    let effective_file = materialize_file_config(&global, all_networks.clone(), file);
    Ok(ResolvedConfig {
        conf_path: conf_path.to_path_buf(),
        conf_dir: conf_dir.to_path_buf(),
        effective_file,
        kernel_config: KernelConfig {
            global,
            networks: active_configs,
            disabled_networks: disabled_configs,
            proxy,
        },
        all_networks,
    })
}

fn validate_dns_upstreams_compiled(upstreams: &[String]) -> anyhow::Result<()> {
    for up in upstreams {
        let u = up.trim();
        if u.starts_with("tls://") {
            #[cfg(not(feature = "transport-tls"))]
            anyhow::bail!(
                "DNS 上游 '{u}' 使用 DoT (TLS)，当前构建未启用 Cargo feature \"transport-tls\""
            );
        }
        if u.starts_with("https://") {
            #[cfg(not(feature = "dynamic-http"))]
            anyhow::bail!(
                "DNS 上游 '{u}' 使用 DoH (HTTPS)，当前构建未启用 Cargo feature \"dynamic-http\"（路由器精简版请改用 udp:// 或 tls://）"
            );
        }
    }
    Ok(())
}

pub fn node_section_to_config(s: &NodeSection) -> anyhow::Result<ProxyNodeConfig> {
    if let Some(uri) = s.uri.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
        let mut parsed = parse_proxy_uri(uri, Some(&s.name))?;
        if let Some(tags) = &s.tags {
            parsed.tags = tags.clone();
        }
        if let Some(udp) = s.udp {
            parsed.udp = udp;
        }
        check_node_compiled_features(&parsed)?;
        return Ok(parsed);
    }

    let kind = s
        .kind
        .as_deref()
        .context("[[nodes]] 条目必须提供 'uri' 或 'type'")?
        .trim()
        .to_ascii_lowercase();
    let server = s
        .server
        .as_deref()
        .context("[[nodes]] 条目缺少 'server'")?
        .trim()
        .to_string();
    let port = s.port.context("[[nodes]] 条目缺少 'port'")?;

    let mut tcfg = TransportConfig {
        sni: s.sni.clone(),
        alpn: s.alpn.clone().unwrap_or_default(),
        skip_cert_verify: s.skip_cert_verify.unwrap_or(false),
        ws_path: s.ws_path.clone().unwrap_or_else(|| "/".to_string()),
        ws_host: s.ws_host.clone(),
        ..Default::default()
    };

    if let Some(pbk) = s.reality_pbk.as_deref() {
        tcfg.reality_public_key = Some(decode_32byte_b64(pbk)?);
        tcfg.kind = TransportKind::Reality;
    }
    if let Some(sid) = s.reality_sid.as_deref().filter(|x| !x.is_empty()) {
        tcfg.reality_short_id = Some(decode_hex_bytes(sid).context("无效 reality_sid hex")?);
    }
    if let Some(tr) = s.transport.as_deref() {
        match tr.trim().to_ascii_lowercase().as_str() {
            "tcp" => tcfg.kind = TransportKind::Tcp,
            "tls" => {
                tcfg.kind = TransportKind::Tls;
                tcfg.tls = true;
            }
            "ws" => {
                tcfg.kind = TransportKind::Ws;
                tcfg.tls = s.tls.unwrap_or(false);
            }
            "reality" => tcfg.kind = TransportKind::Reality,
            "quic" => {
                tcfg.kind = TransportKind::Quic;
                tcfg.tls = true;
            }
            other => bail!("节点 '{}' 不支持的传输层: {other}", s.name),
        }
    } else if s.tls == Some(true) && matches!(tcfg.kind, TransportKind::Tcp) {
        tcfg.kind = TransportKind::Tls;
        tcfg.tls = true;
    }

    let protocol = match kind.as_str() {
        "ss" | "shadowsocks" => ProtocolConfig::Shadowsocks {
            cipher: s.cipher.clone().context("Shadowsocks 节点缺少 cipher")?,
            password: s
                .password
                .clone()
                .context("Shadowsocks 节点缺少 password")?,
            udp_over_tcp: false,
        },
        "vless" => ProtocolConfig::Vless {
            uuid: parse_uuid_bytes(s.uuid.as_deref().context("VLESS 节点缺少 uuid")?)?,
            flow: s.flow.clone(),
        },
        "trojan" => {
            if s.tls.is_none() && s.transport.is_none() {
                tcfg.kind = TransportKind::Tls;
                tcfg.tls = true;
            }
            ProtocolConfig::Trojan {
                password: s.password.clone().context("Trojan 节点缺少 password")?,
            }
        }
        "hy2" | "hysteria2" => {
            tcfg.kind = TransportKind::Quic;
            tcfg.tls = true;
            ProtocolConfig::Hysteria2 {
                password: s.password.clone().context("Hysteria2 节点缺少 password")?,
                obfs_password: s.obfs_password.clone(),
                up_mbps: s.up_mbps.unwrap_or(50),
                down_mbps: s.down_mbps.unwrap_or(100),
            }
        }
        other => bail!("节点 '{}' 不支持的协议: {other}", s.name),
    };

    let node = ProxyNodeConfig {
        name: s.name.clone(),
        server,
        port,
        protocol,
        transport: tcfg,
        udp: s.udp.unwrap_or(true),
        tags: s.tags.clone().unwrap_or_default(),
        interface: None,
        source_sub: None,
    };
    check_node_compiled_features(&node)?;
    Ok(node)
}

/// 仅按指定 `profile_name` 解析代理与规则配置（不修改 `active_profile`，不写盘）。
pub fn resolve_proxy_for_profile(
    file: &GboxFileConfig,
    conf_dir: &Path,
    profile_name: &str,
) -> anyhow::Result<KernelProxyConfig> {
    build_kernel_proxy_config(
        file,
        conf_dir,
        !file.networks.is_empty(),
        Some(profile_name),
    )
}

fn build_kernel_proxy_config(
    file: &GboxFileConfig,
    conf_dir: &Path,
    _has_networks: bool,
    profile_override: Option<&str>,
) -> anyhow::Result<KernelProxyConfig> {
    if let Some(ref explicit_upstreams) = file.dns.direct.upstreams {
        validate_dns_upstreams_compiled(explicit_upstreams)?;
    }

    let mut nodes = Vec::with_capacity(file.nodes.len());
    let mut seen_nodes = HashSet::new();
    for ns in &file.nodes {
        if !seen_nodes.insert(ns.name.clone()) {
            bail!("duplicate node name '{}' in [[nodes]]", ns.name);
        }
        nodes.push(node_section_to_config(ns)?);
    }

    let mut groups = Vec::with_capacity(file.node_groups.len());
    for gs in &file.node_groups {
        let def = NodeGroupConfig::default();
        groups.push(NodeGroupConfig {
            name: gs.name.clone(),
            strategy: gs
                .strategy
                .as_deref()
                .map(GroupStrategy::parse)
                .transpose()?
                .unwrap_or(def.strategy),
            members: gs.members.clone(),
            probe_url: gs.probe_url.clone().unwrap_or(def.probe_url),
            interval_sec: gs.interval_sec.unwrap_or(def.interval_sec),
            tolerance_ms: gs.tolerance_ms.unwrap_or(def.tolerance_ms),
        });
    }

    let subscriptions = file
        .subscriptions
        .iter()
        .map(|sub| SubscriptionSource {
            name: sub.name.clone(),
            url: sub.url.clone(),
            auto_tags: sub.auto_tags.unwrap_or(true),
            default_tags: sub.tags.clone().unwrap_or_default(),
        })
        .collect();

    let rule_providers = file
        .rule_providers
        .iter()
        .map(|rp| RuleProviderDef {
            name: rp.name.clone(),
            url: rp.url.clone(),
            path: rp
                .path
                .as_ref()
                .map(|p| paths::resolve_relative_to(conf_dir, p)),
        })
        .collect();

    if file.profiles.is_empty() {
        bail!("[[profiles]] 不能为空，至少需要保留 1 个分流方案");
    }
    let mut seen_profiles = HashSet::new();
    for p in &file.profiles {
        let pname = p.name.trim();
        if pname.is_empty() {
            bail!("[[profiles]].name 不能为空");
        }
        if !seen_profiles.insert(pname) {
            bail!("duplicate profile name '{pname}' in [[profiles]]");
        }
    }

    let active_profile_name = match profile_override.or(file.active_profile.as_deref()) {
        Some(active) => active.to_string(),
        None => file.profiles[0].name.clone(),
    };
    let profile = file
        .profiles
        .iter()
        .find(|p| p.name == active_profile_name)
        .ok_or_else(|| anyhow!("分流方案 '{active_profile_name}' 在 [[profiles]] 中不存在"))?;

    let rules_src = profile.rules.as_deref().unwrap_or(&file.rules);
    let mut parsed_rules = Vec::with_capacity(rules_src.len());
    for r in rules_src {
        parsed_rules.push(parse_rule_section(r)?);
    }

    // 统一采用 Provider 模式 + 隐式 DIRECT 兜底，流量去向 100% 由规则列表决定
    let rules_mode = RulesMode::Provider;
    let default_rule_action = RuleAction::Direct;

    let mut dns_direct = DirectDnsConfig::default();
    if let Some(ref u) = file.dns.direct.upstreams {
        dns_direct.upstreams = u.clone();
    } else if !cfg!(feature = "dynamic-http") {
        // K2P 等无 dynamic-http 构建自动将内置默认直连上游切换为纯 UDP，零阻塞冷启动
        dns_direct.upstreams = vec![
            "udp://223.5.5.5:53".to_string(),
            "udp://119.29.29.29:53".to_string(),
        ];
    }
    if let Some(ref b) = file.dns.direct.bootstrap_dns {
        dns_direct.bootstrap_dns = b.clone();
    }
    if let Some(t) = file.dns.direct.failover_threshold {
        dns_direct.failover_threshold = t;
    }
    if let Some(r) = file.dns.direct.recovery_probe_sec {
        dns_direct.recovery_probe_sec = r;
    }
    if let Some(ms) = file.dns.direct.timeout_ms {
        dns_direct.timeout_ms = ms;
    }

    let mut dns_fakeip = FakeIpConfig::default();
    if let Some(e) = file.dns.fakeip.enabled {
        dns_fakeip.enabled = e;
    }
    if let Some(v4) = file.dns.fakeip.ipv4_cidr {
        dns_fakeip.ipv4_cidr = v4;
    }
    if let Some(v6) = file.dns.fakeip.ipv6_cidr {
        dns_fakeip.ipv6_cidr = Some(v6);
    }
    if let Some(sz) = file.dns.fakeip.pool_size {
        dns_fakeip.pool_size = sz;
    }
    if let Some(ref ex) = file.dns.fakeip.exclude_suffixes {
        dns_fakeip.exclude_suffixes = ex.clone();
    }

    let mut sniff = SniffConfig::default();
    if let Some(v) = file.dns.sniffing.tls {
        sniff.tls = v;
    }
    if let Some(v) = file.dns.sniffing.http {
        sniff.http = v;
    }
    if let Some(v) = file.dns.sniffing.override_dest {
        sniff.override_dest = v;
    }
    if let Some(v) = file.dns.sniffing.timeout_ms {
        sniff.timeout_ms = v;
    }

    let proxy_enabled = !nodes.is_empty()
        || !file.subscriptions.is_empty()
        || !groups.is_empty()
        || !file.rules.is_empty();

    Ok(KernelProxyConfig {
        proxy_enabled,
        active_profile: Some(active_profile_name),
        cache_dir: Some(paths::default_cache_dir()?),
        dns_hijack_tun_53: file.dns.hijack_tun_53.unwrap_or(true),
        dns_direct,
        dns_fakeip,
        sniff,
        nodes,
        groups,
        subscriptions,
        rule_providers,
        rules_mode,
        default_rule_action,
        rules: parsed_rules,
    })
}

fn build_global_config(
    device: &DeviceSection,
    control: &ControlSection,
    tun: &TunSection,
    p2p: &P2pSection,
    dns: &DnsSection,
    conf_dir: &Path,
    resolve_device_id: bool,
) -> anyhow::Result<KernelGlobalConfig> {
    let device_name = device
        .name
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(default_hostname);
    let device_id = match &device.id {
        Some(id) if !id.trim().is_empty() => id.clone(),
        _ if resolve_device_id => vnt_core::utils::device_id::get_device_id()?,
        _ => String::new(),
    };
    let identity_file = Some(
        device
            .identity_file
            .as_ref()
            .map(|p| paths::resolve_relative_to(conf_dir, p))
            .unwrap_or_else(|| conf_dir.join("node.key")),
    );
    let governance_dir = Some(
        device
            .governance_dir
            .as_ref()
            .map(|p| paths::resolve_relative_to(conf_dir, p))
            .unwrap_or_else(|| conf_dir.join("governance")),
    );
    let event_script = device
        .event_script
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|raw| resolve_event_script(conf_dir, raw));

    let tun_name = Some(
        tun.name
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_TUN_NAME.to_string()),
    );
    let mtu = tun.mtu.unwrap_or(DEFAULT_MTU);
    if !(MIN_MTU..=MAX_MTU).contains(&mtu) {
        bail!("[tun].mtu must be between {MIN_MTU} and {MAX_MTU} (got {mtu})");
    }

    let tunnel_addr = p2p.tunnel_addr.clone().unwrap_or_default();
    validate_tunnel_addr(&tunnel_addr)?;

    let dns_listen = match dns.listen.as_deref() {
        None => Some(
            DEFAULT_DNS_LISTEN
                .parse()
                .expect("valid default dns_listen"),
        ),
        Some(raw) => parse_dns_listen(raw)?,
    };

    let ctrl_enabled = control.enabled.unwrap_or(true);
    let ctrl_listen = control.listen.clone().unwrap_or_else(|| {
        vec![
            DEFAULT_CONTROL_LISTEN
                .parse()
                .expect("valid default control listen"),
        ]
    });
    if ctrl_enabled && ctrl_listen.is_empty() {
        bail!("[control].listen 在 enabled=true 时不能为空");
    }
    for &addr in &ctrl_listen {
        validate_control_listen_addr(addr)?;
    }
    let mut admin_peers = Vec::new();
    for raw_pub in control.admin_peers.as_deref().unwrap_or(&[]) {
        admin_peers.push(
            NodePublicId::from_hex_or_b64(raw_pub)
                .with_context(|| format!("无效的 [control].admin_peers 公钥: '{raw_pub}'"))?,
        );
    }
    let rollback_timeout_sec = control
        .rollback_timeout_sec
        .unwrap_or(DEFAULT_CONTROL_ROLLBACK_TIMEOUT_SEC);
    if !(5..=600).contains(&rollback_timeout_sec) {
        bail!(
            "[control].rollback_timeout_sec 必须在 5..=600 秒之间，当前为 {rollback_timeout_sec}"
        );
    }

    Ok(KernelGlobalConfig {
        device_name,
        device_id,
        identity_file,
        governance_dir,
        outbound_interface: device.outbound_interface.clone(),
        event_script,
        log_level: device.log_level.unwrap_or_default(),
        tun_name,
        mtu: Some(mtu),
        tunnel_addr,
        udp_stun: normalize_stun_servers(p2p.udp_stun.clone().unwrap_or_default()),
        tcp_stun: normalize_stun_servers(p2p.tcp_stun.clone().unwrap_or_default()),
        dns_listen,
        control: ControlConfig {
            enabled: ctrl_enabled,
            listen: ctrl_listen,
            admin_peers,
            rollback_timeout_sec,
        },
    })
}

fn resolve_event_script(conf_dir: &Path, raw: &str) -> String {
    let p = Path::new(raw);
    if p.is_relative() && (raw.contains('/') || conf_dir.join(p).exists()) {
        paths::resolve_relative_to(conf_dir, p)
            .to_string_lossy()
            .into_owned()
    } else {
        raw.to_string()
    }
}

fn materialize_network_section(
    raw: &NetworkSection,
    normalized_name: &str,
    global: &KernelGlobalConfig,
    _conf_dir: &Path,
) -> NetworkSection {
    let mode = raw.device_mode.unwrap_or_default();
    NetworkSection {
        name: normalized_name.to_string(),
        enabled: Some(raw.enabled.unwrap_or(true)),
        device_name: raw
            .device_name
            .clone()
            .or_else(|| (!global.device_name.is_empty()).then(|| global.device_name.clone())),
        invite: raw.invite.clone(),
        root_key_file: raw.root_key_file.clone(),
        root_pub: raw.root_pub.clone(),
        network_psk: raw.network_psk.clone(),
        password: raw.password.clone(),
        ip: raw.ip,
        ula_prefix: raw.ula_prefix,
        device_mode: Some(mode),
        tap_name: if mode == DeviceMode::Tap {
            raw.tap_name.clone()
        } else {
            None
        },
        tap_mtu: if mode == DeviceMode::Tap {
            raw.tap_mtu.or(global.mtu)
        } else {
            None
        },
        p2p: NetworkP2pSection {
            peers: Some(raw.p2p.peers.clone().unwrap_or_default()),
            turn: Some(raw.p2p.turn.clone().unwrap_or_default()),
            punch_model: Some(raw.p2p.punch_model.clone().unwrap_or_default()),
            no_punch: Some(raw.p2p.no_punch.unwrap_or(false)),
            no_broadcast: Some(raw.p2p.no_broadcast.unwrap_or(false)),
            compress: Some(raw.p2p.compress.unwrap_or(false)),
            fec: Some(raw.p2p.fec.unwrap_or(false)),
            rtx: Some(raw.p2p.rtx.unwrap_or(false)),
        },
        capabilities: NetworkCapabilitiesSection {
            offer: Some(raw.capabilities.offer.clone().unwrap_or_else(|| {
                CapabilitySet::DEFAULT_OFFER
                    .names()
                    .into_iter()
                    .map(str::to_string)
                    .collect()
            })),
            accept: Some(
                raw.capabilities
                    .accept
                    .clone()
                    .unwrap_or_else(|| vec!["all".to_string()]),
            ),
        },
        subnet: NetworkSubnetSection {
            export: Some(raw.subnet.export.clone().unwrap_or_default()),
            import: Some(raw.subnet.import.clone().unwrap_or_default()),
            auto_sync: Some(raw.subnet.auto_sync.unwrap_or(false)),
            auto_conflict_nat: Some(raw.subnet.auto_conflict_nat.unwrap_or(true)),
            manual_mapping: Some(raw.subnet.manual_mapping.clone().unwrap_or_default()),
            no_nat: Some(raw.subnet.no_nat.unwrap_or(false)),
        },
        port_mapping: NetworkPortMappingSection {
            allow_export: Some(raw.port_mapping.allow_export.unwrap_or(false)),
            rules: Some(raw.port_mapping.rules.clone().unwrap_or_default()),
        },
        dns: NetworkDnsSection {
            private_suffixes: Some(raw.dns.private_suffixes.clone().unwrap_or_default()),
            lan_hosts: Some(raw.dns.lan_hosts.clone().unwrap_or_default()),
        },
    }
}

fn materialize_file_config(
    global: &KernelGlobalConfig,
    networks: Vec<NetworkSection>,
    source: &GboxFileConfig,
) -> GboxFileConfig {
    let mut dns = source.dns.clone();
    dns.listen = Some(
        global
            .dns_listen
            .map(|addr| addr.to_string())
            .unwrap_or_else(|| "off".to_string()),
    );
    GboxFileConfig {
        active_profile: source.active_profile.clone(),
        device: DeviceSection {
            name: (!global.device_name.is_empty()).then(|| global.device_name.clone()),
            id: (!global.device_id.is_empty()).then(|| global.device_id.clone()),
            identity_file: global.identity_file.clone(),
            governance_dir: global.governance_dir.clone(),
            outbound_interface: global.outbound_interface.clone(),
            event_script: global.event_script.clone(),
            log_level: Some(global.log_level),
        },
        control: ControlSection {
            enabled: Some(global.control.enabled),
            listen: Some(global.control.listen.clone()),
            admin_peers: Some(
                global
                    .control
                    .admin_peers
                    .iter()
                    .map(|id| id.to_b64())
                    .collect(),
            ),
            rollback_timeout_sec: Some(global.control.rollback_timeout_sec),
        },
        tun: TunSection {
            name: global.tun_name.clone(),
            mtu: global.mtu,
        },
        p2p: P2pSection {
            tunnel_addr: Some(global.tunnel_addr.clone()),
            udp_stun: Some(global.udp_stun.clone()),
            tcp_stun: Some(global.tcp_stun.clone()),
        },
        networks,
        dns,
        subscriptions: source.subscriptions.clone(),
        nodes: source.nodes.clone(),
        node_groups: source.node_groups.clone(),
        rule_providers: source.rule_providers.clone(),
        rules: source.rules.clone(),
        profiles: source.profiles.clone(),
    }
}

fn network_section_to_config(
    section: &NetworkSection,
    global: &KernelGlobalConfig,
    conf_dir: &Path,
) -> anyhow::Result<Config> {
    let mode = section.device_mode.unwrap_or_default();
    if let Some(tap_mtu) = section.tap_mtu
        && !(MIN_MTU..=MAX_MTU).contains(&tap_mtu)
    {
        bail!(
            "networks.{}.tap_mtu must be between {MIN_MTU} and {MAX_MTU} (got {tap_mtu})",
            section.name
        );
    }

    let peers = section
        .p2p
        .peers
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|s| {
            s.parse::<PeerAddress>()
                .map_err(|e| anyhow!("invalid peer address '{s}': {e}"))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let turn = section
        .p2p
        .turn
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|s| {
            s.parse::<TurnRule>()
                .map_err(|e| anyhow!("invalid turn rule '{s}': {e}"))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let punch_model = section
        .p2p
        .punch_model
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|s| {
            s.parse::<PunchRule>()
                .map_err(|e| anyhow!("invalid punch_model rule '{s}': {e}"))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let port_mapping = section
        .port_mapping
        .rules
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|s| {
            s.parse::<PortMapping>()
                .map_err(|e| anyhow!("invalid port_mapping '{s}': {e}"))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;

    let root_pub = section
        .root_pub
        .as_deref()
        .map(NetworkId::from_hex_or_b64)
        .transpose()?;
    let network_psk = section.network_psk.as_deref().map(decode_psk).transpose()?;
    let root_key_file = section
        .root_key_file
        .as_ref()
        .map(|p| paths::resolve_relative_to(conf_dir, p));

    let offer_capabilities = match &section.capabilities.offer {
        Some(list) => CapabilitySet::from_name_list(list.iter().map(String::as_str))?,
        None => CapabilitySet::DEFAULT_OFFER,
    };
    let accept_capabilities = match &section.capabilities.accept {
        Some(list) => CapabilitySet::from_name_list(list.iter().map(String::as_str))?,
        None => CapabilitySet::DEFAULT_TRUST,
    };

    let lan_hosts = normalize_lan_hosts(section.dns.lan_hosts.as_ref())?;

    let mut cfg = Config {
        peer_address: peers,
        turn,
        punch_model,
        network_name: section.name.clone(),
        root_pub,
        network_psk,
        root_key_file,
        invite: section.invite.clone(),
        identity_file: global.identity_file.clone(),
        governance_dir: global.governance_dir.clone(),
        device_id: global.device_id.clone(),
        device_name: section
            .device_name
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| global.device_name.clone()),
        tun_name: if mode == DeviceMode::Tap {
            section.tap_name.clone()
        } else {
            None
        },
        outbound_interface: global.outbound_interface.clone(),
        ip: section.ip,
        ula_prefix: section.ula_prefix,
        password: section.password.clone(),
        offer_capabilities,
        accept_capabilities,
        auto_conflict_nat: section.subnet.auto_conflict_nat.unwrap_or(true),
        private_dns_suffixes: section.dns.private_suffixes.clone().unwrap_or_default(),
        lan_hosts,
        no_punch: section.p2p.no_punch.unwrap_or(false),
        no_broadcast: section.p2p.no_broadcast.unwrap_or(false),
        compress: section.p2p.compress.unwrap_or(false),
        rtx: section.p2p.rtx.unwrap_or(false),
        fec: section.p2p.fec.unwrap_or(false),
        input: section.subnet.import.clone().unwrap_or_default(),
        subnet_mapping: section.subnet.manual_mapping.clone().unwrap_or_default(),
        output: section.subnet.export.clone().unwrap_or_default(),
        auto_sync_subnet: section.subnet.auto_sync.unwrap_or(false),
        no_nat: section.subnet.no_nat.unwrap_or(false),
        device_mode: mode,
        mtu: if mode == DeviceMode::Tap {
            section.tap_mtu.or(global.mtu)
        } else {
            global.mtu
        },
        port_mapping,
        allow_port_mapping: section.port_mapping.allow_export.unwrap_or(false),
        udp_stun: global.udp_stun.clone(),
        tcp_stun: global.tcp_stun.clone(),
        tunnel_addr: global.tunnel_addr.clone(),
        event_script: global.event_script.clone(),
    };

    ensure_identity_source(&cfg)?;
    cfg.normalize()?;
    cfg.check_transport_features()?;
    Ok(cfg)
}

pub fn infer_network_root_pub(cfg: &Config) -> anyhow::Result<Option<NetworkId>> {
    if let Some(id) = cfg.root_pub {
        return Ok(Some(id));
    }
    if let Some(uri) = &cfg.invite {
        let payload = InvitePayload::from_uri(uri)?;
        return Ok(Some(payload.root_pub));
    }
    if let Some(root_file) = &cfg.root_key_file {
        let root = NetworkRootFile::load(root_file)?;
        return Ok(Some(root.root_pub));
    }
    Ok(None)
}

fn ensure_identity_source(cfg: &Config) -> anyhow::Result<()> {
    if cfg.invite.is_some()
        || cfg.root_key_file.is_some()
        || (cfg.root_pub.is_some() && cfg.network_psk.is_some())
    {
        return Ok(());
    }
    bail!(
        "network '{}' requires an identity source: set invite, root_key_file, or both root_pub and network_psk",
        cfg.network_name
    )
}

fn normalize_lan_hosts(
    raw: Option<&HashMap<String, Ipv4Addr>>,
) -> anyhow::Result<HashMap<String, Ipv4Addr>> {
    let mut out = HashMap::new();
    let Some(map) = raw else {
        return Ok(out);
    };
    for (host, ip) in map {
        let normalized = host.trim().to_ascii_lowercase();
        if normalized.is_empty() {
            bail!("empty hostname in [networks.dns].lan_hosts");
        }
        out.insert(normalized, *ip);
    }
    Ok(out)
}

fn validate_tunnel_addr(addrs: &[SocketAddr]) -> anyhow::Result<()> {
    let mut ipv4 = false;
    let mut ipv6 = false;
    let mut port = None;
    for addr in addrs {
        let seen = match addr {
            SocketAddr::V4(_) => &mut ipv4,
            SocketAddr::V6(_) => &mut ipv6,
        };
        if *seen {
            bail!("[p2p].tunnel_addr supports at most one address per IP family");
        }
        *seen = true;
        if let Some(expected) = port
            && expected != addr.port()
        {
            bail!("all [p2p].tunnel_addr entries must use the same port");
        }
        port = Some(addr.port());
    }
    Ok(())
}

pub fn parse_dns_listen(raw: &str) -> anyhow::Result<Option<SocketAddr>> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("off")
        || trimmed.eq_ignore_ascii_case("none")
    {
        return Ok(None);
    }
    let addr = trimmed
        .parse::<SocketAddr>()
        .with_context(|| format!("invalid [dns].listen address '{trimmed}'"))?;
    Ok(Some(addr))
}

fn normalize_stun_servers(mut servers: Vec<String>) -> Vec<String> {
    for server in &mut servers {
        if !server.contains(':') {
            server.push_str(":3478");
        }
    }
    servers
}

fn default_hostname() -> String {
    hostname::get()
        .ok()
        .and_then(|v| v.into_string().ok())
        .unwrap_or_default()
}

/// 生成符合 V2 5.2 契约的干净初始 `gbox.toml` 模板。
pub fn default_template_toml() -> String {
    format!(
        r#"# ==========================================================
# gbox 统一配置文件（v{version}）
# 说明：
# - 配置文件内所有相对路径统一以 gbox.toml 所在目录为基准。
# - 创建/加入网络请使用：gbox net create <name> 或 gbox net join <uri>
# ==========================================================

active_profile = "default"

[device]
# name = "my-node"                # 默认取系统 hostname
# id = ""                         # 可选设备去重 ID
# identity_file = "./node.key"    # 默认为同配置目录下 node.key（0600 权限）
# governance_dir = "./governance" # 默认为同配置目录下 governance/
# outbound_interface = "eth0"     # 可选绑定对外物理出口网卡
# event_script = "./on_up.sh"     # 可选网卡就绪回调脚本
log_level = "info"                # trace | debug | info | warn | error

[control]
enabled = true
listen = ["127.0.0.1:53531"]      # 默认仅回环与已激活虚网 IP，严禁 0.0.0.0 / :: / 公网 IP
# admin_peers = ["base64url-of-remote-admin-node-pub"]
rollback_timeout_sec = 30

[tun]
name = "{tun_name}"
mtu = {mtu}

[p2p]
# tunnel_addr = ["0.0.0.0:29873", "[::]:29873"]
# udp_stun = ["stun.miwifi.com:3478", "stun.chat.bilibili.com:3478"]
# tcp_stun = ["stun.flashdance.cx:3478", "stun.nextcloud.com:443"]

[dns]
listen = "{dns_listen}"

[[profiles]]
name = "default"
rules = [
    {{ type = "rule-set", value = "builtin:cn-core", action = "DIRECT" }},
    {{ type = "match", action = "PROXY" }},
]

[[profiles]]
name = "direct"
rules = [
    {{ type = "match", action = "DIRECT" }},
]

[[profiles]]
name = "global"
rules = [
    {{ type = "match", action = "PROXY" }},
]

# 使用 `gbox net create <name>` 或 `gbox net join <uri>` 自动写入 [[networks]]，
# 也可参考下方结构手动配置：
#
# [[networks]]
# name = "home"
# enabled = true
# invite = "gbox://join?v=2&p=..."
# device_mode = "tun"             # "tun" | "tap" | "no"
# # tap_name = "gboxtap-home"     # 仅 device_mode = "tap" 时生效
# # tap_mtu = 1380                # 仅 device_mode = "tap" 时生效
#
# [networks.p2p]
# peers = ["udp://203.0.113.10:29873", "tcp://203.0.113.10:29873"]
# fec = false
#
# [networks.capabilities]
# offer = ["l3_mesh"]
# accept = ["all"]
#
# [networks.subnet]
# export = ["192.168.10.0/24"]
# auto_sync = true
# auto_conflict_nat = true
#
# [networks.port_mapping]
# allow_export = false
# rules = []
#
# [networks.dns]
# private_suffixes = ["home.lan"]
# lan_hosts = {{ nas = "192.168.10.50" }}
"#,
        version = env!("CARGO_PKG_VERSION"),
        tun_name = DEFAULT_TUN_NAME,
        mtu = DEFAULT_MTU,
        dns_listen = DEFAULT_DNS_LISTEN,
    )
}

/// 生成供 `net create` / `net join` 新建配置文件使用的最小骨架（不含空子表噪音）。
fn minimal_base_file_config() -> GboxFileConfig {
    GboxFileConfig {
        active_profile: Some("default".to_string()),
        device: DeviceSection {
            log_level: Some(LogLevel::Info),
            ..DeviceSection::default()
        },
        tun: TunSection {
            name: Some(DEFAULT_TUN_NAME.to_string()),
            mtu: Some(DEFAULT_MTU),
        },
        p2p: P2pSection::default(),
        networks: Vec::new(),
        dns: DnsSection {
            listen: Some(DEFAULT_DNS_LISTEN.to_string()),
            ..DnsSection::default()
        },
        profiles: default_preset_profiles(),
        ..GboxFileConfig::default()
    }
}

pub fn load_editable_file_config(conf_path: &Path) -> anyhow::Result<GboxFileConfig> {
    if !conf_path.exists() {
        return Ok(minimal_base_file_config());
    }
    let raw = std::fs::read_to_string(conf_path)
        .with_context(|| format!("读取配置文件 {} 失败", conf_path.display()))?;
    let val: toml::Value = toml::from_str(&raw)
        .with_context(|| format!("解析现有配置文件 {} 失败", conf_path.display()))?;
    val.try_into::<GboxFileConfig>()
        .with_context(|| format!("校验现有配置文件 {} 失败", conf_path.display()))
}

/// 共享 TOML 文本解析与校验入口（复用单一 `toml::Value` 反序列化路径）。
pub fn validate_toml_str(
    raw: &str,
    conf_path: &Path,
    conf_dir: &Path,
    resolve_device_id: bool,
) -> anyhow::Result<ResolvedConfig> {
    let doc: toml::Value = toml::from_str(raw)
        .with_context(|| format!("解析 TOML 配置失败（{}）", conf_path.display()))?;
    let file_cfg: GboxFileConfig = doc
        .try_into()
        .with_context(|| format!("校验配置文件失败（{}）", conf_path.display()))?;
    resolve_and_validate(&file_cfg, conf_path, conf_dir, resolve_device_id)
}

/// 原子覆盖写入配置文件（写同目录临时文件后 rename，避免半写损坏）。
pub fn write_toml_atomic(conf_path: &Path, raw_toml: &str) -> anyhow::Result<()> {
    let conf_dir = paths::config_base_dir(conf_path)?;
    if !conf_dir.as_os_str().is_empty() {
        std::fs::create_dir_all(&conf_dir)?;
    }
    let tmp_name = format!(
        ".{}.tmp.{}",
        conf_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("gbox.toml"),
        std::process::id()
    );
    let tmp_path = conf_dir.join(tmp_name);
    std::fs::write(&tmp_path, raw_toml)
        .with_context(|| format!("写入临时配置文件 {} 失败", tmp_path.display()))?;
    std::fs::rename(&tmp_path, conf_path)
        .with_context(|| format!("原子替换配置文件 {} 失败", conf_path.display()))?;
    Ok(())
}

pub fn list_profiles_value(cfg: &GboxFileConfig) -> serde_json::Value {
    let active = cfg
        .active_profile
        .as_deref()
        .or_else(|| cfg.profiles.first().map(|p| p.name.as_str()));
    let profiles: Vec<serde_json::Value> = cfg
        .profiles
        .iter()
        .map(|p| {
            let inherits_global = p.rules.is_none();
            let rules_count = p.rules.as_ref().map_or(cfg.rules.len(), Vec::len);
            serde_json::json!({
                "name": p.name,
                "active": active == Some(p.name.as_str()),
                "rules_count": rules_count,
                "inherits_global_rules": inherits_global,
            })
        })
        .collect();
    serde_json::json!({
        "active_profile": active,
        "profiles": profiles,
    })
}

pub fn list_profiles_from_toml(raw_toml: &str) -> anyhow::Result<serde_json::Value> {
    let val: toml::Value = toml::from_str(raw_toml)?;
    let cfg: GboxFileConfig = val.try_into()?;
    Ok(list_profiles_value(&cfg))
}

pub fn apply_profile_mutation_to_config(
    cfg: &mut GboxFileConfig,
    op: &str,
    params: &serde_json::Value,
) -> anyhow::Result<serde_json::Value> {
    match op {
        "use" => {
            let name = params
                .get("name")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow!("缺少参数 'name'"))?;
            if !cfg.profiles.iter().any(|p| p.name == name) {
                bail!("[[profiles]] 中不存在名为 '{name}' 的分流方案");
            }
            cfg.active_profile = Some(name.to_string());
            Ok(serde_json::json!({ "active_profile": name }))
        }
        "add" => {
            let name = params
                .get("name")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow!("缺少参数 'name'"))?;
            if cfg.profiles.iter().any(|p| p.name == name) {
                bail!("分流方案 '{name}' 已存在");
            }
            let template_raw = params
                .get("template")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("default");
            let preset = ProfilePreset::parse(template_raw)?;
            cfg.profiles.push(preset_profile(name, preset));
            if cfg.active_profile.is_none() {
                cfg.active_profile = Some(cfg.profiles[0].name.clone());
            }
            Ok(serde_json::json!({
                "added": name,
                "template": preset.as_str(),
                "active_profile": cfg.active_profile,
            }))
        }
        "remove" => {
            let name = params
                .get("name")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow!("缺少参数 'name'"))?;
            let Some(pos) = cfg.profiles.iter().position(|p| p.name == name) else {
                bail!("[[profiles]] 中不存在名为 '{name}' 的分流方案");
            };
            if cfg.profiles.len() <= 1 {
                bail!("至少需要保留 1 个分流方案，不能删除最后一个方案 '{name}'");
            }
            cfg.profiles.remove(pos);
            let active_missing = cfg
                .active_profile
                .as_deref()
                .is_none_or(|a| !cfg.profiles.iter().any(|p| p.name == a));
            if active_missing {
                cfg.active_profile = Some(cfg.profiles[0].name.clone());
            }
            Ok(serde_json::json!({
                "removed": name,
                "active_profile": cfg.active_profile,
            }))
        }
        "reset" => {
            let custom: Vec<ProfileSection> = cfg
                .profiles
                .iter()
                .filter(|p| !matches!(p.name.as_str(), "default" | "direct" | "global"))
                .cloned()
                .collect();
            let preserved_custom: Vec<String> = custom.iter().map(|p| p.name.clone()).collect();
            let mut next = default_preset_profiles();
            next.extend(custom);
            cfg.profiles = next;
            let active_missing = cfg
                .active_profile
                .as_deref()
                .is_none_or(|a| !cfg.profiles.iter().any(|p| p.name == a));
            if active_missing {
                cfg.active_profile = Some("default".to_string());
            }
            Ok(serde_json::json!({
                "reset": ["default", "direct", "global"],
                "preserved_custom": preserved_custom,
                "active_profile": cfg.active_profile,
            }))
        }
        other => bail!("未知 profile 操作: {other}"),
    }
}

/// 在 TOML 原文中执行分流方案变更（use / add / remove / reset）并返回重新渲染的 TOML 与响应 JSON。
pub fn render_toml_with_profile_mutation(
    raw_toml: &str,
    op: &str,
    params: &serde_json::Value,
) -> anyhow::Result<(String, serde_json::Value)> {
    let val: toml::Value = toml::from_str(raw_toml)?;
    let mut cfg: GboxFileConfig = val.try_into()?;
    let resp = apply_profile_mutation_to_config(&mut cfg, op, params)?;
    Ok((toml::to_string_pretty(&cfg)?, resp))
}

/// 解析本地控制接口监听地址、配置中 `dns_listen` 与本地 `node.key` 路径（冷启动或无 `gbox.toml` 时自动退化为默认端口）。
pub fn resolve_local_control_endpoint(
    cli_conf: Option<&Path>,
    overrides: &[String],
) -> anyhow::Result<(SocketAddr, Option<SocketAddr>, PathBuf)> {
    let conf_path = resolve_config_path(cli_conf)?;
    let conf_dir = paths::config_base_dir(&conf_path)?;
    let default_ctrl: SocketAddr = DEFAULT_CONTROL_LISTEN.parse().expect("valid control addr");
    let default_dns: SocketAddr = DEFAULT_DNS_LISTEN.parse().expect("valid dns addr");
    if !conf_path.exists() {
        let mut doc = toml::Value::Table(toml::Table::new());
        apply_overrides(&mut doc, overrides)?;
        let file_cfg: GboxFileConfig = doc.try_into()?;
        let id_path = file_cfg
            .device
            .identity_file
            .map(|p| paths::resolve_relative_to(&conf_dir, &p))
            .unwrap_or_else(|| conf_dir.join("node.key"));
        let ctrl_addr = file_cfg
            .control
            .listen
            .as_ref()
            .and_then(|v| v.first().copied())
            .unwrap_or(default_ctrl);
        return Ok((ctrl_addr, Some(default_dns), id_path));
    }

    let (file_cfg, conf_dir) = load_file_with_overrides(&conf_path, overrides)?;
    let id_path = file_cfg
        .device
        .identity_file
        .map(|p| paths::resolve_relative_to(&conf_dir, &p))
        .unwrap_or_else(|| conf_dir.join("node.key"));
    let ctrl_addr = file_cfg
        .control
        .listen
        .as_ref()
        .and_then(|v| v.first().copied())
        .unwrap_or(default_ctrl);
    let dns_addr = match file_cfg.dns.listen.as_deref() {
        None => Some(default_dns),
        Some(raw) => parse_dns_listen(raw)?,
    };
    Ok((ctrl_addr, dns_addr, id_path))
}

pub fn save_editable_file_config(conf_path: &Path, doc: &GboxFileConfig) -> anyhow::Result<()> {
    let conf_dir = paths::config_base_dir(conf_path)?;
    if !conf_dir.as_os_str().is_empty() {
        std::fs::create_dir_all(&conf_dir)?;
    }
    let rendered = toml::to_string_pretty(doc)?;
    std::fs::write(conf_path, rendered)
        .with_context(|| format!("写入配置文件 {} 失败", conf_path.display()))
}

/// 向 `conf_path` 追加一条 `[[networks]]`（若文件尚未创建则先初始化底座配置）；严格查重网络别名与 `root_pub`。
pub fn append_network_to_file(
    conf_path: &Path,
    section: NetworkSection,
    candidate_root_pub: Option<NetworkId>,
) -> anyhow::Result<()> {
    let conf_dir = paths::config_base_dir(conf_path)?;
    let mut doc = if conf_path.exists() {
        let raw = std::fs::read_to_string(conf_path)
            .with_context(|| format!("读取配置文件 {} 失败", conf_path.display()))?;
        let val: toml::Value = toml::from_str(&raw)
            .with_context(|| format!("解析现有配置文件 {} 失败", conf_path.display()))?;
        val.try_into::<GboxFileConfig>()
            .with_context(|| format!("校验现有配置文件 {} 失败", conf_path.display()))?
    } else {
        minimal_base_file_config()
    };

    let target_name = normalize_network_name(&section.name)?;
    for existing in &doc.networks {
        if normalize_network_name(&existing.name)? == target_name {
            bail!("网络 '{target_name}' 已存在于 {}", conf_path.display());
        }
        if let Some(new_root) = candidate_root_pub
            && let Some(existing_root) = existing_section_root_pub(existing, &conf_dir)?
            && existing_root == new_root
        {
            bail!(
                "相同网络 root_pub ({new_root}) 已在 '{}' 中挂载于 {}",
                existing.name,
                conf_path.display()
            );
        }
    }

    doc.networks.push(section);
    let rendered = toml::to_string_pretty(&doc)?;
    if !conf_dir.as_os_str().is_empty() {
        std::fs::create_dir_all(&conf_dir)?;
    }
    std::fs::write(conf_path, rendered)
        .with_context(|| format!("写入配置文件 {} 失败", conf_path.display()))?;
    Ok(())
}

fn existing_section_root_pub(
    section: &NetworkSection,
    conf_dir: &Path,
) -> anyhow::Result<Option<NetworkId>> {
    if let Some(raw) = section.root_pub.as_deref() {
        return Ok(Some(NetworkId::from_hex_or_b64(raw)?));
    }
    if let Some(uri) = section.invite.as_deref() {
        let payload = InvitePayload::from_uri(uri)?;
        return Ok(Some(payload.root_pub));
    }
    if let Some(root_file) = section.root_key_file.as_ref() {
        let resolved = paths::resolve_relative_to(conf_dir, root_file);
        if resolved.exists() {
            let root = NetworkRootFile::load(&resolved)?;
            return Ok(Some(root.root_pub));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vnt_core::identity::NetworkRootFile;

    #[test]
    fn default_template_parses_strictly_with_deny_unknown_fields() {
        let raw = default_template_toml();
        let parsed: GboxFileConfig = toml::from_str(&raw).unwrap();
        assert_eq!(parsed.tun.name.as_deref(), Some("gbox0"));
        assert_eq!(parsed.tun.mtu, Some(1380));
        assert_eq!(parsed.dns.listen.as_deref(), Some("127.0.0.1:53530"));
        assert_eq!(parsed.device.log_level, Some(LogLevel::Info));
        assert_eq!(parsed.active_profile.as_deref(), Some("default"));
        assert_eq!(parsed.profiles.len(), 3);
        let names: Vec<&str> = parsed.profiles.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["default", "direct", "global"]);
    }

    #[test]
    fn rejects_stage2_global_section_and_duplicate_fields_with_zero_compat() {
        let inv = NetworkRootFile::generate("home", None)
            .unwrap()
            .to_invite(vec![])
            .unwrap()
            .to_uri()
            .unwrap();

        let old_global = format!(
            r#"
[global]
tun_name = "gbox0"
[[networks]]
name = "home"
invite = "{inv}"
"#
        );
        assert!(toml::from_str::<GboxFileConfig>(&old_global).is_err());

        for forbidden_key in [
            r#"dns = ["10.26.0.3"]"#,
            r#"identity_file = "./node.key""#,
            r#"governance_dir = "./gov""#,
            r#"device_id = "abc""#,
            r#"outbound_interface = "eth0""#,
            r#"tunnel_addr = ["0.0.0.0:29873"]"#,
            r#"udp_stun = ["stun.miwifi.com:3478"]"#,
            r#"tcp_stun = ["stun.nextcloud.com:443"]"#,
            r#"event_script = "./up.sh""#,
            r#"tun_name = "gbox0""#,
            r#"mtu = 1400"#,
            r#"network_name = "home""#,
        ] {
            let doc = format!(
                r#"
[[networks]]
name = "home"
invite = "{inv}"
{forbidden_key}
"#
            );
            assert!(
                toml::from_str::<GboxFileConfig>(&doc).is_err(),
                "must reject legacy/duplicate field in [[networks]]: {forbidden_key}"
            );
        }
    }

    #[test]
    fn resolves_relative_paths_against_config_dir_and_applies_memory_overrides() {
        let temp = std::env::temp_dir().join(format!(
            "gbox-stage25-cfg-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp).unwrap();
        let conf_path = temp.join("gbox.toml");

        let root_home = NetworkRootFile::generate("home", None).unwrap();
        let root_path = temp.join("home.root.json");
        root_home.save(&root_path).unwrap();

        let original_toml = r#"
[device]
name = "edge-box"
identity_file = "./keys/node.key"
governance_dir = "gov"
log_level = "warn"

[tun]
name = "gbox0"
mtu = 1380

[p2p]
tunnel_addr = ["0.0.0.0:29873"]

[dns]
listen = "127.0.0.1:53530"

[[networks]]
name = "home"
root_key_file = "./home.root.json"
device_mode = "tap"
tap_name = "gboxtap-custom"
tap_mtu = 1420

[networks.p2p]
peers = ["udp://1.2.3.4:29873"]
fec = false

[networks.capabilities]
offer = ["l3_mesh"]
accept = ["all"]

[networks.subnet]
export = ["192.168.1.0/24"]
auto_sync = true

[networks.dns]
private_suffixes = ["home.lan"]
lan_hosts = { NAS = "192.168.1.50" }

[[profiles]]
name = "default"
rules = [{ type = "match", action = "DIRECT" }]
"#;
        std::fs::write(&conf_path, original_toml).unwrap();

        let overrides = vec![
            "tun.mtu=1400".into(),
            "networks.home.p2p.fec=true".into(),
            "networks.home.capabilities.offer+=remote_dns".into(),
            "networks.home.capabilities.accept-=public_egress".into(),
            "networks.home.subnet.export+=10.10.0.0/16".into(),
        ];
        let (file_cfg, conf_dir) = load_file_with_overrides(&conf_path, &overrides).unwrap();
        let resolved = resolve_and_validate(&file_cfg, &conf_path, &conf_dir, false).unwrap();

        // 磁盘原文件绝不被 -o 修改
        assert_eq!(std::fs::read_to_string(&conf_path).unwrap(), original_toml);

        assert_eq!(resolved.kernel_config.global.mtu, Some(1400));
        assert_eq!(
            resolved.kernel_config.global.identity_file,
            Some(temp.join("./keys/node.key"))
        );
        assert_eq!(
            resolved.kernel_config.global.governance_dir,
            Some(temp.join("gov"))
        );
        assert_eq!(resolved.kernel_config.global.log_level, LogLevel::Warn);

        let net = &resolved.kernel_config.networks[0];
        assert_eq!(net.device_mode, DeviceMode::Tap);
        assert_eq!(net.tun_name.as_deref(), Some("gboxtap-custom"));
        assert_eq!(net.mtu, Some(1420));
        assert!(net.fec);
        assert!(net.auto_sync_subnet);
        assert_eq!(
            net.offer_capabilities,
            CapabilitySet::L3_MESH.union(CapabilitySet::REMOTE_DNS)
        );
        assert!(
            !net.accept_capabilities
                .contains(CapabilitySet::PUBLIC_EGRESS)
        );
        assert!(net.accept_capabilities.contains(CapabilitySet::L3_MESH));
        assert_eq!(net.output.len(), 2);
        assert_eq!(
            net.lan_hosts.get("nas"),
            Some(&Ipv4Addr::new(192, 168, 1, 50))
        );

        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn append_network_omits_empty_subtables() {
        let temp = std::env::temp_dir().join(format!(
            "gbox-stage25-append-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp).unwrap();
        let conf_path = temp.join("gbox.toml");
        let root = NetworkRootFile::generate("office", None).unwrap();
        let inv = root.to_invite(vec![]).unwrap().to_uri().unwrap();

        append_network_to_file(
            &conf_path,
            NetworkSection {
                name: "office".to_string(),
                enabled: Some(true),
                invite: Some(inv),
                ..NetworkSection::default()
            },
            Some(root.root_pub),
        )
        .unwrap();

        let written = std::fs::read_to_string(&conf_path).unwrap();
        assert!(!written.contains("[networks.p2p]"), "{written}");
        assert!(!written.contains("[networks.capabilities]"), "{written}");
        assert!(!written.contains("[networks.subnet]"), "{written}");
        assert!(!written.contains("[networks.port_mapping]"), "{written}");
        assert!(!written.contains("[networks.dns]"), "{written}");
        assert!(toml::from_str::<GboxFileConfig>(&written).is_ok());

        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn missing_config_path_fails_without_writing_any_file() {
        let temp = std::env::temp_dir().join(format!(
            "gbox-stage25-missing-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let missing = temp.join("nonexistent/gbox.toml");
        assert!(load_file_with_overrides(&missing, &[]).is_err());
        assert!(!missing.exists());
        assert!(!temp.exists());
    }

    #[test]
    fn stage3_proxy_dns_profile_and_missing_feature_checks() {
        let temp = std::env::temp_dir().join(format!(
            "gbox-stage3-cfg-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp).unwrap();
        let conf_path = temp.join("gbox.toml");
        let toml_body = r#"
active_profile = "rule"

[device]
name = "stage3-node"

[dns]
listen = "127.0.0.1:53530"

[dns.direct]
upstreams = ["udp://223.5.5.5:53"]

[dns.fakeip]
enabled = true
ipv4_cidr = "198.18.0.0/15"
ipv6_cidr = "fc00::/18"

[dns.sniffing]
tls = true
http = true
override_dest = true

[[subscriptions]]
name = "main-sub"
url = "https://example.com/sub"
auto_tags = true

[[nodes]]
name = "ss-hk"
type = "ss"
server = "1.2.3.4"
port = 8388
cipher = "2022-blake3-aes-128-gcm"
password = "aaaaaaaaaaaaaaaaaaaaaa=="

[[node_groups]]
name = "PROXY"
strategy = "url_test"
members = ["ss-hk"]
tolerance_ms = 50

[[rules]]
type = "domain-suffix"
value = "cn"
action = "DIRECT"

[[profiles]]
name = "rule"
"#;
        std::fs::write(&conf_path, toml_body).unwrap();
        let (file_cfg, conf_dir) = load_file_with_overrides(&conf_path, &[]).unwrap();
        let resolved = resolve_and_validate(&file_cfg, &conf_path, &conf_dir, false).unwrap();
        assert!(resolved.kernel_config.proxy.dns_fakeip.enabled);
        assert_eq!(resolved.kernel_config.proxy.nodes.len(), 1);
        assert_eq!(resolved.kernel_config.proxy.groups.len(), 1);
        assert_eq!(resolved.kernel_config.proxy.subscriptions.len(), 1);
        assert_eq!(resolved.kernel_config.proxy.rules.len(), 1);
        assert_eq!(
            resolved.kernel_config.proxy.default_rule_action,
            RuleAction::Direct
        );

        // 旧字段 rules_mode / default_group 必须被 deny_unknown_fields 拒绝
        for bad_profile in [
            "[[profiles]]\nname = \"rule\"\nrules_mode = \"builtin\"\n",
            "[[profiles]]\nname = \"rule\"\ndefault_group = \"PROXY\"\n",
        ] {
            assert!(
                toml::from_str::<GboxFileConfig>(bad_profile).is_err(),
                "must reject legacy profile field: {bad_profile}"
            );
        }

        // deny_unknown_fields on Stage 3 section
        let bad_conf = temp.join("bad.toml");
        std::fs::write(
            &bad_conf,
            format!("{toml_body}\n[dns.unknown_block]\nfoo = 1\n"),
        )
        .unwrap();
        assert!(load_file_with_overrides(&bad_conf, &[]).is_err());

        // Missing feature check for router-lite (without transport-tls)
        #[cfg(not(feature = "transport-tls"))]
        {
            let trojan_no_tls = NodeSection {
                name: "tr-test".into(),
                kind: Some("trojan".into()),
                server: Some("1.2.3.4".into()),
                port: Some(443),
                password: Some("secret".into()),
                udp: Some(true),
                ..Default::default()
            };
            let err = node_section_to_config(&trojan_no_tls).unwrap_err();
            let msg = format!("{err:#}");
            assert!(
                msg.contains("transport-tls"),
                "expected missing feature error mentioning transport-tls, got: {msg}"
            );
        }

        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn stage4_control_section_validation_overrides_and_disabled_networks() {
        let temp = std::env::temp_dir().join(format!(
            "gbox-stage4-cfg-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp).unwrap();
        let conf_path = temp.join("gbox.toml");
        let admin1 = vnt_core::identity::NodeKeypair::generate().unwrap();
        let admin2 = vnt_core::identity::NodeKeypair::generate().unwrap();
        let net_root = vnt_core::identity::NetworkRootFile::generate("lab", None).unwrap();
        let invite_uri = net_root.to_invite(vec![]).unwrap().to_uri().unwrap();

        let body = format!(
            r#"
[device]
name = "s4-node"

[control]
enabled = true
listen = ["127.0.0.1:53531"]
admin_peers = ["{}"]
rollback_timeout_sec = 30

[[networks]]
name = "lab"
enabled = false
invite = "{invite_uri}"

[[profiles]]
name = "default"
rules = [
    {{ type = "rule-set", value = "builtin:cn-core", action = "DIRECT" }},
    {{ type = "match", action = "PROXY" }},
]
"#,
            admin1.public_id().to_b64()
        );
        std::fs::write(&conf_path, &body).unwrap();

        let (file_cfg, conf_dir) = load_file_with_overrides(&conf_path, &[]).unwrap();
        let resolved = resolve_and_validate(&file_cfg, &conf_path, &conf_dir, false).unwrap();
        assert_eq!(resolved.kernel_config.networks.len(), 0);
        assert_eq!(resolved.kernel_config.disabled_networks.len(), 1);
        assert_eq!(resolved.kernel_config.global.control.admin_peers.len(), 1);
        assert_eq!(
            resolved.kernel_config.global.control.rollback_timeout_sec,
            30
        );

        // -o 内存覆盖 rollback_timeout_sec 与 admin_peers+=
        let ovr = vec![
            "control.rollback_timeout_sec=45".to_string(),
            format!("control.admin_peers+={}", admin2.public_id().to_b64()),
        ];
        let (file_cfg2, _) = load_file_with_overrides(&conf_path, &ovr).unwrap();
        let resolved2 = resolve_and_validate(&file_cfg2, &conf_path, &conf_dir, false).unwrap();
        assert_eq!(
            resolved2.kernel_config.global.control.rollback_timeout_sec,
            45
        );
        assert_eq!(resolved2.kernel_config.global.control.admin_peers.len(), 2);
        assert_eq!(std::fs::read_to_string(&conf_path).unwrap(), body);

        // 未知字段拒绝
        let bad_unknown = format!("{body}\n[control]\nbogus_key = true\n");
        assert!(validate_toml_str(&bad_unknown, &conf_path, &conf_dir, false).is_err());

        // 公网 / 通配监听拒绝 & 越界回滚超时拒绝
        for bad_listen in [
            "[\"0.0.0.0:53531\"]",
            "[\"[::]:53531\"]",
            "[\"8.8.8.8:53531\"]",
            "[\"192.168.1.1:53531\"]",
        ] {
            let bad = format!("[control]\nlisten = {bad_listen}\n");
            assert!(
                validate_toml_str(&bad, &conf_path, &conf_dir, false).is_err(),
                "must reject {bad_listen}"
            );
        }
        for bad_to in [0, 4, 601] {
            let bad = format!("[control]\nrollback_timeout_sec = {bad_to}\n");
            assert!(
                validate_toml_str(&bad, &conf_path, &conf_dir, false).is_err(),
                "must reject timeout {bad_to}"
            );
        }

        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn profiles_empty_rejected_and_implicit_direct_without_match_rule() {
        let temp = std::env::temp_dir().join(format!(
            "gbox-topic-c-implicit-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp).unwrap();
        let conf_path = temp.join("gbox.toml");

        let net_root = NetworkRootFile::generate("home", None).unwrap();
        let inv = net_root.to_invite(vec![]).unwrap().to_uri().unwrap();

        // profiles 为空必须校验失败
        let empty_profiles = format!(
            r#"
[[networks]]
name = "home"
invite = "{inv}"
"#
        );
        let err = validate_toml_str(&empty_profiles, &conf_path, &temp, false).unwrap_err();
        assert!(
            format!("{err:#}").contains("profiles"),
            "unexpected error: {err:#}"
        );

        // 纯 L3 冷启动预设（含 match -> PROXY 但无 node_groups/nodes）校验通过且不拉起 ProxyStack
        let pure_l3 = format!(
            r#"
active_profile = "default"

[[networks]]
name = "home"
invite = "{inv}"

[[profiles]]
name = "default"
rules = [
    {{ type = "rule-set", value = "builtin:cn-core", action = "DIRECT" }},
    {{ type = "match", action = "PROXY" }},
]
"#
        );
        let l3_resolved = validate_toml_str(&pure_l3, &conf_path, &temp, false).unwrap();
        assert!(!l3_resolved.kernel_config.proxy.proxy_enabled);

        // 无命中且无末尾 match 规则时，内核必须隐式放行 DIRECT（即使命中海外域名/IP）
        let no_match_toml = r#"
active_profile = "custom"

[[nodes]]
name = "hk1"
type = "ss"
server = "1.2.3.4"
port = 8388
cipher = "2022-blake3-aes-128-gcm"
password = "aaaaaaaaaaaaaaaaaaaaaa=="

[[profiles]]
name = "custom"
rules = [
    { type = "domain", value = "only-proxy.example", action = "PROXY" },
]
"#;
        let resolved = validate_toml_str(no_match_toml, &conf_path, &temp, false).unwrap();
        let p = &resolved.kernel_config.proxy;
        assert!(p.proxy_enabled);
        let engine = vnt_core::rules::RuleEngine::new(
            p.rules_mode,
            p.default_rule_action.clone(),
            p.rules.clone(),
        );
        assert_eq!(
            engine
                .evaluate(Some("only-proxy.example"), None, 443)
                .action,
            RuleAction::Target("PROXY".to_string())
        );
        assert_eq!(
            engine.evaluate(Some("www.google.com"), None, 443).action,
            RuleAction::Direct
        );
        assert_eq!(
            engine
                .evaluate(
                    None,
                    Some(std::net::IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
                    443
                )
                .action,
            RuleAction::Direct
        );

        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn profile_add_remove_reset_treat_all_profiles_equally() {
        let mut cfg = minimal_base_file_config();
        assert_eq!(cfg.profiles.len(), 3);
        assert_eq!(cfg.active_profile.as_deref(), Some("default"));

        // add 4 种模板
        for (name, tpl, expected_len) in [
            ("p-blank", "blank", 0usize),
            ("p-default", "default", 2usize),
            ("p-direct", "direct", 1usize),
            ("p-global", "global", 1usize),
        ] {
            let res = apply_profile_mutation_to_config(
                &mut cfg,
                "add",
                &serde_json::json!({ "name": name, "template": tpl }),
            )
            .unwrap();
            assert_eq!(res["added"], name);
            assert_eq!(res["template"], tpl);
            let added = cfg.profiles.iter().find(|p| p.name == name).unwrap();
            assert_eq!(added.rules.as_ref().unwrap().len(), expected_len);
        }
        // 重名拒绝
        assert!(
            apply_profile_mutation_to_config(
                &mut cfg,
                "add",
                &serde_json::json!({ "name": "p-blank", "template": "blank" })
            )
            .is_err()
        );

        // 可修改并删除 default / direct / global；删掉当前激活 default 后自动切换为剩余首个
        let rm_def = apply_profile_mutation_to_config(
            &mut cfg,
            "remove",
            &serde_json::json!({ "name": "default" }),
        )
        .unwrap();
        assert_eq!(rm_def["removed"], "default");
        assert_eq!(rm_def["active_profile"], "direct");
        assert_eq!(cfg.active_profile.as_deref(), Some("direct"));

        apply_profile_mutation_to_config(
            &mut cfg,
            "remove",
            &serde_json::json!({ "name": "direct" }),
        )
        .unwrap();
        apply_profile_mutation_to_config(
            &mut cfg,
            "remove",
            &serde_json::json!({ "name": "global" }),
        )
        .unwrap();
        assert_eq!(cfg.active_profile.as_deref(), Some("p-blank"));

        // 依次删至只剩 1 个，最后一个必须被拦截
        for name in ["p-default", "p-direct", "p-global"] {
            apply_profile_mutation_to_config(
                &mut cfg,
                "remove",
                &serde_json::json!({ "name": name }),
            )
            .unwrap();
        }
        assert_eq!(cfg.profiles.len(), 1);
        assert!(
            apply_profile_mutation_to_config(
                &mut cfg,
                "remove",
                &serde_json::json!({ "name": "p-blank" })
            )
            .is_err()
        );

        // reset 恢复 default/direct/global 3 个预设并保留自定义 p-blank（及原激活状态）
        let reset_res =
            apply_profile_mutation_to_config(&mut cfg, "reset", &serde_json::json!({})).unwrap();
        assert_eq!(
            reset_res["reset"],
            serde_json::json!(["default", "direct", "global"])
        );
        assert_eq!(
            reset_res["preserved_custom"],
            serde_json::json!(["p-blank"])
        );
        assert_eq!(cfg.active_profile.as_deref(), Some("p-blank"));
        let names: Vec<&str> = cfg.profiles.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["default", "direct", "global", "p-blank"]);

        // rendered TOML 严格满足 deny_unknown_fields 且可重解析
        let raw = toml::to_string_pretty(&cfg).unwrap();
        let (rerendered, _) = render_toml_with_profile_mutation(
            &raw,
            "use",
            &serde_json::json!({ "name": "global" }),
        )
        .unwrap();
        let listed = list_profiles_from_toml(&rerendered).unwrap();
        assert_eq!(listed["active_profile"], "global");
        assert_eq!(listed["profiles"].as_array().unwrap().len(), 4);
    }

    #[test]
    fn uid_bypass_and_conditions_rules_and_tags_roundtrip() {
        let temp = std::env::temp_dir().join(format!(
            "gbox-topic-d-rules-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp).unwrap();
        let conf_path = temp.join("gbox.toml");

        let raw = r#"
active_profile = "default"

[[subscriptions]]
name = "airport"
url = "https://example.com/sub"
tags = ["main", "backup"]

[[nodes]]
name = "ss-hk"
type = "ss"
server = "1.2.3.4"
port = 8388
cipher = "2022-blake3-aes-128-gcm"
password = "aaaaaaaaaaaaaaaaaaaaaa=="
tags = ["hk", "fast"]

[[profiles]]
name = "default"
rules = [
    { type = "domain", value = "example.com", action = "PROXY" },
    { type = "uid", value = "1000", action = "DIRECT" },
    { conditions = [{ type = "uid", value = "1001" }, { type = "domain-suffix", value = "internal.test" }], action = "BYPASS" },
    { type = "match", action = "PROXY" },
]

[[profiles]]
name = "direct"
rules = [
    { type = "match", action = "DIRECT" },
]
"#;
        let resolved = validate_toml_str(raw, &conf_path, &temp, false).unwrap();
        let p = &resolved.kernel_config.proxy;
        assert_eq!(p.rules.len(), 4);
        assert_eq!(p.nodes[0].tags, vec!["hk", "fast"]);
        assert_eq!(p.subscriptions[0].default_tags, vec!["main", "backup"]);

        // 序列化后再解析，tags 与 conditions/uid/BYPASS 必须完整保留
        let roundtripped_str = toml::to_string_pretty(&resolved.effective_file).unwrap();
        let resolved_rt = validate_toml_str(&roundtripped_str, &conf_path, &temp, false).unwrap();
        assert_eq!(
            resolved_rt.kernel_config.proxy.nodes[0].tags,
            vec!["hk", "fast"]
        );
        assert_eq!(
            resolved_rt.kernel_config.proxy.subscriptions[0].default_tags,
            vec!["main", "backup"]
        );

        let engine = vnt_core::rules::RuleEngine::new(
            p.rules_mode,
            p.default_rule_action.clone(),
            p.rules.clone(),
        );
        assert!(engine.has_uid_rules());
        // BYPASS 即使排在后面也严格高于前面的 domain/uid 普通规则
        let out_bypass = engine.evaluate_with_uid(Some("a.internal.test"), None, 443, Some(1001));
        assert_eq!(out_bypass.action, RuleAction::Bypass);
        assert_eq!(out_bypass.stage, vnt_core::rules::RuleStage::Bypass);
        let out_uid = engine.evaluate_with_uid(Some("other.test"), None, 443, Some(1000));
        assert_eq!(out_uid.action, RuleAction::Direct);
        assert_eq!(out_uid.stage, vnt_core::rules::RuleStage::Normal);

        // resolve_proxy_for_profile 读取 direct 方案不修改 active_profile
        let direct_proxy =
            resolve_proxy_for_profile(&resolved.effective_file, &temp, "direct").unwrap();
        assert_eq!(direct_proxy.active_profile.as_deref(), Some("direct"));
        assert_eq!(
            resolved.effective_file.active_profile.as_deref(),
            Some("default")
        );
        assert_eq!(direct_proxy.rules.len(), 1);

        // 非法 conditions / 混用字段 / 未知字段均必须被拒绝
        for bad_rule in [
            r#"{ conditions = [], action = "DIRECT" }"#,
            r#"{ type = "uid", value = "1000", conditions = [{ type = "domain", value = "a.com" }], action = "DIRECT" }"#,
            r#"{ value = "1000", conditions = [{ type = "uid", value = "1000" }], action = "DIRECT" }"#,
            r#"{ action = "DIRECT" }"#,
            r#"{ type = "uid", value = "not-a-uid", action = "DIRECT" }"#,
            r#"{ conditions = [{ type = "uid", value = "1", bogus = true }], action = "DIRECT" }"#,
        ] {
            let bad_toml =
                format!("[[profiles]]\nname = \"default\"\nrules = [\n  {bad_rule}\n]\n");
            assert!(
                validate_toml_str(&bad_toml, &conf_path, &temp, false).is_err(),
                "must reject invalid rule: {bad_rule}"
            );
        }

        let _ = std::fs::remove_dir_all(&temp);
    }
}
