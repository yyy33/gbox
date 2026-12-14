use anyhow::{Context, anyhow, bail};
use clap::{Parser, Subcommand};
use ipnet::{Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use vnt_core::capabilities::CapabilitySet;
use vnt_core::context::config::{
    Config, DEFAULT_DNS_LISTEN, DeviceMode, KernelConfig, KernelGlobalConfig, PeerAddress,
    PunchRule, TurnRule, VirtualIp,
};
use vnt_core::identity::{InvitePayload, NetworkId, decode_psk};
use vnt_core::nat::{NetInput, SubnetMapping};
use vnt_core::port_mapping::PortMapping;

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GlobalFileConfig {
    #[serde(default)]
    pub global: GlobalSection,
    #[serde(default)]
    pub networks: Vec<NetworkSection>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GlobalSection {
    pub identity_file: Option<PathBuf>,
    pub governance_dir: Option<PathBuf>,
    pub tun_name: Option<String>,
    pub outbound_interface: Option<String>,
    pub mtu: Option<u16>,
    pub tunnel_addr: Option<Vec<SocketAddr>>,
    /// 本地 `*.vnt` 权威 DNS 监听地址；默认 `127.0.0.1:53530`，填 `"off"` / `"none"` 关闭
    pub dns_listen: Option<String>,
    pub udp_stun: Option<Vec<String>>,
    pub tcp_stun: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkSection {
    pub network_name: Option<String>,
    pub root_pub: Option<String>,
    pub network_psk: Option<String>,
    pub root_key_file: Option<PathBuf>,
    pub invite: Option<String>,
    pub identity_file: Option<PathBuf>,
    pub governance_dir: Option<PathBuf>,
    pub peer_address: Option<Vec<String>>,
    pub turn: Option<Vec<String>>,
    pub punch_model: Option<Vec<String>>,
    pub ip: Option<VirtualIp>,
    pub ula_prefix: Option<Ipv6Net>,
    pub password: Option<String>,
    pub offer_capabilities: Option<Vec<String>>,
    pub accept_capabilities: Option<Vec<String>>,
    pub auto_conflict_nat: Option<bool>,
    pub private_dns_suffixes: Option<Vec<String>>,
    pub lan_hosts: Option<HashMap<String, Ipv4Addr>>,
    pub no_punch: Option<bool>,
    pub no_broadcast: Option<bool>,
    pub rtx: Option<bool>,
    pub compress: Option<bool>,
    pub fec: Option<bool>,
    pub input: Option<Vec<NetInput>>,
    pub subnet_mapping: Option<Vec<SubnetMapping>>,
    pub output: Option<Vec<Ipv4Net>>,
    pub auto_sync_subnet: Option<bool>,
    pub no_nat: Option<bool>,
    pub device_mode: Option<DeviceMode>,
    pub port_mapping: Option<Vec<String>>,
    pub allow_mapping: Option<bool>,
    pub mtu: Option<u16>,
    pub dns: Option<Vec<String>>,
    pub device_id: Option<String>,
    pub device_name: Option<String>,
    pub tun_name: Option<String>,
    pub outbound_interface: Option<String>,
    pub udp_stun: Option<Vec<String>>,
    pub tcp_stun: Option<Vec<String>>,
    pub tunnel_addr: Option<Vec<SocketAddr>>,
    pub event_script: Option<String>,
}

impl NetworkSection {
    fn to_peer_address(&self) -> anyhow::Result<Vec<PeerAddress>> {
        let Some(values) = &self.peer_address else {
            return Ok(Vec::new());
        };
        values
            .iter()
            .map(|x| {
                x.parse::<PeerAddress>()
                    .map_err(|e| anyhow!("invalid peer address '{x}': {e}"))
            })
            .collect()
    }

    fn to_turn(&self) -> anyhow::Result<Vec<TurnRule>> {
        let Some(values) = &self.turn else {
            return Ok(Vec::new());
        };
        values
            .iter()
            .map(|x| {
                x.parse::<TurnRule>()
                    .map_err(|e| anyhow!("invalid turn rule '{x}': {e}"))
            })
            .collect()
    }

    fn to_punch_model(&self) -> anyhow::Result<Vec<PunchRule>> {
        let Some(values) = &self.punch_model else {
            return Ok(Vec::new());
        };
        values
            .iter()
            .map(|x| {
                x.parse::<PunchRule>()
                    .map_err(|e| anyhow!("invalid punch_model rule '{x}': {e}"))
            })
            .collect()
    }

    fn to_port_mapping(&self) -> anyhow::Result<Vec<PortMapping>> {
        let Some(values) = &self.port_mapping else {
            return Ok(Vec::new());
        };
        values
            .iter()
            .map(|x| {
                x.parse::<PortMapping>()
                    .map_err(|e| anyhow!("invalid port_mapping '{x}': {e}"))
            })
            .collect()
    }

    fn to_config(&self) -> anyhow::Result<Config> {
        let device_id = match self.device_id.clone() {
            Some(id) => id,
            None => vnt_core::utils::device_id::get_device_id()?,
        };
        let root_pub = self
            .root_pub
            .as_deref()
            .map(NetworkId::from_hex_or_b64)
            .transpose()?;
        let network_psk = self.network_psk.as_deref().map(decode_psk).transpose()?;
        let offer_capabilities = match &self.offer_capabilities {
            Some(list) => CapabilitySet::from_name_list(list.iter().map(String::as_str))?,
            None => CapabilitySet::DEFAULT_OFFER,
        };
        let accept_capabilities = match &self.accept_capabilities {
            Some(list) => CapabilitySet::from_name_list(list.iter().map(String::as_str))?,
            None => CapabilitySet::DEFAULT_TRUST,
        };

        let mut cfg = Config {
            peer_address: self.to_peer_address()?,
            turn: self.to_turn()?,
            punch_model: self.to_punch_model()?,
            network_name: self.network_name.clone().unwrap_or_default(),
            root_pub,
            network_psk,
            root_key_file: self.root_key_file.clone(),
            invite: self.invite.clone(),
            identity_file: self.identity_file.clone(),
            governance_dir: self.governance_dir.clone(),
            device_id,
            device_name: self.device_name.clone().unwrap_or_else(default_hostname),
            tun_name: self.tun_name.clone(),
            outbound_interface: self.outbound_interface.clone(),
            ip: self.ip,
            ula_prefix: self.ula_prefix,
            password: self.password.clone(),
            offer_capabilities,
            accept_capabilities,
            auto_conflict_nat: self.auto_conflict_nat.unwrap_or(true),
            private_dns_suffixes: self.private_dns_suffixes.clone().unwrap_or_default(),
            lan_hosts: self.lan_hosts.clone().unwrap_or_default(),
            no_punch: self.no_punch.unwrap_or(false),
            no_broadcast: self.no_broadcast.unwrap_or(false),
            compress: self.compress.unwrap_or(false),
            rtx: self.rtx.unwrap_or(false),
            fec: self.fec.unwrap_or(false),
            input: self.input.clone().unwrap_or_default(),
            subnet_mapping: self.subnet_mapping.clone().unwrap_or_default(),
            output: self.output.clone().unwrap_or_default(),
            auto_sync_subnet: self.auto_sync_subnet.unwrap_or(false),
            no_nat: self.no_nat.unwrap_or(false),
            device_mode: self.device_mode.unwrap_or_default(),
            mtu: self.mtu,
            dns: parse_dns_servers(self.dns.clone().unwrap_or_default())?,
            port_mapping: self.to_port_mapping()?,
            allow_port_mapping: self.allow_mapping.unwrap_or(false),
            udp_stun: normalize_stun_servers(self.udp_stun.clone().unwrap_or_default()),
            tcp_stun: normalize_stun_servers(self.tcp_stun.clone().unwrap_or_default()),
            tunnel_addr: self.tunnel_addr.clone().unwrap_or_default(),
            event_script: self.event_script.clone(),
        };
        ensure_identity_source(&cfg)?;
        cfg.normalize()?;
        Ok(cfg)
    }
}

#[derive(clap::Args, Debug, Clone)]
pub struct JoinArgs {
    /// gbox://join?v=2&p=... 邀请链接
    #[arg(value_name = "INVITE_URI")]
    pub uri: String,
    /// 保存或追加到的配置文件路径
    #[arg(long)]
    pub conf: Option<PathBuf>,
    /// 仅写入配置文件，不立即启动守护进程
    #[arg(long)]
    pub save_only: bool,
    #[arg(long)]
    pub ip: Option<VirtualIp>,
    #[arg(long)]
    pub device_name: Option<String>,
    #[arg(long)]
    pub device_mode: Option<DeviceMode>,
    #[arg(long)]
    pub tun_name: Option<String>,
    #[arg(long)]
    pub tunnel_addr: Vec<SocketAddr>,
    #[arg(long)]
    pub dns_listen: Option<String>,
    #[arg(long)]
    pub identity_file: Option<PathBuf>,
    #[arg(long)]
    pub governance_dir: Option<PathBuf>,
    #[arg(long)]
    pub offer_capabilities: Vec<String>,
    #[arg(long)]
    pub accept_capabilities: Vec<String>,
    #[arg(long)]
    pub auto_sync_subnet: bool,
    #[arg(short, long)]
    pub output: Vec<Ipv4Net>,
    #[arg(long = "private-dns-suffix")]
    pub private_dns_suffixes: Vec<String>,
    #[arg(long = "lan-host")]
    pub lan_hosts: Vec<String>,
}

#[derive(Subcommand, Debug, Clone)]
pub enum Command {
    /// 初始化本机 Ed25519 节点身份密钥（node.key）
    Init {
        #[arg(long)]
        identity_file: Option<PathBuf>,
    },
    /// 生成新虚拟网络根密钥并输出 gbox://join 邀请链接
    Create {
        /// 虚拟网络可读名称 / *.vnt 后缀别名
        #[arg(long)]
        name: String,
        /// 可选自定义 IPv4 网段前缀（默认基于根公钥在 100.64~100.123 确定性派生 /24）
        #[arg(long)]
        ip_prefix: Option<Ipv4Net>,
        /// 写入邀请链接的初始种子节点地址，可重复指定
        #[arg(long)]
        peer_address: Vec<PeerAddress>,
        /// 保存网络根密钥 JSON 文件路径（默认 <name>.root.json）
        #[arg(long)]
        root_key: Option<PathBuf>,
        /// 同时生成或追加至多网络 TOML 配置文件
        #[arg(long)]
        save_conf: Option<PathBuf>,
    },
    /// 根据现有网络根密钥签发 gbox://join 邀请链接
    Invite {
        #[arg(long)]
        root_key: PathBuf,
        #[arg(long)]
        peer_address: Vec<PeerAddress>,
    },
    /// 解析 gbox://join 邀请链接，保存至配置文件或立即单网入网运行
    Join(Box<JoinArgs>),
    /// 由网络创建者离线签发节点吊销记录并写入 .gov.json（守护进程 <=1s 或 SIGHUP 自动生效）
    Revoke {
        #[arg(long)]
        root_key: PathBuf,
        /// 被吊销节点的 node_pub（十六进制或 base64url）
        #[arg(long)]
        target: String,
        #[arg(long)]
        governance_dir: Option<PathBuf>,
        #[arg(long, default_value = "revoked by owner")]
        reason: String,
    },
    /// 由网络创建者离线签发节点 5 项原子能力授权并写入 .gov.json
    Grant {
        #[arg(long)]
        root_key: PathBuf,
        /// 目标节点的 node_pub（十六进制或 base64url）
        #[arg(long)]
        target: String,
        /// 授权能力列表（public_egress, l3_mesh, subnet_export, anchor_relay, remote_dns 或 all / none）
        #[arg(long)]
        caps: Vec<String>,
        #[arg(long)]
        governance_dir: Option<PathBuf>,
    },
}

#[derive(Parser, Debug, Clone)]
#[command(name = "gbox", author, version, about, long_about = None)]
pub struct Args {
    #[command(subcommand)]
    pub command: Option<Command>,

    /// 读取 [global] + [[networks]] 多网络配置文件
    #[arg(long)]
    pub conf: Option<PathBuf>,
    /// 输出多网络配置文件示例
    #[clap(long)]
    pub conf_example: bool,

    // --- [global] 覆盖项 ---
    /// 本机 Ed25519 节点身份密钥路径（默认可执行文件同级 node.key）
    #[clap(long)]
    pub identity_file: Option<PathBuf>,
    /// 网络治理文件目录（存放 <root_pub>.gov.json，默认可执行文件同级 governance）
    #[clap(long)]
    pub governance_dir: Option<PathBuf>,
    /// 本地 *.vnt DNS 监听地址（默认 127.0.0.1:53530，传 off 关闭）
    #[clap(long)]
    pub dns_listen: Option<String>,
    /// 虚拟网卡名称（TUN 模式全网共享）
    #[clap(long)]
    pub tun_name: Option<String>,
    /// 绑定对外通信 Socket 的物理出口网卡名称
    #[clap(long)]
    pub outbound_interface: Option<String>,
    /// 设置虚拟网卡 MTU
    #[clap(long)]
    pub mtu: Option<u16>,
    /// P2P 隧道监听地址，可重复指定；IPv4 与 IPv6 地址必须使用相同端口
    #[clap(long)]
    pub tunnel_addr: Vec<SocketAddr>,
    /// UDP 打洞 STUN 服务器，可重复指定
    #[clap(long, value_name = "SERVER")]
    pub udp_stun: Option<Vec<String>>,
    /// TCP 打洞 STUN 服务器，可重复指定
    #[clap(long, value_name = "SERVER")]
    pub tcp_stun: Option<Vec<String>>,

    // --- 单网直启模式字段 ---
    /// 虚拟网络名称 / *.vnt 后缀别名
    #[clap(long, alias = "name")]
    pub network_name: Option<String>,
    /// 网络根公钥（hex 或 base64url）
    #[clap(long)]
    pub root_pub: Option<String>,
    /// 网络 32 字节预共享密钥（hex 或 base64url）
    #[clap(long)]
    pub network_psk: Option<String>,
    /// 创建者根密钥 JSON 文件路径
    #[clap(long)]
    pub root_key_file: Option<PathBuf>,
    /// gbox://join 邀请链接
    #[clap(long)]
    pub invite: Option<String>,
    /// 固定虚拟 IP 或 CIDR（可选；省略时由身份确定性派生并自动探针顺延）
    #[clap(long)]
    pub ip: Option<VirtualIp>,
    /// 自定义 IPv6 ULA /64 前缀（可选；省略时由 root_pub 确定性派生）
    #[clap(long)]
    pub ula_prefix: Option<Ipv6Net>,
    /// 可直连/种子锚点节点地址，可重复指定
    #[clap(long)]
    #[cfg_attr(
        feature = "dynamic-http",
        clap(
            help = "可直连/种子锚点节点地址，可重复指定。支持静态地址、dynamic://域名或 dynamic://https://…"
        )
    )]
    pub peer_address: Vec<PeerAddress>,
    /// 指定目标 IP/网段的优先中转节点，可重复指定，格式为 target,turn_ip
    #[clap(long)]
    pub turn: Vec<TurnRule>,
    /// 指定目标 IP/网段允许的打洞方式，可重复指定，格式为 target,mode[,mode...]
    #[clap(long)]
    pub punch_model: Vec<PunchRule>,
    /// 二次加密口令（在 network_psk 之上进一步 HKDF 混淆数据面密钥）
    #[clap(short, long)]
    pub password: Option<String>,
    /// 本机对外宣称供给的原子能力（如 l3_mesh,anchor_relay,remote_dns,subnet_export,public_egress）
    #[clap(long)]
    pub offer_capabilities: Vec<String>,
    /// 本机作为消费端信任对等节点的原子能力掩码（默认 all）
    #[clap(long)]
    pub accept_capabilities: Vec<String>,
    /// 关闭物理子网冲突自动映射（100.124.0.0/14）
    #[clap(long)]
    pub no_conflict_nat: bool,
    /// 通过远端 REMOTE_DNS 节点代解析的私有 DNS 后缀（如 corp.lan）
    #[clap(long = "private-dns-suffix")]
    pub private_dns_suffixes: Vec<String>,
    /// 局域网主机别名映射到 *.vnt（格式 host=192.168.1.50）
    #[clap(long = "lan-host")]
    pub lan_hosts: Vec<String>,
    /// 启用 QUIC 优化传输
    #[clap(long)]
    pub rtx: bool,
    /// 启用压缩 (LZ4)
    #[clap(short = 'z', long)]
    pub compress: bool,
    /// 启用 FEC 前向纠错
    #[clap(long)]
    pub fec: bool,
    /// 入栈监听网段
    #[clap(short, long)]
    pub input: Vec<NetInput>,
    /// 出栈网段映射，格式为 mapped_cidr,actual_cidr
    #[clap(long)]
    pub subnet_mapping: Vec<SubnetMapping>,
    /// 出栈允许网段
    #[clap(short, long)]
    pub output: Vec<Ipv4Net>,
    /// 自动获取并应用其他在线节点上报的出口子网
    #[clap(long)]
    pub auto_sync_subnet: bool,
    /// 自定义设备名称（亦作为 *.vnt 默认主机名）
    #[clap(long)]
    pub device_name: Option<String>,
    /// 设备 id
    #[clap(long)]
    pub device_id: Option<String>,
    /// 关闭自动 P2P 打洞；显式 peer-address 仍可直连
    #[clap(long)]
    pub no_punch: bool,
    /// 关闭虚拟网络内的 IPv4 广播和组播转发
    #[clap(long)]
    pub no_broadcast: bool,
    /// 关闭内置子网 NAT
    #[clap(long)]
    pub no_nat: bool,
    /// 虚拟网卡模式：no（无网卡）、tun（三层网卡）、tap（二层网卡）
    #[clap(long)]
    pub device_mode: Option<DeviceMode>,
    /// 端口映射，格式为：协议://本地监听地址-目标虚拟IP-目标映射地址
    #[clap(long)]
    pub port_mapping: Vec<PortMapping>,
    /// 是否允许作为端口映射出口
    #[clap(long)]
    pub allow_mapping: bool,
    /// 隧道 DNS 服务器地址，可重复指定（仅 IPv4）
    #[clap(long = "dns")]
    pub dns: Vec<String>,
    /// 事件脚本路径/命令
    #[clap(long)]
    pub event_script: Option<String>,
}

pub fn build_kernel_config_from_args_and_file(
    args: Option<Args>,
    file: Option<GlobalFileConfig>,
) -> anyhow::Result<KernelConfig> {
    match (args, file) {
        (Some(args), Some(file)) => build_from_args_and_file(args, file),
        (Some(args), None) => build_from_args_only(args),
        (None, Some(file)) => {
            let parsed = Args::try_parse_from(["gbox"])?;
            build_from_args_and_file(parsed, file)
        }
        (None, None) => Err(anyhow!("neither args nor config file provided")),
    }
}

fn build_from_args_only(args: Args) -> anyhow::Result<KernelConfig> {
    let global = build_global_config(&args, GlobalSection::default())?;
    let network = build_single_network_from_args(&args)?;
    Ok(KernelConfig {
        global,
        networks: vec![network],
    })
}

fn build_from_args_and_file(args: Args, file: GlobalFileConfig) -> anyhow::Result<KernelConfig> {
    if file.networks.is_empty() {
        bail!("config file must contain at least one [[networks]] section");
    }
    let global = build_global_config(&args, file.global)?;
    let mut networks = Vec::with_capacity(file.networks.len());
    for section in file.networks {
        networks.push(section.to_config()?);
    }
    Ok(KernelConfig { global, networks })
}

fn build_global_config(args: &Args, section: GlobalSection) -> anyhow::Result<KernelGlobalConfig> {
    let dns_listen = match args.dns_listen.as_deref().or(section.dns_listen.as_deref()) {
        None => Some(
            DEFAULT_DNS_LISTEN
                .parse()
                .expect("valid default dns_listen"),
        ),
        Some(raw) => parse_dns_listen(raw)?,
    };
    Ok(KernelGlobalConfig {
        identity_file: args.identity_file.clone().or(section.identity_file),
        governance_dir: args.governance_dir.clone().or(section.governance_dir),
        tun_name: args.tun_name.clone().or(section.tun_name),
        outbound_interface: args
            .outbound_interface
            .clone()
            .or(section.outbound_interface),
        mtu: args.mtu.or(section.mtu),
        tunnel_addr: if args.tunnel_addr.is_empty() {
            section.tunnel_addr.unwrap_or_default()
        } else {
            args.tunnel_addr.clone()
        },
        dns_listen,
        udp_stun: normalize_stun_servers(
            args.udp_stun
                .clone()
                .or(section.udp_stun)
                .unwrap_or_default(),
        ),
        tcp_stun: normalize_stun_servers(
            args.tcp_stun
                .clone()
                .or(section.tcp_stun)
                .unwrap_or_default(),
        ),
    })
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
        .with_context(|| format!("invalid dns_listen address '{trimmed}'"))?;
    Ok(Some(addr))
}

fn build_single_network_from_args(args: &Args) -> anyhow::Result<Config> {
    let device_id = match args.device_id.clone() {
        Some(id) => id,
        None => vnt_core::utils::device_id::get_device_id()?,
    };
    let root_pub = args
        .root_pub
        .as_deref()
        .map(NetworkId::from_hex_or_b64)
        .transpose()?;
    let network_psk = args.network_psk.as_deref().map(decode_psk).transpose()?;
    let offer_capabilities = if args.offer_capabilities.is_empty() {
        CapabilitySet::DEFAULT_OFFER
    } else {
        CapabilitySet::from_name_list(args.offer_capabilities.iter().map(String::as_str))?
    };
    let accept_capabilities = if args.accept_capabilities.is_empty() {
        CapabilitySet::DEFAULT_TRUST
    } else {
        CapabilitySet::from_name_list(args.accept_capabilities.iter().map(String::as_str))?
    };
    let lan_hosts = parse_lan_hosts(&args.lan_hosts)?;

    let mut cfg = Config {
        peer_address: args.peer_address.clone(),
        turn: args.turn.clone(),
        punch_model: args.punch_model.clone(),
        network_name: args.network_name.clone().unwrap_or_default(),
        root_pub,
        network_psk,
        root_key_file: args.root_key_file.clone(),
        invite: args.invite.clone(),
        identity_file: args.identity_file.clone(),
        governance_dir: args.governance_dir.clone(),
        device_id,
        device_name: args.device_name.clone().unwrap_or_else(default_hostname),
        tun_name: args.tun_name.clone(),
        outbound_interface: args.outbound_interface.clone(),
        ip: args.ip,
        ula_prefix: args.ula_prefix,
        password: args.password.clone(),
        offer_capabilities,
        accept_capabilities,
        auto_conflict_nat: !args.no_conflict_nat,
        private_dns_suffixes: args.private_dns_suffixes.clone(),
        lan_hosts,
        no_punch: args.no_punch,
        no_broadcast: args.no_broadcast,
        compress: args.compress,
        rtx: args.rtx,
        fec: args.fec,
        input: args.input.clone(),
        subnet_mapping: args.subnet_mapping.clone(),
        output: args.output.clone(),
        auto_sync_subnet: args.auto_sync_subnet,
        no_nat: args.no_nat,
        device_mode: args.device_mode.unwrap_or_default(),
        mtu: args.mtu,
        dns: parse_dns_servers(args.dns.clone())?,
        port_mapping: args.port_mapping.clone(),
        allow_port_mapping: args.allow_mapping,
        udp_stun: normalize_stun_servers(args.udp_stun.clone().unwrap_or_default()),
        tcp_stun: normalize_stun_servers(args.tcp_stun.clone().unwrap_or_default()),
        tunnel_addr: args.tunnel_addr.clone(),
        event_script: args.event_script.clone(),
    };
    ensure_identity_source(&cfg)?;
    cfg.normalize()?;
    Ok(cfg)
}

pub fn parse_lan_hosts(values: &[String]) -> anyhow::Result<HashMap<String, Ipv4Addr>> {
    let mut out = HashMap::new();
    for raw in values {
        let (host, ip_str) = raw
            .split_once('=')
            .ok_or_else(|| anyhow!("invalid lan-host '{raw}', expected <host>=<ipv4>"))?;
        let host = host.trim().to_ascii_lowercase();
        if host.is_empty() {
            bail!("empty host in lan-host '{raw}'");
        }
        let ip = ip_str
            .trim()
            .parse::<Ipv4Addr>()
            .with_context(|| format!("invalid IPv4 in lan-host '{raw}'"))?;
        out.insert(host, ip);
    }
    Ok(out)
}

fn ensure_identity_source(cfg: &Config) -> anyhow::Result<()> {
    if cfg.invite.is_some()
        || cfg.root_key_file.is_some()
        || (cfg.root_pub.is_some() && cfg.network_psk.is_some())
    {
        return Ok(());
    }
    bail!(
        "network identity is required: set invite, root_key_file, or both root_pub and network_psk"
    )
}

pub fn build_join_kernel_config(join: JoinArgs) -> anyhow::Result<KernelConfig> {
    let JoinArgs {
        uri,
        conf: _,
        save_only: _,
        ip,
        device_name,
        device_mode,
        tun_name,
        tunnel_addr,
        dns_listen,
        identity_file,
        governance_dir,
        offer_capabilities,
        accept_capabilities,
        auto_sync_subnet,
        output,
        private_dns_suffixes,
        lan_hosts,
    } = join;
    let payload = InvitePayload::from_uri(&uri)?;
    let lan_map = parse_lan_hosts(&lan_hosts)?;
    let offer_caps = if offer_capabilities.is_empty() {
        CapabilitySet::DEFAULT_OFFER
    } else {
        CapabilitySet::from_name_list(offer_capabilities.iter().map(String::as_str))?
    };
    let accept_caps = if accept_capabilities.is_empty() {
        CapabilitySet::DEFAULT_TRUST
    } else {
        CapabilitySet::from_name_list(accept_capabilities.iter().map(String::as_str))?
    };
    let parsed_dns_listen = match dns_listen.as_deref() {
        None => Some(
            DEFAULT_DNS_LISTEN
                .parse()
                .expect("valid default dns_listen"),
        ),
        Some(raw) => parse_dns_listen(raw)?,
    };
    let device_id = vnt_core::utils::device_id::get_device_id()?;
    let mut cfg = Config {
        invite: Some(uri),
        network_name: payload.network_name,
        identity_file: identity_file.clone(),
        governance_dir: governance_dir.clone(),
        device_id,
        device_name: device_name.unwrap_or_else(default_hostname),
        tun_name: tun_name.clone(),
        ip,
        offer_capabilities: offer_caps,
        accept_capabilities: accept_caps,
        auto_sync_subnet,
        output,
        private_dns_suffixes,
        lan_hosts: lan_map,
        device_mode: device_mode.unwrap_or_default(),
        tunnel_addr: tunnel_addr.clone(),
        ..Config::default()
    };
    cfg.normalize()?;

    Ok(KernelConfig {
        global: KernelGlobalConfig {
            identity_file,
            governance_dir,
            tun_name,
            dns_listen: parsed_dns_listen,
            tunnel_addr,
            ..KernelGlobalConfig::default()
        },
        networks: vec![cfg],
    })
}

pub fn append_network_section_to_file(path: &Path, section: NetworkSection) -> anyhow::Result<()> {
    let mut doc = if path.exists() {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config {}", path.display()))?;
        toml::from_str::<GlobalFileConfig>(&raw)
            .with_context(|| format!("failed to parse existing config {}", path.display()))?
    } else {
        GlobalFileConfig {
            global: GlobalSection {
                dns_listen: Some(DEFAULT_DNS_LISTEN.to_string()),
                ..GlobalSection::default()
            },
            networks: Vec::new(),
        }
    };
    doc.networks.push(section);
    let rendered = toml::to_string_pretty(&doc)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, rendered)
        .with_context(|| format!("failed to write config {}", path.display()))?;
    Ok(())
}

fn normalize_stun_servers(mut servers: Vec<String>) -> Vec<String> {
    for server in &mut servers {
        if !server.contains(':') {
            server.push_str(":3478");
        }
    }
    servers
}

fn parse_dns_servers(values: Vec<String>) -> anyhow::Result<Vec<Ipv4Addr>> {
    let mut servers = Vec::with_capacity(values.len());
    for raw in values {
        let value = raw.trim();
        if value.is_empty() {
            continue;
        }
        let ip = value
            .parse::<Ipv4Addr>()
            .map_err(|error| anyhow!("DNS 地址无效：{value}（需为 IPv4 点分十进制）：{error}"))?;
        servers.push(ip);
    }
    Ok(servers)
}

fn default_hostname() -> String {
    hostname::get()
        .ok()
        .and_then(|v| v.into_string().ok())
        .unwrap_or_default()
}

impl GlobalFileConfig {
    pub fn print_example(path: Option<&Path>) -> anyhow::Result<()> {
        const VERSION: &str = env!("CARGO_PKG_VERSION");

        let example = format!(
            r#"# ==================================
# gbox 多虚拟网络配置文件示例（v{version}）
# ==================================

[global]
# 本机节点 Ed25519 身份密钥（决定确定性虚拟 IP 与签名身份）
# identity_file = "./node.key"

# 去中心化治理目录（存放 <root_pub>.gov.json 吊销/授权记录，1s 热加载）
# governance_dir = "./governance"

# 所有 TUN 网络共享的单张虚拟网卡名称
tun_name = "gbox0"

# 本地 *.vnt 权威 DNS 监听地址（默认 127.0.0.1:53530，设为 "off" 关闭）
dns_listen = "127.0.0.1:53530"

# P2P 隧道共享监听地址；IPv4 与 IPv6 最多各一个且必须使用相同端口
# tunnel_addr = ["0.0.0.0:29873", "[::]:29873"]

# outbound_interface = "eth0"
# mtu = 1400
# udp_stun = ["stun.chat.bilibili.com"]
# tcp_stun = ["stun.nextcloud.com:443"]

[[networks]]
# 网络名称 / *.vnt 后缀别名（如访问 nas.home.vnt）
network_name = "home"

# 入网方式二选一：
# 1) 创建者直接引用根密钥文件：root_key_file = "./home.root.json"
# 2) 受邀成员填入邀请链接：invite = "gbox://join?v=2&p=..."
# 3) 或显式给出 root_pub + network_psk
invite = "gbox://join?v=2&p=<replace-with-invite>"

device_name = "laptop"
device_mode = "tun"
# ip = "100.64.x.y/24" # 省略时由 root_pub + node_pub 自动确定性派生

# 5 项原子能力：public_egress, l3_mesh, subnet_export, anchor_relay, remote_dns
# offer_capabilities 默认 ["l3_mesh"]；accept_capabilities 默认 ["all"]
offer_capabilities = ["l3_mesh"]
accept_capabilities = ["all"]

# 物理子网冲突自动映射（100.124.0.0/14）与本地私有域名转发
auto_conflict_nat = true
auto_sync_subnet = true
# private_dns_suffixes = ["home.lan"]
# lan_hosts = {{ nas = "192.168.1.50" }}

[[networks]]
# 第二个并发虚拟网络（默认与 home 严格隔离）
network_name = "office"
invite = "gbox://join?v=2&p=<replace-with-second-invite>"
device_name = "laptop-office"
# Linux/OpenWrt TAP 模式每个网络独占一张独立网卡（如 gboxtap-<short>）
device_mode = "tun"
# peer_address = ["1.2.3.4:29873"]
# output = ["192.168.10.0/24"]
"#,
            version = VERSION,
        );
        println!("--- 示例配置文件内容 ---\n{example}");
        if let Some(p) = path {
            std::fs::write(p, &example)?;
            println!("示例配置文件已写入 {}", p.display());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vnt_core::identity::NetworkRootFile;

    #[test]
    fn parses_multi_network_toml_with_global_and_capabilities() {
        let root_home = NetworkRootFile::generate("home", None).unwrap();
        let root_work = NetworkRootFile::generate("work", None).unwrap();
        let inv_home = root_home
            .to_invite(vec!["1.2.3.4:29873".into()])
            .unwrap()
            .to_uri()
            .unwrap();
        let inv_work = root_work.to_invite(vec![]).unwrap().to_uri().unwrap();

        let toml_text = format!(
            r#"
[global]
tun_name = "gbox-shared"
dns_listen = "127.0.0.1:5354"
tunnel_addr = ["0.0.0.0:29873"]

[[networks]]
network_name = "home"
invite = "{inv_home}"
offer_capabilities = ["l3_mesh", "anchor_relay"]
private_dns_suffixes = ["home.lan"]
lan_hosts = {{ nas = "192.168.1.50" }}

[[networks]]
network_name = "work"
invite = "{inv_work}"
device_mode = "tap"
"#,
        );
        let file: GlobalFileConfig = toml::from_str(&toml_text).unwrap();
        let kernel = build_kernel_config_from_args_and_file(None, Some(file)).unwrap();
        assert_eq!(kernel.global.tun_name.as_deref(), Some("gbox-shared"));
        assert_eq!(
            kernel.global.dns_listen,
            Some("127.0.0.1:5354".parse().unwrap())
        );

        let default_toml = format!(
            r#"
[[networks]]
network_name = "home"
invite = "{inv_home}"
"#,
        );
        let default_file: GlobalFileConfig = toml::from_str(&default_toml).unwrap();
        let default_kernel =
            build_kernel_config_from_args_and_file(None, Some(default_file)).unwrap();
        assert_eq!(
            default_kernel.global.dns_listen,
            Some("127.0.0.1:53530".parse().unwrap())
        );
        assert_eq!(kernel.networks.len(), 2);
        assert_eq!(kernel.networks[0].network_name, "home");
        assert_eq!(
            kernel.networks[0].offer_capabilities,
            CapabilitySet::L3_MESH.union(CapabilitySet::ANCHOR_RELAY)
        );
        assert_eq!(
            kernel.networks[0].lan_hosts.get("nas"),
            Some(&Ipv4Addr::new(192, 168, 1, 50))
        );
        assert_eq!(kernel.networks[1].device_mode, DeviceMode::Tap);
    }

    #[test]
    fn rejects_legacy_flat_stage1_config_with_zero_compat() {
        let legacy = r#"
network_code = "old-net"
ip = "10.26.0.2/24"
"#;
        assert!(toml::from_str::<GlobalFileConfig>(legacy).is_err());
        assert!(Args::try_parse_from(["gbox", "-n", "old-net"]).is_err());
        assert!(Args::try_parse_from(["gbox", "--network-code", "old-net"]).is_err());
    }

    #[test]
    fn parses_subcommands_create_join_revoke_grant() {
        let args = Args::try_parse_from(["gbox", "create", "--name", "home"]).unwrap();
        assert!(matches!(args.command, Some(Command::Create { .. })));

        let args = Args::try_parse_from([
            "gbox",
            "revoke",
            "--root-key",
            "/tmp/home.root.json",
            "--target",
            "deadbeef",
        ])
        .unwrap();
        assert!(matches!(args.command, Some(Command::Revoke { .. })));

        let args = Args::try_parse_from([
            "gbox",
            "grant",
            "--root-key",
            "/tmp/home.root.json",
            "--target",
            "deadbeef",
            "--caps",
            "l3_mesh,remote_dns",
        ])
        .unwrap();
        assert!(matches!(args.command, Some(Command::Grant { .. })));
    }
}
