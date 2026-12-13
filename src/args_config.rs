use anyhow::anyhow;
use clap::Parser;
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use vnt_core::context::config::{Config, DeviceMode, PeerAddress, PunchRule, TurnRule, VirtualIp};
use vnt_core::nat::{NetInput, SubnetMapping};
use vnt_core::port_mapping::PortMapping;

#[derive(Debug, Deserialize, Serialize, Default, Clone)]
pub struct FileConfig {
    pub peer_address: Option<Vec<String>>,
    pub turn: Option<Vec<String>>,
    pub punch_model: Option<Vec<String>>,
    pub network_code: Option<String>,
    pub ip: Option<VirtualIp>,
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
    pub mtu: Option<u16>,
    /// 隧道 DNS 服务器地址列表（严格 IPv4，主备顺序）
    pub dns: Option<Vec<String>>,
    pub port_mapping: Option<Vec<String>>,
    pub allow_mapping: Option<bool>,
    pub device_id: Option<String>,
    pub device_name: Option<String>,
    pub tun_name: Option<String>,
    pub outbound_interface: Option<String>,
    pub password: Option<String>,
    pub udp_stun: Option<Vec<String>>,
    pub tcp_stun: Option<Vec<String>>,
    pub tunnel_addr: Option<Vec<SocketAddr>>,
    pub event_script: Option<String>,
}

impl FileConfig {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path)?;
        Ok(toml::from_str(&content)?)
    }

    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        let content = toml::to_string_pretty(self)?;
        std::fs::write(path, content)?;
        Ok(())
    }

    pub fn to_peer_address(&self) -> anyhow::Result<Vec<PeerAddress>> {
        self.peer_address
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|value| {
                value
                    .parse::<PeerAddress>()
                    .map_err(|error| anyhow!("invalid peer address '{}': {}", value, error))
            })
            .collect()
    }

    pub fn to_turn(&self) -> anyhow::Result<Vec<TurnRule>> {
        self.turn
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|value| {
                value
                    .parse::<TurnRule>()
                    .map_err(|error| anyhow!("invalid turn rule '{}': {}", value, error))
            })
            .collect()
    }

    pub fn to_punch_model(&self) -> anyhow::Result<Vec<PunchRule>> {
        self.punch_model
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|value| {
                value
                    .parse::<PunchRule>()
                    .map_err(|error| anyhow!("invalid punch model rule '{}': {}", value, error))
            })
            .collect()
    }

    pub fn to_port_mapping(&self) -> anyhow::Result<Vec<PortMapping>> {
        if let Some(port_mapping_raw) = &self.port_mapping {
            let mut port_mapping = Vec::with_capacity(port_mapping_raw.len());
            for x in port_mapping_raw {
                port_mapping.push(
                    x.parse::<PortMapping>()
                        .map_err(|e| anyhow!("invalid port_mapping '{}': {}", x, e))?,
                );
            }
            Ok(port_mapping)
        } else {
            Ok(Vec::new())
        }
    }
}

#[derive(Parser, Debug, Clone)]
#[command(name = "gbox", author, version, about, long_about = None)]
pub struct Args {
    /// 可直连/种子锚点节点地址，可重复指定。支持 ip:端口、tcp://、udp:// 或 dynamic://域名。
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
    /// 网络编号，相同编号的会组同一个局域网
    #[clap(short, long)]
    pub network_code: Option<String>,
    /// 固定虚拟 IP 或 CIDR（纯 IP 默认 /24）
    #[clap(long)]
    pub ip: Option<VirtualIp>,
    /// 启用加密，设置加密密码
    #[clap(short, long)]
    pub password: Option<String>,
    /// 启用 QUIC 优化传输
    #[clap(long)]
    pub rtx: bool,
    /// 启用压缩 (LZ4)
    #[clap(short = 'z', long)]
    pub compress: bool,
    /// 启用 FEC 前向纠错，损失一定带宽来提升网络稳定性
    #[clap(long)]
    pub fec: bool,
    /// 入栈监听网段
    #[clap(short, long)]
    pub input: Vec<NetInput>,
    /// 出栈网段映射，可重复指定，格式为 mapped_cidr,actual_cidr；真实网段必须由 output 允许
    #[clap(long)]
    pub subnet_mapping: Vec<SubnetMapping>,
    /// 出栈允许网段
    #[clap(short, long)]
    pub output: Vec<Ipv4Net>,
    /// 自动获取并应用其他在线节点上报的出口子网
    #[clap(long)]
    pub auto_sync_subnet: bool,
    /// 自定义设备名称
    #[clap(long, alias = "name")]
    pub device_name: Option<String>,
    /// 设备 id
    #[clap(long, alias = "id")]
    pub device_id: Option<String>,
    /// 关闭自动 P2P 打洞；显式 peer-address 仍可直连
    #[clap(long)]
    pub no_punch: bool,
    /// UDP 打洞使用的 STUN 服务器，可重复指定；未指定端口的域名默认使用 3478
    #[clap(long, value_name = "SERVER")]
    pub udp_stun: Option<Vec<String>>,
    /// TCP 打洞使用的 STUN 服务器，可重复指定；未指定端口的域名默认使用 3478
    #[clap(long, value_name = "SERVER")]
    pub tcp_stun: Option<Vec<String>>,
    /// 关闭虚拟网络内的 IPv4 广播和组播转发
    #[clap(long)]
    pub no_broadcast: bool,
    /// 虚拟网卡名称
    #[clap(long)]
    pub tun_name: Option<String>,
    /// 绑定对外通信 Socket 的出口网卡名称
    #[clap(long)]
    pub outbound_interface: Option<String>,
    /// 关闭内置子网 NAT
    #[clap(long)]
    pub no_nat: bool,
    /// 虚拟网卡模式：no（无网卡）、tun（三层网卡）、tap（二层网卡）
    #[clap(long)]
    pub device_mode: Option<DeviceMode>,
    /// 端口映射，格式为：协议://本地监听地址-目标虚拟IP-目标映射地址
    #[clap(long)]
    pub port_mapping: Vec<PortMapping>,
    /// 是否允许作为端口映射出口，开启后其他设备才可使用本设备的ip为"目标虚拟IP"
    #[clap(long)]
    pub allow_mapping: bool,
    /// 设置 mtu
    #[clap(long)]
    pub mtu: Option<u16>,
    /// 隧道 DNS 服务器地址，可重复指定；第 1 条主用，其余备用（仅 IPv4）
    #[clap(long = "dns")]
    pub dns: Vec<String>,
    /// P2P 隧道监听地址，可重复指定；IPv4 与 IPv6 地址必须使用相同端口
    #[clap(long)]
    pub tunnel_addr: Vec<SocketAddr>,
    /// 事件脚本路径/命令；虚拟网卡被应用时以参数方式调用
    #[clap(long)]
    pub event_script: Option<String>,
    /// 读取配置文件
    #[arg(long)]
    pub conf: Option<PathBuf>,
    /// 输出配置文件示例
    #[clap(long)]
    pub conf_example: bool,
}

pub fn build_config_from_args_and_file(
    args: Option<Args>,
    file: Option<FileConfig>,
) -> anyhow::Result<Config> {
    match (args, file) {
        (Some(args), Some(file)) => build_from_args_and_file(args, file),
        (Some(args), None) => build_from_args_only(args),
        (None, Some(file)) => build_from_file_only(file),
        (None, None) => Err(anyhow!("neither args nor config file provided")),
    }
}

fn build_from_args_and_file(args: Args, file: FileConfig) -> anyhow::Result<Config> {
    let peer_address = if args.peer_address.is_empty() {
        file.to_peer_address()?
    } else {
        args.peer_address
    };
    let turn = if args.turn.is_empty() {
        file.to_turn()?
    } else {
        args.turn
    };
    let punch_model = if args.punch_model.is_empty() {
        file.to_punch_model()?
    } else {
        args.punch_model
    };
    let port_mapping = if args.port_mapping.is_empty() {
        file.to_port_mapping()?
    } else {
        args.port_mapping
    };
    let tunnel_addr = if args.tunnel_addr.is_empty() {
        file.tunnel_addr.unwrap_or_default()
    } else {
        args.tunnel_addr
    };

    let network_code = args
        .network_code
        .or_else(|| file.network_code.clone())
        .ok_or_else(|| anyhow!("network_code is required"))?;

    let ip = args
        .ip
        .or(file.ip)
        .ok_or_else(|| anyhow!("ip is required"))?;

    let device_id = match args.device_id.or_else(|| file.device_id.clone()) {
        Some(id) => id,
        None => vnt_core::utils::device_id::get_device_id()?,
    };

    let input = if args.input.is_empty() {
        file.input.unwrap_or_default()
    } else {
        args.input
    };
    let output = if args.output.is_empty() {
        file.output.unwrap_or_default()
    } else {
        args.output
    };
    let subnet_mapping = if args.subnet_mapping.is_empty() {
        file.subnet_mapping.unwrap_or_default()
    } else {
        args.subnet_mapping
    };

    let mut config = Config {
        peer_address,
        turn,
        punch_model,
        network_code,
        ip: Some(ip),
        no_punch: args.no_punch || file.no_punch.unwrap_or(false),
        no_broadcast: args.no_broadcast || file.no_broadcast.unwrap_or(false),
        rtx: args.rtx || file.rtx.unwrap_or(false),
        compress: args.compress || file.compress.unwrap_or(false),
        fec: args.fec || file.fec.unwrap_or(false),
        device_id,
        device_name: args
            .device_name
            .or_else(|| file.device_name.clone())
            .unwrap_or_else(default_hostname),
        tun_name: args.tun_name.or_else(|| file.tun_name.clone()),
        outbound_interface: args
            .outbound_interface
            .or_else(|| file.outbound_interface.clone()),
        password: args.password.or_else(|| file.password.clone()),
        input,
        subnet_mapping,
        output,
        auto_sync_subnet: args.auto_sync_subnet || file.auto_sync_subnet.unwrap_or(false),
        no_nat: args.no_nat || file.no_nat.unwrap_or(false),
        device_mode: args.device_mode.or(file.device_mode).unwrap_or_default(),
        mtu: args.mtu.or(file.mtu),
        dns: parse_dns_servers(if args.dns.is_empty() {
            file.dns.unwrap_or_default()
        } else {
            args.dns
        })?,
        port_mapping,
        allow_port_mapping: args.allow_mapping || file.allow_mapping.unwrap_or(false),
        udp_stun: normalize_stun_servers(args.udp_stun.or(file.udp_stun).unwrap_or_default()),
        tcp_stun: normalize_stun_servers(args.tcp_stun.or(file.tcp_stun).unwrap_or_default()),
        tunnel_addr,
        event_script: args.event_script.or_else(|| file.event_script.clone()),
    };
    config.normalize()?;
    config.check()?;
    Ok(config)
}

fn build_from_args_only(args: Args) -> anyhow::Result<Config> {
    build_from_args_and_file(args, FileConfig::default())
}

fn build_from_file_only(file: FileConfig) -> anyhow::Result<Config> {
    let args = Args::try_parse_from(["gbox"])?;
    build_from_args_and_file(args, file)
}

fn normalize_stun_servers(mut servers: Vec<String>) -> Vec<String> {
    for server in &mut servers {
        if !server.contains(':') {
            server.push_str(":3478");
        }
    }
    servers
}

/// 解析并校验隧道 DNS 服务器列表：每条必须是合法 IPv4 点分十进制，
/// 忽略空项。非法地址直接报错（配置层拦截）。返回值按原始顺序保留主备语义。
fn parse_dns_servers(values: Vec<String>) -> anyhow::Result<Vec<std::net::Ipv4Addr>> {
    let mut servers = Vec::with_capacity(values.len());
    for raw in values {
        let value = raw.trim();
        if value.is_empty() {
            continue;
        }
        let ip = value.parse::<std::net::Ipv4Addr>().map_err(|error| {
            anyhow::anyhow!("DNS 地址无效：{value}（需为 IPv4 点分十进制）：{error}")
        })?;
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

impl FileConfig {
    pub fn print_example(path: Option<&Path>) -> anyhow::Result<()> {
        const VERSION: &str = env!("CARGO_PKG_VERSION");

        let example = format!(
            r#"# ==================================
# gbox 配置文件示例（程序版本 v{version}）
# ==================================

# --- 网络配置 ---
# 网络编号，相同网络编号的节点会组成同一个虚拟局域网 (必填)
network_code = "your_network_code"

# 固定虚拟 IP/CIDR（纯 IP 默认 /24；必填）
ip = "10.26.0.2/24"

# 可直连 / 种子锚点节点地址列表
# 不带协议时同时尝试 TCP 和 UDP；也可用 tcp:// 或 udp:// 指定协议
# dynamic://域名 读取 DNS TXT{dynamic_http_hint}
# 地址端口应为对端 tunnel_addr 中配置的监听端口
# peer_address = ["1.2.3.4:29873", "tcp://192.168.1.10:29873", "udp://[::1]:29873", "dynamic://peers.example.com"]

# 指定目标虚拟 IP 或网段的优先中转虚拟 IP
# turn = ["10.26.0.0/24,10.26.0.2", "10.26.1.9,10.26.0.3"]

# 指定目标虚拟 IP 或网段允许的 P2P 打洞方式，同一目标的多条规则会合并
# 可选模式：IPv4Tcp、IPv4Udp、IPv6Tcp、IPv6Udp
# punch_model = ["10.26.0.2,IPv4Udp", "10.26.1.0/24,IPv4Tcp,IPv4Udp"]

# 是否启用 QUIC 优化传输 (默认 false)
# rtx = false

# 是否启用 FEC 前向纠错，损失一定带宽来提升网络稳定性 (默认 false)
# fec = false

# 是否关闭自动 P2P 打洞 (默认 false；显式 peer_address 仍可直连)
# no_punch = false

# 是否关闭 IPv4 广播和组播转发 (默认 false，即开启)
# no_broadcast = false

# 是否启用 LZ4 压缩 (默认 false)
# compress = false

# 入栈监听网段 (逗号分隔的 CIDR 和目标 IP)，用于点对网，将指定网段的流量发送到目标节点
# input = ["192.168.0.0/24,10.26.0.2", "192.168.1.0/24,10.26.0.3"]

# 出栈网段映射，将访问端使用的映射网段转换为真实网段；两侧掩码必须相同
# 多条规则按最长前缀匹配，真实 CIDR 必须由本机 output 完整覆盖
# subnet_mapping = ["192.168.2.0/24,192.168.1.0/24", "192.168.2.2/32,192.168.1.3/32"]

# 出栈允许网段，用于点对网，允许指定网段的转发
# output = ["0.0.0.0/0"]

# 自动获取并应用其他在线节点的出口子网（默认 false）
# auto_sync_subnet = false

# 是否关闭内置子网 NAT，关闭(设为true)后需要配置系统转发，点对网性能更好
# no_nat = false

# 虚拟网卡模式：no（无网卡）、tun（三层网卡，默认）、tap（二层网卡）
# device_mode = "tun"

# 端口映射，格式为：协议://本地监听地址-目标虚拟IP-目标映射地址
# port_mapping = ["tcp://0.0.0.0:81-10.0.0.2-10.0.0.2:80"]

# 是否允许作为端口映射出口
# allow_mapping = false

# P2P 隧道监听地址；IPv4 与 IPv6 最多各一个且必须使用相同端口
# 未配置的地址族仍使用通配地址，端口 0 表示自动分配
# tunnel_addr = ["192.168.1.10:29873", "[2001:db8::10]:29873"]

# MTU 设置
# mtu = 1400

# 网卡 DNS：非空列表会写入接口 DNS，第 1 条主用，其余备用。
# dns = ["10.26.0.3", "223.5.5.5"]

# --- 设备配置 ---
# device_name = "my-device"
# device_id = "device-id-xxxx"
# tun_name = "gbox0"
# outbound_interface = "eth0"

# --- 安全配置 ---
# password = "123456"

# --- 事件脚本 (可选) ---
# event_script = "/etc/gbox/event.sh"

# --- STUN 配置 ---
# udp_stun = ["stun.chat.bilibili.com"]
# tcp_stun = ["stun.nextcloud.com:443"]
"#,
            version = VERSION,
            dynamic_http_hint = if cfg!(feature = "dynamic-http") {
                "，也支持 dynamic://http(s)://接口 返回的换行分隔地址列表"
            } else {
                ""
            },
        );
        println!("--- 示例配置文件内容 ---\n{}", example);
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

    #[test]
    fn requires_network_code_and_virtual_ip() {
        let missing_net = Args::try_parse_from(["gbox", "--ip", "10.26.0.2"]).unwrap();
        assert!(build_from_args_only(missing_net).is_err());

        let missing_ip = Args::try_parse_from(["gbox", "-n", "test-net"]).unwrap();
        assert!(build_from_args_only(missing_ip).is_err());
    }

    #[test]
    fn dns_list_alone_configures_interface_dns() {
        let args = Args::try_parse_from([
            "gbox",
            "-n",
            "dns-test",
            "--ip",
            "10.26.0.2/24",
            "--device-id",
            "dns-test-device",
            "--dns",
            "10.26.0.3",
            "--dns",
            "223.5.5.5",
        ])
        .unwrap();
        let config = build_from_args_only(args).unwrap();
        assert_eq!(
            config.dns,
            vec![
                "10.26.0.3".parse::<std::net::Ipv4Addr>().unwrap(),
                "223.5.5.5".parse().unwrap(),
            ]
        );
        let file: FileConfig = toml::from_str(
            "network_code='dns-test'\ndevice_id='dns-test-device'\nip='10.26.0.2/24'\ndns=[]",
        )
        .unwrap();
        assert!(build_from_file_only(file).unwrap().dns.is_empty());
    }

    #[test]
    fn dns_servers_parse_and_reject_invalid() {
        let ok =
            parse_dns_servers(vec!["10.26.0.3".into(), " 223.5.5.5 ".into(), "".into()]).unwrap();
        assert_eq!(
            ok,
            vec![
                "10.26.0.3".parse::<std::net::Ipv4Addr>().unwrap(),
                "223.5.5.5".parse().unwrap()
            ]
        );
        assert!(parse_dns_servers(vec!["999.1.1.1".into()]).is_err());
        assert!(parse_dns_servers(vec!["10.26.0".into()]).is_err());
        assert!(parse_dns_servers(vec!["abc".into()]).is_err());
    }

    #[test]
    fn test_tunnel_addr_cli_and_file_precedence() {
        let args = Args::try_parse_from([
            "gbox",
            "-n",
            "test-net",
            "--ip",
            "10.26.0.2/24",
            "--tunnel-addr",
            "192.168.1.10:29873",
            "--tunnel-addr",
            "[2001:db8::10]:29873",
        ])
        .unwrap();
        let file: FileConfig = toml::from_str(
            "tunnel_addr = [\"127.0.0.1:30000\"]\nnetwork_code = \"test-net\"\nip = \"10.26.0.2/24\"",
        )
        .unwrap();
        let config = build_config_from_args_and_file(Some(args), Some(file)).unwrap();
        assert_eq!(config.tunnel_addr.len(), 2);
    }

    #[test]
    fn test_ipv4_broadcast_is_enabled_by_default_and_can_be_disabled() {
        let args = Args::try_parse_from(["gbox", "-n", "test-net", "--ip", "10.26.0.2"]).unwrap();
        let config = build_from_args_only(args).unwrap();
        assert!(!config.no_broadcast);

        let file: FileConfig = toml::from_str(
            "no_broadcast = true\nip = \"10.26.0.2/24\"\nnetwork_code = \"test-net\"",
        )
        .unwrap();
        let config = build_config_from_args_and_file(None, Some(file)).unwrap();
        assert!(config.no_broadcast);

        let args = Args::try_parse_from([
            "gbox",
            "-n",
            "test-net",
            "--ip",
            "10.26.0.2",
            "--no-broadcast",
        ])
        .unwrap();
        let config = build_from_args_only(args).unwrap();
        assert!(config.no_broadcast);
    }

    #[test]
    fn test_auto_sync_subnet_cli_and_file() {
        let args = Args::try_parse_from([
            "gbox",
            "-n",
            "test-net",
            "--ip",
            "10.26.0.2",
            "--auto-sync-subnet",
        ])
        .unwrap();
        let config = build_from_args_only(args).unwrap();
        assert!(config.auto_sync_subnet);

        let file: FileConfig = toml::from_str(
            "auto_sync_subnet = true\nip = \"10.26.0.2/24\"\nnetwork_code = \"test-net\"",
        )
        .unwrap();
        let config = build_config_from_args_and_file(None, Some(file)).unwrap();
        assert!(config.auto_sync_subnet);
    }

    #[test]
    fn test_peer_address_cli_and_file_precedence() {
        let file: FileConfig = toml::from_str(
            "peer_address = [\"udp://127.0.0.1:30001\"]\nnetwork_code = \"test-net\"\nip = \"10.26.0.2/24\"",
        )
        .unwrap();
        let args = Args::try_parse_from([
            "gbox",
            "-n",
            "test-net",
            "--ip",
            "10.26.0.2",
            "--peer-address",
            "tcp://127.0.0.1:30002",
            "--peer-address",
            "127.0.0.1:30003",
            "--peer-address",
            "dynamic://peers.example.com",
        ])
        .unwrap();
        let config = build_config_from_args_and_file(Some(args), Some(file)).unwrap();
        assert_eq!(config.peer_address.len(), 3);
        assert_eq!(config.peer_address[0].to_string(), "tcp://127.0.0.1:30002");
        assert_eq!(config.peer_address[1].to_string(), "127.0.0.1:30003");
        assert_eq!(
            config.peer_address[2].to_string(),
            "dynamic://peers.example.com"
        );
    }

    #[test]
    fn stun_servers_from_cli_preserve_order_and_explicit_ports() {
        let args = Args::try_parse_from([
            "gbox",
            "-n",
            "test-net",
            "--ip",
            "10.26.0.2",
            "--device-id",
            "test-device",
            "--udp-stun",
            "udp.example.com",
            "--udp-stun",
            "udp-backup.example.com:5349",
            "--tcp-stun",
            "tcp.example.com:443",
            "--tcp-stun",
            "[2001:db8::1]:3478",
        ])
        .unwrap();
        let config = build_from_args_only(args).unwrap();
        assert_eq!(
            config.udp_stun,
            ["udp.example.com:3478", "udp-backup.example.com:5349"]
        );
        assert_eq!(
            config.tcp_stun,
            ["tcp.example.com:443", "[2001:db8::1]:3478"]
        );
    }

    #[test]
    fn stun_cli_options_override_their_own_toml_lists() {
        let file: FileConfig = toml::from_str(
            r#"
            network_code = "test-net"
            ip = "10.26.0.2/24"
            device_id = "test-device"
            udp_stun = ["file-udp.example.com"]
            tcp_stun = ["file-tcp.example.com:443"]
            "#,
        )
        .unwrap();

        for (flag, udp, tcp) in [
            (
                "--udp-stun",
                "cli.example.com:3478",
                "file-tcp.example.com:443",
            ),
            (
                "--tcp-stun",
                "file-udp.example.com:3478",
                "cli.example.com:3478",
            ),
        ] {
            let args = Args::try_parse_from(["gbox", flag, "cli.example.com"]).unwrap();
            let config = build_config_from_args_and_file(Some(args), Some(file.clone())).unwrap();
            assert_eq!(config.udp_stun, [udp]);
            assert_eq!(config.tcp_stun, [tcp]);
        }
    }

    #[test]
    fn test_turn_cli_and_file_precedence() {
        let file: FileConfig = toml::from_str(
            "turn = [\"10.26.0.0/16,10.26.0.2\"]\nnetwork_code = \"test-net\"\nip = \"10.26.0.2/24\"",
        )
        .unwrap();
        let args = Args::try_parse_from([
            "gbox",
            "-n",
            "test-net",
            "--ip",
            "10.26.0.2",
            "--turn",
            "10.26.1.9,10.26.0.3",
        ])
        .unwrap();
        let config = build_config_from_args_and_file(Some(args), Some(file)).unwrap();
        assert_eq!(config.turn.len(), 1);
        assert_eq!(config.turn[0].to_string(), "10.26.1.9,10.26.0.3");
    }

    #[test]
    fn test_punch_model_cli_and_file_precedence() {
        let file: FileConfig = toml::from_str(
            "punch_model = [\"10.26.0.0/16,IPv4Udp\"]\nnetwork_code = \"test-net\"\nip = \"10.26.0.2/24\"",
        )
        .unwrap();
        let args = Args::try_parse_from([
            "gbox",
            "-n",
            "test-net",
            "--ip",
            "10.26.0.2",
            "--punch-model",
            "10.26.1.9,IPv4Tcp,IPv6Udp",
        ])
        .unwrap();
        let config = build_config_from_args_and_file(Some(args), Some(file)).unwrap();
        assert_eq!(config.punch_model.len(), 1);
        assert_eq!(
            config.punch_model[0].to_string(),
            "10.26.1.9,IPv4Tcp,IPv6Udp"
        );
    }

    #[test]
    fn test_subnet_mapping_cli_and_file_precedence() {
        let file: FileConfig = toml::from_str(
            "subnet_mapping = [\"192.168.2.0/24,192.168.1.0/24\"]\noutput = [\"192.168.1.0/24\"]\nnetwork_code = \"test-net\"\nip = \"10.26.0.2/24\"",
        )
        .unwrap();
        let args = Args::try_parse_from([
            "gbox",
            "-n",
            "test-net",
            "--ip",
            "10.26.0.2",
            "--subnet-mapping",
            "192.168.3.9/32,192.168.1.9/32",
        ])
        .unwrap();
        let config = build_config_from_args_and_file(Some(args), Some(file)).unwrap();
        assert_eq!(config.subnet_mapping.len(), 1);
        assert_eq!(
            config.subnet_mapping[0].to_string(),
            "192.168.3.9/32,192.168.1.9/32"
        );
    }

    #[test]
    fn test_device_mode_cli_and_file_defaults() {
        let args = Args::try_parse_from([
            "gbox",
            "-n",
            "test-net",
            "--ip",
            "10.26.0.2",
            "--device-mode",
            "tap",
        ])
        .unwrap();
        let config = build_from_args_only(args).unwrap();
        assert_eq!(config.device_mode, DeviceMode::Tap);

        let file: FileConfig = toml::from_str(
            "device_mode = \"no\"\nnetwork_code = \"test-net\"\nip = \"10.26.0.2/24\"",
        )
        .unwrap();
        let config = build_config_from_args_and_file(None, Some(file)).unwrap();
        assert_eq!(config.device_mode, DeviceMode::No);
    }
}
