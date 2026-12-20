use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::pin::Pin;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};

pub mod dialer;
pub mod health;
pub mod prepend_stream;
pub mod protocol;
pub mod sniff;
pub mod sniff_http;
pub mod stack;
pub mod subscription;
pub mod transport;
pub mod uri;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait ProxyStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> ProxyStream for T {}
pub type BoxedProxyStream = Box<dyn ProxyStream>;

pub trait ProxyUdpSession: Send {
    fn send_to<'a>(
        &'a mut self,
        data: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<()>>;

    fn recv_from<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>>;
}

pub type BoxedProxyUdpSession = Box<dyn ProxyUdpSession>;

/// 代理目标地址（IP:port 或 域名:port）。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl TargetAddr {
    pub fn port(&self) -> u16 {
        match self {
            Self::Ip(sa) => sa.port(),
            Self::Domain(_, p) => *p,
        }
    }

    pub fn host_string(&self) -> String {
        match self {
            Self::Ip(sa) => sa.ip().to_string(),
            Self::Domain(d, _) => d.clone(),
        }
    }

    /// 编码为标准 SOCKS5 地址格式 (ATYP + ADDR + PORT)。
    pub fn encode_socks5(&self, out: &mut Vec<u8>) -> io::Result<()> {
        match self {
            Self::Ip(SocketAddr::V4(v4)) => {
                out.push(0x01);
                out.extend_from_slice(&v4.ip().octets());
                out.extend_from_slice(&v4.port().to_be_bytes());
            }
            Self::Ip(SocketAddr::V6(v6)) => {
                out.push(0x04);
                out.extend_from_slice(&v6.ip().octets());
                out.extend_from_slice(&v6.port().to_be_bytes());
            }
            Self::Domain(host, port) => {
                let bytes = host.as_bytes();
                if bytes.is_empty() || bytes.len() > 255 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid SOCKS5 domain length: {}", bytes.len()),
                    ));
                }
                out.push(0x03);
                out.push(bytes.len() as u8);
                out.extend_from_slice(bytes);
                out.extend_from_slice(&port.to_be_bytes());
            }
        }
        Ok(())
    }

    /// 从内存缓冲区解码标准 SOCKS5 地址格式，返回 `(addr, consumed_bytes)`。
    pub fn decode_socks5(buf: &[u8]) -> io::Result<(Self, usize)> {
        if buf.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "empty SOCKS5 address",
            ));
        }
        match buf[0] {
            0x01 => {
                if buf.len() < 7 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated IPv4 SOCKS5 address",
                    ));
                }
                let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
                let port = u16::from_be_bytes([buf[5], buf[6]]);
                Ok((Self::Ip(SocketAddr::V4(SocketAddrV4::new(ip, port))), 7))
            }
            0x03 => {
                if buf.len() < 2 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated domain len",
                    ));
                }
                let len = buf[1] as usize;
                if len == 0 || buf.len() < 2 + len + 2 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated domain SOCKS5 address",
                    ));
                }
                let domain = std::str::from_utf8(&buf[2..2 + len])
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 domain")
                    })?
                    .to_string();
                let port = u16::from_be_bytes([buf[2 + len], buf[2 + len + 1]]);
                Ok((Self::Domain(domain, port), 2 + len + 2))
            }
            0x04 => {
                if buf.len() < 19 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated IPv6 SOCKS5 address",
                    ));
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[1..17]);
                let ip = Ipv6Addr::from(octets);
                let port = u16::from_be_bytes([buf[17], buf[18]]);
                Ok((
                    Self::Ip(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0))),
                    19,
                ))
            }
            atyp => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported SOCKS5 ATYP: {atyp:#x}"),
            )),
        }
    }

    pub async fn read_socks5<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Self> {
        let mut head = [0u8; 1];
        reader.read_exact(&mut head).await?;
        match head[0] {
            0x01 => {
                let mut buf = [0u8; 6];
                reader.read_exact(&mut buf).await?;
                let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
                let port = u16::from_be_bytes([buf[4], buf[5]]);
                Ok(Self::Ip(SocketAddr::V4(SocketAddrV4::new(ip, port))))
            }
            0x03 => {
                let mut len_buf = [0u8; 1];
                reader.read_exact(&mut len_buf).await?;
                let len = len_buf[0] as usize;
                if len == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "empty SOCKS5 domain",
                    ));
                }
                let mut buf = vec![0u8; len + 2];
                reader.read_exact(&mut buf).await?;
                let domain = String::from_utf8(buf[..len].to_vec()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 domain")
                })?;
                let port = u16::from_be_bytes([buf[len], buf[len + 1]]);
                Ok(Self::Domain(domain, port))
            }
            0x04 => {
                let mut buf = [0u8; 18];
                reader.read_exact(&mut buf).await?;
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[..16]);
                let ip = Ipv6Addr::from(octets);
                let port = u16::from_be_bytes([buf[16], buf[17]]);
                Ok(Self::Ip(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0))))
            }
            atyp => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported SOCKS5 ATYP: {atyp:#x}"),
            )),
        }
    }
}

impl From<SocketAddr> for TargetAddr {
    fn from(value: SocketAddr) -> Self {
        Self::Ip(value)
    }
}

impl From<(IpAddr, u16)> for TargetAddr {
    fn from(value: (IpAddr, u16)) -> Self {
        Self::Ip(SocketAddr::new(value.0, value.1))
    }
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(sa) => write!(f, "{sa}"),
            Self::Domain(host, port) => write!(f, "{host}:{port}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProtocolKind {
    Shadowsocks,
    Vless,
    Trojan,
    Hysteria2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum TransportKind {
    #[default]
    Tcp,
    Tls,
    Ws,
    Reality,
    Quic,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportConfig {
    pub kind: TransportKind,
    /// 在 Ws 上可正交叠加 TLS (wss)。当 `kind == Tls` 时视为开启 TLS。
    pub tls: bool,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub skip_cert_verify: bool,
    pub cert_pin_sha256: Option<[u8; 32]>,
    pub ws_path: String,
    pub ws_host: Option<String>,
    pub reality_public_key: Option<[u8; 32]>,
    pub reality_short_id: Option<Vec<u8>>,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            kind: TransportKind::Tcp,
            tls: false,
            sni: None,
            alpn: Vec::new(),
            skip_cert_verify: false,
            cert_pin_sha256: None,
            ws_path: "/".to_string(),
            ws_host: None,
            reality_public_key: None,
            reality_short_id: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolConfig {
    Shadowsocks {
        cipher: String,
        password: String,
        udp_over_tcp: bool,
    },
    Vless {
        uuid: [u8; 16],
        flow: Option<String>,
    },
    Trojan {
        password: String,
    },
    Hysteria2 {
        password: String,
        obfs_password: Option<String>,
        up_mbps: u64,
        down_mbps: u64,
    },
}

impl ProtocolConfig {
    pub fn kind(&self) -> ProtocolKind {
        match self {
            Self::Shadowsocks { .. } => ProtocolKind::Shadowsocks,
            Self::Vless { .. } => ProtocolKind::Vless,
            Self::Trojan { .. } => ProtocolKind::Trojan,
            Self::Hysteria2 { .. } => ProtocolKind::Hysteria2,
        }
    }

    pub fn kind_str(&self) -> &'static str {
        match self {
            Self::Shadowsocks { .. } => "shadowsocks",
            Self::Vless { .. } => "vless",
            Self::Trojan { .. } => "trojan",
            Self::Hysteria2 { .. } => "hysteria2",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyNodeConfig {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub protocol: ProtocolConfig,
    pub transport: TransportConfig,
    pub udp: bool,
    pub tags: Vec<String>,
    pub interface: Option<String>,
    pub source_sub: Option<String>,
}

/// 校验节点所需的协议与传输特性是否已编译进当前二进制；未编译时返回包含缺失 feature 名的明确错误。
pub fn check_node_compiled_features(node: &ProxyNodeConfig) -> anyhow::Result<()> {
    match node.protocol {
        ProtocolConfig::Shadowsocks { .. } => {
            #[cfg(not(feature = "proxy-ss"))]
            anyhow::bail!(
                "节点 '{}' 使用 Shadowsocks 协议，当前构建未启用 Cargo feature \"proxy-ss\"",
                node.name
            );
        }
        ProtocolConfig::Vless { .. } => {
            #[cfg(not(feature = "proxy-vless"))]
            anyhow::bail!(
                "节点 '{}' 使用 VLESS 协议，当前构建未启用 Cargo feature \"proxy-vless\"",
                node.name
            );
        }
        ProtocolConfig::Trojan { .. } => {
            #[cfg(not(feature = "proxy-trojan"))]
            anyhow::bail!(
                "节点 '{}' 使用 Trojan 协议，当前构建未启用 Cargo feature \"proxy-trojan\"",
                node.name
            );
        }
        ProtocolConfig::Hysteria2 { .. } => {
            #[cfg(not(feature = "proxy-hy2"))]
            anyhow::bail!(
                "节点 '{}' 使用 Hysteria2 协议，当前构建未启用 Cargo feature \"proxy-hy2\" 与 \"transport-quic\"",
                node.name
            );
        }
    }

    match node.transport.kind {
        TransportKind::Tcp => {}
        TransportKind::Tls => {
            #[cfg(not(feature = "transport-tls"))]
            anyhow::bail!(
                "节点 '{}' 使用 TLS 传输，当前构建未启用 Cargo feature \"transport-tls\"（精简路由器构建默认关闭 TLS，可选用 router-tls 预设）",
                node.name
            );
        }
        TransportKind::Ws => {
            #[cfg(not(feature = "transport-ws"))]
            anyhow::bail!(
                "节点 '{}' 使用 WebSocket 传输，当前构建未启用 Cargo feature \"transport-ws\"",
                node.name
            );
            if node.transport.tls {
                #[cfg(not(feature = "transport-tls"))]
                anyhow::bail!(
                    "节点 '{}' 使用 WSS (TLS+WebSocket) 传输，当前构建未启用 Cargo feature \"transport-tls\"",
                    node.name
                );
            }
        }
        TransportKind::Reality => {
            #[cfg(not(feature = "transport-reality"))]
            anyhow::bail!(
                "节点 '{}' 使用 REALITY 传输，当前构建未启用 Cargo feature \"transport-reality\"",
                node.name
            );
        }
        TransportKind::Quic => {
            #[cfg(not(feature = "transport-quic"))]
            anyhow::bail!(
                "节点 '{}' 使用 QUIC 传输，当前构建未启用 Cargo feature \"transport-quic\"",
                node.name
            );
        }
    }

    Ok(())
}

/// 返回当前二进制编译启用的代理/传输特性清单（供 `daemon.capabilities` / Android 端远程选节点防呆）。
pub fn compiled_proxy_features() -> Vec<&'static str> {
    let mut feats = Vec::new();
    if cfg!(feature = "proxy-ss") {
        feats.push("proxy-ss");
    }
    if cfg!(feature = "proxy-vless") {
        feats.push("proxy-vless");
    }
    if cfg!(feature = "proxy-trojan") {
        feats.push("proxy-trojan");
    }
    if cfg!(feature = "proxy-hy2") {
        feats.push("proxy-hy2");
    }
    if cfg!(feature = "transport-tls") {
        feats.push("transport-tls");
    }
    if cfg!(feature = "transport-ws") {
        feats.push("transport-ws");
    }
    if cfg!(feature = "transport-reality") {
        feats.push("transport-reality");
    }
    if cfg!(feature = "transport-quic") {
        feats.push("transport-quic");
    }
    if cfg!(feature = "quic") {
        feats.push("quic");
    }
    if cfg!(feature = "dynamic-http") {
        feats.push("dynamic-http");
    }
    if cfg!(feature = "fec") {
        feats.push("fec");
    }
    feats
}

/// 统一连接指定节点的 TCP 目标流（正交组合 Transport + Protocol）。
pub async fn dial_node_tcp(
    node: &ProxyNodeConfig,
    target: &TargetAddr,
    dialer: &dialer::OutboundDialer,
) -> io::Result<BoxedProxyStream> {
    check_node_compiled_features(node)
        .map_err(|e| io::Error::new(io::ErrorKind::Unsupported, e.to_string()))?;
    match &node.protocol {
        ProtocolConfig::Hysteria2 { .. } => {
            protocol::connect_tcp_special(node, target, dialer).await
        }
        _ => {
            let stream = transport::connect_transport(node, dialer).await?;
            protocol::handshake_tcp(node, stream, target).await
        }
    }
}

/// 统一建立指定节点的 UDP 代理会话。
pub async fn dial_node_udp(
    node: &ProxyNodeConfig,
    dialer: &dialer::OutboundDialer,
) -> io::Result<BoxedProxyUdpSession> {
    check_node_compiled_features(node)
        .map_err(|e| io::Error::new(io::ErrorKind::Unsupported, e.to_string()))?;
    if !node.udp {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("node '{}' has udp=false", node.name),
        ));
    }
    protocol::connect_udp(node, dialer).await
}
