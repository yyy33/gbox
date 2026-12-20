use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use ipnet::IpNet;
use parking_lot::RwLock;
use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};
use tokio::net::{TcpStream, UdpSocket};

use crate::utils::socket::{
    CONNECT_TIMEOUT, ResolvedInterface, bind_socket_to_interface, resolve_interface,
};

const TCP_KEEPALIVE_IDLE: Duration = Duration::from_secs(45);
const TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
#[cfg(unix)]
const TCP_KEEPALIVE_RETRIES: u32 = 3;

fn configure_tcp_keepalive(socket: &Socket) {
    if let Err(err) = socket.set_keepalive(true) {
        log::debug!("failed to enable SO_KEEPALIVE on outbound socket: {err}");
        return;
    }
    let keepalive = TcpKeepalive::new()
        .with_time(TCP_KEEPALIVE_IDLE)
        .with_interval(TCP_KEEPALIVE_INTERVAL);
    #[cfg(unix)]
    let keepalive = keepalive.with_retries(TCP_KEEPALIVE_RETRIES);
    if let Err(err) = socket.set_tcp_keepalive(&keepalive) {
        log::debug!("failed to set TCP keepalive parameters: {err}");
    }
}

/// Layer-0 保留地址判断：禁止任何出口/引导流量回环进入虚拟网或 FakeIP 空间。
pub fn is_reserved_virtual_or_fake_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            // 100.64.0.0/10 (虚网主池 + 冲突映射池 100.124/14)
            let in_cgnat = o[0] == 100 && (o[1] & 0b1100_0000) == 64;
            // 198.18.0.0/15 (FakeIP)
            let in_fakeip = o[0] == 198 && (o[1] == 18 || o[1] == 19);
            in_cgnat || in_fakeip
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            // fc00::/18 (FakeIP v6: fc00:0000..fc00:3fff)
            s[0] == 0xfc00 && (s[1] & 0xc000) == 0
        }
    }
}

/// 识别本机默认可能存在的虚拟网卡名称前缀，防止自动探测选入 gbox0/tun/wg 等接口。
pub fn is_likely_virtual_iface_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "lo"
        || lower.starts_with("gbox")
        || lower.starts_with("vnt")
        || lower.starts_with("tun")
        || lower.starts_with("tap")
        || lower.starts_with("utun")
        || lower.starts_with("wg")
        || lower.starts_with("docker")
        || lower.starts_with("br-")
        || lower.starts_with("veth")
        || lower.starts_with("virbr")
}

#[derive(Debug, Default)]
struct DialerGuardState {
    virtual_nets: Vec<IpNet>,
    tun_names: HashSet<String>,
    virtual_local_ips: HashSet<IpAddr>,
}

/// 所有代理拨号、DoH/DoT 引导解析与订阅 HTTP 拉取共用的防环路出口拨号器。
#[derive(Clone, Debug)]
pub struct OutboundDialer {
    explicit_interface_name: Option<String>,
    explicit_interface: Option<ResolvedInterface>,
    bootstrap_dns: Vec<SocketAddr>,
    guard: Arc<RwLock<DialerGuardState>>,
}

impl Default for OutboundDialer {
    fn default() -> Self {
        Self::new(None, Vec::new()).expect("default OutboundDialer must succeed")
    }
}

impl OutboundDialer {
    pub fn new(
        outbound_interface: Option<String>,
        bootstrap_dns: Vec<SocketAddr>,
    ) -> anyhow::Result<Self> {
        let explicit_interface_name = outbound_interface
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let explicit_interface = resolve_interface(explicit_interface_name.as_deref())?;
        Ok(Self {
            explicit_interface_name,
            explicit_interface,
            bootstrap_dns,
            guard: Arc::new(RwLock::new(DialerGuardState::default())),
        })
    }

    pub fn update_virtual_guard(
        &self,
        tun_names: impl IntoIterator<Item = String>,
        virtual_nets: impl IntoIterator<Item = IpNet>,
        virtual_local_ips: impl IntoIterator<Item = IpAddr>,
    ) {
        let mut g = self.guard.write();
        g.tun_names = tun_names.into_iter().collect();
        g.virtual_nets = virtual_nets.into_iter().collect();
        g.virtual_local_ips = virtual_local_ips.into_iter().collect();
    }

    pub fn is_blocked_egress_ip(&self, ip: IpAddr) -> bool {
        if ip.is_loopback() {
            return false;
        }
        if is_reserved_virtual_or_fake_ip(ip) {
            return true;
        }
        let g = self.guard.read();
        g.virtual_nets.iter().any(|net| net.contains(&ip))
    }

    fn is_virtual_src_ip(&self, ip: IpAddr) -> bool {
        if is_reserved_virtual_or_fake_ip(ip) {
            return true;
        }
        let g = self.guard.read();
        g.virtual_local_ips.contains(&ip) || g.virtual_nets.iter().any(|net| net.contains(&ip))
    }

    fn is_excluded_iface(&self, name: &str) -> bool {
        if is_likely_virtual_iface_name(name) {
            return true;
        }
        self.guard.read().tun_names.contains(name)
    }

    /// 显式或自动探测物理出口网卡，确保未配置 `outbound_interface` 时也不回环进 `gbox0`。
    fn pick_physical_interface(&self, is_ipv6: bool) -> Option<ResolvedInterface> {
        if let Some(ref resolved) = self.explicit_interface {
            return Some(resolved.clone());
        }

        // 1. Linux: 优先读 /proc/net/route 中最小 metric 的物理默认网关接口
        #[cfg(target_os = "linux")]
        if !is_ipv6
            && let Some(default_iface) = self.linux_default_physical_iface_v4()
            && let Ok(Some(resolved)) = resolve_interface(Some(&default_iface))
        {
            return Some(resolved);
        }

        // 2. 退化策略：扫描 getifaddrs，寻找带同族非链路本地单播地址的首个物理 UP 网卡
        let addrs = getifaddrs::getifaddrs().ok()?;
        for iface in addrs {
            if iface.flags.contains(getifaddrs::InterfaceFlags::LOOPBACK)
                || !iface.flags.contains(getifaddrs::InterfaceFlags::UP)
                || self.is_excluded_iface(&iface.name)
            {
                continue;
            }
            let Some(ip) = iface.address.ip_addr() else {
                continue;
            };
            if self.is_virtual_src_ip(ip) || is_link_local(ip) {
                continue;
            }
            if ip.is_ipv6() != is_ipv6 {
                continue;
            }
            if let Ok(Some(resolved)) = resolve_interface(Some(&iface.name)) {
                return Some(resolved);
            }
        }
        None
    }

    #[cfg(target_os = "linux")]
    fn linux_default_physical_iface_v4(&self) -> Option<String> {
        let content = std::fs::read_to_string("/proc/net/route").ok()?;
        let mut best: Option<(u32, String)> = None;
        for line in content.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 8 {
                continue;
            }
            let iface = cols[0];
            let dest = cols[1];
            let flags = u32::from_str_radix(cols[3], 16).unwrap_or(0);
            let metric = cols[6].parse::<u32>().unwrap_or(u32::MAX);
            // RTF_UP = 0x1
            if dest == "00000000" && (flags & 0x1) != 0 && !self.is_excluded_iface(iface) {
                match &best {
                    Some((best_metric, _)) if metric >= *best_metric => {}
                    _ => best = Some((metric, iface.to_string())),
                }
            }
        }
        best.map(|(_, name)| name)
    }

    fn bind_socket_bypass_tun(&self, socket: &Socket, target: SocketAddr) -> io::Result<()> {
        if target.ip().is_loopback() {
            return Ok(());
        }
        if let Some(ref resolved) = self.explicit_interface {
            bind_socket_to_interface(socket, Some(&resolved.socket_interface), target.is_ipv6())?;
            return Ok(());
        }

        // 检查无绑定情况下内核会不会把包送进 gbox0 / 虚拟地址源
        let would_loop = match probe_kernel_egress_ip(target) {
            Ok(local_ip) => self.is_virtual_src_ip(local_ip),
            Err(_) => false,
        };

        if !would_loop {
            // 未显式配置 outbound_interface 且内核默认路由不会落入虚拟网/FakeIP 时，
            // 直接交由宿主系统路由与策略路由选路，避免强绑物理网卡破坏策略路由。
            return Ok(());
        }

        if let Some(physical) = self.pick_physical_interface(target.is_ipv6()) {
            match bind_socket_to_interface(
                socket,
                Some(&physical.socket_interface),
                target.is_ipv6(),
            ) {
                Ok(()) => return Ok(()),
                Err(err) => {
                    // 明确检测到会回环时，如果 SO_BINDTODEVICE 无权限，退化尝试 bind 物理接口源 IP
                    if let Some(phys_ip) = self.find_interface_ip(&physical.name, target.is_ipv6())
                    {
                        let local = SocketAddr::new(phys_ip, 0);
                        if socket.bind(&local.into()).is_ok() {
                            return Ok(());
                        }
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "proxy/egress traffic to {target} would loop into virtual TUN ({err})"
                        ),
                    ));
                }
            }
        }

        Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("refusing outbound connection to {target}: kernel route enters virtual TUN"),
        ))
    }

    fn find_interface_ip(&self, iface_name: &str, is_ipv6: bool) -> Option<IpAddr> {
        let addrs = getifaddrs::getifaddrs().ok()?;
        for iface in addrs {
            if iface.name == iface_name
                && let Some(ip) = iface.address.ip_addr()
                && ip.is_ipv6() == is_ipv6
                && !is_link_local(ip)
                && !self.is_virtual_src_ip(ip)
            {
                return Some(ip);
            }
        }
        None
    }

    /// 拨号到已知 `SocketAddr`（已阻断虚拟网段与防回环校验）。
    pub async fn connect_tcp_addr(&self, addr: SocketAddr) -> io::Result<TcpStream> {
        if self.is_blocked_egress_ip(addr.ip()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("blocked anti-loop egress target IP: {addr}"),
            ));
        }

        let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
        self.bind_socket_bypass_tun(&socket, addr)?;
        socket.set_nonblocking(true)?;
        socket.set_tcp_nodelay(true)?;
        configure_tcp_keepalive(&socket);

        match socket.connect(&addr.into()) {
            Ok(()) => {}
            Err(ref error) if error.kind() == io::ErrorKind::WouldBlock => {}
            #[cfg(unix)]
            Err(ref error) if error.raw_os_error() == Some(libc::EINPROGRESS) => {}
            Err(error) => return Err(error),
        }

        let stream = TcpStream::from_std(socket.into())?;
        tokio::time::timeout(CONNECT_TIMEOUT, stream.writable())
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("connect to {addr} timed out after {CONNECT_TIMEOUT:?}"),
                )
            })??;
        if let Some(error) = stream.take_error()? {
            return Err(error);
        }

        if let Ok(local) = stream.local_addr()
            && !addr.ip().is_loopback()
            && self.is_virtual_src_ip(local.ip())
        {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("aborted TCP connect to {addr}: selected virtual source IP {local}"),
            ));
        }

        Ok(stream)
    }

    /// 拨号到 `(host, port)`：先完成防环路引导解析，再连接。
    pub async fn connect_tcp_host(&self, host: &str, port: u16) -> io::Result<TcpStream> {
        let addrs = self.resolve_host(host, port).await?;
        let mut last_err = None;
        for addr in addrs {
            match self.connect_tcp_addr(addr).await {
                Ok(stream) => return Ok(stream),
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("no reachable address for {host}:{port}"),
            )
        }))
    }

    /// 绑定防环路出口 UDP socket 并 connect 到目标地址，或仅绑定未连接 UDP。
    pub async fn bind_udp_for(&self, target: SocketAddr) -> io::Result<UdpSocket> {
        if self.is_blocked_egress_ip(target.ip()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("blocked anti-loop UDP target IP: {target}"),
            ));
        }
        let bind_addr: SocketAddr = if target.is_ipv6() {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        };
        let socket = Socket::new(
            Domain::for_address(target),
            Type::DGRAM,
            Some(Protocol::UDP),
        )?;
        self.bind_socket_bypass_tun(&socket, target)?;
        socket.bind(&bind_addr.into())?;
        socket.set_nonblocking(true)?;
        UdpSocket::from_std(socket.into())
    }

    /// 使用物理接口（或配置中的 bootstrap_dns）解析主机地址，自动过滤回环/虚拟 IP。
    pub async fn resolve_host(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            if self.is_blocked_egress_ip(ip) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("blocked anti-loop target IP: {ip}"),
                ));
            }
            return Ok(vec![SocketAddr::new(ip, port)]);
        }

        // 若配置了 bootstrap_dns 且未回环，先走直连物理 UDP DNS 查询，彻底绕开本机 FakeIP / TUN 53
        if !self.bootstrap_dns.is_empty()
            && let Ok(ips) = self.query_bootstrap_dns(host).await
        {
            let valid: Vec<SocketAddr> = ips
                .into_iter()
                .filter(|ip| !self.is_blocked_egress_ip(*ip))
                .map(|ip| SocketAddr::new(ip, port))
                .collect();
            if !valid.is_empty() {
                return Ok(valid);
            }
        }

        let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
            .await?
            .filter(|sa| !self.is_blocked_egress_ip(sa.ip()))
            .collect();
        if resolved.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("bootstrap lookup returned no non-virtual IP for {host}"),
            ));
        }
        Ok(resolved)
    }

    async fn query_bootstrap_dns(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        let mut results = Vec::new();
        for &server in &self.bootstrap_dns {
            if self.is_blocked_egress_ip(server.ip()) {
                continue;
            }
            let Ok(sock) = self.bind_udp_for(server).await else {
                continue;
            };
            if sock.connect(server).await.is_err() {
                continue;
            }
            // 查询 A (1) 记录
            let req = build_simple_dns_query(host, 1);
            if sock.send(&req).await.is_err() {
                continue;
            }
            let mut buf = [0u8; 512];
            if let Ok(Ok(n)) =
                tokio::time::timeout(Duration::from_secs(2), sock.recv(&mut buf)).await
                && let Ok(pkt) = dns_parser::Packet::parse(&buf[..n])
            {
                for ans in pkt.answers {
                    match ans.data {
                        dns_parser::RData::A(a) => results.push(IpAddr::V4(a.0)),
                        dns_parser::RData::AAAA(aaaa) => results.push(IpAddr::V6(aaaa.0)),
                        _ => {}
                    }
                }
            }
            if !results.is_empty() {
                break;
            }
        }
        if results.is_empty() {
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                "bootstrap DNS returned empty",
            ))
        } else {
            Ok(results)
        }
    }

    pub fn explicit_interface_name(&self) -> Option<&str> {
        self.explicit_interface_name.as_deref()
    }
}

fn probe_kernel_egress_ip(target: SocketAddr) -> io::Result<IpAddr> {
    let sock = std::net::UdpSocket::bind(if target.is_ipv6() {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    })?;
    sock.connect(target)?;
    Ok(sock.local_addr()?.ip())
}

fn is_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

pub fn build_simple_dns_query(domain: &str, qtype: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    let txid: u16 = rand::random();
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00]); // RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&[0u8; 6]); // AN/NS/AR=0
    for label in domain.trim_end_matches('.').split('.') {
        let b = label.as_bytes();
        if !b.is_empty() && b.len() <= 63 {
            pkt.push(b.len() as u8);
            pkt.extend_from_slice(b);
        }
    }
    pkt.push(0x00);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
    pkt
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn blocks_virtual_cgnat_fakeip_and_registered_nets() {
        let dialer = OutboundDialer::default();
        assert!(dialer.is_blocked_egress_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
        assert!(dialer.is_blocked_egress_ip(IpAddr::V4(Ipv4Addr::new(100, 127, 255, 254))));
        assert!(dialer.is_blocked_egress_ip(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1))));
        assert!(dialer.is_blocked_egress_ip(IpAddr::V4(Ipv4Addr::new(198, 19, 255, 1))));
        assert!(dialer.is_blocked_egress_ip(IpAddr::V6("fc00::1".parse().unwrap())));
        assert!(!dialer.is_blocked_egress_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(!dialer.is_blocked_egress_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));

        dialer.update_virtual_guard(
            vec!["gbox0".to_string()],
            vec!["192.168.50.0/24".parse().unwrap()],
            vec![IpAddr::V4(Ipv4Addr::new(100, 65, 1, 2))],
        );
        assert!(dialer.is_blocked_egress_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 50, 9))));
        assert!(dialer.is_virtual_src_ip(IpAddr::V4(Ipv4Addr::new(100, 65, 1, 2))));
        assert!(dialer.is_excluded_iface("gbox0"));
    }

    #[tokio::test]
    async fn dialer_rejects_looping_target_without_explicit_interface() {
        let dialer = OutboundDialer::default();
        let err = dialer
            .connect_tcp_addr(SocketAddr::from((Ipv4Addr::new(100, 64, 1, 2), 443)))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        let err_fake = dialer
            .connect_tcp_addr(SocketAddr::from((Ipv4Addr::new(198, 18, 0, 10), 443)))
            .await
            .unwrap_err();
        assert_eq!(err_fake.kind(), io::ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn dialer_connects_loopback_cleanly() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let dialer = OutboundDialer::default();
        let stream = dialer.connect_tcp_addr(addr).await.unwrap();
        let sock_ref = socket2::SockRef::from(&stream);
        assert!(
            sock_ref.keepalive().unwrap(),
            "SO_KEEPALIVE must be enabled on dialed TCP stream"
        );
    }

    #[test]
    fn dialer_without_explicit_interface_does_not_force_bind_when_non_looping() {
        let dialer = OutboundDialer::default();
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        let target = SocketAddr::from((Ipv4Addr::new(8, 8, 8, 8), 443));
        assert!(dialer.bind_socket_bypass_tun(&socket, target).is_ok());
    }
}
