use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use pnet_packet::ip::IpNextHeaderProtocols;
use pnet_packet::ipv4::Ipv4Packet;

use crate::dns::fakeip::FakeIpPool;
use crate::identity::NetworkId;
use crate::proxy::dialer::is_reserved_virtual_or_fake_ip;
use crate::rules::{RuleAction, RuleEngine};
use crate::tun::shared_tun::{NetworkTunBinding, TunDispatchTable};

#[derive(Clone)]
pub(crate) enum PacketRouteTarget {
    /// 命中 L3 虚拟网/暴露子网/冲突映射段：零解包直通该虚拟网络队列。
    VirtualNet(NetworkTunBinding),
    /// 命中代理规则中的 L3 出口 (`net:<name>`)：直通该网络 `public_egress` 对端。
    VirtualEgress(NetworkTunBinding),
    /// 命中 FakeIP / DNS:53 / 代理规则：转入用户态 `tcp_ip` ProxyStack。
    ProxyStack,
    /// REJECT 规则或无效非法目标：静默丢弃。
    Drop,
}

#[derive(Clone)]
pub(crate) struct UnifiedRouter {
    dispatch: TunDispatchTable,
    network_aliases: Arc<parking_lot::RwLock<std::collections::HashMap<String, NetworkId>>>,
    rules: Option<RuleEngine>,
    fakeip: Option<FakeIpPool>,
    proxy_enabled: bool,
    hijack_dns_53: bool,
}

impl UnifiedRouter {
    pub fn new(dispatch: TunDispatchTable) -> Self {
        Self {
            dispatch,
            network_aliases: Arc::new(parking_lot::RwLock::new(std::collections::HashMap::new())),
            rules: None,
            fakeip: None,
            proxy_enabled: false,
            hijack_dns_53: false,
        }
    }

    pub fn enable_proxy(&mut self, rules: RuleEngine, fakeip: FakeIpPool, hijack_dns_53: bool) {
        self.rules = Some(rules);
        self.fakeip = Some(fakeip);
        self.proxy_enabled = true;
        self.hijack_dns_53 = hijack_dns_53;
    }

    pub fn disable_proxy(&mut self) {
        self.proxy_enabled = false;
        self.hijack_dns_53 = false;
    }

    pub fn register_network_alias(&self, alias: String, id: NetworkId) {
        self.network_aliases.write().insert(alias, id);
    }

    /// 零拷贝快速分流判定（在 TUN 单线程读循环中同步执行，绝不阻塞）。
    pub fn classify_packet(&self, pkt: &[u8]) -> Option<PacketRouteTarget> {
        let first = *pkt.first()?;
        let version = first >> 4;
        if version == 6 {
            return self.classify_ipv6(pkt);
        }
        if version == 4 {
            return self.classify_ipv4(pkt);
        }
        None
    }

    fn classify_ipv4(&self, pkt: &[u8]) -> Option<PacketRouteTarget> {
        let ipv4 = Ipv4Packet::new(pkt)?;
        let src = ipv4.get_source();
        let dst = ipv4.get_destination();

        // 1. L3 虚网 / 暴露子网 / 冲突映射段 (100.124/14) -> 零解包直通虚网队列
        if let Some(binding) = self.dispatch.select_outbound_ipv4(src, dst) {
            return Some(PacketRouteTarget::VirtualNet(binding));
        }

        if !self.proxy_enabled {
            return None;
        }

        let (proto, dst_port) = extract_v4_proto_and_dport(&ipv4);

        // 2. TUN UDP/TCP 53 端口 DNS 劫持 -> 进 ProxyStack 拦截回答
        if self.hijack_dns_53 && dst_port == 53 && matches!(proto, 17 | 6) {
            return Some(PacketRouteTarget::ProxyStack);
        }

        // 3. FakeIP 地址池 (198.18.0.0/15) -> 进 ProxyStack 反查域名代理
        if self
            .fakeip
            .as_ref()
            .is_some_and(|f| f.contains_ip(IpAddr::V4(dst)))
        {
            return Some(PacketRouteTarget::ProxyStack);
        }

        // 4. 非本机虚网源且未知非公网目的 IP 检查
        if is_reserved_virtual_or_fake_ip(IpAddr::V4(dst)) {
            return None;
        }

        // 5. 静态规则分流（支持 `REJECT`、`net:<name>` 出口与通用全局接管进 `ProxyStack`）
        if let Some(rules) = &self.rules {
            let outcome = rules.evaluate(None, Some(IpAddr::V4(dst)), dst_port);
            match outcome.action {
                RuleAction::Reject => return Some(PacketRouteTarget::Drop),
                RuleAction::Target(ref t) => {
                    if let Some(net_name) = t.strip_prefix("net:")
                        && let Some(id) = self.network_aliases.read().get(net_name).copied()
                        && let Some(b) = self.dispatch.get(&id)
                    {
                        return Some(PacketRouteTarget::VirtualEgress(b));
                    }
                    // 当出口流量经代理规则落入 TUN 时转进 ProxyStack；DIRECT 若命中默认路由也经 OutboundDialer 直出
                    if !is_private_or_local_v4(dst) {
                        return Some(PacketRouteTarget::ProxyStack);
                    }
                }
                RuleAction::Direct | RuleAction::Bypass => {
                    if !is_private_or_local_v4(dst) && outcome.is_layer0 {
                        return None;
                    }
                    if !is_private_or_local_v4(dst) {
                        return Some(PacketRouteTarget::ProxyStack);
                    }
                }
            }
        }
        None
    }

    fn classify_ipv6(&self, pkt: &[u8]) -> Option<PacketRouteTarget> {
        let ip = crate::virtual_ipv6::packet(pkt)?;
        let src = ip.get_source();
        let dst = ip.get_destination();

        if let Some(binding) = self.dispatch.select_outbound_ipv6(src, dst) {
            return Some(PacketRouteTarget::VirtualNet(binding));
        }

        if !self.proxy_enabled {
            return None;
        }

        let (proto, dst_port) = extract_v6_proto_and_dport(pkt);
        if self.hijack_dns_53 && dst_port == 53 && matches!(proto, 17 | 6) {
            return Some(PacketRouteTarget::ProxyStack);
        }

        if self
            .fakeip
            .as_ref()
            .is_some_and(|f| f.contains_ip(IpAddr::V6(dst)))
        {
            return Some(PacketRouteTarget::ProxyStack);
        }

        if is_reserved_virtual_or_fake_ip(IpAddr::V6(dst)) || is_private_or_local_v6(dst) {
            return None;
        }

        if let Some(rules) = &self.rules {
            let outcome = rules.evaluate(None, Some(IpAddr::V6(dst)), dst_port);
            match outcome.action {
                RuleAction::Reject => return Some(PacketRouteTarget::Drop),
                _ => return Some(PacketRouteTarget::ProxyStack),
            }
        }
        None
    }
}

fn extract_v4_proto_and_dport(ipv4: &Ipv4Packet<'_>) -> (u8, u16) {
    let ihl = (ipv4.get_header_length() as usize) * 4;
    let raw = pnet_packet::Packet::packet(ipv4);
    let proto = ipv4.get_next_level_protocol();
    let proto_num = match proto {
        IpNextHeaderProtocols::Tcp => 6,
        IpNextHeaderProtocols::Udp => 17,
        other => other.0,
    };
    if matches!(proto_num, 6 | 17) && raw.len() >= ihl + 4 {
        let port = u16::from_be_bytes([raw[ihl + 2], raw[ihl + 3]]);
        return (proto_num, port);
    }
    (proto_num, 0)
}

fn extract_v6_proto_and_dport(pkt: &[u8]) -> (u8, u16) {
    if pkt.len() < 40 {
        return (0, 0);
    }
    let proto = pkt[6];
    if matches!(proto, 6 | 17) && pkt.len() >= 44 {
        let port = u16::from_be_bytes([pkt[42], pkt[43]]);
        return (proto, port);
    }
    (proto, 0)
}

fn is_private_or_local_v4(ip: Ipv4Addr) -> bool {
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_unspecified()
}

fn is_private_or_local_v6(ip: Ipv6Addr) -> bool {
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (ip.segments()[0] & 0xfe00) == 0xfc00
        || (ip.segments()[0] & 0xffc0) == 0xfe80
}
