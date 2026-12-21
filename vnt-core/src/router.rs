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

        // 1. 若未启用代理栈，直接查 L3 虚网队列
        if !self.proxy_enabled {
            return self
                .dispatch
                .select_outbound_ipv4(src, dst)
                .map(PacketRouteTarget::VirtualNet);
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

        // 4. 全透明规则分流（支持 MESH / REJECT / net:<name> / 代理 / DIRECT）
        if let Some(rules) = &self.rules {
            let outcome = rules.evaluate(None, Some(IpAddr::V4(dst)), dst_port);
            let defer_for_uid = rules.has_uid_rules() && matches!(proto, 6 | 17);
            match outcome.action {
                RuleAction::Mesh => {
                    return self
                        .dispatch
                        .select_outbound_ipv4(src, dst)
                        .map(PacketRouteTarget::VirtualNet);
                }
                RuleAction::Reject => {
                    return Some(if defer_for_uid {
                        PacketRouteTarget::ProxyStack
                    } else {
                        PacketRouteTarget::Drop
                    });
                }
                RuleAction::Target(ref t) => {
                    if let Some(net_name) = t.strip_prefix("net:")
                        && let Some(id) = self.network_aliases.read().get(net_name).copied()
                        && let Some(b) = self.dispatch.get(&id)
                    {
                        return Some(if defer_for_uid {
                            PacketRouteTarget::ProxyStack
                        } else {
                            PacketRouteTarget::VirtualEgress(b)
                        });
                    }
                    return Some(PacketRouteTarget::ProxyStack);
                }
                RuleAction::Direct | RuleAction::Bypass => {
                    if is_reserved_virtual_or_fake_ip(IpAddr::V4(dst)) {
                        return self
                            .dispatch
                            .select_outbound_ipv4(src, dst)
                            .map(PacketRouteTarget::VirtualNet);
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

        if !self.proxy_enabled {
            return self
                .dispatch
                .select_outbound_ipv6(src, dst)
                .map(PacketRouteTarget::VirtualNet);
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

        if let Some(rules) = &self.rules {
            let outcome = rules.evaluate(None, Some(IpAddr::V6(dst)), dst_port);
            let defer_for_uid = rules.has_uid_rules() && matches!(proto, 6 | 17);
            match outcome.action {
                RuleAction::Mesh => {
                    return self
                        .dispatch
                        .select_outbound_ipv6(src, dst)
                        .map(PacketRouteTarget::VirtualNet);
                }
                RuleAction::Reject => {
                    return Some(if defer_for_uid {
                        PacketRouteTarget::ProxyStack
                    } else {
                        PacketRouteTarget::Drop
                    });
                }
                RuleAction::Direct | RuleAction::Bypass => {
                    if is_reserved_virtual_or_fake_ip(IpAddr::V6(dst)) {
                        return self
                            .dispatch
                            .select_outbound_ipv6(src, dst)
                            .map(PacketRouteTarget::VirtualNet);
                    }
                    if !is_private_or_local_v6(dst) {
                        return Some(PacketRouteTarget::ProxyStack);
                    }
                }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nat::AllowSubnetExternalRoute;
    use crate::rules::{RuleItem, RulesMode};
    use ipnet::Ipv4Net;

    fn make_router(rules: Vec<RuleItem>) -> UnifiedRouter {
        let dispatch = TunDispatchTable::default();
        let net_id = NetworkId([7u8; 32]);
        let local_v4 = Ipv4Addr::new(100, 64, 99, 2);
        dispatch.upsert(NetworkTunBinding {
            network_id: net_id,
            local_v4,
            prefix_len: 24,
            net_v4: Ipv4Net::new_assert(local_v4, 24).trunc(),
            local_v6: None,
            net_v6: None,
            remote_subnets: Vec::new(),
            allow_subnet: AllowSubnetExternalRoute::new(vec![]),
            outbound: None,
        });
        let mut router = UnifiedRouter::new(dispatch);
        router.register_network_alias("home".to_string(), net_id);
        let engine = RuleEngine::new(RulesMode::Provider, RuleAction::Direct, rules);
        router.enable_proxy(engine, FakeIpPool::default(), true);
        router
    }

    fn ipv4_pkt(proto: u8, src: Ipv4Addr, dst: Ipv4Addr, dport: u16) -> Vec<u8> {
        let mut pkt = vec![0u8; 28];
        pkt[0] = 0x45;
        let total_len = (pkt.len() as u16).to_be_bytes();
        pkt[2..4].copy_from_slice(&total_len);
        pkt[9] = proto;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        if matches!(proto, 6 | 17) {
            pkt[22..24].copy_from_slice(&dport.to_be_bytes());
        }
        pkt
    }

    fn ipv6_pkt(proto: u8, src: Ipv6Addr, dst: Ipv6Addr, dport: u16) -> Vec<u8> {
        let mut pkt = vec![0u8; 48];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&8u16.to_be_bytes());
        pkt[6] = proto;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        if matches!(proto, 6 | 17) {
            pkt[42..44].copy_from_slice(&dport.to_be_bytes());
        }
        pkt
    }

    #[test]
    fn ipv4_defers_tcp_udp_reject_and_virtual_egress_when_uid_rules_exist() {
        let pub_dst = Ipv4Addr::new(93, 184, 216, 34);
        let net_dst = Ipv4Addr::new(1, 1, 1, 1);
        let src = Ipv4Addr::new(100, 64, 99, 2);

        let r_with_uid = make_router(vec![
            RuleItem::from_config("ip-cidr", Some("93.184.216.34/32"), "REJECT").unwrap(),
            RuleItem::from_config("ip-cidr", Some("1.1.1.1/32"), "net:home").unwrap(),
            RuleItem::from_config("uid", Some("65534"), "BYPASS").unwrap(),
        ]);
        // TCP / UDP hit REJECT or net:home -> deferred to ProxyStack for UID evaluation
        assert!(matches!(
            r_with_uid.classify_packet(&ipv4_pkt(6, src, pub_dst, 443)),
            Some(PacketRouteTarget::ProxyStack)
        ));
        assert!(matches!(
            r_with_uid.classify_packet(&ipv4_pkt(17, src, pub_dst, 443)),
            Some(PacketRouteTarget::ProxyStack)
        ));
        assert!(matches!(
            r_with_uid.classify_packet(&ipv4_pkt(6, src, net_dst, 443)),
            Some(PacketRouteTarget::ProxyStack)
        ));
        assert!(matches!(
            r_with_uid.classify_packet(&ipv4_pkt(17, src, net_dst, 443)),
            Some(PacketRouteTarget::ProxyStack)
        ));
        // ICMP still fast-path dropped
        assert!(matches!(
            r_with_uid.classify_packet(&ipv4_pkt(1, src, pub_dst, 0)),
            Some(PacketRouteTarget::Drop)
        ));
        // Unknown CGNAT IP without matching binding returns None
        assert!(
            r_with_uid
                .classify_packet(&ipv4_pkt(6, src, Ipv4Addr::new(100, 64, 5, 1), 443))
                .is_none()
        );

        let r_without_uid = make_router(vec![
            RuleItem::from_config("ip-cidr", Some("93.184.216.34/32"), "REJECT").unwrap(),
            RuleItem::from_config("ip-cidr", Some("1.1.1.1/32"), "net:home").unwrap(),
        ]);
        // Without UID rules, fast-path Drop and VirtualEgress stay unchanged
        assert!(matches!(
            r_without_uid.classify_packet(&ipv4_pkt(6, src, pub_dst, 443)),
            Some(PacketRouteTarget::Drop)
        ));
        assert!(matches!(
            r_without_uid.classify_packet(&ipv4_pkt(17, src, pub_dst, 443)),
            Some(PacketRouteTarget::Drop)
        ));
        assert!(matches!(
            r_without_uid.classify_packet(&ipv4_pkt(6, src, net_dst, 443)),
            Some(PacketRouteTarget::VirtualEgress(_))
        ));
    }

    #[test]
    fn ipv6_defers_tcp_udp_reject_when_uid_rules_exist() {
        let src: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let dst: Ipv6Addr = "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap();

        let r_with_uid = make_router(vec![
            RuleItem::from_config("ip-cidr6", Some("2606:2800:220:1::/64"), "REJECT").unwrap(),
            RuleItem::from_config("uid", Some("65534"), "BYPASS").unwrap(),
        ]);
        assert!(matches!(
            r_with_uid.classify_packet(&ipv6_pkt(6, src, dst, 443)),
            Some(PacketRouteTarget::ProxyStack)
        ));
        assert!(matches!(
            r_with_uid.classify_packet(&ipv6_pkt(17, src, dst, 443)),
            Some(PacketRouteTarget::ProxyStack)
        ));
        // ICMPv6 still fast-path dropped
        assert!(matches!(
            r_with_uid.classify_packet(&ipv6_pkt(58, src, dst, 0)),
            Some(PacketRouteTarget::Drop)
        ));

        let r_without_uid = make_router(vec![
            RuleItem::from_config("ip-cidr6", Some("2606:2800:220:1::/64"), "REJECT").unwrap(),
        ]);
        assert!(matches!(
            r_without_uid.classify_packet(&ipv6_pkt(6, src, dst, 443)),
            Some(PacketRouteTarget::Drop)
        ));
        assert!(matches!(
            r_without_uid.classify_packet(&ipv6_pkt(17, src, dst, 443)),
            Some(PacketRouteTarget::Drop)
        ));
    }
}
