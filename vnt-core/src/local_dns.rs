use crate::context::SharedNetworkAddr;
use crate::identity::{NetworkId, sanitize_dns_label};
use crate::nat::SubnetMappingTable;
use crate::protocol::client_message::DnsForwardPacket;
use crate::protocol::ip_packet_protocol::{HEAD_LENGTH, MsgType, NetPacket};
use crate::protocol::transmission::TransmissionBytes;
use crate::tunnel_core::outbound::BasicOutbound;
use crate::tunnel_core::p2p::inbound::P2pDnsBridge;
use crate::tunnel_core::p2p::node_info::NodeInfoMap;
use anyhow::Context;
use dns_parser::{Packet, QueryType, RData};
use parking_lot::{Mutex, RwLock};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket as StdUdpSocket};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;

const DNS_TTL_SECS: u32 = 5;
const REMOTE_DNS_TIMEOUT: Duration = Duration::from_millis(2500);

#[derive(Clone)]
pub(crate) struct DnsNetworkEntry {
    pub root_pub: NetworkId,
    pub network_alias: String,
    pub local_device_name: String,
    pub network: SharedNetworkAddr,
    pub node_info_map: NodeInfoMap,
    pub consumer_mapping: SubnetMappingTable,
    pub lan_hosts: HashMap<String, Ipv4Addr>,
    pub private_dns_suffixes: Vec<String>,
}

#[derive(Clone)]
pub(crate) struct NetworkDnsBridge {
    network: SharedNetworkAddr,
    basic_outbound: BasicOutbound,
    pending: Arc<RwLock<HashMap<u64, oneshot::Sender<Vec<u8>>>>>,
    next_id: Arc<Mutex<u64>>,
}

impl NetworkDnsBridge {
    pub fn new(network: SharedNetworkAddr, basic_outbound: BasicOutbound) -> Self {
        Self {
            network,
            basic_outbound,
            pending: Arc::new(RwLock::new(HashMap::new())),
            next_id: Arc::new(Mutex::new(1)),
        }
    }

    pub async fn forward_query(
        &self,
        peer_ip: Ipv4Addr,
        wire_query: Vec<u8>,
    ) -> anyhow::Result<Vec<u8>> {
        let Some(net) = self.network.get() else {
            anyhow::bail!("network address not active");
        };
        let request_id = {
            let mut id = self.next_id.lock();
            let current = *id;
            *id = id.wrapping_add(1);
            current
        };
        let (tx, rx) = oneshot::channel();
        self.pending.write().insert(request_id, tx);

        let payload = DnsForwardPacket {
            request_id,
            wire_bytes: wire_query,
        }
        .encode_query();
        let mut packet = NetPacket::new(TransmissionBytes::zeroed_size(
            HEAD_LENGTH + payload.len(),
            self.basic_outbound.encrypt_reserve(),
        ))?;
        packet.set_msg_type(MsgType::DnsQuery);
        packet.set_ttl(15);
        packet.set_src_id(net.ip.into());
        packet.set_dest_id(peer_ip.into());
        packet.set_payload(&payload)?;
        if let Err(err) = self
            .basic_outbound
            .send_encrypted_packet(net, peer_ip, packet)
            .await
        {
            self.pending.write().remove(&request_id);
            return Err(err);
        }

        match tokio::time::timeout(REMOTE_DNS_TIMEOUT, rx).await {
            Ok(Ok(bytes)) => Ok(bytes),
            _ => {
                self.pending.write().remove(&request_id);
                anyhow::bail!("remote DNS query to {peer_ip} timed out");
            }
        }
    }
}

impl P2pDnsBridge for NetworkDnsBridge {
    fn on_dns_query(&self, src_ip: Ipv4Addr, payload: Vec<u8>) {
        let Ok(req) = DnsForwardPacket::decode_query(&payload) else {
            return;
        };
        let Some(net) = self.network.get() else {
            return;
        };
        let outbound = self.basic_outbound.clone();
        tokio::spawn(async move {
            let wire_response = match forward_to_system_resolver(&req.wire_bytes).await {
                Ok(resp) => resp,
                Err(_) => build_rcode_from_raw_query(&req.wire_bytes, 2).unwrap_or_default(),
            };
            if wire_response.is_empty() {
                return;
            }
            let body = DnsForwardPacket {
                request_id: req.request_id,
                wire_bytes: wire_response,
            }
            .encode_response();
            let Ok(mut pkt) = NetPacket::new(TransmissionBytes::zeroed_size(
                HEAD_LENGTH + body.len(),
                outbound.encrypt_reserve(),
            )) else {
                return;
            };
            pkt.set_msg_type(MsgType::DnsResponse);
            pkt.set_ttl(15);
            pkt.set_src_id(net.ip.into());
            pkt.set_dest_id(src_ip.into());
            if pkt.set_payload(&body).is_ok() {
                let _ = outbound.send_encrypted_packet(net, src_ip, pkt).await;
            }
        });
    }

    fn on_dns_response(&self, _src_ip: Ipv4Addr, payload: Vec<u8>) {
        let Ok(resp) = DnsForwardPacket::decode_response(&payload) else {
            return;
        };
        if let Some(tx) = self.pending.write().remove(&resp.request_id) {
            let _ = tx.send(resp.wire_bytes);
        }
    }
}

#[derive(Clone, Default)]
pub(crate) struct LocalDnsResolver {
    networks: Arc<RwLock<HashMap<NetworkId, DnsNetworkEntry>>>,
    bridges: Arc<RwLock<HashMap<NetworkId, Arc<NetworkDnsBridge>>>>,
    unified: Arc<RwLock<Option<crate::dns::SharedUnifiedDns>>>,
}

impl LocalDnsResolver {
    pub fn set_unified_dns(&self, engine: Option<crate::dns::SharedUnifiedDns>) {
        *self.unified.write() = engine;
    }

    pub fn upsert_network(&self, entry: DnsNetworkEntry, bridge: Arc<NetworkDnsBridge>) {
        let id = entry.root_pub;
        self.networks.write().insert(id, entry);
        self.bridges.write().insert(id, bridge);
    }

    pub fn update_network_metadata(
        &self,
        id: &NetworkId,
        network_alias: String,
        local_device_name: String,
        lan_hosts: HashMap<String, Ipv4Addr>,
        private_dns_suffixes: Vec<String>,
    ) {
        if let Some(entry) = self.networks.write().get_mut(id) {
            entry.network_alias = network_alias;
            entry.local_device_name = local_device_name;
            entry.lan_hosts = lan_hosts;
            entry.private_dns_suffixes = private_dns_suffixes;
        }
    }

    pub fn remove_network(&self, id: &NetworkId) {
        self.networks.write().remove(id);
        self.bridges.write().remove(id);
    }

    /// 供 `-t / --target <NODE>` 跨网寻址使用：支持 `<device>`、`<device>.vnt` 或 `<device>.<net>.vnt`，
    /// 多网络同名节点返回歧义错误并提示全限定名。
    pub fn resolve_node_control_ip(&self, target: &str) -> anyhow::Result<IpAddr> {
        let trimmed = target.trim().trim_end_matches('.');
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return Ok(ip);
        }
        let lower = trimmed.to_ascii_lowercase();
        let prefix = lower.strip_suffix(".vnt").unwrap_or(&lower);
        let labels: Vec<&str> = prefix.split('.').filter(|s| !s.is_empty()).collect();
        let networks = self.networks.read();
        let mut matches: Vec<(String, IpAddr)> = Vec::new();
        match labels.as_slice() {
            [device_label] => {
                for entry in networks.values() {
                    if let Some((v4, v6)) = lookup_host_in_network(entry, device_label)
                        && let Some(ip) = v4.map(IpAddr::V4).or_else(|| v6.map(IpAddr::V6))
                    {
                        matches.push((entry.network_alias.clone(), ip));
                    }
                }
                if matches.len() > 1 {
                    let choices: Vec<String> = matches
                        .iter()
                        .map(|(net, _)| format!("{device_label}.{}.vnt", sanitize_dns_label(net)))
                        .collect();
                    anyhow::bail!(
                        "目标 '{target}' 在多个虚拟网络中重名，请改用全限定名: {}",
                        choices.join(" / ")
                    );
                }
            }
            [device_label, net_label] => {
                for entry in networks.values() {
                    if sanitize_dns_label(&entry.network_alias) == *net_label
                        && let Some((v4, v6)) = lookup_host_in_network(entry, device_label)
                        && let Some(ip) = v4.map(IpAddr::V4).or_else(|| v6.map(IpAddr::V6))
                    {
                        matches.push((entry.network_alias.clone(), ip));
                    }
                }
            }
            _ => {}
        }
        matches
            .into_iter()
            .map(|(_, ip)| ip)
            .next()
            .ok_or_else(|| anyhow::anyhow!("未在本地活跃虚拟网络中找到节点 '{target}'"))
    }

    pub async fn resolve_wire_query(&self, raw: &[u8]) -> Option<Vec<u8>> {
        let Ok(packet) = Packet::parse(raw) else {
            if let Some((_id, qname, _)) = crate::dns::parse_wire_question(raw)
                && (qname == "vnt" || qname.ends_with(".vnt"))
            {
                return build_rcode_from_raw_query(raw, 0);
            }
            let unified_opt = self.unified.read().clone();
            if let Some(unified) = unified_opt {
                return unified.resolve_non_local(raw).await;
            }
            return None;
        };
        let question = packet.questions.first()?;
        let qname = question
            .qname
            .to_string()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let qtype = question.qtype;
        let id = packet.header.id;

        if qname == "vnt" || qname.ends_with(".vnt") {
            return Some(self.resolve_vnt_domain(id, raw, &qname, qtype));
        }

        // 检查各虚拟网络声明的私有域名后缀（如 *.lan），命中则转给具备 REMOTE_DNS 能力的对端
        let matching_remote: Option<(Vec<Ipv4Addr>, Arc<NetworkDnsBridge>)> = {
            let networks = self.networks.read();
            let bridges = self.bridges.read();
            networks.values().find_map(|entry| {
                let suffix_matched = entry.private_dns_suffixes.iter().any(|suffix| {
                    let s = suffix.trim().trim_start_matches('.').to_ascii_lowercase();
                    !s.is_empty() && (qname == s || qname.ends_with(&format!(".{s}")))
                });
                if !suffix_matched {
                    return None;
                }
                let peers = entry.node_info_map.remote_dns_peers();
                let bridge = bridges.get(&entry.root_pub)?.clone();
                Some((peers, bridge))
            })
        };

        if let Some((peers, bridge)) = matching_remote {
            for peer in peers {
                if let Ok(mut response) = bridge.forward_query(peer, raw.to_vec()).await
                    && response.len() >= 2
                {
                    response[0..2].copy_from_slice(&id.to_be_bytes());
                    return Some(response);
                }
            }
            return build_rcode_from_raw_query(raw, 2); // SERVFAIL
        }

        // 若已挂接阶段 3 三层统一 DNS 引擎，则非 .vnt / 非私有后缀转交 Layer 2/3；否则按 Stage 2 保守返回 REFUSED
        let unified_opt = self.unified.read().clone();
        if let Some(unified) = unified_opt {
            return unified.resolve_non_local(raw).await;
        }
        build_rcode_from_raw_query(raw, 5)
    }

    fn resolve_vnt_domain(
        &self,
        id: u16,
        raw_query: &[u8],
        qname: &str,
        qtype: QueryType,
    ) -> Vec<u8> {
        let stripped = qname.strip_suffix(".vnt").unwrap_or("");
        if stripped.is_empty() {
            return build_rcode_from_raw_query(raw_query, 3).unwrap_or_default();
        }
        let labels: Vec<&str> = stripped.split('.').collect();
        let networks = self.networks.read();
        let mut matches: Vec<(Option<Ipv4Addr>, Option<Ipv6Addr>)> = Vec::new();

        match labels.as_slice() {
            [device_label] => {
                // 短域名 <device>.vnt：仅当全活跃网络中唯一命中时直答，跨网同名要求 <device>.<network_alias>.vnt 消歧
                for entry in networks.values() {
                    if let Some(res) = lookup_host_in_network(entry, device_label) {
                        matches.push(res);
                    }
                }
                if matches.len() != 1 {
                    return build_rcode_from_raw_query(raw_query, 3).unwrap_or_default();
                }
            }
            [device_label, net_label] => {
                for entry in networks.values() {
                    let alias = sanitize_dns_label(&entry.network_alias);
                    if alias == *net_label
                        && let Some(res) = lookup_host_in_network(entry, device_label)
                    {
                        matches.push(res);
                    }
                }
                if matches.is_empty() {
                    return build_rcode_from_raw_query(raw_query, 3).unwrap_or_default();
                }
            }
            [host_label, _device_or_lan, net_label] => {
                for entry in networks.values() {
                    let alias = sanitize_dns_label(&entry.network_alias);
                    if alias == *net_label
                        && let Some(res) = lookup_host_in_network(entry, host_label)
                    {
                        matches.push(res);
                    }
                }
                if matches.is_empty() {
                    return build_rcode_from_raw_query(raw_query, 3).unwrap_or_default();
                }
            }
            _ => {
                return build_rcode_from_raw_query(raw_query, 3).unwrap_or_default();
            }
        }

        let (v4, v6) = matches[0];
        match qtype {
            QueryType::A => {
                if let Some(ip4) = v4 {
                    build_ip_response(id, raw_query, Some(ip4), None).unwrap_or_default()
                } else {
                    build_rcode_from_raw_query(raw_query, 0).unwrap_or_default()
                }
            }
            QueryType::AAAA => {
                if let Some(ip6) = v6 {
                    build_ip_response(id, raw_query, None, Some(ip6)).unwrap_or_default()
                } else {
                    build_rcode_from_raw_query(raw_query, 0).unwrap_or_default()
                }
            }
            QueryType::All => build_ip_response(id, raw_query, v4, v6).unwrap_or_default(),
            _ => build_rcode_from_raw_query(raw_query, 0).unwrap_or_default(),
        }
    }
}

fn lookup_host_in_network(
    entry: &DnsNetworkEntry,
    label: &str,
) -> Option<(Option<Ipv4Addr>, Option<Ipv6Addr>)> {
    let target = sanitize_dns_label(label);
    if target.is_empty() {
        return None;
    }
    // 1. 本机自身节点名
    if sanitize_dns_label(&entry.local_device_name) == target
        && let Some(net) = entry.network.get()
    {
        return Some((Some(net.ip), net.ipv6));
    }
    // 2. 网络内已发现对等端节点
    for node in entry.node_info_map.list() {
        if sanitize_dns_label(&node.name) == target {
            return Some((Some(node.ip), node.ipv6));
        }
    }
    // 3. 配置的物理内网主机别名 -> 若该段启用了本机冲突映射，自动转换为 100.124.x.y！
    for (host, actual_ip) in &entry.lan_hosts {
        if sanitize_dns_label(host) == target {
            let effective_ip = entry
                .consumer_mapping
                .reverse(*actual_ip)
                .unwrap_or(*actual_ip);
            return Some((Some(effective_ip), None));
        }
    }
    None
}

pub(crate) async fn run_local_dns_server(
    listen_addr: SocketAddr,
    resolver: LocalDnsResolver,
) -> anyhow::Result<()> {
    let socket =
        Arc::new(UdpSocket::bind(listen_addr).await.with_context(|| {
            format!("failed to bind local *.vnt DNS listener at {listen_addr}")
        })?);
    log::info!("local *.vnt DNS listener bound at {listen_addr}");
    let mut buf = vec![0u8; 2048];
    loop {
        let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
            break;
        };
        let query = buf[..len].to_vec();
        let resolver = resolver.clone();
        let socket = socket.clone();
        tokio::spawn(async move {
            if let Some(reply) = resolver.resolve_wire_query(&query).await {
                let _ = socket.send_to(&reply, peer).await;
            }
        });
    }
    Ok(())
}

async fn forward_to_system_resolver(wire_query: &[u8]) -> anyhow::Result<Vec<u8>> {
    let upstreams = read_system_nameservers();
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    for upstream in upstreams {
        if sock.send_to(wire_query, upstream).await.is_err() {
            continue;
        }
        let mut resp = vec![0u8; 2048];
        if let Ok(Ok((len, _))) =
            tokio::time::timeout(Duration::from_millis(1500), sock.recv_from(&mut resp)).await
        {
            resp.truncate(len);
            return Ok(resp);
        }
    }
    anyhow::bail!("all upstream resolvers failed")
}

fn read_system_nameservers() -> Vec<SocketAddr> {
    let mut servers = Vec::new();
    if let Ok(content) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in content.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("nameserver") {
                let ip_str = rest.split_whitespace().next().unwrap_or("");
                if let Ok(ip) = ip_str.parse::<std::net::IpAddr>()
                    && !ip.is_loopback()
                {
                    servers.push(SocketAddr::new(ip, 53));
                }
            }
        }
    }
    if servers.is_empty() {
        let _ = StdUdpSocket::bind("127.0.0.1:0");
        servers.push(SocketAddr::new(
            std::net::IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)),
            53,
        ));
        servers.push(SocketAddr::new(
            std::net::IpAddr::V4(Ipv4Addr::new(119, 29, 29, 29)),
            53,
        ));
    }
    servers
}

fn question_end_offset(raw: &[u8]) -> Option<usize> {
    if raw.len() < 12 {
        return None;
    }
    let mut idx = 12;
    while idx < raw.len() {
        let len = raw[idx];
        if len == 0 {
            idx += 1;
            break;
        }
        if (len & 0xc0) == 0xc0 {
            idx += 2;
            break;
        }
        idx = idx.checked_add(1 + usize::from(len))?;
    }
    idx = idx.checked_add(4)?;
    (idx <= raw.len()).then_some(idx)
}

fn build_rcode_from_raw_query(raw: &[u8], rcode: u8) -> Option<Vec<u8>> {
    let qend = question_end_offset(raw)?;
    let mut out = Vec::with_capacity(qend);
    out.extend_from_slice(&raw[..qend]);
    let rd = raw[2] & 0x01;
    out[2] = 0x84 | rd; // QR=1, AA=1, copy RD
    out[3] = 0x80 | (rcode & 0x0F); // RA=1, Z=0, RCODE
    out[4..6].copy_from_slice(&1u16.to_be_bytes());
    out[6..12].fill(0);
    Some(out)
}

fn build_ip_response(
    id: u16,
    raw: &[u8],
    v4: Option<Ipv4Addr>,
    v6: Option<Ipv6Addr>,
) -> Option<Vec<u8>> {
    let qend = question_end_offset(raw)?;
    let ancount = u16::from(v4.is_some()) + u16::from(v6.is_some());
    let mut out = Vec::with_capacity(qend + usize::from(ancount) * 28);
    out.extend_from_slice(&raw[..qend]);
    out[0..2].copy_from_slice(&id.to_be_bytes());
    let rd = raw[2] & 0x01;
    out[2] = 0x84 | rd;
    out[3] = 0x80; // NOERROR
    out[4..6].copy_from_slice(&1u16.to_be_bytes());
    out[6..8].copy_from_slice(&ancount.to_be_bytes());
    out[8..12].fill(0);

    if let Some(ip4) = v4 {
        out.extend_from_slice(&[0xC0, 0x0C]); // Name pointer to QNAME at offset 12
        out.extend_from_slice(&1u16.to_be_bytes()); // Type A
        out.extend_from_slice(&1u16.to_be_bytes()); // Class IN
        out.extend_from_slice(&DNS_TTL_SECS.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&ip4.octets());
    }
    if let Some(ip6) = v6 {
        out.extend_from_slice(&[0xC0, 0x0C]);
        out.extend_from_slice(&28u16.to_be_bytes()); // Type AAAA
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&DNS_TTL_SECS.to_be_bytes());
        out.extend_from_slice(&16u16.to_be_bytes());
        out.extend_from_slice(&ip6.octets());
    }
    let _ = RData::A;
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capabilities::CapabilitySet;
    use crate::crypto::PacketCrypto;
    use crate::identity::{NodeKeypair, NodePublicId};
    use crate::nat::subnet_mapping::SubnetMappingTable;
    use crate::nat::{AllowSubnetExternalRoute, SubnetExternalRoute, SubnetMapping};
    use crate::runtime_config::RuntimePolicyStore;
    use crate::tunnel_core::p2p::node_info::NodeInfo;

    fn build_dns_query(name: &str, qtype: u16) -> Vec<u8> {
        let mut buf = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            buf.push(label.len() as u8);
            buf.extend_from_slice(label.as_bytes());
        }
        buf.push(0);
        buf.extend_from_slice(&qtype.to_be_bytes());
        buf.extend_from_slice(&1u16.to_be_bytes());
        buf
    }

    #[tokio::test]
    async fn resolves_vnt_domains_with_disambiguation_conflict_nat_and_nxdomain() {
        let resolver = LocalDnsResolver::default();
        let root_a = NetworkId([0xaa; 32]);
        let root_b = NetworkId([0xbb; 32]);

        let make_entry = |root_pub: NetworkId,
                          alias: &str,
                          self_ip: Ipv4Addr,
                          nas_ip: Ipv4Addr,
                          mapped: Option<SubnetMapping>| {
            let shared_net = SharedNetworkAddr::default();
            let v6: Ipv6Addr = if alias == "home" {
                "fd11::2".parse().unwrap()
            } else {
                "fd22::2".parse().unwrap()
            };
            shared_net.set(crate::context::NetworkAddr {
                gateway: None,
                broadcast: Ipv4Addr::new(100, 64, 1, 255),
                ip: self_ip,
                prefix_len: 24,
                ipv6: Some(v6),
                ipv6_prefix_len: 64,
            });
            let node_map = NodeInfoMap::default();
            node_map.upsert(NodeInfo {
                ip: nas_ip,
                ipv6: Some(if alias == "home" {
                    "fd11::10".parse().unwrap()
                } else {
                    "fd22::10".parse().unwrap()
                }),
                node_pub: NodePublicId([5; 32]),
                name: "nas".to_string(),
                version: "0.1.0".to_string(),
                offered_caps: CapabilitySet::DEFAULT_OFFER,
                effective_caps: CapabilitySet::DEFAULT_OFFER,
                advertised_subnets: vec![],
                seq: 1,
            });
            let consumer_mapping = SubnetMappingTable::new(mapped.into_iter().collect());
            let mut lan_hosts = HashMap::new();
            lan_hosts.insert("printer".to_string(), Ipv4Addr::new(192, 168, 1, 50));

            let crypto = PacketCrypto::new_from_str(None).unwrap();
            let policy = RuntimePolicyStore::new(
                crate::runtime_config::RuntimePolicy::from_config_with_handles(
                    &crate::context::config::Config::default(),
                    #[cfg(feature = "fec")]
                    None,
                    consumer_mapping.clone(),
                    AllowSubnetExternalRoute::new(vec![]),
                    AllowSubnetExternalRoute::new(vec![]),
                ),
            );
            let basic = BasicOutbound::new(None, crypto, policy);
            let bridge = Arc::new(NetworkDnsBridge::new(shared_net.clone(), basic.clone()));
            let entry = DnsNetworkEntry {
                root_pub,
                network_alias: alias.to_string(),
                local_device_name: "laptop".to_string(),
                network: shared_net,
                node_info_map: node_map,
                consumer_mapping,
                lan_hosts,
                private_dns_suffixes: vec![],
            };
            let _ = NodeKeypair::generate();
            let _ = SubnetExternalRoute::default();
            (entry, bridge)
        };

        let (entry_a, bridge_a) = make_entry(
            root_a,
            "home",
            Ipv4Addr::new(100, 64, 1, 2),
            Ipv4Addr::new(100, 64, 1, 10),
            Some("100.124.5.0/24,192.168.1.0/24".parse().unwrap()),
        );
        let (entry_b, bridge_b) = make_entry(
            root_b,
            "office",
            Ipv4Addr::new(100, 64, 2, 2),
            Ipv4Addr::new(100, 64, 2, 20),
            None,
        );
        resolver.upsert_network(entry_a, bridge_a);
        resolver.upsert_network(entry_b, bridge_b);

        // 同名设备短域名 nas.vnt 跨两网歧义 -> 返回 NXDOMAIN 强制消歧
        let ambig = resolver
            .resolve_wire_query(&build_dns_query("nas.vnt", 1))
            .await
            .unwrap();
        assert_eq!(
            Packet::parse(&ambig).unwrap().header.response_code,
            dns_parser::ResponseCode::NameError
        );

        // 消歧全限定名 nas.home.vnt -> A=100.64.1.10, AAAA=fd11::10
        let home_a = resolver
            .resolve_wire_query(&build_dns_query("nas.home.vnt", 1))
            .await
            .unwrap();
        let parsed = Packet::parse(&home_a).unwrap();
        assert_eq!(parsed.answers.len(), 1);
        assert!(
            matches!(parsed.answers[0].data, RData::A(dns_parser::rdata::A(ip)) if ip == Ipv4Addr::new(100, 64, 1, 10))
        );

        let home_aaaa = resolver
            .resolve_wire_query(&build_dns_query("nas.home.vnt", 28))
            .await
            .unwrap();
        let parsed_v6 = Packet::parse(&home_aaaa).unwrap();
        assert!(
            matches!(parsed_v6.answers[0].data, RData::AAAA(dns_parser::rdata::Aaaa(ip)) if ip == "fd11::10".parse::<Ipv6Addr>().unwrap())
        );

        // 冲突映射宿主机别名 printer.lan.home.vnt -> 自动替换 192.168.1.50 为 100.124.5.50
        let mapped_q = resolver
            .resolve_wire_query(&build_dns_query("printer.lan.home.vnt", 1))
            .await
            .unwrap();
        let parsed_mapped = Packet::parse(&mapped_q).unwrap();
        assert!(
            matches!(parsed_mapped.answers[0].data, RData::A(dns_parser::rdata::A(ip)) if ip == Ipv4Addr::new(100, 124, 5, 50))
        );

        // 未知 .vnt 返回 NXDOMAIN（永不出公网）
        let unknown = resolver
            .resolve_wire_query(&build_dns_query("doesnotexist.vnt", 1))
            .await
            .unwrap();
        assert_eq!(
            Packet::parse(&unknown).unwrap().header.response_code,
            dns_parser::ResponseCode::NameError
        );

        // 公网域名返回 REFUSED
        let public = resolver
            .resolve_wire_query(&build_dns_query("example.com", 1))
            .await
            .unwrap();
        assert_eq!(
            Packet::parse(&public).unwrap().header.response_code,
            dns_parser::ResponseCode::Refused
        );
    }
}
