use crate::capabilities::CapabilitySet;
use crate::context::config::allow_punch;
use crate::context::nat::PunchBackoff;
use crate::context::{NetworkAddr, NetworkRoute, PacketLossStats, PeerInfoMap};
use crate::crypto::PacketCrypto;
use crate::enhanced_tunnel::inbound::EnhancedInbound;
#[cfg(feature = "fec")]
use crate::fec::FecDecoder;
use crate::governance::{GovernanceSnapshot, GovernanceState};
use crate::identity::NetworkId;
use crate::protocol::client_message::{
    LocalNodeIdentity, NETWORK_HASH_LEN, NodeAnnouncement, PeerHandshake, PunchInfo,
    SharedNodeIdentity, decode_governance_update, network_punch_hash, network_punch_hash_matches,
};
use crate::protocol::control_message::SelectiveBroadcast;
use crate::protocol::ip_packet_protocol::{HEAD_LENGTH, MsgType, NetPacket};
use crate::protocol::transmission::TransmissionBytes;
use crate::runtime_config::RuntimePolicyStore;
use crate::tunnel_core::outbound::BasicOutbound;
use crate::tunnel_core::p2p::node_info::{NodeInfo, NodeInfoMap};
use crate::tunnel_core::p2p::route_table::{Route, RouteTable};
use crate::tunnel_core::p2p::transport::punch::{NatPuncher, PunchInfoGetter};
use anyhow::bail;
use bytes::Buf;
use parking_lot::RwLock;
use prost::Message;
use rustp2p_core::endpoint::TunnelWriteHalf;
use rustp2p_core::route_table::RouteKey;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
const GOSSIP_TTL: u8 = 15;

pub(crate) trait P2pDnsBridge: Send + Sync {
    fn on_dns_query(&self, src_ip: Ipv4Addr, payload: Vec<u8>);
    fn on_dns_response(&self, src_ip: Ipv4Addr, payload: Vec<u8>);
}

#[derive(Clone, Copy)]
struct PacketContext {
    msg_type: MsgType,
    src_ip: Ipv4Addr,
    dest_ip: Ipv4Addr,
    max_ttl: u8,
    ttl: u8,
}

fn valid_punch_source(net: &NetworkAddr, source: Ipv4Addr) -> bool {
    !source.is_unspecified() && source != net.ip && net.network().contains(&source)
}

fn normalize_broadcast_targets(
    net: &NetworkAddr,
    source: Ipv4Addr,
    ips: Vec<u32>,
) -> Vec<Ipv4Addr> {
    let mut targets = ips
        .into_iter()
        .map(Ipv4Addr::from)
        .filter(|target| {
            *target != source
                && !target.is_unspecified()
                && !target.is_broadcast()
                && !target.is_multicast()
                && *target != net.network().network()
                && *target != net.broadcast
                && net.network().contains(target)
        })
        .collect::<Vec<_>>();
    targets.sort_unstable();
    targets.dedup();
    targets.truncate(255);
    targets
}

fn gossip_relay_targets(
    net: &NetworkAddr,
    source: Ipv4Addr,
    source_metric: u8,
    advertised: &[Ipv4Addr],
) -> Vec<Ipv4Addr> {
    if source_metric != 1 {
        return Vec::new();
    }
    let mut seen = HashSet::new();
    advertised
        .iter()
        .copied()
        .filter(|target| {
            *target != net.ip
                && *target != source
                && !target.is_unspecified()
                && !target.is_broadcast()
                && *target != net.broadcast
                && net.network().contains(target)
                && seen.insert(*target)
        })
        .collect()
}

fn learn_gossip_relay_routes(
    route_table: &RouteTable,
    net: &NetworkAddr,
    source: Ipv4Addr,
    source_metric: u8,
    route_key: RouteKey,
    advertised: &[Ipv4Addr],
) {
    let relay_metric = source_metric.saturating_add(1);
    for target in gossip_relay_targets(net, source, source_metric, advertised) {
        route_table.add_gossip_relay_route(target, Route::from_default_rt(route_key, relay_metric));
    }
}

fn build_direct_handshake_response(
    msg_type: MsgType,
    peer_ip: Ipv4Addr,
    encrypt_reserve: usize,
    signed_identity: LocalNodeIdentity,
    governance: GovernanceSnapshot,
    request_id: u64,
) -> anyhow::Result<NetPacket<TransmissionBytes>> {
    let local_ip = signed_identity.ip;
    let payload = PeerHandshake {
        identity: signed_identity,
        request_id,
        governance,
    }
    .encode();
    let mut packet = NetPacket::new(TransmissionBytes::zeroed_size(
        HEAD_LENGTH + payload.len(),
        encrypt_reserve,
    ))?;
    packet.set_msg_type(msg_type);
    packet.set_ttl(1);
    packet.set_src_id(local_ip.into());
    packet.set_dest_id(peer_ip.into());
    packet.set_payload(&payload)?;
    Ok(packet)
}

fn verify_peer_handshake(
    net: &NetworkAddr,
    source: Ipv4Addr,
    payload: &[u8],
    expected_root: NetworkId,
) -> anyhow::Result<PeerHandshake> {
    let handshake = PeerHandshake::from_slice(payload, expected_root)?;
    if handshake.identity.ip != source || !net.network().contains(&source) {
        bail!("peer identity does not match packet source or local network")
    }
    Ok(handshake)
}

fn validate_punch_payload(payload: &[u8], root_pub: NetworkId) -> anyhow::Result<()> {
    if payload.len() == NETWORK_HASH_LEN && network_punch_hash_matches(&root_pub.0, payload) {
        Ok(())
    } else if payload.len() == NETWORK_HASH_LEN {
        bail!("punch network hash mismatch")
    } else {
        bail!("invalid punch payload length: {}", payload.len())
    }
}

fn build_punch_response(
    local_ip: Ipv4Addr,
    peer_ip: Ipv4Addr,
    encrypt_reserve: usize,
    root_pub: NetworkId,
) -> anyhow::Result<NetPacket<TransmissionBytes>> {
    let payload = network_punch_hash(&root_pub.0);
    let mut packet = NetPacket::new(TransmissionBytes::zeroed_size(
        HEAD_LENGTH + payload.len(),
        encrypt_reserve,
    ))?;
    packet.set_msg_type(MsgType::PunchRes);
    packet.set_ttl(1);
    packet.set_src_id(local_ip.into());
    packet.set_dest_id(peer_ip.into());
    packet.set_payload(&payload)?;
    Ok(packet)
}

fn build_destination_unreachable(
    local_ip: Ipv4Addr,
    upstream_ip: Ipv4Addr,
    destination: Ipv4Addr,
    encrypt_reserve: usize,
) -> anyhow::Result<NetPacket<TransmissionBytes>> {
    let mut packet = NetPacket::new(TransmissionBytes::zeroed_size(
        HEAD_LENGTH + 4,
        encrypt_reserve,
    ))?;
    packet.set_msg_type(MsgType::DestinationUnreachable);
    packet.set_ttl(1);
    packet.set_src_id(local_ip.into());
    packet.set_dest_id(upstream_ip.into());
    packet.set_payload(&destination.octets())?;
    Ok(packet)
}

fn parse_destination_unreachable(net: &NetworkAddr, payload: &[u8]) -> Option<Ipv4Addr> {
    let octets: [u8; 4] = payload.try_into().ok()?;
    let destination = Ipv4Addr::from(octets);
    (destination != net.ip
        && !destination.is_unspecified()
        && !destination.is_broadcast()
        && destination != net.broadcast
        && net.network().contains(&destination))
    .then_some(destination)
}

pub(crate) struct P2pInboundConfig {
    pub network_route: NetworkRoute,
    pub route_table: RouteTable,
    pub node_info_map: NodeInfoMap,
    pub packet_loss_stats: PacketLossStats,
    pub packet_crypto: PacketCrypto,
    pub enhanced_inbound: EnhancedInbound,
    #[cfg(feature = "fec")]
    pub fec_decoder: FecDecoder,
    pub basic_outbound: BasicOutbound,
    pub punch_backoff: PunchBackoff,
    pub identity: SharedNodeIdentity,
    pub policy: RuntimePolicyStore,
    pub puncher: NatPuncher,
    pub punch_info_getter: PunchInfoGetter,
    pub peer_map: PeerInfoMap,
    pub governance: GovernanceState,
    pub consumer_trust: Arc<RwLock<CapabilitySet>>,
    pub subnet_sync_notify: Option<Arc<tokio::sync::Notify>>,
    pub dns_bridge: Option<Arc<dyn P2pDnsBridge>>,
}

#[derive(Clone)]
pub(crate) struct P2pInboundHandler {
    network_route: NetworkRoute,
    route_table: RouteTable,
    node_info_map: NodeInfoMap,
    packet_loss_stats: PacketLossStats,
    packet_crypto: PacketCrypto,
    enhanced_inbound: EnhancedInbound,
    #[cfg(feature = "fec")]
    fec_decoder: FecDecoder,
    basic_outbound: BasicOutbound,
    punch_backoff: PunchBackoff,
    identity: SharedNodeIdentity,
    policy: RuntimePolicyStore,
    puncher: NatPuncher,
    punch_info_getter: PunchInfoGetter,
    peer_map: PeerInfoMap,
    governance: GovernanceState,
    consumer_trust: Arc<RwLock<CapabilitySet>>,
    subnet_sync_notify: Option<Arc<tokio::sync::Notify>>,
    dns_bridge: Option<Arc<dyn P2pDnsBridge>>,
}

impl P2pInboundHandler {
    pub fn new(config: P2pInboundConfig) -> Self {
        Self {
            network_route: config.network_route,
            route_table: config.route_table,
            node_info_map: config.node_info_map,
            packet_loss_stats: config.packet_loss_stats,
            packet_crypto: config.packet_crypto,
            enhanced_inbound: config.enhanced_inbound,
            #[cfg(feature = "fec")]
            fec_decoder: config.fec_decoder,
            basic_outbound: config.basic_outbound,
            punch_backoff: config.punch_backoff,
            identity: config.identity,
            policy: config.policy,
            puncher: config.puncher,
            punch_info_getter: config.punch_info_getter,
            peer_map: config.peer_map,
            governance: config.governance,
            consumer_trust: config.consumer_trust,
            subnet_sync_notify: config.subnet_sync_notify,
            dns_bridge: config.dns_bridge,
        }
    }

    fn self_effective_caps(&self) -> CapabilitySet {
        let local = self.identity.get();
        let grant = self
            .governance
            .granted_capabilities(&local.keypair.public_id().0);
        CapabilitySet::effective(local.offered_caps, grant, CapabilitySet::ALL)
    }

    /// 严格 Fail-Closed 校验对等节点是否拥有已验签身份且未被吊销。
    fn authorized_peer(&self, peer_ip: &Ipv4Addr) -> Option<NodeInfo> {
        let info = self.node_info_map.get(peer_ip)?;
        if self.governance.is_revoked(&info.node_pub.0) {
            return None;
        }
        Some(info)
    }

    fn is_l3_mesh_authorized(&self, peer_ip: &Ipv4Addr) -> bool {
        self.self_effective_caps().contains(CapabilitySet::L3_MESH)
            && self
                .authorized_peer(peer_ip)
                .is_some_and(|n| n.effective_caps.contains(CapabilitySet::L3_MESH))
    }

    pub(crate) fn refresh_governance_enforcement(&self) {
        let trust = *self.consumer_trust.read();
        let outcome = self
            .node_info_map
            .refresh_effective_caps(&self.governance, trust);
        for revoked_ip in outcome.revoked_ips {
            let removed = self.route_table.remove_peer_routes(revoked_ip);
            self.packet_loss_stats.remove_batch(&removed);
        }
        // 兜底清理仍可能存在于 route_table 中但已在 governance 被吊销的节点路由
        let current_peers: Vec<Ipv4Addr> = self
            .route_table
            .route_table()
            .into_iter()
            .map(|(ip, _)| ip)
            .collect();
        for peer_ip in current_peers {
            let is_revoked = self
                .node_info_map
                .get(&peer_ip)
                .is_some_and(|n| self.governance.is_revoked(&n.node_pub.0));
            if is_revoked {
                let removed = self.route_table.remove_peer_routes(peer_ip);
                self.packet_loss_stats.remove_batch(&removed);
                self.node_info_map.remove(&peer_ip);
            }
        }
        let gov_snap = self.governance.snapshot();
        for rev in &gov_snap.revocations {
            if let Some(info) = self.node_info_map.remove_by_pub(&rev.revoked_node_pub.0) {
                let removed = self.route_table.remove_peer_routes(info.ip);
                self.packet_loss_stats.remove_batch(&removed);
            }
        }
        self.route_table
            .sync_disallowed_relays(self.node_info_map.disallowed_relay_ips());
        if outcome.changed {
            self.sync_gossip_subnets();
        }
    }
    fn network_contains(&self, ip: &Ipv4Addr) -> bool {
        self.network_route.network_contains(ip)
    }
    pub async fn next_handle(
        &self,
        buf: TransmissionBytes,
        route_key: RouteKey,
        tunnel: &TunnelWriteHalf,
    ) {
        if let Err(e) = self.next_handle_impl(buf, route_key, tunnel).await {
            log::warn!(
                "Error while handling P2pInboundHandler: {:?},route={route_key:?}",
                e
            );
        }
    }
    async fn next_handle_impl(
        &self,
        buf: TransmissionBytes,
        route_key: RouteKey,
        tunnel: &TunnelWriteHalf,
    ) -> anyhow::Result<()> {
        let mut net_packet = NetPacket::new(buf)?;
        let msg_type = net_packet.msg_type()?;
        let src_ip = Ipv4Addr::from(net_packet.src_id());
        let dest_ip = Ipv4Addr::from(net_packet.dest_id());
        if src_ip == dest_ip {
            return Ok(());
        }
        net_packet.decr_ttl();

        let max_ttl = net_packet.max_ttl();
        let ttl = net_packet.ttl();
        if max_ttl <= ttl {
            return Ok(());
        }
        let Some(net) = self.network_route.network.get() else {
            bail!("未找到自身IP")
        };
        if src_ip == net.ip {
            return Ok(());
        }
        if msg_type == MsgType::NodeAnnouncement || msg_type == MsgType::GovernanceUpdate {
            return self
                .process_graph_packet(&net, route_key, tunnel, net_packet)
                .await;
        }
        if net.ip != dest_ip
            && !dest_ip.is_broadcast()
            && !dest_ip.is_unspecified()
            && dest_ip != net.broadcast
        {
            // An unreachable notification is strictly one hop. A malformed or
            // stale notification addressed elsewhere must never recurse into
            // another unreachable notification.
            if msg_type == MsgType::DestinationUnreachable {
                return Ok(());
            }
            // 未开启 ANCHOR_RELAY 的普通节点禁止替他人中继转发业务数据包
            if !self
                .self_effective_caps()
                .contains(CapabilitySet::ANCHOR_RELAY)
            {
                return Ok(());
            }
            // 中继转发严格 Fail-Closed：发送方与入口直连跳必须具备有效未吊销身份
            if self.authorized_peer(&src_ip).is_none() {
                return Ok(());
            }
            if self
                .route_table
                .route_owner(&route_key)
                .is_some_and(|owner| self.authorized_peer(&owner).is_none())
            {
                return Ok(());
            }
            if matches!(msg_type, MsgType::Turn | MsgType::Quic)
                && (!self.is_l3_mesh_authorized(&src_ip) || !self.is_l3_mesh_authorized(&dest_ip))
            {
                return Ok(());
            }
            if self
                .node_info_map
                .get(&dest_ip)
                .is_some_and(|info| self.governance.is_revoked(&info.node_pub.0))
            {
                return Ok(());
            }
            // 帮忙转发数据包
            if ttl >= 1
                && self
                    .basic_outbound
                    .try_send_raw(net, dest_ip, net_packet, Some(&route_key))
                    .await?
            {
                return Ok(());
            }
            self.send_destination_unreachable(net, dest_ip, route_key, tunnel)
                .await?;
            return Ok(());
        }

        // FEC 外层只有认证、没有 AEAD 加密，必须先验证认证并恢复内层密文包。
        if net_packet.is_fec() {
            #[cfg(feature = "fec")]
            if let Some(packets) = self.fec_decoder.receive(net_packet)? {
                for pkt in packets {
                    self.process_inner_packet(&net, route_key, tunnel, pkt)
                        .await?;
                }
            }
            return Ok(());
        }

        self.process_inner_packet(&net, route_key, tunnel, net_packet)
            .await
    }

    async fn process_graph_packet(
        &self,
        net: &NetworkAddr,
        route_key: RouteKey,
        _tunnel: &TunnelWriteHalf,
        mut packet: NetPacket<TransmissionBytes>,
    ) -> anyhow::Result<()> {
        let encrypted = NetPacket::new(packet.source_buf().clone())?.into_bytes();
        let msg_type = packet.msg_type()?;
        let source = Ipv4Addr::from(packet.src_id());
        let seq = packet.seq();
        let metric = packet.max_ttl().saturating_sub(packet.ttl()).max(1);
        self.packet_crypto.decrypt_in_place(&mut packet)?;

        let root_pub = self.identity.root_pub();
        if msg_type == MsgType::GovernanceUpdate {
            let gov = decode_governance_update(packet.payload(), root_pub)?;
            let outcome = self.governance.merge_snapshot(gov)?;
            if outcome.updated {
                self.refresh_governance_enforcement();
            }
            if !self.basic_outbound.graph_first_seen(msg_type, source, seq) {
                return Ok(());
            }
            if packet.ttl() >= 1 {
                self.basic_outbound
                    .flood_direct_p2p(&encrypted, Some(&route_key));
            }
            return Ok(());
        }

        let announcement = NodeAnnouncement::from_slice(packet.payload(), source, root_pub)?;
        if !net.network().contains(&source) {
            bail!("invalid gossip node identity from {source}")
        }
        let gov_outcome = self.governance.merge_snapshot(announcement.governance)?;
        if gov_outcome.updated {
            self.refresh_governance_enforcement();
        }
        if self
            .governance
            .is_revoked(&announcement.identity.node_pub.0)
        {
            let removed = self.route_table.remove_peer_routes(source);
            self.packet_loss_stats.remove_batch(&removed);
            self.node_info_map.remove(&source);
            self.sync_gossip_subnets();
            return Ok(());
        }

        let grant = self
            .governance
            .granted_capabilities(&announcement.identity.node_pub.0);
        let trust = *self.consumer_trust.read();
        let effective_caps =
            CapabilitySet::effective(announcement.identity.offered_caps, grant, trust);
        let node = NodeInfo {
            ip: source,
            ipv6: announcement.identity.ipv6,
            node_pub: announcement.identity.node_pub,
            name: announcement.identity.name,
            version: announcement.identity.version,
            offered_caps: announcement.identity.offered_caps,
            effective_caps,
            advertised_subnets: announcement.identity.advertised_subnets,
            seq: announcement.identity.seq,
        };
        // Learning is deliberately done before deduplication: a duplicate
        // arriving on another edge is a useful backup next hop.
        let accepted = self
            .route_table
            .add_gossip_route(node.ip, Route::from_default_rt(route_key, metric));
        let identity_changed = accepted && self.node_info_map.upsert(node);
        self.route_table
            .sync_disallowed_relays(self.node_info_map.disallowed_relay_ips());
        if identity_changed {
            self.sync_gossip_subnets();
        }
        if effective_caps.contains(CapabilitySet::ANCHOR_RELAY) {
            learn_gossip_relay_routes(
                &self.route_table,
                net,
                source,
                metric,
                route_key,
                &announcement.direct_peer_ips,
            );
        }
        if !self.basic_outbound.graph_first_seen(msg_type, source, seq) {
            return Ok(());
        }

        if msg_type == MsgType::NodeAnnouncement && packet.ttl() >= 1 {
            self.basic_outbound
                .flood_direct_p2p(&encrypted, Some(&route_key));
        }
        Ok(())
    }

    /// 处理网络直接收到或由 FEC 恢复的内层包。普通包在进入 FEC 前已经完成
    /// AEAD 加密，需要在这里解密；QUIC payload 由 QUIC 自己负责解密。
    async fn process_inner_packet(
        &self,
        net: &crate::context::NetworkAddr,
        route_key: RouteKey,
        tunnel: &TunnelWriteHalf,
        mut net_packet: NetPacket<TransmissionBytes>,
    ) -> anyhow::Result<()> {
        if net_packet.msg_type()? != MsgType::Quic {
            self.packet_crypto.decrypt_in_place(&mut net_packet)?;
            let source = Ipv4Addr::from(net_packet.src_id());
            if let Some(next_hop) = self.route_table.route_owner(&route_key)
                && self.authorized_peer(&source).is_some()
                && self.authorized_peer(&next_hop).is_some()
            {
                self.route_table.clear_suppressed_path(source, next_hop);
            }
        }
        self.process_plain_packet(net, route_key, tunnel, net_packet)
            .await
    }

    /// 处理已经完成普通包解密/FEC 解码的原始 NetPacket。
    async fn process_plain_packet(
        &self,
        net: &crate::context::NetworkAddr,
        route_key: RouteKey,
        tunnel: &TunnelWriteHalf,
        net_packet: NetPacket<TransmissionBytes>,
    ) -> anyhow::Result<()> {
        let msg_type = net_packet.msg_type()?;
        let src_ip = Ipv4Addr::from(net_packet.src_id());
        let dest_ip = Ipv4Addr::from(net_packet.dest_id());

        if msg_type == MsgType::Quic {
            if !self.is_l3_mesh_authorized(&src_ip) {
                return Ok(());
            }
            return self
                .enhanced_inbound
                .inbound(net, msg_type, src_ip, net_packet)
                .await;
        }

        if msg_type == MsgType::DnsQuery {
            if self
                .self_effective_caps()
                .contains(CapabilitySet::REMOTE_DNS)
                && self.authorized_peer(&src_ip).is_some()
                && let Some(bridge) = &self.dns_bridge
            {
                bridge.on_dns_query(src_ip, net_packet.payload().to_vec());
            }
            return Ok(());
        }
        if msg_type == MsgType::DnsResponse {
            if self
                .authorized_peer(&src_ip)
                .is_some_and(|n| n.effective_caps.contains(CapabilitySet::REMOTE_DNS))
                && let Some(bridge) = &self.dns_bridge
            {
                bridge.on_dns_response(src_ip, net_packet.payload().to_vec());
            }
            return Ok(());
        }

        if msg_type == MsgType::TargetBroadcast {
            return self
                .process_target_broadcast(net, route_key, net_packet)
                .await;
        }

        let ctx = PacketContext {
            msg_type,
            src_ip,
            dest_ip,
            max_ttl: net_packet.max_ttl(),
            ttl: net_packet.ttl(),
        };
        let net_packet = self
            .policy
            .load()
            .packet_compression
            .decompress(net_packet)?;
        self.process_decompressed_packet(net, route_key, tunnel, net_packet, &ctx)
            .await
    }

    async fn process_decompressed_packet(
        &self,
        net: &crate::context::NetworkAddr,
        route_key: RouteKey,
        tunnel: &TunnelWriteHalf,
        net_packet: NetPacket<TransmissionBytes>,
        ctx: &PacketContext,
    ) -> anyhow::Result<()> {
        match ctx.msg_type {
            MsgType::Turn => {
                if !self.is_l3_mesh_authorized(&ctx.src_ip) {
                    return Ok(());
                }
                let allow_egress = self
                    .self_effective_caps()
                    .contains(CapabilitySet::PUBLIC_EGRESS)
                    && self.authorized_peer(&ctx.src_ip).is_some_and(|n| {
                        self.governance
                            .granted_capabilities(&n.node_pub.0)
                            .contains(CapabilitySet::PUBLIC_EGRESS)
                    });
                self.enhanced_inbound
                    .inbound_with_egress(net, ctx.msg_type, ctx.src_ip, net_packet, allow_egress)
                    .await?;
            }
            MsgType::Broadcast => {
                if self.is_l3_mesh_authorized(&ctx.src_ip)
                    && net.network().contains(&ctx.src_ip)
                    && ctx.src_ip != net.ip
                    && ctx.src_ip != net.network().network()
                    && ctx.src_ip != net.broadcast
                    && !ctx.src_ip.is_unspecified()
                    && !ctx.src_ip.is_broadcast()
                    && !ctx.src_ip.is_multicast()
                    && self
                        .basic_outbound
                        .broadcast_first_delivery(ctx.src_ip, net_packet.seq())
                {
                    self.enhanced_inbound
                        .inbound(net, ctx.msg_type, ctx.src_ip, net_packet)
                        .await?;
                }
            }
            MsgType::Ping => {
                // 严格 Fail-Closed：未知或已吊销节点严禁通过 Ping 探测重建路由或收到 Pong
                if self.authorized_peer(&ctx.src_ip).is_none() {
                    return Ok(());
                }
                let metric = ctx.max_ttl - ctx.ttl;
                self.route_table.add_probe_route(
                    ctx.src_ip,
                    Route::from_default_rt(route_key, metric),
                    true,
                );
                let mut packet = NetPacket::new(TransmissionBytes::zeroed_size(
                    HEAD_LENGTH + 8,
                    self.packet_crypto.encrypt_reserve(),
                ))?;
                packet.set_msg_type(MsgType::Pong);
                packet.set_ttl(metric);
                packet.set_src_id(ctx.dest_ip.into());
                packet.set_dest_id(ctx.src_ip.into());
                packet.set_payload(net_packet.payload())?;
                self.packet_crypto.encrypt_in_place(&mut packet)?;
                tunnel.send(packet.into_bytes().into_buffer()).await?;
            }
            MsgType::Pong => {
                if self.authorized_peer(&ctx.src_ip).is_none() {
                    return Ok(());
                }
                if net_packet.payload().len() >= 8 {
                    let metric = ctx.max_ttl - ctx.ttl;
                    let time = i64::from_be_bytes(net_packet.payload()[..8].try_into()?);
                    let now = crate::utils::time::now_ts_ms();
                    if now >= time {
                        // 记录接收并获取丢包率
                        let loss_rate_f64 = self
                            .packet_loss_stats
                            .record_received(ctx.src_ip, route_key);
                        // 转换为万分率
                        let loss_rate = (loss_rate_f64 * 10000.0).round() as u16;

                        self.route_table.add_probe_route(
                            ctx.src_ip,
                            Route::from_with_loss(route_key, metric, (now - time) as _, loss_rate),
                            false,
                        );
                    }
                }
            }
            MsgType::DestinationUnreachable => {
                if ctx.dest_ip != net.ip || self.authorized_peer(&ctx.src_ip).is_none() {
                    return Ok(());
                }
                let Some(next_hop) = self.route_table.route_owner(&route_key) else {
                    return Ok(());
                };
                if next_hop != ctx.src_ip {
                    return Ok(());
                }
                let Some(destination) = parse_destination_unreachable(net, net_packet.payload())
                else {
                    return Ok(());
                };
                self.route_table.suppress_path(destination, next_hop);
                log::debug!(
                    "temporarily suppress route to {destination} through direct peer {next_hop}"
                );
            }
            MsgType::PunchStart1 => {
                if !allow_punch(&self.policy.load().turn, &ctx.src_ip)
                    || self.authorized_peer(&ctx.src_ip).is_none()
                {
                    return Ok(());
                }
                let peer_info = PunchInfo::from_slice(net_packet.payload())?;
                if self
                    .peer_map
                    .update_nat_info(ctx.src_ip, peer_info.nat_info.clone())
                {
                    self.punch_backoff.cap(ctx.src_ip);
                }
                let Some(mut self_info) = (self.punch_info_getter)(ctx.src_ip) else {
                    return Ok(());
                };
                if let Some(effective) = self.puncher.punch(ctx.src_ip, peer_info)? {
                    self_info.punch_model = effective;
                    let payload = self_info.encode();
                    let mut response = NetPacket::new(TransmissionBytes::zeroed_size(
                        HEAD_LENGTH + payload.len(),
                        self.packet_crypto.encrypt_reserve(),
                    ))?;
                    response.set_msg_type(MsgType::PunchStart2);
                    response.set_ttl(GOSSIP_TTL);
                    response.set_src_id(net.ip.into());
                    response.set_dest_id(ctx.src_ip.into());
                    response.set_payload(&payload)?;
                    self.basic_outbound
                        .send_encrypted_packet(*net, ctx.src_ip, response)
                        .await?;
                }
            }
            MsgType::PunchStart2 => {
                if !allow_punch(&self.policy.load().turn, &ctx.src_ip)
                    || self.authorized_peer(&ctx.src_ip).is_none()
                {
                    return Ok(());
                }
                let peer_info = PunchInfo::from_slice(net_packet.payload())?;
                if self
                    .peer_map
                    .update_nat_info(ctx.src_ip, peer_info.nat_info.clone())
                {
                    self.punch_backoff.cap(ctx.src_ip);
                }
                self.puncher.punch_uncheck(ctx.src_ip, peer_info)?;
            }
            MsgType::PunchReq => {
                if !allow_punch(&self.policy.load().turn, &ctx.src_ip) {
                    log::debug!("ignore configured turn target PunchReq from {}", ctx.src_ip);
                    return Ok(());
                }
                if !valid_punch_source(net, ctx.src_ip)
                    || self.authorized_peer(&ctx.src_ip).is_none()
                {
                    log::debug!(
                        "ignore invalid or unauthorized PunchReq from {} via {route_key:?}",
                        ctx.src_ip
                    );
                    return Ok(());
                }
                if let IpAddr::V4(ip) = route_key.peer_addr().ip()
                    && self.network_contains(&ip)
                {
                    log::info!("===========loop PunchReq {route_key:?} {:?}", ctx.src_ip);
                    return Ok(());
                }
                log::info!(
                    "PunchReq 打洞成功 {}->{},route={route_key:?}",
                    ctx.src_ip,
                    ctx.dest_ip
                );
                let root_pub = self.identity.root_pub();
                if let Err(error) = validate_punch_payload(net_packet.payload(), root_pub) {
                    log::warn!("reject PunchReq from {}: {error}", ctx.src_ip);
                    return Ok(());
                }
                let first = self.route_table.add_owner_route(ctx.src_ip, route_key);
                if first {
                    self.punch_backoff.reset(ctx.src_ip);
                }
                let mut packet = build_punch_response(
                    net.ip,
                    ctx.src_ip,
                    self.packet_crypto.encrypt_reserve(),
                    root_pub,
                )?;

                self.packet_crypto.encrypt_in_place(&mut packet)?;
                tunnel.send(packet.into_bytes().into_buffer()).await?;
            }
            MsgType::PunchRes => {
                if !allow_punch(&self.policy.load().turn, &ctx.src_ip) {
                    log::debug!("ignore configured turn target PunchRes from {}", ctx.src_ip);
                    return Ok(());
                }
                if !valid_punch_source(net, ctx.src_ip)
                    || self.authorized_peer(&ctx.src_ip).is_none()
                {
                    log::debug!(
                        "ignore invalid or unauthorized PunchRes from {} via {route_key:?}",
                        ctx.src_ip
                    );
                    return Ok(());
                }
                if let IpAddr::V4(ip) = route_key.peer_addr().ip()
                    && self.network_contains(&ip)
                {
                    log::info!("===========loop PunchRes {route_key:?} {:?}", ctx.src_ip);
                    return Ok(());
                }
                log::info!(
                    "PunchRes 打洞成功 {}->{},route={route_key:?}",
                    ctx.src_ip,
                    ctx.dest_ip
                );
                let root_pub = self.identity.root_pub();
                if let Err(error) = validate_punch_payload(net_packet.payload(), root_pub) {
                    log::warn!("reject PunchRes from {}: {error}", ctx.src_ip);
                    return Ok(());
                }
                let first = self.route_table.add_owner_route(ctx.src_ip, route_key);
                if first {
                    self.punch_backoff.reset(ctx.src_ip);
                }
            }
            MsgType::DirectConnectReq => {
                if !valid_punch_source(net, ctx.src_ip) {
                    log::debug!(
                        "ignore invalid DirectConnectReq from {} via {route_key:?}",
                        ctx.src_ip
                    );
                    return Ok(());
                }
                let root_pub = self.identity.root_pub();
                let handshake =
                    match verify_peer_handshake(net, ctx.src_ip, net_packet.payload(), root_pub) {
                        Ok(hs) => hs,
                        Err(error) => {
                            log::warn!(
                                "reject DirectConnectReq identity from {}: {error}",
                                ctx.src_ip
                            );
                            return Ok(());
                        }
                    };
                let gov_outcome = self.governance.merge_snapshot(handshake.governance)?;
                if gov_outcome.updated {
                    self.refresh_governance_enforcement();
                }
                if self.governance.is_revoked(&handshake.identity.node_pub.0) {
                    log::warn!(
                        "reject revoked peer DirectConnectReq from {} ({})",
                        ctx.src_ip,
                        handshake.identity.node_pub.short_hex()
                    );
                    return Ok(());
                }
                log::info!(
                    "直接连接成功 {}->{},route={route_key:?}",
                    ctx.src_ip,
                    net.ip
                );
                let grant = self
                    .governance
                    .granted_capabilities(&handshake.identity.node_pub.0);
                let trust = *self.consumer_trust.read();
                let effective_caps =
                    CapabilitySet::effective(handshake.identity.offered_caps, grant, trust);
                let node = NodeInfo {
                    ip: handshake.identity.ip,
                    ipv6: handshake.identity.ipv6,
                    node_pub: handshake.identity.node_pub,
                    name: handshake.identity.name,
                    version: handshake.identity.version,
                    offered_caps: handshake.identity.offered_caps,
                    effective_caps,
                    advertised_subnets: handshake.identity.advertised_subnets,
                    seq: handshake.identity.seq,
                };
                let first = self.route_table.add_owner_route(node.ip, route_key);
                let identity_changed = self.node_info_map.upsert(node);
                self.route_table
                    .sync_disallowed_relays(self.node_info_map.disallowed_relay_ips());
                if identity_changed {
                    self.sync_gossip_subnets();
                }
                if first {
                    self.punch_backoff.reset(ctx.src_ip);
                }
                let mut packet = build_direct_handshake_response(
                    MsgType::DirectConnectRes,
                    ctx.src_ip,
                    self.packet_crypto.encrypt_reserve(),
                    self.identity.sign_identity(net.ip, net.ipv6),
                    self.governance.snapshot(),
                    handshake.request_id,
                )?;
                self.packet_crypto.encrypt_in_place(&mut packet)?;
                tunnel.send(packet.into_bytes().into_buffer()).await?;
            }
            MsgType::DirectConnectRes => {
                if !valid_punch_source(net, ctx.src_ip) {
                    log::debug!(
                        "ignore invalid DirectConnectRes from {} via {route_key:?}",
                        ctx.src_ip
                    );
                    return Ok(());
                }
                let root_pub = self.identity.root_pub();
                let handshake =
                    match verify_peer_handshake(net, ctx.src_ip, net_packet.payload(), root_pub) {
                        Ok(hs) => hs,
                        Err(error) => {
                            log::warn!(
                                "reject DirectConnectRes identity from {}: {error}",
                                ctx.src_ip
                            );
                            return Ok(());
                        }
                    };
                let gov_outcome = self.governance.merge_snapshot(handshake.governance)?;
                if gov_outcome.updated {
                    self.refresh_governance_enforcement();
                }
                if self.governance.is_revoked(&handshake.identity.node_pub.0) {
                    log::warn!(
                        "reject revoked peer DirectConnectRes from {} ({})",
                        ctx.src_ip,
                        handshake.identity.node_pub.short_hex()
                    );
                    return Ok(());
                }
                log::info!(
                    "直接连接响应 {}->{},route={route_key:?}",
                    ctx.src_ip,
                    ctx.dest_ip
                );
                let grant = self
                    .governance
                    .granted_capabilities(&handshake.identity.node_pub.0);
                let trust = *self.consumer_trust.read();
                let effective_caps =
                    CapabilitySet::effective(handshake.identity.offered_caps, grant, trust);
                let node = NodeInfo {
                    ip: handshake.identity.ip,
                    ipv6: handshake.identity.ipv6,
                    node_pub: handshake.identity.node_pub,
                    name: handshake.identity.name,
                    version: handshake.identity.version,
                    offered_caps: handshake.identity.offered_caps,
                    effective_caps,
                    advertised_subnets: handshake.identity.advertised_subnets,
                    seq: handshake.identity.seq,
                };
                let first = self.route_table.add_owner_route(node.ip, route_key);
                let identity_changed = self.node_info_map.upsert(node);
                self.route_table
                    .sync_disallowed_relays(self.node_info_map.disallowed_relay_ips());
                if identity_changed {
                    self.sync_gossip_subnets();
                }
                if first {
                    self.punch_backoff.reset(ctx.src_ip);
                }
            }
            _ => {}
        }
        Ok(())
    }

    async fn process_target_broadcast(
        &self,
        net: &NetworkAddr,
        route_key: RouteKey,
        outer: NetPacket<TransmissionBytes>,
    ) -> anyhow::Result<()> {
        let outer_source = Ipv4Addr::from(outer.src_id());
        if Ipv4Addr::from(outer.dest_id()) != net.ip
            || self.route_table.route_owner(&route_key) != Some(outer_source)
            || self.authorized_peer(&outer_source).is_none()
            || !net.network().contains(&outer_source)
            || outer_source == net.network().network()
            || outer_source.is_unspecified()
            || outer_source.is_broadcast()
            || outer_source.is_multicast()
        {
            return Ok(());
        }
        let mut payload = outer.into_buffer().into_bytes().freeze();
        payload.advance(HEAD_LENGTH);
        let task = SelectiveBroadcast::decode(payload)?;
        let mut inner = NetPacket::new(TransmissionBytes::from(task.data))?;
        if inner.msg_type()? != MsgType::Broadcast {
            return Ok(());
        }
        let source = Ipv4Addr::from(inner.src_id());
        if !self.is_l3_mesh_authorized(&source)
            || source == net.ip
            || !net.network().contains(&source)
            || source.is_unspecified()
            || source.is_broadcast()
            || source.is_multicast()
            || source == net.network().network()
            || source == net.broadcast
        {
            return Ok(());
        }
        if inner.ttl() == 0 {
            return Ok(());
        }
        inner.decr_ttl();
        if inner.ttl() == 0 || inner.max_ttl() <= inner.ttl() {
            return Ok(());
        }

        let targets = normalize_broadcast_targets(net, source, task.ips);
        let targets = self
            .basic_outbound
            .take_broadcast_targets(source, inner.seq(), targets);
        if targets.is_empty() {
            return Ok(());
        }

        let remaining = targets
            .iter()
            .copied()
            .filter(|target| *target != net.ip)
            .collect::<Vec<_>>();
        let deliver_local = targets.contains(&net.ip)
            && self
                .basic_outbound
                .broadcast_first_delivery(source, inner.seq());
        if remaining.is_empty() {
            if deliver_local {
                // BytesMut::clone performs a full packet copy. Local-only
                // delivery can consume the received packet directly.
                let mut local = inner;
                self.packet_crypto.decrypt_in_place(&mut local)?;
                let local = self.policy.load().packet_compression.decompress(local)?;
                self.enhanced_inbound
                    .inbound(net, MsgType::Broadcast, source, local)
                    .await?;
            }
            return Ok(());
        }
        if deliver_local {
            // Forwarding needs the encrypted original, so this is the one case
            // where a full mutable-buffer copy cannot be avoided.
            let mut local = NetPacket::new(inner.source_buf().clone())?;
            self.packet_crypto.decrypt_in_place(&mut local)?;
            let local = self.policy.load().packet_compression.decompress(local)?;
            self.enhanced_inbound
                .inbound(net, MsgType::Broadcast, source, local)
                .await?;
        }
        self.basic_outbound
            .distribute_broadcast(
                *net,
                inner.into_bytes(),
                Some(remaining),
                Some(outer_source),
            )
            .await?;
        Ok(())
    }

    async fn send_destination_unreachable(
        &self,
        net: NetworkAddr,
        destination: Ipv4Addr,
        route_key: RouteKey,
        tunnel: &TunnelWriteHalf,
    ) -> anyhow::Result<()> {
        let Some(upstream_ip) = self.route_table.route_owner(&route_key) else {
            return Ok(());
        };
        let mut response = build_destination_unreachable(
            net.ip,
            upstream_ip,
            destination,
            self.packet_crypto.encrypt_reserve(),
        )?;
        self.packet_crypto.encrypt_in_place(&mut response)?;
        tunnel
            .send(response.into_buffer().into_bytes().freeze())
            .await?;
        Ok(())
    }

    pub fn tunnel_disconnect(&self, route_key: RouteKey) {
        cleanup_tunnel_routes(
            &self.route_table,
            &self.node_info_map,
            &self.packet_loss_stats,
            &route_key,
        );
        self.sync_gossip_subnets();
    }

    fn sync_gossip_subnets(&self) {
        if let Some(notify) = &self.subnet_sync_notify {
            notify.notify_one();
            return;
        }
        if !self.policy.load().auto_sync_subnet {
            return;
        }
        let routes = self
            .node_info_map
            .authorized_exported_subnets()
            .into_iter()
            .flat_map(|(ip, _, subnets)| {
                subnets
                    .into_iter()
                    .map(move |net| crate::nat::NetInput { net, target_ip: ip })
            })
            .collect();
        self.network_route.subnet_route.set_gossip_routes(routes);
    }
}

fn cleanup_tunnel_routes(
    route_table: &RouteTable,
    node_info_map: &NodeInfoMap,
    packet_loss_stats: &PacketLossStats,
    route_key: &RouteKey,
) {
    let removed = route_table.remove_route_key(route_key);
    packet_loss_stats.remove_batch(&removed);
    for (ip, _) in removed {
        if !route_table.exists(&ip) {
            node_info_map.remove(&ip);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::{AppState, config::Config};
    use crate::protocol::client_message::NodeIdentityTemplate;
    use rustp2p_core::route_table::Protocol;

    fn network() -> NetworkAddr {
        NetworkAddr {
            gateway: Some(Ipv4Addr::new(10, 26, 0, 1)),
            broadcast: Ipv4Addr::new(10, 26, 0, 255),
            ip: Ipv4Addr::new(10, 26, 0, 2),
            prefix_len: 24,
            ipv6: None,
            ipv6_prefix_len: 64,
        }
    }

    fn identity(root_pub: NetworkId) -> NodeIdentityTemplate {
        NodeIdentityTemplate {
            name: "node".to_string(),
            version: "0.1.0".to_string(),
            root_pub,
            keypair: crate::identity::NodeKeypair::generate().unwrap(),
            offered_caps: CapabilitySet::DEFAULT_OFFER,
            advertised_subnets: Vec::new(),
        }
    }

    #[test]
    fn broadcast_target_validation_filters_sorts_deduplicates_and_caps() {
        let net = NetworkAddr {
            broadcast: Ipv4Addr::new(10, 26, 255, 255),
            prefix_len: 16,
            ..network()
        };
        let source = Ipv4Addr::new(10, 26, 0, 3);
        let mut ips = (1..=300)
            .rev()
            .map(|value| {
                u32::from(Ipv4Addr::new(
                    10,
                    26,
                    1 + (value / 250) as u8,
                    (value % 250) as u8,
                ))
            })
            .collect::<Vec<_>>();
        ips.extend([
            u32::from(source),
            u32::from(net.broadcast),
            u32::from(net.network().network()),
            u32::from(Ipv4Addr::UNSPECIFIED),
            u32::from(Ipv4Addr::new(224, 0, 0, 1)),
        ]);
        let targets = normalize_broadcast_targets(&net, source, ips);
        assert_eq!(targets.len(), 255);
        assert!(targets.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(!targets.contains(&source));
        assert!(!targets.contains(&net.broadcast));
    }

    #[test]
    fn direct_identity_verifies_root_and_signature() {
        let net = network();
        let peer: Ipv4Addr = "10.26.0.3".parse().unwrap();
        let root_a = NetworkId([0x11; 32]);
        let root_b = NetworkId([0x22; 32]);
        let peer_tpl = identity(root_a);
        let payload = PeerHandshake {
            identity: peer_tpl.with_ip(peer, None, 1),
            request_id: 7,
            governance: GovernanceSnapshot::default(),
        }
        .encode();
        let hs = verify_peer_handshake(&net, peer, &payload, root_a).unwrap();
        assert_eq!(hs.identity.ip, peer);
        assert_eq!(hs.request_id, 7);
        assert!(verify_peer_handshake(&net, peer, &[0; 8], root_a).is_err());

        let wrong = PeerHandshake {
            identity: identity(root_b).with_ip(peer, None, 1),
            request_id: 8,
            governance: GovernanceSnapshot::default(),
        }
        .encode();
        assert!(verify_peer_handshake(&net, peer, &wrong, root_a).is_err());
    }

    #[test]
    fn punch_source_must_be_another_member_of_the_virtual_network() {
        let net = network();
        assert!(valid_punch_source(&net, Ipv4Addr::new(10, 26, 0, 3)));
        assert!(!valid_punch_source(&net, Ipv4Addr::UNSPECIFIED));
        assert!(!valid_punch_source(&net, net.ip));
        assert!(!valid_punch_source(&net, Ipv4Addr::new(10, 27, 0, 3)));
    }

    #[test]
    fn direct_handshake_response_identifies_the_local_virtual_ip() {
        let local = Ipv4Addr::new(10, 26, 0, 2);
        let peer = Ipv4Addr::new(10, 26, 0, 3);
        let tpl = identity(NetworkId([0x11; 32]));
        let packet = build_direct_handshake_response(
            MsgType::DirectConnectRes,
            peer,
            0,
            tpl.with_ip(local, None, 1),
            GovernanceSnapshot::default(),
            9,
        )
        .unwrap();
        assert_eq!(packet.msg_type().unwrap(), MsgType::DirectConnectRes);
        assert_eq!(Ipv4Addr::from(packet.src_id()), local);
        assert_eq!(Ipv4Addr::from(packet.dest_id()), peer);
        assert!(packet.payload().len() > 8);
    }

    #[test]
    fn punch_payload_accepts_matching_root_hash_only() {
        let root_a = NetworkId([0x11; 32]);
        let root_b = NetworkId([0x22; 32]);
        let hash = network_punch_hash(&root_a.0);
        assert!(validate_punch_payload(&hash, root_a).is_ok());
        assert!(validate_punch_payload(&hash, root_b).is_err());
        assert!(validate_punch_payload(&[0; 8], root_a).is_err());
        assert!(validate_punch_payload(&[0; 17], root_a).is_err());
    }

    #[test]
    fn punch_response_uses_only_root_hash() {
        let local = Ipv4Addr::new(10, 26, 0, 2);
        let peer = Ipv4Addr::new(10, 26, 0, 3);
        let root = NetworkId([0x11; 32]);
        let current = build_punch_response(local, peer, 0, root).unwrap();
        assert_eq!(current.msg_type().unwrap(), MsgType::PunchRes);
        assert_eq!(current.payload(), network_punch_hash(&root.0));
        assert_eq!(current.payload().len(), NETWORK_HASH_LEN);
    }

    #[test]
    fn direct_announcement_filters_and_deduplicates_relay_hints() {
        let net = network();
        let source = Ipv4Addr::new(10, 26, 0, 3);
        let target = Ipv4Addr::new(10, 26, 0, 4);
        let advertised = [
            target,
            target,
            source,
            net.ip,
            net.broadcast,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::BROADCAST,
            Ipv4Addr::new(10, 27, 0, 4),
        ];

        assert_eq!(
            gossip_relay_targets(&net, source, 1, &advertised),
            vec![target]
        );
        assert!(gossip_relay_targets(&net, source, 2, &advertised).is_empty());
    }

    #[test]
    fn direct_announcement_bootstraps_exactly_two_hop_route() {
        let net = network();
        let source = Ipv4Addr::new(10, 26, 0, 3);
        let target = Ipv4Addr::new(10, 26, 0, 4);
        let route_key = RouteKey::new(
            Protocol::UDP,
            "127.0.0.1:1998".parse().unwrap(),
            "127.0.0.1:2998".parse().unwrap(),
        );
        let direct_table = RouteTable::new();
        learn_gossip_relay_routes(&direct_table, &net, source, 1, route_key, &[target]);

        let route = direct_table.get_route_by_id(&target).unwrap();
        assert_eq!(route.route_key(), route_key);
        assert_eq!(route.metric(), 2);

        let multihop_table = RouteTable::new();
        learn_gossip_relay_routes(&multihop_table, &net, source, 2, route_key, &[target]);
        assert!(!multihop_table.exists(&target));
    }

    #[test]
    fn tunnel_cleanup_removes_all_packet_loss_stats_for_the_route_key() {
        let route_table = RouteTable::new();
        let node_info_map = NodeInfoMap::default();
        let packet_loss_stats = PacketLossStats::default();
        let direct = Ipv4Addr::new(10, 26, 0, 3);
        let relayed = Ipv4Addr::new(10, 26, 0, 4);
        let route_key = RouteKey::new(
            Protocol::UDP,
            "127.0.0.1:2000".parse().unwrap(),
            "127.0.0.1:3000".parse().unwrap(),
        );

        route_table.add_owner_route(direct, route_key);
        route_table.add_gossip_relay_route(relayed, Route::from_default_rt(route_key, 2));
        node_info_map.upsert(NodeInfo {
            ip: direct,
            ipv6: None,
            node_pub: crate::identity::NodePublicId([1; 32]),
            name: "direct".to_string(),
            version: "0.1.0".to_string(),
            offered_caps: CapabilitySet::DEFAULT_OFFER,
            effective_caps: CapabilitySet::DEFAULT_OFFER,
            advertised_subnets: Vec::new(),
            seq: 1,
        });
        node_info_map.upsert(NodeInfo {
            ip: relayed,
            ipv6: None,
            node_pub: crate::identity::NodePublicId([2; 32]),
            name: "relayed".to_string(),
            version: "0.1.0".to_string(),
            offered_caps: CapabilitySet::DEFAULT_OFFER,
            effective_caps: CapabilitySet::DEFAULT_OFFER,
            advertised_subnets: Vec::new(),
            seq: 1,
        });
        packet_loss_stats.record_sent(direct, route_key);
        packet_loss_stats.record_sent(relayed, route_key);

        cleanup_tunnel_routes(&route_table, &node_info_map, &packet_loss_stats, &route_key);

        assert!(!route_table.exists(&direct));
        assert!(!route_table.exists(&relayed));
        assert!(node_info_map.list().is_empty());
        assert!(
            packet_loss_stats
                .get_loss_info(&direct, &route_key)
                .is_none()
        );
        assert!(
            packet_loss_stats
                .get_loss_info(&relayed, &route_key)
                .is_none()
        );
    }

    #[test]
    fn tunnel_cleanup_keeps_identity_until_the_last_peer_route_is_removed() {
        let route_table = RouteTable::new();
        let node_info_map = NodeInfoMap::default();
        let packet_loss_stats = PacketLossStats::default();
        let peer = Ipv4Addr::new(10, 26, 0, 3);
        let first_key = RouteKey::new(
            Protocol::TCP,
            "127.0.0.1:2001".parse().unwrap(),
            "127.0.0.1:3001".parse().unwrap(),
        );
        let second_key = RouteKey::new(
            Protocol::UDP,
            "127.0.0.1:2002".parse().unwrap(),
            "127.0.0.1:3002".parse().unwrap(),
        );
        let node = NodeInfo {
            ip: peer,
            ipv6: None,
            node_pub: crate::identity::NodePublicId([3; 32]),
            name: "peer".to_string(),
            version: "0.1.0".to_string(),
            offered_caps: CapabilitySet::DEFAULT_OFFER,
            effective_caps: CapabilitySet::DEFAULT_OFFER,
            advertised_subnets: Vec::new(),
            seq: 1,
        };

        route_table.add_owner_route(peer, first_key);
        route_table.add_owner_route(peer, second_key);
        node_info_map.upsert(node.clone());

        cleanup_tunnel_routes(&route_table, &node_info_map, &packet_loss_stats, &first_key);
        assert_eq!(node_info_map.get(&peer), Some(node));

        cleanup_tunnel_routes(
            &route_table,
            &node_info_map,
            &packet_loss_stats,
            &second_key,
        );
        assert!(node_info_map.get(&peer).is_none());
    }

    #[test]
    fn destination_unreachable_packet_has_fixed_payload_and_one_hop_ttl() {
        let local = Ipv4Addr::new(10, 26, 0, 2);
        let upstream = Ipv4Addr::new(10, 26, 0, 1);
        let destination = Ipv4Addr::new(10, 26, 0, 9);
        let packet = build_destination_unreachable(local, upstream, destination, 0).unwrap();

        assert_eq!(packet.msg_type().unwrap(), MsgType::DestinationUnreachable);
        assert_eq!(packet.ttl(), 1);
        assert_eq!(Ipv4Addr::from(packet.src_id()), local);
        assert_eq!(Ipv4Addr::from(packet.dest_id()), upstream);
        assert_eq!(packet.payload(), destination.octets());
    }

    #[test]
    fn destination_unreachable_payload_rejects_invalid_targets_and_sizes() {
        let net = network();
        let target = Ipv4Addr::new(10, 26, 0, 9);
        assert_eq!(
            parse_destination_unreachable(&net, &target.octets()),
            Some(target)
        );
        assert!(parse_destination_unreachable(&net, &[10, 26, 0]).is_none());
        assert!(parse_destination_unreachable(&net, &net.ip.octets()).is_none());
        assert!(parse_destination_unreachable(&net, &[192, 168, 1, 1]).is_none());
        assert!(parse_destination_unreachable(&net, &[255, 255, 255, 255]).is_none());
    }

    struct CountingDnsBridge {
        queries: std::sync::atomic::AtomicUsize,
        responses: std::sync::atomic::AtomicUsize,
    }

    impl CountingDnsBridge {
        fn new() -> Self {
            Self {
                queries: std::sync::atomic::AtomicUsize::new(0),
                responses: std::sync::atomic::AtomicUsize::new(0),
            }
        }
    }

    impl P2pDnsBridge for CountingDnsBridge {
        fn on_dns_query(&self, _src_ip: Ipv4Addr, _payload: Vec<u8>) {
            self.queries
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }

        fn on_dns_response(&self, _src_ip: Ipv4Addr, _payload: Vec<u8>) {
            self.responses
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    async fn build_test_inbound_handler(
        root: &crate::identity::NetworkRootFile,
        local_ip: Ipv4Addr,
        offered_caps: CapabilitySet,
        dns_bridge: Option<Arc<dyn P2pDnsBridge>>,
    ) -> (
        P2pInboundHandler,
        AppState,
        TunnelWriteHalf,
        tokio::net::UdpSocket,
        RouteKey,
        crate::tun::TunReceiver,
    ) {
        use crate::context::config::DeviceMode;
        use crate::enhanced_tunnel::{TunnelComponents, TunnelConfig, enhanced_ipv4_tunnel};
        use crate::nat::subnet_packet::SubnetPacketMapper;
        use crate::nat::{AllowSubnetExternalRoute, SubnetMappingTable};
        use crate::runtime_config::RuntimePolicy;
        use crate::tun::enhanced_tun::EnhancedTunInbound;
        use crate::tun::{TunDataInbound, tun_channel};
        use crate::tunnel_core::outbound::HybridOutbound;
        use rustp2p_core::endpoint::{Config as TunnelEndpointConfig, TunnelIncoming};

        let mut incoming = TunnelIncoming::bind(TunnelEndpointConfig::udp(0).enable_ipv6(false))
            .await
            .unwrap();
        let target: std::net::SocketAddr =
            (Ipv4Addr::LOCALHOST, incoming.local_addr().unwrap().port()).into();
        let peer_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        peer_sock.send_to(b"open", target).await.unwrap();
        let tunnel = incoming.next().await.unwrap();
        let route_key = tunnel.route_key();
        let (_reader, writer) = tunnel.split();

        let gov = GovernanceState::new(root.root_pub, None).unwrap();
        let app_state = AppState::with_governance(gov.clone(), CapabilitySet::ALL);
        app_state.network.set(NetworkAddr {
            gateway: Some(Ipv4Addr::new(10, 26, 0, 1)),
            broadcast: Ipv4Addr::new(10, 26, 0, 255),
            ip: local_ip,
            prefix_len: 24,
            ipv6: None,
            ipv6_prefix_len: 64,
        });
        let psk = root.network_psk().unwrap();
        let packet_crypto =
            PacketCrypto::from_network_secret(&root.root_pub.0, &psk, None).unwrap();
        let policy = RuntimePolicyStore::new(RuntimePolicy::from_config_with_handles(
            &Config::default(),
            #[cfg(feature = "fec")]
            None,
            SubnetMappingTable::default(),
            AllowSubnetExternalRoute::new(vec![]),
            AllowSubnetExternalRoute::new(vec![]),
        ));
        let local_tpl = NodeIdentityTemplate {
            name: "local-node".to_string(),
            version: "0.1.0".to_string(),
            root_pub: root.root_pub,
            keypair: crate::identity::NodeKeypair::generate().unwrap(),
            offered_caps,
            advertised_subnets: Vec::new(),
        };
        let shared_identity = SharedNodeIdentity::new(local_tpl.clone());
        let basic_outbound = BasicOutbound::new(None, packet_crypto.clone(), policy.clone());
        let subnet_mapping = SubnetMappingTable::default();
        let consumer_mapping = SubnetMappingTable::default();
        let hybrid_outbound = HybridOutbound::new(
            app_state.network.clone(),
            app_state.traffic_stats.clone(),
            basic_outbound.clone(),
            app_state.subnet_route.clone(),
            SubnetPacketMapper::default(),
            policy.clone(),
        );
        let (tun_inbound, tun_receiver) = tun_channel();
        let tun_sender = TunDataInbound::new(
            tun_inbound,
            AllowSubnetExternalRoute::new(vec![]),
            DeviceMode::Tun,
        );
        let (enhanced_inbound, _) = enhanced_ipv4_tunnel(
            app_state.clone(),
            #[cfg(feature = "quic")]
            crate::utils::task_control::TaskGroup::new(),
            #[cfg(feature = "quic")]
            crate::utils::task_control::TaskGroup::new(),
            EnhancedTunInbound::Tun(tun_sender),
            TunnelConfig {
                #[cfg(feature = "quic")]
                mtu: 1400,
                #[cfg(feature = "quic")]
                password: None,
                #[cfg(feature = "quic")]
                port_mapping: Vec::new(),
                device_mode: DeviceMode::Tun,
            },
            TunnelComponents {
                hybrid_outbound,
                #[cfg(feature = "quic")]
                external_route: app_state.subnet_route.clone(),
                subnet_mapping,
                consumer_mapping,
                subnet_packet_mapper: SubnetPacketMapper::default(),
                internal_nat_inbound: None,
                #[cfg(feature = "quic")]
                port_mapping_manager: crate::nat::internal_nat::PortMappingManager::new(
                    false,
                    policy.clone(),
                    app_state.network.clone(),
                    None,
                ),
                #[cfg(feature = "quic")]
                policy: policy.clone(),
            },
        )
        .await
        .unwrap();

        #[cfg(feature = "fec")]
        let fec_decoder = FecDecoder::new(packet_crypto.clone());
        let puncher = NatPuncher::new(
            app_state.network.clone(),
            app_state.punch_backoff.clone(),
            Some(incoming.puncher()),
            packet_crypto.clone(),
            policy.clone(),
            local_tpl,
        );
        let handler = P2pInboundHandler::new(P2pInboundConfig {
            network_route: NetworkRoute::new(
                app_state.network.clone(),
                app_state.subnet_route.clone(),
            ),
            route_table: app_state.route_table.clone(),
            node_info_map: app_state.node_info_map.clone(),
            packet_loss_stats: app_state.packet_loss_stats.clone(),
            packet_crypto,
            enhanced_inbound,
            #[cfg(feature = "fec")]
            fec_decoder,
            basic_outbound,
            punch_backoff: app_state.punch_backoff.clone(),
            identity: shared_identity,
            policy,
            puncher,
            punch_info_getter: Arc::new(|_| None),
            peer_map: app_state.peer_map.clone(),
            governance: gov,
            consumer_trust: app_state.consumer_trust.clone(),
            subnet_sync_notify: None,
            dns_bridge,
        });
        (
            handler,
            app_state,
            writer,
            peer_sock,
            route_key,
            tun_receiver,
        )
    }

    fn encrypt_ipv4_turn_packet(
        crypto: &PacketCrypto,
        msg_type: MsgType,
        src: Ipv4Addr,
        dst: Ipv4Addr,
        seq: u32,
    ) -> TransmissionBytes {
        let mut inner_ip = [0u8; 20];
        inner_ip[0] = 0x45;
        let inner_len = (inner_ip.len() as u16).to_be_bytes();
        inner_ip[2..4].copy_from_slice(&inner_len);
        inner_ip[8] = 64;
        inner_ip[9] = 17; // UDP
        inner_ip[12..16].copy_from_slice(&src.octets());
        inner_ip[16..20].copy_from_slice(&dst.octets());
        let mut pkt = NetPacket::new(TransmissionBytes::zeroed_size(
            HEAD_LENGTH + inner_ip.len(),
            crypto.encrypt_reserve(),
        ))
        .unwrap();
        pkt.set_msg_type(msg_type);
        pkt.set_ttl(15);
        pkt.set_seq(seq);
        pkt.set_src_id(src.into());
        pkt.set_dest_id(dst.into());
        pkt.set_payload(&inner_ip).unwrap();
        crypto.encrypt_in_place(&mut pkt).unwrap();
        pkt.into_buffer()
    }

    #[tokio::test]
    async fn revoked_peer_cannot_resurrect_via_ping_or_bypass_turn_broadcast_dns_or_punch() {
        let root = crate::identity::NetworkRootFile::generate("revoke-fail-closed", None).unwrap();
        let psk = root.network_psk().unwrap();
        let crypto = PacketCrypto::from_network_secret(&root.root_pub.0, &psk, None).unwrap();
        let local_ip = Ipv4Addr::new(10, 26, 0, 2);
        let peer_c = Ipv4Addr::new(10, 26, 0, 3);
        let dns_bridge = Arc::new(CountingDnsBridge::new());
        let caps = CapabilitySet::L3_MESH
            .union(CapabilitySet::ANCHOR_RELAY)
            .union(CapabilitySet::REMOTE_DNS);
        let (handler, app_state, writer, peer_sock, route_key, _tun_rx) =
            build_test_inbound_handler(&root, local_ip, caps, Some(dns_bridge.clone())).await;

        // 1. Peer-C 通过签名 DirectConnectReq 正常入网并互通
        let peer_tpl = NodeIdentityTemplate {
            name: "node-c".to_string(),
            version: "0.1.0".to_string(),
            root_pub: root.root_pub,
            keypair: crate::identity::NodeKeypair::generate().unwrap(),
            offered_caps: CapabilitySet::L3_MESH.union(CapabilitySet::REMOTE_DNS),
            advertised_subnets: Vec::new(),
        };
        let peer_pub = peer_tpl.keypair.public_id();
        let hs_payload = PeerHandshake {
            identity: peer_tpl.with_ip(peer_c, None, 1),
            request_id: 1,
            governance: GovernanceSnapshot::default(),
        }
        .encode();
        let mut hs_pkt = NetPacket::new(TransmissionBytes::zeroed_size(
            HEAD_LENGTH + hs_payload.len(),
            crypto.encrypt_reserve(),
        ))
        .unwrap();
        hs_pkt.set_msg_type(MsgType::DirectConnectReq);
        hs_pkt.set_ttl(1);
        hs_pkt.set_src_id(peer_c.into());
        hs_pkt.set_dest_id(Ipv4Addr::UNSPECIFIED.into());
        hs_pkt.set_payload(&hs_payload).unwrap();
        crypto.encrypt_in_place(&mut hs_pkt).unwrap();
        handler
            .next_handle(hs_pkt.into_buffer(), route_key, &writer)
            .await;

        assert!(app_state.node_info_map.get(&peer_c).is_some());
        assert!(app_state.route_table.exists(&peer_c));

        // 吊销前正常 Turn 业务包必须入栈计数
        let pre_turn = encrypt_ipv4_turn_packet(&crypto, MsgType::Turn, peer_c, local_ip, 1);
        handler.next_handle(pre_turn, route_key, &writer).await;
        let baseline_rx = app_state
            .traffic_stats
            .get_traffic_info(&peer_c)
            .map(|t| t.rx_bytes)
            .unwrap_or(0);
        assert!(baseline_rx > 0);

        // 等待并消费 DirectConnectReq 触发的异步 DirectConnectRes 回包，避免滞留在异步发送队列干扰后续 Pong 断言
        let mut drain_buf = [0u8; 2048];
        let _ = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            peer_sock.recv_from(&mut drain_buf),
        )
        .await;
        while peer_sock.try_recv_from(&mut drain_buf).is_ok() {}

        // 2. 创建者吊销 Peer-C 并同步策略
        let rev = crate::governance::RevocationRecord::sign(
            &root,
            peer_pub,
            1,
            1_700_000_000_000,
            "kicked".to_string(),
        )
        .unwrap();
        app_state
            .governance
            .merge_snapshot(GovernanceSnapshot {
                revocations: vec![rev],
                grants: Vec::new(),
            })
            .unwrap();
        handler.refresh_governance_enforcement();

        assert!(app_state.node_info_map.get(&peer_c).is_none());
        assert!(!app_state.route_table.exists(&peer_c));

        // 3. 被吊销 Peer-C 连续发送 MsgType::Ping（模拟 ~2s 后心跳回魂尝试）
        let mut ping_pkt = NetPacket::new(TransmissionBytes::zeroed_size(
            HEAD_LENGTH + 8,
            crypto.encrypt_reserve(),
        ))
        .unwrap();
        ping_pkt.set_msg_type(MsgType::Ping);
        ping_pkt.set_ttl(15);
        ping_pkt.set_src_id(peer_c.into());
        ping_pkt.set_dest_id(local_ip.into());
        ping_pkt
            .set_payload(&1_700_000_000_000i64.to_be_bytes())
            .unwrap();
        crypto.encrypt_in_place(&mut ping_pkt).unwrap();
        handler
            .next_handle(ping_pkt.into_buffer(), route_key, &writer)
            .await;

        assert!(
            !app_state.route_table.exists(&peer_c),
            "revoked peer Ping must never resurrect route_table entry"
        );
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(80),
                peer_sock.recv_from(&mut drain_buf)
            )
            .await
            .is_err(),
            "revoked peer Ping must not receive Pong"
        );

        // 4. 被吊销 Peer-C 发送 Turn / Broadcast / DnsQuery / DnsResponse / PunchReq 全部 100% 丢弃
        for (msg_type, seq) in [(MsgType::Turn, 2), (MsgType::Broadcast, 3)] {
            let pkt = encrypt_ipv4_turn_packet(&crypto, msg_type, peer_c, local_ip, seq);
            handler.next_handle(pkt, route_key, &writer).await;
        }
        assert_eq!(
            app_state
                .traffic_stats
                .get_traffic_info(&peer_c)
                .unwrap()
                .rx_bytes,
            baseline_rx,
            "revoked peer Turn and Broadcast packets must be dropped 100%"
        );

        let mut dns_q = NetPacket::new(TransmissionBytes::zeroed_size(
            HEAD_LENGTH + 12,
            crypto.encrypt_reserve(),
        ))
        .unwrap();
        dns_q.set_msg_type(MsgType::DnsQuery);
        dns_q.set_ttl(15);
        dns_q.set_src_id(peer_c.into());
        dns_q.set_dest_id(local_ip.into());
        dns_q.set_payload(&[1u8; 12]).unwrap();
        crypto.encrypt_in_place(&mut dns_q).unwrap();
        handler
            .next_handle(dns_q.into_buffer(), route_key, &writer)
            .await;
        assert_eq!(
            dns_bridge.queries.load(std::sync::atomic::Ordering::SeqCst),
            0
        );

        let mut punch_pkt = NetPacket::new(TransmissionBytes::zeroed_size(
            HEAD_LENGTH + NETWORK_HASH_LEN,
            crypto.encrypt_reserve(),
        ))
        .unwrap();
        punch_pkt.set_msg_type(MsgType::PunchReq);
        punch_pkt.set_ttl(1);
        punch_pkt.set_src_id(peer_c.into());
        punch_pkt.set_dest_id(local_ip.into());
        punch_pkt
            .set_payload(&network_punch_hash(&root.root_pub.0))
            .unwrap();
        crypto.encrypt_in_place(&mut punch_pkt).unwrap();
        handler
            .next_handle(punch_pkt.into_buffer(), route_key, &writer)
            .await;
        assert!(!app_state.route_table.exists(&peer_c));
    }

    #[tokio::test]
    async fn unknown_peer_is_fail_closed_for_turn_broadcast_ping_and_dns() {
        let root = crate::identity::NetworkRootFile::generate("unknown-fail-closed", None).unwrap();
        let psk = root.network_psk().unwrap();
        let crypto = PacketCrypto::from_network_secret(&root.root_pub.0, &psk, None).unwrap();
        let local_ip = Ipv4Addr::new(10, 26, 0, 2);
        let stranger = Ipv4Addr::new(10, 26, 0, 99);
        let dns_bridge = Arc::new(CountingDnsBridge::new());
        let caps = CapabilitySet::ALL;
        let (handler, app_state, writer, _peer_sock, route_key, _tun_rx) =
            build_test_inbound_handler(&root, local_ip, caps, Some(dns_bridge.clone())).await;

        let mut ping_pkt = NetPacket::new(TransmissionBytes::zeroed_size(
            HEAD_LENGTH + 8,
            crypto.encrypt_reserve(),
        ))
        .unwrap();
        ping_pkt.set_msg_type(MsgType::Ping);
        ping_pkt.set_ttl(15);
        ping_pkt.set_src_id(stranger.into());
        ping_pkt.set_dest_id(local_ip.into());
        ping_pkt.set_payload(&[0u8; 8]).unwrap();
        crypto.encrypt_in_place(&mut ping_pkt).unwrap();
        handler
            .next_handle(ping_pkt.into_buffer(), route_key, &writer)
            .await;
        assert!(!app_state.route_table.exists(&stranger));

        let turn_pkt = encrypt_ipv4_turn_packet(&crypto, MsgType::Turn, stranger, local_ip, 10);
        handler.next_handle(turn_pkt, route_key, &writer).await;
        let bcast_pkt =
            encrypt_ipv4_turn_packet(&crypto, MsgType::Broadcast, stranger, local_ip, 11);
        handler.next_handle(bcast_pkt, route_key, &writer).await;
        assert!(
            app_state
                .traffic_stats
                .get_traffic_info(&stranger)
                .is_none()
        );

        let mut dns_resp = NetPacket::new(TransmissionBytes::zeroed_size(
            HEAD_LENGTH + 8,
            crypto.encrypt_reserve(),
        ))
        .unwrap();
        dns_resp.set_msg_type(MsgType::DnsResponse);
        dns_resp.set_ttl(15);
        dns_resp.set_src_id(stranger.into());
        dns_resp.set_dest_id(local_ip.into());
        dns_resp.set_payload(&[2u8; 8]).unwrap();
        crypto.encrypt_in_place(&mut dns_resp).unwrap();
        handler
            .next_handle(dns_resp.into_buffer(), route_key, &writer)
            .await;
        assert_eq!(
            dns_bridge
                .responses
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }
}
