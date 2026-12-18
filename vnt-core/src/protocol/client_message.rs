#[cfg_attr(not(feature = "quic"), allow(dead_code))]
mod proto {
    include!(concat!(env!("OUT_DIR"), "/protocol.client.rs"));
}

use crate::capabilities::CapabilitySet;
use crate::governance::{GovernanceSnapshot, verify_raw_grant, verify_raw_revocation};
use crate::identity::{
    ED25519_SIG_LEN, NETWORK_ID_LEN, NODE_ID_LEN, NetworkId, NodeIdentitySigningFields,
    NodeKeypair, NodePublicId, canonical_node_identity_signing_bytes, verify_ed25519,
};
use anyhow::bail;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::BytesMut;
use ipnet::Ipv4Net;
use prost::Message;
use ring::digest::{SHA256, digest};
use rustp2p_core::punch::{PunchPolicy, PunchPolicySet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use subtle::ConstantTimeEq;

use crate::protocol::ProtoToBytesMut;
#[cfg(feature = "quic")]
pub use proto::*;

pub const NETWORK_HASH_LEN: usize = 16;
pub const MAX_ANNOUNCED_DIRECT_PEERS: usize = 3;
const NETWORK_PUNCH_HASH_DOMAIN: &[u8] = b"GBOX-PUNCH-NET-V2\0";

pub fn network_punch_hash(root_pub: &[u8; NETWORK_ID_LEN]) -> [u8; NETWORK_HASH_LEN] {
    let mut input = Vec::with_capacity(NETWORK_PUNCH_HASH_DOMAIN.len() + root_pub.len());
    input.extend_from_slice(NETWORK_PUNCH_HASH_DOMAIN);
    input.extend_from_slice(root_pub);
    let value = digest(&SHA256, &input);
    let mut output = [0; NETWORK_HASH_LEN];
    output.copy_from_slice(&value.as_ref()[..NETWORK_HASH_LEN]);
    output
}

pub fn network_punch_hash_matches(root_pub: &[u8; NETWORK_ID_LEN], candidate: &[u8]) -> bool {
    candidate.len() == NETWORK_HASH_LEN
        && network_punch_hash(root_pub)
            .as_slice()
            .ct_eq(candidate)
            .into()
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalNodeIdentity {
    pub ip: Ipv4Addr,
    pub ipv6: Option<Ipv6Addr>,
    pub name: String,
    pub version: String,
    pub root_pub: NetworkId,
    pub node_pub: NodePublicId,
    pub offered_caps: CapabilitySet,
    pub advertised_subnets: Vec<Ipv4Net>,
    pub seq: u64,
    pub node_sig: [u8; ED25519_SIG_LEN],
}

#[derive(Clone)]
pub struct NodeIdentityTemplate {
    pub name: String,
    pub version: String,
    pub root_pub: NetworkId,
    pub keypair: NodeKeypair,
    pub offered_caps: CapabilitySet,
    pub advertised_subnets: Vec<Ipv4Net>,
}

#[derive(Clone)]
pub(crate) struct SharedNodeIdentity {
    value: Arc<parking_lot::RwLock<NodeIdentityTemplate>>,
    seq: Arc<parking_lot::Mutex<u64>>,
    changed: Arc<tokio::sync::Notify>,
}

impl SharedNodeIdentity {
    pub fn new(value: NodeIdentityTemplate) -> Self {
        Self {
            value: Arc::new(parking_lot::RwLock::new(value)),
            seq: Arc::new(parking_lot::Mutex::new(1)),
            changed: Arc::new(tokio::sync::Notify::new()),
        }
    }

    pub fn get(&self) -> NodeIdentityTemplate {
        self.value.read().clone()
    }

    pub fn root_pub(&self) -> NetworkId {
        self.value.read().root_pub
    }

    pub fn sign_identity(&self, ip: Ipv4Addr, ipv6: Option<Ipv6Addr>) -> LocalNodeIdentity {
        let seq = {
            let mut guard = self.seq.lock();
            let current = *guard;
            *guard = guard.wrapping_add(1);
            current
        };
        self.value.read().with_ip(ip, ipv6, seq)
    }

    pub async fn changed(&self) {
        self.changed.notified().await;
    }

    pub fn update(
        &self,
        name: String,
        offered_caps: crate::capabilities::CapabilitySet,
        advertised_subnets: Vec<ipnet::Ipv4Net>,
    ) {
        let mut g = self.value.write();
        if g.name == name
            && g.offered_caps == offered_caps
            && g.advertised_subnets == advertised_subnets
        {
            return;
        }
        g.name = name;
        g.offered_caps = offered_caps;
        g.advertised_subnets = advertised_subnets;
        drop(g);
        self.changed.notify_waiters();
    }
}

impl NodeIdentityTemplate {
    pub fn with_ip(&self, ip: Ipv4Addr, ipv6: Option<Ipv6Addr>, seq: u64) -> LocalNodeIdentity {
        let node_pub = self.keypair.public_id();
        let signing_bytes = canonical_node_identity_signing_bytes(&NodeIdentitySigningFields {
            root_pub: &self.root_pub.0,
            node_pub: &node_pub.0,
            ip,
            ipv6,
            name: &self.name,
            version: &self.version,
            offered_caps: self.offered_caps.bits(),
            advertised_subnets: &self.advertised_subnets,
            seq,
        });
        let node_sig = self.keypair.sign(&signing_bytes);
        LocalNodeIdentity {
            ip,
            ipv6,
            name: self.name.clone(),
            version: self.version.clone(),
            root_pub: self.root_pub,
            node_pub: self.keypair.public_id(),
            offered_caps: self.offered_caps,
            advertised_subnets: self.advertised_subnets.clone(),
            seq,
            node_sig,
        }
    }
}

impl LocalNodeIdentity {
    fn to_proto(&self) -> proto::NodeIdentity {
        proto::NodeIdentity {
            ip: self.ip.into(),
            ipv6: self.ipv6.map(|v| v.octets().to_vec()),
            name: self.name.clone(),
            version: self.version.clone(),
            root_pub: self.root_pub.0.to_vec(),
            node_pub: self.node_pub.0.to_vec(),
            offered_caps: self.offered_caps.bits(),
            advertised_subnets: self
                .advertised_subnets
                .iter()
                .map(|net| proto::NodeSubnet {
                    network: net.network().into(),
                    prefix_len: net.prefix_len().into(),
                })
                .collect(),
            seq: self.seq,
            node_sig: self.node_sig.to_vec(),
        }
    }

    fn from_proto(
        value: proto::NodeIdentity,
        expected_root: Option<NetworkId>,
    ) -> anyhow::Result<Self> {
        let ip = Ipv4Addr::from(value.ip);
        if ip.is_unspecified() || ip.is_broadcast() {
            bail!("invalid node identity ip: {ip}")
        }
        let ipv6 = match value.ipv6 {
            Some(bytes) => {
                let arr: [u8; 16] = bytes
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("invalid node ipv6 length"))?;
                Some(Ipv6Addr::from(arr))
            }
            None => None,
        };
        if value.name.len() > crate::context::config::MAX_NAME_LEN
            || value.version.len() > crate::context::config::MAX_VERSION_LEN
        {
            bail!("node identity field exceeds the configured size limit")
        }
        if value.advertised_subnets.len() > 256 {
            bail!("node identity advertises too many subnets")
        }
        let root_pub = NetworkId::from_bytes(&value.root_pub)?;
        if let Some(expected) = expected_root
            && root_pub != expected
        {
            bail!("node identity root_pub mismatch");
        }
        let node_pub = NodePublicId::from_bytes(&value.node_pub)?;
        let node_sig: [u8; ED25519_SIG_LEN] = value
            .node_sig
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid node_sig length"))?;

        let mut advertised_subnets = Vec::with_capacity(value.advertised_subnets.len());
        for subnet in value.advertised_subnets {
            let prefix_len = u8::try_from(subnet.prefix_len)?;
            let net = Ipv4Net::new(Ipv4Addr::from(subnet.network), prefix_len)?;
            if net.network() != Ipv4Addr::from(subnet.network) {
                bail!("non-canonical advertised subnet: {net}")
            }
            advertised_subnets.push(net);
        }

        let signing_bytes = canonical_node_identity_signing_bytes(&NodeIdentitySigningFields {
            root_pub: &root_pub.0,
            node_pub: &node_pub.0,
            ip,
            ipv6,
            name: &value.name,
            version: &value.version,
            offered_caps: value.offered_caps,
            advertised_subnets: &advertised_subnets,
            seq: value.seq,
        });
        verify_ed25519(&node_pub.0, &signing_bytes, &node_sig)?;

        Ok(Self {
            ip,
            ipv6,
            name: value.name,
            version: value.version,
            root_pub,
            node_pub,
            offered_caps: CapabilitySet::from_bits_truncate(value.offered_caps),
            advertised_subnets,
            seq: value.seq,
            node_sig,
        })
    }
}

fn encode_governance_sync(gov: &GovernanceSnapshot) -> Option<proto::GovernanceSync> {
    if gov.revocations.is_empty() && gov.grants.is_empty() {
        return None;
    }
    let revocations = gov
        .revocations
        .iter()
        .filter_map(|r| {
            let sig = r.signature_bytes().ok()?;
            Some(proto::RevocationProto {
                root_pub: r.root_pub.0.to_vec(),
                revoked_node_pub: r.revoked_node_pub.0.to_vec(),
                seq: r.seq,
                issued_at_ms: r.issued_at_ms,
                reason: r.reason.clone(),
                root_sig: sig.to_vec(),
            })
        })
        .collect();
    let grants = gov
        .grants
        .iter()
        .filter_map(|g| {
            let sig = g.signature_bytes().ok()?;
            Some(proto::CapabilityGrantProto {
                root_pub: g.root_pub.0.to_vec(),
                target_node_pub: g.target_node_pub.0.to_vec(),
                granted_caps: g.granted_caps,
                seq: g.seq,
                issued_at_ms: g.issued_at_ms,
                root_sig: sig.to_vec(),
            })
        })
        .collect();
    Some(proto::GovernanceSync {
        revocations,
        grants,
    })
}

fn decode_governance_sync(
    sync: Option<proto::GovernanceSync>,
    expected_root: NetworkId,
) -> anyhow::Result<GovernanceSnapshot> {
    let Some(sync) = sync else {
        return Ok(GovernanceSnapshot::default());
    };
    if sync.revocations.len() > 1024 || sync.grants.len() > 2048 {
        bail!("governance sync exceeds entry limit");
    }
    let mut revocations = Vec::with_capacity(sync.revocations.len());
    for rev in sync.revocations {
        let root_arr: [u8; NETWORK_ID_LEN] = rev
            .root_pub
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid governance revocation root_pub"))?;
        if root_arr != expected_root.0 {
            bail!("governance revocation root_pub mismatch");
        }
        let target_arr: [u8; NODE_ID_LEN] = rev
            .revoked_node_pub
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid governance revoked_node_pub"))?;
        revocations.push(verify_raw_revocation(
            &root_arr,
            &target_arr,
            rev.seq,
            rev.issued_at_ms,
            &rev.reason,
            &rev.root_sig,
        )?);
    }
    let mut grants = Vec::with_capacity(sync.grants.len());
    for grant in sync.grants {
        let root_arr: [u8; NETWORK_ID_LEN] = grant
            .root_pub
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid governance grant root_pub"))?;
        if root_arr != expected_root.0 {
            bail!("governance grant root_pub mismatch");
        }
        let target_arr: [u8; NODE_ID_LEN] = grant
            .target_node_pub
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid governance target_node_pub"))?;
        grants.push(verify_raw_grant(
            &root_arr,
            &target_arr,
            grant.granted_caps,
            grant.seq,
            grant.issued_at_ms,
            &grant.root_sig,
        )?);
    }
    Ok(GovernanceSnapshot {
        revocations,
        grants,
    })
}

pub fn encode_governance_update(gov: &GovernanceSnapshot) -> BytesMut {
    let _ = URL_SAFE_NO_PAD;
    encode_governance_sync(gov)
        .unwrap_or_default()
        .encode_bytes_mut()
}

pub fn decode_governance_update(
    buf: &[u8],
    expected_root: NetworkId,
) -> anyhow::Result<GovernanceSnapshot> {
    let msg = proto::GovernanceSync::decode(buf)?;
    decode_governance_sync(Some(msg), expected_root)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerHandshake {
    pub identity: LocalNodeIdentity,
    pub request_id: u64,
    pub governance: GovernanceSnapshot,
}

impl PeerHandshake {
    pub fn encode(&self) -> BytesMut {
        proto::PeerHandshake {
            identity: Some(self.identity.to_proto()),
            request_id: self.request_id,
            governance: encode_governance_sync(&self.governance),
        }
        .encode_bytes_mut()
    }

    pub fn from_slice(buf: &[u8], expected_root: NetworkId) -> anyhow::Result<Self> {
        let message = proto::PeerHandshake::decode(buf)?;
        let identity = message
            .identity
            .ok_or_else(|| anyhow::anyhow!("missing node identity"))?;
        let identity = LocalNodeIdentity::from_proto(identity, Some(expected_root))?;
        let governance = decode_governance_sync(message.governance, expected_root)?;
        Ok(Self {
            identity,
            request_id: message.request_id,
            governance,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeAnnouncement {
    pub identity: LocalNodeIdentity,
    pub direct_peer_ips: Vec<Ipv4Addr>,
    pub governance: GovernanceSnapshot,
}

impl NodeAnnouncement {
    pub fn encode(&self) -> BytesMut {
        proto::NodeAnnouncement {
            identity: Some(self.identity.to_proto()),
            direct_peer_ips: self
                .direct_peer_ips
                .iter()
                .copied()
                .map(Into::into)
                .collect(),
            governance: encode_governance_sync(&self.governance),
        }
        .encode_bytes_mut()
    }

    pub fn from_slice(
        buf: &[u8],
        source: Ipv4Addr,
        expected_root: NetworkId,
    ) -> anyhow::Result<Self> {
        let message = proto::NodeAnnouncement::decode(buf)?;
        if message.direct_peer_ips.len() > MAX_ANNOUNCED_DIRECT_PEERS {
            bail!("node announcement contains too many direct peers")
        }
        let raw_identity = message
            .identity
            .ok_or_else(|| anyhow::anyhow!("missing node identity"))?;
        let identity = LocalNodeIdentity::from_proto(raw_identity, Some(expected_root))?;
        if identity.ip != source {
            bail!(
                "node announcement claimed ip {} mismatches packet source {source}",
                identity.ip
            );
        }
        let governance = decode_governance_sync(message.governance, expected_root)?;
        Ok(Self {
            identity,
            direct_peer_ips: message
                .direct_peer_ips
                .into_iter()
                .map(Ipv4Addr::from)
                .collect(),
            governance,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsForwardPacket {
    pub request_id: u64,
    pub wire_bytes: Vec<u8>,
}

impl DnsForwardPacket {
    pub fn encode_query(&self) -> BytesMut {
        proto::DnsForwardQuery {
            request_id: self.request_id,
            wire_query: self.wire_bytes.clone(),
        }
        .encode_bytes_mut()
    }

    pub fn decode_query(buf: &[u8]) -> anyhow::Result<Self> {
        let msg = proto::DnsForwardQuery::decode(buf)?;
        Ok(Self {
            request_id: msg.request_id,
            wire_bytes: msg.wire_query,
        })
    }

    pub fn encode_response(&self) -> BytesMut {
        proto::DnsForwardResponse {
            request_id: self.request_id,
            wire_response: self.wire_bytes.clone(),
        }
        .encode_bytes_mut()
    }

    pub fn decode_response(buf: &[u8]) -> anyhow::Result<Self> {
        let msg = proto::DnsForwardResponse::decode(buf)?;
        Ok(Self {
            request_id: msg.request_id,
            wire_bytes: msg.wire_response,
        })
    }
}

pub fn encode_nat_info(nat_info: &rustp2p_core::nat::NatInfo) -> proto::NatInfo {
    let nat_type = match nat_info.nat_type {
        rustp2p_core::nat::NatType::Cone => proto::NatType::Cone,
        rustp2p_core::nat::NatType::Symmetric => proto::NatType::Symmetric,
    };

    proto::NatInfo {
        nat_type: nat_type.into(),
        public_ips: nat_info.public_ips.iter().map(|v| (*v).into()).collect(),
        public_udp_ports: nat_info
            .public_udp_ports
            .iter()
            .map(|v| (*v).into())
            .collect(),
        public_port_range: nat_info.public_port_range.into(),
        local_ipv4s: nat_info.local_ipv4s.iter().map(|v| (*v).into()).collect(),
        ipv6: nat_info.ipv6.map(|v| v.octets().to_vec()),
        local_udp_ports: nat_info
            .local_udp_ports
            .iter()
            .map(|v| (*v).into())
            .collect(),
        local_tcp_port: nat_info.local_tcp_port.into(),
        public_tcp_port: nat_info.public_tcp_port.into(),
    }
}

pub fn decode_nat_info(msg: proto::NatInfo) -> anyhow::Result<rustp2p_core::nat::NatInfo> {
    let nat_type = match msg.nat_type() {
        proto::NatType::Cone => rustp2p_core::nat::NatType::Cone,
        proto::NatType::Symmetric => rustp2p_core::nat::NatType::Symmetric,
    };
    let ipv6: Option<[u8; 16]> = msg.ipv6.and_then(|v| v.as_slice().try_into().ok());

    let validate_port = |p: u32| -> anyhow::Result<u16> {
        u16::try_from(p).map_err(|_| anyhow::anyhow!("invalid port number: {}", p))
    };

    let public_udp_ports: Result<Vec<_>, _> = msg
        .public_udp_ports
        .into_iter()
        .map(validate_port)
        .collect();
    let local_udp_ports: Result<Vec<_>, _> =
        msg.local_udp_ports.into_iter().map(validate_port).collect();

    Ok(rustp2p_core::nat::NatInfo {
        nat_type,
        public_ips: msg.public_ips.into_iter().map(|v| v.into()).collect(),
        public_udp_ports: public_udp_ports?,
        mapping_tcp_addr: vec![],
        mapping_udp_addr: vec![],
        public_port_range: validate_port(msg.public_port_range)?,
        local_ipv4: msg
            .local_ipv4s
            .first()
            .map(|v| (*v).into())
            .unwrap_or(Ipv4Addr::UNSPECIFIED),
        local_ipv4s: msg.local_ipv4s.into_iter().map(|v| v.into()).collect(),
        ipv6: ipv6.map(Ipv6Addr::from),
        local_udp_ports: local_udp_ports?,
        local_tcp_port: validate_port(msg.local_tcp_port)?,
        public_tcp_port: validate_port(msg.public_tcp_port)?,
        stun_mapped_ports: vec![],
    })
}

#[derive(Clone, Debug)]
pub struct PunchInfo {
    pub nat_info: rustp2p_core::nat::NatInfo,
    pub punch_model: PunchPolicySet,
}

impl PunchInfo {
    pub fn from_slice(buf: &[u8]) -> anyhow::Result<Self> {
        let msg = proto::PunchInfo::decode(buf)?;
        let Some(nat_info) = msg.nat_info else {
            bail!("Punched info decode failed.");
        };
        let nat_info = decode_nat_info(nat_info)?;
        let punch_model = decode_punch_model(msg.punch_model);
        Ok(Self {
            nat_info,
            punch_model,
        })
    }
    pub fn encode(&self) -> BytesMut {
        let message = proto::PunchInfo {
            nat_info: Some(encode_nat_info(&self.nat_info)),
            punch_model: encode_punch_model(&self.punch_model),
        };
        message.encode_bytes_mut()
    }
}

const IPV4_TCP: u32 = 1 << 0;
const IPV4_UDP: u32 = 1 << 1;
const IPV6_TCP: u32 = 1 << 2;
const IPV6_UDP: u32 = 1 << 3;

fn encode_punch_model(model: &PunchPolicySet) -> u32 {
    let mut bits = 0;
    for (policy, bit) in [
        (PunchPolicy::IPv4Tcp, IPV4_TCP),
        (PunchPolicy::IPv4Udp, IPV4_UDP),
        (PunchPolicy::IPv6Tcp, IPV6_TCP),
        (PunchPolicy::IPv6Udp, IPV6_UDP),
    ] {
        if model.is_match(policy) {
            bits |= bit;
        }
    }
    bits
}

fn decode_punch_model(bits: u32) -> PunchPolicySet {
    if bits == 0 {
        return PunchPolicySet::all();
    }
    let mut model = PunchPolicySet::empty();
    for (policy, bit) in [
        (PunchPolicy::IPv4Tcp, IPV4_TCP),
        (PunchPolicy::IPv4Udp, IPV4_UDP),
        (PunchPolicy::IPv6Tcp, IPV6_TCP),
        (PunchPolicy::IPv6Udp, IPV6_UDP),
    ] {
        if bits & bit != 0 {
            model.or(policy);
        }
    }
    model
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::governance::RevocationRecord;
    use crate::identity::NetworkRootFile;

    #[test]
    fn signed_handshake_and_announcement_round_trip_and_reject_tamper() {
        let root = NetworkRootFile::generate("mesh-a", None).unwrap();
        let node = NodeKeypair::generate().unwrap();
        let tpl = NodeIdentityTemplate {
            name: "node-a".to_string(),
            version: "0.1.0".to_string(),
            root_pub: root.root_pub,
            keypair: node.clone(),
            offered_caps: CapabilitySet::L3_MESH.union(CapabilitySet::SUBNET_EXPORT),
            advertised_subnets: vec!["192.168.10.0/24".parse().unwrap()],
        };
        let mut signed = tpl.with_ip(Ipv4Addr::new(100, 64, 1, 2), None, 1);
        let rev =
            RevocationRecord::sign(&root, node.public_id(), 1, 1000, "test".to_string()).unwrap();
        let handshake = PeerHandshake {
            identity: signed.clone(),
            request_id: 42,
            governance: GovernanceSnapshot {
                revocations: vec![rev],
                grants: vec![],
            },
        };
        let encoded = handshake.encode();
        let decoded = PeerHandshake::from_slice(&encoded, root.root_pub).unwrap();
        assert_eq!(decoded, handshake);

        // Tamper IP breaks signature
        signed.ip = Ipv4Addr::new(100, 64, 1, 9);
        let tampered_hs = PeerHandshake {
            identity: signed,
            request_id: 43,
            governance: GovernanceSnapshot::default(),
        }
        .encode();
        assert!(PeerHandshake::from_slice(&tampered_hs, root.root_pub).is_err());
    }

    #[test]
    fn punch_hash_is_domain_separated() {
        let root_a = NetworkRootFile::generate("a", None).unwrap();
        let root_b = NetworkRootFile::generate("b", None).unwrap();
        let h = network_punch_hash(&root_a.root_pub.0);
        assert!(network_punch_hash_matches(&root_a.root_pub.0, &h));
        assert!(!network_punch_hash_matches(&root_b.root_pub.0, &h));
        assert!(!network_punch_hash_matches(&root_a.root_pub.0, &h[..8]));
    }
}
