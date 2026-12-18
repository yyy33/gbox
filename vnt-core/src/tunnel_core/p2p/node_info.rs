use crate::capabilities::CapabilitySet;
use crate::governance::GovernanceState;
use crate::identity::NodePublicId;
use ipnet::Ipv4Net;
use parking_lot::RwLock;
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeInfo {
    pub ip: Ipv4Addr,
    pub ipv6: Option<Ipv6Addr>,
    pub node_pub: NodePublicId,
    pub name: String,
    pub version: String,
    pub offered_caps: CapabilitySet,
    pub effective_caps: CapabilitySet,
    pub advertised_subnets: Vec<Ipv4Net>,
    pub seq: u64,
}

#[derive(Default)]
struct NodeInfoInner {
    by_ip: HashMap<Ipv4Addr, NodeInfo>,
    by_ipv6: HashMap<Ipv6Addr, Ipv4Addr>,
    by_pub: HashMap<[u8; 32], Ipv4Addr>,
}

pub(crate) struct RefreshCapsOutcome {
    pub changed: bool,
    pub revoked_ips: Vec<Ipv4Addr>,
}

#[derive(Clone, Default)]
pub(crate) struct NodeInfoMap {
    inner: Arc<RwLock<NodeInfoInner>>,
}

impl NodeInfoMap {
    fn reindex_remove(inner: &mut NodeInfoInner, old: &NodeInfo) {
        if let Some(v6) = old.ipv6
            && inner.by_ipv6.get(&v6) == Some(&old.ip)
        {
            inner.by_ipv6.remove(&v6);
        }
        if inner.by_pub.get(&old.node_pub.0) == Some(&old.ip) {
            inner.by_pub.remove(&old.node_pub.0);
        }
    }

    fn reindex_insert(inner: &mut NodeInfoInner, node: &NodeInfo) {
        if let Some(v6) = node.ipv6 {
            inner.by_ipv6.insert(v6, node.ip);
        }
        inner.by_pub.insert(node.node_pub.0, node.ip);
    }

    /// Inserts the latest identity for one virtual IP and reports whether the
    /// effective identity/capabilities/subnets changed.
    pub fn upsert(&self, node: NodeInfo) -> bool {
        let mut guard = self.inner.write();
        if guard.by_ip.get(&node.ip) == Some(&node) {
            return false;
        }
        if let Some(prev) = guard.by_ip.insert(node.ip, node.clone()) {
            Self::reindex_remove(&mut guard, &prev);
        }
        Self::reindex_insert(&mut guard, &node);
        true
    }

    pub fn get(&self, ip: &Ipv4Addr) -> Option<NodeInfo> {
        self.inner.read().by_ip.get(ip).cloned()
    }

    pub fn peer_by_ipv6(&self, ipv6: &Ipv6Addr) -> Option<Ipv4Addr> {
        self.inner.read().by_ipv6.get(ipv6).copied()
    }

    pub fn list(&self) -> Vec<NodeInfo> {
        self.inner.read().by_ip.values().cloned().collect()
    }

    pub fn remove(&self, ip: &Ipv4Addr) -> Option<NodeInfo> {
        let mut guard = self.inner.write();
        let removed = guard.by_ip.remove(ip)?;
        Self::reindex_remove(&mut guard, &removed);
        Some(removed)
    }

    pub fn remove_by_pub(&self, node_pub: &[u8; 32]) -> Option<NodeInfo> {
        let mut guard = self.inner.write();
        let ip = guard.by_pub.get(node_pub).copied()?;
        let removed = guard.by_ip.remove(&ip)?;
        Self::reindex_remove(&mut guard, &removed);
        Some(removed)
    }

    pub fn clear(&self) {
        let mut guard = self.inner.write();
        guard.by_ip.clear();
        guard.by_ipv6.clear();
        guard.by_pub.clear();
    }

    /// 根据治理状态与消费端信任策略重算全部已知节点的有效能力集；返回是否发生变更。
    pub fn refresh_effective_caps(
        &self,
        governance: &GovernanceState,
        consumer_trust: CapabilitySet,
    ) -> RefreshCapsOutcome {
        let mut guard = self.inner.write();
        let mut changed = false;
        let revoked_ips: Vec<Ipv4Addr> = guard
            .by_ip
            .values()
            .filter(|node| governance.is_revoked(&node.node_pub.0))
            .map(|node| node.ip)
            .collect();
        let mut purged_ips = Vec::with_capacity(revoked_ips.len());
        for ip in revoked_ips {
            if let Some(removed) = guard.by_ip.remove(&ip) {
                Self::reindex_remove(&mut guard, &removed);
                purged_ips.push(ip);
                changed = true;
            }
        }
        for node in guard.by_ip.values_mut() {
            let grant = governance.granted_capabilities(&node.node_pub.0);
            let new_eff = CapabilitySet::effective(node.offered_caps, grant, consumer_trust);
            if node.effective_caps != new_eff {
                node.effective_caps = new_eff;
                changed = true;
            }
        }
        RefreshCapsOutcome {
            changed,
            revoked_ips: purged_ips,
        }
    }

    pub fn disallowed_relay_ips(&self) -> HashSet<Ipv4Addr> {
        self.inner
            .read()
            .by_ip
            .values()
            .filter(|n| !n.effective_caps.contains(CapabilitySet::ANCHOR_RELAY))
            .map(|n| n.ip)
            .collect()
    }

    pub fn remote_dns_peers(&self) -> Vec<Ipv4Addr> {
        self.inner
            .read()
            .by_ip
            .values()
            .filter(|n| n.effective_caps.contains(CapabilitySet::REMOTE_DNS))
            .map(|n| n.ip)
            .collect()
    }

    pub fn public_egress_peers(&self) -> Vec<Ipv4Addr> {
        self.inner
            .read()
            .by_ip
            .values()
            .filter(|n| n.effective_caps.contains(CapabilitySet::PUBLIC_EGRESS))
            .map(|n| n.ip)
            .collect()
    }

    pub fn authorized_exported_subnets(&self) -> Vec<(Ipv4Addr, NodePublicId, Vec<Ipv4Net>)> {
        self.inner
            .read()
            .by_ip
            .values()
            .filter(|n| n.effective_caps.contains(CapabilitySet::SUBNET_EXPORT))
            .filter(|n| !n.advertised_subnets.is_empty())
            .map(|n| (n.ip, n.node_pub, n.advertised_subnets.clone()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(name: &str) -> NodeInfo {
        NodeInfo {
            ip: Ipv4Addr::new(100, 64, 1, 2),
            ipv6: Some("fd11:2233:4455:1::2".parse().unwrap()),
            node_pub: NodePublicId([7u8; 32]),
            name: name.to_string(),
            version: "0.1.0".to_string(),
            offered_caps: CapabilitySet::DEFAULT_OFFER,
            effective_caps: CapabilitySet::DEFAULT_OFFER,
            advertised_subnets: Vec::new(),
            seq: 1,
        }
    }

    #[test]
    fn latest_node_identity_replaces_the_previous_value() {
        let nodes = NodeInfoMap::default();
        assert!(nodes.upsert(node("before")));
        assert!(!nodes.upsert(node("before")));
        assert!(nodes.upsert(node("after")));
        assert_eq!(
            nodes.get(&Ipv4Addr::new(100, 64, 1, 2)),
            Some(node("after"))
        );
        assert_eq!(
            nodes.peer_by_ipv6(&"fd11:2233:4455:1::2".parse().unwrap()),
            Some(Ipv4Addr::new(100, 64, 1, 2))
        );
    }

    #[test]
    fn remove_and_clear_release_node_identities() {
        let nodes = NodeInfoMap::default();
        let info = node("peer");
        nodes.upsert(info.clone());
        assert_eq!(nodes.remove(&info.ip), Some(info.clone()));
        assert!(nodes.get(&info.ip).is_none());
        assert!(nodes.peer_by_ipv6(&info.ipv6.unwrap()).is_none());

        nodes.upsert(info.clone());
        nodes.clear();
        assert!(nodes.list().is_empty());
    }
}
