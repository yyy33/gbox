use crate::identity::{NETWORK_ID_LEN, NetworkId, NodePublicId, conflict_mapping_pool};
use crate::nat::{NetInput, SubnetMapping};
use ipnet::Ipv4Net;
use ring::digest::{SHA256, digest};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};

#[derive(Clone, Debug)]
pub struct NetworkConflictInput {
    pub root_pub: NetworkId,
    pub local_v4: Ipv4Addr,
    pub local_net_v4: Ipv4Net,
    pub static_inputs: Vec<NetInput>,
    pub manual_mappings: Vec<SubnetMapping>,
    pub auto_sync_subnet: bool,
    pub auto_conflict_nat: bool,
    /// (peer_ip, peer_node_pub, authorized_advertised_subnets)
    pub peer_subnets: Vec<(Ipv4Addr, NodePublicId, Vec<Ipv4Net>)>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NetworkConflictPlan {
    pub gossip_routes: Vec<NetInput>,
    pub consumer_mappings: Vec<SubnetMapping>,
}

/// 采集宿主机物理网卡上的 IPv4 网段，排除回环口及当前活跃虚拟网卡地址。
pub fn collect_physical_ipv4_subnets(virtual_ips: &[Ipv4Addr]) -> Vec<Ipv4Net> {
    let mut nets = Vec::new();
    let Ok(ifaddrs) = getifaddrs::getifaddrs() else {
        return nets;
    };
    let virtual_set: HashSet<Ipv4Addr> = virtual_ips.iter().copied().collect();
    for iface in ifaddrs {
        if iface.flags.contains(getifaddrs::InterfaceFlags::LOOPBACK) {
            continue;
        }
        if let Some(IpAddr::V4(addr)) = iface.address.ip_addr()
            && !virtual_set.contains(&addr)
            && !addr.is_loopback()
            && !addr.is_unspecified()
            && let Some(IpAddr::V4(mask)) = iface.address.netmask()
            && let Ok(net) = Ipv4Net::with_netmask(addr, mask)
        {
            let net = net.trunc();
            if !nets.contains(&net) {
                nets.push(net);
            }
        }
    }
    nets
}

/// 跨全部活跃虚拟网络计算无冲突路由与本机透明 NAT 映射方案（100.124.0.0/14）。
pub fn compute_conflict_plans(
    physical_subnets: &[Ipv4Net],
    networks: &[NetworkConflictInput],
) -> Vec<(NetworkId, NetworkConflictPlan)> {
    let mut claimed: Vec<Ipv4Net> = physical_subnets.to_vec();
    for net in networks {
        push_unique_net(&mut claimed, net.local_net_v4.trunc());
        for static_route in &net.static_inputs {
            push_unique_net(&mut claimed, static_route.net.trunc());
        }
        for manual in &net.manual_mappings {
            push_unique_net(&mut claimed, manual.mapped.trunc());
        }
    }

    let mut ordered: Vec<&NetworkConflictInput> = networks.iter().collect();
    ordered.sort_by_key(|n| n.root_pub);

    let mut result = Vec::with_capacity(ordered.len());
    for net in ordered {
        let mut plan = NetworkConflictPlan::default();
        if !net.auto_sync_subnet {
            result.push((net.root_pub, plan));
            continue;
        }
        let mut peers = net.peer_subnets.clone();
        peers.sort_by_key(|(ip, pub_id, _)| (*ip, *pub_id));
        for (peer_ip, peer_pub, subnets) in peers {
            for raw_subnet in subnets {
                let actual = raw_subnet.trunc();
                if net
                    .static_inputs
                    .iter()
                    .any(|s| nets_overlap(s.net.trunc(), actual))
                {
                    continue;
                }
                let overlaps_existing = claimed
                    .iter()
                    .any(|existing| nets_overlap(*existing, actual));
                if !overlaps_existing {
                    claimed.push(actual);
                    plan.gossip_routes.push(NetInput {
                        net: actual,
                        target_ip: peer_ip,
                    });
                    continue;
                }
                if !net.auto_conflict_nat {
                    continue;
                }
                if let Some(mapped) =
                    allocate_conflict_mapped_net(&net.root_pub.0, &peer_pub.0, actual, &claimed)
                {
                    claimed.push(mapped);
                    plan.consumer_mappings
                        .push(SubnetMapping { mapped, actual });
                    plan.gossip_routes.push(NetInput {
                        net: mapped,
                        target_ip: peer_ip,
                    });
                } else {
                    log::warn!(
                        "conflict NAT pool {} exhausted for peer {peer_ip} subnet {actual}",
                        conflict_mapping_pool()
                    );
                }
            }
        }
        result.push((net.root_pub, plan));
    }
    result
}

fn push_unique_net(list: &mut Vec<Ipv4Net>, net: Ipv4Net) {
    if !list.contains(&net) {
        list.push(net);
    }
}

fn nets_overlap(left: Ipv4Net, right: Ipv4Net) -> bool {
    left.contains(&right.network()) || right.contains(&left.network())
}

fn allocate_conflict_mapped_net(
    root_pub: &[u8; NETWORK_ID_LEN],
    peer_pub: &[u8; NETWORK_ID_LEN],
    actual: Ipv4Net,
    claimed: &[Ipv4Net],
) -> Option<Ipv4Net> {
    let pool = conflict_mapping_pool();
    if actual.prefix_len() < pool.prefix_len() || actual.prefix_len() > 30 {
        return None;
    }
    let shift = 32 - u32::from(actual.prefix_len());
    let block_size = 1u32 << shift;
    let pool_hosts = 1u32 << (32 - u32::from(pool.prefix_len()));
    let slots = pool_hosts / block_size;
    if slots == 0 {
        return None;
    }
    let mut input = Vec::with_capacity(80);
    input.extend_from_slice(b"GBOX-CONFLICT-NAT-V2\0");
    input.extend_from_slice(root_pub);
    input.extend_from_slice(peer_pub);
    input.extend_from_slice(&actual.network().octets());
    input.push(actual.prefix_len());
    let d = digest(&SHA256, &input);
    let start_slot =
        u32::from_be_bytes([d.as_ref()[0], d.as_ref()[1], d.as_ref()[2], d.as_ref()[3]]) % slots;
    let pool_base = u32::from(pool.network());
    for attempt in 0..slots {
        let slot = (start_slot + attempt) % slots;
        let addr = Ipv4Addr::from(pool_base + slot * block_size);
        let candidate = Ipv4Net::new_assert(addr, actual.prefix_len());
        if !claimed
            .iter()
            .any(|existing| nets_overlap(*existing, candidate))
        {
            return Some(candidate);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_physical_and_cross_network_subnet_conflicts_inside_dedicated_pool() {
        let root_a = NetworkId([0xaa; 32]);
        let root_b = NetworkId([0xbb; 32]);
        let peer_a = NodePublicId([1; 32]);
        let peer_b = NodePublicId([2; 32]);
        let lan: Ipv4Net = "192.168.1.0/24".parse().unwrap();
        let non_conflict: Ipv4Net = "172.22.10.0/24".parse().unwrap();

        let nets = vec![
            NetworkConflictInput {
                root_pub: root_a,
                local_v4: Ipv4Addr::new(100, 64, 1, 2),
                local_net_v4: "100.64.1.0/24".parse().unwrap(),
                static_inputs: vec![],
                manual_mappings: vec![],
                auto_sync_subnet: true,
                auto_conflict_nat: true,
                peer_subnets: vec![(
                    Ipv4Addr::new(100, 64, 1, 3),
                    peer_a,
                    vec![lan, non_conflict],
                )],
            },
            NetworkConflictInput {
                root_pub: root_b,
                local_v4: Ipv4Addr::new(100, 64, 2, 2),
                local_net_v4: "100.64.2.0/24".parse().unwrap(),
                static_inputs: vec![],
                manual_mappings: vec![],
                auto_sync_subnet: true,
                auto_conflict_nat: true,
                peer_subnets: vec![(Ipv4Addr::new(100, 64, 2, 3), peer_b, vec![lan])],
            },
        ];

        let plans = compute_conflict_plans(&[lan], &nets);
        let (_, plan_a) = &plans[0];
        let (_, plan_b) = &plans[1];

        let pool = conflict_mapping_pool();
        assert_eq!(plan_a.consumer_mappings.len(), 1);
        assert_eq!(plan_a.consumer_mappings[0].actual, lan);
        assert!(pool.contains(&plan_a.consumer_mappings[0].mapped.network()));
        assert!(
            plan_a
                .gossip_routes
                .iter()
                .any(|r| r.net == non_conflict && r.target_ip == Ipv4Addr::new(100, 64, 1, 3))
        );
        assert!(
            plan_a
                .gossip_routes
                .iter()
                .any(|r| r.net == plan_a.consumer_mappings[0].mapped)
        );

        assert_eq!(plan_b.consumer_mappings.len(), 1);
        assert_eq!(plan_b.consumer_mappings[0].actual, lan);
        assert!(pool.contains(&plan_b.consumer_mappings[0].mapped.network()));
        assert_ne!(
            plan_a.consumer_mappings[0].mapped,
            plan_b.consumer_mappings[0].mapped
        );
    }
}
