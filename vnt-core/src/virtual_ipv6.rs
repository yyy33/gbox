use ipnet::Ipv6Net;
use pnet_packet::ip::IpNextHeaderProtocols;
use pnet_packet::ipv6::Ipv6Packet;
use std::net::Ipv6Addr;

pub const DEFAULT_ULA_PREFIX_LEN: u8 = 64;
pub const ROUTE: &str = "ff00::/8";

pub fn is_ula(ip: Ipv6Addr) -> bool {
    (ip.octets()[0] & 0xfe) == 0xfc
}

pub fn packet(buf: &[u8]) -> Option<Ipv6Packet<'_>> {
    let ip = Ipv6Packet::new(buf)?;
    if ip.get_version() != 6 || buf.len() < 40 + usize::from(ip.get_payload_length()) {
        return None;
    }
    Some(ip)
}

/// Only the host OS routes to `ff00::/8` and the network's active ULA `/64`
/// should be accepted for overlay ULA/multicast delivery.
pub fn is_allowed_overlay_destination(dest: Ipv6Addr, network_ula: Option<Ipv6Net>) -> bool {
    if dest.is_multicast() {
        return true;
    }
    network_ula.is_some_and(|prefix| prefix.contains(&dest))
}

pub(crate) fn is_ndp(buf: &[u8]) -> bool {
    let Some((offset, fragmented)) = icmp_offset(buf) else {
        return false;
    };
    !fragmented && matches!(buf.get(offset), Some(133..=137))
}

pub(crate) fn icmp_offset(buf: &[u8]) -> Option<(usize, bool)> {
    let ip = packet(buf)?;
    let end = 40 + usize::from(ip.get_payload_length());
    let mut next = ip.get_next_header();
    let mut offset = 40;
    let mut fragmented = false;
    for _ in 0..16 {
        if next == IpNextHeaderProtocols::Icmpv6 {
            return (offset < end).then_some((offset, fragmented));
        }
        let header = buf.get(offset..end)?;
        let len = match next.0 {
            0 | 43 | 60 => (usize::from(*header.get(1)?) + 1) * 8,
            44 => {
                if header.len() < 8 {
                    return None;
                }
                let frag = u16::from_be_bytes([header[2], header[3]]);
                if (frag & 0xfff8) != 0 || (frag & 0x0001) != 0 {
                    fragmented = true;
                }
                8
            }
            51 => (usize::from(*header.get(1)?) + 2) * 4,
            _ => return None,
        };
        if header.len() < len {
            return None;
        }
        next = pnet_packet::ip::IpNextHeaderProtocol::new(*header.first()?);
        offset += len;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{NodeKeypair, derive_network_v6_ula, derive_node_v6_ula};

    #[test]
    fn ula_prefix_and_destination_validation() {
        let root_pub = [0x42u8; 32];
        let ula = derive_network_v6_ula(&root_pub);
        assert_eq!(ula.prefix_len(), DEFAULT_ULA_PREFIX_LEN);
        assert!(is_ula(ula.network()));

        let node = NodeKeypair::generate().unwrap();
        let addr = derive_node_v6_ula(&root_pub, &node.public_id().0, ula);
        assert!(is_ula(addr));
        assert!(is_allowed_overlay_destination(addr, Some(ula)));
        assert!(is_allowed_overlay_destination(
            "ff02::1".parse().unwrap(),
            Some(ula)
        ));
        assert!(!is_allowed_overlay_destination(
            "2001:db8::1".parse().unwrap(),
            Some(ula)
        ));
    }

    #[test]
    fn detects_ndp_across_hop_by_hop_extension_header() {
        let root_pub = [0x11u8; 32];
        let ula = derive_network_v6_ula(&root_pub);
        let src = derive_node_v6_ula(&root_pub, &[0x22u8; 32], ula);
        let mut pkt = [0u8; 40 + 8 + 24];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&32u16.to_be_bytes());
        pkt[6] = 0; // Hop-by-Hop
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&"ff02::1".parse::<Ipv6Addr>().unwrap().octets());
        pkt[40] = IpNextHeaderProtocols::Icmpv6.0;
        pkt[41] = 0; // 8 bytes
        pkt[48] = 135; // Neighbor Solicitation
        assert!(is_ndp(&pkt));
    }
}
