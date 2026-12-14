//! Real encrypted transports with in-memory virtual-device channels; no OS adapter required.
use super::*;
use crate::protocol::ip_packet_protocol::HEAD_LENGTH;
use crate::protocol::transmission::TransmissionBytes;
use crate::utils::task_control::TaskGroupManager;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::time::Duration;

fn ipv6(source_v6: std::net::Ipv6Addr, destination: std::net::Ipv6Addr) -> TransmissionBytes {
    let mut data = TransmissionBytes::with_capacity(HEAD_LENGTH + 14, 1600);
    let mut bytes = vec![0u8; 1280];
    bytes[0] = 0x60;
    bytes[4..6].copy_from_slice(&1240u16.to_be_bytes());
    bytes[6] = 17;
    bytes[7] = 64;
    bytes[8..24].copy_from_slice(&source_v6.octets());
    bytes[24..40].copy_from_slice(&destination.octets());
    bytes[40..].fill(0xab);
    data.put(&bytes).unwrap();
    data
}

async fn exercise_ipv6_transports(features: bool) {
    let modes = [
        DeviceMode::Tun,
        DeviceMode::Tun,
        DeviceMode::Tap,
        DeviceMode::Tap,
    ];
    let sockets = (0..4)
        .map(|_| {
            loop {
                let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
                if let Ok(tcp) = TcpListener::bind(udp.local_addr().unwrap()) {
                    break (udp, tcp);
                }
            }
        })
        .collect::<Vec<_>>();
    let ports = sockets
        .iter()
        .map(|(udp, _)| udp.local_addr().unwrap().port())
        .collect::<Vec<_>>();
    drop(sockets);
    let root = crate::identity::NetworkRootFile::generate(&format!("ipv6-test-{}", ports[0]), None)
        .unwrap();
    let psk = root.network_psk().unwrap();
    let mut managers = Vec::new();
    let mut guards = Vec::new();
    let mut receivers = Vec::new();
    for (index, mode) in modes.into_iter().enumerate() {
        let offer_capabilities = if index == 1 {
            crate::capabilities::CapabilitySet::L3_MESH
                .union(crate::capabilities::CapabilitySet::ANCHOR_RELAY)
        } else {
            crate::capabilities::CapabilitySet::DEFAULT_OFFER
        };
        let config = Config {
            network_name: root.network_name.clone(),
            root_pub: Some(root.root_pub),
            network_psk: Some(psk),
            ula_prefix: Some(root.ula_prefix_v6),
            offer_capabilities,
            device_id: format!("ipv6-{index}"),
            device_name: format!("ipv6-{index}"),
            ip: Some(format!("10.26.0.{}/24", index + 2).parse().unwrap()),
            device_mode: mode,
            password: features.then(|| "ipv6-test-password".to_string()),
            compress: features,
            fec: features && cfg!(feature = "fec"),
            no_punch: true,
            no_broadcast: true,
            tunnel_addr: vec![SocketAddr::from((Ipv4Addr::LOCALHOST, ports[index]))],
            peer_address: ports
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != index)
                .map(|(_, port)| format!("tcp://127.0.0.1:{port}").parse().unwrap())
                .collect(),
            ..Config::default()
        };
        let owner = TaskGroupManager::new();
        let (group, guard) = owner.create_task().unwrap();
        let (routes, routes_rx) = tokio::sync::watch::channel(vec![]);
        let mut manager = NetworkManager::create_network(
            Box::new(config),
            group,
            Arc::new(InstanceLog::new("ipv6-test")),
            routes,
        )
        .await
        .unwrap();
        manager.current_network().await.unwrap();
        receivers.push(manager.tun_receiver.take().unwrap().receiver);
        managers.push(manager);
        guards.push((owner, guard, routes_rx));
    }
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if managers.iter().enumerate().all(|(i, manager)| {
                (0..4).filter(|j| *j != i).all(|j| {
                    manager
                        .vnt_api()
                        .find_route(&Ipv4Addr::new(10, 26, 0, j as u8 + 2))
                        .is_some()
                })
            }) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("loopback direct routes");

    // Force both raw IPv6 and Ethernet traffic through a third node, while
    // other pairs continue to exercise their direct routes.
    for (source, rule) in [(0, "10.26.0.5,10.26.0.3"), (3, "10.26.0.2,10.26.0.3")] {
        let mut policy = (**managers[source].runtime_policy.load()).clone();
        policy.turn = Arc::new(vec![rule.parse().unwrap()]);
        managers[source].runtime_policy.store(policy);
    }

    // TAP learns each TUN's MAC from an actual NS/NA exchange, as an OS would.
    // The other TAP also sees the flooded NS and learns the requesting TAP's MAC.
    for source in [2, 3] {
        for dest in [0, 1] {
            let source_net = managers[source].current_network().await.unwrap();
            let dest_net = managers[dest].current_network().await.unwrap();
            let mut ns = crate::ethernet::tests::ipv6_ns(dest_net.ipv6.unwrap(), false, false);
            ns[6..12].copy_from_slice(&crate::ethernet::mac_from_ip(source_net.ip).octets());
            let mut frame = TransmissionBytes::with_capacity(HEAD_LENGTH, HEAD_LENGTH + ns.len());
            frame.put(&ns).unwrap();
            managers[source]
                .enhanced_outbound
                .as_ref()
                .unwrap()
                .ethernet_outbound(frame)
                .await;
            let reply = tokio::time::timeout(Duration::from_secs(3), receivers[source].recv())
                .await
                .unwrap()
                .unwrap();
            let info = crate::ethernet::parse_frame(&reply).unwrap();
            assert_eq!(info.source, crate::ethernet::mac_from_ip(dest_net.ip));
            assert_eq!(reply[info.payload_offset + 40], 136);
            let other = if source == 2 { 3 } else { 2 };
            let request = tokio::time::timeout(Duration::from_secs(3), receivers[other].recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(request.as_ref(), ns);
        }
    }

    for source in 0..4 {
        for dest in 0..4 {
            if source == dest {
                continue;
            }
            let net = managers[source].current_network().await.unwrap();
            let target_net = managers[dest].current_network().await.unwrap();
            let packet = ipv6(net.ipv6.unwrap(), target_net.ipv6.unwrap());
            let expected = packet.as_ref().to_vec();
            let outbound = managers[source].enhanced_outbound.as_ref().unwrap();
            if modes[source] == DeviceMode::Tap {
                let target_net = managers[dest].current_network().await.unwrap();
                outbound
                    .ethernet_outbound(
                        crate::ethernet::wrap_ipv6(packet, net.ip, &target_net).unwrap(),
                    )
                    .await;
            } else {
                outbound.ip_outbound(packet).await;
            }
            let received = tokio::time::timeout(Duration::from_secs(3), receivers[dest].recv())
                .await
                .unwrap()
                .unwrap();
            let received = if modes[dest] == DeviceMode::Tap {
                crate::ethernet::strip_ip(received).unwrap()
            } else {
                received
            };
            assert_eq!(
                received.as_ref(),
                expected,
                "{source}->{dest}, features={features}"
            );
        }
    }

    // Arbitrary IPv6 addresses remain transparent between TAP endpoints.
    let source_net = managers[2].current_network().await.unwrap();
    let dest_net = managers[3].current_network().await.unwrap();
    let arbitrary = ipv6(source_net.ipv6.unwrap(), "2001:db8::1234".parse().unwrap());
    let expected = arbitrary.as_ref().to_vec();
    managers[2]
        .enhanced_outbound
        .as_ref()
        .unwrap()
        .ethernet_outbound(crate::ethernet::wrap_ipv6(arbitrary, source_net.ip, &dest_net).unwrap())
        .await;
    let received = tokio::time::timeout(Duration::from_secs(3), receivers[3].recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        crate::ethernet::strip_ip(received).unwrap().as_ref(),
        expected
    );

    // A TAP can host any IPv6, including a derived-looking address whose suffix
    // names a different node. The destination MAC, not that suffix, owns the frame.
    let tun0_v6 = managers[0].current_network().await.unwrap().ipv6.unwrap();
    let misleading = ipv6(source_net.ipv6.unwrap(), tun0_v6);
    let expected = misleading.as_ref().to_vec();
    managers[2]
        .enhanced_outbound
        .as_ref()
        .unwrap()
        .ethernet_outbound(
            crate::ethernet::wrap_ipv6(misleading, source_net.ip, &dest_net).unwrap(),
        )
        .await;
    let received = tokio::time::timeout(Duration::from_secs(3), receivers[3].recv())
        .await
        .expect("TAP destination MAC must override the IPv6 suffix")
        .unwrap();
    assert_eq!(
        crate::ethernet::strip_ip(received).unwrap().as_ref(),
        expected
    );
    assert!(
        receivers[0].try_recv().is_err(),
        "IPv6 suffix must not redirect a TAP frame to a TUN node"
    );

    // Unknown unicast is flooded. A TUN must still apply the destination MAC
    // filter rather than consume a frame addressed to some other L2 device.
    let unknown = ipv6(source_net.ipv6.unwrap(), tun0_v6);
    let mut frame = crate::ethernet::wrap_ipv6(unknown, source_net.ip, &dest_net).unwrap();
    frame[..6].copy_from_slice(&[2, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
    let expected = frame.as_ref().to_vec();
    managers[2]
        .enhanced_outbound
        .as_ref()
        .unwrap()
        .ethernet_outbound(frame)
        .await;
    let flooded = tokio::time::timeout(Duration::from_secs(3), receivers[3].recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(flooded.as_ref(), expected);
    assert!(
        tokio::time::timeout(Duration::from_millis(100), receivers[0].recv())
            .await
            .is_err()
    );

    let ns = crate::ethernet::tests::ipv6_ns(tun0_v6, false, true);
    let mut frame = TransmissionBytes::with_capacity(HEAD_LENGTH, HEAD_LENGTH + ns.len());
    frame.put(&ns).unwrap();
    managers[2]
        .enhanced_outbound
        .as_ref()
        .unwrap()
        .ethernet_outbound(frame)
        .await;
    let reply = tokio::time::timeout(Duration::from_secs(3), receivers[2].recv())
        .await
        .unwrap()
        .unwrap();
    let info = crate::ethernet::parse_frame(&reply).unwrap();
    assert_eq!(info.payload_offset, 18);
    assert_eq!(reply[info.payload_offset + 40], 136);
    assert!(receivers[0].try_recv().is_err());
    // Other TAPs also receive the flooded solicitation; clear it before the data multicast checks.
    let _ = tokio::time::timeout(Duration::from_secs(3), receivers[3].recv())
        .await
        .unwrap();

    let net = managers[0].current_network().await.unwrap();
    let multicast = "ff02::1234".parse().unwrap();
    managers[0]
        .enhanced_outbound
        .as_ref()
        .unwrap()
        .ip_outbound(ipv6(net.ipv6.unwrap(), multicast))
        .await;
    assert!(
        tokio::time::timeout(Duration::from_millis(100), receivers[1].recv())
            .await
            .is_err()
    );
    let mut policy = (**managers[0].runtime_policy.load()).clone();
    policy.no_broadcast = false;
    managers[0].runtime_policy.store(policy);
    managers[0]
        .enhanced_outbound
        .as_ref()
        .unwrap()
        .ip_outbound(ipv6(net.ipv6.unwrap(), multicast))
        .await;
    for dest in 1..4 {
        let received = tokio::time::timeout(Duration::from_secs(3), receivers[dest].recv())
            .await
            .unwrap()
            .unwrap();
        let received = if modes[dest] == DeviceMode::Tap {
            crate::ethernet::strip_ip(received).unwrap()
        } else {
            received
        };
        assert_eq!(
            crate::virtual_ipv6::packet(&received)
                .unwrap()
                .get_destination(),
            multicast
        );
    }
    for manager in managers {
        manager.stop().await;
    }
    drop(guards);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ipv6_tun_tap_plain_transports() {
    exercise_ipv6_transports(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ipv6_tun_tap_encrypted_compressed_transports() {
    exercise_ipv6_transports(true).await;
}
