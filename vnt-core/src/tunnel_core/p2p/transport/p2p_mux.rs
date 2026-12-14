use crate::context::TunnelListenAddr;
use crate::context::nat::MyNatInfo;
use crate::identity::{NETWORK_TAG_LEN, NetworkId};
use crate::protocol::ip_packet_protocol::HEAD_LENGTH;
use crate::tunnel_core::p2p::inbound::P2pInboundHandler;
use crate::utils::task_control::TaskGroup;
use parking_lot::RwLock;
use rustp2p_core::endpoint::{
    Config as TunnelConfig, LengthPrefixedInitCodec, TunnelIncoming, TunnelWriteHalf,
};
use rustp2p_core::punch::Puncher;
use rustp2p_core::route_table::RouteKey;
use rustp2p_core::socket::LocalInterface;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

const TUNNEL_READ_TIMEOUT: Duration = Duration::from_secs(20);

/// 多虚拟网络共享的 P2P 底层传输枢纽（独占一组 UDP/TCP TunnelIncoming 与 Puncher），
/// 依据报文 24 字节包头中的 `network_tag` (8B) O(1) 多路分发到各自 `P2pInboundHandler`。
#[derive(Clone)]
pub(crate) struct P2pTransportHub {
    puncher: Puncher,
    listen_addrs: Vec<TunnelListenAddr>,
    nat_info: MyNatInfo,
    tunnels: Arc<RwLock<HashMap<RouteKey, TunnelWriteHalf>>>,
    networks: Arc<RwLock<HashMap<[u8; NETWORK_TAG_LEN], P2pInboundHandler>>>,
}

impl P2pTransportHub {
    pub async fn bind(
        task_group: TaskGroup,
        tunnel_addr: &[SocketAddr],
        default_interface: Option<LocalInterface>,
    ) -> anyhow::Result<Self> {
        let tunnel_port = tunnel_addr.first().map(SocketAddr::port).unwrap_or(0);
        let mut tunnel_config = TunnelConfig::new()
            .udp_port(tunnel_port)
            .tcp_port(tunnel_port)
            .tcp_codec(Box::new(LengthPrefixedInitCodec))
            .max_assistant_sockets(82)
            .max_udp_datagram_size(4096);
        for addr in tunnel_addr {
            tunnel_config = match addr {
                SocketAddr::V4(addr) => tunnel_config.bind_ipv4(*addr.ip()),
                SocketAddr::V6(addr) => tunnel_config.bind_ipv6(*addr.ip()),
            };
        }
        if let Some(interface) = default_interface {
            tunnel_config = tunnel_config.default_interface(interface);
        }
        let tunnel_incoming = TunnelIncoming::bind(tunnel_config).await?;
        let mut listen_addrs = Vec::new();
        if let Some(addr) = tunnel_incoming.local_tcp_addr() {
            listen_addrs.push(TunnelListenAddr {
                protocol: "TCP",
                addr,
            });
        }
        if let Some(addr) = tunnel_incoming.local_tcp_ipv6_addr() {
            listen_addrs.push(TunnelListenAddr {
                protocol: "TCP",
                addr,
            });
        }
        if let Ok(addr) = tunnel_incoming.local_addr() {
            listen_addrs.push(TunnelListenAddr {
                protocol: "UDP",
                addr,
            });
        }
        if let Some(addr) = tunnel_incoming.local_udp_ipv6_addr() {
            listen_addrs.push(TunnelListenAddr {
                protocol: "UDP",
                addr,
            });
        }
        let puncher = tunnel_incoming.puncher();
        let hub = Self {
            puncher,
            listen_addrs,
            nat_info: MyNatInfo::default(),
            tunnels: Arc::new(RwLock::new(HashMap::new())),
            networks: Arc::new(RwLock::new(HashMap::new())),
        };
        hub.start_dispatch(task_group, tunnel_incoming);
        Ok(hub)
    }

    pub fn puncher(&self) -> Puncher {
        self.puncher.clone()
    }

    pub fn listen_addrs(&self) -> &[TunnelListenAddr] {
        &self.listen_addrs
    }

    pub fn shared_tunnels(&self) -> Arc<RwLock<HashMap<RouteKey, TunnelWriteHalf>>> {
        self.tunnels.clone()
    }

    pub fn register_network(
        &self,
        root_pub: NetworkId,
        handler: P2pInboundHandler,
    ) -> anyhow::Result<()> {
        let tag = root_pub.tag();
        let mut guard = self.networks.write();
        if guard.contains_key(&tag) {
            anyhow::bail!(
                "network tag collision or duplicate registration for {}",
                root_pub.short_hex()
            );
        }
        guard.insert(tag, handler);
        Ok(())
    }

    pub fn unregister_network(&self, root_pub: NetworkId) {
        self.networks.write().remove(&root_pub.tag());
    }

    fn start_dispatch(&self, task_group: TaskGroup, mut tunnel_incoming: TunnelIncoming) {
        let tunnels = self.tunnels.clone();
        let networks = self.networks.clone();
        let nat_info = self.nat_info.clone();
        let dispatch_group = task_group.clone();
        task_group.spawn(async move {
            while let Some(tunnel) = tunnel_incoming.next().await {
                let route_key = tunnel.route_key();
                let protocol = tunnel.protocol();
                let remote_addr = tunnel.remote_addr();
                let (mut reader, writer) = tunnel.split();
                tunnels.write().insert(route_key, writer.clone());
                log::info!("hub tunnel {protocol:?}-{remote_addr:?}");

                let tunnels = tunnels.clone();
                let networks = networks.clone();
                let nat_info = nat_info.clone();
                dispatch_group.spawn(async move {
                    loop {
                        let buf =
                            match tokio::time::timeout(TUNNEL_READ_TIMEOUT, reader.recv()).await {
                                Ok(Some(buf)) => buf,
                                Ok(None) => break,
                                Err(_) => {
                                    log::debug!(
                                        "hub tunnel {protocol:?}-{remote_addr:?} read idle timeout"
                                    );
                                    break;
                                }
                            };
                        if protocol.is_udp()
                            && rustp2p_core::stun::is_stun_response(&buf)
                            && let Some(pub_addr) = rustp2p_core::stun::recv_stun_response(&buf)
                        {
                            nat_info.update_public_addr(pub_addr);
                            continue;
                        }
                        if buf.len() < HEAD_LENGTH {
                            continue;
                        }
                        let mut tag = [0u8; NETWORK_TAG_LEN];
                        tag.copy_from_slice(&buf[16..24]);
                        let handler = networks.read().get(&tag).cloned();
                        if let Some(handler) = handler {
                            handler.next_handle(buf.into(), route_key, &writer).await;
                        }
                    }
                    tunnels.write().remove(&route_key);
                    let active_handlers: Vec<P2pInboundHandler> =
                        networks.read().values().cloned().collect();
                    for handler in active_handlers {
                        handler.tunnel_disconnect(route_key);
                    }
                    log::info!("hub drop tunnel {protocol:?}-{remote_addr:?}");
                });
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use crate::identity::NetworkId;

    #[test]
    fn distinct_networks_produce_distinct_mux_tags() {
        let a = NetworkId([1u8; 32]).tag();
        let b = NetworkId([2u8; 32]).tag();
        assert_ne!(a, b);
    }
}
