use crate::context::NetworkAddr;
use crate::context::config::DeviceMode;
use crate::enhanced_tunnel::outbound::EnhancedOutbound;
use crate::identity::NetworkId;
use crate::nat::{AllowSubnetExternalRoute, NetInput};
use crate::protocol::transmission::TransmissionBytes;
use crate::proxy::stack::ProxyStackHandle;
use crate::router::{PacketRouteTarget, UnifiedRouter};
use crate::tun::general::{BytesCodec, DeviceConfig, create_device};
use crate::utils::task_control::{SubTask, TaskGroup};
#[cfg(not(target_os = "android"))]
use anyhow::Context;
use futures::{SinkExt, StreamExt};
use ipnet::{Ipv4Net, Ipv6Net};
use parking_lot::{Mutex, RwLock};
use pnet_packet::ipv4::Ipv4Packet;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::mpsc::{Receiver, Sender};
use tun_rs::AsyncDevice;
use tun_rs::async_framed::{DeviceFramedRead, DeviceFramedWrite};

const PER_NETWORK_OUTBOUND_QUEUE_CAP: usize = 512;

/// 全平台一致的 64 位无锁感计数器：兼容缺少 64 位硬件原子的 32 位目标（如 mipsel-unknown-linux-musl）。
struct CounterU64(Mutex<u64>);

impl CounterU64 {
    fn new(val: u64) -> Self {
        Self(Mutex::new(val))
    }

    fn load(&self) -> u64 {
        *self.0.lock()
    }

    fn fetch_add(&self, delta: u64) -> u64 {
        let mut guard = self.0.lock();
        let prev = *guard;
        *guard = prev.wrapping_add(delta);
        prev
    }
}

pub(crate) enum QueuedTunAction {
    Virtual(TransmissionBytes),
    Egress(TransmissionBytes),
}

struct NetworkOutboundQueue {
    tx: Sender<QueuedTunAction>,
    latest_outbound: Arc<RwLock<Option<EnhancedOutbound>>>,
    drops: Arc<AtomicUsize>,
    _worker: SubTask,
}

/// 单网络挂载在共享 TUN 设备上的描述符与隔离规则。
#[derive(Clone)]
pub(crate) struct NetworkTunBinding {
    pub network_id: NetworkId,
    pub local_v4: Ipv4Addr,
    pub prefix_len: u8,
    pub net_v4: Ipv4Net,
    pub local_v6: Option<Ipv6Addr>,
    pub net_v6: Option<Ipv6Net>,
    pub remote_subnets: Vec<NetInput>,
    pub allow_subnet: AllowSubnetExternalRoute,
    pub outbound: Option<EnhancedOutbound>,
}

/// 纯逻辑的多网共享 TUN 分流索引与防串网隔离守卫（无平台 I/O，便于单测全覆盖）。
#[derive(Clone, Default)]
pub(crate) struct TunDispatchTable {
    inner: Arc<RwLock<HashMap<NetworkId, NetworkTunBinding>>>,
}

impl TunDispatchTable {
    pub fn upsert(&self, binding: NetworkTunBinding) {
        self.inner.write().insert(binding.network_id, binding);
    }

    pub fn remove(&self, network_id: &NetworkId) {
        self.inner.write().remove(network_id);
    }

    pub fn get(&self, network_id: &NetworkId) -> Option<NetworkTunBinding> {
        self.inner.read().get(network_id).cloned()
    }

    pub fn snapshot(&self) -> Vec<NetworkTunBinding> {
        self.inner.read().values().cloned().collect()
    }

    /// OS TUN -> gbox 出站包路由判定：返回唯一目标网络 ID，不命中或源 IP 越界则丢弃。
    pub fn select_outbound_ipv4(&self, src: Ipv4Addr, dst: Ipv4Addr) -> Option<NetworkTunBinding> {
        if dst.is_unspecified() {
            return None;
        }
        let guard = self.inner.read();
        // 广播/组播必须按源 IP 严格匹配唯一所属虚拟网络，禁止跨网泛洪
        if dst.is_broadcast() || dst.is_multicast() {
            return guard.values().find(|b| b.local_v4 == src).cloned();
        }
        // 源地址若伪装成另一个活跃虚网网段内 IP，除非属于允许的出口规则，否则不允许串网
        let mut best: Option<(u8, &NetworkTunBinding)> = None;
        for binding in guard.values() {
            if dst == binding.net_v4.broadcast() && src == binding.local_v4 {
                return Some(binding.clone());
            }
            let mut matched_prefix: Option<u8> = None;
            if binding.net_v4.contains(&dst) {
                matched_prefix = Some(binding.net_v4.prefix_len());
            }
            for route in &binding.remote_subnets {
                if route.net.contains(&dst)
                    && matched_prefix.is_none_or(|p| route.net.prefix_len() > p)
                {
                    matched_prefix = Some(route.net.prefix_len());
                }
            }
            if let Some(prefix) = matched_prefix {
                // 隔离约束：如果源 IP 属于其他活跃虚拟网络的虚拟网段，则绝不转发
                let source_belongs_to_other_net = guard.values().any(|other| {
                    other.network_id != binding.network_id && other.net_v4.contains(&src)
                });
                if source_belongs_to_other_net {
                    continue;
                }
                if best.is_none_or(|(best_p, _)| prefix > best_p) {
                    best = Some((prefix, binding));
                }
            }
        }
        best.map(|(_, binding)| binding.clone())
    }

    /// OS TUN -> gbox IPv6 出站分流：按 ULA `/64` 与源地址匹配唯一网络。
    pub fn select_outbound_ipv6(&self, src: Ipv6Addr, dst: Ipv6Addr) -> Option<NetworkTunBinding> {
        let guard = self.inner.read();
        if dst.is_multicast() {
            return guard
                .values()
                .find(|b| b.net_v6.is_some_and(|prefix| prefix.contains(&src)))
                .cloned();
        }
        for binding in guard.values() {
            if let Some(net6) = binding.net_v6
                && net6.contains(&dst)
            {
                let src_from_other = guard.values().any(|other| {
                    other.network_id != binding.network_id
                        && other.net_v6.is_some_and(|p| p.contains(&src))
                });
                if src_from_other {
                    continue;
                }
                return Some(binding.clone());
            }
        }
        None
    }

    /// gbox -> OS TUN 入站隔离校验：禁止某网络把其他活跃虚网的地址伪造成源 IP 注入共享 TUN。
    pub fn validate_inbound_packet(
        &self,
        network_id: NetworkId,
        net: &NetworkAddr,
        data: &[u8],
    ) -> bool {
        let guard = self.inner.read();
        if data.first().is_some_and(|v| v >> 4 == 6) {
            let Some(ip) = crate::virtual_ipv6::packet(data) else {
                return false;
            };
            let src = ip.get_source();
            let dst = ip.get_destination();
            if net.ipv6 != Some(dst) && !dst.is_multicast() {
                return false;
            }
            let spoofs_other_net = guard.values().any(|other| {
                other.network_id != network_id && other.net_v6.is_some_and(|p| p.contains(&src))
            });
            return !spoofs_other_net;
        }
        let Some(ipv4) = Ipv4Packet::new(data) else {
            return false;
        };
        let src = ipv4.get_source();
        let dst = ipv4.get_destination();
        let spoofs_other_net = guard
            .values()
            .any(|other| other.network_id != network_id && other.net_v4.contains(&src));
        if spoofs_other_net {
            return false;
        }
        let allow_subnet = guard
            .get(&network_id)
            .is_some_and(|b| b.allow_subnet.allow(&dst));
        dst == net.ip
            || net.network().contains(&dst)
            || dst == net.broadcast
            || dst.is_broadcast()
            || dst.is_multicast()
            || allow_subnet
    }
}

#[derive(Clone)]
pub(crate) struct VirtualControlIntercept {
    pub network_id: NetworkId,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub local_port: u16,
    pub tx: Sender<TransmissionBytes>,
}

impl VirtualControlIntercept {
    fn matches_inbound(&self, network_id: NetworkId, data: &[u8]) -> bool {
        if self.network_id != network_id {
            return false;
        }
        let Some(first) = data.first() else {
            return false;
        };
        match (first >> 4, self.remote_ip) {
            (4, IpAddr::V4(expected_src)) => {
                let Some(ipv4) = Ipv4Packet::new(data) else {
                    return false;
                };
                if ipv4.get_source() != expected_src
                    || ipv4.get_next_level_protocol() != pnet_packet::ip::IpNextHeaderProtocols::Tcp
                {
                    return false;
                }
                let ihl = (ipv4.get_header_length() as usize) * 4;
                if data.len() < ihl + 4 {
                    return false;
                }
                let sport = u16::from_be_bytes([data[ihl], data[ihl + 1]]);
                let dport = u16::from_be_bytes([data[ihl + 2], data[ihl + 3]]);
                sport == self.remote_port && dport == self.local_port
            }
            (6, IpAddr::V6(expected_src)) => {
                let Some(ip6) = crate::virtual_ipv6::packet(data) else {
                    return false;
                };
                if ip6.get_source() != expected_src || data.len() < 44 || data[6] != 6 {
                    return false;
                }
                let sport = u16::from_be_bytes([data[40], data[41]]);
                let dport = u16::from_be_bytes([data[42], data[43]]);
                sport == self.remote_port && dport == self.local_port
            }
            _ => false,
        }
    }
}

/// 全局唯一共享 TUN 网卡宿主（多虚拟网络共用单一三层 TUN 接口 + 按网络独立有界非阻塞队列）。
#[derive(Clone)]
pub(crate) struct SharedTunHost {
    task_group: TaskGroup,
    dispatch: TunDispatchTable,
    router: Arc<RwLock<UnifiedRouter>>,
    queues: Arc<RwLock<HashMap<NetworkId, NetworkOutboundQueue>>>,
    proxy_handle: Arc<RwLock<Option<ProxyStackHandle>>>,
    device: Arc<tokio::sync::Mutex<Option<Arc<AsyncDevice>>>>,
    sender: Sender<TransmissionBytes>,
    receiver: Arc<tokio::sync::Mutex<Receiver<TransmissionBytes>>>,
    up_bytes: Arc<CounterU64>,
    down_bytes: Arc<CounterU64>,
    virtual_control_intercepts: Arc<RwLock<HashMap<u64, VirtualControlIntercept>>>,
    next_intercept_id: Arc<CounterU64>,
    #[cfg(not(target_os = "android"))]
    applied_v4: Arc<tokio::sync::Mutex<Vec<(Ipv4Addr, u8)>>>,
    #[cfg(not(target_os = "android"))]
    applied_v6: Arc<tokio::sync::Mutex<Vec<(Ipv6Addr, u8)>>>,
    #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
    ipv6_routes: Arc<tokio::sync::Mutex<Option<crate::system_subnet_routes::VirtualIpv6Routes>>>,
    #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
    system_routes:
        Arc<tokio::sync::Mutex<Option<crate::system_subnet_routes::SystemRouteReconciler>>>,
    io_tasks: Arc<tokio::sync::Mutex<Vec<SubTask>>>,
}

impl SharedTunHost {
    pub fn new(task_group: TaskGroup) -> Self {
        let (sender, receiver) = tokio::sync::mpsc::channel(2048);
        let dispatch = TunDispatchTable::default();
        let router = UnifiedRouter::new(dispatch.clone());
        Self {
            task_group,
            dispatch,
            router: Arc::new(RwLock::new(router)),
            queues: Arc::new(RwLock::new(HashMap::new())),
            proxy_handle: Arc::new(RwLock::new(None)),
            device: Arc::new(tokio::sync::Mutex::new(None)),
            sender,
            receiver: Arc::new(tokio::sync::Mutex::new(receiver)),
            up_bytes: Arc::new(CounterU64::new(0)),
            down_bytes: Arc::new(CounterU64::new(0)),
            virtual_control_intercepts: Arc::new(RwLock::new(HashMap::new())),
            next_intercept_id: Arc::new(CounterU64::new(1)),
            #[cfg(not(target_os = "android"))]
            applied_v4: Arc::new(tokio::sync::Mutex::new(Vec::new())),
            #[cfg(not(target_os = "android"))]
            applied_v6: Arc::new(tokio::sync::Mutex::new(Vec::new())),
            #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
            ipv6_routes: Arc::new(tokio::sync::Mutex::new(None)),
            #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
            system_routes: Arc::new(tokio::sync::Mutex::new(None)),
            io_tasks: Arc::new(tokio::sync::Mutex::new(Vec::new())),
        }
    }

    pub fn traffic_bytes(&self) -> (u64, u64) {
        (self.up_bytes.load(), self.down_bytes.load())
    }

    pub fn register_virtual_control_intercept(&self, entry: VirtualControlIntercept) -> u64 {
        let id = self.next_intercept_id.fetch_add(1);
        self.virtual_control_intercepts.write().insert(id, entry);
        id
    }

    pub fn unregister_virtual_control_intercept(&self, id: u64) {
        self.virtual_control_intercepts.write().remove(&id);
    }

    pub fn send_virtual_packet(&self, network_id: NetworkId, pkt: TransmissionBytes) -> bool {
        if let Some(q) = self.queues.read().get(&network_id) {
            return q.tx.try_send(QueuedTunAction::Virtual(pkt)).is_ok();
        }
        false
    }

    pub fn find_binding_for_target(&self, target_ip: IpAddr) -> Option<NetworkTunBinding> {
        let guard = self.dispatch.inner.read();
        match target_ip {
            IpAddr::V4(v4) => guard
                .values()
                .find(|b| {
                    b.net_v4.contains(&v4) || b.remote_subnets.iter().any(|r| r.net.contains(&v4))
                })
                .cloned(),
            IpAddr::V6(v6) => guard
                .values()
                .find(|b| b.net_v6.is_some_and(|n| n.contains(&v6)))
                .cloned(),
        }
    }

    pub fn tun_write_sender(&self) -> Sender<TransmissionBytes> {
        self.sender.clone()
    }

    pub fn attach_proxy_stack(&self, handle: ProxyStackHandle) {
        *self.proxy_handle.write() = Some(handle);
    }

    pub fn configure_router(&self, configure: impl FnOnce(&mut UnifiedRouter)) {
        let mut r = self.router.write();
        configure(&mut r);
    }

    pub fn register_network_alias(&self, alias: String, id: NetworkId) {
        self.router.read().register_network_alias(alias, id);
    }

    fn ensure_network_queue(&self, binding: &NetworkTunBinding) {
        let mut guard = self.queues.write();
        if let Some(existing) = guard.get(&binding.network_id) {
            *existing.latest_outbound.write() = binding.outbound.clone();
            return;
        }
        let (tx, mut rx) = tokio::sync::mpsc::channel(PER_NETWORK_OUTBOUND_QUEUE_CAP);
        let latest_outbound = Arc::new(RwLock::new(binding.outbound.clone()));
        let worker_outbound = latest_outbound.clone();
        let worker = self.task_group.spawn_restartable(async move {
            while let Some(action) = rx.recv().await {
                let outbound_opt = worker_outbound.read().clone();
                let Some(outbound) = outbound_opt else {
                    continue;
                };
                match action {
                    QueuedTunAction::Virtual(pkt) => outbound.ip_outbound(pkt).await,
                    QueuedTunAction::Egress(pkt) => outbound.egress_ipv4_outbound(pkt).await,
                }
            }
        });
        guard.insert(
            binding.network_id,
            NetworkOutboundQueue {
                tx,
                latest_outbound,
                drops: Arc::new(AtomicUsize::new(0)),
                _worker: worker,
            },
        );
    }

    fn route_packet_nonblocking(&self, pkt: TransmissionBytes) {
        let decision = self.router.read().classify_packet(pkt.as_ref());
        match decision {
            Some(PacketRouteTarget::VirtualNet(binding)) => {
                if let Some(q) = self.queues.read().get(&binding.network_id)
                    && q.tx.try_send(QueuedTunAction::Virtual(pkt)).is_err()
                {
                    q.drops.fetch_add(1, Ordering::Relaxed);
                }
            }
            Some(PacketRouteTarget::VirtualEgress(binding)) => {
                if let Some(q) = self.queues.read().get(&binding.network_id)
                    && q.tx.try_send(QueuedTunAction::Egress(pkt)).is_err()
                {
                    q.drops.fetch_add(1, Ordering::Relaxed);
                }
            }
            Some(PacketRouteTarget::ProxyStack) => {
                if let Some(proxy) = self.proxy_handle.read().as_ref() {
                    let _ = proxy.try_send(pkt);
                }
            }
            Some(PacketRouteTarget::Drop) | None => {}
        }
    }

    #[cfg(test)]
    pub fn dropped_packets(&self, network_id: &NetworkId) -> usize {
        self.queues
            .read()
            .get(network_id)
            .map_or(0, |q| q.drops.load(Ordering::Relaxed))
    }

    /// 创建一个绑定到固定 `NetworkId` 的发送通道，所有注入都会经过防串网隔离校验。
    pub fn network_inbound_proxy(
        &self,
        network_id: NetworkId,
    ) -> (crate::tun::TunInbound, SubTask) {
        let (tx, mut rx) = crate::tun::tun_channel();
        let host = self.clone();
        let proxy_task = self.task_group.spawn_restartable(async move {
            while let Some(data) = rx.receiver.recv().await {
                let net_opt = host
                    .dispatch
                    .inner
                    .read()
                    .get(&network_id)
                    .map(|b| NetworkAddr {
                        gateway: None,
                        broadcast: b.net_v4.broadcast(),
                        ip: b.local_v4,
                        prefix_len: b.prefix_len,
                        ipv6: b.local_v6,
                        ipv6_prefix_len: b.net_v6.map_or(64, |p| p.prefix_len()),
                    });
                let Some(net) = net_opt else {
                    continue;
                };
                if !host
                    .dispatch
                    .validate_inbound_packet(network_id, &net, data.as_ref())
                {
                    continue;
                }
                let matched_tx = {
                    let intercepts = host.virtual_control_intercepts.read();
                    intercepts
                        .values()
                        .find(|entry| entry.matches_inbound(network_id, data.as_ref()))
                        .map(|entry| entry.tx.clone())
                };
                if let Some(ctrl_tx) = matched_tx {
                    let _ = ctrl_tx.try_send(data);
                    continue;
                }
                if host.sender.send(data).await.is_err() {
                    break;
                }
            }
        });
        (tx, proxy_task)
    }

    fn spawn_tun_io_tasks(&self, device: Arc<AsyncDevice>) -> Vec<SubTask> {
        let read_dev = device.clone();
        let host_reader = self.clone();
        let up_counter = self.up_bytes.clone();
        let out_task = self.task_group.spawn_restartable(async move {
            let mut framed = DeviceFramedRead::new(read_dev, BytesCodec::new());
            framed.set_read_buffer_size(2048);
            while let Some(res) = framed.next().await {
                let Ok(pkt) = res else {
                    break;
                };
                up_counter.fetch_add(pkt.len() as u64);
                // 全链路无阻塞非阻塞分流（try_send 满队即丢，彻底消除共享 TUN 跨网队头阻塞）
                host_reader.route_packet_nonblocking(pkt);
            }
        });

        let receiver_arc = self.receiver.clone();
        let down_counter = self.down_bytes.clone();
        let in_task = self.task_group.spawn_restartable(async move {
            let mut framed = DeviceFramedWrite::new(device, BytesCodec::new());
            let mut rx = receiver_arc.lock().await;
            while let Some(pkt) = rx.recv().await {
                let pkt_len = pkt.len() as u64;
                if let Err(err) = framed.send(pkt).await {
                    log::error!("shared TUN write error: {err:?}");
                    break;
                }
                down_counter.fetch_add(pkt_len);
            }
        });

        vec![in_task, out_task]
    }

    pub async fn ensure_started(
        &self,
        tun_name: Option<String>,
        mtu: Option<u16>,
        #[cfg(unix)] tun_fd: Option<std::os::fd::OwnedFd>,
    ) -> anyhow::Result<()> {
        let mut dev_guard = self.device.lock().await;
        if dev_guard.is_some() {
            return Ok(());
        }
        let mut cfg = DeviceConfig::default().set_device_mode(DeviceMode::Tun);
        if let Some(mtu) = mtu {
            cfg = cfg.set_mtu(mtu);
        }
        if let Some(name) = tun_name {
            cfg = cfg.set_tun_name(name);
        }
        #[cfg(unix)]
        if let Some(fd) = tun_fd {
            cfg = cfg.set_tun_fd(fd);
        }
        let device = Arc::new(create_device(cfg)?);
        let tasks = self.spawn_tun_io_tasks(device.clone());
        self.io_tasks.lock().await.extend(tasks);
        *dev_guard = Some(device);
        Ok(())
    }

    /// 运行期热替换底层 TUN `OwnedFd`（供 Android `VpnService` 重建后无缝接管新通道）。
    #[cfg(unix)]
    pub async fn rebind_tun_fd(&self, new_fd: std::os::fd::OwnedFd) -> anyhow::Result<()> {
        let mut dev_guard = self.device.lock().await;
        let old_tasks = std::mem::take(&mut *self.io_tasks.lock().await);
        for task in old_tasks {
            task.stop().await;
        }
        *dev_guard = None;
        let cfg = DeviceConfig::default()
            .set_device_mode(DeviceMode::Tun)
            .set_tun_fd(new_fd);
        let device = Arc::new(create_device(cfg)?);
        let tasks = self.spawn_tun_io_tasks(device.clone());
        self.io_tasks.lock().await.extend(tasks);
        *dev_guard = Some(device);
        Ok(())
    }

    pub fn dispatch_upsert_only(&self, binding: NetworkTunBinding) {
        self.ensure_network_queue(&binding);
        self.dispatch.upsert(binding);
    }

    pub async fn upsert_network(&self, binding: NetworkTunBinding) -> anyhow::Result<()> {
        self.ensure_network_queue(&binding);
        self.dispatch.upsert(binding);
        self.reconcile_os_state().await
    }

    pub async fn remove_network(&self, network_id: &NetworkId) -> anyhow::Result<()> {
        self.dispatch.remove(network_id);
        self.queues.write().remove(network_id);
        self.reconcile_os_state().await
    }

    pub async fn reconcile_os_state(&self) -> anyhow::Result<()> {
        let bindings = self.dispatch.snapshot();
        #[cfg(target_os = "android")]
        {
            let _ = bindings;
            return Ok(());
        }
        #[cfg(not(target_os = "android"))]
        {
            let device = {
                let guard = self.device.lock().await;
                let Some(dev) = guard.as_ref().cloned() else {
                    return Ok(());
                };
                dev
            };
            let desired_v4: Vec<(Ipv4Addr, u8)> = bindings
                .iter()
                .map(|b| (b.local_v4, b.prefix_len))
                .collect();
            let mut applied_v4 = self.applied_v4.lock().await;
            if !desired_v4.is_empty() && applied_v4.is_empty() {
                let (primary_ip, primary_prefix) = desired_v4[0];
                device
                    .set_network_address(primary_ip, primary_prefix, None)
                    .context("设置共享TUN主IPv4失败")?;
                applied_v4.push((primary_ip, primary_prefix));
            }
            for &(ip, prefix) in &desired_v4 {
                if !applied_v4.contains(&(ip, prefix)) {
                    if let Err(err) = device.add_address_v4(ip, prefix) {
                        log::warn!("共享TUN追加IPv4 {ip}/{prefix} 失败: {err:#}");
                    } else {
                        applied_v4.push((ip, prefix));
                    }
                }
            }
            let stale_v4: Vec<(Ipv4Addr, u8)> = applied_v4
                .iter()
                .copied()
                .filter(|item| !desired_v4.contains(item))
                .collect();
            for (ip, _) in stale_v4 {
                if let Err(err) = device.remove_address(IpAddr::V4(ip)) {
                    log::warn!("共享TUN清理过期IPv4 {ip} 失败: {err:#}");
                } else {
                    applied_v4.retain(|(existing, _)| *existing != ip);
                }
            }
            drop(applied_v4);

            // ULA /64 地址配置（容错，若宿主 sysctl disable_ipv6=1 则降级告警）
            let desired_v6: Vec<(Ipv6Addr, u8)> = bindings
                .iter()
                .filter_map(|b| Some((b.local_v6?, b.net_v6?.prefix_len())))
                .collect();
            let mut applied_v6 = self.applied_v6.lock().await;
            for &(ip6, prefix6) in &desired_v6 {
                if !applied_v6.contains(&(ip6, prefix6)) {
                    match device.add_address_v6(ip6, prefix6) {
                        Ok(()) => applied_v6.push((ip6, prefix6)),
                        Err(err) => log::warn!("共享TUN配置ULA IPv6 {ip6}/{prefix6} 失败: {err:#}"),
                    }
                }
            }
            let stale_v6: Vec<(Ipv6Addr, u8)> = applied_v6
                .iter()
                .copied()
                .filter(|item| !desired_v6.contains(item))
                .collect();
            for (ip6, _) in stale_v6 {
                if device.remove_address(IpAddr::V6(ip6)).is_ok() {
                    applied_v6.retain(|(existing, _)| *existing != ip6);
                }
            }
            drop(applied_v6);

            #[cfg(not(any(target_os = "ios", target_os = "tvos")))]
            if let Ok(if_index) = device.if_index() {
                let desired_ulas: Vec<Ipv6Net> = bindings.iter().filter_map(|b| b.net_v6).collect();
                let mut v6_routes = self.ipv6_routes.lock().await;
                if v6_routes.is_none()
                    && let Ok(reconciler) =
                        crate::system_subnet_routes::VirtualIpv6Routes::new(if_index)
                {
                    *v6_routes = Some(reconciler);
                }
                if let Some(reconciler) = v6_routes.as_mut()
                    && let Err(err) = reconciler.reconcile(&desired_ulas)
                {
                    log::warn!("共享TUN ULA IPv6路由同步失败: {err:#}");
                }
                drop(v6_routes);

                // 关键防坑：单 TUN 承载多虚拟网络时，必须为每条远端子网与 100.124.0.0/14 冲突映射路由
                // 显式绑定对应网络的本机虚拟 IP 作为首选源地址 (pref_src)！
                let desired_sys_routes: Vec<(NetInput, Option<Ipv4Addr>)> = bindings
                    .iter()
                    .flat_map(|b| {
                        let local_v4 = b.local_v4;
                        b.remote_subnets
                            .iter()
                            .cloned()
                            .map(move |input| (input, Some(local_v4)))
                    })
                    .collect();
                let mut sys_routes = self.system_routes.lock().await;
                if sys_routes.is_none()
                    && let Ok(reconciler) = crate::system_subnet_routes::prepare(if_index)
                {
                    *sys_routes = Some(reconciler);
                }
                if let Some(reconciler) = sys_routes.as_mut() {
                    reconciler.apply_with_pref_src(desired_sys_routes);
                }
            }
            Ok(())
        }
    }

    pub async fn stop(&self) {
        let mut tasks = std::mem::take(&mut *self.io_tasks.lock().await);
        for task in tasks.drain(..) {
            task.stop().await;
        }
        #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
        {
            *self.system_routes.lock().await = None;
            *self.ipv6_routes.lock().await = None;
        }
        *self.device.lock().await = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding(
        id_byte: u8,
        local_v4: &str,
        remote: Vec<&str>,
        ula: &str,
        local_v6: &str,
    ) -> NetworkTunBinding {
        let ip: Ipv4Addr = local_v4.parse().unwrap();
        let net_v4 = Ipv4Net::new_assert(ip, 24).trunc();
        let net_v6: Ipv6Net = ula.parse().unwrap();
        NetworkTunBinding {
            network_id: NetworkId([id_byte; 32]),
            local_v4: ip,
            prefix_len: 24,
            net_v4,
            local_v6: Some(local_v6.parse().unwrap()),
            net_v6: Some(net_v6),
            remote_subnets: remote
                .into_iter()
                .map(|r| r.parse::<NetInput>().unwrap())
                .collect(),
            allow_subnet: AllowSubnetExternalRoute::new(vec![]),
            outbound: None,
        }
    }

    #[test]
    fn shared_tun_strictly_isolates_outbound_and_inbound_across_networks() {
        let table = TunDispatchTable::default();
        let net_a = NetworkId([0xaa; 32]);
        let net_b = NetworkId([0xbb; 32]);

        table.upsert(binding(
            0xaa,
            "100.64.10.2",
            vec!["100.124.1.0/24,100.64.10.1"],
            "fd11:1111:1111:1::/64",
            "fd11:1111:1111:1::2",
        ));
        table.upsert(binding(
            0xbb,
            "100.64.20.5",
            vec!["100.124.2.0/24,100.64.20.1"],
            "fd22:2222:2222:1::/64",
            "fd22:2222:2222:1::5",
        ));

        // 合法出站命中各自网络
        assert_eq!(
            table
                .select_outbound_ipv4(
                    "100.64.10.2".parse().unwrap(),
                    "100.64.10.3".parse().unwrap()
                )
                .unwrap()
                .network_id,
            net_a
        );
        assert_eq!(
            table
                .select_outbound_ipv4(
                    "100.64.20.5".parse().unwrap(),
                    "100.124.2.10".parse().unwrap()
                )
                .unwrap()
                .network_id,
            net_b
        );

        // 严禁跨网源地址伪装或串网转发：Net A 的源 IP 发往 Net B 网段必须被拦截
        assert!(
            table
                .select_outbound_ipv4(
                    "100.64.10.2".parse().unwrap(),
                    "100.64.20.9".parse().unwrap()
                )
                .is_none()
        );

        // IPv6 按 ULA /64 隔离
        assert_eq!(
            table
                .select_outbound_ipv6(
                    "fd11:1111:1111:1::2".parse().unwrap(),
                    "fd11:1111:1111:1::9".parse().unwrap()
                )
                .unwrap()
                .network_id,
            net_a
        );
        assert!(
            table
                .select_outbound_ipv6(
                    "fd11:1111:1111:1::2".parse().unwrap(),
                    "fd22:2222:2222:1::9".parse().unwrap()
                )
                .is_none()
        );

        // 入站防欺骗校验：Net A 收到的报文如果 src 是 Net B 的虚网 IP，绝不允许注入共享 TUN
        let mut spoofed = [0u8; 20];
        spoofed[0] = 0x45;
        spoofed[12..16].copy_from_slice(&Ipv4Addr::new(100, 64, 20, 9).octets());
        spoofed[16..20].copy_from_slice(&Ipv4Addr::new(100, 64, 10, 2).octets());
        let addr_a = NetworkAddr {
            gateway: None,
            broadcast: Ipv4Addr::new(100, 64, 10, 255),
            ip: Ipv4Addr::new(100, 64, 10, 2),
            prefix_len: 24,
            ipv6: Some("fd11:1111:1111:1::2".parse().unwrap()),
            ipv6_prefix_len: 64,
        };
        assert!(!table.validate_inbound_packet(net_a, &addr_a, &spoofed));

        // 正常 Net A 入站放行
        spoofed[12..16].copy_from_slice(&Ipv4Addr::new(100, 64, 10, 9).octets());
        assert!(table.validate_inbound_packet(net_a, &addr_a, &spoofed));
    }

    #[tokio::test]
    async fn head_of_line_elimination_drops_congested_network_without_blocking_other_network() {
        let tg = TaskGroup::new();
        let host = SharedTunHost::new(tg.clone());

        let net_a = NetworkId([0xaa; 32]);
        let net_b = NetworkId([0xbb; 32]);
        let mut b_a = binding(
            0xaa,
            "100.64.10.2",
            vec![],
            "fd11:1111:1111:1::/64",
            "fd11:1111:1111:1::2",
        );
        let b_b = binding(
            0xbb,
            "100.64.20.5",
            vec![],
            "fd22:2222:2222:1::/64",
            "fd22:2222:2222:1::5",
        );
        b_a.network_id = net_a;

        host.dispatch.upsert(b_a);
        host.dispatch.upsert(b_b);

        // 为 Net A 注册一个容量为 1 且无消费者（模拟拥塞卡死）的队列；为 Net B 注册畅通接收队列
        let (tx_a, _stalled_rx_a) = tokio::sync::mpsc::channel(1);
        let drops_a = Arc::new(AtomicUsize::new(0));
        let (tx_b, mut rx_b) = tokio::sync::mpsc::channel(16);
        let dummy_worker = tg.spawn_restartable(async {});
        let dummy_worker_b = tg.spawn_restartable(async {});

        host.queues.write().insert(
            net_a,
            NetworkOutboundQueue {
                tx: tx_a,
                latest_outbound: Arc::new(RwLock::new(None)),
                drops: drops_a.clone(),
                _worker: dummy_worker,
            },
        );
        host.queues.write().insert(
            net_b,
            NetworkOutboundQueue {
                tx: tx_b,
                latest_outbound: Arc::new(RwLock::new(None)),
                drops: Arc::new(AtomicUsize::new(0)),
                _worker: dummy_worker_b,
            },
        );

        let make_v4 = |src: Ipv4Addr, dst: Ipv4Addr| {
            let mut pkt = TransmissionBytes::zeroed_size(20, 0);
            pkt[0] = 0x45;
            pkt[12..16].copy_from_slice(&src.octets());
            pkt[16..20].copy_from_slice(&dst.octets());
            pkt
        };

        // 连续向已塞满的 Net A 发送 5 个包：第 1 个入队，其余 4 个非阻塞尾丢弃（drops == 4）
        for _ in 0..5 {
            host.route_packet_nonblocking(make_v4(
                Ipv4Addr::new(100, 64, 10, 2),
                Ipv4Addr::new(100, 64, 10, 3),
            ));
        }
        assert_eq!(drops_a.load(Ordering::Relaxed), 4);
        assert_eq!(host.dropped_packets(&net_a), 4);
        assert_eq!(host.dropped_packets(&net_b), 0);

        // Net B 不受 Net A 队列拥塞影响，立即无阻塞收到包
        host.route_packet_nonblocking(make_v4(
            Ipv4Addr::new(100, 64, 20, 5),
            Ipv4Addr::new(100, 64, 20, 9),
        ));
        assert!(rx_b.try_recv().is_ok());
    }

    #[test]
    fn virtual_control_intercept_matches_only_expected_tuple() {
        let net_a = NetworkId([0xaa; 32]);
        let net_b = NetworkId([0xbb; 32]);
        let (tx, _rx) = tokio::sync::mpsc::channel(4);
        let intercept = VirtualControlIntercept {
            network_id: net_a,
            remote_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 10, 1)),
            remote_port: 53531,
            local_port: 41234,
            tx,
        };
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&[100, 64, 10, 1]);
        pkt[16..20].copy_from_slice(&[100, 64, 10, 2]);
        pkt[20..22].copy_from_slice(&53531u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&41234u16.to_be_bytes());
        assert!(intercept.matches_inbound(net_a, &pkt));
        assert!(!intercept.matches_inbound(net_b, &pkt));
        pkt[20..22].copy_from_slice(&53532u16.to_be_bytes());
        assert!(!intercept.matches_inbound(net_a, &pkt));
    }
}
