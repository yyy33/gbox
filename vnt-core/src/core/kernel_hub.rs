use crate::context::config::{
    Config, DEFAULT_CONTROL_LISTEN, DEFAULT_MTU, DEFAULT_TUN_NAME, DeviceMode, KernelConfig,
    KernelGlobalConfig, MAX_MTU, MIN_MTU, validate_control_listen_addr,
};
use crate::control::rollback::{ControlRollbackManager, RollbackStatus};
use crate::control::server::ControlServer;
use crate::control::{ControlClient, ControlConfigBridge};
use crate::core::{HubSessionContext, NetworkManager};
use crate::dns::UnifiedDnsEngine;
use crate::dns::direct::DirectDnsResolver;
use crate::dns::fakeip::FakeIpPool;
use crate::identity::{NetworkId, NetworkRootFile, NodeKeypair, normalize_network_name};
use crate::local_dns::{LocalDnsResolver, run_local_dns_server};
use crate::log_manager::{InstanceLog, LogManager};
use crate::nat::conflict_governor::{collect_physical_ipv4_subnets, compute_conflict_plans};
use crate::proxy::check_node_compiled_features;
use crate::proxy::dialer::{OutboundDialer, build_simple_dns_query};
use crate::proxy::health::NodePool;
use crate::proxy::stack::{ConnRecord, ProxyStackHandle, start_proxy_stack};
use crate::proxy::subscription::{load_cached_subscription, update_subscription};
use crate::rules::{RuleEngine, refresh_rule_provider};
use crate::tun::shared_tun::{NetworkTunBinding, SharedTunHost, VirtualControlIntercept};
use crate::tunnel_core::p2p::transport::p2p_mux::P2pTransportHub;
use crate::uid::UidResolver;
use crate::utils::instance_lock::InstanceLock;
use crate::utils::paths;
use crate::utils::task_control::{SubTask, TaskGroup};
use anyhow::{Context, bail};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Notify};

struct PendingNetworkRebuild {
    to_stop: Vec<NetworkId>,
    to_start: Vec<Config>,
    rollback_cfg: Option<KernelConfig>,
}

/// 单内核多虚拟网络守护宿主：
/// - 全局唯一 `InstanceLock::acquire_daemon()`
/// - 全局唯一 `P2pTransportHub`（UDP/TCP `tunnel_addr` 复用）
/// - 全局唯一 `SharedTunHost`（所有 TUN 网络共享同一三层虚网卡并严格隔离）
/// - Linux/OpenWrt 每个 TAP 网络独占一张独立 TAP 网卡
/// - 全局 `LocalDnsResolver`（`*.vnt` 直答 + `REMOTE_DNS` 转发 + 三层 DNS/FakeIP）
/// - 统一物理子网冲突治理（`100.124.0.0/14` + `pref_src` 系统路由）
/// - 统一控制面 `ControlServer`（本机回环 + 已激活虚网 IP，公网零暴露 + Ed25519 鉴权）
pub struct KernelHub {
    task_group: TaskGroup,
    node_keypair: NodeKeypair,
    id_path: PathBuf,
    gov_dir: PathBuf,
    cache_dir: PathBuf,
    started_at: Instant,
    log_manager: Arc<LogManager>,
    kernel_log: Arc<InstanceLog>,
    p2p_hub: P2pTransportHub,
    shared_tun: SharedTunHost,
    dns_resolver: LocalDnsResolver,
    unified_dns: Arc<UnifiedDnsEngine>,
    rule_engine: RuleEngine,
    node_pool: NodePool,
    dialer: OutboundDialer,
    proxy_stack: Mutex<Option<ProxyStackHandle>>,
    local_dns_task: Mutex<Option<(Option<SocketAddr>, SubTask)>>,
    active_config: Mutex<KernelConfig>,
    pending_rebuild: Mutex<Option<PendingNetworkRebuild>>,
    instance_rebuilds: AtomicUsize,
    networks: Arc<Mutex<Vec<NetworkManager>>>,
    op_lock: Mutex<()>,
    conflict_notify: Arc<Notify>,
    gov_reload_notify: Arc<Notify>,
    network_change_tx: tokio::sync::watch::Sender<u64>,
    control_server: Arc<ControlServer>,
    #[allow(dead_code)]
    instance_lock: Arc<InstanceLock>,
}

/// `KernelHub` 启动参数（供 CLI 与 `vnt-jni` Android 宿主共享）。
#[derive(Default)]
pub struct KernelStartOptions {
    pub bridge: Option<Arc<dyn ControlConfigBridge>>,
    pub uid_resolver: Option<Arc<dyn UidResolver>>,
    #[cfg(unix)]
    pub tun_fd: Option<std::os::fd::OwnedFd>,
    pub id_path_override: Option<PathBuf>,
    pub gov_dir_override: Option<PathBuf>,
    pub cache_dir_override: Option<PathBuf>,
}

impl KernelHub {
    pub async fn start(
        config: KernelConfig,
        log_manager: Arc<LogManager>,
    ) -> anyhow::Result<Arc<Self>> {
        Self::start_with_options(config, log_manager, KernelStartOptions::default()).await
    }

    pub async fn start_with_control_bridge(
        config: KernelConfig,
        log_manager: Arc<LogManager>,
        bridge: Option<Arc<dyn ControlConfigBridge>>,
    ) -> anyhow::Result<Arc<Self>> {
        Self::start_with_options(
            config,
            log_manager,
            KernelStartOptions {
                bridge,
                ..Default::default()
            },
        )
        .await
    }

    pub async fn start_with_options(
        mut config: KernelConfig,
        log_manager: Arc<LogManager>,
        mut options: KernelStartOptions,
    ) -> anyhow::Result<Arc<Self>> {
        let instance_lock = InstanceLock::acquire_daemon().map_err(anyhow::Error::new)?;

        let id_path = match options.id_path_override.take() {
            Some(path) => path,
            None => match config.global.identity_file.clone() {
                Some(path) => path,
                None => paths::default_config_dir()?.join("node.key"),
            },
        };
        let node_keypair = NodeKeypair::load_or_generate(&id_path)?;
        let gov_dir = match options.gov_dir_override.take() {
            Some(path) => path,
            None => match config.global.governance_dir.clone() {
                Some(path) => path,
                None => paths::default_config_dir()?.join("governance"),
            },
        };

        validate_kernel_config_static(&mut config, &id_path, &gov_dir, &node_keypair)?;

        let outbound_iface_name = config
            .global
            .outbound_interface
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::to_owned);
        let resolved_interface =
            crate::utils::socket::resolve_interface(outbound_iface_name.as_deref())?;
        let default_interface = resolved_interface.map(|iface| iface.socket_interface);

        let task_group = TaskGroup::default();
        let p2p_hub = P2pTransportHub::bind(
            task_group.clone(),
            &config.global.tunnel_addr,
            default_interface,
        )
        .await?;

        let shared_tun = SharedTunHost::new(task_group.clone());
        let has_tun_network = config
            .networks
            .iter()
            .any(|n| n.device_mode == DeviceMode::Tun)
            || config.proxy.proxy_enabled;
        if has_tun_network {
            let tun_name = config
                .global
                .tun_name
                .clone()
                .or_else(|| Some(DEFAULT_TUN_NAME.to_string()));
            shared_tun
                .ensure_started(
                    tun_name,
                    config.global.mtu.or(Some(DEFAULT_MTU)),
                    #[cfg(unix)]
                    options.tun_fd.take(),
                )
                .await?;
        }

        let bootstrap_addrs: Vec<SocketAddr> = config
            .proxy
            .dns_direct
            .bootstrap_dns
            .iter()
            .filter_map(|s| {
                s.parse::<SocketAddr>()
                    .ok()
                    .or_else(|| s.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 53)))
            })
            .collect();
        let dialer =
            OutboundDialer::new(config.global.outbound_interface.clone(), bootstrap_addrs)?;

        let cache_dir = match options.cache_dir_override.take() {
            Some(d) => d,
            None => match config.proxy.cache_dir.clone() {
                Some(d) => d,
                None => paths::default_cache_dir()?,
            },
        };

        let rule_engine = RuleEngine::new(
            config.proxy.rules_mode,
            config.proxy.default_rule_action.clone(),
            config.proxy.rules.clone(),
        );
        if let Some(uid_resolver) = options.uid_resolver.take() {
            rule_engine.set_uid_resolver(uid_resolver);
        }
        let node_pool = NodePool::default();
        apply_proxy_materials(&config, &cache_dir, &rule_engine, &node_pool);

        let fakeip_pool = FakeIpPool::new(config.proxy.dns_fakeip.clone());
        let direct_dns = DirectDnsResolver::new(config.proxy.dns_direct.clone(), dialer.clone());
        let unified_dns = Arc::new(UnifiedDnsEngine::new(
            rule_engine.clone(),
            direct_dns,
            fakeip_pool.clone(),
            config.proxy.dns_hijack_tun_53,
        ));

        let dns_resolver = LocalDnsResolver::default();
        dns_resolver.set_unified_dns(Some(unified_dns.clone()));

        let initial_proxy_handle = if config.proxy.proxy_enabled {
            let mtu = config.global.mtu.unwrap_or(DEFAULT_MTU);
            let proxy_handle = start_proxy_stack(
                &task_group,
                mtu,
                shared_tun.tun_write_sender(),
                rule_engine.clone(),
                node_pool.clone(),
                dns_resolver.clone(),
                fakeip_pool.clone(),
                dialer.clone(),
                config.proxy.sniff.clone(),
                config.proxy.dns_hijack_tun_53,
            )
            .await?;
            shared_tun.attach_proxy_stack(proxy_handle.clone());
            let hijack = config.proxy.dns_hijack_tun_53;
            let re = rule_engine.clone();
            shared_tun.configure_router(move |r| {
                r.enable_proxy(re, fakeip_pool, hijack);
            });
            Some(proxy_handle)
        } else {
            None
        };

        let dns_task_entry =
            spawn_local_dns_task(&task_group, config.global.dns_listen, dns_resolver.clone());

        let control_server = Arc::new(ControlServer::new(
            task_group.child_scope(),
            node_keypair.public_id(),
            &config.global.control,
        ));
        if let Some(b) = options.bridge {
            control_server.set_config_bridge(b);
        }

        let kernel_log = log_manager.instance("kernel");
        let conflict_notify = Arc::new(Notify::new());
        let gov_reload_notify = Arc::new(Notify::new());
        let (network_change_tx, _) = tokio::sync::watch::channel(0u64);
        let networks_vec = config.networks.clone();

        let hub = Arc::new(Self {
            task_group: task_group.clone(),
            node_keypair,
            id_path,
            gov_dir,
            cache_dir,
            started_at: Instant::now(),
            log_manager,
            kernel_log: kernel_log.clone(),
            p2p_hub,
            shared_tun,
            dns_resolver,
            unified_dns,
            rule_engine,
            node_pool,
            dialer,
            proxy_stack: Mutex::new(initial_proxy_handle),
            local_dns_task: Mutex::new(dns_task_entry),
            active_config: Mutex::new(config),
            pending_rebuild: Mutex::new(None),
            instance_rebuilds: AtomicUsize::new(0),
            networks: Arc::new(Mutex::new(Vec::new())),
            op_lock: Mutex::new(()),
            conflict_notify,
            gov_reload_notify,
            network_change_tx,
            control_server,
            instance_lock,
        });

        for net_cfg in networks_vec {
            hub.start_single_network(net_cfg).await?;
        }

        // 先触发首轮冲突治理 + OS 虚网 IP 就绪，再绑定控制面虚网 IP 监听（防 EADDRNOTAVAIL）
        hub.reconcile_conflicts_once().await;
        hub.refresh_dialer_virtual_guard().await;
        hub.reconcile_control_listeners().await;
        hub.spawn_background_coordinators();

        kernel_log.info(format!(
            "KernelHub started: node_pub={}, networks={}",
            hub.node_keypair.public_id().to_b64(),
            hub.network_count().await
        ));

        Ok(hub)
    }

    pub fn node_keypair(&self) -> &NodeKeypair {
        &self.node_keypair
    }

    pub fn p2p_listen_addrs(&self) -> &[crate::context::TunnelListenAddr] {
        self.p2p_hub.listen_addrs()
    }

    pub fn notify_governance_reload(&self) {
        self.gov_reload_notify.notify_waiters();
    }

    pub async fn control_bound_addrs(&self) -> Vec<SocketAddr> {
        self.control_server.bound_addrs().await
    }

    pub fn control_rollback_manager(&self) -> &Arc<ControlRollbackManager> {
        self.control_server.rollback_manager()
    }

    pub fn instance_rebuild_count(&self) -> usize {
        self.instance_rebuilds.load(Ordering::Relaxed)
    }

    pub fn resolve_node_control_ip(&self, target: &str) -> anyhow::Result<IpAddr> {
        self.dns_resolver.resolve_node_control_ip(target)
    }

    #[cfg(unix)]
    pub async fn rebind_tun_fd(&self, new_fd: std::os::fd::OwnedFd) -> anyhow::Result<()> {
        self.shared_tun.rebind_tun_fd(new_fd).await?;
        self.shared_tun.reconcile_os_state().await
    }

    pub async fn trigger_network_change(&self) {
        self.node_pool.reset_circuits();
        self.unified_dns.direct.flush_cache();
        self.refresh_dialer_virtual_guard().await;
        {
            let guard = self.networks.lock().await;
            for manager in guard.iter() {
                manager.app_state.punch_backoff.clear();
                manager.app_state.packet_loss_stats.clear();
                manager.app_state.route_table.clear();
            }
        }
        self.network_change_tx
            .send_modify(|v| *v = v.wrapping_add(1));
        self.conflict_notify.notify_waiters();
        self.kernel_log.info(
            "physical network changed: cleared circuit breakers, P2P routes & punch backoff, triggered re-probe",
        );
    }

    pub fn compiled_capabilities_json(&self) -> Value {
        json!({
            "features": crate::proxy::compiled_proxy_features(),
        })
    }

    pub async fn vpn_geometry_json(&self) -> Value {
        let cfg = self.active_config.lock().await.clone();
        let mut nets = Vec::new();
        let mut mesh_v4 = Vec::new();
        let mut mesh_v6 = Vec::new();
        {
            let guard = self.networks.lock().await;
            for manager in guard.iter() {
                if let Some(net) = manager.app_state.network.get() {
                    mesh_v4.push(net.network());
                    if let Some(v6_net) = net.ipv6_network() {
                        mesh_v6.push(v6_net);
                    }
                    let binding = self.shared_tun.find_binding_for_target(IpAddr::V4(net.ip));
                    let remote_subnets: Vec<String> = binding
                        .map(|b| {
                            b.remote_subnets
                                .iter()
                                .map(|r| {
                                    mesh_v4.push(r.net);
                                    r.net.to_string()
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    nets.push(json!({
                        "name": manager.config.network_name,
                        "local_v4": net.ip.to_string(),
                        "prefix_len": net.prefix_len,
                        "net_v4": net.network().to_string(),
                        "local_v6": net.ipv6.map(|v| v.to_string()),
                        "net_v6": net.ipv6_network().map(|v| v.to_string()),
                        "remote_subnets": remote_subnets,
                    }));
                }
            }
        }
        let fake_cfg = self.unified_dns.fakeip.config();
        let compiled = crate::rules::route_compiler::compile_vpn_routes(
            &cfg.proxy.rules,
            &mesh_v4,
            &mesh_v6,
            fake_cfg.enabled.then_some(fake_cfg.ipv4_cidr),
            fake_cfg.enabled.then_some(fake_cfg.ipv6_cidr).flatten(),
        );
        json!({
            "mtu": cfg.global.mtu.unwrap_or(DEFAULT_MTU),
            "dns_listen": cfg.global.dns_listen.map(|a| a.to_string()),
            "hijack_tun_53": cfg.proxy.dns_hijack_tun_53,
            "proxy_enabled": cfg.proxy.proxy_enabled,
            "fakeip_enabled": fake_cfg.enabled,
            "fakeip_v4": fake_cfg.ipv4_cidr.to_string(),
            "fakeip_v6": fake_cfg.ipv6_cidr.map(|v| v.to_string()),
            "networks": nets,
            "routes_v4": compiled.routes_v4,
            "routes_v6": compiled.routes_v6,
            "bypass_packages": compiled.bypass_packages,
            "needs_proxy_capture": compiled.needs_proxy_capture,
        })
    }

    pub async fn create_network_invite(
        &self,
        name: &str,
        bridge: Option<&dyn ControlConfigBridge>,
    ) -> anyhow::Result<String> {
        let normalized = normalize_network_name(name)?;
        let cfg_opt = {
            let guard = self.networks.lock().await;
            guard
                .iter()
                .find(|m| m.config.network_name.eq_ignore_ascii_case(&normalized))
                .map(|m| (*m.config).clone())
        };
        let cfg = match cfg_opt {
            Some(c) => c,
            None => {
                let active = self.active_config.lock().await;
                active
                    .disabled_networks
                    .iter()
                    .find(|c| c.network_name.eq_ignore_ascii_case(&normalized))
                    .cloned()
                    .ok_or_else(|| anyhow::anyhow!("未找到虚拟网络 '{normalized}'"))?
            }
        };
        let root_path = match cfg.root_key_file.clone() {
            Some(p) => p,
            None => {
                let fallback = bridge.and_then(|b| {
                    std::path::Path::new(&b.config_path_display())
                        .parent()
                        .map(|d| d.join(format!("{normalized}.root.json")))
                });
                match fallback {
                    Some(p) if p.exists() => p,
                    _ => bail!("本节点未持有网络 '{normalized}' 的根密钥文件，无法签发新邀请"),
                }
            }
        };
        let root = NetworkRootFile::load(&root_path)?;
        let peers: Vec<String> = cfg.peer_address.iter().map(ToString::to_string).collect();
        let invite = root.to_invite(peers)?;
        invite.to_uri()
    }

    /// 经由 `SharedTunHost` + `EnhancedOutbound` 的用户态 `tcp_ip` 虚拟通道向同网远端节点发起控制面 RPC
    /// （供 Android 将本机 App 纳入 `addDisallowedApplication` 绕过系统 TUN 后仍能跨虚网操控路由器）。
    pub async fn call_remote_control(
        &self,
        target: &str,
        method: &str,
        params: Value,
    ) -> anyhow::Result<Value> {
        let default_port = DEFAULT_CONTROL_LISTEN
            .parse::<SocketAddr>()
            .map(|a| a.port())
            .unwrap_or(53531);
        let cfg_port = self
            .active_config
            .lock()
            .await
            .global
            .control
            .listen
            .first()
            .map(|a| a.port())
            .unwrap_or(default_port);

        let remote_addr: SocketAddr = if let Ok(sa) = target.trim().parse::<SocketAddr>() {
            sa
        } else if let Ok(ip) = target.trim().parse::<IpAddr>() {
            SocketAddr::new(ip, cfg_port)
        } else {
            let ip = self.resolve_node_control_ip(target)?;
            SocketAddr::new(ip, cfg_port)
        };

        let binding = self
            .shared_tun
            .find_binding_for_target(remote_addr.ip())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "未找到通往远端控制地址 {} 的活跃虚拟网络路由",
                    remote_addr.ip()
                )
            })?;

        let local_vip: IpAddr = match remote_addr {
            SocketAddr::V4(_) => IpAddr::V4(binding.local_v4),
            SocketAddr::V6(_) => IpAddr::V6(
                binding
                    .local_v6
                    .ok_or_else(|| anyhow::anyhow!("目标虚拟网络未启用 IPv6 ULA"))?,
            ),
        };

        let mtu = self
            .active_config
            .lock()
            .await
            .global
            .mtu
            .unwrap_or(DEFAULT_MTU);
        let stack_cfg = tcp_ip::IpStackConfig::builder().mtu(mtu).build();
        let (ip_stack, ip_send, mut ip_recv) = tcp_ip::ip_stack(stack_cfg)?;

        let tcp_stream = tcp_ip::tcp::TcpStream::bind(ip_stack, SocketAddr::new(local_vip, 0))?;
        let local_port = tcp_stream.local_addr()?.port();

        let (in_tx, mut in_rx) =
            tokio::sync::mpsc::channel::<crate::protocol::transmission::TransmissionBytes>(128);
        let intercept_id =
            self.shared_tun
                .register_virtual_control_intercept(VirtualControlIntercept {
                    network_id: binding.network_id,
                    remote_ip: remote_addr.ip(),
                    remote_port: remote_addr.port(),
                    local_port,
                    tx: in_tx,
                });

        struct InterceptGuard {
            tun: SharedTunHost,
            id: u64,
            out_handle: tokio::task::JoinHandle<()>,
            in_handle: tokio::task::JoinHandle<()>,
        }
        impl Drop for InterceptGuard {
            fn drop(&mut self) {
                self.tun.unregister_virtual_control_intercept(self.id);
                self.out_handle.abort();
                self.in_handle.abort();
            }
        }

        let tun_out = self.shared_tun.clone();
        let net_id = binding.network_id;
        let out_handle = tokio::spawn(async move {
            loop {
                let mut buf = crate::protocol::transmission::TransmissionBytes::new_offset_zeroed(
                    crate::protocol::ip_packet_protocol::HEAD_LENGTH,
                );
                match ip_recv.recv(&mut buf).await {
                    Ok(len) => {
                        if buf.set_len(len).is_ok() {
                            let _ = tun_out.send_virtual_packet(net_id, buf);
                        }
                    }
                    Err(_) => break,
                }
            }
        });

        let in_handle = tokio::spawn(async move {
            while let Some(pkt) = in_rx.recv().await {
                if ip_send.send_ip_packet(pkt.as_ref()).await.is_err() {
                    break;
                }
            }
        });

        let _guard = InterceptGuard {
            tun: self.shared_tun.clone(),
            id: intercept_id,
            out_handle,
            in_handle,
        };

        let connected = tokio::time::timeout(
            crate::utils::socket::CONNECT_TIMEOUT,
            tcp_stream.connect_to(remote_addr),
        )
        .await
        .map_err(|_| anyhow::anyhow!("通过虚拟网络直连控制端 {remote_addr} 超时"))??;

        ControlClient::call_with_stream(connected, &self.node_keypair, method, params).await
    }

    pub async fn current_kernel_config(&self) -> KernelConfig {
        self.active_config.lock().await.clone()
    }

    pub async fn reconcile_control_listeners(self: &Arc<Self>) {
        let ctrl_cfg = self.active_config.lock().await.global.control.clone();
        let mut vips = Vec::new();
        {
            let guard = self.networks.lock().await;
            for manager in guard.iter() {
                if let Some(net) = manager.app_state.network.get() {
                    vips.push(IpAddr::V4(net.ip));
                    if let Some(v6) = net.ipv6 {
                        vips.push(IpAddr::V6(v6));
                    }
                }
            }
        }
        self.control_server
            .reconcile_listeners(self, &ctrl_cfg, &vips)
            .await;
    }

    async fn start_single_network(&self, mut net_cfg: Config) -> anyhow::Result<()> {
        let net_alias = net_cfg.network_name.clone();
        let root_pub = net_cfg.root_pub.expect("validated root_pub");
        self.shared_tun.register_network_alias(net_alias, root_pub);
        if net_cfg.device_mode == DeviceMode::Tap && net_cfg.tun_name.is_none() {
            net_cfg.tun_name = Some(format!("gboxtap-{}", root_pub.short_hex()));
        }
        if net_cfg.device_mode == DeviceMode::Tun {
            let active = self.active_config.lock().await;
            let tun_name = active
                .global
                .tun_name
                .clone()
                .or_else(|| Some(DEFAULT_TUN_NAME.to_string()));
            let mtu = active.global.mtu.or(Some(DEFAULT_MTU));
            drop(active);
            self.shared_tun
                .ensure_started(
                    tun_name,
                    mtu,
                    #[cfg(unix)]
                    None,
                )
                .await?;
        }

        let log = self
            .log_manager
            .instance(&format!("net-{}", root_pub.short_hex()));
        let (routes_tx, _routes_rx) = tokio::sync::watch::channel(Vec::new());
        let hub_ctx = HubSessionContext {
            node_keypair: self.node_keypair.clone(),
            p2p_hub: self.p2p_hub.clone(),
            shared_tun: (net_cfg.device_mode == DeviceMode::Tun).then(|| self.shared_tun.clone()),
            dns_resolver: self.dns_resolver.clone(),
            conflict_notify: self.conflict_notify.clone(),
            gov_reload_notify: self.gov_reload_notify.clone(),
            network_change_rx: self.network_change_tx.subscribe(),
        };
        let mut manager = NetworkManager::create_network_in_hub(
            Box::new(net_cfg),
            self.task_group.child_scope(),
            log,
            routes_tx,
            hub_ctx,
        )
        .await?;

        if manager.device_mode() == DeviceMode::Tap {
            manager.start_device().await?;
            manager.notify_device_applied().await;
        } else if manager.device_mode() == DeviceMode::Tun {
            let net = manager.current_network().await?;
            let routes = manager.app_state.subnet_route.all_route();
            self.shared_tun
                .upsert_network(NetworkTunBinding {
                    network_id: root_pub,
                    local_v4: net.ip,
                    prefix_len: net.prefix_len,
                    net_v4: net.network(),
                    local_v6: net.ipv6,
                    net_v6: net.ipv6_network(),
                    remote_subnets: routes,
                    allow_subnet: crate::nat::AllowSubnetExternalRoute::new(
                        manager.config.output.clone(),
                    ),
                    outbound: manager.enhanced_outbound.clone(),
                })
                .await?;
            manager.notify_device_applied().await;
        }

        self.networks.lock().await.push(manager);
        self.instance_rebuilds.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    async fn stop_single_network(&self, root_pub: NetworkId) {
        let removed = {
            let mut guard = self.networks.lock().await;
            guard
                .iter()
                .position(|m| m.config.root_pub == Some(root_pub))
                .map(|pos| guard.remove(pos))
        };
        if let Some(manager) = removed {
            let _ = self.shared_tun.remove_network(&root_pub).await;
            self.dns_resolver.remove_network(&root_pub);
            self.p2p_hub.unregister_network(root_pub);
            manager.stop().await;
        }
    }

    async fn refresh_dialer_virtual_guard(&self) {
        let mut tun_local_ips = Vec::new();
        let mut tun_cidrs = Vec::new();
        let guard = self.networks.lock().await;
        for manager in guard.iter() {
            if manager.device_mode() == DeviceMode::Tun
                && let Some(net) = manager.app_state.network.get()
            {
                tun_local_ips.push(IpAddr::V4(net.ip));
                tun_cidrs.push(ipnet::IpNet::V4(net.network()));
                if let Some(v6) = net.ipv6_network() {
                    tun_cidrs.push(ipnet::IpNet::V6(v6));
                }
            }
        }
        drop(guard);
        let tun_names = self
            .active_config
            .lock()
            .await
            .global
            .tun_name
            .clone()
            .into_iter()
            .collect::<Vec<_>>();
        self.dialer
            .update_virtual_guard(tun_names, tun_cidrs, tun_local_ips);
    }

    /// 热重载全量 `KernelConfig`（供 `config push` / `config rollback` / `profile use` 调用）。
    pub fn apply_runtime_config(
        self: &Arc<Self>,
        new_config: KernelConfig,
        rebind_control_now: bool,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<()>> + Send + '_>> {
        Box::pin(async move {
            self.apply_runtime_config_staged(new_config, None, false, rebind_control_now)
                .await
                .map(|_| ())
        })
    }

    pub(crate) fn apply_runtime_config_staged(
        self: &Arc<Self>,
        mut new_config: KernelConfig,
        rollback_cfg: Option<KernelConfig>,
        defer_destructive: bool,
        rebind_control_now: bool,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<bool>> + Send + '_>>
    {
        Box::pin(async move {
            let _op = self.op_lock.lock().await;
            *self.pending_rebuild.lock().await = None;
            validate_kernel_config_static(
                &mut new_config,
                &self.id_path,
                &self.gov_dir,
                &self.node_keypair,
            )?;

            // 1. 代理池 / 规则 / 三层 DNS 热更新
            apply_proxy_materials(
                &new_config,
                &self.cache_dir,
                &self.rule_engine,
                &self.node_pool,
            );
            self.unified_dns.reload_config(
                new_config.proxy.dns_direct.clone(),
                new_config.proxy.dns_fakeip.clone(),
                new_config.proxy.dns_hijack_tun_53,
            );

            let hijack = new_config.proxy.dns_hijack_tun_53;
            if new_config.proxy.proxy_enabled {
                let mut ps = self.proxy_stack.lock().await;
                if let Some(handle) = ps.as_ref() {
                    handle.update_runtime(new_config.proxy.sniff.clone(), hijack);
                } else {
                    let tun_name = new_config
                        .global
                        .tun_name
                        .clone()
                        .or_else(|| Some(DEFAULT_TUN_NAME.to_string()));
                    let mtu = new_config.global.mtu.unwrap_or(DEFAULT_MTU);
                    self.shared_tun
                        .ensure_started(
                            tun_name,
                            Some(mtu),
                            #[cfg(unix)]
                            None,
                        )
                        .await?;
                    let handle = start_proxy_stack(
                        &self.task_group,
                        mtu,
                        self.shared_tun.tun_write_sender(),
                        self.rule_engine.clone(),
                        self.node_pool.clone(),
                        self.dns_resolver.clone(),
                        self.unified_dns.fakeip.clone(),
                        self.dialer.clone(),
                        new_config.proxy.sniff.clone(),
                        hijack,
                    )
                    .await?;
                    self.shared_tun.attach_proxy_stack(handle.clone());
                    *ps = Some(handle);
                }
                let re = self.rule_engine.clone();
                let fp = self.unified_dns.fakeip.clone();
                self.shared_tun.configure_router(move |r| {
                    r.enable_proxy(re, fp, hijack);
                });
            } else {
                self.shared_tun.configure_router(|r| {
                    r.disable_proxy();
                });
            }

            // 若本地 DNS 监听地址变化则平滑重启监听器
            {
                let mut dns_guard = self.local_dns_task.lock().await;
                let current_addr = dns_guard.as_ref().and_then(|(a, _)| *a);
                if current_addr != new_config.global.dns_listen {
                    if let Some((_, old_task)) = dns_guard.take() {
                        old_task.stop().await;
                    }
                    *dns_guard = spawn_local_dns_task(
                        &self.task_group,
                        new_config.global.dns_listen,
                        self.dns_resolver.clone(),
                    );
                }
            }

            // 2. 多虚拟网络按 root_pub 差量热收敛：
            //    非破坏性变更直接原地热更新（零停网断流），仅真正需要重建/移除的网络才放入 to_stop/to_start
            let desired_map: HashMap<NetworkId, Config> = new_config
                .networks
                .iter()
                .filter_map(|c| Some((c.root_pub?, c.clone())))
                .collect();

            let mut to_stop = Vec::new();
            let mut to_start = Vec::new();
            let mut active_ids = HashSet::new();
            {
                let mut guard = self.networks.lock().await;
                for manager in guard.iter_mut() {
                    let Some(id) = manager.config.root_pub else {
                        continue;
                    };
                    active_ids.insert(id);
                    match desired_map.get(&id) {
                        None => to_stop.push(id),
                        Some(new_cfg) if network_requires_hub_rebuild(manager, new_cfg) => {
                            to_stop.push(id);
                            to_start.push(new_cfg.clone());
                        }
                        Some(new_cfg) => {
                            if !network_config_equiv(&manager.config, new_cfg) {
                                manager.apply_in_place_hub_update(new_cfg.clone());
                                self.shared_tun
                                    .register_network_alias(new_cfg.network_name.clone(), id);
                                self.dns_resolver.update_network_metadata(
                                    &id,
                                    new_cfg.network_name.clone(),
                                    new_cfg.device_name.clone(),
                                    new_cfg.lan_hosts.clone(),
                                    new_cfg.private_dns_suffixes.clone(),
                                );
                            }
                        }
                    }
                }
            }
            for (id, new_cfg) in &desired_map {
                if !active_ids.contains(id) {
                    to_start.push(new_cfg.clone());
                }
            }

            *self.active_config.lock().await = new_config;

            if !to_stop.is_empty() && defer_destructive {
                // 破坏性停网/重建在远程 RPC 响应写回并 flush 后延迟执行，避免提前掐断控制连接
                *self.pending_rebuild.lock().await = Some(PendingNetworkRebuild {
                    to_stop,
                    to_start,
                    rollback_cfg,
                });
                self.reconcile_conflicts_once().await;
                self.refresh_dialer_virtual_guard().await;
                self.kernel_log
                    .info("runtime configuration staged (destructive rebuild deferred)");
                return Ok(true);
            }

            for id in to_stop {
                self.stop_single_network(id).await;
            }
            for cfg in to_start {
                self.start_single_network(cfg).await?;
            }

            self.reconcile_conflicts_once().await;
            self.refresh_dialer_virtual_guard().await;
            if rebind_control_now {
                self.reconcile_control_listeners().await;
            }
            self.kernel_log.info("runtime configuration reloaded");
            Ok(false)
        })
    }

    pub async fn run_post_response_tasks(self: &Arc<Self>, rollback: &Arc<ControlRollbackManager>) {
        let has_pending_rebuild = self.pending_rebuild.lock().await.is_some();
        if has_pending_rebuild {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let op_guard = self.op_lock.lock().await;
            let pending = self.pending_rebuild.lock().await.take();
            if let Some(job) = pending {
                for id in job.to_stop {
                    self.stop_single_network(id).await;
                }
                let mut rebuild_err = None;
                for cfg in job.to_start {
                    if let Err(err) = self.start_single_network(cfg).await {
                        rebuild_err = Some(err);
                        break;
                    }
                }
                if let Some(err) = rebuild_err {
                    log::error!(
                        "延迟破坏性网络重建失败，正在自动触发回滚恢复上一正常配置: {err:#}"
                    );
                    rollback.clear_pending_on_deferred_failure();
                    drop(op_guard);
                    if let Some(prev_cfg) = job.rollback_cfg
                        && let Err(heal_err) = self.apply_runtime_config(prev_cfg, true).await
                    {
                        log::error!("延迟重建失败后的自动回滚亦出现异常: {heal_err:#}");
                    }
                    return;
                }
                self.reconcile_conflicts_once().await;
                self.refresh_dialer_virtual_guard().await;
                self.kernel_log.info("deferred network rebuild completed");
            }
        }
        self.reconcile_control_listeners().await;
    }

    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    fn network_summary_json(
        cfg: &Config,
        state: &str,
        mode: DeviceMode,
        virtual_ipv4: Option<String>,
        prefix_len: Option<u8>,
        virtual_ipv6: Option<String>,
        peers_total: usize,
        peers_direct: usize,
    ) -> Value {
        json!({
            "name": cfg.network_name,
            "root_pub": cfg.root_pub.map(|id| id.to_b64()).unwrap_or_default(),
            "state": state,
            "device_mode": format!("{mode:?}").to_ascii_lowercase(),
            "virtual_ipv4": virtual_ipv4,
            "prefix_len": prefix_len,
            "virtual_ipv6": virtual_ipv6,
            "peers_total": peers_total,
            "peers_direct": peers_direct,
            "offer_capabilities": cfg.offer_capabilities.names(),
            "accept_capabilities": cfg.accept_capabilities.names(),
            "exported_subnets": cfg.output.iter().map(ToString::to_string).collect::<Vec<_>>(),
        })
    }

    pub async fn list_networks(&self) -> Vec<Value> {
        let mut out = Vec::new();
        {
            let guard = self.networks.lock().await;
            for manager in guard.iter() {
                let net = manager.app_state.network.get();
                let peers = manager.app_state.node_info_map.list();
                let direct_count = peers
                    .iter()
                    .filter(|p| manager.app_state.route_table.p2p_num(&p.ip) > 0)
                    .count();
                out.push(Self::network_summary_json(
                    &manager.config,
                    "up",
                    manager.device_mode(),
                    net.map(|n| n.ip.to_string()),
                    net.map(|n| n.prefix_len),
                    net.and_then(|n| n.ipv6.map(|v| v.to_string())),
                    peers.len(),
                    direct_count,
                ));
            }
        }
        let disabled = self.active_config.lock().await.disabled_networks.clone();
        for cfg in disabled {
            out.push(Self::network_summary_json(
                &cfg,
                "down",
                cfg.device_mode,
                cfg.ip.map(|v| v.ip().to_string()),
                cfg.ip.map(|v| v.prefix_len()),
                cfg.ula_prefix.map(|v| v.to_string()),
                0,
                0,
            ));
        }
        out
    }

    pub async fn up_network(&self, name: &str) -> anyhow::Result<Value> {
        let _op = self.op_lock.lock().await;
        let normalized = normalize_network_name(name)?;
        if self
            .networks
            .lock()
            .await
            .iter()
            .any(|m| m.config.network_name.eq_ignore_ascii_case(&normalized))
        {
            return Ok(json!({ "name": normalized, "state": "up", "already_up": true }));
        }
        let mut cfg = {
            let mut active = self.active_config.lock().await;
            let pos = active
                .disabled_networks
                .iter()
                .position(|c| c.network_name.eq_ignore_ascii_case(&normalized))
                .ok_or_else(|| anyhow::anyhow!("未找到可拉起的离线网络 '{normalized}'"))?;
            let cfg = active.disabled_networks.remove(pos);
            active.networks.push(cfg.clone());
            cfg
        };
        prepare_network_config(
            &mut cfg,
            &self.active_config.lock().await.global,
            &self.id_path,
            &self.gov_dir,
            &self.node_keypair,
        )?;
        self.start_single_network(cfg).await?;
        let l3_nets = self
            .active_config
            .lock()
            .await
            .networks
            .iter()
            .map(|n| n.network_name.clone())
            .collect();
        self.node_pool.set_l3_egress_networks(l3_nets);
        self.reconcile_conflicts_once().await;
        self.refresh_dialer_virtual_guard().await;
        self.kernel_log
            .info(format!("network '{normalized}' brought up"));
        Ok(json!({ "name": normalized, "state": "up" }))
    }

    pub async fn down_network(&self, name: &str) -> anyhow::Result<Value> {
        let _op = self.op_lock.lock().await;
        let normalized = normalize_network_name(name)?;
        let root_pub = {
            let guard = self.networks.lock().await;
            guard
                .iter()
                .find(|m| m.config.network_name.eq_ignore_ascii_case(&normalized))
                .and_then(|m| m.config.root_pub)
        };
        let Some(root_pub) = root_pub else {
            if self
                .active_config
                .lock()
                .await
                .disabled_networks
                .iter()
                .any(|c| c.network_name.eq_ignore_ascii_case(&normalized))
            {
                return Ok(json!({ "name": normalized, "state": "down", "already_down": true }));
            }
            bail!("未找到虚拟网络 '{normalized}'");
        };

        self.stop_single_network(root_pub).await;
        {
            let mut active = self.active_config.lock().await;
            if let Some(pos) = active
                .networks
                .iter()
                .position(|c| c.root_pub == Some(root_pub))
            {
                let moved = active.networks.remove(pos);
                active.disabled_networks.push(moved);
            }
            let l3_nets = active
                .networks
                .iter()
                .map(|n| n.network_name.clone())
                .collect();
            self.node_pool.set_l3_egress_networks(l3_nets);
        }
        self.reconcile_conflicts_once().await;
        self.refresh_dialer_virtual_guard().await;
        self.kernel_log
            .info(format!("network '{normalized}' brought down"));
        Ok(json!({ "name": normalized, "state": "down" }))
    }

    pub async fn peers_of(&self, name: &str) -> anyhow::Result<Vec<Value>> {
        let normalized = normalize_network_name(name)?;
        let guard = self.networks.lock().await;
        let manager = guard
            .iter()
            .find(|m| m.config.network_name.eq_ignore_ascii_case(&normalized))
            .ok_or_else(|| anyhow::anyhow!("未找到运行中的虚拟网络 '{normalized}'"))?;

        let api = manager.vnt_api();
        let peers = manager.app_state.node_info_map.list();
        let mut out = Vec::with_capacity(peers.len());
        for p in peers {
            let direct = api.is_direct(&p.ip);
            let rtt = api.get_rtt(&p.ip);
            let loss = api.packet_loss_info(&p.ip).map(|l| l.loss_rate);
            out.push(json!({
                "name": p.name,
                "node_pub": p.node_pub.to_b64(),
                "virtual_ipv4": p.ip.to_string(),
                "virtual_ipv6": p.ipv6.map(|v| v.to_string()),
                "path": if direct { "p2p" } else { "relay" },
                "rtt_ms": rtt,
                "loss_rate": loss,
                "offered_caps": p.offered_caps.names(),
                "effective_caps": p.effective_caps.names(),
                "advertised_subnets": p.advertised_subnets.iter().map(ToString::to_string).collect::<Vec<_>>(),
            }));
        }
        Ok(out)
    }

    pub async fn daemon_status(&self, rollback: &ControlRollbackManager) -> Value {
        let cfg = self.active_config.lock().await.clone();
        let rb: RollbackStatus = rollback.status();
        let bound_ctrl = self.control_server.bound_addrs().await;
        let nets = self.list_networks().await;
        let up_count = nets
            .iter()
            .filter(|n| n.get("state").and_then(Value::as_str) == Some("up"))
            .count();
        let (up_bytes, down_bytes) = self.shared_tun.traffic_bytes();
        let active_connections = self
            .proxy_stack
            .try_lock()
            .ok()
            .and_then(|g| g.as_ref().map(|ps| ps.active_connections_count()))
            .unwrap_or(0);
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "node_pub": self.node_keypair.public_id().to_b64(),
            "device_name": cfg.global.device_name,
            "uptime_sec": self.started_at.elapsed().as_secs(),
            "active_profile": cfg.proxy.active_profile,
            "proxy_enabled": cfg.proxy.proxy_enabled,
            "networks_up": up_count,
            "networks_total": nets.len(),
            "p2p_listen_addrs": self.p2p_hub.listen_addrs().iter().map(|a| a.addr.to_string()).collect::<Vec<_>>(),
            "control_listen_addrs": bound_ctrl.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "dns_listen": cfg.global.dns_listen.map(|a| a.to_string()),
            "traffic": {
                "up_bytes": up_bytes,
                "down_bytes": down_bytes,
                "active_connections": active_connections,
            },
            "capabilities": crate::proxy::compiled_proxy_features(),
            "rollback": rb,
        })
    }

    pub fn recent_connections(&self, limit: usize) -> Vec<ConnRecord> {
        if let Ok(guard) = self.proxy_stack.try_lock()
            && let Some(ps) = guard.as_ref()
        {
            return ps.recent_connections(limit);
        }
        Vec::new()
    }

    pub fn recent_logs(&self, limit: usize) -> Vec<Value> {
        self.log_manager
            .all_entries(limit)
            .into_iter()
            .map(|(source, entry)| {
                json!({
                    "source": source,
                    "time": entry.time,
                    "level": format!("{:?}", entry.level).to_ascii_lowercase(),
                    "message": entry.message,
                })
            })
            .collect()
    }

    pub fn list_nodes_json(&self) -> Vec<Value> {
        serialize_nodes_json(&self.node_pool)
    }

    pub async fn test_nodes_json(
        &self,
        name: Option<&str>,
        probe_url: &str,
    ) -> anyhow::Result<Vec<Value>> {
        let targets = self.node_pool.list_nodes();
        let selected: Vec<_> = match name {
            Some(n) => {
                let found: Vec<_> = targets
                    .into_iter()
                    .filter(|(cfg, _)| cfg.name == n)
                    .collect();
                if found.is_empty() {
                    bail!("未找到节点 '{n}'");
                }
                found
            }
            None => targets,
        };
        let mut out = Vec::with_capacity(selected.len());
        for (node, _) in selected {
            match self
                .node_pool
                .probe_l4_node(&node, probe_url, &self.dialer)
                .await
            {
                Ok(ms) => out.push(json!({"name": node.name, "ok": true, "latency_ms": ms})),
                Err(e) => {
                    out.push(json!({"name": node.name, "ok": false, "error": format!("{e:#}")}))
                }
            }
        }
        Ok(out)
    }

    pub fn list_groups_json(&self) -> Vec<Value> {
        serialize_groups_json(&self.node_pool)
    }

    pub fn select_group_member(&self, group: &str, member: &str) -> anyhow::Result<()> {
        self.node_pool.pin_group_member(group, member)
    }

    pub async fn update_subscriptions_json(
        &self,
        name: Option<&str>,
    ) -> anyhow::Result<Vec<Value>> {
        let subs = self.active_config.lock().await.proxy.subscriptions.clone();
        let targets: Vec<_> = match name {
            Some(n) => {
                let f: Vec<_> = subs.into_iter().filter(|s| s.name == n).collect();
                if f.is_empty() {
                    bail!("未找到订阅源 '{n}'");
                }
                f
            }
            None => subs,
        };
        let mut results = Vec::new();
        for sub in targets {
            let outcome = update_subscription(&sub, &self.cache_dir, &self.dialer).await?;
            let valid: Vec<_> = outcome
                .nodes
                .into_iter()
                .filter(|n| check_node_compiled_features(n).is_ok())
                .collect();
            let cnt = valid.len();
            self.node_pool.remove_sub_nodes(&sub.name);
            self.node_pool.upsert_nodes(valid);
            results.push(json!({
                "name": sub.name,
                "format": outcome.format,
                "nodes": cnt,
                "skipped": outcome.skipped_count,
            }));
        }
        Ok(results)
    }

    pub async fn list_rules_json(&self) -> Value {
        let profile = self.active_config.lock().await.proxy.active_profile.clone();
        self.list_rules_json_for(&self.rule_engine, profile.as_deref())
    }

    pub fn list_rules_json_for(&self, engine: &RuleEngine, profile: Option<&str>) -> Value {
        serialize_rules_json(engine, profile)
    }

    pub fn temporary_rule_engine_for(
        &self,
        proxy: &crate::context::config::KernelProxyConfig,
    ) -> RuleEngine {
        self.rule_engine.clone_with_rules(
            proxy.rules_mode,
            proxy.default_rule_action.clone(),
            proxy.rules.clone(),
        )
    }

    pub async fn evaluate_rule(&self, dest: &str, port: u16, uid: Option<u32>) -> Value {
        let profile = self.active_config.lock().await.proxy.active_profile.clone();
        self.evaluate_rule_for(&self.rule_engine, dest, port, uid, profile.as_deref())
    }

    pub fn evaluate_rule_for(
        &self,
        engine: &RuleEngine,
        dest: &str,
        port: u16,
        uid: Option<u32>,
        profile: Option<&str>,
    ) -> Value {
        evaluate_rule_json(engine, dest, port, uid, profile)
    }

    pub async fn update_rule_providers_json(
        &self,
        name: Option<&str>,
    ) -> anyhow::Result<Vec<Value>> {
        let providers = self.active_config.lock().await.proxy.rule_providers.clone();
        let targets: Vec<_> = match name {
            Some(n) => {
                let f: Vec<_> = providers.into_iter().filter(|p| p.name == n).collect();
                if f.is_empty() {
                    bail!("未找到规则提供源 '{n}'");
                }
                f
            }
            None => providers,
        };
        let mut results = Vec::new();
        for rp in targets {
            let compiled = refresh_rule_provider(&rp, &self.cache_dir, &self.dialer).await?;
            let (e, s, v4, v6) = compiled.stats();
            self.rule_engine.set_provider(&rp.name, compiled);
            results.push(json!({
                "name": rp.name,
                "domains_exact": e,
                "domain_suffixes": s,
                "v4_cidrs": v4,
                "v6_cidrs": v6,
            }));
        }
        Ok(results)
    }

    pub async fn dns_status_json(&self) -> Value {
        let cfg = self.active_config.lock().await.clone();
        let (v4_entries, v6_entries) = self.unified_dns.fakeip.stats();
        let fake_cfg = self.unified_dns.fakeip.config();
        let dir_cfg = self.unified_dns.direct.config();
        json!({
            "listen": cfg.global.dns_listen.map(|a| a.to_string()),
            "hijack_tun_53": self.unified_dns.hijack_tun_53(),
            "direct": {
                "active_upstream": self.unified_dns.direct.active_upstream(),
                "upstreams": dir_cfg.upstreams,
                "cache_entries": self.unified_dns.direct.cache_len(),
            },
            "fakeip": {
                "enabled": fake_cfg.enabled,
                "ipv4_cidr": fake_cfg.ipv4_cidr.to_string(),
                "ipv6_cidr": fake_cfg.ipv6_cidr.map(|v| v.to_string()),
                "allocated_v4": v4_entries,
                "allocated_v6": v6_entries,
            },
            "sniffing": {
                "tls": cfg.proxy.sniff.tls,
                "http": cfg.proxy.sniff.http,
                "override_dest": cfg.proxy.sniff.override_dest,
                "timeout_ms": cfg.proxy.sniff.timeout_ms,
            }
        })
    }

    pub async fn resolve_dns_json(&self, domain: &str, qtype: &str) -> anyhow::Result<Value> {
        let qtype_code: u16 = match qtype.trim().to_ascii_uppercase().as_str() {
            "A" | "1" => 1,
            "AAAA" | "28" => 28,
            "HTTPS" | "65" => 65,
            "SVCB" | "64" => 64,
            other => bail!("不支持的查询类型: {other}（支持 A / AAAA / HTTPS / SVCB）"),
        };
        let wire_q = build_simple_dns_query(domain, qtype_code);
        let wire_resp = self
            .dns_resolver
            .resolve_wire_query(&wire_q)
            .await
            .context("DNS 引擎未产生响应")?;
        let answers = crate::dns::summarize_wire_answers(&wire_resp).unwrap_or_default();
        let rcode = wire_resp.get(3).map_or(0, |b| b & 0x0f);
        Ok(json!({
            "domain": domain,
            "qtype": qtype.to_ascii_uppercase(),
            "rcode": rcode,
            "answers": answers,
        }))
    }

    pub fn flush_dns(&self) {
        self.unified_dns.flush();
        self.kernel_log.info("DNS cache and FakeIP pool flushed");
    }

    pub async fn list_profiles_json(&self) -> Value {
        let active = self.active_config.lock().await.proxy.active_profile.clone();
        json!({ "active_profile": active })
    }

    fn spawn_background_coordinators(&self) {
        let networks = self.networks.clone();
        let shared_tun = self.shared_tun.clone();
        let conflict_notify = self.conflict_notify.clone();
        self.task_group.spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(10));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = interval.tick() => {}
                    _ = conflict_notify.notified() => {}
                }
                reconcile_networks(&networks, &shared_tun).await;
            }
        });

        #[cfg(unix)]
        {
            let gov_reload = self.gov_reload_notify.clone();
            self.task_group.spawn(async move {
                if let Ok(mut sig) =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
                {
                    while sig.recv().await.is_some() {
                        log::info!("received SIGHUP: reloading governance files across networks");
                        gov_reload.notify_waiters();
                    }
                }
            });
        }
    }

    pub async fn reconcile_conflicts_once(&self) {
        reconcile_networks(&self.networks, &self.shared_tun).await;
    }

    pub async fn network_count(&self) -> usize {
        self.networks.lock().await.len()
    }

    pub async fn network_apis(&self) -> Vec<(NetworkId, crate::api::VntApi)> {
        let guard = self.networks.lock().await;
        guard
            .iter()
            .filter_map(|m| Some((m.config.root_pub?, m.vnt_api())))
            .collect()
    }

    pub async fn stop(&self) {
        self.control_server.stop_all().await;
        let managers = {
            let mut guard = self.networks.lock().await;
            std::mem::take(&mut *guard)
        };
        for manager in managers {
            if let Some(root_pub) = manager.config.root_pub {
                let _ = self.shared_tun.remove_network(&root_pub).await;
                self.dns_resolver.remove_network(&root_pub);
                self.p2p_hub.unregister_network(root_pub);
            }
            manager.stop().await;
        }
        self.shared_tun.stop().await;
        self.task_group.stop_and_join().await;
    }
}

fn validate_kernel_config_static(
    config: &mut KernelConfig,
    id_path: &Path,
    gov_dir: &Path,
    node_keypair: &NodeKeypair,
) -> anyhow::Result<()> {
    for &addr in &config.global.control.listen {
        validate_control_listen_addr(addr)?;
    }
    if !(5..=600).contains(&config.global.control.rollback_timeout_sec) {
        bail!(
            "[control].rollback_timeout_sec 必须在 5..=600 秒之间，当前为 {}",
            config.global.control.rollback_timeout_sec
        );
    }

    if let Some(mtu) = config.global.mtu
        && !(MIN_MTU..=MAX_MTU).contains(&mtu)
    {
        bail!("global [tun].mtu must be between {MIN_MTU} and {MAX_MTU} (got {mtu})");
    }

    if config.networks.is_empty()
        && config.disabled_networks.is_empty()
        && !config.proxy.proxy_enabled
    {
        bail!("at least one [[networks]] or proxy node/subscription entry is required");
    }

    for node in &config.proxy.nodes {
        check_node_compiled_features(node)?;
    }

    let mut seen_roots = HashSet::<NetworkId>::new();
    for net in config
        .networks
        .iter_mut()
        .chain(config.disabled_networks.iter_mut())
    {
        let root_pub = prepare_network_config(net, &config.global, id_path, gov_dir, node_keypair)?;
        if !seen_roots.insert(root_pub) {
            bail!("duplicate virtual network root_pub in kernel: {root_pub}");
        }
    }
    Ok(())
}

fn prepare_network_config(
    net: &mut Config,
    global: &KernelGlobalConfig,
    id_path: &Path,
    gov_dir: &Path,
    node_keypair: &NodeKeypair,
) -> anyhow::Result<NetworkId> {
    net.identity_file = Some(id_path.to_path_buf());
    net.governance_dir = Some(gov_dir.to_path_buf());
    if net.device_id.is_empty() {
        net.device_id = if !global.device_id.is_empty() {
            global.device_id.clone()
        } else {
            crate::utils::device_id::get_device_id()?
        };
    }
    if net.device_name.is_empty() && !global.device_name.is_empty() {
        net.device_name = global.device_name.clone();
    }
    net.outbound_interface = global.outbound_interface.clone();
    net.event_script = global.event_script.clone();
    net.tunnel_addr = global.tunnel_addr.clone();
    net.udp_stun = global.udp_stun.clone();
    net.tcp_stun = global.tcp_stun.clone();
    if net.device_mode == DeviceMode::Tap {
        if net.mtu.is_none() {
            net.mtu = global.mtu;
        }
    } else {
        net.mtu = global.mtu;
        net.tun_name = None;
    }
    net.normalize()?;
    let (root_pub, _, _) = net.resolve_identity(node_keypair)?;
    net.check()?;
    Ok(root_pub)
}

fn apply_proxy_materials(
    config: &KernelConfig,
    cache_dir: &Path,
    rule_engine: &RuleEngine,
    node_pool: &NodePool,
) {
    rule_engine.update_rules(
        config.proxy.rules_mode,
        config.proxy.default_rule_action.clone(),
        config.proxy.rules.clone(),
    );
    rule_engine.load_cached_providers(&config.proxy.rule_providers, cache_dir);

    let mut all_nodes = config.proxy.nodes.clone();
    for sub in &config.proxy.subscriptions {
        if let Some((cached_nodes, _meta)) = load_cached_subscription(cache_dir, &sub.name) {
            for n in cached_nodes {
                if check_node_compiled_features(&n).is_ok() {
                    all_nodes.push(n);
                }
            }
        }
    }

    let mut mesh_nets = Vec::new();
    let mut mesh_suffixes = Vec::new();
    for net in &config.networks {
        if let Some(v4) = net.ip {
            mesh_nets.push(ipnet::IpNet::V4(v4.network()));
        }
        if let Some(v6) = net.ula_prefix {
            mesh_nets.push(ipnet::IpNet::V6(v6.trunc()));
        }
        for s in &net.private_dns_suffixes {
            mesh_suffixes.push(s.clone());
        }
    }
    if let Ok(nat_pool) = "100.124.0.0/14".parse::<ipnet::IpNet>() {
        mesh_nets.push(nat_pool);
    }
    rule_engine.update_mesh_context(crate::rules::MeshMatchContext {
        nets: mesh_nets,
        dns_suffixes: mesh_suffixes,
    });

    let l3_net_names: Vec<String> = config
        .networks
        .iter()
        .map(|n| n.network_name.clone())
        .collect();
    node_pool.reload(all_nodes, config.proxy.groups.clone(), l3_net_names);
}

pub fn serialize_nodes_json(node_pool: &NodePool) -> Vec<Value> {
    node_pool
        .list_nodes()
        .into_iter()
        .map(|(n, h)| {
            json!({
                "name": n.name,
                "server": n.server,
                "port": n.port,
                "protocol": n.protocol.kind_str(),
                "transport": format!("{:?}", n.transport.kind).to_ascii_lowercase(),
                "tags": n.tags,
                "source": n.source_sub.map(|s| format!("sub:{s}")).unwrap_or_else(|| "config".into()),
                "latency_ms": h.ewma_latency_ms,
                "circuit_open": h.is_circuit_open(),
                "consecutive_failures": h.consecutive_failures,
                "last_error": h.last_error,
            })
        })
        .collect()
}

pub fn serialize_groups_json(node_pool: &NodePool) -> Vec<Value> {
    node_pool
        .list_groups()
        .into_iter()
        .map(|(g, current, cands)| {
            let members: Vec<String> = cands.into_iter().map(|c| c.id()).collect();
            json!({
                "name": g.name,
                "strategy": format!("{:?}", g.strategy).to_ascii_lowercase(),
                "current": current,
                "members": members,
            })
        })
        .collect()
}

pub fn serialize_rules_json(engine: &RuleEngine, profile: Option<&str>) -> Value {
    let (mode, default_act, items, providers) = engine.snapshot();
    let mut bypass_rules_count = 0usize;
    let mut has_uid_rules = false;
    let rule_list: Vec<Value> = items
        .iter()
        .map(|r| {
            let stage = if r.is_bypass() {
                bypass_rules_count += 1;
                "bypass"
            } else {
                "normal"
            };
            let has_uid = r.has_uid_matcher();
            let android_only = r.has_package_matcher();
            if has_uid {
                has_uid_rules = true;
            }
            if r.is_multi_condition() {
                let conds: Vec<Value> = r
                    .conditions_spec()
                    .into_iter()
                    .map(|(k, v)| json!({ "type": k, "value": v }))
                    .collect();
                let mut item = json!({
                    "conditions": conds,
                    "action": r.action.as_str(),
                    "stage": stage,
                    "has_uid": has_uid,
                });
                if android_only {
                    item["android_only"] = json!(true);
                }
                item
            } else {
                let (kind, value, action) = r.spec();
                let mut item = json!({
                    "type": kind,
                    "value": value,
                    "action": action,
                    "stage": stage,
                    "has_uid": has_uid,
                });
                if android_only {
                    item["android_only"] = json!(true);
                }
                item
            }
        })
        .collect();
    let prov_list: Vec<Value> = providers
        .into_iter()
        .map(|(name, (e, s, v4, v6))| {
            json!({
                "name": name,
                "domains_exact": e,
                "domain_suffixes": s,
                "v4_cidrs": v4,
                "v6_cidrs": v6,
            })
        })
        .collect();
    json!({
        "profile": profile,
        "mode": format!("{mode:?}").to_ascii_lowercase(),
        "default_action": default_act.as_str(),
        "has_uid_rules": has_uid_rules,
        "bypass_rules_count": bypass_rules_count,
        "rules": rule_list,
        "providers": prov_list,
    })
}

pub fn evaluate_rule_json(
    engine: &RuleEngine,
    dest: &str,
    port: u16,
    uid: Option<u32>,
    profile: Option<&str>,
) -> Value {
    let outcome = if let Ok(ip) = dest.parse::<IpAddr>() {
        engine.evaluate_with_uid(None, Some(ip), port, uid)
    } else {
        engine.evaluate_with_uid(Some(dest), None, port, uid)
    };
    json!({
        "profile": profile,
        "target": dest,
        "port": port,
        "uid": uid,
        "action": outcome.action.as_str(),
        "stage": outcome.stage.as_str(),
        "matched_rule": outcome.matched_rule,
    })
}

pub fn build_rule_engine_for_config(
    proxy: &crate::context::config::KernelProxyConfig,
    cache_dir: &Path,
) -> RuleEngine {
    let engine = RuleEngine::new(
        proxy.rules_mode,
        proxy.default_rule_action.clone(),
        proxy.rules.clone(),
    );
    engine.load_cached_providers(&proxy.rule_providers, cache_dir);
    engine
}

pub fn build_offline_proxy_snapshot(
    config: &KernelConfig,
    cache_dir: &Path,
    viewed_proxy: Option<(&str, &crate::context::config::KernelProxyConfig)>,
) -> Value {
    let rule_engine = RuleEngine::new(
        config.proxy.rules_mode,
        config.proxy.default_rule_action.clone(),
        config.proxy.rules.clone(),
    );
    let node_pool = NodePool::default();
    apply_proxy_materials(config, cache_dir, &rule_engine, &node_pool);
    let active_rules = serialize_rules_json(&rule_engine, config.proxy.active_profile.as_deref());
    let viewed_rules = match viewed_proxy {
        Some((vp_name, vp_cfg)) if Some(vp_name) != config.proxy.active_profile.as_deref() => {
            let vp_engine = rule_engine.clone_with_rules(
                vp_cfg.rules_mode,
                vp_cfg.default_rule_action.clone(),
                vp_cfg.rules.clone(),
            );
            serialize_rules_json(&vp_engine, Some(vp_name))
        }
        _ => active_rules.clone(),
    };
    json!({
        "active_profile": config.proxy.active_profile,
        "nodes": serialize_nodes_json(&node_pool),
        "groups": serialize_groups_json(&node_pool),
        "active_rules": active_rules,
        "viewed_rules": viewed_rules,
    })
}

fn spawn_local_dns_task(
    task_group: &TaskGroup,
    dns_listen: Option<SocketAddr>,
    resolver: LocalDnsResolver,
) -> Option<(Option<SocketAddr>, SubTask)> {
    let listen_addr = dns_listen?;
    let task = task_group.spawn_restartable(async move {
        if let Err(err) = run_local_dns_server(listen_addr, resolver).await {
            log::error!("local DNS server stopped: {err:#}");
        }
    });
    Some((Some(listen_addr), task))
}

fn network_requires_hub_rebuild(manager: &NetworkManager, target: &Config) -> bool {
    let current = &*manager.config;
    if crate::core::change_runtime::hub_instance_rebuild_fields_differ(current, target) {
        return true;
    }
    if target.device_mode == DeviceMode::Tap
        && (current.mtu != target.mtu || current.tun_name != target.tun_name)
    {
        return true;
    }
    false
}

fn network_config_equiv(a: &Config, b: &Config) -> bool {
    a.network_name == b.network_name
        && a.root_pub == b.root_pub
        && a.network_psk == b.network_psk
        && a.root_key_file == b.root_key_file
        && a.invite == b.invite
        && a.device_name == b.device_name
        && a.tun_name == b.tun_name
        && a.ip == b.ip
        && a.ula_prefix == b.ula_prefix
        && a.password == b.password
        && a.mtu == b.mtu
        && a.device_mode == b.device_mode
        && a.peer_address == b.peer_address
        && a.turn == b.turn
        && a.punch_model == b.punch_model
        && a.input == b.input
        && a.output == b.output
        && a.subnet_mapping == b.subnet_mapping
        && a.port_mapping == b.port_mapping
        && a.offer_capabilities == b.offer_capabilities
        && a.accept_capabilities == b.accept_capabilities
        && a.lan_hosts == b.lan_hosts
        && a.private_dns_suffixes == b.private_dns_suffixes
        && a.compress == b.compress
        && a.rtx == b.rtx
        && a.fec == b.fec
        && a.no_punch == b.no_punch
        && a.no_nat == b.no_nat
        && a.no_broadcast == b.no_broadcast
        && a.auto_sync_subnet == b.auto_sync_subnet
        && a.allow_port_mapping == b.allow_port_mapping
        && a.auto_conflict_nat == b.auto_conflict_nat
}

async fn reconcile_networks(
    networks: &Arc<Mutex<Vec<NetworkManager>>>,
    shared_tun: &SharedTunHost,
) {
    let guard = networks.lock().await;
    let mut virtual_ips = Vec::<Ipv4Addr>::new();
    let mut inputs = Vec::new();
    for manager in guard.iter() {
        if let Some(input) = manager.conflict_input() {
            virtual_ips.push(input.local_v4);
            inputs.push(input);
        }
    }
    let physical = collect_physical_ipv4_subnets(&virtual_ips);
    let plans = compute_conflict_plans(&physical, &inputs);

    let mut need_tun_reconcile = false;
    for manager in guard.iter() {
        let Some(root_pub) = manager.config.root_pub else {
            continue;
        };
        if let Some((_, plan)) = plans.iter().find(|(id, _)| *id == root_pub) {
            manager.apply_conflict_plan(plan.clone());
            let all_routes = manager.app_state.subnet_route.all_route();
            manager
                .app_state
                .subnet_route
                .apply_routes(all_routes.clone());
            if let Some(net) = manager.app_state.network.get() {
                if manager.device_mode() == DeviceMode::Tun {
                    need_tun_reconcile = true;
                    shared_tun.dispatch_upsert_only(NetworkTunBinding {
                        network_id: root_pub,
                        local_v4: net.ip,
                        prefix_len: net.prefix_len,
                        net_v4: net.network(),
                        local_v6: net.ipv6,
                        net_v6: net.ipv6_network(),
                        remote_subnets: all_routes,
                        allow_subnet: crate::nat::AllowSubnetExternalRoute::new(
                            manager.config.output.clone(),
                        ),
                        outbound: manager.enhanced_outbound.clone(),
                    });
                } else if manager.device_mode() == DeviceMode::Tap {
                    #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
                    {
                        let routes_with_src =
                            all_routes.into_iter().map(|r| (r, Some(net.ip))).collect();
                        manager
                            .device_io_manager
                            .apply_system_routes_with_pref_src(routes_with_src)
                            .await;
                    }
                }
            }
        }
    }
    drop(guard);
    if need_tun_reconcile && let Err(err) = shared_tun.reconcile_os_state().await {
        log::warn!("shared TUN reconcile error: {err:#}");
    }
}
