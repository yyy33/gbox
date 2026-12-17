use crate::context::config::{
    DEFAULT_MTU, DEFAULT_TUN_NAME, DeviceMode, KernelConfig, MAX_MTU, MIN_MTU,
};
use crate::core::{HubSessionContext, NetworkManager};
use crate::identity::{NetworkId, NodeKeypair};
use crate::local_dns::{LocalDnsResolver, run_local_dns_server};
use crate::log_manager::LogManager;
use crate::nat::conflict_governor::{collect_physical_ipv4_subnets, compute_conflict_plans};
use crate::tun::shared_tun::{NetworkTunBinding, SharedTunHost};
use crate::tunnel_core::p2p::transport::p2p_mux::P2pTransportHub;
use crate::utils::instance_lock::InstanceLock;
use crate::utils::paths;
use crate::utils::task_control::TaskGroup;
use anyhow::bail;
use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, Notify};

/// 单内核多虚拟网络守护宿主：
/// - 全局唯一 `InstanceLock::acquire_daemon()`
/// - 全局唯一 `P2pTransportHub`（UDP/TCP `tunnel_addr` 复用）
/// - 全局唯一 `SharedTunHost`（所有 TUN 网络共享同一三层虚网卡并严格隔离）
/// - Linux/OpenWrt 每个 TAP 网络独占一张独立 TAP 网卡
/// - 全局 `LocalDnsResolver`（`*.vnt` 直答 + `REMOTE_DNS` 转发）
/// - 统一物理子网冲突治理（`100.124.0.0/14` + `pref_src` 系统路由）
pub struct KernelHub {
    task_group: TaskGroup,
    node_keypair: NodeKeypair,
    p2p_hub: P2pTransportHub,
    shared_tun: SharedTunHost,
    dns_resolver: LocalDnsResolver,
    networks: Arc<Mutex<Vec<NetworkManager>>>,
    conflict_notify: Arc<Notify>,
    gov_reload_notify: Arc<Notify>,
    #[allow(dead_code)]
    instance_lock: Arc<InstanceLock>,
}

impl KernelHub {
    pub async fn start(
        mut config: KernelConfig,
        log_manager: Arc<LogManager>,
    ) -> anyhow::Result<Self> {
        let instance_lock = InstanceLock::acquire_daemon().map_err(anyhow::Error::new)?;

        let id_path = match config.global.identity_file.clone() {
            Some(path) => path,
            None => paths::default_config_dir()?.join("node.key"),
        };
        let node_keypair = NodeKeypair::load_or_generate(&id_path)?;
        let gov_dir = match config.global.governance_dir.clone() {
            Some(path) => path,
            None => paths::default_config_dir()?.join("governance"),
        };

        if let Some(mtu) = config.global.mtu
            && !(MIN_MTU..=MAX_MTU).contains(&mtu)
        {
            bail!("global [tun].mtu must be between {MIN_MTU} and {MAX_MTU} (got {mtu})");
        }

        if config.networks.is_empty() {
            bail!("at least one [[networks]] entry is required");
        }

        // 先展开所有网络身份并查重 root_pub（同内核严禁重复挂载同一网络）
        let mut seen_roots = HashSet::<NetworkId>::new();
        for net in &mut config.networks {
            net.identity_file = Some(id_path.clone());
            net.governance_dir = Some(gov_dir.clone());
            if net.device_id.is_empty() {
                net.device_id = if !config.global.device_id.is_empty() {
                    config.global.device_id.clone()
                } else {
                    crate::utils::device_id::get_device_id()?
                };
            }
            if net.device_name.is_empty() && !config.global.device_name.is_empty() {
                net.device_name = config.global.device_name.clone();
            }
            net.outbound_interface = config.global.outbound_interface.clone();
            net.event_script = config.global.event_script.clone();
            net.tunnel_addr = config.global.tunnel_addr.clone();
            net.udp_stun = config.global.udp_stun.clone();
            net.tcp_stun = config.global.tcp_stun.clone();
            if net.device_mode == DeviceMode::Tap {
                if net.mtu.is_none() {
                    net.mtu = config.global.mtu;
                }
            } else {
                net.mtu = config.global.mtu;
                net.tun_name = None;
            }
            net.normalize()?;
            let (root_pub, _, _) = net.resolve_identity(&node_keypair)?;
            net.check()?;
            if !seen_roots.insert(root_pub) {
                bail!("duplicate virtual network root_pub in kernel: {root_pub}");
            }
        }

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
            .any(|n| n.device_mode == DeviceMode::Tun);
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
                    None,
                )
                .await?;
        }

        let dns_resolver = LocalDnsResolver::default();
        if let Some(listen_addr) = config.global.dns_listen {
            let resolver = dns_resolver.clone();
            task_group.spawn(async move {
                if let Err(err) = run_local_dns_server(listen_addr, resolver).await {
                    log::error!("local DNS server stopped: {err:#}");
                }
            });
        }

        let conflict_notify = Arc::new(Notify::new());
        let gov_reload_notify = Arc::new(Notify::new());
        let mut managers = Vec::with_capacity(config.networks.len());

        for mut net_cfg in config.networks {
            let root_pub = net_cfg.root_pub.expect("validated root_pub");
            if net_cfg.device_mode == DeviceMode::Tap && net_cfg.tun_name.is_none() {
                // 每个 TAP 网络默认生成独立接口名，保广播域与 MAC 表物理隔离
                net_cfg.tun_name = Some(format!("gboxtap-{}", root_pub.short_hex()));
            }
            let log = log_manager.instance(&format!("net-{}", root_pub.short_hex()));
            let (_routes_tx, _routes_rx) = tokio::sync::watch::channel(Vec::new());
            let hub_ctx = HubSessionContext {
                node_keypair: node_keypair.clone(),
                p2p_hub: p2p_hub.clone(),
                shared_tun: (net_cfg.device_mode == DeviceMode::Tun).then(|| shared_tun.clone()),
                dns_resolver: dns_resolver.clone(),
                conflict_notify: conflict_notify.clone(),
                gov_reload_notify: gov_reload_notify.clone(),
            };
            let mut manager = NetworkManager::create_network_in_hub(
                Box::new(net_cfg),
                task_group.child_scope(),
                log,
                _routes_tx,
                hub_ctx,
            )
            .await?;

            if manager.device_mode() == DeviceMode::Tap {
                manager.start_device().await?;
                manager.notify_device_applied().await;
            } else if manager.device_mode() == DeviceMode::Tun {
                let net = manager.current_network().await?;
                let routes = manager.app_state.subnet_route.all_route();
                shared_tun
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
            managers.push(manager);
        }

        let networks = Arc::new(Mutex::new(managers));
        let hub = Self {
            task_group: task_group.clone(),
            node_keypair,
            p2p_hub,
            shared_tun: shared_tun.clone(),
            dns_resolver,
            networks: networks.clone(),
            conflict_notify: conflict_notify.clone(),
            gov_reload_notify: gov_reload_notify.clone(),
            instance_lock,
        };

        // 触发一次首轮冲突治理 + 系统路由对齐
        hub.reconcile_conflicts_once().await;
        hub.spawn_background_coordinators();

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

    pub async fn stop(self) {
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
