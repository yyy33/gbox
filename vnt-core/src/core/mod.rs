use crate::api::VntApi;
use crate::context::config::{Config, DeviceMode};
use crate::context::{AppState, NetworkAddr, NetworkRoute};
pub use crate::core::kernel_hub::KernelHub;
use crate::crypto::PacketCrypto;
use crate::enhanced_tunnel::outbound::EnhancedOutbound;
use crate::enhanced_tunnel::{TunnelComponents, TunnelConfig, enhanced_ipv4_tunnel};
use crate::event_script::EventScript;
#[cfg(feature = "fec")]
use crate::fec::{FecDecoder, FecEncoder};
use crate::governance::{GovernanceState, default_governance_file_path};
use crate::identity::NodeKeypair;
use crate::local_dns::{DnsNetworkEntry, LocalDnsResolver, NetworkDnsBridge};
use crate::log_manager::InstanceLog;
use crate::nat::conflict_governor::{NetworkConflictInput, NetworkConflictPlan};
use crate::nat::internal_nat::InternalNatInbound;
#[cfg(feature = "quic")]
use crate::nat::internal_nat::PortMappingManager;
use crate::nat::subnet_packet::SubnetPacketMapper;
use crate::nat::{AllowSubnetExternalRoute, SubnetMappingTable, advertised_subnets};
use crate::protocol::client_message::{NodeIdentityTemplate, SharedNodeIdentity};
use crate::runtime_config::{RuntimePolicy, RuntimePolicyStore};
use crate::tun::enhanced_tun::EnhancedTunInbound;
use crate::tun::shared_tun::SharedTunHost;
use crate::tun::{DeviceConfig, DeviceIOManager, TunDataInbound, TunReceiver, tun_channel};
use crate::tunnel_core::outbound::{BasicOutbound, HybridOutbound};
use crate::tunnel_core::p2p::inbound::{P2pInboundConfig, P2pInboundHandler};
use crate::tunnel_core::p2p::transport::p2p_mux::P2pTransportHub;
use crate::tunnel_core::p2p::transport::punch::{NatPuncher, PunchTaskContext, gossip_punch_task};
use crate::tunnel_core::p2p::transport::task::{
    HubSessionInit, P2pInitConfig, attach_hub_session, init_tunnel, node_announcement_task,
};
use crate::utils::task_control::TaskGroup;
use anyhow::{Context, bail};
use std::sync::Arc;
use tokio::sync::Notify;
pub mod change_runtime;
#[cfg(test)]
mod ipv6_tests;
pub mod kernel_hub;

/// P2P 栈（rustp2p-core IpStack）要求 IPv6 MTU >= 1280，低于它的配置
/// 无法创建组网实例
pub use crate::context::config::{DEFAULT_MTU, MIN_MTU};

#[derive(Clone)]
pub(crate) struct HubSessionContext {
    pub node_keypair: NodeKeypair,
    pub p2p_hub: P2pTransportHub,
    pub shared_tun: Option<SharedTunHost>,
    pub dns_resolver: LocalDnsResolver,
    pub conflict_notify: Arc<Notify>,
    pub gov_reload_notify: Arc<Notify>,
    pub network_change_rx: tokio::sync::watch::Receiver<u64>,
}

pub struct NetworkManager {
    pub(crate) config: Box<Config>,
    pub(crate) app_state: AppState,
    log: Arc<InstanceLog>,
    task_group: TaskGroup,
    mtu_task_group: TaskGroup,
    pub(crate) device_io_manager: DeviceIOManager,
    /// 运行期事件脚本句柄：网卡被（重新）应用时触发 device_applied
    event_script: EventScript,
    pub(crate) enhanced_outbound: Option<EnhancedOutbound>,
    tun_receiver: Option<TunReceiver>,
    /// 运行期策略存储：apply_policy_change 通过 store() 热更新策略字段
    runtime_policy: RuntimePolicyStore,
    allow_subnet: AllowSubnetExternalRoute,
    relay_subnets: AllowSubnetExternalRoute,
    subnet_mapping: SubnetMappingTable,
    node_identity: SharedNodeIdentity,
    p2p_handler: P2pInboundHandler,
    pub(crate) consumer_mapping: SubnetMappingTable,
    #[allow(dead_code)]
    pub(crate) node_keypair: NodeKeypair,
    /// FEC 编码句柄：保留它使 `fec` 开关可以在运行期双向切换
    /// （policy 中是否引用该句柄决定编码是否生效）
    #[cfg(feature = "fec")]
    fec_encoder: FecEncoder,
    /// 单实例锁：独立运行模式下防同网冲突；Hub 模式下由 KernelHub 全局持有。
    #[allow(dead_code)]
    instance_lock: Option<std::sync::Arc<crate::utils::instance_lock::InstanceLock>>,
}

pub type NetworkInstance = NetworkManager;

impl NetworkManager {
    #[cfg(test)]
    pub(crate) fn task_group_for_test(&self) -> &TaskGroup {
        &self.task_group
    }

    pub async fn stop(self) {
        // MTU-scoped NAT workers can own the P2P UDP socket pool. Wait
        // for them before allowing a replacement to reuse tunnel_addr.
        self.mtu_task_group.stop_and_join().await;
        self.task_group.stop_and_join().await;
    }

    /// 创建去中心化网络实例，并监听本地与对端 P2P 通道。
    /// 建网过程中的错误会写入实例日志。
    ///
    /// `routes_tx` 是运行期变化通道的完整入栈路由发送端：核心把子网路由的
    /// 每一次生效快照推送给调用方持有的 [`crate::network_info::RuntimeChangeListener`]。
    pub async fn create_network(
        config: Box<Config>,
        task_group: TaskGroup,
        log: Arc<InstanceLog>,
        routes_tx: tokio::sync::watch::Sender<Vec<crate::nat::NetInput>>,
    ) -> anyhow::Result<NetworkManager> {
        match Self::create_network_impl(config, task_group, log.clone(), routes_tx, None).await {
            Ok(manager) => Ok(manager),
            Err(error) => {
                log.error(format!("创建网络失败: {error:#}"));
                Err(error)
            }
        }
    }

    pub(crate) async fn create_network_in_hub(
        config: Box<Config>,
        task_group: TaskGroup,
        log: Arc<InstanceLog>,
        routes_tx: tokio::sync::watch::Sender<Vec<crate::nat::NetInput>>,
        hub_ctx: HubSessionContext,
    ) -> anyhow::Result<NetworkManager> {
        match Self::create_network_impl(config, task_group, log.clone(), routes_tx, Some(hub_ctx))
            .await
        {
            Ok(manager) => Ok(manager),
            Err(error) => {
                log.error(format!("创建网络失败: {error:#}"));
                Err(error)
            }
        }
    }

    async fn create_network_impl(
        mut config: Box<Config>,
        task_group: TaskGroup,
        log: Arc<InstanceLog>,
        routes_tx: tokio::sync::watch::Sender<Vec<crate::nat::NetInput>>,
        hub_ctx: Option<HubSessionContext>,
    ) -> anyhow::Result<NetworkManager> {
        let node_keypair = if let Some(ctx) = &hub_ctx {
            ctx.node_keypair.clone()
        } else if let Some(path) = config.identity_file.as_deref() {
            NodeKeypair::load_or_generate(path)?
        } else {
            NodeKeypair::generate()?
        };
        config.normalize()?;
        let (root_pub, network_psk, node_v6) = config.resolve_identity(&node_keypair)?;
        config.check()?;

        let gov_path = config
            .governance_dir
            .as_deref()
            .map(|dir| default_governance_file_path(dir, root_pub));
        let governance = GovernanceState::new(root_pub, gov_path)?;
        let app_state = AppState::with_governance(governance.clone(), config.accept_capabilities);

        let backoff = app_state.punch_backoff.clone();
        app_state.nat_info.set_on_change(move || backoff.cap_all());

        let instance_lock = if hub_ctx.is_none() {
            Some(
                match crate::utils::instance_lock::InstanceLock::acquire(&root_pub.to_hex()) {
                    Ok(lock) => lock,
                    Err(crate::utils::instance_lock::AcquireError::Held(held)) => {
                        return Err(anyhow::Error::new(held));
                    }
                    Err(crate::utils::instance_lock::AcquireError::Io(error)) => {
                        return Err(anyhow::Error::new(error).context("获取单实例锁失败"));
                    }
                },
            )
        } else {
            None
        };

        let subnet_external_route = app_state.subnet_route.clone();
        subnet_external_route.set_route_table(config.input.clone());
        let route_changes = subnet_external_route.subscribe();
        task_group.spawn(forward_network_route_changes(route_changes, routes_tx));
        let outbound_interface_name = config
            .outbound_interface
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::to_owned);
        let resolved_interface =
            crate::utils::socket::resolve_interface(outbound_interface_name.as_deref())?;
        let default_interface = resolved_interface
            .as_ref()
            .map(|interface| interface.socket_interface.clone());
        let canonical_interface_name = resolved_interface
            .as_ref()
            .map(|interface| interface.name.clone());
        if let Some(name) = canonical_interface_name.as_deref() {
            log::info!("绑定出口网卡: {name}");
        }
        let mtu = config.mtu.unwrap_or(DEFAULT_MTU);
        if mtu < MIN_MTU {
            bail!("MTU 必须 >= {MIN_MTU}（P2P 栈 IPv6 MTU 下限），当前配置: {mtu}");
        }
        let packet_crypto = PacketCrypto::from_network_secret(
            &root_pub.0,
            &network_psk,
            config.password.as_deref(),
        )?;
        let allow_subnet = AllowSubnetExternalRoute::new(config.output.clone());
        let relay_subnets = AllowSubnetExternalRoute::new(advertised_subnets(
            &config.output,
            &config.subnet_mapping,
        ));
        let subnet_mapping = SubnetMappingTable::new(config.subnet_mapping.clone());
        let consumer_mapping = SubnetMappingTable::default();
        let runtime_policy = RuntimePolicyStore::new(RuntimePolicy::from_config_with_handles(
            &config,
            #[cfg(feature = "fec")]
            None,
            subnet_mapping.clone(),
            allow_subnet.clone(),
            relay_subnets.clone(),
        ));
        let advertised = if config
            .offer_capabilities
            .contains(crate::capabilities::CapabilitySet::SUBNET_EXPORT)
        {
            advertised_subnets(&config.output, &config.subnet_mapping)
        } else {
            Vec::new()
        };
        let node_identity = SharedNodeIdentity::new(NodeIdentityTemplate {
            name: config.device_name.clone(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            root_pub,
            keypair: node_keypair.clone(),
            offered_caps: config.offer_capabilities,
            advertised_subnets: advertised,
        });
        let fixed_ip = config.ip.context("必须指定或派生虚拟 IP (ip)")?;
        let network = fixed_ip.network();
        let ula_prefix = config.ula_prefix.context("missing ula_prefix")?;
        app_state.network.set(NetworkAddr {
            gateway: None,
            broadcast: network.broadcast(),
            ip: fixed_ip.ip(),
            prefix_len: fixed_ip.prefix_len(),
            ipv6: Some(node_v6),
            ipv6_prefix_len: ula_prefix.prefix_len(),
        });
        log.info(format!(
            "本地虚拟网络已激活: {fixed_ip} ({node_v6}/{}) [{}]",
            ula_prefix.prefix_len(),
            root_pub.short_hex()
        ));
        let device_io_manager = DeviceIOManager::new(task_group.clone());
        let conflict_notify = hub_ctx.as_ref().map(|c| c.conflict_notify.clone());
        let net_changes = hub_ctx.as_ref().map(|c| c.network_change_rx.clone());
        let (puncher_opt, p2p_socket_manager, p2p_task) = if let Some(ctx) = &hub_ctx {
            let outbound = attach_hub_session(
                task_group.clone(),
                app_state.clone(),
                HubSessionInit {
                    hub: &ctx.p2p_hub,
                    packet_crypto: packet_crypto.clone(),
                    p2p: P2pInitConfig {
                        tunnel_addr: config.tunnel_addr.clone(),
                        automatic_punch: true,
                        policy: runtime_policy.clone(),
                        default_interface: default_interface.clone(),
                        identity: node_identity.clone(),
                        net_changes: net_changes.clone(),
                    },
                    subnet_sync_notify: conflict_notify.clone(),
                },
            );
            (Some(ctx.p2p_hub.puncher()), outbound, None)
        } else {
            let (puncher, p2p_socket_manager, p2p_task) = init_tunnel(
                task_group.clone(),
                app_state.clone(),
                packet_crypto.clone(),
                P2pInitConfig {
                    tunnel_addr: config.tunnel_addr.clone(),
                    automatic_punch: true,
                    policy: runtime_policy.clone(),
                    default_interface: default_interface.clone(),
                    identity: node_identity.clone(),
                    net_changes: net_changes.clone(),
                },
            )
            .await?;
            (Some(puncher), p2p_socket_manager, Some(p2p_task))
        };
        let p2p_socket = Some(p2p_socket_manager);
        let puncher = NatPuncher::new(
            app_state.network.clone(),
            app_state.punch_backoff.clone(),
            puncher_opt,
            packet_crypto.clone(),
            runtime_policy.clone(),
            node_identity.get(),
        );
        let subnet_packet_mapper = SubnetPacketMapper::default();

        #[cfg(feature = "fec")]
        let fec_decoder = FecDecoder::new(packet_crypto.clone());
        let basic_outbound = BasicOutbound::new(
            p2p_socket.clone(),
            packet_crypto.clone(),
            runtime_policy.clone(),
        );
        if p2p_socket.is_some() {
            task_group.spawn(node_announcement_task(
                app_state.network.clone(),
                basic_outbound.clone(),
                app_state.route_table.clone(),
                node_identity.clone(),
                governance.clone(),
                net_changes.clone(),
            ));
        }
        {
            let punch_state = app_state.clone();
            let punch_ctx = PunchTaskContext {
                network: app_state.network.clone(),
                punch_backoff: app_state.punch_backoff.clone(),
                punch_info_getter: std::sync::Arc::new(move |target| {
                    punch_state.get_punch_info(target)
                }),
                policy: runtime_policy.clone(),
                node_info_map: app_state.node_info_map.clone(),
                net_changes,
            };
            task_group.spawn(gossip_punch_task(
                basic_outbound.clone(),
                app_state.route_table.clone(),
                punch_ctx,
            ));
        }
        #[cfg(feature = "fec")]
        let shared_fec_encoder = {
            let encoder = FecEncoder::new(
                &task_group,
                basic_outbound.clone(),
                app_state.network.clone(),
            );
            runtime_policy.store(RuntimePolicy::from_config_with_handles(
                &config,
                config.fec.then(|| encoder.clone()),
                subnet_mapping.clone(),
                allow_subnet.clone(),
                relay_subnets.clone(),
            ));
            encoder
        };

        let hybrid_outbound = HybridOutbound::new(
            app_state.network.clone(),
            app_state.traffic_stats.clone(),
            basic_outbound.clone(),
            subnet_external_route.clone(),
            subnet_packet_mapper.clone(),
            runtime_policy.clone(),
        );
        #[cfg(feature = "quic")]
        let port_mapping_manager = PortMappingManager::new(
            config.device_mode == DeviceMode::No,
            runtime_policy.clone(),
            app_state.network.clone(),
            default_interface.clone(),
        );
        let mtu_task_group = task_group.child_scope();
        let internal_nat_inbound = Some(
            InternalNatInbound::create(
                &mtu_task_group,
                mtu,
                hybrid_outbound.clone(),
                allow_subnet.clone(),
                app_state.network.clone(),
                config.device_mode == DeviceMode::No,
                default_interface.clone(),
            )
            .await?,
        );

        let (enhanced_tun_inbound, tun_receiver) = match config.device_mode {
            DeviceMode::No => (
                EnhancedTunInbound::Nat(
                    internal_nat_inbound
                        .clone()
                        .context("internal NAT is unavailable in no-device mode")?,
                ),
                None,
            ),
            DeviceMode::Tun => {
                if let Some(shared_tun) = hub_ctx.as_ref().and_then(|c| c.shared_tun.as_ref()) {
                    let (tun_inbound, _proxy_task) = shared_tun.network_inbound_proxy(root_pub);
                    let tun_data_sender =
                        TunDataInbound::new(tun_inbound, allow_subnet.clone(), DeviceMode::Tun);
                    (EnhancedTunInbound::Tun(tun_data_sender), None)
                } else {
                    let (tun_inbound, tun_receiver) = tun_channel();
                    let tun_data_sender =
                        TunDataInbound::new(tun_inbound, allow_subnet.clone(), DeviceMode::Tun);
                    (EnhancedTunInbound::Tun(tun_data_sender), Some(tun_receiver))
                }
            }
            DeviceMode::Tap => {
                let (tun_inbound, tun_receiver) = tun_channel();
                let tun_data_sender =
                    TunDataInbound::new(tun_inbound, allow_subnet.clone(), DeviceMode::Tap);
                (EnhancedTunInbound::Tap(tun_data_sender), Some(tun_receiver))
            }
        };

        let tunnel_components = TunnelComponents {
            hybrid_outbound: hybrid_outbound.clone(),
            #[cfg(feature = "quic")]
            external_route: subnet_external_route.clone(),
            subnet_mapping: subnet_mapping.clone(),
            consumer_mapping: consumer_mapping.clone(),
            subnet_packet_mapper: subnet_packet_mapper.clone(),
            internal_nat_inbound,
            #[cfg(feature = "quic")]
            port_mapping_manager,
            #[cfg(feature = "quic")]
            policy: runtime_policy.clone(),
        };
        #[cfg(feature = "quic")]
        let quic_secret_str = {
            let base = crate::identity::encode_psk(&network_psk);
            match config.password.as_deref() {
                Some(pw) if !pw.is_empty() => Some(format!("{base}:{pw}")),
                _ => Some(base),
            }
        };
        let (enhanced_inbound, enhanced_outbound) = enhanced_ipv4_tunnel(
            app_state.clone(),
            #[cfg(feature = "quic")]
            mtu_task_group.clone(),
            #[cfg(feature = "quic")]
            task_group.clone(),
            enhanced_tun_inbound.clone(),
            TunnelConfig {
                #[cfg(feature = "quic")]
                mtu,
                #[cfg(feature = "quic")]
                password: quic_secret_str,
                #[cfg(feature = "quic")]
                port_mapping: config.port_mapping.clone(),
                device_mode: config.device_mode,
            },
            tunnel_components,
        )
        .await?;

        let dns_bridge = Arc::new(NetworkDnsBridge::new(
            app_state.network.clone(),
            basic_outbound.clone(),
        ));
        if let Some(ctx) = &hub_ctx {
            ctx.dns_resolver.upsert_network(
                DnsNetworkEntry {
                    root_pub,
                    network_alias: config.network_name.clone(),
                    local_device_name: config.device_name.clone(),
                    network: app_state.network.clone(),
                    node_info_map: app_state.node_info_map.clone(),
                    consumer_mapping: consumer_mapping.clone(),
                    lan_hosts: config.lan_hosts.clone(),
                    private_dns_suffixes: config.private_dns_suffixes.clone(),
                },
                dns_bridge.clone(),
            );
        }

        let handler = P2pInboundHandler::new(P2pInboundConfig {
            network_route: NetworkRoute::new(
                app_state.network.clone(),
                subnet_external_route.clone(),
            ),
            route_table: app_state.route_table.clone(),
            node_info_map: app_state.node_info_map.clone(),
            packet_loss_stats: app_state.packet_loss_stats.clone(),
            packet_crypto: packet_crypto.clone(),
            enhanced_inbound: enhanced_inbound.clone(),
            #[cfg(feature = "fec")]
            fec_decoder: fec_decoder.clone(),
            basic_outbound: basic_outbound.clone(),
            punch_backoff: app_state.punch_backoff.clone(),
            identity: node_identity.clone(),
            policy: runtime_policy.clone(),
            puncher: puncher.clone(),
            punch_info_getter: {
                let state = app_state.clone();
                std::sync::Arc::new(move |target| state.get_punch_info(target))
            },
            peer_map: app_state.peer_map.clone(),
            governance: governance.clone(),
            consumer_trust: app_state.consumer_trust.clone(),
            subnet_sync_notify: conflict_notify.clone(),
            dns_bridge: Some(dns_bridge),
        });

        if let Some(ctx) = &hub_ctx {
            ctx.p2p_hub.register_network(root_pub, handler.clone())?;
            let reload_notify = ctx.gov_reload_notify.clone();
            let gov = governance.clone();
            let handler_ref = handler.clone();
            let conflict_ref = ctx.conflict_notify.clone();
            task_group.spawn(async move {
                let mut last_mtime = gov
                    .file_path()
                    .and_then(|p| std::fs::metadata(p).ok()?.modified().ok());
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    let forced = tokio::select! {
                        _ = tick.tick() => false,
                        _ = reload_notify.notified() => true,
                    };
                    let cur_mtime = gov
                        .file_path()
                        .and_then(|p| std::fs::metadata(p).ok()?.modified().ok());
                    if forced || (cur_mtime.is_some() && cur_mtime != last_mtime) {
                        last_mtime = cur_mtime;
                        if let Ok(outcome) = gov.reload_from_disk()
                            && outcome.updated
                        {
                            handler_ref.refresh_governance_enforcement();
                            conflict_ref.notify_one();
                        }
                    }
                }
            });
        } else if let Some(p2p_task) = p2p_task {
            p2p_task.start(handler.clone());
        }

        app_state.set_config(config.clone());
        let event_script = EventScript::new(config.event_script.clone());
        let manager = Self {
            config,
            app_state,
            log,
            task_group,
            mtu_task_group,
            device_io_manager,
            event_script,
            enhanced_outbound,
            tun_receiver,
            runtime_policy,
            allow_subnet,
            relay_subnets,
            subnet_mapping,
            node_identity,
            p2p_handler: handler,
            consumer_mapping,
            node_keypair,
            #[cfg(feature = "fec")]
            fec_encoder: shared_fec_encoder,
            instance_lock,
        };
        Ok(manager)
    }

    pub(crate) fn apply_in_place_hub_update(&mut self, new_cfg: Config) {
        let current_routes = self.app_state.subnet_route.all_route();
        let change = crate::network_info::RuntimeChange {
            config: new_cfg.clone(),
            routes: current_routes,
        };
        let _ = self.apply_policy_change(&change);

        let new_relay = advertised_subnets(&new_cfg.output, &new_cfg.subnet_mapping);
        self.allow_subnet.replace(new_cfg.output.clone());
        self.relay_subnets.replace(new_relay.clone());
        self.subnet_mapping.replace(new_cfg.subnet_mapping.clone());
        if self.config.input != new_cfg.input {
            self.app_state
                .subnet_route
                .set_route_table(new_cfg.input.clone());
        }

        let advertised = if new_cfg
            .offer_capabilities
            .contains(crate::capabilities::CapabilitySet::SUBNET_EXPORT)
        {
            new_relay
        } else {
            Vec::new()
        };
        self.node_identity.update(
            new_cfg.device_name.clone(),
            new_cfg.offer_capabilities,
            advertised,
        );

        if *self.app_state.consumer_trust.read() != new_cfg.accept_capabilities {
            *self.app_state.consumer_trust.write() = new_cfg.accept_capabilities;
            self.p2p_handler.refresh_governance_enforcement();
        }

        *self.config = new_cfg;
        self.app_state.set_config(self.config.clone());
    }

    pub(crate) fn conflict_input(&self) -> Option<NetworkConflictInput> {
        let root_pub = self.config.root_pub?;
        let net = self.app_state.network.get()?;
        Some(NetworkConflictInput {
            root_pub,
            local_v4: net.ip,
            local_net_v4: net.network(),
            static_inputs: self.app_state.subnet_route.static_routes(),
            manual_mappings: self.config.subnet_mapping.clone(),
            auto_sync_subnet: self.config.auto_sync_subnet,
            auto_conflict_nat: self.config.auto_conflict_nat,
            peer_subnets: self.app_state.node_info_map.authorized_exported_subnets(),
        })
    }

    pub(crate) fn apply_conflict_plan(&self, plan: NetworkConflictPlan) {
        self.consumer_mapping.replace(plan.consumer_mappings);
        self.app_state
            .subnet_route
            .set_gossip_routes(plan.gossip_routes);
    }

    /// 获取当前网络（网段信息）。
    pub async fn current_network(&self) -> anyhow::Result<NetworkAddr> {
        self.app_state
            .network
            .get()
            .context("network is not initialized")
    }

    pub fn device_mode(&self) -> DeviceMode {
        self.config.device_mode
    }

    pub async fn start_device(&mut self) -> anyhow::Result<()> {
        if self.tun_receiver.is_none() || self.enhanced_outbound.is_none() {
            bail!("start_device requires tun/tap mode and can only be called once");
        }
        let network = self.current_network().await?;
        let routes = self.app_state.subnet_route.all_route();
        let mut config = DeviceConfig::default();
        config = config
            .set_device_mode(self.config.device_mode)
            .set_mtu(self.config.mtu.unwrap_or(DEFAULT_MTU));
        if self.config.device_mode == DeviceMode::Tap {
            config = config.set_mac_addr(crate::ethernet::mac_from_ip(network.ip).octets());
        }
        if let Some(tun_name) = self.config.tun_name.clone() {
            config = config.set_tun_name(tun_name);
        }
        // 失败时 tun_receiver/enhanced_outbound 不会被消耗，可以重试
        if let Err(e) = self
            .device_io_manager
            .start_task(config, &mut self.tun_receiver, &mut self.enhanced_outbound)
            .await
        {
            self.log.error(format!("启动虚拟网卡失败: {e:#}"));
            return Err(e);
        }
        self.apply_network_state(&network, routes).await
    }
    #[cfg(unix)]
    pub async fn start_device_fd(
        &mut self,
        tun_fd: Option<std::os::fd::OwnedFd>,
    ) -> anyhow::Result<()> {
        if self.tun_receiver.is_none() || self.enhanced_outbound.is_none() {
            bail!("start_device_fd requires tun/tap mode and can only be called once");
        }
        let network = self.current_network().await?;
        let routes = self.app_state.subnet_route.all_route();
        let mut config = DeviceConfig::default()
            .set_device_mode(self.config.device_mode)
            .set_mtu(self.config.mtu.unwrap_or(DEFAULT_MTU));
        if self.config.device_mode == DeviceMode::Tap {
            config = config.set_mac_addr(crate::ethernet::mac_from_ip(network.ip).octets());
        }
        if let Some(tun_fd) = tun_fd {
            config = config.set_tun_fd(tun_fd);
        }
        if let Some(tun_name) = self.config.tun_name.clone() {
            config = config.set_tun_name(tun_name);
        }
        if let Err(e) = self
            .device_io_manager
            .start_task(config, &mut self.tun_receiver, &mut self.enhanced_outbound)
            .await
        {
            self.log.error(format!("启动虚拟网卡失败: {e:#}"));
            return Err(e);
        }
        self.apply_network_state(&network, routes).await
    }

    /// Applies the registered network address together with the current
    /// complete inbound route set, without creating a virtual device.
    pub async fn apply_initial_network_info(&mut self) -> anyhow::Result<()> {
        let network = self.current_network().await?;
        let routes = self.app_state.subnet_route.all_route();
        self.apply_network_state(&network, routes).await
    }

    /// Commits the registered address and complete route set to the platform.
    async fn apply_network_state(
        &mut self,
        network: &NetworkAddr,
        routes: Vec<crate::nat::NetInput>,
    ) -> anyhow::Result<()> {
        #[cfg(target_os = "android")]
        let _ = network;
        // 先提交转发路由表（配置即新值），再执行网卡与系统路由变更动作；
        // 动作失败不回滚，错误上抛由调用方记录（系统路由失败内部自行消化）
        self.app_state.subnet_route.apply_routes(routes.clone());
        #[cfg(not(target_os = "android"))]
        if self.device_mode().has_device() {
            self.device_io_manager
                .set_network(
                    network.ip,
                    network.prefix_len,
                    network.ipv6,
                    self.config.ula_prefix,
                )
                .await?;
            #[cfg(not(any(target_os = "ios", target_os = "tvos")))]
            {
                let with_pref_src = routes.into_iter().map(|r| (r, Some(network.ip))).collect();
                self.device_io_manager
                    .apply_system_routes_with_pref_src(with_pref_src)
                    .await;
            }
        }
        Ok(())
    }

    fn stop_network(&mut self) {
        self.task_group.stop();
        self.app_state.stop_network();
    }
    pub async fn wait_all_stopped(&mut self) {
        self.task_group.wait_all_stopped().await;
    }
    pub fn vnt_api(&self) -> VntApi {
        VntApi::new(self.app_state.clone())
    }
}

/// 把子网路由源的最新完整生效快照转发给运行期变化消费者。
/// 消费端被丢弃或路由源关闭时退出。
async fn forward_network_route_changes(
    mut route_changes: tokio::sync::watch::Receiver<Vec<crate::nat::NetInput>>,
    routes_tx: tokio::sync::watch::Sender<Vec<crate::nat::NetInput>>,
) {
    loop {
        let routes = route_changes.borrow_and_update().clone();
        if routes_tx.is_closed() {
            break;
        }
        routes_tx.send_if_modified(|current| {
            if *current == routes {
                false
            } else {
                *current = routes;
                true
            }
        });
        if route_changes.changed().await.is_err() {
            break;
        }
    }
}
impl Drop for NetworkManager {
    fn drop(&mut self) {
        self.stop_network();
    }
}

#[cfg(test)]
mod network_route_change_tests {
    use super::forward_network_route_changes;
    use crate::context::config::Config;
    use crate::nat::SubnetExternalRoute;
    use crate::network_info::RuntimeChangeManager;
    use std::time::Duration;

    #[tokio::test]
    async fn subnet_sync_route_source_wakes_the_unified_listener() {
        let routes = SubnetExternalRoute::default();
        let (routes_tx, mut routes_rx) = tokio::sync::watch::channel(Vec::new());
        let task = tokio::spawn(forward_network_route_changes(routes.subscribe(), routes_tx));

        let route: crate::nat::NetInput = "192.168.50.0/24,10.26.0.3".parse().unwrap();
        routes.set_automatic_routes(vec![route.clone()]);
        // changed_with 等待路由源变更并返回完整快照
        let change = tokio::time::timeout(
            Duration::from_secs(1),
            RuntimeChangeManager::changed_with(&mut routes_rx, &Config::default()),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(change.routes, vec![route]);
        // 独立模式下配置保持构造时传入的本地配置
        assert_eq!(change.config.network_name, Config::default().network_name);
        task.abort();
    }
}

#[cfg(test)]
mod inspect_change_tests {
    use super::InstanceLog;
    use crate::context::config::{Config, DeviceMode};
    use crate::network_info::{RuntimeChange, RuntimeChangeManager};
    use std::sync::Arc;

    fn standalone_config() -> Config {
        let mut cfg = Config {
            device_id: "inspect-device".to_string(),
            device_name: "inspect-node".to_string(),
            ip: Some("10.26.0.2/24".parse().unwrap()),
            device_mode: DeviceMode::No,
            ..Config::default()
        };
        cfg.generate_identity_for_test("inspect-change-test");
        cfg
    }

    #[tokio::test]
    async fn identical_snapshot_needs_nothing_and_password_flags_rebuild() {
        let config = standalone_config();
        let manager = RuntimeChangeManager::new(
            config.clone(),
            Arc::new(InstanceLog::new("inspect-change-test")),
        )
        .await
        .unwrap();

        // 相同快照：两个标志都为 false
        let plan = manager.inspect_change(&RuntimeChange {
            config: config.clone(),
            routes: Vec::new(),
        });
        assert!(!plan.instance_rebuild, "相同快照不应要求重建实例");
        // 桌面平台的网卡类变更由 apply 内部热应用，vpn_rebuild 恒为 false
        assert!(!plan.vpn_rebuild);

        // 密码只能重建实例生效：instance_rebuild 置位，vpn_rebuild 不受影响
        let mut changed = config;
        changed.password = Some("another-password".to_string());
        let plan = manager.inspect_change(&RuntimeChange {
            config: changed,
            routes: Vec::new(),
        });
        assert!(plan.instance_rebuild);
        assert!(!plan.vpn_rebuild);
    }
}

#[cfg(test)]
mod decentralized_loopback_tests {
    use super::InstanceLog;
    use crate::context::config::{Config, DeviceMode};
    use crate::network_info::RuntimeChangeManager;
    use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
    use std::time::Duration;

    fn reserve_loopback_ports(count: usize) -> Vec<u16> {
        let mut listeners = Vec::with_capacity(count);
        while listeners.len() < count {
            let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port = udp.local_addr().unwrap().port();
            if let Ok(tcp) = TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
                listeners.push((tcp, udp));
            }
        }
        let ports = listeners
            .iter()
            .map(|(_, udp)| udp.local_addr().unwrap().port())
            .collect();
        drop(listeners);
        ports
    }

    #[tokio::test]
    async fn stop_releases_fixed_p2p_udp_port_immediately() {
        let port = reserve_loopback_ports(1)[0];
        let mut config = Config {
            device_id: "fixed-udp-shutdown".into(),
            ip: Some("10.26.0.2/24".parse().unwrap()),
            device_mode: DeviceMode::No,
            tunnel_addr: vec![SocketAddr::from((Ipv4Addr::LOCALHOST, port))],
            ..Config::default()
        };
        config.generate_identity_for_test("fixed-udp-shutdown");
        let mut manager = RuntimeChangeManager::new(
            config.clone(),
            std::sync::Arc::new(InstanceLog::new("fixed-udp-shutdown")),
        )
        .await
        .unwrap();
        manager.start_device().await.unwrap();
        assert!(
            manager
                .api()
                .unwrap()
                .p2p_listen_addrs()
                .iter()
                .any(|listen| listen.protocol == "UDP" && listen.addr.port() == port)
        );

        manager.stop().await;
        // No sleep or retry: stop must be a resource-release boundary.
        let rebound = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)).unwrap();
        drop(rebound);
        let mut replacement = RuntimeChangeManager::new(
            config,
            std::sync::Arc::new(InstanceLog::new("fixed-udp-shutdown")),
        )
        .await
        .unwrap();
        replacement.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn four_serverless_nodes_form_a_multihop_loopback_graph() {
        let ports = reserve_loopback_ports(4);
        let peers = [ports[1], ports[2], ports[3], ports[2]];
        let mut managers = Vec::new();

        let root =
            crate::identity::NetworkRootFile::generate("loopback-gossip-test", None).unwrap();
        let psk = root.network_psk().unwrap();
        for index in 0..4 {
            let ip = Ipv4Addr::new(10, 26, 0, index as u8 + 2);
            // 中间跳 (B/C) 开启 ANCHOR_RELAY，叶子端 (A/D) 仅开启默认 L3_MESH
            let offer_capabilities = if index == 1 || index == 2 {
                crate::capabilities::CapabilitySet::L3_MESH
                    .union(crate::capabilities::CapabilitySet::ANCHOR_RELAY)
            } else {
                crate::capabilities::CapabilitySet::DEFAULT_OFFER
            };
            let config = Config {
                network_name: "loopback-gossip-test".to_string(),
                root_pub: Some(root.root_pub),
                network_psk: Some(psk),
                ula_prefix: Some(root.ula_prefix_v6),
                offer_capabilities,
                device_id: format!("loopback-device-{index}"),
                device_name: format!("node-{}", (b'A' + index as u8) as char),
                ip: Some(format!("{ip}/24").parse().unwrap()),
                password: Some("loopback-gossip-password".to_string()),
                no_punch: true,
                device_mode: DeviceMode::No,
                tunnel_addr: vec![SocketAddr::from((Ipv4Addr::LOCALHOST, ports[index]))],
                peer_address: vec![format!("tcp://127.0.0.1:{}", peers[index]).parse().unwrap()],
                ..Config::default()
            };
            // 配置管理器创建并持有组网实例（含路由通道与任务组）
            let manager = RuntimeChangeManager::new(
                config,
                std::sync::Arc::new(InstanceLog::new("loopback-test")),
            )
            .await
            .unwrap();
            manager.current_network().await.unwrap();
            managers.push(manager);
        }

        // Passive graph discovery waits for the first 25-35 second periodic
        // announcement; route creation no longer triggers an immediate one.
        tokio::time::timeout(Duration::from_secs(45), async {
            loop {
                let a = managers[0].api().unwrap();
                let d = managers[3].api().unwrap();
                let a_to_d = a.find_route(&Ipv4Addr::new(10, 26, 0, 5));
                let d_to_a = d.find_route(&Ipv4Addr::new(10, 26, 0, 2));
                let a_knows_d = a
                    .gossip_node_list()
                    .iter()
                    .any(|node| node.ip == Ipv4Addr::new(10, 26, 0, 5) && node.name == "node-D");
                if a_to_d.is_some_and(|route| route.metric() == 3)
                    && d_to_a.is_some_and(|route| route.metric() == 3)
                    && a_knows_d
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "loopback graph did not converge: A={:?}, D={:?}",
                managers[0].api().unwrap().route_table(),
                managers[3].api().unwrap().route_table()
            )
        });

        // 管理器 drop 即停止组网实例
        drop(managers);
    }
}
