//! [`NetworkManager`] 的运行期变更应用：虚拟 IP/网段/入站路由的应用、
//! 虚拟网卡任务重启、策略类配置热更新，以及"能否增量应用"的判断方法。
//!
//! 每类配置一个独立的 apply 方法，方法内部各自完成"比较 → 提交对应
//! 字段 → 执行变更动作"：配置先行（动作失败时配置已是新值，不回滚，
//! 错误上抛由调用方记录），可单独调用；组合多项变更时按以下顺序
//! （理由见各方法文档）：
//!
//! 1. [`NetworkManager::needs_instance_rebuild`] 为 true：停止实例并重建，
//!    不要调用任何 apply 方法。
//! 2. [`NetworkManager::apply_policy_change`]：提交策略字段，立刻更新
//!    运行期策略快照。
//! 3. [`NetworkManager::needs_network_change`] 为 true 时调用
//!    `apply_network_change`：与第 2 步无依赖；桌面平台的 MTU 也在
//!    这一步热更新（tun-rs 支持动态修改，无需重建设备）。
//! 4. [`NetworkManager::needs_device_restart`] 为 true 时最后调用
//!    `restart_device`：其内部会按快照重新应用地址与路由，覆盖第 3 步
//!    的结果。
//!
//! 平台划分：`apply_network_change` / `restart_device` 仅桌面平台
//! （非 Android/iOS/tvOS）提供；移动平台改用
//! [`NetworkManager::apply_mobile_change_fd`]——它同时承担变更应用与
//! fd 型虚拟网卡重建（携带宿主新建的 TUN fd）。

use super::{DEFAULT_MTU, NetworkManager};
use crate::context::NetworkAddr;
use crate::context::config::Config;
#[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
use crate::context::config::DeviceMode;
use crate::event_script::EventScriptType;
use crate::network_info::RuntimeChange;
use crate::runtime_config::RuntimePolicy;
#[cfg(not(target_os = "android"))]
use crate::tun::DeviceConfig;
use anyhow::{Context, bail};

impl NetworkManager {
    /// 判断一次运行期快照是否包含需要改动网络的字段：虚拟 IP/网段
    /// （`config.ip`）相对当前注册地址变化，配置的入站路由表（`input`）
    /// 变化，或入站路由快照相对已应用路由变化。仅身份等非路由字段变化
    /// 时返回 false，调用方可以整体跳过应用。
    pub fn needs_network_change(&self, change: &RuntimeChange) -> bool {
        let (_, address) = self.runtime_address(change.config.ip);
        let structural_change = address.is_some()
            || change.config.input != self.config.input
            || normalized_routes(self.app_state.subnet_route.applied_routes())
                != normalized_routes(change.routes.clone());
        // 桌面平台 MTU 可热更新（tun-rs set_mtu），纳入网络变更判断；
        // 移动平台 MTU 由宿主的 VPN 接口决定，归 needs_device_restart 覆盖
        #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
        let mtu_change = change.config.mtu.is_some() && change.config.mtu != self.config.mtu;
        #[cfg(any(target_os = "android", target_os = "ios", target_os = "tvos"))]
        let mtu_change = false;
        // 桌面平台隧道 DNS 可热更新（接口 DNS）；移动平台 DNS 由宿主 VPN
        // 接口决定，归 needs_device_restart/needs_vpn_rebuild 覆盖
        #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
        let dns_change = change.config.dns != self.config.dns
            || (self.device_mode().has_device() && self.device_io_manager.dns_update_pending());
        #[cfg(any(target_os = "android", target_os = "ios", target_os = "tvos"))]
        let dns_change = false;
        // Linux/FreeBSD 支持网卡名热变更（tun-rs set_name）；
        // 恢复默认名（None）无法热应用，归 needs_device_restart 走重建
        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        let name_change =
            change.config.tun_name.is_some() && change.config.tun_name != self.config.tun_name;
        #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
        let name_change = false;
        structural_change || mtu_change || dns_change || name_change
    }

    /// 判断快照是否包含只能通过重建实例生效的字段：password、
    /// 身份标识（root_pub/network_psk/invite/device_id/device_name）、绑定出口
    /// 网卡（outbound_interface）、本地隧道监听（tunnel_addr）、
    /// device_mode、port_mapping、subnet_mapping、output、event_script。
    pub fn needs_instance_rebuild(&self, change: &RuntimeChange) -> bool {
        instance_rebuild_fields_differ(&self.config, &change.config)
    }

    /// 判断快照的策略类字段是否变化（可通过 apply_policy_change 热应用）：
    /// turn/punch_model/peer_address/compress/rtx/fec/no_punch/no_nat/
    /// no_broadcast/auto_sync_subnet/allow_port_mapping/udp_stun/tcp_stun。
    pub fn needs_policy_change(&self, change: &RuntimeChange) -> bool {
        policy_fields_differ(&self.config, &change.config)
    }

    /// 判断快照是否要求重建虚拟网卡任务：Linux/FreeBSD 的 MTU 与
    /// 网卡名均可热更新（仅恢复默认名需要重建）；macOS 网卡名变化需要重建；
    /// 移动平台的 MTU 与网卡名都要求重建。
    pub fn needs_device_restart(&self, change: &RuntimeChange) -> bool {
        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        {
            change.config.tun_name.is_none() && self.config.tun_name.is_some()
        }
        #[cfg(all(
            not(any(target_os = "linux", target_os = "freebsd")),
            not(any(target_os = "android", target_os = "ios", target_os = "tvos"))
        ))]
        {
            self.config.tun_name != change.config.tun_name
        }
        #[cfg(any(target_os = "android", target_os = "ios", target_os = "tvos"))]
        {
            device_restart_fields_differ(&self.config, &change.config)
        }
    }

    /// 热应用策略类配置：turn/punch_model/peer_address/compress/rtx/fec/
    /// no_punch/no_nat/no_broadcast/auto_sync_subnet/allow_port_mapping/
    /// udp_stun/tcp_stun。
    pub fn apply_policy_change(&mut self, change: &RuntimeChange) -> bool {
        if !policy_fields_differ(&self.config, &change.config) {
            return false;
        }
        // subnet_mapping/output 的句柄从当前策略沿用：它们的差异属于
        // needs_instance_rebuild，不会走到这里
        let (subnet_mapping, relay_subnets) = {
            let current = self.runtime_policy.load();
            (
                current.subnet_mapping.clone(),
                current.relay_subnets.clone(),
            )
        };
        let policy = RuntimePolicy::from_config_with_handles(
            &change.config,
            #[cfg(feature = "fec")]
            change.config.fec.then_some(self.fec_encoder.clone()),
            subnet_mapping,
            relay_subnets.clone(),
            relay_subnets,
        );
        self.runtime_policy.store(policy);
        self.config.turn = change.config.turn.clone();
        self.config.punch_model = change.config.punch_model.clone();
        self.config.peer_address = change.config.peer_address.clone();
        self.config.compress = change.config.compress;
        self.config.rtx = change.config.rtx;
        self.config.fec = change.config.fec;
        self.config.no_punch = change.config.no_punch;
        self.config.no_nat = change.config.no_nat;
        self.config.no_broadcast = change.config.no_broadcast;
        self.config.auto_sync_subnet = change.config.auto_sync_subnet;
        self.config.allow_port_mapping = change.config.allow_port_mapping;
        self.config.udp_stun = change.config.udp_stun.clone();
        self.config.tcp_stun = change.config.tcp_stun.clone();
        true
    }

    /// 应用一次完整运行期快照中的网络状态：虚拟 IP/网段（设备虚拟地址）、
    /// 完整入站路由（系统路由 + 转发路由表），并把配置中影响路由的字段
    /// （`ip`、`input`）提交到实例。非安卓平台使用。
    ///
    /// 相同地址的 set_network 是 no-op，系统路由按完整快照对账。执行顺序：
    /// 先提交配置（路由快照、`ip`/`input`、MTU/网卡名与共享网络地址，配置
    /// 即新值），再执行变更动作（虚拟网卡、系统路由与服务端通告）；动作
    /// 失败不回滚，错误上抛由调用方记录。快照未携带虚拟 IP（`config.ip`
    /// 为空）时保持当前地址，只应用路由。
    ///
    /// 应用顺序：与 apply_policy_change / apply_server_change 无依赖；
    /// 若 [`NetworkManager::needs_device_restart`] 也为真，本方法的结果会
    /// 被 `restart_device` 覆盖，可直接只调用后者。
    /// 虚拟网卡被（重新）应用后触发事件脚本：热更新、重启网卡任务或换卡
    /// 重建之后调用，把当前生效的网卡状态通告宿主。无设备模式没有网卡可
    /// 应用，直接跳过。
    pub(crate) async fn notify_device_applied(&self) {
        if !self.device_mode().has_device() {
            return;
        }
        let Some(network) = self.app_state.network.get() else {
            return;
        };
        let mut params = vec![
            ("ip", network.ip.to_string()),
            ("prefix-length", network.prefix_len.to_string()),
            (
                "gateway",
                network
                    .gateway
                    .map(|gateway| gateway.to_string())
                    .unwrap_or_else(|| "-".to_string()),
            ),
            ("broadcast", network.broadcast.to_string()),
            ("mtu", self.config.mtu.unwrap_or(DEFAULT_MTU).to_string()),
        ];
        if let Some(tun_name) = &self.config.tun_name {
            params.push(("tun-name", tun_name.clone()));
        }
        self.event_script
            .notify(EventScriptType::DeviceApplied, &params)
            .await;
    }

    #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
    pub async fn apply_network_change(&mut self, change: &RuntimeChange) -> anyhow::Result<()> {
        let previous = self.app_state.network.get();
        let (desired, _) = self.runtime_address(change.config.ip);
        // 先提交配置：MTU/网卡名、路由快照与 `ip`/`input`，随后同步共享
        // 网络地址（配置即新值）
        #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
        if change.config.mtu != self.config.mtu {
            self.config.mtu = change.config.mtu;
        }
        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        if change.config.tun_name != self.config.tun_name {
            self.config.tun_name = change.config.tun_name.clone();
        }
        self.commit_runtime_snapshot(change);
        if let Some(address) = desired {
            // 网关是注册时确定的虚拟网络属性，不随快照重算，沿用当前注册值
            let gateway = previous.and_then(|network| network.gateway);
            self.app_state
                .network
                .set(NetworkAddr { gateway, ..address });
        }
        // 变更动作：应用到虚拟网卡与系统路由（失败上抛，不回滚配置）
        if self.device_mode().has_device() {
            if let Some(address) = desired {
                self.device_io_manager
                    .set_network(
                        address.ip,
                        address.prefix_len,
                        address.ipv6,
                        self.config.ula_prefix,
                    )
                    .await?;
            }
            let pref_src = desired
                .map(|a| a.ip)
                .or_else(|| self.app_state.network.ip());
            let routes_with_src = change
                .routes
                .iter()
                .cloned()
                .map(|r| (r, pref_src))
                .collect();
            self.device_io_manager
                .apply_system_routes_with_pref_src(routes_with_src)
                .await;
            // MTU 热更新：桌面平台 tun-rs 支持动态修改，无需重建设备
            let mtu = change.config.mtu.or(self.config.mtu).unwrap_or(DEFAULT_MTU);
            self.device_io_manager.set_mtu(mtu).await?;
            // 列表为空时清空接口 DNS，恢复系统解析。
            if let Err(error) = self.device_io_manager.set_dns(&change.config.dns).await {
                log::warn!("应用隧道 DNS 失败，保留待重试状态: {error:#}");
            }
            // 网卡名热更新：Linux/FreeBSD 由 tun-rs 支持，无需重建
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            if let Some(tun_name) = &change.config.tun_name {
                self.device_io_manager.set_tun_name(tun_name).await?;
            }
        }
        Ok(())
    }

    /// 桌面平台专用：重启虚拟网卡任务。先停止当前任务，再按快照参数重建
    /// 虚拟网卡并启动新任务，最后把快照的虚拟 IP/网段与完整入站路由应用
    /// 到新设备。快照未携带虚拟 IP 时沿用当前注册地址。mtu/tun_name 在
    /// 重启动作前先提交到实例配置（配置即新值）。
    ///
    /// 应用顺序：**最后调用**——当 [`NetworkManager::needs_device_restart`]
    /// 为真时使用；其内部会按快照重新应用虚拟地址与路由，覆盖
    /// apply_network_change 已应用的结果。
    ///
    /// Android/iOS/tvOS 不提供本方法：移动平台使用
    /// [`NetworkManager::apply_mobile_change_fd`] 应用变更（必要时重建
    /// fd 型虚拟网卡）。
    #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
    pub async fn restart_device(&mut self, change: &RuntimeChange) -> anyhow::Result<()> {
        let config = self.restart_device_config(change)?;
        self.restart_device_with(change, config).await
    }

    /// 桌面 unix 专用变体：携带宿主新建的 TUN fd 时直接以该 fd 构建新
    /// 虚拟网卡，不经过系统设备创建流程。
    #[cfg(all(
        unix,
        not(any(target_os = "android", target_os = "ios", target_os = "tvos"))
    ))]
    pub async fn restart_device_fd(
        &mut self,
        change: &RuntimeChange,
        tun_fd: Option<std::os::fd::OwnedFd>,
    ) -> anyhow::Result<()> {
        let mut config = self.restart_device_config(change)?;
        if let Some(tun_fd) = tun_fd {
            config = config.set_tun_fd(tun_fd);
        }
        self.restart_device_with(change, config).await
    }

    /// 依据快照与实例配置构建重启用的设备配置（模式、MTU、TAP MAC、名称）。
    #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
    fn restart_device_config(&self, change: &RuntimeChange) -> anyhow::Result<DeviceConfig> {
        let (desired, _) = self.runtime_address(change.config.ip);
        let address = desired.or(self.app_state.network.get());
        let mut config = DeviceConfig::default()
            .set_device_mode(self.config.device_mode)
            .set_mtu(change.config.mtu.or(self.config.mtu).unwrap_or(DEFAULT_MTU));
        if self.config.device_mode == DeviceMode::Tap {
            let ip = address
                .map(|network| network.ip)
                .context("网络尚未注册，无法确定 TAP 网卡 MAC")?;
            config = config.set_mac_addr(crate::ethernet::mac_from_ip(ip).octets());
        }
        if let Some(tun_name) = change.config.tun_name.clone() {
            config = config.set_tun_name(tun_name);
        }
        // 重建网卡同样按当前生效配置应用隧道 DNS。
        config = config.set_dns(change.config.dns.clone());
        Ok(config)
    }

    #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
    async fn restart_device_with(
        &mut self,
        change: &RuntimeChange,
        config: DeviceConfig,
    ) -> anyhow::Result<()> {
        if !self.device_mode().has_device() {
            bail!("当前为无虚拟网卡模式，没有可重启的虚拟网卡任务");
        }
        if self.tun_receiver.is_some() || self.enhanced_outbound.is_some() {
            bail!("虚拟网卡尚未启动");
        }
        let (desired, _) = self.runtime_address(change.config.ip);
        let address = desired.or(self.app_state.network.get());
        // 先把设备字段提交到实例配置（配置即新值），再关闭当前虚拟网卡
        // 任务并启动新任务，随后把地址与路由应用到新设备；动作失败不回滚
        self.config.mtu = change.config.mtu;
        self.config.tun_name = change.config.tun_name.clone();
        self.device_io_manager.restart_task(config).await?;
        if let Some(address) = &address {
            self.device_io_manager
                .set_network(
                    address.ip,
                    address.prefix_len,
                    address.ipv6,
                    self.config.ula_prefix,
                )
                .await?;
        }
        #[cfg(not(any(target_os = "ios", target_os = "tvos")))]
        self.apply_network_change(change).await?;
        Ok(())
    }

    /// 全平台通用：应用服务端地址变更。
    ///
    /// 先把快照中的服务端地址列表提交到实例配置（配置即新值），再执行
    /// 连接增删动作：快照与当前连接对比分为删除、新增、未变三类——已
    /// 删除地址的连接任务先停止并从出站/RPC 登记中摘除；新增地址创建
    /// 新的连接任务（进入常规注册重连流程）；未变地址保持原 server_id
    /// 与连接完全不动。最后统一刷新服务端信息集合与出站表。动作失败
    /// 不回滚，错误上抛由调用方记录。
    ///
    /// Android/iOS/tvOS 专用：应用一次完整运行期快照，额外携带宿主新建
    /// 的 TUN fd。移动平台没有 restart_device，本方法同时承担变更应用与
    /// fd 型虚拟网卡重建。
    #[cfg(any(target_os = "android", target_os = "ios", target_os = "tvos"))]
    /// 网卡相关变更无法应用（返回错误，调用方据此让宿主重建接口后重试），
    /// 仅提交与网卡无关的快照；无设备模式只做地址登记。执行顺序：先提交
    /// 路由快照、`ip`/`input`、共享地址与设备字段（`mtu`、`tun_name`，
    /// 配置即新值），再执行 fd 重建动作；动作失败不回滚，错误上抛由
    /// 调用方记录。
    ///
    /// 应用顺序：与 apply_policy_change / apply_server_change 无依赖；
    /// 是否需要新 fd 由 [`NetworkManager::needs_vpn_rebuild`] 判断。
    #[cfg(any(target_os = "android", target_os = "ios", target_os = "tvos"))]
    pub async fn apply_mobile_change_fd(
        &mut self,
        change: &RuntimeChange,
        tun_fd: Option<std::os::fd::OwnedFd>,
    ) -> anyhow::Result<()> {
        let (desired, address) = self.runtime_address(change.config.ip);
        if !self.device_mode().has_device() {
            if let Some(address) = address {
                self.app_state.network.set(address);
            }
            self.commit_runtime_snapshot(change);
            return Ok(());
        }
        let Some(tun_fd) = tun_fd else {
            // 设备模式：VpnService 接口的地址/MTU/路由在 establish 时确定，
            // 网卡相关变更必须由宿主整体重建；没有新 fd 时仅允许与网卡无关的
            // 变更（已由调用方先行应用），这里只提交快照
            if self.needs_vpn_rebuild(change) {
                bail!("虚拟 IP/网段/MTU/路由/网卡名变更需要传入新的 TUN fd 以重建 VPN 接口");
            }
            self.commit_runtime_snapshot(change);
            return Ok(());
        };
        // 设备模式 + 新 fd：先提交配置（共享地址、路由快照与设备字段，
        // 配置即新值），再执行 fd 重建动作；动作失败不回滚
        let mut network = desired
            .or(self.app_state.network.get())
            .context("网络尚未注册，无法重建虚拟网卡")?;
        // 网关是注册时确定的虚拟网络属性，不随快照重算，沿用当前注册值
        network.gateway = self.app_state.network.get().and_then(|value| value.gateway);
        let mtu = change.config.mtu.or(self.config.mtu).unwrap_or(DEFAULT_MTU);
        let (ip, prefix_len) = (network.ip, network.prefix_len);
        // 写入共享网络地址
        self.app_state.network.set(network);
        self.commit_runtime_snapshot(change);
        self.config.mtu = change.config.mtu;
        self.config.tun_name = change.config.tun_name.clone();
        #[cfg(target_os = "android")]
        {
            self.device_io_manager
                .replace_task_fd(tun_fd, ip, prefix_len, mtu)
                .await?;
        }
        #[cfg(any(target_os = "ios", target_os = "tvos"))]
        {
            let mut config = DeviceConfig::default()
                .set_device_mode(self.config.device_mode)
                .set_mtu(mtu)
                .set_tun_fd(tun_fd);
            if let Some(tun_name) = change.config.tun_name.clone() {
                config = config.set_tun_name(tun_name);
            }
            self.device_io_manager.restart_task(config).await?;
            self.device_io_manager
                .set_network(ip, prefix_len, network.ipv6, self.config.ula_prefix)
                .await?;
        }
        Ok(())
    }

    /// 移动平台：快照是否包含需要宿主重建 VPN 接口的变更。VpnService 的
    /// 地址/MTU/路由在 establish 时确定，虚拟 IP/网段、MTU、路由、网卡名
    /// 任何一项变化都需要新接口（即调用方需要传入新的 TUN fd）。
    ///
    /// 无设备模式（device_mode=no）没有 VPN 接口可重建，网卡类变更随
    /// 快照直接提交，恒为 false。
    #[cfg(any(target_os = "android", target_os = "ios", target_os = "tvos"))]
    pub fn needs_vpn_rebuild(&self, change: &RuntimeChange) -> bool {
        if !self.device_mode().has_device() {
            return false;
        }
        let (_, address) = self.runtime_address(change.config.ip);
        address.is_some()
            || (change.config.mtu.is_some() && change.config.mtu != self.config.mtu)
            || change.config.tun_name != self.config.tun_name
            || change.config.dns != self.config.dns
            || normalized_routes(self.app_state.subnet_route.applied_routes())
                != normalized_routes(change.routes.clone())
    }

    /// 依据快照中的虚拟 IP 推导目标网络地址，并返回“仅在实际变化时保留”
    /// 的地址值。变化判断只看 ip 与前缀长度；虚拟网关是注册时确定的虚拟
    /// 网络属性，不参与网卡变更判断，也不随快照重算（沿用注册值）。
    fn runtime_address(
        &self,
        ip: Option<crate::context::config::VirtualIp>,
    ) -> (Option<NetworkAddr>, Option<NetworkAddr>) {
        let previous = self.app_state.network.get();
        let desired = ip.map(|ip| {
            let net = ip.network();
            let prev_v6 = previous.and_then(|p| p.ipv6);
            let prev_v6_prefix = previous.map_or(64, |p| p.ipv6_prefix_len);
            NetworkAddr {
                ip: ip.ip(),
                gateway: None,
                prefix_len: ip.prefix_len(),
                broadcast: net.broadcast(),
                ipv6: prev_v6,
                ipv6_prefix_len: prev_v6_prefix,
            }
        });
        let changed = match (&desired, previous) {
            (Some(desired), Some(previous)) => {
                desired.ip != previous.ip || desired.prefix_len != previous.prefix_len
            }
            (Some(_), None) => true,
            (None, _) => false,
        };
        let address = desired.filter(|_| changed);
        (desired, address)
    }

    /// 提交路由与 DNS 快照，供桌面和移动平台共用。
    fn commit_runtime_snapshot(&mut self, change: &RuntimeChange) {
        self.app_state
            .subnet_route
            .apply_routes(change.routes.clone());
        if change.config.ip != self.config.ip || change.config.input != self.config.input {
            self.config.ip = change.config.ip;
            self.config.input = change.config.input.clone();
            self.app_state
                .subnet_route
                .set_route_table(change.config.input.clone());
        }
        self.config.dns = change.config.dns.clone();
    }

    pub(crate) fn publish_runtime_config(&self) {
        self.app_state.set_config(self.config.clone());
    }
}

/// 便于集合比较的路由规范化（排序去重；仅用于比较，不代表应用顺序）。
fn normalized_routes(mut routes: Vec<crate::nat::NetInput>) -> Vec<crate::nat::NetInput> {
    routes.sort_by_key(|route| {
        (
            u32::from(route.net.network()),
            route.net.prefix_len(),
            u32::from(route.target_ip),
        )
    });
    routes.dedup();
    routes
}

/// 策略类字段差分：可通过 apply_policy_change 热应用的字段集合。
fn policy_fields_differ(current: &Config, target: &Config) -> bool {
    current.turn != target.turn
        || current.punch_model != target.punch_model
        || current.peer_address != target.peer_address
        || current.compress != target.compress
        || current.rtx != target.rtx
        || current.fec != target.fec
        || current.no_punch != target.no_punch
        || current.no_nat != target.no_nat
        || current.no_broadcast != target.no_broadcast
        || current.auto_sync_subnet != target.auto_sync_subnet
        || current.allow_port_mapping != target.allow_port_mapping
        || current.udp_stun != target.udp_stun
        || current.tcp_stun != target.tcp_stun
}

/// 重建实例字段差分：没有运行期应用路径、必须重建 NetworkManager 的字段集合。
fn instance_rebuild_fields_differ(current: &Config, target: &Config) -> bool {
    current.password != target.password
        || current.network_name != target.network_name
        || current.root_pub != target.root_pub
        || current.network_psk != target.network_psk
        || current.device_id != target.device_id
        || current.device_name != target.device_name
        || current.outbound_interface != target.outbound_interface
        || current.tunnel_addr != target.tunnel_addr
        || current.device_mode != target.device_mode
        || current.port_mapping != target.port_mapping
        || current.subnet_mapping != target.subnet_mapping
        || current.output != target.output
        || current.event_script != target.event_script
}

/// 设备重建字段差分：重启虚拟网卡任务（或宿主重建 fd 接口）才能生效的
/// 字段集合。桌面平台的 MTU 已支持热更新，不参与本差分；该函数目前仅
/// 移动平台调用。
#[cfg_attr(
    not(any(target_os = "android", target_os = "ios", target_os = "tvos")),
    allow(dead_code)
)]
fn device_restart_fields_differ(current: &Config, target: &Config) -> bool {
    current.mtu != target.mtu || current.tun_name != target.tun_name || current.dns != target.dns
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn committed_dns_snapshot_does_not_require_another_device_rebuild() {
        let owner = crate::utils::task_control::TaskGroupManager::new();
        let (group, _guard) = owner.create_task().unwrap();
        let (routes, _receiver) = tokio::sync::watch::channel(Vec::new());
        let mut cfg = Config {
            device_id: "dns-snapshot-device".to_string(),
            device_mode: crate::context::config::DeviceMode::Tun,
            ip: Some("10.26.0.2/24".parse().unwrap()),
            ..Config::default()
        };
        cfg.generate_identity_for_test("dns-snapshot-test");
        let mut manager = NetworkManager::create_network(
            Box::new(cfg),
            group,
            std::sync::Arc::new(crate::log_manager::InstanceLog::new("dns-snapshot-test")),
            routes,
        )
        .await
        .unwrap();
        let mut change = RuntimeChange {
            config: (*manager.config).clone(),
            routes: Vec::new(),
        };
        change.config.dns = vec!["10.26.0.3".parse().unwrap()];
        assert!(device_restart_fields_differ(
            &manager.config,
            &change.config
        ));
        manager.commit_runtime_snapshot(&change);
        assert!(!device_restart_fields_differ(
            &manager.config,
            &change.config
        ));
        assert_eq!(manager.config.dns, change.config.dns);
        manager.stop().await;
    }

    #[test]
    fn policy_field_changes_are_detected() {
        let current = Config::default();
        assert!(!policy_fields_differ(&current, &current));

        let mut target = current.clone();
        target.no_punch = true;
        assert!(policy_fields_differ(&current, &target));

        let mut target = current.clone();
        target.compress = true;
        assert!(policy_fields_differ(&current, &target));

        let mut target = current.clone();
        target.udp_stun = vec!["stun:127.0.0.1:3478".to_string()];
        assert!(policy_fields_differ(&current, &target));

        let mut target = current.clone();
        target.turn = vec!["10.26.0.0/24,10.26.0.1".parse().unwrap()];
        assert!(policy_fields_differ(&current, &target));
    }

    #[test]
    fn rebuild_field_changes_are_detected() {
        let current = Config::default();
        assert!(!instance_rebuild_fields_differ(&current, &current));

        let mut target = current.clone();
        target.password = Some("changed".to_string());
        assert!(instance_rebuild_fields_differ(&current, &target));

        let mut target = current.clone();
        target.outbound_interface = Some("eth1".to_string());
        assert!(instance_rebuild_fields_differ(&current, &target));

        let mut target = current.clone();
        target.tunnel_addr = vec!["127.0.0.1:9999".parse().unwrap()];
        assert!(instance_rebuild_fields_differ(&current, &target));
    }

    #[test]
    fn device_restart_field_changes_are_detected() {
        let current = Config::default();
        assert!(!device_restart_fields_differ(&current, &current));

        let mut target = current.clone();
        target.mtu = Some(1400);
        assert!(device_restart_fields_differ(&current, &target));

        let mut target = current.clone();
        target.tun_name = Some("vnt1".to_string());
        assert!(device_restart_fields_differ(&current, &target));

        // policy 维度的变化不触发设备重启
        let mut target = current.clone();
        target.no_punch = true;
        assert!(!device_restart_fields_differ(&current, &target));
    }
}
