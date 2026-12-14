use crate::api::VntApi;
use crate::context::NetworkAddr;
use crate::context::config::{Config, DeviceMode};
use crate::core::NetworkManager;
use crate::log_manager::InstanceLog;
use crate::nat::NetInput;
use crate::utils::task_control::{TaskGroupGuard, TaskGroupManager};
use anyhow::Context;
use std::sync::Arc;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

/// The latest complete runtime snapshot exposed to callers.
#[derive(Clone, Debug)]
pub struct RuntimeChange {
    pub config: Config,
    pub routes: Vec<NetInput>,
}

// Desktop Unix creates its own interface; mobile VPN hosts supply an open fd.
const HOST_PROVIDES_TUN_FD: bool = cfg!(any(
    target_os = "android",
    target_os = "ios",
    target_os = "tvos"
));

fn rebuild_waits_for_tun_fd(
    host_provides_tun_fd: bool,
    target_mode: DeviceMode,
    has_fd: bool,
) -> bool {
    host_provides_tun_fd && target_mode.has_device() && !has_fd
}

/// 一次运行期变化应用的结果。
#[derive(Clone, Debug)]
pub enum ChangeOutcome {
    /// 已应用（或无需应用）
    Applied,
    /// 快照包含只能重建组网实例生效的字段，且未获得重建所需的 TUN fd；
    /// 宿主应用新建 VPN 接口后携带 fd 再次调用同一快照
    Rebuild,
    /// 快照包含网卡相关变更但未携带新的 TUN fd（移动平台）
    NeedFd(String),
}

/// 一次运行期事件。
#[derive(Clone, Debug)]
pub enum RuntimeEvent {
    /// 组网实例已停止（重建换代或自行退出）
    InstanceStopped,
    /// 收到新的完整快照
    Changed(Box<RuntimeChange>),
}

/// 一次快照相对当前组网实例需要的处理方式，
/// [`RuntimeChangeManager::inspect_change`] 的返回。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChangePlan {
    pub vpn_rebuild: bool,
    pub instance_rebuild: bool,
}

/// 运行期配置管理器。
///
/// 本地配置的唯一来源，`NetworkManager` 的创建者与生命周期管理者。
pub struct RuntimeChangeManager {
    local_config: Config,
    routes_tx: watch::Sender<Vec<NetInput>>,
    routes_rx: watch::Receiver<Vec<NetInput>>,
    groups: TaskGroupManager,
    shutdown: CancellationToken,
    log: Arc<InstanceLog>,
    instance: Option<ManagedInstance>,
}

struct ManagedInstance {
    manager: NetworkManager,
    /// drop 时停止整个实例任务组，必须随实例一起持有
    _guard: TaskGroupGuard,
}

impl RuntimeChangeManager {
    /// 创建管理器并启动首个组网实例。
    pub async fn new(local_config: Config, log: Arc<InstanceLog>) -> anyhow::Result<Self> {
        Self::new_with_shutdown(local_config, log, CancellationToken::new()).await
    }

    pub async fn new_with_shutdown(
        local_config: Config,
        log: Arc<InstanceLog>,
        shutdown: CancellationToken,
    ) -> anyhow::Result<Self> {
        let (routes_tx, routes_rx) = watch::channel(Vec::new());
        let mut manager = Self {
            local_config,
            routes_tx,
            routes_rx,
            groups: TaskGroupManager::new(),
            shutdown,
            log,
            instance: None,
        };
        anyhow::ensure!(!manager.shutdown.is_cancelled(), "组网启动已取消");
        let config = manager.local_config.clone();
        manager.start_instance(config).await?;
        Ok(manager)
    }

    /// 当前有效配置。
    pub async fn current_config(&mut self) -> anyhow::Result<Config> {
        Ok(self.local_config.clone())
    }

    /// 启动虚拟网卡，返回网段信息。桌面/路由器平台使用。
    pub async fn start_device(&mut self) -> anyhow::Result<NetworkAddr> {
        self.start_device_impl(
            #[cfg(unix)]
            None,
            #[cfg(not(unix))]
            (),
        )
        .await
    }

    /// unix 专用：启动虚拟网卡，可传入宿主提供的 TUN fd（移动平台 VpnService 场景）。
    #[cfg(unix)]
    pub async fn start_device_fd(
        &mut self,
        tun_fd: Option<std::os::fd::OwnedFd>,
    ) -> anyhow::Result<NetworkAddr> {
        self.start_device_impl(tun_fd).await
    }

    async fn start_device_impl(
        &mut self,
        #[cfg(unix)] tun_fd: Option<std::os::fd::OwnedFd>,
        #[cfg(not(unix))] _tun_fd: (),
    ) -> anyhow::Result<NetworkAddr> {
        let network = self.current_network().await?;
        let manager = self.with_manager()?;
        if manager.device_mode().has_device() {
            #[cfg(unix)]
            manager.start_device_fd(tun_fd).await?;
            #[cfg(not(unix))]
            manager.start_device().await?;
        } else {
            manager.apply_initial_network_info().await?;
        }
        manager.notify_device_applied().await;
        Ok(network)
    }

    /// 应用一次完整快照。
    pub async fn apply_change(&mut self, change: &RuntimeChange) -> anyhow::Result<ChangeOutcome> {
        self.apply_change_impl(
            change,
            #[cfg(unix)]
            None,
            #[cfg(not(unix))]
            (),
        )
        .await
    }

    /// unix 专用：应用一次完整快照，可携带宿主新建的 TUN fd（移动平台）。
    #[cfg(unix)]
    pub async fn apply_change_fd(
        &mut self,
        change: &RuntimeChange,
        tun_fd: Option<std::os::fd::OwnedFd>,
    ) -> anyhow::Result<ChangeOutcome> {
        self.apply_change_impl(change, tun_fd).await
    }

    /// 重建组网实例。
    pub async fn rebuild(&mut self) -> anyhow::Result<()> {
        let config = self.local_config.clone();
        self.rebuild_impl(
            config,
            #[cfg(unix)]
            None,
            #[cfg(not(unix))]
            (),
        )
        .await
    }

    /// unix 专用：重建组网实例，可传入宿主新建的 TUN fd（移动平台）。
    #[cfg(unix)]
    pub async fn rebuild_fd(&mut self, tun_fd: Option<std::os::fd::OwnedFd>) -> anyhow::Result<()> {
        let config = self.local_config.clone();
        self.rebuild_impl(config, tun_fd).await
    }

    pub fn task_groups(&self) -> TaskGroupManager {
        self.groups.clone()
    }

    pub fn shutdown_token(&self) -> CancellationToken {
        self.shutdown.clone()
    }

    /// 停止组网实例。
    pub async fn stop(&mut self) {
        self.shutdown.cancel();
        self.stop_instance().await;
    }

    /// 当前组网实例的查询 API（实例未启动时为 None）。
    pub fn api(&self) -> Option<VntApi> {
        self.instance
            .as_ref()
            .map(|instance| instance.manager.vnt_api())
    }

    pub async fn wait_instance_stopped(&mut self) {
        match self.instance.as_mut() {
            Some(instance) => instance.manager.wait_all_stopped().await,
            None => std::future::pending().await,
        }
    }

    pub async fn current_network(&self) -> anyhow::Result<NetworkAddr> {
        tokio::select! {
            biased;
            _ = self.shutdown.cancelled() => anyhow::bail!("网络启动在完成前被取消"),
            network = async {
                self.instance
                    .as_ref()
                    .context("组网实例未启动")?
                    .manager
                    .current_network()
                    .await
            } => network,
        }
    }

    /// 当前虚拟网卡模式。
    pub fn device_mode(&self) -> DeviceMode {
        self.instance
            .as_ref()
            .map(|instance| instance.manager.device_mode())
            .unwrap_or_else(|| self.local_config.device_mode)
    }

    fn with_manager(&mut self) -> anyhow::Result<&mut NetworkManager> {
        self.instance
            .as_mut()
            .map(|instance| &mut instance.manager)
            .context("组网实例未启动")
    }

    /// 启动一个组网实例（不含虚拟网卡启动）。
    async fn start_instance(&mut self, config: Config) -> anyhow::Result<()> {
        let (task_group, guard) = self.groups.create_task().context("创建任务组失败")?;
        let started = NetworkManager::create_network(
            Box::new(config),
            task_group.clone(),
            self.log.clone(),
            self.routes_tx.clone(),
        )
        .await;
        match started {
            Ok(manager) => {
                self.instance = Some(ManagedInstance {
                    manager,
                    _guard: guard,
                });
                Ok(())
            }
            Err(error) => {
                task_group.stop_and_join().await;
                drop(guard);
                Err(error)
            }
        }
    }

    async fn apply_change_impl(
        &mut self,
        change: &RuntimeChange,
        #[cfg(unix)] tun_fd: Option<std::os::fd::OwnedFd>,
        #[cfg(not(unix))] tun_fd: (),
    ) -> anyhow::Result<ChangeOutcome> {
        anyhow::ensure!(!self.shutdown.is_cancelled(), "组网实例正在停止");
        let result = self.apply_change_inner(change, tun_fd).await;
        if let Some(instance) = &self.instance {
            instance.manager.publish_runtime_config();
        }
        result
    }

    async fn apply_change_inner(
        &mut self,
        change: &RuntimeChange,
        #[cfg(unix)] tun_fd: Option<std::os::fd::OwnedFd>,
        #[cfg(not(unix))] _tun_fd: (),
    ) -> anyhow::Result<ChangeOutcome> {
        change.config.check_transport_features()?;
        if let Some(mtu) = change.config.mtu
            && mtu < crate::core::MIN_MTU
        {
            anyhow::bail!(
                "快照 MTU {mtu} 低于下限 {}，已拒绝应用",
                crate::core::MIN_MTU
            );
        }
        if self
            .instance
            .as_ref()
            .is_none_or(|instance| instance.manager.needs_instance_rebuild(change))
        {
            #[cfg(unix)]
            let has_fd = tun_fd.is_some();
            #[cfg(not(unix))]
            let has_fd = true;
            if rebuild_waits_for_tun_fd(HOST_PROVIDES_TUN_FD, change.config.device_mode, has_fd) {
                return Ok(ChangeOutcome::Rebuild);
            }
            self.rebuild_impl(
                change.config.clone(),
                #[cfg(unix)]
                tun_fd,
                #[cfg(not(unix))]
                _tun_fd,
            )
            .await?;
            return Ok(ChangeOutcome::Applied);
        }
        let log = self.log.clone();
        let manager = self.with_manager()?;
        if manager.needs_policy_change(change) {
            manager.apply_policy_change(change);
            log.info("已应用策略类配置变更");
        }
        let mut device_applied = false;
        #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
        {
            if manager.needs_network_change(change) {
                manager.apply_network_change(change).await?;
                device_applied = true;
                log.info(format!(
                    "已应用网络变更（虚拟 IP/路由，入栈路由 {} 条）",
                    change.routes.len()
                ));
            }
            if manager.needs_device_restart(change) {
                manager.restart_device(change).await?;
                device_applied = true;
                log.info("已重启虚拟网卡");
            }
        }
        #[cfg(any(target_os = "android", target_os = "ios", target_os = "tvos"))]
        {
            if manager.needs_vpn_rebuild(change) {
                #[cfg(unix)]
                let Some(tun_fd) = tun_fd else {
                    return Ok(ChangeOutcome::NeedFd(
                        "网卡相关变更需要传入新的 TUN fd".to_string(),
                    ));
                };
                manager.apply_mobile_change_fd(change, Some(tun_fd)).await?;
                device_applied = true;
                log.info("已按快照重建 VPN 接口（虚拟 IP/MTU/路由）");
            } else {
                manager.apply_mobile_change_fd(change, tun_fd).await?;
                log.info("已提交运行期快照（无网卡相关变更）");
            }
        }
        if device_applied {
            manager.notify_device_applied().await;
        }
        Ok(ChangeOutcome::Applied)
    }

    async fn stop_instance(&mut self) {
        if let Some(instance) = self.instance.take() {
            instance.manager.stop().await;
        }
        self.groups.stop_and_wait().await;
    }

    async fn rebuild_impl(
        &mut self,
        config: Config,
        #[cfg(unix)] tun_fd: Option<std::os::fd::OwnedFd>,
        #[cfg(not(unix))] _tun_fd: (),
    ) -> anyhow::Result<()> {
        self.stop_instance().await;
        anyhow::ensure!(!self.shutdown.is_cancelled(), "已取消组网实例重建");
        self.log.info("重建组网实例");
        self.start_instance(config).await?;
        let start_device = self.start_device_impl(
            #[cfg(unix)]
            tun_fd,
            #[cfg(not(unix))]
            _tun_fd,
        );
        let result = if HOST_PROVIDES_TUN_FD {
            start_device.await
        } else {
            tokio::time::timeout(std::time::Duration::from_secs(120), start_device)
                .await
                .context("等待重建后的网络和网卡启动超时")
                .flatten()
        };
        if result.is_err() {
            self.stop_instance().await;
        }
        result.map(|_| ())
    }

    /// 等待下一次运行期事件：主动停止、组网实例停止或新的完整快照。
    pub async fn next_event(&mut self) -> anyhow::Result<RuntimeEvent> {
        let instance = &mut self.instance;
        let routes_rx = &mut self.routes_rx;
        let local_config = &self.local_config;
        let stopped = async {
            match instance.as_mut() {
                Some(instance) => instance.manager.wait_all_stopped().await,
                None => std::future::pending().await,
            }
        };
        let changed = Self::changed_with(routes_rx, local_config);
        tokio::select! {
            biased;
            _ = self.shutdown.cancelled() => Ok(RuntimeEvent::InstanceStopped),
            _ = stopped => Ok(RuntimeEvent::InstanceStopped),
            result = changed => result.map(|change| RuntimeEvent::Changed(Box::new(change))),
        }
    }

    /// Waits until the latest complete snapshot changes.
    pub async fn changed(&mut self) -> anyhow::Result<RuntimeChange> {
        Self::changed_with(&mut self.routes_rx, &self.local_config).await
    }

    pub fn inspect_change(&self, change: &RuntimeChange) -> ChangePlan {
        let Some(instance) = self.instance.as_ref() else {
            return ChangePlan {
                instance_rebuild: true,
                vpn_rebuild: false,
            };
        };
        let manager = &instance.manager;
        let instance_rebuild = manager.needs_instance_rebuild(change);
        #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
        let vpn_rebuild = false;
        #[cfg(any(target_os = "android", target_os = "ios", target_os = "tvos"))]
        let vpn_rebuild = manager.needs_vpn_rebuild(change);
        ChangePlan {
            vpn_rebuild,
            instance_rebuild,
        }
    }

    /// `changed` 的字段参数形式，供 `next_event` 在分离借用下复用。
    pub(crate) async fn changed_with(
        routes_rx: &mut watch::Receiver<Vec<NetInput>>,
        local_config: &Config,
    ) -> anyhow::Result<RuntimeChange> {
        routes_rx.changed().await.context("route source closed")?;
        Ok(RuntimeChange {
            config: local_config.clone(),
            routes: routes_rx.borrow_and_update().clone(),
        })
    }
}

#[cfg(test)]
mod rebuild_fd_tests {
    use super::*;

    #[test]
    #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
    fn desktop_rebuilds_tun_and_tap_without_a_host_fd() {
        for mode in [DeviceMode::Tun, DeviceMode::Tap] {
            assert!(!rebuild_waits_for_tun_fd(HOST_PROVIDES_TUN_FD, mode, false));
        }
    }

    #[test]
    fn mobile_waits_only_when_the_rebuilt_instance_needs_a_device() {
        for mode in [DeviceMode::Tun, DeviceMode::Tap] {
            assert!(rebuild_waits_for_tun_fd(true, mode, false));
            assert!(!rebuild_waits_for_tun_fd(true, mode, true));
        }
        assert!(!rebuild_waits_for_tun_fd(true, DeviceMode::No, false));
    }
}

#[cfg(all(
    test,
    not(any(target_os = "android", target_os = "ios", target_os = "tvos"))
))]
mod rebuild_recovery_tests {
    use super::*;

    fn standalone_config(name: &str) -> Config {
        let mut config = Config {
            device_id: name.into(),
            device_name: name.into(),
            ip: Some("10.26.0.2/24".parse().unwrap()),
            tunnel_addr: vec!["127.0.0.1:0".parse().unwrap()],
            device_mode: DeviceMode::No,
            no_punch: true,
            ..Config::default()
        };
        config.generate_identity_for_test(name);
        config
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shutdown_during_rebuild_waits_for_retiring_listener() {
        use std::time::Duration;
        use tokio::sync::oneshot;

        struct SlowListener {
            _listener: tokio::net::TcpListener,
            retiring: Option<oneshot::Sender<()>>,
            release: std::sync::mpsc::Receiver<()>,
        }
        impl Drop for SlowListener {
            fn drop(&mut self) {
                if let Some(retiring) = self.retiring.take() {
                    let _ = retiring.send(());
                }
                let _ = self.release.recv_timeout(Duration::from_secs(10));
            }
        }

        let config = standalone_config("stop-during-retirement");
        let shutdown = CancellationToken::new();
        let mut manager = RuntimeChangeManager::new_with_shutdown(
            config.clone(),
            Arc::new(InstanceLog::new("stop-during-retirement")),
            shutdown.child_token(),
        )
        .await
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (retiring_tx, retiring_rx) = oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (ready_tx, ready_rx) = oneshot::channel();
        manager
            .instance
            .as_ref()
            .unwrap()
            .manager
            .task_group_for_test()
            .spawn(async move {
                let _listener = SlowListener {
                    _listener: listener,
                    retiring: Some(retiring_tx),
                    release: release_rx,
                };
                let _ = ready_tx.send(());
                std::future::pending::<()>().await;
            });
        ready_rx.await.unwrap();

        let mut change = RuntimeChange {
            config,
            routes: Vec::new(),
        };
        change.config.device_name = "replacement".into();
        let mut worker = tokio::spawn(async move {
            let result = manager.apply_change(&change).await;
            assert!(manager.api().is_none());
            manager.stop().await;
            result
        });
        tokio::time::timeout(Duration::from_secs(2), retiring_rx)
            .await
            .unwrap()
            .unwrap();
        shutdown.cancel();
        assert!(
            tokio::time::timeout(Duration::from_millis(30), &mut worker)
                .await
                .is_err()
        );
        release_tx.send(()).unwrap();
        let result = tokio::time::timeout(Duration::from_secs(2), worker)
            .await
            .unwrap()
            .unwrap();
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("已取消组网实例重建")
        );
        assert!(tokio::net::TcpListener::bind(addr).await.is_ok());
    }
}
