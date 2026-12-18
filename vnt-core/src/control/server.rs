use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::RwLock;
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::sync::Mutex as AsyncMutex;

use crate::context::config::{ControlConfig, validate_control_listen_addr};
use crate::control::handlers::{ControlServerState, handle_request};
use crate::control::rollback::ControlRollbackManager;
use crate::control::{
    ControlConfigBridge, ControlResponse, NonceReplayCache, SignedControlRequest, now_unix_ms,
    read_frame, spawn_deferred_listener_reconcile, verify_signed_request, write_frame,
};
use crate::core::kernel_hub::KernelHub;
use crate::identity::NodePublicId;
use crate::utils::task_control::{SubTask, TaskGroup};

/// 单内核统一控制面服务端（监听本机回环 + 本机已激活虚网 IP，严格零公网暴露）。
pub struct ControlServer {
    task_group: TaskGroup,
    self_pub: NodePublicId,
    enabled: RwLock<bool>,
    admin_peers: RwLock<Vec<NodePublicId>>,
    replay_cache: NonceReplayCache,
    listeners: AsyncMutex<HashMap<SocketAddr, SubTask>>,
    rollback: Arc<ControlRollbackManager>,
    config_bridge: RwLock<Option<Arc<dyn ControlConfigBridge>>>,
}

impl ControlServer {
    pub fn new(task_group: TaskGroup, self_pub: NodePublicId, cfg: &ControlConfig) -> Self {
        Self {
            task_group,
            self_pub,
            enabled: RwLock::new(cfg.enabled),
            admin_peers: RwLock::new(cfg.admin_peers.clone()),
            replay_cache: NonceReplayCache::default(),
            listeners: AsyncMutex::new(HashMap::new()),
            rollback: Arc::new(ControlRollbackManager::new()),
            config_bridge: RwLock::new(None),
        }
    }

    pub fn set_config_bridge(&self, bridge: Arc<dyn ControlConfigBridge>) {
        if let Ok(raw) = bridge.read_disk_toml() {
            self.rollback.seed_initial_toml(raw);
        }
        *self.config_bridge.write() = Some(bridge);
    }

    pub fn rollback_manager(&self) -> &Arc<ControlRollbackManager> {
        &self.rollback
    }

    pub async fn bound_addrs(&self) -> Vec<SocketAddr> {
        let mut addrs: Vec<_> = self.listeners.lock().await.keys().copied().collect();
        addrs.sort();
        addrs
    }

    /// 绑定或更新所有控制监听端（须在各激活网络虚网 IP 已就绪后调用，避免 `EADDRNOTAVAIL`）。
    pub async fn reconcile_listeners(
        self: &Arc<Self>,
        hub: &Arc<KernelHub>,
        cfg: &ControlConfig,
        virtual_ips: &[IpAddr],
    ) {
        *self.enabled.write() = cfg.enabled;
        *self.admin_peers.write() = cfg.admin_peers.clone();

        let mut desired = HashSet::<SocketAddr>::new();
        if cfg.enabled {
            let mut primary_port = 53531u16;
            for &addr in &cfg.listen {
                if validate_control_listen_addr(addr).is_ok() {
                    if primary_port == 53531 {
                        primary_port = addr.port();
                    }
                    desired.insert(addr);
                } else {
                    log::warn!("跳过非安全控制监听地址 {addr}");
                }
            }
            if desired.is_empty() {
                desired.insert(SocketAddr::from(([127, 0, 0, 1], primary_port)));
            }
            for &vip in virtual_ips {
                let cand = SocketAddr::new(vip, primary_port);
                if validate_control_listen_addr(cand).is_ok() {
                    desired.insert(cand);
                }
            }
        }

        let mut listeners = self.listeners.lock().await;
        let stale: Vec<SocketAddr> = listeners
            .keys()
            .filter(|addr| !desired.contains(addr))
            .copied()
            .collect();
        for addr in stale {
            if let Some(task) = listeners.remove(&addr) {
                task.stop().await;
                log::info!("stopped control listener on {addr}");
            }
        }

        for addr in desired {
            if listeners.contains_key(&addr) {
                continue;
            }
            match bind_listener_with_retry(addr).await {
                Ok((actual_addr, listener)) => {
                    let srv = Arc::clone(self);
                    let hub_ref = Arc::clone(hub);
                    let task = self.task_group.spawn_restartable(async move {
                        accept_loop(srv, hub_ref, listener, actual_addr).await;
                    });
                    listeners.insert(addr, task);
                    log::info!("control listener active at {actual_addr}");
                }
                Err(err) => {
                    log::warn!("failed to bind control listener on {addr}: {err}");
                }
            }
        }
    }

    pub async fn stop_all(&self) {
        let mut listeners = self.listeners.lock().await;
        for (_, task) in listeners.drain() {
            task.stop().await;
        }
    }
}

async fn bind_listener_with_retry(addr: SocketAddr) -> std::io::Result<(SocketAddr, TcpListener)> {
    let mut last_err = None;
    for attempt in 0..5 {
        match TcpListener::bind(addr).await {
            Ok(l) => {
                let actual = l.local_addr().unwrap_or(addr);
                return Ok((actual, l));
            }
            Err(err) => {
                let is_not_avail = err.kind() == std::io::ErrorKind::AddrNotAvailable
                    || err.raw_os_error() == Some(libc::EADDRNOTAVAIL);
                last_err = Some(err);
                if is_not_avail && attempt < 4 {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    continue;
                }
                break;
            }
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::other("bind failed")))
}

async fn accept_loop(
    srv: Arc<ControlServer>,
    hub: Arc<KernelHub>,
    listener: TcpListener,
    bound_addr: SocketAddr,
) {
    loop {
        match listener.accept().await {
            Ok((stream, _peer)) => {
                let srv_c = Arc::clone(&srv);
                let hub_c = Arc::clone(&hub);
                srv.task_group.spawn(async move {
                    handle_connection(srv_c, hub_c, stream).await;
                });
            }
            Err(err) => {
                log::debug!("control listener {bound_addr} accept stopped/error: {err}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

fn handle_connection(
    srv: Arc<ControlServer>,
    hub: Arc<KernelHub>,
    mut stream: tokio::net::TcpStream,
) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    Box::pin(async move {
        if !*srv.enabled.read() {
            return;
        }
        let raw = match read_frame(&mut stream).await {
            Ok(b) => b,
            Err(_) => return,
        };

        let req: SignedControlRequest = match serde_json::from_slice(&raw) {
            Ok(r) => r,
            Err(e) => {
                let resp = ControlResponse::err(400, format!("控制帧 JSON 解码失败: {e}"));
                if let Ok(bytes) = serde_json::to_vec(&resp) {
                    let _ = write_frame(&mut stream, &bytes).await;
                }
                return;
            }
        };

        let admins = srv.admin_peers.read().clone();
        let verified = verify_signed_request(
            &req,
            srv.self_pub,
            &admins,
            &srv.replay_cache,
            now_unix_ms(),
        );

        let (caller, params) = match verified {
            Ok(v) => v,
            Err((status, msg)) => {
                let resp = ControlResponse::err(status, msg);
                if let Ok(bytes) = serde_json::to_vec(&resp) {
                    let _ = write_frame(&mut stream, &bytes).await;
                }
                return;
            }
        };

        let bridge = srv.config_bridge.read().clone();
        let state = ControlServerState {
            hub: Arc::clone(&hub),
            rollback: Arc::clone(&srv.rollback),
            bridge,
            caller,
        };
        let outcome = handle_request(state, &req.method, params).await;

        let bytes = match serde_json::to_vec(&outcome.response) {
            Ok(b) => b,
            Err(e) => serde_json::to_vec(&ControlResponse::err(
                500,
                format!("序列化控制响应失败: {e}"),
            ))
            .unwrap_or_else(|_| Value::Null.to_string().into_bytes()),
        };
        // 严格先将响应完整写出并 flush 给客户端，再执行延迟网络重建与控制面监听句柄重绑（约束 3 & ISS-008）
        let _ = write_frame(&mut stream, &bytes).await;
        if outcome.rebind_listeners {
            spawn_deferred_listener_reconcile(hub, Arc::clone(&srv.rollback));
        }
    })
}
