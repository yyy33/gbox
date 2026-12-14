use anyhow::Context;
use jni::JNIEnv;
use jni::objects::{JClass, JObject, JString};
use jni::sys::{jboolean, jint, jlong, jstring};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
#[cfg(unix)]
use std::os::fd::{FromRawFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;
use tokio::runtime::Runtime;
use tokio_util::sync::CancellationToken;
use vnt_core::api::VntApi;
use vnt_core::context::config::{Config, DeviceMode, PeerAddress, PunchRule, TurnRule, VirtualIp};
use vnt_core::log_manager::LogManager;
use vnt_core::nat::{NetInput, SubnetMapping};
use vnt_core::network_info::{ChangeOutcome, RuntimeChange, RuntimeChangeManager, RuntimeEvent};
use vnt_core::port_mapping::PortMapping;

/// 全局状态管理
struct GlobalState {
    /// Tokio运行时（Arc包装以便多线程访问）
    runtime: Arc<Runtime>,
    /// 配置管理器：组网实例的生命周期持有者
    managers: HashMap<i64, Arc<tokio::sync::Mutex<RuntimeChangeManager>>>,
    /// 创建中的实例也登记令牌，使销毁可以取消启动。
    shutdown_tokens: HashMap<i64, CancellationToken>,
    /// API实例
    vnt_apis: HashMap<i64, VntApi>,
    /// 按 handle 管理的实例日志（每个实例保留最近 50 条）
    logs: Arc<LogManager>,
    /// nextEvent 收到的最新快照，等待 applyRuntimeChange 消费
    pending_changes: HashMap<i64, RuntimeChange>,
}

impl GlobalState {
    fn new() -> anyhow::Result<Self> {
        Ok(Self {
            runtime: Arc::new(Runtime::new()?),
            managers: HashMap::new(),
            shutdown_tokens: HashMap::new(),
            vnt_apis: HashMap::new(),
            logs: Arc::new(LogManager::new()),
            pending_changes: HashMap::new(),
        })
    }

    fn stop(self) {
        self.runtime.block_on(async {
            for manager in self.managers.into_values() {
                manager.lock().await.stop().await;
            }
        });
    }
}

lazy_static::lazy_static! {
    static ref GLOBAL_STATE: Mutex<Option<GlobalState>> = Mutex::new(None);
}

// 旧 Java 对象可能在重新初始化后继续调用 JNI，句柄在进程内不重复使用。
static NEXT_NETWORK_ID: AtomicI64 = AtomicI64::new(1);

/// 从 panic payload 中提取错误消息
fn panic_message(e: Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = e.downcast_ref::<&str>() {
        s.to_string()
    } else if let Some(s) = e.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic".to_string()
    }
}

/// 捕获闭包内的 panic，转为 Err(消息)，防止 panic 跨 FFI unwind 导致宿主 abort
fn catch_jni_panic<F, T>(f: F) -> Result<T, String>
where
    F: FnOnce() -> T,
{
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).map_err(panic_message)
}

/// JNI 导出函数的 panic 防护：panic 时向 JVM 抛出异常并返回默认值
macro_rules! jni_guard {
    ($env:ident, $default_ret:expr, { $($body:tt)* }) => {{
        match catch_jni_panic(|| {
            $($body)*
        }) {
            Ok(v) => v,
            Err(msg) => {
                let _ = $env.throw(format!("VNT native panic: {}", msg));
                $default_ret
            }
        }
    }};
}

/// 初始化JNI模块
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_vnt_VntManager_nativeInit(
    mut env: JNIEnv,
    _class: JClass,
) -> jboolean {
    jni_guard!(env, 0, {
        let mut state = GLOBAL_STATE.lock();
        if state.is_some() {
            return 1; // 已经初始化
        }

        match GlobalState::new() {
            Ok(global_state) => {
                *state = Some(global_state);
                1
            }
            Err(e) => {
                let _ = env.throw(format!("Failed to initialize VNT: {:?}", e));
                0
            }
        }
    })
}

/// 销毁JNI模块
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_vnt_VntManager_nativeDestroy(_env: JNIEnv, _class: JClass) {
    let _ = catch_jni_panic(destroy);
}

fn destroy() {
    let state = GLOBAL_STATE.lock().take();
    let Some(state) = state else {
        return;
    };
    for shutdown in state.shutdown_tokens.values() {
        shutdown.cancel();
    }

    // 停止实例和销毁 Tokio runtime 都可能等待，由后台线程处理。
    if let Err(error) = std::thread::Builder::new()
        .name("vnt-jni-destroy".into())
        .spawn(move || state.stop())
    {
        log::error!("Failed to start VNT cleanup thread: {error}");
    }
}

/// 创建网络实例
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_vnt_VntManager_nativeCreateNetwork<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    config_json: JString<'local>,
) -> jlong {
    jni_guard!(env, -1, {
        let result = create_network(|| {
            let config_str: String = env.get_string(&config_json)?.into();
            parse_network_config(&config_str)
        });

        match result {
            Ok(id) => id,
            Err(e) => {
                let _ = env.throw(format!("Failed to create network: {:?}", e));
                -1
            }
        }
    })
}

fn create_network(load_config: impl FnOnce() -> anyhow::Result<Config>) -> anyhow::Result<i64> {
    let shutdown = CancellationToken::new();
    let (id, runtime, instance_log) = {
        let mut global_state = GLOBAL_STATE.lock();
        let state = global_state.as_mut().context("VNT not initialized")?;
        let id = NEXT_NETWORK_ID.fetch_add(1, Ordering::Relaxed);
        state.shutdown_tokens.insert(id, shutdown.clone());
        (
            id,
            state.runtime.clone(),
            state.logs.instance(&id.to_string()),
        )
    };

    let result = load_config().and_then(|config| {
        runtime.block_on(RuntimeChangeManager::new_with_shutdown(
            config,
            instance_log,
            shutdown,
        ))
    });

    // 只向创建时的全局状态提交实例。
    let mut global_state = GLOBAL_STATE.lock();
    let state = global_state
        .as_mut()
        .filter(|state| Arc::ptr_eq(&state.runtime, &runtime));
    match result {
        Ok(mut manager) => {
            if let Some(state) = state
                && state.shutdown_tokens.contains_key(&id)
            {
                state
                    .managers
                    .insert(id, Arc::new(tokio::sync::Mutex::new(manager)));
                return Ok(id);
            }
            drop(global_state);
            runtime.block_on(manager.stop());
            anyhow::bail!("组网启动已取消");
        }
        Err(error) => {
            if let Some(state) = state {
                state.shutdown_tokens.remove(&id);
                state.logs.remove(&id.to_string());
            }
            Err(error)
        }
    }
}

fn parse_network_config(config_str: &str) -> anyhow::Result<Config> {
    parse_config_from_json(config_str)
}

/// 获取实例最近日志（每个实例保留最后 50 条）
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_vnt_VntNetwork_nativeGetLogs(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    jni_guard!(env, std::ptr::null_mut(), {
        let result: anyhow::Result<String> = (|| {
            let logs = {
                let mut global_state = GLOBAL_STATE.lock();
                let state = global_state.as_mut().context("VNT not initialized")?;
                state.logs.clone()
            };
            Ok(serde_json::to_string(&logs.logs(&handle.to_string()))?)
        })();

        match result {
            Ok(json_str) => env
                .new_string(json_str)
                .unwrap_or_else(|_| JObject::null().into())
                .into_raw(),
            Err(e) => {
                let _ = env.throw(format!("Failed to get logs: {:?}", e));
                JObject::null().into_raw()
            }
        }
    })
}

/// 获取当前网络（网段信息）。
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_vnt_VntNetwork_nativeGetNetwork<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
) -> jstring {
    jni_guard!(env, std::ptr::null_mut(), {
        let result: anyhow::Result<String> = (|| {
            let (manager, runtime) = {
                let global_state = GLOBAL_STATE.lock();
                let state = global_state.as_ref().context("VNT not initialized")?;
                let manager = state
                    .managers
                    .get(&handle)
                    .context("Invalid handle")?
                    .clone();
                (manager, state.runtime.clone())
            };

            let network = runtime.block_on(async {
                let guard = manager.lock().await;
                guard.current_network().await
            })?;

            let ipv6_route = network
                .ipv6_network()
                .map(|net| net.to_string())
                .unwrap_or_default();
            let response_json = serde_json::json!({
                "success": true,
                "ip": network.ip.to_string(),
                "prefix_len": network.prefix_len,
                "virtual_ipv6": network.ipv6.map(|ip| ip.to_string()).unwrap_or_default(),
                "virtual_ipv6_prefix_len": network.ipv6_prefix_len,
                "virtual_ipv6_route": ipv6_route,
                "gateway": network.gateway.map(|gateway| gateway.to_string()),
                "broadcast": network.broadcast.to_string(),
            });
            Ok(response_json.to_string())
        })();

        match result {
            Ok(json_str) => env
                .new_string(json_str)
                .unwrap_or_else(|_| JObject::null().into())
                .into_raw(),
            Err(e) => {
                let response_json = serde_json::json!({
                    "success": false,
                    "error": format!("{e:?}"),
                });
                let json_str = response_json.to_string();
                env.new_string(json_str)
                    .unwrap_or_else(|_| JObject::null().into())
                    .into_raw()
            }
        }
    })
}

// Non-Unix hosts do not accept a detached TUN descriptor.
#[cfg(unix)]
type TunFd = OwnedFd;
#[cfg(not(unix))]
type TunFd = ();

/// # Safety
/// A nonnegative descriptor must have been detached and transferred exactly once.
unsafe fn take_tun_fd(raw: jint) -> Option<TunFd> {
    #[cfg(unix)]
    {
        (raw >= 0).then(|| unsafe { OwnedFd::from_raw_fd(raw) })
    }
    #[cfg(not(unix))]
    {
        let _ = raw;
        None
    }
}

fn start_tun(handle: jlong, tun_fd: Option<TunFd>) -> anyhow::Result<()> {
    let (manager, runtime) = {
        let global_state = GLOBAL_STATE.lock();
        let state = global_state.as_ref().context("VNT not initialized")?;
        let manager = state
            .managers
            .get(&handle)
            .context("Invalid handle")?
            .clone();
        (manager, state.runtime.clone())
    };

    #[cfg(unix)]
    runtime.block_on(async {
        let mut guard = manager.lock().await;
        guard.start_device_fd(tun_fd).await
    })?;
    #[cfg(not(unix))]
    {
        let _ = tun_fd;
        runtime.block_on(async {
            let mut guard = manager.lock().await;
            guard.start_device().await
        })?;
    }
    Ok(())
}

/// 启动TUN设备（Android使用，需要传入fd）
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_vnt_VntNetwork_nativeStartTun<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
    tun_fd: jint,
) -> jboolean {
    jni_guard!(env, 0, {
        // SAFETY: The Java caller transfers a detached fd on entry, even
        // when the handle has already stopped or initialization fails.
        let tun_fd = unsafe { take_tun_fd(tun_fd) };
        match start_tun(handle, tun_fd) {
            Ok(()) => 1,
            Err(e) => {
                let _ = env.throw(format!("Failed to start TUN: {:?}", e));
                0
            }
        }
    })
}

/// Blocks until the next runtime event. Mirrors
/// `RuntimeChangeManager::next_event`, the same entry the PC-side cli/web
/// loops drive: the frontend breaks out of its change loop on
/// `instance_stopped` and applies the snapshot carried by a `changed` event.
///
/// The `changed` event additionally carries the handling plan so the host
/// can decide upfront whether a new VPN interface — and therefore a new TUN
/// fd — is required:
/// - `needs_vpn_rebuild`: NIC fields (virtual IP/MTU/routes/tun name)
///   changed; the host re-establishes its VPN interface and applies the
///   same snapshot via `nativeApplyRuntimeChangeFd`.
/// - `needs_instance_rebuild`: fields that only take effect by rebuilding
///   the instance (password/outbound interface); native rebuilds the
///   instance internally. With a device the new fd is still required, so
///   treat it like `needs_vpn_rebuild`.
///
/// Returns `{"event":"instance_stopped"}` or
/// `{"event":"changed","change":{"config":{...},"routes":[...],
/// "needs_vpn_rebuild":bool,"needs_instance_rebuild":bool}}`.
/// The snapshot is kept native-side and is consumed by
/// nativeApplyRuntimeChange/nativeApplyRuntimeChangeFd.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_vnt_VntNetwork_nativeNextEvent<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
) -> jstring {
    jni_guard!(env, std::ptr::null_mut(), {
        let result: anyhow::Result<String> = (|| {
            let (manager, runtime) = {
                let state = GLOBAL_STATE.lock();
                let state = state.as_ref().context("VNT not initialized")?;
                let manager = state
                    .managers
                    .get(&handle)
                    .context("Invalid network handle")?
                    .clone();
                (manager, state.runtime.clone())
            };
            // 同一次持锁内取事件与处理计划，避免两者之间状态变化
            let (response, pending) = runtime.block_on(async {
                let mut guard = manager.lock().await;
                match guard.next_event().await? {
                    RuntimeEvent::InstanceStopped => Ok::<_, anyhow::Error>((
                        serde_json::json!({
                            "event": "instance_stopped",
                        }),
                        None,
                    )),
                    RuntimeEvent::Changed(change) => {
                        let plan = guard.inspect_change(&change);
                        let response = serde_json::json!({
                            "event": "changed",
                            "change": {
                                "config": {
                                    "network_name": change.config.network_name,
                                    "root_pub": change.config.root_pub.map(|id| id.to_b64()),
                                    "device_id": change.config.device_id,
                                    "device_name": change.config.device_name,
                                    "ip": change.config.ip.as_ref().map(ToString::to_string),
                                    "mtu": change.config.mtu,
                                    "dns": change.config.dns.iter().map(ToString::to_string).collect::<Vec<_>>(),
                                },
                                "routes": change.routes,
                                "needs_vpn_rebuild": plan.vpn_rebuild,
                                "needs_instance_rebuild": plan.instance_rebuild,
                            },
                        });
                        Ok((response, Some(*change)))
                    }
                }
            })?;
            if let Some(change) = pending {
                let mut global_state = GLOBAL_STATE.lock();
                let state = global_state.as_mut().context("VNT not initialized")?;
                if state.managers.contains_key(&handle) {
                    state.pending_changes.insert(handle, change);
                } else {
                    return Ok(serde_json::json!({"event": "instance_stopped"}).to_string());
                }
            }
            Ok(response.to_string())
        })();
        match result {
            Ok(value) => env
                .new_string(value)
                .map(|value| value.into_raw())
                .unwrap_or_default(),
            Err(error) => {
                let _ = env.throw(format!("Failed to wait for runtime event: {error:#}"));
                std::ptr::null_mut()
            }
        }
    })
}

/// 应用 nextEvent 交付的最新快照，返回结果 JSON。`tun_fd` 为宿主新建的
/// TUN fd（None 表示未携带）：携带 fd 且有虚拟网卡时整体重建 fd 型设备；
/// 未携带 fd 时网卡相关变更无法应用（返回 need_fd/rebuild，提示宿主忽略
/// 了 nextEvent 携带的标志，应改用携带 fd 的入口）。
fn apply_pending_change(handle: jlong, tun_fd: Option<TunFd>) -> anyhow::Result<String> {
    let (manager, runtime, change) = {
        let mut global_state = GLOBAL_STATE.lock();
        let state = global_state.as_mut().context("VNT not initialized")?;
        let manager = state
            .managers
            .get(&handle)
            .context("Invalid handle")?
            .clone();
        let change = state
            .pending_changes
            .remove(&handle)
            .context("没有待应用的运行期变更，请先调用 nextEvent")?;
        (manager, state.runtime.clone(), change)
    };

    #[cfg(not(unix))]
    let _ = tun_fd;
    #[cfg(unix)]
    let outcome = runtime.block_on(async {
        let mut guard = manager.lock().await;
        guard.apply_change_fd(&change, tun_fd).await
    });
    #[cfg(not(unix))]
    let outcome = runtime.block_on(async {
        let mut guard = manager.lock().await;
        guard.apply_change(&change).await
    });
    match outcome? {
        ChangeOutcome::Applied => {}
        // 宿主未按 nextEvent 的标志提供新 fd：需要先重建 VPN 接口
        ChangeOutcome::Rebuild => {
            return Ok(serde_json::json!({
                "action": "rebuild",
                "config_ip": change.config.ip.as_ref().map(ToString::to_string),
            })
            .to_string());
        }
        ChangeOutcome::NeedFd(error) => {
            return Ok(serde_json::json!({
                "action": "need_fd",
                "error": error,
            })
            .to_string());
        }
    }
    Ok(serde_json::json!({
        "action": "applied",
    })
    .to_string())
}

fn runtime_change_result(env: &mut JNIEnv, result: anyhow::Result<String>) -> jstring {
    match result {
        Ok(value) => env
            .new_string(value)
            .map(|value| value.into_raw())
            .unwrap_or_default(),
        Err(error) => {
            let _ = env.throw(format!("Failed to apply runtime change: {error:#}"));
            std::ptr::null_mut()
        }
    }
}

/// 应用 nextEvent 返回的最新快照（不携带 TUN fd）：纯策略/服务器类变更
/// 原地生效。nextEvent 的标志（needs_vpn_rebuild/needs_instance_rebuild）
/// 为 true 时说明快照需要新接口，应改用
/// [`Java_com_vnt_VntNetwork_nativeApplyRuntimeChangeFd]。
///
/// 返回 JSON：`{"action":"applied"|"need_fd"|"rebuild", ...}`。
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_vnt_VntNetwork_nativeApplyRuntimeChange<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
) -> jstring {
    jni_guard!(env, std::ptr::null_mut(), {
        runtime_change_result(&mut env, apply_pending_change(handle, None))
    })
}

/// 应用 nextEvent 返回的最新快照，携带宿主新建的 TUN fd：网卡相关信息
/// 变化或需要重建组网实例时使用。携带 fd 且有虚拟网卡时整体重建 fd 型
/// 设备（虚拟地址/MTU 以快照为准）；组网实例由 native 内部重建，订阅
/// 连接保持不断。
///
/// 返回 JSON：`{"action":"applied"|"need_fd"|"rebuild", ...}`。
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_vnt_VntNetwork_nativeApplyRuntimeChangeFd<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
    tun_fd: jint,
) -> jstring {
    jni_guard!(env, std::ptr::null_mut(), {
        // SAFETY: The Java caller transfers a detached fd on entry, even
        // when the handle or pending snapshot is no longer available.
        let tun_fd = unsafe { take_tun_fd(tun_fd) };
        runtime_change_result(&mut env, apply_pending_change(handle, tun_fd))
    })
}

/// 获取VntApi实例
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_vnt_VntNetwork_nativeGetApi(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jlong {
    jni_guard!(env, -1, {
        let result: anyhow::Result<i64> = (|| {
            let (manager, runtime) = {
                let mut global_state = GLOBAL_STATE.lock();
                let state = global_state.as_mut().context("VNT not initialized")?;
                let manager = state
                    .managers
                    .get(&handle)
                    .context("Invalid handle")?
                    .clone();
                (manager, state.runtime.clone())
            };

            let api = runtime.block_on(async { manager.lock().await.api() });
            let api = api.context("组网实例未启动")?;

            let mut global_state = GLOBAL_STATE.lock();
            let state = global_state.as_mut().context("VNT not initialized")?;
            anyhow::ensure!(state.managers.contains_key(&handle), "Invalid handle");
            state.vnt_apis.insert(handle, api);
            Ok(handle)
        })();

        match result {
            Ok(id) => id,
            Err(e) => {
                let _ = env.throw(format!("Failed to get API: {:?}", e));
                -1
            }
        }
    })
}

/// 检查是否为无TUN模式
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_vnt_VntNetwork_nativeIsNoTun(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jboolean {
    jni_guard!(env, 0, {
        let result: anyhow::Result<bool> = (|| {
            let (manager, runtime) = {
                let global_state = GLOBAL_STATE.lock();
                let state = global_state.as_ref().context("VNT not initialized")?;
                let manager = state
                    .managers
                    .get(&handle)
                    .context("Invalid handle")?
                    .clone();
                (manager, state.runtime.clone())
            };

            Ok(runtime.block_on(async { manager.lock().await.device_mode() == DeviceMode::No }))
        })();

        match result {
            Ok(is_no_device) => {
                if is_no_device {
                    1
                } else {
                    0
                }
            }
            Err(e) => {
                let _ = env.throw(format!("Failed to check device mode: {:?}", e));
                0
            }
        }
    })
}

/// 关闭网络
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_vnt_VntNetwork_nativeStop(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jboolean {
    jni_guard!(env, 0, {
        let result: anyhow::Result<()> = (|| {
            let (manager, runtime) = {
                let mut global_state = GLOBAL_STATE.lock();
                let Some(state) = global_state.as_mut() else {
                    return Ok(());
                };
                let manager = state.managers.remove(&handle);
                if let Some(shutdown) = state.shutdown_tokens.remove(&handle) {
                    shutdown.cancel();
                }
                state.vnt_apis.remove(&handle);
                state.pending_changes.remove(&handle);
                state.logs.remove(&handle.to_string());
                (manager, state.runtime.clone())
            };
            if let Some(manager) = manager {
                // 注册等待与 next_event 先被唤醒并释放锁。显式断开订阅，不依赖其他 JNI 调用
                // 何时放下 Arc；等待超时也不取消后台清理。
                let cleanup = runtime.spawn(async move { manager.lock().await.stop().await });
                runtime
                    .block_on(async {
                        tokio::time::timeout(Duration::from_secs(10), cleanup).await
                    })
                    .context("停止网络实例超时")?
                    .context("停止网络实例失败")?;
            }

            Ok(())
        })();

        match result {
            Ok(_) => 1,
            Err(e) => {
                let _ = env.throw(format!("Failed to stop network: {:?}", e));
                0
            }
        }
    })
}

// ==================== VntApi 接口 ====================

/// 获取客户端列表
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_vnt_VntApi_nativeGetClientList<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    api_handle: jlong,
) -> jstring {
    jni_guard!(env, std::ptr::null_mut(), {
        let result: anyhow::Result<String> = (|| {
            let api = {
                let global_state = GLOBAL_STATE.lock();
                let state = global_state.as_ref().context("VNT not initialized")?;
                state
                    .vnt_apis
                    .get(&api_handle)
                    .context("Invalid API handle")?
                    .clone()
            };

            let gossip_clients: HashMap<_, _> = api
                .gossip_node_list()
                .into_iter()
                .map(|node| (node.ip, node))
                .collect();
            let mut ips: Vec<_> = gossip_clients.keys().copied().collect();
            ips.sort_unstable();
            ips.dedup();

            let json_array: Vec<_> = ips
                .into_iter()
                .map(|ip| {
                    let gossip_client = gossip_clients.get(&ip);
                    let route = api.find_route(&ip);
                    let online = route.is_some();
                    let direct = route
                        .as_ref()
                        .map(|route| route.metric() == 1)
                        .unwrap_or(false);
                    let route_protocol = route
                        .as_ref()
                        .map(|route| route.route_key().protocol().to_string());
                    let route_metric = route.as_ref().map(|route| route.metric());
                    let rtt = route.as_ref().map(|route| route.rtt());
                    let packet_loss = api.packet_loss_info(&ip).map(|info| {
                        serde_json::json!({
                            "sent": info.sent,
                            "received": info.received,
                            "loss_rate": info.loss_rate,
                        })
                    });
                    let traffic = api.traffic_info(&ip).map(|info| {
                        serde_json::json!({
                            "tx_bytes": info.tx_bytes,
                            "rx_bytes": info.rx_bytes,
                        })
                    });
                    serde_json::json!({
                        "ip": ip.to_string(),
                        "name": gossip_client.map(|client| client.name.as_str()).unwrap_or(""),
                        "version": gossip_client.map(|client| client.version.as_str()).unwrap_or(""),
                        "advertised_subnets": gossip_client
                            .map(|client| client.advertised_subnets.iter().map(ToString::to_string).collect::<Vec<_>>())
                            .unwrap_or_default(),
                        "online": online,
                        "direct": direct,
                        "route_protocol": route_protocol,
                        "route_metric": route_metric,
                        "rtt": rtt,
                        "packet_loss": packet_loss,
                        "traffic": traffic,
                    })
                })
                .collect();
            Ok(serde_json::to_string(&json_array)?)
        })();

        match result {
            Ok(json_str) => env
                .new_string(json_str)
                .unwrap_or_else(|_| JObject::null().into())
                .into_raw(),
            Err(e) => {
                let _ = env.throw(format!("Failed to get client list: {:?}", e));
                JObject::null().into_raw()
            }
        }
    })
}

/// 获取网络配置信息
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_vnt_VntApi_nativeGetNetwork<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    api_handle: jlong,
) -> jstring {
    jni_guard!(env, std::ptr::null_mut(), {
        let result: anyhow::Result<String> = (|| {
            let global_state = GLOBAL_STATE.lock();
            let state = global_state.as_ref().context("VNT not initialized")?;

            let api = state
                .vnt_apis
                .get(&api_handle)
                .context("Invalid API handle")?;

            if let Some(network) = api.network() {
                let ipv6_route = network
                    .ipv6_network()
                    .map(|net| net.to_string())
                    .unwrap_or_default();
                let json = serde_json::json!({
                    "ip": network.ip.to_string(),
                    "prefix_len": network.prefix_len,
                    "virtual_ipv6": network.ipv6.map(|ip| ip.to_string()).unwrap_or_default(),
                    "virtual_ipv6_prefix_len": network.ipv6_prefix_len,
                    "virtual_ipv6_route": ipv6_route,
                    "gateway": network.gateway.map(|gateway| gateway.to_string()),
                    "broadcast": network.broadcast.to_string(),
                });
                Ok(json.to_string())
            } else {
                Ok("null".to_string())
            }
        })();

        match result {
            Ok(json_str) => env
                .new_string(json_str)
                .unwrap_or_else(|_| JObject::null().into())
                .into_raw(),
            Err(e) => {
                let _ = env.throw(format!("Failed to get network info: {:?}", e));
                JObject::null().into_raw()
            }
        }
    })
}

/// 获取NAT信息
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_vnt_VntApi_nativeGetNatInfo<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    api_handle: jlong,
) -> jstring {
    jni_guard!(env, std::ptr::null_mut(), {
        let result: anyhow::Result<String> = (|| {
            let global_state = GLOBAL_STATE.lock();
            let state = global_state.as_ref().context("VNT not initialized")?;

            let api = state
                .vnt_apis
                .get(&api_handle)
                .context("Invalid API handle")?;

            if let Some(nat_info) = api.nat_info() {
                let json = serde_json::json!({
                    "nat_type": format!("{:?}", nat_info.nat_type),
                    "public_ips": nat_info.public_ips.iter().map(|ip| ip.to_string()).collect::<Vec<_>>(),
                    "ipv6": nat_info.ipv6.map(|ip| ip.to_string()),
                });
                Ok(json.to_string())
            } else {
                Ok("null".to_string())
            }
        })();

        match result {
            Ok(json_str) => env
                .new_string(json_str)
                .unwrap_or_else(|_| JObject::null().into())
                .into_raw(),
            Err(e) => {
                let _ = env.throw(format!("Failed to get NAT info: {:?}", e));
                JObject::null().into_raw()
            }
        }
    })
}

/// 获取实际绑定的 P2P 隧道监听地址
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_vnt_VntApi_nativeGetTunnelListenAddresses<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    api_handle: jlong,
) -> jstring {
    jni_guard!(env, std::ptr::null_mut(), {
        let result: anyhow::Result<String> = (|| {
            let global_state = GLOBAL_STATE.lock();
            let state = global_state.as_ref().context("VNT not initialized")?;
            let api = state
                .vnt_apis
                .get(&api_handle)
                .context("Invalid API handle")?;

            let addrs: Vec<String> = api
                .p2p_listen_addrs()
                .into_iter()
                .map(|listener| listener.addr.to_string())
                .collect();
            Ok(serde_json::to_string(&addrs)?)
        })();

        match result {
            Ok(json_str) => env
                .new_string(json_str)
                .unwrap_or_else(|_| JObject::null().into())
                .into_raw(),
            Err(e) => {
                let _ = env.throw(format!("Failed to get tunnel listen addresses: {:?}", e));
                JObject::null().into_raw()
            }
        }
    })
}

/// 获取路由表
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_vnt_VntApi_nativeGetRouteTable<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    api_handle: jlong,
) -> jstring {
    jni_guard!(env, std::ptr::null_mut(), {
        let result: anyhow::Result<String> = (|| {
            let global_state = GLOBAL_STATE.lock();
            let state = global_state.as_ref().context("VNT not initialized")?;

            let api = state
                .vnt_apis
                .get(&api_handle)
                .context("Invalid API handle")?;

            let route_table = api.route_table();
            let json_data: Vec<_> = route_table
                .into_iter()
                .map(|(ip, routes)| {
                    let routes_json: Vec<_> = routes
                        .into_iter()
                        .map(|route| {
                            serde_json::json!({
                                "route_key": route.route_key().to_string(),
                                "protocol": route.route_key().protocol().to_string(),
                                "metric": route.metric(),
                                "rtt": route.rtt(),
                            })
                        })
                        .collect();
                    serde_json::json!({
                        "ip": ip.to_string(),
                        "routes": routes_json,
                    })
                })
                .collect();

            Ok(serde_json::to_string(&json_data)?)
        })();

        match result {
            Ok(json_str) => env
                .new_string(json_str)
                .unwrap_or_else(|_| JObject::null().into())
                .into_raw(),
            Err(e) => {
                let _ = env.throw(format!("Failed to get route table: {:?}", e));
                JObject::null().into_raw()
            }
        }
    })
}

/// 检查目标IP是否直连
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_vnt_VntApi_nativeIsDirect<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    api_handle: jlong,
    ip: JString<'local>,
) -> jboolean {
    jni_guard!(env, 0, {
        let result: anyhow::Result<bool> = (|| {
            let global_state = GLOBAL_STATE.lock();
            let state = global_state.as_ref().context("VNT not initialized")?;

            let api = state
                .vnt_apis
                .get(&api_handle)
                .context("Invalid API handle")?;

            let ip_str: String = env.get_string(&ip)?.into();
            let ip_addr: Ipv4Addr = ip_str.parse().context("Invalid IP address")?;

            Ok(api.is_direct(&ip_addr))
        })();

        match result {
            Ok(is_direct) => {
                if is_direct {
                    1
                } else {
                    0
                }
            }
            Err(e) => {
                let _ = env.throw(format!("Failed to check direct: {:?}", e));
                0
            }
        }
    })
}

/// 获取对端NAT信息
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_vnt_VntApi_nativeGetPeerNatInfo<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    api_handle: jlong,
    ip: JString<'local>,
) -> jstring {
    jni_guard!(env, std::ptr::null_mut(), {
        let result: anyhow::Result<String> = (|| {
            let global_state = GLOBAL_STATE.lock();
            let state = global_state.as_ref().context("VNT not initialized")?;

            let api = state
                .vnt_apis
                .get(&api_handle)
                .context("Invalid API handle")?;

            let ip_str: String = env.get_string(&ip)?.into();
            let ip_addr: Ipv4Addr = ip_str.parse().context("Invalid IP address")?;

            if let Some(nat_info) = api.peer_nat_info(&ip_addr) {
                let json = serde_json::json!({
                    "nat_type": format!("{:?}", nat_info.nat_type),
                    "public_ips": nat_info.public_ips.iter().map(|ip| ip.to_string()).collect::<Vec<_>>(),
                    "ipv6": nat_info.ipv6.map(|ip| ip.to_string()),
                });
                Ok(json.to_string())
            } else {
                Ok("null".to_string())
            }
        })();

        match result {
            Ok(json_str) => env
                .new_string(json_str)
                .unwrap_or_else(|_| JObject::null().into())
                .into_raw(),
            Err(e) => {
                let _ = env.throw(format!("Failed to get peer NAT info: {:?}", e));
                JObject::null().into_raw()
            }
        }
    })
}

/// 获取丢包信息
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_vnt_VntApi_nativeGetPacketLoss<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    api_handle: jlong,
    ip: JString<'local>,
) -> jstring {
    jni_guard!(env, std::ptr::null_mut(), {
        let result: anyhow::Result<String> = (|| {
            let global_state = GLOBAL_STATE.lock();
            let state = global_state.as_ref().context("VNT not initialized")?;

            let api = state
                .vnt_apis
                .get(&api_handle)
                .context("Invalid API handle")?;

            let ip_str: String = env.get_string(&ip)?.into();
            let ip_addr: Ipv4Addr = ip_str.parse().context("Invalid IP address")?;

            if let Some(loss_info) = api.packet_loss_info(&ip_addr) {
                let json = serde_json::json!({
                    "ip": loss_info.ip.to_string(),
                    "sent": loss_info.sent,
                    "received": loss_info.received,
                    "loss_rate": loss_info.loss_rate,
                });
                Ok(json.to_string())
            } else {
                Ok("null".to_string())
            }
        })();

        match result {
            Ok(json_str) => env
                .new_string(json_str)
                .unwrap_or_else(|_| JObject::null().into())
                .into_raw(),
            Err(e) => {
                let _ = env.throw(format!("Failed to get packet loss: {:?}", e));
                JObject::null().into_raw()
            }
        }
    })
}

/// 获取流量信息
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_vnt_VntApi_nativeGetTrafficInfo<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    api_handle: jlong,
    ip: JString<'local>,
) -> jstring {
    jni_guard!(env, std::ptr::null_mut(), {
        let result: anyhow::Result<String> = (|| {
            let global_state = GLOBAL_STATE.lock();
            let state = global_state.as_ref().context("VNT not initialized")?;

            let api = state
                .vnt_apis
                .get(&api_handle)
                .context("Invalid API handle")?;

            let ip_str: String = env.get_string(&ip)?.into();
            let ip_addr: Ipv4Addr = ip_str.parse().context("Invalid IP address")?;

            if let Some(traffic_info) = api.traffic_info(&ip_addr) {
                let json = serde_json::json!({
                    "ip": traffic_info.ip.to_string(),
                    "tx_bytes": traffic_info.tx_bytes,
                    "rx_bytes": traffic_info.rx_bytes,
                });
                Ok(json.to_string())
            } else {
                Ok("null".to_string())
            }
        })();

        match result {
            Ok(json_str) => env
                .new_string(json_str)
                .unwrap_or_else(|_| JObject::null().into())
                .into_raw(),
            Err(e) => {
                let _ = env.throw(format!("Failed to get traffic info: {:?}", e));
                JObject::null().into_raw()
            }
        }
    })
}

// ==================== 辅助函数 ====================

/// 从JSON字符串解析配置。
fn parse_config_from_json(json_str: &str) -> anyhow::Result<Config> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ConfigJson {
        #[serde(default)]
        peer_address: Vec<String>,
        #[serde(default)]
        turn: Vec<String>,
        #[serde(default)]
        punch_model: Vec<String>,
        #[serde(default)]
        network_name: String,
        #[serde(default)]
        root_pub: Option<String>,
        #[serde(default)]
        network_psk: Option<String>,
        #[serde(default)]
        root_key_file: Option<std::path::PathBuf>,
        #[serde(default)]
        invite: Option<String>,
        #[serde(default)]
        identity_file: Option<std::path::PathBuf>,
        #[serde(default)]
        governance_dir: Option<std::path::PathBuf>,
        #[serde(default)]
        device_id: Option<String>,
        #[serde(default)]
        device_name: Option<String>,
        #[serde(default)]
        tun_name: Option<String>,
        #[serde(default)]
        outbound_interface: Option<String>,
        #[serde(default)]
        ip: Option<VirtualIp>,
        #[serde(default)]
        ula_prefix: Option<ipnet::Ipv6Net>,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        offer_capabilities: Option<Vec<String>>,
        #[serde(default)]
        accept_capabilities: Option<Vec<String>>,
        #[serde(default)]
        auto_conflict_nat: Option<bool>,
        #[serde(default)]
        private_dns_suffixes: Vec<String>,
        #[serde(default)]
        lan_hosts: std::collections::HashMap<String, std::net::Ipv4Addr>,
        #[serde(default)]
        no_punch: bool,
        #[serde(default)]
        no_broadcast: bool,
        #[serde(default)]
        compress: bool,
        #[serde(default)]
        rtx: bool,
        #[serde(default)]
        fec: bool,
        #[serde(default)]
        input: Vec<NetInput>,
        #[serde(default)]
        subnet_mapping: Vec<SubnetMapping>,
        #[serde(default)]
        output: Vec<ipnet::Ipv4Net>,
        #[serde(default)]
        auto_sync_subnet: bool,
        #[serde(default)]
        no_nat: bool,
        #[serde(default, deserialize_with = "deserialize_device_mode")]
        device_mode: DeviceMode,
        #[serde(default)]
        mtu: Option<u16>,
        #[serde(default)]
        dns: Vec<String>,
        #[serde(default)]
        port_mapping: Vec<String>,
        #[serde(default)]
        allow_mapping: bool,
        #[serde(default)]
        udp_stun: Vec<String>,
        #[serde(default)]
        tcp_stun: Vec<String>,
        #[serde(default)]
        tunnel_addr: Vec<SocketAddr>,
        #[serde(default)]
        event_script: Option<String>,
    }

    let cfg: ConfigJson = serde_json::from_str(json_str)?;

    let root_pub = cfg
        .root_pub
        .as_deref()
        .map(vnt_core::identity::NetworkId::from_hex_or_b64)
        .transpose()?;
    let network_psk = cfg
        .network_psk
        .as_deref()
        .map(vnt_core::identity::decode_psk)
        .transpose()?;
    let offer_capabilities = match &cfg.offer_capabilities {
        Some(list) => {
            vnt_core::capabilities::CapabilitySet::from_name_list(list.iter().map(String::as_str))?
        }
        None => vnt_core::capabilities::CapabilitySet::DEFAULT_OFFER,
    };
    let accept_capabilities = match &cfg.accept_capabilities {
        Some(list) => {
            vnt_core::capabilities::CapabilitySet::from_name_list(list.iter().map(String::as_str))?
        }
        None => vnt_core::capabilities::CapabilitySet::DEFAULT_TRUST,
    };

    let peer_address: Vec<PeerAddress> = cfg
        .peer_address
        .iter()
        .map(|value| {
            value
                .parse()
                .map_err(|error| anyhow::anyhow!("invalid peer address '{}': {}", value, error))
        })
        .collect::<anyhow::Result<_>>()?;

    let turn: Vec<TurnRule> = cfg
        .turn
        .iter()
        .map(|value| {
            value
                .parse()
                .map_err(|error| anyhow::anyhow!("invalid turn rule '{}': {}", value, error))
        })
        .collect::<anyhow::Result<_>>()?;

    let punch_model: Vec<PunchRule> = cfg
        .punch_model
        .iter()
        .map(|value| {
            value
                .parse()
                .map_err(|error| anyhow::anyhow!("invalid punch_model rule '{}': {}", value, error))
        })
        .collect::<anyhow::Result<_>>()?;

    let port_mapping: Vec<PortMapping> = cfg
        .port_mapping
        .iter()
        .map(|s| {
            s.parse()
                .map_err(|e| anyhow::anyhow!("invalid port_mapping '{}': {}", s, e))
        })
        .collect::<anyhow::Result<_>>()?;

    let device_id = match cfg.device_id {
        Some(id) => id,
        None => vnt_core::utils::device_id::get_device_id()
            .map_err(|e| anyhow::anyhow!("failed to get device_id: {}", e))?,
    };

    let device_name = cfg.device_name.unwrap_or_else(|| {
        hostname::get()
            .ok()
            .and_then(|v| v.into_string().ok())
            .unwrap_or_default()
    });

    let mut udp_stun = cfg.udp_stun;
    for x in udp_stun.iter_mut() {
        if !x.contains(':') {
            x.push_str(":3478");
        }
    }

    let mut tcp_stun = cfg.tcp_stun;
    for x in tcp_stun.iter_mut() {
        if !x.contains(':') {
            x.push_str(":3478");
        }
    }

    // 隧道 DNS：解析并校验为合法 IPv4，保持主备顺序；非法地址直接报错。
    let mut dns = Vec::with_capacity(cfg.dns.len());
    for raw in &cfg.dns {
        let value = raw.trim();
        if value.is_empty() {
            continue;
        }
        dns.push(
            value
                .parse::<std::net::Ipv4Addr>()
                .map_err(|error| anyhow::anyhow!("invalid DNS address '{}': {}", value, error))?,
        );
    }

    let mut config = Config {
        peer_address,
        turn,
        punch_model,
        network_name: cfg.network_name,
        root_pub,
        network_psk,
        root_key_file: cfg.root_key_file,
        invite: cfg.invite,
        identity_file: cfg.identity_file,
        governance_dir: cfg.governance_dir,
        ip: cfg.ip,
        ula_prefix: cfg.ula_prefix,
        offer_capabilities,
        accept_capabilities,
        auto_conflict_nat: cfg.auto_conflict_nat.unwrap_or(true),
        private_dns_suffixes: cfg.private_dns_suffixes,
        lan_hosts: cfg.lan_hosts,
        no_punch: cfg.no_punch,
        no_broadcast: cfg.no_broadcast,
        rtx: cfg.rtx,
        compress: cfg.compress,
        device_id,
        device_name,
        tun_name: cfg.tun_name,
        outbound_interface: cfg.outbound_interface,
        password: cfg.password,
        input: cfg.input,
        subnet_mapping: cfg.subnet_mapping,
        output: cfg.output,
        auto_sync_subnet: cfg.auto_sync_subnet,
        no_nat: cfg.no_nat,
        device_mode: cfg.device_mode,
        mtu: cfg.mtu,
        dns,
        port_mapping,
        allow_port_mapping: cfg.allow_mapping,
        udp_stun,
        tcp_stun,
        fec: cfg.fec,
        tunnel_addr: cfg.tunnel_addr,
        event_script: cfg.event_script,
    };
    config.normalize()?;
    Ok(config)
}

fn deserialize_device_mode<'de, D>(deserializer: D) -> Result<DeviceMode, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = <String as serde::Deserialize>::deserialize(deserializer)?;
    #[cfg(target_os = "android")]
    {
        // Android VPN supports only a TUN or no-device runtime.  Treat every
        // legacy/desktop-specific value (including tap) as TUN instead of
        // rejecting an otherwise valid profile.
        Ok(if value.trim().eq_ignore_ascii_case("no") {
            DeviceMode::No
        } else {
            DeviceMode::Tun
        })
    }
    #[cfg(not(target_os = "android"))]
    {
        value.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn rejected_tun_requests_close_the_transferred_descriptor() {
        use std::io::Read;
        use std::os::fd::IntoRawFd;
        use std::os::unix::net::UnixStream;

        let (mut peer, tun) = UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        // SAFETY: The test transfers its only ownership of this descriptor.
        let tun_fd = unsafe { take_tun_fd(tun.into_raw_fd()) };
        assert!(start_tun(-1, tun_fd).is_err());
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);

        let (mut peer, tun) = UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        // SAFETY: The test transfers its only ownership of this descriptor.
        let tun_fd = unsafe { take_tun_fd(tun.into_raw_fd()) };
        assert!(apply_pending_change(-1, tun_fd).is_err());
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    }

    #[test]
    fn destroy_allows_reinitialization_while_create_is_in_flight() {
        use std::sync::mpsc;

        *GLOBAL_STATE.lock() = Some(GlobalState::new().unwrap());
        let (loading, started) = mpsc::channel();
        let (resume, paused) = mpsc::channel();
        let stale_creation = std::thread::spawn(move || {
            create_network(|| {
                loading.send(()).unwrap();
                paused.recv_timeout(Duration::from_secs(10)).unwrap();
                anyhow::bail!("invalid config");
            })
        });
        started.recv_timeout(Duration::from_secs(5)).unwrap();
        let stale_id = (NEXT_NETWORK_ID.load(Ordering::Relaxed) - 1).to_string();

        let (destroyed, finished) = mpsc::channel();
        std::thread::spawn(move || {
            destroy();
            let _ = destroyed.send(());
        });
        finished
            .recv_timeout(Duration::from_secs(5))
            .expect("destroy must return without blocking");

        let replacement = GlobalState::new().unwrap();
        let replacement_log = replacement.logs.instance(&stale_id);
        *GLOBAL_STATE.lock() = Some(replacement);
        resume.send(()).unwrap();
        assert_eq!(
            stale_creation.join().unwrap().unwrap_err().to_string(),
            "invalid config"
        );

        let replacement = GLOBAL_STATE.lock().take().unwrap();
        assert!(replacement.managers.is_empty());
        assert!(Arc::ptr_eq(
            &replacement.logs.get(&stale_id).unwrap(),
            &replacement_log
        ));
    }

    #[test]
    fn catch_jni_panic_returns_value_unchanged() {
        let result = catch_jni_panic(|| 42);
        assert_eq!(result, Ok(42));
    }

    #[test]
    fn catch_jni_panic_captures_str_message() {
        let result: Result<(), String> = catch_jni_panic(|| panic!("boom"));
        let err = result.unwrap_err();
        assert!(err.contains("boom"), "unexpected message: {}", err);
    }

    #[test]
    fn catch_jni_panic_captures_string_message() {
        let result: Result<(), String> = catch_jni_panic(|| panic!("{}", "kaboom"));
        assert_eq!(result.unwrap_err(), "kaboom");
    }

    fn sample_invite() -> String {
        vnt_core::identity::NetworkRootFile::generate("test", None)
            .unwrap()
            .to_invite(Vec::new())
            .unwrap()
            .to_uri()
            .unwrap()
    }

    #[test]
    fn rejects_legacy_network_code_field() {
        assert!(parse_config_from_json(r#"{"network_code":"test"}"#).is_err());
    }

    #[test]
    fn parses_peer_addresses_from_json() {
        let inv = sample_invite();
        let config = parse_config_from_json(&format!(
            r#"{{
                "invite":"{inv}",
                "ip":"10.26.0.2/24",
                "peer_address":["127.0.0.1:30001","udp://127.0.0.1:30002","dynamic://peers.example.com"]
            }}"#,
        ))
        .unwrap();
        assert_eq!(config.peer_address.len(), 3);
        assert_eq!(config.peer_address[0].to_string(), "127.0.0.1:30001");
        assert_eq!(config.peer_address[1].to_string(), "udp://127.0.0.1:30002");
        assert_eq!(
            config.peer_address[2].to_string(),
            "dynamic://peers.example.com"
        );
        assert!(!config.no_broadcast);
    }

    #[test]
    fn parses_cidr_and_plain_ip_default() {
        let inv = sample_invite();
        let config = parse_config_from_json(&format!(
            r#"{{
                "invite":"{inv}",
                "ip":"10.26.0.2/20"
            }}"#,
        ))
        .unwrap();
        assert_eq!(config.ip.unwrap().to_string(), "10.26.0.2/20");
        assert!(config.check().is_ok());

        let config = parse_config_from_json(&format!(
            r#"{{
                "invite":"{inv}",
                "ip":"10.26.0.2"
            }}"#,
        ))
        .unwrap();
        assert_eq!(config.ip.unwrap().to_string(), "10.26.0.2/24");
    }

    #[test]
    fn rejects_json_without_identity_or_ip() {
        let config = parse_config_from_json(r#"{"network_name":"test"}"#).unwrap();
        assert!(config.check().is_err());
    }

    #[test]
    fn parses_tunnel_addresses_from_json() {
        let inv = sample_invite();
        let mut config = parse_config_from_json(&format!(
            r#"{{
                "invite":"{inv}",
                "ip":"10.26.0.2/24",
                "tunnel_addr":["192.168.1.10:29873","[2001:db8::10]:29873"]
            }}"#,
        ))
        .unwrap();
        assert_eq!(config.tunnel_addr.len(), 2);
        config.normalize().unwrap();
    }

    #[test]
    fn parses_broadcast_switch_from_json() {
        let inv = sample_invite();
        let config = parse_config_from_json(&format!(
            r#"{{
                "invite":"{inv}",
                "ip":"10.26.0.2/24",
                "no_broadcast":true
            }}"#,
        ))
        .unwrap();
        assert!(config.no_broadcast);
    }

    #[test]
    fn parses_turn_rules_from_json() {
        let inv = sample_invite();
        let config = parse_config_from_json(&format!(
            r#"{{
                "invite":"{inv}",
                "ip":"10.26.0.2/24",
                "turn":["10.26.0.0/16,10.26.0.2","10.26.1.9,10.26.0.3"]
            }}"#,
        ))
        .unwrap();
        assert_eq!(config.turn.len(), 2);
        assert_eq!(config.turn[0].to_string(), "10.26.0.0/16,10.26.0.2");
        assert_eq!(config.turn[1].to_string(), "10.26.1.9,10.26.0.3");
    }

    #[test]
    fn parses_punch_model_rules_from_json() {
        let inv = sample_invite();
        let config = parse_config_from_json(&format!(
            r#"{{
                "invite":"{inv}",
                "ip":"10.26.0.2/24",
                "punch_model":["10.26.0.2,IPv4Udp","10.26.1.0/24,IPv4Tcp,IPv6Udp"]
            }}"#,
        ))
        .unwrap();
        assert_eq!(config.punch_model.len(), 2);
        assert_eq!(config.punch_model[0].to_string(), "10.26.0.2,IPv4Udp");
        assert_eq!(
            config.punch_model[1].to_string(),
            "10.26.1.0/24,IPv4Tcp,IPv6Udp"
        );
    }

    #[test]
    fn parses_exit_subnet_mapping_from_json() {
        let inv = sample_invite();
        let mut config = parse_config_from_json(&format!(
            r#"{{
                "invite":"{inv}",
                "ip":"10.26.0.2/24",
                "output":["192.168.1.0/24"],
                "subnet_mapping":["192.168.2.2/32,192.168.1.3/32"],
                "auto_sync_subnet":true
            }}"#,
        ))
        .unwrap();
        assert_eq!(
            config.subnet_mapping[0].to_string(),
            "192.168.2.2/32,192.168.1.3/32"
        );
        assert!(config.auto_sync_subnet);
        config.normalize().unwrap();
    }

    #[test]
    fn parses_stage2_capabilities_and_dns_options() {
        let inv = sample_invite();
        let config = parse_config_from_json(&format!(
            r#"{{
                "invite":"{inv}",
                "offer_capabilities":["l3_mesh","remote_dns"],
                "accept_capabilities":["all"],
                "auto_conflict_nat":false,
                "private_dns_suffixes":["home.lan"]
            }}"#,
        ))
        .unwrap();
        assert_eq!(
            config.offer_capabilities,
            vnt_core::capabilities::CapabilitySet::L3_MESH
                .union(vnt_core::capabilities::CapabilitySet::REMOTE_DNS)
        );
        assert!(!config.auto_conflict_nat);
        assert_eq!(config.private_dns_suffixes, vec!["home.lan"]);
    }
}
