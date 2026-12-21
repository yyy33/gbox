use std::net::{IpAddr, SocketAddr};
#[cfg(unix)]
use std::os::fd::{FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use anyhow::{Context, bail};
use ipnet::Ipv4Net;
use jni::JNIEnv;
use jni::JavaVM;
use jni::objects::{GlobalRef, JClass, JObject, JString, JValue};
use jni::sys::{jboolean, jint, jstring};
use parking_lot::Mutex;
use serde_json::{Value, json};
use tokio::runtime::Runtime;
use vnt_core::capabilities::CapabilitySet;
use vnt_core::config_toml::{
    GboxFileConfig, NetworkSection, append_network_to_file, apply_profile_mutation_to_config,
    default_template_toml, load_editable_file_config, render_toml_with_profile_mutation,
    resolve_proxy_for_profile, save_editable_file_config, validate_toml_str, write_toml_atomic,
};
use vnt_core::context::config::KernelConfig;
use vnt_core::control::handlers::{ControlServerState, handle_request};
use vnt_core::control::{ControlConfigBridge, ControlResponse, now_unix_ms};
use vnt_core::core::kernel_hub::{
    KernelHub, KernelStartOptions, build_offline_proxy_snapshot, build_rule_engine_for_config,
    evaluate_rule_json,
};
use vnt_core::governance::{
    CapabilityGrantRecord, GovernanceSnapshot, GovernanceState, RevocationRecord,
    default_governance_file_path,
};
use vnt_core::identity::{
    InvitePayload, NetworkRootFile, NodeKeypair, NodePublicId, normalize_network_name,
};
use vnt_core::log_manager::LogManager;
use vnt_core::proxy::dialer::OutboundDialer;
use vnt_core::proxy::subscription::update_subscription;
use vnt_core::rules::{refresh_rule_provider, resolve_android_rules};
use vnt_core::uid::{UidLookupQuery, UidProtocol, UidResolver};

struct JniContext {
    runtime: Arc<Runtime>,
    de_config_dir: PathBuf,
    cache_dir: PathBuf,
    callback: Arc<AndroidCallbackBridge>,
    log_manager: Arc<LogManager>,
    hub: tokio::sync::Mutex<Option<Arc<KernelHub>>>,
    op_lock: tokio::sync::Mutex<()>,
}

static JNI_CTX: OnceLock<Mutex<Option<Arc<JniContext>>>> = OnceLock::new();

fn ctx_slot() -> &'static Mutex<Option<Arc<JniContext>>> {
    JNI_CTX.get_or_init(|| Mutex::new(None))
}

fn current_ctx() -> anyhow::Result<Arc<JniContext>> {
    ctx_slot()
        .lock()
        .clone()
        .context("GboxNative not initialized; call nativeInit first")
}

struct AndroidCallbackBridge {
    jvm: JavaVM,
    callback: GlobalRef,
}

impl AndroidCallbackBridge {
    fn resolve_package_uid(&self, package_name: &str) -> Option<u32> {
        let mut env = self.jvm.attach_current_thread_as_daemon().ok()?;
        let pkg_jstr = env.new_string(package_name).ok()?;
        let ret = env
            .call_method(
                self.callback.as_obj(),
                "resolvePackageUid",
                "(Ljava/lang/String;)I",
                &[JValue::Object(&pkg_jstr)],
            )
            .ok()?
            .i()
            .ok()?;
        if ret >= 0 { Some(ret as u32) } else { None }
    }
}

impl UidResolver for AndroidCallbackBridge {
    fn resolve_uid(&self, query: UidLookupQuery) -> Option<u32> {
        let mut env = self.jvm.attach_current_thread_as_daemon().ok()?;
        let proto_code: jint = match query.protocol {
            UidProtocol::Tcp => 6,
            UidProtocol::Udp => 17,
        };
        let src_ip = env.new_string(query.src.ip().to_string()).ok()?;
        let dst_ip = env.new_string(query.dst.ip().to_string()).ok()?;
        let ret = env
            .call_method(
                self.callback.as_obj(),
                "resolveUid",
                "(ILjava/lang/String;ILjava/lang/String;I)I",
                &[
                    JValue::Int(proto_code),
                    JValue::Object(&src_ip),
                    JValue::Int(query.src.port() as jint),
                    JValue::Object(&dst_ip),
                    JValue::Int(query.dst.port() as jint),
                ],
            )
            .ok()?
            .i()
            .ok()?;
        if ret >= 0 { Some(ret as u32) } else { None }
    }
}

struct AndroidConfigBridge {
    conf_path: PathBuf,
    conf_dir: PathBuf,
    cache_dir: PathBuf,
    callback: Arc<AndroidCallbackBridge>,
}

impl AndroidConfigBridge {
    fn resolve_pkg_rules(&self, cfg: &mut KernelConfig) {
        cfg.proxy.cache_dir = Some(self.cache_dir.clone());
        cfg.proxy.rules = resolve_android_rules(&cfg.proxy.rules, &|pkg| {
            self.callback.resolve_package_uid(pkg)
        });
    }
}

impl ControlConfigBridge for AndroidConfigBridge {
    fn validate_toml(&self, raw_toml: &str) -> anyhow::Result<KernelConfig> {
        let mut resolved = validate_toml_str(raw_toml, &self.conf_path, &self.conf_dir, true)?;
        self.resolve_pkg_rules(&mut resolved.kernel_config);
        Ok(resolved.kernel_config)
    }

    fn read_disk_toml(&self) -> anyhow::Result<String> {
        std::fs::read_to_string(&self.conf_path)
            .with_context(|| format!("读取磁盘配置文件失败: {}", self.conf_path.display()))
    }

    fn commit_toml_atomic(&self, raw_toml: &str) -> anyhow::Result<()> {
        write_toml_atomic(&self.conf_path, raw_toml)
    }

    fn list_profiles_from_toml(&self, raw_toml: &str) -> anyhow::Result<Value> {
        vnt_core::config_toml::list_profiles_from_toml(raw_toml)
    }

    fn apply_profile_mutation(
        &self,
        raw_toml: &str,
        op: &str,
        params: &Value,
    ) -> anyhow::Result<(String, Value)> {
        render_toml_with_profile_mutation(raw_toml, op, params)
    }

    fn config_path_display(&self) -> String {
        self.conf_path.display().to_string()
    }
}

fn panic_message(e: Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = e.downcast_ref::<&str>() {
        s.to_string()
    } else if let Some(s) = e.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown native panic".to_string()
    }
}

fn catch_jni_panic<F, T>(f: F) -> Result<T, String>
where
    F: FnOnce() -> T,
{
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).map_err(panic_message)
}

fn to_jstring(env: &mut JNIEnv<'_>, s: &str) -> jstring {
    env.new_string(s)
        .unwrap_or_else(|_| JObject::null().into())
        .into_raw()
}

fn json_ok(data: Value) -> String {
    json!({ "ok": true, "data": data }).to_string()
}

fn json_err(err: impl std::fmt::Display) -> String {
    json!({ "ok": false, "error": format!("{err:#}") }).to_string()
}

fn wrap_json_result(env: &mut JNIEnv<'_>, res: anyhow::Result<Value>) -> jstring {
    let text = match res {
        Ok(data) => json_ok(data),
        Err(err) => json_err(err),
    };
    to_jstring(env, &text)
}

#[cfg(unix)]
unsafe fn take_owned_fd(raw: jint) -> Option<OwnedFd> {
    (raw >= 0).then(|| unsafe { OwnedFd::from_raw_fd(raw) })
}

fn extract_vpn_plan_from_toml(
    raw_toml: &str,
    conf_path: &Path,
    conf_dir: &Path,
) -> anyhow::Result<Value> {
    let resolved = validate_toml_str(raw_toml, conf_path, conf_dir, false)?;
    let kc = &resolved.kernel_config;
    let mesh_v4: Vec<ipnet::Ipv4Net> = kc
        .networks
        .iter()
        .filter_map(|n| n.ip.map(|ip| ip.network()))
        .collect();
    let mesh_v6: Vec<ipnet::Ipv6Net> = kc
        .networks
        .iter()
        .filter_map(|n| n.ula_prefix.map(|p| p.trunc()))
        .collect();
    let compiled = vnt_core::rules::route_compiler::compile_vpn_routes(
        &kc.proxy.rules,
        &mesh_v4,
        &mesh_v6,
        kc.proxy
            .dns_fakeip
            .enabled
            .then_some(kc.proxy.dns_fakeip.ipv4_cidr),
        kc.proxy
            .dns_fakeip
            .enabled
            .then_some(kc.proxy.dns_fakeip.ipv6_cidr)
            .flatten(),
    );
    let networks_enabled = kc.networks.len();
    let networks_total = networks_enabled + kc.disabled_networks.len();
    Ok(json!({
        "mtu": kc.global.mtu.unwrap_or(vnt_core::context::config::DEFAULT_MTU),
        "dns_listen": kc.global.dns_listen.map(|a| a.to_string()),
        "hijack_tun_53": kc.proxy.dns_hijack_tun_53,
        "proxy_enabled": kc.proxy.proxy_enabled,
        "has_non_direct_rules": compiled.needs_proxy_capture,
        "needs_proxy_capture": compiled.needs_proxy_capture,
        "routes_v4": compiled.routes_v4,
        "routes_v6": compiled.routes_v6,
        "fakeip_enabled": kc.proxy.dns_fakeip.enabled,
        "fakeip_v4": kc.proxy.dns_fakeip.ipv4_cidr.to_string(),
        "fakeip_v6": kc.proxy.dns_fakeip.ipv6_cidr.map(|v| v.to_string()),
        "bypass_packages": compiled.bypass_packages,
        "networks_enabled": networks_enabled,
        "networks_total": networks_total,
    }))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_gbox_android_nativebridge_GboxNative_nativeInit<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    de_config_dir: JString<'local>,
    cache_dir: JString<'local>,
    callback: JObject<'local>,
) -> jboolean {
    match catch_jni_panic(|| -> anyhow::Result<()> {
        vnt_core::ensure_rustls_crypto_provider();
        let cfg_str: String = env.get_string(&de_config_dir)?.into();
        let cache_str: String = env.get_string(&cache_dir)?.into();
        let jvm = env.get_java_vm()?;
        let callback_ref = env.new_global_ref(callback)?;

        let cfg_path = PathBuf::from(cfg_str);
        let cache_path = PathBuf::from(cache_str);
        std::fs::create_dir_all(&cfg_path)?;
        std::fs::create_dir_all(&cache_path)?;
        vnt_core::utils::device_id::set_device_id_dir(cfg_path.clone());

        let mut slot = ctx_slot().lock();
        if slot.is_some() {
            return Ok(());
        }
        let runtime = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?,
        );
        let ctx = Arc::new(JniContext {
            runtime,
            de_config_dir: cfg_path,
            cache_dir: cache_path,
            callback: Arc::new(AndroidCallbackBridge {
                jvm,
                callback: callback_ref,
            }),
            log_manager: Arc::new(LogManager::new()),
            hub: tokio::sync::Mutex::new(None),
            op_lock: tokio::sync::Mutex::new(()),
        });
        *slot = Some(ctx);
        Ok(())
    }) {
        Ok(Ok(())) => 1,
        Ok(Err(err)) => {
            log::error!("nativeInit failed: {err:#}");
            0
        }
        Err(panic_msg) => {
            log::error!("nativeInit panic: {panic_msg}");
            0
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_gbox_android_nativebridge_GboxNative_nativeDestroy(
    _env: JNIEnv,
    _class: JClass,
) {
    let _ = catch_jni_panic(|| {
        let taken = ctx_slot().lock().take();
        if let Some(ctx) = taken {
            ctx.runtime.block_on(async {
                let mut guard = ctx.hub.lock().await;
                if let Some(hub) = guard.take() {
                    hub.stop().await;
                }
            });
        }
    });
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_gbox_android_nativebridge_GboxNative_nativeStartKernel<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    toml_str: JString<'local>,
    tun_fd: jint,
) -> jstring {
    let res = catch_jni_panic(|| -> anyhow::Result<Value> {
        #[cfg(unix)]
        let owned_fd = unsafe { take_owned_fd(tun_fd) };
        let raw_toml: String = env.get_string(&toml_str)?.into();
        let ctx = current_ctx()?;
        let conf_path = ctx.de_config_dir.join("gbox.toml");
        let id_path = ctx.de_config_dir.join("node.key");
        let gov_dir = ctx.de_config_dir.join("governance");

        let bridge = Arc::new(AndroidConfigBridge {
            conf_path: conf_path.clone(),
            conf_dir: ctx.de_config_dir.clone(),
            cache_dir: ctx.cache_dir.clone(),
            callback: ctx.callback.clone(),
        });
        let kernel_cfg = bridge.validate_toml(&raw_toml)?;
        let vpn_plan = extract_vpn_plan_from_toml(&raw_toml, &conf_path, &ctx.de_config_dir)?;

        let rt = ctx.runtime.clone();
        let geometry = rt.block_on(async {
            let _op = ctx.op_lock.lock().await;
            let mut hub_guard = ctx.hub.lock().await;
            if let Some(old) = hub_guard.take() {
                old.stop().await;
            }
            let opts = KernelStartOptions {
                bridge: Some(bridge),
                uid_resolver: Some(ctx.callback.clone()),
                #[cfg(unix)]
                tun_fd: owned_fd,
                id_path_override: Some(id_path),
                gov_dir_override: Some(gov_dir),
                cache_dir_override: Some(ctx.cache_dir.clone()),
            };
            let hub =
                KernelHub::start_with_options(kernel_cfg, ctx.log_manager.clone(), opts).await?;
            let geom = hub.vpn_geometry_json().await;
            *hub_guard = Some(hub);
            anyhow::Ok(geom)
        })?;

        Ok(json!({
            "geometry": geometry,
            "vpn_plan": vpn_plan,
        }))
    });

    match res {
        Ok(inner) => wrap_json_result(&mut env, inner),
        Err(msg) => to_jstring(&mut env, &json_err(msg)),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_gbox_android_nativebridge_GboxNative_nativeRebindTunFd(
    mut env: JNIEnv,
    _class: JClass,
    tun_fd: jint,
) -> jstring {
    let res = catch_jni_panic(|| -> anyhow::Result<Value> {
        #[cfg(unix)]
        let owned_fd = unsafe { take_owned_fd(tun_fd) }
            .context("rebindTunFd requires a valid non-negative fd")?;
        let ctx = current_ctx()?;
        ctx.runtime.block_on(async {
            let hub = ctx
                .hub
                .lock()
                .await
                .clone()
                .context("KernelHub is not running")?;
            #[cfg(unix)]
            hub.rebind_tun_fd(owned_fd).await?;
            hub.reconcile_control_listeners().await;
            let geom = hub.vpn_geometry_json().await;
            anyhow::Ok(json!({ "geometry": geom }))
        })
    });
    match res {
        Ok(inner) => wrap_json_result(&mut env, inner),
        Err(msg) => to_jstring(&mut env, &json_err(msg)),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_gbox_android_nativebridge_GboxNative_nativeStopKernel(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let res = catch_jni_panic(|| -> anyhow::Result<Value> {
        let ctx = current_ctx()?;
        ctx.runtime.block_on(async {
            let _op = ctx.op_lock.lock().await;
            let mut guard = ctx.hub.lock().await;
            if let Some(hub) = guard.take() {
                hub.stop().await;
            }
            anyhow::Ok(json!({ "stopped": true }))
        })
    });
    match res {
        Ok(inner) => wrap_json_result(&mut env, inner),
        Err(msg) => to_jstring(&mut env, &json_err(msg)),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_gbox_android_nativebridge_GboxNative_nativeOnNetworkChanged(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let res = catch_jni_panic(|| -> anyhow::Result<Value> {
        let ctx = current_ctx()?;
        ctx.runtime.block_on(async {
            let hub_opt = ctx.hub.lock().await.clone();
            if let Some(hub) = hub_opt {
                hub.trigger_network_change().await;
                Ok(json!({ "refreshed": true }))
            } else {
                Ok(json!({ "refreshed": false }))
            }
        })
    });
    match res {
        Ok(inner) => wrap_json_result(&mut env, inner),
        Err(msg) => to_jstring(&mut env, &json_err(msg)),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_gbox_android_nativebridge_GboxNative_nativeLocalRpc<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    method: JString<'local>,
    params_json: JString<'local>,
) -> jstring {
    let res = catch_jni_panic(|| -> ControlResponse {
        let Ok(method_str): Result<String, _> = env.get_string(&method).map(Into::into) else {
            return ControlResponse::err(400, "invalid method string");
        };
        let Ok(params_str): Result<String, _> = env.get_string(&params_json).map(Into::into) else {
            return ControlResponse::err(400, "invalid params string");
        };
        let params: Value = if params_str.trim().is_empty() {
            Value::Null
        } else {
            match serde_json::from_str(&params_str) {
                Ok(v) => v,
                Err(e) => return ControlResponse::err(400, format!("invalid params json: {e}")),
            }
        };
        let Ok(ctx) = current_ctx() else {
            return ControlResponse::err(503, "GboxNative not initialized");
        };
        let conf_path = ctx.de_config_dir.join("gbox.toml");
        let bridge: Arc<dyn ControlConfigBridge> = Arc::new(AndroidConfigBridge {
            conf_path,
            conf_dir: ctx.de_config_dir.clone(),
            cache_dir: ctx.cache_dir.clone(),
            callback: ctx.callback.clone(),
        });

        ctx.runtime.block_on(async {
            let Some(hub) = ctx.hub.lock().await.clone() else {
                return ControlResponse::err(503, "KernelHub is not running");
            };
            let rollback = hub.control_rollback_manager().clone();
            let caller = hub.node_keypair().public_id();
            let state = ControlServerState {
                hub: hub.clone(),
                rollback: rollback.clone(),
                bridge: Some(bridge),
                caller,
            };
            let outcome = handle_request(state, &method_str, params).await;
            if outcome.rebind_listeners {
                hub.run_post_response_tasks(&rollback).await;
            }
            outcome.response
        })
    });

    let resp_json = match res {
        Ok(resp) => serde_json::to_string(&resp)
            .unwrap_or_else(|e| json_err(format!("serialize control response failed: {e}"))),
        Err(msg) => serde_json::to_string(&ControlResponse::err(500, msg)).unwrap_or_default(),
    };
    to_jstring(&mut env, &resp_json)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_gbox_android_nativebridge_GboxNative_nativeRemoteRpc<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    target: JString<'local>,
    method: JString<'local>,
    params_json: JString<'local>,
) -> jstring {
    let res = catch_jni_panic(|| -> ControlResponse {
        let Ok(target_str): Result<String, _> = env.get_string(&target).map(Into::into) else {
            return ControlResponse::err(400, "invalid target string");
        };
        let Ok(method_str): Result<String, _> = env.get_string(&method).map(Into::into) else {
            return ControlResponse::err(400, "invalid method string");
        };
        let Ok(params_str): Result<String, _> = env.get_string(&params_json).map(Into::into) else {
            return ControlResponse::err(400, "invalid params string");
        };
        let params: Value = if params_str.trim().is_empty() {
            Value::Null
        } else {
            match serde_json::from_str(&params_str) {
                Ok(v) => v,
                Err(e) => return ControlResponse::err(400, format!("invalid params json: {e}")),
            }
        };
        let Ok(ctx) = current_ctx() else {
            return ControlResponse::err(503, "GboxNative not initialized");
        };
        ctx.runtime.block_on(async {
            let Some(hub) = ctx.hub.lock().await.clone() else {
                return ControlResponse::err(503, "KernelHub is not running");
            };
            match hub
                .call_remote_control(&target_str, &method_str, params)
                .await
            {
                Ok(data) => ControlResponse::ok(data),
                Err(err) => {
                    if let Some(rpc_err) = err.downcast_ref::<vnt_core::control::ControlRpcError>()
                    {
                        ControlResponse::err(rpc_err.status, rpc_err.message.clone())
                    } else {
                        ControlResponse::err(502, format!("{err:#}"))
                    }
                }
            }
        })
    });

    let resp_json = match res {
        Ok(resp) => serde_json::to_string(&resp).unwrap_or_default(),
        Err(msg) => serde_json::to_string(&ControlResponse::err(500, msg)).unwrap_or_default(),
    };
    to_jstring(&mut env, &resp_json)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_gbox_android_nativebridge_GboxNative_nativeConfigAction<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    action_json: JString<'local>,
) -> jstring {
    let res = catch_jni_panic(|| -> anyhow::Result<Value> {
        let raw: String = env.get_string(&action_json)?.into();
        let req: Value = serde_json::from_str(&raw)?;
        let ctx = current_ctx()?;
        handle_config_action(&ctx, &req)
    });
    match res {
        Ok(inner) => wrap_json_result(&mut env, inner),
        Err(msg) => to_jstring(&mut env, &json_err(msg)),
    }
}

fn require_str_field<'a>(req: &'a Value, key: &str) -> anyhow::Result<&'a str> {
    req.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("缺少参数 '{key}'"))
}

fn sanitize_device_name(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("localhost") {
        return None;
    }
    let cleaned: String = trimmed
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .take(32)
        .collect();
    let trimmed_clean = cleaned.trim_matches('-').to_string();
    (!trimmed_clean.is_empty()).then_some(trimmed_clean)
}

fn default_toml_with_device_name(device_name: Option<&str>) -> String {
    let base = default_template_toml();
    match sanitize_device_name(device_name) {
        Some(name) => base.replacen(
            "# name = \"my-node\"                # 默认取系统 hostname",
            &format!("name = \"{name}\""),
            1,
        ),
        None => base,
    }
}

fn build_bootstrap_dialer(config: &KernelConfig) -> anyhow::Result<OutboundDialer> {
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
    OutboundDialer::new(config.global.outbound_interface.clone(), bootstrap_addrs)
}

fn load_network_root_file(
    conf_dir: &Path,
    net_name: &str,
) -> anyhow::Result<(NetworkRootFile, String)> {
    let normalized = normalize_network_name(net_name)?;
    let conf_path = conf_dir.join("gbox.toml");
    let cfg = load_editable_file_config(&conf_path)?;
    let net = cfg
        .networks
        .iter()
        .find(|n| normalize_network_name(&n.name).ok().as_deref() == Some(&normalized))
        .ok_or_else(|| anyhow::anyhow!("未找到虚拟网络 '{normalized}'"))?;
    let root_rel = net
        .root_key_file
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("网络 '{normalized}' 无本地根密钥，仅创建者可签发"))?;
    let root_path = vnt_core::utils::paths::resolve_relative_to(conf_dir, root_rel);
    let root = NetworkRootFile::load(&root_path)?;
    let peers = net.p2p.peers.clone().unwrap_or_default();
    let invite = root.to_invite(peers)?.to_uri()?;
    Ok((root, invite))
}

fn handle_config_action(ctx: &JniContext, req: &Value) -> anyhow::Result<Value> {
    let action = require_str_field(req, "action")?;
    let conf_dir = &ctx.de_config_dir;
    let conf_path = conf_dir.join("gbox.toml");
    let id_path = conf_dir.join("node.key");
    let gov_dir = conf_dir.join("governance");

    match action {
        "key_show" => {
            let kp = NodeKeypair::load_or_generate(&id_path)?;
            Ok(json!({ "node_pub": kp.public_id().to_b64() }))
        }
        "default_toml" => {
            let dev_name = req.get("device_name").and_then(Value::as_str);
            Ok(json!({ "toml": default_toml_with_device_name(dev_name) }))
        }
        "ensure_device_name" => {
            let Some(clean_name) =
                sanitize_device_name(req.get("device_name").and_then(Value::as_str))
            else {
                return Ok(json!({ "updated": false }));
            };
            if !conf_path.exists() {
                return Ok(json!({ "updated": false }));
            }
            let mut file_cfg = load_editable_file_config(&conf_path)?;
            let current = file_cfg.device.name.as_deref().map(str::trim).unwrap_or("");
            if current.is_empty() || current.eq_ignore_ascii_case("localhost") {
                file_cfg.device.name = Some(clean_name.clone());
                let rendered = toml::to_string_pretty(&file_cfg)?;
                let _ = validate_toml_str(&rendered, &conf_path, conf_dir, false)?;
                write_toml_atomic(&conf_path, &rendered)?;
                Ok(json!({ "updated": true, "device_name": clean_name }))
            } else {
                Ok(json!({ "updated": false, "device_name": current }))
            }
        }
        "proxy_snapshot" => {
            let raw = req
                .get("toml")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| {
                    std::fs::read_to_string(&conf_path).unwrap_or_else(|_| default_template_toml())
                });
            let resolved = validate_toml_str(&raw, &conf_path, conf_dir, false)?;
            let viewed_profile = req
                .get("viewed_profile")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let viewed_proxy = match viewed_profile {
                Some(vp) if Some(vp) != resolved.kernel_config.proxy.active_profile.as_deref() => {
                    let vp_cfg =
                        resolve_proxy_for_profile(&resolved.effective_file, conf_dir, vp).ok();
                    vp_cfg.map(|c| (vp.to_string(), c))
                }
                _ => None,
            };
            Ok(build_offline_proxy_snapshot(
                &resolved.kernel_config,
                &ctx.cache_dir,
                viewed_proxy.as_ref().map(|(n, c)| (n.as_str(), c)),
            ))
        }
        "sub_update" => {
            let raw =
                std::fs::read_to_string(&conf_path).unwrap_or_else(|_| default_template_toml());
            let resolved = validate_toml_str(&raw, &conf_path, conf_dir, false)?;
            let dialer = build_bootstrap_dialer(&resolved.kernel_config)?;
            let target_name = req
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let subs = resolved.kernel_config.proxy.subscriptions;
            let targets: Vec<_> = match target_name {
                Some(n) => {
                    let f: Vec<_> = subs.into_iter().filter(|s| s.name == n).collect();
                    if f.is_empty() {
                        bail!("未找到订阅源 '{n}'");
                    }
                    f
                }
                None => subs,
            };
            let results = ctx.runtime.block_on(async {
                let mut out = Vec::new();
                for sub in targets {
                    let outcome = update_subscription(&sub, &ctx.cache_dir, &dialer).await?;
                    out.push(json!({
                        "name": sub.name,
                        "format": outcome.format,
                        "nodes": outcome.nodes.len(),
                        "skipped": outcome.skipped_count,
                    }));
                }
                anyhow::Ok(out)
            })?;
            Ok(json!({ "updated": results }))
        }
        "rule_update" => {
            let raw =
                std::fs::read_to_string(&conf_path).unwrap_or_else(|_| default_template_toml());
            let resolved = validate_toml_str(&raw, &conf_path, conf_dir, false)?;
            let dialer = build_bootstrap_dialer(&resolved.kernel_config)?;
            let target_name = req
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let providers = resolved.kernel_config.proxy.rule_providers;
            let targets: Vec<_> = match target_name {
                Some(n) => {
                    let f: Vec<_> = providers.into_iter().filter(|p| p.name == n).collect();
                    if f.is_empty() {
                        bail!("未找到规则提供源 '{n}'");
                    }
                    f
                }
                None => providers,
            };
            let results = ctx.runtime.block_on(async {
                let mut out = Vec::new();
                for rp in targets {
                    let compiled = refresh_rule_provider(&rp, &ctx.cache_dir, &dialer).await?;
                    let (e, s, v4, v6) = compiled.stats();
                    out.push(json!({
                        "name": rp.name,
                        "domains_exact": e,
                        "domain_suffixes": s,
                        "v4_cidrs": v4,
                        "v6_cidrs": v6,
                    }));
                }
                anyhow::Ok(out)
            })?;
            Ok(json!({ "updated": results }))
        }
        "rule_test" => {
            let dest = require_str_field(req, "target")?;
            let port = req.get("port").and_then(Value::as_u64).unwrap_or(443) as u16;
            let uid = req
                .get("uid")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok());
            let raw =
                std::fs::read_to_string(&conf_path).unwrap_or_else(|_| default_template_toml());
            let resolved = validate_toml_str(&raw, &conf_path, conf_dir, false)?;
            let profile_name = req
                .get("profile")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| resolved.kernel_config.proxy.active_profile.clone());
            let mut proxy_cfg = match profile_name.as_deref() {
                Some(p) if Some(p) != resolved.kernel_config.proxy.active_profile.as_deref() => {
                    resolve_proxy_for_profile(&resolved.effective_file, conf_dir, p)?
                }
                _ => resolved.kernel_config.proxy,
            };
            proxy_cfg.rules = resolve_android_rules(&proxy_cfg.rules, &|pkg| {
                ctx.callback.resolve_package_uid(pkg)
            });
            let engine = build_rule_engine_for_config(&proxy_cfg, &ctx.cache_dir);
            Ok(evaluate_rule_json(
                &engine,
                dest,
                port,
                uid,
                profile_name.as_deref(),
            ))
        }
        "toml_to_json" => {
            let raw = req
                .get("toml")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| {
                    std::fs::read_to_string(&conf_path).unwrap_or_else(|_| default_template_toml())
                });
            let val: toml::Value = toml::from_str(&raw)?;
            let parsed: GboxFileConfig = val.try_into()?;
            Ok(json!({
                "toml": raw,
                "config": serde_json::to_value(parsed)?,
            }))
        }
        "json_to_toml" => {
            let cfg_val = req
                .get("config")
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("缺少 'config' 字段"))?;
            let skip_fs_check = req
                .get("skip_fs_check")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let file_cfg: GboxFileConfig = serde_json::from_value(cfg_val)?;
            let rendered = toml::to_string_pretty(&file_cfg)?;
            if !skip_fs_check {
                let _ = validate_toml_str(&rendered, &conf_path, conf_dir, false)?;
            }
            Ok(json!({ "toml": rendered }))
        }
        "extract_vpn_plan" => {
            let raw = req
                .get("toml")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| {
                    std::fs::read_to_string(&conf_path).unwrap_or_else(|_| default_template_toml())
                });
            extract_vpn_plan_from_toml(&raw, &conf_path, conf_dir)
        }
        "apply_local_toml" => {
            let raw = req
                .get("toml")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("缺少 'toml' 字段"))?;
            let bridge = AndroidConfigBridge {
                conf_path: conf_path.clone(),
                conf_dir: conf_dir.clone(),
                cache_dir: ctx.cache_dir.clone(),
                callback: ctx.callback.clone(),
            };
            let kernel_cfg = bridge.validate_toml(raw)?;
            let vpn_plan = extract_vpn_plan_from_toml(raw, &conf_path, conf_dir)?;
            ctx.runtime.block_on(async {
                if let Some(hub) = ctx.hub.lock().await.clone() {
                    hub.apply_runtime_config(kernel_cfg, false).await?;
                }
                anyhow::Ok(())
            })?;
            write_toml_atomic(&conf_path, raw)?;
            Ok(json!({ "applied": true, "vpn_plan": vpn_plan }))
        }
        "net_create" => {
            let net_name = normalize_network_name(require_str_field(req, "name")?)?;
            let ip_prefix: Option<Ipv4Net> = req
                .get("ip_prefix")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.parse())
                .transpose()?;
            let root = NetworkRootFile::generate(&net_name, ip_prefix)?;
            let root_filename = format!("{net_name}.root.json");
            let root_path = conf_dir.join(&root_filename);
            if root_path.exists() {
                bail!("网络根密钥已存在: {}", root_path.display());
            }
            root.save(&root_path)?;
            let section = NetworkSection {
                name: net_name.clone(),
                enabled: Some(true),
                root_key_file: Some(PathBuf::from(format!("./{root_filename}"))),
                ..NetworkSection::default()
            };
            if let Err(err) = append_network_to_file(&conf_path, section, Some(root.root_pub)) {
                let _ = std::fs::remove_file(&root_path);
                return Err(err);
            }
            let invite = root.to_invite(Vec::new())?.to_uri()?;
            let updated_toml = std::fs::read_to_string(&conf_path)?;
            Ok(json!({
                "network_name": net_name,
                "root_pub_b64": root.root_pub.to_b64(),
                "invite": invite,
                "toml": updated_toml,
            }))
        }
        "net_join" => {
            let uri = require_str_field(req, "uri")?;
            let payload = InvitePayload::from_uri(uri)?;
            let net_name = normalize_network_name(&payload.network_name)?;
            let section = NetworkSection {
                name: net_name.clone(),
                enabled: Some(true),
                invite: Some(uri.to_string()),
                ..NetworkSection::default()
            };
            append_network_to_file(&conf_path, section, Some(payload.root_pub))?;
            let updated_toml = std::fs::read_to_string(&conf_path)?;
            Ok(json!({
                "network_name": net_name,
                "root_pub_b64": payload.root_pub.to_b64(),
                "toml": updated_toml,
            }))
        }
        "net_invite" => {
            let net_name = require_str_field(req, "name")?;
            let (root, invite) = load_network_root_file(conf_dir, net_name)?;
            Ok(json!({
                "network_name": root.network_name,
                "invite": invite,
            }))
        }
        "net_grant" => {
            let net_name = require_str_field(req, "name")?;
            let node_pub = require_str_field(req, "node_pub")?;
            let caps_raw = require_str_field(req, "caps")?;
            let (root, _) = load_network_root_file(conf_dir, net_name)?;
            let target_pub = NodePublicId::from_hex_or_b64(node_pub)?;
            let cap_list: Vec<&str> = caps_raw
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            let cap_set = CapabilitySet::from_name_list(cap_list)?;
            let gov_path = default_governance_file_path(&gov_dir, root.root_pub);
            let gov = GovernanceState::new(root.root_pub, Some(gov_path))?;
            let seq = gov.next_grant_seq(&target_pub.0);
            let record = CapabilityGrantRecord::sign(
                &root,
                target_pub,
                cap_set,
                seq,
                now_unix_ms().max(0) as u64,
            )?;
            gov.merge_snapshot(GovernanceSnapshot {
                revocations: Vec::new(),
                grants: vec![record],
            })?;
            ctx.runtime.block_on(async {
                if let Some(hub) = ctx.hub.lock().await.clone() {
                    hub.notify_governance_reload();
                }
            });
            Ok(json!({
                "network_name": root.network_name,
                "target_node": target_pub.to_b64(),
                "granted_caps": cap_set.names(),
                "seq": seq,
            }))
        }
        "net_revoke" => {
            let net_name = require_str_field(req, "name")?;
            let node_pub = require_str_field(req, "node_pub")?;
            let reason = req
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("revoked by owner")
                .to_string();
            let (root, _) = load_network_root_file(conf_dir, net_name)?;
            let target_pub = NodePublicId::from_hex_or_b64(node_pub)?;
            let gov_path = default_governance_file_path(&gov_dir, root.root_pub);
            let gov = GovernanceState::new(root.root_pub, Some(gov_path))?;
            let seq = gov.next_revocation_seq(&target_pub.0);
            let record = RevocationRecord::sign(
                &root,
                target_pub,
                seq,
                now_unix_ms().max(0) as u64,
                reason.clone(),
            )?;
            gov.merge_snapshot(GovernanceSnapshot {
                revocations: vec![record],
                grants: Vec::new(),
            })?;
            ctx.runtime.block_on(async {
                if let Some(hub) = ctx.hub.lock().await.clone() {
                    hub.notify_governance_reload();
                }
            });
            Ok(json!({
                "network_name": root.network_name,
                "revoked_node": target_pub.to_b64(),
                "seq": seq,
                "reason": reason,
            }))
        }
        "profile_mutate" => {
            let op = require_str_field(req, "op")?;
            let params = req.get("params").cloned().unwrap_or(Value::Null);
            let mut file_cfg = load_editable_file_config(&conf_path)?;
            let resp = apply_profile_mutation_to_config(&mut file_cfg, op, &params)?;
            let rendered = toml::to_string_pretty(&file_cfg)?;
            let bridge = AndroidConfigBridge {
                conf_path: conf_path.clone(),
                conf_dir: conf_dir.clone(),
                cache_dir: ctx.cache_dir.clone(),
                callback: ctx.callback.clone(),
            };
            let kernel_cfg = bridge.validate_toml(&rendered)?;
            ctx.runtime.block_on(async {
                if let Some(hub) = ctx.hub.lock().await.clone() {
                    hub.apply_runtime_config(kernel_cfg, false).await?;
                }
                anyhow::Ok(())
            })?;
            save_editable_file_config(&conf_path, &file_cfg)?;
            Ok(resp)
        }
        other => bail!("未知 config action: {other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_vpn_plan_collects_bypass_packages_and_proxy_geometry() {
        let temp = std::env::temp_dir().join(format!(
            "gbox-jni-plan-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp).unwrap();
        let conf_path = temp.join("gbox.toml");
        let raw = r#"
active_profile = "default"

[tun]
name = "gbox0"
mtu = 1400

[dns]
listen = "127.0.0.1:53530"
hijack_tun_53 = true

[[nodes]]
name = "hk1"
type = "ss"
server = "1.2.3.4"
port = 8388
cipher = "2022-blake3-aes-128-gcm"
password = "aaaaaaaaaaaaaaaaaaaaaa=="

[[profiles]]
name = "default"
rules = [
    { type = "uid", value = "pkg:com.eg.android.AlipayGphone", action = "BYPASS" },
    { type = "uid", value = "pkg:com.unionpay", action = "BYPASS" },
    { conditions = [{ type = "uid", value = "pkg:com.android.chrome" }, { type = "domain-suffix", value = "cn" }], action = "BYPASS" },
    { type = "uid", value = "pkg:org.telegram.messenger", action = "hk1" },
    { type = "match", action = "hk1" },
]
"#;
        let plan = extract_vpn_plan_from_toml(raw, &conf_path, &temp).unwrap();
        assert_eq!(plan["mtu"], 1400);
        assert_eq!(plan["proxy_enabled"], true);
        assert_eq!(plan["has_non_direct_rules"], true);
        assert_eq!(
            plan["bypass_packages"],
            json!(["com.eg.android.AlipayGphone", "com.unionpay"])
        );
        let _ = std::fs::remove_dir_all(&temp);
    }
}
