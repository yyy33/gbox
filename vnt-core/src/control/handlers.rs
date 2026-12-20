use std::sync::Arc;

use serde_json::{Value, json};

use crate::control::rollback::ControlRollbackManager;
use crate::control::{ControlConfigBridge, ControlResponse};
use crate::core::kernel_hub::KernelHub;
use crate::identity::NodePublicId;

pub struct ControlServerState {
    pub hub: Arc<KernelHub>,
    pub rollback: Arc<ControlRollbackManager>,
    pub bridge: Option<Arc<dyn ControlConfigBridge>>,
    pub caller: NodePublicId,
}

pub struct HandleOutcome {
    pub response: ControlResponse,
    pub rebind_listeners: bool,
}

impl HandleOutcome {
    fn ok(data: Value) -> Self {
        Self {
            response: ControlResponse::ok(data),
            rebind_listeners: false,
        }
    }

    fn ok_rebind(data: Value) -> Self {
        Self {
            response: ControlResponse::ok(data),
            rebind_listeners: true,
        }
    }

    fn err(status: u16, msg: impl Into<String>) -> Self {
        Self {
            response: ControlResponse::err(status, msg),
            rebind_listeners: false,
        }
    }
}

fn require_str<'a>(params: &'a Value, key: &str) -> Result<&'a str, HandleOutcome> {
    params
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| HandleOutcome::err(400, format!("缺少 {key} 参数")))
}

fn err_400(e: anyhow::Error) -> HandleOutcome {
    HandleOutcome::err(400, format!("{e:#}"))
}

#[inline(never)]
fn handle_sync_request(
    state: &ControlServerState,
    method: &str,
    params: &Value,
) -> Option<HandleOutcome> {
    let out = match method {
        "daemon.conn" => {
            let limit = params.get("limit").and_then(Value::as_u64).unwrap_or(64) as usize;
            HandleOutcome::ok(json!({ "connections": state.hub.recent_connections(limit) }))
        }
        "daemon.log" => {
            let limit = params.get("limit").and_then(Value::as_u64).unwrap_or(50) as usize;
            HandleOutcome::ok(json!({ "logs": state.hub.recent_logs(limit) }))
        }
        "control.resolve_target" => match require_str(params, "target") {
            Ok(target) => match state.hub.resolve_node_control_ip(target) {
                Ok(ip) => HandleOutcome::ok(json!({ "ip": ip.to_string() })),
                Err(e) => HandleOutcome::err(404, format!("{e:#}")),
            },
            Err(e) => e,
        },
        "governance.reload" => {
            state.hub.notify_governance_reload();
            HandleOutcome::ok(json!({ "reloaded": true }))
        }
        "node.list" => HandleOutcome::ok(json!({ "nodes": state.hub.list_nodes_json() })),
        "group.list" => HandleOutcome::ok(json!({ "groups": state.hub.list_groups_json() })),
        "group.select" => match (require_str(params, "group"), require_str(params, "member")) {
            (Ok(group), Ok(member)) => match state.hub.select_group_member(group, member) {
                Ok(()) => HandleOutcome::ok(json!({ "group": group, "selected": member })),
                Err(e) => err_400(e),
            },
            (Err(e), _) | (_, Err(e)) => e,
        },
        "rule.list" | "rule.test" => return None,
        "dns.flush" => {
            state.hub.flush_dns();
            HandleOutcome::ok(json!({ "flushed": true }))
        }
        "daemon.capabilities" => HandleOutcome::ok(state.hub.compiled_capabilities_json()),
        _ => return None,
    };
    Some(out)
}

#[inline(never)]
async fn handle_config_rpc(
    state: &ControlServerState,
    method: &str,
    params: &Value,
) -> HandleOutcome {
    match method {
        "config.pull" => {
            let Some(ref bridge) = state.bridge else {
                return HandleOutcome::err(501, "当前宿主未注册 ConfigBridge，不支持 config.pull");
            };
            match bridge.read_disk_toml() {
                Ok(raw) => HandleOutcome::ok(json!({
                    "toml": raw,
                    "path": bridge.config_path_display(),
                })),
                Err(e) => err_400(e),
            }
        }
        "config.push" => {
            let Some(ref bridge) = state.bridge else {
                return HandleOutcome::err(501, "当前宿主未注册 ConfigBridge，不支持 config.push");
            };
            let toml_str = match require_str(params, "toml") {
                Ok(s) => s,
                Err(e) => return e,
            };
            match state
                .rollback
                .push_deferred(&state.hub, bridge, toml_str.to_string())
                .await
            {
                Ok(timeout_sec) => HandleOutcome::ok_rebind(json!({
                    "status": "pending_confirm",
                    "rollback_timeout_sec": timeout_sec,
                    "caller": state.caller.to_b64(),
                    "note": "请在倒计时内执行 gbox config confirm 永久落盘，否则将自动回滚",
                })),
                Err(e) => err_400(e),
            }
        }
        "config.confirm" => {
            let Some(ref bridge) = state.bridge else {
                return HandleOutcome::err(501, "当前宿主未注册 ConfigBridge");
            };
            match state.rollback.confirm(bridge).await {
                Ok(()) => HandleOutcome::ok(json!({
                    "status": "confirmed",
                    "note": "配置已通过两阶段验证并原子落盘",
                })),
                Err(e) => err_400(e),
            }
        }
        "config.rollback" => match state.rollback.rollback_deferred(&state.hub).await {
            Ok(()) => HandleOutcome::ok_rebind(json!({
                "status": "rolled_back",
                "note": "已立即回滚至上一份正常配置并取消倒计时",
            })),
            Err(e) => err_400(e),
        },
        _ => HandleOutcome::err(404, format!("未知控制面方法: {method}")),
    }
}

#[inline(never)]
async fn handle_net_rpc(state: &ControlServerState, method: &str, params: &Value) -> HandleOutcome {
    match method {
        "net.list" => HandleOutcome::ok(json!({ "networks": state.hub.list_networks().await })),
        "net.up" => match require_str(params, "name") {
            Ok(name) => match state.hub.up_network(name).await {
                Ok(info) => HandleOutcome::ok_rebind(info),
                Err(e) => err_400(e),
            },
            Err(e) => e,
        },
        "net.down" => match require_str(params, "name") {
            Ok(name) => match state.hub.down_network(name).await {
                Ok(info) => HandleOutcome::ok_rebind(info),
                Err(e) => err_400(e),
            },
            Err(e) => e,
        },
        "net.peers" => match require_str(params, "name") {
            Ok(name) => match state.hub.peers_of(name).await {
                Ok(peers) => HandleOutcome::ok(json!({ "network": name, "peers": peers })),
                Err(e) => HandleOutcome::err(404, format!("{e:#}")),
            },
            Err(e) => e,
        },
        "net.invite" => match require_str(params, "name") {
            Ok(name) => match state
                .hub
                .create_network_invite(name, state.bridge.as_deref())
                .await
            {
                Ok(uri) => HandleOutcome::ok(json!({ "network": name, "invite": uri })),
                Err(e) => err_400(e),
            },
            Err(e) => e,
        },
        _ => HandleOutcome::err(404, format!("未知控制面方法: {method}")),
    }
}

#[inline(never)]
async fn handle_proxy_async_rpc(
    state: &ControlServerState,
    method: &str,
    params: &Value,
) -> HandleOutcome {
    match method {
        "node.test" => {
            let name = params.get("name").and_then(Value::as_str);
            let url = params
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or("http://www.gstatic.com/generate_204");
            match state.hub.test_nodes_json(name, url).await {
                Ok(results) => HandleOutcome::ok(json!({ "results": results })),
                Err(e) => err_400(e),
            }
        }
        "sub.update" => {
            let name = params.get("name").and_then(Value::as_str);
            match state.hub.update_subscriptions_json(name).await {
                Ok(results) => HandleOutcome::ok(json!({ "results": results })),
                Err(e) => err_400(e),
            }
        }
        "rule.update" => {
            let name = params.get("name").and_then(Value::as_str);
            match state.hub.update_rule_providers_json(name).await {
                Ok(results) => HandleOutcome::ok(json!({ "results": results })),
                Err(e) => err_400(e),
            }
        }
        "dns.status" => HandleOutcome::ok(state.hub.dns_status_json().await),
        "dns.resolve" => match require_str(params, "domain") {
            Ok(domain) => {
                let qtype = params.get("qtype").and_then(Value::as_str).unwrap_or("A");
                match state.hub.resolve_dns_json(domain, qtype).await {
                    Ok(res) => HandleOutcome::ok(res),
                    Err(e) => err_400(e),
                }
            }
            Err(e) => e,
        },
        "rule.list" => {
            if let Some(prof) = params
                .get("profile")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let Some(ref bridge) = state.bridge else {
                    return HandleOutcome::err(
                        501,
                        "当前宿主未注册 ConfigBridge，不支持按 --profile 查询规则",
                    );
                };
                let cfg = match bridge
                    .read_disk_toml()
                    .and_then(|raw| {
                        bridge.apply_profile_mutation(&raw, "use", &json!({ "name": prof }))
                    })
                    .and_then(|(tmp_raw, _)| bridge.validate_toml(&tmp_raw))
                {
                    Ok(c) => c,
                    Err(e) => return err_400(e),
                };
                let engine = state.hub.temporary_rule_engine_for(&cfg.proxy);
                return HandleOutcome::ok(state.hub.list_rules_json_for(&engine, Some(prof)));
            }
            HandleOutcome::ok(state.hub.list_rules_json().await)
        }
        "rule.test" => {
            let dest = match require_str(params, "host_or_ip") {
                Ok(s) => s,
                Err(e) => return e,
            };
            let port = params.get("port").and_then(Value::as_u64).unwrap_or(443) as u16;
            let uid = match params.get("uid") {
                None | Some(Value::Null) => None,
                Some(v) => match v.as_u64().and_then(|n| u32::try_from(n).ok()) {
                    Some(u) => Some(u),
                    None => return HandleOutcome::err(400, "参数 'uid' 必须为非负 u32 整数"),
                },
            };
            if let Some(prof) = params
                .get("profile")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let Some(ref bridge) = state.bridge else {
                    return HandleOutcome::err(
                        501,
                        "当前宿主未注册 ConfigBridge，不支持按 --profile 演练规则",
                    );
                };
                let cfg = match bridge
                    .read_disk_toml()
                    .and_then(|raw| {
                        bridge.apply_profile_mutation(&raw, "use", &json!({ "name": prof }))
                    })
                    .and_then(|(tmp_raw, _)| bridge.validate_toml(&tmp_raw))
                {
                    Ok(c) => c,
                    Err(e) => return err_400(e),
                };
                let engine = state.hub.temporary_rule_engine_for(&cfg.proxy);
                return HandleOutcome::ok(state.hub.evaluate_rule_for(
                    &engine,
                    dest,
                    port,
                    uid,
                    Some(prof),
                ));
            }
            HandleOutcome::ok(state.hub.evaluate_rule(dest, port, uid).await)
        }
        "profile.list" => {
            if let Some(ref bridge) = state.bridge {
                match bridge
                    .read_disk_toml()
                    .and_then(|raw| bridge.list_profiles_from_toml(&raw))
                {
                    Ok(val) => return HandleOutcome::ok(val),
                    Err(e) => return err_400(e),
                }
            }
            HandleOutcome::ok(state.hub.list_profiles_json().await)
        }
        "profile.use" | "profile.add" | "profile.remove" | "profile.reset" => {
            let op = method.strip_prefix("profile.").unwrap_or("");
            let Some(ref bridge) = state.bridge else {
                return HandleOutcome::err(
                    501,
                    format!("当前宿主未注册 ConfigBridge，不支持远程 {method}"),
                );
            };
            let (updated_raw, resp) = match bridge
                .read_disk_toml()
                .and_then(|raw| bridge.apply_profile_mutation(&raw, op, params))
            {
                Ok(v) => v,
                Err(e) => return err_400(e),
            };
            let new_cfg = match bridge.validate_toml(&updated_raw) {
                Ok(c) => c,
                Err(e) => return err_400(e),
            };
            if let Err(e) = state.hub.apply_runtime_config(new_cfg, false).await {
                return err_400(e);
            }
            if let Err(e) = bridge.commit_toml_atomic(&updated_raw) {
                return HandleOutcome::err(500, format!("{e:#}"));
            }
            HandleOutcome::ok(resp)
        }
        _ => HandleOutcome::err(404, format!("未知控制面方法: {method}")),
    }
}

pub async fn handle_request(
    state: ControlServerState,
    method: &str,
    params: Value,
) -> HandleOutcome {
    if let Some(out) = handle_sync_request(&state, method, &params) {
        return out;
    }
    if method == "daemon.status" {
        return HandleOutcome::ok(state.hub.daemon_status(&state.rollback).await);
    }
    if method.starts_with("config.") {
        return handle_config_rpc(&state, method, &params).await;
    }
    if method.starts_with("net.") {
        return handle_net_rpc(&state, method, &params).await;
    }
    handle_proxy_async_rpc(&state, method, &params).await
}
