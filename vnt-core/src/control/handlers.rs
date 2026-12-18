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

pub async fn handle_request(
    state: ControlServerState,
    method: &str,
    params: Value,
) -> HandleOutcome {
    match method {
        "daemon.status" => {
            let status = state.hub.daemon_status(&state.rollback).await;
            HandleOutcome::ok(status)
        }
        "daemon.conn" => {
            let limit = params.get("limit").and_then(Value::as_u64).unwrap_or(64) as usize;
            let conns = state.hub.recent_connections(limit);
            HandleOutcome::ok(json!({ "connections": conns }))
        }
        "daemon.log" => {
            let limit = params.get("limit").and_then(Value::as_u64).unwrap_or(50) as usize;
            let logs = state.hub.recent_logs(limit);
            HandleOutcome::ok(json!({ "logs": logs }))
        }
        "control.resolve_target" => {
            let Some(target) = params.get("target").and_then(Value::as_str) else {
                return HandleOutcome::err(400, "缺少 target 参数");
            };
            match state.hub.resolve_node_control_ip(target) {
                Ok(ip) => HandleOutcome::ok(json!({ "ip": ip.to_string() })),
                Err(e) => HandleOutcome::err(404, format!("{e:#}")),
            }
        }
        "net.list" => HandleOutcome::ok(json!({ "networks": state.hub.list_networks().await })),
        "net.up" => {
            let Some(name) = params.get("name").and_then(Value::as_str) else {
                return HandleOutcome::err(400, "缺少网络名称 name");
            };
            match state.hub.up_network(name).await {
                Ok(info) => HandleOutcome::ok_rebind(info),
                Err(e) => HandleOutcome::err(400, format!("{e:#}")),
            }
        }
        "net.down" => {
            let Some(name) = params.get("name").and_then(Value::as_str) else {
                return HandleOutcome::err(400, "缺少网络名称 name");
            };
            match state.hub.down_network(name).await {
                Ok(info) => HandleOutcome::ok_rebind(info),
                Err(e) => HandleOutcome::err(400, format!("{e:#}")),
            }
        }
        "net.peers" => {
            let Some(name) = params.get("name").and_then(Value::as_str) else {
                return HandleOutcome::err(400, "缺少网络名称 name");
            };
            match state.hub.peers_of(name).await {
                Ok(peers) => HandleOutcome::ok(json!({ "network": name, "peers": peers })),
                Err(e) => HandleOutcome::err(404, format!("{e:#}")),
            }
        }
        "governance.reload" => {
            state.hub.notify_governance_reload();
            HandleOutcome::ok(json!({ "reloaded": true }))
        }
        "node.list" => HandleOutcome::ok(json!({ "nodes": state.hub.list_nodes_json() })),
        "node.test" => {
            let name = params.get("name").and_then(Value::as_str);
            let url = params
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or("http://www.gstatic.com/generate_204");
            match state.hub.test_nodes_json(name, url).await {
                Ok(results) => HandleOutcome::ok(json!({ "results": results })),
                Err(e) => HandleOutcome::err(400, format!("{e:#}")),
            }
        }
        "group.list" => HandleOutcome::ok(json!({ "groups": state.hub.list_groups_json() })),
        "group.select" => {
            let Some(group) = params.get("group").and_then(Value::as_str) else {
                return HandleOutcome::err(400, "缺少 group 参数");
            };
            let Some(member) = params.get("member").and_then(Value::as_str) else {
                return HandleOutcome::err(400, "缺少 member 参数");
            };
            match state.hub.select_group_member(group, member) {
                Ok(()) => HandleOutcome::ok(json!({ "group": group, "selected": member })),
                Err(e) => HandleOutcome::err(400, format!("{e:#}")),
            }
        }
        "sub.update" => {
            let name = params.get("name").and_then(Value::as_str);
            match state.hub.update_subscriptions_json(name).await {
                Ok(results) => HandleOutcome::ok(json!({ "results": results })),
                Err(e) => HandleOutcome::err(400, format!("{e:#}")),
            }
        }
        "rule.list" => HandleOutcome::ok(state.hub.list_rules_json()),
        "rule.test" => {
            let Some(dest) = params.get("host_or_ip").and_then(Value::as_str) else {
                return HandleOutcome::err(400, "缺少 host_or_ip 参数");
            };
            let port = params.get("port").and_then(Value::as_u64).unwrap_or(443) as u16;
            let outcome = state.hub.evaluate_rule(dest, port);
            HandleOutcome::ok(outcome)
        }
        "rule.update" => {
            let name = params.get("name").and_then(Value::as_str);
            match state.hub.update_rule_providers_json(name).await {
                Ok(results) => HandleOutcome::ok(json!({ "results": results })),
                Err(e) => HandleOutcome::err(400, format!("{e:#}")),
            }
        }
        "dns.status" => HandleOutcome::ok(state.hub.dns_status_json().await),
        "dns.resolve" => {
            let Some(domain) = params.get("domain").and_then(Value::as_str) else {
                return HandleOutcome::err(400, "缺少 domain 参数");
            };
            let qtype = params.get("qtype").and_then(Value::as_str).unwrap_or("A");
            match state.hub.resolve_dns_json(domain, qtype).await {
                Ok(res) => HandleOutcome::ok(res),
                Err(e) => HandleOutcome::err(400, format!("{e:#}")),
            }
        }
        "dns.flush" => {
            state.hub.flush_dns();
            HandleOutcome::ok(json!({ "flushed": true }))
        }
        "profile.list" => HandleOutcome::ok(state.hub.list_profiles_json().await),
        "profile.use" => {
            let Some(name) = params.get("name").and_then(Value::as_str) else {
                return HandleOutcome::err(400, "缺少 profile name");
            };
            let Some(ref bridge) = state.bridge else {
                return HandleOutcome::err(
                    501,
                    "当前宿主未注册 ConfigBridge，不支持远程 profile.use",
                );
            };
            let disk_raw = match bridge.read_disk_toml() {
                Ok(s) => s,
                Err(e) => return HandleOutcome::err(400, format!("{e:#}")),
            };
            let updated_raw = match bridge.render_with_active_profile(&disk_raw, name) {
                Ok(s) => s,
                Err(e) => return HandleOutcome::err(400, format!("{e:#}")),
            };
            let new_cfg = match bridge.validate_toml(&updated_raw) {
                Ok(c) => c,
                Err(e) => return HandleOutcome::err(400, format!("{e:#}")),
            };
            if let Err(e) = state.hub.apply_runtime_config(new_cfg, false).await {
                return HandleOutcome::err(400, format!("{e:#}"));
            }
            if let Err(e) = bridge.commit_toml_atomic(&updated_raw) {
                return HandleOutcome::err(500, format!("{e:#}"));
            }
            HandleOutcome::ok(json!({ "active_profile": name }))
        }
        "config.push" => {
            let Some(bridge) = state.bridge else {
                return HandleOutcome::err(501, "当前宿主未注册 ConfigBridge，不支持 config.push");
            };
            let Some(toml_str) = params.get("toml").and_then(Value::as_str) else {
                return HandleOutcome::err(400, "缺少 toml 配置正文");
            };
            match state
                .rollback
                .push(&state.hub, &bridge, toml_str.to_string(), None)
                .await
            {
                Ok(timeout_sec) => HandleOutcome::ok_rebind(json!({
                    "status": "pending_confirm",
                    "rollback_timeout_sec": timeout_sec,
                    "caller": state.caller.to_b64(),
                    "note": "请在倒计时内执行 gbox config confirm 永久落盘，否则将自动回滚",
                })),
                Err(e) => HandleOutcome::err(400, format!("{e:#}")),
            }
        }
        "config.confirm" => {
            let Some(bridge) = state.bridge else {
                return HandleOutcome::err(501, "当前宿主未注册 ConfigBridge");
            };
            match state.rollback.confirm(&bridge).await {
                Ok(()) => HandleOutcome::ok(json!({
                    "status": "confirmed",
                    "note": "配置已通过两阶段验证并原子落盘",
                })),
                Err(e) => HandleOutcome::err(400, format!("{e:#}")),
            }
        }
        "config.rollback" => match state.rollback.rollback(&state.hub).await {
            Ok(()) => HandleOutcome::ok_rebind(json!({
                "status": "rolled_back",
                "note": "已立即回滚至上一份正常配置并取消倒计时",
            })),
            Err(e) => HandleOutcome::err(400, format!("{e:#}")),
        },
        other => HandleOutcome::err(404, format!("未知控制面方法: {other}")),
    }
}
