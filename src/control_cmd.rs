use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, bail};
use serde_json::{Value, json};
use vnt_core::context::config::KernelConfig;
use vnt_core::control::{ControlClient, ControlConfigBridge};
use vnt_core::dns::summarize_wire_answers;
use vnt_core::identity::NodeKeypair;
use vnt_core::proxy::dialer::build_simple_dns_query;

use crate::config_file::{
    list_profiles_from_toml, render_toml_with_profile_mutation, resolve_local_control_endpoint,
    validate_toml_str, write_toml_atomic,
};

/// 宿主配置桥接实现：向 `vnt-core` 控制面暴露配置文件原子落盘、校验与 Profile 切换能力。
#[derive(Debug, Clone)]
pub struct GboxControlConfigBridge {
    conf_path: PathBuf,
    conf_dir: PathBuf,
}

impl GboxControlConfigBridge {
    pub fn new(conf_path: PathBuf, conf_dir: PathBuf) -> Self {
        Self {
            conf_path,
            conf_dir,
        }
    }
}

impl ControlConfigBridge for GboxControlConfigBridge {
    fn validate_toml(&self, raw_toml: &str) -> anyhow::Result<KernelConfig> {
        let resolved = validate_toml_str(raw_toml, &self.conf_path, &self.conf_dir, true)?;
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
        list_profiles_from_toml(raw_toml)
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

pub fn block_on<F: std::future::Future>(fut: F) -> anyhow::Result<F::Output> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("创建 CLI 控制面异步运行时失败")?;
    Ok(rt.block_on(fut))
}

#[inline(never)]
pub fn print_json(val: &Value) -> anyhow::Result<()> {
    println!("{}", serde_json::to_string_pretty(val)?);
    Ok(())
}

fn split_host_and_optional_port(raw: &str, default_port: u16) -> (&str, u16) {
    if let Some((host, port_str)) = raw.rsplit_once(':')
        && !host.contains(':')
        && let Ok(port) = port_str.parse::<u16>()
        && !host.is_empty()
    {
        return (host, port);
    }
    (raw, default_port)
}

fn resolve_via_local_dns(dns_addr: SocketAddr, host: &str) -> anyhow::Result<IpAddr> {
    let domain = if host.contains('.') {
        host.to_string()
    } else {
        format!("{host}.vnt")
    };
    let bind_addr: SocketAddr = if dns_addr.is_ipv6() {
        "[::]:0".parse().expect("valid v6 ephemeral")
    } else {
        "0.0.0.0:0".parse().expect("valid v4 ephemeral")
    };
    let sock = UdpSocket::bind(bind_addr).context("绑定本地 DNS 解析 UDP 套接字失败")?;
    sock.set_read_timeout(Some(Duration::from_secs(2)))?;
    sock.set_write_timeout(Some(Duration::from_secs(2)))?;

    for qtype in [1u16, 28u16] {
        let query = build_simple_dns_query(&domain, qtype);
        sock.send_to(&query, dns_addr)
            .with_context(|| format!("发送本地 DNS 解析查询至 {dns_addr} 失败"))?;
        let mut buf = [0u8; 1500];
        let n = sock
            .recv(&mut buf)
            .with_context(|| format!("等待本地 DNS ({dns_addr}) 响应超时或失败"))?;
        let answers = summarize_wire_answers(&buf[..n]).unwrap_or_default();
        for ans in answers {
            if let Ok(ip) = ans.parse::<IpAddr>() {
                return Ok(ip);
            }
        }
    }
    bail!("本地 DNS ({dns_addr}) 未能解析目标节点 '{host}'（尝试了 {domain}）")
}

fn is_connect_unreachable(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause.downcast_ref::<std::io::Error>().is_some_and(|ioe| {
            matches!(
                ioe.kind(),
                ErrorKind::ConnectionRefused
                    | ErrorKind::TimedOut
                    | ErrorKind::AddrNotAvailable
                    | ErrorKind::NotConnected
            )
        })
    })
}

async fn resolve_target_endpoint(
    target: Option<&str>,
    cli_conf: Option<&Path>,
    overrides: &[String],
) -> anyhow::Result<(SocketAddr, NodeKeypair)> {
    let (local_ctrl, local_dns, id_path) = resolve_local_control_endpoint(cli_conf, overrides)?;
    let keypair = NodeKeypair::load(&id_path).with_context(|| {
        format!(
            "加载本机身份私钥失败 ({})；如尚未初始化请先执行 gbox key init",
            id_path.display()
        )
    })?;

    let Some(raw_target) = target.map(str::trim) else {
        return Ok((local_ctrl, keypair));
    };
    if raw_target.is_empty() {
        bail!("-t/--target 不能为空");
    }
    if let Ok(sa) = raw_target.parse::<SocketAddr>() {
        return Ok((sa, keypair));
    }
    if let Ok(ip) = raw_target.parse::<IpAddr>() {
        return Ok((SocketAddr::new(ip, local_ctrl.port()), keypair));
    }

    let (host, port) = split_host_and_optional_port(raw_target, local_ctrl.port());
    match ControlClient::call(
        local_ctrl,
        &keypair,
        "control.resolve_target",
        json!({ "target": host }),
    )
    .await
    {
        Ok(val) => {
            let ip_str = val
                .get("ip")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("控制面 control.resolve_target 返回缺少 ip 字段"))?;
            let ip: IpAddr = ip_str
                .parse()
                .with_context(|| format!("control.resolve_target 返回了无效 IP: {ip_str}"))?;
            Ok((SocketAddr::new(ip, port), keypair))
        }
        Err(rpc_err) if is_connect_unreachable(&rpc_err) => {
            let Some(dns_addr) = local_dns else {
                bail!(
                    "本机守护进程控制端口 {local_ctrl} 未连通，且本地 dns.listen 已关闭，无法解析节点 '{host}'"
                );
            };
            let ip = resolve_via_local_dns(dns_addr, host).with_context(|| {
                format!("本机守护进程控制端口 {local_ctrl} 未连通，回退本地 DNS ({dns_addr}) 解析 '{host}' 亦失败")
            })?;
            Ok((SocketAddr::new(ip, port), keypair))
        }
        Err(rpc_err) => Err(rpc_err),
    }
}

/// 通过统一 Ed25519 控制面对本机或 `-t` 远端节点发起同步 RPC 调用。
pub fn rpc_call(
    target: Option<&str>,
    cli_conf: Option<&Path>,
    overrides: &[String],
    method: &str,
    params: Value,
) -> anyhow::Result<Value> {
    block_on(async {
        let (addr, keypair) = resolve_target_endpoint(target, cli_conf, overrides).await?;
        ControlClient::call(addr, &keypair, method, params).await
    })?
}

/// 尝试连接本机控制面执行 RPC；当 `target` 为 `None` 且本机守护进程未运行时返回 `Ok(None)`，供读命令降级离线执行。
pub fn try_daemon_rpc(
    target: Option<&str>,
    cli_conf: Option<&Path>,
    overrides: &[String],
    method: &str,
    params: Value,
) -> anyhow::Result<Option<Value>> {
    if target.is_some() {
        return rpc_call(target, cli_conf, overrides, method, params).map(Some);
    }
    block_on(async {
        let (local_ctrl, _dns, id_path) = resolve_local_control_endpoint(cli_conf, overrides)?;
        let Ok(keypair) = NodeKeypair::load(&id_path) else {
            return Ok(None);
        };
        match ControlClient::call(local_ctrl, &keypair, method, params).await {
            Ok(v) => Ok(Some(v)),
            Err(e) if is_connect_unreachable(&e) => Ok(None),
            Err(e) => Err(e),
        }
    })?
}

/// 在本地执行 `net grant` / `net revoke` 后，尽力通知运行中的本机守护进程热加载治理目录。
pub fn try_notify_local_gov_reload(cli_conf: Option<&Path>, overrides: &[String], json: bool) {
    if let Ok(Some(_)) = try_daemon_rpc(None, cli_conf, overrides, "governance.reload", json!({}))
        && !json
    {
        eprintln!("(已通知本机守护进程即时重加载治理目录)");
    }
}

pub fn handle_config_push(
    target: Option<&str>,
    cli_conf: Option<&Path>,
    overrides: &[String],
    file: &Path,
    json_out: bool,
) -> anyhow::Result<()> {
    if !overrides.is_empty() {
        bail!("gbox config push 不接受 -o/--override，请直接推送完整的新版配置文件");
    }
    let raw_toml = std::fs::read_to_string(file)
        .with_context(|| format!("读取待推送配置文件失败: {}", file.display()))?;
    let val = rpc_call(
        target,
        cli_conf,
        overrides,
        "config.push",
        json!({ "toml": raw_toml }),
    )?;
    if json_out {
        print_json(&val)?;
    } else {
        let timeout = val
            .get("rollback_timeout_sec")
            .and_then(Value::as_u64)
            .unwrap_or(30);
        println!("config pushed (status=pending_confirm, rollback_timeout_sec={timeout}s)");
        if let Some(t) = target {
            println!(
                "请在 {timeout} 秒内执行以下命令确认永久落盘，否则将自动回滚：\n  gbox -t {t} config confirm"
            );
        } else {
            println!(
                "请在 {timeout} 秒内执行以下命令确认永久落盘，否则将自动回滚：\n  gbox config confirm"
            );
        }
    }
    Ok(())
}

pub fn handle_config_confirm(
    target: Option<&str>,
    cli_conf: Option<&Path>,
    overrides: &[String],
    json_out: bool,
) -> anyhow::Result<()> {
    let val = rpc_call(target, cli_conf, overrides, "config.confirm", json!({}))?;
    if json_out {
        print_json(&val)?;
    } else {
        println!("config confirmed and committed atomically");
    }
    Ok(())
}

pub fn handle_config_rollback(
    target: Option<&str>,
    cli_conf: Option<&Path>,
    overrides: &[String],
    json_out: bool,
) -> anyhow::Result<()> {
    let val = rpc_call(target, cli_conf, overrides, "config.rollback", json!({}))?;
    if json_out {
        print_json(&val)?;
    } else {
        println!("config rolled back to previous good snapshot");
    }
    Ok(())
}

pub fn handle_net_list(
    target: Option<&str>,
    cli_conf: Option<&Path>,
    overrides: &[String],
    json_out: bool,
) -> anyhow::Result<()> {
    let val = rpc_call(target, cli_conf, overrides, "net.list", json!({}))?;
    if json_out {
        print_json(&val)?;
        return Ok(());
    }
    let nets = val
        .get("networks")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if nets.is_empty() {
        println!("(当前配置中暂无虚拟网络)");
        return Ok(());
    }
    println!(
        "{:<16} {:<6} {:<5} {:<20} {:<10} ROOT_PUB",
        "NAME", "STATE", "MODE", "VIRTUAL_IP", "PEERS"
    );
    for n in &nets {
        let name = n["name"].as_str().unwrap_or("");
        let state = n["state"].as_str().unwrap_or("");
        let mode = n["device_mode"].as_str().unwrap_or("");
        let vip = match (n["virtual_ipv4"].as_str(), n["prefix_len"].as_u64()) {
            (Some(ip), Some(pl)) => format!("{ip}/{pl}"),
            (Some(ip), None) => ip.to_string(),
            _ => "-".to_string(),
        };
        let p2p = n["peers_direct"].as_u64().unwrap_or(0);
        let tot = n["peers_total"].as_u64().unwrap_or(0);
        let root = n["root_pub"].as_str().unwrap_or("");
        let short_root: String = root.chars().take(12).collect();
        println!("{name:<16} {state:<6} {mode:<5} {vip:<20} {p2p}/{tot:<8} {short_root}");
    }
    Ok(())
}

pub fn handle_net_up(
    target: Option<&str>,
    cli_conf: Option<&Path>,
    overrides: &[String],
    name: &str,
    json_out: bool,
) -> anyhow::Result<()> {
    let val = rpc_call(
        target,
        cli_conf,
        overrides,
        "net.up",
        json!({ "name": name }),
    )?;
    if json_out {
        print_json(&val)?;
    } else {
        println!("network '{name}' is up");
    }
    Ok(())
}

pub fn handle_net_down(
    target: Option<&str>,
    cli_conf: Option<&Path>,
    overrides: &[String],
    name: &str,
    json_out: bool,
) -> anyhow::Result<()> {
    let val = rpc_call(
        target,
        cli_conf,
        overrides,
        "net.down",
        json!({ "name": name }),
    )?;
    if json_out {
        print_json(&val)?;
    } else {
        println!("network '{name}' is down");
    }
    Ok(())
}

pub fn handle_net_peers(
    target: Option<&str>,
    cli_conf: Option<&Path>,
    overrides: &[String],
    name: &str,
    json_out: bool,
) -> anyhow::Result<()> {
    let val = rpc_call(
        target,
        cli_conf,
        overrides,
        "net.peers",
        json!({ "name": name }),
    )?;
    if json_out {
        print_json(&val)?;
        return Ok(());
    }
    let peers = val
        .get("peers")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if peers.is_empty() {
        println!("(虚拟网络 '{name}' 当前无在线对端)");
        return Ok(());
    }
    println!(
        "{:<16} {:<16} {:<6} {:<8} {:<24} NODE_PUB",
        "DEVICE", "IPV4", "PATH", "RTT", "EFFECTIVE_CAPS"
    );
    for p in &peers {
        let dev = p["name"].as_str().unwrap_or("");
        let ip = p["virtual_ipv4"].as_str().unwrap_or("");
        let path = p["path"].as_str().unwrap_or("");
        let rtt = p["rtt_ms"]
            .as_u64()
            .map(|r| format!("{r}ms"))
            .unwrap_or_else(|| "-".into());
        let caps = p["effective_caps"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default();
        let pub_id: String = p["node_pub"]
            .as_str()
            .unwrap_or("")
            .chars()
            .take(12)
            .collect();
        println!("{dev:<16} {ip:<16} {path:<6} {rtt:<8} {caps:<24} {pub_id}");
    }
    Ok(())
}

pub fn handle_daemon_status(
    target: Option<&str>,
    cli_conf: Option<&Path>,
    overrides: &[String],
    json_out: bool,
) -> anyhow::Result<()> {
    let val = rpc_call(target, cli_conf, overrides, "daemon.status", json!({}))?;
    if json_out {
        print_json(&val)?;
        return Ok(());
    }
    println!("version:         {}", val["version"].as_str().unwrap_or(""));
    println!(
        "device_name:     {}",
        val["device_name"].as_str().unwrap_or("")
    );
    println!(
        "node_pub:        {}",
        val["node_pub"].as_str().unwrap_or("")
    );
    println!(
        "uptime_sec:      {}s",
        val["uptime_sec"].as_u64().unwrap_or(0)
    );
    println!(
        "networks:        {}/{} up",
        val["networks_up"].as_u64().unwrap_or(0),
        val["networks_total"].as_u64().unwrap_or(0)
    );
    println!(
        "proxy_enabled:   {} (profile={})",
        val["proxy_enabled"].as_bool().unwrap_or(false),
        val["active_profile"].as_str().unwrap_or("-")
    );
    if let Some(dns) = val["dns_listen"].as_str() {
        println!("dns_listen:      {dns}");
    }
    if let Some(addrs) = val["control_listen_addrs"].as_array() {
        let joined: Vec<_> = addrs.iter().filter_map(Value::as_str).collect();
        println!("control_listen:  {}", joined.join(", "));
    }
    if let Some(addrs) = val["p2p_listen_addrs"].as_array() {
        let joined: Vec<_> = addrs.iter().filter_map(Value::as_str).collect();
        println!("p2p_listen:      {}", joined.join(", "));
    }
    if val["rollback"]["pending"].as_bool() == Some(true) {
        println!(
            "rollback:        PENDING CONFIRM (remaining={}s / timeout={}s)",
            val["rollback"]["remaining_sec"].as_u64().unwrap_or(0),
            val["rollback"]["timeout_sec"].as_u64().unwrap_or(0)
        );
    } else {
        println!("rollback:        idle");
    }
    Ok(())
}

pub fn handle_daemon_conn(
    target: Option<&str>,
    cli_conf: Option<&Path>,
    overrides: &[String],
    limit: usize,
    json_out: bool,
) -> anyhow::Result<()> {
    let val = rpc_call(
        target,
        cli_conf,
        overrides,
        "daemon.conn",
        json!({ "limit": limit }),
    )?;
    if json_out {
        print_json(&val)?;
        return Ok(());
    }
    let conns = val
        .get("connections")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if conns.is_empty() {
        println!("(暂无最近代理/出口连接记录)");
        return Ok(());
    }
    println!(
        "{:<6} {:<30} {:<8} {:<10} {:<16} {:<7} RULE",
        "PROTO", "DEST", "STAGE", "ACTION", "OUTBOUND", "UID"
    );
    for c in &conns {
        let proto = c["proto"].as_str().unwrap_or("");
        let dest = c["dest"].as_str().unwrap_or("");
        let stage = c["stage"].as_str().unwrap_or("-");
        let action = c["action"].as_str().unwrap_or("");
        let outbound = c["resolved_via"].as_str().unwrap_or("");
        let uid = c["uid"]
            .as_u64()
            .map(|u| u.to_string())
            .unwrap_or_else(|| "-".into());
        let rule = c["matched_rule"].as_str().unwrap_or("");
        println!("{proto:<6} {dest:<30} {stage:<8} {action:<10} {outbound:<16} {uid:<7} {rule}");
    }
    Ok(())
}

pub fn handle_daemon_log(
    target: Option<&str>,
    cli_conf: Option<&Path>,
    overrides: &[String],
    limit: usize,
    json_out: bool,
) -> anyhow::Result<()> {
    let val = rpc_call(
        target,
        cli_conf,
        overrides,
        "daemon.log",
        json!({ "limit": limit }),
    )?;
    if json_out {
        print_json(&val)?;
        return Ok(());
    }
    let logs = val
        .get("logs")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if logs.is_empty() {
        println!("(暂无缓冲日志)");
        return Ok(());
    }
    for entry in &logs {
        let time = entry["time"].as_str().unwrap_or("");
        let level = entry["level"].as_str().unwrap_or("");
        let source = entry["source"].as_str().unwrap_or("");
        let msg = entry["message"].as_str().unwrap_or("");
        println!("{time} [{level}] ({source}) {msg}");
    }
    Ok(())
}
