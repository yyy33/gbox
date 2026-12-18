use anyhow::{Context, anyhow, bail};
use clap::Parser;
use cli::{Args, Command, ConfigCommand, DaemonCommand, KeyCommand, NetCommand};
use config_file::{
    NetworkSection, append_network_to_file, default_template_toml, load_file_with_overrides,
    resolve_and_validate, resolve_config_path, resolve_identity_file_for_key_cmd,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio_util::sync::CancellationToken;
use vnt_core::capabilities::CapabilitySet;
use vnt_core::context::config::{KernelConfig, LogLevel};
use vnt_core::core::kernel_hub::KernelHub;
use vnt_core::governance::{
    CapabilityGrantRecord, GovernanceSnapshot, GovernanceState, RevocationRecord,
    default_governance_file_path,
};
use vnt_core::identity::{
    InvitePayload, NetworkRootFile, NodeKeypair, NodePublicId, normalize_network_name,
};
use vnt_core::log_manager::LogManager;
use vnt_core::utils::instance_lock::LockHeld;
use vnt_core::utils::paths;

pub mod cli;
pub mod config_file;
pub mod control_cmd;
pub mod log;
pub mod override_engine;
pub mod stage3_cmd;

fn main() -> anyhow::Result<()> {
    #[cfg(any(feature = "transport-tls", feature = "dynamic-http", feature = "quic"))]
    vnt_core::ensure_rustls_crypto_provider();
    run_with_args(Args::parse())
}

fn run_with_args(args: Args) -> anyhow::Result<()> {
    let target = args.target.as_deref();
    let command = args.command.unwrap_or(Command::Run);
    match command {
        Command::Run => {
            if let Some(t) = target {
                bail!("gbox run 仅能在当前宿主机启动守护进程（不支持 -t/--target '{t}'）");
            }
            handle_run(args.conf.as_deref(), &args.overrides)
        }
        Command::Config { action } => handle_config(
            action,
            target,
            args.conf.as_deref(),
            &args.overrides,
            args.json,
        ),
        Command::Key { action } => {
            if let Some(t) = target {
                bail!("gbox key 命令仅支持操控本机身份密钥文件（不支持 -t/--target '{t}'）");
            }
            handle_key(action, args.conf.as_deref(), &args.overrides, args.json)
        }
        Command::Net { action } => handle_net(
            action,
            target,
            args.conf.as_deref(),
            &args.overrides,
            args.json,
        ),
        Command::Node { action } => stage3_cmd::handle_node(
            action,
            target,
            args.conf.as_deref(),
            &args.overrides,
            args.json,
        ),
        Command::Group { action } => stage3_cmd::handle_group(
            action,
            target,
            args.conf.as_deref(),
            &args.overrides,
            args.json,
        ),
        Command::Sub { action } => stage3_cmd::handle_sub(
            action,
            target,
            args.conf.as_deref(),
            &args.overrides,
            args.json,
        ),
        Command::Rule { action } => stage3_cmd::handle_rule(
            action,
            target,
            args.conf.as_deref(),
            &args.overrides,
            args.json,
        ),
        Command::Dns { action } => stage3_cmd::handle_dns(
            action,
            target,
            args.conf.as_deref(),
            &args.overrides,
            args.json,
        ),
        Command::Profile { action } => stage3_cmd::handle_profile(
            action,
            target,
            args.conf.as_deref(),
            &args.overrides,
            args.json,
        ),
        Command::Daemon { action } => match action {
            DaemonCommand::Status => control_cmd::handle_daemon_status(
                target,
                args.conf.as_deref(),
                &args.overrides,
                args.json,
            ),
            DaemonCommand::Conn { limit } => control_cmd::handle_daemon_conn(
                target,
                args.conf.as_deref(),
                &args.overrides,
                limit,
                args.json,
            ),
            DaemonCommand::Log { limit } => control_cmd::handle_daemon_log(
                target,
                args.conf.as_deref(),
                &args.overrides,
                limit,
                args.json,
            ),
        },
    }
}

fn handle_run(cli_conf: Option<&Path>, overrides: &[String]) -> anyhow::Result<()> {
    let conf_path = resolve_config_path(cli_conf)?;
    let (file_cfg, conf_dir) = load_file_with_overrides(&conf_path, overrides)?;
    let resolved = resolve_and_validate(&file_cfg, &conf_path, &conf_dir, true)?;
    if resolved.all_networks.is_empty() {
        bail!(
            "配置文件 {} 中没有配置 [[networks]]（请先运行 'gbox net create <name>' 或 'gbox net join <uri>'）",
            conf_path.display()
        );
    }
    let level = resolved.kernel_config.global.log_level;
    run_kernel_daemon(resolved.kernel_config, level, conf_path, conf_dir)
}

fn handle_config(
    action: ConfigCommand,
    target: Option<&str>,
    cli_conf: Option<&Path>,
    overrides: &[String],
    json: bool,
) -> anyhow::Result<()> {
    match action {
        ConfigCommand::Init => {
            if let Some(t) = target {
                bail!("gbox config init 仅支持本机初始化（不支持 -t/--target '{t}'）");
            }
            if !overrides.is_empty() {
                bail!("gbox config init 不接受 -o/--override 参数");
            }
            let conf_path = resolve_config_path(cli_conf)?;
            if conf_path.exists() {
                bail!(
                    "配置文件已存在: {}（为防误覆盖拒绝重写，请手动备份删除后再初始化）",
                    conf_path.display()
                );
            }
            let conf_dir = paths::config_base_dir(&conf_path)?;
            std::fs::create_dir_all(&conf_dir)?;
            std::fs::write(&conf_path, default_template_toml())
                .with_context(|| format!("写入配置文件 {} 失败", conf_path.display()))?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "status": "created",
                        "conf_file": conf_path,
                    }))?
                );
            } else {
                println!("conf_file = {}", conf_path.display());
            }
            Ok(())
        }
        ConfigCommand::Check => {
            if let Some(t) = target {
                bail!("gbox config check 仅支持校验本机配置（不支持 -t/--target '{t}'）");
            }
            let conf_path = resolve_config_path(cli_conf)?;
            let (file_cfg, conf_dir) = load_file_with_overrides(&conf_path, overrides)?;
            let resolved = resolve_and_validate(&file_cfg, &conf_path, &conf_dir, false)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "valid": true,
                        "conf_file": conf_path,
                        "total_networks": resolved.all_networks.len(),
                        "enabled_networks": resolved.kernel_config.networks.len(),
                    }))?
                );
            } else {
                println!(
                    "OK: {} (networks: {}, enabled: {})",
                    conf_path.display(),
                    resolved.all_networks.len(),
                    resolved.kernel_config.networks.len()
                );
            }
            Ok(())
        }
        ConfigCommand::Show => {
            if let Some(t) = target {
                bail!("gbox config show 仅支持查看本机有效配置（不支持 -t/--target '{t}'）");
            }
            let conf_path = resolve_config_path(cli_conf)?;
            let (file_cfg, conf_dir) = load_file_with_overrides(&conf_path, overrides)?;
            let resolved = resolve_and_validate(&file_cfg, &conf_path, &conf_dir, false)?;
            if json {
                let doc = toml::Value::try_from(&resolved.effective_file)?;
                println!("{}", serde_json::to_string_pretty(&doc)?);
            } else {
                print!("{}", toml::to_string_pretty(&resolved.effective_file)?);
            }
            Ok(())
        }
        ConfigCommand::Push { file } => {
            control_cmd::handle_config_push(target, cli_conf, overrides, &file, json)
        }
        ConfigCommand::Confirm => {
            control_cmd::handle_config_confirm(target, cli_conf, overrides, json)
        }
        ConfigCommand::Rollback => {
            control_cmd::handle_config_rollback(target, cli_conf, overrides, json)
        }
    }
}

fn handle_key(
    action: KeyCommand,
    cli_conf: Option<&Path>,
    overrides: &[String],
    json: bool,
) -> anyhow::Result<()> {
    let (_conf_path, id_path) = resolve_identity_file_for_key_cmd(cli_conf, overrides)?;
    match action {
        KeyCommand::Init => {
            let existed = id_path.exists();
            let keypair = NodeKeypair::load_or_generate(&id_path)?;
            let pub_id = keypair.public_id();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "identity_file": id_path,
                        "created": !existed,
                        "node_pub_b64": pub_id.to_b64(),
                        "node_pub_hex": pub_id.to_hex(),
                    }))?
                );
            } else {
                println!("identity_file = {}", id_path.display());
                println!("node_pub_b64  = {}", pub_id.to_b64());
                println!("node_pub_hex  = {}", pub_id.to_hex());
            }
            Ok(())
        }
        KeyCommand::Show => {
            if !id_path.exists() {
                bail!(
                    "节点身份密钥不存在: {}（请先运行 'gbox key init' 生成密钥）",
                    id_path.display()
                );
            }
            let keypair = NodeKeypair::load(&id_path)?;
            let pub_id = keypair.public_id();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "identity_file": id_path,
                        "node_pub_b64": pub_id.to_b64(),
                        "node_pub_hex": pub_id.to_hex(),
                    }))?
                );
            } else {
                println!("identity_file = {}", id_path.display());
                println!("node_pub_b64  = {}", pub_id.to_b64());
                println!("node_pub_hex  = {}", pub_id.to_hex());
            }
            Ok(())
        }
    }
}

fn handle_net(
    action: NetCommand,
    target: Option<&str>,
    cli_conf: Option<&Path>,
    overrides: &[String],
    json: bool,
) -> anyhow::Result<()> {
    match action {
        NetCommand::Create { name, ip_prefix } => {
            if let Some(t) = target {
                bail!("gbox net create 仅支持本机初始化（不支持 -t/--target '{t}'）");
            }
            let normalized = normalize_network_name(&name)?;
            let conf_path = resolve_config_path(cli_conf)?;
            let conf_dir = paths::config_base_dir(&conf_path)?;
            if conf_path.exists() {
                let (existing_cfg, _) = load_file_with_overrides(&conf_path, &[])?;
                for net in &existing_cfg.networks {
                    if normalize_network_name(&net.name)? == normalized {
                        bail!("网络 '{normalized}' 已存在于 {}", conf_path.display());
                    }
                }
            }
            let root_filename = format!("{}.root.json", sanitize_filename(&normalized));
            let root_path = conf_dir.join(&root_filename);
            if root_path.exists() {
                bail!(
                    "网络根密钥文件已存在: {}（为防覆盖现有根密钥请手动处理）",
                    root_path.display()
                );
            }
            std::fs::create_dir_all(&conf_dir)?;
            let root = NetworkRootFile::generate(&normalized, ip_prefix)?;
            root.save(&root_path)?;

            let section = NetworkSection {
                name: normalized.clone(),
                enabled: Some(true),
                root_key_file: Some(PathBuf::from(format!("./{root_filename}"))),
                ..NetworkSection::default()
            };
            if let Err(err) = append_network_to_file(&conf_path, section, Some(root.root_pub)) {
                let _ = std::fs::remove_file(&root_path);
                return Err(err);
            }
            let invite_uri = root.to_invite(Vec::new())?.to_uri()?;

            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "network_name": root.network_name,
                        "conf_file": conf_path,
                        "root_key_file": root_path,
                        "root_pub_b64": root.root_pub.to_b64(),
                        "root_pub_hex": root.root_pub.to_hex(),
                        "v4_prefix": root.ip_prefix_v4.to_string(),
                        "ula_prefix_v6": root.ula_prefix_v6.to_string(),
                        "invite_uri": invite_uri,
                    }))?
                );
            } else {
                println!("network_name  = {}", root.network_name);
                println!("conf_file     = {}", conf_path.display());
                println!("root_key_file = {}", root_path.display());
                println!("root_pub_b64  = {}", root.root_pub.to_b64());
                println!("root_pub_hex  = {}", root.root_pub.to_hex());
                println!("v4_prefix     = {}", root.ip_prefix_v4);
                println!("ula_prefix_v6 = {}", root.ula_prefix_v6);
                println!("invite_uri    = {invite_uri}");
            }
            Ok(())
        }
        NetCommand::Invite { name } => {
            if let Some(t) = target {
                bail!("gbox net invite 仅支持读取本机根密钥签发（不支持 -t/--target '{t}'）");
            }
            let conf_path = resolve_config_path(cli_conf)?;
            let (file_cfg, conf_dir) = load_file_with_overrides(&conf_path, overrides)?;
            let normalized = normalize_network_name(&name)?;
            let net = file_cfg
                .networks
                .iter()
                .find(|n| normalize_network_name(&n.name).ok().as_deref() == Some(&normalized))
                .ok_or_else(|| anyhow!("配置文件中未找到网络 '{normalized}'"))?;
            let root_key_rel = net.root_key_file.as_ref().ok_or_else(|| {
                anyhow!("网络 '{normalized}' 未配置 root_key_file，非创建者节点无法签发邀请链接")
            })?;
            let root_path = paths::resolve_relative_to(&conf_dir, root_key_rel);
            let root = NetworkRootFile::load(&root_path)?;
            let peers = net.p2p.peers.clone().unwrap_or_default();
            let uri = root.to_invite(peers)?.to_uri()?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "network_name": root.network_name,
                        "invite_uri": uri,
                    }))?
                );
            } else {
                println!("{uri}");
            }
            Ok(())
        }
        NetCommand::Join { uri } => {
            if let Some(t) = target {
                bail!("gbox net join 仅支持写入本机配置文件（不支持 -t/--target '{t}'）");
            }
            let payload = InvitePayload::from_uri(&uri)?;
            let conf_path = resolve_config_path(cli_conf)?;
            let net_name = normalize_network_name(&payload.network_name)?;
            let section = NetworkSection {
                name: net_name.clone(),
                enabled: Some(true),
                invite: Some(uri),
                ..NetworkSection::default()
            };
            append_network_to_file(&conf_path, section, Some(payload.root_pub))?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "network_name": net_name,
                        "conf_file": conf_path,
                        "root_pub_b64": payload.root_pub.to_b64(),
                        "v4_prefix": payload.effective_v4_prefix().to_string(),
                        "ula_prefix_v6": payload.effective_v6_ula().to_string(),
                    }))?
                );
            } else {
                println!("network_name  = {net_name}");
                println!("conf_file     = {}", conf_path.display());
                println!("root_pub_b64  = {}", payload.root_pub.to_b64());
                println!("v4_prefix     = {}", payload.effective_v4_prefix());
                println!("ula_prefix_v6 = {}", payload.effective_v6_ula());
            }
            Ok(())
        }
        NetCommand::Grant {
            name,
            node_pub,
            caps,
        } => {
            if let Some(t) = target {
                bail!(
                    "gbox net grant 须在本机用根密钥签发并经 Gossip 自动全网广播（不支持 -t/--target '{t}'）"
                );
            }
            let (root, gov_dir) = load_network_root_and_gov_dir(cli_conf, overrides, &name)?;
            let target_pub = NodePublicId::from_hex_or_b64(&node_pub)?;
            let cap_list: Vec<&str> = caps
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if cap_list.is_empty() {
                bail!("caps 不能为空，请指定能力名（如 l3_mesh,remote_dns 或 all / none）");
            }
            let cap_set = CapabilitySet::from_name_list(cap_list)?;
            let gov_path = default_governance_file_path(&gov_dir, root.root_pub);
            let gov = GovernanceState::new(root.root_pub, Some(gov_path.clone()))?;
            let seq = gov.next_grant_seq(&target_pub.0);
            let record = CapabilityGrantRecord::sign(&root, target_pub, cap_set, seq, now_ts_ms())?;
            gov.merge_snapshot(GovernanceSnapshot {
                revocations: Vec::new(),
                grants: vec![record],
            })?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "network_name": root.network_name,
                        "governance_file": gov_path,
                        "target_node": target_pub.to_b64(),
                        "granted_caps": cap_set.to_string(),
                        "seq": seq,
                    }))?
                );
            } else {
                println!("governance_file = {}", gov_path.display());
                println!("target_node     = {}", target_pub.to_b64());
                println!("granted_caps    = {cap_set}");
                println!("seq             = {seq}");
                println!("note            = 守护进程将在 1s 内自动热加载或通过 SIGHUP 立即同步");
            }
            control_cmd::try_notify_local_gov_reload(cli_conf, overrides, json);
            Ok(())
        }
        NetCommand::Revoke {
            name,
            node_pub,
            reason,
        } => {
            if let Some(t) = target {
                bail!(
                    "gbox net revoke 须在本机用根密钥签发并经 Gossip 自动全网广播（不支持 -t/--target '{t}'）"
                );
            }
            let (root, gov_dir) = load_network_root_and_gov_dir(cli_conf, overrides, &name)?;
            let target_pub = NodePublicId::from_hex_or_b64(&node_pub)?;
            let reason = reason.unwrap_or_else(|| "revoked by owner".to_string());
            let gov_path = default_governance_file_path(&gov_dir, root.root_pub);
            let gov = GovernanceState::new(root.root_pub, Some(gov_path.clone()))?;
            let seq = gov.next_revocation_seq(&target_pub.0);
            let record =
                RevocationRecord::sign(&root, target_pub, seq, now_ts_ms(), reason.clone())?;
            gov.merge_snapshot(GovernanceSnapshot {
                revocations: vec![record],
                grants: Vec::new(),
            })?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "network_name": root.network_name,
                        "governance_file": gov_path,
                        "revoked_node": target_pub.to_b64(),
                        "reason": reason,
                        "seq": seq,
                    }))?
                );
            } else {
                println!("governance_file = {}", gov_path.display());
                println!("revoked_node    = {}", target_pub.to_b64());
                println!("seq             = {seq}");
                println!("note            = 守护进程将在 1s 内自动热加载或通过 SIGHUP 立即同步");
            }
            control_cmd::try_notify_local_gov_reload(cli_conf, overrides, json);
            Ok(())
        }
        NetCommand::List => control_cmd::handle_net_list(target, cli_conf, overrides, json),
        NetCommand::Up { name } => {
            control_cmd::handle_net_up(target, cli_conf, overrides, &name, json)
        }
        NetCommand::Down { name } => {
            control_cmd::handle_net_down(target, cli_conf, overrides, &name, json)
        }
        NetCommand::Peers { name } => {
            control_cmd::handle_net_peers(target, cli_conf, overrides, &name, json)
        }
    }
}

fn load_network_root_and_gov_dir(
    cli_conf: Option<&Path>,
    overrides: &[String],
    name: &str,
) -> anyhow::Result<(NetworkRootFile, PathBuf)> {
    let conf_path = resolve_config_path(cli_conf)?;
    let (file_cfg, conf_dir) = load_file_with_overrides(&conf_path, overrides)?;
    let normalized = normalize_network_name(name)?;
    let net = file_cfg
        .networks
        .iter()
        .find(|n| normalize_network_name(&n.name).ok().as_deref() == Some(&normalized))
        .ok_or_else(|| anyhow!("配置文件中未找到网络 '{normalized}'"))?;
    let root_rel = net.root_key_file.as_ref().ok_or_else(|| {
        anyhow!("网络 '{normalized}' 未配置 root_key_file，非创建者节点无权签发治理记录")
    })?;
    let root_path = paths::resolve_relative_to(&conf_dir, root_rel);
    let root = NetworkRootFile::load(&root_path)?;
    let gov_dir = file_cfg
        .device
        .governance_dir
        .as_ref()
        .map(|p| paths::resolve_relative_to(&conf_dir, p))
        .unwrap_or_else(|| conf_dir.join("governance"));
    Ok((root, gov_dir))
}

fn run_kernel_daemon(
    kernel_config: KernelConfig,
    log_level: LogLevel,
    conf_path: std::path::PathBuf,
    conf_dir: std::path::PathBuf,
) -> anyhow::Result<()> {
    log::log_init("gbox", log_level);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async_main(kernel_config, conf_path, conf_dir))
}

async fn async_main(
    kernel_config: KernelConfig,
    conf_path: std::path::PathBuf,
    conf_dir: std::path::PathBuf,
) -> anyhow::Result<()> {
    let shutdown = CancellationToken::new();
    let shutdown_signal = shutdown.clone();
    tokio::spawn(wait_for_shutdown_signal(shutdown_signal));

    let bridge: Arc<dyn vnt_core::control::ControlConfigBridge> = Arc::new(
        control_cmd::GboxControlConfigBridge::new(conf_path, conf_dir),
    );
    let hub = match KernelHub::start_with_control_bridge(
        kernel_config,
        Arc::new(LogManager::new()),
        Some(bridge),
    )
    .await
    {
        Ok(hub) => hub,
        Err(error) => {
            if let Some(held) = error.downcast_ref::<LockHeld>() {
                bail!("本机已有 gbox 守护实例在运行（单实例锁：{}）", held.name);
            }
            return Err(error);
        }
    };

    let count = hub.network_count().await;
    ::log::info!(
        "gbox multi-network kernel started: networks={}, node_pub={}, p2p_addrs={:?}",
        count,
        hub.node_keypair().public_id().to_b64(),
        hub.p2p_listen_addrs()
    );

    shutdown.cancelled().await;
    hub.stop().await;
    Ok(())
}

async fn wait_for_shutdown_signal(shutdown: CancellationToken) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(sig) = sigterm.as_mut() {
                    sig.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
    shutdown.cancel();
}

fn sanitize_filename(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "network".to_string()
    } else {
        cleaned
    }
}

fn now_ts_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "gbox-main-{label}-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn key_init_and_show_support_cold_start_without_config_file() {
        let dir = unique_temp_dir("key-cold");
        let conf_path = dir.join("gbox.toml");
        assert!(!conf_path.exists());

        // 冷启动 key show 在缺失 node.key 时严格报错，不静默生成文件
        assert!(handle_key(KeyCommand::Show, Some(&conf_path), &[], false).is_err());
        assert!(!dir.join("node.key").exists());

        // 即使 gbox.toml 尚未初始化，key init 与 -o device.identity_file 仍可用
        handle_key(KeyCommand::Init, Some(&conf_path), &[], false).unwrap();
        assert!(dir.join("node.key").exists());
        handle_key(KeyCommand::Show, Some(&conf_path), &[], false).unwrap();

        let custom = vec!["device.identity_file=./alt/my.key".into()];
        assert!(handle_key(KeyCommand::Show, Some(&conf_path), &custom, false).is_err());
        handle_key(KeyCommand::Init, Some(&conf_path), &custom, false).unwrap();
        assert!(dir.join("alt/my.key").exists());
        handle_key(KeyCommand::Show, Some(&conf_path), &custom, false).unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn end_to_end_config_net_create_invite_join_grant_revoke_and_target_guard() {
        let dir = unique_temp_dir("e2e-cli");
        let conf_a = dir.join("node-a/gbox.toml");
        let conf_b = dir.join("node-b/gbox.toml");

        handle_config(ConfigCommand::Init, None, Some(&conf_a), &[], false).unwrap();
        assert!(conf_a.exists());
        // 禁止重复 config init 覆盖
        assert!(handle_config(ConfigCommand::Init, None, Some(&conf_a), &[], false).is_err());

        handle_net(
            NetCommand::Create {
                name: "home".into(),
                ip_prefix: None,
            },
            None,
            Some(&conf_a),
            &[],
            false,
        )
        .unwrap();
        assert!(dir.join("node-a/home.root.json").exists());

        handle_net(
            NetCommand::Invite {
                name: "home".into(),
            },
            None,
            Some(&conf_a),
            &["networks.home.p2p.peers+=udp://1.2.3.4:29873".into()],
            false,
        )
        .unwrap();

        let root = NetworkRootFile::load(&dir.join("node-a/home.root.json")).unwrap();
        let invite_uri = root
            .to_invite(vec!["udp://1.2.3.4:29873".into()])
            .unwrap()
            .to_uri()
            .unwrap();

        // 冷启动一行 net join <URI> 写入 node-b/gbox.toml 且不生成空子表
        handle_net(
            NetCommand::Join { uri: invite_uri },
            None,
            Some(&conf_b),
            &[],
            false,
        )
        .unwrap();
        let raw_b = std::fs::read_to_string(&conf_b).unwrap();
        assert!(!raw_b.contains("[networks.p2p]"), "{raw_b}");
        handle_config(ConfigCommand::Check, None, Some(&conf_b), &[], false).unwrap();

        let peer_kp = NodeKeypair::generate().unwrap();
        let peer_b64 = peer_kp.public_id().to_b64();
        let conf_str = conf_a.to_string_lossy().into_owned();
        run_with_args(
            Args::try_parse_from([
                "gbox",
                "-c",
                &conf_str,
                "net",
                "grant",
                "home",
                &peer_b64,
                "l3_mesh,remote_dns",
            ])
            .unwrap(),
        )
        .unwrap();
        run_with_args(
            Args::try_parse_from([
                "gbox",
                "-c",
                &conf_str,
                "net",
                "revoke",
                "home",
                &peer_b64,
                "test revoke",
            ])
            .unwrap(),
        )
        .unwrap();
        let gov_file = default_governance_file_path(&dir.join("node-a/governance"), root.root_pub);
        assert!(gov_file.exists());

        handle_config(
            ConfigCommand::Show,
            None,
            Some(&conf_a),
            &["tun.mtu=1400".into()],
            true,
        )
        .unwrap();
        // -o 绝不修改磁盘原文件
        assert!(!std::fs::read_to_string(&conf_a).unwrap().contains("1400"));

        // 离线磁盘/身份/治理命令仍明确禁止使用 -t/--target
        for offline_cmd in [
            vec!["gbox", "-t", "100.64.0.2", "config", "show"],
            vec!["gbox", "-t", "100.64.0.2", "key", "show"],
            vec!["gbox", "-t", "100.64.0.2", "net", "create", "lab"],
            vec![
                "gbox",
                "-t",
                "100.64.0.2",
                "net",
                "grant",
                "home",
                &peer_b64,
                "l3_mesh",
            ],
        ] {
            let err = run_with_args(Args::try_parse_from(offline_cmd).unwrap()).unwrap_err();
            assert!(
                err.to_string().contains("-t/--target"),
                "unexpected error: {err}"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
