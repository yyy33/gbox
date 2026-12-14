use anyhow::{Context, bail};
use args_config::{
    Args, Command, GlobalFileConfig, NetworkSection, append_network_section_to_file,
    build_join_kernel_config, build_kernel_config_from_args_and_file, parse_lan_hosts,
};
use clap::Parser;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio_util::sync::CancellationToken;
use vnt_core::capabilities::CapabilitySet;
use vnt_core::context::config::KernelConfig;
use vnt_core::core::kernel_hub::{KernelHub, default_governance_dir, default_node_identity_path};
use vnt_core::governance::{
    CapabilityGrantRecord, GovernanceSnapshot, GovernanceState, RevocationRecord,
    default_governance_file_path,
};
use vnt_core::identity::{InvitePayload, NetworkRootFile, NodeKeypair, NodePublicId};
use vnt_core::log_manager::LogManager;
use vnt_core::utils::instance_lock::LockHeld;

pub mod args_config;
pub mod log;

fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    if args.conf_example {
        GlobalFileConfig::print_example(args.conf.as_deref())?;
        return Ok(());
    }

    if let Some(command) = args.command {
        return handle_subcommand(command);
    }

    let file_config = if let Some(conf) = &args.conf {
        let content = std::fs::read_to_string(conf)
            .with_context(|| format!("读取配置文件 {} 失败", conf.display()))?;
        let parsed: GlobalFileConfig = toml::from_str(&content).with_context(|| {
            format!(
                "解析配置文件 {} 失败（阶段 2 已切换为 [global] + [[networks]] 格式）",
                conf.display()
            )
        })?;
        Some(parsed)
    } else {
        None
    };

    let kernel_config = build_kernel_config_from_args_and_file(Some(args), file_config)?;
    run_kernel_daemon(kernel_config)
}

fn handle_subcommand(command: Command) -> anyhow::Result<()> {
    match command {
        Command::Init { identity_file } => {
            let path = identity_file.unwrap_or_else(default_node_identity_path);
            let keypair = NodeKeypair::load_or_generate(&path)?;
            let pub_id = keypair.public_id();
            println!("identity_file = {}", path.display());
            println!("node_pub_b64  = {}", pub_id.to_b64());
            println!("node_pub_hex  = {}", pub_id.to_hex());
            Ok(())
        }
        Command::Create {
            name,
            ip_prefix,
            peer_address,
            root_key,
            save_conf,
        } => {
            let root = NetworkRootFile::generate(&name, ip_prefix)?;
            let root_path = root_key.unwrap_or_else(|| {
                PathBuf::from(format!(
                    "{}.root.json",
                    sanitize_filename(&root.network_name)
                ))
            });
            root.save(&root_path)?;
            let peers: Vec<String> = peer_address.iter().map(ToString::to_string).collect();
            let invite_uri = root.to_invite(peers.clone())?.to_uri()?;

            println!("network_name  = {}", root.network_name);
            println!("root_key_file = {}", root_path.display());
            println!("root_pub_b64  = {}", root.root_pub.to_b64());
            println!("root_pub_hex  = {}", root.root_pub.to_hex());
            println!("v4_prefix     = {}", root.ip_prefix_v4);
            println!("ula_prefix_v6 = {}", root.ula_prefix_v6);
            println!("invite_uri    = {invite_uri}");

            if let Some(conf_path) = save_conf {
                let section = NetworkSection {
                    network_name: Some(root.network_name),
                    root_key_file: Some(root_path),
                    peer_address: (!peers.is_empty()).then_some(peers),
                    ..NetworkSection::default()
                };
                append_network_section_to_file(&conf_path, section)?;
                println!("saved_conf    = {}", conf_path.display());
            }
            Ok(())
        }
        Command::Invite {
            root_key,
            peer_address,
        } => {
            let root = NetworkRootFile::load(&root_key)?;
            let peers: Vec<String> = peer_address.iter().map(ToString::to_string).collect();
            let uri = root.to_invite(peers)?.to_uri()?;
            println!("{uri}");
            Ok(())
        }
        Command::Join(join) => {
            if join.save_only {
                let payload = InvitePayload::from_uri(&join.uri)?;
                let lan_map = parse_lan_hosts(&join.lan_hosts)?;
                let conf_path = join.conf.unwrap_or_else(|| PathBuf::from("gbox.toml"));
                let section = NetworkSection {
                    network_name: Some(payload.network_name),
                    invite: Some(join.uri),
                    ip: join.ip,
                    device_name: join.device_name,
                    device_mode: join.device_mode,
                    tun_name: join.tun_name,
                    offer_capabilities: (!join.offer_capabilities.is_empty())
                        .then_some(join.offer_capabilities),
                    accept_capabilities: (!join.accept_capabilities.is_empty())
                        .then_some(join.accept_capabilities),
                    auto_sync_subnet: join.auto_sync_subnet.then_some(true),
                    output: (!join.output.is_empty()).then_some(join.output),
                    private_dns_suffixes: (!join.private_dns_suffixes.is_empty())
                        .then_some(join.private_dns_suffixes),
                    lan_hosts: (!lan_map.is_empty()).then_some(lan_map),
                    ..NetworkSection::default()
                };
                append_network_section_to_file(&conf_path, section)?;
                println!("joined_conf = {}", conf_path.display());
                return Ok(());
            }
            let kernel_cfg = build_join_kernel_config(*join)?;
            run_kernel_daemon(kernel_cfg)
        }
        Command::Revoke {
            root_key,
            target,
            governance_dir,
            reason,
        } => {
            let root = NetworkRootFile::load(&root_key)?;
            let target_pub = NodePublicId::from_hex_or_b64(&target)?;
            let gov_dir = governance_dir.unwrap_or_else(default_governance_dir);
            let gov_path = default_governance_file_path(&gov_dir, root.root_pub);
            let gov = GovernanceState::new(root.root_pub, Some(gov_path.clone()))?;
            let seq = gov.next_revocation_seq(&target_pub.0);
            let record = RevocationRecord::sign(&root, target_pub, seq, now_ts_ms(), reason)?;
            gov.merge_snapshot(GovernanceSnapshot {
                revocations: vec![record],
                grants: Vec::new(),
            })?;
            println!("governance_file = {}", gov_path.display());
            println!("revoked_node    = {}", target_pub.to_b64());
            println!("seq             = {seq}");
            println!("note            = 守护进程将在 1s 内自动热加载或通过 SIGHUP 立即同步");
            Ok(())
        }
        Command::Grant {
            root_key,
            target,
            caps,
            governance_dir,
        } => {
            if caps.is_empty() {
                bail!("--caps must specify at least one capability (or all / none)");
            }
            let root = NetworkRootFile::load(&root_key)?;
            let target_pub = NodePublicId::from_hex_or_b64(&target)?;
            let cap_set = CapabilitySet::from_name_list(caps.iter().map(String::as_str))?;
            let gov_dir = governance_dir.unwrap_or_else(default_governance_dir);
            let gov_path = default_governance_file_path(&gov_dir, root.root_pub);
            let gov = GovernanceState::new(root.root_pub, Some(gov_path.clone()))?;
            let seq = gov.next_grant_seq(&target_pub.0);
            let record = CapabilityGrantRecord::sign(&root, target_pub, cap_set, seq, now_ts_ms())?;
            gov.merge_snapshot(GovernanceSnapshot {
                revocations: Vec::new(),
                grants: vec![record],
            })?;
            println!("governance_file = {}", gov_path.display());
            println!("target_node     = {}", target_pub.to_b64());
            println!("granted_caps    = {cap_set}");
            println!("seq             = {seq}");
            println!("note            = 守护进程将在 1s 内自动热加载或通过 SIGHUP 立即同步");
            Ok(())
        }
    }
}

fn run_kernel_daemon(kernel_config: KernelConfig) -> anyhow::Result<()> {
    log::log_init("gbox");

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async_main(kernel_config))
}

async fn async_main(kernel_config: KernelConfig) -> anyhow::Result<()> {
    let shutdown = CancellationToken::new();
    let shutdown_signal = shutdown.clone();
    tokio::spawn(wait_for_shutdown_signal(shutdown_signal));

    let hub = match KernelHub::start(kernel_config, Arc::new(LogManager::new())).await {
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
