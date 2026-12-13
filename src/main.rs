use anyhow::Context;
use args_config::{Args, FileConfig, build_config_from_args_and_file};
use clap::Parser;
use std::path::Path;
use tokio_util::sync::CancellationToken;
use vnt_core::log_manager::InstanceLog;
use vnt_core::network_info::{RuntimeChangeManager, RuntimeEvent};

pub mod args_config;
pub mod log;

#[tokio::main]
pub async fn main() {
    if let Err(error) = main0().await {
        if let Some(held) = error.downcast_ref::<vnt_core::utils::instance_lock::LockHeld>() {
            println!(
                "本机已有 gbox 实例在为同一网络运行（单实例锁：{}）。",
                held.name
            );
            return;
        }
        ::log::error!("{error:?}");
        std::process::exit(1);
    }
}

async fn main0() -> anyhow::Result<()> {
    let args = Args::parse();

    log::log_init("gbox");
    ::log::info!("version: {:?}", env!("CARGO_PKG_VERSION"));

    if args.conf_example {
        FileConfig::print_example(Some(Path::new("example_config.toml")))?;
        return Ok(());
    }

    let local_file = args
        .conf
        .as_deref()
        .map(FileConfig::load)
        .transpose()
        .context("failed to load config")?;
    if let Some(path) = &args.conf {
        ::log::info!("loaded config from {path:?}");
    }

    let config =
        build_config_from_args_and_file(Some(args), local_file).context("invalid configuration")?;
    let device_mode = config.device_mode;
    let instance_log = std::sync::Arc::new(InstanceLog::new("cli"));
    let shutdown = CancellationToken::new();

    let mut manager =
        RuntimeChangeManager::new_with_shutdown(config, instance_log, shutdown.clone())
            .await
            .context("failed to initialize network")?;

    if device_mode.has_device() {
        let addr = manager
            .start_device()
            .await
            .context("failed to start virtual device")?;
        ::log::info!("virtual network started: {}/{}", addr.ip, addr.prefix_len);
    } else if let Ok(addr) = manager.current_network().await {
        ::log::info!(
            "network initialized without virtual device: {}/{}",
            addr.ip,
            addr.prefix_len
        );
    }

    let ctrl_c = wait_for_shutdown_signal(shutdown.clone());
    tokio::pin!(ctrl_c);

    loop {
        tokio::select! {
            _ = &mut ctrl_c => {
                ::log::info!("received shutdown signal, stopping...");
                break;
            }
            event = manager.next_event() => {
                match event {
                    Ok(RuntimeEvent::Changed(change)) => {
                        if let Err(error) = manager.apply_change(&change).await {
                            ::log::error!("failed to apply runtime change: {error:#}");
                        }
                    }
                    Ok(RuntimeEvent::InstanceStopped) => {
                        ::log::warn!("network instance stopped");
                        break;
                    }
                    Err(error) => {
                        ::log::debug!("runtime event loop ended: {error:#}");
                        break;
                    }
                }
            }
        }
    }

    manager.stop().await;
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
