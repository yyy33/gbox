use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::bail;
use parking_lot::Mutex;
use serde::Serialize;

use crate::context::config::KernelConfig;
use crate::control::ControlConfigBridge;
use crate::core::kernel_hub::KernelHub;

#[derive(Debug, Clone, Serialize)]
pub struct RollbackStatus {
    pub pending: bool,
    pub remaining_sec: u64,
    pub timeout_sec: u64,
}

struct PendingPush {
    prev_toml: String,
    prev_kernel_cfg: KernelConfig,
    pending_toml: String,
    timeout_sec: u64,
    deadline: Instant,
    timer_handle: tokio::task::JoinHandle<()>,
}

/// 30 秒防变砖两阶段确认与自动回滚状态机：
/// - 窗口期内绝不改写磁盘 `gbox.toml`，也不写额外闪存备份文件，断电直接按原配置重启恢复；
/// - `apply_runtime_config` 中途失败时立即在内存自愈恢复，绝不进入 `PendingConfirm`；
/// - 仅在 `confirm` 后通过同目录临时文件 + `rename` 原子落盘。
pub struct ControlRollbackManager {
    inner: Mutex<RollbackInner>,
}

struct RollbackInner {
    current_good_toml: Option<String>,
    pending: Option<PendingPush>,
}

impl Default for ControlRollbackManager {
    fn default() -> Self {
        Self::new()
    }
}

impl ControlRollbackManager {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(RollbackInner {
                current_good_toml: None,
                pending: None,
            }),
        }
    }

    pub fn status(&self) -> RollbackStatus {
        let g = self.inner.lock();
        if let Some(ref p) = g.pending {
            let rem = p
                .deadline
                .checked_duration_since(Instant::now())
                .map_or(0, |d| d.as_secs());
            RollbackStatus {
                pending: true,
                remaining_sec: rem,
                timeout_sec: p.timeout_sec,
            }
        } else {
            RollbackStatus {
                pending: false,
                remaining_sec: 0,
                timeout_sec: 0,
            }
        }
    }

    pub fn seed_initial_toml(&self, raw_toml: String) {
        let mut g = self.inner.lock();
        if g.current_good_toml.is_none() {
            g.current_good_toml = Some(raw_toml);
        }
    }

    pub async fn push(
        self: &Arc<Self>,
        hub: &Arc<KernelHub>,
        bridge: &Arc<dyn ControlConfigBridge>,
        raw_toml: String,
        timeout_override: Option<Duration>,
    ) -> anyhow::Result<u64> {
        self.push_internal(hub, bridge, raw_toml, timeout_override, false)
            .await
    }

    pub(crate) async fn push_deferred(
        self: &Arc<Self>,
        hub: &Arc<KernelHub>,
        bridge: &Arc<dyn ControlConfigBridge>,
        raw_toml: String,
    ) -> anyhow::Result<u64> {
        self.push_internal(hub, bridge, raw_toml, None, true).await
    }

    async fn push_internal(
        self: &Arc<Self>,
        hub: &Arc<KernelHub>,
        bridge: &Arc<dyn ControlConfigBridge>,
        raw_toml: String,
        timeout_override: Option<Duration>,
        defer_destructive: bool,
    ) -> anyhow::Result<u64> {
        {
            let g = self.inner.lock();
            if let Some(ref p) = g.pending {
                let rem = p
                    .deadline
                    .checked_duration_since(Instant::now())
                    .map_or(0, |d| d.as_secs());
                bail!("已有待确认的配置推送正在倒计时中（剩余 {rem}s），请先 confirm 或 rollback");
            }
        }

        // 1. 严格前置校验新配置（TOML 字段、编译特性、密钥/身份路径）；失败直接拒收
        let new_kernel_cfg = bridge.validate_toml(&raw_toml)?;
        let timeout_sec = new_kernel_cfg
            .global
            .control
            .rollback_timeout_sec
            .clamp(5, 600);
        let timeout_dur = timeout_override.unwrap_or_else(|| Duration::from_secs(timeout_sec));

        // 2. 在内存中截取当前正常配置快照，零闪存写入
        let prev_toml = {
            let cached = self.inner.lock().current_good_toml.clone();
            match cached {
                Some(t) => t,
                None => bridge.read_disk_toml()?,
            }
        };
        let prev_kernel_cfg = hub.current_kernel_config().await;

        // 3. 热重载生效；若中途失败必须立即自愈恢复上一份正常内核配置并报错，绝不进入 PendingConfirm
        if let Err(apply_err) = hub
            .apply_runtime_config_staged(
                new_kernel_cfg,
                Some(prev_kernel_cfg.clone()),
                defer_destructive,
                false,
            )
            .await
        {
            log::error!("config push 热重载失败，正在立即自愈恢复上一份正常配置: {apply_err:#}");
            if let Err(heal_err) = hub.apply_runtime_config(prev_kernel_cfg, true).await {
                log::error!("热重载失败后的自愈恢复亦出现异常: {heal_err:#}");
            }
            return Err(apply_err);
        }

        // 4. 启动防变砖自动回滚倒计时
        let mgr_weak = Arc::downgrade(self);
        let hub_weak = Arc::downgrade(hub);
        let timer_handle = tokio::spawn(async move {
            tokio::time::sleep(timeout_dur).await;
            let Some(mgr) = mgr_weak.upgrade() else {
                return;
            };
            let Some(hub) = hub_weak.upgrade() else {
                return;
            };
            let taken = mgr.inner.lock().pending.take();
            let Some(pending) = taken else {
                return;
            };
            log::warn!(
                "配置推送在 {}s 倒计时内未收到 confirm，触发防变砖自动回滚至上一份正常配置",
                pending.timeout_sec
            );
            if let Err(err) = hub
                .apply_runtime_config(pending.prev_kernel_cfg, true)
                .await
            {
                log::error!("防变砖自动回滚恢复内核配置失败: {err:#}");
            }
        });

        let mut g = self.inner.lock();
        g.current_good_toml = Some(prev_toml.clone());
        g.pending = Some(PendingPush {
            prev_toml,
            prev_kernel_cfg,
            pending_toml: raw_toml,
            timeout_sec,
            deadline: Instant::now() + timeout_dur,
            timer_handle,
        });

        Ok(timeout_sec)
    }

    pub async fn confirm(&self, bridge: &Arc<dyn ControlConfigBridge>) -> anyhow::Result<()> {
        let pending = {
            let mut g = self.inner.lock();
            g.pending
                .take()
                .ok_or_else(|| anyhow::anyhow!("当前没有待确认的配置推送（无需 confirm）"))?
        };
        pending.timer_handle.abort();

        // 仅在 confirm 时刻才原子覆盖落盘（零窗口期闪存磨损）
        bridge.commit_toml_atomic(&pending.pending_toml)?;
        self.inner.lock().current_good_toml = Some(pending.pending_toml);
        Ok(())
    }

    pub fn clear_pending_on_deferred_failure(&self) {
        if let Some(pending) = self.inner.lock().pending.take() {
            pending.timer_handle.abort();
        }
    }

    pub async fn rollback(&self, hub: &Arc<KernelHub>) -> anyhow::Result<()> {
        self.rollback_internal(hub, false).await
    }

    pub(crate) async fn rollback_deferred(&self, hub: &Arc<KernelHub>) -> anyhow::Result<()> {
        self.rollback_internal(hub, true).await
    }

    async fn rollback_internal(
        &self,
        hub: &Arc<KernelHub>,
        defer_destructive: bool,
    ) -> anyhow::Result<()> {
        let pending = {
            let mut g = self.inner.lock();
            g.pending
                .take()
                .ok_or_else(|| anyhow::anyhow!("当前没有待回滚的配置推送"))?
        };
        pending.timer_handle.abort();
        let cur_cfg = if defer_destructive {
            Some(hub.current_kernel_config().await)
        } else {
            None
        };
        hub.apply_runtime_config_staged(
            pending.prev_kernel_cfg,
            cur_cfg,
            defer_destructive,
            !defer_destructive,
        )
        .await?;
        self.inner.lock().current_good_toml = Some(pending.prev_toml);
        Ok(())
    }
}
