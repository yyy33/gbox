use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::RwLock;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::proxy::dialer::OutboundDialer;
use crate::proxy::{ProxyNodeConfig, TargetAddr, dial_node_tcp};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GroupStrategy {
    Select,
    #[default]
    UrlTest,
    Fallback,
}

impl GroupStrategy {
    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        match raw.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "select" | "manual" => Ok(Self::Select),
            "url-test" | "urltest" | "" => Ok(Self::UrlTest),
            "fallback" => Ok(Self::Fallback),
            other => anyhow::bail!("未知节点组策略: {other}（支持 select / url-test / fallback）"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct NodeGroupConfig {
    pub name: String,
    pub strategy: GroupStrategy,
    /// 组成员：普通节点名、`tag:<标签>` 过滤、`sub:<订阅名>`、`net:<虚网名>` 出口，或 `*` 通配所有 L4 节点。
    pub members: Vec<String>,
    pub probe_url: String,
    pub interval_sec: u64,
    pub tolerance_ms: u32,
}

impl Default for NodeGroupConfig {
    fn default() -> Self {
        Self {
            name: "PROXY".to_string(),
            strategy: GroupStrategy::UrlTest,
            members: Vec::new(),
            probe_url: "http://www.gstatic.com/generate_204".to_string(),
            interval_sec: 300,
            tolerance_ms: 80,
        }
    }
}

#[derive(Debug, Clone)]
pub enum ResolvedCandidate {
    L4(Box<ProxyNodeConfig>),
    L3Egress { network_name: String },
}

impl ResolvedCandidate {
    pub fn id(&self) -> String {
        match self {
            Self::L4(n) => n.name.clone(),
            Self::L3Egress { network_name } => format!("net:{network_name}"),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct NodeHealthMetrics {
    pub ewma_latency_ms: Option<u32>,
    pub consecutive_failures: u32,
    pub trip_count: u32,
    pub circuit_open_until: Option<Instant>,
    pub last_checked_at: Option<Instant>,
    pub last_error: Option<String>,
}

impl NodeHealthMetrics {
    pub fn is_circuit_open(&self) -> bool {
        self.circuit_open_until
            .is_some_and(|until| Instant::now() < until)
    }
}

/// 节点健康注册中心 + 被动观测优先、事件驱动 URLTest、指数退避熔断与滞回防抖选路池。
#[derive(Clone, Debug)]
pub struct NodePool {
    inner: Arc<RwLock<NodePoolState>>,
}

#[derive(Debug, Default)]
struct NodePoolState {
    nodes: HashMap<String, ProxyNodeConfig>,
    l3_egress_networks: Vec<String>,
    groups: HashMap<String, NodeGroupConfig>,
    selected: HashMap<String, String>,
    health: HashMap<String, NodeHealthMetrics>,
    active_group_override: Option<String>,
}

impl Default for NodePool {
    fn default() -> Self {
        Self {
            inner: Arc::new(RwLock::new(NodePoolState::default())),
        }
    }
}

impl NodePool {
    pub fn reload(
        &self,
        nodes: Vec<ProxyNodeConfig>,
        groups: Vec<NodeGroupConfig>,
        l3_egress_networks: Vec<String>,
    ) {
        let mut st = self.inner.write();
        st.nodes.clear();
        for n in nodes {
            st.nodes.insert(n.name.clone(), n);
        }
        st.l3_egress_networks = l3_egress_networks;
        st.groups.clear();
        for g in groups {
            st.groups.insert(g.name.clone(), g);
        }
    }

    pub fn upsert_nodes(&self, nodes: Vec<ProxyNodeConfig>) {
        let mut st = self.inner.write();
        for n in nodes {
            st.nodes.insert(n.name.clone(), n);
        }
    }

    pub fn remove_sub_nodes(&self, sub_name: &str) {
        self.inner
            .write()
            .nodes
            .retain(|_, n| n.source_sub.as_deref() != Some(sub_name));
    }

    pub fn set_active_group_override(&self, group: Option<String>) {
        self.inner.write().active_group_override = group;
    }

    pub fn set_l3_egress_networks(&self, nets: Vec<String>) {
        self.inner.write().l3_egress_networks = nets;
    }

    pub fn pin_group_member(&self, group_name: &str, member_id: &str) -> anyhow::Result<()> {
        let mut st = self.inner.write();
        if !st.groups.contains_key(group_name) {
            anyhow::bail!("找不到节点组 '{group_name}'");
        }
        st.selected
            .insert(group_name.to_string(), member_id.to_string());
        Ok(())
    }

    pub fn list_nodes(&self) -> Vec<(ProxyNodeConfig, NodeHealthMetrics)> {
        let st = self.inner.read();
        let mut out: Vec<_> = st
            .nodes
            .values()
            .map(|n| {
                (
                    n.clone(),
                    st.health.get(&n.name).cloned().unwrap_or_default(),
                )
            })
            .collect();
        out.sort_by(|a, b| a.0.name.cmp(&b.0.name));
        out
    }

    pub fn list_groups(&self) -> Vec<(NodeGroupConfig, Option<String>, Vec<ResolvedCandidate>)> {
        let st = self.inner.read();
        let mut out = Vec::new();
        for g in st.groups.values() {
            let candidates = expand_group_members(&st, g);
            let current = st.selected.get(&g.name).cloned();
            out.push((g.clone(), current, candidates));
        }
        out.sort_by(|a, b| a.0.name.cmp(&b.0.name));
        out
    }

    /// 被动观测记录成功（真实连接握手或首字节到达耗时），立即重置连续失败与熔断器。
    pub fn record_success(&self, candidate_id: &str, latency_ms: u32) {
        let mut st = self.inner.write();
        let m = st.health.entry(candidate_id.to_string()).or_default();
        m.consecutive_failures = 0;
        m.trip_count = 0;
        m.circuit_open_until = None;
        m.last_checked_at = Some(Instant::now());
        m.last_error = None;
        m.ewma_latency_ms = Some(match m.ewma_latency_ms {
            Some(prev) => ((prev * 7 + latency_ms * 3) / 10).max(1),
            None => latency_ms.max(1),
        });
    }

    /// 被动观测记录失败：连续 3 次触发指数退避熔断（15s -> 30s -> 60s -> ... 最高 480s）。
    pub fn record_failure(&self, candidate_id: &str, reason: impl Into<String>) {
        let mut st = self.inner.write();
        let m = st.health.entry(candidate_id.to_string()).or_default();
        m.consecutive_failures += 1;
        m.last_checked_at = Some(Instant::now());
        m.last_error = Some(reason.into());
        if m.consecutive_failures >= 3 {
            m.trip_count = m.trip_count.saturating_add(1);
            let shift = (m.trip_count - 1).min(5);
            let backoff_secs = 15u64.saturating_mul(1u64 << shift);
            m.circuit_open_until = Some(Instant::now() + Duration::from_secs(backoff_secs));
        }
    }

    pub fn health_of(&self, candidate_id: &str) -> NodeHealthMetrics {
        self.inner
            .read()
            .health
            .get(candidate_id)
            .cloned()
            .unwrap_or_default()
    }

    /// 切网（Wi-Fi ↔ 5G）时清除旧网络下的节点熔断冷却期，便于新网络立即恢复可用选路。
    pub fn reset_circuits(&self) {
        let mut st = self.inner.write();
        for m in st.health.values_mut() {
            m.circuit_open_until = None;
            m.consecutive_failures = 0;
            m.trip_count = 0;
        }
    }

    /// 解析规则目标（node 名 / group 名 / `net:<name>`）为当前最佳候选与待切状态（无抖动、不断流切换）。
    pub fn select_target(&self, target: &str) -> Option<ResolvedCandidate> {
        let effective_target = {
            let st = self.inner.read();
            if target == "PROXY" {
                st.active_group_override
                    .as_deref()
                    .unwrap_or(target)
                    .to_string()
            } else {
                target.to_string()
            }
        };

        let mut st = self.inner.write();

        // 1. 直接匹配 L3 `net:<name>` 出口
        if let Some(net_name) = effective_target.strip_prefix("net:") {
            return Some(ResolvedCandidate::L3Egress {
                network_name: net_name.to_string(),
            });
        }

        // 2. 直接匹配单个 L4 节点
        if let Some(node) = st.nodes.get(&effective_target) {
            return Some(ResolvedCandidate::L4(Box::new(node.clone())));
        }

        // 3. 匹配节点组：若无配置 `PROXY` 组但存在多个单节点，也按默认首个可用节点兜底
        let Some(group) = st.groups.get(&effective_target).cloned() else {
            if effective_target == "PROXY" {
                let first = st
                    .nodes
                    .values()
                    .find(|n| !st.health.get(&n.name).is_some_and(|h| h.is_circuit_open()))
                    .or_else(|| st.nodes.values().next())
                    .cloned();
                return first.map(|n| ResolvedCandidate::L4(Box::new(n)));
            }
            return None;
        };

        let candidates = expand_group_members(&st, &group);
        if candidates.is_empty() {
            return None;
        }

        let current_id = st.selected.get(&group.name).cloned();
        let chosen = match group.strategy {
            GroupStrategy::Select => {
                if let Some(ref cur) = current_id
                    && let Some(c) = candidates.iter().find(|c| c.id() == *cur)
                {
                    c.clone()
                } else {
                    candidates[0].clone()
                }
            }
            GroupStrategy::Fallback => candidates
                .iter()
                .find(|c| !st.health.get(&c.id()).is_some_and(|h| h.is_circuit_open()))
                .cloned()
                .unwrap_or_else(|| candidates[0].clone()),
            GroupStrategy::UrlTest => {
                select_url_test(&st, &group, current_id.as_deref(), &candidates)
            }
        };

        st.selected.insert(group.name.clone(), chosen.id());
        Some(chosen)
    }

    /// 主动对单个 L4 节点执行一次 URL 探测（事件驱动：仅冷启动/失效/CLI 触发，不空转轮询）。
    pub async fn probe_l4_node(
        &self,
        node: &ProxyNodeConfig,
        probe_url: &str,
        dialer: &OutboundDialer,
    ) -> anyhow::Result<u32> {
        let (host, port, path) = parse_probe_target(probe_url)?;
        let target = TargetAddr::Domain(host.clone(), port);
        let start = Instant::now();
        let res: anyhow::Result<u32> = tokio::time::timeout(Duration::from_secs(6), async {
            let mut stream = dial_node_tcp(node, &target, dialer).await?;
            let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
            stream.write_all(req.as_bytes()).await?;
            stream.flush().await?;
            let mut buf = [0u8; 64];
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                anyhow::bail!("EOF waiting probe response");
            }
            Ok(start.elapsed().as_millis().max(1) as u32)
        })
        .await
        .map_err(|_| anyhow::anyhow!("probe timeout"))?;

        match &res {
            Ok(ms) => self.record_success(&node.name, *ms),
            Err(e) => self.record_failure(&node.name, e.to_string()),
        }
        res
    }
}

fn select_url_test(
    st: &NodePoolState,
    group: &NodeGroupConfig,
    current_id: Option<&str>,
    candidates: &[ResolvedCandidate],
) -> ResolvedCandidate {
    let healthy: Vec<&ResolvedCandidate> = candidates
        .iter()
        .filter(|c| !st.health.get(&c.id()).is_some_and(|h| h.is_circuit_open()))
        .collect();
    if healthy.is_empty() {
        return candidates[0].clone();
    }

    // 找到最低已知延迟（未知延迟暂按 500ms 初始优先级估计，优先试用已测速优胜者）
    let latency_of = |id: &str| -> u32 {
        st.health
            .get(id)
            .and_then(|h| h.ewma_latency_ms)
            .unwrap_or(500)
    };

    let best = *healthy.iter().min_by_key(|c| latency_of(&c.id())).unwrap();

    if let Some(cur_id) = current_id
        && let Some(&cur) = healthy.iter().find(|c| c.id() == cur_id)
    {
        let cur_ms = latency_of(cur_id);
        let best_ms = latency_of(&best.id());
        // 滞回防抖：必须既超过绝对 tolerance_ms 且相对提升 >= 20% 才切换主选节点
        let abs_better = best_ms.saturating_add(group.tolerance_ms) <= cur_ms;
        let rel_better = best_ms.saturating_mul(100) <= cur_ms.saturating_mul(80);
        if !abs_better || !rel_better {
            return cur.clone();
        }
    }

    best.clone()
}

fn expand_group_members(st: &NodePoolState, group: &NodeGroupConfig) -> Vec<ResolvedCandidate> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut push_unique = |cand: ResolvedCandidate| {
        let id = cand.id();
        if seen.insert(id) {
            out.push(cand);
        }
    };

    for m in &group.members {
        let pat = m.trim();
        if pat == "*" {
            let mut sorted: Vec<_> = st.nodes.values().collect();
            sorted.sort_by(|a, b| a.name.cmp(&b.name));
            for n in sorted {
                push_unique(ResolvedCandidate::L4(Box::new(n.clone())));
            }
        } else if let Some(tag) = pat.strip_prefix("tag:") {
            let want = tag.trim().to_ascii_lowercase();
            let mut sorted: Vec<_> = st
                .nodes
                .values()
                .filter(|n| n.tags.iter().any(|t| t.eq_ignore_ascii_case(&want)))
                .collect();
            sorted.sort_by(|a, b| a.name.cmp(&b.name));
            for n in sorted {
                push_unique(ResolvedCandidate::L4(Box::new(n.clone())));
            }
        } else if let Some(sub) = pat.strip_prefix("sub:") {
            let want = sub.trim();
            let mut sorted: Vec<_> = st
                .nodes
                .values()
                .filter(|n| n.source_sub.as_deref() == Some(want))
                .collect();
            sorted.sort_by(|a, b| a.name.cmp(&b.name));
            for n in sorted {
                push_unique(ResolvedCandidate::L4(Box::new(n.clone())));
            }
        } else if let Some(net_name) = pat.strip_prefix("net:") {
            push_unique(ResolvedCandidate::L3Egress {
                network_name: net_name.trim().to_string(),
            });
        } else if let Some(n) = st.nodes.get(pat) {
            push_unique(ResolvedCandidate::L4(Box::new(n.clone())));
        }
    }
    out
}

fn parse_probe_target(url: &str) -> anyhow::Result<(String, u16, String)> {
    let stripped = url
        .trim()
        .strip_prefix("http://")
        .or_else(|| url.trim().strip_prefix("https://"))
        .unwrap_or(url.trim());
    let default_port = if url.trim().starts_with("https://") {
        443
    } else {
        80
    };
    let (hp, path) = match stripped.split_once('/') {
        Some((a, b)) => (a, format!("/{b}")),
        None => (stripped, "/".to_string()),
    };
    let (host, port) = match hp.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().unwrap_or(default_port)),
        None => (hp.to_string(), default_port),
    };
    Ok((host, port, path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::{ProtocolConfig, TransportConfig};

    fn dummy_node(name: &str, tags: &[&str]) -> ProxyNodeConfig {
        ProxyNodeConfig {
            name: name.to_string(),
            server: "1.2.3.4".to_string(),
            port: 443,
            protocol: ProtocolConfig::Vless {
                uuid: [1u8; 16],
                flow: None,
            },
            transport: TransportConfig::default(),
            udp: true,
            tags: tags.iter().map(|s| s.to_string()).collect(),
            interface: None,
            source_sub: Some("sub1".to_string()),
        }
    }

    #[test]
    fn urltest_applies_hysteresis_and_circuit_breaker_with_l3_egress() {
        let pool = NodePool::default();
        pool.reload(
            vec![dummy_node("HK-1", &["hk"]), dummy_node("JP-1", &["jp"])],
            vec![NodeGroupConfig {
                name: "PROXY".to_string(),
                strategy: GroupStrategy::UrlTest,
                members: vec!["HK-1".into(), "JP-1".into(), "net:home".into()],
                tolerance_ms: 80,
                ..Default::default()
            }],
            vec!["home".to_string()],
        );

        pool.record_success("HK-1", 120);
        pool.record_success("JP-1", 150);
        assert_eq!(pool.select_target("PROXY").unwrap().id(), "HK-1");

        // JP-1 稍微变快至 95ms（差距仅 25ms < tolerance 80ms）：不得抖动切换
        pool.record_success("JP-1", 95);
        assert_eq!(pool.select_target("PROXY").unwrap().id(), "HK-1");

        // JP-1 持续大幅提升到 10ms（EWMA 平滑收敛至低于 HK-1 超过 80ms 且 >20%）：切到 JP-1
        for _ in 0..6 {
            pool.record_success("JP-1", 10);
        }
        assert_eq!(pool.select_target("PROXY").unwrap().id(), "JP-1");

        // JP-1 连续 3 次失败触发熔断：自动降级切到 HK-1
        pool.record_failure("JP-1", "timeout");
        pool.record_failure("JP-1", "timeout");
        pool.record_failure("JP-1", "timeout");
        assert!(pool.health_of("JP-1").is_circuit_open());
        assert_eq!(pool.select_target("PROXY").unwrap().id(), "HK-1");

        // tag / L3 net:home 直接选路
        assert_eq!(pool.select_target("net:home").unwrap().id(), "net:home");
    }
}
