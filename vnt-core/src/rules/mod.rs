pub mod builtin_cn;

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use ipnet::IpNet;
use parking_lot::RwLock;

use self::builtin_cn::{
    matches_cn_domain, matches_cn_ipv4, matches_private_domain, matches_private_ip,
};
use crate::proxy::dialer::{OutboundDialer, is_reserved_virtual_or_fake_ip};
use crate::uid::{UidLookupQuery, UidResolver};

const GRS_MAGIC: &[u8; 8] = b"GBOXGRS1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleAction {
    /// 硬绕过 / 系统直连：优先级高于所有普通规则。
    Bypass,
    Direct,
    Reject,
    Target(String),
}

impl RuleAction {
    pub fn parse(raw: &str) -> Self {
        let s = raw.trim();
        if s.eq_ignore_ascii_case("BYPASS") {
            Self::Bypass
        } else if s.eq_ignore_ascii_case("DIRECT") {
            Self::Direct
        } else if s.eq_ignore_ascii_case("REJECT") || s.eq_ignore_ascii_case("BLOCK") {
            Self::Reject
        } else {
            Self::Target(s.to_string())
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Bypass => "BYPASS",
            Self::Direct => "DIRECT",
            Self::Reject => "REJECT",
            Self::Target(t) => t.as_str(),
        }
    }

    pub fn is_net_egress(&self) -> Option<&str> {
        match self {
            Self::Target(s) => s.strip_prefix("net:"),
            _ => None,
        }
    }
}

/// 规则命中的执行阶段（供诊断透视与后续软卸载分层使用）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleStage {
    Layer0,
    Bypass,
    Normal,
    Default,
}

impl RuleStage {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Layer0 => "layer0",
            Self::Bypass => "bypass",
            Self::Normal => "normal",
            Self::Default => "default",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RulesMode {
    #[default]
    Builtin,
    Provider,
}

impl RulesMode {
    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "builtin" | "" => Ok(Self::Builtin),
            "provider" | "custom" => Ok(Self::Provider),
            other => anyhow::bail!("未知 rules_mode: {other}（支持 builtin / provider）"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub fn contains(&self, p: u16) -> bool {
        p >= self.start && p <= self.end
    }

    pub fn parse_list(spec: &str) -> anyhow::Result<Vec<Self>> {
        let mut out = Vec::new();
        for part in spec.split(',') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            if let Some((a, b)) = p.split_once('-') {
                let start: u16 = a.trim().parse()?;
                let end: u16 = b.trim().parse()?;
                anyhow::ensure!(start <= end, "无效端口区间: {p}");
                out.push(Self { start, end });
            } else {
                let v: u16 = p.parse()?;
                out.push(Self { start: v, end: v });
            }
        }
        anyhow::ensure!(!out.is_empty(), "端口匹配条件不能为空");
        Ok(out)
    }
}

#[derive(Debug, Clone)]
pub struct RuleProviderDef {
    pub name: String,
    pub url: Option<String>,
    pub path: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub enum RuleMatcher {
    Uid(u32),
    /// Android 应用包名规则（`type = "uid", value = "pkg:<packageName>"`）。
    /// 非 Android 平台运行时不生效（仅输出一次 warn 并安全跳过）；Android 端启动时解析为 `Uid(u32)` 或映射 `VpnService` 硬绕过。
    Package(String),
    Domain(String),
    DomainSuffix(String),
    DomainKeyword(String),
    IpCidr(IpNet),
    RuleSet(String),
    GeoIp(String),
    GeoSite(String),
    Port(Vec<PortRange>),
    Final,
}

impl RuleMatcher {
    pub fn from_config(rule_type: &str, value: Option<&str>) -> anyhow::Result<Self> {
        let t = rule_type.trim().to_ascii_lowercase().replace('_', "-");
        let val = value.unwrap_or("").trim();
        let matcher = match t.as_str() {
            "uid" => {
                if let Some(raw_pkg) = val.strip_prefix("pkg:") {
                    let pkg = raw_pkg.trim();
                    anyhow::ensure!(!pkg.is_empty(), "无效 uid pkg 规则值: 包名不能为空");
                    Self::Package(pkg.to_string())
                } else {
                    let uid: u32 = val.parse().map_err(|_| {
                        anyhow::anyhow!("无效 uid 规则值: '{val}'（须为非负整数或 pkg:<包名>）")
                    })?;
                    Self::Uid(uid)
                }
            }
            "domain" => Self::Domain(normalize_host(val)),
            "domain-suffix" => Self::DomainSuffix(normalize_host(val)),
            "domain-keyword" => Self::DomainKeyword(val.to_ascii_lowercase()),
            "ip-cidr" | "ip-cidr6" => Self::IpCidr(val.parse()?),
            "rule-set" | "domain-set" | "ip-set" => Self::RuleSet(val.to_string()),
            "geoip" => Self::GeoIp(val.to_ascii_lowercase()),
            "geosite" => Self::GeoSite(val.to_ascii_lowercase()),
            "port" | "dst-port" => Self::Port(PortRange::parse_list(val)?),
            "final" | "match" => Self::Final,
            other => anyhow::bail!("未知规则类型: {other}"),
        };
        Ok(matcher)
    }

    pub fn spec(&self) -> (&'static str, Option<String>) {
        match self {
            Self::Uid(u) => ("uid", Some(u.to_string())),
            Self::Package(pkg) => ("uid", Some(format!("pkg:{pkg}"))),
            Self::Domain(v) => ("domain", Some(v.clone())),
            Self::DomainSuffix(v) => ("domain-suffix", Some(v.clone())),
            Self::DomainKeyword(v) => ("domain-keyword", Some(v.clone())),
            Self::IpCidr(v) => ("ip-cidr", Some(v.to_string())),
            Self::RuleSet(v) => ("rule-set", Some(v.clone())),
            Self::GeoIp(v) => ("geoip", Some(v.clone())),
            Self::GeoSite(v) => ("geosite", Some(v.clone())),
            Self::Port(ranges) => {
                let s = ranges
                    .iter()
                    .map(|r| {
                        if r.start == r.end {
                            r.start.to_string()
                        } else {
                            format!("{}-{}", r.start, r.end)
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(",");
                ("port", Some(s))
            }
            Self::Final => ("final", None),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RuleItem {
    pub matcher: RuleMatcher,
    /// 可选附加 AND 条件（单条件规则为空，零额外分配）。
    pub extra_conditions: Vec<RuleMatcher>,
    pub action: RuleAction,
}

impl RuleItem {
    pub fn from_config(rule_type: &str, value: Option<&str>, action: &str) -> anyhow::Result<Self> {
        Ok(Self {
            matcher: RuleMatcher::from_config(rule_type, value)?,
            extra_conditions: Vec::new(),
            action: RuleAction::parse(action),
        })
    }

    pub fn from_conditions(matchers: Vec<RuleMatcher>, action: &str) -> anyhow::Result<Self> {
        let mut iter = matchers.into_iter();
        let Some(first) = iter.next() else {
            anyhow::bail!("规则 conditions 不能为空");
        };
        Ok(Self {
            matcher: first,
            extra_conditions: iter.collect(),
            action: RuleAction::parse(action),
        })
    }

    #[inline]
    pub fn is_bypass(&self) -> bool {
        self.action == RuleAction::Bypass
    }

    #[inline]
    pub fn is_multi_condition(&self) -> bool {
        !self.extra_conditions.is_empty()
    }

    pub fn has_uid_matcher(&self) -> bool {
        matches!(self.matcher, RuleMatcher::Uid(_))
            || self
                .extra_conditions
                .iter()
                .any(|m| matches!(m, RuleMatcher::Uid(_)))
    }

    pub fn has_package_matcher(&self) -> bool {
        matches!(self.matcher, RuleMatcher::Package(_))
            || self
                .extra_conditions
                .iter()
                .any(|m| matches!(m, RuleMatcher::Package(_)))
    }

    /// 将规则中含有的 `Package(pkg)` 解析为 `Uid(u32)`；未安装的应用返回原 `Package` 占位（不参与匹配）。
    pub fn resolve_packages(&self, resolver: &dyn Fn(&str) -> Option<u32>) -> Self {
        let resolve_m = |m: &RuleMatcher| -> RuleMatcher {
            match m {
                RuleMatcher::Package(pkg) => match resolver(pkg) {
                    Some(uid) => RuleMatcher::Uid(uid),
                    None => RuleMatcher::Package(pkg.clone()),
                },
                other => other.clone(),
            }
        };
        Self {
            matcher: resolve_m(&self.matcher),
            extra_conditions: self.extra_conditions.iter().map(resolve_m).collect(),
            action: self.action.clone(),
        }
    }

    pub fn spec(&self) -> (&'static str, Option<String>, String) {
        let (kind, val) = self.matcher.spec();
        (kind, val, self.action.as_str().to_string())
    }

    pub fn conditions_spec(&self) -> Vec<(&'static str, Option<String>)> {
        let mut out = Vec::with_capacity(1 + self.extra_conditions.len());
        out.push(self.matcher.spec());
        for m in &self.extra_conditions {
            out.push(m.spec());
        }
        out
    }

    fn describe(&self) -> String {
        if self.extra_conditions.is_empty() {
            return describe_matcher(&self.matcher);
        }
        let mut parts = Vec::with_capacity(1 + self.extra_conditions.len());
        parts.push(describe_matcher(&self.matcher));
        for m in &self.extra_conditions {
            parts.push(describe_matcher(m));
        }
        parts.join(" && ")
    }
}

/// 紧凑二进制 `.grs` 规则库（排序数组 + 二分查找，O(log N) 低内存查询）。
#[derive(Debug, Clone, Default)]
pub struct CompiledGrsProvider {
    pub domains_exact: Vec<String>,
    pub domain_suffixes: Vec<String>,
    pub v4_cidrs: Vec<(u32, u8)>,
    pub v6_cidrs: Vec<(u128, u8)>,
}

impl CompiledGrsProvider {
    /// 从纯文本规则列表 (`DOMAIN-SUFFIX,xxx` / `IP-CIDR,x.x.x.x/y` / `+.domain` / 裸网段) 编译为 `.grs`。
    pub fn compile_from_text(text: &str) -> Self {
        let mut p = Self::default();
        for raw_line in text.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if let Some((kind, rest)) = line.split_once(',') {
                let kind = kind.trim().to_ascii_uppercase();
                let val = rest.split(',').next().unwrap_or("").trim();
                match kind.as_str() {
                    "DOMAIN" => p.domains_exact.push(normalize_host(val)),
                    "DOMAIN-SUFFIX" => p.domain_suffixes.push(normalize_host(val)),
                    "IP-CIDR" | "IP-CIDR6" => p.insert_cidr_str(val),
                    _ => {}
                }
            } else if let Ok(net) = line.parse::<IpNet>() {
                p.insert_ipnet(net);
            } else if let Some(suf) = line.strip_prefix("+.").or_else(|| line.strip_prefix('.')) {
                p.domain_suffixes.push(normalize_host(suf));
            } else if line.contains('.') {
                p.domain_suffixes.push(normalize_host(line));
            }
        }
        p.finalize();
        p
    }

    fn insert_cidr_str(&mut self, s: &str) {
        if let Ok(net) = s.parse::<IpNet>() {
            self.insert_ipnet(net);
        }
    }

    fn insert_ipnet(&mut self, net: IpNet) {
        match net {
            IpNet::V4(v4) => {
                self.v4_cidrs
                    .push((u32::from(v4.network()), v4.prefix_len()));
            }
            IpNet::V6(v6) => {
                self.v6_cidrs
                    .push((u128::from(v6.network()), v6.prefix_len()));
            }
        }
    }

    pub fn finalize(&mut self) {
        self.domains_exact.sort();
        self.domains_exact.dedup();
        self.domain_suffixes.sort();
        self.domain_suffixes.dedup();
        self.v4_cidrs.sort();
        self.v4_cidrs.dedup();
        self.v6_cidrs.sort();
        self.v6_cidrs.dedup();
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1024);
        out.extend_from_slice(GRS_MAGIC);
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&(self.domains_exact.len() as u32).to_le_bytes());
        for d in &self.domains_exact {
            let b = d.as_bytes();
            out.extend_from_slice(&(b.len() as u16).to_le_bytes());
            out.extend_from_slice(b);
        }
        out.extend_from_slice(&(self.domain_suffixes.len() as u32).to_le_bytes());
        for d in &self.domain_suffixes {
            let b = d.as_bytes();
            out.extend_from_slice(&(b.len() as u16).to_le_bytes());
            out.extend_from_slice(b);
        }
        out.extend_from_slice(&(self.v4_cidrs.len() as u32).to_le_bytes());
        for &(net, prefix) in &self.v4_cidrs {
            out.extend_from_slice(&net.to_le_bytes());
            out.push(prefix);
        }
        out.extend_from_slice(&(self.v6_cidrs.len() as u32).to_le_bytes());
        for &(net, prefix) in &self.v6_cidrs {
            out.extend_from_slice(&net.to_le_bytes());
            out.push(prefix);
        }
        out
    }

    pub fn from_bytes(data: &[u8]) -> io::Result<Self> {
        if data.len() < 10 || &data[..8] != GRS_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid .grs header magic",
            ));
        }
        let ver = u16::from_le_bytes([data[8], data[9]]);
        if ver != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported .grs version {ver}"),
            ));
        }
        let mut pos = 10usize;
        let read_u32 = |pos: &mut usize| -> io::Result<u32> {
            let slice = data.get(*pos..*pos + 4).ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "truncated .grs u32")
            })?;
            *pos += 4;
            Ok(u32::from_le_bytes(slice.try_into().unwrap()))
        };
        let read_u16 = |pos: &mut usize| -> io::Result<u16> {
            let slice = data.get(*pos..*pos + 2).ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "truncated .grs u16")
            })?;
            *pos += 2;
            Ok(u16::from_le_bytes(slice.try_into().unwrap()))
        };

        let exact_cnt = read_u32(&mut pos)? as usize;
        let mut domains_exact = Vec::with_capacity(exact_cnt.min(100_000));
        for _ in 0..exact_cnt {
            let len = read_u16(&mut pos)? as usize;
            let s = data.get(pos..pos + len).ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "truncated .grs exact domain")
            })?;
            pos += len;
            domains_exact.push(
                std::str::from_utf8(s)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 domain"))?
                    .to_string(),
            );
        }

        let suf_cnt = read_u32(&mut pos)? as usize;
        let mut domain_suffixes = Vec::with_capacity(suf_cnt.min(200_000));
        for _ in 0..suf_cnt {
            let len = read_u16(&mut pos)? as usize;
            let s = data.get(pos..pos + len).ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "truncated .grs suffix domain")
            })?;
            pos += len;
            domain_suffixes.push(
                std::str::from_utf8(s)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 suffix"))?
                    .to_string(),
            );
        }

        let v4_cnt = read_u32(&mut pos)? as usize;
        let mut v4_cidrs = Vec::with_capacity(v4_cnt.min(200_000));
        for _ in 0..v4_cnt {
            let slice = data.get(pos..pos + 5).ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "truncated .grs v4 cidr")
            })?;
            pos += 5;
            let net = u32::from_le_bytes(slice[..4].try_into().unwrap());
            let prefix = slice[4];
            v4_cidrs.push((net, prefix));
        }

        let v6_cnt = read_u32(&mut pos)? as usize;
        let mut v6_cidrs = Vec::with_capacity(v6_cnt.min(200_000));
        for _ in 0..v6_cnt {
            let slice = data.get(pos..pos + 17).ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "truncated .grs v6 cidr")
            })?;
            pos += 17;
            let net = u128::from_le_bytes(slice[..16].try_into().unwrap());
            let prefix = slice[16];
            v6_cidrs.push((net, prefix));
        }

        Ok(Self {
            domains_exact,
            domain_suffixes,
            v4_cidrs,
            v6_cidrs,
        })
    }

    pub fn matches_domain(&self, normalized: &str) -> bool {
        if self
            .domains_exact
            .binary_search_by(|d| d.as_str().cmp(normalized))
            .is_ok()
        {
            return true;
        }
        let mut cur = normalized;
        loop {
            if self
                .domain_suffixes
                .binary_search_by(|s| s.as_str().cmp(cur))
                .is_ok()
            {
                return true;
            }
            let Some((_, rest)) = cur.split_once('.') else {
                break;
            };
            cur = rest;
        }
        false
    }

    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                let raw = u32::from(v4);
                self.v4_cidrs.iter().any(|&(net, prefix)| {
                    let mask = if prefix == 0 {
                        0
                    } else {
                        !0u32 << (32 - prefix.min(32))
                    };
                    (raw & mask) == (net & mask)
                })
            }
            IpAddr::V6(v6) => {
                let raw = u128::from(v6);
                self.v6_cidrs.iter().any(|&(net, prefix)| {
                    let mask = if prefix == 0 {
                        0
                    } else {
                        !0u128 << (128 - prefix.min(128))
                    };
                    (raw & mask) == (net & mask)
                })
            }
        }
    }

    pub fn stats(&self) -> (usize, usize, usize, usize) {
        (
            self.domains_exact.len(),
            self.domain_suffixes.len(),
            self.v4_cidrs.len(),
            self.v6_cidrs.len(),
        )
    }
}

pub fn load_provider_from_file(path: &Path) -> io::Result<CompiledGrsProvider> {
    let bytes = std::fs::read(path)?;
    if bytes.starts_with(GRS_MAGIC) {
        CompiledGrsProvider::from_bytes(&bytes)
    } else {
        let text = String::from_utf8(bytes)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 rule text file"))?;
        Ok(CompiledGrsProvider::compile_from_text(&text))
    }
}

#[derive(Debug, Clone)]
pub struct MatchOutcome {
    pub action: RuleAction,
    pub matched_rule: String,
    pub is_layer0: bool,
    pub stage: RuleStage,
}

fn default_uid_resolver() -> std::sync::Arc<dyn UidResolver> {
    #[cfg(target_os = "linux")]
    {
        std::sync::Arc::new(crate::uid::ProcfsUidResolver)
    }
    #[cfg(not(target_os = "linux"))]
    {
        std::sync::Arc::new(crate::uid::NoopUidResolver)
    }
}

struct RuleEngineState {
    mode: RulesMode,
    default_action: RuleAction,
    rules: Vec<RuleItem>,
    has_uid_rules: bool,
    uid_resolver: std::sync::Arc<dyn UidResolver>,
    providers: HashMap<String, CompiledGrsProvider>,
    layer0_bypass_hosts: HashSet<String>,
    layer0_bypass_ips: HashSet<IpAddr>,
    layer0_bypass_nets: Vec<IpNet>,
}

impl Default for RuleEngineState {
    fn default() -> Self {
        Self {
            mode: RulesMode::default(),
            default_action: RuleAction::default(),
            rules: Vec::new(),
            has_uid_rules: false,
            uid_resolver: default_uid_resolver(),
            providers: HashMap::new(),
            layer0_bypass_hosts: HashSet::new(),
            layer0_bypass_ips: HashSet::new(),
            layer0_bypass_nets: Vec::new(),
        }
    }
}

impl std::fmt::Debug for RuleEngineState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuleEngineState")
            .field("mode", &self.mode)
            .field("default_action", &self.default_action)
            .field("rules_len", &self.rules.len())
            .field("has_uid_rules", &self.has_uid_rules)
            .field("providers_len", &self.providers.len())
            .finish()
    }
}

impl Default for RuleAction {
    fn default() -> Self {
        Self::Target("PROXY".to_string())
    }
}

/// 统一四级层序规则引擎（第 0 层防环路铁律 > BYPASS 硬绕过 > 用户/Profile 自定义规则 > 内置 25KB 规则集 > 默认兜底策略）。
#[derive(Clone, Debug)]
pub struct RuleEngine {
    state: std::sync::Arc<RwLock<RuleEngineState>>,
}

impl Default for RuleEngine {
    fn default() -> Self {
        Self {
            state: std::sync::Arc::new(RwLock::new(RuleEngineState::default())),
        }
    }
}

pub type ProviderStatsEntry = (String, (usize, usize, usize, usize));
pub type RuleSnapshot = (
    RulesMode,
    RuleAction,
    Vec<RuleItem>,
    Vec<ProviderStatsEntry>,
);

impl RuleEngine {
    pub fn new(mode: RulesMode, default_action: RuleAction, rules: Vec<RuleItem>) -> Self {
        let has_uid_rules = rules.iter().any(RuleItem::has_uid_matcher);
        Self {
            state: std::sync::Arc::new(RwLock::new(RuleEngineState {
                mode,
                default_action,
                rules,
                has_uid_rules,
                ..Default::default()
            })),
        }
    }

    /// 注入自定义 `UidResolver`（供阶段 5 Android JNI 桥接或单测 Mock 使用）。
    pub fn set_uid_resolver(&self, resolver: std::sync::Arc<dyn UidResolver>) {
        self.state.write().uid_resolver = resolver;
    }

    /// 创建继承当前 provider、Layer-0 绕过集与 `UidResolver` 的只读临时规则引擎（供 `--profile` 查看/演练使用）。
    pub fn clone_with_rules(
        &self,
        mode: RulesMode,
        default_action: RuleAction,
        rules: Vec<RuleItem>,
    ) -> Self {
        let g = self.state.read();
        let has_uid_rules = rules.iter().any(RuleItem::has_uid_matcher);
        Self {
            state: std::sync::Arc::new(RwLock::new(RuleEngineState {
                mode,
                default_action,
                rules,
                has_uid_rules,
                uid_resolver: g.uid_resolver.clone(),
                providers: g.providers.clone(),
                layer0_bypass_hosts: g.layer0_bypass_hosts.clone(),
                layer0_bypass_ips: g.layer0_bypass_ips.clone(),
                layer0_bypass_nets: g.layer0_bypass_nets.clone(),
            })),
        }
    }

    pub fn update_rules(&self, mode: RulesMode, default_action: RuleAction, rules: Vec<RuleItem>) {
        let has_uid_rules = rules.iter().any(RuleItem::has_uid_matcher);
        let mut g = self.state.write();
        g.mode = mode;
        g.default_action = default_action;
        g.rules = rules;
        g.has_uid_rules = has_uid_rules;
    }

    pub fn has_uid_rules(&self) -> bool {
        self.state.read().has_uid_rules
    }

    pub fn snapshot(&self) -> RuleSnapshot {
        let g = self.state.read();
        let mut provs: Vec<_> = g
            .providers
            .iter()
            .map(|(k, p)| (k.clone(), p.stats()))
            .collect();
        provs.sort_by(|a, b| a.0.cmp(&b.0));
        (g.mode, g.default_action.clone(), g.rules.clone(), provs)
    }

    pub fn set_provider(&self, name: impl Into<String>, provider: CompiledGrsProvider) {
        self.state.write().providers.insert(name.into(), provider);
    }

    pub fn update_layer0_bypass(
        &self,
        hosts: impl IntoIterator<Item = String>,
        ips: impl IntoIterator<Item = IpAddr>,
        nets: impl IntoIterator<Item = IpNet>,
    ) {
        let mut g = self.state.write();
        g.layer0_bypass_hosts = hosts.into_iter().map(|h| normalize_host(&h)).collect();
        g.layer0_bypass_ips = ips.into_iter().collect();
        g.layer0_bypass_nets = nets.into_iter().collect();
    }

    pub fn load_cached_providers(&self, providers: &[RuleProviderDef], cache_dir: &Path) {
        for def in providers {
            let path = def
                .path
                .clone()
                .unwrap_or_else(|| cache_dir.join("rules").join(format!("{}.grs", def.name)));
            match load_provider_from_file(&path) {
                Ok(compiled) => {
                    let (e, s, v4, v6) = compiled.stats();
                    log::info!(
                        "loaded rule provider '{}' from {} (exact={}, suffix={}, v4={}, v6={})",
                        def.name,
                        path.display(),
                        e,
                        s,
                        v4,
                        v6
                    );
                    self.set_provider(&def.name, compiled);
                }
                Err(err) => {
                    log::warn!(
                        "rule provider '{}' cache unavailable at {} ({err}); degrading cleanly",
                        def.name,
                        path.display()
                    );
                }
            }
        }
    }

    /// 核心分流判定入口：无五元组上下文（如 DNS 阶段）时调用。
    pub fn evaluate(&self, domain: Option<&str>, ip: Option<IpAddr>, port: u16) -> MatchOutcome {
        self.evaluate_internal(domain, ip, port, None, None).0
    }

    /// 显式指定 UID 的分流判定（供 `gbox rule test --uid` 使用）。
    pub fn evaluate_with_uid(
        &self,
        domain: Option<&str>,
        ip: Option<IpAddr>,
        port: u16,
        uid: Option<u32>,
    ) -> MatchOutcome {
        self.evaluate_internal(domain, ip, port, uid, None).0
    }

    /// 面向连接流的判定入口：仅在规则表包含 `uid` 规则时才惰性调用 `UidResolver`。
    pub fn evaluate_for_flow(
        &self,
        domain: Option<&str>,
        ip: Option<IpAddr>,
        port: u16,
        lookup: Option<UidLookupQuery>,
    ) -> (MatchOutcome, Option<u32>) {
        self.evaluate_internal(domain, ip, port, None, lookup)
    }

    fn evaluate_internal(
        &self,
        domain: Option<&str>,
        ip: Option<IpAddr>,
        port: u16,
        explicit_uid: Option<u32>,
        lookup: Option<UidLookupQuery>,
    ) -> (MatchOutcome, Option<u32>) {
        let g = self.state.read();
        let norm_domain = domain.map(normalize_host).filter(|s| !s.is_empty());

        // --- 第 0 层：防环路与内网铁律（最高优先级，任何用户规则不得覆盖）---
        if let Some(d) = norm_domain.as_deref()
            && (matches_private_domain(d) || g.layer0_bypass_hosts.contains(d))
        {
            return (
                MatchOutcome {
                    action: RuleAction::Direct,
                    matched_rule: "layer0:private_or_infra_domain".to_string(),
                    is_layer0: true,
                    stage: RuleStage::Layer0,
                },
                explicit_uid,
            );
        }
        if let Some(addr) = ip
            && (matches_private_ip(addr)
                || is_reserved_virtual_or_fake_ip(addr)
                || g.layer0_bypass_ips.contains(&addr)
                || g.layer0_bypass_nets.iter().any(|n| n.contains(&addr)))
        {
            return (
                MatchOutcome {
                    action: RuleAction::Direct,
                    matched_rule: "layer0:private_or_infra_ip".to_string(),
                    is_layer0: true,
                    stage: RuleStage::Layer0,
                },
                explicit_uid,
            );
        }

        // --- 惰性 UID 反查：无 uid 规则时零性能开销 ---
        let resolved_uid = match (explicit_uid, g.has_uid_rules, lookup) {
            (Some(u), _, _) => Some(u),
            (None, true, Some(query)) => g.uid_resolver.resolve_uid(query),
            _ => None,
        };

        // --- 内置模式 (builtin:private + builtin:cn-core) ---
        if matches!(g.mode, RulesMode::Builtin) && g.rules.is_empty() {
            if let Some(d) = norm_domain.as_deref()
                && matches_cn_domain(d)
            {
                return (
                    MatchOutcome {
                        action: RuleAction::Direct,
                        matched_rule: "builtin:cn-core(domain)".to_string(),
                        is_layer0: false,
                        stage: RuleStage::Normal,
                    },
                    resolved_uid,
                );
            }
            if let Some(IpAddr::V4(v4)) = ip
                && matches_cn_ipv4(v4)
            {
                return (
                    MatchOutcome {
                        action: RuleAction::Direct,
                        matched_rule: "builtin:cn-core(ip)".to_string(),
                        is_layer0: false,
                        stage: RuleStage::Normal,
                    },
                    resolved_uid,
                );
            }
            return (
                MatchOutcome {
                    action: g.default_action.clone(),
                    matched_rule: "default_action".to_string(),
                    is_layer0: false,
                    stage: RuleStage::Default,
                },
                resolved_uid,
            );
        }

        // --- Pass 1: BYPASS 硬绕过层（严格高于所有普通规则）---
        for item in &g.rules {
            if item.is_bypass()
                && matches_rule(&g, item, norm_domain.as_deref(), ip, port, resolved_uid)
            {
                return (
                    MatchOutcome {
                        action: RuleAction::Bypass,
                        matched_rule: item.describe(),
                        is_layer0: false,
                        stage: RuleStage::Bypass,
                    },
                    resolved_uid,
                );
            }
        }

        // --- Pass 2: 普通规则层（严格按配置顺序自上而下匹配）---
        for item in &g.rules {
            if !item.is_bypass()
                && matches_rule(&g, item, norm_domain.as_deref(), ip, port, resolved_uid)
            {
                return (
                    MatchOutcome {
                        action: item.action.clone(),
                        matched_rule: item.describe(),
                        is_layer0: false,
                        stage: RuleStage::Normal,
                    },
                    resolved_uid,
                );
            }
        }

        if matches!(g.mode, RulesMode::Builtin)
            && (norm_domain.as_deref().is_some_and(matches_cn_domain)
                || matches!(ip, Some(IpAddr::V4(v4)) if matches_cn_ipv4(v4)))
        {
            return (
                MatchOutcome {
                    action: RuleAction::Direct,
                    matched_rule: "builtin:cn-core".to_string(),
                    is_layer0: false,
                    stage: RuleStage::Normal,
                },
                resolved_uid,
            );
        }

        (
            MatchOutcome {
                action: g.default_action.clone(),
                matched_rule: "default_action".to_string(),
                is_layer0: false,
                stage: RuleStage::Default,
            },
            resolved_uid,
        )
    }

    pub fn provider_stats(&self) -> Vec<(String, (usize, usize, usize, usize))> {
        self.state
            .read()
            .providers
            .iter()
            .map(|(k, v)| (k.clone(), v.stats()))
            .collect()
    }
}

fn matches_rule(
    g: &RuleEngineState,
    item: &RuleItem,
    domain: Option<&str>,
    ip: Option<IpAddr>,
    port: u16,
    uid: Option<u32>,
) -> bool {
    matches_item(g, &item.matcher, domain, ip, port, uid)
        && item
            .extra_conditions
            .iter()
            .all(|m| matches_item(g, m, domain, ip, port, uid))
}

fn matches_item(
    g: &RuleEngineState,
    matcher: &RuleMatcher,
    domain: Option<&str>,
    ip: Option<IpAddr>,
    port: u16,
    uid: Option<u32>,
) -> bool {
    match matcher {
        RuleMatcher::Uid(expected) => uid == Some(*expected),
        RuleMatcher::Package(pkg) => {
            #[cfg(not(target_os = "android"))]
            {
                static WARNED: std::sync::atomic::AtomicBool =
                    std::sync::atomic::AtomicBool::new(false);
                if !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                    log::warn!(
                        "ignoring Android package rule 'pkg:{pkg}' on non-Android host (no-op)"
                    );
                }
            }
            #[cfg(target_os = "android")]
            let _ = pkg;
            false
        }
        RuleMatcher::Domain(exact) => domain.is_some_and(|d| d == exact),
        RuleMatcher::DomainSuffix(suf) => domain.is_some_and(|d| domain_suffix_match(d, suf)),
        RuleMatcher::DomainKeyword(kw) => domain.is_some_and(|d| d.contains(kw.as_str())),
        RuleMatcher::IpCidr(net) => ip.is_some_and(|addr| net.contains(&addr)),
        RuleMatcher::Port(ranges) => ranges.iter().any(|r| r.contains(port)),
        RuleMatcher::GeoIp(tag) => match tag.as_str() {
            "private" | "lan" => ip.is_some_and(matches_private_ip),
            "cn" => matches!(ip, Some(IpAddr::V4(v4)) if matches_cn_ipv4(v4)),
            name => g
                .providers
                .get(name)
                .is_some_and(|p| ip.is_some_and(|a| p.matches_ip(a))),
        },
        RuleMatcher::GeoSite(tag) => match tag.as_str() {
            "private" | "lan" => domain.is_some_and(matches_private_domain),
            "cn" => domain.is_some_and(matches_cn_domain),
            name => g
                .providers
                .get(name)
                .is_some_and(|p| domain.is_some_and(|d| p.matches_domain(d))),
        },
        RuleMatcher::RuleSet(set_id) => match set_id.as_str() {
            "builtin:private" => {
                domain.is_some_and(matches_private_domain) || ip.is_some_and(matches_private_ip)
            }
            "builtin:cn-core" => {
                domain.is_some_and(matches_cn_domain)
                    || matches!(ip, Some(IpAddr::V4(v4)) if matches_cn_ipv4(v4))
            }
            other => {
                let name = other.strip_prefix("provider:").unwrap_or(other);
                g.providers.get(name).is_some_and(|p| {
                    domain.is_some_and(|d| p.matches_domain(d))
                        || ip.is_some_and(|a| p.matches_ip(a))
                })
            }
        },
        RuleMatcher::Final => true,
    }
}

fn describe_matcher(m: &RuleMatcher) -> String {
    match m {
        RuleMatcher::Uid(u) => format!("uid:{u}"),
        RuleMatcher::Package(pkg) => format!("uid:pkg:{pkg}"),
        RuleMatcher::Domain(v) => format!("domain:{v}"),
        RuleMatcher::DomainSuffix(v) => format!("domain_suffix:{v}"),
        RuleMatcher::DomainKeyword(v) => format!("domain_keyword:{v}"),
        RuleMatcher::IpCidr(v) => format!("ip_cidr:{v}"),
        RuleMatcher::RuleSet(v) => format!("rule_set:{v}"),
        RuleMatcher::GeoIp(v) => format!("geoip:{v}"),
        RuleMatcher::GeoSite(v) => format!("geosite:{v}"),
        RuleMatcher::Port(_) => "port".to_string(),
        RuleMatcher::Final => "final".to_string(),
    }
}

pub fn normalize_host(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

pub fn domain_suffix_match(domain: &str, suffix: &str) -> bool {
    if domain.is_empty() || suffix.is_empty() {
        return false;
    }
    domain == suffix
        || domain
            .strip_suffix(suffix)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

/// 刷新并编译规则集至 `<cache_dir>/rules/<name>.grs`（失败时保留本地已有缓存）。
pub async fn refresh_rule_provider(
    def: &RuleProviderDef,
    cache_dir: &Path,
    dialer: &OutboundDialer,
) -> anyhow::Result<CompiledGrsProvider> {
    let Some(url) = def.url.as_deref() else {
        let local = def
            .path
            .clone()
            .unwrap_or_else(|| cache_dir.join("rules").join(format!("{}.grs", def.name)));
        return Ok(load_provider_from_file(&local)?);
    };
    let bytes = fetch_url_bytes_bypass_tun(url, dialer).await?;
    let compiled = if bytes.starts_with(GRS_MAGIC) {
        CompiledGrsProvider::from_bytes(&bytes)?
    } else {
        let text = String::from_utf8(bytes)?;
        CompiledGrsProvider::compile_from_text(&text)
    };
    let target = def
        .path
        .clone()
        .unwrap_or_else(|| cache_dir.join("rules").join(format!("{}.grs", def.name)));
    if let Some(parent) = target.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    std::fs::write(&target, compiled.to_bytes())?;
    Ok(compiled)
}

/// 使用防环路拨号逻辑拉取 HTTP(S) 内容（无 `dynamic-http` 时仅支持明文 HTTP）。
pub async fn fetch_url_bytes_bypass_tun(
    url: &str,
    dialer: &OutboundDialer,
) -> anyhow::Result<Vec<u8>> {
    let trimmed = url.trim();
    if trimmed.starts_with("https://") {
        #[cfg(feature = "dynamic-http")]
        {
            crate::ensure_rustls_crypto_provider();
            // 先使用 OutboundDialer 进行引导解析并确认未命中虚拟网段，再走 HTTPS 请求
            let without = trimmed.trim_start_matches("https://");
            let host_port = without.split('/').next().unwrap_or("");
            let (host, port) = if let Some((h, p)) = host_port.rsplit_once(':') {
                (h, p.parse::<u16>().unwrap_or(443))
            } else {
                (host_port, 443)
            };
            let resolved = dialer.resolve_host(host, port).await?;
            let builder =
                crate::utils::http_get::reqwest_client_builder(std::time::Duration::from_secs(15))
                    .resolve(host, resolved[0]);
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let builder = if let Some(iface) = dialer.explicit_interface_name() {
                builder.interface(iface)
            } else {
                builder
            };
            let client = builder.build()?;
            let resp = client.get(trimmed).send().await?;
            if !resp.status().is_success() {
                anyhow::bail!("HTTP 状态码异常: {}", resp.status());
            }
            let body = resp.bytes().await?;
            return Ok(body.to_vec());
        }
        #[cfg(not(feature = "dynamic-http"))]
        {
            let _ = dialer;
            anyhow::bail!(
                "下载 HTTPS 资源 ({trimmed}) 需要 Cargo feature \"dynamic-http\"（路由器离线环境可预置 .grs/.yaml 缓存）"
            );
        }
    }

    if let Some(rest) = trimmed.strip_prefix("http://") {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (host_port, path) = match rest.split_once('/') {
            Some((hp, p)) => (hp, format!("/{p}")),
            None => (rest, "/".to_string()),
        };
        let (host, port) = if let Some((h, p)) = host_port.rsplit_once(':') {
            (h, p.parse::<u16>().unwrap_or(80))
        } else {
            (host_port, 80)
        };
        let mut stream = dialer.connect_tcp_host(host, port).await?;
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host_port}\r\nUser-Agent: gbox/0.3\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await?;
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await?;
        let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
            anyhow::bail!("HTTP 响应缺少头部结束标记");
        };
        return Ok(raw[pos + 4..].to_vec());
    }

    anyhow::bail!("不支持的 URL 协议: {url}")
}

/// 提取所有适合映射为 Android `VpnService.Builder.addDisallowedApplication(packageName)` 的单条件 `BYPASS` 包名。
pub fn extract_android_vpn_bypass_packages(rules: &[RuleItem]) -> Vec<String> {
    let mut out = Vec::new();
    for r in rules {
        if r.is_bypass()
            && !r.is_multi_condition()
            && let RuleMatcher::Package(ref pkg) = r.matcher
            && !out.contains(pkg)
        {
            out.push(pkg.clone());
        }
    }
    out
}

/// 将规则列表中的 `Package(pkg)` 批量解析为本机 `Uid(u32)` 规则供 `RuleEngine` 匹配。
pub fn resolve_android_rules(
    rules: &[RuleItem],
    resolver: &dyn Fn(&str) -> Option<u32>,
) -> Vec<RuleItem> {
    rules.iter().map(|r| r.resolve_packages(resolver)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn layer0_iron_law_always_overrides_user_proxy_rules() {
        let engine = RuleEngine::new(
            RulesMode::Provider,
            RuleAction::Target("PROXY".to_string()),
            vec![
                RuleItem::from_config("domain-suffix", Some("vnt"), "PROXY").unwrap(),
                RuleItem::from_config("ip-cidr", Some("100.64.0.0/10"), "PROXY").unwrap(),
                RuleItem::from_config("final", None, "PROXY").unwrap(),
            ],
        );
        engine.update_layer0_bypass(
            vec!["proxy.example.com".to_string()],
            vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))],
            vec!["192.168.50.0/24".parse().unwrap()],
        );

        let r_vnt = engine.evaluate(Some("nas.vnt"), None, 80);
        assert!(r_vnt.is_layer0);
        assert_eq!(r_vnt.action, RuleAction::Direct);

        let r_cgnat = engine.evaluate(None, Some(IpAddr::V4(Ipv4Addr::new(100, 65, 1, 2))), 443);
        assert!(r_cgnat.is_layer0);
        assert_eq!(r_cgnat.action, RuleAction::Direct);

        let r_proxy_host = engine.evaluate(Some("proxy.example.com"), None, 443);
        assert!(r_proxy_host.is_layer0);
        assert_eq!(r_proxy_host.action, RuleAction::Direct);

        let r_bootstrap_ip =
            engine.evaluate(None, Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))), 443);
        assert!(r_bootstrap_ip.is_layer0);
        assert_eq!(r_bootstrap_ip.action, RuleAction::Direct);
    }

    #[test]
    fn builtin_mode_matches_cn_core_and_falls_back_to_proxy() {
        let engine = RuleEngine::default();
        assert_eq!(
            engine.evaluate(Some("www.baidu.com"), None, 443).action,
            RuleAction::Direct
        );
        assert_eq!(
            engine.evaluate(Some("sub.custom.cn"), None, 443).action,
            RuleAction::Direct
        );
        assert_eq!(
            engine.evaluate(Some("www.google.com"), None, 443).action,
            RuleAction::Target("PROXY".to_string())
        );
        assert_eq!(
            engine
                .evaluate(None, Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))), 443)
                .action,
            RuleAction::Target("PROXY".to_string())
        );
    }

    #[test]
    fn grs_binary_roundtrip_and_offline_degradation() {
        let raw = "DOMAIN,exact.example.org\nDOMAIN-SUFFIX,corp.example\nIP-CIDR,45.33.32.156/32\n+.cdn.test\n";
        let compiled = CompiledGrsProvider::compile_from_text(raw);
        let bytes = compiled.to_bytes();
        let reloaded = CompiledGrsProvider::from_bytes(&bytes).unwrap();
        assert!(reloaded.matches_domain("exact.example.org"));
        assert!(reloaded.matches_domain("a.corp.example"));
        assert!(reloaded.matches_domain("img.cdn.test"));
        assert!(!reloaded.matches_domain("other.com"));
        assert!(reloaded.matches_ip("45.33.32.156".parse().unwrap()));

        let engine = RuleEngine::new(
            RulesMode::Provider,
            RuleAction::Direct,
            vec![
                RuleItem::from_config("rule-set", Some("provider:custom"), "PROXY").unwrap(),
                RuleItem::from_config("rule-set", Some("provider:missing"), "REJECT").unwrap(),
            ],
        );
        engine.set_provider("custom", reloaded);
        assert_eq!(
            engine.evaluate(Some("api.corp.example"), None, 443).action,
            RuleAction::Target("PROXY".to_string())
        );
        // 缺失的外置 provider 优雅降级，不中断执行
        assert_eq!(
            engine.evaluate(Some("unknown.io"), None, 443).action,
            RuleAction::Direct
        );
    }

    struct CountingMockResolver {
        calls: std::sync::atomic::AtomicU32,
        ret: Option<u32>,
    }

    impl UidResolver for CountingMockResolver {
        fn resolve_uid(&self, _query: UidLookupQuery) -> Option<u32> {
            self.calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.ret
        }
    }

    #[test]
    fn uid_resolver_is_skipped_when_no_uid_rules_exist() {
        let resolver = std::sync::Arc::new(CountingMockResolver {
            calls: std::sync::atomic::AtomicU32::new(0),
            ret: Some(10248),
        });
        let engine = RuleEngine::new(
            RulesMode::Provider,
            RuleAction::Direct,
            vec![RuleItem::from_config("domain-suffix", Some("example.com"), "PROXY").unwrap()],
        );
        engine.set_uid_resolver(resolver.clone());

        let q = UidLookupQuery::new(
            crate::uid::UidProtocol::Tcp,
            "127.0.0.1:40000".parse().unwrap(),
            "1.1.1.1:443".parse().unwrap(),
        );
        let (out, uid) = engine.evaluate_for_flow(
            Some("a.example.com"),
            Some("1.1.1.1".parse().unwrap()),
            443,
            Some(q),
        );
        assert_eq!(out.action, RuleAction::Target("PROXY".to_string()));
        assert_eq!(uid, None);
        assert_eq!(
            resolver.calls.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "must NOT invoke UidResolver when rule table has no uid matcher"
        );
    }

    #[test]
    fn bypass_beats_later_and_earlier_normal_rules_and_supports_and_conditions() {
        let resolver = std::sync::Arc::new(CountingMockResolver {
            calls: std::sync::atomic::AtomicU32::new(0),
            ret: Some(10248),
        });
        let engine = RuleEngine::new(
            RulesMode::Provider,
            RuleAction::Direct,
            vec![
                // 普通规则排在前面
                RuleItem::from_config("domain-suffix", Some("bank.example"), "PROXY").unwrap(),
                RuleItem::from_config("uid", Some("10248"), "PROXY").unwrap(),
                // BYPASS 排在普通规则之后，仍须严格优先命中
                RuleItem::from_conditions(
                    vec![
                        RuleMatcher::from_config("uid", Some("10248")).unwrap(),
                        RuleMatcher::from_config("domain-suffix", Some("bank.example")).unwrap(),
                    ],
                    "BYPASS",
                )
                .unwrap(),
            ],
        );
        engine.set_uid_resolver(resolver.clone());

        let q = UidLookupQuery::new(
            crate::uid::UidProtocol::Tcp,
            "10.0.0.2:41000".parse().unwrap(),
            "1.1.1.1:443".parse().unwrap(),
        );
        let (out_bypass, uid_hit) = engine.evaluate_for_flow(
            Some("api.bank.example"),
            Some("1.1.1.1".parse().unwrap()),
            443,
            Some(q),
        );
        assert_eq!(out_bypass.action, RuleAction::Bypass);
        assert_eq!(out_bypass.stage, RuleStage::Bypass);
        assert_eq!(uid_hit, Some(10248));
        assert_eq!(resolver.calls.load(std::sync::atomic::Ordering::Relaxed), 1);

        // 仅命中 uid=10248 但域名不匹配 bank.example -> BYPASS 的 AND 条件不成立，落入普通规则
        let out_normal = engine.evaluate_with_uid(
            Some("other.example"),
            Some("1.1.1.1".parse().unwrap()),
            443,
            Some(10248),
        );
        assert_eq!(out_normal.action, RuleAction::Target("PROXY".to_string()));
        assert_eq!(out_normal.stage, RuleStage::Normal);
    }

    #[test]
    fn android_package_rules_degrade_safely_and_extract_bypass_and_resolve_uids() {
        let rules = vec![
            RuleItem::from_config("uid", Some("pkg:com.eg.android.AlipayGphone"), "BYPASS")
                .unwrap(),
            RuleItem::from_conditions(
                vec![
                    RuleMatcher::from_config("uid", Some("pkg:com.android.chrome")).unwrap(),
                    RuleMatcher::from_config("domain-suffix", Some("internal.test")).unwrap(),
                ],
                "BYPASS",
            )
            .unwrap(),
            RuleItem::from_config("uid", Some("pkg:org.telegram.messenger"), "PROXY").unwrap(),
            RuleItem::from_config("uid", Some("pkg:com.missing.app"), "DIRECT").unwrap(),
            RuleItem::from_config("match", None, "PROXY").unwrap(),
        ];

        assert!(rules[0].has_package_matcher());
        assert!(!rules[0].has_uid_matcher());

        // 仅单条件 uid(pkg) + BYPASS 提取给 VpnService.addDisallowedApplication
        let bypass_pkgs = extract_android_vpn_bypass_packages(&rules);
        assert_eq!(bypass_pkgs, vec!["com.eg.android.AlipayGphone".to_string()]);

        // 未解析包名时（非 Android 宿主）安全跳过，落入后续兜底规则，不触发 UidResolver
        let noop_engine = RuleEngine::new(RulesMode::Provider, RuleAction::Direct, rules.clone());
        assert!(!noop_engine.has_uid_rules());
        let out_non_android =
            noop_engine.evaluate_with_uid(Some("example.com"), None, 443, Some(10200));
        assert_eq!(
            out_non_android.action,
            RuleAction::Target("PROXY".to_string())
        );

        // Android 运行时解析 pkg -> uid（未安装应用保留 Package 占位并安全跳过）
        let resolved = resolve_android_rules(&rules, &|pkg| match pkg {
            "com.eg.android.AlipayGphone" => Some(10101),
            "com.android.chrome" => Some(10102),
            "org.telegram.messenger" => Some(10103),
            _ => None,
        });
        let android_engine = RuleEngine::new(RulesMode::Provider, RuleAction::Direct, resolved);
        assert!(android_engine.has_uid_rules());

        let out_tg =
            android_engine.evaluate_with_uid(Some("api.telegram.org"), None, 443, Some(10103));
        assert_eq!(out_tg.action, RuleAction::Target("PROXY".to_string()));
        let out_chrome_internal =
            android_engine.evaluate_with_uid(Some("app.internal.test"), None, 443, Some(10102));
        assert_eq!(out_chrome_internal.action, RuleAction::Bypass);
    }
}
