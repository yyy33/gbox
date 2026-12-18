use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{Ipv4Net, Ipv6Net};
use parking_lot::RwLock;

use crate::rules::{domain_suffix_match, normalize_host};

#[derive(Debug, Clone)]
pub struct FakeIpConfig {
    pub enabled: bool,
    pub ipv4_cidr: Ipv4Net,
    pub ipv6_cidr: Option<Ipv6Net>,
    pub pool_size: usize,
    pub exclude_suffixes: Vec<String>,
}

impl Default for FakeIpConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            ipv4_cidr: "198.18.0.0/15".parse().unwrap(),
            ipv6_cidr: Some("fc00::/18".parse().unwrap()),
            pool_size: 65536,
            exclude_suffixes: vec![
                "*.local".into(),
                "*.lan".into(),
                "*.internal".into(),
                "*.vnt".into(),
            ],
        }
    }
}

#[derive(Debug)]
struct FakeIpInner {
    cfg: FakeIpConfig,
    cursor_v4: u32,
    cursor_v6: u128,
    domain_to_v4: HashMap<String, Ipv4Addr>,
    v4_to_domain: HashMap<Ipv4Addr, String>,
    lru_v4: VecDeque<String>,
    domain_to_v6: HashMap<String, Ipv6Addr>,
    v6_to_domain: HashMap<Ipv6Addr, String>,
    lru_v6: VecDeque<String>,
}

impl FakeIpInner {
    fn new(cfg: FakeIpConfig) -> Self {
        let cap = cfg.pool_size.max(16);
        Self {
            cfg,
            cursor_v4: 1,
            cursor_v6: 1,
            domain_to_v4: HashMap::with_capacity(cap.min(4096)),
            v4_to_domain: HashMap::with_capacity(cap.min(4096)),
            lru_v4: VecDeque::with_capacity(cap.min(4096)),
            domain_to_v6: HashMap::new(),
            v6_to_domain: HashMap::new(),
            lru_v6: VecDeque::new(),
        }
    }

    fn alloc_v4(&mut self, domain: &str) -> Ipv4Addr {
        let norm = normalize_host(domain);
        if let Some(&existing) = self.domain_to_v4.get(&norm) {
            return existing;
        }
        let max_pool = self.cfg.pool_size.max(16);
        if self.domain_to_v4.len() >= max_pool
            && let Some(oldest) = self.lru_v4.pop_front()
            && let Some(old_ip) = self.domain_to_v4.remove(&oldest)
        {
            self.v4_to_domain.remove(&old_ip);
        }

        let net_base = u32::from(self.cfg.ipv4_cidr.network());
        let host_bits = 32 - u32::from(self.cfg.ipv4_cidr.prefix_len());
        let span = (1u64 << host_bits).saturating_sub(2).max(1);

        let offset = ((self.cursor_v4 as u64 - 1) % span) + 1;
        self.cursor_v4 = self.cursor_v4.wrapping_add(1).max(1);
        let ip = Ipv4Addr::from(net_base.wrapping_add(offset as u32));
        if let Some(prev_dom) = self.v4_to_domain.remove(&ip) {
            self.domain_to_v4.remove(&prev_dom);
        }

        self.domain_to_v4.insert(norm.clone(), ip);
        self.v4_to_domain.insert(ip, norm.clone());
        self.lru_v4.push_back(norm);
        ip
    }

    fn alloc_v6(&mut self, domain: &str) -> Option<Ipv6Addr> {
        let net6 = self.cfg.ipv6_cidr?;
        let norm = normalize_host(domain);
        if let Some(&existing) = self.domain_to_v6.get(&norm) {
            return Some(existing);
        }
        let max_pool = self.cfg.pool_size.max(16);
        if self.domain_to_v6.len() >= max_pool
            && let Some(oldest) = self.lru_v6.pop_front()
            && let Some(old_ip) = self.domain_to_v6.remove(&oldest)
        {
            self.v6_to_domain.remove(&old_ip);
        }
        let net_base = u128::from(net6.network());
        let offset = self.cursor_v6.max(1);
        self.cursor_v6 = self.cursor_v6.wrapping_add(1).max(1);
        let candidate = Ipv6Addr::from(net_base.wrapping_add(offset));
        if let Some(prev_dom) = self.v6_to_domain.remove(&candidate) {
            self.domain_to_v6.remove(&prev_dom);
        }
        self.domain_to_v6.insert(norm.clone(), candidate);
        self.v6_to_domain.insert(candidate, norm.clone());
        self.lru_v6.push_back(norm);
        Some(candidate)
    }
}

#[derive(Clone, Debug)]
pub struct FakeIpPool {
    inner: std::sync::Arc<RwLock<FakeIpInner>>,
}

impl Default for FakeIpPool {
    fn default() -> Self {
        Self::new(FakeIpConfig::default())
    }
}

impl FakeIpPool {
    pub fn new(cfg: FakeIpConfig) -> Self {
        Self {
            inner: std::sync::Arc::new(RwLock::new(FakeIpInner::new(cfg))),
        }
    }

    pub fn update_config(&self, cfg: FakeIpConfig) {
        let mut g = self.inner.write();
        g.cfg = cfg;
    }

    pub fn is_enabled(&self) -> bool {
        self.inner.read().cfg.enabled
    }

    pub fn is_excluded(&self, domain: &str) -> bool {
        let norm = normalize_host(domain);
        let g = self.inner.read();
        g.cfg.exclude_suffixes.iter().any(|pat| {
            let clean = pat.trim().trim_start_matches("*.").trim_start_matches('.');
            let clean = clean.to_ascii_lowercase();
            domain_suffix_match(&norm, &clean)
        })
    }

    pub fn contains_ip(&self, ip: IpAddr) -> bool {
        let g = self.inner.read();
        match ip {
            IpAddr::V4(v4) => g.cfg.ipv4_cidr.contains(&v4),
            IpAddr::V6(v6) => g.cfg.ipv6_cidr.is_some_and(|n| n.contains(&v6)),
        }
    }

    pub fn allocate_v4(&self, domain: &str) -> Ipv4Addr {
        self.inner.write().alloc_v4(domain)
    }

    pub fn allocate_v6(&self, domain: &str) -> Option<Ipv6Addr> {
        self.inner.write().alloc_v6(domain)
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        let g = self.inner.read();
        match ip {
            IpAddr::V4(v4) => g.v4_to_domain.get(&v4).cloned(),
            IpAddr::V6(v6) => g.v6_to_domain.get(&v6).cloned(),
        }
    }

    pub fn stats(&self) -> (usize, usize) {
        let g = self.inner.read();
        (g.v4_to_domain.len(), g.v6_to_domain.len())
    }

    pub fn config(&self) -> FakeIpConfig {
        self.inner.read().cfg.clone()
    }

    pub fn flush(&self) {
        let mut g = self.inner.write();
        g.domain_to_v4.clear();
        g.v4_to_domain.clear();
        g.lru_v4.clear();
        g.domain_to_v6.clear();
        g.v6_to_domain.clear();
        g.lru_v6.clear();
        g.cursor_v4 = 1;
        g.cursor_v6 = 1;
    }

    pub fn reload_config(&self, cfg: FakeIpConfig) {
        let mut g = self.inner.write();
        let cidr_changed = g.cfg.ipv4_cidr != cfg.ipv4_cidr || g.cfg.ipv6_cidr != cfg.ipv6_cidr;
        g.cfg = cfg;
        if cidr_changed {
            g.domain_to_v4.clear();
            g.v4_to_domain.clear();
            g.lru_v4.clear();
            g.domain_to_v6.clear();
            g.v6_to_domain.clear();
            g.lru_v6.clear();
            g.cursor_v4 = 1;
            g.cursor_v6 = 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fakeip_allocates_evicts_and_resolves_back() {
        let cfg = FakeIpConfig {
            enabled: true,
            ipv4_cidr: "198.18.0.0/28".parse().unwrap(),
            ipv6_cidr: Some("fc00::/18".parse().unwrap()),
            pool_size: 16,
            exclude_suffixes: vec!["*.local".into(), "*.vnt".into()],
        };
        let pool = FakeIpPool::new(cfg);
        assert!(pool.is_excluded("printer.local"));
        assert!(!pool.is_excluded("example.com"));

        let ip1 = pool.allocate_v4("a.example.com");
        assert_eq!(pool.allocate_v4("a.example.com"), ip1);
        assert_eq!(
            pool.lookup(IpAddr::V4(ip1)).as_deref(),
            Some("a.example.com")
        );
        assert!(pool.contains_ip(IpAddr::V4(ip1)));

        let ip6 = pool.allocate_v6("a.example.com").unwrap();
        assert_eq!(
            pool.lookup(IpAddr::V6(ip6)).as_deref(),
            Some("a.example.com")
        );
        assert!(pool.contains_ip(IpAddr::V6(ip6)));

        for i in 0..20 {
            let _ = pool.allocate_v4(&format!("d{i}.example.org"));
        }
        let (v4_len, _) = pool.stats();
        assert!(v4_len <= 16);
    }
}
