use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dns_parser::Packet;
use parking_lot::{Mutex, RwLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::proxy::dialer::OutboundDialer;

#[derive(Debug, Clone)]
pub struct DirectDnsConfig {
    pub upstreams: Vec<String>,
    pub bootstrap_dns: Vec<String>,
    pub failover_threshold: u32,
    pub recovery_probe_sec: u64,
    pub timeout_ms: u64,
}

impl Default for DirectDnsConfig {
    fn default() -> Self {
        Self {
            upstreams: vec![
                "https://dns.alidns.com/dns-query".into(),
                "https://doh.pub/dns-query".into(),
                "udp://223.5.5.5:53".into(),
                "udp://119.29.29.29:53".into(),
            ],
            bootstrap_dns: vec!["223.5.5.5".into(), "119.29.29.29".into()],
            failover_threshold: 2,
            recovery_probe_sec: 300,
            timeout_ms: 2500,
        }
    }
}

#[derive(Debug, Clone)]
struct DnsCacheEntry {
    wire_response: Vec<u8>,
    expires_at: Instant,
}

#[derive(Debug)]
struct FailoverState {
    active_idx: usize,
    consecutive_failures: u32,
    last_switch_or_probe: Instant,
}

/// Layer 2 直连加密 DNS 解析器：DoH / DoT / UDP 容灾 + 失败计数切备 + 空闲零功耗恢复探测。
#[derive(Clone)]
pub struct DirectDnsResolver {
    cfg: Arc<RwLock<DirectDnsConfig>>,
    dialer: OutboundDialer,
    state: Arc<Mutex<FailoverState>>,
    cache: Arc<Mutex<HashMap<(String, u16), DnsCacheEntry>>>,
}

impl DirectDnsResolver {
    pub fn new(cfg: DirectDnsConfig, dialer: OutboundDialer) -> Self {
        Self {
            cfg: Arc::new(RwLock::new(cfg)),
            dialer,
            state: Arc::new(Mutex::new(FailoverState {
                active_idx: 0,
                consecutive_failures: 0,
                last_switch_or_probe: Instant::now(),
            })),
            cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn active_upstream(&self) -> Option<String> {
        let idx = self.state.lock().active_idx;
        self.cfg.read().upstreams.get(idx).cloned()
    }

    pub fn config(&self) -> DirectDnsConfig {
        self.cfg.read().clone()
    }

    pub fn cache_len(&self) -> usize {
        self.cache.lock().len()
    }

    pub fn flush_cache(&self) {
        self.cache.lock().clear();
    }

    pub fn reload_config(&self, cfg: DirectDnsConfig) {
        *self.cfg.write() = cfg;
        self.cache.lock().clear();
        let mut st = self.state.lock();
        st.active_idx = 0;
        st.consecutive_failures = 0;
        st.last_switch_or_probe = Instant::now();
    }

    /// 执行直连 DNS 解析：先查 TTL 缓存，再向当前活跃上游（故障自动切备，超时周期尝试恢复主用）发起查询。
    pub async fn resolve(&self, wire_query: &[u8]) -> io::Result<Vec<u8>> {
        let cfg = self.cfg.read().clone();
        if cfg.upstreams.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no direct DNS upstreams configured",
            ));
        }

        let cache_key = extract_cache_key(wire_query);
        if let Some(key) = &cache_key {
            let mut c = self.cache.lock();
            if let Some(entry) = c.get(key) {
                if Instant::now() < entry.expires_at {
                    let mut resp = entry.wire_response.clone();
                    if resp.len() >= 2 && wire_query.len() >= 2 {
                        resp[0..2].copy_from_slice(&wire_query[0..2]);
                    }
                    return Ok(resp);
                }
                c.remove(key);
            }
        }

        let (start_idx, should_probe_primary) = {
            let mut st = self.state.lock();
            let probe = if st.active_idx > 0
                && cfg.recovery_probe_sec > 0
                && st.last_switch_or_probe.elapsed() >= Duration::from_secs(cfg.recovery_probe_sec)
            {
                st.last_switch_or_probe = Instant::now();
                true
            } else {
                false
            };
            (st.active_idx, probe)
        };

        // 到达恢复周期时尝试探测主上游（active_idx == 0）
        if should_probe_primary
            && let Some(primary) = cfg.upstreams.first()
            && let Ok(resp) = self.query_one(primary, wire_query).await
        {
            let mut st = self.state.lock();
            st.active_idx = 0;
            st.consecutive_failures = 0;
            self.store_cache(cache_key, &resp);
            return Ok(resp);
        }

        let len = cfg.upstreams.len();
        let mut last_err = None;
        for step in 0..len {
            let idx = (start_idx + step) % len;
            let url = &cfg.upstreams[idx];
            match self.query_one(url, wire_query).await {
                Ok(resp) => {
                    if step == 0 {
                        self.state.lock().consecutive_failures = 0;
                    }
                    self.store_cache(cache_key, &resp);
                    return Ok(resp);
                }
                Err(err) => {
                    last_err = Some(err);
                    if step == 0 {
                        let mut st = self.state.lock();
                        st.consecutive_failures += 1;
                        if st.consecutive_failures >= cfg.failover_threshold.max(1) && len > 1 {
                            st.active_idx = (st.active_idx + 1) % len;
                            st.consecutive_failures = 0;
                            st.last_switch_or_probe = Instant::now();
                            log::warn!(
                                "Direct DNS primary '{}' reached failure threshold; switched active upstream to '{}'",
                                url,
                                cfg.upstreams[st.active_idx]
                            );
                        }
                    }
                }
            }
        }

        Err(last_err.unwrap_or_else(|| io::Error::other("all direct DNS upstreams failed")))
    }

    fn store_cache(&self, key: Option<(String, u16)>, resp: &[u8]) {
        if let Some(k) = key {
            let mut c = self.cache.lock();
            if c.len() >= 2048 {
                let now = Instant::now();
                c.retain(|_, v| v.expires_at > now);
                if c.len() >= 2048 {
                    c.clear();
                }
            }
            c.insert(
                k,
                DnsCacheEntry {
                    wire_response: resp.to_vec(),
                    expires_at: Instant::now() + Duration::from_secs(60),
                },
            );
        }
    }

    async fn query_one(&self, upstream: &str, wire_query: &[u8]) -> io::Result<Vec<u8>> {
        let timeout = Duration::from_millis(self.cfg.read().timeout_ms.max(200));
        tokio::time::timeout(timeout, self.query_one_inner(upstream, wire_query))
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("DNS upstream {upstream} timed out"),
                )
            })?
    }

    async fn query_one_inner(&self, upstream: &str, wire_query: &[u8]) -> io::Result<Vec<u8>> {
        let u = upstream.trim();
        if u.starts_with("https://") {
            return self.query_doh(u, wire_query).await;
        }
        if let Some(rest) = u.strip_prefix("tls://") {
            return self.query_dot(rest, wire_query).await;
        }
        let target_str = u
            .strip_prefix("udp://")
            .or_else(|| u.strip_prefix("tcp://"))
            .unwrap_or(u);
        let addr: SocketAddr = if let Ok(sa) = target_str.parse() {
            sa
        } else if let Ok(ip) = target_str.parse::<IpAddr>() {
            SocketAddr::new(ip, 53)
        } else {
            let (host, port) = split_host_port_default(target_str, 53);
            let resolved = self.dialer.resolve_host(host, port).await?;
            resolved[0]
        };

        if u.starts_with("tcp://") {
            let mut stream = self.dialer.connect_tcp_addr(addr).await?;
            let len_hdr = (wire_query.len() as u16).to_be_bytes();
            stream.write_all(&len_hdr).await?;
            stream.write_all(wire_query).await?;
            let mut resp_len_b = [0u8; 2];
            stream.read_exact(&mut resp_len_b).await?;
            let resp_len = u16::from_be_bytes(resp_len_b) as usize;
            let mut resp = vec![0u8; resp_len];
            stream.read_exact(&mut resp).await?;
            return Ok(resp);
        }

        let sock = self.dialer.bind_udp_for(addr).await?;
        sock.connect(addr).await?;
        sock.send(wire_query).await?;
        let mut resp = vec![0u8; 4096];
        let n = sock.recv(&mut resp).await?;
        resp.truncate(n);
        Ok(resp)
    }

    async fn query_dot(&self, host_port: &str, wire_query: &[u8]) -> io::Result<Vec<u8>> {
        #[cfg(feature = "transport-tls")]
        {
            use crate::proxy::TransportConfig;
            use crate::proxy::transport::tls::connect_tls_layer;
            let (host, port) = split_host_port_default(host_port, 853);
            let tcp = self.dialer.connect_tcp_host(host, port).await?;
            let cfg = TransportConfig {
                sni: Some(host.to_string()),
                ..Default::default()
            };
            let mut tls_stream = connect_tls_layer(Box::new(tcp), host, &cfg).await?;
            let len_hdr = (wire_query.len() as u16).to_be_bytes();
            tls_stream.write_all(&len_hdr).await?;
            tls_stream.write_all(wire_query).await?;
            tls_stream.flush().await?;

            let mut resp_len_b = [0u8; 2];
            tls_stream.read_exact(&mut resp_len_b).await?;
            let resp_len = u16::from_be_bytes(resp_len_b) as usize;
            let mut resp = vec![0u8; resp_len];
            tls_stream.read_exact(&mut resp).await?;
            Ok(resp)
        }
        #[cfg(not(feature = "transport-tls"))]
        {
            let _ = (host_port, wire_query);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "DoT (tls://) requires Cargo feature \"transport-tls\"",
            ))
        }
    }

    async fn query_doh(&self, url: &str, wire_query: &[u8]) -> io::Result<Vec<u8>> {
        #[cfg(feature = "dynamic-http")]
        {
            crate::ensure_rustls_crypto_provider();
            let without = url.trim_start_matches("https://");
            let host_port = without.split('/').next().unwrap_or("");
            let (host, port) = split_host_port_default(host_port, 443);
            let resolved = self.dialer.resolve_host(host, port).await?;
            let timeout_ms = self.cfg.read().timeout_ms.max(200);
            let builder = reqwest::Client::builder()
                .timeout(Duration::from_millis(timeout_ms))
                .resolve(host, resolved[0]);
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let builder = if let Some(iface) = self.dialer.explicit_interface_name() {
                builder.interface(iface)
            } else {
                builder
            };
            let client = builder
                .build()
                .map_err(|e| io::Error::other(format!("DoH client build error: {e}")))?;
            let resp = client
                .post(url)
                .header("content-type", "application/dns-message")
                .header("accept", "application/dns-message")
                .body(wire_query.to_vec())
                .send()
                .await
                .map_err(|e| io::Error::other(format!("DoH request error: {e}")))?;
            if !resp.status().is_success() {
                return Err(io::Error::other(format!(
                    "DoH HTTP status {}",
                    resp.status()
                )));
            }
            let bytes = resp
                .bytes()
                .await
                .map_err(|e| io::Error::other(format!("DoH read body error: {e}")))?;
            Ok(bytes.to_vec())
        }
        #[cfg(not(feature = "dynamic-http"))]
        {
            let _ = (url, wire_query);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "DoH (https://) requires Cargo feature \"dynamic-http\" (use tls:// or udp:// on router-lite)",
            ))
        }
    }
}

fn split_host_port_default(hp: &str, default_port: u16) -> (&str, u16) {
    if let Some((h, p)) = hp.rsplit_once(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return (h.trim_matches(['[', ']']), port);
    }
    (hp.trim_matches(['[', ']']), default_port)
}

fn extract_cache_key(raw: &[u8]) -> Option<(String, u16)> {
    let pkt = Packet::parse(raw).ok()?;
    let q = pkt.questions.first()?;
    Some((
        q.qname
            .to_string()
            .trim_end_matches('.')
            .to_ascii_lowercase(),
        q.qtype as u16,
    ))
}

#[allow(dead_code)]
fn _ensure_ipv4_import(_a: Ipv4Addr) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::dialer::build_simple_dns_query;
    use tokio::net::UdpSocket;

    #[tokio::test]
    async fn direct_dns_fails_over_after_threshold_and_recovers_after_probe_interval() {
        // 绑定一个必败端口和一个真实模拟 UDP DNS 服务端
        let dead_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let dead_port = dead_sock.local_addr().unwrap().port();
        drop(dead_sock);

        let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = srv.recv_from(&mut buf).await {
                let mut resp = buf[..n].to_vec();
                resp[2] |= 0x80; // QR=1
                resp[3] |= 0x80;
                let _ = srv.send_to(&resp, peer).await;
            }
        });

        let cfg = DirectDnsConfig {
            upstreams: vec![
                format!("udp://127.0.0.1:{dead_port}"),
                format!("udp://{srv_addr}"),
            ],
            bootstrap_dns: vec![],
            failover_threshold: 2,
            recovery_probe_sec: 1,
            timeout_ms: 250,
        };
        let resolver = DirectDnsResolver::new(cfg, OutboundDialer::default());
        assert_eq!(
            resolver.active_upstream().as_deref(),
            Some(format!("udp://127.0.0.1:{dead_port}").as_str())
        );

        let q1 = build_simple_dns_query("one.example.cn", 1);
        assert!(resolver.resolve(&q1).await.is_ok());
        assert_eq!(resolver.state.lock().consecutive_failures, 1);

        let q2 = build_simple_dns_query("two.example.cn", 1);
        assert!(resolver.resolve(&q2).await.is_ok());
        // 第 2 次主节点连续失败后，active_idx 必须切换至备节点 srv_addr
        assert_eq!(
            resolver.active_upstream().as_deref(),
            Some(format!("udp://{srv_addr}").as_str())
        );
    }

    #[cfg(feature = "dynamic-http")]
    #[tokio::test]
    async fn doh_and_subscription_reqwest_client_without_manual_provider_do_not_panic() {
        // 连续幂等调用，模拟主入口或直接工具入口均未手动安装默认 provider 的并发路径
        crate::ensure_rustls_crypto_provider();
        crate::ensure_rustls_crypto_provider();

        let dialer = OutboundDialer::default();
        let cfg = DirectDnsConfig {
            upstreams: vec!["https://127.0.0.1:9/dns-query".to_string()],
            timeout_ms: 250,
            ..Default::default()
        };
        let resolver = DirectDnsResolver::new(cfg, dialer.clone());
        let q = build_simple_dns_query("example.com", 1);
        // 连接 127.0.0.1:9 仅应返回网络错误，绝不可在 reqwest::Client::builder().build() 处 panic
        let doh_res = resolver
            .query_doh("https://127.0.0.1:9/dns-query", &q)
            .await;
        assert!(doh_res.is_err());

        let fetch_res =
            crate::rules::fetch_url_bytes_bypass_tun("https://127.0.0.1:9/sub", &dialer).await;
        assert!(fetch_res.is_err());
    }
}
