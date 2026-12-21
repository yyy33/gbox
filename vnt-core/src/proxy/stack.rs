use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use parking_lot::{Mutex, RwLock};
use tcp_ip::tcp::TcpListener;
use tcp_ip::udp::UdpSocket as StackUdpSocket;
use tcp_ip::{IpStackConfig, IpStackRecv, IpStackSend, ip_stack};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::Mutex as AsyncMutex;
use tokio::sync::mpsc;

use crate::dns::fakeip::FakeIpPool;
use crate::local_dns::LocalDnsResolver;
use crate::protocol::transmission::TransmissionBytes;
use crate::proxy::dialer::OutboundDialer;
use crate::proxy::health::{NodePool, ResolvedCandidate};
use crate::proxy::prepend_stream::PrependStream;
use crate::proxy::sniff::sniff_stream_head;
use crate::proxy::{BoxedProxyUdpSession, TargetAddr, dial_node_tcp, dial_node_udp};
use crate::rules::{RuleAction, RuleEngine};
use crate::uid::{UidLookupQuery, UidProtocol};
use crate::utils::task_control::{SubTask, TaskGroup};

const UDP_NAT_IDLE_SECS: u32 = 120;
const UDP_NAT_GC_INTERVAL: Duration = Duration::from_secs(30);
const TCP_HALF_CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct SniffConfig {
    pub tls: bool,
    pub http: bool,
    pub override_dest: bool,
    pub timeout_ms: u64,
}

impl Default for SniffConfig {
    fn default() -> Self {
        Self {
            tls: true,
            http: true,
            override_dest: true,
            timeout_ms: 80,
        }
    }
}

const MAX_RECENT_CONNS: usize = 128;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ConnRecord {
    pub proto: String,
    pub src: String,
    pub dest: String,
    pub matched_rule: String,
    pub stage: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    pub action: String,
    pub resolved_via: String,
    pub timestamp_unix: u64,
}

fn push_conn_record(ring: &Arc<Mutex<VecDeque<ConnRecord>>>, rec: ConnRecord) {
    let mut g = ring.lock();
    if g.len() >= MAX_RECENT_CONNS {
        g.pop_front();
    }
    g.push_back(rec);
}

#[derive(Clone)]
pub(crate) struct ProxyStackHandle {
    packet_tx: mpsc::Sender<TransmissionBytes>,
    sniff: Arc<RwLock<SniffConfig>>,
    hijack_dns_53: Arc<AtomicBool>,
    recent_conns: Arc<Mutex<VecDeque<ConnRecord>>>,
    active_tcp: Arc<AtomicUsize>,
    active_udp: Arc<AtomicUsize>,
    _tasks: Arc<AsyncMutex<Vec<SubTask>>>,
}

impl ProxyStackHandle {
    pub fn try_send(&self, pkt: TransmissionBytes) -> bool {
        self.packet_tx.try_send(pkt).is_ok()
    }

    pub fn update_runtime(&self, sniff_cfg: SniffConfig, hijack_dns_53: bool) {
        *self.sniff.write() = sniff_cfg;
        self.hijack_dns_53.store(hijack_dns_53, Ordering::Relaxed);
    }

    pub fn active_connections_count(&self) -> usize {
        self.active_tcp.load(Ordering::Relaxed) + self.active_udp.load(Ordering::Relaxed)
    }

    pub fn recent_connections(&self, limit: usize) -> Vec<ConnRecord> {
        let g = self.recent_conns.lock();
        let skip = if limit > 0 && g.len() > limit {
            g.len() - limit
        } else {
            0
        };
        g.iter().skip(skip).cloned().collect()
    }
}

struct ActiveTcpGuard(Arc<AtomicUsize>);

impl ActiveTcpGuard {
    fn enter(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(counter)
    }
}

impl Drop for ActiveTcpGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

struct UdpNatEntry {
    session: Option<Arc<AsyncMutex<BoxedProxyUdpSession>>>,
    direct_sock: Option<Arc<UdpSocket>>,
    last_active_secs: Arc<AtomicU32>,
    task: SubTask,
}

#[inline]
fn elapsed_secs_u32(base: Instant) -> u32 {
    base.elapsed().as_secs().min(u32::MAX as u64) as u32
}

#[inline]
fn touch_udp_activity(last_active_secs: &AtomicU32, base: Instant) {
    last_active_secs.store(elapsed_secs_u32(base), Ordering::Relaxed);
}

fn collect_expired_udp_nat(
    nat_table: &Mutex<HashMap<(SocketAddr, SocketAddr), UdpNatEntry>>,
    now_secs: u32,
    idle_timeout_secs: u32,
) -> Vec<SubTask> {
    let mut g = nat_table.lock();
    let expired_keys: Vec<(SocketAddr, SocketAddr)> = g
        .iter()
        .filter_map(|(&key, entry)| {
            let last = entry.last_active_secs.load(Ordering::Relaxed);
            (now_secs.saturating_sub(last) >= idle_timeout_secs).then_some(key)
        })
        .collect();
    let mut tasks = Vec::with_capacity(expired_keys.len());
    for key in expired_keys {
        if let Some(entry) = g.remove(&key) {
            tasks.push(entry.task);
        }
    }
    tasks
}

async fn relay_tcp_bidirectional(
    r1: &mut (dyn tokio::io::AsyncRead + Unpin + Send),
    w1: &mut (dyn tokio::io::AsyncWrite + Unpin + Send),
    r2: &mut (dyn tokio::io::AsyncRead + Unpin + Send),
    w2: &mut (dyn tokio::io::AsyncWrite + Unpin + Send),
    half_close_timeout: Duration,
) {
    let mut c1 = std::pin::pin!(async {
        let res = tokio::io::copy(r1, w2).await;
        let _ = w2.shutdown().await;
        res
    });
    let mut c2 = std::pin::pin!(async {
        let res = tokio::io::copy(r2, w1).await;
        let _ = w1.shutdown().await;
        res
    });

    tokio::select! {
        res = &mut c1 => {
            if res.is_ok() {
                let _ = tokio::time::timeout(half_close_timeout, c2).await;
            }
        }
        res = &mut c2 => {
            if res.is_ok() {
                let _ = tokio::time::timeout(half_close_timeout, c1).await;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn start_proxy_stack(
    task_group: &TaskGroup,
    mtu: u16,
    tun_sender: mpsc::Sender<TransmissionBytes>,
    rules: RuleEngine,
    node_pool: NodePool,
    local_dns: LocalDnsResolver,
    fakeip: FakeIpPool,
    dialer: OutboundDialer,
    sniff_cfg: SniffConfig,
    hijack_dns_53: bool,
) -> anyhow::Result<ProxyStackHandle> {
    let cfg = IpStackConfig::builder().mtu(mtu).build();
    let (stack, ip_stack_send, ip_stack_recv) = ip_stack(cfg)?;
    let tcp_listener = TcpListener::bind_all(stack.clone()).await?;
    let udp_socket = Arc::new(StackUdpSocket::bind_all(stack).await?);

    let (packet_tx, mut packet_rx) = mpsc::channel::<TransmissionBytes>(1024);

    // Task 1: TUN -> tcp_ip IpStackSend
    let feed_task = task_group.spawn_restartable({
        let ip_stack_send: IpStackSend = ip_stack_send;
        async move {
            while let Some(pkt) = packet_rx.recv().await {
                if let Err(err) = ip_stack_send.send_ip_packet(pkt.as_ref()).await {
                    log::debug!("proxy stack feed error: {err}");
                }
            }
        }
    });

    // Task 2: tcp_ip IpStackRecv -> SharedTunHost write queue (非阻塞 try_send 防卡死)
    let recv_task = task_group.spawn_restartable({
        let mut ip_stack_recv: IpStackRecv = ip_stack_recv;
        async move {
            loop {
                let mut bytes = TransmissionBytes::new_offset_zeroed(0);
                match ip_stack_recv.recv(&mut bytes).await {
                    Ok(len) => {
                        if bytes.set_len(len).is_ok() {
                            let _ = tun_sender.try_send(bytes);
                        }
                    }
                    Err(err) => {
                        log::debug!("proxy stack recv ended: {err}");
                        break;
                    }
                }
            }
        }
    });

    let sniff = Arc::new(RwLock::new(sniff_cfg));
    let hijack = Arc::new(AtomicBool::new(hijack_dns_53));
    let recent_conns = Arc::new(Mutex::new(VecDeque::with_capacity(MAX_RECENT_CONNS)));
    let active_tcp = Arc::new(AtomicUsize::new(0));
    let active_udp = Arc::new(AtomicUsize::new(0));

    // Task 3: TCP handler
    let tcp_task = task_group.spawn_restartable({
        let rules = rules.clone();
        let node_pool = node_pool.clone();
        let local_dns = local_dns.clone();
        let fakeip = fakeip.clone();
        let dialer = dialer.clone();
        let group = task_group.clone();
        let sniff = sniff.clone();
        let hijack = hijack.clone();
        let recent_conns = recent_conns.clone();
        let active_tcp = active_tcp.clone();
        async move {
            run_tcp_accept_loop(
                group,
                tcp_listener,
                rules,
                node_pool,
                local_dns,
                fakeip,
                dialer,
                sniff,
                hijack,
                recent_conns,
                active_tcp,
            )
            .await;
        }
    });

    // Task 4: UDP + TUN :53 hijack handler
    let udp_task = task_group.spawn_restartable({
        let group = task_group.clone();
        let hijack = hijack.clone();
        let recent_conns = recent_conns.clone();
        let active_udp = active_udp.clone();
        async move {
            run_udp_loop(
                group,
                udp_socket,
                rules,
                node_pool,
                local_dns,
                fakeip,
                dialer,
                hijack,
                recent_conns,
                active_udp,
            )
            .await;
        }
    });

    Ok(ProxyStackHandle {
        packet_tx,
        sniff,
        hijack_dns_53: hijack,
        recent_conns,
        active_tcp,
        active_udp,
        _tasks: Arc::new(AsyncMutex::new(vec![
            feed_task, recv_task, tcp_task, udp_task,
        ])),
    })
}

#[allow(clippy::too_many_arguments)]
async fn run_tcp_accept_loop(
    task_group: TaskGroup,
    mut listener: TcpListener,
    rules: RuleEngine,
    node_pool: NodePool,
    local_dns: LocalDnsResolver,
    fakeip: FakeIpPool,
    dialer: OutboundDialer,
    sniff_cfg_lock: Arc<RwLock<SniffConfig>>,
    hijack_dns_53: Arc<AtomicBool>,
    recent_conns: Arc<Mutex<VecDeque<ConnRecord>>>,
    active_tcp: Arc<AtomicUsize>,
) {
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                log::warn!("proxy tcp accept error: {e:?}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let (Ok(dst), Ok(src)) = (stream.local_addr(), stream.peer_addr()) else {
            continue;
        };

        let rules = rules.clone();
        let node_pool = node_pool.clone();
        let local_dns = local_dns.clone();
        let fakeip = fakeip.clone();
        let dialer = dialer.clone();
        let sniff_cfg = sniff_cfg_lock.read().clone();
        let hijack = hijack_dns_53.load(Ordering::Relaxed);
        let recent_conns = recent_conns.clone();
        let active_tcp = active_tcp.clone();

        task_group.spawn(async move {
            let _active_guard = ActiveTcpGuard::enter(active_tcp);
            let Ok((mut tun_write, mut tun_read)) = stream.split() else {
                return;
            };

            // 1. TUN TCP 53 端口劫持
            if hijack && dst.port() == 53 {
                let mut len_b = [0u8; 2];
                while tun_read.read_exact(&mut len_b).await.is_ok() {
                    let qlen = u16::from_be_bytes(len_b) as usize;
                    if qlen == 0 || qlen > 4096 {
                        break;
                    }
                    let mut qbuf = vec![0u8; qlen];
                    if tun_read.read_exact(&mut qbuf).await.is_err() {
                        break;
                    }
                    if let Some(resp) = local_dns.resolve_wire_query(&qbuf).await {
                        let rlen = (resp.len() as u16).to_be_bytes();
                        if tun_write.write_all(&rlen).await.is_err()
                            || tun_write.write_all(&resp).await.is_err()
                        {
                            break;
                        }
                    }
                }
                return;
            }

            // 2. FakeIP 反查与 TLS/HTTP 首包嗅探
            let fake_domain = fakeip.lookup(dst.ip());
            let (buffered, sniffed_domain) = if sniff_cfg.tls || sniff_cfg.http {
                match sniff_stream_head(
                    &mut tun_read,
                    sniff_cfg.timeout_ms,
                    sniff_cfg.tls,
                    sniff_cfg.http,
                )
                .await
                {
                    Ok(outcome) => (outcome.buffered, outcome.host),
                    Err(_) => return,
                }
            } else {
                (Box::default(), None)
            };

            let effective_domain = match (fake_domain, sniffed_domain) {
                (Some(f), Some(s)) if sniff_cfg.override_dest => Some(s).or(Some(f)),
                (Some(f), _) => Some(f),
                (None, Some(s)) => Some(s),
                (None, None) => None,
            };

            // 若落 FakeIP 地址池却未找到域名也未嗅探出 SNI/Host，绝不将 198.18.x.y 当真实 IP 外发
            if fakeip.contains_ip(dst.ip()) && effective_domain.is_none() {
                log::debug!("dropped orphan FakeIP TCP flow {src} -> {dst}");
                return;
            }

            // 3. 规则引擎二次精准匹配（已拿到完整域名或真实 IP；仅含 uid 规则时惰性反查 UID）
            let (outcome, resolved_uid) = rules.evaluate_for_flow(
                effective_domain.as_deref(),
                Some(dst.ip()),
                dst.port(),
                Some(UidLookupQuery::new(UidProtocol::Tcp, src, dst)),
            );
            let stage_str = outcome.stage.as_str().to_string();
            let target_addr = match effective_domain {
                Some(ref dom) => TargetAddr::Domain(dom.clone(), dst.port()),
                None => TargetAddr::Ip(dst),
            };
            let now_ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();

            let mut tun_read_prepended = PrependStream::new(tun_read, Some(buffered));

            match outcome.action {
                RuleAction::Reject => {
                    push_conn_record(
                        &recent_conns,
                        ConnRecord {
                            proto: "tcp".into(),
                            src: src.to_string(),
                            dest: target_addr.to_string(),
                            matched_rule: outcome.matched_rule,
                            stage: stage_str,
                            uid: resolved_uid,
                            action: "REJECT".into(),
                            resolved_via: "reject".into(),
                            timestamp_unix: now_ts,
                        },
                    );
                }
                RuleAction::Direct | RuleAction::Bypass | RuleAction::Mesh => {
                    let is_bypass = outcome.action == RuleAction::Bypass;
                    push_conn_record(
                        &recent_conns,
                        ConnRecord {
                            proto: "tcp".into(),
                            src: src.to_string(),
                            dest: target_addr.to_string(),
                            matched_rule: outcome.matched_rule,
                            stage: stage_str,
                            uid: resolved_uid,
                            action: if is_bypass {
                                "BYPASS".into()
                            } else {
                                "DIRECT".into()
                            },
                            resolved_via: if is_bypass {
                                "bypass".into()
                            } else {
                                "direct".into()
                            },
                            timestamp_unix: now_ts,
                        },
                    );
                    let dial_res = match &target_addr {
                        TargetAddr::Domain(host, port) => dialer.connect_tcp_host(host, *port).await,
                        TargetAddr::Ip(sa) => dialer.connect_tcp_addr(*sa).await,
                    };
                    match dial_res {
                        Ok(out) => {
                            let (mut out_r, mut out_w) = out.into_split();
                            relay_tcp_bidirectional(
                                &mut tun_read_prepended,
                                &mut tun_write,
                                &mut out_r,
                                &mut out_w,
                                TCP_HALF_CLOSE_TIMEOUT,
                            )
                            .await;
                        }
                        Err(err) => {
                            log::debug!("direct/bypass TCP dial to {target_addr} failed: {err}");
                        }
                    }
                }
                RuleAction::Target(ref target_name) => {
                    let Some(candidate) = node_pool.select_target(target_name) else {
                        log::warn!("no available node for target '{target_name}' ({target_addr})");
                        return;
                    };
                    match candidate {
                        ResolvedCandidate::L4(node) => {
                            push_conn_record(
                                &recent_conns,
                                ConnRecord {
                                    proto: "tcp".into(),
                                    src: src.to_string(),
                                    dest: target_addr.to_string(),
                                    matched_rule: outcome.matched_rule,
                                    stage: stage_str,
                                    uid: resolved_uid,
                                    action: target_name.clone(),
                                    resolved_via: format!("node:{}", node.name),
                                    timestamp_unix: now_ts,
                                },
                            );
                            let start = Instant::now();
                            match dial_node_tcp(&node, &target_addr, &dialer).await {
                                Ok(proxy_stream) => {
                                    node_pool.record_success(
                                        &node.name,
                                        start.elapsed().as_millis().max(1) as u32,
                                    );
                                    let (mut pr, mut pw) = tokio::io::split(proxy_stream);
                                    relay_tcp_bidirectional(
                                        &mut tun_read_prepended,
                                        &mut tun_write,
                                        &mut pr,
                                        &mut pw,
                                        TCP_HALF_CLOSE_TIMEOUT,
                                    )
                                    .await;
                                }
                                Err(err) => {
                                    node_pool.record_failure(&node.name, err.to_string());
                                    log::debug!(
                                        "proxy dial via '{}' to {} failed: {err}",
                                        node.name,
                                        target_addr
                                    );
                                }
                            }
                        }
                        ResolvedCandidate::L3Egress { network_name } => {
                            // 若流量通过 ProxyStack（如 FakeIP 域名出口）命中 net:<name>，使用物理直连或提醒走直接路由
                            log::debug!(
                                "ProxyStack TCP {target_addr} matched L3 net:{network_name}; dialing resolved IP via direct dialer"
                            );
                            if let TargetAddr::Domain(host, port) = &target_addr
                                && let Ok(out) = dialer.connect_tcp_host(host, *port).await
                            {
                                let (mut out_r, mut out_w) = out.into_split();
                                relay_tcp_bidirectional(
                                    &mut tun_read_prepended,
                                    &mut tun_write,
                                    &mut out_r,
                                    &mut out_w,
                                    TCP_HALF_CLOSE_TIMEOUT,
                                )
                                .await;
                            }
                        }
                    }
                }
            }
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_udp_loop(
    task_group: TaskGroup,
    udp_socket: Arc<StackUdpSocket>,
    rules: RuleEngine,
    node_pool: NodePool,
    local_dns: LocalDnsResolver,
    fakeip: FakeIpPool,
    dialer: OutboundDialer,
    hijack_dns_53: Arc<AtomicBool>,
    recent_conns: Arc<Mutex<VecDeque<ConnRecord>>>,
    active_udp: Arc<AtomicUsize>,
) {
    let nat_table: Arc<Mutex<HashMap<(SocketAddr, SocketAddr), UdpNatEntry>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut buf = vec![0u8; 65536];
    let base = Instant::now();
    let mut gc_interval = tokio::time::interval_at(
        tokio::time::Instant::now() + UDP_NAT_GC_INTERVAL,
        UDP_NAT_GC_INTERVAL,
    );
    gc_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        active_udp.store(nat_table.lock().len(), Ordering::Relaxed);
        let (len, src, dst) = tokio::select! {
            _ = gc_interval.tick() => {
                let expired = collect_expired_udp_nat(
                    &nat_table,
                    elapsed_secs_u32(base),
                    UDP_NAT_IDLE_SECS,
                );
                active_udp.store(nat_table.lock().len(), Ordering::Relaxed);
                for task in expired {
                    task.stop().await;
                }
                continue;
            }
            recv_res = udp_socket.recv_from_to(&mut buf) => {
                match recv_res {
                    Ok(v) => v,
                    Err(e) => {
                        log::warn!("proxy udp recv error: {e:?}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                }
            }
        };

        // 1. TUN UDP 53 端口劫持：直交三层 DNS 并立即原路写回
        if hijack_dns_53.load(Ordering::Relaxed) && dst.port() == 53 {
            let query = buf[..len].to_vec();
            let dns = local_dns.clone();
            let sock = udp_socket.clone();
            tokio::spawn(async move {
                if let Some(resp) = dns.resolve_wire_query(&query).await {
                    let _ = sock.send_from_to(&resp, dst, src).await;
                }
            });
            continue;
        }

        let payload = buf[..len].to_vec();
        let key = (src, dst);
        let existing = {
            let g = nat_table.lock();
            if let Some(entry) = g.get(&key) {
                touch_udp_activity(&entry.last_active_secs, base);
                Some((entry.session.clone(), entry.direct_sock.clone()))
            } else {
                None
            }
        };

        let target_addr = match fakeip.lookup(dst.ip()) {
            Some(domain) => TargetAddr::Domain(domain, dst.port()),
            None => {
                if fakeip.contains_ip(dst.ip()) {
                    continue;
                }
                TargetAddr::Ip(dst)
            }
        };

        if let Some((sess_opt, sock_opt)) = existing {
            if let Some(sess) = sess_opt {
                tokio::spawn(async move {
                    let _ = sess.lock().await.send_to(&payload, &target_addr).await;
                });
            } else if let Some(sock) = sock_opt {
                tokio::spawn(async move {
                    let _ = sock.send(&payload).await;
                });
            }
            continue;
        }

        let domain_opt = match &target_addr {
            TargetAddr::Domain(d, _) => Some(d.as_str()),
            TargetAddr::Ip(_) => None,
        };
        let (outcome, resolved_uid) = rules.evaluate_for_flow(
            domain_opt,
            Some(dst.ip()),
            dst.port(),
            Some(UidLookupQuery::new(UidProtocol::Udp, src, dst)),
        );
        let now_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let resolved_via = match &outcome.action {
            RuleAction::Bypass => "bypass".to_string(),
            RuleAction::Mesh => "mesh".to_string(),
            RuleAction::Direct => "direct".to_string(),
            RuleAction::Reject => "reject".to_string(),
            RuleAction::Target(t) => t.clone(),
        };
        push_conn_record(
            &recent_conns,
            ConnRecord {
                proto: "udp".into(),
                src: src.to_string(),
                dest: target_addr.to_string(),
                matched_rule: outcome.matched_rule.clone(),
                stage: outcome.stage.as_str().to_string(),
                uid: resolved_uid,
                action: outcome.action.as_str().to_string(),
                resolved_via,
                timestamp_unix: now_ts,
            },
        );
        match outcome.action {
            RuleAction::Reject => continue,
            RuleAction::Direct | RuleAction::Bypass | RuleAction::Mesh => {
                let real_dst = match &target_addr {
                    TargetAddr::Ip(sa) => *sa,
                    TargetAddr::Domain(h, p) => {
                        let Ok(addrs) = dialer.resolve_host(h, *p).await else {
                            continue;
                        };
                        addrs[0]
                    }
                };
                let Ok(sock) = dialer.bind_udp_for(real_dst).await else {
                    continue;
                };
                if sock.connect(real_dst).await.is_err() {
                    continue;
                }
                let sock = Arc::new(sock);
                let _ = sock.send(&payload).await;
                let r_sock = sock.clone();
                let stack_sock = udp_socket.clone();
                let last_active_secs = Arc::new(AtomicU32::new(elapsed_secs_u32(base)));
                let pump_active = last_active_secs.clone();
                let pump = task_group.spawn_restartable(async move {
                    let mut rbuf = vec![0u8; 65535];
                    while let Ok(n) = r_sock.recv(&mut rbuf).await {
                        touch_udp_activity(&pump_active, base);
                        if stack_sock.send_from_to(&rbuf[..n], dst, src).await.is_err() {
                            break;
                        }
                    }
                });
                nat_table.lock().insert(
                    key,
                    UdpNatEntry {
                        session: None,
                        direct_sock: Some(sock),
                        last_active_secs,
                        task: pump,
                    },
                );
            }
            RuleAction::Target(ref target_name) => {
                let Some(ResolvedCandidate::L4(node)) = node_pool.select_target(target_name) else {
                    continue;
                };
                if !node.udp {
                    log::debug!("skipping UDP flow for '{}' (udp=false)", node.name);
                    continue;
                }
                let Ok(mut sess) = dial_node_udp(&node, &dialer).await else {
                    node_pool.record_failure(&node.name, "UDP dial failed");
                    continue;
                };
                if sess.send_to(&payload, &target_addr).await.is_err() {
                    continue;
                }
                let sess = Arc::new(AsyncMutex::new(sess));
                let r_sess = sess.clone();
                let stack_sock = udp_socket.clone();
                let last_active_secs = Arc::new(AtomicU32::new(elapsed_secs_u32(base)));
                let pump_active = last_active_secs.clone();
                let pump = task_group.spawn_restartable(async move {
                    let mut rbuf = vec![0u8; 65535];
                    loop {
                        let res = r_sess.lock().await.recv_from(&mut rbuf).await;
                        match res {
                            Ok((n, _from)) => {
                                touch_udp_activity(&pump_active, base);
                                if stack_sock.send_from_to(&rbuf[..n], dst, src).await.is_err() {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                });
                nat_table.lock().insert(
                    key,
                    UdpNatEntry {
                        session: Some(sess),
                        direct_sock: None,
                        last_active_secs,
                        task: pump,
                    },
                );
            }
        }
    }
}

#[allow(dead_code)]
fn _is_ipv4(ip: IpAddr) -> bool {
    ip.is_ipv4()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::pending;
    use std::net::Ipv4Addr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn tcp_relay_propagates_half_close_and_drains_reply() {
        let (client_end, relay_left) = tokio::io::duplex(4096);
        let (relay_right, server_end) = tokio::io::duplex(4096);

        let (mut cr, mut cw) = tokio::io::split(client_end);
        let (mut rl_r, mut rl_w) = tokio::io::split(relay_left);
        let (mut rr_r, mut rr_w) = tokio::io::split(relay_right);
        let (mut sr, mut sw) = tokio::io::split(server_end);

        let relay_handle = tokio::spawn(async move {
            relay_tcp_bidirectional(
                &mut rl_r,
                &mut rl_w,
                &mut rr_r,
                &mut rr_w,
                Duration::from_secs(5),
            )
            .await;
        });

        // Client sends request and half-closes its write side
        cw.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
        cw.shutdown().await.unwrap();

        // Server reads until it observes EOF propagated by relay's shutdown()
        let mut req = Vec::new();
        sr.read_to_end(&mut req).await.unwrap();
        assert_eq!(req, b"GET / HTTP/1.0\r\n\r\n");

        // Server writes full response AFTER observing client EOF, then closes
        sw.write_all(b"HTTP/1.0 200 OK\r\n\r\nhello").await.unwrap();
        sw.shutdown().await.unwrap();

        let mut resp = Vec::new();
        cr.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"HTTP/1.0 200 OK\r\n\r\nhello");

        tokio::time::timeout(Duration::from_secs(2), relay_handle)
            .await
            .expect("relay task must finish promptly after bidirectional EOF")
            .unwrap();
    }

    #[tokio::test]
    async fn tcp_relay_half_close_timeout_prevents_hanging() {
        let (client_end, relay_left) = tokio::io::duplex(1024);
        let (relay_right, server_end) = tokio::io::duplex(1024);

        let (_cr, mut cw) = tokio::io::split(client_end);
        let (mut rl_r, mut rl_w) = tokio::io::split(relay_left);
        let (mut rr_r, mut rr_w) = tokio::io::split(relay_right);
        let (mut sr, _sw_keep_open) = tokio::io::split(server_end);

        let relay_handle = tokio::spawn(async move {
            relay_tcp_bidirectional(
                &mut rl_r,
                &mut rl_w,
                &mut rr_r,
                &mut rr_w,
                Duration::from_millis(80),
            )
            .await;
        });

        cw.write_all(b"ping").await.unwrap();
        cw.shutdown().await.unwrap();

        let mut req = Vec::new();
        sr.read_to_end(&mut req).await.unwrap();
        assert_eq!(req, b"ping");

        // _sw_keep_open never writes EOF; relay must exit cleanly after half-close timeout
        tokio::time::timeout(Duration::from_secs(1), relay_handle)
            .await
            .expect("relay task must exit on half-close timeout instead of hanging")
            .unwrap();
    }

    #[tokio::test]
    async fn udp_nat_bidirectional_refresh_prevents_eviction_and_gc_stops_idle_tasks() {
        let manager = crate::utils::task_control::TaskGroupManager::new();
        let (group, _guard) = manager.create_task().unwrap();
        let nat_table: Mutex<HashMap<(SocketAddr, SocketAddr), UdpNatEntry>> =
            Mutex::new(HashMap::new());

        let src = SocketAddr::from((Ipv4Addr::new(10, 0, 0, 2), 50000));
        let dst = SocketAddr::from((Ipv4Addr::new(8, 8, 8, 8), 53));
        let last_active_secs = Arc::new(AtomicU32::new(10));
        let (drop_tx, drop_rx) = tokio::sync::oneshot::channel::<()>();
        let pump = group.spawn_restartable(async move {
            let _hold = drop_tx;
            pending::<()>().await;
        });
        assert!(pump.is_running());

        nat_table.lock().insert(
            (src, dst),
            UdpNatEntry {
                session: None,
                direct_sock: None,
                last_active_secs: last_active_secs.clone(),
                task: pump,
            },
        );

        // Simulate inbound reply packet refreshing last_active_secs at t=110s
        last_active_secs.store(110, Ordering::Relaxed);
        let expired_at_150 = collect_expired_udp_nat(&nat_table, 150, UDP_NAT_IDLE_SECS);
        assert!(
            expired_at_150.is_empty(),
            "active inbound-refreshed flow must not be evicted at 150s"
        );
        assert_eq!(nat_table.lock().len(), 1);

        // Advance to t=230s (120s since t=110s reply) -> active GC evicts entry and stops task
        let expired_at_230 = collect_expired_udp_nat(&nat_table, 230, UDP_NAT_IDLE_SECS);
        assert_eq!(expired_at_230.len(), 1);
        assert!(nat_table.lock().is_empty());
        for task in expired_at_230 {
            assert!(task.is_running());
            task.stop().await;
            assert!(!task.is_running());
        }
        drop_rx
            .await
            .expect_err("stopped pump task must drop captured resources");
        group.stop();
    }
}
