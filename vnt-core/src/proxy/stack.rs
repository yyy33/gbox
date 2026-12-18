use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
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
use crate::utils::task_control::{SubTask, TaskGroup};

const UDP_NAT_IDLE: Duration = Duration::from_secs(120);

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

struct UdpNatEntry {
    session: Option<Arc<AsyncMutex<BoxedProxyUdpSession>>>,
    direct_sock: Option<Arc<UdpSocket>>,
    last_active: Instant,
    _task: SubTask,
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
            )
            .await;
        }
    });

    // Task 4: UDP + TUN :53 hijack handler
    let udp_task = task_group.spawn_restartable({
        let group = task_group.clone();
        let hijack = hijack.clone();
        let recent_conns = recent_conns.clone();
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
            )
            .await;
        }
    });

    Ok(ProxyStackHandle {
        packet_tx,
        sniff,
        hijack_dns_53: hijack,
        recent_conns,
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

        task_group.spawn(async move {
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

            // 3. 规则引擎二次精准匹配（已拿到完整域名或真实 IP）
            let outcome = rules.evaluate(effective_domain.as_deref(), Some(dst.ip()), dst.port());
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
                            action: "REJECT".into(),
                            resolved_via: "reject".into(),
                            timestamp_unix: now_ts,
                        },
                    );
                }
                RuleAction::Direct => {
                    push_conn_record(
                        &recent_conns,
                        ConnRecord {
                            proto: "tcp".into(),
                            src: src.to_string(),
                            dest: target_addr.to_string(),
                            matched_rule: outcome.matched_rule,
                            action: "DIRECT".into(),
                            resolved_via: "direct".into(),
                            timestamp_unix: now_ts,
                        },
                    );
                    let dial_res = match &target_addr {
                        TargetAddr::Domain(host, port) => dialer.connect_tcp_host(host, *port).await,
                        TargetAddr::Ip(sa) => dialer.connect_tcp_addr(*sa).await,
                    };
                    if let Ok(out) = dial_res {
                        let (mut out_r, mut out_w) = out.into_split();
                        let _ = tokio::join!(
                            tokio::io::copy(&mut tun_read_prepended, &mut out_w),
                            tokio::io::copy(&mut out_r, &mut tun_write),
                        );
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
                                    let _ = tokio::join!(
                                        tokio::io::copy(&mut tun_read_prepended, &mut pw),
                                        tokio::io::copy(&mut pr, &mut tun_write),
                                    );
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
                                let _ = tokio::join!(
                                    tokio::io::copy(&mut tun_read_prepended, &mut out_w),
                                    tokio::io::copy(&mut out_r, &mut tun_write),
                                );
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
) {
    let nat_table: Arc<Mutex<HashMap<(SocketAddr, SocketAddr), UdpNatEntry>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut buf = vec![0u8; 65536];
    let mut last_gc = Instant::now();

    loop {
        let (len, src, dst) = match udp_socket.recv_from_to(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                log::warn!("proxy udp recv error: {e:?}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };

        if last_gc.elapsed() >= Duration::from_secs(30) {
            last_gc = Instant::now();
            nat_table
                .lock()
                .retain(|_, entry| entry.last_active.elapsed() < UDP_NAT_IDLE);
        }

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
            let mut g = nat_table.lock();
            if let Some(entry) = g.get_mut(&key) {
                entry.last_active = Instant::now();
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
        let outcome = rules.evaluate(domain_opt, Some(dst.ip()), dst.port());
        let now_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        push_conn_record(
            &recent_conns,
            ConnRecord {
                proto: "udp".into(),
                src: src.to_string(),
                dest: target_addr.to_string(),
                matched_rule: outcome.matched_rule.clone(),
                action: outcome.action.as_str().to_string(),
                resolved_via: outcome.action.as_str().to_string(),
                timestamp_unix: now_ts,
            },
        );
        match outcome.action {
            RuleAction::Reject => continue,
            RuleAction::Direct => {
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
                let pump = task_group.spawn_restartable(async move {
                    let mut rbuf = vec![0u8; 65535];
                    while let Ok(n) = r_sock.recv(&mut rbuf).await {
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
                        last_active: Instant::now(),
                        _task: pump,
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
                let pump = task_group.spawn_restartable(async move {
                    let mut rbuf = vec![0u8; 65535];
                    loop {
                        let res = r_sess.lock().await.recv_from(&mut rbuf).await;
                        match res {
                            Ok((n, _from)) => {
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
                        last_active: Instant::now(),
                        _task: pump,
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
