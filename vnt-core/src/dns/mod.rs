pub mod direct;
pub mod fakeip;

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use self::direct::{DirectDnsConfig, DirectDnsResolver};
use self::fakeip::{FakeIpConfig, FakeIpPool};
use crate::rules::{RuleAction, RuleEngine};

const FAKEIP_TTL_SECS: u32 = 2;

/// 阶段 3 统一三层 DNS 扩展引擎（第 2 层直连加密 DNS 容灾 + 第 3 层 FakeIP 池与 HTTPS/SVCB 抑制）。
#[derive(Clone)]
pub struct UnifiedDnsEngine {
    pub rules: RuleEngine,
    pub direct: DirectDnsResolver,
    pub fakeip: FakeIpPool,
    hijack_tun_53: Arc<AtomicBool>,
}

impl UnifiedDnsEngine {
    pub fn new(
        rules: RuleEngine,
        direct: DirectDnsResolver,
        fakeip: FakeIpPool,
        hijack_tun_53: bool,
    ) -> Self {
        Self {
            rules,
            direct,
            fakeip,
            hijack_tun_53: Arc::new(AtomicBool::new(hijack_tun_53)),
        }
    }

    pub fn hijack_tun_53(&self) -> bool {
        self.hijack_tun_53.load(Ordering::Relaxed)
    }

    pub fn flush(&self) {
        self.direct.flush_cache();
        self.fakeip.flush();
    }

    pub fn reload_config(
        &self,
        direct_cfg: DirectDnsConfig,
        fakeip_cfg: FakeIpConfig,
        hijack_tun_53: bool,
    ) {
        self.direct.reload_config(direct_cfg);
        self.fakeip.reload_config(fakeip_cfg);
        self.hijack_tun_53.store(hijack_tun_53, Ordering::Relaxed);
    }

    /// 供 Layer 2/3 解析非 `.vnt` 且非 `private_dns_suffixes` 域名的统一入口。
    pub async fn resolve_non_local(&self, raw: &[u8]) -> Option<Vec<u8>> {
        let (id, qname, qtype_u16) = parse_wire_question(raw)?;

        if qname.is_empty() {
            return build_rcode_from_raw_query(raw, 3);
        }

        let outcome = self.rules.evaluate(Some(&qname), None, 53);
        match outcome.action {
            RuleAction::Reject => build_rcode_from_raw_query(raw, 3),
            RuleAction::Direct | RuleAction::Bypass | RuleAction::Mesh => {
                match self.direct.resolve(raw).await {
                    Ok(mut resp) => {
                        if resp.len() >= 2 {
                            resp[0..2].copy_from_slice(&id.to_be_bytes());
                        }
                        Some(resp)
                    }
                    Err(err) => {
                        log::debug!("Direct DNS resolve failed for {qname}: {err}");
                        build_rcode_from_raw_query(raw, 2)
                    }
                }
            }
            RuleAction::Target(ref target) => {
                // L3 虚拟网 exit 节点模式需要真实目标 IP；普通代理优先 FakeIP 防 DNS 泄漏
                let use_fakeip = self.fakeip.is_enabled()
                    && !self.fakeip.is_excluded(&qname)
                    && !target.starts_with("net:");
                if !use_fakeip {
                    return match self.direct.resolve(raw).await {
                        Ok(mut resp) => {
                            if resp.len() >= 2 {
                                resp[0..2].copy_from_slice(&id.to_be_bytes());
                            }
                            Some(resp)
                        }
                        Err(_) => build_rcode_from_raw_query(raw, 2),
                    };
                }

                // HTTPS(65) / SVCB(64) 一律返回 NOERROR 空 Answer + SOA，防浏览器走 QUIC/ECH IP 提示泄漏真实连接
                if matches!(qtype_u16, 64 | 65) {
                    return build_empty_soa_response(id, raw);
                }

                match qtype_u16 {
                    1 => {
                        let fake_v4 = self.fakeip.allocate_v4(&qname);
                        build_ip_response(id, raw, Some(fake_v4), None, FAKEIP_TTL_SECS)
                    }
                    28 => {
                        if let Some(fake_v6) = self.fakeip.allocate_v6(&qname) {
                            build_ip_response(id, raw, None, Some(fake_v6), FAKEIP_TTL_SECS)
                        } else {
                            build_empty_soa_response(id, raw)
                        }
                    }
                    255 => {
                        let v4 = Some(self.fakeip.allocate_v4(&qname));
                        let v6 = self.fakeip.allocate_v6(&qname);
                        build_ip_response(id, raw, v4, v6, FAKEIP_TTL_SECS)
                    }
                    _ => build_empty_soa_response(id, raw),
                }
            }
        }
    }
}

/// 零限制解析标准 DNS Question（完整支持 HTTPS=65 / SVCB=64 / A / AAAA 等所有 QTYPE）。
pub fn parse_wire_question(raw: &[u8]) -> Option<(u16, String, u16)> {
    if raw.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([raw[0], raw[1]]);
    let qdcount = u16::from_be_bytes([raw[4], raw[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut idx = 12usize;
    let mut labels: Vec<String> = Vec::new();
    while idx < raw.len() {
        let len = raw[idx] as usize;
        idx += 1;
        if len == 0 {
            break;
        }
        if (len & 0xc0) != 0 || idx + len > raw.len() {
            return None;
        }
        let s = std::str::from_utf8(&raw[idx..idx + len]).ok()?;
        labels.push(s.to_ascii_lowercase());
        idx += len;
    }
    if idx + 4 > raw.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([raw[idx], raw[idx + 1]]);
    Some((id, labels.join("."), qtype))
}

pub type SharedUnifiedDns = Arc<UnifiedDnsEngine>;

pub fn question_end_offset(raw: &[u8]) -> Option<usize> {
    if raw.len() < 12 {
        return None;
    }
    let mut idx = 12;
    while idx < raw.len() {
        let len = raw[idx];
        if len == 0 {
            idx += 1;
            break;
        }
        if (len & 0xc0) == 0xc0 {
            idx += 2;
            break;
        }
        idx = idx.checked_add(1 + usize::from(len))?;
    }
    idx = idx.checked_add(4)?;
    (idx <= raw.len()).then_some(idx)
}

#[allow(dead_code)]
fn extract_raw_qtype(raw: &[u8]) -> Option<u16> {
    let qend = question_end_offset(raw)?;
    if qend < 4 {
        return None;
    }
    Some(u16::from_be_bytes([raw[qend - 4], raw[qend - 3]]))
}

pub fn build_rcode_from_raw_query(raw: &[u8], rcode: u8) -> Option<Vec<u8>> {
    let qend = question_end_offset(raw)?;
    let mut out = Vec::with_capacity(qend);
    out.extend_from_slice(&raw[..qend]);
    let rd = raw[2] & 0x01;
    out[2] = 0x84 | rd;
    out[3] = 0x80 | (rcode & 0x0F);
    out[4..6].copy_from_slice(&1u16.to_be_bytes());
    out[6..12].fill(0);
    Some(out)
}

/// 构造带空 Answer 与单个 SOA 权威段的 NOERROR 响应（抑制 HTTPS/SVCB 查询泄漏）。
pub fn build_empty_soa_response(id: u16, raw: &[u8]) -> Option<Vec<u8>> {
    let qend = question_end_offset(raw)?;
    let mut out = Vec::with_capacity(qend + 64);
    out.extend_from_slice(&raw[..qend]);
    out[0..2].copy_from_slice(&id.to_be_bytes());
    let rd = raw[2] & 0x01;
    out[2] = 0x84 | rd;
    out[3] = 0x80; // NOERROR
    out[4..6].copy_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out[6..8].fill(0); // ANCOUNT=0
    out[8..10].copy_from_slice(&1u16.to_be_bytes()); // NSCOUNT=1 (SOA)
    out[10..12].fill(0); // ARCOUNT=0

    // Authority SOA record referencing qname (0xc0, 0x0c)
    out.extend_from_slice(&[0xc0, 0x0c]);
    out.extend_from_slice(&6u16.to_be_bytes()); // Type SOA
    out.extend_from_slice(&1u16.to_be_bytes()); // Class IN
    out.extend_from_slice(&60u32.to_be_bytes()); // TTL 60s
    // RDATA: mname=fake.gbox (1+4+1+4+1=11B) + rname=. (1B) + 5*u32 (20B) = 32B
    let mname = b"\x04fake\x04gbox\x00";
    let rname = b"\x00";
    let rdata_len = mname.len() + rname.len() + 20;
    out.extend_from_slice(&(rdata_len as u16).to_be_bytes());
    out.extend_from_slice(mname);
    out.extend_from_slice(rname);
    out.extend_from_slice(&1u32.to_be_bytes()); // serial
    out.extend_from_slice(&3600u32.to_be_bytes()); // refresh
    out.extend_from_slice(&900u32.to_be_bytes()); // retry
    out.extend_from_slice(&86400u32.to_be_bytes()); // expire
    out.extend_from_slice(&60u32.to_be_bytes()); // minimum
    Some(out)
}

pub fn build_ip_response(
    id: u16,
    raw: &[u8],
    v4: Option<Ipv4Addr>,
    v6: Option<Ipv6Addr>,
    ttl_secs: u32,
) -> Option<Vec<u8>> {
    let qend = question_end_offset(raw)?;
    let ancount = u16::from(v4.is_some()) + u16::from(v6.is_some());
    let mut out = Vec::with_capacity(qend + usize::from(ancount) * 28);
    out.extend_from_slice(&raw[..qend]);
    out[0..2].copy_from_slice(&id.to_be_bytes());
    let rd = raw[2] & 0x01;
    out[2] = 0x84 | rd;
    out[3] = 0x80;
    out[4..6].copy_from_slice(&1u16.to_be_bytes());
    out[6..8].copy_from_slice(&ancount.to_be_bytes());
    out[8..12].fill(0);

    if let Some(ip4) = v4 {
        out.extend_from_slice(&[0xC0, 0x0C]);
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&ttl_secs.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&ip4.octets());
    }
    if let Some(ip6) = v6 {
        out.extend_from_slice(&[0xC0, 0x0C]);
        out.extend_from_slice(&28u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&ttl_secs.to_be_bytes());
        out.extend_from_slice(&16u16.to_be_bytes());
        out.extend_from_slice(&ip6.octets());
    }
    Some(out)
}

/// 从 DNS 响应报文中提取可读 Answer 摘要列表（A / AAAA / CNAME 等）。
pub fn summarize_wire_answers(resp: &[u8]) -> Option<Vec<String>> {
    let pkt = dns_parser::Packet::parse(resp).ok()?;
    let list = pkt
        .answers
        .iter()
        .map(|a| match a.data {
            dns_parser::RData::A(v) => format!("A {}", v.0),
            dns_parser::RData::AAAA(v) => format!("AAAA {}", v.0),
            dns_parser::RData::CNAME(v) => format!("CNAME {}", v.0),
            _ => format!("{:?}", a.data),
        })
        .collect();
    Some(list)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::direct::DirectDnsConfig;
    use crate::dns::fakeip::FakeIpConfig;
    use crate::proxy::dialer::{OutboundDialer, build_simple_dns_query};
    use crate::rules::{RuleItem, RulesMode};
    use dns_parser::Packet;
    use tokio::net::UdpSocket;

    #[tokio::test]
    async fn three_layer_dns_routes_direct_fakeip_reject_and_https_soa() {
        // 模拟本地直连上游 DNS
        let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = srv.recv_from(&mut buf).await {
                let id = u16::from_be_bytes([buf[0], buf[1]]);
                let resp = build_ip_response(
                    id,
                    &buf[..n],
                    Some(Ipv4Addr::new(220, 181, 38, 148)),
                    None,
                    60,
                )
                .unwrap();
                let _ = srv.send_to(&resp, peer).await;
            }
        });

        let rules = RuleEngine::new(
            RulesMode::Builtin,
            RuleAction::Target("PROXY".to_string()),
            vec![RuleItem::from_config("domain", Some("ads.blocked"), "REJECT").unwrap()],
        );
        let direct = DirectDnsResolver::new(
            DirectDnsConfig {
                upstreams: vec![format!("udp://{srv_addr}")],
                ..Default::default()
            },
            OutboundDialer::default(),
        );
        let fakeip = FakeIpPool::new(FakeIpConfig::default());
        let engine = UnifiedDnsEngine::new(rules, direct, fakeip.clone(), true);

        // 1. 直连 CN 域名 -> 返回真实 220.181.38.148
        let q_cn = build_simple_dns_query("www.baidu.com", 1);
        let r_cn = engine.resolve_non_local(&q_cn).await.unwrap();
        let parsed_cn = Packet::parse(&r_cn).unwrap();
        assert_eq!(parsed_cn.answers.len(), 1);
        assert!(matches!(
            parsed_cn.answers[0].data,
            dns_parser::RData::A(a) if a.0 == Ipv4Addr::new(220, 181, 38, 148)
        ));

        // 2. 海外域名 A -> 分配 FakeIP (198.18.0.0/15) 且不查询直连上游
        let q_proxy = build_simple_dns_query("www.google.com", 1);
        let r_proxy = engine.resolve_non_local(&q_proxy).await.unwrap();
        let parsed_proxy = Packet::parse(&r_proxy).unwrap();
        assert_eq!(parsed_proxy.answers.len(), 1);
        let allocated_ip = match parsed_proxy.answers[0].data {
            dns_parser::RData::A(a) => a.0,
            _ => panic!("expected A record"),
        };
        assert!(fakeip.contains_ip(std::net::IpAddr::V4(allocated_ip)));
        assert_eq!(
            fakeip.lookup(std::net::IpAddr::V4(allocated_ip)).as_deref(),
            Some("www.google.com")
        );

        // 3. 海外域名 HTTPS (qtype 65) -> 空 Answer + SOA
        let q_https = build_simple_dns_query("www.google.com", 65);
        let r_https = engine.resolve_non_local(&q_https).await.unwrap();
        assert_eq!(r_https[3] & 0x0f, 0); // NOERROR
        assert_eq!(u16::from_be_bytes([r_https[6], r_https[7]]), 0); // ANCOUNT=0
        assert_eq!(u16::from_be_bytes([r_https[8], r_https[9]]), 1); // NSCOUNT=1 (SOA)

        // 4. REJECT 规则 -> NXDOMAIN (RCODE=3)
        let q_blk = build_simple_dns_query("ads.blocked", 1);
        let r_blk = engine.resolve_non_local(&q_blk).await.unwrap();
        assert_eq!(r_blk[3] & 0x0f, 3);
    }
}
