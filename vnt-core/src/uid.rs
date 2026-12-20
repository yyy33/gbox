//! 跨平台进程 UID 反查抽象与 Linux `/proc/net/*` 轻量实现。
//!
//! 保持纯同步惰性调用：无后台线程、无常驻缓存、零 `unsafe`、零新增第三方依赖，
//! 便于后续阶段 5 的 `vnt-jni` 直接桥接 Android API 29+ 的
//! `ConnectivityManager.getConnectionOwnerUid()`。

use std::net::SocketAddr;

/// 需要反查归属进程 UID 的传输层协议。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UidProtocol {
    Tcp,
    Udp,
}

/// 五元组 UID 反查请求。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UidLookupQuery {
    pub protocol: UidProtocol,
    pub src: SocketAddr,
    pub dst: SocketAddr,
}

impl UidLookupQuery {
    pub const fn new(protocol: UidProtocol, src: SocketAddr, dst: SocketAddr) -> Self {
        Self { protocol, src, dst }
    }
}

/// 跨平台同步回调抽象：由调用方按需注入（如 Android JNI 回调或 Linux procfs 解析器）。
pub trait UidResolver: Send + Sync {
    fn resolve_uid(&self, query: UidLookupQuery) -> Option<u32>;
}

/// 空实现：在无需求或不支持平台上始终返回 `None`。
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopUidResolver;

impl UidResolver for NoopUidResolver {
    #[inline]
    fn resolve_uid(&self, _query: UidLookupQuery) -> Option<u32> {
        None
    }
}

#[cfg(any(target_os = "linux", test))]
mod procfs {
    use super::{UidLookupQuery, UidProtocol};
    use std::io::BufRead;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    /// 解析 `/proc/net/{tcp,tcp6,udp,udp6}` 中的 `ADDR:PORT` 列（主机字节序编码的 32 位词）。
    pub fn parse_proc_net_addr(
        token: &str,
        is_v6: bool,
        little_endian: bool,
    ) -> Option<SocketAddr> {
        let (addr_hex, port_hex) = token.split_once(':')?;
        if port_hex.len() != 4 {
            return None;
        }
        let port = u16::from_str_radix(port_hex, 16).ok()?;
        let ip = if is_v6 {
            if addr_hex.len() != 32 {
                return None;
            }
            let mut octets = [0u8; 16];
            for i in 0..4 {
                let word = u32::from_str_radix(&addr_hex[i * 8..(i + 1) * 8], 16).ok()?;
                let bytes = if little_endian {
                    word.to_le_bytes()
                } else {
                    word.to_be_bytes()
                };
                octets[i * 4..(i + 1) * 4].copy_from_slice(&bytes);
            }
            IpAddr::V6(Ipv6Addr::from(octets))
        } else {
            if addr_hex.len() != 8 {
                return None;
            }
            let word = u32::from_str_radix(addr_hex, 16).ok()?;
            let bytes = if little_endian {
                word.to_le_bytes()
            } else {
                word.to_be_bytes()
            };
            IpAddr::V4(Ipv4Addr::from(bytes))
        };
        Some(SocketAddr::new(ip, port))
    }

    #[inline]
    fn ip_matches(table_ip: IpAddr, query_ip: IpAddr) -> bool {
        if table_ip == query_ip {
            return true;
        }
        match (table_ip, query_ip) {
            (IpAddr::V6(v6), IpAddr::V4(v4)) => v6 == v4.to_ipv6_mapped(),
            _ => false,
        }
    }

    /// 单遍流式扫描 `/proc/net/*` 文本查找归属 UID（复用行缓冲，避免逐行堆分配）。
    ///
    /// - 精确五元组命中立即返回；
    /// - 未连接 UDP 通配套接字（远端为未指定地址且端口为 0）仅作回退记录，
    ///   优先保留同源 IP 匹配的回退项，其次为通配本地 IP（`0.0.0.0` / `::`）回退项。
    pub fn find_uid_in_proc_net_reader(
        mut reader: impl BufRead,
        query: UidLookupQuery,
        is_v6: bool,
        little_endian: bool,
    ) -> Option<u32> {
        let mut line = String::new();
        let mut exact_local_fallback: Option<u32> = None;
        let mut wildcard_fallback: Option<u32> = None;

        loop {
            line.clear();
            let read_len = match reader.read_line(&mut line) {
                Ok(n) => n,
                Err(_) => return exact_local_fallback.or(wildcard_fallback),
            };
            if read_len == 0 {
                break;
            }

            let mut cols = line.split_ascii_whitespace();
            let Some(_sl) = cols.next() else {
                continue;
            };
            let (Some(local_tok), Some(rem_tok)) = (cols.next(), cols.next()) else {
                continue;
            };
            // 跳过 st(3)、tx_queue:rx_queue(4)、tr:tm->when(5)、retrnsmt(6)
            let Some(uid_tok) = cols.nth(4) else {
                continue;
            };

            let (Some(local), Some(rem)) = (
                parse_proc_net_addr(local_tok, is_v6, little_endian),
                parse_proc_net_addr(rem_tok, is_v6, little_endian),
            ) else {
                continue;
            };
            let Ok(uid) = uid_tok.parse::<u32>() else {
                continue;
            };

            if local.port() != query.src.port() {
                continue;
            }

            if rem.port() == query.dst.port()
                && ip_matches(local.ip(), query.src.ip())
                && ip_matches(rem.ip(), query.dst.ip())
            {
                return Some(uid);
            }

            if query.protocol == UidProtocol::Udp && rem.port() == 0 && rem.ip().is_unspecified() {
                if ip_matches(local.ip(), query.src.ip()) {
                    if exact_local_fallback.is_none() {
                        exact_local_fallback = Some(uid);
                    }
                } else if local.ip().is_unspecified() && wildcard_fallback.is_none() {
                    wildcard_fallback = Some(uid);
                }
            }
        }

        exact_local_fallback.or(wildcard_fallback)
    }

    #[cfg(test)]
    pub fn find_uid_in_proc_net_str(
        content: &str,
        query: UidLookupQuery,
        is_v6: bool,
        little_endian: bool,
    ) -> Option<u32> {
        find_uid_in_proc_net_reader(std::io::Cursor::new(content), query, is_v6, little_endian)
    }
}

#[cfg(any(target_os = "linux", test))]
pub use procfs::{find_uid_in_proc_net_reader, parse_proc_net_addr};

/// Linux `/proc/net/{tcp,tcp6,udp,udp6}` 轻量反查器（ZST，按需流式读取，零常驻开销）。
#[cfg(target_os = "linux")]
#[derive(Debug, Default, Clone, Copy)]
pub struct ProcfsUidResolver;

#[cfg(target_os = "linux")]
impl ProcfsUidResolver {
    fn lookup_file(path: &str, query: UidLookupQuery, is_v6: bool) -> Option<u32> {
        let file = std::fs::File::open(path).ok()?;
        let reader = std::io::BufReader::with_capacity(4096, file);
        procfs::find_uid_in_proc_net_reader(reader, query, is_v6, cfg!(target_endian = "little"))
    }
}

#[cfg(target_os = "linux")]
impl UidResolver for ProcfsUidResolver {
    fn resolve_uid(&self, query: UidLookupQuery) -> Option<u32> {
        let (path_v4, path_v6) = match query.protocol {
            UidProtocol::Tcp => ("/proc/net/tcp", "/proc/net/tcp6"),
            UidProtocol::Udp => ("/proc/net/udp", "/proc/net/udp6"),
        };
        if query.src.is_ipv4() && query.dst.is_ipv4() {
            Self::lookup_file(path_v4, query, false)
                .or_else(|| Self::lookup_file(path_v6, query, true))
        } else {
            Self::lookup_file(path_v6, query, true)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::procfs::find_uid_in_proc_net_str;
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Mutex;

    struct MockUidResolver {
        seen: Mutex<Vec<UidLookupQuery>>,
        ret: Option<u32>,
    }

    impl UidResolver for MockUidResolver {
        fn resolve_uid(&self, query: UidLookupQuery) -> Option<u32> {
            self.seen.lock().unwrap().push(query);
            self.ret
        }
    }

    #[test]
    fn mock_and_noop_uid_resolvers_behave_correctly() {
        let q = UidLookupQuery::new(
            UidProtocol::Tcp,
            SocketAddr::from((Ipv4Addr::new(127, 0, 0, 1), 40000)),
            SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 443)),
        );
        assert_eq!(NoopUidResolver.resolve_uid(q), None);

        let mock = MockUidResolver {
            seen: Mutex::new(Vec::new()),
            ret: Some(10248),
        };
        assert_eq!(mock.resolve_uid(q), Some(10248));
        assert_eq!(*mock.seen.lock().unwrap(), vec![q]);
    }

    #[test]
    fn parse_proc_net_addr_supports_v4_v6_le_and_be() {
        // IPv4 127.0.0.1:443
        assert_eq!(
            parse_proc_net_addr("0100007F:01BB", false, true),
            Some(SocketAddr::from((Ipv4Addr::new(127, 0, 0, 1), 443)))
        );
        assert_eq!(
            parse_proc_net_addr("7F000001:01BB", false, false),
            Some(SocketAddr::from((Ipv4Addr::new(127, 0, 0, 1), 443)))
        );

        // IPv6 ::1:8080
        assert_eq!(
            parse_proc_net_addr("00000000000000000000000001000000:1F90", true, true),
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8080))
        );
        assert_eq!(
            parse_proc_net_addr("00000000000000000000000000000001:1F90", true, false),
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8080))
        );

        // IPv6 2001:db8::1 -> 32-bit word LE bytes: [0x20,0x01,0x0d,0xb8] -> 0xB80D0120
        let expected_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
        assert_eq!(
            parse_proc_net_addr("B80D0120000000000000000001000000:0050", true, true),
            Some(SocketAddr::new(IpAddr::V6(expected_v6), 80))
        );
        assert_eq!(
            parse_proc_net_addr("20010DB8000000000000000000000001:0050", true, false),
            Some(SocketAddr::new(IpAddr::V6(expected_v6), 80))
        );

        // 畸形输入返回 None
        assert_eq!(parse_proc_net_addr("0100007F", false, true), None);
        assert_eq!(parse_proc_net_addr("ZZZZ007F:01BB", false, true), None);
        assert_eq!(parse_proc_net_addr("0100007F:1BB", false, true), None);
        assert_eq!(parse_proc_net_addr("0100007F:01BB", true, true), None);
    }

    #[test]
    fn tcp_v4_v6_and_dual_stack_mapped_lookup_with_malformed_lines() {
        let tcp4 = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode

   0: 0100007F:9C40 01010101:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 12345
   1: BADLINE
   2: 0200000A:1234
   3: NOTHEX00:1234 01010101:01BB 01 00:00 00:00 00 not_a_uid 0 0

   4: 0A0000C0:C350 08080808:0050 01 00000000:00000000 00:00000000 00000000  10248       0 54321
";
        let q_hit = UidLookupQuery::new(
            UidProtocol::Tcp,
            SocketAddr::from((Ipv4Addr::new(127, 0, 0, 1), 0x9C40)),
            SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 443)),
        );
        assert_eq!(
            find_uid_in_proc_net_str(tcp4, q_hit, false, true),
            Some(1000)
        );

        let q_hit2 = UidLookupQuery::new(
            UidProtocol::Tcp,
            SocketAddr::from((Ipv4Addr::new(192, 0, 0, 10), 0xC350)),
            SocketAddr::from((Ipv4Addr::new(8, 8, 8, 8), 80)),
        );
        assert_eq!(
            find_uid_in_proc_net_str(tcp4, q_hit2, false, true),
            Some(10248)
        );

        let q_miss = UidLookupQuery::new(
            UidProtocol::Tcp,
            SocketAddr::from((Ipv4Addr::new(127, 0, 0, 1), 55555)),
            SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 443)),
        );
        assert_eq!(find_uid_in_proc_net_str(tcp4, q_miss, false, true), None);

        // IPv6 与双栈 ::ffff:192.0.2.5 映射匹配
        let tcp6 = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0000000000000000FFFF0000050200C0:9C41 0000000000000000FFFF000001010101:01BB 01 00000000:00000000 00:00000000 00000000  2048 0 111
   1: B80D0120000000000000000001000000:9C42 B80D0120000000000000000002000000:01BB 01 00000000:00000000 00:00000000 00000000  3099 0 222
";
        let q_mapped = UidLookupQuery::new(
            UidProtocol::Tcp,
            SocketAddr::from((Ipv4Addr::new(192, 0, 2, 5), 0x9C41)),
            SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 443)),
        );
        assert_eq!(
            find_uid_in_proc_net_str(tcp6, q_mapped, true, true),
            Some(2048)
        );

        let q_v6 = UidLookupQuery::new(
            UidProtocol::Tcp,
            SocketAddr::new("2001:db8::1".parse().unwrap(), 0x9C42),
            SocketAddr::new("2001:db8::2".parse().unwrap(), 443),
        );
        assert_eq!(find_uid_in_proc_net_str(tcp6, q_v6, true, true), Some(3099));
    }

    #[test]
    fn udp_prefers_exact_five_tuple_over_preceding_wildcard_rows() {
        // 通配行排在精确行之前：单遍扫描不得误命中通配 UID
        let udp4 = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 00000000:D000 00000000:0000 07 00000000:00000000 00:00000000 00000000   111 0 1 2 0 0
   1: 0A00000A:D000 00000000:0000 07 00000000:00000000 00:00000000 00000000   222 0 1 2 0 0
   2: 0A00000A:D000 08080808:0035 01 00000000:00000000 00:00000000 00000000   333 0 1 2 0 0
";
        let q_exact = UidLookupQuery::new(
            UidProtocol::Udp,
            SocketAddr::from((Ipv4Addr::new(10, 0, 0, 10), 0xD000)),
            SocketAddr::from((Ipv4Addr::new(8, 8, 8, 8), 53)),
        );
        assert_eq!(
            find_uid_in_proc_net_str(udp4, q_exact, false, true),
            Some(333)
        );

        // 无精确行时，优先回退至精确本地 IP 的未连接 UDP 行（222），而非通配本地 IP（111）
        let q_exact_local_fallback = UidLookupQuery::new(
            UidProtocol::Udp,
            SocketAddr::from((Ipv4Addr::new(10, 0, 0, 10), 0xD000)),
            SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 53)),
        );
        assert_eq!(
            find_uid_in_proc_net_str(udp4, q_exact_local_fallback, false, true),
            Some(222)
        );

        // 其他本地 IP 时回退至通配本地 IP 行（111）
        let q_wild_fallback = UidLookupQuery::new(
            UidProtocol::Udp,
            SocketAddr::from((Ipv4Addr::new(10, 0, 0, 99), 0xD000)),
            SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 53)),
        );
        assert_eq!(
            find_uid_in_proc_net_str(udp4, q_wild_fallback, false, true),
            Some(111)
        );

        // TCP 不使用通配回退
        let q_tcp_no_wild = UidLookupQuery::new(
            UidProtocol::Tcp,
            SocketAddr::from((Ipv4Addr::new(10, 0, 0, 99), 0xD000)),
            SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 53)),
        );
        assert_eq!(
            find_uid_in_proc_net_str(udp4, q_tcp_no_wild, false, true),
            None
        );
    }
}
