use std::time::Duration;

use tokio::io::AsyncReadExt;

use crate::proxy::sniff_http::{HttpInspection, HttpProbe, is_valid_dns_hostname};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SniffedProtocol {
    Tls,
    Http,
    Unknown,
}

#[derive(Debug, Clone)]
pub struct SniffOutcome {
    pub protocol: SniffedProtocol,
    pub host: Option<String>,
    pub buffered: Box<[u8]>,
}

/// 从首包字节流同步尝试提取 TLS SNI 或 HTTP Host。
pub fn sniff_bytes(data: &[u8]) -> (SniffedProtocol, Option<String>, bool) {
    if data.is_empty() {
        return (SniffedProtocol::Unknown, None, true);
    }
    // TLS Handshake record starts with 0x16, version 0x03 0x00..=0x04
    if data[0] == 0x16 {
        if data.len() < 5 {
            return (SniffedProtocol::Tls, None, true);
        }
        if data[1] != 0x03 {
            return (SniffedProtocol::Unknown, None, false);
        }
        let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
        if data.len() < 5 + rec_len && data.len() < 4096 {
            return (SniffedProtocol::Tls, None, true);
        }
        let sni = parse_tls_client_hello_sni(data);
        return (SniffedProtocol::Tls, sni, false);
    }

    // Otherwise check HTTP/1.x request head
    let mut probe = HttpProbe::default();
    match probe.inspect(data) {
        HttpInspection::NeedMore => {
            if data.len() >= 8192 {
                (SniffedProtocol::Unknown, None, false)
            } else {
                (SniffedProtocol::Unknown, None, true)
            }
        }
        HttpInspection::Finished(Some(host)) => (SniffedProtocol::Http, Some(host), false),
        HttpInspection::Finished(None) => (SniffedProtocol::Unknown, None, false),
    }
}

/// 从流读取首包并完成 SNI/HTTP Host 嗅探（不丢弃已读字节）。
pub async fn sniff_stream_head<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    timeout_ms: u64,
    enable_tls: bool,
    enable_http: bool,
) -> std::io::Result<SniffOutcome> {
    if !enable_tls && !enable_http {
        return Ok(SniffOutcome {
            protocol: SniffedProtocol::Unknown,
            host: None,
            buffered: Box::default(),
        });
    }

    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let mut http_probe = HttpProbe::default();
    let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms.max(10));

    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline || buf.len() >= 8192 {
            break;
        }
        let read_res = tokio::time::timeout(deadline - now, reader.read(&mut tmp)).await;
        match read_res {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&tmp[..n]);
                if enable_tls && buf[0] == 0x16 {
                    if buf.len() < 5 {
                        continue;
                    }
                    if buf[1] != 0x03 {
                        return Ok(SniffOutcome {
                            protocol: SniffedProtocol::Unknown,
                            host: None,
                            buffered: buf.into_boxed_slice(),
                        });
                    }
                    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
                    if buf.len() < 5 + rec_len && buf.len() < 4096 {
                        continue;
                    }
                    let host = parse_tls_client_hello_sni(&buf);
                    return Ok(SniffOutcome {
                        protocol: SniffedProtocol::Tls,
                        host,
                        buffered: buf.into_boxed_slice(),
                    });
                }
                if enable_http {
                    match http_probe.inspect(&buf) {
                        HttpInspection::NeedMore => continue,
                        HttpInspection::Finished(Some(host)) => {
                            return Ok(SniffOutcome {
                                protocol: SniffedProtocol::Http,
                                host: Some(host),
                                buffered: buf.into_boxed_slice(),
                            });
                        }
                        HttpInspection::Finished(None) => {
                            return Ok(SniffOutcome {
                                protocol: SniffedProtocol::Unknown,
                                host: None,
                                buffered: buf.into_boxed_slice(),
                            });
                        }
                    }
                } else {
                    break;
                }
            }
            Ok(Err(e)) => return Err(e),
            Err(_) => break, // 嗅探超时：直接按已读字节走兜底连接
        }
    }

    let (protocol, host, _) = sniff_bytes(&buf);
    let host = match protocol {
        SniffedProtocol::Tls if enable_tls => host,
        SniffedProtocol::Http if enable_http => host,
        _ => None,
    };
    Ok(SniffOutcome {
        protocol,
        host,
        buffered: buf.into_boxed_slice(),
    })
}

/// 零依赖解析 TLS Record + ClientHello 中的 SNI (server_name, extension type 0x0000)。
pub fn parse_tls_client_hello_sni(data: &[u8]) -> Option<String> {
    if data.len() < 5 || data[0] != 0x16 || data[1] != 0x03 {
        return None;
    }
    let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let record = data.get(5..data.len().min(5 + rec_len))?;

    // Handshake header: msg_type(1) == 0x01 (ClientHello) + length(3)
    if record.len() < 4 || record[0] != 0x01 {
        return None;
    }
    let hs_len = u32::from_be_bytes([0, record[1], record[2], record[3]]) as usize;
    let body = record.get(4..record.len().min(4 + hs_len))?;

    // ClientVersion(2) + Random(32)
    let mut pos = 34usize;
    // SessionID: len(1) + bytes
    let sid_len = *body.get(pos)? as usize;
    pos = pos.checked_add(1 + sid_len)?;

    // CipherSuites: len(2) + bytes
    let cs_hi = *body.get(pos)? as usize;
    let cs_lo = *body.get(pos + 1)? as usize;
    let cs_len = (cs_hi << 8) | cs_lo;
    pos = pos.checked_add(2 + cs_len)?;

    // CompressionMethods: len(1) + bytes
    let comp_len = *body.get(pos)? as usize;
    pos = pos.checked_add(1 + comp_len)?;

    // Extensions: total_len(2)
    if pos + 2 > body.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(body.len());

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        let ext_data = &body[pos..pos + ext_len];
        pos += ext_len;

        if ext_type == 0x0000 {
            // server_name extension: list_len(2) + [name_type(1) + name_len(2) + bytes]
            if ext_data.len() < 2 {
                return None;
            }
            let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
            let mut ep = 2usize;
            let list_end = (2 + list_len).min(ext_data.len());
            while ep + 3 <= list_end {
                let name_type = ext_data[ep];
                let name_len = u16::from_be_bytes([ext_data[ep + 1], ext_data[ep + 2]]) as usize;
                ep += 3;
                if ep + name_len > list_end {
                    break;
                }
                if name_type == 0 {
                    let s = std::str::from_utf8(&ext_data[ep..ep + name_len]).ok()?;
                    let trimmed = s.strip_suffix('.').unwrap_or(s);
                    if is_valid_dns_hostname(trimmed) {
                        return Some(trimmed.to_ascii_lowercase());
                    }
                    return None;
                }
                ep += name_len;
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    fn build_minimal_client_hello(sni: &str) -> Vec<u8> {
        let mut sni_ext_body = Vec::new();
        let entry_len = 1 + 2 + sni.len();
        sni_ext_body.extend_from_slice(&(entry_len as u16).to_be_bytes());
        sni_ext_body.push(0x00); // host_name
        sni_ext_body.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        sni_ext_body.extend_from_slice(sni.as_bytes());

        let mut extensions = Vec::new();
        extensions.extend_from_slice(&0x0000u16.to_be_bytes());
        extensions.extend_from_slice(&(sni_ext_body.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni_ext_body);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        body.extend_from_slice(&[0xAA; 32]); // Random
        body.push(0x00); // session_id len
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher suites len
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.extend_from_slice(&[0x01, 0x00]); // compression: null
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let hs_len = body.len() as u32;
        hs.extend_from_slice(&hs_len.to_be_bytes()[1..]);
        hs.extend_from_slice(&body);

        let mut record = Vec::new();
        record.extend_from_slice(&[0x16, 0x03, 0x01]);
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);
        record
    }

    #[test]
    fn tls_client_hello_sni_extraction() {
        let hello = build_minimal_client_hello("API.GitHub.COM");
        assert_eq!(
            parse_tls_client_hello_sni(&hello).as_deref(),
            Some("api.github.com")
        );
        let (_, host, need_more) = sniff_bytes(&hello);
        assert_eq!(host.as_deref(), Some("api.github.com"));
        assert!(!need_more);
    }

    #[tokio::test]
    async fn sniff_stream_preserves_initial_bytes() {
        let hello = build_minimal_client_hello("www.example.org");
        let (mut client, mut server) = tokio::io::duplex(4096);
        let hello_clone = hello.clone();
        tokio::spawn(async move {
            client.write_all(&hello_clone[..10]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
            client.write_all(&hello_clone[10..]).await.unwrap();
        });
        let outcome = sniff_stream_head(&mut server, 200, true, true)
            .await
            .unwrap();
        assert_eq!(outcome.protocol, SniffedProtocol::Tls);
        assert_eq!(outcome.host.as_deref(), Some("www.example.org"));
        assert_eq!(&*outcome.buffered, hello.as_slice());
    }
}
