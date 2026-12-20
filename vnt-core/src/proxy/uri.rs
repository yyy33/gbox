use std::collections::HashMap;

use anyhow::{Context, bail};
use base64::Engine;

use crate::proxy::{ProtocolConfig, ProxyNodeConfig, TransportConfig, TransportKind};

/// 零外部 URI 依赖解析 `ss://` / `vless://` / `trojan://` / `hy2://` / `hysteria2://`。
pub fn parse_proxy_uri(uri: &str, name_override: Option<&str>) -> anyhow::Result<ProxyNodeConfig> {
    let raw = uri.trim();
    let (scheme_raw, rest_with_frag) = raw.split_once("://").context("无效代理 URI：缺少 '://'")?;
    let scheme = scheme_raw.to_ascii_lowercase();

    let (before_frag, frag_opt) = match rest_with_frag.split_once('#') {
        Some((a, b)) => (a, Some(percent_decode_str(b)?)),
        None => (rest_with_frag, None),
    };
    let name = name_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or(frag_opt.filter(|s| !s.is_empty()))
        .unwrap_or_else(|| format!("{scheme}-node"));

    match scheme.as_str() {
        "ss" => parse_ss_uri(before_frag, name),
        "vless" => parse_vless_uri(before_frag, name),
        "trojan" => parse_trojan_uri(before_frag, name),
        "hy2" | "hysteria2" => parse_hy2_uri(before_frag, name),
        other => bail!("不支持的代理 URI 协议: {other}://"),
    }
}

type ParsedAuthQuery<'a> = (Option<&'a str>, &'a str, u16, HashMap<String, String>);

fn split_auth_host_query(input: &str) -> anyhow::Result<ParsedAuthQuery<'_>> {
    let (authority, query_str) = match input.split_once('?') {
        Some((a, q)) => (a.trim_end_matches('/'), Some(q)),
        None => (input.trim_end_matches('/'), None),
    };

    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, hp)) => (Some(u), hp),
        None => (None, authority),
    };

    let (host, port) = parse_host_port(hostport)?;
    let query = parse_query(query_str.unwrap_or_default())?;
    Ok((userinfo, host, port, query))
}

fn parse_host_port(hostport: &str) -> anyhow::Result<(&str, u16)> {
    let hp = hostport.trim();
    if hp.starts_with('[') {
        let close = hp.find(']').context("无效 IPv6 主机地址")?;
        let host = &hp[1..close];
        let port_part = hp[close + 1..]
            .strip_prefix(':')
            .context("代理地址缺少端口号")?;
        let port: u16 = port_part.parse().context("无效端口号")?;
        return Ok((host, port));
    }
    let (host, port_str) = hp.rsplit_once(':').context("代理地址缺少端口号")?;
    if host.is_empty() {
        bail!("代理地址主机名为空");
    }
    let port: u16 = port_str.parse().context("无效端口号")?;
    Ok((host, port))
}

fn parse_query(q: &str) -> anyhow::Result<HashMap<String, String>> {
    let mut map = HashMap::new();
    if q.is_empty() {
        return Ok(map);
    }
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (percent_decode_str(k)?, percent_decode_str(v)?),
            None => (percent_decode_str(pair)?, String::new()),
        };
        map.insert(k.to_ascii_lowercase(), v);
    }
    Ok(map)
}

fn parse_ss_uri(before_frag: &str, name: String) -> anyhow::Result<ProxyNodeConfig> {
    let (before_query, query_str) = match before_frag.split_once('?') {
        Some((a, q)) => (a.trim_end_matches('/'), Some(q)),
        None => (before_frag.trim_end_matches('/'), None),
    };
    let query = parse_query(query_str.unwrap_or_default())?;

    let (cipher, password, host, port) = if before_query.contains('@') {
        // SIP002: ss://BASE64(method:password)@host:port
        let (user_raw, hostport) = before_query.rsplit_once('@').context("无效 ss:// URI")?;
        let decoded = if user_raw.contains(':') {
            percent_decode_str(user_raw)?
        } else {
            decode_b64_to_string(user_raw)?
        };
        let (m, p) = decoded
            .split_once(':')
            .context("ss:// 用户信息格式必须为 method:password")?;
        let (host, port) = parse_host_port(hostport)?;
        (m.to_string(), p.to_string(), host.to_string(), port)
    } else {
        // Legacy base64: ss://BASE64(method:password@host:port)
        let decoded = decode_b64_to_string(before_query)?;
        let (mp, hostport) = decoded
            .rsplit_once('@')
            .context("无效旧版 ss:// base64 内容")?;
        let (m, p) = mp.split_once(':').context("ss:// 缺少 method:password")?;
        let (host, port) = parse_host_port(hostport)?;
        (m.to_string(), p.to_string(), host.to_string(), port)
    };

    let mut transport = TransportConfig::default();
    if let Some(plugin) = query.get("plugin") {
        let lower = plugin.to_ascii_lowercase();
        if lower.contains("mode=websocket") || lower.contains("mode=ws") {
            transport.kind = TransportKind::Ws;
            transport.tls = lower.contains("tls");
        } else if lower.contains("mode=") {
            bail!("ss:// 不支持的 plugin mode: {plugin}");
        }
    }
    if let Some(net_type) = query.get("type").map(|s| s.trim().to_ascii_lowercase()) {
        match net_type.as_str() {
            "" | "tcp" | "raw" => {}
            "ws" | "websocket" => {
                transport.kind = TransportKind::Ws;
            }
            other => bail!("ss:// 不支持的传输类型: {other}"),
        }
    }
    if let Some(path) = query.get("path") {
        transport.ws_path = path.clone();
    }
    if let Some(h) = query.get("host") {
        transport.ws_host = Some(h.clone());
    }

    let uot = query.get("uot").is_some_and(|v| v == "1" || v == "true");

    Ok(ProxyNodeConfig {
        name,
        server: host,
        port,
        protocol: ProtocolConfig::Shadowsocks {
            cipher,
            password,
            udp_over_tcp: uot,
        },
        transport,
        udp: true,
        tags: Vec::new(),
        interface: None,
        source_sub: None,
    })
}

fn parse_vless_uri(before_frag: &str, name: String) -> anyhow::Result<ProxyNodeConfig> {
    let (userinfo, host, port, query) = split_auth_host_query(before_frag)?;
    let uuid_str = percent_decode_str(userinfo.context("vless:// 缺少 UUID")?)?;
    let uuid = parse_uuid_bytes(&uuid_str)?;

    let transport = parse_common_transport(&query, false)?;
    let flow = query
        .get("flow")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    Ok(ProxyNodeConfig {
        name,
        server: host.to_string(),
        port,
        protocol: ProtocolConfig::Vless { uuid, flow },
        transport,
        udp: query.get("udp").map(String::as_str) != Some("false"),
        tags: Vec::new(),
        interface: None,
        source_sub: None,
    })
}

fn parse_trojan_uri(before_frag: &str, name: String) -> anyhow::Result<ProxyNodeConfig> {
    let (userinfo, host, port, query) = split_auth_host_query(before_frag)?;
    let password = percent_decode_str(userinfo.context("trojan:// 缺少密码")?)?;
    // Trojan 默认使用 TLS；允许显式 ?security=none 走明文/WS
    let transport = parse_common_transport(&query, true)?;

    Ok(ProxyNodeConfig {
        name,
        server: host.to_string(),
        port,
        protocol: ProtocolConfig::Trojan { password },
        transport,
        udp: query.get("udp").map(String::as_str) != Some("false"),
        tags: Vec::new(),
        interface: None,
        source_sub: None,
    })
}

fn parse_hy2_uri(before_frag: &str, name: String) -> anyhow::Result<ProxyNodeConfig> {
    let (userinfo, host, port, query) = split_auth_host_query(before_frag)?;
    if let Some(net_type) = query.get("type").map(|s| s.trim().to_ascii_lowercase())
        && !matches!(net_type.as_str(), "" | "quic" | "udp")
    {
        bail!("hy2:// 不支持的传输类型: {net_type}");
    }
    let password = percent_decode_str(userinfo.context("hy2:// 缺少认证密码")?)?;
    let sni = query.get("sni").cloned().filter(|s| !s.is_empty());
    let skip_cert_verify = query
        .get("insecure")
        .or_else(|| query.get("allowinsecure"))
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let cert_pin_sha256 = match query
        .get("pinsha256")
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        Some(raw) => Some(parse_sha256_pin(raw)?),
        None => None,
    };

    let obfs_password = if query
        .get("obfs")
        .is_some_and(|o| o.eq_ignore_ascii_case("salamander"))
    {
        query
            .get("obfs-password")
            .cloned()
            .filter(|s| !s.is_empty())
    } else {
        None
    };

    let up_mbps = query
        .get("upmbps")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(50);
    let down_mbps = query
        .get("downmbps")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(100);

    Ok(ProxyNodeConfig {
        name,
        server: host.to_string(),
        port,
        protocol: ProtocolConfig::Hysteria2 {
            password,
            obfs_password,
            up_mbps,
            down_mbps,
        },
        transport: TransportConfig {
            kind: TransportKind::Quic,
            tls: true,
            sni,
            alpn: vec!["h3".to_string()],
            skip_cert_verify,
            cert_pin_sha256,
            ..Default::default()
        },
        udp: true,
        tags: Vec::new(),
        interface: None,
        source_sub: None,
    })
}

fn parse_common_transport(
    query: &HashMap<String, String>,
    default_tls: bool,
) -> anyhow::Result<TransportConfig> {
    let net_type = query
        .get("type")
        .map(String::as_str)
        .unwrap_or("tcp")
        .to_ascii_lowercase();
    let security = query
        .get("security")
        .map(String::as_str)
        .unwrap_or(if default_tls { "tls" } else { "none" })
        .to_ascii_lowercase();

    let mut cfg = TransportConfig {
        sni: query.get("sni").cloned().filter(|s| !s.is_empty()),
        alpn: query
            .get("alpn")
            .map(|a| {
                a.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default(),
        skip_cert_verify: query
            .get("allowinsecure")
            .or_else(|| query.get("insecure"))
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true")),
        ws_path: query
            .get("path")
            .cloned()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "/".to_string()),
        ws_host: query.get("host").cloned().filter(|s| !s.is_empty()),
        ..Default::default()
    };

    if security == "reality" {
        if !matches!(net_type.as_str(), "" | "tcp" | "raw") {
            bail!("REALITY 不支持的底层传输类型: {net_type}");
        }
        let pbk_str = query.get("pbk").context("REALITY 节点缺少 pbk 公钥参数")?;
        cfg.reality_public_key = Some(decode_32byte_b64(pbk_str)?);
        if let Some(sid_hex) = query.get("sid").filter(|s| !s.is_empty()) {
            cfg.reality_short_id =
                Some(hex::decode(sid_hex).context("REALITY sid 必须为合法 hex")?);
        }
        cfg.kind = TransportKind::Reality;
        cfg.tls = false;
        return Ok(cfg);
    }

    let use_tls = security == "tls";
    match net_type.as_str() {
        "ws" | "websocket" => {
            cfg.kind = TransportKind::Ws;
            cfg.tls = use_tls;
        }
        "quic" => {
            cfg.kind = TransportKind::Quic;
            cfg.tls = true;
        }
        "tcp" | "raw" | "" => {
            cfg.kind = if use_tls {
                TransportKind::Tls
            } else {
                TransportKind::Tcp
            };
            cfg.tls = use_tls;
        }
        other => bail!("不支持的传输类型: {other}"),
    }
    Ok(cfg)
}

pub fn parse_uuid_bytes(s: &str) -> anyhow::Result<[u8; 16]> {
    let hex_only: String = s.trim().chars().filter(|c| *c != '-').collect();
    if hex_only.len() != 32 {
        bail!("无效 UUID 长度: {s}");
    }
    let bytes = hex::decode(&hex_only).context("无效 UUID hex")?;
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn decode_32byte_b64(s: &str) -> anyhow::Result<[u8; 32]> {
    let raw = decode_b64_bytes(s.trim())?;
    if raw.len() != 32 {
        bail!("预期 32 字节 Base64 密钥，实际为 {} 字节", raw.len());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

pub fn decode_hex_bytes(s: &str) -> anyhow::Result<Vec<u8>> {
    hex::decode(s.trim()).context("无效十六进制字符串")
}

/// 解析证书 SHA-256 指纹（兼容可选 `sha256:` 前缀、冒号/空格分隔符及大小写十六进制）。
pub fn parse_sha256_pin(input: &str) -> anyhow::Result<[u8; 32]> {
    let trimmed = input.trim();
    let body = if trimmed
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("sha256:"))
    {
        &trimmed[7..]
    } else {
        trimmed
    };
    let cleaned: String = body.chars().filter(|c| !matches!(c, ':' | ' ')).collect();
    if cleaned.len() != 64 {
        bail!(
            "无效 pinSHA256 长度：预期 64 位十六进制，实际为 {} 位",
            cleaned.len()
        );
    }
    let bytes = hex::decode(&cleaned).context("无效 pinSHA256 十六进制")?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn decode_b64_bytes(input: &str) -> anyhow::Result<Vec<u8>> {
    let s = input.trim();
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(s))
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(s))
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(s))
        .context("Base64 解码失败")
}

fn decode_b64_to_string(input: &str) -> anyhow::Result<String> {
    let bytes = decode_b64_bytes(input)?;
    String::from_utf8(bytes).context("Base64 内容不是有效 UTF-8")
}

pub fn percent_decode_str(input: &str) -> anyhow::Result<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                bail!("无效百分号编码: {input}");
            }
            let hi = from_hex(bytes[i + 1]).context("无效百分号 hex")?;
            let lo = from_hex(bytes[i + 2]).context("无效百分号 hex")?;
            out.push((hi << 4) | lo);
            i += 3;
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).context("百分号解码结果非 UTF-8")
}

fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::check_node_compiled_features;

    #[test]
    fn parses_ss_sip002_and_legacy() {
        let userinfo = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode("2022-blake3-aes-128-gcm:SecretKey123");
        let uri = format!("ss://{userinfo}@1.2.3.4:8388#HK-SS");
        let node = parse_proxy_uri(&uri, None).unwrap();
        assert_eq!(node.name, "HK-SS");
        assert_eq!(node.server, "1.2.3.4");
        assert_eq!(node.port, 8388);
        assert_eq!(node.transport.kind, TransportKind::Tcp);
        assert!(matches!(
            node.protocol,
            ProtocolConfig::Shadowsocks { ref cipher, .. } if cipher == "2022-blake3-aes-128-gcm"
        ));
    }

    #[test]
    fn parses_vless_reality_and_trojan_and_hy2() {
        let pbk = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32]);
        let vless_uri = format!(
            "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=tcp&security=reality&pbk={pbk}&sid=01ab&sni=www.apple.com#JP-Reality"
        );
        let vless = parse_proxy_uri(&vless_uri, None).unwrap();
        assert_eq!(vless.transport.kind, TransportKind::Reality);
        assert_eq!(vless.transport.reality_public_key, Some([7u8; 32]));
        assert_eq!(
            vless.transport.reality_short_id.as_deref(),
            Some(&[0x01, 0xab][..])
        );
        assert_eq!(vless.transport.sni.as_deref(), Some("www.apple.com"));

        let trojan = parse_proxy_uri(
            "trojan://mypass@sg.example.com:443?sni=sg.example.com#SG",
            None,
        )
        .unwrap();
        assert_eq!(trojan.transport.kind, TransportKind::Tls);
        #[cfg(not(feature = "transport-tls"))]
        {
            let err = check_node_compiled_features(&trojan).unwrap_err();
            assert!(err.to_string().contains("transport-tls"), "{err}");
        }
        #[cfg(feature = "transport-tls")]
        assert!(check_node_compiled_features(&trojan).is_ok());

        let hy2 = parse_proxy_uri(
            "hy2://secret@us.example.com:8443?obfs=salamander&obfs-password=obfs&insecure=1#US-Hy2",
            None,
        )
        .unwrap();
        assert_eq!(hy2.transport.kind, TransportKind::Quic);
        assert!(hy2.transport.skip_cert_verify);
        #[cfg(not(feature = "proxy-hy2"))]
        {
            let err = check_node_compiled_features(&hy2).unwrap_err();
            assert!(err.to_string().contains("proxy-hy2"), "{err}");
        }
    }

    #[test]
    fn rejects_unsupported_transports_without_silent_downgrade() {
        let pbk = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32]);
        for bad_transport in [
            "xhttp",
            "splithttp",
            "grpc",
            "httpupgrade",
            "h2",
            "http",
            "kcp",
        ] {
            let vless = format!(
                "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?type={bad_transport}&security=tls#bad"
            );
            assert!(
                parse_proxy_uri(&vless, None).is_err(),
                "VLESS transport={bad_transport} must be rejected"
            );

            let vless_reality = format!(
                "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?type={bad_transport}&security=reality&pbk={pbk}#bad"
            );
            assert!(
                parse_proxy_uri(&vless_reality, None).is_err(),
                "VLESS+REALITY transport={bad_transport} must be rejected"
            );

            let trojan = format!("trojan://pw@1.2.3.4:443?type={bad_transport}#bad");
            assert!(
                parse_proxy_uri(&trojan, None).is_err(),
                "Trojan transport={bad_transport} must be rejected"
            );
        }

        let userinfo = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("aes-128-gcm:pw");
        let ss_grpc = format!("ss://{userinfo}@1.2.3.4:8388?type=grpc#bad");
        assert!(parse_proxy_uri(&ss_grpc, None).is_err());
        let ss_plugin_grpc =
            format!("ss://{userinfo}@1.2.3.4:8388?plugin=v2ray-plugin%3Bmode%3Dgrpc#bad");
        assert!(parse_proxy_uri(&ss_plugin_grpc, None).is_err());
    }

    #[test]
    fn parses_hy2_pin_sha256_variants() {
        let plain = "de31d17427eda5486db7f6bd4799ff7ce7324937b3a66225d69c9e7be25d9369";
        let expected = parse_sha256_pin(plain).unwrap();
        assert_eq!(
            parse_sha256_pin(&format!("sha256:{plain}")).unwrap(),
            expected
        );
        assert_eq!(
            parse_sha256_pin(&format!("SHA256:{}", plain.to_ascii_uppercase())).unwrap(),
            expected
        );
        let colon: String = plain
            .as_bytes()
            .chunks(2)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join(":");
        assert_eq!(parse_sha256_pin(&colon).unwrap(), expected);
        assert_eq!(
            parse_sha256_pin(&format!("sha256:{colon}")).unwrap(),
            expected
        );

        let uri = format!(
            "hysteria2://secret@example.com:35000?insecure=false&sni=cdn.example.com&pinSHA256=sha256:{colon}#HY2-Pin"
        );
        let node = parse_proxy_uri(&uri, None).unwrap();
        assert!(!node.transport.skip_cert_verify);
        assert_eq!(node.transport.cert_pin_sha256, Some(expected));

        assert!(parse_sha256_pin("abcd").is_err());
        assert!(parse_sha256_pin(&"z".repeat(64)).is_err());
        assert!(
            parse_proxy_uri(
                "hysteria2://secret@example.com:35000?pinSHA256=invalid#Bad",
                None
            )
            .is_err()
        );
    }
}
