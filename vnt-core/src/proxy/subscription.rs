use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::proxy::dialer::OutboundDialer;
use crate::proxy::uri::{
    decode_32byte_b64, decode_b64_bytes, parse_proxy_uri, parse_sha256_pin, parse_uuid_bytes,
};
use crate::proxy::{ProtocolConfig, ProxyNodeConfig, TransportConfig, TransportKind};
use crate::rules::fetch_url_bytes_bypass_tun;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SubscriptionUserInfo {
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub total_bytes: u64,
    pub expire_unix: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredNodeDto {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub kind: String,
    pub cipher_or_flow: Option<String>,
    pub password_or_uuid: String,
    pub transport: String,
    pub tls: bool,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub skip_cert_verify: bool,
    #[serde(default)]
    pub cert_pin_sha256_hex: Option<String>,
    pub ws_path: String,
    pub ws_host: Option<String>,
    pub reality_pbk_b64: Option<String>,
    pub reality_sid_hex: Option<String>,
    pub obfs_password: Option<String>,
    pub up_mbps: u64,
    pub down_mbps: u64,
    pub udp: bool,
    pub tags: Vec<String>,
    pub source_sub: Option<String>,
}

impl StoredNodeDto {
    pub fn from_config(n: &ProxyNodeConfig) -> Self {
        use base64::Engine;
        let (kind, cipher_or_flow, password_or_uuid, obfs_password, up_mbps, down_mbps) =
            match &n.protocol {
                ProtocolConfig::Shadowsocks {
                    cipher, password, ..
                } => (
                    "ss".to_string(),
                    Some(cipher.clone()),
                    password.clone(),
                    None,
                    0,
                    0,
                ),
                ProtocolConfig::Vless { uuid, flow } => (
                    "vless".to_string(),
                    flow.clone(),
                    format_uuid_hex(uuid),
                    None,
                    0,
                    0,
                ),
                ProtocolConfig::Trojan { password } => {
                    ("trojan".to_string(), None, password.clone(), None, 0, 0)
                }
                ProtocolConfig::Hysteria2 {
                    password,
                    obfs_password,
                    up_mbps,
                    down_mbps,
                } => (
                    "hy2".to_string(),
                    None,
                    password.clone(),
                    obfs_password.clone(),
                    *up_mbps,
                    *down_mbps,
                ),
            };
        let transport = match n.transport.kind {
            TransportKind::Tcp => "tcp",
            TransportKind::Tls => "tls",
            TransportKind::Ws => "ws",
            TransportKind::Reality => "reality",
            TransportKind::Quic => "quic",
        }
        .to_string();
        Self {
            name: n.name.clone(),
            server: n.server.clone(),
            port: n.port,
            kind,
            cipher_or_flow,
            password_or_uuid,
            transport,
            tls: n.transport.tls,
            sni: n.transport.sni.clone(),
            alpn: n.transport.alpn.clone(),
            skip_cert_verify: n.transport.skip_cert_verify,
            cert_pin_sha256_hex: n.transport.cert_pin_sha256.map(hex::encode),
            ws_path: n.transport.ws_path.clone(),
            ws_host: n.transport.ws_host.clone(),
            reality_pbk_b64: n
                .transport
                .reality_public_key
                .map(|k| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(k)),
            reality_sid_hex: n.transport.reality_short_id.as_deref().map(hex::encode),
            obfs_password,
            up_mbps,
            down_mbps,
            udp: n.udp,
            tags: n.tags.clone(),
            source_sub: n.source_sub.clone(),
        }
    }

    pub fn into_config(self) -> anyhow::Result<ProxyNodeConfig> {
        let protocol = match self.kind.as_str() {
            "ss" => ProtocolConfig::Shadowsocks {
                cipher: self
                    .cipher_or_flow
                    .unwrap_or_else(|| "aes-256-gcm".to_string()),
                password: self.password_or_uuid,
                udp_over_tcp: false,
            },
            "vless" => ProtocolConfig::Vless {
                uuid: parse_uuid_bytes(&self.password_or_uuid)?,
                flow: self.cipher_or_flow,
            },
            "trojan" => ProtocolConfig::Trojan {
                password: self.password_or_uuid,
            },
            "hy2" => ProtocolConfig::Hysteria2 {
                password: self.password_or_uuid,
                obfs_password: self.obfs_password,
                up_mbps: self.up_mbps,
                down_mbps: self.down_mbps,
            },
            other => anyhow::bail!("未知存储节点协议: {other}"),
        };
        let tkind = match self.transport.as_str() {
            "tcp" => TransportKind::Tcp,
            "tls" => TransportKind::Tls,
            "ws" => TransportKind::Ws,
            "reality" => TransportKind::Reality,
            "quic" => TransportKind::Quic,
            _ => TransportKind::Tcp,
        };
        let reality_public_key = match self.reality_pbk_b64 {
            Some(ref s) => Some(decode_32byte_b64(s)?),
            None => None,
        };
        let reality_short_id = match self.reality_sid_hex {
            Some(ref s) if !s.is_empty() => Some(hex::decode(s)?),
            _ => None,
        };
        let cert_pin_sha256 = match self.cert_pin_sha256_hex {
            Some(ref s) if !s.is_empty() => Some(parse_sha256_pin(s)?),
            _ => None,
        };
        Ok(ProxyNodeConfig {
            name: self.name,
            server: self.server,
            port: self.port,
            protocol,
            transport: TransportConfig {
                kind: tkind,
                tls: self.tls,
                sni: self.sni,
                alpn: self.alpn,
                skip_cert_verify: self.skip_cert_verify,
                cert_pin_sha256,
                ws_path: self.ws_path,
                ws_host: self.ws_host,
                reality_public_key,
                reality_short_id,
            },
            udp: self.udp,
            tags: self.tags,
            interface: None,
            source_sub: self.source_sub,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedSubscription {
    pub name: String,
    pub updated_at_unix: u64,
    pub format: String,
    pub skipped_count: usize,
    pub userinfo: Option<SubscriptionUserInfo>,
    pub nodes: Vec<StoredNodeDto>,
}

#[derive(Debug, Clone)]
pub struct SubscriptionParseOutcome {
    pub format: &'static str,
    pub nodes: Vec<ProxyNodeConfig>,
    pub skipped_count: usize,
}

#[derive(Debug, Clone)]
pub struct SubscriptionSource {
    pub name: String,
    pub url: String,
    pub auto_tags: bool,
    pub default_tags: Vec<String>,
}

pub fn subscription_cache_path(cache_dir: &Path, name: &str) -> PathBuf {
    cache_dir.join("subs").join(format!("sub_{name}.json"))
}

pub fn load_cached_subscription(
    cache_dir: &Path,
    name: &str,
) -> Option<(Vec<ProxyNodeConfig>, CachedSubscription)> {
    let path = subscription_cache_path(cache_dir, name);
    let raw = std::fs::read_to_string(path).ok()?;
    let cached: CachedSubscription = serde_json::from_str(&raw).ok()?;
    let nodes = cached
        .nodes
        .iter()
        .cloned()
        .filter_map(|dto| dto.into_config().ok())
        .collect();
    Some((nodes, cached))
}

pub async fn update_subscription(
    src: &SubscriptionSource,
    cache_dir: &Path,
    dialer: &OutboundDialer,
) -> anyhow::Result<SubscriptionParseOutcome> {
    #[cfg(any(feature = "transport-tls", feature = "dynamic-http", feature = "quic"))]
    crate::ensure_rustls_crypto_provider();
    let bytes = fetch_url_bytes_bypass_tun(&src.url, dialer).await?;
    let text = String::from_utf8(bytes)?;
    let parsed = parse_subscription_payload(&text, &src.name, src.auto_tags, &src.default_tags);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let cached = CachedSubscription {
        name: src.name.clone(),
        updated_at_unix: now,
        format: parsed.format.to_string(),
        skipped_count: parsed.skipped_count,
        userinfo: None,
        nodes: parsed
            .nodes
            .iter()
            .map(StoredNodeDto::from_config)
            .collect(),
    };
    let path = subscription_cache_path(cache_dir, &src.name);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    std::fs::write(&path, serde_json::to_string_pretty(&cached)?)?;
    Ok(parsed)
}

/// 解析 Clash YAML / sing-box JSON / Base64 URI 列表，只提取纯 L4 节点（彻底剥离外部规则/DNS）。
pub fn parse_subscription_payload(
    raw: &str,
    sub_name: &str,
    auto_tags: bool,
    extra_tags: &[String],
) -> SubscriptionParseOutcome {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return SubscriptionParseOutcome {
            format: "empty",
            nodes: Vec::new(),
            skipped_count: 0,
        };
    }

    // 1. sing-box JSON
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && let Ok(json) = serde_json::from_str::<Value>(trimmed)
    {
        return parse_singbox_json(&json, sub_name, auto_tags, extra_tags);
    }

    // 2. Clash YAML (contains proxies:)
    if trimmed
        .lines()
        .any(|l| l.trim_start().starts_with("proxies:"))
    {
        return parse_clash_yaml(trimmed, sub_name, auto_tags, extra_tags);
    }

    // 3. Plain URI lines or Base64 encoded URI lines
    let decoded_storage;
    let uri_text = if trimmed.contains("://") {
        trimmed
    } else if let Ok(bytes) = decode_b64_bytes(&trimmed.replace(['\r', '\n', ' '], "")) {
        if let Ok(s) = String::from_utf8(bytes) {
            decoded_storage = s;
            decoded_storage.as_str()
        } else {
            trimmed
        }
    } else {
        trimmed
    };

    let mut nodes = Vec::new();
    let mut skipped = 0usize;
    for line in uri_text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        match parse_proxy_uri(l, None) {
            Ok(mut n) => {
                apply_sub_metadata(&mut n, sub_name, auto_tags, extra_tags);
                nodes.push(n);
            }
            Err(_) => {
                skipped += 1;
            }
        }
    }
    SubscriptionParseOutcome {
        format: "uri",
        nodes,
        skipped_count: skipped,
    }
}

fn parse_singbox_json(
    val: &Value,
    sub_name: &str,
    auto_tags: bool,
    extra_tags: &[String],
) -> SubscriptionParseOutcome {
    let arr = val
        .get("outbounds")
        .and_then(Value::as_array)
        .or_else(|| val.as_array());
    let Some(items) = arr else {
        return SubscriptionParseOutcome {
            format: "sing-box",
            nodes: Vec::new(),
            skipped_count: 1,
        };
    };

    let mut nodes = Vec::new();
    let mut skipped = 0usize;
    for item in items {
        let kind = item
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        if matches!(
            kind.as_str(),
            "direct" | "block" | "dns" | "selector" | "urltest"
        ) {
            continue;
        }
        match parse_singbox_outbound(item, &kind) {
            Some(mut n) => {
                apply_sub_metadata(&mut n, sub_name, auto_tags, extra_tags);
                nodes.push(n);
            }
            None => skipped += 1,
        }
    }
    SubscriptionParseOutcome {
        format: "sing-box",
        nodes,
        skipped_count: skipped,
    }
}

fn parse_singbox_outbound(item: &Value, kind: &str) -> Option<ProxyNodeConfig> {
    let name = item.get("tag").and_then(Value::as_str)?.trim().to_string();
    let server = item
        .get("server")
        .and_then(Value::as_str)?
        .trim()
        .to_string();
    let port = item.get("server_port").and_then(Value::as_u64)? as u16;

    let mut transport = parse_singbox_transport(item, kind)?;
    let protocol = match kind {
        "shadowsocks" => ProtocolConfig::Shadowsocks {
            cipher: item.get("method").and_then(Value::as_str)?.to_string(),
            password: item.get("password").and_then(Value::as_str)?.to_string(),
            udp_over_tcp: item
                .get("udp_over_tcp")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        },
        "vless" => ProtocolConfig::Vless {
            uuid: parse_uuid_bytes(item.get("uuid").and_then(Value::as_str)?).ok()?,
            flow: item
                .get("flow")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string),
        },
        "trojan" => {
            if matches!(transport.kind, TransportKind::Tcp) {
                transport.kind = TransportKind::Tls;
                transport.tls = true;
            }
            ProtocolConfig::Trojan {
                password: item.get("password").and_then(Value::as_str)?.to_string(),
            }
        }
        "hysteria2" => {
            transport.kind = TransportKind::Quic;
            transport.tls = true;
            let obfs = item
                .get("obfs")
                .and_then(|o| o.get("password"))
                .and_then(Value::as_str)
                .map(ToString::to_string);
            ProtocolConfig::Hysteria2 {
                password: item.get("password").and_then(Value::as_str)?.to_string(),
                obfs_password: obfs,
                up_mbps: item.get("up_mbps").and_then(Value::as_u64).unwrap_or(50),
                down_mbps: item.get("down_mbps").and_then(Value::as_u64).unwrap_or(100),
            }
        }
        _ => return None,
    };

    Some(ProxyNodeConfig {
        name,
        server,
        port,
        protocol,
        transport,
        udp: true,
        tags: Vec::new(),
        interface: None,
        source_sub: None,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ParsedNetKind {
    DefaultTcp,
    Ws,
    Quic,
}

fn validate_sub_network(
    kind: &str,
    network: Option<&str>,
    has_reality: bool,
) -> Option<ParsedNetKind> {
    let net = network.unwrap_or("").trim().to_ascii_lowercase();
    if kind == "hysteria2" {
        return match net.as_str() {
            "" | "quic" | "udp" => Some(ParsedNetKind::Quic),
            _ => None,
        };
    }
    if has_reality {
        return match net.as_str() {
            "" | "tcp" | "raw" => Some(ParsedNetKind::DefaultTcp),
            _ => None,
        };
    }
    match net.as_str() {
        "" | "tcp" | "raw" => Some(ParsedNetKind::DefaultTcp),
        "ws" | "websocket" => Some(ParsedNetKind::Ws),
        _ => None,
    }
}

fn parse_singbox_transport(item: &Value, kind: &str) -> Option<TransportConfig> {
    let tr_obj = item.get("transport");
    let tr_type = tr_obj.and_then(|tr| tr.get("type")).and_then(Value::as_str);
    if tr_obj.is_some() && tr_type.is_none() {
        return None;
    }

    let mut cfg = TransportConfig::default();
    let mut has_reality = false;
    if let Some(tls) = item
        .get("tls")
        .filter(|t| t.get("enabled").and_then(Value::as_bool) == Some(true))
    {
        cfg.tls = true;
        cfg.sni = tls
            .get("server_name")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        cfg.skip_cert_verify = tls
            .get("insecure")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if let Some(reality) = tls
            .get("reality")
            .filter(|r| r.get("enabled").and_then(Value::as_bool) == Some(true))
        {
            let pbk = reality
                .get("public_key")
                .and_then(Value::as_str)
                .and_then(|s| decode_32byte_b64(s).ok())?;
            has_reality = true;
            cfg.kind = TransportKind::Reality;
            cfg.tls = false;
            cfg.reality_public_key = Some(pbk);
            cfg.reality_short_id = reality
                .get("short_id")
                .and_then(Value::as_str)
                .and_then(|s| hex::decode(s).ok());
        }
    }

    let net_kind = validate_sub_network(kind, tr_type, has_reality)?;
    if !has_reality {
        match net_kind {
            ParsedNetKind::Ws => {
                cfg.kind = TransportKind::Ws;
                if let Some(tr) = tr_obj {
                    cfg.ws_path = tr
                        .get("path")
                        .and_then(Value::as_str)
                        .unwrap_or("/")
                        .to_string();
                    cfg.ws_host = tr
                        .get("headers")
                        .and_then(|h| h.get("Host"))
                        .and_then(Value::as_str)
                        .map(ToString::to_string);
                }
                return Some(cfg);
            }
            ParsedNetKind::Quic => {
                cfg.kind = TransportKind::Quic;
                cfg.tls = true;
                return Some(cfg);
            }
            ParsedNetKind::DefaultTcp => {
                if cfg.tls {
                    cfg.kind = TransportKind::Tls;
                }
            }
        }
    }
    Some(cfg)
}

fn parse_clash_yaml(
    text: &str,
    sub_name: &str,
    auto_tags: bool,
    extra_tags: &[String],
) -> SubscriptionParseOutcome {
    #[cfg(feature = "dynamic-http")]
    if let Ok(doc) = serde_yaml::from_str::<serde_yaml::Value>(text)
        && let Some(arr) = doc.get("proxies").and_then(|v| v.as_sequence())
    {
        let mut nodes = Vec::new();
        let mut skipped = 0usize;
        for item in arr {
            // 复用 JSON parser 路径：将单个 proxy item 转为 serde_json::Value
            if let Ok(j) = serde_json::to_value(item) {
                if let Some(mut n) = parse_clash_proxy_object(&j) {
                    apply_sub_metadata(&mut n, sub_name, auto_tags, extra_tags);
                    nodes.push(n);
                } else {
                    skipped += 1;
                }
            } else {
                skipped += 1;
            }
        }
        return SubscriptionParseOutcome {
            format: "clash-yaml",
            nodes,
            skipped_count: skipped,
        };
    }

    // 轻量零依赖 Clash `proxies:` 缩进块回退解析器（确保 router-lite 无 serde_yaml 也可读本地缓存 Clash 配置）
    let mut nodes = Vec::new();
    let mut skipped = 0usize;
    let mut in_proxies = false;
    let mut current: Option<HashMap<String, String>> = None;

    let flush_current = |cur: Option<HashMap<String, String>>,
                         nodes: &mut Vec<ProxyNodeConfig>,
                         skipped: &mut usize| {
        let Some(map) = cur else {
            return;
        };
        if let Some(mut n) = parse_clash_kv_map(&map) {
            apply_sub_metadata(&mut n, sub_name, auto_tags, extra_tags);
            nodes.push(n);
        } else {
            *skipped += 1;
        }
    };

    for raw_line in text.lines() {
        let stripped = raw_line.trim();
        if stripped.is_empty() || stripped.starts_with('#') {
            continue;
        }
        if !raw_line.starts_with(' ') && !raw_line.starts_with('-') {
            if stripped.starts_with("proxies:") {
                in_proxies = true;
            } else if in_proxies {
                flush_current(current.take(), &mut nodes, &mut skipped);
                break;
            }
            continue;
        }
        if !in_proxies {
            continue;
        }
        if let Some(after_dash) = stripped.strip_prefix('-') {
            flush_current(current.take(), &mut nodes, &mut skipped);
            let mut m = HashMap::new();
            let item = after_dash.trim();
            if item.starts_with('{') && item.ends_with('}') {
                // 单行 Flow YAML：{ name: ..., type: ss, server: ..., port: 443, ... }
                for kv in item[1..item.len() - 1].split(',') {
                    if let Some((k, v)) = kv.split_once(':') {
                        m.insert(
                            k.trim().to_ascii_lowercase(),
                            v.trim().trim_matches(['"', '\'']).to_string(),
                        );
                    }
                }
            } else if let Some((k, v)) = item.split_once(':') {
                m.insert(
                    k.trim().to_ascii_lowercase(),
                    v.trim().trim_matches(['"', '\'']).to_string(),
                );
            }
            current = Some(m);
        } else if let Some(ref mut m) = current
            && let Some((k, v)) = stripped.split_once(':')
        {
            m.insert(
                k.trim().to_ascii_lowercase(),
                v.trim().trim_matches(['"', '\'']).to_string(),
            );
        }
    }
    flush_current(current.take(), &mut nodes, &mut skipped);

    SubscriptionParseOutcome {
        format: "clash-yaml",
        nodes,
        skipped_count: skipped,
    }
}

#[cfg(feature = "dynamic-http")]
fn parse_clash_proxy_object(item: &Value) -> Option<ProxyNodeConfig> {
    let kind = item.get("type")?.as_str()?.to_ascii_lowercase();
    let name = item.get("name")?.as_str()?.trim().to_string();
    let server = item.get("server")?.as_str()?.trim().to_string();
    let port = item.get("port")?.as_u64()? as u16;
    let udp = item.get("udp").and_then(Value::as_bool).unwrap_or(true);

    let raw_network = item.get("network").and_then(Value::as_str);
    let ropts = item.get("reality-opts");
    let net_kind = validate_sub_network(&kind, raw_network, ropts.is_some())?;

    if let Some(mode) = item
        .get("plugin-opts")
        .and_then(|o| o.get("mode"))
        .and_then(Value::as_str)
    {
        let m_lower = mode.trim().to_ascii_lowercase();
        if !matches!(m_lower.as_str(), "" | "websocket" | "ws" | "tls" | "http") {
            return None;
        }
    }

    let mut transport = TransportConfig {
        tls: item.get("tls").and_then(Value::as_bool).unwrap_or(false),
        sni: item
            .get("servername")
            .or_else(|| item.get("sni"))
            .and_then(Value::as_str)
            .map(ToString::to_string),
        skip_cert_verify: item
            .get("skip-cert-verify")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        ..Default::default()
    };
    if let Some(ropts) = ropts {
        let pbk = ropts
            .get("public-key")
            .and_then(Value::as_str)
            .and_then(|s| decode_32byte_b64(s).ok())?;
        transport.kind = TransportKind::Reality;
        transport.tls = false;
        transport.reality_public_key = Some(pbk);
        transport.reality_short_id = ropts
            .get("short-id")
            .and_then(Value::as_str)
            .and_then(|s| hex::decode(s).ok());
    } else if net_kind == ParsedNetKind::Ws {
        transport.kind = TransportKind::Ws;
        if let Some(ws) = item.get("ws-opts") {
            if let Some(p) = ws.get("path").and_then(Value::as_str) {
                transport.ws_path = p.to_string();
            }
            if let Some(h) = ws
                .get("headers")
                .and_then(|h| h.get("Host"))
                .and_then(Value::as_str)
            {
                transport.ws_host = Some(h.to_string());
            }
        }
    } else if transport.tls {
        transport.kind = TransportKind::Tls;
    }

    let protocol = match kind.as_str() {
        "ss" => ProtocolConfig::Shadowsocks {
            cipher: item.get("cipher")?.as_str()?.to_string(),
            password: item.get("password")?.as_str()?.to_string(),
            udp_over_tcp: item
                .get("udp-over-tcp")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        },
        "vless" => ProtocolConfig::Vless {
            uuid: parse_uuid_bytes(item.get("uuid")?.as_str()?).ok()?,
            flow: item
                .get("flow")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string),
        },
        "trojan" => {
            if matches!(transport.kind, TransportKind::Tcp) {
                transport.kind = TransportKind::Tls;
                transport.tls = true;
            }
            ProtocolConfig::Trojan {
                password: item.get("password")?.as_str()?.to_string(),
            }
        }
        "hysteria2" => {
            transport.kind = TransportKind::Quic;
            transport.tls = true;
            ProtocolConfig::Hysteria2 {
                password: item.get("password")?.as_str()?.to_string(),
                obfs_password: item
                    .get("obfs-password")
                    .and_then(Value::as_str)
                    .map(ToString::to_string),
                up_mbps: item.get("up").and_then(Value::as_u64).unwrap_or(50),
                down_mbps: item.get("down").and_then(Value::as_u64).unwrap_or(100),
            }
        }
        _ => return None,
    };

    Some(ProxyNodeConfig {
        name,
        server,
        port,
        protocol,
        transport,
        udp,
        tags: Vec::new(),
        interface: None,
        source_sub: None,
    })
}

fn parse_clash_kv_map(m: &HashMap<String, String>) -> Option<ProxyNodeConfig> {
    let kind = m.get("type")?.to_ascii_lowercase();
    let name = m.get("name")?.clone();
    let server = m.get("server")?.clone();
    let port: u16 = m.get("port")?.parse().ok()?;
    let udp = m.get("udp").map(String::as_str) != Some("false");

    let has_reality = m.contains_key("public-key");
    let net_kind = validate_sub_network(&kind, m.get("network").map(String::as_str), has_reality)?;
    if let Some(mode) = m.get("mode") {
        let m_lower = mode.trim().to_ascii_lowercase();
        if !matches!(m_lower.as_str(), "" | "websocket" | "ws" | "tls" | "http") {
            return None;
        }
    }

    let tls = m.get("tls").is_some_and(|v| v == "true");
    let mut transport = TransportConfig {
        kind: if net_kind == ParsedNetKind::Ws {
            TransportKind::Ws
        } else if tls {
            TransportKind::Tls
        } else {
            TransportKind::Tcp
        },
        tls,
        sni: m.get("servername").or_else(|| m.get("sni")).cloned(),
        skip_cert_verify: m.get("skip-cert-verify").is_some_and(|v| v == "true"),
        ws_path: m.get("path").cloned().unwrap_or_else(|| "/".to_string()),
        ws_host: m.get("host").cloned(),
        ..Default::default()
    };
    if has_reality {
        let pbk = m
            .get("public-key")
            .and_then(|s| decode_32byte_b64(s).ok())?;
        transport.kind = TransportKind::Reality;
        transport.tls = false;
        transport.reality_public_key = Some(pbk);
        transport.reality_short_id = m.get("short-id").and_then(|s| hex::decode(s).ok());
    }

    let protocol = match kind.as_str() {
        "ss" => ProtocolConfig::Shadowsocks {
            cipher: m.get("cipher")?.clone(),
            password: m.get("password")?.clone(),
            udp_over_tcp: false,
        },
        "vless" => ProtocolConfig::Vless {
            uuid: parse_uuid_bytes(m.get("uuid")?).ok()?,
            flow: m.get("flow").cloned(),
        },
        "trojan" => {
            if matches!(transport.kind, TransportKind::Tcp) {
                transport.kind = TransportKind::Tls;
                transport.tls = true;
            }
            ProtocolConfig::Trojan {
                password: m.get("password")?.clone(),
            }
        }
        "hysteria2" => {
            transport.kind = TransportKind::Quic;
            transport.tls = true;
            ProtocolConfig::Hysteria2 {
                password: m.get("password")?.clone(),
                obfs_password: m.get("obfs-password").cloned(),
                up_mbps: 50,
                down_mbps: 100,
            }
        }
        _ => return None,
    };

    Some(ProxyNodeConfig {
        name,
        server,
        port,
        protocol,
        transport,
        udp,
        tags: Vec::new(),
        interface: None,
        source_sub: None,
    })
}

fn apply_sub_metadata(
    node: &mut ProxyNodeConfig,
    sub_name: &str,
    auto_tags: bool,
    extra_tags: &[String],
) {
    node.source_sub = Some(sub_name.to_string());
    for t in extra_tags {
        if !node.tags.contains(t) {
            node.tags.push(t.clone());
        }
    }
    if auto_tags {
        for t in infer_region_tags(&node.name) {
            if !node.tags.contains(&t) {
                node.tags.push(t);
            }
        }
    }
}

pub fn infer_region_tags(name: &str) -> Vec<String> {
    let lower = name.to_ascii_lowercase();
    let mut tags = Vec::new();
    let rules: &[(&[&str], &str)] = &[
        (&["hk", "hong kong", "hongkong", "香港", "🇭🇰"], "hk"),
        (
            &["jp", "japan", "tokyo", "osaka", "日本", "东京", "🇯🇵"],
            "jp",
        ),
        (
            &[
                "us",
                "usa",
                "america",
                "united states",
                "美国",
                "洛杉矶",
                "🇺🇸",
            ],
            "us",
        ),
        (&["sg", "singapore", "狮城", "新加坡", "🇸🇬"], "sg"),
        (&["tw", "taiwan", "台湾", "台北", "🇹🇼"], "tw"),
        (&["kr", "korea", "韩国", "首尔", "🇰🇷"], "kr"),
        (&["uk", "britain", "london", "英国", "伦敦", "🇬🇧"], "uk"),
        (
            &["de", "germany", "frankfurt", "德国", "法兰克福", "🇩🇪"],
            "de",
        ),
    ];
    for &(keywords, tag) in rules {
        if keywords
            .iter()
            .any(|k| name.contains(k) || lower.contains(k))
        {
            tags.push(tag.to_string());
        }
    }
    tags
}

fn format_uuid_hex(uuid: &[u8; 16]) -> String {
    let h = hex::encode(uuid);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    #[test]
    fn parses_base64_uris_with_auto_tags_and_skips_unsupported() {
        let userinfo = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("aes-256-gcm:pw");
        let lines = format!(
            "ss://{userinfo}@1.2.3.4:8388#HK-Fast\nvmess://unsupported\ntrojan://sec@5.6.7.8:443#日本节点"
        );
        let b64 = base64::engine::general_purpose::STANDARD.encode(lines);
        let out = parse_subscription_payload(&b64, "airport", true, &["vip".into()]);
        assert_eq!(out.format, "uri");
        assert_eq!(out.nodes.len(), 2);
        assert_eq!(out.skipped_count, 1);
        assert!(out.nodes[0].tags.contains(&"hk".to_string()));
        assert!(out.nodes[0].tags.contains(&"vip".to_string()));
        assert!(out.nodes[1].tags.contains(&"jp".to_string()));
    }

    #[test]
    fn parses_clash_and_singbox_ignoring_external_rules() {
        let clash = r#"
rules:
  - DOMAIN-SUFFIX,google.com,DIRECT
proxies:
  - { name: "US-SS", type: ss, server: 1.1.1.1, port: 8388, cipher: aes-128-gcm, password: "pw" }
  - { name: "VMess-Skip", type: vmess, server: 2.2.2.2, port: 443 }
"#;
        let out = parse_subscription_payload(clash, "sub1", true, &[]);
        assert_eq!(out.format, "clash-yaml");
        assert_eq!(out.nodes.len(), 1);
        assert_eq!(out.skipped_count, 1);
        assert!(out.nodes[0].tags.contains(&"us".to_string()));

        let singbox = r#"{
            "route": { "rules": [{"domain": ["evil.com"]}] },
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "vless", "tag": "SG-Reality", "server": "9.9.9.9", "server_port": 443, "uuid": "11111111-2222-3333-4444-555555555555", "tls": {"enabled": true, "server_name": "www.apple.com", "reality": {"enabled": true, "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "short_id": "0102"}}},
                {"type": "wireguard", "tag": "skip-wg"}
            ]
        }"#;
        let out2 = parse_subscription_payload(singbox, "sub2", true, &[]);
        assert_eq!(out2.format, "sing-box");
        assert_eq!(out2.nodes.len(), 1);
        assert_eq!(out2.skipped_count, 1);
        assert_eq!(out2.nodes[0].transport.kind, TransportKind::Reality);
        assert!(out2.nodes[0].tags.contains(&"sg".to_string()));
    }

    #[test]
    fn skips_unsupported_transports_in_clash_singbox_and_uri() {
        let pbk = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let clash = format!(
            r#"
proxies:
  - {{ name: "OK-WS", type: vless, server: 1.1.1.1, port: 443, uuid: "11111111-2222-3333-4444-555555555555", tls: true, network: ws }}
  - {{ name: "Skip-XHTTP", type: vless, server: 1.1.1.2, port: 443, uuid: "11111111-2222-3333-4444-555555555555", tls: true, network: xhttp }}
  - {{ name: "Skip-GRPC", type: trojan, server: 1.1.1.3, port: 443, password: "pw", network: grpc }}
  - {{ name: "Skip-Reality-XHTTP", type: vless, server: 1.1.1.4, port: 443, uuid: "11111111-2222-3333-4444-555555555555", network: xhttp, reality-opts: {{ public-key: "{pbk}" }} }}
  - {{ name: "Skip-SplitHTTP", type: vless, server: 1.1.1.5, port: 443, uuid: "11111111-2222-3333-4444-555555555555", network: splithttp }}
  - {{ name: "Skip-H2", type: trojan, server: 1.1.1.6, port: 443, password: "pw", network: h2 }}
"#
        );
        let out_clash = parse_subscription_payload(&clash, "airport", false, &[]);
        assert_eq!(out_clash.format, "clash-yaml");
        assert_eq!(out_clash.nodes.len(), 1);
        assert_eq!(out_clash.nodes[0].name, "OK-WS");
        assert_eq!(out_clash.skipped_count, 5);

        let uris = format!(
            "vless://11111111-2222-3333-4444-555555555555@1.1.1.1:443?type=ws&security=tls#OK-URI-WS\n\
             vless://11111111-2222-3333-4444-555555555555@1.1.1.2:443?type=xhttp&security=reality&pbk={pbk}#Skip-URI-XHTTP\n\
             vless://11111111-2222-3333-4444-555555555555@1.1.1.3:443?type=grpc&security=tls#Skip-URI-GRPC\n\
             trojan://pw@1.1.1.4:443?type=httpupgrade#Skip-URI-HttpUpgrade"
        );
        let out_uri = parse_subscription_payload(&uris, "airport", false, &[]);
        assert_eq!(out_uri.format, "uri");
        assert_eq!(out_uri.nodes.len(), 1);
        assert_eq!(out_uri.nodes[0].name, "OK-URI-WS");
        assert_eq!(out_uri.skipped_count, 3);

        let singbox = r#"{
            "outbounds": [
                {"type": "vless", "tag": "OK-SB-WS", "server": "1.1.1.1", "server_port": 443, "uuid": "11111111-2222-3333-4444-555555555555", "transport": {"type": "ws", "path": "/ws"}},
                {"type": "vless", "tag": "Skip-SB-XHTTP", "server": "1.1.1.2", "server_port": 443, "uuid": "11111111-2222-3333-4444-555555555555", "transport": {"type": "xhttp"}},
                {"type": "trojan", "tag": "Skip-SB-GRPC", "server": "1.1.1.3", "server_port": 443, "password": "pw", "transport": {"type": "grpc"}}
            ]
        }"#;
        let out_sb = parse_subscription_payload(singbox, "sb", false, &[]);
        assert_eq!(out_sb.format, "sing-box");
        assert_eq!(out_sb.nodes.len(), 1);
        assert_eq!(out_sb.nodes[0].name, "OK-SB-WS");
        assert_eq!(out_sb.skipped_count, 2);
    }

    #[test]
    fn stored_node_dto_cert_pin_roundtrip_and_legacy_compat() {
        let pin_hex = "de31d17427eda5486db7f6bd4799ff7ce7324937b3a66225d69c9e7be25d9369";
        let uri = format!(
            "hysteria2://secret@example.com:35000?insecure=0&sni=cdn.example.com&pinSHA256=sha256:{pin_hex}#HY2-Pin"
        );
        let node = parse_proxy_uri(&uri, Some("sub2")).unwrap();
        let dto = StoredNodeDto::from_config(&node);
        assert_eq!(dto.cert_pin_sha256_hex.as_deref(), Some(pin_hex));

        let json = serde_json::to_string(&dto).unwrap();
        let restored: StoredNodeDto = serde_json::from_str(&json).unwrap();
        let restored_node = restored.into_config().unwrap();
        assert_eq!(
            restored_node.transport.cert_pin_sha256,
            node.transport.cert_pin_sha256
        );

        // 兼容旧版缓存 JSON（缺少 cert_pin_sha256_hex 字段）
        let mut legacy_val: Value = serde_json::from_str(&json).unwrap();
        legacy_val
            .as_object_mut()
            .unwrap()
            .remove("cert_pin_sha256_hex");
        let legacy_dto: StoredNodeDto = serde_json::from_value(legacy_val).unwrap();
        assert_eq!(legacy_dto.cert_pin_sha256_hex, None);
        let legacy_node = legacy_dto.into_config().unwrap();
        assert_eq!(legacy_node.transport.cert_pin_sha256, None);
    }
}
