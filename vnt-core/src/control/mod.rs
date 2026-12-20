pub mod handlers;
pub mod rollback;
pub mod server;

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Context;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use parking_lot::Mutex;
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::context::config::KernelConfig;
use crate::identity::{ED25519_SIG_LEN, NodeKeypair, NodePublicId};
use crate::utils::socket::CONNECT_TIMEOUT;

/// 最大控制帧 2 MiB，服务端读取 4B 长度头后先做边界检查再分配缓冲区，防止 OOM。
pub const MAX_CONTROL_FRAME_BYTES: usize = 2 * 1024 * 1024;
/// 控制连接单帧读写超时。
pub const CONTROL_IO_TIMEOUT: Duration = Duration::from_secs(10);
/// 防重放时间窗（±120 秒，兼顾嵌入式路由器轻量 NTP 偏差）。
pub const CONTROL_REPLAY_WINDOW_MS: i64 = 120_000;
const MAX_NONCE_CACHE: usize = 4096;
const SIGN_DOMAIN: &[u8] = b"GBOX-CTRL-V1\0";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedControlRequest {
    pub client_pub: String,
    pub timestamp_ms: i64,
    pub nonce: String,
    pub method: String,
    /// 线上传输的原始 JSON 参数字符串；验签严格基于此原始字节计算 SHA-256，验签通过后再反序列化。
    pub params_raw: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlResponse {
    pub ok: bool,
    pub status: u16,
    #[serde(default)]
    pub data: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl ControlResponse {
    pub fn ok(data: Value) -> Self {
        Self {
            ok: true,
            status: 200,
            data,
            error: None,
        }
    }

    pub fn err(status: u16, msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            status,
            data: Value::Null,
            error: Some(msg.into()),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ControlRpcError {
    pub status: u16,
    pub message: String,
}

impl std::fmt::Display for ControlRpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}] {}", self.status, self.message)
    }
}

impl std::error::Error for ControlRpcError {}

/// 将磁盘配置解析/落盘能力桥接到 `vnt-core` 控制面，确保零闪存磨损与零重复 serde 单态化。
pub trait ControlConfigBridge: Send + Sync {
    /// 校验远程推送的 TOML 并转换为生效 `KernelConfig`（不修改磁盘）。
    fn validate_toml(&self, raw_toml: &str) -> anyhow::Result<KernelConfig>;
    /// 读取当前磁盘上的 `gbox.toml` 原文。
    fn read_disk_toml(&self) -> anyhow::Result<String>;
    /// 仅在收到 `config confirm` 后将配置原子落盘（同目录临时文件 + rename）。
    fn commit_toml_atomic(&self, raw_toml: &str) -> anyhow::Result<()>;
    /// 从 `gbox.toml` 原文读取完整分流方案列表（由宿主 `toml` 引擎完成）。
    fn list_profiles_from_toml(&self, raw_toml: &str) -> anyhow::Result<serde_json::Value>;
    /// 在既有的 `gbox.toml` 原文中执行分流方案变更（use / add / remove / reset）。
    fn apply_profile_mutation(
        &self,
        raw_toml: &str,
        op: &str,
        params: &serde_json::Value,
    ) -> anyhow::Result<(String, serde_json::Value)>;
    /// 读取配置路径显示名。
    fn config_path_display(&self) -> String;
}

pub fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

pub fn canonical_signing_bytes(
    timestamp_ms: i64,
    nonce: &[u8; 16],
    method: &str,
    params_raw: &[u8],
) -> Vec<u8> {
    let body_hash = digest(&SHA256, params_raw);
    let mut out = Vec::with_capacity(SIGN_DOMAIN.len() + 8 + 16 + method.len() + 1 + 32);
    out.extend_from_slice(SIGN_DOMAIN);
    out.extend_from_slice(&timestamp_ms.to_be_bytes());
    out.extend_from_slice(nonce);
    out.extend_from_slice(method.as_bytes());
    out.push(0);
    out.extend_from_slice(body_hash.as_ref());
    out
}

pub fn sign_control_request(
    caller_key: &NodeKeypair,
    method: &str,
    params_raw: String,
    timestamp_ms: i64,
    nonce: [u8; 16],
) -> SignedControlRequest {
    let msg = canonical_signing_bytes(timestamp_ms, &nonce, method, params_raw.as_bytes());
    let sig = caller_key.sign(&msg);
    SignedControlRequest {
        client_pub: caller_key.public_id().to_b64(),
        timestamp_ms,
        nonce: URL_SAFE_NO_PAD.encode(nonce),
        method: method.to_string(),
        params_raw,
        signature: URL_SAFE_NO_PAD.encode(sig),
    }
}

/// 进程内随机 Nonce 防重放去重表（基于过期时间自动清理并限制上界）。
type NonceKey = ([u8; 32], [u8; 16]);

#[derive(Debug, Default)]
pub struct NonceReplayCache {
    seen: Mutex<HashMap<NonceKey, Instant>>,
}

impl NonceReplayCache {
    pub fn check_and_insert(&self, client: [u8; 32], nonce: [u8; 16]) -> bool {
        let now = Instant::now();
        let ttl = Duration::from_millis(CONTROL_REPLAY_WINDOW_MS as u64);
        let mut g = self.seen.lock();
        if g.len() >= 256 {
            g.retain(|_, ts| now.duration_since(*ts) <= ttl);
            if g.len() >= MAX_NONCE_CACHE {
                g.clear();
            }
        }
        let key = (client, nonce);
        if g.contains_key(&key) {
            return false;
        }
        g.insert(key, now);
        true
    }
}

/// 校验控制请求的节点白名单、时间窗、Ed25519 签名及 Nonce 防重放；仅验签通过后才反序列化参数。
pub fn verify_signed_request(
    req: &SignedControlRequest,
    self_pub: NodePublicId,
    admin_peers: &[NodePublicId],
    replay_cache: &NonceReplayCache,
    now_ms: i64,
) -> Result<(NodePublicId, Value), (u16, String)> {
    let caller = NodePublicId::from_hex_or_b64(&req.client_pub)
        .map_err(|_| (401, "非法 client_pub 编码".to_string()))?;

    let is_self = caller == self_pub;
    let is_admin = is_self || admin_peers.contains(&caller);
    if !is_admin {
        return Err((
            403,
            format!(
                "拒绝未授权控制访问：节点 {} 不在 [control].admin_peers 白名单内",
                caller.to_b64()
            ),
        ));
    }

    if (now_ms - req.timestamp_ms).abs() > CONTROL_REPLAY_WINDOW_MS {
        return Err((
            401,
            format!(
                "控制请求时间戳超出 ±{}s 防重放窗口",
                CONTROL_REPLAY_WINDOW_MS / 1000
            ),
        ));
    }

    let nonce_vec = URL_SAFE_NO_PAD
        .decode(req.nonce.trim())
        .map_err(|_| (401, "非法 nonce 编码".to_string()))?;
    let nonce: [u8; 16] = nonce_vec
        .try_into()
        .map_err(|_| (401, "nonce 长度必须为 16 字节".to_string()))?;

    let sig_vec = URL_SAFE_NO_PAD
        .decode(req.signature.trim())
        .map_err(|_| (401, "非法 signature 编码".to_string()))?;
    if sig_vec.len() != ED25519_SIG_LEN {
        return Err((401, "Ed25519 签名长度非法".to_string()));
    }

    let msg = canonical_signing_bytes(
        req.timestamp_ms,
        &nonce,
        &req.method,
        req.params_raw.as_bytes(),
    );
    caller
        .verify(&msg, &sig_vec)
        .map_err(|_| (401, "Ed25519 控制请求验签失败".to_string()))?;

    if !replay_cache.check_and_insert(caller.0, nonce) {
        return Err((401, "检测到重复 nonce，拒绝重放请求".to_string()));
    }

    let params: Value = if req.params_raw.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&req.params_raw)
            .map_err(|e| (400, format!("控制请求参数 JSON 解析失败: {e}")))?
    };

    Ok((caller, params))
}

pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Vec<u8>> {
    tokio::time::timeout(CONTROL_IO_TIMEOUT, async move {
        let mut len_buf = [0u8; 4];
        reader.read_exact(&mut len_buf).await?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 || len > MAX_CONTROL_FRAME_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("control frame length {len} exceeds 1..={MAX_CONTROL_FRAME_BYTES} limit"),
            ));
        }
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).await?;
        Ok(buf)
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "control frame read timeout"))?
}

pub async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, payload: &[u8]) -> io::Result<()> {
    if payload.is_empty() || payload.len() > MAX_CONTROL_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("control frame size {} out of bounds", payload.len()),
        ));
    }
    tokio::time::timeout(CONTROL_IO_TIMEOUT, async move {
        let len_hdr = (payload.len() as u32).to_be_bytes();
        writer.write_all(&len_hdr).await?;
        writer.write_all(payload).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "control frame write timeout"))?
}

/// 统一本机/跨网控制面客户端（`gbox` CLI 与未来阶段 5 Android 客户端共用）。
pub struct ControlClient;

impl ControlClient {
    pub async fn call(
        addr: SocketAddr,
        caller_key: &NodeKeypair,
        method: &str,
        params: Value,
    ) -> anyhow::Result<Value> {
        let stream = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
            .await
            .map_err(|_| anyhow::anyhow!("连接控制端口 {addr} 超时"))?
            .with_context(|| format!("连接控制端口 {addr} 失败（请确认目标节点正在运行）"))?;
        Self::call_with_stream(stream, caller_key, method, params).await
    }

    pub async fn call_with_stream<S: AsyncRead + AsyncWrite + Unpin>(
        mut stream: S,
        caller_key: &NodeKeypair,
        method: &str,
        params: Value,
    ) -> anyhow::Result<Value> {
        let mut nonce = [0u8; 16];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| anyhow::anyhow!("生成随机 nonce 失败"))?;
        let params_raw = serde_json::to_string(&params)?;
        let req = sign_control_request(caller_key, method, params_raw, now_unix_ms(), nonce);
        let req_bytes = serde_json::to_vec(&req)?;
        write_frame(&mut stream, &req_bytes).await?;

        let resp_bytes = read_frame(&mut stream).await?;
        let resp: ControlResponse = serde_json::from_slice(&resp_bytes)?;
        if resp.ok {
            Ok(resp.data)
        } else {
            Err(ControlRpcError {
                status: resp.status,
                message: resp.error.unwrap_or_else(|| "unknown control error".into()),
            }
            .into())
        }
    }
}

pub(crate) fn spawn_deferred_listener_reconcile(
    hub: Arc<crate::core::kernel_hub::KernelHub>,
    rollback: Arc<rollback::ControlRollbackManager>,
) {
    tokio::spawn(async move {
        hub.run_post_response_tasks(&rollback).await;
    });
}
