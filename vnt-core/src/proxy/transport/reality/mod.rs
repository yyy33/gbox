// Ported and adapted from cfal/shoes (MIT License)
// Copyright (c) 2021-2023 Alex Lau <github@alau.ca>

pub mod auth;
pub mod cert_verify;
pub mod hello;

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use ring::aead::{
    AES_128_GCM, AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey,
};
use ring::digest::{self, Context as DigestContext};
use ring::hkdf::{HKDF_SHA256, HKDF_SHA384, KeyType};
use ring::hmac;
use ring::signature::{ED25519, UnparsedPublicKey};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::proxy::BoxedProxyStream;
use auth::{derive_auth_key, encrypt_session_id, perform_ecdh, x25519_public_from_private};
use cert_verify::verify_certificate_hmac;
use hello::parse_server_hello;

const MAX_TLS_PLAINTEXT_LEN: usize = 16384;
const MAX_TLS_CIPHERTEXT_RECORD_LEN: usize = 16384 + 256;

struct DynamicLen(usize);
impl KeyType for DynamicLen {
    fn len(&self) -> usize {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tls13Suite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl Tls13Suite {
    fn from_id(id: u16) -> io::Result<Self> {
        match id {
            0x1301 => Ok(Self::Aes128GcmSha256),
            0x1302 => Ok(Self::Aes256GcmSha384),
            0x1303 => Ok(Self::ChaCha20Poly1305Sha256),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported REALITY TLS 1.3 cipher suite: {other:#06x}"),
            )),
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    fn hash_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => 32,
            Self::Aes256GcmSha384 => 48,
        }
    }

    fn aead_alg(self) -> &'static ring::aead::Algorithm {
        match self {
            Self::Aes128GcmSha256 => &AES_128_GCM,
            Self::Aes256GcmSha384 => &AES_256_GCM,
            Self::ChaCha20Poly1305Sha256 => &CHACHA20_POLY1305,
        }
    }

    fn hkdf_alg(self) -> ring::hkdf::Algorithm {
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => HKDF_SHA256,
            Self::Aes256GcmSha384 => HKDF_SHA384,
        }
    }

    fn hmac_alg(self) -> hmac::Algorithm {
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => hmac::HMAC_SHA256,
            Self::Aes256GcmSha384 => hmac::HMAC_SHA384,
        }
    }

    fn digest_alg(self) -> &'static digest::Algorithm {
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => &digest::SHA256,
            Self::Aes256GcmSha384 => &digest::SHA384,
        }
    }
}

fn hkdf_extract(suite: Tls13Suite, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    // HKDF-Extract = HMAC(salt, ikm)
    let actual_salt = if salt.is_empty() {
        vec![0u8; suite.hash_len()]
    } else {
        salt.to_vec()
    };
    let key = hmac::Key::new(suite.hmac_alg(), &actual_salt);
    hmac::sign(&key, ikm).as_ref().to_vec()
}

fn hkdf_expand_label(
    suite: Tls13Suite,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out_len: usize,
) -> io::Result<Vec<u8>> {
    let mut info = Vec::with_capacity(2 + 1 + 6 + label.len() + 1 + context.len());
    info.extend_from_slice(&(out_len as u16).to_be_bytes());
    let full_label_len = 6 + label.len();
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);

    let prk = ring::hkdf::Prk::new_less_safe(suite.hkdf_alg(), secret);
    let slices = [info.as_slice()];
    let okm = prk
        .expand(&slices, DynamicLen(out_len))
        .map_err(|_| io::Error::other("TLS 1.3 HKDF expand failed"))?;
    let mut out = vec![0u8; out_len];
    okm.fill(&mut out)
        .map_err(|_| io::Error::other("TLS 1.3 HKDF fill failed"))?;
    Ok(out)
}

fn derive_secret(
    suite: Tls13Suite,
    secret: &[u8],
    label: &[u8],
    transcript_hash: &[u8],
) -> io::Result<Vec<u8>> {
    hkdf_expand_label(suite, secret, label, transcript_hash, suite.hash_len())
}

struct TrafficCipher {
    suite: Tls13Suite,
    secret: Vec<u8>,
    key: LessSafeKey,
    iv: [u8; 12],
    seq: u64,
}

impl TrafficCipher {
    fn from_secret(suite: Tls13Suite, secret: Vec<u8>) -> io::Result<Self> {
        let key_bytes = hkdf_expand_label(suite, &secret, b"key", &[], suite.key_len())?;
        let iv_bytes = hkdf_expand_label(suite, &secret, b"iv", &[], 12)?;
        let unbound = UnboundKey::new(suite.aead_alg(), &key_bytes)
            .map_err(|_| io::Error::other("invalid AEAD key length"))?;
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_bytes);
        Ok(Self {
            suite,
            secret,
            key: LessSafeKey::new(unbound),
            iv,
            seq: 0,
        })
    }

    fn rotate_key_update(&mut self) -> io::Result<()> {
        let new_secret = hkdf_expand_label(
            self.suite,
            &self.secret,
            b"traffic upd",
            &[],
            self.suite.hash_len(),
        )?;
        *self = Self::from_secret(self.suite, new_secret)?;
        Ok(())
    }

    fn next_nonce(&mut self) -> io::Result<Nonce> {
        if self.seq == u64::MAX {
            return Err(io::Error::other("TLS 1.3 sequence number overflow"));
        }
        let mut nonce = self.iv;
        let seq_bytes = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_bytes[i];
        }
        self.seq += 1;
        Ok(Nonce::assume_unique_for_key(nonce))
    }

    fn seal_record(&mut self, content_type: u8, plaintext: &[u8]) -> io::Result<Vec<u8>> {
        let inner_len = plaintext.len() + 1;
        let record_payload_len = inner_len + 16; // 16-byte AEAD tag
        let mut record = Vec::with_capacity(5 + record_payload_len);
        record.extend_from_slice(&[0x17, 0x03, 0x03]);
        record.extend_from_slice(&(record_payload_len as u16).to_be_bytes());
        record.extend_from_slice(plaintext);
        record.push(content_type);

        let aad_bytes = [
            0x17,
            0x03,
            0x03,
            (record_payload_len >> 8) as u8,
            record_payload_len as u8,
        ];
        let nonce = self.next_nonce()?;
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::from(&aad_bytes), &mut record[5..])
            .map_err(|_| io::Error::other("TLS 1.3 AEAD seal failed"))?;
        record.extend_from_slice(tag.as_ref());
        Ok(record)
    }

    fn open_record(
        &mut self,
        record_header: &[u8; 5],
        ciphertext_and_tag: &mut Vec<u8>,
    ) -> io::Result<u8> {
        let nonce = self.next_nonce()?;
        let plain = self
            .key
            .open_in_place(
                nonce,
                Aad::from(record_header),
                ciphertext_and_tag.as_mut_slice(),
            )
            .map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "TLS 1.3 AEAD decrypt failed")
            })?;
        let plain_len = plain.len();
        ciphertext_and_tag.truncate(plain_len);
        while ciphertext_and_tag.last() == Some(&0) {
            ciphertext_and_tag.pop();
        }
        let inner_type = ciphertext_and_tag.pop().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS 1.3 decrypted record missing inner ContentType",
            )
        })?;
        Ok(inner_type)
    }
}

/// Pure-`ring` TLS 1.3 REALITY client stream implementing `AsyncRead + AsyncWrite`.
///
/// Enforces:
/// - Output record payload size `<= 16384` bytes
/// - Post-handshake `NewSessionTicket` silent skip
/// - Post-handshake `KeyUpdate` automatic server traffic key rotation + seq reset
/// - `close_notify` clean EOF & graceful shutdown
pub struct RealityTls13Stream {
    inner: BoxedProxyStream,
    client_cipher: TrafficCipher,
    server_cipher: TrafficCipher,

    // Read state
    raw_buf: Vec<u8>,
    plain_buf: Vec<u8>,
    plain_offset: usize,
    post_hs_buf: Vec<u8>,
    peer_closed: bool,

    // Write state
    pending_write_record: Vec<u8>,
    pending_write_offset: usize,
    close_sent: bool,
}

impl RealityTls13Stream {
    fn from_handshaked(
        inner: BoxedProxyStream,
        client_cipher: TrafficCipher,
        server_cipher: TrafficCipher,
        trailing_raw: Vec<u8>,
    ) -> Self {
        Self {
            inner,
            client_cipher,
            server_cipher,
            raw_buf: trailing_raw,
            plain_buf: Vec::new(),
            plain_offset: 0,
            post_hs_buf: Vec::new(),
            peer_closed: false,
            pending_write_record: Vec::new(),
            pending_write_offset: 0,
            close_sent: false,
        }
    }

    fn handle_post_handshake_bytes(&mut self) -> io::Result<()> {
        while self.post_hs_buf.len() >= 4 {
            let msg_type = self.post_hs_buf[0];
            let msg_len = u32::from_be_bytes([
                0,
                self.post_hs_buf[1],
                self.post_hs_buf[2],
                self.post_hs_buf[3],
            ]) as usize;
            if msg_len > 65536 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "oversized post-handshake TLS message",
                ));
            }
            if self.post_hs_buf.len() < 4 + msg_len {
                break;
            }
            let body: Vec<u8> = self.post_hs_buf.drain(..4 + msg_len).collect();
            let payload = &body[4..];
            match msg_type {
                // NewSessionTicket (RFC 8446 Section 4.6.1): Xray/sing-box REALITY 服务端常发，客户端静默跳过
                0x04 => {
                    log::trace!("REALITY: skipped NewSessionTicket ({msg_len} bytes)");
                }
                // KeyUpdate (RFC 8446 Section 4.6.3): 轮换服务端读取密钥并重置 seq=0
                0x18 => {
                    if payload.len() != 1 || !matches!(payload[0], 0 | 1) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid TLS 1.3 KeyUpdate payload",
                        ));
                    }
                    self.server_cipher.rotate_key_update()?;
                    log::trace!("REALITY: processed KeyUpdate (req={})", payload[0]);
                }
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected post-handshake TLS message type {other:#x}"),
                    ));
                }
            }
        }
        Ok(())
    }

    fn try_consume_one_raw_record(&mut self) -> io::Result<bool> {
        if self.raw_buf.len() < 5 {
            return Ok(false);
        }
        let rec_type = self.raw_buf[0];
        let rec_len = u16::from_be_bytes([self.raw_buf[3], self.raw_buf[4]]) as usize;
        if rec_len > MAX_TLS_CIPHERTEXT_RECORD_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("TLS record length {rec_len} exceeds maximum"),
            ));
        }
        if self.raw_buf.len() < 5 + rec_len {
            return Ok(false);
        }

        let header: [u8; 5] = self.raw_buf[..5].try_into().unwrap();
        let mut payload: Vec<u8> = self.raw_buf.drain(..5 + rec_len).collect();
        payload.drain(..5);

        match rec_type {
            // ChangeCipherSpec compat record
            0x14 => return Ok(true),
            // Plaintext alert before close
            0x15 => {
                if payload.len() >= 2 && payload[1] == 0 {
                    self.peer_closed = true;
                    return Ok(true);
                }
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    format!("TLS plaintext alert: {:?}", payload),
                ));
            }
            0x17 => {}
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected TLS record type {other:#x} on active stream"),
                ));
            }
        }

        let inner_type = self.server_cipher.open_record(&header, &mut payload)?;
        match inner_type {
            0x17 => {
                // Application Data
                if !payload.is_empty() {
                    if self.plain_offset >= self.plain_buf.len() {
                        self.plain_buf.clear();
                        self.plain_offset = 0;
                    }
                    self.plain_buf.extend_from_slice(&payload);
                }
            }
            0x16 => {
                // Post-handshake Handshake message(s): NewSessionTicket / KeyUpdate
                self.post_hs_buf.extend_from_slice(&payload);
                self.handle_post_handshake_bytes()?;
            }
            0x15 => {
                // Encrypted Alert
                if payload.len() >= 2 && payload[1] == 0 {
                    self.peer_closed = true;
                } else {
                    let level = payload.first().copied().unwrap_or(0);
                    let desc = payload.get(1).copied().unwrap_or(0);
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        format!("TLS encrypted alert level={level} desc={desc}"),
                    ));
                }
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsupported TLS inner content type {other:#x}"),
                ));
            }
        }
        Ok(true)
    }

    fn flush_pending_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pending_write_offset < self.pending_write_record.len() {
            match Pin::new(&mut self.inner)
                .poll_write(cx, &self.pending_write_record[self.pending_write_offset..])
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero on TLS 1.3 underlying stream",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.pending_write_offset += n;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
        }
        self.pending_write_record.clear();
        self.pending_write_offset = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for RealityTls13Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if this.plain_offset < this.plain_buf.len() {
                let avail = &this.plain_buf[this.plain_offset..];
                let to_copy = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..to_copy]);
                this.plain_offset += to_copy;
                if this.plain_offset >= this.plain_buf.len() {
                    this.plain_buf.clear();
                    this.plain_offset = 0;
                }
                return Poll::Ready(Ok(()));
            }

            if this.peer_closed {
                return Poll::Ready(Ok(()));
            }

            match this.try_consume_one_raw_record() {
                Ok(true) => continue,
                Ok(false) => {}
                Err(e) => return Poll::Ready(Err(e)),
            }

            let mut tmp = [0u8; 8192];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        this.peer_closed = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.raw_buf.extend_from_slice(filled);
                }
            }
        }
    }
}

impl AsyncWrite for RealityTls13Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = &mut *self;
        match this.flush_pending_write(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }

        // 严格按 <= 16384 字节分片封装 TLS 1.3 记录
        let chunk_len = buf.len().min(MAX_TLS_PLAINTEXT_LEN);
        let record = this.client_cipher.seal_record(0x17, &buf[..chunk_len])?;
        this.pending_write_record = record;
        this.pending_write_offset = 0;

        // 立即尝试推进写入底层流；即使返回 Pending，此 chunk 已被接收进入 pending_write_record
        match this.flush_pending_write(cx) {
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending | Poll::Ready(Ok(())) => Poll::Ready(Ok(chunk_len)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match this.flush_pending_write(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match this.flush_pending_write(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        if !this.close_sent {
            let alert = this.client_cipher.seal_record(0x15, &[0x01, 0x00])?;
            this.pending_write_record = alert;
            this.pending_write_offset = 0;
            this.close_sent = true;
            match this.flush_pending_write(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// 构造发送 REALITY ClientHello（内含 AES-GCM 加密的 32B SessionId），返回 `(record_bytes, client_random)`。
fn build_reality_client_hello(
    sni: &str,
    client_x25519_pub: &[u8; 32],
    auth_key: &[u8; 32],
    short_id: &[u8],
    timestamp_sec: u32,
) -> io::Result<Vec<u8>> {
    let mut random = [0u8; 32];
    rand::fill(&mut random);

    // 1. 准备 Extensions
    let mut exts = Vec::new();
    // server_name (0x0000)
    if !sni.is_empty() {
        let name_bytes = sni.as_bytes();
        let entry_len = 1 + 2 + name_bytes.len();
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&((2 + entry_len) as u16).to_be_bytes());
        exts.extend_from_slice(&(entry_len as u16).to_be_bytes());
        exts.push(0x00);
        exts.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
        exts.extend_from_slice(name_bytes);
    }
    // supported_groups (0x000a): X25519(0x001d)
    exts.extend_from_slice(&0x000au16.to_be_bytes());
    exts.extend_from_slice(&4u16.to_be_bytes());
    exts.extend_from_slice(&2u16.to_be_bytes());
    exts.extend_from_slice(&0x001du16.to_be_bytes());

    // signature_algorithms (0x000d): Ed25519(0x0807), ECDSA-P256(0x0403), RSA-PSS(0x0804)
    exts.extend_from_slice(&0x000du16.to_be_bytes());
    exts.extend_from_slice(&8u16.to_be_bytes());
    exts.extend_from_slice(&6u16.to_be_bytes());
    exts.extend_from_slice(&0x0807u16.to_be_bytes());
    exts.extend_from_slice(&0x0403u16.to_be_bytes());
    exts.extend_from_slice(&0x0804u16.to_be_bytes());

    // supported_versions (0x002b): TLS 1.3 (0x0304)
    exts.extend_from_slice(&0x002bu16.to_be_bytes());
    exts.extend_from_slice(&3u16.to_be_bytes());
    exts.push(2);
    exts.extend_from_slice(&[0x03, 0x04]);

    // key_share (0x0033): X25519(0x001d), 32 bytes
    exts.extend_from_slice(&0x0033u16.to_be_bytes());
    exts.extend_from_slice(&(2 + 2 + 2 + 32u16).to_be_bytes());
    exts.extend_from_slice(&(2 + 2 + 32u16).to_be_bytes());
    exts.extend_from_slice(&0x001du16.to_be_bytes());
    exts.extend_from_slice(&32u16.to_be_bytes());
    exts.extend_from_slice(client_x25519_pub);

    // 2. 构建 Handshake 消息（先以 32 字节全 0 占位 SessionId）
    let mut hs_body = Vec::with_capacity(128 + exts.len());
    hs_body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    hs_body.extend_from_slice(&random);
    hs_body.push(32); // session_id_len = 32
    hs_body.extend_from_slice(&[0u8; 32]); // session_id placeholder at hs offset 35..67
    // cipher suites: AES_128_GCM_SHA256, AES_256_GCM_SHA384, CHACHA20_POLY1305_SHA256
    hs_body.extend_from_slice(&6u16.to_be_bytes());
    hs_body.extend_from_slice(&0x1301u16.to_be_bytes());
    hs_body.extend_from_slice(&0x1302u16.to_be_bytes());
    hs_body.extend_from_slice(&0x1303u16.to_be_bytes());
    // compression_methods: null
    hs_body.extend_from_slice(&[1, 0]);
    // extensions
    hs_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    hs_body.extend_from_slice(&exts);

    let mut hs_msg = Vec::with_capacity(4 + hs_body.len());
    hs_msg.push(0x01); // ClientHello
    hs_msg.extend_from_slice(&(hs_body.len() as u32).to_be_bytes()[1..]);
    hs_msg.extend_from_slice(&hs_body);

    // 3. REALITY Auth Payload -> encrypt into hs_msg[39..71]
    // Plaintext 16B: [1, 8, 1, 0] + timestamp(4B BE) + short_id(8B)
    let mut plaintext = [0u8; 16];
    plaintext[0] = 1;
    plaintext[1] = 8;
    plaintext[2] = 1;
    plaintext[4..8].copy_from_slice(&timestamp_sec.to_be_bytes());
    let copy_len = short_id.len().min(8);
    plaintext[8..8 + copy_len].copy_from_slice(&short_id[..copy_len]);

    let derived_auth_key = derive_auth_key(auth_key, &random[..20], b"REALITY")?;
    let encrypted_sid =
        encrypt_session_id(&plaintext, &derived_auth_key, &random[20..32], &hs_msg)?;
    hs_msg[39..71].copy_from_slice(&encrypted_sid);

    let mut record = Vec::with_capacity(5 + hs_msg.len());
    record.extend_from_slice(&[0x16, 0x03, 0x01]);
    record.extend_from_slice(&(hs_msg.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs_msg);
    Ok(record)
}

/// 在任意 `BoxedProxyStream` 上执行纯 `ring` REALITY TLS 1.3 客户端握手。
pub async fn connect_reality_handshake(
    mut stream: BoxedProxyStream,
    sni: &str,
    server_reality_pub: [u8; 32],
    short_id: &[u8],
) -> io::Result<BoxedProxyStream> {
    let mut client_priv = [0u8; 32];
    rand::fill(&mut client_priv);
    let client_pub = x25519_public_from_private(&client_priv);
    let auth_ecdh = perform_ecdh(&client_priv, &server_reality_pub)?;

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32;

    let ch_record = build_reality_client_hello(sni, &client_pub, &auth_ecdh, short_id, ts)?;
    let ch_random: [u8; 32] = ch_record[11..43].try_into().unwrap();
    let real_auth_key = derive_auth_key(&auth_ecdh, &ch_random[..20], b"REALITY")?;

    stream.write_all(&ch_record).await?;
    stream.flush().await?;

    // 1. 读取 ServerHello
    let mut raw_buf = Vec::with_capacity(8192);
    let sh_record = read_next_tls_record(&mut stream, &mut raw_buf).await?;
    let (suite_id, server_x25519_pub) = parse_server_hello(&sh_record)?;
    let suite = Tls13Suite::from_id(suite_id)?;

    // 2. TLS 1.3 Key Schedule
    let tls_shared = perform_ecdh(&client_priv, &server_x25519_pub)?;
    client_priv.fill(0);

    let zero_key = vec![0u8; suite.hash_len()];
    let early_secret = hkdf_extract(suite, &zero_key, &zero_key);

    let mut transcript = DigestContext::new(suite.digest_alg());
    let empty_hash = digest::digest(suite.digest_alg(), &[]);
    let derived_hs = derive_secret(suite, &early_secret, b"derived", empty_hash.as_ref())?;
    let hs_secret = hkdf_extract(suite, &derived_hs, &tls_shared);

    transcript.update(&ch_record[5..]);
    transcript.update(&sh_record[5..]);
    let ch_sh_hash = transcript.clone().finish();

    let client_hs_secret = derive_secret(suite, &hs_secret, b"c hs traffic", ch_sh_hash.as_ref())?;
    let server_hs_secret = derive_secret(suite, &hs_secret, b"s hs traffic", ch_sh_hash.as_ref())?;

    let mut client_hs_cipher = TrafficCipher::from_secret(suite, client_hs_secret.clone())?;
    let mut server_hs_cipher = TrafficCipher::from_secret(suite, server_hs_secret.clone())?;

    // 3. 接收并解密 Server Handshake Messages:
    // EncryptedExtensions -> Certificate -> CertificateVerify -> Finished
    let mut hs_stream_buf = Vec::new();
    let mut stage = 0u8; // 0: EE, 1: Cert, 2: CertVerify, 3: Finished, 4: Done
    let mut server_ed25519_pub: Option<[u8; 32]> = None;

    while stage < 4 {
        let rec = read_next_tls_record(&mut stream, &mut raw_buf).await?;
        match rec[0] {
            // ChangeCipherSpec compat record
            0x14 => continue,
            0x15 => {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "peer sent plaintext TLS alert during REALITY handshake",
                ));
            }
            0x17 => {
                let hdr: [u8; 5] = rec[..5].try_into().unwrap();
                let mut payload = rec[5..].to_vec();
                let inner_type = server_hs_cipher.open_record(&hdr, &mut payload)?;
                if inner_type != 0x16 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("expected handshake inner record, got {inner_type:#x}"),
                    ));
                }
                hs_stream_buf.extend_from_slice(&payload);
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected TLS record type {other:#x} during handshake"),
                ));
            }
        }

        while stage < 4 && hs_stream_buf.len() >= 4 {
            let msg_len =
                u32::from_be_bytes([0, hs_stream_buf[1], hs_stream_buf[2], hs_stream_buf[3]])
                    as usize;
            if msg_len > 65536 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "oversized TLS 1.3 handshake message",
                ));
            }
            if hs_stream_buf.len() < 4 + msg_len {
                break;
            }
            let msg: Vec<u8> = hs_stream_buf.drain(..4 + msg_len).collect();
            let msg_type = msg[0];
            let body = &msg[4..];

            match (stage, msg_type) {
                (0, 0x08) => {
                    // EncryptedExtensions
                    transcript.update(&msg);
                    stage = 1;
                }
                (1, 0x0b) => {
                    // Certificate (RFC 8446: context_len(1) + context + cert_list_len(3) + cert_data_len(3) + cert_der)
                    let cert_der = extract_first_cert_der(body)?;
                    let ed_pub = verify_certificate_hmac(cert_der, &real_auth_key)?;
                    server_ed25519_pub = Some(ed_pub);
                    transcript.update(&msg);
                    stage = 2;
                }
                (2, 0x0f) => {
                    // CertificateVerify
                    if body.len() < 4 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "truncated CertificateVerify",
                        ));
                    }
                    let sig_alg = u16::from_be_bytes([body[0], body[1]]);
                    if sig_alg != 0x0807 {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!(
                                "REALITY requires Ed25519 CertificateVerify (0x0807), got {sig_alg:#06x}"
                            ),
                        ));
                    }
                    let sig_len = u16::from_be_bytes([body[2], body[3]]) as usize;
                    if body.len() != 4 + sig_len {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid CertificateVerify signature length",
                        ));
                    }
                    let ed_pub = server_ed25519_pub.ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "missing server Ed25519 key")
                    })?;
                    let transcript_before = transcript.clone().finish();
                    let mut signed_content =
                        Vec::with_capacity(64 + 34 + transcript_before.as_ref().len());
                    signed_content.extend_from_slice(&[0x20u8; 64]);
                    signed_content.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
                    signed_content.extend_from_slice(transcript_before.as_ref());

                    UnparsedPublicKey::new(&ED25519, &ed_pub)
                        .verify(&signed_content, &body[4..])
                        .map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "REALITY CertificateVerify Ed25519 signature verification failed",
                            )
                        })?;
                    transcript.update(&msg);
                    stage = 3;
                }
                (3, 0x14) => {
                    // Finished
                    if body.len() != suite.hash_len() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid server Finished verify_data length",
                        ));
                    }
                    let finished_key = hkdf_expand_label(
                        suite,
                        &server_hs_secret,
                        b"finished",
                        &[],
                        suite.hash_len(),
                    )?;
                    let transcript_before = transcript.clone().finish();
                    let expected_vd = hmac::sign(
                        &hmac::Key::new(suite.hmac_alg(), &finished_key),
                        transcript_before.as_ref(),
                    );
                    if expected_vd.as_ref().ct_eq(body).unwrap_u8() == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "TLS 1.3 server Finished verify_data mismatch",
                        ));
                    }
                    transcript.update(&msg);
                    stage = 4;
                }
                (_, got) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected TLS 1.3 handshake message {got:#x} at stage {stage}"),
                    ));
                }
            }
        }
    }

    if !hs_stream_buf.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trailing unconsumed handshake bytes after server Finished",
        ));
    }

    // 4. 派生 Master Secret 与应用流量密钥，随后发送 Client CCS + Client Finished
    let server_finished_transcript = transcript.finish();
    let derived_master = derive_secret(suite, &hs_secret, b"derived", empty_hash.as_ref())?;
    let master_secret = hkdf_extract(suite, &derived_master, &zero_key);

    let client_app_secret = derive_secret(
        suite,
        &master_secret,
        b"c ap traffic",
        server_finished_transcript.as_ref(),
    )?;
    let server_app_secret = derive_secret(
        suite,
        &master_secret,
        b"s ap traffic",
        server_finished_transcript.as_ref(),
    )?;

    let client_finished_key =
        hkdf_expand_label(suite, &client_hs_secret, b"finished", &[], suite.hash_len())?;
    let client_vd = hmac::sign(
        &hmac::Key::new(suite.hmac_alg(), &client_finished_key),
        server_finished_transcript.as_ref(),
    );
    let mut client_fin_msg = Vec::with_capacity(4 + suite.hash_len());
    client_fin_msg.push(0x14);
    client_fin_msg.extend_from_slice(&(suite.hash_len() as u32).to_be_bytes()[1..]);
    client_fin_msg.extend_from_slice(client_vd.as_ref());

    let ccs = [0x14u8, 0x03, 0x03, 0x00, 0x01, 0x01];
    let fin_record = client_hs_cipher.seal_record(0x16, &client_fin_msg)?;
    let mut outgoing = Vec::with_capacity(ccs.len() + fin_record.len());
    outgoing.extend_from_slice(&ccs);
    outgoing.extend_from_slice(&fin_record);
    stream.write_all(&outgoing).await?;
    stream.flush().await?;

    let client_app_cipher = TrafficCipher::from_secret(suite, client_app_secret)?;
    let server_app_cipher = TrafficCipher::from_secret(suite, server_app_secret)?;

    Ok(Box::new(RealityTls13Stream::from_handshaked(
        stream,
        client_app_cipher,
        server_app_cipher,
        raw_buf,
    )))
}

async fn read_next_tls_record<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut Vec<u8>,
) -> io::Result<Vec<u8>> {
    loop {
        if buf.len() >= 5 {
            let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
            if rec_len > MAX_TLS_CIPHERTEXT_RECORD_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("TLS record length {rec_len} exceeds max"),
                ));
            }
            if buf.len() >= 5 + rec_len {
                return Ok(buf.drain(..5 + rec_len).collect());
            }
        }
        let mut tmp = [0u8; 4096];
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF waiting for TLS record",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn extract_first_cert_der(body: &[u8]) -> io::Result<&[u8]> {
    if body.len() < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated TLS 1.3 Certificate message",
        ));
    }
    let ctx_len = body[0] as usize;
    let list_pos = 1 + ctx_len;
    if body.len() < list_pos + 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated TLS 1.3 Certificate list",
        ));
    }
    let list_len =
        u32::from_be_bytes([0, body[list_pos], body[list_pos + 1], body[list_pos + 2]]) as usize;
    let first_pos = list_pos + 3;
    if list_len < 3 || body.len() < first_pos + 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty TLS 1.3 Certificate list",
        ));
    }
    let cert_len =
        u32::from_be_bytes([0, body[first_pos], body[first_pos + 1], body[first_pos + 2]]) as usize;
    let cert_start = first_pos + 3;
    let cert_end = cert_start + cert_len;
    if cert_end > body.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated X.509 Certificate entry",
        ));
    }
    Ok(&body[cert_start..cert_end])
}

#[cfg(test)]
mod tests {
    use super::*;
    use auth::decrypt_session_id;
    use cert_verify::build_test_reality_cert_der;
    use hello::{extract_client_key_shares, extract_client_random, extract_session_id_slice};
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    #[derive(Clone, Copy)]
    enum MockServerTamper {
        None,
        ForgedCertHmac,
        ForgedCertVerifySig,
        ForgedFinished,
        SendPostHandshakeTicketAndKeyUpdate,
    }

    async fn run_mock_reality_server(
        mut io: tokio::io::DuplexStream,
        server_x25519_priv: [u8; 32],
        ed_kp: Ed25519KeyPair,
        tamper: MockServerTamper,
    ) {
        let mut raw = Vec::new();
        let ch_rec = read_next_tls_record(&mut io, &mut raw).await.unwrap();
        let client_random = extract_client_random(&ch_rec).unwrap();
        let sid: [u8; 32] = extract_session_id_slice(&ch_rec)
            .unwrap()
            .try_into()
            .unwrap();
        let client_shares = extract_client_key_shares(&ch_rec).unwrap();
        let client_pub = client_shares.authentication_public_key().unwrap();

        let shared_auth = perform_ecdh(&server_x25519_priv, client_pub).unwrap();
        let auth_key = derive_auth_key(&shared_auth, &client_random[..20], b"REALITY").unwrap();
        let mut aad = ch_rec[5..].to_vec();
        aad[39..71].fill(0);
        let meta = decrypt_session_id(&sid, &auth_key, &client_random[20..32], &aad).unwrap();
        assert_eq!(&meta[..3], &[1, 8, 1]);

        let mut eph_priv = [0u8; 32];
        rand::fill(&mut eph_priv);
        let eph_pub = x25519_public_from_private(&eph_priv);

        // ServerHello (suite 0x1301)
        let mut sh_body = Vec::new();
        sh_body.extend_from_slice(&0x0303u16.to_be_bytes());
        sh_body.extend_from_slice(&[0x55u8; 32]);
        sh_body.push(0);
        sh_body.extend_from_slice(&0x1301u16.to_be_bytes());
        sh_body.push(0);
        let mut exts = Vec::new();
        exts.extend_from_slice(&43u16.to_be_bytes());
        exts.extend_from_slice(&2u16.to_be_bytes());
        exts.extend_from_slice(&[0x03, 0x04]);
        exts.extend_from_slice(&51u16.to_be_bytes());
        exts.extend_from_slice(&36u16.to_be_bytes());
        exts.extend_from_slice(&0x001du16.to_be_bytes());
        exts.extend_from_slice(&32u16.to_be_bytes());
        exts.extend_from_slice(&eph_pub);
        sh_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        sh_body.extend_from_slice(&exts);

        let mut sh_hs = vec![0x02];
        sh_hs.extend_from_slice(&(sh_body.len() as u32).to_be_bytes()[1..]);
        sh_hs.extend_from_slice(&sh_body);
        let mut sh_rec = vec![0x16, 0x03, 0x03];
        sh_rec.extend_from_slice(&(sh_hs.len() as u16).to_be_bytes());
        sh_rec.extend_from_slice(&sh_hs);
        io.write_all(&sh_rec).await.unwrap();

        let suite = Tls13Suite::Aes128GcmSha256;
        let tls_shared = perform_ecdh(&eph_priv, client_pub).unwrap();
        let zero_key = vec![0u8; 32];
        let early = hkdf_extract(suite, &zero_key, &zero_key);
        let empty_hash = digest::digest(suite.digest_alg(), &[]);
        let derived_hs = derive_secret(suite, &early, b"derived", empty_hash.as_ref()).unwrap();
        let hs_secret = hkdf_extract(suite, &derived_hs, &tls_shared);

        let mut tr = DigestContext::new(suite.digest_alg());
        tr.update(&ch_rec[5..]);
        tr.update(&sh_hs);
        let ch_sh_hash = tr.clone().finish();
        let cli_hs_sec =
            derive_secret(suite, &hs_secret, b"c hs traffic", ch_sh_hash.as_ref()).unwrap();
        let srv_hs_sec =
            derive_secret(suite, &hs_secret, b"s hs traffic", ch_sh_hash.as_ref()).unwrap();
        let mut cli_hs = TrafficCipher::from_secret(suite, cli_hs_sec.clone()).unwrap();
        let mut srv_hs = TrafficCipher::from_secret(suite, srv_hs_sec.clone()).unwrap();

        // 1. EncryptedExtensions (empty)
        let ee = vec![0x08, 0, 0, 2, 0, 0];
        tr.update(&ee);

        // 2. Certificate
        let ed_pub: [u8; 32] = ed_kp.public_key().as_ref().try_into().unwrap();
        let mut cert_sig: [u8; 64] =
            hmac::sign(&hmac::Key::new(hmac::HMAC_SHA512, &auth_key), &ed_pub)
                .as_ref()
                .try_into()
                .unwrap();
        if matches!(tamper, MockServerTamper::ForgedCertHmac) {
            cert_sig[0] ^= 0xff;
        }
        let cert_der = build_test_reality_cert_der(&ed_pub, &cert_sig);
        let mut cert_body = Vec::new();
        cert_body.push(0); // context len
        let entry_total = 3 + cert_der.len() + 2;
        cert_body.extend_from_slice(&(entry_total as u32).to_be_bytes()[1..]);
        cert_body.extend_from_slice(&(cert_der.len() as u32).to_be_bytes()[1..]);
        cert_body.extend_from_slice(&cert_der);
        cert_body.extend_from_slice(&0u16.to_be_bytes()); // cert extensions
        let mut cert_hs = vec![0x0b];
        cert_hs.extend_from_slice(&(cert_body.len() as u32).to_be_bytes()[1..]);
        cert_hs.extend_from_slice(&cert_body);
        tr.update(&cert_hs);

        // 3. CertificateVerify
        let cv_hash = tr.clone().finish();
        let mut to_sign = vec![0x20u8; 64];
        to_sign.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
        to_sign.extend_from_slice(cv_hash.as_ref());
        let mut sig_bytes = ed_kp.sign(&to_sign).as_ref().to_vec();
        if matches!(tamper, MockServerTamper::ForgedCertVerifySig) {
            sig_bytes[0] ^= 0xff;
        }
        let mut cv_body = Vec::new();
        cv_body.extend_from_slice(&0x0807u16.to_be_bytes());
        cv_body.extend_from_slice(&(sig_bytes.len() as u16).to_be_bytes());
        cv_body.extend_from_slice(&sig_bytes);
        let mut cv_hs = vec![0x0f];
        cv_hs.extend_from_slice(&(cv_body.len() as u32).to_be_bytes()[1..]);
        cv_hs.extend_from_slice(&cv_body);
        tr.update(&cv_hs);

        // 4. Finished
        let fin_hash = tr.clone().finish();
        let fin_key = hkdf_expand_label(suite, &srv_hs_sec, b"finished", &[], 32).unwrap();
        let mut vd = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, &fin_key),
            fin_hash.as_ref(),
        )
        .as_ref()
        .to_vec();
        if matches!(tamper, MockServerTamper::ForgedFinished) {
            vd[0] ^= 0xff;
        }
        let mut fin_hs = vec![0x14, 0, 0, 32];
        fin_hs.extend_from_slice(&vd);
        tr.update(&fin_hs);

        let mut combined_hs = Vec::new();
        combined_hs.extend_from_slice(&ee);
        combined_hs.extend_from_slice(&cert_hs);
        combined_hs.extend_from_slice(&cv_hs);
        combined_hs.extend_from_slice(&fin_hs);
        let enc_hs = srv_hs.seal_record(0x16, &combined_hs).unwrap();
        io.write_all(&enc_hs).await.unwrap();
        io.flush().await.unwrap();

        if !matches!(
            tamper,
            MockServerTamper::None | MockServerTamper::SendPostHandshakeTicketAndKeyUpdate
        ) {
            return;
        }

        // Wait client CCS + Finished
        let rec1 = read_next_tls_record(&mut io, &mut raw).await.unwrap();
        let fin_rec = if rec1[0] == 0x14 {
            read_next_tls_record(&mut io, &mut raw).await.unwrap()
        } else {
            rec1
        };
        let hdr: [u8; 5] = fin_rec[..5].try_into().unwrap();
        let mut pl = fin_rec[5..].to_vec();
        let inner = cli_hs.open_record(&hdr, &mut pl).unwrap();
        assert_eq!(inner, 0x16);

        let sf_hash = tr.finish();
        let derived_master =
            derive_secret(suite, &hs_secret, b"derived", empty_hash.as_ref()).unwrap();
        let master = hkdf_extract(suite, &derived_master, &zero_key);
        let c_app_sec = derive_secret(suite, &master, b"c ap traffic", sf_hash.as_ref()).unwrap();
        let s_app_sec = derive_secret(suite, &master, b"s ap traffic", sf_hash.as_ref()).unwrap();

        let mut c_app = TrafficCipher::from_secret(suite, c_app_sec).unwrap();
        let mut s_app = TrafficCipher::from_secret(suite, s_app_sec).unwrap();

        if matches!(
            tamper,
            MockServerTamper::SendPostHandshakeTicketAndKeyUpdate
        ) {
            // 1. 下发 NewSessionTicket (0x04)
            let ticket = vec![0x04, 0, 0, 6, 1, 2, 3, 4, 5, 6];
            io.write_all(&s_app.seal_record(0x16, &ticket).unwrap())
                .await
                .unwrap();
            // 2. 下发前应用数据
            io.write_all(&s_app.seal_record(0x17, b"before-ku|").unwrap())
                .await
                .unwrap();
            // 3. 下发 KeyUpdate (0x18, len=1, update_not_requested=0)
            let ku = vec![0x18, 0, 0, 1, 0];
            io.write_all(&s_app.seal_record(0x16, &ku).unwrap())
                .await
                .unwrap();
            // 4. 服务端同步轮换 s_app 密钥并重置 seq=0 发送后继数据
            s_app.rotate_key_update().unwrap();
            io.write_all(&s_app.seal_record(0x17, b"after-ku").unwrap())
                .await
                .unwrap();
            // 5. 发送加密 close_notify
            io.write_all(&s_app.seal_record(0x15, &[0x01, 0x00]).unwrap())
                .await
                .unwrap();
            io.flush().await.unwrap();
            return;
        }

        // Echo oversized >16384B message back + close_notify
        let mut echoed = Vec::new();
        while echoed.len() < 20_000 {
            let r = read_next_tls_record(&mut io, &mut raw).await.unwrap();
            if r[0] == 0x17 {
                let hdr: [u8; 5] = r[..5].try_into().unwrap();
                let mut pl = r[5..].to_vec();
                let inner = c_app.open_record(&hdr, &mut pl).unwrap();
                assert_eq!(inner, 0x17);
                assert!(pl.len() <= MAX_TLS_PLAINTEXT_LEN);
                echoed.extend_from_slice(&pl);
            }
        }
        io.write_all(&s_app.seal_record(0x17, &echoed[..16384]).unwrap())
            .await
            .unwrap();
        io.write_all(&s_app.seal_record(0x17, &echoed[16384..]).unwrap())
            .await
            .unwrap();
        io.write_all(&s_app.seal_record(0x15, &[0x01, 0x00]).unwrap())
            .await
            .unwrap();
        io.flush().await.unwrap();
    }

    #[tokio::test]
    async fn reality_rejects_forged_cert_sig_and_finished() {
        for tamper in [
            MockServerTamper::ForgedCertHmac,
            MockServerTamper::ForgedCertVerifySig,
            MockServerTamper::ForgedFinished,
        ] {
            let rng = SystemRandom::new();
            let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
            let ed_kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
            let mut srv_priv = [0u8; 32];
            rand::fill(&mut srv_priv);
            let srv_pub = x25519_public_from_private(&srv_priv);

            let (cli_io, srv_io) = tokio::io::duplex(32768);
            tokio::spawn(run_mock_reality_server(srv_io, srv_priv, ed_kp, tamper));

            let res =
                connect_reality_handshake(Box::new(cli_io), "www.apple.com", srv_pub, &[1, 2])
                    .await;
            assert!(res.is_err());
        }
    }

    #[tokio::test]
    async fn reality_handles_large_fragmented_writes_and_close_notify() {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let ed_kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let mut srv_priv = [0u8; 32];
        rand::fill(&mut srv_priv);
        let srv_pub = x25519_public_from_private(&srv_priv);

        let (cli_io, srv_io) = tokio::io::duplex(65536);
        tokio::spawn(run_mock_reality_server(
            srv_io,
            srv_priv,
            ed_kp,
            MockServerTamper::None,
        ));

        let mut tls =
            connect_reality_handshake(Box::new(cli_io), "www.apple.com", srv_pub, &[1, 2])
                .await
                .unwrap();
        let payload: Vec<u8> = (0..20_000).map(|i| (i % 251) as u8).collect();
        tls.write_all(&payload).await.unwrap();
        tls.flush().await.unwrap();

        let mut got = Vec::new();
        tls.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, payload);
    }

    #[tokio::test]
    async fn reality_skips_new_session_ticket_and_rotates_key_update_with_clean_eof() {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let ed_kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let mut srv_priv = [0u8; 32];
        rand::fill(&mut srv_priv);
        let srv_pub = x25519_public_from_private(&srv_priv);

        let (cli_io, srv_io) = tokio::io::duplex(32768);
        tokio::spawn(run_mock_reality_server(
            srv_io,
            srv_priv,
            ed_kp,
            MockServerTamper::SendPostHandshakeTicketAndKeyUpdate,
        ));

        let mut tls =
            connect_reality_handshake(Box::new(cli_io), "www.apple.com", srv_pub, &[1, 2])
                .await
                .unwrap();
        let mut got = Vec::new();
        tls.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"before-ku|after-ku");
    }
}
