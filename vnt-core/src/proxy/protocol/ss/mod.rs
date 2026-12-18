pub mod aead_util;
pub mod blake3_key;
pub mod default_key;
pub mod salt_checker;
pub mod shadowsocks_cipher;
pub mod shadowsocks_key;
pub mod shadowsocks_stream;
pub mod shadowsocks_stream_type;

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit, generic_array::GenericArray};
use aes::{Aes128, Aes256};
use base64::Engine;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey};
use tokio::io::AsyncWriteExt;
use tokio::net::UdpSocket;

use self::blake3_key::Blake3Key;
use self::default_key::DefaultKey;
use self::shadowsocks_cipher::ShadowsocksCipher;
use self::shadowsocks_key::ShadowsocksKey;
use self::shadowsocks_stream::ShadowsocksStream;
use self::shadowsocks_stream_type::ShadowsocksStreamType;
use crate::proxy::dialer::OutboundDialer;
use crate::proxy::{
    BoxFuture, BoxedProxyStream, BoxedProxyUdpSession, ProxyUdpSession, TargetAddr,
};

enum SsParsedMethod {
    Legacy(ShadowsocksCipher),
    Aead2022 {
        cipher: ShadowsocksCipher,
        key_bytes: Vec<u8>,
        identity_keys: Vec<Box<[u8]>>,
    },
}

fn parse_ss_method(method: &str, password: &str) -> io::Result<SsParsedMethod> {
    let lower = method.trim().to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("2022-blake3-") {
        let cipher = ShadowsocksCipher::try_from(rest)?;
        let expected_len = cipher.key_len();
        // 2022 PSK 支持冒号分隔的多段 iPSK:uPSK
        let mut parts: Vec<Vec<u8>> = Vec::new();
        for seg in password.split(':') {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(seg.trim())
                .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(seg.trim()))
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Shadowsocks 2022 password must be base64 PSK",
                    )
                })?;
            if decoded.len() != expected_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "Shadowsocks 2022 PSK length {} != expected {}",
                        decoded.len(),
                        expected_len
                    ),
                ));
            }
            parts.push(decoded);
        }
        let user_key = parts.pop().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "empty Shadowsocks 2022 key")
        })?;
        let identity_keys = parts.into_iter().map(|v| v.into_boxed_slice()).collect();
        return Ok(SsParsedMethod::Aead2022 {
            cipher,
            key_bytes: user_key,
            identity_keys,
        });
    }

    let cipher = ShadowsocksCipher::try_from(lower.as_str())?;
    Ok(SsParsedMethod::Legacy(cipher))
}

pub async fn handshake_ss_tcp(
    stream: BoxedProxyStream,
    cipher_name: &str,
    password: &str,
    target: &TargetAddr,
) -> io::Result<BoxedProxyStream> {
    let parsed = parse_ss_method(cipher_name, password)?;
    let mut ss_stream = match parsed {
        SsParsedMethod::Legacy(cipher) => {
            let key: Arc<Box<dyn ShadowsocksKey>> =
                Arc::new(Box::new(DefaultKey::new(password, cipher.key_len())));
            ShadowsocksStream::new(
                stream,
                ShadowsocksStreamType::Aead,
                cipher.algorithm(),
                cipher.salt_len(),
                key,
                None,
            )
        }
        SsParsedMethod::Aead2022 {
            cipher,
            key_bytes,
            identity_keys,
        } => {
            let b3 = Blake3Key::new(key_bytes.into_boxed_slice(), cipher.key_len())
                .with_identity_keys(identity_keys);
            let key: Arc<Box<dyn ShadowsocksKey>> = Arc::new(Box::new(b3));
            ShadowsocksStream::new(
                stream,
                ShadowsocksStreamType::AEAD2022Client,
                cipher.algorithm(),
                cipher.salt_len(),
                key,
                None,
            )
        }
    };

    let mut addr_buf = Vec::with_capacity(64);
    target.encode_socks5(&mut addr_buf)?;
    if cipher_name
        .trim()
        .to_ascii_lowercase()
        .starts_with("2022-blake3-")
    {
        // AEAD-2022 TCP 变长头部结尾带 2B padding_len (此处填充长度为 0)
        addr_buf.extend_from_slice(&0u16.to_be_bytes());
    }
    ss_stream.write_all(&addr_buf).await?;
    Ok(Box::new(ss_stream))
}

pub async fn connect_ss_udp(
    dialer: &OutboundDialer,
    server: &str,
    port: u16,
    cipher_name: &str,
    password: &str,
) -> io::Result<BoxedProxyUdpSession> {
    let addrs = dialer.resolve_host(server, port).await?;
    let server_addr = addrs[0];
    let socket = dialer.bind_udp_for(server_addr).await?;
    socket.connect(server_addr).await?;

    let parsed = parse_ss_method(cipher_name, password)?;
    match parsed {
        SsParsedMethod::Legacy(cipher) => {
            let key = DefaultKey::new(password, cipher.key_len());
            Ok(Box::new(SsLegacyUdpSession {
                socket,
                server_addr,
                cipher,
                key,
            }))
        }
        SsParsedMethod::Aead2022 {
            cipher, key_bytes, ..
        } => {
            let session_id: u64 = rand::random();
            Ok(Box::new(Ss2022UdpSession {
                socket,
                server_addr,
                cipher,
                psk: key_bytes,
                session_id,
                packet_id: AtomicU64::new(0),
            }))
        }
    }
}

struct SsLegacyUdpSession {
    socket: UdpSocket,
    #[allow(dead_code)]
    server_addr: SocketAddr,
    cipher: ShadowsocksCipher,
    key: DefaultKey,
}

impl ProxyUdpSession for SsLegacyUdpSession {
    fn send_to<'a>(
        &'a mut self,
        data: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let salt_len = self.cipher.salt_len();
            let mut salt = vec![0u8; salt_len];
            rand::fill(salt.as_mut_slice());
            let subkey = self.key.create_session_key(&salt);
            let unbound = UnboundKey::new(self.cipher.algorithm(), &subkey)
                .map_err(|_| io::Error::other("invalid SS UDP subkey"))?;
            let aead_key = LessSafeKey::new(unbound);

            let mut payload = Vec::with_capacity(64 + data.len() + 16);
            target.encode_socks5(&mut payload)?;
            payload.extend_from_slice(data);

            let nonce = Nonce::assume_unique_for_key([0u8; 12]);
            aead_key
                .seal_in_place_append_tag(nonce, Aad::empty(), &mut payload)
                .map_err(|_| io::Error::other("SS UDP encrypt failed"))?;

            let mut pkt = Vec::with_capacity(salt_len + payload.len());
            pkt.extend_from_slice(&salt);
            pkt.extend_from_slice(&payload);
            self.socket.send(&pkt).await?;
            Ok(())
        })
    }

    fn recv_from<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let mut raw = vec![0u8; 65535];
            let n = self.socket.recv(&mut raw).await?;
            let salt_len = self.cipher.salt_len();
            if n < salt_len + 16 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated SS UDP packet",
                ));
            }
            let (salt, ct) = raw[..n].split_at(salt_len);
            let subkey = self.key.create_session_key(salt);
            let unbound = UnboundKey::new(self.cipher.algorithm(), &subkey)
                .map_err(|_| io::Error::other("invalid SS UDP subkey"))?;
            let aead_key = LessSafeKey::new(unbound);
            let mut work = ct.to_vec();
            let plain = aead_key
                .open_in_place(
                    Nonce::assume_unique_for_key([0u8; 12]),
                    Aad::empty(),
                    &mut work,
                )
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SS UDP decrypt failed"))?;

            let (addr, hdr_len) = TargetAddr::decode_socks5(plain)?;
            let body = &plain[hdr_len..];
            let copy_len = body.len().min(buf.len());
            buf[..copy_len].copy_from_slice(&body[..copy_len]);
            Ok((copy_len, addr))
        })
    }
}

struct Ss2022UdpSession {
    socket: UdpSocket,
    #[allow(dead_code)]
    server_addr: SocketAddr,
    cipher: ShadowsocksCipher,
    psk: Vec<u8>,
    session_id: u64,
    packet_id: AtomicU64,
}

fn aes_ecb_encrypt_block(psk: &[u8], block: &mut [u8; 16]) -> io::Result<()> {
    let ga = GenericArray::from_mut_slice(block);
    match psk.len() {
        16 => {
            Aes128::new_from_slice(psk)
                .map_err(|_| io::Error::other("bad AES-128 key"))?
                .encrypt_block(ga);
        }
        32 => {
            Aes256::new_from_slice(psk)
                .map_err(|_| io::Error::other("bad AES-256 key"))?
                .encrypt_block(ga);
        }
        _ => return Err(io::Error::other("unsupported SS-2022 key size")),
    }
    Ok(())
}

fn aes_ecb_decrypt_block(psk: &[u8], block: &mut [u8; 16]) -> io::Result<()> {
    let ga = GenericArray::from_mut_slice(block);
    match psk.len() {
        16 => {
            Aes128::new_from_slice(psk)
                .map_err(|_| io::Error::other("bad AES-128 key"))?
                .decrypt_block(ga);
        }
        32 => {
            Aes256::new_from_slice(psk)
                .map_err(|_| io::Error::other("bad AES-256 key"))?
                .decrypt_block(ga);
        }
        _ => return Err(io::Error::other("unsupported SS-2022 key size")),
    }
    Ok(())
}

impl Ss2022UdpSession {
    fn derive_subkey(&self, session_id_be: &[u8; 8]) -> Vec<u8> {
        let mut mat = Vec::with_capacity(self.psk.len() + 8);
        mat.extend_from_slice(&self.psk);
        mat.extend_from_slice(session_id_be);
        let mut hasher = blake3::Hasher::new_derive_key("shadowsocks 2022 session subkey");
        hasher.update(&mat);
        let mut out = vec![0u8; self.cipher.key_len()];
        hasher.finalize_xof().fill(&mut out);
        out
    }
}

impl ProxyUdpSession for Ss2022UdpSession {
    fn send_to<'a>(
        &'a mut self,
        data: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let pid = self.packet_id.fetch_add(1, Ordering::Relaxed);
            let sid_bytes = self.session_id.to_be_bytes();
            let pid_bytes = pid.to_be_bytes();

            let mut sep_header = [0u8; 16];
            sep_header[..8].copy_from_slice(&sid_bytes);
            sep_header[8..].copy_from_slice(&pid_bytes);

            let subkey = self.derive_subkey(&sid_bytes);
            let nonce_bytes: [u8; 12] = sep_header[4..16].try_into().unwrap();
            let aead_key = LessSafeKey::new(
                UnboundKey::new(self.cipher.algorithm(), &subkey)
                    .map_err(|_| io::Error::other("bad SS-2022 UDP subkey"))?,
            );

            aes_ecb_encrypt_block(&self.psk, &mut sep_header)?;

            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let mut body = Vec::with_capacity(32 + data.len() + 16);
            body.push(0x00); // Client header type
            body.extend_from_slice(&ts.to_be_bytes());
            body.extend_from_slice(&0u16.to_be_bytes()); // padding_len = 0
            target.encode_socks5(&mut body)?;
            body.extend_from_slice(data);

            aead_key
                .seal_in_place_append_tag(
                    Nonce::assume_unique_for_key(nonce_bytes),
                    Aad::empty(),
                    &mut body,
                )
                .map_err(|_| io::Error::other("SS-2022 UDP seal failed"))?;

            let mut pkt = Vec::with_capacity(16 + body.len());
            pkt.extend_from_slice(&sep_header);
            pkt.extend_from_slice(&body);
            self.socket.send(&pkt).await?;
            Ok(())
        })
    }

    fn recv_from<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let mut raw = vec![0u8; 65535];
            let n = self.socket.recv(&mut raw).await?;
            if n < 16 + 1 + 8 + 8 + 2 + 16 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated SS-2022 UDP packet",
                ));
            }
            let mut sep_header: [u8; 16] = raw[..16].try_into().unwrap();
            aes_ecb_decrypt_block(&self.psk, &mut sep_header)?;
            let sid_bytes: [u8; 8] = sep_header[..8].try_into().unwrap();
            let nonce_bytes: [u8; 12] = sep_header[4..16].try_into().unwrap();

            let subkey = self.derive_subkey(&sid_bytes);
            let aead_key = LessSafeKey::new(
                UnboundKey::new(self.cipher.algorithm(), &subkey)
                    .map_err(|_| io::Error::other("bad SS-2022 UDP subkey"))?,
            );

            let mut body = raw[16..n].to_vec();
            let plain = aead_key
                .open_in_place(
                    Nonce::assume_unique_for_key(nonce_bytes),
                    Aad::empty(),
                    &mut body,
                )
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "SS-2022 UDP decrypt failed")
                })?;

            // Server header: type(1=1) + timestamp(8) + client_session_id(8) + padding_len(2) + pad + addr + payload
            if plain.len() < 19 || plain[0] != 1 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid SS-2022 server UDP header",
                ));
            }
            let pad_len = u16::from_be_bytes([plain[17], plain[18]]) as usize;
            let addr_start = 19 + pad_len;
            if addr_start >= plain.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid SS-2022 UDP padding",
                ));
            }
            let (addr, hdr_len) = TargetAddr::decode_socks5(&plain[addr_start..])?;
            let data = &plain[addr_start + hdr_len..];
            let copy_len = data.len().min(buf.len());
            buf[..copy_len].copy_from_slice(&data[..copy_len]);
            Ok((copy_len, addr))
        })
    }
}
