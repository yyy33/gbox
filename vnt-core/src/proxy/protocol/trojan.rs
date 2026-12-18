// Ported and adapted from cfal/shoes (MIT License)
// Copyright (c) 2021-2023 Alex Lau <github@alau.ca>

use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::proxy::dialer::OutboundDialer;
use crate::proxy::transport::connect_transport;
use crate::proxy::{
    BoxFuture, BoxedProxyStream, BoxedProxyUdpSession, ProxyNodeConfig, ProxyUdpSession, TargetAddr,
};

const CRLF_BYTES: [u8; 2] = [0x0d, 0x0a];
const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;

fn sha224(input: &[u8]) -> [u8; 28] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut state: [u32; 8] = [
        0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, 0xffc00b31, 0x68581511, 0x64f98fa7,
        0xbefa4fa4,
    ];
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((input.len() + 9 + 63) & !63);
    padded.extend_from_slice(input);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            *word = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s = s.wrapping_add(v);
        }
    }
    let mut out = [0u8; 28];
    for (i, w) in state.iter().take(7).enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
    }
    out
}

pub fn create_password_hash(password: &str) -> [u8; 56] {
    let digest = sha224(password.as_bytes());
    let hex_bytes = hex::encode(digest).into_bytes();
    hex_bytes
        .try_into()
        .expect("SHA-224 hex is always 56 ASCII bytes")
}

pub async fn handshake_trojan_tcp(
    mut stream: BoxedProxyStream,
    password: &str,
    target: &TargetAddr,
) -> io::Result<BoxedProxyStream> {
    let hash = create_password_hash(password);
    let mut addr_bytes = Vec::with_capacity(64);
    target.encode_socks5(&mut addr_bytes)?;

    let mut header = Vec::with_capacity(hash.len() + 2 + 1 + addr_bytes.len() + 2);
    header.extend_from_slice(&hash);
    header.extend_from_slice(&CRLF_BYTES);
    header.push(CMD_CONNECT);
    header.extend_from_slice(&addr_bytes);
    header.extend_from_slice(&CRLF_BYTES);

    stream.write_all(&header).await?;
    stream.flush().await?;
    Ok(stream)
}

pub async fn connect_trojan_udp(
    node: &ProxyNodeConfig,
    password: String,
    dialer: &OutboundDialer,
) -> io::Result<BoxedProxyUdpSession> {
    let stream = connect_transport(node, dialer).await?;
    Ok(Box::new(TrojanUdpSession {
        stream,
        password_hash: create_password_hash(&password),
        header_sent: false,
    }))
}

struct TrojanUdpSession {
    stream: BoxedProxyStream,
    password_hash: [u8; 56],
    header_sent: bool,
}

impl ProxyUdpSession for TrojanUdpSession {
    fn send_to<'a>(
        &'a mut self,
        data: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            if data.len() > u16::MAX as usize {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Trojan UDP payload exceeds 65535 bytes",
                ));
            }
            let mut addr_bytes = Vec::with_capacity(64);
            target.encode_socks5(&mut addr_bytes)?;

            let mut out = Vec::with_capacity(128 + data.len());
            if !self.header_sent {
                out.extend_from_slice(&self.password_hash);
                out.extend_from_slice(&CRLF_BYTES);
                out.push(CMD_UDP_ASSOCIATE);
                out.extend_from_slice(&addr_bytes);
                out.extend_from_slice(&CRLF_BYTES);
                self.header_sent = true;
            }
            out.extend_from_slice(&addr_bytes);
            out.extend_from_slice(&(data.len() as u16).to_be_bytes());
            out.extend_from_slice(&CRLF_BYTES);
            out.extend_from_slice(data);

            self.stream.write_all(&out).await?;
            self.stream.flush().await
        })
    }

    fn recv_from<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let addr = TargetAddr::read_socks5(&mut self.stream).await?;
            let mut hdr = [0u8; 4]; // len(2) + CRLF(2)
            self.stream.read_exact(&mut hdr).await?;
            if hdr[2..4] != CRLF_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid Trojan UDP frame CRLF",
                ));
            }
            let len = u16::from_be_bytes([hdr[0], hdr[1]]) as usize;
            let mut tmp = vec![0u8; len];
            self.stream.read_exact(&mut tmp).await?;
            let copy_len = len.min(buf.len());
            buf[..copy_len].copy_from_slice(&tmp[..copy_len]);
            Ok((copy_len, addr))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

    #[tokio::test]
    async fn client_emits_sha224_hash_connect_address_and_crlf() {
        let target = TargetAddr::Domain("example.com".to_string(), 443);
        let (cli, mut srv) = tokio::io::duplex(1024);
        let stream = handshake_trojan_tcp(Box::new(cli), "password", &target)
            .await
            .unwrap();
        drop(stream);

        let mut expected =
            b"d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01\r\n\x01".to_vec();
        target.encode_socks5(&mut expected).unwrap();
        expected.extend_from_slice(b"\r\n");

        let mut got = Vec::new();
        srv.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, expected);
    }

    #[tokio::test]
    async fn trojan_udp_over_tcp_roundtrip() {
        let (cli, mut srv) = tokio::io::duplex(4096);
        let target = TargetAddr::Ip(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(8, 8, 8, 8),
            53,
        )));

        let mut session = TrojanUdpSession {
            stream: Box::new(cli),
            password_hash: create_password_hash("password"),
            header_sent: false,
        };

        let srv_task = tokio::spawn(async move {
            let mut head = [0u8; 59];
            srv.read_exact(&mut head).await.unwrap();
            assert_eq!(head[58], CMD_UDP_ASSOCIATE);
            let _init_addr = TargetAddr::read_socks5(&mut srv).await.unwrap();
            let mut crlf = [0u8; 2];
            srv.read_exact(&mut crlf).await.unwrap();
            assert_eq!(crlf, CRLF_BYTES);

            let pkt_addr = TargetAddr::read_socks5(&mut srv).await.unwrap();
            let mut hdr = [0u8; 4];
            srv.read_exact(&mut hdr).await.unwrap();
            let len = u16::from_be_bytes([hdr[0], hdr[1]]) as usize;
            let mut payload = vec![0u8; len];
            srv.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"dns-q");

            // Reply back with same Trojan UDP framing
            let mut reply = Vec::new();
            pkt_addr.encode_socks5(&mut reply).unwrap();
            reply.extend_from_slice(&(b"dns-a".len() as u16).to_be_bytes());
            reply.extend_from_slice(&CRLF_BYTES);
            reply.extend_from_slice(b"dns-a");
            srv.write_all(&reply).await.unwrap();
        });

        session.send_to(b"dns-q", &target).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, from) = session.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"dns-a");
        assert_eq!(from, target);
        srv_task.await.unwrap();
    }
}
