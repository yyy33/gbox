// Ported and adapted from cfal/shoes (MIT License)
// Copyright (c) 2021-2023 Alex Lau <github@alau.ca>

use std::io;

use sha2::{Digest, Sha224};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::proxy::dialer::OutboundDialer;
use crate::proxy::transport::connect_transport;
use crate::proxy::{
    BoxFuture, BoxedProxyStream, BoxedProxyUdpSession, ProxyNodeConfig, ProxyUdpSession, TargetAddr,
};

const CRLF_BYTES: [u8; 2] = [0x0d, 0x0a];
const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;

pub fn create_password_hash(password: &str) -> [u8; 56] {
    let digest = Sha224::digest(password.as_bytes());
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
