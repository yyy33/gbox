// Ported and adapted from cfal/shoes (MIT License)
// Copyright (c) 2021-2023 Alex Lau <github@alau.ca>

pub mod salamander;
pub mod udp_fragments;

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

struct AbortOnDropHandle<T>(tokio::task::JoinHandle<T>);
impl<T> Drop for AbortOnDropHandle<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

use self::salamander::Salamander;
use self::udp_fragments::{MAX_UDP_PAYLOAD, UdpFragments};
use crate::proxy::dialer::OutboundDialer;
use crate::proxy::transport::tls::build_rustls_client_config;
use crate::proxy::{
    BoxFuture, BoxedProxyStream, BoxedProxyUdpSession, ProxyNodeConfig, ProxyUdpSession, TargetAddr,
};

const SETUP_TIMEOUT: Duration = Duration::from_secs(10);

struct Fragment<'a> {
    session: u32,
    packet: u16,
    index: u8,
    count: u8,
    location: Option<TargetAddr>,
    payload: &'a [u8],
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn padding(min: usize, max: usize) -> String {
    let mut b = [0u8; 2];
    rand::fill(&mut b);
    let span = max.saturating_sub(min).max(1);
    let len = min + (u16::from_be_bytes(b) as usize % (span + 1));
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        let r: u8 = rand::random();
        out.push(b'a' + (r % 26));
    }
    String::from_utf8(out).unwrap()
}

fn put_varint(out: &mut BytesMut, value: usize) -> io::Result<()> {
    let v = value as u64;
    if v < 64 {
        out.put_u8(v as u8);
    } else if v < 16384 {
        out.put_u16((v as u16) | 0x4000);
    } else if v < (1 << 30) {
        out.put_u32((v as u32) | 0x8000_0000);
    } else if v < (1 << 62) {
        out.put_u64(v | 0xc000_0000_0000_0000);
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "varint overflow",
        ));
    }
    Ok(())
}

fn take_varint(input: &mut &[u8]) -> io::Result<usize> {
    if input.is_empty() {
        return Err(invalid("truncated HY2 varint"));
    }
    let first = input[0];
    let size = 1usize << (first >> 6);
    if input.len() < size {
        return Err(invalid("truncated HY2 varint"));
    }
    let mut v = (first & 0x3f) as u64;
    for &b in &input[1..size] {
        v = (v << 8) | (b as u64);
    }
    input.advance(size);
    usize::try_from(v).map_err(|_| invalid("HY2 length overflow"))
}

async fn read_varint(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<usize> {
    let mut bytes = [0; 8];
    stream.read_exact(&mut bytes[..1]).await?;
    let size = 1 << (bytes[0] >> 6);
    stream.read_exact(&mut bytes[1..size]).await?;
    take_varint(&mut &bytes[..size])
}

fn auth_request(password: &str) -> io::Result<http::Request<()>> {
    let mut auth = http::HeaderValue::from_bytes(password.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid HY2 auth header"))?;
    auth.set_sensitive(true);
    http::Request::builder()
        .method("POST")
        .uri("https://hysteria/auth")
        .header("Hysteria-Auth", auth)
        .header("Hysteria-CC-RX", "0")
        .header("Hysteria-Padding", padding(256, 2047))
        .body(())
        .map_err(io::Error::other)
}

fn auth_response(response: &http::Response<()>) -> io::Result<bool> {
    if response.status().as_u16() != 233 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("HY2 authentication status {}", response.status()),
        ));
    }
    if let Some(rate) = response.headers().get("Hysteria-CC-RX") {
        let rate = rate.to_str().map_err(io::Error::other)?;
        if rate != "auto" {
            rate.parse::<u64>().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid HY2 receive rate")
            })?;
        }
    }
    Ok(matches!(
        response
            .headers()
            .get("Hysteria-UDP")
            .and_then(|v| v.to_str().ok()),
        Some("1" | "t" | "T" | "TRUE" | "true" | "True")
    ))
}

async fn authenticate(
    connection: &quinn::Connection,
    password: &str,
) -> io::Result<(bool, AbortOnDropHandle<()>)> {
    let (mut driver, mut sender) = h3::client::builder()
        .max_field_section_size(16 * 1024)
        .build::<_, _, Bytes>(h3_quinn::Connection::new(connection.clone()))
        .await
        .map_err(io::Error::other)?;
    let hold = sender.clone();
    let task = AbortOnDropHandle(tokio::spawn(async move {
        let _hold = hold;
        let _ = driver.wait_idle().await;
    }));
    let mut request = sender
        .send_request(auth_request(password)?)
        .await
        .map_err(io::Error::other)?;
    request.finish().await.map_err(io::Error::other)?;
    let response = request.recv_response().await.map_err(io::Error::other)?;
    let enabled = auth_response(&response)?;
    request.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
    Ok((enabled, task))
}

fn authority(target: &TargetAddr) -> io::Result<String> {
    let address = target.to_string();
    if address.len() > 2048 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "HY2 address too long",
        ));
    }
    Ok(address)
}

fn encode_tcp_request(target: &TargetAddr) -> io::Result<Bytes> {
    let address = authority(target)?;
    let pad = padding(64, 512);
    let mut bytes = BytesMut::new();
    put_varint(&mut bytes, 0x401)?;
    put_varint(&mut bytes, address.len())?;
    bytes.extend_from_slice(address.as_bytes());
    put_varint(&mut bytes, pad.len())?;
    bytes.extend_from_slice(pad.as_bytes());
    Ok(bytes.freeze())
}

async fn read_tcp_response(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<()> {
    let status = stream.read_u8().await?;
    let length = read_varint(stream).await?;
    if length > 2048 {
        return Err(invalid("HY2 response message too long"));
    }
    let mut message = vec![0; length];
    stream.read_exact(&mut message).await?;
    let length = read_varint(stream).await?;
    if length > 4096 {
        return Err(invalid("HY2 response padding too long"));
    }
    let mut pad = vec![0; length];
    stream.read_exact(&mut pad).await?;
    if status != 0 {
        return Err(io::Error::other(format!(
            "HY2 target refused: {}",
            String::from_utf8_lossy(&message)
        )));
    }
    Ok(())
}

async fn establish_hy2_session(
    node: &ProxyNodeConfig,
    password: &str,
    obfs_password: Option<&str>,
    dialer: &OutboundDialer,
) -> io::Result<(
    quinn::Endpoint,
    quinn::Connection,
    bool,
    AbortOnDropHandle<()>,
)> {
    let addrs = dialer.resolve_host(&node.server, node.port).await?;
    let target_addr = addrs[0];
    let udp_sock = dialer.bind_udp_for(target_addr).await?;
    let std_sock = udp_sock.into_std()?;

    let alpn = if node.transport.alpn.is_empty() {
        vec!["h3".to_string()]
    } else {
        node.transport.alpn.clone()
    };
    let rustls_cfg = build_rustls_client_config(
        &alpn,
        node.transport.skip_cert_verify,
        node.transport.cert_pin_sha256,
    )?;
    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(rustls_cfg)
        .map_err(|e| io::Error::other(format!("HY2 crypto error: {e}")))?;
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    let mut transport_cfg = quinn::TransportConfig::default();
    transport_cfg.keep_alive_interval(Some(Duration::from_secs(10)));
    transport_cfg.datagram_receive_buffer_size(Some(1024 * 1024));
    transport_cfg.datagram_send_buffer_size(1024 * 1024);
    client_cfg.transport_config(Arc::new(transport_cfg));

    let runtime =
        quinn::default_runtime().ok_or_else(|| io::Error::other("no async runtime for quinn"))?;
    let mut async_sock = runtime.wrap_udp_socket(std_sock)?;
    if let Some(obfs_pw) = obfs_password.filter(|s| !s.is_empty()) {
        async_sock = Salamander::wrap(async_sock, obfs_pw.to_string());
    }
    let mut ep_cfg = quinn::EndpointConfig::default();
    let _ = ep_cfg.max_udp_payload_size(1350);
    let mut endpoint =
        quinn::Endpoint::new_with_abstract_socket(ep_cfg, None, async_sock, runtime)?;
    endpoint.set_default_client_config(client_cfg);

    let sni = node
        .transport
        .sni
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&node.server);
    let conn = tokio::time::timeout(
        SETUP_TIMEOUT,
        endpoint
            .connect(target_addr, sni)
            .map_err(|e| io::Error::other(format!("HY2 connect error: {e}")))?,
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HY2 QUIC handshake timeout"))?
    .map_err(|e| io::Error::other(format!("HY2 QUIC handshake failed: {e}")))?;

    let (udp_enabled, driver_task) =
        tokio::time::timeout(SETUP_TIMEOUT, authenticate(&conn, password))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HY2 auth timeout"))??;

    Ok((endpoint, conn, udp_enabled, driver_task))
}

type ResponseFuture = Pin<Box<dyn Future<Output = io::Result<quinn::RecvStream>> + Send + Sync>>;

struct Hy2TcpStream {
    send: quinn::SendStream,
    recv: Option<quinn::RecvStream>,
    response: Option<ResponseFuture>,
    _endpoint: quinn::Endpoint,
    _conn: quinn::Connection,
    _driver: AbortOnDropHandle<()>,
}

impl AsyncRead for Hy2TcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Some(response) = &mut self.response {
            let result = ready!(response.as_mut().poll(cx));
            self.response = None;
            self.recv = Some(result?);
        }
        match &mut self.recv {
            Some(recv) => Pin::new(recv).poll_read(cx, buf),
            None => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "HY2 response failed",
            ))),
        }
    }
}

impl AsyncWrite for Hy2TcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(Into::into)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

pub async fn connect_hy2_tcp(
    node: &ProxyNodeConfig,
    password: &str,
    obfs_password: Option<&str>,
    target: &TargetAddr,
    dialer: &OutboundDialer,
) -> io::Result<BoxedProxyStream> {
    let (endpoint, conn, _udp_enabled, driver) =
        establish_hy2_session(node, password, obfs_password, dialer).await?;
    let header = encode_tcp_request(target)?;
    let (mut send, mut recv) = tokio::time::timeout(SETUP_TIMEOUT, conn.open_bi())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HY2 open_bi timeout"))?
        .map_err(io::Error::other)?;
    tokio::time::timeout(SETUP_TIMEOUT, send.write_all(&header))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HY2 write header timeout"))?
        .map_err(io::Error::other)?;
    let response: ResponseFuture = Box::pin(async move {
        tokio::time::timeout(SETUP_TIMEOUT, read_tcp_response(&mut recv))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HY2 response timeout"))??;
        Ok(recv)
    });
    Ok(Box::new(Hy2TcpStream {
        send,
        recv: None,
        response: Some(response),
        _endpoint: endpoint,
        _conn: conn,
        _driver: driver,
    }))
}

pub async fn connect_hy2_udp(
    node: &ProxyNodeConfig,
    password: &str,
    obfs_password: Option<&str>,
    dialer: &OutboundDialer,
) -> io::Result<BoxedProxyUdpSession> {
    let (endpoint, conn, udp_enabled, driver) =
        establish_hy2_session(node, password, obfs_password, dialer).await?;
    if !udp_enabled {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "HY2 server disabled UDP relay",
        ));
    }
    let session_id: u32 = rand::random();
    Ok(Box::new(Hy2UdpSession {
        _endpoint: endpoint,
        conn,
        _driver: driver,
        session_id,
        next_packet_id: 0,
        fragments: UdpFragments::new(),
    }))
}

struct Hy2UdpSession {
    _endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    _driver: AbortOnDropHandle<()>,
    session_id: u32,
    next_packet_id: u16,
    fragments: UdpFragments<(u32, u16)>,
}

impl ProxyUdpSession for Hy2UdpSession {
    fn send_to<'a>(
        &'a mut self,
        data: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let mtu = self.conn.max_datagram_size().unwrap_or(1200);
            let packet_id = self.next_packet_id;
            self.next_packet_id = self.next_packet_id.wrapping_add(1);
            let packets = encode_udp_fragments(self.session_id, packet_id, target, data, mtu)?;
            for pkt in packets {
                self.conn
                    .send_datagram(pkt)
                    .map_err(|e| io::Error::other(format!("HY2 send_datagram: {e}")))?;
            }
            Ok(())
        })
    }

    fn recv_from<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            loop {
                let dgram = self
                    .conn
                    .read_datagram()
                    .await
                    .map_err(|e| io::Error::other(format!("HY2 read_datagram: {e}")))?;
                let Ok(frag) = decode_udp_fragment(&dgram) else {
                    continue;
                };
                if frag.session != self.session_id {
                    continue;
                }
                if frag.count == 1 && frag.index == 0 && frag.payload.len() <= MAX_UDP_PAYLOAD {
                    if let Some(loc) = frag.location {
                        let copy_len = frag.payload.len().min(buf.len());
                        buf[..copy_len].copy_from_slice(&frag.payload[..copy_len]);
                        return Ok((copy_len, loc));
                    }
                    continue;
                }
                if let Ok(Some((loc, assembled))) = self.fragments.push(
                    (frag.session, frag.packet),
                    frag.count,
                    frag.index,
                    frag.location,
                    frag.payload,
                ) {
                    let copy_len = assembled.len().min(buf.len());
                    buf[..copy_len].copy_from_slice(&assembled[..copy_len]);
                    return Ok((copy_len, loc));
                }
            }
        })
    }
}

fn decode_udp_fragment(mut input: &[u8]) -> io::Result<Fragment<'_>> {
    if input.len() < 9 {
        return Err(invalid("short HY2 packet"));
    }
    let session = input.get_u32();
    let packet = input.get_u16();
    let index = input.get_u8();
    let count = input.get_u8();
    let length = take_varint(&mut input)?;
    if length == 0 || length > 2048 || input.len() < length {
        return Err(invalid("invalid HY2 UDP address"));
    }
    let address = std::str::from_utf8(&input[..length]).map_err(io::Error::other)?;
    let location = parse_authority_target(address)?;
    Ok(Fragment {
        session,
        packet,
        index: if count == 1 { 0 } else { index },
        count,
        location: Some(location),
        payload: &input[length..],
    })
}

fn parse_authority_target(address: &str) -> io::Result<TargetAddr> {
    if let Ok(sa) = address.parse::<std::net::SocketAddr>() {
        return Ok(TargetAddr::Ip(sa));
    }
    let (host, port_s) = address
        .rsplit_once(':')
        .ok_or_else(|| invalid("invalid HY2 authority address"))?;
    let port: u16 = port_s.parse().map_err(|_| invalid("invalid HY2 port"))?;
    Ok(TargetAddr::Domain(host.to_string(), port))
}

fn encode_udp_fragments(
    session: u32,
    packet: u16,
    target: &TargetAddr,
    payload: &[u8],
    mtu: usize,
) -> io::Result<Vec<Bytes>> {
    let address = authority(target)?;
    let mut suffix = BytesMut::new();
    put_varint(&mut suffix, address.len())?;
    suffix.extend_from_slice(address.as_bytes());
    let chunk = mtu
        .checked_sub(8 + suffix.len())
        .filter(|n| *n > 0)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "HY2 datagram MTU too small"))?;
    let count = payload.len().div_ceil(chunk).max(1);
    if count > 255 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "too many HY2 fragments",
        ));
    }
    let mut packets = Vec::with_capacity(count);
    for index in 0..count {
        let mut data = BytesMut::new();
        data.put_u32(session);
        data.put_u16(packet);
        data.put_u8(index as u8);
        data.put_u8(count as u8);
        data.extend_from_slice(&suffix);
        data.extend_from_slice(&payload[index * chunk..payload.len().min((index + 1) * chunk)]);
        packets.push(data.freeze());
    }
    Ok(packets)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[test]
    fn authentication_headers_are_sensitive_and_permission_fails_closed() {
        let request = auth_request("secret").unwrap();
        assert_eq!(request.uri(), "https://hysteria/auth");
        assert!(request.headers()["hysteria-auth"].is_sensitive());
        assert!(!format!("{request:?}").contains("secret"));
        assert!(auth_request("bad\r\nheader").is_err());

        for (header, expected) in [
            (None, false),
            (Some("true"), true),
            (Some("1"), true),
            (Some("false"), false),
            (Some("garbage"), false),
            (Some("tRuE"), false),
        ] {
            let mut response = http::Response::builder().status(233);
            if let Some(header) = header {
                response = response.header("Hysteria-UDP", header);
            }
            assert_eq!(
                auth_response(&response.body(()).unwrap()).unwrap(),
                expected
            );
        }
        assert!(auth_response(&http::Response::builder().status(200).body(()).unwrap()).is_err());
    }

    #[tokio::test]
    async fn response_bounds_and_exact_consumption() {
        let (mut writer, mut reader) = tokio::io::duplex(32);
        writer
            .write_all(&[0, 0, 3, 1, 2, 3, b'h', b'i'])
            .await
            .unwrap();
        read_tcp_response(&mut reader).await.unwrap();
        let mut greeting = [0; 2];
        reader.read_exact(&mut greeting).await.unwrap();
        assert_eq!(&greeting, b"hi");
        assert!(
            read_tcp_response(&mut &[1, 3, b'b', b'a', b'd', 0][..])
                .await
                .is_err()
        );
    }

    #[test]
    fn udp_fragments_repeat_address_and_reassemble_out_of_order() {
        for target in [
            TargetAddr::Domain("example.com".to_string(), 53),
            TargetAddr::Ip("127.0.0.1:53".parse().unwrap()),
            TargetAddr::Ip("[::1]:53".parse().unwrap()),
        ] {
            for length in [0, 1, 1200, 4096, 65535] {
                let payload = vec![17; length];
                let packets = encode_udp_fragments(23, 37, &target, &payload, 1200).unwrap();
                let mut fragments = UdpFragments::new();
                let mut result = None;
                for packet in packets.iter().rev() {
                    assert!(packet.len() <= 1200);
                    let frame = decode_udp_fragment(packet).unwrap();
                    assert_eq!(frame.location.as_ref(), Some(&target));
                    result = fragments
                        .push(
                            (frame.session, frame.packet),
                            frame.count,
                            frame.index,
                            frame.location,
                            frame.payload,
                        )
                        .unwrap()
                        .or(result);
                }
                assert_eq!(result.unwrap().1.as_ref(), payload);
            }
        }
        assert!(decode_udp_fragment(&[0; 8]).is_err());
    }
}
