use std::io;

use base64::Engine;
use ring::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::proxy::transport::websocket_stream::{WebsocketPingType, WebsocketStream};
use crate::proxy::{BoxedProxyStream, TransportConfig};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

pub async fn connect_ws_layer(
    mut stream: BoxedProxyStream,
    server: &str,
    port: u16,
    cfg: &TransportConfig,
) -> io::Result<BoxedProxyStream> {
    let mut nonce = [0u8; 16];
    rand::fill(&mut nonce);
    let ws_key = base64::engine::general_purpose::STANDARD.encode(nonce);

    let host_hdr = cfg
        .ws_host
        .as_deref()
        .or(cfg.sni.as_deref())
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| {
            if port == 80 || port == 443 {
                server.to_string()
            } else {
                format!("{server}:{port}")
            }
        });
    let path = if cfg.ws_path.starts_with('/') {
        cfg.ws_path.as_str()
    } else {
        "/"
    };

    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    // 读取直到 \r\n\r\n
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let head_end;
    loop {
        if let Some(pos) = find_double_crlf(&buf) {
            head_end = pos + 4;
            break;
        }
        if buf.len() >= 16384 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WebSocket upgrade response headers too large",
            ));
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF during WebSocket upgrade handshake",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    }

    let head = std::str::from_utf8(&buf[..head_end])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 WebSocket response"))?;
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap_or("");
    if !status.contains(" 101 ") {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("WebSocket upgrade failed: {status}"),
        ));
    }

    let expected_accept = compute_ws_accept(&ws_key);
    let mut accept_ok = false;
    for line in lines {
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("sec-websocket-accept")
            && val.trim() == expected_accept
        {
            accept_ok = true;
            break;
        }
    }
    if !accept_ok {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WebSocket server Sec-WebSocket-Accept mismatch",
        ));
    }

    let trailing = &buf[head_end..];
    Ok(Box::new(WebsocketStream::new(
        stream,
        true,
        WebsocketPingType::PingFrame,
        trailing,
    )))
}

pub fn compute_ws_accept(key: &str) -> String {
    let input = format!("{key}{WS_GUID}");
    let hash = digest(&SHA1_FOR_LEGACY_USE_ONLY, input.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(hash.as_ref())
}

fn find_double_crlf(data: &[u8]) -> Option<usize> {
    data.windows(4).position(|w| w == b"\r\n\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ws_client_upgrade_and_bidirectional_frames_with_trailing_data() {
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let mut req_buf = vec![0u8; 1024];
            let mut total = 0usize;
            while find_double_crlf(&req_buf[..total]).is_none() {
                let n = server_io.read(&mut req_buf[total..]).await.unwrap();
                total += n;
            }
            let req = std::str::from_utf8(&req_buf[..total]).unwrap();
            let key = req
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("sec-websocket-key")
                        .then(|| v.trim().to_string())
                })
                .unwrap();
            let accept = compute_ws_accept(&key);
            let mut resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            )
            .into_bytes();
            // 紧跟着 Upgrade 响应粘连发送一帧服务端未掩码 Binary "pong"
            resp.extend_from_slice(&[0x82, 4]);
            resp.extend_from_slice(b"pong");
            server_io.write_all(&resp).await.unwrap();

            let mut ws_srv = WebsocketStream::new(
                Box::new(server_io),
                false,
                WebsocketPingType::PingFrame,
                &[],
            );
            let mut msg = [0u8; 5];
            ws_srv.read_exact(&mut msg).await.unwrap();
            assert_eq!(&msg, b"hello");
        });

        let cfg = TransportConfig {
            ws_path: "/ws".to_string(),
            ws_host: Some("cdn.example.com".to_string()),
            ..Default::default()
        };
        let mut ws_cli = connect_ws_layer(Box::new(client_io), "1.2.3.4", 443, &cfg)
            .await
            .unwrap();
        let mut initial = [0u8; 4];
        ws_cli.read_exact(&mut initial).await.unwrap();
        assert_eq!(&initial, b"pong");
        ws_cli.write_all(b"hello").await.unwrap();
        ws_cli.flush().await.unwrap();
        server_task.await.unwrap();
    }
}
