pub mod vless_message_stream;
pub mod vless_response_stream;
pub mod vless_util;

use std::io;

use tokio::io::AsyncWriteExt;

use self::vless_message_stream::VlessMessageStream;
use self::vless_response_stream::VlessResponseStream;
use self::vless_util::{COMMAND_TCP, COMMAND_UDP, encode_vless_request_header};
use crate::proxy::dialer::OutboundDialer;
use crate::proxy::transport::connect_transport;
use crate::proxy::{
    BoxFuture, BoxedProxyStream, BoxedProxyUdpSession, ProxyNodeConfig, ProxyUdpSession, TargetAddr,
};

pub async fn handshake_vless_tcp(
    mut stream: BoxedProxyStream,
    uuid: &[u8; 16],
    flow: Option<&str>,
    target: &TargetAddr,
) -> io::Result<BoxedProxyStream> {
    let header = encode_vless_request_header(uuid, COMMAND_TCP, target, flow)?;
    stream.write_all(&header).await?;
    stream.flush().await?;
    Ok(Box::new(VlessResponseStream::new(stream)))
}

pub async fn connect_vless_udp(
    node: &ProxyNodeConfig,
    uuid: [u8; 16],
    dialer: &OutboundDialer,
) -> io::Result<BoxedProxyUdpSession> {
    Ok(Box::new(VlessUdpSession {
        node: node.clone(),
        uuid,
        dialer: dialer.clone(),
        active_target: None,
        msg_stream: None,
    }))
}

struct VlessUdpSession {
    node: ProxyNodeConfig,
    uuid: [u8; 16],
    dialer: OutboundDialer,
    active_target: Option<TargetAddr>,
    msg_stream: Option<VlessMessageStream<VlessResponseStream<BoxedProxyStream>>>,
}

impl ProxyUdpSession for VlessUdpSession {
    fn send_to<'a>(
        &'a mut self,
        data: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let need_connect = self.active_target.as_ref().is_none_or(|cur| cur != target)
                || self.msg_stream.is_none();
            if need_connect {
                let mut stream = connect_transport(&self.node, &self.dialer).await?;
                let header = encode_vless_request_header(&self.uuid, COMMAND_UDP, target, None)?;
                stream.write_all(&header).await?;
                stream.flush().await?;
                let resp_stream = VlessResponseStream::new(stream);
                self.msg_stream = Some(VlessMessageStream::new(resp_stream));
                self.active_target = Some(target.clone());
            }
            self.msg_stream.as_mut().unwrap().send_message(data).await
        })
    }

    fn recv_from<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let target = self.active_target.clone().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotConnected,
                    "VLESS UDP recv_from called before send_to",
                )
            })?;
            let msg_stream = self.msg_stream.as_mut().ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotConnected, "VLESS UDP stream closed")
            })?;
            let n = msg_stream.recv_message(buf).await?;
            Ok((n, target))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn vless_tcp_handshake_and_response_header() {
        let (cli, mut srv) = tokio::io::duplex(4096);
        let uuid = [0x11u8; 16];
        let target = TargetAddr::Domain("example.com".to_string(), 443);

        let srv_task = tokio::spawn(async move {
            let mut hdr = vec![0u8; 1 + 16 + 1 + 1 + 2 + 1 + 1 + "example.com".len()];
            srv.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], 0);
            assert_eq!(&hdr[1..17], &[0x11u8; 16]);
            assert_eq!(hdr[17], 0); // addon len
            assert_eq!(hdr[18], COMMAND_TCP);
            assert_eq!(u16::from_be_bytes([hdr[19], hdr[20]]), 443);
            assert_eq!(hdr[21], 2); // Domain
            assert_eq!(hdr[22], "example.com".len() as u8);
            assert_eq!(&hdr[23..], b"example.com");

            // Send response header + body
            srv.write_all(&[0u8, 0u8]).await.unwrap();
            srv.write_all(b"ok-vless").await.unwrap();
        });

        let mut s = handshake_vless_tcp(Box::new(cli), &uuid, None, &target)
            .await
            .unwrap();
        let mut out = [0u8; 8];
        s.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"ok-vless");
        srv_task.await.unwrap();
    }
}
