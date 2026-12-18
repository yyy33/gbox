use std::io;

use crate::proxy::dialer::OutboundDialer;
use crate::proxy::{BoxedProxyStream, ProxyNodeConfig, TransportKind};

#[cfg(feature = "transport-quic")]
pub mod quic;
#[cfg(feature = "transport-reality")]
pub mod reality;
pub mod tcp;
#[cfg(feature = "transport-tls")]
pub mod tls;
#[cfg(feature = "transport-ws")]
pub mod websocket_stream;
#[cfg(feature = "transport-ws")]
pub mod ws;

pub async fn connect_transport(
    node: &ProxyNodeConfig,
    dialer: &OutboundDialer,
) -> io::Result<BoxedProxyStream> {
    let t = &node.transport;
    match t.kind {
        TransportKind::Tcp => tcp::connect_tcp_stream(dialer, &node.server, node.port).await,
        TransportKind::Tls => {
            #[cfg(feature = "transport-tls")]
            {
                let base = tcp::connect_tcp_stream(dialer, &node.server, node.port).await?;
                tls::connect_tls_layer(base, &node.server, t).await
            }
            #[cfg(not(feature = "transport-tls"))]
            {
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "TLS transport requires Cargo feature \"transport-tls\"",
                ))
            }
        }
        TransportKind::Ws => {
            #[cfg(feature = "transport-ws")]
            {
                let base = tcp::connect_tcp_stream(dialer, &node.server, node.port).await?;
                let inner = if t.tls {
                    #[cfg(feature = "transport-tls")]
                    {
                        tls::connect_tls_layer(base, &node.server, t).await?
                    }
                    #[cfg(not(feature = "transport-tls"))]
                    {
                        let _ = base;
                        return Err(io::Error::new(
                            io::ErrorKind::Unsupported,
                            "WSS (TLS+WebSocket) requires Cargo feature \"transport-tls\"",
                        ));
                    }
                } else {
                    base
                };
                ws::connect_ws_layer(inner, &node.server, node.port, t).await
            }
            #[cfg(not(feature = "transport-ws"))]
            {
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "WebSocket transport requires Cargo feature \"transport-ws\"",
                ))
            }
        }
        TransportKind::Reality => {
            #[cfg(feature = "transport-reality")]
            {
                let pubkey = t.reality_public_key.ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "REALITY transport missing server public key",
                    )
                })?;
                let sni = t
                    .sni
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&node.server);
                let sid = t.reality_short_id.as_deref().unwrap_or(&[]);
                let base = tcp::connect_tcp_stream(dialer, &node.server, node.port).await?;
                reality::connect_reality_handshake(base, sni, pubkey, sid).await
            }
            #[cfg(not(feature = "transport-reality"))]
            {
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "REALITY transport requires Cargo feature \"transport-reality\"",
                ))
            }
        }
        TransportKind::Quic => {
            #[cfg(feature = "transport-quic")]
            {
                quic::connect_quic_stream(dialer, &node.server, node.port, t).await
            }
            #[cfg(not(feature = "transport-quic"))]
            {
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "QUIC transport requires Cargo feature \"transport-quic\"",
                ))
            }
        }
    }
}
