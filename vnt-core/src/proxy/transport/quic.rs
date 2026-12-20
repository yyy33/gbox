use std::io;
use std::sync::Arc;

use quinn::{ClientConfig, Endpoint, EndpointConfig};

use crate::proxy::dialer::OutboundDialer;
use crate::proxy::transport::tls::build_rustls_client_config;
use crate::proxy::{BoxedProxyStream, TransportConfig};

pub async fn connect_quic_connection(
    dialer: &OutboundDialer,
    server: &str,
    port: u16,
    alpn: &[String],
    sni: Option<&str>,
    skip_cert_verify: bool,
) -> io::Result<(Endpoint, quinn::Connection)> {
    let addrs = dialer.resolve_host(server, port).await?;
    let target_addr = addrs[0];
    let udp_sock = dialer.bind_udp_for(target_addr).await?;
    let std_sock = udp_sock.into_std()?;

    let rustls_cfg = build_rustls_client_config(alpn, skip_cert_verify, None)?;
    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(rustls_cfg)
        .map_err(|e| io::Error::other(format!("QUIC client crypto error: {e}")))?;
    let mut client_cfg = ClientConfig::new(Arc::new(quic_crypto));
    let mut transport_cfg = quinn::TransportConfig::default();
    transport_cfg.keep_alive_interval(Some(std::time::Duration::from_secs(15)));
    client_cfg.transport_config(Arc::new(transport_cfg));

    let runtime =
        quinn::default_runtime().ok_or_else(|| io::Error::other("no async runtime for quinn"))?;
    let mut endpoint = Endpoint::new(EndpointConfig::default(), None, std_sock, runtime)?;
    endpoint.set_default_client_config(client_cfg);

    let server_name = sni.filter(|s| !s.is_empty()).unwrap_or(server);
    let conn = endpoint
        .connect(target_addr, server_name)
        .map_err(|e| io::Error::other(format!("QUIC connect error: {e}")))?
        .await
        .map_err(|e| io::Error::other(format!("QUIC handshake failed: {e}")))?;
    Ok((endpoint, conn))
}

pub async fn connect_quic_stream(
    dialer: &OutboundDialer,
    server: &str,
    port: u16,
    cfg: &TransportConfig,
) -> io::Result<BoxedProxyStream> {
    let (_endpoint, conn) = connect_quic_connection(
        dialer,
        server,
        port,
        &cfg.alpn,
        cfg.sni.as_deref(),
        cfg.skip_cert_verify,
    )
    .await?;
    let (send, recv) = conn
        .open_bi()
        .await
        .map_err(|e| io::Error::other(format!("QUIC open_bi error: {e}")))?;
    Ok(Box::new(tokio::io::join(recv, send)))
}
