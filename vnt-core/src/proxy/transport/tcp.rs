use std::io;

use crate::proxy::BoxedProxyStream;
use crate::proxy::dialer::OutboundDialer;

pub async fn connect_tcp_stream(
    dialer: &OutboundDialer,
    host: &str,
    port: u16,
) -> io::Result<BoxedProxyStream> {
    let stream = dialer.connect_tcp_host(host, port).await?;
    Ok(Box::new(stream))
}
