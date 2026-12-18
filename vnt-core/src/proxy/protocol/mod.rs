use std::io;

use crate::proxy::dialer::OutboundDialer;
use crate::proxy::{
    BoxedProxyStream, BoxedProxyUdpSession, ProtocolConfig, ProxyNodeConfig, TargetAddr,
};

#[cfg(feature = "proxy-hy2")]
pub mod hy2;
#[cfg(feature = "proxy-ss")]
pub mod ss;
#[cfg(feature = "proxy-trojan")]
pub mod trojan;
#[cfg(feature = "proxy-vless")]
pub mod vless;

pub async fn handshake_tcp(
    node: &ProxyNodeConfig,
    stream: BoxedProxyStream,
    target: &TargetAddr,
) -> io::Result<BoxedProxyStream> {
    match &node.protocol {
        ProtocolConfig::Shadowsocks {
            cipher, password, ..
        } => {
            #[cfg(feature = "proxy-ss")]
            {
                ss::handshake_ss_tcp(stream, cipher, password, target).await
            }
            #[cfg(not(feature = "proxy-ss"))]
            {
                let _ = (stream, cipher, password, target);
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "Shadowsocks requires Cargo feature \"proxy-ss\"",
                ))
            }
        }
        ProtocolConfig::Vless { uuid, flow } => {
            #[cfg(feature = "proxy-vless")]
            {
                vless::handshake_vless_tcp(stream, uuid, flow.as_deref(), target).await
            }
            #[cfg(not(feature = "proxy-vless"))]
            {
                let _ = (stream, uuid, flow, target);
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "VLESS requires Cargo feature \"proxy-vless\"",
                ))
            }
        }
        ProtocolConfig::Trojan { password } => {
            #[cfg(feature = "proxy-trojan")]
            {
                trojan::handshake_trojan_tcp(stream, password, target).await
            }
            #[cfg(not(feature = "proxy-trojan"))]
            {
                let _ = (stream, password, target);
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "Trojan requires Cargo feature \"proxy-trojan\"",
                ))
            }
        }
        ProtocolConfig::Hysteria2 { .. } => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Hysteria2 manages its own QUIC transport",
        )),
    }
}

pub async fn connect_tcp_special(
    node: &ProxyNodeConfig,
    target: &TargetAddr,
    dialer: &OutboundDialer,
) -> io::Result<BoxedProxyStream> {
    match &node.protocol {
        ProtocolConfig::Hysteria2 {
            password,
            obfs_password,
            ..
        } => {
            #[cfg(feature = "proxy-hy2")]
            {
                hy2::connect_hy2_tcp(node, password, obfs_password.as_deref(), target, dialer).await
            }
            #[cfg(not(feature = "proxy-hy2"))]
            {
                let _ = (password, obfs_password, target, dialer);
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "Hysteria2 requires Cargo feature \"proxy-hy2\"",
                ))
            }
        }
        _ => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "protocol uses generic connect_transport",
        )),
    }
}

pub async fn connect_udp(
    node: &ProxyNodeConfig,
    dialer: &OutboundDialer,
) -> io::Result<BoxedProxyUdpSession> {
    match &node.protocol {
        ProtocolConfig::Shadowsocks {
            cipher, password, ..
        } => {
            #[cfg(feature = "proxy-ss")]
            {
                ss::connect_ss_udp(dialer, &node.server, node.port, cipher, password).await
            }
            #[cfg(not(feature = "proxy-ss"))]
            {
                let _ = (cipher, password, dialer);
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "Shadowsocks requires Cargo feature \"proxy-ss\"",
                ))
            }
        }
        ProtocolConfig::Vless { uuid, .. } => {
            #[cfg(feature = "proxy-vless")]
            {
                vless::connect_vless_udp(node, *uuid, dialer).await
            }
            #[cfg(not(feature = "proxy-vless"))]
            {
                let _ = (uuid, dialer);
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "VLESS requires Cargo feature \"proxy-vless\"",
                ))
            }
        }
        ProtocolConfig::Trojan { password } => {
            #[cfg(feature = "proxy-trojan")]
            {
                trojan::connect_trojan_udp(node, password.clone(), dialer).await
            }
            #[cfg(not(feature = "proxy-trojan"))]
            {
                let _ = (password, dialer);
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "Trojan requires Cargo feature \"proxy-trojan\"",
                ))
            }
        }
        ProtocolConfig::Hysteria2 {
            password,
            obfs_password,
            ..
        } => {
            #[cfg(feature = "proxy-hy2")]
            {
                hy2::connect_hy2_udp(node, password, obfs_password.as_deref(), dialer).await
            }
            #[cfg(not(feature = "proxy-hy2"))]
            {
                let _ = (password, obfs_password, dialer);
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "Hysteria2 requires Cargo feature \"proxy-hy2\"",
                ))
            }
        }
    }
}
