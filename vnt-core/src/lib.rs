pub mod capabilities;
pub(crate) mod compression;
pub mod config_toml;
pub mod context;
pub mod control;
pub mod core;
pub mod crypto;
pub mod dns;
pub(crate) mod ethernet;
pub(crate) mod event_script;
#[cfg(feature = "fec")]
pub(crate) mod fec;
pub mod governance;
pub mod identity;
pub mod local_dns;
pub mod log_manager;
pub mod nat;
pub mod network_info;
pub mod protocol;
pub mod proxy;
pub(crate) mod router;
pub mod rules;
#[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
mod system_subnet_routes;
#[cfg(feature = "quic")]
pub(crate) mod tls;
pub(crate) mod tun;
pub mod tunnel_core;
pub mod uid;
pub mod utils;
pub mod virtual_ipv6;

pub mod api;
pub(crate) mod enhanced_tunnel;
pub mod port_mapping;
pub(crate) mod runtime_config;

#[cfg(feature = "internal-bench")]
#[doc(hidden)]
pub mod internal_bench {
    pub use crate::tunnel_core::p2p::route_table::{Route, RouteTable};
}

/// 幂等安装全局 `rustls` `ring` CryptoProvider（`reqwest` `rustls-no-provider`、DoH、订阅与 TLS/QUIC 共享必需）。
#[cfg(any(feature = "transport-tls", feature = "dynamic-http", feature = "quic"))]
pub fn ensure_rustls_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}
