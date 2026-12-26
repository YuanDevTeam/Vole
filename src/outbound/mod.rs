//! Composable proxy connectors and the built-in DIRECT dispatcher.

pub mod address;
#[cfg(feature = "outbound-http")]
pub mod http;
#[cfg(feature = "outbound-masque")]
pub mod masque;
#[cfg(feature = "outbound-mieru")]
pub mod mieru;
#[cfg(feature = "outbound-trojan")]
pub mod trojan;
#[cfg(feature = "outbound-trusttunnel")]
pub mod trusttunnel;
#[cfg(feature = "outbound-vmess")]
pub mod vmess;
#[cfg(feature = "outbound-wireguard")]
pub mod wireguard;

#[cfg(feature = "outbound-anytls")]
mod anytls;
#[cfg(all(feature = "inbound-http", feature = "tun"))]
pub(crate) mod bound_route;
mod connector;
mod control;
pub(crate) use control::RuleControlConnector;
#[cfg(feature = "sing-mux")]
mod sing_mux;
#[cfg(feature = "sing-mux")]
pub use sing_mux::SingMuxConnector;
#[cfg(feature = "outbound-shadowsocks")]
mod shadowsocks;
#[cfg(any(
    feature = "outbound-anytls",
    feature = "outbound-shadowsocks",
    feature = "outbound-tuic"
))]
mod uot;
#[cfg(feature = "outbound-shadowsocks")]
pub use shadowsocks::ShadowsocksOutbound;

#[cfg(all(test, feature = "outbound-shadowsocks", feature = "shadow-tls-v3"))]
pub(crate) use shadowsocks::memory_test_ss_stack_stream;
#[cfg(all(test, feature = "inbound-http", feature = "outbound-shadowsocks"))]
pub(crate) use shadowsocks::testing::{MemoryObfsFactory, MemoryObfsReceipt};
mod direct;
mod dns;
mod named_direct;
mod reject;
#[cfg(feature = "outbound-socks5")]
mod socks5;
#[cfg(any(feature = "outbound-wireguard", feature = "outbound-masque"))]
mod udp_lease;
#[cfg(feature = "outbound-vless")]
mod vless;

#[cfg(feature = "outbound-anytls")]
pub use anytls::{AnyTlsLifecycle, AnyTlsOutbound, AnyTlsStream, AnyTlsTlsConnector};
#[cfg(any(feature = "outbound-vless", feature = "sing-mux"))]
#[doc(hidden)]
pub use connector::CarrierWrites;
#[cfg(any(feature = "invoke", test))]
pub(crate) use connector::SelectUpstreamMember;
pub use connector::{
    ConnectedStream, ConnectorDispatcher, DEFAULT_ESTABLISH_TIMEOUT, DatagramRequest,
    EstablishContext, OutboundConnector, SelectUpstream, UpstreamPath, server_destination,
};
pub(crate) use connector::{
    IpVersionConnector, MAX_OUTBOUND_DIAGNOSTIC_MESSAGE_BYTES, OutboundDiagnostic,
    bounded_diagnostic_message, capture_outbound_diagnostic,
};
pub use direct::DirectOutbound;
pub(crate) use dns::{DnsExchange, DnsOutbound, dns_tcp_stream};
pub(crate) use named_direct::NamedDirectOutbound;
pub(crate) use reject::RejectOutbound;
#[cfg(feature = "outbound-socks5")]
pub use socks5::{Socks5Auth, Socks5Outbound};
#[cfg(feature = "outbound-vless")]
pub(crate) use vless::VlessResourceLimits;
#[cfg(all(feature = "outbound-vless", feature = "interop-test"))]
#[doc(hidden)]
pub use vless::encryption::Client as VlessEncryptionClient;
#[cfg(feature = "outbound-vless")]
pub(crate) use vless::encryption::validate_config as validate_vless_encryption;
#[cfg(feature = "outbound-vless")]
pub use vless::{
    VlessCommand, VlessOutbound, VlessStream, encode_request_header, read_response_header,
};

#[cfg(feature = "outbound-hysteria2")]
pub mod hysteria2;
#[cfg(any(
    target_os = "android",
    feature = "outbound-trojan",
    feature = "outbound-vmess",
    feature = "outbound-vless",
    feature = "outbound-shadowsocks",
    feature = "outbound-hysteria2",
    feature = "outbound-tuic",
    feature = "outbound-wireguard",
    feature = "outbound-masque"
))]
mod owned_stream;
#[cfg(feature = "outbound-tuic")]
pub mod tuic;

#[cfg(all(test, feature = "inbound-http", feature = "outbound-vmess"))]
pub(crate) use vmess::{
    MemoryVmessAcceptedPeer, MemoryVmessHttpCoverFactory, MemoryVmessHttpCoverReceipt,
};
