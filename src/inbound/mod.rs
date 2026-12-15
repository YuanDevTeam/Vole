pub(crate) mod dns;

#[cfg(any(feature = "inbound-http", feature = "inbound-socks5"))]
pub mod http;

pub(crate) mod listen;

#[cfg(feature = "inbound-socks5")]
pub mod socks5;

#[cfg(all(feature = "inbound-http", feature = "inbound-socks5"))]
pub mod mixed;

pub const DEFAULT_HEADER_LIMIT: usize = 32 * 1024;
pub const DEFAULT_HEADER_COUNT_LIMIT: usize = 100;
