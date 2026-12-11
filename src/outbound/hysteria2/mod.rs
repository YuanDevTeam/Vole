//! Hysteria2 over the shared, protected QUIC transport.
mod bandwidth;
mod datagram;
mod gecko;
#[cfg(all(
    feature = "interop-test-hy2-hop",
    any(unix, all(windows, feature = "windows-uwp", feature = "interop-test"))
))]
pub(crate) mod hop_observer;
mod outbound;
mod paths;
mod realm;
mod salamander;
mod socket;
mod stream;
mod wire;
pub use outbound::Hysteria2Outbound;
