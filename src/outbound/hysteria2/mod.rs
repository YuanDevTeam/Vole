//! Hysteria2 over the shared, protected QUIC transport.
mod bandwidth;
mod datagram;
mod gecko;
#[cfg(all(
    any(target_os = "android", target_os = "linux", target_vendor = "apple"),
    feature = "interop-test-hy2-hop"
))]
mod hop_observer;
mod outbound;
mod paths;
mod realm;
mod salamander;
mod socket;
mod stream;
mod wire;
pub use outbound::Hysteria2Outbound;
