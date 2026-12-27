//! TLS and REALITY security layers used by outbound transports.

#[cfg(feature = "tls-fingerprint")]
mod boring;
#[cfg(feature = "tls-fingerprint")]
mod boring_resumption;
#[cfg(feature = "tls-fingerprint")]
mod boring_stream;
#[cfg(feature = "stream-security")]
mod client;
mod context;
#[cfg(feature = "ech")]
pub(crate) mod ech;
mod identity;
#[cfg(all(
    windows,
    feature = "windows-uwp",
    feature = "outbound-vless",
    feature = "inbound-http",
    feature = "tun"
))]
pub(crate) use identity::IdentityEpoch;
#[cfg(feature = "outbound-masque")]
pub(crate) mod masque;
#[cfg(feature = "quiche-h3-transport")]
mod quiche_tls;
mod resumption;
#[cfg(feature = "shadow-tls-v3")]
mod shadow_tls;
#[cfg(all(test, feature = "shadow-tls-v3"))]
mod shadow_tls_tests;
mod stream;
mod tls;
mod verifier;
#[cfg(feature = "shadow-tls-v3")]
pub use shadow_tls::ShadowTlsClient;
#[cfg(feature = "outbound-vless")]
pub(crate) mod vision;

#[cfg(feature = "stream-security")]
pub use client::{REALITY_CLIENT_VERSION, SecurityClient};
pub use context::SecurityContext;
#[cfg(feature = "quiche-h3-transport")]
pub(crate) use quiche_tls::QuicheTls;
pub use stream::CLOSE_NOTIFY_TIMEOUT;
pub use tls::{
    StandardTlsClient, TLS_RESUMPTION_SESSION_BUDGET, TlsCertificatePolicy, TlsClientIdentity,
    TlsClientOptions, TlsVersions,
};

/// Returns Vole's approved `rustls` `*ring*` crypto provider.
///
/// Post-quantum TLS key exchange in Vole uses BoringSSL rather than `aws-lc-rs`;
/// see `docs/tls-dependencies.md`.
#[doc(hidden)]
#[allow(deprecated)]
pub fn ring_crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

#[cfg(all(test, feature = "stream-security"))]
mod client_identity_tests;

#[cfg(test)]
fn test_profiles() -> &'static [Option<crate::config::ClientFingerprint>] {
    #[cfg(feature = "tls-fingerprint")]
    {
        use crate::config::ClientFingerprint::*;
        &[
            None,
            Some(Chrome155),
            Some(Firefox148),
            Some(Safari263),
            Some(Ios14),
        ]
    }
    #[cfg(not(feature = "tls-fingerprint"))]
    {
        &[None]
    }
}

#[cfg(all(test, feature = "outbound-vless", feature = "tls-fingerprint"))]
#[path = "ech_dynamic_tests.rs"]
mod ech_dynamic_tests;
