//! HTTP TCP reuse leases on Linux (`SO_BINDTODEVICE`), Apple (`IP_BOUND_IF`)
//! and Windows UWP (`WindowsRouteEpoch`). Targets without interface-bound route
//! leases compile to a zero-cost stub whose acquisition always returns `None`.

use std::{future::Future, io, net::SocketAddr, sync::Arc};

use tokio_util::sync::CancellationToken;

use crate::{
    dialer::Dialer,
    dispatch::{BoxStream, DispatchError, HttpTcpReuseKey},
    outbound::UpstreamPath,
    session::Destination,
};

#[derive(Clone)]
pub(crate) struct BoundRouteLease {
    #[cfg(any(target_vendor = "apple", target_os = "linux"))]
    binding: (SocketAddr, u32),
    #[cfg(all(windows, feature = "windows-uwp"))]
    route: crate::windows::route_epoch::WindowsRouteLease,
    #[cfg(not(any(
        target_vendor = "apple",
        target_os = "linux",
        all(windows, feature = "windows-uwp")
    )))]
    _unavailable: (),
}

impl BoundRouteLease {
    pub(crate) const fn is_bound_http_platform() -> bool {
        cfg!(any(
            target_vendor = "apple",
            target_os = "linux",
            all(windows, feature = "windows-uwp")
        ))
    }

    #[allow(dead_code)]
    pub(crate) const fn is_winrt_platform() -> bool {
        cfg!(all(windows, feature = "windows-uwp"))
    }
}

#[cfg(any(target_vendor = "apple", target_os = "linux"))]
#[allow(dead_code)]
impl BoundRouteLease {
    #[cfg(target_vendor = "apple")]
    pub(crate) fn apple_binding(&self) -> (SocketAddr, u32) {
        self.binding
    }

    #[cfg(all(test, target_vendor = "apple"))]
    pub(crate) fn from_apple(binding: (SocketAddr, u32)) -> Self {
        Self { binding }
    }

    pub(crate) fn matches_peer(&self, peer: SocketAddr) -> bool {
        self.binding.0 == peer
    }

    pub(crate) fn same(&self, other: &Self) -> bool {
        self.binding == other.binding
    }

    pub(crate) fn verify_current(&self) -> io::Result<()> {
        Ok(())
    }

    pub(crate) fn http_reuse_key(&self) -> HttpTcpReuseKey {
        HttpTcpReuseKey::new(self.binding)
    }

    pub(crate) fn direct_reuse_key(&self) -> HttpTcpReuseKey {
        HttpTcpReuseKey::new(self.binding.1)
    }

    pub(crate) fn carrier_reuse_key<T: Send + Sync + 'static>(
        &self,
        carrier: Arc<T>,
        _cancel: &CancellationToken,
    ) -> HttpTcpReuseKey {
        HttpTcpReuseKey::new(self.binding).with_generation(carrier)
    }

    pub(crate) fn epoch_reuse_key<T: Send + Sync + 'static>(
        &self,
        epoch: u64,
        _carrier: Arc<T>,
        _cancel: &CancellationToken,
    ) -> HttpTcpReuseKey {
        HttpTcpReuseKey::new((self.binding, epoch))
    }

    pub(crate) fn download_reuse_key(&self, download: &Self) -> Option<HttpTcpReuseKey> {
        Some(HttpTcpReuseKey::new((self.binding, download.binding)))
    }
}

#[cfg(all(windows, feature = "windows-uwp"))]
#[allow(dead_code)]
impl BoundRouteLease {
    pub(crate) fn from_winrt(route: crate::windows::route_epoch::WindowsRouteLease) -> Self {
        Self { route }
    }

    pub(crate) fn as_winrt(&self) -> &crate::windows::route_epoch::WindowsRouteLease {
        &self.route
    }

    pub(crate) fn matches_peer(&self, peer: SocketAddr) -> bool {
        self.route.matches_peer(peer)
    }

    pub(crate) fn same(&self, other: &Self) -> bool {
        self.route.same(&other.route)
    }

    pub(crate) fn verify_current(&self) -> io::Result<()> {
        self.route.verify_current()
    }

    pub(crate) fn http_reuse_key(&self) -> HttpTcpReuseKey {
        self.route.http_reuse_key()
    }

    pub(crate) fn direct_reuse_key(&self) -> HttpTcpReuseKey {
        self.route.http_reuse_key()
    }

    pub(crate) fn carrier_reuse_key<T: Send + Sync + 'static>(
        &self,
        carrier: Arc<T>,
        cancel: &CancellationToken,
    ) -> HttpTcpReuseKey {
        self.route
            .http_reuse_key()
            .with_winrt_carrier(carrier, cancel)
    }

    pub(crate) fn epoch_reuse_key<T: Send + Sync + 'static>(
        &self,
        _epoch: u64,
        carrier: Arc<T>,
        cancel: &CancellationToken,
    ) -> HttpTcpReuseKey {
        self.carrier_reuse_key(carrier, cancel)
    }

    pub(crate) fn download_reuse_key(&self, download: &Self) -> Option<HttpTcpReuseKey> {
        self.route.http_download_reuse_key(&download.route)
    }

    pub(crate) fn cancellation(&self) -> Option<&CancellationToken> {
        Some(self.route.cancellation())
    }

    pub(crate) async fn cancelled(&self) {
        self.route.cancellation().cancelled().await;
    }

    pub(crate) async fn connect_http<F>(&self, future: F) -> Result<BoxStream, DispatchError>
    where
        F: Future<Output = Result<BoxStream, DispatchError>>,
    {
        self.route.connect_http(future).await
    }
}

#[cfg(not(all(windows, feature = "windows-uwp")))]
#[allow(dead_code)]
impl BoundRouteLease {
    pub(crate) fn cancellation(&self) -> Option<&CancellationToken> {
        None
    }

    pub(crate) async fn cancelled(&self) {
        std::future::pending::<()>().await;
    }

    pub(crate) async fn connect_http<F>(&self, future: F) -> Result<BoxStream, DispatchError>
    where
        F: Future<Output = Result<BoxStream, DispatchError>>,
    {
        future.await
    }
}

#[cfg(not(any(
    target_vendor = "apple",
    target_os = "linux",
    all(windows, feature = "windows-uwp")
)))]
#[allow(dead_code)]
impl BoundRouteLease {
    pub(crate) fn matches_peer(&self, _peer: SocketAddr) -> bool {
        false
    }

    pub(crate) fn same(&self, _other: &Self) -> bool {
        false
    }

    pub(crate) fn verify_current(&self) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub(crate) fn http_reuse_key(&self) -> HttpTcpReuseKey {
        HttpTcpReuseKey::new(())
    }

    pub(crate) fn direct_reuse_key(&self) -> HttpTcpReuseKey {
        HttpTcpReuseKey::new(())
    }

    pub(crate) fn carrier_reuse_key<T: Send + Sync + 'static>(
        &self,
        _carrier: Arc<T>,
        _cancel: &CancellationToken,
    ) -> HttpTcpReuseKey {
        HttpTcpReuseKey::new(())
    }

    pub(crate) fn epoch_reuse_key<T: Send + Sync + 'static>(
        &self,
        _epoch: u64,
        _carrier: Arc<T>,
        _cancel: &CancellationToken,
    ) -> HttpTcpReuseKey {
        HttpTcpReuseKey::new(())
    }

    pub(crate) fn download_reuse_key(&self, _download: &Self) -> Option<HttpTcpReuseKey> {
        None
    }
}

impl UpstreamPath {
    // This proof covers an exclusive TCP or QUIC connection, never the network
    // registration or lifetime of a separately shared datagram carrier.
    #[allow(dead_code)]
    pub(crate) fn acquire_exclusive_http_route(
        &self,
        server: &Destination,
    ) -> Option<(Self, BoundRouteLease)> {
        #[cfg(target_os = "linux")]
        {
            let (path, binding) = self.bind_for_http_reuse(server)?;
            Some((path, BoundRouteLease { binding }))
        }
        #[cfg(not(target_os = "linux"))]
        self.acquire_bound_http_route(server)
    }

    #[allow(dead_code)]
    pub(crate) fn acquire_bound_http_route(
        &self,
        server: &Destination,
    ) -> Option<(Self, BoundRouteLease)> {
        #[cfg(target_vendor = "apple")]
        {
            let (path, binding) = self.bind_for_http_reuse(server)?;
            Some((path, BoundRouteLease { binding }))
        }
        #[cfg(all(windows, feature = "windows-uwp"))]
        {
            let route = self.windows_route_lease(server)?;
            Some((self.clone(), BoundRouteLease { route }))
        }
        #[cfg(not(any(target_vendor = "apple", all(windows, feature = "windows-uwp"))))]
        {
            let _ = server;
            None
        }
    }

    #[allow(dead_code)]
    pub(crate) fn bound_http_route(&self, server: &Destination) -> Option<BoundRouteLease> {
        self.acquire_bound_http_route(server)
            .map(|(_, route)| route)
    }
}

impl Dialer {
    pub(crate) fn acquire_bound_http_direct(
        &self,
        peer: SocketAddr,
    ) -> Option<(Self, BoundRouteLease)> {
        #[cfg(any(target_vendor = "apple", target_os = "linux"))]
        {
            let (dialer, index) = self.prepare_bound_http_direct(peer)?;
            Some((
                dialer,
                BoundRouteLease {
                    binding: (peer, index),
                },
            ))
        }
        #[cfg(all(windows, feature = "windows-uwp"))]
        {
            let route = self.windows_route_lease(peer)?;
            Some((self.clone(), BoundRouteLease { route }))
        }
        #[cfg(not(any(
            target_vendor = "apple",
            target_os = "linux",
            all(windows, feature = "windows-uwp")
        )))]
        {
            let _ = peer;
            None
        }
    }
}
