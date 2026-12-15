//! A route proof belongs to a physical first hop, not to a proxy name.
//! Runtime selection and fixed Provider leases have different invalidation
//! sources but the same admission and connect contract for HTTP pools.
use crate::{
    dialer::Dialer,
    dispatch::{BoxStream, DispatchError, HttpTcpReuseKey},
    outbound::UpstreamPath,
    session::Destination,
};
use std::{future::Future, io, net::SocketAddr, sync::Arc};
use tokio_util::sync::CancellationToken;

#[derive(Clone)]
pub(crate) enum BoundRouteLease {
    #[cfg(target_vendor = "apple")]
    Apple(SocketAddr, u32),
    #[cfg(any(target_os = "linux", windows))]
    Physical(SocketAddr, crate::egress::Lease),
    #[cfg(all(windows, feature = "windows-uwp"))]
    Provider(crate::windows::route_epoch::WindowsRouteLease),
    #[cfg(not(any(target_vendor = "apple", target_os = "linux", windows)))]
    #[allow(dead_code)]
    Unavailable,
}

#[allow(dead_code)]
impl BoundRouteLease {
    pub(crate) const fn is_bound_http_platform() -> bool {
        cfg!(any(
            target_vendor = "apple",
            target_os = "linux",
            all(
                windows,
                any(feature = "windows-uwp", feature = "windows-wintun")
            )
        ))
    }

    pub(crate) const fn is_winrt_platform() -> bool {
        cfg!(all(windows, feature = "windows-uwp"))
    }

    #[cfg(target_vendor = "apple")]
    pub(crate) fn apple_binding(&self) -> (SocketAddr, u32) {
        let Self::Apple(peer, index) = self;
        (*peer, *index)
    }

    #[cfg(all(test, target_vendor = "apple"))]
    pub(crate) fn from_apple((peer, index): (SocketAddr, u32)) -> Self {
        Self::Apple(peer, index)
    }

    #[cfg(all(windows, feature = "windows-uwp"))]
    pub(crate) fn from_winrt(route: crate::windows::route_epoch::WindowsRouteLease) -> Self {
        Self::Provider(route)
    }

    pub(crate) fn matches_peer(&self, peer: SocketAddr) -> bool {
        let _ = peer;
        match self {
            #[cfg(target_vendor = "apple")]
            Self::Apple(addr, _) => *addr == peer,
            #[cfg(any(target_os = "linux", windows))]
            Self::Physical(addr, path) => *addr == peer && path.is_current(),
            #[cfg(all(windows, feature = "windows-uwp"))]
            Self::Provider(route) => route.matches_peer(peer),
            #[cfg(not(any(target_vendor = "apple", target_os = "linux", windows)))]
            Self::Unavailable => false,
        }
    }

    pub(crate) fn same(&self, other: &Self) -> bool {
        match (self, other) {
            #[cfg(target_vendor = "apple")]
            (Self::Apple(a, i), Self::Apple(b, j)) => (a, i) == (b, j),
            #[cfg(any(target_os = "linux", windows))]
            (Self::Physical(a, i), Self::Physical(b, j)) => a == b && i.same(j),
            #[cfg(all(windows, feature = "windows-uwp"))]
            (Self::Provider(a), Self::Provider(b)) => a.same(b),
            #[cfg(any(
                all(windows, feature = "windows-uwp"),
                not(any(target_vendor = "apple", target_os = "linux", windows))
            ))]
            _ => false,
        }
    }

    pub(crate) fn verify_current(&self) -> io::Result<()> {
        match self {
            #[cfg(target_vendor = "apple")]
            Self::Apple(..) => Ok(()),
            #[cfg(any(target_os = "linux", windows))]
            Self::Physical(_, path) => path.check(),
            #[cfg(all(windows, feature = "windows-uwp"))]
            Self::Provider(route) => route.verify_current(),
            #[cfg(not(any(target_vendor = "apple", target_os = "linux", windows)))]
            Self::Unavailable => Err(io::ErrorKind::Unsupported.into()),
        }
    }

    pub(crate) fn http_reuse_key(&self) -> HttpTcpReuseKey {
        match self {
            #[cfg(target_vendor = "apple")]
            Self::Apple(peer, index) => HttpTcpReuseKey::new((*peer, *index)),
            #[cfg(any(target_os = "linux", windows))]
            Self::Physical(peer, path) => HttpTcpReuseKey::new(*peer).with_path(path),
            #[cfg(all(windows, feature = "windows-uwp"))]
            Self::Provider(route) => route.http_reuse_key(),
            #[cfg(not(any(target_vendor = "apple", target_os = "linux", windows)))]
            Self::Unavailable => {
                unreachable!("bound HTTP routes are unsupported on this platform")
            }
        }
    }

    pub(crate) fn direct_reuse_key(&self) -> HttpTcpReuseKey {
        #[cfg(target_vendor = "apple")]
        {
            HttpTcpReuseKey::new(self.apple_binding().1)
        }
        #[cfg(not(target_vendor = "apple"))]
        self.http_reuse_key()
    }

    pub(crate) fn carrier_reuse_key<T: Send + Sync + 'static>(
        &self,
        carrier: Arc<T>,
        _cancel: &CancellationToken,
    ) -> HttpTcpReuseKey {
        #[cfg(all(windows, feature = "windows-uwp"))]
        if let Self::Provider(route) = self {
            return route.http_reuse_key().with_winrt_carrier(carrier, _cancel);
        }
        self.http_reuse_key().with_generation(carrier)
    }

    pub(crate) fn epoch_reuse_key<T: Send + Sync + 'static>(
        &self,
        _epoch: u64,
        _carrier: Arc<T>,
        _cancel: &CancellationToken,
    ) -> HttpTcpReuseKey {
        #[cfg(target_vendor = "apple")]
        {
            HttpTcpReuseKey::new((self.apple_binding(), _epoch))
        }
        #[cfg(any(target_os = "linux", windows))]
        match self {
            Self::Physical(peer, path) => HttpTcpReuseKey::new((*peer, _epoch))
                .with_generation(_carrier)
                .with_path(path),
            #[cfg(all(windows, feature = "windows-uwp"))]
            Self::Provider(_) => self.carrier_reuse_key(_carrier, _cancel),
        }
        #[cfg(not(any(target_vendor = "apple", target_os = "linux", windows)))]
        self.http_reuse_key()
    }

    pub(crate) fn download_reuse_key(&self, download: &Self) -> Option<HttpTcpReuseKey> {
        match (self, download) {
            #[cfg(target_vendor = "apple")]
            (Self::Apple(a, i), Self::Apple(b, j)) => {
                Some(HttpTcpReuseKey::new(((*a, *i), (*b, *j))))
            }
            #[cfg(any(target_os = "linux", windows))]
            (Self::Physical(a, i), Self::Physical(b, j)) => {
                Some(HttpTcpReuseKey::new((*a, *b)).with_path(i).with_path(j))
            }
            #[cfg(all(windows, feature = "windows-uwp"))]
            (Self::Provider(a), Self::Provider(b)) => a.http_download_reuse_key(b),
            #[cfg(any(
                all(windows, feature = "windows-uwp"),
                not(any(target_vendor = "apple", target_os = "linux", windows))
            ))]
            _ => None,
        }
    }

    pub(crate) fn cancellation(&self) -> Option<&CancellationToken> {
        match self {
            #[cfg(any(target_os = "linux", windows))]
            Self::Physical(_, path) => Some(path.revoked()),
            #[cfg(all(windows, feature = "windows-uwp"))]
            Self::Provider(route) => Some(route.cancellation()),
            #[cfg(not(any(target_os = "linux", windows)))]
            _ => None,
        }
    }

    pub(crate) async fn cancelled(&self) {
        match self.cancellation() {
            Some(token) => token.cancelled().await,
            None => std::future::pending::<()>().await,
        }
    }

    pub(crate) async fn connect_http<F>(&self, future: F) -> Result<BoxStream, DispatchError>
    where
        F: Future<Output = Result<BoxStream, DispatchError>>,
    {
        #[cfg(all(windows, feature = "windows-uwp"))]
        if let Self::Provider(route) = self {
            return route.connect_http(future).await;
        }
        self.verify_current()?;
        let stream = future.await?;
        self.verify_current()?;
        Ok(stream)
    }
}

impl UpstreamPath {
    pub(crate) fn acquire_exclusive_http_route(
        &self,
        server: &Destination,
    ) -> Option<(Self, BoundRouteLease)> {
        self.acquire_bound_http_route(server)
    }

    #[allow(dead_code)]
    pub(crate) fn acquire_bound_http_route(
        &self,
        server: &Destination,
    ) -> Option<(Self, BoundRouteLease)> {
        let Destination::Ip(peer) = *server else {
            return None;
        };
        let (dialer, route) = self
            .literal_direct_dialer(&peer)?
            .acquire_bound_http_direct(peer)?;
        let path = match self {
            Self::Direct { endpoint, .. } => Self::direct(endpoint.clone(), dialer),
            Self::LazyDirect { .. } => Self::LazyDirect { dialer },
            Self::Proxy(_) | Self::Group { .. } => return None,
        };
        Some((path, route))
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
        #[cfg(target_vendor = "apple")]
        {
            let (dialer, index) = self.prepare_bound_http_direct(peer)?;
            Some((dialer, BoundRouteLease::Apple(peer, index)))
        }
        #[cfg(all(windows, feature = "windows-uwp"))]
        if self.egress_manager().is_none() {
            let route = self.windows_route_lease(peer)?;
            return Some((self.clone(), BoundRouteLease::Provider(route)));
        }
        #[cfg(any(target_os = "linux", windows))]
        {
            let (dialer, _) = self.prepare_bound_http_direct(peer)?;
            let path = dialer.bound_path.clone()?;
            Some((dialer, BoundRouteLease::Physical(peer, path)))
        }
        #[cfg(not(any(target_vendor = "apple", target_os = "linux", windows)))]
        {
            let _ = peer;
            None
        }
    }
}
