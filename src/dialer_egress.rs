//! Pin one physical first hop before socket setup, including queued setup.
//! Clones used for fresh requests still select from the shared live manager.
use super::*;
#[cfg(any(
    feature = "invoke",
    all(
        feature = "tun",
        any(target_os = "linux", target_vendor = "apple", windows, test)
    )
))]
use crate::egress::ConnectionReset;
use crate::egress::{EgressManager, Lease};

impl Dialer {
    #[cfg(any(
        feature = "invoke",
        all(
            feature = "tun",
            any(target_os = "linux", target_vendor = "apple", windows, test)
        )
    ))]
    pub(crate) fn with_connection_reset(mut self, reset: Arc<ConnectionReset>) -> Self {
        self.connection_reset = Some(reset);
        self
    }

    #[cfg(any(
        feature = "invoke",
        all(
            feature = "tun",
            any(target_os = "linux", target_vendor = "apple", windows, test)
        )
    ))]
    pub(crate) fn connection_reset(&self) -> Option<&Arc<ConnectionReset>> {
        self.connection_reset.as_ref()
    }

    #[cfg(any(
        feature = "invoke",
        all(
            feature = "tun",
            any(target_os = "linux", target_vendor = "apple", windows, test)
        )
    ))]
    pub(crate) fn capture_datagram_peer(&self, peer: SocketAddr) -> io::Result<()> {
        if let Some(path) = self.egress_lease(peer)? {
            crate::resources::CarrierPaths::record(&path);
        } else if let Some(reset) = self.connection_reset.as_deref()
            && reset.tracks_destination(peer.ip())
        {
            crate::resources::CarrierPaths::record(
                &reset.lease_for(self.configured_source_ip(peer)),
            );
        }
        Ok(())
    }

    #[cfg(all(windows, any(feature = "windows-uwp", feature = "windows-wintun")))]
    pub(crate) fn with_windows_egress(mut self, manager: Arc<EgressManager>) -> Self {
        self.windows_egress = Some(manager);
        self
    }

    pub(crate) fn egress_manager(&self) -> Option<&EgressManager> {
        #[cfg(all(target_os = "linux", feature = "tun"))]
        return self.linux_policy.as_ref()?.egress.as_deref();
        #[cfg(all(windows, any(feature = "windows-uwp", feature = "windows-wintun")))]
        return self.windows_egress.as_deref();
        #[cfg(not(any(
            all(target_os = "linux", feature = "tun"),
            all(windows, any(feature = "windows-uwp", feature = "windows-wintun"))
        )))]
        None
    }

    pub(crate) fn egress_manager_arc(&self) -> Option<Arc<EgressManager>> {
        #[cfg(all(target_os = "linux", feature = "tun"))]
        return self.linux_policy.as_ref()?.egress.clone();
        #[cfg(all(windows, any(feature = "windows-uwp", feature = "windows-wintun")))]
        return self.windows_egress.clone();
        #[cfg(not(any(
            all(target_os = "linux", feature = "tun"),
            all(windows, any(feature = "windows-uwp", feature = "windows-wintun"))
        )))]
        None
    }

    #[cfg(any(
        feature = "invoke",
        all(
            feature = "tun",
            any(target_os = "linux", target_vendor = "apple", windows, test)
        )
    ))]
    pub(crate) fn egress_changes(&self) -> Option<tokio::sync::watch::Receiver<u64>> {
        self.egress_manager()
            .map(EgressManager::subscribe)
            .or_else(|| {
                self.connection_reset
                    .as_deref()
                    .map(ConnectionReset::subscribe)
            })
    }

    pub(crate) fn egress_lease(&self, addr: SocketAddr) -> io::Result<Option<Lease>> {
        let Some(manager) = self.egress_manager() else {
            return Ok(None);
        };
        if addr.ip().to_canonical().is_loopback() && self.dns_binding.is_none() {
            return Ok(None);
        }
        #[cfg(all(feature = "tun", any(target_os = "linux", windows)))]
        if let Some(path) = &self.bound_path {
            path.check()?;
            if !path.for_destination(addr.ip()) || !path.permits_scope(addr) {
                return Err(io::ErrorKind::NetworkUnreachable.into());
            }
            return Ok(Some(path.clone()));
        }
        let explicit = self
            .dns_binding
            .as_ref()
            .map(|b| b.interface.as_ref())
            .or(self.egress.interface.as_deref());
        let path = if let Some(name) = explicit {
            #[cfg(all(target_os = "linux", feature = "tun"))]
            let index = interface_index(
                &std::ffi::CString::new(name).map_err(|_| io::ErrorKind::InvalidInput)?,
            )?;
            #[cfg(all(windows, any(feature = "windows-uwp", feature = "windows-wintun")))]
            let index = windows_egress::interface_index(name)?.get();
            #[cfg(not(any(
                all(target_os = "linux", feature = "tun"),
                all(windows, any(feature = "windows-uwp", feature = "windows-wintun"))
            )))]
            let index = {
                let _ = name;
                0
            };
            manager.select_on(addr.ip(), index)?
        } else {
            manager.select(addr.ip())?
        };
        if !path.permits_scope(addr) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(Some(path))
    }

    #[cfg(all(feature = "tun", any(target_os = "linux", windows)))]
    pub(super) async fn guard_setup<T>(
        &self,
        setup: impl Future<Output = io::Result<T>>,
    ) -> io::Result<T> {
        let Some(path) = &self.bound_path else {
            return setup.await;
        };
        tokio::select! {
            biased;
            () = path.revoked().cancelled() => Err(io::ErrorKind::NetworkUnreachable.into()),
            result = setup => result,
        }
    }

    #[cfg(all(feature = "tun", any(target_os = "linux", windows)))]
    pub(crate) fn pin_egress(&self, addr: SocketAddr) -> io::Result<Self> {
        let mut pinned = self.clone();
        let Some(path) = self.egress_lease(addr)? else {
            return Ok(pinned);
        };
        let route = path.route();
        if let Some(binding) = self.source_binding {
            let source = if addr.is_ipv6() {
                binding.ipv6.map(IpAddr::V6)
            } else {
                binding.ipv4.map(IpAddr::V4)
            };
            if source != Some(route.address) {
                return Err(io::ErrorKind::AddrNotAvailable.into());
            }
        }
        #[cfg(all(windows, feature = "windows-uwp"))]
        {
            let index = NonZeroU32::new(route.index).ok_or(io::ErrorKind::InvalidInput)?;
            pinned.interface_binding = Some(match route.address {
                IpAddr::V4(ip) => InterfaceBinding {
                    ipv4: Some((ip, index)),
                    ipv6: None,
                },
                IpAddr::V6(ip) => InterfaceBinding {
                    ipv4: None,
                    ipv6: Some((ip, index)),
                },
            });
            pinned.physical_adapter = Some(Arc::from(route.interface.as_str()));
        }
        #[cfg(all(windows, feature = "windows-wintun"))]
        {
            pinned.egress.interface = Some(Arc::from(route.interface.as_str()));
        }
        pinned.bound_path = Some(path);
        Ok(pinned)
    }
}
