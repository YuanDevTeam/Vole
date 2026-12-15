//! Session-owned admission for reusing a TCP connection pinned to an on-link route.

use std::{
    ffi::c_void,
    net::{Ipv4Addr, SocketAddrV4},
    sync::Arc,
};
use tokio_util::sync::CancellationToken;
use windows::{
    Win32::{
        Foundation::{HANDLE, NO_ERROR, WIN32_ERROR},
        NetworkManagement::{
            IpHelper::{
                CancelMibChangeNotify2, GetBestRoute2, GetIfEntry2Ex, GetUnicastIpAddressEntry,
                MIB_IF_ROW2, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
                MIB_UNICASTIPADDRESS_ROW, MibIfEntryNormalWithoutStatistics,
                NotifyIpInterfaceChange, NotifyRouteChange2, NotifyUnicastIpAddressChange,
            },
            Ndis::{IfOperStatusUp, NET_LUID_LH},
        },
        Networking::WinSock::{AF_INET, IN_ADDR, IN_ADDR_0, SOCKADDR_IN, SOCKADDR_INET},
    },
    core::GUID,
};

use super::packet_channel::{AddressBindingV4, PhysicalBinding};

#[cfg(all(feature = "inbound-http", feature = "tun"))]
mod stream;

#[derive(Debug)]
struct InterfaceEpoch {
    #[cfg(test)]
    memory_prefix: Option<ConnectedRoute>,
    guid: GUID,
    luid: u64,
    index: u32,
    source: Ipv4Addr,
    cancellation: CancellationToken,
}

impl InterfaceEpoch {
    fn identify(binding: &AddressBindingV4, expected_guid: Option<GUID>) -> Option<Self> {
        let mut interface = MIB_IF_ROW2 {
            InterfaceIndex: binding.interface_index,
            ..Default::default()
        };
        // SAFETY: This is an initialized in/out row keyed by the Provider's interface index.
        let status = unsafe { GetIfEntry2Ex(MibIfEntryNormalWithoutStatistics, &mut interface) };
        let luid = luid_value(interface.InterfaceLuid);
        if status != NO_ERROR
            || interface.InterfaceIndex != binding.interface_index
            || interface.OperStatus != IfOperStatusUp
            || luid == 0
            || expected_guid.is_some_and(|guid| guid != interface.InterfaceGuid)
        {
            return None;
        }
        let mut address = MIB_UNICASTIPADDRESS_ROW {
            Address: socket_address(binding.source),
            InterfaceLuid: interface.InterfaceLuid,
            InterfaceIndex: interface.InterfaceIndex,
            ..Default::default()
        };
        // SAFETY: The row has the bound IPv4 address and interface identity as its keys.
        let status = unsafe { GetUnicastIpAddressEntry(&mut address) };
        if status != NO_ERROR
            || address.InterfaceIndex != interface.InterfaceIndex
            || luid_value(address.InterfaceLuid) != luid
            || ipv4(address.Address) != Some(binding.source)
        {
            return None;
        }
        Some(Self {
            #[cfg(test)]
            memory_prefix: None,
            guid: interface.InterfaceGuid,
            luid,
            index: interface.InterfaceIndex,
            source: binding.source,
            cancellation: CancellationToken::new(),
        })
    }
}

pub(crate) struct WindowsRouteEpoch {
    interfaces: Vec<Arc<InterfaceEpoch>>,
}

impl WindowsRouteEpoch {
    pub(crate) fn is_active(&self) -> bool {
        self.interfaces
            .iter()
            .any(|interface| !interface.cancellation.is_cancelled())
    }

    pub(crate) fn lease(
        &self,
        peer: SocketAddrV4,
        source: Ipv4Addr,
        index: u32,
    ) -> Option<WindowsRouteLease> {
        let interface = self
            .interfaces
            .iter()
            .find(|interface| interface.source == source && interface.index == index)?;
        if interface.cancellation.is_cancelled() {
            return None;
        }
        let proof = connected_route(interface, *peer.ip())?;
        if interface.cancellation.is_cancelled() {
            return None;
        }
        Some(WindowsRouteLease {
            peer,
            interface: Arc::clone(interface),
            proof,
        })
    }

    fn invalidate(&self, changed: Option<(u64, u32)>) {
        for interface in &self.interfaces {
            if changed.is_none_or(|(luid, index)| {
                (luid == 0 && index == 0) || luid == interface.luid || index == interface.index
            }) {
                interface.cancellation.cancel();
            }
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct WindowsRouteLease {
    peer: SocketAddrV4,
    interface: Arc<InterfaceEpoch>,
    proof: ConnectedRoute,
}

impl WindowsRouteLease {
    #[cfg(all(
        feature = "outbound-vless",
        feature = "sing-mux",
        feature = "inbound-http",
        feature = "tun"
    ))]
    pub(crate) fn current_mux_peer(
        &self,
        remote: std::net::SocketAddr,
    ) -> Option<(std::net::SocketAddr, u32)> {
        if remote != std::net::SocketAddr::V4(self.peer) || self.cancellation().is_cancelled() {
            return None;
        }
        let proof = connected_route(&self.interface, *self.peer.ip())?;
        (proof == self.proof && !self.cancellation().is_cancelled())
            .then_some((remote, self.interface.index))
    }

    #[cfg(all(feature = "inbound-http", feature = "tun"))]
    pub(crate) fn matches_peer(&self, peer: std::net::SocketAddr) -> bool {
        peer == std::net::SocketAddr::V4(self.peer) && self.verify_current().is_ok()
    }

    #[cfg(all(feature = "inbound-http", feature = "tun"))]
    pub(crate) fn verify_current(&self) -> std::io::Result<()> {
        if !self.cancellation().is_cancelled()
            && connected_route(&self.interface, *self.peer.ip()) == Some(self.proof)
            && !self.cancellation().is_cancelled()
        {
            Ok(())
        } else {
            Err(std::io::Error::from(std::io::ErrorKind::ConnectionAborted))
        }
    }

    /// A route notification revokes both outstanding establishment and retained IO.
    #[cfg(all(feature = "inbound-http", feature = "tun"))]
    pub(crate) async fn connect_http(
        &self,
        connect: impl std::future::Future<
            Output = Result<crate::dispatch::BoxStream, crate::dispatch::DispatchError>,
        >,
    ) -> Result<crate::dispatch::BoxStream, crate::dispatch::DispatchError> {
        self.verify_current()?;
        let stream = tokio::select! { biased;
            () = self.cancellation().cancelled() => return Err(std::io::Error::from(std::io::ErrorKind::ConnectionAborted).into()),
            result = connect => result?,
        };
        self.verify_current()?;
        Ok(Box::new(stream::RouteStream::new(
            stream,
            self.cancellation(),
        )))
    }

    pub(crate) fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.interface, &other.interface)
            && self.peer == other.peer
            && self.proof == other.proof
            && !self.cancellation().is_cancelled()
    }

    #[cfg(feature = "inbound-http")]
    pub(crate) fn http_reuse_key(&self) -> crate::dispatch::HttpTcpReuseKey {
        crate::dispatch::HttpTcpReuseKey::new((
            self.peer,
            self.proof.prefix,
            self.proof.prefix_length,
        ))
        .with_generation(Arc::clone(&self.interface))
        .with_winrt_revocation(self.cancellation())
    }

    pub(crate) fn shares_interface(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.interface, &other.interface) && !self.cancellation().is_cancelled()
    }

    #[cfg(feature = "inbound-http")]
    pub(crate) fn http_download_reuse_key(
        &self,
        download: &Self,
    ) -> Option<crate::dispatch::HttpTcpReuseKey> {
        // Both private QUIC drivers observe this same physical interface lifetime.
        self.shares_interface(download).then(|| {
            crate::dispatch::HttpTcpReuseKey::new((
                self.peer,
                self.proof,
                download.peer,
                download.proof,
            ))
            .with_generation(Arc::clone(&self.interface))
            .with_winrt_revocation(self.cancellation())
        })
    }

    pub(crate) fn cancellation(&self) -> &CancellationToken {
        &self.interface.cancellation
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ConnectedRoute {
    prefix: Ipv4Addr,
    prefix_length: u8,
}

fn connected_route(interface: &InterfaceEpoch, peer: Ipv4Addr) -> Option<ConnectedRoute> {
    #[cfg(test)]
    if let Some(prefix) = interface.memory_prefix {
        let mut row = MIB_IPFORWARD_ROW2 {
            InterfaceLuid: NET_LUID_LH {
                Value: interface.luid,
            },
            InterfaceIndex: interface.index,
            NextHop: socket_address(Ipv4Addr::UNSPECIFIED),
            ..Default::default()
        };
        row.DestinationPrefix.Prefix = socket_address(prefix.prefix);
        row.DestinationPrefix.PrefixLength = prefix.prefix_length;
        return verify_connected_route(interface, peer, &row, socket_address(interface.source));
    }
    let luid = NET_LUID_LH {
        Value: interface.luid,
    };
    let source = socket_address(interface.source);
    let destination = socket_address(peer);
    let mut route = MIB_IPFORWARD_ROW2::default();
    let mut best_source = SOCKADDR_INET::default();
    // SAFETY: All inputs and the two output objects remain valid for the synchronous call.
    let status = unsafe {
        GetBestRoute2(
            Some(&luid),
            interface.index,
            Some(&source),
            &destination,
            0,
            &mut route,
            &mut best_source,
        )
    };
    if status != NO_ERROR {
        return None;
    }
    verify_connected_route(interface, peer, &route, best_source)
}

fn verify_connected_route(
    interface: &InterfaceEpoch,
    peer: Ipv4Addr,
    route: &MIB_IPFORWARD_ROW2,
    best_source: SOCKADDR_INET,
) -> Option<ConnectedRoute> {
    let prefix = ipv4(route.DestinationPrefix.Prefix)?;
    let prefix_length = route.DestinationPrefix.PrefixLength;
    if route.Loopback
        || route.InterfaceIndex != interface.index
        || luid_value(route.InterfaceLuid) != interface.luid
        || ipv4(best_source) != Some(interface.source)
        || ipv4(route.NextHop) != Some(Ipv4Addr::UNSPECIFIED)
        || !(1..=32).contains(&prefix_length)
    {
        return None;
    }
    let mask = u32::MAX << (32 - prefix_length);
    ((u32::from(peer) & mask) == (u32::from(prefix) & mask)).then_some(ConnectedRoute {
        prefix,
        prefix_length,
    })
}

fn socket_address(address: Ipv4Addr) -> SOCKADDR_INET {
    let mut socket = SOCKADDR_INET::default();
    socket.Ipv4 = SOCKADDR_IN {
        sin_family: AF_INET,
        sin_addr: IN_ADDR {
            S_un: IN_ADDR_0 {
                S_addr: u32::from_ne_bytes(address.octets()),
            },
        },
        ..Default::default()
    };
    socket
}

fn ipv4(address: SOCKADDR_INET) -> Option<Ipv4Addr> {
    // SAFETY: Both address variants share their first family field. Only the IPv4 tag
    // permits reading the IPv4 member; the address's bytes are in network order.
    unsafe {
        (address.si_family == AF_INET)
            .then(|| Ipv4Addr::from(address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()))
    }
}

fn luid_value(luid: NET_LUID_LH) -> u64 {
    // SAFETY: Value is the integer representation of the same initialized LUID bits.
    unsafe { luid.Value }
}

/// The Session Host owns the handles. Dialer clones own only the admission epoch.
pub(crate) struct WindowsRouteMonitor {
    epoch: Arc<WindowsRouteEpoch>,
    notifications: Vec<Notification>,
}

impl WindowsRouteMonitor {
    pub(crate) fn start(binding: &PhysicalBinding) -> Option<Self> {
        let mut interfaces = Vec::new();
        if let Some(bound) = binding.ipv4.as_ref()
            && let Ok(guid) = GUID::try_from(binding.adapter_id.as_str())
            && let Some(interface) = InterfaceEpoch::identify(bound, Some(guid))
        {
            interfaces.push(Arc::new(interface));
        }
        #[cfg(feature = "interop-test")]
        if let Some(bound) = &binding.test_ipv4_egress
            && let Some(interface) = InterfaceEpoch::identify(&bound.binding, None)
        {
            interfaces.push(Arc::new(interface));
        }
        if interfaces.is_empty() {
            return None;
        }
        let mut monitor = Self {
            epoch: Arc::new(WindowsRouteEpoch { interfaces }),
            notifications: Vec::with_capacity(3),
        };
        // SAFETY: Each successful registration owns one Arc reference until cancellation.
        monitor.register(|context, handle| unsafe {
            NotifyRouteChange2(AF_INET, Some(route_changed), context, false, handle)
        })?;
        monitor.register(|context, handle| unsafe {
            NotifyIpInterfaceChange(
                AF_INET,
                Some(interface_changed),
                Some(context),
                false,
                handle,
            )
        })?;
        monitor.register(|context, handle| unsafe {
            NotifyUnicastIpAddressChange(
                AF_INET,
                Some(address_changed),
                Some(context),
                false,
                handle,
            )
        })?;
        // A binding may have changed between the startup snapshot and registration.
        for interface in &monitor.epoch.interfaces {
            let binding = AddressBindingV4 {
                source: interface.source,
                interface_index: interface.index,
            };
            if InterfaceEpoch::identify(&binding, Some(interface.guid))
                .is_none_or(|current| current.luid != interface.luid)
            {
                interface.cancellation.cancel();
            }
        }
        Some(monitor)
    }

    pub(crate) fn epoch(&self) -> Arc<WindowsRouteEpoch> {
        Arc::clone(&self.epoch)
    }

    fn register(
        &mut self,
        register: impl FnOnce(*const c_void, *mut HANDLE) -> WIN32_ERROR,
    ) -> Option<()> {
        let context = Arc::into_raw(Arc::clone(&self.epoch));
        let mut handle = HANDLE::default();
        if register(context.cast(), &mut handle) != NO_ERROR {
            // SAFETY: A failed registration has no callbacks and did not consume this Arc.
            drop(unsafe { Arc::from_raw(context) });
            return None;
        }
        self.notifications.push(Notification { handle, context });
        Some(())
    }
}

impl Drop for WindowsRouteMonitor {
    fn drop(&mut self) {
        self.epoch.invalidate(None);
    }
}

struct Notification {
    handle: HANDLE,
    context: *const WindowsRouteEpoch,
}

impl Drop for Notification {
    fn drop(&mut self) {
        // SAFETY: The Session Host owns the registration and cancels outside its callback.
        if unsafe { CancelMibChangeNotify2(self.handle) } == NO_ERROR {
            // SAFETY: Cancellation joined all callbacks and the registration held one Arc.
            drop(unsafe { Arc::from_raw(self.context) });
        }
        // If deregistration fails, the canceled epoch must remain valid until process exit.
    }
}

macro_rules! mib_change_callback {
    ($name:ident, $row:ty) => {
        unsafe extern "system" fn $name(
            context: *const c_void,
            row: *const $row,
            _: MIB_NOTIFICATION_TYPE,
        ) {
            // SAFETY: A live registration holds the context and Windows owns the row for this call.
            let changed = unsafe { row.as_ref() }
                .map(|row| (luid_value(row.InterfaceLuid), row.InterfaceIndex));
            unsafe { &*context.cast::<WindowsRouteEpoch>() }.invalidate(changed);
        }
    };
}

mib_change_callback!(route_changed, MIB_IPFORWARD_ROW2);
mib_change_callback!(interface_changed, MIB_IPINTERFACE_ROW);
mib_change_callback!(address_changed, MIB_UNICASTIPADDRESS_ROW);

#[cfg(test)]
pub(crate) fn memory_dialer() -> (crate::dialer::Dialer, CancellationToken) {
    let source = Ipv4Addr::new(192, 0, 2, 3);
    let index = std::num::NonZeroU32::new(9).unwrap();
    let cancellation = CancellationToken::new();
    let interface = InterfaceEpoch {
        guid: GUID::zeroed(),
        luid: 17,
        index: index.get(),
        source,
        cancellation: cancellation.clone(),
        memory_prefix: Some(ConnectedRoute {
            prefix: Ipv4Addr::new(192, 0, 2, 0),
            prefix_length: 24,
        }),
    };
    let dialer = crate::dialer::Dialer::default()
        .with_windows_interface(Some((source, index)), None)
        .with_windows_route_epoch(Arc::new(WindowsRouteEpoch {
            interfaces: vec![Arc::new(interface)],
        }));
    (dialer, cancellation)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn interface(luid: u64, index: u32) -> Arc<InterfaceEpoch> {
        Arc::new(InterfaceEpoch {
            memory_prefix: None,
            guid: GUID::zeroed(),
            luid,
            index,
            source: Ipv4Addr::new(192, 0, 2, 3),
            cancellation: CancellationToken::new(),
        })
    }

    #[test]
    fn checks_the_on_link_route_and_returned_binding() {
        let interface = interface(17, 9);
        let peer = Ipv4Addr::new(192, 0, 2, 5);
        let source = socket_address(interface.source);
        let mut route = MIB_IPFORWARD_ROW2 {
            InterfaceLuid: NET_LUID_LH { Value: 17 },
            InterfaceIndex: 9,
            NextHop: socket_address(Ipv4Addr::UNSPECIFIED),
            ..Default::default()
        };
        route.DestinationPrefix.Prefix = socket_address(Ipv4Addr::new(192, 0, 2, 0));
        route.DestinationPrefix.PrefixLength = 24;
        assert!(verify_connected_route(&interface, peer, &route, source).is_some());
        assert!(verify_connected_route(&interface, peer, &route, socket_address(peer)).is_none());
        route.InterfaceIndex = 10;
        assert!(verify_connected_route(&interface, peer, &route, source).is_none());
        route.InterfaceIndex = 9;
        route.NextHop = socket_address(Ipv4Addr::new(192, 0, 2, 1));
        assert!(verify_connected_route(&interface, peer, &route, source).is_none());
        route.NextHop = socket_address(Ipv4Addr::UNSPECIFIED);
        route.DestinationPrefix.PrefixLength = 0;
        assert!(verify_connected_route(&interface, peer, &route, source).is_none());
    }

    #[cfg(all(feature = "inbound-http", feature = "tun"))]
    #[tokio::test]
    async fn bound_http_revocation_invalidates_keys_and_wakes_both_halves() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        async fn spawn_pending<F>(operation: F) -> tokio::task::JoinHandle<F::Output>
        where
            F: Future + Send + 'static,
            F::Output: Send,
        {
            let (ready, registered) = tokio::sync::oneshot::channel();
            let task = tokio::spawn(async move {
                tokio::pin!(operation);
                let mut ready = Some(ready);
                std::future::poll_fn(|cx| {
                    let result = operation.as_mut().poll(cx);
                    if let Some(ready) = ready.take() {
                        assert!(result.is_pending());
                        ready.send(()).unwrap();
                    }
                    result
                })
                .await
            });
            registered.await.unwrap();
            task
        }

        let (dialer, revoked) = memory_dialer();
        let lease = dialer
            .windows_route_lease("192.0.2.10:443".parse().unwrap())
            .unwrap();
        let key = lease.http_reuse_key();
        let (io, _held_peer) = tokio::io::duplex(1);
        let mut stream = lease
            .connect_http(async { Ok(Box::new(io) as crate::dispatch::BoxStream) })
            .await
            .unwrap();
        stream.write_all(b"x").await.unwrap();
        let (mut reader, mut writer) = tokio::io::split(stream);
        let read = spawn_pending(async move { reader.read_u8().await }).await;
        let write = spawn_pending(async move { writer.write_all(b"y").await }).await;
        revoked.cancel();
        assert!(!key.same(&lease.http_reuse_key()));
        let (read, write) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            tokio::join!(read, write)
        })
        .await
        .unwrap();
        assert_eq!(
            read.unwrap().unwrap_err().kind(),
            std::io::ErrorKind::ConnectionAborted
        );
        assert_eq!(
            write.unwrap().unwrap_err().kind(),
            std::io::ErrorKind::ConnectionAborted
        );
        assert!(
            lease
                .connect_http(async { panic!("revoked plan tried to dial") })
                .await
                .is_err()
        );

        let (dialer, revoked) = memory_dialer();
        let lease = dialer
            .windows_route_lease("192.0.2.10:443".parse().unwrap())
            .unwrap();
        assert!(
            lease
                .connect_http(async {
                    revoked.cancel();
                    Ok(Box::new(tokio::io::duplex(1).0) as crate::dispatch::BoxStream)
                })
                .await
                .is_err()
        );
    }

    #[test]
    fn retires_only_the_affected_interface_and_lifetime() {
        let first = interface(17, 9);
        let second = interface(18, 10);
        let epoch = WindowsRouteEpoch {
            interfaces: vec![Arc::clone(&first), Arc::clone(&second)],
        };
        let lease = WindowsRouteLease {
            peer: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 5), 443),
            interface: Arc::clone(&first),
            proof: ConnectedRoute {
                prefix: Ipv4Addr::new(192, 0, 2, 0),
                prefix_length: 24,
            },
        };
        let other_session = WindowsRouteLease {
            interface: interface(17, 9),
            ..lease.clone()
        };
        #[cfg(all(
            feature = "outbound-vless",
            feature = "sing-mux",
            feature = "inbound-http",
            feature = "tun"
        ))]
        assert!(
            lease
                .current_mux_peer(SocketAddrV4::new(*lease.peer.ip(), 8443).into())
                .is_none()
        );
        #[cfg(feature = "inbound-http")]
        {
            let key = lease.http_reuse_key();
            assert!(key.same(&lease.clone().http_reuse_key()));
            assert!(!key.same(&other_session.http_reuse_key()));
            let mut changed = lease.clone();
            changed.peer.set_port(8443);
            assert!(!key.same(&changed.http_reuse_key()));
            let pair = lease.http_download_reuse_key(&changed).unwrap();
            assert!(pair.same(&lease.http_download_reuse_key(&changed).unwrap()));
            assert!(!pair.same(&changed.http_download_reuse_key(&lease).unwrap()));
            assert!(!pair.same(&key));
            assert!(lease.http_download_reuse_key(&other_session).is_none());
            changed.proof.prefix_length = 25;
            assert!(!pair.same(&lease.http_download_reuse_key(&changed).unwrap()));
            let mut changed = lease.clone();
            changed.proof.prefix_length = 25;
            assert!(!key.same(&changed.http_reuse_key()));
        }
        assert!(!lease.same(&other_session));
        epoch.invalidate(Some((99, 99)));
        assert!(lease.same(&lease.clone()));
        epoch.invalidate(Some((17, 99)));
        assert!(lease.cancellation().is_cancelled());
        #[cfg(all(
            feature = "outbound-vless",
            feature = "sing-mux",
            feature = "inbound-http",
            feature = "tun"
        ))]
        assert!(lease.current_mux_peer(lease.peer.into()).is_none());
        assert!(!lease.same(&lease.clone()));
        #[cfg(feature = "inbound-http")]
        assert!(lease.http_download_reuse_key(&lease).is_none());
        assert!(!second.cancellation.is_cancelled());
        epoch.invalidate(None);
        assert!(second.cancellation.is_cancelled());
    }
}
