//! Bounded physical paths for one authenticated QUIC connection.
#[cfg(all(
    feature = "interop-test-hy2-hop",
    any(unix, all(windows, feature = "windows-uwp", feature = "interop-test"))
))]
use super::hop_observer::{Generation, PathDriver};
use super::{bandwidth::Bandwidth, salamander, socket::WindowSocket};
#[cfg(not(all(
    feature = "interop-test-hy2-hop",
    any(unix, all(windows, feature = "windows-uwp", feature = "interop-test"))
)))]
use crate::transport::quic::DatagramDriver as PathDriver;
use crate::{
    config::Hysteria2OutboundConfig,
    dispatch::{DatagramBudget, DatagramTransport, DispatchError},
    outbound::{DatagramRequest, EstablishContext, UpstreamPath},
    security::StandardTlsClient,
    session::{DatagramSession, Destination},
    transport::quic::{self, DatagramSocket},
};
use std::{io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::time::Instant;

const QUIC_PAYLOAD: u16 = crate::limits::HY2_QUIC_PAYLOAD as u16;
const RETIRE_AFTER: Duration = Duration::from_secs(crate::limits::HY2_PATH_RETIRE_SECONDS as u64);

/// Borrow Realm preparation state without moving its cancellation/Stop owner.
pub(super) struct RealmSetup<'a> {
    pub tls: Option<&'a StandardTlsClient>,
    pub pending: &'a mut super::realm::Pending,
}

pub(super) struct Paths {
    config: Arc<Hysteria2OutboundConfig>,
    upstream: UpstreamPath,
    datagram: DatagramSession,
    context: EstablishContext,
    bandwidth: Arc<Bandwidth>,
    pub peer: SocketAddr,
    pub mtu: u16,
    current: Option<PathDriver>,
    retiring: Option<PathDriver>,
    current_socket: Option<Arc<DatagramSocket>>,
    #[cfg(all(
        feature = "interop-test-hy2-hop",
        any(unix, all(windows, feature = "windows-uwp", feature = "interop-test"))
    ))]
    observer: Option<Generation>,
}
impl Paths {
    #[allow(clippy::too_many_arguments)]
    pub async fn open(
        config: Arc<Hysteria2OutboundConfig>,
        upstream: UpstreamPath,
        server: &Destination,
        datagram: DatagramSession,
        context: EstablishContext,
        bandwidth: Arc<Bandwidth>,
        realm: RealmSetup<'_>,
        #[cfg(all(
            feature = "interop-test-hy2-hop",
            any(unix, all(windows, feature = "windows-uwp", feature = "interop-test"))
        ))]
        observer: Option<Generation>,
    ) -> Result<(Self, Arc<WindowSocket>), DispatchError> {
        let peer = if config.realm.is_some() {
            SocketAddr::from(([0, 0, 0, 0], config.port))
        } else {
            let destination = upstream.datagram_server(server, &context).await?;
            let peer = context.resolve_ip(&destination).await?;
            if matches!(destination, Destination::Domain { .. }) {
                upstream.capture_datagram_peer(peer, &context)?;
            }
            peer
        };
        let mut paths = Self {
            config,
            upstream,
            datagram,
            context,
            bandwidth,
            peer,
            mtu: 0,
            current: None,
            retiring: None,
            current_socket: None,
            #[cfg(all(
                feature = "interop-test-hy2-hop",
                any(unix, all(windows, feature = "windows-uwp", feature = "interop-test"))
            ))]
            observer,
        };
        let (socket, driver) = if let Some(options) = &paths.config.realm {
            let wire_mtu = paths.wire_mtu();
            let (raw, peer) = realm
                .pending
                .open(
                    options,
                    realm.tls,
                    &paths.upstream,
                    &paths.datagram,
                    &paths.context,
                    DatagramBudget::new(wire_mtu, wire_mtu),
                )
                .await?;
            paths.peer = peer;
            paths.attach_transport(raw, peer)?
        } else {
            paths.attach(&paths.context).await?
        };
        paths.current = Some(driver);
        paths.mtu = socket.budget().quic_payload_limit()?;
        paths.current_socket = Some(socket.clone());
        Ok((paths, WindowSocket::new(socket, None)))
    }
    fn physical_peer(&self) -> SocketAddr {
        let mut peer = self.peer;
        if let Some(hopping) = &self.config.hopping {
            peer.set_port(hopping.ports[rand::random_range(0..hopping.ports.len())]);
        }
        peer
    }
    fn interval(&self) -> Duration {
        let hopping = self.config.hopping.as_ref().unwrap();
        Duration::from_secs(u64::from(rand::random_range(
            hopping.min_seconds..=hopping.max_seconds,
        )))
    }
    async fn attach(
        &self,
        context: &EstablishContext,
    ) -> Result<(Arc<DatagramSocket>, PathDriver), DispatchError> {
        let wire_mtu = self.wire_mtu();
        let request = DatagramRequest::new(self.datagram.clone())
            .with_budget(DatagramBudget::new(wire_mtu, wire_mtu))
            .with_udp_receive_buffer_size(2 * 1024 * 1024);
        let raw = self.upstream.open_datagram(request, context).await?;
        self.attach_transport(raw, self.physical_peer())
    }
    fn wire_mtu(&self) -> u16 {
        if let Some(gecko) = &self.config.gecko {
            (QUIC_PAYLOAD + salamander::OVERHEAD).max(gecko.max_packet_size)
        } else {
            QUIC_PAYLOAD
                + if self.config.obfs_password.is_some() {
                    salamander::OVERHEAD
                } else {
                    0
                }
        }
    }
    fn uses_unpaced_ready_batch(&self) -> bool {
        #[cfg(all(target_vendor = "apple", feature = "tun"))]
        {
            let SocketAddr::V4(peer) = self.peer else {
                return false;
            };
            self.datagram.inbound == crate::session::InboundKind::Tun
                && self.config.hopping.is_some()
                && self.config.realm.is_none()
                && self.config.gecko.is_none()
                && self.config.obfs_password.is_none()
                && self.config.up == 0
                && !peer.ip().is_loopback()
                && self.config.address.parse::<std::net::Ipv4Addr>().ok() == Some(*peer.ip())
                && self.upstream.literal_direct_dialer(&self.peer).is_some()
        }
        #[cfg(not(all(target_vendor = "apple", feature = "tun")))]
        false
    }
    fn attach_transport(
        &self,
        raw: Box<dyn DatagramTransport>,
        physical_peer: SocketAddr,
    ) -> Result<(Arc<DatagramSocket>, PathDriver), DispatchError> {
        #[cfg(all(target_os = "android", feature = "inbound-http", feature = "tun"))]
        let network = self
            .config
            .hopping
            .as_ref()
            .and_then(|_| raw.android_network_revoked());
        #[cfg(not(all(target_os = "android", feature = "inbound-http", feature = "tun")))]
        let network = None;
        let raw = if self.uses_unpaced_ready_batch() {
            // A configured up of zero cannot negotiate a positive wire rate.
            // Keep the underlying Dialer's ready-packet batch available to QUIC.
            raw
        } else {
            self.bandwidth.wrap(raw, self.wire_mtu())
        };
        let raw = if let Some(options) = &self.config.gecko {
            super::gecko::wrap(
                raw,
                options.clone(),
                Destination::Ip(physical_peer),
                QUIC_PAYLOAD,
            )
        } else if let Some(password) = &self.config.obfs_password {
            salamander::wrap(raw, password)
        } else {
            raw
        };
        #[cfg(all(
            feature = "interop-test-hy2-hop",
            any(unix, all(windows, feature = "windows-uwp", feature = "interop-test"))
        ))]
        let path = self
            .observer
            .and_then(|observer| observer.path_start(self.peer, physical_peer));
        #[cfg(windows)]
        let attached = if self.datagram.inbound == crate::session::InboundKind::Tun
            && self.config.gecko.is_none()
            && self.upstream.permits_windows_udp_send_batch(physical_peer)
        {
            let _ = network;
            quic::attach_mapped_windows_udp_batch(
                raw,
                self.peer,
                physical_peer,
                DatagramBudget::new(QUIC_PAYLOAD, QUIC_PAYLOAD),
            )
        } else {
            quic::attach_mapped_on_network(
                raw,
                self.peer,
                physical_peer,
                DatagramBudget::new(QUIC_PAYLOAD, QUIC_PAYLOAD),
                network,
            )
        };
        #[cfg(not(windows))]
        let attached = quic::attach_mapped_on_network(
            raw,
            self.peer,
            physical_peer,
            DatagramBudget::new(QUIC_PAYLOAD, QUIC_PAYLOAD),
            network,
        );
        #[cfg(all(
            feature = "interop-test-hy2-hop",
            any(unix, all(windows, feature = "windows-uwp", feature = "interop-test"))
        ))]
        let attached = PathDriver::attach(attached, path);
        Ok(attached?)
    }
    pub async fn hopping(&mut self, endpoint: &quinn::Endpoint) -> Result<(), DispatchError> {
        if self.config.hopping.is_none() {
            return std::future::pending().await;
        }
        // The first socket has now authenticated: all lazy upstream choices
        // are known. Never sample the live group again for this connection.
        self.context = self.context.authenticated_continuation();
        let mut next = Instant::now() + self.interval();
        loop {
            tokio::time::sleep_until(next).await;
            let context = self.context.authenticated_continuation();
            let (socket, driver) = context
                .run("Hysteria2 hop path", self.attach(&context))
                .await?;
            self.retiring = Some(driver);
            if socket.budget().quic_payload_limit()? < self.mtu {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Hysteria2 hop path budget decreased",
                )
                .into());
            }
            let old = self.current_socket.replace(socket.clone()).unwrap();
            let window = WindowSocket::new(socket, Some(old));
            endpoint.rebind_abstract(window.clone())?;
            std::mem::swap(&mut self.current, &mut self.retiring);
            // Measure the next interval from the switch, not from the end of
            // retirement, so the grace period never stretches configured hops.
            next = Instant::now() + self.interval();
            tokio::time::sleep(RETIRE_AFTER).await;
            window.retire_previous();
            // Keep ownership while joining. If node Stop cancels this future,
            // stop() resumes the same join rather than losing an aborted task.
            self.retiring.as_mut().unwrap().join().await?;
            self.retiring.take();
        }
    }
    pub async fn stop(&mut self) {
        let current = async {
            if let Some(driver) = self.current.as_mut() {
                let _ = driver.join().await;
            }
        };
        let retiring = async {
            if let Some(driver) = self.retiring.as_mut() {
                let _ = driver.join().await;
            }
        };
        tokio::join!(current, retiring);
        self.current.take();
        self.retiring.take();
    }
}
