use std::{
    io,
    net::SocketAddr,
    sync::Arc,
    task::{Context, Poll},
};

use crate::dialer::PhysicalDatagram as UdpSocket;
use async_trait::async_trait;
use bytes::Bytes;

use crate::{
    dialer::{Dialer, UdpSocketOptions},
    dispatch::{BoxStream, DatagramTransport, DispatchError, Dispatcher},
    session::{Datagram, DatagramSession, Destination, StreamSession},
};

use super::{ConnectedStream, DatagramRequest, EstablishContext, OutboundConnector};

#[cfg(any(target_vendor = "apple", windows))]
#[path = "direct_send_batch.rs"]
mod send_batch;

#[cfg(all(
    target_vendor = "apple",
    any(
        feature = "outbound-masque",
        feature = "outbound-wireguard",
        feature = "outbound-tuic"
    )
))]
#[path = "direct_fixed_peer.rs"]
mod fixed_peer;

/// Built-in DIRECT action. Domain destinations must be resolved and pinned by
/// the routing layer before they reach this dispatcher.
#[derive(Debug, Clone)]
pub struct DirectOutbound {
    dialer: Dialer,
}

impl DirectOutbound {
    #[must_use]
    pub const fn new(dialer: Dialer) -> Self {
        #[cfg(target_os = "android")]
        let dialer = dialer.with_bound_direct_tcp();
        Self { dialer }
    }

    fn unconnected_datagram(
        &self,
        request: &DatagramRequest,
        options: UdpSocketOptions,
    ) -> Box<dyn DatagramTransport> {
        crate::dispatch::bound_datagram(
            Box::new(DirectDatagramTransport::new(
                self.dialer.clone(),
                usize::from(request.max_response_payload_size()),
                options,
            )),
            request.budget(),
        )
    }

    /// Prepare one dedicated fixed-peer UDP path, without opening a socket.
    #[cfg(all(
        target_vendor = "apple",
        any(
            feature = "outbound-masque",
            feature = "outbound-wireguard",
            feature = "outbound-tuic"
        )
    ))]
    pub(super) fn open_fixed_datagram(
        &self,
        request: DatagramRequest,
        peer: SocketAddr,
    ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
        let mut transport = DirectDatagramTransport::new(
            self.dialer.clone(),
            usize::from(request.max_response_payload_size()),
            request.udp_socket_options(),
        );
        transport.fixed_peer = Some(fixed_peer::Path::new(peer)?);
        Ok(crate::dispatch::bound_datagram(
            Box::new(transport),
            request.budget(),
        ))
    }
}

#[async_trait]
impl Dispatcher for DirectOutbound {
    #[cfg(feature = "inbound-http")]
    fn permits_http_tcp_reuse(&self) -> bool {
        self.dialer.permits_static_direct_http_reuse() && !self.dialer.http_reuse_cancelled()
    }

    #[cfg(all(feature = "inbound-http", feature = "tun"))]
    fn may_prepare_bound_http_leaf(&self) -> bool {
        super::bound_route::BoundRouteLease::is_bound_http_platform()
    }

    #[cfg(all(feature = "inbound-http", feature = "tun"))]
    async fn prepare_http_tcp(
        &self,
        session: StreamSession,
    ) -> Result<Option<Box<dyn crate::dispatch::HttpTcpPlan>>, DispatchError> {
        if session.inbound != crate::session::InboundKind::Tun {
            return Ok(None);
        }
        let Destination::Ip(peer) = session.destination else {
            return Ok(None);
        };
        let Some((dialer, route)) = self.dialer.acquire_bound_http_direct(peer) else {
            return Ok(None);
        };
        let outbound = Self::new(dialer);
        Ok(Some(Box::new(super::connector::BoundHttpTcpPlan::new(
            route.direct_reuse_key(),
            move || async move {
                route
                    .connect_http(async {
                        let stream = outbound
                            .connect_stream(session, &EstablishContext::default())
                            .await?;
                        if stream.effective_peer != Destination::Ip(peer) {
                            return Err(DispatchError::NotAllowed);
                        }
                        Ok(stream.io)
                    })
                    .await
            },
        ))))
    }

    fn is_direct(&self) -> bool {
        true
    }

    async fn connect_tcp(&self, session: StreamSession) -> Result<BoxStream, DispatchError> {
        OutboundConnector::connect_stream(self, session, &EstablishContext::default())
            .await
            .map(|connected| connected.io)
    }

    async fn open_datagram(
        &self,
        session: DatagramSession,
    ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
        let request = DatagramRequest::new(session);
        #[cfg(target_os = "android")]
        let request = if request.session.inbound == crate::session::InboundKind::Tun {
            request.with_udp_receive_buffer_size(2 * 1024 * 1024)
        } else {
            request
        };
        let options = request.udp_socket_options();
        // Scope the hint to routed DIRECT business and keep protocol carriers
        // on OutboundConnector::open_datagram and open_fixed_datagram unchanged.
        #[cfg(target_vendor = "apple")]
        let options = UdpSocketOptions {
            min_receive_buffer: (request.session.inbound == crate::session::InboundKind::Tun)
                .then_some(512 * 1024),
            ..options
        };
        Ok(self.unconnected_datagram(&request, options))
    }
}

#[async_trait]
impl OutboundConnector for DirectOutbound {
    fn is_direct(&self) -> bool {
        true
    }

    #[cfg(any(
        feature = "invoke",
        all(
            feature = "tun",
            any(target_os = "linux", target_vendor = "apple", windows, test)
        )
    ))]
    fn capture_datagram_peer(&self, peer: std::net::SocketAddr) -> Result<(), DispatchError> {
        self.dialer.capture_datagram_peer(peer)?;
        Ok(())
    }

    async fn connect_stream(
        &self,
        session: StreamSession,
        context: &EstablishContext,
    ) -> Result<ConnectedStream, DispatchError> {
        let Destination::Ip(address) = session.destination else {
            return Err(DispatchError::HostUnreachable);
        };
        let stream = context
            .run_io("direct TCP connect", self.dialer.connect_address(address))
            .await?;
        let effective_peer = Destination::Ip(stream.peer_addr().map_err(DispatchError::from)?);
        let io: BoxStream = Box::new(stream);
        #[cfg(target_os = "android")]
        let io: BoxStream = match self.dialer.bound_android_network() {
            Some((_, revoked)) => Box::new(super::owned_stream::OwnedStream::new(
                io,
                revoked.child_token(),
            )),
            None => io,
        };
        Ok(ConnectedStream { io, effective_peer })
    }

    async fn open_datagram(
        &self,
        request: DatagramRequest,
        _context: &EstablishContext,
    ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
        Ok(self.unconnected_datagram(&request, request.udp_socket_options()))
    }
}

struct DirectDatagramTransport {
    dialer: Dialer,
    sockets: Vec<SocketEntry>,
    max_response_payload_size: usize,
    socket_options: crate::dialer::UdpSocketOptions,
    receive_buffer: Vec<u8>,
    receive_cursor: usize,
    #[cfg(all(
        target_vendor = "apple",
        any(
            feature = "outbound-masque",
            feature = "outbound-wireguard",
            feature = "outbound-tuic"
        )
    ))]
    fixed_peer: Option<fixed_peer::Path<UdpSocket>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct UdpSocketClass {
    ipv6: bool,
    loopback: bool,
    #[cfg(all(windows, feature = "windows-uwp", feature = "interop-test"))]
    test_ipv4_egress: bool,
}

struct SocketEntry {
    class: UdpSocketClass,
    socket: Arc<UdpSocket>,
    #[cfg(any(
        feature = "invoke",
        all(
            feature = "tun",
            any(target_os = "linux", target_vendor = "apple", windows, test)
        )
    ))]
    revoked: Option<std::pin::Pin<Box<tokio_util::sync::WaitForCancellationFutureOwned>>>,
}

impl SocketEntry {
    fn new(class: UdpSocketClass, socket: Arc<UdpSocket>) -> Self {
        Self {
            class,
            #[cfg(any(
                feature = "invoke",
                all(
                    feature = "tun",
                    any(target_os = "linux", target_vendor = "apple", windows, test)
                )
            ))]
            revoked: socket
                .path()
                .map(|p| Box::pin(p.revoked().clone().cancelled_owned())),
            socket,
        }
    }
}

impl DirectDatagramTransport {
    fn new(
        dialer: Dialer,
        max_response_payload_size: usize,
        socket_options: crate::dialer::UdpSocketOptions,
    ) -> Self {
        Self {
            dialer,
            sockets: Vec::with_capacity(4),
            max_response_payload_size,
            socket_options,
            receive_buffer: Vec::new(),
            receive_cursor: 0,
            #[cfg(all(
                target_vendor = "apple",
                any(
                    feature = "outbound-masque",
                    feature = "outbound-wireguard",
                    feature = "outbound-tuic"
                )
            ))]
            fixed_peer: None,
        }
    }

    fn socket_class(&self, address: SocketAddr) -> UdpSocketClass {
        UdpSocketClass {
            ipv6: address.is_ipv6(),
            loopback: address.ip().is_loopback(),
            #[cfg(all(windows, feature = "windows-uwp", feature = "interop-test"))]
            test_ipv4_egress: self.dialer.uses_test_ipv4_egress(address),
        }
    }

    fn same_path(&self, socket: &UdpSocket, address: SocketAddr) -> bool {
        #[cfg(any(
            feature = "invoke",
            all(
                feature = "tun",
                any(target_os = "linux", target_vendor = "apple", windows, test)
            )
        ))]
        if let Some(path) = socket.path() {
            if !path.is_current() {
                return false;
            }
            if let Some(manager) = self.dialer.egress_manager() {
                return path.permits_scope(address) && manager.permits_datagram(path, address.ip());
            }
            return true;
        }
        let _ = (address, socket);
        true
    }

    async fn socket_for(&mut self, address: SocketAddr) -> Result<&UdpSocket, DispatchError> {
        let class = self.socket_class(address);
        #[cfg(any(
            feature = "invoke",
            all(
                feature = "tun",
                any(target_os = "linux", target_vendor = "apple", windows, test)
            )
        ))]
        {
            let mut revoked = false;
            self.sockets.retain(|entry| {
                if let Some(path) = entry.socket.path() {
                    if path.revoked().is_cancelled() {
                        revoked = true;
                        return false;
                    }
                    return path.is_current();
                }
                true
            });
            if revoked {
                return Err(DispatchError::from(io::Error::from(
                    io::ErrorKind::ConnectionAborted,
                )));
            }
        }
        if let Some(index) = self
            .sockets
            .iter()
            .position(|entry| entry.class == class && self.same_path(&entry.socket, address))
        {
            return Ok(&self.sockets[index].socket);
        }
        let socket = self
            .dialer
            .bind_udp_for_with_options(address, self.socket_options)
            .await
            .map_err(DispatchError::from)?;
        self.sockets.push(SocketEntry::new(class, Arc::new(socket)));
        Ok(&self
            .sockets
            .last()
            .expect("direct UDP socket was inserted")
            .socket)
    }

    async fn send_on(
        socket: &UdpSocket,
        payload: &[u8],
        address: SocketAddr,
    ) -> Result<(), DispatchError> {
        Self::finish_send(payload.len(), socket.send_to(payload, address)).await
    }

    #[cfg(all(
        target_vendor = "apple",
        any(
            feature = "outbound-masque",
            feature = "outbound-wireguard",
            feature = "outbound-tuic"
        )
    ))]
    async fn send_connected(socket: &UdpSocket, payload: &[u8]) -> Result<(), DispatchError> {
        Self::finish_send(payload.len(), socket.send(payload)).await
    }

    async fn finish_send(
        expected: usize,
        send: impl std::future::Future<Output = io::Result<usize>>,
    ) -> Result<(), DispatchError> {
        let written = send.await.map_err(DispatchError::from)?;
        if written != expected {
            return Err(DispatchError::Other(
                "direct UDP socket truncated a datagram".to_owned(),
            ));
        }
        Ok(())
    }

    // The dynamic egress implementation removes revoked entries here.
    #[cfg_attr(
        not(any(
            feature = "invoke",
            all(
                feature = "tun",
                any(target_os = "linux", target_vendor = "apple", windows, test)
            )
        )),
        allow(clippy::ptr_arg)
    )]
    fn poll_sockets(
        sockets: &mut Vec<SocketEntry>,
        max_payload: usize,
        cursor: &mut usize,
        context: &mut Context<'_>,
        scratch: &mut Vec<u8>,
    ) -> Poll<Result<Datagram, DispatchError>> {
        if sockets.is_empty() {
            return Poll::Ready(Err(DispatchError::Other(
                "direct UDP receive requested before the first datagram".to_owned(),
            )));
        }
        #[cfg(any(
            feature = "invoke",
            all(
                feature = "tun",
                any(target_os = "linux", target_vendor = "apple", windows, test)
            )
        ))]
        {
            sockets.retain_mut(|entry| {
                entry
                    .revoked
                    .as_mut()
                    .is_none_or(|wait| wait.as_mut().poll(context).is_pending())
            });
            if sockets.is_empty() {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionAborted).into()));
            }
        }
        for _ in 0..crate::limits::IO_POLL_BUDGET {
            let mut retry = false;
            for offset in 0..sockets.len() {
                let index = (*cursor + offset) % sockets.len();
                let socket = &sockets[index].socket;
                match socket.poll_recv_ready(context) {
                    Poll::Pending => continue,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error.into())),
                    Poll::Ready(Ok(())) => {}
                }
                // Allocate only once a socket is readable. The extra byte
                // detects oversized datagrams rather than delivering a prefix.
                let required = max_payload + 1;
                if scratch.len() < required {
                    scratch.reserve_exact(required - scratch.len());
                    scratch.resize(required, 0);
                }
                match socket.try_recv_from(&mut scratch[..required]) {
                    Ok((length, remote)) if length <= max_payload => {
                        *cursor = (index + 1) % sockets.len();
                        return Poll::Ready(Ok(Datagram {
                            remote: Destination::Ip(remote),
                            payload: Bytes::copy_from_slice(&scratch[..length]),
                            sniffed_domain: None,
                        }));
                    }
                    Ok(_) => retry = true,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => retry = true,
                    Err(error) => return Poll::Ready(Err(error.into())),
                }
            }
            if !retry {
                return Poll::Pending;
            }
        }
        context.waker().wake_by_ref();
        Poll::Pending
    }
}

#[async_trait]
impl DatagramTransport for DirectDatagramTransport {
    fn supports_shared_destinations(&self) -> bool {
        #[cfg(all(
            target_vendor = "apple",
            any(
                feature = "outbound-masque",
                feature = "outbound-wireguard",
                feature = "outbound-tuic"
            )
        ))]
        if self.fixed_peer.is_some() {
            return false;
        }
        // Unconnected sockets preserve each send target and actual reply source.
        true
    }

    #[cfg(all(
        target_os = "linux",
        any(feature = "outbound-tuic", feature = "quinn-h3-transport")
    ))]
    async fn lease_quic_socket(
        &mut self,
        peer: SocketAddr,
    ) -> Result<Option<crate::transport::quic::PhysicalQuicLease>, DispatchError> {
        // Only a fresh single-peer endpoint may take the lease. Do not expose
        // a socket already used by connectionless/shared business datagrams.
        if !self.sockets.is_empty() {
            return Err(DispatchError::NotAllowed);
        }
        self.socket_for(peer).await?;
        Ok(Some(crate::transport::quic::PhysicalQuicLease {
            socket: self.sockets[0].socket.clone(),
            settings: self.dialer.connections().quic,
        }))
    }

    fn payload_budget(&self, peer: &Destination) -> crate::dispatch::DatagramBudget {
        let wire_limit = if matches!(peer, Destination::Ip(address) if address.is_ipv6()) {
            65_527
        } else {
            65_507
        };
        crate::dispatch::DatagramBudget::new(
            wire_limit,
            (self.max_response_payload_size as u16).min(wire_limit),
        )
    }

    fn send_owned(
        &mut self,
        datagram: Datagram,
    ) -> Result<crate::dispatch::OwnedDatagramSend, Datagram> {
        let Destination::Ip(address) = &datagram.remote else {
            return Err(datagram);
        };
        let address = *address;
        #[cfg(all(
            target_vendor = "apple",
            any(
                feature = "outbound-masque",
                feature = "outbound-wireguard",
                feature = "outbound-tuic"
            )
        ))]
        if let Some(path) = &self.fixed_peer {
            let Ok(Some(socket)) = path.ready(address) else {
                return Err(datagram);
            };
            if !self.same_path(&socket, address) {
                return Err(datagram);
            }
            return Ok(Box::pin(async move {
                Self::send_connected(&socket, &datagram.payload).await
            }));
        }
        let class = self.socket_class(address);
        let Some(SocketEntry { socket, .. }) = self
            .sockets
            .iter()
            .find(|entry| entry.class == class && self.same_path(&entry.socket, address))
        else {
            // The first ordinary send owns protected initialization.
            return Err(datagram);
        };
        let socket = socket.clone();
        Ok(Box::pin(async move {
            Self::send_on(&socket, &datagram.payload, address).await
        }))
    }

    #[cfg(any(target_vendor = "apple", windows))]
    fn send_batch_owned(
        &mut self,
        datagrams: Vec<Datagram>,
    ) -> Result<crate::dispatch::OwnedDatagramBatchSend, Vec<Datagram>> {
        let Some(peer) = crate::dispatch::datagram_batch_peer(&datagrams) else {
            return Err(datagrams);
        };
        #[cfg(windows)]
        if !self.dialer.permits_windows_udp_send_batch(peer) {
            return Err(datagrams);
        }
        #[cfg(all(
            target_vendor = "apple",
            any(
                feature = "outbound-masque",
                feature = "outbound-wireguard",
                feature = "outbound-tuic"
            )
        ))]
        if let Some(path) = &self.fixed_peer {
            let Ok(Some(socket)) = path.ready(peer) else {
                return Err(datagrams);
            };
            if !self.same_path(&socket, peer) {
                return Err(datagrams);
            }
            return send_batch::send_connected_owned(socket, peer, datagrams);
        }
        let class = self.socket_class(peer);
        let Some(SocketEntry { socket, .. }) = self
            .sockets
            .iter()
            .find(|entry| entry.class == class && self.same_path(&entry.socket, peer))
        else {
            // Only the existing ordinary first send may initialize protected IO.
            return Err(datagrams);
        };
        send_batch::send_owned(socket.clone(), datagrams)
    }

    async fn send(&mut self, datagram: Datagram) -> Result<(), DispatchError> {
        let Destination::Ip(address) = datagram.remote else {
            return Err(DispatchError::HostUnreachable);
        };
        #[cfg(all(
            target_vendor = "apple",
            any(
                feature = "outbound-masque",
                feature = "outbound-wireguard",
                feature = "outbound-tuic"
            )
        ))]
        {
            let stale_fixed_peer = match &self.fixed_peer {
                Some(path) => matches!(
                    path.ready(address)?,
                    Some(existing) if !self.same_path(&existing, address)
                ),
                None => false,
            };
            if let Some(path) = &mut self.fixed_peer {
                if stale_fixed_peer {
                    path.close();
                    self.sockets.clear();
                    return Err(DispatchError::from(io::Error::from(
                        io::ErrorKind::ConnectionAborted,
                    )));
                }
                let dialer = self.dialer.clone();
                let options = self.socket_options;
                let socket = path
                    .initialize_with(
                        address,
                        move |peer| async move {
                            // Connect before attaching the reset lease so local_addr()
                            // reflects the OS-selected source IP for keepLocalAddrs.
                            dialer
                                .bind_connected_udp_for_with_options(peer, options)
                                .await
                                .map_err(DispatchError::from)
                        },
                        |socket, _peer| async move { Ok(socket) },
                    )
                    .await?;
                if self.sockets.is_empty() {
                    // Retain the original recv_from path and its source/oversize
                    // checks on this exact connected, protected socket.
                    self.sockets
                        .push(SocketEntry::new(self.socket_class(address), socket.clone()));
                }
                return Self::send_connected(&socket, &datagram.payload).await;
            }
        }
        let socket = self.socket_for(address).await?;
        Self::send_on(socket, &datagram.payload, address).await
    }

    fn supports_poll_receive(&self) -> bool {
        true
    }

    fn poll_receive(
        &mut self,
        context: &mut Context<'_>,
        scratch: &mut Vec<u8>,
    ) -> Poll<Result<Datagram, DispatchError>> {
        Self::poll_sockets(
            &mut self.sockets,
            self.max_response_payload_size,
            &mut self.receive_cursor,
            context,
            scratch,
        )
    }

    async fn receive(&mut self) -> Result<Datagram, DispatchError> {
        std::future::poll_fn(|context| {
            Self::poll_sockets(
                &mut self.sockets,
                self.max_response_payload_size,
                &mut self.receive_cursor,
                context,
                &mut self.receive_buffer,
            )
        })
        .await
    }

    async fn close(&mut self) -> Result<(), DispatchError> {
        #[cfg(all(
            target_vendor = "apple",
            any(
                feature = "outbound-masque",
                feature = "outbound-wireguard",
                feature = "outbound-tuic"
            )
        ))]
        if let Some(path) = &mut self.fixed_peer {
            path.close();
        }
        self.sockets.clear();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use tokio::net::{TcpListener, UdpSocket};

    use super::*;
    #[cfg(unix)]
    use crate::dialer::SocketProtector;
    use crate::session::InboundKind;

    #[cfg(unix)]
    struct CountingProtector(AtomicUsize);

    #[cfg(unix)]
    impl SocketProtector for CountingProtector {
        fn protect(&self, _socket: i32) -> io::Result<()> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    #[cfg(all(windows, feature = "windows-uwp", feature = "interop-test"))]
    #[test]
    fn direct_udp_reuses_only_sockets_with_the_same_windows_egress() {
        use std::{net::Ipv4Addr, num::NonZeroU32};

        let first = Ipv4Addr::new(172, 20, 0, 7);
        let second = Ipv4Addr::new(172, 20, 0, 8);
        let dialer = Dialer::default().with_test_ipv4_egress(
            vec![first, second],
            (Ipv4Addr::new(172, 20, 0, 1), NonZeroU32::new(20).unwrap()),
        );
        let direct = DirectDatagramTransport::new(dialer, 1200, UdpSocketOptions::default());
        let selected = direct.socket_class(SocketAddr::from((first, 53)));
        assert_eq!(
            selected,
            direct.socket_class(SocketAddr::from((second, 443)))
        );
        assert_ne!(
            selected,
            direct.socket_class("172.20.0.9:53".parse().unwrap())
        );
    }

    #[tokio::test]
    async fn direct_tcp_connects_to_a_pinned_address() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let destination = listener.local_addr().unwrap();
        let outbound = DirectOutbound::new(Dialer::default());
        let session = StreamSession {
            metadata: Default::default(),
            inbound: InboundKind::Http,
            source: "127.0.0.1:10000".parse().unwrap(),
            destination: Destination::Ip(destination),
            sniffed_domain: None,
        };
        let (_stream, accepted) = tokio::join!(outbound.connect_tcp(session), listener.accept());
        assert!(accepted.is_ok());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn direct_udp_round_trips_and_protects_the_socket() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = echo.local_addr().unwrap();
        let protector = Arc::new(CountingProtector(AtomicUsize::new(0)));
        let outbound = DirectOutbound::new(Dialer::default().with_protector(protector.clone()));
        let session = DatagramSession::new(InboundKind::Http, "127.0.0.1:10000".parse().unwrap());
        let mut transport = Dispatcher::open_datagram(&outbound, session).await.unwrap();
        transport
            .send(Datagram {
                remote: Destination::Ip(destination),
                payload: Bytes::from_static(b"ping"),
                sniffed_domain: None,
            })
            .await
            .unwrap();

        let mut received = [0_u8; 16];
        let (length, peer) = echo.recv_from(&mut received).await.unwrap();
        echo.send_to(&received[..length], peer).await.unwrap();
        let reply = transport.receive().await.unwrap();
        assert_eq!(reply.remote, Destination::Ip(destination));
        assert_eq!(&reply.payload[..], b"ping");
        assert_eq!(protector.0.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn direct_udp_drops_an_oversized_response_without_truncating_it() {
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = remote.local_addr().unwrap();
        let mut transport = DirectDatagramTransport::new(Dialer::default(), 4, Default::default());
        transport
            .send(Datagram {
                remote: Destination::Ip(destination),
                payload: Bytes::from_static(b"open"),
                sniffed_domain: None,
            })
            .await
            .unwrap();

        let mut request = [0_u8; 16];
        let (_, peer) = remote.recv_from(&mut request).await.unwrap();
        remote.send_to(b"large", peer).await.unwrap();
        remote.send_to(b"good", peer).await.unwrap();

        let response = tokio::time::timeout(std::time::Duration::from_secs(1), transport.receive())
            .await
            .expect("valid response behind oversized datagram timed out")
            .unwrap();
        assert_eq!(response.remote, Destination::Ip(destination));
        assert_eq!(&response.payload[..], b"good");
        assert_eq!(transport.receive_buffer.len(), 5);
    }
}
