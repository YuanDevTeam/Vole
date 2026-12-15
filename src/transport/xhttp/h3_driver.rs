//! HTTP/3 over caller-owned Quinn and the controlled datagram seam.
use super::{ConnectionGuard, DriverOwner, SendRequest, connection_closed};
use crate::{
    dispatch::{DatagramBudget, DatagramTransport},
    transport::{
        quic::{self, OwnedRuntime},
        quinn_h3,
    },
};
use std::{io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{sync::oneshot, time::Instant};
use tokio_util::sync::CancellationToken;

pub(crate) struct QuicTransport {
    pub transport: Box<dyn DatagramTransport>,
    pub peer: SocketAddr,
    pub budget: DatagramBudget,
    pub tls: Arc<rustls::ClientConfig>,
    pub server_name: String,
    #[cfg(windows)]
    pub winrt_send_batch: bool,
    #[cfg(all(
        windows,
        feature = "windows-uwp",
        feature = "outbound-vless",
        feature = "sing-mux",
        feature = "inbound-http",
        feature = "tun"
    ))]
    pub mux_route: Option<crate::windows::route_epoch::WindowsRouteLease>,
    #[cfg(all(
        any(target_vendor = "apple", target_os = "linux"),
        feature = "inbound-http",
        feature = "tun",
        feature = "sing-mux"
    ))]
    pub bound_smux_peer: Option<(SocketAddr, u32)>,
}

#[cfg(all(
    any(target_vendor = "apple", target_os = "linux"),
    feature = "inbound-http",
    feature = "tun",
    feature = "sing-mux"
))]
#[derive(Debug)]
pub(crate) struct BoundH3Path {
    peer: (SocketAddr, u32),
    connection: quinn::Connection,
    requests: std::sync::Mutex<quinn_h3::Client>,
}

#[cfg(all(
    any(target_vendor = "apple", target_os = "linux"),
    feature = "inbound-http",
    feature = "tun",
    feature = "sing-mux"
))]
impl BoundH3Path {
    pub(crate) fn is_open_on(&self, peer: (SocketAddr, u32)) -> bool {
        self.peer == peer
            && self.connection.remote_address() == peer.0
            && self.connection.close_reason().is_none()
            && self.requests.lock().unwrap().can_open_request()
    }
}

#[cfg(all(feature = "outbound-vless", feature = "sing-mux"))]
#[derive(Debug)]
pub(crate) struct UdpAssociationControl {
    pub(crate) udp_qualified: bool,
    connection: quinn::Connection,
    cancel: CancellationToken,
    raised: std::sync::atomic::AtomicBool,
    #[cfg(all(
        windows,
        feature = "windows-uwp",
        feature = "inbound-http",
        feature = "tun"
    ))]
    mux_origin: Option<(
        crate::windows::route_epoch::WindowsRouteLease,
        std::sync::Mutex<quinn_h3::Client>,
    )>,
}
#[cfg(all(feature = "outbound-vless", feature = "sing-mux"))]
impl UdpAssociationControl {
    #[cfg(all(
        test,
        windows,
        feature = "windows-uwp",
        feature = "inbound-http",
        feature = "tun"
    ))]
    pub(crate) fn winrt_http_peer(&self) -> Option<(SocketAddr, u32)> {
        self.winrt_http_route().map(|(peer, _)| peer)
    }

    #[cfg(all(
        windows,
        feature = "windows-uwp",
        feature = "inbound-http",
        feature = "tun"
    ))]
    pub(crate) fn winrt_http_route(
        &self,
    ) -> Option<(
        (SocketAddr, u32),
        &crate::windows::route_epoch::WindowsRouteLease,
    )> {
        if self.cancel.is_cancelled() || self.connection.close_reason().is_some() {
            return None;
        }
        let (route, requests) = self.mux_origin.as_ref()?;
        if !requests.lock().unwrap().can_open_request() {
            return None;
        }
        Some((
            route.current_mux_peer(self.connection.remote_address())?,
            route,
        ))
    }

    #[cfg(all(test, feature = "interop-test"))]
    pub(super) fn was_raised(&self) -> bool {
        self.raised.load(std::sync::atomic::Ordering::Acquire)
    }
    pub(crate) fn raise(&self) {
        use std::sync::atomic::Ordering;
        if self.cancel.is_cancelled() || self.connection.close_reason().is_some() {
            return;
        }
        if self
            .raised
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
            && !self.cancel.is_cancelled()
        {
            self.connection
                .set_send_window(crate::limits::XHTTP_H3_UDP_SEND_WINDOW as u64);
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct Sender {
    #[cfg(all(
        windows,
        feature = "windows-uwp",
        feature = "outbound-vless",
        feature = "inbound-http",
        feature = "tun"
    ))]
    pub bound_http_packet_up: bool,
    pub requests: quinn_h3::Client,
    pub runtime: Arc<OwnedRuntime>,
    #[cfg(all(feature = "outbound-vless", feature = "sing-mux"))]
    pub udp_control: Option<Arc<UdpAssociationControl>>,
    #[cfg(all(
        any(target_vendor = "apple", target_os = "linux"),
        feature = "inbound-http",
        feature = "tun",
        feature = "sing-mux"
    ))]
    pub bound_smux: Option<Arc<BoundH3Path>>,
    #[cfg(feature = "interop-test")]
    pub observation: quinn::Connection,
}

pub(super) async fn connect(
    raw: QuicTransport,
    keepalive: i32,
    initial_send_window: u64,
    #[cfg(target_os = "android")] stream_receive_window: u32,
    #[cfg(all(feature = "outbound-vless", feature = "sing-mux"))] udp_qualified: bool,
    #[cfg(windows)] implicit_reuse: bool,
    #[cfg(all(
        windows,
        feature = "windows-uwp",
        feature = "outbound-vless",
        feature = "inbound-http",
        feature = "tun"
    ))]
    route: Option<CancellationToken>,
    owner: &DriverOwner,
) -> io::Result<(SendRequest, Arc<ConnectionGuard>)> {
    #[cfg(not(target_os = "android"))]
    let stream_receive_window = crate::limits::XHTTP_H3_STREAM_WINDOW as u32;
    let connection_receive_window =
        (crate::limits::XHTTP_H3_CONNECTION_WINDOW as u32).max(stream_receive_window);
    let cancel = owner.cancellation.child_token();
    let stop = cancel.clone();
    let (ready, response) = oneshot::channel();
    let guard = owner.spawn_managed(
        async move {
            // Native IO remains alive during retirement; only its owner cancels
            // and joins it after the bounded close exchange.
            let runtime = Arc::new(OwnedRuntime::new(CancellationToken::new()));
            let QuicTransport {
                transport,
                peer,
                budget,
                tls,
                server_name,
                #[cfg(windows)]
                winrt_send_batch,
                #[cfg(all(
                    windows,
                    feature = "windows-uwp",
                    feature = "outbound-vless",
                    feature = "sing-mux",
                    feature = "inbound-http",
                    feature = "tun"
                ))]
                mux_route,
                #[cfg(all(
                    any(target_vendor = "apple", target_os = "linux"),
                    feature = "inbound-http",
                    feature = "tun",
                    feature = "sing-mux"
                ))]
                bound_smux_peer,
            } = raw;
            #[cfg(all(
                windows,
                feature = "windows-uwp",
                feature = "outbound-vless",
                feature = "sing-mux",
                feature = "inbound-http",
                feature = "tun"
            ))]
            let route =
                route.or_else(|| mux_route.as_ref().map(|lease| lease.cancellation().clone()));
            let mut upstream = Some(transport);
            let mut ready = Some(ready);
            let mut datagram = None;
            let mut endpoint = None;
            let mut close_deadline = None;
            let prepared = async {
                let mut tls = (*tls).clone();
                tls.resumption = rustls::client::Resumption::disabled();
                tls.enable_early_data = false;
                let crypto =
                    quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(failure)?;
                if peer.port() == 0 || peer.ip().is_unspecified() || peer.ip().is_multicast() {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                // Validate before transferring upstream ownership to attach.
                budget
                    .intersect(upstream.as_ref().unwrap().payload_budget(&peer.into()))
                    .quic_payload_limit()?;
                let transport = upstream.take().unwrap();
                #[cfg(windows)]
                let (socket, driver) = if implicit_reuse && winrt_send_batch {
                    quic::attach_windows_udp_batch(transport, peer, budget)?
                } else {
                    quic::attach_quinn(transport, peer, budget).await?
                };
                #[cfg(not(windows))]
                let (socket, driver) = quic::attach_quinn(transport, peer, budget).await?;
                datagram = Some(driver);
                let path = socket.budget();
                path.quic_payload_limit()?;
                let mut discovery = quinn::MtuDiscoveryConfig::default();
                discovery.upper_bound(path.transmit());
                let mut limits = quinn::TransportConfig::default();
                socket.configure_transport(&mut limits);
                limits
                    .initial_mtu(crate::dispatch::QUIC_MIN_PAYLOAD_BYTES)
                    .min_mtu(crate::dispatch::QUIC_MIN_PAYLOAD_BYTES)
                    .mtu_discovery_config(Some(discovery))
                    .max_concurrent_bidi_streams(0_u8.into())
                    .max_concurrent_uni_streams((crate::limits::XHTTP_H3_UNI_STREAMS as u32).into())
                    .stream_receive_window(stream_receive_window.into())
                    .receive_window(connection_receive_window.into())
                    .send_window(initial_send_window)
                    .datagram_receive_buffer_size(None)
                    .datagram_send_buffer_size(0)
                    .max_idle_timeout(Some(Duration::from_secs(300).try_into().map_err(failure)?))
                    .keep_alive_interval((keepalive >= 0).then(|| {
                        Duration::from_secs(if keepalive == 0 { 10 } else { keepalive as u64 })
                    }));
                let mut client = quinn::ClientConfig::new(Arc::new(crypto));
                client.transport_config(Arc::new(limits));
                let mut config = quinn::EndpointConfig::default();
                config
                    .max_udp_payload_size(path.receive())
                    .map_err(failure)?;
                let mut native = quinn::Endpoint::new_with_abstract_socket(
                    config,
                    None,
                    socket.clone(),
                    runtime.clone(),
                )?;
                native.set_default_client_config(client);
                endpoint = Some(native);
                let connection = endpoint
                    .as_ref()
                    .unwrap()
                    .connect(peer, &server_name)
                    .map_err(failure)?
                    .await
                    .map_err(failure)?;
                let handshake = connection
                    .handshake_data()
                    .ok_or_else(connection_closed)?
                    .downcast::<quinn::crypto::rustls::HandshakeData>()
                    .map_err(|_| connection_closed())?;
                if handshake.protocol.as_deref() != Some(b"h3") {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                // rustls rejects an unaccepted ECH offer at Finished processing.
                let (requests, control) = quinn_h3::attach(
                    connection.clone(),
                    u64::from(super::MAX_H2_HEADER_LIST_SIZE),
                )
                .await
                .map_err(failure)?;
                Ok::<_, io::Error>((connection, requests, control, socket))
            };
            let stopped = async {
                #[cfg(all(
                    windows,
                    feature = "windows-uwp",
                    feature = "outbound-vless",
                    feature = "inbound-http",
                    feature = "tun"
                ))]
                if let Some(route) = &route {
                    tokio::select! { biased;
                        () = stop.cancelled() => {},
                        () = route.cancelled() => {},
                    }
                    return;
                }
                stop.cancelled().await;
            };
            tokio::pin!(stopped);
            let prepared = tokio::select! {biased;
                () = &mut stopped => Err(connection_closed()),
                result = prepared => result,
            };
            let error = match prepared {
                Ok((connection, requests, mut control, socket)) => {
                    // h3 closes native QUIC when its last sender is dropped.
                    // Keep a sender until retirement IO has finished.
                    let keep_requests = requests.clone();
                    #[cfg(all(
                        any(target_vendor = "apple", target_os = "linux"),
                        feature = "inbound-http",
                        feature = "tun",
                        feature = "sing-mux"
                    ))]
                    let bound_smux = bound_smux_peer.map(|peer| {
                        Arc::new(BoundH3Path {
                            peer,
                            connection: connection.clone(),
                            requests: std::sync::Mutex::new(requests.clone()),
                        })
                    });
                    #[cfg(all(feature = "outbound-vless", feature = "sing-mux"))]
                    let capture = udp_qualified;
                    #[cfg(all(
                        windows,
                        feature = "windows-uwp",
                        feature = "outbound-vless",
                        feature = "sing-mux",
                        feature = "inbound-http",
                        feature = "tun"
                    ))]
                    let capture = capture || mux_route.is_some();
                    let published = ready
                        .take()
                        .unwrap()
                        .send(Ok(Sender {
                            #[cfg(all(
                                windows,
                                feature = "windows-uwp",
                                feature = "outbound-vless",
                                feature = "inbound-http",
                                feature = "tun"
                            ))]
                            bound_http_packet_up: false,
                            requests,
                            runtime: runtime.clone(),
                            #[cfg(all(feature = "outbound-vless", feature = "sing-mux"))]
                            udp_control: capture.then(|| {
                                Arc::new(UdpAssociationControl {
                                    udp_qualified,
                                    connection: connection.clone(),
                                    cancel: stop.clone(),
                                    raised: std::sync::atomic::AtomicBool::new(false),
                                    #[cfg(all(
                                        windows,
                                        feature = "windows-uwp",
                                        feature = "inbound-http",
                                        feature = "tun"
                                    ))]
                                    mux_origin: mux_route.map(|route| {
                                        (route, std::sync::Mutex::new(keep_requests.clone()))
                                    }),
                                })
                            }),
                            #[cfg(feature = "interop-test")]
                            observation: connection.clone(),
                            #[cfg(all(
                                any(target_vendor = "apple", target_os = "linux"),
                                feature = "inbound-http",
                                feature = "tun",
                                feature = "sing-mux"
                            ))]
                            bound_smux,
                        }))
                        .is_ok();
                    if published {
                        let retiring = tokio::select! {biased;
                            () = &mut stopped => true,
                            _ = control.wait_idle() => false,
                        };
                        if retiring {
                            keep_requests.retire();
                            let deadline = Instant::now() + quic::CLOSE_TIMEOUT;
                            close_deadline = Some(deadline);
                            retire_io(&mut control, &connection, &socket, deadline).await;
                        }
                    }
                    drop(keep_requests);
                    None
                }
                Err(error) => Some(error),
            };
            if let Some(endpoint) = endpoint {
                let deadline =
                    close_deadline.unwrap_or_else(|| Instant::now() + quic::CLOSE_TIMEOUT);
                endpoint.close(0_u8.into(), b"");
                let _ = tokio::time::timeout_at(deadline, endpoint.wait_idle()).await;
            }
            runtime.stop().await;
            if let Some(driver) = datagram {
                let _ = driver.stop().await;
            }
            if let Some(mut upstream) = upstream {
                let _ = tokio::time::timeout(quic::CLOSE_TIMEOUT, upstream.close()).await;
            }
            if let Some(ready) = ready {
                let _ = ready.send(Err(error.unwrap_or_else(connection_closed)));
            }
        },
        cancel,
    )?;
    let sender = response.await.map_err(|_| connection_closed())??;
    Ok((SendRequest::H3(sender), Arc::new(guard)))
}

pub(super) fn failure(_: impl std::fmt::Display) -> io::Error {
    io::Error::other("XHTTP HTTP/3 exchange failed")
}

// Follow real upstream TX progress while retaining native/H3 ownership. Keep
// room for CONNECTION_CLOSE within the original deadline; no ACK is inferred
// from quiet time, and stalled/continuously busy paths still stop at that bound.
async fn retire_io(
    control: &mut quinn_h3::ControlDriver,
    connection: &quinn::Connection,
    socket: &quic::DatagramSocket,
    deadline: Instant,
) {
    let grace = || {
        connection
            .rtt()
            .saturating_mul(2)
            .saturating_add(Duration::from_millis(25))
            .min(quic::CLOSE_TIMEOUT)
    };
    let mut sent = socket.stats().sent;
    let mut quiet = (Instant::now() + grace()).min(deadline);
    loop {
        let now = Instant::now();
        let actual = socket.stats().sent;
        if actual != sent {
            sent = actual;
            quiet = (now + grace()).min(deadline);
        }
        if now >= quiet || now >= deadline {
            return;
        }
        // A local timer avoids replacing Quinn's writer AtomicWaker with a
        // second poll_transmitted waiter; no extra task or packet queue.
        let check = (now + Duration::from_millis(10)).min(quiet).min(deadline);
        tokio::select! {biased;
            _ = control.wait_idle() => return,
            _ = connection.closed() => return,
            () = tokio::time::sleep_until(check) => {},
        }
    }
}
