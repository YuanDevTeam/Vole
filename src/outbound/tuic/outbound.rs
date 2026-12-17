use super::{
    activity::{Activity, Lease},
    failure,
    stream::Stream,
    wire,
};
use crate::{
    config::{TuicCongestion, TuicOutboundConfig},
    dispatch::{DatagramBudget, DatagramTransport, DispatchError},
    outbound::{
        ConnectedStream, DatagramRequest, EstablishContext, OutboundConnector, UpstreamPath,
        owned_stream::OwnedStream, server_destination,
    },
    resources::observation::{self, ResourceKind},
    security::{SecurityContext, StandardTlsClient, TlsClientOptions, TlsVersions},
    session::{DatagramSession, Destination, StreamSession},
    transport::quic::{self, OwnedRuntime},
};
use async_trait::async_trait;
use std::{
    collections::hash_map::DefaultHasher,
    hash::{Hash, Hasher},
    io,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::AsyncWriteExt,
    sync::{Mutex as AsyncMutex, oneshot},
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

#[cfg(all(feature = "inbound-http", feature = "tun"))]
use crate::{
    dispatch::HttpTcpPlan,
    outbound::{bound_route::BoundRouteLease, connector::BoundHttpTcpPlan},
    session::InboundKind,
};

pub struct TuicOutbound {
    config: Arc<TuicOutboundConfig>,
    server: Destination,
    upstream: UpstreamPath,
    tls: StandardTlsClient,
    // Lazy native source stripes, or private TCP/UDP business lanes.
    // UoT enters the UDP lane only through its internal magic stream.
    current: [AsyncMutex<Option<Arc<Session>>>; 2],
    cancel: CancellationToken,
    admission: Mutex<()>,
    tasks: TaskTracker,
}

struct Session {
    paths: crate::resources::CarrierPaths,
    connection: quinn::Connection,
    cancel: CancellationToken,
    datagrams: Arc<super::datagram::Registry>,
    runtime: Arc<OwnedRuntime>,
    activity: Arc<Activity>,
    #[cfg(all(feature = "inbound-http", feature = "tun"))]
    bound_http: Option<BoundRouteLease>,
}

impl Session {
    fn is_open(&self) -> bool {
        self.paths.current()
            && !self.cancel.is_cancelled()
            && self.connection.close_reason().is_none()
            && !self.datagrams.exhausted()
    }
}

fn active_congestion(connection: &quinn::Connection) -> Option<TuicCongestion> {
    let controller = connection.congestion_state().into_any();
    if controller.is::<quinn::congestion::Cubic>() {
        Some(TuicCongestion::Cubic)
    } else if controller.is::<quinn::congestion::NewReno>() {
        Some(TuicCongestion::NewReno)
    } else if controller.is::<quinn::congestion::Bbr>() {
        Some(TuicCongestion::Bbr)
    } else {
        None
    }
}

fn log_active_congestion(connection: &quinn::Connection) {
    // Fixed targets survive the CLI's restricted field renderer without
    // exposing peer, credential or traffic metadata.
    match active_congestion(connection) {
        Some(TuicCongestion::Cubic) => {
            tracing::debug!(target: "vole::outbound::tuic::congestion::cubic", "TUIC controller ready");
        }
        Some(TuicCongestion::NewReno) => {
            tracing::debug!(target: "vole::outbound::tuic::congestion::new_reno", "TUIC controller ready");
        }
        Some(TuicCongestion::Bbr) => {
            tracing::debug!(target: "vole::outbound::tuic::congestion::bbr", "TUIC controller ready");
        }
        None => {
            tracing::debug!(target: "vole::outbound::tuic::congestion::unknown", "TUIC controller ready");
        }
    }
}

impl std::fmt::Debug for TuicOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TuicOutbound").finish_non_exhaustive()
    }
}

impl TuicOutbound {
    fn native_source_stripes(&self) -> bool {
        self.config.udp_mode == crate::config::TuicUdpMode::Native && !self.config.udp_over_stream
    }

    fn datagram_lane(&self) -> usize {
        usize::from(
            self.config.udp_mode == crate::config::TuicUdpMode::Quic || self.config.udp_over_stream,
        )
    }

    fn lane_for(&self, source: std::net::SocketAddr, datagram_business: bool) -> usize {
        if self.native_source_stripes() {
            // Keep TCP and UDP from the same source on the same physical
            // stripe without constraining the configured per-session owners.
            let mut hasher = DefaultHasher::new();
            source.hash(&mut hasher);
            (hasher.finish() & 1) as usize
        } else if datagram_business {
            self.datagram_lane()
        } else {
            0
        }
    }

    /// One actual Quinn datagram buffer, never a native stripe aggregate.
    #[cfg(feature = "interop-test")]
    pub async fn datagram_buffer_space(&self) -> Option<usize> {
        let session = if self.native_source_stripes() {
            let first = self.current[0].lock().await.clone();
            match first {
                Some(session) => Some(session),
                None => self.current[1].lock().await.clone(),
            }
        } else {
            // In quic mode a TCP lane is never a UDP-buffer witness.
            self.current[self.datagram_lane()].lock().await.clone()
        };
        session.map(|s| s.connection.datagram_send_buffer_space())
    }

    /// Actual Quinn controller identity for acceptance; no peer or credential data.
    #[cfg(feature = "interop-test")]
    pub async fn congestion_observation(&self) -> Option<TuicCongestion> {
        // Report one actual lane/stripe, not an owner or aggregate observation.
        let session = match self.current[1].lock().await.clone() {
            Some(session) => Some(session),
            None => self.current[0].lock().await.clone(),
        }?;
        active_congestion(&session.connection)
    }

    /// One actual path; never an aggregate or a specified owner's stripe.
    #[cfg(feature = "interop-test")]
    pub async fn path_observation(&self) -> Option<quinn::PathStats> {
        let session = match self.current[1].lock().await.clone() {
            Some(session) => Some(session),
            None => self.current[0].lock().await.clone(),
        }?;
        Some(session.connection.stats().path)
    }

    pub fn new_with_path(config: &TuicOutboundConfig, upstream: UpstreamPath) -> io::Result<Self> {
        Self::with_shared_security(config, upstream, &SecurityContext::new(), 64 * 1024)
    }

    pub(crate) fn with_shared_security(
        config: &TuicOutboundConfig,
        upstream: UpstreamPath,
        security: &SecurityContext,
        buffer_limit: usize,
    ) -> io::Result<Self> {
        config.validate().map_err(failure)?;
        let tls = StandardTlsClient::with_options(
            security,
            &config.tls.server_name,
            TlsClientOptions {
                ech: config.tls.ech.clone(),
                versions: TlsVersions::Tls13,
                alpn: config.tls.alpn.clone(),
                certificate: config.tls.certificate.clone(),
                identity: config
                    .tls
                    .identity
                    .as_ref()
                    .map(|identity| {
                        crate::security::TlsClientIdentity::from_config(identity, security)
                    })
                    .transpose()?,
                ..Default::default()
            },
            0,
            buffer_limit,
        )?;
        // Validate the QUIC policy now for static configs; dynamic ECH resolves
        // its rustls ClientConfig per connection via EstablishContext.
        if config.tls.ech.as_ref().is_none_or(|ech| !ech.is_dynamic()) {
            tls.quic_config()?;
        }
        Ok(Self {
            config: Arc::new(config.clone()),
            server: server_destination(
                config.ip.as_deref().unwrap_or(&config.address),
                config.port,
            )?,
            upstream,
            tls,
            current: [AsyncMutex::new(None), AsyncMutex::new(None)],
            cancel: CancellationToken::new(),
            admission: Mutex::new(()),
            tasks: TaskTracker::new(),
        })
    }

    #[cfg(all(feature = "inbound-http", feature = "tun"))]
    fn bound_http_route(&self) -> Option<BoundRouteLease> {
        if !BoundRouteLease::is_winrt_platform()
            || self.cancel.is_cancelled()
            || self.config.max_open_streams == 0
            || !self.tls.permits_static_http_reuse()
        {
            return None;
        }
        self.upstream.bound_http_route(&self.server)
    }

    #[cfg(all(feature = "inbound-http", feature = "tun"))]
    fn ready_bound_http(
        &self,
        source: std::net::SocketAddr,
    ) -> Option<(Arc<Session>, BoundRouteLease)> {
        if !self.supports_bound_http_tcp() {
            return None;
        }
        let lane = self.lane_for(source, false);
        let session = self.current[lane].try_lock().ok()?.as_ref()?.clone();
        if !session.is_open() || !session.activity.has_capacity(self.config.max_open_streams) {
            return None;
        }
        let route = session.bound_http.as_ref()?.clone();
        route.verify_current().ok()?;
        Some((session, route))
    }

    async fn session(
        &self,
        datagram: DatagramSession,
        context: &EstablishContext,
        datagram_business: bool,
    ) -> Result<(Arc<Session>, Lease), DispatchError> {
        if tokio::time::Instant::now() >= context.deadline() {
            return Err(DispatchError::TimedOut);
        }
        // The reference admits only counters strictly below its threshold.
        // A configured threshold of one is valid, but permits no logical owner.
        if self.config.max_open_streams == 0 {
            return Err(DispatchError::NotAllowed);
        }
        let lane = self.lane_for(datagram.source, datagram_business);
        let _waiter = observation::track(ResourceKind::Waiter);
        tokio::select! { biased;
            () = self.cancel.cancelled() => Err(DispatchError::NotAllowed),
            result = context.run("TUIC session", async {
                let mut current = self.current[lane].lock().await;
                if let Some(session) = current.as_ref().filter(|s| s.is_open())
                    && let Some(lease) = session.activity.try_acquire(self.config.max_open_streams) { session.paths.admit()?; return Ok((session.clone(),lease)); }
                if let Some(previous)=current.take() { previous.activity.retire(); }
                let cancel = self.cancel.child_token();
                let guard = cancel.clone().drop_guard();
                let (ready, reply) = oneshot::channel();
                {
                    let _admission = self.admission.lock().unwrap();
                    if self.cancel.is_cancelled() { return Err(DispatchError::NotAllowed); }
                    let config = self.config.clone();
                    let upstream = self.upstream.clone();
                    let server = self.server.clone();
                    let tls = self.tls.clone();
                    #[cfg(all(feature = "inbound-http", feature = "tun"))]
                    let bound_http = if datagram.inbound == InboundKind::Tun {
                        self.bound_http_route()
                    } else {
                        None
                    };
                    let context = context.clone();
                    let task = observation::track(ResourceKind::Task);
                    self.tasks.spawn(observation::bind(Box::pin(async move {
                        let _task = task;
                        drive(
                            config,
                            upstream,
                            server,
                            tls,
                            datagram,
                            datagram_business,
                            context,
                            cancel,
                            #[cfg(all(feature = "inbound-http", feature = "tun"))]
                            bound_http,
                            ready,
                        )
                        .await;
                    })));
                }
                let session = reply.await.map_err(|_|DispatchError::ConnectionRefused)??;
                session.paths.admit()?;
                guard.disarm();
                *current = Some(session.clone());
                let lease=session.activity.acquire();
                Ok((session,lease))
            }) => result,
        }
    }

    async fn connect_stream_in_lane(
        &self,
        session: StreamSession,
        context: &EstablishContext,
        datagram_business: bool,
    ) -> Result<ConnectedStream, DispatchError> {
        let header = wire::connect(&session.destination)?;
        let (shared, lease) = self
            .session(
                DatagramSession::new(session.inbound, session.source),
                context,
                datagram_business,
            )
            .await?;
        open_stream(&shared, lease, session.destination, header, context).await
    }
}

async fn open_stream(
    shared: &Session,
    lease: Lease,
    destination: Destination,
    header: Vec<u8>,
    context: &EstablishContext,
) -> Result<ConnectedStream, DispatchError> {
    tokio::select! { biased;
        () = shared.cancel.cancelled() => Err(DispatchError::ConnectionRefused),
        result = context.run_io("TUIC Connect", async {
            let pair = shared.connection.open_bi().await.map_err(failure)?;
            let mut stream = Stream::new(pair, lease, shared.runtime.clone());
            stream.write_all(&header).await?;
            stream.flush().await?;
            Ok(ConnectedStream {
                io: Box::new(OwnedStream::new(Box::new(stream), shared.cancel.child_token())),
                effective_peer: destination,
            })
        }) => result,
    }
}

#[async_trait]
impl OutboundConnector for TuicOutbound {
    #[cfg(feature = "inbound-http")]
    fn permits_http_tcp_reuse(&self) -> bool {
        !self.cancel.is_cancelled()
            && self.tls.permits_static_http_reuse()
            && self.upstream.permits_static_direct_http_reuse(&self.server)
    }

    #[cfg(all(feature = "inbound-http", feature = "tun"))]
    fn supports_bound_http_tcp(&self) -> bool {
        self.bound_http_route().is_some()
    }

    #[cfg(all(feature = "inbound-http", feature = "tun"))]
    fn prepare_bound_http_tcp(
        self: Arc<Self>,
        session: StreamSession,
        context: EstablishContext,
    ) -> Option<Box<dyn HttpTcpPlan>> {
        if session.inbound != InboundKind::Tun {
            return None;
        }
        let (shared, route) = self.ready_bound_http(session.source)?;
        let key = route.carrier_reuse_key(Arc::clone(&shared), &shared.cancel);
        Some(Box::new(BoundHttpTcpPlan::new(key, move || async move {
            route
                .connect_http(async {
                    if !self.supports_bound_http_tcp() || !shared.is_open() {
                        return Err(DispatchError::ConnectionRefused);
                    }
                    let lease = shared
                        .activity
                        .try_acquire(self.config.max_open_streams)
                        .ok_or(DispatchError::ConnectionRefused)?;
                    let header = wire::connect(&session.destination)?;
                    open_stream(&shared, lease, session.destination, header, &context)
                        .await
                        .map(|connected| connected.io)
                })
                .await
        })))
    }

    async fn connect_stream(
        &self,
        session: StreamSession,
        context: &EstablishContext,
    ) -> Result<ConnectedStream, DispatchError> {
        self.connect_stream_in_lane(session, context, false).await
    }

    async fn open_datagram(
        &self,
        request: DatagramRequest,
        context: &EstablishContext,
    ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
        if self.config.udp_over_stream {
            let connected = self
                .connect_stream_in_lane(
                    StreamSession {
                        metadata: request.session.metadata.clone(),
                        inbound: request.session.inbound,
                        source: request.session.source,
                        destination: crate::outbound::uot::magic_destination(),
                        sniffed_domain: None,
                    },
                    context,
                    true,
                )
                .await?;
            let _admission = self.admission.lock().unwrap();
            if self.cancel.is_cancelled() {
                return Err(DispatchError::NotAllowed);
            }
            let (reader, writer) = tokio::io::split(connected.io);
            return Ok(crate::dispatch::bound_datagram(
                Box::new(
                    crate::outbound::uot::UotTransport::new(
                        uot_receive_reader(reader),
                        writer,
                        request.max_response_payload_size(),
                        self.cancel.clone(),
                        &self.tasks,
                    )
                    .with_initial_deadline(context.deadline()),
                ),
                request.budget(),
            ));
        }
        loop {
            let (shared, lease) = self.session(request.session.clone(), context, true).await?;
            if let Some(transport) = shared.datagrams.open(
                shared.connection.clone(),
                shared.cancel.clone(),
                shared.runtime.clone(),
                request.budget(),
                lease,
                tun_pending_send_enabled(
                    cfg!(target_vendor = "apple"),
                    request.session.inbound,
                    self.config.udp_mode,
                    self.config.udp_over_stream,
                ),
            )? {
                return Ok(transport);
            }
            // Another concurrent admission consumed the last ID. The next
            // lookup retires this session under the same original deadline.
        }
    }

    fn begin_shutdown(&self) {
        let _admission = self.admission.lock().unwrap();
        self.cancel.cancel();
        self.tasks.close();
    }
    async fn shutdown(&self) {
        self.begin_shutdown();
        self.tasks.wait().await;
        for current in &self.current {
            let _ = current.lock().await.take();
        }
    }
}
impl Drop for TuicOutbound {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

fn direct_literal_tun_datagrams(
    session: &DatagramSession,
    upstream: &UpstreamPath,
    server: &Destination,
    peer: std::net::SocketAddr,
) -> bool {
    session.inbound == crate::session::InboundKind::Tun
        && matches!(server, Destination::Ip(address) if *address == peer)
        && upstream.literal_direct_dialer(&peer).is_some()
}

#[cfg(windows)]
fn windows_udp_send_batch_enabled(
    session: &DatagramSession,
    upstream: &UpstreamPath,
    server: &Destination,
    peer: std::net::SocketAddr,
) -> bool {
    direct_literal_tun_datagrams(session, upstream, server, peer)
        && upstream
            .literal_direct_dialer(&peer)
            .is_some_and(|dialer| dialer.permits_windows_udp_send_batch(peer))
}

#[allow(clippy::too_many_arguments)]
async fn drive(
    config: Arc<TuicOutboundConfig>,
    upstream: UpstreamPath,
    server: Destination,
    tls: StandardTlsClient,
    datagram: DatagramSession,
    datagram_business: bool,
    context: EstablishContext,
    cancel: CancellationToken,
    #[cfg(all(feature = "inbound-http", feature = "tun"))] bound_http: Option<BoundRouteLease>,
    ready: oneshot::Sender<Result<Arc<Session>, DispatchError>>,
) {
    let runtime = Arc::new(OwnedRuntime::new(CancellationToken::new()));
    let mut ready = Some(ready);
    let mut endpoint = None;
    let mut driver = None;
    let _pool = observation::track(ResourceKind::Pool);
    let datagrams = Arc::new(super::datagram::Registry::with_limit(
        config.udp_mode,
        config.max_udp_relay_packet_size,
        quic::datagram_payload_limit(config.max_datagram_frame_size),
    ));
    let activity = Arc::new(Activity::default());
    let operation = async {
        let handshake = observation::track(ResourceKind::Handshake);
        let resolved_tls = current_tls_with_context(&tls, config.disable_sni, &context)
            .await
            .map_err(failure)?;
        // DIRECT selects its physical leg while resolving the peer. A proxy
        // chain may not create or admit its carrier until open_datagram.
        let carrier = async {
            let peer = upstream.quic_peer(&server, &context).await?;
            let direct_tun = direct_literal_tun_datagrams(&datagram, &upstream, &server, peer);
            let wider_uni_scope = cfg!(target_vendor = "apple") || direct_tun;
            #[cfg(windows)]
            let windows_send_batch =
                windows_udp_send_batch_enabled(&datagram, &upstream, &server, peer);
            let budget = DatagramBudget::new(
                crate::limits::TUIC_QUIC_PAYLOAD as u16,
                crate::limits::TUIC_QUIC_PAYLOAD as u16,
            );
            let request = DatagramRequest::new(datagram).with_budget(budget);
            let request = if cfg!(windows) && direct_tun {
                request.with_udp_receive_buffer_size(1024 * 1024)
            } else {
                match (config.udp_mode, config.udp_over_stream) {
                    (crate::config::TuicUdpMode::Native, false) => {
                        request.with_udp_receive_buffer_size(512 * 1024)
                    }
                    #[cfg(target_os = "android")]
                    (crate::config::TuicUdpMode::Quic, false) if wider_uni_scope => {
                        // Both the reliable and UDP lanes receive bursts on their physical sockets.
                        request.with_udp_receive_buffer_size(2 * 1024 * 1024)
                    }
                    _ => request,
                }
            };
            #[cfg(target_vendor = "apple")]
            let raw =
                if config.udp_mode == crate::config::TuicUdpMode::Quic && !config.udp_over_stream {
                    // Both business lanes keep this one authenticated physical peer.
                    // Groups and proxy codecs retain the original datagram factory.
                    upstream
                        .open_fixed_peer_datagram(request, peer, &context)
                        .await?
                } else {
                    upstream.open_datagram(request, &context).await?
                };
            #[cfg(not(target_vendor = "apple"))]
            let raw = upstream.open_datagram(request, &context).await?;
            #[cfg(windows)]
            let (socket, owned) = if windows_send_batch {
                quic::attach_windows_udp_batch(raw, peer, budget)?
            } else {
                quic::attach_quinn(raw, peer, budget).await?
            };
            #[cfg(not(windows))]
            let (socket, owned) = quic::attach_quinn(raw, peer, budget).await?;
            Ok::<_, DispatchError>((peer, wider_uni_scope, socket, owned))
        };
        let ((peer, wider_uni_scope, socket, owned), egress) =
            crate::resources::CarrierPaths::capture(carrier).await?;
        #[cfg(all(feature = "inbound-http", feature = "tun"))]
        let bound_http = bound_http.filter(|route| route.matches_peer(peer));
        driver = Some(owned);
        let mtu = socket.budget().quic_payload_limit()?;
        let mut limits = quinn::TransportConfig::default();
        socket.configure_transport(&mut limits);
        quic::configure_receive_windows(
            &mut limits,
            config.stream_window,
            config.connection_window,
            quic::RECEIVE_WINDOW_POLICY,
        )?;
        let discovery = if config.disable_mtu_discovery {
            None
        } else {
            let mut discovery = quinn::MtuDiscoveryConfig::default();
            discovery.upper_bound(mtu);
            Some(discovery)
        };
        let initial_mtu = if discovery.is_some() { 1200 } else { mtu };
        // Only the actual UDP business lane receives per-packet remote UNI
        // streams. This permission is separate from the 32 active decoders.
        let advertised_uni_credit = if wider_uni_scope
            && datagram_business
            && config.udp_mode == crate::config::TuicUdpMode::Quic
            && !config.udp_over_stream
        {
            128_u32
        } else {
            crate::limits::TUIC_CONTROL_READERS as u32
        };
        limits
            .initial_mtu(initial_mtu)
            .min_mtu(1200)
            .mtu_discovery_config(discovery)
            // Business owner thresholds never flow into Quinn's eager maps.
            // The receive loop still bounds active decoders to 32.
            .max_concurrent_bidi_streams(0_u8.into())
            .max_concurrent_uni_streams(advertised_uni_credit.into())
            .send_window(crate::limits::TUIC_SEND_WINDOW as u64)
            .datagram_receive_buffer_size(Some(crate::limits::TUIC_DATAGRAM_BUFFER))
            .datagram_send_buffer_size(crate::limits::TUIC_DATAGRAM_BUFFER)
            .max_idle_timeout(Some(Duration::from_secs(30).try_into().map_err(failure)?))
            .keep_alive_interval(Some(config.heartbeat_interval))
            .congestion_controller_factory(match config.congestion {
                TuicCongestion::Cubic => Arc::new(quinn::congestion::CubicConfig::default()),
                TuicCongestion::NewReno => Arc::new(quinn::congestion::NewRenoConfig::default()),
                TuicCongestion::Bbr => Arc::new(quinn::congestion::BbrConfig::default()),
            });
        let crypto =
            quinn::crypto::rustls::QuicClientConfig::try_from(resolved_tls).map_err(failure)?;
        let mut client = quinn::ClientConfig::new(Arc::new(crypto));
        client.transport_config(Arc::new(limits));
        let mut options = quinn::EndpointConfig::default();
        options.max_udp_payload_size(mtu).map_err(failure)?;
        let mut ep =
            quinn::Endpoint::new_with_abstract_socket(options, None, socket, runtime.clone())?;
        ep.set_default_client_config(client);
        endpoint = Some(ep);
        let connection = endpoint
            .as_ref()
            .unwrap()
            .connect(peer, &config.tls.server_name)
            .map_err(failure)?
            .await
            .map_err(failure)?;
        let alpn = connection
            .handshake_data()
            .and_then(|v| v.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
            .and_then(|v| v.protocol);
        if !alpn.is_some_and(|p| config.tls.alpn.contains(&p))
            || connection.max_datagram_size().is_none()
        {
            return Err(DispatchError::NotAllowed);
        }
        // Export from this established connection; no provider fork or token cache.
        let mut auth = [0_u8; 50];
        auth[..2].copy_from_slice(&[5, 0]);
        auth[2..18].copy_from_slice(config.uuid.as_bytes());
        connection
            .export_keying_material(
                &mut auth[18..],
                config.uuid.as_bytes(),
                config.password.as_bytes(),
            )
            .map_err(failure)?;
        let mut send = connection.open_uni().await.map_err(failure)?;
        AsyncWriteExt::write_all(&mut send, &auth)
            .await
            .map_err(failure)?;
        send.finish().map_err(failure)?;
        auth.fill(0);
        log_active_congestion(&connection);
        drop(handshake);
        egress.admit()?;
        let session = Arc::new(Session {
            paths: egress.clone(),
            connection: connection.clone(),
            cancel: cancel.clone(),
            datagrams: datagrams.clone(),
            runtime: runtime.clone(),
            activity: activity.clone(),
            #[cfg(all(feature = "inbound-http", feature = "tun"))]
            bound_http: bound_http.clone(),
        });
        ready
            .take()
            .unwrap()
            .send(Ok(session))
            .map_err(|_| DispatchError::ConnectionRefused)?;
        let mut beat = tokio::time::interval(config.heartbeat_interval);
        beat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        beat.tick().await;
        tokio::select! {
            _=connection.closed()=>{},
            ()=activity.retired_and_idle()=>{},
            ()=egress.revoked()=>{},
            _ = async {
                #[cfg(all(feature = "inbound-http", feature = "tun"))]
                if let Some(route) = &bound_http {
                    route.cancelled().await;
                    return;
                }
                std::future::pending::<()>().await;
            } => {},
            result=super::datagram::receive(&connection,&datagrams)=>{ result?; },
            result=async { loop { beat.tick().await; connection.send_datagram(bytes::Bytes::from_static(&[5,4])).map_err(failure)?; } #[allow(unreachable_code)] Ok::<_,io::Error>(()) }=>{ result?; },
        }
        Ok::<_, DispatchError>(())
    };
    let result = tokio::select! { biased;
        () = cancel.cancelled() => Err(DispatchError::NotAllowed),
        result = operation => result,
    };
    cancel.cancel();
    datagrams.close();
    if let Some(ready) = ready {
        let _ = ready.send(Err(result
            .err()
            .unwrap_or(DispatchError::ConnectionRefused)));
    }
    if let Some(ep) = endpoint {
        ep.close(0_u8.into(), b"");
        let _ = tokio::time::timeout(quic::CLOSE_TIMEOUT, ep.wait_idle()).await;
    }
    runtime.stop().await;
    if let Some(driver) = driver {
        let _ = driver.stop().await;
    }
}

fn tun_pending_send_enabled(
    apple: bool,
    inbound: crate::session::InboundKind,
    mode: crate::config::TuicUdpMode,
    uot: bool,
) -> bool {
    apple
        && inbound == crate::session::InboundKind::Tun
        && mode == crate::config::TuicUdpMode::Quic
        && !uot
}

#[cfg(test)]
#[path = "tun_send_selector_tests.rs"]
mod tun_send_selector_tests;

// Only actual TUIC UoT associations retain this bounded read-ahead buffer.
// Coalesce their small frame-header reads before acquiring the shared QUIC IO.
fn uot_receive_reader<R>(reader: R) -> impl tokio::io::AsyncRead + Unpin + Send + 'static
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    tokio::io::BufReader::with_capacity(8 * 1024, reader)
}

#[cfg(test)]
#[path = "uot_read_memory_tests.rs"]
mod uot_read_memory_tests;

fn apply_disable_sni(
    mut config: Arc<rustls::ClientConfig>,
    disable_sni: bool,
) -> Arc<rustls::ClientConfig> {
    // The verifier still receives Quinn's immutable server name.
    if disable_sni {
        Arc::make_mut(&mut config).enable_sni = false;
    }
    config
}

async fn current_tls_with_context(
    tls: &StandardTlsClient,
    disable_sni: bool,
    context: &EstablishContext,
) -> io::Result<Arc<rustls::ClientConfig>> {
    let (config, _) = tls.quic_config_with_context(context).await?;
    Ok(apply_disable_sni(config, disable_sni))
}

#[cfg(test)]
fn current_tls(
    tls: &StandardTlsClient,
    disable_sni: bool,
) -> io::Result<Arc<rustls::ClientConfig>> {
    let (config, _) = tls.quic_config()?;
    Ok(apply_disable_sni(config, disable_sni))
}

#[cfg(test)]
mod p08_tests {
    use super::*;

    #[test]
    fn wider_udp_uni_scope_requires_a_tun_and_exact_literal_direct_path() {
        use crate::{
            dialer::{Dialer, ResolvedEndpoint},
            session::InboundKind,
        };

        let peer = "192.0.2.1:443".parse().unwrap();
        let other = "192.0.2.2:443".parse().unwrap();
        let server = Destination::Ip(peer);
        let domain = Destination::domain("peer.invalid", 443).unwrap();
        let source = "198.51.100.1:12345".parse().unwrap();
        let tun = DatagramSession::new(InboundKind::Tun, source);
        let socks = DatagramSession::new(InboundKind::Socks5, source);
        let lazy = UpstreamPath::LazyDirect {
            dialer: Dialer::default(),
        };
        let prepared = |addresses| {
            UpstreamPath::direct(
                ResolvedEndpoint {
                    logical_host: peer.ip().to_string(),
                    port: peer.port(),
                    addresses,
                },
                Dialer::default(),
            )
        };
        let proxy = UpstreamPath::proxy(Arc::new(crate::outbound::RejectOutbound::default()));
        assert!(direct_literal_tun_datagrams(&tun, &lazy, &server, peer));
        assert!(direct_literal_tun_datagrams(
            &tun,
            &prepared(vec![peer]),
            &server,
            peer
        ));
        assert!(!direct_literal_tun_datagrams(&socks, &lazy, &server, peer));
        assert!(!direct_literal_tun_datagrams(&tun, &lazy, &domain, peer));
        assert!(!direct_literal_tun_datagrams(&tun, &lazy, &server, other));
        assert!(!direct_literal_tun_datagrams(&tun, &proxy, &server, peer));
        assert!(!direct_literal_tun_datagrams(
            &tun,
            &prepared(vec![peer, other]),
            &server,
            peer
        ));
    }

    #[tokio::test]
    async fn tuic_cold_connection_cannot_publish_an_early_quinn_handle_without_resumption() {
        struct Discard;
        #[async_trait]
        impl DatagramTransport for Discard {
            fn supports_shared_destinations(&self) -> bool {
                false
            }

            async fn send(&mut self, _: crate::session::Datagram) -> Result<(), DispatchError> {
                Ok(())
            }
            async fn receive(&mut self) -> Result<crate::session::Datagram, DispatchError> {
                std::future::pending().await
            }
        }
        let parsed = crate::config::Config::parse_yaml(
            br#"proxies: [{name: edge, type: tuic, server: peer.invalid, port: 443, uuid: 01234567-89ab-cdef-0123-456789abcdef}]"#,
        ).unwrap();
        let crate::config::ProxyProtocol::Tuic(config) = &parsed.proxies[0].protocol else {
            panic!("TUIC");
        };
        let node = TuicOutbound::new_with_path(
            config,
            UpstreamPath::LazyDirect {
                dialer: crate::dialer::Dialer::default(),
            },
        )
        .unwrap();
        // A request for early data alone cannot make a cold client connection
        // available. No sockets, system resolver, peers, or ticket cache exist.
        let mut tls = (*current_tls(&node.tls, config.disable_sni).unwrap()).clone();
        tls.enable_early_data = true;
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        let peer = "192.0.2.1:443".parse().unwrap();
        let (socket, driver) =
            quic::attach(Box::new(Discard), peer, DatagramBudget::new(1400, 1400)).unwrap();
        let runtime = Arc::new(OwnedRuntime::new(CancellationToken::new()));
        let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            socket,
            runtime.clone(),
        )
        .unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
        let connecting = endpoint.connect(peer, "peer.invalid").unwrap();
        assert!(
            connecting.into_0rtt().is_err(),
            "a cold client obtained an early handle"
        );
        endpoint.close(0_u8.into(), b"");
        runtime.stop().await;
        drop(endpoint);
        driver.stop().await.unwrap();
    }

    fn has_extension(hello: &[u8], target: u16) -> bool {
        assert_eq!(hello[0], 1);
        let mut at = 4 + 2 + 32;
        at += 1 + usize::from(hello[at]);
        let ciphers = usize::from(u16::from_be_bytes([hello[at], hello[at + 1]]));
        at += 2 + ciphers;
        at += 1 + usize::from(hello[at]);
        let end = at + 2 + usize::from(u16::from_be_bytes([hello[at], hello[at + 1]]));
        at += 2;
        while at < end {
            let kind = u16::from_be_bytes([hello[at], hello[at + 1]]);
            let len = usize::from(u16::from_be_bytes([hello[at + 2], hello[at + 3]]));
            if kind == target {
                return true;
            }
            at += 4 + len;
        }
        false
    }

    fn sni_extension(hello: &[u8]) -> bool {
        has_extension(hello, 0)
    }

    #[cfg(feature = "ech")]
    #[tokio::test]
    async fn tuic_ech_encrypts_quic_client_hello_and_dynamic_ech_fails_closed_without_dns() {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        let mut content = vec![7, 0, 32, 0, 32];
        content.extend_from_slice(&[7; 32]);
        content.extend_from_slice(&[0, 4, 0, 1, 0, 1, 0, 14]);
        content.extend_from_slice(b"public.invalid");
        content.extend_from_slice(&[0, 0]);
        let mut list = ((content.len() + 4) as u16).to_be_bytes().to_vec();
        list.extend_from_slice(&[0xfe, 0x0d]);
        list.extend_from_slice(&(content.len() as u16).to_be_bytes());
        list.extend_from_slice(&content);
        let encoded = STANDARD.encode(&list);

        let static_cfg = crate::config::Config::parse_yaml(
            serde_json::json!({
                "proxies": [{
                    "name": "edge",
                    "type": "tuic",
                    "server": "192.0.2.1",
                    "sni": "inner.invalid",
                    "port": 443,
                    "uuid": "01234567-89ab-cdef-0123-456789abcdef",
                    "ech-opts": {"enable": true, "config": encoded}
                }]
            })
            .to_string()
            .as_bytes(),
        )
        .unwrap();
        let crate::config::ProxyProtocol::Tuic(static_tuic) = &static_cfg.proxies[0].protocol
        else {
            panic!("TUIC")
        };
        let node = TuicOutbound::new_with_path(
            static_tuic,
            UpstreamPath::LazyDirect {
                dialer: crate::dialer::Dialer::default(),
            },
        )
        .unwrap();
        let tls_cfg = current_tls_with_context(
            &node.tls,
            static_tuic.disable_sni,
            &EstablishContext::default(),
        )
        .await
        .unwrap();
        let mut connection = rustls::quic::ClientConnection::new(
            tls_cfg,
            rustls::quic::Version::V1,
            rustls::pki_types::ServerName::try_from(static_tuic.tls.server_name.clone()).unwrap(),
            Vec::new(),
        )
        .unwrap();
        let mut hello = Vec::new();
        connection.write_hs(&mut hello);
        assert!(has_extension(&hello, 0xfe0d), "missing ECH extension");
        assert!(
            !hello
                .windows(b"inner.invalid".len())
                .any(|w| w == b"inner.invalid"),
            "inner SNI leaked in cleartext QUIC ClientHello"
        );
        assert!(
            hello
                .windows(b"public.invalid".len())
                .any(|w| w == b"public.invalid"),
            "outer public_name missing from QUIC ClientHello"
        );

        let dynamic_cfg = crate::config::Config::parse_yaml(
            serde_json::json!({
                "proxies": [{
                    "name": "edge",
                    "type": "tuic",
                    "server": "inner.invalid",
                    "port": 443,
                    "uuid": "01234567-89ab-cdef-0123-456789abcdef",
                    "ech-opts": {"enable": true, "query-server-name": "query.invalid"}
                }]
            })
            .to_string()
            .as_bytes(),
        )
        .unwrap();
        let crate::config::ProxyProtocol::Tuic(dynamic_tuic) = &dynamic_cfg.proxies[0].protocol
        else {
            panic!("TUIC")
        };
        let dynamic_node = TuicOutbound::new_with_path(
            dynamic_tuic,
            UpstreamPath::LazyDirect {
                dialer: crate::dialer::Dialer::default(),
            },
        )
        .unwrap();
        assert!(
            current_tls_with_context(
                &dynamic_node.tls,
                dynamic_tuic.disable_sni,
                &EstablishContext::default(),
            )
            .await
            .is_err(),
            "dynamic ECH must fail closed without a bound DNS resolution context"
        );
    }
    #[test]
    fn tuic_disable_sni_changes_real_quic_hello_without_changing_verification_policy() {
        for disable in [false, true] {
            let config=crate::config::Config::parse_yaml(serde_json::json!({"proxies":[{"name":"edge","type":"tuic","server":"peer.invalid","port":443,"uuid":"01234567-89ab-cdef-0123-456789abcdef","disable-sni":disable,"name-cert-verify":"identity.example","fingerprint":"12".repeat(32)}]}).to_string().as_bytes()).unwrap();
            let crate::config::ProxyProtocol::Tuic(config) = &config.proxies[0].protocol else {
                panic!("TUIC")
            };
            assert!(!config.tls.certificate.skip_cert_verify);
            assert_eq!(
                config.tls.certificate.verification_name.as_deref(),
                Some("identity.example")
            );
            assert_eq!(config.tls.certificate.fingerprint, Some([0x12; 32]));
            let node = TuicOutbound::new_with_path(
                config,
                UpstreamPath::LazyDirect {
                    dialer: crate::dialer::Dialer::default(),
                },
            )
            .unwrap();
            let mut connection = rustls::quic::ClientConnection::new(
                current_tls(&node.tls, config.disable_sni).unwrap(),
                rustls::quic::Version::V1,
                rustls::pki_types::ServerName::try_from(config.tls.server_name.clone()).unwrap(),
                Vec::new(),
            )
            .unwrap();
            let mut hello = Vec::new();
            connection.write_hs(&mut hello);
            assert_eq!(sni_extension(&hello), !disable);
        }
    }
}

#[cfg(all(
    test,
    windows,
    feature = "windows-uwp",
    feature = "inbound-http",
    feature = "tun"
))]
mod winrt_bound_http_memory_tests {
    use super::*;
    use crate::config::{Config, ProxyProtocol};

    fn config(server: &str, fields: &str) -> TuicOutboundConfig {
        let config = Config::parse_yaml(
            format!(
                "proxies:\n  - name: synthetic\n    type: tuic\n    server: {server}\n    port: 443\n    uuid: 01234567-89ab-cdef-0123-456789abcdef\n    password: synthetic\n{fields}"
            )
            .as_bytes(),
        )
        .unwrap();
        let ProxyProtocol::Tuic(config) = &config.proxies[0].protocol else {
            panic!("TUIC fixture configuration")
        };
        config.clone()
    }

    #[test]
    fn winrt_bound_http_admits_direct_static_tuic_profiles_and_revokes_on_route_change() {
        let (dialer, revoke) = crate::windows::route_epoch::memory_dialer();
        let direct = UpstreamPath::LazyDirect { dialer };

        for fields in [
            "",
            "    udp-relay-mode: quic\n",
            "    udp-over-stream: true\n",
        ] {
            let outbound =
                TuicOutbound::new_with_path(&config("192.0.2.10", fields), direct.clone()).unwrap();
            assert!(
                outbound.supports_bound_http_tcp(),
                "expected WinRT bound HTTP reuse for {fields:?}"
            );
            assert!(
                Arc::new(outbound)
                    .prepare_bound_http_tcp(
                        StreamSession {
                            inbound: InboundKind::Tun,
                            source: "198.18.0.2:40000".parse().unwrap(),
                            destination: Destination::Ip("192.0.2.20:443".parse().unwrap()),
                            metadata: Default::default(),
                            sniffed_domain: None,
                        },
                        EstablishContext::default(),
                    )
                    .is_none(),
                "no warm carrier before first dial"
            );
        }

        let zero_open = TuicOutbound::new_with_path(
            &config("192.0.2.10", "    max-open-streams: 1\n"),
            direct.clone(),
        )
        .unwrap();
        assert!(!zero_open.supports_bound_http_tcp());

        let domain =
            TuicOutbound::new_with_path(&config("quic.invalid", ""), direct.clone()).unwrap();
        assert!(!domain.supports_bound_http_tcp());

        let proxy = TuicOutbound::new_with_path(
            &config("192.0.2.10", ""),
            UpstreamPath::proxy(Arc::new(crate::outbound::RejectOutbound::default())),
        )
        .unwrap();
        assert!(!proxy.supports_bound_http_tcp());

        let uot = TuicOutbound::new_with_path(
            &config("192.0.2.10", "    udp-over-stream: true\n"),
            direct,
        )
        .unwrap();
        assert!(uot.supports_bound_http_tcp());
        revoke.cancel();
        assert!(!uot.supports_bound_http_tcp());
    }

    #[test]
    fn winrt_udp_send_batch_requires_bound_physical_direct_literal_tun_peer() {
        use std::net::{Ipv4Addr, SocketAddr};
        use std::num::NonZeroU32;

        let peer: SocketAddr = "192.0.2.10:443".parse().unwrap();
        let server = Destination::Ip(peer);
        let source: SocketAddr = "198.18.0.2:40000".parse().unwrap();
        let tun = DatagramSession::new(InboundKind::Tun, source);
        let socks = DatagramSession::new(InboundKind::Socks5, source);
        let bound = crate::dialer::Dialer::default()
            .with_windows_interface(
                Some((Ipv4Addr::new(192, 0, 2, 1), NonZeroU32::new(7).unwrap())),
                None,
            )
            .with_physical_adapter("test-provider".into());
        let direct = UpstreamPath::LazyDirect {
            dialer: bound.clone(),
        };
        assert!(windows_udp_send_batch_enabled(&tun, &direct, &server, peer));
        assert!(!windows_udp_send_batch_enabled(
            &socks, &direct, &server, peer
        ));
        let domain = Destination::domain("quic.invalid", 443).unwrap();
        assert!(!windows_udp_send_batch_enabled(
            &tun, &direct, &domain, peer
        ));
        let mut no_gso = bound.connections();
        no_gso.quic.disable_gso = true;
        let disabled = UpstreamPath::LazyDirect {
            dialer: bound.with_connections(no_gso),
        };
        assert!(!windows_udp_send_batch_enabled(
            &tun, &disabled, &server, peer
        ));
    }
}
