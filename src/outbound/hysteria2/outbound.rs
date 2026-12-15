use crate::{
    config::{Hysteria2OutboundConfig, Network},
    dispatch::{DatagramTransport, DispatchError},
    outbound::{
        ConnectedStream, DatagramRequest, EstablishContext, OutboundConnector, UpstreamPath,
        owned_stream::OwnedStream, server_destination,
    },
    resources::observation::{self, ResourceKind},
    security::{
        SecurityContext, StandardTlsClient, TLS_RESUMPTION_SESSION_BUDGET, TlsClientIdentity,
        TlsClientOptions, TlsVersions,
    },
    session::{DatagramSession, Destination, StreamSession},
    transport::quic::{self, OwnedRuntime},
};
use async_trait::async_trait;
use bytes::Bytes;
use std::{
    collections::hash_map::DefaultHasher,
    hash::{Hash, Hasher},
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::AsyncWriteExt,
    sync::{Mutex as AsyncMutex, watch},
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

#[cfg(all(feature = "inbound-http", feature = "tun"))]
use crate::{
    dispatch::HttpTcpPlan,
    outbound::{bound_route::BoundRouteLease, connector::BoundHttpTcpPlan},
    session::InboundKind,
};
#[cfg(all(feature = "inbound-http", feature = "tun"))]
use std::sync::atomic::{AtomicBool, Ordering};

/// A node owns its authenticated sessions and all their drivers. Individual
/// streams never own a shared session's cancellation token.
pub struct Hysteria2Outbound {
    config: Arc<Hysteria2OutboundConfig>,
    server: Destination,
    upstream: UpstreamPath,
    tls: StandardTlsClient,
    realm_tls: Option<StandardTlsClient>,
    current: Box<[AsyncMutex<Option<Arc<Handshake>>>]>,
    pacer: Arc<super::bandwidth::Pacer>,
    cancel: CancellationToken,
    admission: Mutex<()>,
    tasks: TaskTracker,
}

struct Session {
    paths: crate::resources::CarrierPaths,
    connection: quinn::Connection,
    cancel: CancellationToken,
    udp_enabled: bool,
    datagrams: Arc<super::datagram::Registry>,
    #[cfg(all(feature = "inbound-http", feature = "tun"))]
    bound_http: Option<Arc<BoundHttpGeneration>>,
    #[cfg(feature = "interop-test")]
    bandwidth: Arc<super::bandwidth::Bandwidth>,
    #[cfg(all(
        feature = "interop-test-hy2-hop",
        any(unix, all(windows, feature = "windows-uwp", feature = "interop-test"))
    ))]
    hop_observer: Option<super::hop_observer::Generation>,
}

impl Session {
    fn is_open(&self) -> bool {
        self.paths.current()
            && !self.cancel.is_cancelled()
            && self.connection.close_reason().is_none()
    }
}

#[cfg(all(feature = "inbound-http", feature = "tun"))]
struct BoundHttpGeneration {
    route: BoundRouteLease,
    revoked: AtomicBool,
}

#[cfg(all(feature = "inbound-http", feature = "tun"))]
impl BoundHttpGeneration {
    fn authenticated(route: Option<BoundRouteLease>, rate: u64) -> Option<Arc<Self>> {
        let route = if cfg!(target_vendor = "apple") {
            route.filter(|_| rate > 0)?
        } else {
            route?
        };
        Some(Arc::new(Self {
            route,
            revoked: AtomicBool::new(false),
        }))
    }

    fn recheck(&self, current: Option<&BoundRouteLease>) -> bool {
        let valid = if cfg!(target_vendor = "apple") {
            current.is_some_and(|lease| self.route.same(lease))
        } else {
            self.route.verify_current().is_ok()
        };
        if !valid {
            self.revoked.store(true, Ordering::Release);
            return false;
        }
        !self.revoked.load(Ordering::Acquire)
    }
}

#[derive(Clone)]
enum Ready {
    Pending,
    Open(Arc<Session>),
    Failed(Arc<DispatchError>),
}

/// A slot retains its offer even when every waiting call has gone away. The
/// driver owns publication and holds no Handshake Arc, so there is no cycle.
struct Handshake {
    cancel: CancellationToken,
    ready: watch::Receiver<Ready>,
}

impl Handshake {
    fn initializing(&self) -> bool {
        matches!(*self.ready.borrow(), Ready::Pending)
    }

    fn finished(&self) -> bool {
        match &*self.ready.borrow() {
            Ready::Failed(_) => true,
            Ready::Open(session) => !session.paths.current(),
            Ready::Pending => false,
        }
    }

    async fn wait_ready(&self) -> Result<Arc<Session>, DispatchError> {
        let mut ready = self.ready.clone();
        loop {
            let state = ready.borrow_and_update().clone();
            match state {
                Ready::Open(session) => {
                    if !session.is_open() {
                        return Err(DispatchError::ConnectionRefused);
                    }
                    session.paths.admit()?;
                    return Ok(session);
                }
                Ready::Failed(error) => return Err(copy_failure(&error)),
                Ready::Pending => {}
            }
            if ready.changed().await.is_err() {
                return Err(DispatchError::ConnectionRefused);
            }
        }
    }
}

struct CreationGuard<'a> {
    handshake: &'a Handshake,
    armed: bool,
}

impl Drop for CreationGuard<'_> {
    fn drop(&mut self) {
        if self.armed && self.handshake.initializing() {
            self.handshake.cancel.cancel();
        }
    }
}

fn copy_failure(error: &DispatchError) -> DispatchError {
    match error {
        DispatchError::NotAllowed => DispatchError::NotAllowed,
        DispatchError::RuleEvaluation(failure) => DispatchError::RuleEvaluation(*failure),
        DispatchError::NetworkUnreachable => DispatchError::NetworkUnreachable,
        DispatchError::HostUnreachable => DispatchError::HostUnreachable,
        DispatchError::ConnectionRefused => DispatchError::ConnectionRefused,
        DispatchError::TimedOut => DispatchError::TimedOut,
        DispatchError::Other(message) => DispatchError::Other(message.clone()),
    }
}

impl std::fmt::Debug for Hysteria2Outbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hysteria2Outbound").finish_non_exhaustive()
    }
}

impl Hysteria2Outbound {
    /// Test-only controller/path evidence; no configuration or traffic addresses.
    #[cfg(feature = "interop-test")]
    pub async fn congestion_observation(&self) -> Option<(u64, quinn::ConnectionStats)> {
        for slot in &self.current {
            let slot = slot.lock().await;
            if let Some(handshake) = slot.as_ref()
                && let Ready::Open(session) = &*handshake.ready.borrow()
            {
                return Some((
                    session
                        .bandwidth
                        .rate
                        .load(std::sync::atomic::Ordering::Relaxed),
                    session.connection.stats(),
                ));
            }
        }
        None
    }
    pub fn new_with_path(
        config: &Hysteria2OutboundConfig,
        upstream: UpstreamPath,
    ) -> io::Result<Self> {
        Self::with_shared_security(
            config,
            upstream,
            &SecurityContext::new(),
            TLS_RESUMPTION_SESSION_BUDGET,
            64 * 1024,
        )
    }

    pub(crate) fn with_shared_security(
        config: &Hysteria2OutboundConfig,
        upstream: UpstreamPath,
        security: &SecurityContext,
        resumption_sessions: usize,
        buffer_limit: usize,
    ) -> io::Result<Self> {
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
                    .map(|identity| TlsClientIdentity::from_config(identity, security))
                    .transpose()?,
                ..Default::default()
            },
            resumption_sessions,
            buffer_limit,
        )?;
        let realm_tls = config
            .realm
            .as_ref()
            .and_then(|options| options.tls.as_ref())
            .map(|policy| {
                StandardTlsClient::with_options(
                    security,
                    &policy.server_name,
                    TlsClientOptions {
                        versions: TlsVersions::Tls12And13,
                        alpn: policy.alpn.clone(),
                        certificate: policy.certificate.clone(),
                        identity: policy
                            .identity
                            .as_ref()
                            .map(|identity| TlsClientIdentity::from_config(identity, security))
                            .transpose()?,
                        ..Default::default()
                    },
                    0,
                    buffer_limit,
                )
            })
            .transpose()?;
        // Spread UDP receive/forward work across a small lazy pool. A one-byte
        // receive declaration cannot be divided.
        let count = if config.down != 1 {
            crate::limits::HY2_AUTH_SESSIONS
        } else {
            1
        };
        Ok(Self {
            config: Arc::new(config.clone()),
            server: server_destination(&config.address, config.port)?,
            upstream,
            tls,
            realm_tls,
            current: (0..count)
                .map(|_| AsyncMutex::new(None))
                .collect::<Vec<_>>()
                .into_boxed_slice(),
            pacer: Arc::new(super::bandwidth::Pacer::default()),
            cancel: CancellationToken::new(),
            admission: Mutex::new(()),
            tasks: TaskTracker::new(),
        })
    }

    fn session_index(&self, source: SocketAddr, network: Network) -> usize {
        // Quinn writes DATAGRAM frames before STREAM frames. Keep reliable
        // traffic moving when a handset's datagram session is backlogged.
        if cfg!(target_os = "android")
            && self.config.up == 0
            && self.config.down == 0
            && self.current.len() == 2
        {
            return match network {
                Network::Tcp => 0,
                Network::Udp => 1,
            };
        }
        let mut hash = DefaultHasher::new();
        source.hash(&mut hash);
        (hash.finish() % self.current.len() as u64) as usize
    }

    #[cfg(all(feature = "inbound-http", feature = "tun"))]
    fn bound_http_path(&self, inbound: InboundKind) -> Option<(UpstreamPath, BoundRouteLease)> {
        if self.cancel.is_cancelled()
            || inbound != InboundKind::Tun
            || self.config.realm.is_some()
            || !self.tls.permits_static_http_reuse()
            || !cfg!(any(
                target_vendor = "apple",
                all(windows, feature = "windows-uwp")
            ))
            || (cfg!(target_vendor = "apple") && !apple_bound_http_profile(&self.config))
        {
            return None;
        }
        self.upstream.acquire_bound_http_route(&self.server)
    }

    #[cfg(all(feature = "inbound-http", feature = "tun"))]
    fn ready_bound_http(
        &self,
        source: SocketAddr,
    ) -> Option<(Arc<Session>, Arc<BoundHttpGeneration>)> {
        if !self.supports_bound_http_tcp() {
            return None;
        }
        let session = {
            let slot = self.current[self.session_index(source, Network::Tcp)]
                .try_lock()
                .ok()?;
            let ready = slot.as_ref()?.ready.borrow();
            let Ready::Open(session) = &*ready else {
                return None;
            };
            session.clone()
        };
        if !session.is_open() {
            return None;
        }
        let generation = session.bound_http.as_ref()?.clone();
        let current = if cfg!(target_vendor = "apple") {
            self.bound_http_path(InboundKind::Tun)
                .map(|(_, route)| route)
        } else {
            None
        };
        if !generation.recheck(current.as_ref()) || self.cancel.is_cancelled() || !session.is_open()
        {
            return None;
        }
        Some((session, generation))
    }

    async fn session(
        &self,
        datagram: DatagramSession,
        network: Network,
        context: &EstablishContext,
    ) -> Result<Arc<Session>, DispatchError> {
        if tokio::time::Instant::now() >= context.deadline() {
            return Err(DispatchError::TimedOut);
        }
        let _waiter = observation::track(ResourceKind::Waiter);
        let index = self.session_index(datagram.source, network);
        tokio::select! {biased;
            () = self.cancel.cancelled() => Err(DispatchError::NotAllowed),
            result = context.run("Hysteria2 session", async {
                let mut current = self.current[index].lock().await;
                // A failed offer becomes replaceable only after its driver has
                // finished cleanup. Repeated calls cannot stack retiring tasks.
                let (handshake, created) = match current.as_ref().filter(|offer| !offer.finished()) {
                    Some(handshake) => (handshake.clone(), false),
                    None => {
                        let handshake = self.start_handshake(index, datagram, context)?;
                        *current = Some(handshake.clone());
                        (handshake, true)
                    }
                };
                let independent = !self.config.handshake_timeout.is_zero();
                // Default offers retain the creator's serialization and
                // cancellation semantics. Positive timeouts share a pending
                // offer without keeping its first waiter or the slot lock.
                if independent { drop(current); }
                let mut guard = CreationGuard {
                    handshake: &handshake,
                    armed: created && !independent,
                };
                let result = handshake.wait_ready().await;
                guard.armed = false;
                result
            }) => result,
        }
    }

    fn start_handshake(
        &self,
        index: usize,
        datagram: DatagramSession,
        context: &EstablishContext,
    ) -> Result<Arc<Handshake>, DispatchError> {
        let _admission = self.admission.lock().unwrap();
        if self.cancel.is_cancelled() {
            return Err(DispatchError::NotAllowed);
        }
        let context = if self.config.handshake_timeout.is_zero() {
            context.clone()
        } else {
            context.hysteria2_handshake(self.config.handshake_timeout)?
        };
        let cancel = self.cancel.child_token();
        let (ready, receive) = watch::channel(Ready::Pending);
        let handshake = Arc::new(Handshake {
            cancel: cancel.clone(),
            ready: receive,
        });
        let config = self.config.clone();
        #[cfg(all(feature = "inbound-http", feature = "tun"))]
        let (upstream, bound_http) = self.bound_http_path(datagram.inbound).map_or_else(
            || (self.upstream.clone(), None),
            |(upstream, route)| (upstream, Some(route)),
        );
        #[cfg(not(all(feature = "inbound-http", feature = "tun")))]
        let upstream = self.upstream.clone();
        let server = self.server.clone();
        let tls = self.tls.clone();
        let realm_tls = self.realm_tls.clone();
        let bandwidth = Arc::new(super::bandwidth::Bandwidth::with_pacer(self.pacer.clone()));
        let count = self.current.len() as u64;
        let receive_rate =
            self.config.down / count + u64::from((index as u64) < self.config.down % count);
        let task = observation::track(ResourceKind::Task);
        self.tasks.spawn(observation::bind(Box::pin(async move {
            let _task = task;
            drive(
                config,
                upstream,
                server,
                tls,
                realm_tls,
                datagram,
                context,
                cancel,
                ready,
                bandwidth,
                receive_rate,
                count as usize,
                #[cfg(all(feature = "inbound-http", feature = "tun"))]
                bound_http,
            )
            .await;
        })));
        Ok(handshake)
    }
}

#[cfg(all(feature = "inbound-http", feature = "tun"))]
fn apple_bound_http_profile(config: &Hysteria2OutboundConfig) -> bool {
    config.up > 0
        && config.down > 0
        && config.hopping.is_none()
        && config.realm.is_none()
        && config.gecko.is_none()
        && config.obfs_password.is_none()
        && config.tls.identity.is_none()
        && config.tls.ech.is_none()
        && !config.tls.certificate.skip_cert_verify
}

#[async_trait]
impl OutboundConnector for Hysteria2Outbound {
    #[cfg(feature = "inbound-http")]
    fn permits_http_tcp_reuse(&self) -> bool {
        !self.cancel.is_cancelled()
            && self.config.hopping.is_none()
            && self.config.realm.is_none()
            && self.tls.permits_static_http_reuse()
            && self.upstream.permits_static_direct_http_reuse(&self.server)
    }

    #[cfg(all(feature = "inbound-http", feature = "tun"))]
    fn supports_bound_http_tcp(&self) -> bool {
        if self.cancel.is_cancelled() || !self.tls.permits_static_http_reuse() {
            return false;
        }
        #[cfg(target_vendor = "apple")]
        {
            apple_bound_http_profile(&self.config)
                && self.upstream.bound_http_route(&self.server).is_some()
        }
        #[cfg(all(windows, feature = "windows-uwp"))]
        {
            if self.config.realm.is_some() {
                self.upstream.has_windows_route_epoch()
            } else {
                self.upstream.bound_http_route(&self.server).is_some()
            }
        }
        #[cfg(not(any(target_vendor = "apple", all(windows, feature = "windows-uwp"))))]
        {
            false
        }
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
        let (shared, generation) = self.ready_bound_http(session.source)?;
        let key = generation
            .route
            .carrier_reuse_key(Arc::clone(&generation), &shared.cancel);
        Some(Box::new(BoundHttpTcpPlan::new(key, move || async move {
            generation
                .route
                .connect_http(async {
                    let (shared, current) = self
                        .ready_bound_http(session.source)
                        .ok_or(DispatchError::NotAllowed)?;
                    if !Arc::ptr_eq(&current, &generation) {
                        return Err(DispatchError::NotAllowed);
                    }
                    let request = super::wire::tcp_request(&session.destination)?;
                    open_stream(&shared, session.destination, request, &context)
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
        let request = super::wire::tcp_request(&session.destination)?;
        let shared = self
            .session(
                DatagramSession::new(session.inbound, session.source)
                    .with_metadata(session.metadata.clone()),
                Network::Tcp,
                context,
            )
            .await?;
        open_stream(&shared, session.destination, request, context).await
    }

    async fn open_datagram(
        &self,
        request: DatagramRequest,
        context: &EstablishContext,
    ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
        let session = self
            .session(request.session.clone(), Network::Udp, context)
            .await?;
        if !session.udp_enabled || session.connection.max_datagram_size().is_none() {
            return Err(DispatchError::NotAllowed);
        }
        session.datagrams.open(
            session.connection.clone(),
            session.cancel.clone(),
            self.config.udp_mtu,
            request.budget(),
            #[cfg(all(
                feature = "interop-test-hy2-hop",
                any(unix, all(windows, feature = "windows-uwp", feature = "interop-test"))
            ))]
            session
                .hop_observer
                .map(|observer| (observer, request.session.source)),
        )
    }

    fn begin_shutdown(&self) {
        let _admission = self.admission.lock().unwrap();
        self.cancel.cancel();
        self.tasks.close();
    }

    async fn shutdown(&self) {
        self.begin_shutdown();
        self.tasks.wait().await;
        for slot in &self.current {
            slot.lock().await.take();
        }
    }
}

async fn open_stream(
    shared: &Session,
    destination: Destination,
    request: Vec<u8>,
    context: &EstablishContext,
) -> Result<ConnectedStream, DispatchError> {
    tokio::select! {biased;
        () = shared.cancel.cancelled() => Err(DispatchError::ConnectionRefused),
        result = context.run_io("Hysteria2 TCP request", async {
            let (mut send, recv) = shared.connection.open_bi().await.map_err(failure)?;
            tokio::io::AsyncWriteExt::write_all(&mut send, &request).await?;
            send.flush().await?;
            let stream = super::stream::TcpStream::new(recv, send);
            Ok(ConnectedStream {
                io: Box::new(OwnedStream::new(Box::new(stream), shared.cancel.child_token())),
                effective_peer: destination,
            })
        }) => result,
    }
}

impl Drop for Hysteria2Outbound {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

#[allow(clippy::too_many_arguments)]
async fn drive(
    config: Arc<Hysteria2OutboundConfig>,
    upstream: UpstreamPath,
    server: Destination,
    tls: StandardTlsClient,
    realm_tls: Option<StandardTlsClient>,
    datagram: DatagramSession,
    context: EstablishContext,
    cancel: CancellationToken,
    ready: watch::Sender<Ready>,
    bandwidth: Arc<super::bandwidth::Bandwidth>,
    receive_rate: u64,
    session_count: usize,
    #[cfg(all(feature = "inbound-http", feature = "tun"))] bound_http: Option<BoundRouteLease>,
) {
    #[cfg(all(
        feature = "interop-test-hy2-hop",
        any(unix, all(windows, feature = "windows-uwp", feature = "interop-test"))
    ))]
    let hop_observer = super::hop_observer::Generation::begin(&config, &upstream, &server);
    let runtime = Arc::new(OwnedRuntime::new(CancellationToken::new()));
    let mut endpoint = None;
    let mut paths = None;
    let mut realm_pending = super::realm::Pending::default();
    let (datagrams, submissions) = super::datagram::Registry::new();
    let datagrams = Arc::new(datagrams);
    let _pool = observation::track(ResourceKind::Pool);
    let established = CancellationToken::new();
    let deadline = context.deadline();
    let operation = async {
        let _handshake = observation::track(ResourceKind::Handshake);
        #[cfg(all(feature = "inbound-http", feature = "tun"))]
        let (lease_upstream, datagram_inbound, tls_static_http) = (
            upstream.clone(),
            datagram.inbound,
            tls.permits_static_http_reuse(),
        );
        let (tls, _) = tls
            .quic_config_with_context(&context)
            .await
            .map_err(failure)?;
        let path = crate::resources::CarrierPaths::capture(super::paths::Paths::open(
            config.clone(),
            upstream,
            &server,
            datagram,
            context,
            bandwidth.clone(),
            super::paths::RealmSetup {
                tls: realm_tls.as_ref(),
                pending: &mut realm_pending,
            },
            #[cfg(all(
                feature = "interop-test-hy2-hop",
                any(unix, all(windows, feature = "windows-uwp", feature = "interop-test"))
            ))]
            hop_observer,
        ))
        .await;
        #[cfg(all(
            feature = "interop-test-hy2-hop",
            any(unix, all(windows, feature = "windows-uwp", feature = "interop-test"))
        ))]
        let path = path.inspect_err(|_| {
            if let Some(observer) = hop_observer {
                observer.error("initial_path_failed");
            }
        });
        let ((path, socket), egress) = path?;
        let peer = path.peer;
        let mtu = path.mtu;
        paths = Some(path);
        // The DIRECT transport opens its socket on the first send. The bound
        // dialer verifies the interface before that first packet leaves.
        #[cfg(all(feature = "inbound-http", feature = "tun"))]
        let bound_http = if config.realm.is_some() && BoundRouteLease::is_winrt_platform() {
            if datagram_inbound == InboundKind::Tun && tls_static_http {
                lease_upstream
                    .for_server(&Destination::Ip(peer), false)
                    .bound_http_route(&Destination::Ip(peer))
                    .filter(|route| route.matches_peer(peer))
            } else {
                None
            }
        } else if cfg!(target_vendor = "apple")
            && bound_http
                .as_ref()
                .is_some_and(|route| !route.matches_peer(peer))
        {
            return Err(DispatchError::NotAllowed);
        } else {
            bound_http.filter(|route| route.matches_peer(peer))
        };
        let mut limits = quinn::TransportConfig::default();
        quic::configure_receive_windows(
            &mut limits,
            config.stream_window,
            config.connection_window,
            quic::RECEIVE_WINDOW_POLICY,
        )?;
        limits
            .initial_mtu(mtu)
            .min_mtu(mtu)
            .mtu_discovery_config(None)
            .enable_segmentation_offload(quinn::AsyncUdpSocket::max_transmit_segments(&*socket) > 1)
            .max_concurrent_bidi_streams(0_u8.into())
            .max_concurrent_uni_streams((crate::limits::HY2_UNI_STREAMS as u32).into())
            .send_window((crate::limits::HY2_SEND_WINDOW / session_count) as u64)
            .datagram_receive_buffer_size(Some(
                crate::limits::HY2_DATAGRAM_RECEIVE_BUFFER / session_count,
            ))
            .datagram_send_buffer_size(crate::limits::HY2_DATAGRAM_SEND_BUFFER / session_count)
            .max_idle_timeout(Some(Duration::from_secs(30).try_into().map_err(failure)?))
            .keep_alive_interval(Some(Duration::from_secs(10)))
            .congestion_controller_factory(bandwidth.clone());
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(failure)?;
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
        let (mut control, mut requests) = h3::client::builder()
            .max_field_section_size(crate::limits::HY2_AUTH_HEADERS as u64)
            .build::<_, _, Bytes>(h3_quinn::Connection::new(connection.clone()))
            .await
            .map_err(failure)?;
        let request = http::Request::builder()
            .method("POST")
            .uri("https://hysteria/auth")
            .header(
                "Hysteria-Auth",
                http::HeaderValue::from_bytes(config.password.as_bytes()).map_err(failure)?,
            )
            .header("Hysteria-CC-RX", receive_rate.to_string())
            .header("Hysteria-Padding", "padding")
            .body(())
            .map_err(failure)?;
        // The driver must be polled during auth and retained afterward. Do not
        // enable H3 DATAGRAM: Hysteria consumes raw QUIC DATAGRAM frames.
        let auth = async {
            let mut stream = requests.send_request(request).await.map_err(failure)?;
            stream.finish().await.map_err(failure)?;
            let response = stream.recv_response().await.map_err(failure)?;
            if response.status().as_u16() != 233 {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let udp_enabled = response
                .headers()
                .get("Hysteria-UDP")
                .is_some_and(|value| value == "true");
            let server_rx = response
                .headers()
                .get("Hysteria-CC-RX")
                .ok_or(io::ErrorKind::InvalidData)?;
            let rate = super::bandwidth::negotiate(config.up, server_rx.as_bytes())?;
            bandwidth
                .rate
                .store(rate, std::sync::atomic::Ordering::Relaxed);
            Ok::<_, io::Error>(udp_enabled)
        };
        let udp_enabled = tokio::select! {
            _ = control.wait_idle() => return Err(DispatchError::ConnectionRefused),
            result = auth => result?,
        };
        drop(_handshake);
        egress.admit()?;
        let session = Arc::new(Session {
            paths: egress.clone(),
            connection: connection.clone(),
            cancel: cancel.clone(),
            udp_enabled,
            datagrams: datagrams.clone(),
            #[cfg(all(feature = "inbound-http", feature = "tun"))]
            bound_http: BoundHttpGeneration::authenticated(
                bound_http.clone(),
                bandwidth.rate.load(Ordering::Relaxed),
            ),
            #[cfg(feature = "interop-test")]
            bandwidth: bandwidth.clone(),
            #[cfg(all(
                feature = "interop-test-hy2-hop",
                any(unix, all(windows, feature = "windows-uwp", feature = "interop-test"))
            ))]
            hop_observer,
        });
        if tokio::time::Instant::now() >= deadline {
            return Err(DispatchError::TimedOut);
        }
        #[cfg(all(
            feature = "interop-test-hy2-hop",
            any(unix, all(windows, feature = "windows-uwp", feature = "interop-test"))
        ))]
        if udp_enabled
            && connection.max_datagram_size().is_some()
            && let Some(observer) = hop_observer
        {
            observer.authenticated();
        }
        established.cancel();
        ready.send_replace(Ready::Open(session));
        tokio::select! {
            _ = connection.closed() => {},
            () = egress.revoked() => {},
            _ = control.wait_idle() => {},
            _ = super::datagram::receive(&connection, &datagrams) => {},
            _ = super::datagram::transmit(&connection, &datagrams, submissions) => {},
            _ = async {
                #[cfg(all(feature = "inbound-http", feature = "tun"))]
                if let Some(route) = &bound_http {
                    route.cancelled().await;
                    return;
                }
                std::future::pending::<()>().await;
            } => {},
            _hop_result = paths.as_mut().unwrap().hopping(endpoint.as_ref().unwrap()) => {
                #[cfg(all(feature = "interop-test-hy2-hop", any(unix, all(windows, feature = "windows-uwp", feature = "interop-test"))))]
                if _hop_result.is_err() && let Some(observer) = hop_observer {
                    observer.error("hopping_failed");
                }
            },
        }
        drop(requests);
        Ok::<_, DispatchError>(())
    };
    let result = tokio::select! {biased;
        () = cancel.cancelled() => Err(DispatchError::NotAllowed),
        () = async { tokio::select! { biased; () = established.cancelled() => std::future::pending::<()>().await, () = tokio::time::sleep_until(deadline) => {} } } => Err(DispatchError::TimedOut),
        result = operation => result,
    };
    cancel.cancel();
    datagrams.close();
    if let Some(endpoint) = endpoint {
        endpoint.close(0_u8.into(), b"");
        let _ = tokio::time::timeout(quic::CLOSE_TIMEOUT, endpoint.wait_idle()).await;
    }
    runtime.stop().await;
    realm_pending.stop().await;
    if let Some(mut paths) = paths {
        paths.stop().await;
    }
    #[cfg(all(
        feature = "interop-test-hy2-hop",
        any(unix, all(windows, feature = "windows-uwp", feature = "interop-test"))
    ))]
    if let Some(observer) = hop_observer {
        observer.end();
    }
    ready.send_replace(Ready::Failed(Arc::new(
        result.err().unwrap_or(DispatchError::ConnectionRefused),
    )));
}

fn failure(_: impl std::fmt::Display) -> io::Error {
    io::Error::other("Hysteria2 QUIC exchange failed")
}

#[cfg(all(
    test,
    any(target_vendor = "apple", all(windows, feature = "windows-uwp")),
    feature = "inbound-http",
    feature = "tun"
))]
mod bound_http_memory_tests {
    use super::*;
    use crate::config::{Config, ProxyProtocol};

    fn config(server: &str, fields: &str) -> Hysteria2OutboundConfig {
        let config = Config::parse_yaml(
            format!(
                "proxies:\n  - name: synthetic\n    type: hysteria2\n    server: {server}\n    port: 443\n    password: synthetic\n{fields}"
            )
            .as_bytes(),
        )
        .unwrap();
        let ProxyProtocol::Hysteria2(config) = &config.proxies[0].protocol else {
            panic!("Hysteria2 fixture configuration")
        };
        config.as_ref().clone()
    }

    fn tun_http_target() -> StreamSession {
        StreamSession {
            inbound: InboundKind::Tun,
            source: "198.18.0.2:40000".parse().unwrap(),
            destination: Destination::Ip("192.0.2.20:443".parse().unwrap()),
            metadata: Default::default(),
            sniffed_domain: None,
        }
    }

    #[cfg(target_vendor = "apple")]
    #[test]
    fn apple_bound_brutal_http_requires_exact_path_and_profile() {
        use crate::{
            config::{EgressOptions, TlsIdentityPem},
            dialer::Dialer,
        };
        let bandwidth = "    up: 2000\n    down: 2000\n";
        assert!(!apple_bound_http_profile(&config("192.0.2.10", "")));
        for fields in [
            "    ports: '443,8443'\n",
            "    obfs: salamander\n    obfs-password: synthetic\n",
            "    obfs: gecko\n    obfs-password: synthetic\n",
            "    realm-opts: {enable: true, server-url: 'http://realm.invalid', realm-id: synthetic, stun-servers: ['192.0.2.30:3478']}\n",
            "    sni: peer.invalid\n    ech-opts: {enable: true}\n",
            "    skip-cert-verify: true\n",
        ] {
            assert!(!apple_bound_http_profile(&config(
                "192.0.2.10",
                &format!("{bandwidth}{fields}")
            )));
        }
        let positive = config("192.0.2.10", bandwidth);
        let mut mtls = positive.clone();
        mtls.tls.identity = Some(TlsIdentityPem {
            certificate: String::new(),
            private_key: String::new(),
            origin: None,
        });
        assert!(!apple_bound_http_profile(&mtls));

        let dialer = Dialer::default().with_egress(&EgressOptions {
            interface: Some("lo0".into()),
            ..Default::default()
        });
        let direct = UpstreamPath::LazyDirect {
            dialer: dialer.clone(),
        };
        let outbound =
            Arc::new(Hysteria2Outbound::new_with_path(&positive, direct.clone()).unwrap());
        assert!(outbound.bound_http_path(InboundKind::Tun).is_some());
        assert!(outbound.bound_http_path(InboundKind::Socks5).is_none());
        assert!(
            outbound
                .clone()
                .prepare_bound_http_tcp(tun_http_target(), EstablishContext::default())
                .is_none()
        );
        let mut domain = positive;
        domain.address = "quic.invalid".into();
        let domain = Hysteria2Outbound::new_with_path(&domain, direct).unwrap();
        assert!(domain.bound_http_path(InboundKind::Tun).is_none());
        dialer.begin_shutdown();
        assert!(outbound.bound_http_path(InboundKind::Tun).is_none());
    }

    #[cfg(target_vendor = "apple")]
    #[test]
    fn apple_bound_brutal_http_uses_revocable_authenticated_generations() {
        let peer = "192.0.2.10:443".parse().unwrap();
        let route = BoundRouteLease::from_apple((peer, 7));
        let other = BoundRouteLease::from_apple((peer, 8));
        assert!(BoundHttpGeneration::authenticated(None, 1).is_none());
        assert!(BoundHttpGeneration::authenticated(Some(route.clone()), 0).is_none());

        let cancel = CancellationToken::new();
        let first = BoundHttpGeneration::authenticated(Some(route.clone()), 1).unwrap();
        let replacement = BoundHttpGeneration::authenticated(Some(route.clone()), 1).unwrap();
        let first_key = first.route.carrier_reuse_key(Arc::clone(&first), &cancel);
        let replacement_key = replacement
            .route
            .carrier_reuse_key(Arc::clone(&replacement), &cancel);
        assert!(first_key.same(&first_key));
        assert!(!first_key.same(&replacement_key));

        assert!(first.recheck(Some(&route)));
        assert!(!first.recheck(Some(&other)));
        assert!(!first.recheck(Some(&route)));
        assert!(replacement.recheck(Some(&route)));
        assert!(!replacement.recheck(None));
        assert!(!replacement.recheck(Some(&route)));
    }

    #[cfg(windows)]
    #[test]
    fn winrt_bound_http_admits_direct_static_and_gecko_profiles_and_revokes_on_route_change() {
        let (dialer, revoke) = crate::windows::route_epoch::memory_dialer();
        let direct = UpstreamPath::LazyDirect { dialer };

        for fields in [
            "",
            "    up: 2000\n    down: 2000\n",
            "    obfs: salamander\n    obfs-password: synthetic\n",
            "    obfs: gecko\n    obfs-password: synthetic\n",
            "    ports: '443,8443'\n",
            "    realm-opts: {enable: true, server-url: 'http://realm.invalid', realm-id: synthetic, stun-servers: ['192.0.2.30:3478']}\n",
        ] {
            let outbound =
                Hysteria2Outbound::new_with_path(&config("192.0.2.10", fields), direct.clone())
                    .unwrap();
            assert!(
                outbound.supports_bound_http_tcp(),
                "expected WinRT bound HTTP reuse for {fields:?}"
            );
            assert!(
                Arc::new(outbound)
                    .prepare_bound_http_tcp(tun_http_target(), EstablishContext::default())
                    .is_none(),
                "no warm carrier before first dial"
            );
        }

        let domain =
            Hysteria2Outbound::new_with_path(&config("quic.invalid", ""), direct.clone()).unwrap();
        assert!(!domain.supports_bound_http_tcp());

        let gecko = Hysteria2Outbound::new_with_path(
            &config(
                "192.0.2.10",
                "    obfs: gecko\n    obfs-password: synthetic\n",
            ),
            direct.clone(),
        )
        .unwrap();
        let realm = Hysteria2Outbound::new_with_path(
            &config(
                "203.0.113.250",
                "    realm-opts: {enable: true, server-url: 'http://realm.invalid', realm-id: synthetic, stun-servers: ['192.0.2.30:3478']}\n",
            ),
            direct,
        )
        .unwrap();
        assert!(gecko.supports_bound_http_tcp());
        assert!(realm.supports_bound_http_tcp());
        assert!(realm.bound_http_path(InboundKind::Tun).is_none());
        revoke.cancel();
        assert!(!gecko.supports_bound_http_tcp());
        assert!(!realm.supports_bound_http_tcp());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_bound_http_path_never_pins_realm_placeholder_server() {
        use crate::{
            dialer::Dialer,
            egress::{EgressManager, Route},
            platform::linux_network::SocketPolicy,
        };
        let manager = Arc::new(EgressManager::default());
        manager.publish(vec![Route {
            interface: "eth0".into(),
            index: 2,
            address: "192.0.2.2".parse().unwrap(),
            prefix: 0,
            gateway: Some("192.0.2.1".parse().unwrap()),
            metric: 1,
        }]);
        let dialer =
            Dialer::default().with_linux_policy(Arc::new(SocketPolicy::for_routes(manager)));
        let direct = UpstreamPath::LazyDirect { dialer };
        let realm = Hysteria2Outbound::new_with_path(
            &config(
                "203.0.113.250",
                "    realm-opts: {enable: true, server-url: 'https://192.0.2.30:36002', realm-id: synthetic, stun-servers: ['192.0.2.30:36003']}\n",
            ),
            direct,
        )
        .unwrap();
        assert!(!realm.supports_bound_http_tcp());
        assert!(realm.bound_http_path(InboundKind::Tun).is_none());
    }
}

#[cfg(test)]
mod shared_handshake_memory_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::{sync::Notify, time::Instant};

    #[derive(Default)]
    struct PendingUpstream {
        entered: Notify,
        fail: Notify,
        calls: AtomicUsize,
        active: AtomicUsize,
        deadline: Mutex<Option<Instant>>,
    }

    struct Active<'a>(&'a AtomicUsize);

    impl Drop for Active<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::Relaxed);
        }
    }

    #[async_trait]
    impl OutboundConnector for PendingUpstream {
        async fn connect_stream(
            &self,
            _session: StreamSession,
            _context: &EstablishContext,
        ) -> Result<ConnectedStream, DispatchError> {
            panic!("memory fixture does not create a stream")
        }

        async fn open_datagram(
            &self,
            _request: DatagramRequest,
            context: &EstablishContext,
        ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            self.active.fetch_add(1, Ordering::Relaxed);
            let _active = Active(&self.active);
            *self.deadline.lock().unwrap() = Some(context.deadline());
            self.entered.notify_one();
            // Stop before creating any socket, QUIC endpoint or peer. The
            // actual production owner/driver/cancellation path remains in use.
            self.fail.notified().await;
            Err(DispatchError::ConnectionRefused)
        }
    }

    fn outbound(seconds: u64, upstream: Arc<PendingUpstream>) -> Hysteria2Outbound {
        let config = crate::config::Config::parse_yaml(
            format!(
                "proxies: [{{name: synthetic, type: hysteria2, server: 192.0.2.10, port: 443, password: synthetic, handshake-timeout: {seconds}}}]"
            )
            .as_bytes(),
        )
        .unwrap();
        let crate::config::ProxyProtocol::Hysteria2(config) = &config.proxies[0].protocol else {
            panic!("Hysteria2 configuration")
        };
        Hysteria2Outbound::new_with_path(config, UpstreamPath::proxy(upstream)).unwrap()
    }

    fn datagram() -> DatagramSession {
        DatagramSession::new(
            crate::session::InboundKind::Tun,
            "192.0.2.1:1000".parse().unwrap(),
        )
    }

    async fn current(outbound: &Hysteria2Outbound) -> Arc<Handshake> {
        for slot in &outbound.current {
            if let Some(handshake) = slot.lock().await.as_ref() {
                return handshake.clone();
            }
        }
        panic!("an offer was admitted")
    }

    #[tokio::test(start_paused = true)]
    async fn positive_offer_survives_waiter_timeout_and_last_waiter_drop() {
        let upstream = Arc::new(PendingUpstream::default());
        let outbound = outbound(5, upstream.clone());
        let short = EstablishContext::with_timeout(Duration::from_millis(10));
        let long = EstablishContext::with_timeout(Duration::from_secs(10));
        let mut creator = Box::pin(outbound.session(datagram(), Network::Udp, &short));
        assert!(futures_util::poll!(creator.as_mut()).is_pending());
        upstream.entered.notified().await;
        let handshake = current(&outbound).await;
        let weak = Arc::downgrade(&handshake);
        let mut waiter = Box::pin(outbound.session(datagram(), Network::Udp, &long));
        assert!(futures_util::poll!(waiter.as_mut()).is_pending());
        tokio::time::advance(Duration::from_millis(50)).await;
        assert!(matches!(creator.await, Err(DispatchError::TimedOut)));
        assert!(!handshake.cancel.is_cancelled());
        assert!(futures_util::poll!(waiter.as_mut()).is_pending());
        drop(waiter);
        assert!(!handshake.cancel.is_cancelled());
        assert!(handshake.initializing());
        assert_eq!(upstream.calls.load(Ordering::Relaxed), 1);
        assert_eq!(upstream.active.load(Ordering::Relaxed), 1);
        assert!(*upstream.deadline.lock().unwrap().as_ref().unwrap() > short.deadline());
        outbound.shutdown().await;
        assert!(handshake.finished());
        assert_eq!(upstream.active.load(Ordering::Relaxed), 0);
        assert!(outbound.tasks.is_empty());
        drop(handshake);
        assert!(weak.upgrade().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn default_offer_keeps_creator_cancellation_and_one_serialized_attempt() {
        let upstream = Arc::new(PendingUpstream::default());
        let outbound = outbound(0, upstream.clone());
        let context = EstablishContext::with_timeout(Duration::from_secs(5));
        let mut creator = Box::pin(outbound.session(datagram(), Network::Udp, &context));
        assert!(futures_util::poll!(creator.as_mut()).is_pending());
        upstream.entered.notified().await;
        let mut waiter = Box::pin(outbound.session(datagram(), Network::Udp, &context));
        assert!(futures_util::poll!(waiter.as_mut()).is_pending());
        drop(waiter);
        assert_eq!(upstream.active.load(Ordering::Relaxed), 1);
        assert_eq!(upstream.calls.load(Ordering::Relaxed), 1);
        assert_eq!(*upstream.deadline.lock().unwrap(), Some(context.deadline()));
        drop(creator);
        outbound.shutdown().await;
        assert_eq!(upstream.active.load(Ordering::Relaxed), 0);
        assert!(outbound.tasks.is_empty());
        for slot in &outbound.current {
            assert!(slot.lock().await.is_none());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn failed_offer_finishes_before_one_replacement_and_stop_joins_it() {
        for deadline_failure in [false, true] {
            let upstream = Arc::new(PendingUpstream::default());
            let outbound = outbound(1, upstream.clone());
            let context = EstablishContext::with_timeout(Duration::from_secs(10));
            let mut first = Box::pin(outbound.session(datagram(), Network::Udp, &context));
            assert!(futures_util::poll!(first.as_mut()).is_pending());
            upstream.entered.notified().await;
            let old = current(&outbound).await;
            if deadline_failure {
                tokio::time::advance(Duration::from_secs(1)).await;
                assert!(matches!(first.await, Err(DispatchError::TimedOut)));
            } else {
                upstream.fail.notify_one();
                assert!(matches!(first.await, Err(DispatchError::ConnectionRefused)));
            }
            assert!(old.finished());
            assert_eq!(upstream.active.load(Ordering::Relaxed), 0);
            let mut retry = Box::pin(outbound.session(datagram(), Network::Udp, &context));
            assert!(futures_util::poll!(retry.as_mut()).is_pending());
            upstream.entered.notified().await;
            let next = current(&outbound).await;
            assert!(!Arc::ptr_eq(&old, &next));
            assert_eq!(upstream.calls.load(Ordering::Relaxed), 2);
            assert_eq!(upstream.active.load(Ordering::Relaxed), 1);
            outbound.shutdown().await;
            assert!(matches!(retry.await, Err(DispatchError::NotAllowed)));
            assert!(next.finished());
            assert_eq!(upstream.active.load(Ordering::Relaxed), 0);
            assert!(outbound.tasks.is_empty());
            assert!(matches!(
                outbound.session(datagram(), Network::Udp, &context).await,
                Err(DispatchError::NotAllowed)
            ));
        }
    }
}
