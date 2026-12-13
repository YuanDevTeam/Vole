use std::{
    collections::{BTreeMap, HashMap},
    io,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use sha2::{Digest as _, Sha256};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use crate::{
    dispatch::{BoxStream, DispatchError},
    outbound::EstablishContext,
    session::{Destination, StreamSession},
};

use super::{
    padding::PaddingScheme,
    session::{PreparedSession, Session},
    stream::AnyTlsStream,
};
use crate::outbound::uot::UotTransport;

#[async_trait]
pub(crate) trait SessionDialer: Send + Sync {
    #[cfg(all(target_os = "android", feature = "inbound-http", feature = "tun"))]
    fn permits_http_tcp_reuse(&self) -> bool {
        false
    }
    async fn connect(
        &self,
        session: StreamSession,
        context: &EstablishContext,
    ) -> Result<BoxStream, DispatchError>;
}

#[derive(Default)]
struct ClientState {
    closed: bool,
    cleanup_started: bool,
    sessions: HashMap<u64, Arc<Session>>,
    idle: BTreeMap<u64, tokio::time::Instant>,
}

pub(crate) struct AnyTlsClient {
    dialer: Arc<dyn SessionDialer>,
    password_hash: [u8; 32],
    padding: Arc<ArcSwap<PaddingScheme>>,
    max_stream_chunk: usize,
    incoming_capacity: usize,
    next_sequence: AtomicU64,
    state: Mutex<ClientState>,
    cancellation: CancellationToken,
    tasks: TaskTracker,
    options: crate::config::AnyTlsSessionOptions,
}

impl std::fmt::Debug for AnyTlsClient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        formatter
            .debug_struct("AnyTlsClient")
            .field("closed", &state.closed)
            .field("session_count", &state.sessions.len())
            .field("idle_count", &state.idle.len())
            .field("max_stream_chunk", &self.max_stream_chunk)
            .finish_non_exhaustive()
    }
}

impl AnyTlsClient {
    #[cfg(all(target_os = "android", feature = "inbound-http", feature = "tun"))]
    pub(super) fn permits_http_tcp_reuse(&self) -> bool {
        !self.options.disable_reuse
            && !self.cancellation.is_cancelled()
            && self.dialer.permits_http_tcp_reuse()
    }
    #[cfg(test)]
    pub(crate) fn new(
        dialer: Arc<dyn SessionDialer>,
        password: &str,
        stream_buffer_capacity: usize,
    ) -> io::Result<Arc<Self>> {
        Self::with_options(dialer, password, stream_buffer_capacity, Default::default())
    }

    pub(crate) fn with_options(
        dialer: Arc<dyn SessionDialer>,
        password: &str,
        stream_buffer_capacity: usize,
        options: crate::config::AnyTlsSessionOptions,
    ) -> io::Result<Arc<Self>> {
        if options.check_interval.is_zero()
            || std::time::Instant::now()
                .checked_add(options.check_interval)
                .is_none()
            || options.client_metadata.contains('\n')
            || options.client_metadata.len() > usize::from(u16::MAX) - 80
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid AnyTLS session options",
            ));
        }
        if password.is_empty() || password.len() > 1_024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "AnyTLS password must contain between 1 and 1024 UTF-8 bytes",
            ));
        }
        if stream_buffer_capacity == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "AnyTLS stream buffer capacity must be greater than zero",
            ));
        }
        let password_hash: [u8; 32] = Sha256::digest(password.as_bytes()).into();
        let max_stream_chunk = stream_buffer_capacity.min(usize::from(u16::MAX));
        let incoming_capacity = stream_buffer_capacity.div_ceil(max_stream_chunk).max(1);
        let client = Arc::new(Self {
            dialer,
            password_hash,
            padding: Arc::new(ArcSwap::from_pointee(PaddingScheme::default_scheme())),
            max_stream_chunk,
            incoming_capacity,
            next_sequence: AtomicU64::new(0),
            state: Mutex::new(ClientState::default()),
            cancellation: CancellationToken::new(),
            tasks: TaskTracker::new(),
            options,
        });
        Ok(client)
    }

    pub(crate) async fn open_stream(
        self: &Arc<Self>,
        session: StreamSession,
        target: &Destination,
        context: &EstablishContext,
    ) -> Result<AnyTlsStream, DispatchError> {
        self.ensure_cleanup()?;
        if let Some(idle) = self.take_idle() {
            match idle.open_reused(target, context, &self.tasks).await {
                Ok(stream) => return Ok(stream),
                Err(error) => {
                    tracing::debug!(error = %error, "discarded stale AnyTLS idle session");
                }
            }
        }
        self.open_fresh(session, target, context).await
    }

    async fn open_fresh(
        self: &Arc<Self>,
        session: StreamSession,
        target: &Destination,
        context: &EstablishContext,
    ) -> Result<AnyTlsStream, DispatchError> {
        let sequence = self
            .next_sequence
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                current.checked_add(1)
            })
            .map_err(|_| DispatchError::Other("AnyTLS session sequence exhausted".to_owned()))?
            + 1;
        let (transport, paths) =
            crate::resources::CarrierPaths::capture(self.dialer.connect(session, context)).await?;
        paths.admit()?;
        let padding_snapshot = self.padding.load_full();
        let prepared = context
            .run_io(
                "AnyTLS authentication and session preface",
                Session::prepare_first(
                    sequence,
                    Arc::downgrade(self),
                    transport,
                    paths,
                    self.password_hash,
                    padding_snapshot,
                    self.padding.clone(),
                    target,
                    &self.options.client_metadata,
                    self.max_stream_chunk,
                    self.incoming_capacity,
                    &self.cancellation,
                ),
            )
            .await?;
        self.register_and_start(prepared)
    }

    fn register_and_start(
        self: &Arc<Self>,
        prepared: PreparedSession,
    ) -> Result<AnyTlsStream, DispatchError> {
        let session = prepared.session();
        let stream = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.closed {
                drop(state);
                session.begin_shutdown();
                return Err(DispatchError::Other("AnyTLS client is closed".to_owned()));
            }
            state.sessions.insert(session.sequence(), session.clone());
            prepared.start(&self.tasks)
        };
        if session.is_closed() {
            self.session_closed(session.sequence());
            return Err(DispatchError::Other(
                "AnyTLS session closed during startup".to_owned(),
            ));
        }
        Ok(stream)
    }

    pub(crate) fn start_uot(
        &self,
        stream: AnyTlsStream,
        max_response_payload_size: u16,
    ) -> Result<UotTransport, DispatchError> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.closed {
            return Err(DispatchError::Other("AnyTLS client is closed".to_owned()));
        }
        let (reader, writer) = tokio::io::split(stream);
        Ok(UotTransport::new(
            reader,
            writer,
            max_response_payload_size,
            self.cancellation.clone(),
            &self.tasks,
        ))
    }

    fn take_idle(&self) -> Option<Arc<Session>> {
        if self.options.disable_reuse {
            return None;
        }
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while let Some((sequence, _)) = state.idle.pop_last() {
            let Some(session) = state.sessions.get(&sequence).cloned() else {
                continue;
            };
            if !session.is_closed() {
                drop(state);
                if session.paths.admit().is_ok() {
                    return Some(session);
                }
                session.begin_shutdown();
                return None;
            }
        }
        None
    }

    pub(crate) fn return_idle(&self, session: &Arc<Session>) {
        let mut close = false;
        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.closed
                || session.is_closed()
                || !session.paths.current()
                || self.options.disable_reuse
            {
                close = true;
            } else if state.sessions.contains_key(&session.sequence()) {
                state
                    .idle
                    .insert(session.sequence(), tokio::time::Instant::now());
            } else {
                close = true;
            }
        }
        if close {
            session.begin_shutdown();
        }
    }

    pub(crate) fn session_closed(&self, sequence: u64) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.sessions.remove(&sequence);
        state.idle.remove(&sequence);
    }

    pub(crate) fn begin_shutdown(&self) {
        let sessions = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.closed {
                Vec::new()
            } else {
                state.closed = true;
                state.idle.clear();
                state.sessions.values().cloned().collect::<Vec<_>>()
            }
        };
        self.cancellation.cancel();
        for session in sessions {
            session.begin_shutdown();
        }
        self.tasks.close();
    }

    pub(crate) async fn shutdown(&self) {
        self.begin_shutdown();
        self.tasks.wait().await;
    }

    fn ensure_cleanup(self: &Arc<Self>) -> Result<(), DispatchError> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.closed {
            return Err(DispatchError::Other("AnyTLS client is closed".to_owned()));
        }
        if !self.options.disable_reuse && !state.cleanup_started {
            // Graph construction must not leave a task behind on a later
            // constructor/bind failure. Start only when traffic first uses
            // this node, under the same lock as the shutdown admission gate.
            state.cleanup_started = true;
            self.tasks
                .spawn(crate::resources::observation::task(cleanup_idle(
                    Arc::downgrade(self),
                    self.cancellation.clone(),
                    self.options.check_interval,
                )));
        }
        Ok(())
    }

    fn expire_idle(&self, now: tokio::time::Instant) -> Vec<Arc<Session>> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut expired_sequences = Vec::new();
        let mut retained = 0_usize;
        for (&sequence, idle_since) in state.idle.iter_mut().rev() {
            // The newest sessions are considered first. Only already idle
            // sessions count toward the minimum; this never opens a socket.
            if now.saturating_duration_since(*idle_since) <= self.options.idle_timeout {
                retained += 1;
            } else if retained < self.options.min_idle {
                *idle_since = now;
                retained += 1;
            } else {
                expired_sequences.push(sequence);
            }
        }
        for sequence in &expired_sequences {
            state.idle.remove(sequence);
        }
        expired_sequences
            .into_iter()
            .filter_map(|sequence| state.sessions.get(&sequence).cloned())
            .collect()
    }
}

impl Drop for AnyTlsClient {
    fn drop(&mut self) {
        self.cancellation.cancel();
        self.tasks.close();
        let state = self
            .state
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for session in state.sessions.values() {
            session.begin_shutdown();
        }
    }
}

async fn cleanup_idle(
    client: Weak<AnyTlsClient>,
    cancellation: CancellationToken,
    period: Duration,
) {
    let mut interval = tokio::time::interval(period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval.tick().await;
    loop {
        tokio::select! {
            biased;
            () = cancellation.cancelled() => return,
            _ = interval.tick() => {
                let Some(client) = client.upgrade() else {
                    return;
                };
                let expired = client.expire_idle(tokio::time::Instant::now());
                for session in expired {
                    session.begin_shutdown();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use bytes::Bytes;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use crate::session::InboundKind;

    use super::*;
    use crate::outbound::anytls::frame::{Command, Frame, read_frame};

    #[derive(Clone, Copy)]
    enum ServerMode {
        V1,
        V2,
        V2Burst,
        V2NoReuseAck,
        V2RejectSecondStream,
    }

    struct DuplexDialer {
        mode: ServerMode,
        connections: AtomicUsize,
        opens: Arc<Mutex<Vec<(usize, u32)>>>,
        burst_sent: Arc<AtomicUsize>,
    }

    impl DuplexDialer {
        fn new(mode: ServerMode) -> Arc<Self> {
            Arc::new(Self {
                mode,
                connections: AtomicUsize::new(0),
                opens: Arc::new(Mutex::new(Vec::new())),
                burst_sent: Arc::new(AtomicUsize::new(0)),
            })
        }

        fn connection_count(&self) -> usize {
            self.connections.load(Ordering::Acquire)
        }

        fn last_open(&self) -> Option<(usize, u32)> {
            self.opens
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .last()
                .copied()
        }

        fn burst_sent(&self) -> bool {
            self.burst_sent.load(Ordering::Acquire) != 0
        }
    }

    #[async_trait]
    impl SessionDialer for DuplexDialer {
        async fn connect(
            &self,
            _session: StreamSession,
            _context: &EstablishContext,
        ) -> Result<BoxStream, DispatchError> {
            let connection = self.connections.fetch_add(1, Ordering::AcqRel) + 1;
            let (client, server) = tokio::io::duplex(128 * 1024);
            tokio::spawn(run_server(
                server,
                self.mode,
                connection,
                self.opens.clone(),
                self.burst_sent.clone(),
            ));
            Ok(Box::new(client))
        }
    }

    async fn run_server(
        mut stream: tokio::io::DuplexStream,
        mode: ServerMode,
        connection: usize,
        opens: Arc<Mutex<Vec<(usize, u32)>>>,
        burst_sent: Arc<AtomicUsize>,
    ) {
        let mut password_hash = [0_u8; 32];
        if stream.read_exact(&mut password_hash).await.is_err() {
            return;
        }
        let Ok(padding_length) = stream.read_u16().await else {
            return;
        };
        let mut padding_remaining = usize::from(padding_length);
        let mut drain = [0_u8; 256];
        while padding_remaining != 0 {
            let length = padding_remaining.min(drain.len());
            if stream.read_exact(&mut drain[..length]).await.is_err() {
                return;
            }
            padding_remaining -= length;
        }

        let mut first_target_seen = false;
        while let Ok(frame) = read_frame(&mut stream).await {
            match frame.command {
                Command::Settings if !matches!(mode, ServerMode::V1) => {
                    if write_server_frame(
                        &mut stream,
                        Frame::with_payload(Command::ServerSettings, 0, Bytes::from_static(b"v=2"))
                            .unwrap(),
                    )
                    .await
                    .is_err()
                    {
                        return;
                    }
                }
                Command::Syn if !matches!(mode, ServerMode::V1) => {
                    opens
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push((connection, frame.stream_id));
                    let reject = matches!(mode, ServerMode::V2RejectSecondStream)
                        && connection == 1
                        && frame.stream_id == 2;
                    let acknowledgement = if reject {
                        Frame::with_payload(
                            Command::SynAck,
                            frame.stream_id,
                            Bytes::from_static(b"rejected"),
                        )
                        .unwrap()
                    } else {
                        Frame::empty(Command::SynAck, frame.stream_id)
                    };
                    let suppress_ack =
                        matches!(mode, ServerMode::V2NoReuseAck) && frame.stream_id >= 2;
                    if !suppress_ack
                        && write_server_frame(&mut stream, acknowledgement)
                            .await
                            .is_err()
                    {
                        return;
                    }
                    if reject {
                        let _ = write_server_frame(
                            &mut stream,
                            Frame::empty(Command::Fin, frame.stream_id),
                        )
                        .await;
                    }
                }
                Command::Syn => {
                    opens
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push((connection, frame.stream_id));
                }
                Command::Push if frame.stream_id == 1 && !first_target_seen => {
                    first_target_seen = true;
                    if matches!(mode, ServerMode::V2Burst) {
                        for payload in [b"first".as_slice(), b"second".as_slice()] {
                            if write_server_frame(
                                &mut stream,
                                Frame::with_payload(
                                    Command::Push,
                                    frame.stream_id,
                                    Bytes::copy_from_slice(payload),
                                )
                                .unwrap(),
                            )
                            .await
                            .is_err()
                            {
                                return;
                            }
                        }
                        burst_sent.store(1, Ordering::Release);
                    } else if write_server_frame(
                        &mut stream,
                        Frame::with_payload(
                            Command::Push,
                            frame.stream_id,
                            Bytes::from_static(b"ready"),
                        )
                        .unwrap(),
                    )
                    .await
                    .is_err()
                    {
                        return;
                    }
                }
                _ => {}
            }
        }
    }

    async fn write_server_frame(
        stream: &mut tokio::io::DuplexStream,
        frame: Frame,
    ) -> io::Result<()> {
        stream.write_all(&frame.encode()?).await?;
        stream.flush().await
    }

    fn stream_session() -> StreamSession {
        StreamSession {
            metadata: Default::default(),
            inbound: InboundKind::Http,
            source: "127.0.0.1:12000".parse().unwrap(),
            destination: Destination::domain("target.example", 443).unwrap(),
            sniffed_domain: None,
        }
    }

    async fn open_stream(client: &Arc<AnyTlsClient>) -> Result<AnyTlsStream, DispatchError> {
        let session = stream_session();
        let target = session.destination.clone();
        client
            .open_stream(session, &target, &EstablishContext::default())
            .await
    }

    async fn wait_until_ready(stream: &mut AnyTlsStream) {
        let mut ready = [0_u8; 5];
        tokio::time::timeout(Duration::from_secs(1), stream.read_exact(&mut ready))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&ready, b"ready");
    }

    #[tokio::test]
    async fn group_switch_preserves_idle_pool_path_but_fresh_sessions_use_new_upstream() {
        use crate::{
            dialer::Dialer,
            dispatch::DatagramTransport,
            outbound::{
                ConnectedStream, DatagramRequest, OutboundConnector, SelectUpstream,
                SelectUpstreamMember, UpstreamPath,
            },
        };

        struct Endpoint(Arc<DuplexDialer>);
        #[async_trait]
        impl OutboundConnector for Endpoint {
            async fn connect_stream(
                &self,
                session: StreamSession,
                context: &EstablishContext,
            ) -> Result<ConnectedStream, DispatchError> {
                let peer = session.destination.clone();
                Ok(ConnectedStream {
                    io: self.0.connect(session, context).await?,
                    effective_peer: peer,
                })
            }
            async fn open_datagram(
                &self,
                _request: DatagramRequest,
                _context: &EstablishContext,
            ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
                panic!("AnyTLS UoT uses the upstream TCP path, not its datagram capability")
            }
        }
        struct GroupDialer(UpstreamPath);
        #[async_trait]
        impl SessionDialer for GroupDialer {
            async fn connect(
                &self,
                session: StreamSession,
                context: &EstablishContext,
            ) -> Result<BoxStream, DispatchError> {
                Ok(self
                    .0
                    .connect_server(
                        session,
                        &Destination::domain("anytls.invalid", 443).unwrap(),
                        context,
                    )
                    .await?
                    .io)
            }
        }
        let first = DuplexDialer::new(ServerMode::V2);
        let second = DuplexDialer::new(ServerMode::V2);
        let selection = Arc::new(crate::routing::GroupSelection::new(0));
        let group = Arc::new(SelectUpstream::new(
            selection.clone(),
            vec![
                SelectUpstreamMember::Proxy(Arc::new(Endpoint(first.clone()))),
                SelectUpstreamMember::Proxy(Arc::new(Endpoint(second.clone()))),
            ],
        ));
        let client = AnyTlsClient::new(
            Arc::new(GroupDialer(UpstreamPath::Group {
                server: crate::session::Destination::domain("server.example", 443).unwrap(),
                group,
                endpoint: None,
                dialer: Dialer::default(),
            })),
            "password",
            1024,
        )
        .unwrap();
        let mut original = open_stream(&client).await.unwrap();
        wait_until_ready(&mut original).await;
        original.shutdown().await.unwrap();
        selection.store(1, Ordering::Release);
        let mut reused = open_stream(&client).await.unwrap();
        assert_eq!(
            (first.connection_count(), second.connection_count()),
            (1, 0)
        );
        let mut fresh = open_stream(&client).await.unwrap();
        wait_until_ready(&mut fresh).await;
        assert_eq!(
            (first.connection_count(), second.connection_count()),
            (1, 1)
        );
        reused.shutdown().await.unwrap();
        fresh.shutdown().await.unwrap();
        client.shutdown().await;
    }

    #[tokio::test]
    async fn v2_reuses_latest_idle_session() {
        let dialer = DuplexDialer::new(ServerMode::V2);
        let client = AnyTlsClient::new(dialer.clone(), "password", 1_024).unwrap();

        let mut first = open_stream(&client).await.unwrap();
        wait_until_ready(&mut first).await;
        first.shutdown().await.unwrap();

        let mut reused = tokio::time::timeout(Duration::from_secs(1), open_stream(&client))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(dialer.connection_count(), 1);
        reused.shutdown().await.unwrap();
        client.shutdown().await;
    }

    #[tokio::test]
    async fn idle_minimum_keeps_newest_existing_sessions_without_dialing() {
        let dialer = DuplexDialer::new(ServerMode::V2);
        let client = AnyTlsClient::with_options(
            dialer.clone(),
            "password",
            1024,
            crate::config::AnyTlsSessionOptions {
                min_idle: 1,
                idle_timeout: Duration::from_secs(6),
                ..Default::default()
            },
        )
        .unwrap();
        let mut streams = Vec::new();
        for _ in 0..3 {
            let mut stream = open_stream(&client).await.unwrap();
            wait_until_ready(&mut stream).await;
            streams.push(stream);
        }
        for stream in &mut streams {
            stream.shutdown().await.unwrap();
        }
        let now = tokio::time::Instant::now() + Duration::from_secs(7);
        let expired = client.expire_idle(now);
        assert_eq!(
            expired.iter().map(|s| s.sequence()).collect::<Vec<_>>(),
            [2, 1]
        );
        {
            let state = client.state.lock().unwrap();
            assert_eq!(state.idle.keys().copied().collect::<Vec<_>>(), [3]);
            assert_eq!(state.idle[&3], now);
        }
        for session in expired {
            session.begin_shutdown();
        }
        let mut reused = open_stream(&client).await.unwrap();
        assert_eq!(dialer.connection_count(), 3);
        reused.shutdown().await.unwrap();
        client.shutdown().await;
        assert!(client.tasks.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn configured_idle_check_interval_drives_actual_session_reaping() {
        for seconds in [11_u64, 17] {
            let config = crate::config::Config::parse_yaml(
                format!(
                    "mixed-port: 1080\nproxies: [{{name: node, type: anytls, server: tls.example, port: 443, password: fixture, idle-session-check-interval: {seconds}, idle-session-timeout: 6}}]"
                )
                .as_bytes(),
            )
            .unwrap();
            let crate::config::ProxyProtocol::AnyTls(node) = &config.proxies[0].protocol else {
                panic!("expected AnyTLS");
            };
            let dialer = DuplexDialer::new(ServerMode::V2);
            let client = AnyTlsClient::with_options(
                dialer.clone(),
                &node.password,
                1024,
                node.session.clone(),
            )
            .unwrap();
            let mut stream = open_stream(&client).await.unwrap();
            wait_until_ready(&mut stream).await;
            stream.shutdown().await.unwrap();
            let session = client.state.lock().unwrap().sessions[&1].clone();
            tokio::time::advance(Duration::from_secs(seconds - 1)).await;
            tokio::task::yield_now().await;
            assert!(
                !session.is_closed(),
                "the expired idle session must wait for the configured check"
            );
            tokio::time::advance(Duration::from_secs(1)).await;
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            assert!(
                session.is_closed(),
                "the scheduled worker closes the session"
            );
            let mut fresh = open_stream(&client).await.unwrap();
            wait_until_ready(&mut fresh).await;
            assert_eq!(dialer.connection_count(), 2);
            fresh.shutdown().await.unwrap();
            client.shutdown().await;
            assert!(client.tasks.is_empty());
        }
    }

    #[tokio::test]
    async fn disabled_reuse_closes_sessions_and_never_starts_idle_worker() {
        let dialer = DuplexDialer::new(ServerMode::V2);
        let client = AnyTlsClient::with_options(
            dialer.clone(),
            "password",
            1024,
            crate::config::AnyTlsSessionOptions {
                disable_reuse: true,
                ..Default::default()
            },
        )
        .unwrap();
        for _ in 0..2 {
            let mut stream = open_stream(&client).await.unwrap();
            wait_until_ready(&mut stream).await;
            stream.shutdown().await.unwrap();
            let state = client.state.lock().unwrap();
            assert!(state.idle.is_empty());
            assert!(!state.cleanup_started);
        }
        assert_eq!(dialer.connection_count(), 2);
        client.shutdown().await;
        assert!(client.tasks.is_empty());
        assert!(client.state.lock().unwrap().sessions.is_empty());
    }

    #[test]
    fn unused_client_needs_no_runtime_and_leaves_no_background_task() {
        let client =
            AnyTlsClient::new(DuplexDialer::new(ServerMode::V2), "password", 1024).unwrap();
        assert!(client.tasks.is_empty());
        let weak = Arc::downgrade(&client);
        client.begin_shutdown();
        assert!(client.tasks.is_empty());
        drop(client);
        assert!(weak.upgrade().is_none());
    }

    #[tokio::test]
    async fn idle_session_expires_at_thirty_seconds_without_returning_failed_session_to_pool() {
        let dialer = DuplexDialer::new(ServerMode::V2);
        let client = AnyTlsClient::new(dialer.clone(), "password", 1024).unwrap();
        let mut stream = open_stream(&client).await.unwrap();
        wait_until_ready(&mut stream).await;
        stream.shutdown().await.unwrap();
        let idle_since = *client.state.lock().unwrap().idle.values().next().unwrap();
        assert!(
            client
                .expire_idle(idle_since + Duration::from_secs(29))
                .is_empty()
        );
        assert!(
            client
                .expire_idle(idle_since + Duration::from_secs(30))
                .is_empty()
        );
        let expired = client.expire_idle(idle_since + Duration::from_secs(31));
        assert_eq!(expired.len(), 1);
        for session in expired {
            session.begin_shutdown();
        }
        let mut fresh = open_stream(&client).await.unwrap();
        assert_eq!(dialer.connection_count(), 2);
        fresh.shutdown().await.unwrap();
        client.shutdown().await;
        assert!(client.tasks.is_empty());
        assert_eq!(client.options.check_interval, Duration::from_secs(30));
    }

    #[tokio::test]
    async fn missing_server_settings_falls_back_to_v1_without_syn_ack() {
        let dialer = DuplexDialer::new(ServerMode::V1);
        let client = AnyTlsClient::new(dialer.clone(), "password", 1_024).unwrap();

        let mut first = open_stream(&client).await.unwrap();
        wait_until_ready(&mut first).await;
        first.shutdown().await.unwrap();

        let mut reused = tokio::time::timeout(Duration::from_millis(200), open_stream(&client))
            .await
            .expect("v1 fallback must not wait for SYNACK")
            .unwrap();
        assert_eq!(dialer.connection_count(), 1);
        reused.shutdown().await.unwrap();
        client.shutdown().await;
    }

    #[tokio::test]
    async fn rejected_reused_stream_fails_after_open_and_the_next_open_is_fresh() {
        let dialer = DuplexDialer::new(ServerMode::V2RejectSecondStream);
        let client = AnyTlsClient::new(dialer.clone(), "password", 1_024).unwrap();

        let mut first = open_stream(&client).await.unwrap();
        wait_until_ready(&mut first).await;
        first.shutdown().await.unwrap();

        let mut rejected = tokio::time::timeout(Duration::from_millis(200), open_stream(&client))
            .await
            .expect("reused open must not block waiting for SYNACK")
            .unwrap();
        let error = tokio::time::timeout(Duration::from_secs(1), rejected.read_u8())
            .await
            .expect("the rejected stream must fail promptly")
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
        assert_eq!(dialer.connection_count(), 1);

        let mut fresh = open_stream(&client).await.unwrap();
        wait_until_ready(&mut fresh).await;
        assert_eq!(dialer.connection_count(), 2);
        fresh.shutdown().await.unwrap();
        client.shutdown().await;
    }

    #[tokio::test]
    async fn shutdown_cancels_active_session_tasks() {
        let dialer = DuplexDialer::new(ServerMode::V2);
        let client = AnyTlsClient::new(dialer, "password", 1_024).unwrap();
        let mut stream = open_stream(&client).await.unwrap();
        wait_until_ready(&mut stream).await;

        tokio::time::timeout(Duration::from_secs(1), client.shutdown())
            .await
            .expect("AnyTLS shutdown must not wait on active stream queues");
        assert!(stream.write_all(b"after shutdown").await.is_err());
    }

    #[tokio::test]
    async fn reuse_prefers_the_highest_sequence_even_if_it_became_idle_first() {
        let dialer = DuplexDialer::new(ServerMode::V2);
        let client = AnyTlsClient::new(dialer.clone(), "password", 1_024).unwrap();

        let mut first = open_stream(&client).await.unwrap();
        wait_until_ready(&mut first).await;
        let mut second = open_stream(&client).await.unwrap();
        wait_until_ready(&mut second).await;
        assert_eq!(dialer.connection_count(), 2);

        second.shutdown().await.unwrap();
        first.shutdown().await.unwrap();
        let mut reused = open_stream(&client).await.unwrap();
        assert_eq!(dialer.last_open(), Some((2, 2)));

        reused.shutdown().await.unwrap();
        client.shutdown().await;
    }

    #[tokio::test]
    async fn missing_reuse_ack_closes_the_returned_stream_and_next_open_is_fresh() {
        let dialer = DuplexDialer::new(ServerMode::V2NoReuseAck);
        let client = AnyTlsClient::new(dialer.clone(), "password", 1_024).unwrap();

        let mut first = open_stream(&client).await.unwrap();
        wait_until_ready(&mut first).await;
        first.shutdown().await.unwrap();

        let mut unacknowledged =
            tokio::time::timeout(Duration::from_millis(200), open_stream(&client))
                .await
                .expect("reused open must return before SYNACK")
                .unwrap();
        assert_eq!(dialer.connection_count(), 1);
        let error = tokio::time::timeout(Duration::from_secs(4), unacknowledged.read_u8())
            .await
            .expect("the SYNACK watchdog must close the stream")
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);

        let mut fresh = open_stream(&client).await.unwrap();
        wait_until_ready(&mut fresh).await;
        assert_eq!(dialer.connection_count(), 2);

        fresh.shutdown().await.unwrap();
        client.shutdown().await;
    }

    #[tokio::test]
    async fn local_close_unblocks_a_full_old_stream_queue_before_reuse() {
        let dialer = DuplexDialer::new(ServerMode::V2Burst);
        let client = AnyTlsClient::new(dialer.clone(), "password", 1_024).unwrap();
        let mut first = open_stream(&client).await.unwrap();

        tokio::time::timeout(Duration::from_secs(1), async {
            while !dialer.burst_sent() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }

        tokio::time::timeout(Duration::from_secs(1), first.shutdown())
            .await
            .expect("local FIN must cancel blocked delivery to the old stream")
            .unwrap();
        let mut reused = tokio::time::timeout(Duration::from_secs(1), open_stream(&client))
            .await
            .expect("the reader loop must be free to process the reused stream SYNACK")
            .unwrap();
        assert_eq!(dialer.connection_count(), 1);

        reused.shutdown().await.unwrap();
        client.shutdown().await;
    }
}
