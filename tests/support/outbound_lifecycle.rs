//! Shared in-memory setup deadlines and host socket protection for stream outbounds.
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use vole::{
    dialer::{Dialer, ResolvedEndpoint, SocketProtector},
    outbound::{EstablishContext, OutboundConnector, UpstreamPath},
    session::{InboundKind, StreamSession},
};

pub(super) fn session() -> StreamSession {
    StreamSession {
        metadata: Default::default(),
        inbound: InboundKind::InternalMeasure,
        source: "127.0.0.1:1".parse().unwrap(),
        destination: "192.0.2.2:80"
            .parse::<std::net::SocketAddr>()
            .unwrap()
            .into(),
        sniffed_domain: None,
    }
}

pub(super) struct SuppliedStream {
    io: std::sync::Mutex<Option<DuplexStream>>,
}
#[async_trait::async_trait]
impl OutboundConnector for SuppliedStream {
    async fn connect_stream(
        &self,
        session: StreamSession,
        _context: &EstablishContext,
    ) -> Result<vole::outbound::ConnectedStream, vole::dispatch::DispatchError> {
        tokio::time::sleep(Duration::from_millis(150)).await;
        Ok(vole::outbound::ConnectedStream {
            io: Box::new(self.io.lock().unwrap().take().unwrap()),
            effective_peer: session.destination,
        })
    }
    async fn open_datagram(
        &self,
        _: vole::outbound::DatagramRequest,
        _: &EstablishContext,
    ) -> Result<Box<dyn vole::dispatch::DatagramTransport>, vole::dispatch::DispatchError> {
        Err(vole::dispatch::DispatchError::NotAllowed)
    }
}

pub(super) fn memory_upstream(capacity: usize) -> (Arc<SuppliedStream>, DuplexStream) {
    let (io, peer) = tokio::io::duplex(capacity);
    let supplied = Arc::new(SuppliedStream {
        io: std::sync::Mutex::new(Some(io)),
    });
    (supplied, peer)
}

pub(super) async fn check_handshake_deadline<O: OutboundConnector>(
    mode: &str,
    capacity: usize,
    make: impl FnOnce(UpstreamPath) -> O,
) {
    let (supplied, mut peer) = memory_upstream(capacity);
    let outbound = make(UpstreamPath::proxy(supplied.clone()));
    let session = session();
    let start = tokio::time::Instant::now();
    let context = EstablishContext::with_timeout(Duration::from_millis(250));
    let task = async {
        if let Ok(mut connected) = outbound.connect_stream(session, &context).await {
            let _ = connected.io.write_all(b"first").await;
            let _ = connected.io.flush().await;
            connected.io.read(&mut [0; 1]).await.is_err()
        } else {
            true
        }
    };
    let result = tokio::time::timeout(Duration::from_millis(325), task).await;
    let elapsed = start.elapsed();
    let stopped = tokio::time::timeout(Duration::from_secs(1), outbound.shutdown()).await;
    let mut observed = Vec::new();
    let joined =
        tokio::time::timeout(Duration::from_secs(1), peer.read_to_end(&mut observed)).await;
    assert!(
        supplied.io.lock().unwrap().is_none(),
        "{mode}: upstream stream was not handed to the transport"
    );
    assert!(stopped.is_ok(), "{mode}: Core Stop did not join");
    joined
        .unwrap_or_else(|_| panic!("{mode}: memory peer did not finish"))
        .unwrap();
    let failed = result.unwrap_or_else(|_| panic!("{mode}: consumer reset the original deadline"));
    assert!(failed, "{mode}: unfinished setup accepted application data");
    assert!(
        elapsed >= Duration::from_millis(240),
        "{mode}: setup ended early"
    );
    assert!(!observed.is_empty(), "{mode}: peer observed no bytes");
    assert!(
        observed.len() <= capacity,
        "{mode}: observed {} > {capacity}",
        observed.len()
    );
}

#[derive(Default)]
pub(super) struct RejectProtect(AtomicUsize);
impl SocketProtector for RejectProtect {
    fn protect(&self, _: i32) -> io::Result<()> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

impl RejectProtect {
    pub(super) fn calls(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

pub(super) fn protected_endpoint() -> (ResolvedEndpoint, Dialer, Arc<RejectProtect>) {
    let protect = Arc::new(RejectProtect::default());
    let endpoint = ResolvedEndpoint {
        logical_host: "192.0.2.1".into(),
        port: 443,
        addresses: vec!["192.0.2.1:443".parse().unwrap()],
    };
    let dialer = Dialer::default().with_protector(protect.clone());
    (endpoint, dialer, protect)
}

pub(super) async fn check_protect_failure<O: OutboundConnector>(
    make: impl FnOnce(UpstreamPath) -> O,
) {
    let (endpoint, dialer, protect) = protected_endpoint();
    let outbound = make(UpstreamPath::direct(endpoint, dialer));
    let session = session();
    assert!(
        outbound
            .connect_stream(
                session.clone(),
                &EstablishContext::with_timeout(Duration::ZERO)
            )
            .await
            .is_err()
    );
    assert_eq!(protect.calls(), 0);
    assert!(
        outbound
            .connect_stream(session.clone(), &EstablishContext::default())
            .await
            .is_err()
    );
    assert_eq!(protect.calls(), 1);
    outbound.shutdown().await;
    assert!(
        outbound
            .connect_stream(session, &EstablishContext::default())
            .await
            .is_err()
    );
    assert_eq!(protect.calls(), 1);
}
