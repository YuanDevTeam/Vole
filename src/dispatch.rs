use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{
    resources::{ResourceActivity, ResourceActivityGuard, RuntimeResourceStats},
    session::{Datagram, DatagramSession, StreamSession},
};

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T> AsyncStream for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

pub type BoxStream = Box<dyn AsyncStream>;

#[cfg(all(windows, feature = "outbound-vless"))]
pub(crate) mod windows_tun_upload {
    use std::{cell::Cell, future::Future};

    tokio::task_local! { static BUFFER: Cell<Option<usize>>; }

    /// The selected route can report a hint only during this connection.
    pub(crate) async fn capture<T>(connect: impl Future<Output = T>) -> (T, Option<usize>) {
        BUFFER
            .scope(Cell::new(None), async {
                let connected = connect.await;
                (connected, BUFFER.with(Cell::get))
            })
            .await
    }

    pub(crate) fn report(buffer: usize) {
        let _ = BUFFER.try_with(|slot| slot.set(Some(buffer)));
    }
}

/// Opaque, owned equality evidence from a completed routing decision.
/// No public configuration/API field and no transport or cache owner.
#[cfg(feature = "inbound-http")]
#[doc(hidden)]
#[derive(Clone)]
pub struct HttpTcpReuseKey {
    value: Arc<dyn std::any::Any + Send + Sync>,
    equal: fn(&dyn std::any::Any, &dyn std::any::Any) -> bool,
    generation: Option<Arc<dyn std::any::Any + Send + Sync>>,
    #[cfg(all(windows, feature = "windows-uwp"))]
    revocation: Option<tokio_util::sync::CancellationToken>,
}

#[cfg(feature = "inbound-http")]
impl HttpTcpReuseKey {
    pub(crate) fn new<T: Eq + Send + Sync + 'static>(value: T) -> Self {
        fn equal<T: Eq + 'static>(a: &dyn std::any::Any, b: &dyn std::any::Any) -> bool {
            a.downcast_ref::<T>()
                .zip(b.downcast_ref::<T>())
                .is_some_and(|(a, b)| a == b)
        }
        Self {
            value: Arc::new(value),
            equal: equal::<T>,
            generation: None,
            #[cfg(all(windows, feature = "windows-uwp"))]
            revocation: None,
        }
    }
    pub(crate) fn with_generation<T: Send + Sync + 'static>(mut self, generation: Arc<T>) -> Self {
        self.generation = Some(generation);
        self
    }

    #[cfg(all(feature = "tun", any(target_os = "linux", windows)))]
    pub(crate) fn with_path(self, path: &crate::egress::Lease) -> Self {
        self.chain(path.clone(), crate::egress::Lease::same)
    }

    #[cfg(all(feature = "tun", any(target_os = "linux", windows)))]
    fn chain<T: Send + Sync + 'static>(self, extra: T, equal_extra: fn(&T, &T) -> bool) -> Self {
        type Pair<T> = (HttpTcpReuseKey, T, fn(&T, &T) -> bool);
        Self {
            value: Arc::new((self, extra, equal_extra)),
            equal: |left, right| {
                left.downcast_ref::<Pair<T>>()
                    .zip(right.downcast_ref::<Pair<T>>())
                    .is_some_and(|((a, old, eq), (b, new, _))| a.same(b) && eq(old, new))
            },
            generation: None,
            #[cfg(all(windows, feature = "windows-uwp"))]
            revocation: None,
        }
    }

    #[cfg(all(
        windows,
        feature = "windows-uwp",
        feature = "outbound-vless",
        feature = "inbound-http",
        feature = "tun"
    ))]
    pub(crate) fn with_winrt_h3_file_identity(
        self,
        identity: crate::security::IdentityEpoch,
    ) -> Self {
        // A plan prepared just before a credential rotation can reach the
        // idle connection after publication. Check liveness at comparison too.
        self.chain(identity, crate::security::IdentityEpoch::same_live_file)
    }

    #[cfg(all(
        windows,
        feature = "windows-uwp",
        feature = "inbound-http",
        feature = "tun"
    ))]
    pub(crate) fn with_winrt_carrier<T: Send + Sync + 'static>(
        self,
        generation: Arc<T>,
        cancel: &tokio_util::sync::CancellationToken,
    ) -> Self {
        self.chain(generation, Arc::ptr_eq)
            .with_winrt_revocation(cancel)
    }

    #[cfg(all(windows, feature = "windows-uwp"))]
    pub(crate) fn with_winrt_revocation(
        mut self,
        token: &tokio_util::sync::CancellationToken,
    ) -> Self {
        self.revocation = Some(token.clone());
        self
    }
    pub(crate) fn same(&self, other: &Self) -> bool {
        #[cfg(all(windows, feature = "windows-uwp"))]
        if [&self.revocation, &other.revocation]
            .into_iter()
            .flatten()
            .any(|token| token.is_cancelled())
        {
            return false;
        }
        let generation = match (&self.generation, &other.generation) {
            (None, None) => true,
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            _ => false,
        };
        generation && (self.equal)(self.value.as_ref(), other.value.as_ref())
    }
}

/// An already selected route. Opening consumes this plan, never selects twice.
#[cfg(feature = "inbound-http")]
#[doc(hidden)]
#[async_trait]
pub trait HttpTcpPlan: Send {
    fn reuse_key(&self) -> Option<&HttpTcpReuseKey>;
    async fn connect(self: Box<Self>) -> Result<BoxStream, DispatchError>;
}

/// One owned send operation; its owner must cancel or complete it before close.
pub type OwnedDatagramSend =
    Pin<Box<dyn std::future::Future<Output = Result<(), DispatchError>> + Send + 'static>>;

/// Opaque identity for one TUN business operation; never traffic or route text.
#[cfg(target_vendor = "apple")]
#[doc(hidden)]
#[derive(Clone)]
pub struct TunSendToken(Arc<()>);

#[cfg(target_vendor = "apple")]
impl TunSendToken {
    pub(crate) fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

/// One already-open TUIC operation, distinct from a physical-path send lease.
#[cfg(target_vendor = "apple")]
#[doc(hidden)]
pub struct TunPendingSend {
    pub(crate) operation: OwnedDatagramSend,
    pub(crate) completion: TunSendToken,
}

#[cfg(target_vendor = "apple")]
impl TunPendingSend {
    pub(crate) fn new(operation: OwnedDatagramSend) -> Self {
        Self {
            operation,
            completion: TunSendToken(Arc::new(())),
        }
    }
}

/// Only a completed IO result may update successful/failed-send accounting.
#[cfg(target_vendor = "apple")]
#[doc(hidden)]
pub enum TunSendOutcome {
    Completed(Result<(), DispatchError>),
    TimedOut,
    Cancelled,
}

#[cfg(target_vendor = "apple")]
impl TunSendOutcome {
    pub(crate) fn into_result(self) -> Result<(), DispatchError> {
        match self {
            Self::Completed(result) => result,
            Self::TimedOut => Err(DispatchError::TimedOut),
            Self::Cancelled => Err(DispatchError::NotAllowed),
        }
    }
}

/// Winsock rejected the segmentation control message before accepting a datagram.
#[cfg(windows)]
#[derive(Debug, thiserror::Error)]
#[error("Winsock does not support UDP segmentation on this path")]
pub(crate) struct UdpSegmentationUnavailable;

#[cfg(any(target_vendor = "apple", windows))]
pub(crate) enum BatchSendResult {
    Accepted(usize),
    #[cfg(windows)]
    Unavailable,
}

#[cfg(any(target_vendor = "apple", windows))]
#[cfg_attr(
    not(any(
        feature = "outbound-mieru",
        feature = "outbound-wireguard",
        feature = "quic-transport"
    )),
    allow(dead_code)
)]
pub(crate) fn classify_batch_send_result(
    result: io::Result<usize>,
    submitted: usize,
) -> io::Result<BatchSendResult> {
    #[cfg(windows)]
    if result.as_ref().is_err_and(|error| {
        error
            .get_ref()
            .is_some_and(|cause| cause.is::<UdpSegmentationUnavailable>())
    }) {
        return Ok(BatchSendResult::Unavailable);
    }
    let accepted = result?;
    if accepted == 0 || accepted > submitted {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid physical datagram batch completion",
        ));
    }
    Ok(BatchSendResult::Accepted(accepted))
}

/// An already-open physical path's confirmed FIFO datagram prefix.
#[cfg(any(target_vendor = "apple", windows))]
pub type OwnedDatagramBatchSend =
    Pin<Box<dyn std::future::Future<Output = io::Result<usize>> + Send + 'static>>;

#[cfg(target_vendor = "apple")]
pub(crate) const DATAGRAM_SEND_BATCH_LIMIT: usize = 4;
#[cfg(target_vendor = "apple")]
pub(crate) const DATAGRAM_SEND_BATCH_BYTES: usize = 8 * 1024;

#[cfg(windows)]
pub(crate) const DATAGRAM_SEND_BATCH_LIMIT: usize = 8;
#[cfg(windows)]
pub(crate) const DATAGRAM_SEND_BATCH_BYTES: usize = 16 * 1024;

/// Longest Windows UDP segmentation prefix (equal-length segments plus at most
/// one strictly shorter non-zero tail) within `limit` and `DATAGRAM_SEND_BATCH_BYTES`.
/// Returns 0 when fewer than two datagrams qualify.
#[cfg(windows)]
pub(crate) fn windows_segmented_prefix_len(
    lengths: impl IntoIterator<Item = usize>,
    limit: usize,
) -> usize {
    let cap = limit.min(DATAGRAM_SEND_BATCH_LIMIT);
    if cap < 2 {
        return 0;
    }
    let mut lengths = lengths.into_iter().take(cap);
    let Some(segment_len) = lengths.next().filter(|&len| len > 0) else {
        return 0;
    };
    let mut bytes = segment_len;
    if bytes > DATAGRAM_SEND_BATCH_BYTES {
        return 0;
    }
    let mut count = 1usize;
    for len in lengths {
        if len == 0 {
            break;
        }
        let Some(next_bytes) = bytes.checked_add(len) else {
            break;
        };
        if next_bytes > DATAGRAM_SEND_BATCH_BYTES {
            break;
        }
        if len == segment_len {
            bytes = next_bytes;
            count += 1;
        } else if len < segment_len {
            count += 1;
            break;
        } else {
            break;
        }
    }
    if count >= 2 { count } else { 0 }
}

/// Admission only: no resolution, socket acquisition, or IO.
#[cfg(any(target_vendor = "apple", windows))]
pub(crate) fn datagram_batch_peer(packets: &[Datagram]) -> Option<std::net::SocketAddr> {
    if !(2..=DATAGRAM_SEND_BATCH_LIMIT).contains(&packets.len()) {
        return None;
    }
    let crate::session::Destination::Ip(peer) = &packets[0].remote else {
        return None;
    };
    let peer = *peer;
    if peer.port() == 0 || peer.ip().is_unspecified() || peer.ip().is_multicast() {
        return None;
    }
    let mut bytes = 0usize;
    for packet in packets {
        if packet.remote != crate::session::Destination::Ip(peer)
            || packet.sniffed_domain.is_some()
            || packet.payload.is_empty()
        {
            return None;
        }
        bytes = bytes.checked_add(packet.payload.len())?;
        if bytes > DATAGRAM_SEND_BATCH_BYTES {
            return None;
        }
    }
    Some(peer)
}

#[derive(Debug, thiserror::Error)]
pub enum DispatchError {
    #[error("connection is not allowed")]
    NotAllowed,
    #[error("rule evaluation failed: {0}")]
    RuleEvaluation(#[from] crate::config::MatchFailure),
    #[error("network is unreachable")]
    NetworkUnreachable,
    #[error("host is unreachable")]
    HostUnreachable,
    #[error("connection was refused")]
    ConnectionRefused,
    #[error("operation timed out")]
    TimedOut,
    #[error("dispatcher error: {0}")]
    Other(String),
}

impl DispatchError {
    #[must_use]
    pub const fn diagnostic_code(&self) -> &'static str {
        match self {
            Self::NotAllowed => "not_allowed",
            Self::RuleEvaluation(_) => "rule_evaluation",
            Self::NetworkUnreachable => "network_unreachable",
            Self::HostUnreachable => "host_unreachable",
            Self::ConnectionRefused => "connection_refused",
            Self::TimedOut => "timed_out",
            Self::Other(_) => "other",
        }
    }

    #[must_use]
    pub const fn http_status(&self) -> u16 {
        match self {
            Self::TimedOut => 504,
            _ => 502,
        }
    }
}

impl From<io::Error> for DispatchError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::PermissionDenied => Self::NotAllowed,
            io::ErrorKind::NetworkUnreachable => Self::NetworkUnreachable,
            io::ErrorKind::HostUnreachable => Self::HostUnreachable,
            io::ErrorKind::ConnectionRefused => Self::ConnectionRefused,
            io::ErrorKind::TimedOut => Self::TimedOut,
            _ => Self::Other(error.to_string()),
        }
    }
}

#[async_trait]
pub trait DatagramTransport: Send {
    /// Whether one source association may share this transport across distinct
    /// unmodified IP destinations routed to the same concrete dispatcher.
    /// Replies must retain their source destination, and cancelled sends must
    /// preserve framing for the next send/receive. Fixed-target codecs and
    /// ambiguous address restoration must retain independent transports.
    /// Every implementation must declare this capability explicitly; transparent
    /// wrappers forward the underlying transport's decision.
    fn supports_shared_destinations(&self) -> bool;

    /// Observe the lifetime of the Android Network that owns this physical transport.
    #[cfg(all(target_os = "android", feature = "inbound-http", feature = "tun"))]
    #[doc(hidden)]
    fn android_network_revoked(&self) -> Option<tokio_util::sync::WaitForCancellationFutureOwned> {
        None
    }

    /// Payload budget for packets sent to and received from this logical peer.
    /// Encapsulating transports subtract their headers from the upstream cap.
    /// The default is the u16 wire ceiling; narrower paths must override it.
    /// This never resolves a domain or opens IO.
    fn payload_budget(&self, _peer: &crate::session::Destination) -> DatagramBudget {
        DatagramBudget::new(u16::MAX, u16::MAX)
    }

    /// Lease an already-open path without borrowing this transport during IO.
    /// Unsupported paths return the untouched datagram for ordinary `send`.
    /// This never binds, resolves, or creates an alternative physical path.
    /// The caller must drop or complete this lease before closing the transport.
    fn send_owned(&mut self, datagram: Datagram) -> Result<OwnedDatagramSend, Datagram> {
        Err(datagram)
    }

    /// Lease one already-open actual Mac TUN TUIC QUIC business send.
    /// Unsupported returns the untouched packet before IO or route mutation.
    /// The caller retains one operation, drops it before completion/close, and
    /// invokes completion exactly once, including timeout and cancellation.
    #[cfg(target_vendor = "apple")]
    #[doc(hidden)]
    fn try_begin_tun_send(
        &mut self,
        datagram: Datagram,
        _flow_id: Option<&[u8]>,
    ) -> Result<TunPendingSend, Datagram> {
        Err(datagram)
    }

    #[cfg(target_vendor = "apple")]
    #[doc(hidden)]
    async fn finish_tun_send(
        &mut self,
        _completion: TunSendToken,
        outcome: TunSendOutcome,
    ) -> Result<(), DispatchError> {
        outcome.into_result()
    }

    /// Optional physical send of a bounded ready datagram prefix to one IP peer
    /// (up to 4 packets / 8 KiB on Apple, or 8 packets / 16 KiB on Windows UWP).
    /// Unsupported paths return the untouched batch before any IO. A positive
    /// completion confirms only that FIFO prefix. Only a typed Windows segmentation
    /// rejection certifies zero submission. All other errors terminate the send.
    /// Drop this operation before closing the transport, as with `send_owned`.
    #[cfg(any(target_vendor = "apple", windows))]
    #[doc(hidden)]
    fn send_batch_owned(
        &mut self,
        datagrams: Vec<Datagram>,
    ) -> Result<OwnedDatagramBatchSend, Vec<Datagram>> {
        Err(datagrams)
    }

    /// A dedicated QUIC endpoint may initialize this same DIRECT physical
    /// socket through Dialer and retain a lease until endpoint retirement.
    /// Codecs, proxy hops and pacers do not forward this capability.
    #[cfg(all(
        target_os = "linux",
        any(feature = "outbound-tuic", feature = "quinn-h3-transport")
    ))]
    #[doc(hidden)]
    async fn lease_quic_socket(
        &mut self,
        _peer: std::net::SocketAddr,
    ) -> Result<Option<crate::transport::quic::PhysicalQuicLease>, DispatchError> {
        Ok(None)
    }

    async fn send(&mut self, datagram: Datagram) -> Result<(), DispatchError>;

    /// Sends the first packet of an authenticated logical connection.
    ///
    /// The routing layer may replace this peer's fixed action when this exact
    /// opaque identity changes. Replays with the same identity preserve it.
    /// IDs are at most 25 bytes and are never forwarded to an outbound or logged.
    /// Ordinary outbounds ignore the metadata; this does not reopen transport IO.
    async fn send_with_flow_id(
        &mut self,
        datagram: Datagram,
        _flow_id: &[u8],
    ) -> Result<(), DispatchError> {
        self.send(datagram).await
    }

    /// Receives one complete datagram.
    ///
    /// Implementations must be cancellation-safe: inbound relays and the
    /// router poll this future in `select!` and may drop it before completion
    /// when another datagram path becomes ready.
    async fn receive(&mut self) -> Result<Datagram, DispatchError>;

    /// Optional cancellation-safe receive seam for readiness multiplexers.
    /// The caller owns one reusable scratch buffer; it must never be retained
    /// across polls. Returned datagrams own only their complete payload.
    fn supports_poll_receive(&self) -> bool {
        false
    }

    fn poll_receive(
        &mut self,
        _context: &mut Context<'_>,
        _scratch: &mut Vec<u8>,
    ) -> Poll<Result<Datagram, DispatchError>> {
        Poll::Ready(Err(DispatchError::NotAllowed))
    }

    async fn close(&mut self) -> Result<(), DispatchError> {
        Ok(())
    }
}

#[async_trait]
pub trait Dispatcher: Send + Sync {
    /// True for built-in and named direct connectors whose connections do not
    /// traverse an upstream proxy server.
    #[doc(hidden)]
    fn is_direct(&self) -> bool {
        false
    }

    /// Structural proof of immutable egress, including every proxy dependency
    /// and security identity. Opaque nodes and dynamic paths keep the default.
    #[cfg(feature = "inbound-http")]
    #[doc(hidden)]
    fn permits_http_tcp_reuse(&self) -> bool {
        false
    }
    /// Whether this leaf can prepare an interface-bound HTTP origin. A positive
    /// answer only warrants preparing the route; it supplies no reuse key.
    #[cfg(all(feature = "inbound-http", feature = "tun"))]
    #[doc(hidden)]
    fn may_prepare_bound_http_leaf(&self) -> bool {
        cfg!(any(target_vendor = "apple", target_os = "android"))
    }
    /// None means this dispatcher does not implement owned planning. Errors
    /// are real decision failures, never permission to select a second route.
    #[cfg(feature = "inbound-http")]
    #[doc(hidden)]
    async fn prepare_http_tcp(
        &self,
        _session: StreamSession,
    ) -> Result<Option<Box<dyn HttpTcpPlan>>, DispatchError> {
        Ok(None)
    }
    #[cfg(feature = "inbound-http")]
    #[doc(hidden)]
    fn http_context(&self) -> Option<crate::http_processing::HttpContext> {
        None
    }

    /// Whether the port needs H3 inspection, or a normalized ClientHello SNI
    /// on that port belongs to an active HTTPS rewrite origin.
    #[doc(hidden)]
    fn http_h3_fallback(&self, _port: u16, _server_name: Option<&str>) -> bool {
        false
    }

    /// Configured datagram capability, independent of reachability or health.
    fn supports_udp(&self) -> bool {
        true
    }

    async fn sniff_plan(
        &self,
        _source: std::net::SocketAddr,
        _destination: &crate::session::Destination,
    ) -> Result<Option<crate::sniffing::Plan>, DispatchError> {
        Ok(None)
    }

    async fn connect_tcp(&self, session: StreamSession) -> Result<BoxStream, DispatchError>;

    async fn open_datagram(
        &self,
        session: DatagramSession,
    ) -> Result<Box<dyn DatagramTransport>, DispatchError>;
}

/// Pure session-lifetime observation around a dispatcher.
///
/// The wrapper never rejects or delays work. A TCP/UDP activity guard begins
/// after establishment succeeds and remains attached to the returned object.
struct SessionObservedDispatcher {
    inner: Arc<dyn Dispatcher>,
    resource_stats: RuntimeResourceStats,
}

impl SessionObservedDispatcher {
    fn with_stats(inner: Arc<dyn Dispatcher>, resource_stats: RuntimeResourceStats) -> Self {
        Self {
            inner,
            resource_stats,
        }
    }
}

#[async_trait]
impl Dispatcher for SessionObservedDispatcher {
    #[cfg(feature = "inbound-http")]
    fn permits_http_tcp_reuse(&self) -> bool {
        self.inner.permits_http_tcp_reuse()
    }
    #[cfg(all(feature = "inbound-http", feature = "tun"))]
    fn may_prepare_bound_http_leaf(&self) -> bool {
        self.inner.may_prepare_bound_http_leaf()
    }
    #[cfg(feature = "inbound-http")]
    async fn prepare_http_tcp(
        &self,
        session: StreamSession,
    ) -> Result<Option<Box<dyn HttpTcpPlan>>, DispatchError> {
        Ok(self.inner.prepare_http_tcp(session).await?.map(|inner| {
            Box::new(ObservedHttpTcpPlan {
                inner,
                resource_stats: self.resource_stats.clone(),
                handshake: false,
            }) as Box<dyn HttpTcpPlan>
        }))
    }
    fn supports_udp(&self) -> bool {
        self.inner.supports_udp()
    }

    fn http_h3_fallback(&self, port: u16, server_name: Option<&str>) -> bool {
        self.inner.http_h3_fallback(port, server_name)
    }

    async fn sniff_plan(
        &self,
        source: std::net::SocketAddr,
        destination: &crate::session::Destination,
    ) -> Result<Option<crate::sniffing::Plan>, DispatchError> {
        self.inner.sniff_plan(source, destination).await
    }

    async fn connect_tcp(&self, session: StreamSession) -> Result<BoxStream, DispatchError> {
        let stream = self.inner.connect_tcp(session).await?;
        Ok(Box::new(ObservedStream {
            inner: stream,
            _activity: self.resource_stats.begin(ResourceActivity::TcpSession),
        }))
    }

    async fn open_datagram(
        &self,
        session: DatagramSession,
    ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
        let transport = self.inner.open_datagram(session).await?;
        Ok(Box::new(ObservedDatagramTransport {
            inner: transport,
            _activity: self.resource_stats.begin(ResourceActivity::UdpAssociation),
        }))
    }
}

/// Pure establishment observation shared by DIRECT, proxy and DNS paths.
///
/// Its guard exists only while the inner dispatcher is opening the backend.
/// No semaphore or other admission state is involved.
struct HandshakeObservedDispatcher {
    inner: Arc<dyn Dispatcher>,
    resource_stats: RuntimeResourceStats,
}

impl HandshakeObservedDispatcher {
    fn with_stats(inner: Arc<dyn Dispatcher>, resource_stats: RuntimeResourceStats) -> Self {
        Self {
            inner,
            resource_stats,
        }
    }
}

#[async_trait]
impl Dispatcher for HandshakeObservedDispatcher {
    #[cfg(feature = "inbound-http")]
    fn permits_http_tcp_reuse(&self) -> bool {
        self.inner.permits_http_tcp_reuse()
    }
    #[cfg(all(feature = "inbound-http", feature = "tun"))]
    fn may_prepare_bound_http_leaf(&self) -> bool {
        self.inner.may_prepare_bound_http_leaf()
    }
    #[cfg(feature = "inbound-http")]
    async fn prepare_http_tcp(
        &self,
        session: StreamSession,
    ) -> Result<Option<Box<dyn HttpTcpPlan>>, DispatchError> {
        Ok(self.inner.prepare_http_tcp(session).await?.map(|inner| {
            Box::new(ObservedHttpTcpPlan {
                inner,
                resource_stats: self.resource_stats.clone(),
                handshake: true,
            }) as Box<dyn HttpTcpPlan>
        }))
    }
    fn supports_udp(&self) -> bool {
        self.inner.supports_udp()
    }

    fn http_h3_fallback(&self, port: u16, server_name: Option<&str>) -> bool {
        self.inner.http_h3_fallback(port, server_name)
    }

    async fn sniff_plan(
        &self,
        source: std::net::SocketAddr,
        destination: &crate::session::Destination,
    ) -> Result<Option<crate::sniffing::Plan>, DispatchError> {
        self.inner.sniff_plan(source, destination).await
    }

    async fn connect_tcp(&self, session: StreamSession) -> Result<BoxStream, DispatchError> {
        let _activity = self.resource_stats.begin(ResourceActivity::Handshake);
        self.inner.connect_tcp(session).await
    }

    async fn open_datagram(
        &self,
        session: DatagramSession,
    ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
        let _activity = self.resource_stats.begin(ResourceActivity::Handshake);
        self.inner.open_datagram(session).await
    }
}

#[cfg(feature = "inbound-http")]
struct ObservedHttpTcpPlan {
    inner: Box<dyn HttpTcpPlan>,
    resource_stats: RuntimeResourceStats,
    handshake: bool,
}
#[cfg(feature = "inbound-http")]
#[async_trait]
impl HttpTcpPlan for ObservedHttpTcpPlan {
    fn reuse_key(&self) -> Option<&HttpTcpReuseKey> {
        self.inner.reuse_key()
    }
    async fn connect(self: Box<Self>) -> Result<BoxStream, DispatchError> {
        let Self {
            inner,
            resource_stats,
            handshake,
        } = *self;
        if handshake {
            let _activity = resource_stats.begin(ResourceActivity::Handshake);
            inner.connect().await
        } else {
            let inner = inner.connect().await?;
            Ok(Box::new(ObservedStream {
                inner,
                _activity: resource_stats.begin(ResourceActivity::TcpSession),
            }))
        }
    }
}

#[must_use]
pub(crate) fn observe_sessions_with_stats(
    inner: Arc<dyn Dispatcher>,
    resource_stats: RuntimeResourceStats,
) -> Arc<dyn Dispatcher> {
    Arc::new(SessionObservedDispatcher::with_stats(inner, resource_stats))
}

#[must_use]
pub(crate) fn observe_handshakes_with_stats(
    inner: Arc<dyn Dispatcher>,
    resource_stats: RuntimeResourceStats,
) -> Arc<dyn Dispatcher> {
    Arc::new(HandshakeObservedDispatcher::with_stats(
        inner,
        resource_stats,
    ))
}

struct ObservedStream {
    inner: BoxStream,
    _activity: ResourceActivityGuard,
}

impl AsyncRead for ObservedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_read(context, buffer)
    }
}

impl AsyncWrite for ObservedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.inner).poll_write(context, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(context)
    }
}

struct ObservedDatagramTransport {
    inner: Box<dyn DatagramTransport>,
    _activity: ResourceActivityGuard,
}

#[async_trait]
impl DatagramTransport for ObservedDatagramTransport {
    #[cfg(all(
        target_os = "linux",
        any(feature = "outbound-tuic", feature = "quinn-h3-transport")
    ))]
    async fn lease_quic_socket(
        &mut self,
        peer: std::net::SocketAddr,
    ) -> Result<Option<crate::transport::quic::PhysicalQuicLease>, DispatchError> {
        self.inner.lease_quic_socket(peer).await
    }

    fn supports_shared_destinations(&self) -> bool {
        self.inner.supports_shared_destinations()
    }

    fn supports_poll_receive(&self) -> bool {
        self.inner.supports_poll_receive()
    }

    fn poll_receive(
        &mut self,
        context: &mut Context<'_>,
        scratch: &mut Vec<u8>,
    ) -> Poll<Result<Datagram, DispatchError>> {
        self.inner.poll_receive(context, scratch)
    }

    fn payload_budget(&self, peer: &crate::session::Destination) -> DatagramBudget {
        self.inner.payload_budget(peer)
    }

    fn send_owned(&mut self, datagram: Datagram) -> Result<OwnedDatagramSend, Datagram> {
        self.inner.send_owned(datagram)
    }

    #[cfg(target_vendor = "apple")]
    fn try_begin_tun_send(
        &mut self,
        datagram: Datagram,
        flow_id: Option<&[u8]>,
    ) -> Result<TunPendingSend, Datagram> {
        self.inner.try_begin_tun_send(datagram, flow_id)
    }

    #[cfg(target_vendor = "apple")]
    async fn finish_tun_send(
        &mut self,
        completion: TunSendToken,
        outcome: TunSendOutcome,
    ) -> Result<(), DispatchError> {
        self.inner.finish_tun_send(completion, outcome).await
    }

    #[cfg(any(target_vendor = "apple", windows))]
    fn send_batch_owned(
        &mut self,
        datagrams: Vec<Datagram>,
    ) -> Result<OwnedDatagramBatchSend, Vec<Datagram>> {
        self.inner.send_batch_owned(datagrams)
    }

    async fn send(&mut self, datagram: Datagram) -> Result<(), DispatchError> {
        self.inner.send(datagram).await
    }

    async fn send_with_flow_id(
        &mut self,
        datagram: Datagram,
        flow_id: &[u8],
    ) -> Result<(), DispatchError> {
        self.inner.send_with_flow_id(datagram, flow_id).await
    }

    async fn receive(&mut self) -> Result<Datagram, DispatchError> {
        self.inner.receive().await
    }

    async fn close(&mut self) -> Result<(), DispatchError> {
        self.inner.close().await
    }
}

// Assert object safety in normal builds rather than discovering it in an FFI adapter.
const _: Option<Pin<Box<dyn Dispatcher>>> = None;

#[cfg(all(test, target_vendor = "apple"))]
pub(crate) mod tun_send_memory_test_support;
#[cfg(all(test, target_vendor = "apple"))]
mod tun_send_memory_tests;

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use tokio::sync::Semaphore;

    use super::*;
    use crate::session::{Destination, InboundKind};

    #[derive(Default)]
    struct CountingDispatcher {
        tcp_calls: AtomicUsize,
        udp_calls: AtomicUsize,
    }

    #[async_trait]
    impl Dispatcher for CountingDispatcher {
        async fn connect_tcp(&self, _session: StreamSession) -> Result<BoxStream, DispatchError> {
            self.tcp_calls.fetch_add(1, Ordering::AcqRel);
            let (stream, _peer) = tokio::io::duplex(64);
            Ok(Box::new(stream))
        }

        async fn open_datagram(
            &self,
            _session: DatagramSession,
        ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
            self.udp_calls.fetch_add(1, Ordering::AcqRel);
            Ok(Box::new(NullDatagrams))
        }
    }

    struct NullDatagrams;

    #[async_trait]
    impl DatagramTransport for NullDatagrams {
        fn supports_shared_destinations(&self) -> bool {
            false
        }

        async fn send(&mut self, _datagram: Datagram) -> Result<(), DispatchError> {
            Ok(())
        }

        async fn receive(&mut self) -> Result<Datagram, DispatchError> {
            std::future::pending().await
        }
    }

    struct BlockingDispatcher {
        entered: AtomicUsize,
        release: Semaphore,
    }

    #[async_trait]
    impl Dispatcher for BlockingDispatcher {
        async fn connect_tcp(&self, _session: StreamSession) -> Result<BoxStream, DispatchError> {
            self.entered.fetch_add(1, Ordering::AcqRel);
            let permit = self.release.acquire().await.unwrap();
            permit.forget();
            let (stream, _peer) = tokio::io::duplex(64);
            Ok(Box::new(stream))
        }

        async fn open_datagram(
            &self,
            _session: DatagramSession,
        ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
            unreachable!()
        }
    }

    fn stream_session(port: u16) -> StreamSession {
        StreamSession {
            metadata: Default::default(),
            inbound: InboundKind::Tun,
            source: "127.0.0.1:10000".parse().unwrap(),
            destination: Destination::Ip(format!("192.0.2.1:{port}").parse().unwrap()),
            sniffed_domain: None,
        }
    }

    fn datagram_session(port: u16) -> DatagramSession {
        DatagramSession::new(
            InboundKind::Tun,
            format!("127.0.0.1:{port}").parse().unwrap(),
        )
    }

    #[tokio::test]
    async fn session_observer_preserves_authenticated_flow_identity() {
        struct InitialTransport(Arc<AtomicUsize>);
        #[async_trait]
        impl DatagramTransport for InitialTransport {
            fn supports_shared_destinations(&self) -> bool {
                false
            }

            async fn send(&mut self, _datagram: Datagram) -> Result<(), DispatchError> {
                panic!("observer must preserve first-flow metadata");
            }
            async fn send_with_flow_id(
                &mut self,
                _datagram: Datagram,
                flow_id: &[u8],
            ) -> Result<(), DispatchError> {
                assert_eq!(flow_id, b"authenticated");
                self.0.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            async fn receive(&mut self) -> Result<Datagram, DispatchError> {
                std::future::pending().await
            }
        }
        let sends = Arc::new(AtomicUsize::new(0));
        let stats = RuntimeResourceStats::new("flow_metadata_test");
        let mut observed = ObservedDatagramTransport {
            inner: Box::new(InitialTransport(sends.clone())),
            _activity: stats.begin(ResourceActivity::UdpAssociation),
        };
        observed
            .send_with_flow_id(
                Datagram {
                    remote: Destination::Ip("192.0.2.1:443".parse().unwrap()),
                    payload: bytes::Bytes::from_static(b"initial"),
                    sniffed_domain: None,
                },
                b"authenticated",
            )
            .await
            .unwrap();
        assert_eq!(sends.load(Ordering::Relaxed), 1);
        drop(observed);
        assert_eq!(stats.snapshot().udp_current, 0);
    }

    #[test]
    fn polled_datagram_observer_forwards_scratch_readiness_and_retains_activity() {
        struct PolledTransport {
            scratch_pointer: usize,
            parent: std::task::Waker,
            polls: Arc<AtomicUsize>,
        }
        #[async_trait]
        impl DatagramTransport for PolledTransport {
            fn supports_shared_destinations(&self) -> bool {
                true
            }
            fn supports_poll_receive(&self) -> bool {
                true
            }
            fn poll_receive(
                &mut self,
                context: &mut Context<'_>,
                scratch: &mut Vec<u8>,
            ) -> Poll<Result<Datagram, DispatchError>> {
                assert!(context.waker().will_wake(&self.parent));
                assert_eq!(scratch.as_ptr() as usize, self.scratch_pointer);
                assert_eq!(scratch.as_slice(), b"supplied");
                scratch.clear();
                scratch.extend_from_slice(b"used");
                self.polls.fetch_add(1, Ordering::Relaxed);
                Poll::Ready(Ok(Datagram {
                    remote: Destination::Ip("198.51.100.1:443".parse().unwrap()),
                    payload: bytes::Bytes::from_static(b"ready"),
                    sniffed_domain: None,
                }))
            }
            async fn send(&mut self, _datagram: Datagram) -> Result<(), DispatchError> {
                Ok(())
            }
            async fn receive(&mut self) -> Result<Datagram, DispatchError> {
                panic!("polled observer must not use asynchronous receive")
            }
        }
        let polls = Arc::new(AtomicUsize::new(0));
        let stats = RuntimeResourceStats::new("polled_observer_test");
        let parent = futures_util::task::noop_waker();
        let mut scratch = b"supplied".to_vec();
        let mut observed = ObservedDatagramTransport {
            inner: Box::new(PolledTransport {
                scratch_pointer: scratch.as_ptr() as usize,
                parent: parent.clone(),
                polls: polls.clone(),
            }),
            _activity: stats.begin(ResourceActivity::UdpAssociation),
        };
        assert_eq!(stats.snapshot().udp_current, 1);
        assert!(observed.supports_poll_receive());
        assert!(observed.supports_shared_destinations());
        let mut context = Context::from_waker(&parent);
        let Poll::Ready(Ok(datagram)) = observed.poll_receive(&mut context, &mut scratch) else {
            panic!("observer must forward the ready datagram")
        };
        assert_eq!(datagram.payload, bytes::Bytes::from_static(b"ready"));
        assert_eq!(scratch.as_slice(), b"used");
        assert_eq!(polls.load(Ordering::Relaxed), 1);
        assert_eq!(stats.snapshot().udp_current, 1);
        drop(observed);
        assert_eq!(stats.snapshot().udp_current, 0);
    }

    #[tokio::test]
    async fn session_observation_does_not_reject_former_tcp_or_udp_boundaries() {
        const TCP_SESSIONS: usize = 160;
        const UDP_ASSOCIATIONS: usize = 96;

        let inner = Arc::new(CountingDispatcher::default());
        let stats = RuntimeResourceStats::new("session_observation_test");
        let dispatcher = observe_sessions_with_stats(inner.clone(), stats.clone());

        let mut streams = Vec::with_capacity(TCP_SESSIONS);
        for index in 0..TCP_SESSIONS {
            streams.push(
                dispatcher
                    .connect_tcp(stream_session(u16::try_from(index + 1).unwrap()))
                    .await
                    .unwrap(),
            );
        }
        let mut transports = Vec::with_capacity(UDP_ASSOCIATIONS);
        for index in 0..UDP_ASSOCIATIONS {
            transports.push(
                dispatcher
                    .open_datagram(datagram_session(u16::try_from(index + 1).unwrap()))
                    .await
                    .unwrap(),
            );
        }

        assert_eq!(inner.tcp_calls.load(Ordering::Acquire), TCP_SESSIONS);
        assert_eq!(inner.udp_calls.load(Ordering::Acquire), UDP_ASSOCIATIONS);
        let active = stats.snapshot();
        assert_eq!(active.tcp_current, TCP_SESSIONS);
        assert_eq!(active.tcp_peak, TCP_SESSIONS);
        assert_eq!(active.udp_current, UDP_ASSOCIATIONS);
        assert_eq!(active.udp_peak, UDP_ASSOCIATIONS);

        drop((streams, transports));
        let released = stats.snapshot();
        assert_eq!(released.tcp_current, 0);
        assert_eq!(released.udp_current, 0);
    }

    #[tokio::test]
    async fn handshake_observation_allows_more_than_the_former_limit() {
        const CONCURRENT: usize = 24;

        let inner = Arc::new(BlockingDispatcher {
            entered: AtomicUsize::new(0),
            release: Semaphore::new(0),
        });
        let stats = RuntimeResourceStats::new("handshake_observation_test");
        let dispatcher = observe_handshakes_with_stats(inner.clone(), stats.clone());
        let tasks = (0..CONCURRENT)
            .map(|index| {
                let dispatcher = dispatcher.clone();
                tokio::spawn(async move {
                    dispatcher
                        .connect_tcp(stream_session(u16::try_from(index + 1).unwrap()))
                        .await
                })
            })
            .collect::<Vec<_>>();

        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while inner.entered.load(Ordering::Acquire) != CONCURRENT {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("all handshake attempts must reach the inner dispatcher");
        let active = stats.snapshot();
        assert_eq!(active.handshake_current, CONCURRENT);
        assert_eq!(active.handshake_peak, CONCURRENT);

        inner.release.add_permits(CONCURRENT);
        for task in tasks {
            drop(task.await.unwrap().unwrap());
        }
        assert_eq!(stats.snapshot().handshake_current, 0);
    }
}
mod datagram;
pub(crate) use datagram::bounded as bound_datagram;
pub use datagram::{DatagramBudget, QUIC_MIN_PAYLOAD_BYTES};
