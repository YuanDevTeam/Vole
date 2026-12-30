//! Bounded runtime DNS service with Mihomo-compatible nameserver egress.
//!
//! Upstream domains use a separate bootstrap resolver. DNS questions never
//! become upstream routing targets; fragments select the upstream connection.

#[cfg(test)]
#[path = "tests_encrypted.rs"]
mod encrypted_tests;
#[cfg(all(test, feature = "dns-quic"))]
#[path = "tests_quic.rs"]
mod quic_tests;

#[cfg(test)]
#[path = "tests_ech.rs"]
mod ech_tests;

#[path = "refresh.rs"]
mod refresh;

#[cfg(any(target_os = "linux", target_os = "android"))]
#[path = "udp.rs"]
mod udp;

use std::{
    collections::{HashMap, HashSet},
    fmt,
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex as StdMutex, OnceLock, Weak,
        atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    sync::{Mutex, RwLock, Semaphore, watch},
    time::{Instant as TokioInstant, sleep_until, timeout_at},
};
use tokio_util::sync::CancellationToken;

use super::policy::NameserverPolicies;
use super::{
    CacheValue, ClassifiedDnsQuery, DnsCache, DnsError, DnsMessage, DnsQueryKind, MAX_ANSWERS,
    MAX_MESSAGE_SIZE, MAX_REDIR_HOST_ENTRIES, MAX_RESPONSE_RECORDS, MIN_TTL_SECS, QueryType,
    RecordData, RedirHostHints, ValidatedOpaqueResponse, WireQuestion, build_query,
    canonicalize_name, classify_query, parse_query, parse_response, synthesize_servfail_response,
    validate_opaque_response, validate_response_identity,
};
use crate::{
    config::{
        DnsAddress, DnsConfig, DnsNameserver, DnsNameserverPolicy, DnsRoute, DnsTransport,
        HostValue, Network, RouteTargetId, RuleAction,
    },
    dispatch::{BoxStream, DispatchError, Dispatcher},
    resources::{ResourceActivity, ResourceActivityGuard, RuntimeResourceStats},
    routing::{
        EmptyGeoMatcher, GeoMatcher, ProgramEvaluation, ProxyDispatchers, RoutingContext, RuleSet,
        RuleTargetEffect,
    },
    session::{Datagram, DatagramSession, Destination, InboundKind, StreamSession},
};

fn system_ech_config() -> DnsConfig {
    let server = DnsNameserver {
        transport: DnsTransport::Udp,
        address: DnsAddress::Source(crate::config::DnsSource::System),
        port: 53,
        route: DnsRoute::Direct,
        path: None,
        http_auth: None,
        options: Default::default(),
    };
    DnsConfig {
        enable: true,
        nameservers: vec![server.clone()],
        default_nameservers: vec![server],
        cache_max_size: 64,
        ..Default::default()
    }
}

const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(3);
const QUERY_TIMEOUT: Duration = Duration::from_secs(5);
const UDP_RETRY_DELAY: Duration = Duration::from_secs(1);
const TCP_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const TCP_POOL_MAX_IDLE: usize = 4;
const TCP_POOL_MAX_IDLE_PER_KEY: usize = 2;
const TCP_POOL_FINAL_EVENT: &str = "runtime_dns_tcp_pool_final";
const MAX_IGNORED_UDP_RESPONSES: usize = 3;
const DNS_CLASS_IN: u16 = 1;
const DNS_FLAG_RESPONSE: u16 = 0x8000;
const DNS_FLAG_RECURSION_DESIRED: u16 = 0x0100;
const DNS_FLAG_RECURSION_AVAILABLE: u16 = 0x0080;
const RCODE_NOERROR: u8 = 0;
const RCODE_SERVFAIL: u8 = 2;
const RCODE_NXDOMAIN: u8 = 3;
const RCODE_REFUSED: u8 = 5;

fn dot_reuse_disabled(nameserver: &DnsNameserver) -> bool {
    nameserver.transport == DnsTransport::Tls && nameserver.options.disable_reuse
}

/// Errors returned by the runtime DNS service.
#[derive(Debug, Clone, thiserror::Error)]
pub enum RuntimeDnsError {
    #[error("runtime DNS is disabled")]
    Disabled,
    #[error("DNS rule evaluation failed: {0}")]
    RuleEvaluation(#[from] crate::config::MatchFailure),
    #[error("runtime DNS has no nameserver")]
    NoNameserver,
    #[error("invalid DNS query: {0}")]
    InvalidQuery(#[source] DnsError),
    #[error("invalid DNS response: {0}")]
    InvalidResponse(#[source] DnsError),
    #[error("DNS cache rejected a validated response: {0}")]
    Cache(#[source] DnsError),
    #[error("all runtime DNS nameservers failed: {last_error}")]
    UpstreamsExhausted { last_error: Box<str> },
    #[error("runtime DNS returned response code {0}")]
    ResponseCode(u8),
}

/// Per-instance runtime resolver. Callers should normally share one instance
/// through `Arc<RuntimeDns>`.
pub struct RuntimeDns {
    enabled: bool,
    ipv6: bool,
    prefer_h3: bool,
    ipv6_timeout: Duration,
    nameservers: Box<[DnsNameserver]>,
    hosts: super::hosts::Hosts,
    fallback: crate::config::DnsFallbackConfig,
    fallback_filter: super::fallback::Filter,
    fake_config: crate::config::FakeIpConfig,
    fake_filter: super::fake_ip::Filter,
    fake_pools: Option<Arc<super::fake_ip::FakePools>>,
    bootstrap: Option<Arc<RuntimeDns>>,
    node_bootstrap: Option<super::resolution::ResolutionContext>,
    proxy_resolver: Option<Arc<RuntimeDns>>,
    direct_resolver: Option<Arc<RuntimeDns>>,
    ech_system_resolver: Option<Arc<RuntimeDns>>,
    nameserver_policies: Box<[DnsNameserverPolicy]>,
    policy_index: NameserverPolicies,
    geo_matcher: Arc<dyn GeoMatcher>,
    egress: DnsEgress,
    cache: Mutex<DnsCache>,
    cache_epoch: Arc<RwLock<u64>>,
    sources: Arc<super::source::NetworkSources>,
    source_dialer: Option<crate::dialer::Dialer>,
    source_exclusions: super::source::SourceExclusions,
    // Hint lookup and insertion are bounded synchronous work. Keep this
    // shared TUN hot path free of asynchronous mutex scheduling.
    hints: Option<Arc<StdMutex<RedirHostHints>>>,
    // Retired policy trees may answer their pinned flows but cannot refill
    // the active generation's shared address-to-domain mapping.
    hints_writable: AtomicBool,
    singleflight: Arc<SingleflightRegistry>,
    tcp_pool: Arc<TcpConnectionPool>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    udp_pool: udp::Pool,
    next_id: AtomicU16,
    resource_stats: RuntimeResourceStats,
    refresh: OnceLock<RefreshBinding>,
}

struct RefreshBinding {
    resolver: Weak<RuntimeDns>,
    owner: Arc<refresh::Owner>,
}

impl Drop for RuntimeDns {
    fn drop(&mut self) {
        if let Some(binding) = self.refresh.get() {
            binding.owner.close();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum DnsEgressKey {
    Single,
    Direct,
    Reject,
    RejectDrop,
    Route(RouteTargetId),
}

#[cfg(any(
    feature = "invoke",
    all(
        feature = "tun",
        any(target_os = "linux", target_vendor = "apple", windows, test)
    )
))]
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
enum DnsPath {
    #[default]
    Stable,
    Direct(crate::egress::Lease),
    // A proxy's physical first hop is not the DNS server. Never use the
    // server's route as an approximation for the path inside a dispatcher.
    Dispatched(u64),
}

#[cfg(any(
    feature = "invoke",
    all(
        feature = "tun",
        any(target_os = "linux", target_vendor = "apple", windows, test)
    )
))]
impl DnsPath {
    fn current(&self, revision: Option<u64>) -> bool {
        match self {
            Self::Stable => true,
            Self::Direct(path) => path.is_current(),
            Self::Dispatched(request) => Some(*request) == revision,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TcpPoolKey {
    upstream: DnsNameserver,
    endpoint: SocketAddr,
    egress: DnsEgressKey,
    source_generation: u64,
    source_binding: Option<super::source::DnsBinding>,
    #[cfg(any(
        feature = "invoke",
        all(
            feature = "tun",
            any(target_os = "linux", target_vendor = "apple", windows, test)
        )
    ))]
    path: DnsPath,
}

struct TcpConnectionPool {
    security: crate::security::SecurityContext,
    http2: Arc<super::http2::Pool<TcpPoolKey>>,
    #[cfg(feature = "dns-quic")]
    quic: Arc<super::quic::Pool<TcpPoolKey>>,
    #[cfg(feature = "dns-quic")]
    http_tcp_choices: StdMutex<Vec<(TcpPoolKey, TokioInstant)>>,
    state: Mutex<TcpPoolState>,
    max_idle: usize,
    max_idle_per_key: usize,
    reaper_running: AtomicBool,
    reaper_cancel: CancellationToken,
    stats: Arc<TcpPoolStats>,
}

#[derive(Default)]
struct TcpPoolState {
    idle: Vec<IdleTcpConnection>,
}

struct IdleTcpConnection {
    key: TcpPoolKey,
    connection: PooledTcpConnection,
    idle_since: TokioInstant,
}

struct PooledTcpConnection {
    stream: BoxStream,
    negotiated_alpn: Option<Vec<u8>>,
    _slot: TcpPhysicalSlot,
    _observation: crate::resources::observation::Guard,
}

struct TcpPhysicalSlot {
    stats: Arc<TcpPoolStats>,
}

struct TcpLease {
    key: TcpPoolKey,
    connection: Option<PooledTcpConnection>,
    reused: bool,
    busy: Option<TcpBusyGuard>,
    stats: Arc<TcpPoolStats>,
}

struct TcpBusyGuard {
    stats: Arc<TcpPoolStats>,
}

struct TcpConnectingGuard {
    stats: Arc<TcpPoolStats>,
}

#[derive(Default)]
struct TcpPoolStats {
    idle_limit: usize,
    idle_per_key_limit: usize,
    current_physical: AtomicUsize,
    peak_physical: AtomicUsize,
    current_busy: AtomicUsize,
    peak_busy: AtomicUsize,
    current_connecting: AtomicUsize,
    peak_connecting: AtomicUsize,
    current_idle: AtomicUsize,
    peak_idle: AtomicUsize,
    physical_opens: AtomicU64,
    reuse_hits: AtomicU64,
    stale_retries: AtomicU64,
    discards: AtomicU64,
    idle_expirations: AtomicU64,
    idle_evictions: AtomicU64,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TcpPoolSnapshot {
    current_physical: usize,
    peak_physical: usize,
    current_busy: usize,
    peak_busy: usize,
    current_connecting: usize,
    peak_connecting: usize,
    current_idle: usize,
    peak_idle: usize,
    physical_opens: u64,
    reuse_hits: u64,
    stale_retries: u64,
    discards: u64,
    idle_expirations: u64,
    idle_evictions: u64,
}

impl TcpConnectionPool {
    fn new(security: crate::security::SecurityContext) -> Arc<Self> {
        let max_idle = TCP_POOL_MAX_IDLE;
        let max_idle_per_key = TCP_POOL_MAX_IDLE_PER_KEY;
        let mut stats = TcpPoolStats::default();
        stats.idle_limit = max_idle;
        stats.idle_per_key_limit = max_idle_per_key;
        Arc::new(Self {
            security,
            http2: super::http2::Pool::new(),
            #[cfg(feature = "dns-quic")]
            quic: super::quic::Pool::new(),
            #[cfg(feature = "dns-quic")]
            http_tcp_choices: StdMutex::new(Vec::new()),
            state: Mutex::new(TcpPoolState::default()),
            max_idle,
            max_idle_per_key,
            reaper_running: AtomicBool::new(false),
            reaper_cancel: CancellationToken::new(),
            stats: Arc::new(stats),
        })
    }

    async fn checkout_for(
        self: &Arc<Self>,
        nameserver: &ResolvedNameserver,
        resolve: impl FnOnce(&TcpPoolState) -> Result<(DnsEgressKey, Arc<dyn Dispatcher>), AttemptError>,
    ) -> Result<TcpLease, AttemptError> {
        if self.http2.is_closed() {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe).into());
        }
        let (key, egress, connection, expired) = {
            let mut state = self.state.lock().await;
            let expired = self.take_expired_locked(&mut state, TokioInstant::now());
            // Resolve and remove an idle connection in one transaction. The
            // callback commits a group only when this stable route key is absent.
            let (egress_key, egress) = match resolve(&state) {
                Ok(route) => route,
                Err(error) => {
                    self.record_idle_locked(&state);
                    return Err(error);
                }
            };
            let key = nameserver.pool_key(egress_key);
            let index = state
                .idle
                .iter()
                .enumerate()
                .filter(|(_, idle)| !dot_reuse_disabled(&nameserver.config) && idle.key == key)
                .max_by_key(|(_, idle)| idle.idle_since)
                .map(|(index, _)| index);
            let connection = index.map(|index| state.idle.swap_remove(index).connection);
            self.record_idle_locked(&state);
            (key, egress, connection, expired)
        };
        drop(expired);
        if let Some(connection) = connection {
            self.stats.reuse_hits.fetch_add(1, Ordering::Relaxed);
            return Ok(TcpLease {
                key,
                connection: Some(connection),
                reused: true,
                busy: Some(TcpBusyGuard::new(Arc::clone(&self.stats))),
                stats: Arc::clone(&self.stats),
            });
        }
        let connection = self.open_connection(nameserver, &egress).await?;
        Ok(TcpLease {
            key,
            connection: Some(connection),
            reused: false,
            busy: Some(TcpBusyGuard::new(Arc::clone(&self.stats))),
            stats: Arc::clone(&self.stats),
        })
    }

    #[cfg(feature = "dns-quic")]
    fn tcp_selected(&self, key: &TcpPoolKey) -> bool {
        let mut choices = self.http_tcp_choices.lock().unwrap();
        let now = TokioInstant::now();
        choices.retain(|(_, used)| now.duration_since(*used) < TCP_POOL_IDLE_TIMEOUT);
        if let Some((_, used)) = choices.iter_mut().find(|(candidate, _)| candidate == key) {
            *used = now;
            true
        } else {
            false
        }
    }

    #[cfg(feature = "dns-quic")]
    fn select_tcp(&self, key: TcpPoolKey) {
        let mut choices = self.http_tcp_choices.lock().unwrap();
        choices.retain(|(candidate, _)| *candidate != key);
        if choices.len() == TCP_POOL_MAX_IDLE {
            choices.remove(0);
        }
        choices.push((key, TokioInstant::now()));
    }

    #[cfg(feature = "dns-quic")]
    fn forget_tcp(&self, key: &TcpPoolKey) {
        self.http_tcp_choices
            .lock()
            .unwrap()
            .retain(|(candidate, _)| candidate != key);
    }

    async fn open_connection(
        &self,
        nameserver: &ResolvedNameserver,
        egress: &Arc<dyn Dispatcher>,
    ) -> Result<PooledTcpConnection, AttemptError> {
        if self.http2.is_closed() {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe).into());
        }
        let slot = TcpPhysicalSlot::new(Arc::clone(&self.stats));
        let connecting = TcpConnectingGuard::new(Arc::clone(&self.stats));
        let stream = egress
            .connect_tcp(StreamSession {
                metadata: Default::default(),
                inbound: InboundKind::InternalDns,
                source: internal_source(nameserver.endpoint.ip()),
                destination: Destination::Ip(nameserver.endpoint()),
                sniffed_domain: None,
            })
            .await?;
        let (stream, negotiated_alpn) = if matches!(
            nameserver.transport,
            DnsTransport::Tls | DnsTransport::Https
        ) {
            let options = crate::security::TlsClientOptions {
                certificate: crate::config::TlsCertificatePolicy {
                    verification_name: nameserver.options.verification_name.clone(),
                    skip_cert_verify: nameserver.options.skip_cert_verify,
                    fingerprint: None,
                },
                alpn: if nameserver.transport == DnsTransport::Https {
                    vec![b"h2".to_vec(), b"http/1.1".to_vec()]
                } else {
                    Vec::new()
                },
                ..Default::default()
            };
            crate::security::StandardTlsClient::with_options(
                &self.security,
                nameserver.address.to_string(),
                options,
                0,
                64 * 1024,
            )?
            .connect_negotiated(stream)
            .await?
        } else {
            (stream, None)
        };
        drop(connecting);
        self.stats.physical_opens.fetch_add(1, Ordering::Relaxed);
        Ok(PooledTcpConnection {
            stream,
            negotiated_alpn,
            _slot: slot,
            _observation: crate::resources::observation::track(
                crate::resources::observation::ResourceKind::Pool,
            ),
        })
    }

    async fn replace_stale(
        &self,
        lease: &mut TcpLease,
        nameserver: &ResolvedNameserver,
        egress: &Arc<dyn Dispatcher>,
    ) -> Result<(), AttemptError> {
        if lease.connection.take().is_some() {
            lease.stats.discards.fetch_add(1, Ordering::Relaxed);
        }
        lease.busy.take();
        lease.reused = false;
        self.stats.stale_retries.fetch_add(1, Ordering::Relaxed);
        lease.connection = Some(self.open_connection(nameserver, egress).await?);
        lease.busy = Some(TcpBusyGuard::new(Arc::clone(&self.stats)));
        Ok(())
    }

    async fn check_in(
        self: &Arc<Self>,
        mut lease: TcpLease,
        #[cfg(any(
            feature = "invoke",
            all(
                feature = "tun",
                any(target_os = "linux", target_vendor = "apple", windows, test)
            )
        ))]
        revision: Option<u64>,
    ) {
        let Some(connection) = lease.connection.take() else {
            return;
        };
        lease.busy.take();
        #[cfg(any(
            feature = "invoke",
            all(
                feature = "tun",
                any(target_os = "linux", target_vendor = "apple", windows, test)
            )
        ))]
        if !lease.key.path.current(revision) {
            drop(connection);
            return;
        }
        if self.http2.is_closed() || self.max_idle == 0 || dot_reuse_disabled(&lease.key.upstream) {
            drop(connection);
            return;
        }

        let mut state = self.state.lock().await;
        let now = TokioInstant::now();
        let mut discarded = Vec::new();
        discarded.extend(self.take_expired_locked(&mut state, now));

        while state
            .idle
            .iter()
            .filter(|idle| idle.key == lease.key)
            .count()
            >= self.max_idle_per_key
        {
            let Some(index) = oldest_idle_index_for_key(&state.idle, lease.key.clone()) else {
                break;
            };
            discarded.push(state.idle.swap_remove(index).connection);
            self.stats.idle_evictions.fetch_add(1, Ordering::Relaxed);
        }
        while state.idle.len() >= self.max_idle {
            let Some(index) = oldest_idle_index(&state.idle) else {
                break;
            };
            discarded.push(state.idle.swap_remove(index).connection);
            self.stats.idle_evictions.fetch_add(1, Ordering::Relaxed);
        }

        state.idle.push(IdleTcpConnection {
            key: lease.key.clone(),
            connection,
            idle_since: now,
        });
        self.record_idle_locked(&state);
        drop(state);
        drop(discarded);
        self.ensure_reaper();
    }

    fn take_expired_locked(
        &self,
        state: &mut TcpPoolState,
        now: TokioInstant,
    ) -> Vec<PooledTcpConnection> {
        let mut expired = Vec::new();
        let mut index = 0;
        while index < state.idle.len() {
            if now.duration_since(state.idle[index].idle_since) >= TCP_POOL_IDLE_TIMEOUT {
                expired.push(state.idle.swap_remove(index).connection);
            } else {
                index += 1;
            }
        }
        if !expired.is_empty() {
            self.stats
                .idle_expirations
                .fetch_add(expired.len() as u64, Ordering::Relaxed);
        }
        expired
    }

    fn record_idle_locked(&self, state: &TcpPoolState) {
        let idle = state.idle.len();
        self.stats.current_idle.store(idle, Ordering::Release);
        self.stats.peak_idle.fetch_max(idle, Ordering::AcqRel);
    }

    fn ensure_reaper(self: &Arc<Self>) {
        if self
            .reaper_running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        crate::resources::observation::spawn(Self::reap_idle(
            Arc::downgrade(self),
            self.reaper_cancel.clone(),
        ));
    }

    async fn reap_idle(pool: Weak<Self>, cancellation: CancellationToken) {
        loop {
            let Some(pool) = pool.upgrade() else {
                return;
            };
            let (next_expiration, expired) = {
                let mut state = pool.state.lock().await;
                let now = TokioInstant::now();
                let expired = pool.take_expired_locked(&mut state, now);
                let next_expiration = state
                    .idle
                    .iter()
                    .map(|idle| idle.idle_since + TCP_POOL_IDLE_TIMEOUT)
                    .min();
                pool.record_idle_locked(&state);
                if next_expiration.is_none() {
                    pool.reaper_running.store(false, Ordering::Release);
                }
                (next_expiration, expired)
            };
            drop(expired);
            let Some(next_expiration) = next_expiration else {
                return;
            };
            drop(pool);
            tokio::select! {
                biased;
                () = cancellation.cancelled() => return,
                () = sleep_until(next_expiration) => {}
            }
        }
    }

    #[cfg(test)]
    fn snapshot(&self) -> TcpPoolSnapshot {
        TcpPoolSnapshot {
            current_physical: self.stats.current_physical.load(Ordering::Acquire),
            peak_physical: self.stats.peak_physical.load(Ordering::Acquire),
            current_busy: self.stats.current_busy.load(Ordering::Acquire),
            peak_busy: self.stats.peak_busy.load(Ordering::Acquire),
            current_connecting: self.stats.current_connecting.load(Ordering::Acquire),
            peak_connecting: self.stats.peak_connecting.load(Ordering::Acquire),
            current_idle: self.stats.current_idle.load(Ordering::Acquire),
            peak_idle: self.stats.peak_idle.load(Ordering::Acquire),
            physical_opens: self.stats.physical_opens.load(Ordering::Acquire),
            reuse_hits: self.stats.reuse_hits.load(Ordering::Acquire),
            stale_retries: self.stats.stale_retries.load(Ordering::Acquire),
            discards: self.stats.discards.load(Ordering::Acquire),
            idle_expirations: self.stats.idle_expirations.load(Ordering::Acquire),
            idle_evictions: self.stats.idle_evictions.load(Ordering::Acquire),
        }
    }
}

impl Drop for TcpConnectionPool {
    fn drop(&mut self) {
        self.http2.close();
        #[cfg(feature = "dns-quic")]
        self.quic.close();
        self.reaper_cancel.cancel();
        let idle = std::mem::take(&mut self.state.get_mut().idle);
        self.stats.current_idle.store(0, Ordering::Release);
        drop(idle);
    }
}

impl TcpPhysicalSlot {
    fn new(stats: Arc<TcpPoolStats>) -> Self {
        let current = stats.current_physical.fetch_add(1, Ordering::AcqRel) + 1;
        stats.peak_physical.fetch_max(current, Ordering::AcqRel);
        Self { stats }
    }
}

impl TcpBusyGuard {
    fn new(stats: Arc<TcpPoolStats>) -> Self {
        let current = stats.current_busy.fetch_add(1, Ordering::AcqRel) + 1;
        stats.peak_busy.fetch_max(current, Ordering::AcqRel);
        Self { stats }
    }
}

impl Drop for TcpBusyGuard {
    fn drop(&mut self) {
        self.stats.current_busy.fetch_sub(1, Ordering::AcqRel);
    }
}

impl TcpConnectingGuard {
    fn new(stats: Arc<TcpPoolStats>) -> Self {
        let current = stats.current_connecting.fetch_add(1, Ordering::AcqRel) + 1;
        stats.peak_connecting.fetch_max(current, Ordering::AcqRel);
        Self { stats }
    }
}

impl Drop for TcpConnectingGuard {
    fn drop(&mut self) {
        self.stats.current_connecting.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Drop for TcpLease {
    fn drop(&mut self) {
        if self.connection.is_some() {
            self.stats.discards.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl Drop for TcpPhysicalSlot {
    fn drop(&mut self) {
        self.stats.current_physical.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Drop for TcpPoolStats {
    fn drop(&mut self) {
        tracing::info!(
            idle_limit = self.idle_limit,
            idle_per_key_limit = self.idle_per_key_limit,
            current_physical = self.current_physical.load(Ordering::Acquire),
            peak_physical = self.peak_physical.load(Ordering::Acquire),
            current_busy = self.current_busy.load(Ordering::Acquire),
            peak_busy = self.peak_busy.load(Ordering::Acquire),
            current_connecting = self.current_connecting.load(Ordering::Acquire),
            peak_connecting = self.peak_connecting.load(Ordering::Acquire),
            current_idle = self.current_idle.load(Ordering::Acquire),
            peak_idle = self.peak_idle.load(Ordering::Acquire),
            physical_opens = self.physical_opens.load(Ordering::Acquire),
            reuse_hits = self.reuse_hits.load(Ordering::Acquire),
            stale_retries = self.stale_retries.load(Ordering::Acquire),
            discards = self.discards.load(Ordering::Acquire),
            idle_expirations = self.idle_expirations.load(Ordering::Acquire),
            idle_evictions = self.idle_evictions.load(Ordering::Acquire),
            event = TCP_POOL_FINAL_EVENT,
            "runtime DNS TCP pool released"
        );
    }
}

fn oldest_idle_index(idle: &[IdleTcpConnection]) -> Option<usize> {
    idle.iter()
        .enumerate()
        .min_by_key(|(_, connection)| connection.idle_since)
        .map(|(index, _)| index)
}

fn oldest_idle_index_for_key(idle: &[IdleTcpConnection], key: TcpPoolKey) -> Option<usize> {
    idle.iter()
        .enumerate()
        .filter(|(_, connection)| connection.key == key)
        .min_by_key(|(_, connection)| connection.idle_since)
        .map(|(index, _)| index)
}

type SharedDnsResult = Result<Arc<[u8]>, RuntimeDnsError>;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SingleflightKey {
    question: WireQuestion,
    semantics_digest: [u8; 32],
    epoch: u64,
}

impl SingleflightKey {
    fn new(query: &ClassifiedDnsQuery, epoch: u64) -> Self {
        Self {
            question: query.question.clone(),
            semantics_digest: query.semantics_digest,
            epoch,
        }
    }
}

#[derive(Debug, Clone)]
enum FlightUpdate {
    Pending,
    Complete(SharedDnsResult),
    Retry,
}

#[derive(Debug)]
struct FlightState {
    updates: watch::Sender<FlightUpdate>,
}

#[derive(Debug)]
struct SingleflightRegistry {
    flights: StdMutex<HashMap<SingleflightKey, Arc<FlightState>>>,
    resource_stats: RuntimeResourceStats,
}

enum FlightRole {
    Leader(FlightLeaderGuard),
    Follower(watch::Receiver<FlightUpdate>),
}

struct FlightLeaderGuard {
    registry: Arc<SingleflightRegistry>,
    key: SingleflightKey,
    state: Arc<FlightState>,
    activity: Option<ResourceActivityGuard>,
    completed: bool,
}

impl SingleflightRegistry {
    fn new(resource_stats: RuntimeResourceStats) -> Arc<Self> {
        Arc::new(Self {
            flights: StdMutex::new(HashMap::new()),
            resource_stats,
        })
    }

    fn join(self: &Arc<Self>, key: SingleflightKey) -> FlightRole {
        let mut flights = self
            .flights
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(state) = flights.get(&key).cloned() {
            drop(flights);
            self.resource_stats.singleflight_join();
            return FlightRole::Follower(state.updates.subscribe());
        }

        let (updates, _receiver) = watch::channel(FlightUpdate::Pending);
        let state = Arc::new(FlightState { updates });
        flights.insert(key.clone(), Arc::clone(&state));
        drop(flights);
        FlightRole::Leader(FlightLeaderGuard {
            registry: Arc::clone(self),
            key,
            state,
            activity: Some(self.resource_stats.begin(ResourceActivity::Singleflight)),
            completed: false,
        })
    }

    fn try_lead(self: &Arc<Self>, key: SingleflightKey) -> Option<FlightLeaderGuard> {
        let mut flights = self
            .flights
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if flights.contains_key(&key) {
            return None;
        }
        let (updates, _) = watch::channel(FlightUpdate::Pending);
        let state = Arc::new(FlightState { updates });
        flights.insert(key.clone(), state.clone());
        Some(FlightLeaderGuard {
            registry: self.clone(),
            key,
            state,
            activity: Some(self.resource_stats.begin(ResourceActivity::Singleflight)),
            completed: false,
        })
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.flights
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    #[cfg(test)]
    fn follower_count(&self) -> usize {
        self.flights
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .map(|state| state.updates.receiver_count())
            .sum()
    }
}

impl FlightLeaderGuard {
    fn complete(mut self, result: SharedDnsResult) {
        self.state
            .updates
            .send_replace(FlightUpdate::Complete(result));
        self.remove_current();
        self.completed = true;
        self.activity.take();
    }

    fn remove_current(&self) {
        let mut flights = self
            .registry
            .flights
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if flights
            .get(&self.key)
            .is_some_and(|state| Arc::ptr_eq(state, &self.state))
        {
            flights.remove(&self.key);
        }
    }
}

impl Drop for FlightLeaderGuard {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        self.state.updates.send_replace(FlightUpdate::Retry);
        self.remove_current();
    }
}

async fn wait_for_flight(mut updates: watch::Receiver<FlightUpdate>) -> Option<SharedDnsResult> {
    loop {
        let update = updates.borrow().clone();
        match update {
            FlightUpdate::Complete(result) => return Some(result),
            FlightUpdate::Retry => return None,
            FlightUpdate::Pending => {}
        }
        if updates.changed().await.is_err() {
            return None;
        }
    }
}

/// Tracks one runtime-DNS query. The deadline begins before a TUN caller
/// creates the query task.
pub(crate) struct DnsQueryPermit {
    _activity: ResourceActivityGuard,
    deadline: TokioInstant,
    decision: crate::config::RuleDecision,
}

impl DnsQueryPermit {
    #[cfg(feature = "tun")]
    pub(crate) fn with_cancellation(self, token: tokio_util::sync::CancellationToken) -> Self {
        self.decision.set_cancellation(token);
        self
    }
}

/// One DNS wire response that can retain its query observation until the caller
/// has completed framing or TUN delivery.
pub(crate) struct DnsWireResponse {
    wire: Vec<u8>,
    _permit: Option<DnsQueryPermit>,
}

impl DnsWireResponse {
    fn tracked(wire: Vec<u8>, permit: DnsQueryPermit) -> Self {
        Self {
            wire,
            _permit: Some(permit),
        }
    }

    #[must_use]
    pub(crate) fn wire(&self) -> &[u8] {
        &self.wire
    }

    pub(crate) fn into_wire(self) -> Vec<u8> {
        self.wire
    }

    #[cfg(test)]
    pub(crate) fn test_untracked(wire: Vec<u8>) -> Self {
        Self {
            wire,
            _permit: None,
        }
    }
}

#[derive(Clone, Copy)]
enum FailureMode {
    WireServfail,
    BoundedError,
}

#[derive(Clone)]
enum DnsEgress {
    /// Kept for focused unit tests and embedders that deliberately provide one
    /// already-selected dispatcher.
    Single(Arc<dyn Dispatcher>),
    Routed {
        proxies: ProxyDispatchers,
        direct: Arc<dyn Dispatcher>,
        rules: Arc<RuleSet>,
    },
}

impl fmt::Debug for RuntimeDns {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RuntimeDns")
            .field("enabled", &self.enabled)
            .field("ipv6", &self.ipv6)
            .field("nameservers", &self.nameservers)
            .field("nameserver_policies", &self.nameserver_policies)
            .field("domain_hints_enabled", &self.hints.is_some())
            .finish_non_exhaustive()
    }
}

impl RuntimeDns {
    async fn read_epoch(&self) -> tokio::sync::RwLockReadGuard<'_, u64> {
        #[cfg(any(
            feature = "invoke",
            all(
                feature = "tun",
                any(target_os = "linux", target_vendor = "apple", windows, test)
            )
        ))]
        self.sources.synchronize().await;
        self.cache_epoch.read().await
    }
    /// A TUN reader can skip coalescing during a DNS network update.
    #[cfg(any(target_os = "android", all(unix, test)))]
    #[cfg(feature = "tun")]
    pub(crate) fn try_tun_query_epoch(&self) -> Option<tokio::sync::RwLockReadGuard<'_, u64>> {
        self.cache_epoch.try_read().ok()
    }

    pub(crate) fn network_sources(&self) -> Arc<super::source::NetworkSources> {
        self.sources.clone()
    }
    pub(crate) fn with_network_sources(
        mut self,
        dialer: crate::dialer::Dialer,
        exclusions: super::source::SourceExclusions,
    ) -> Self {
        self.sources = dialer.dns_sources();
        #[cfg(any(
            feature = "invoke",
            all(
                feature = "tun",
                any(target_os = "linux", target_vendor = "apple", windows, test)
            )
        ))]
        if let Some(changes) = dialer.egress_changes() {
            self.sources.observe(changes);
        }
        self.source_dialer = Some(dialer);
        self.source_exclusions = exclusions;
        self.share_cache_epoch(self.sources.epoch());
        self
    }
    pub(crate) fn with_mapping_from(mut self, previous: Option<&Self>) -> Self {
        if let Some(previous) = previous {
            if previous.hints.is_some()
                && !(self.fake_config.enabled && self.fake_config.disable_mapping)
            {
                self.hints = previous.hints.clone();
            }
            self.sources = previous.sources.clone();
            self.share_cache_epoch(previous.cache_epoch.clone());
            if self.fake_config.enabled == previous.fake_config.enabled
                && self.fake_config.range == previous.fake_config.range
                && self.fake_config.range6 == previous.fake_config.range6
                && let Some(previous_pools) = previous.fake_pools.as_ref()
                && self
                    .fake_pools
                    .as_ref()
                    .is_none_or(|pools| pools.same_address_families(previous_pools))
            {
                self.fake_pools = Some(previous_pools.clone());
            }
        }
        self
    }
    // Resource replacement consumes a freshly assembled tree. Release the
    // leaves' shared bootstrap references before mutating that owned node.
    fn share_cache_epoch(&mut self, epoch: Arc<RwLock<u64>>) {
        self.share_cache_epoch_with_udp_revocation(
            epoch,
            #[cfg(all(target_os = "linux", test))]
            None,
        );
    }

    fn share_cache_epoch_with_udp_revocation(
        &mut self,
        epoch: Arc<RwLock<u64>>,
        #[cfg(all(target_os = "linux", test))] udp_revocation: Option<&CancellationToken>,
    ) {
        let mut roles = [
            self.proxy_resolver.take(),
            self.direct_resolver.take(),
            self.ech_system_resolver.take(),
        ];
        for role in roles.iter_mut().flatten() {
            Arc::get_mut(role)
                .expect("fresh DNS role is exclusively owned")
                .bootstrap = None;
        }
        if let Some(bootstrap) = &mut self.bootstrap {
            let bootstrap =
                Arc::get_mut(bootstrap).expect("fresh DNS bootstrap is exclusively owned");
            bootstrap.cache_epoch = epoch.clone();
            bootstrap.sources = self.sources.clone();
            bootstrap.source_dialer = self.source_dialer.clone();
            bootstrap.source_exclusions = self.source_exclusions.clone();
            #[cfg(all(target_os = "linux", test))]
            if let Some(revoked) = udp_revocation {
                bootstrap.udp_pool = udp::Pool::new(revoked.child_token());
            }
        }
        for role in roles.iter_mut().flatten() {
            let role = Arc::get_mut(role).expect("fresh DNS role is exclusively owned");
            role.cache_epoch = epoch.clone();
            role.sources = self.sources.clone();
            role.source_dialer = self.source_dialer.clone();
            role.source_exclusions = self.source_exclusions.clone();
            #[cfg(all(target_os = "linux", test))]
            if let Some(revoked) = udp_revocation {
                role.udp_pool = udp::Pool::new(revoked.child_token());
            }
            role.bootstrap = self.bootstrap.clone();
        }
        [
            self.proxy_resolver,
            self.direct_resolver,
            self.ech_system_resolver,
        ] = roles;
        self.cache_epoch = epoch;
        #[cfg(all(target_os = "linux", test))]
        if let Some(revoked) = udp_revocation {
            self.udp_pool = udp::Pool::new(revoked.child_token());
        }
    }

    /// Bind only after graph/configuration assembly: weak links must not
    /// invalidate Arc::get_mut used while constructing the resolver roles.
    pub(crate) fn enable_refresh(self: &Arc<Self>, previous: Option<&Self>) {
        if self.refresh.get().is_some() {
            return;
        }
        let parent = self
            .node_bootstrap
            .as_ref()
            .and_then(super::resolution::ResolutionContext::runtime_dns);
        let budget = previous
            .or(parent.as_deref())
            .and_then(|dns| dns.refresh.get())
            .map(|binding| binding.owner.budget.clone());
        let owner = refresh::Owner::new(budget);
        // A private node resolves through its dispatcher. Share the change
        // signal, never the host's DNS metadata or an unprotected dialer.
        // These leaves have no idle pools, so no separate watcher is needed.
        #[cfg(any(
            feature = "invoke",
            all(
                feature = "tun",
                any(target_os = "linux", target_vendor = "apple", windows, test)
            )
        ))]
        if self.source_dialer.is_none()
            && let Some(changes) = parent
                .as_ref()
                .and_then(|dns| dns.source_dialer.as_ref())
                .and_then(crate::dialer::Dialer::egress_changes)
        {
            self.sources.observe(changes);
            self.sources.register(self);
        }
        #[cfg(any(
            feature = "invoke",
            all(
                feature = "tun",
                any(target_os = "linux", target_vendor = "apple", windows, test)
            )
        ))]
        if self.node_bootstrap.is_none()
            && let Some(mut changes) = self
                .source_dialer
                .as_ref()
                .and_then(crate::dialer::Dialer::egress_changes)
        {
            let sources = Arc::downgrade(&self.sources);
            owner.spawn(async move {
                while changes.changed().await.is_ok() {
                    let Some(sources) = sources.upgrade() else {
                        break;
                    };
                    sources.synchronize().await;
                }
            });
        }
        let mut pending = vec![self.clone()];
        let mut seen = HashSet::new();
        while let Some(resolver) = pending.pop() {
            if !seen.insert(Arc::as_ptr(&resolver) as usize) {
                continue;
            }
            assert!(
                resolver
                    .refresh
                    .set(RefreshBinding {
                        resolver: Arc::downgrade(&resolver),
                        owner: owner.clone(),
                    })
                    .is_ok(),
                "DNS refresh roles must have one owner"
            );
            pending.extend(
                [
                    resolver.bootstrap.clone(),
                    resolver.proxy_resolver.clone(),
                    resolver.direct_resolver.clone(),
                    resolver.ech_system_resolver.clone(),
                ]
                .into_iter()
                .flatten(),
            );
        }
    }

    fn refresh_stale(
        &self,
        query: &[u8],
        classified: &ClassifiedDnsQuery,
        epoch: u64,
        cache: &mut DnsCache,
    ) {
        let Some(binding) = self.refresh.get() else {
            return;
        };
        let Some(permit) = binding.owner.reserve() else {
            return;
        };
        if !cache.reserve_refresh(classified, Instant::now(), refresh::BACKOFF) {
            return;
        }
        let Some(leader) = self
            .singleflight
            .try_lead(SingleflightKey::new(classified, epoch))
        else {
            return;
        };
        let resolver = binding.resolver.clone();
        let query = query.to_vec();
        let classified = classified.clone();
        binding.owner.spawn(async move {
            let _refresh_permit = permit;
            let Some(resolver) = resolver.upgrade() else {
                return;
            };
            let permit = resolver.begin_query();
            let exchange = permit.decision.scope(async {
                match classified.kind {
                    DnsQueryKind::Address(_) => {
                        resolver
                            .exchange_address_leader(&query, &classified, permit.deadline, epoch)
                            .await
                    }
                    DnsQueryKind::Opaque => {
                        resolver
                            .exchange_opaque_leader(&query, &classified, permit.deadline, epoch)
                            .await
                    }
                }
            });
            let result = timeout_at(permit.deadline, Box::pin(exchange))
                .await
                .unwrap_or_else(|_| {
                    Err(RuntimeDnsError::UpstreamsExhausted {
                        last_error: "runtime DNS total query deadline expired".into(),
                    })
                })
                .map(Arc::<[u8]>::from);
            let current = resolver.read_epoch().await;
            if *current == epoch {
                resolver.cache.lock().await.finish_refresh(
                    &classified,
                    Instant::now(),
                    refresh::BACKOFF,
                );
            }
            leader.complete(result);
        });
    }

    fn stale_hints(&self, response: &DnsMessage) -> Result<(), RuntimeDnsError> {
        if self.hints_writable.load(Ordering::Acquire)
            && let Some(hints) = &self.hints
        {
            let answers =
                matching_answer_set(response).map_err(RuntimeDnsError::InvalidResponse)?;
            let mut hints = hints
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for address in answers.addresses {
                hints
                    .insert(address, &response.question.name, 1, Instant::now())
                    .map_err(RuntimeDnsError::Cache)?;
            }
        }
        Ok(())
    }

    /// Clears typed and wire results and redir-host hints for every DNS role.
    /// Fake-IP mappings, active queries and upstream connections stay live.
    /// Queries admitted before this boundary cannot refill cleared state.
    pub async fn flush_cache(&self) {
        let mut epoch = self.cache_epoch.write().await;
        // Advance before clearing so cancellation during shutdown cannot
        // allow an old leader to repopulate a partially cleared tree.
        *epoch = epoch.wrapping_add(1);
        self.clear_cache_tree().await;
    }

    /// Keep active reverse mappings, but start fresh forward assignments.
    /// Hold the shared epoch until the durable transaction has been joined.
    pub(crate) async fn flush_fake_ip(&self) -> io::Result<()> {
        let mut epoch = self.cache_epoch.write().await;
        *epoch = epoch.wrapping_add(1);
        self.clear_cache_tree().await;
        if let Some(pools) = self.fake_pools.clone() {
            tokio::task::spawn_blocking(move || pools.flush_forward())
                .await
                .map_err(|_| io::Error::other("fake-IP maintenance failed"))??;
        }
        Ok(())
    }

    /// Keep this guard until the resource generation has been published. Cache
    /// admission/refill observes the same boundary as network-source updates.
    #[cfg(any(feature = "invoke", test))]
    pub(crate) async fn configuration_publication(&self) -> tokio::sync::RwLockWriteGuard<'_, u64> {
        let mut epoch = self.cache_epoch.write().await;
        *epoch = epoch.wrapping_add(1);
        self.clear_cache_tree().await;
        epoch
    }

    /// Called only while the common cache epoch is exclusively held. A pinned
    /// old tree can start another query after publication; epoch alone would
    /// not prevent that query from adding an old-policy hint to the shared map.
    #[cfg(any(feature = "invoke", test))]
    pub(crate) fn retire_configuration_hints(&self) {
        let mut pending = vec![self];
        let mut seen = HashSet::new();
        while let Some(resolver) = pending.pop() {
            if !seen.insert(std::ptr::from_ref(resolver) as usize) {
                continue;
            }
            resolver.hints_writable.store(false, Ordering::Release);
            if let Some(binding) = resolver.refresh.get() {
                binding.owner.close();
            }
            pending.extend(
                [
                    resolver.bootstrap.as_deref(),
                    resolver.proxy_resolver.as_deref(),
                    resolver.direct_resolver.as_deref(),
                    resolver.ech_system_resolver.as_deref(),
                ]
                .into_iter()
                .flatten(),
            );
        }
    }

    /// Only a tree of literal DIRECT servers can prove its physical paths
    /// before a query. Include every fallback and policy endpoint across active
    /// roles; `self.bootstrap` is only reached for `DnsAddress::Domain`
    /// upstreams, which already return `None` below. System discovery, proxy
    /// routing and hostname resolution always require invalidation. The answer
    /// family says nothing about the resolver path.
    #[cfg(any(
        feature = "invoke",
        all(
            feature = "tun",
            any(target_os = "linux", target_vendor = "apple", windows, test)
        )
    ))]
    pub(super) fn direct_paths(&self) -> Option<Vec<crate::egress::Lease>> {
        let dialer = self.source_dialer.as_ref()?;
        dialer.egress_manager()?;
        if !matches!(self.egress, DnsEgress::Routed { .. }) || self.ech_system_resolver.is_some() {
            return None;
        }
        let mut servers = HashMap::new();
        for resolver in [
            Some(self),
            self.proxy_resolver.as_deref(),
            self.direct_resolver.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            for server in resolver
                .nameservers
                .iter()
                .chain(resolver.fallback.nameservers.iter())
                .chain(
                    resolver
                        .nameserver_policies
                        .iter()
                        .flat_map(|p| p.nameservers.iter()),
                )
            {
                let DnsAddress::Ip(ip) = server.address else {
                    return None;
                };
                if server.route != DnsRoute::Direct || server.options.interface.is_some() {
                    return None;
                }
                if let std::collections::hash_map::Entry::Vacant(slot) = servers.entry(ip) {
                    slot.insert(
                        dialer
                            .egress_lease(SocketAddr::new(ip, server.port))
                            .ok()??,
                    );
                }
            }
        }
        (!servers.is_empty()).then(|| servers.into_values().collect())
    }

    pub(super) async fn clear_cache_tree(&self) {
        let mut pending = vec![self];
        let mut seen = HashSet::new();
        while let Some(resolver) = pending.pop() {
            if !seen.insert(std::ptr::from_ref(resolver) as usize) {
                continue;
            }
            resolver.cache.lock().await.clear();
            #[cfg(any(
                feature = "invoke",
                all(
                    feature = "tun",
                    any(target_os = "linux", target_vendor = "apple", windows, test)
                )
            ))]
            resolver.retire_obsolete_paths().await;
            if let Some(hints) = &resolver.hints {
                hints
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clear();
            }
            pending.extend(
                [
                    resolver.bootstrap.as_deref(),
                    resolver.proxy_resolver.as_deref(),
                    resolver.direct_resolver.as_deref(),
                    resolver.ech_system_resolver.as_deref(),
                ]
                .into_iter()
                .flatten(),
            );
        }
    }

    /// Active streams hold their own references and can drain. Remove the
    /// pool's references, including initialization gates, for changed paths.
    #[cfg(any(
        feature = "invoke",
        all(
            feature = "tun",
            any(target_os = "linux", target_vendor = "apple", windows, test)
        )
    ))]
    async fn retire_obsolete_paths(&self) {
        let revision = self.sources.revision();
        let current = |key: &TcpPoolKey| key.path.current(revision);
        let pool = &self.tcp_pool;
        {
            let mut state = pool.state.lock().await;
            state.idle.retain(|entry| current(&entry.key));
            pool.record_idle_locked(&state);
        }
        pool.http2.retain(current);
        #[cfg(feature = "dns-quic")]
        {
            pool.quic.retain(current);
            pool.http_tcp_choices
                .lock()
                .unwrap()
                .retain(|(key, _)| current(key));
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        self.udp_pool.retire_changed().await;
    }

    /// Retires multiplexed transports before outbound shutdown begins.
    pub(crate) fn begin_shutdown(&self) {
        let mut pending = vec![self];
        let mut seen = HashSet::new();
        while let Some(resolver) = pending.pop() {
            if !seen.insert(std::ptr::from_ref(resolver) as usize) {
                continue;
            }
            if let Some(binding) = resolver.refresh.get() {
                binding.owner.close();
            }
            resolver.tcp_pool.http2.close();
            #[cfg(feature = "dns-quic")]
            resolver.tcp_pool.quic.close();
            #[cfg(feature = "dns-quic")]
            resolver.tcp_pool.http_tcp_choices.lock().unwrap().clear();
            resolver.tcp_pool.reaper_cancel.cancel();
            #[cfg(any(target_os = "linux", target_os = "android"))]
            resolver.udp_pool.close();
            pending.extend(
                [
                    resolver.bootstrap.as_deref(),
                    resolver.proxy_resolver.as_deref(),
                    resolver.direct_resolver.as_deref(),
                    resolver.ech_system_resolver.as_deref(),
                ]
                .into_iter()
                .flatten(),
            );
        }
    }

    pub(crate) async fn shutdown(&self) {
        self.begin_shutdown();
        let mut pending = vec![self];
        let mut seen = HashSet::new();
        while let Some(resolver) = pending.pop() {
            if !seen.insert(std::ptr::from_ref(resolver) as usize) {
                continue;
            }
            if let Some(binding) = resolver.refresh.get() {
                binding.owner.shutdown().await;
            }
            resolver.tcp_pool.http2.shutdown().await;
            #[cfg(any(target_os = "linux", target_os = "android"))]
            resolver.udp_pool.shutdown().await;
            #[cfg(feature = "dns-quic")]
            resolver.tcp_pool.quic.shutdown().await;
            let idle = {
                let mut state = resolver.tcp_pool.state.lock().await;
                let idle = std::mem::take(&mut state.idle);
                resolver.tcp_pool.record_idle_locked(&state);
                idle
            };
            drop(idle);
            if let Some(pools) = resolver.fake_pools.clone() {
                let _ = tokio::task::spawn_blocking(move || pools.sync_store()).await;
            }
            pending.extend(
                [
                    resolver.bootstrap.as_deref(),
                    resolver.proxy_resolver.as_deref(),
                    resolver.direct_resolver.as_deref(),
                    resolver.ech_system_resolver.as_deref(),
                ]
                .into_iter()
                .flatten(),
            );
        }
    }

    pub(crate) fn with_fake_ip_store(mut self, root: Option<&std::path::Path>) -> io::Result<Self> {
        if self.enabled
            && self.fake_config.enabled
            && let Some(root) = root
        {
            if self
                .fake_pools
                .as_ref()
                .map(|pools| pools.has_persistent_store())
                .transpose()?
                .unwrap_or(false)
            {
                return Ok(self);
            }
            self.fake_pools = Some(Arc::new(super::fake_ip::FakePools::open(
                &self.fake_config,
                self.ipv6,
                Some(&root.join("fake-ip.redb")),
            )?));
        }
        Ok(self)
    }

    pub(crate) fn recover_fake_ip(&self, address: IpAddr) -> io::Result<Option<String>> {
        self.fake_pools
            .as_ref()
            .map_or(Ok(None), |pool| pool.recover(address))
    }

    fn use_fake_ip(&self, host: &str) -> Result<bool, RuntimeDnsError> {
        if self.fake_pools.is_none() {
            return Ok(false);
        }
        let snapshot = self.geo_matcher.routing_snapshot();
        Ok(!self.fake_filter.skips(
            host,
            snapshot.as_deref().unwrap_or(self.geo_matcher.as_ref()),
            &crate::config::RuleDecision::default(),
        )?)
    }

    /// Creates a resolver whose upstream traffic uses one preselected
    /// dispatcher and no GeoData matcher. Production runtimes use
    /// [`Self::new_routed`].
    #[must_use]
    pub fn new(config: &DnsConfig, dispatcher: Arc<dyn Dispatcher>) -> Self {
        Self::new_with_geo_matcher(config, dispatcher, Arc::new(EmptyGeoMatcher))
    }

    /// A raw-IP node's private resolver uses its own data plane, while DNS
    /// server domains bootstrap through the Core's original proxy DNS role.
    #[cfg(any(feature = "outbound-wireguard", feature = "outbound-masque"))]
    pub(crate) fn new_for_node(
        config: &DnsConfig,
        dispatcher: Arc<dyn Dispatcher>,
        bootstrap: super::resolution::ResolutionContext,
        security: crate::security::SecurityContext,
    ) -> Self {
        let mut resolver = Self::assemble_leaf(
            config,
            DnsEgress::Single(dispatcher),
            Arc::new(EmptyGeoMatcher),
            config.cache_max_size,
            0,
            Arc::new(super::source::NetworkSources::default()),
            security,
        );
        resolver.node_bootstrap = Some(bootstrap);
        // No idle background reaper belongs to this private node resolver.
        // Foreground queries remain caller-owned. The raw-IP engine joins
        // bounded refresh work and transport drivers through DNS shutdown.
        let pool = Arc::get_mut(&mut resolver.tcp_pool).expect("fresh node DNS pool");
        pool.max_idle = 0;
        pool.max_idle_per_key = 0;
        pool.http2.disable_idle();
        #[cfg(feature = "dns-quic")]
        pool.quic.disable_idle();
        let stats = Arc::get_mut(&mut pool.stats).expect("fresh node DNS counters");
        stats.idle_limit = 0;
        stats.idle_per_key_limit = 0;
        resolver
    }

    /// MASQUE keeps special system/DHCP sources physical. Share only an
    /// already protected runtime source and register the private cache without
    /// retaining that runtime or a retired resource generation.
    #[cfg(feature = "outbound-masque")]
    pub(crate) fn new_for_masque_node(
        config: &DnsConfig,
        dispatcher: Arc<dyn Dispatcher>,
        bootstrap: super::resolution::ResolutionContext,
        security: crate::security::SecurityContext,
    ) -> Arc<Self> {
        let physical = config
            .nameservers
            .iter()
            .any(|nameserver| matches!(nameserver.address, DnsAddress::Source(_)))
            .then(|| bootstrap.runtime_dns())
            .flatten();
        let mut resolver = Self::new_for_node(config, dispatcher, bootstrap, security);
        if let Some(physical) = physical.filter(|resolver| resolver.source_dialer.is_some()) {
            resolver.sources = physical.sources.clone();
            resolver.source_dialer = physical.source_dialer.clone();
            resolver.source_exclusions = physical.source_exclusions.clone();
            resolver.share_cache_epoch(physical.cache_epoch.clone());
        }
        let resolver = Arc::new(resolver);
        resolver.enable_refresh(None);
        if resolver.source_dialer.is_some() {
            resolver.sources.register(&resolver);
        }
        resolver
    }

    /// Creates a single-egress resolver with an explicit GeoData matcher.
    /// This is useful to embedders that need nameserver-policy without the
    /// built-in DIRECT/proxy dispatcher registry.
    #[must_use]
    pub fn new_with_geo_matcher(
        config: &DnsConfig,
        dispatcher: Arc<dyn Dispatcher>,
        geo_matcher: Arc<dyn GeoMatcher>,
    ) -> Self {
        Self::assemble(
            config,
            DnsEgress::Single(dispatcher),
            geo_matcher,
            config.cache_max_size,
            MAX_REDIR_HOST_ENTRIES,
            crate::security::SecurityContext::new(),
        )
    }

    /// Creates the routed resolver. `proxy` and `direct` must both sit below
    /// the business router.
    #[must_use]
    pub fn new_routed(
        config: &DnsConfig,
        proxy: Arc<dyn Dispatcher>,
        direct: Arc<dyn Dispatcher>,
        rules: RuleSet,
        geo_matcher: Arc<dyn GeoMatcher>,
    ) -> Self {
        Self::new_routed_proxies(
            config,
            ProxyDispatchers::new(vec![proxy]).expect("single DNS proxy registry is valid"),
            direct,
            rules,
            geo_matcher,
        )
    }

    /// Creates the production routed resolver with the configured proxy graph.
    /// Every route already contains a checked `ProxyId`, so the DNS hot path
    /// performs only a checked registry lookup.
    #[must_use]
    pub fn new_routed_proxies(
        config: &DnsConfig,
        proxies: ProxyDispatchers,
        direct: Arc<dyn Dispatcher>,
        rules: RuleSet,
        geo_matcher: Arc<dyn GeoMatcher>,
    ) -> Self {
        Self::new_routed_proxies_with_cache_limits(
            config,
            proxies,
            direct,
            rules,
            geo_matcher,
            config.cache_max_size,
            MAX_REDIR_HOST_ENTRIES,
        )
    }

    /// Creates a routed resolver with explicit retained-cache limits.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_routed_proxies_with_cache_limits(
        config: &DnsConfig,
        proxies: ProxyDispatchers,
        direct: Arc<dyn Dispatcher>,
        rules: RuleSet,
        geo_matcher: Arc<dyn GeoMatcher>,
        address_cache_entries: usize,
        redir_host_entries: usize,
    ) -> Self {
        Self::new_routed_proxies_with_cache_limits_and_security(
            config,
            proxies,
            direct,
            rules,
            geo_matcher,
            address_cache_entries,
            redir_host_entries,
            crate::security::SecurityContext::new(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_routed_proxies_with_cache_limits_and_security(
        config: &DnsConfig,
        proxies: ProxyDispatchers,
        direct: Arc<dyn Dispatcher>,
        rules: RuleSet,
        geo_matcher: Arc<dyn GeoMatcher>,
        address_cache_entries: usize,
        redir_host_entries: usize,
        security: crate::security::SecurityContext,
    ) -> Self {
        debug_assert!(address_cache_entries != 0);
        Self::assemble(
            config,
            DnsEgress::Routed {
                proxies,
                direct,
                rules: Arc::new(rules),
            },
            geo_matcher,
            address_cache_entries,
            redir_host_entries,
            security,
        )
    }

    fn assemble(
        config: &DnsConfig,
        egress: DnsEgress,
        geo: Arc<dyn GeoMatcher>,
        cache: usize,
        hints: usize,
        security: crate::security::SecurityContext,
    ) -> Self {
        let sources = Arc::new(super::source::NetworkSources::default());
        let mut bootstrap_config = config.clone();
        bootstrap_config.enable = true;
        bootstrap_config.fallback = crate::config::DnsFallbackConfig::default();
        bootstrap_config.nameservers = config.default_nameservers.clone();
        bootstrap_config.nameserver_policies.clear();
        let bootstrap = Arc::new(Self::assemble_leaf(
            &bootstrap_config,
            egress.clone(),
            geo.clone(),
            cache,
            0,
            sources.clone(),
            security.clone(),
        ));
        let mut root = Self::assemble_leaf(
            config,
            egress.clone(),
            geo.clone(),
            cache,
            hints,
            sources.clone(),
            security.clone(),
        );
        root.bootstrap = Some(bootstrap.clone());
        if config.enable && config.fake_ip.enabled {
            root.fake_pools = Some(Arc::new(
                super::fake_ip::FakePools::open(&config.fake_ip, config.ipv6, None)
                    .expect("validated fake-IP ranges"),
            ));
        }
        let role = |nameservers: &[DnsNameserver], policies: &[DnsNameserverPolicy]| {
            let mut role_config = config.clone();
            role_config.nameservers = nameservers.to_vec();
            role_config.fallback = crate::config::DnsFallbackConfig::default();
            role_config.nameserver_policies = policies.to_vec();
            let mut resolver = Self::assemble_leaf(
                &role_config,
                egress.clone(),
                geo.clone(),
                cache,
                0,
                sources.clone(),
                security.clone(),
            );
            resolver.bootstrap = Some(bootstrap.clone());
            Arc::new(resolver)
        };
        // A disabled address resolver still needs actual HTTPS records for
        // dynamic ECH. Use physical system metadata, never the default public
        // nameservers of an otherwise disabled DNS configuration.
        if !config.enable {
            let mut system = Self::assemble_leaf(
                &system_ech_config(),
                egress.clone(),
                Arc::new(EmptyGeoMatcher),
                64,
                0,
                sources.clone(),
                security.clone(),
            );
            system.bootstrap = Some(bootstrap.clone());
            let pool = Arc::get_mut(&mut system.tcp_pool).expect("fresh system ECH pool");
            pool.max_idle = 0;
            pool.max_idle_per_key = 0;
            pool.http2.disable_idle();
            #[cfg(feature = "dns-quic")]
            pool.quic.disable_idle();
            let stats = Arc::get_mut(&mut pool.stats).expect("fresh system ECH counters");
            stats.idle_limit = 0;
            stats.idle_per_key_limit = 0;
            root.ech_system_resolver = Some(Arc::new(system));
        }
        if !config.proxy_nameservers.is_empty() {
            root.proxy_resolver = Some(role(&config.proxy_nameservers, &config.proxy_policies));
        }
        if !config.direct_nameservers.is_empty() {
            root.direct_resolver = Some(role(
                &config.direct_nameservers,
                if config.direct_follow_policy {
                    &config.nameserver_policies
                } else {
                    &[]
                },
            ));
        }
        root
    }

    fn assemble_leaf(
        config: &DnsConfig,
        egress: DnsEgress,
        geo_matcher: Arc<dyn GeoMatcher>,
        address_cache_entries: usize,
        redir_host_entries: usize,
        sources: Arc<super::source::NetworkSources>,
        security: crate::security::SecurityContext,
    ) -> Self {
        let resource_stats = RuntimeResourceStats::new("runtime_dns");
        Self {
            enabled: config.enable,
            ipv6: config.ipv6,
            prefer_h3: config.prefer_h3,
            ipv6_timeout: config.ipv6_timeout,
            hosts: super::hosts::Hosts::new(
                &config.hosts,
                config.use_hosts,
                config.use_system_hosts,
            ),
            fallback: config.fallback.clone(),
            fallback_filter: super::fallback::Filter::new(&config.fallback),
            fake_config: config.fake_ip.clone(),
            fake_filter: super::fake_ip::Filter::new(&config.fake_ip),
            fake_pools: None,
            bootstrap: None,
            node_bootstrap: None,
            proxy_resolver: None,
            direct_resolver: None,
            ech_system_resolver: None,
            nameservers: config.nameservers.clone().into_boxed_slice(),
            nameserver_policies: config.nameserver_policies.clone().into_boxed_slice(),
            policy_index: NameserverPolicies::new(&config.nameserver_policies),
            geo_matcher,
            egress,
            cache: Mutex::new(DnsCache::with_algorithm(
                address_cache_entries,
                config.cache_algorithm,
            )),
            cache_epoch: sources.epoch(),
            sources,
            source_dialer: None,
            source_exclusions: super::source::SourceExclusions::default(),
            hints: (redir_host_entries != 0
                && !(config.fake_ip.enabled && config.fake_ip.disable_mapping))
                .then(|| {
                    Arc::new(StdMutex::new(RedirHostHints::with_max_entries(
                        redir_host_entries,
                    )))
                }),
            hints_writable: AtomicBool::new(true),
            singleflight: SingleflightRegistry::new(resource_stats.clone()),
            tcp_pool: TcpConnectionPool::new(security),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            udp_pool: udp::Pool::default(),
            next_id: AtomicU16::new(1),
            resource_stats,
            refresh: OnceLock::new(),
        }
    }

    fn policy_for(
        &self,
        query: &ClassifiedDnsQuery,
    ) -> Result<Option<&[DnsNameserver]>, RuntimeDnsError> {
        let snapshot = self.geo_matcher.routing_snapshot();
        let geo = snapshot.as_deref().unwrap_or(self.geo_matcher.as_ref());
        Ok(self
            .policy_index
            .select(
                &query.question.name,
                &self.nameserver_policies,
                geo,
                &crate::config::RuleDecision::default(),
            )?
            .map(|index| self.nameserver_policies[index].nameservers.as_ref()))
    }

    fn fallback_domain(&self, host: &str) -> Result<bool, RuntimeDnsError> {
        let snapshot = self.geo_matcher.routing_snapshot();
        Ok(self.fallback_filter.domain(
            host,
            snapshot.as_deref().unwrap_or(self.geo_matcher.as_ref()),
            &crate::config::RuleDecision::default(),
        )?)
    }

    fn accepts_primary(
        &self,
        result: &Result<(Vec<u8>, DnsMessage, bool), RuntimeDnsError>,
    ) -> bool {
        // Rule evaluation failures are terminal; selecting a fallback would hide them.
        if matches!(result, Err(RuntimeDnsError::RuleEvaluation(_))) {
            return true;
        }
        let Ok((_, response, _)) = result else {
            return false;
        };
        let Ok(answers) = matching_answer_set(response) else {
            return false;
        };
        let snapshot = self.geo_matcher.routing_snapshot();
        let geo = snapshot.as_deref().unwrap_or(self.geo_matcher.as_ref());
        !answers.addresses.is_empty()
            && answers
                .addresses
                .iter()
                .all(|ip| !self.fallback_filter.address(*ip, geo))
    }

    fn egress_for(
        &self,
        nameserver: &ResolvedNameserver,
        network: Network,
        reuse: impl Fn(DnsEgressKey) -> bool,
    ) -> Result<(DnsEgressKey, Arc<dyn Dispatcher>), AttemptError> {
        use crate::routing::proxy_group::InspectedRuleTarget;
        if let Some(physical) = &nameserver.physical {
            return Ok((DnsEgressKey::Direct, physical.clone()));
        }
        match nameserver.route {
            DnsRoute::Reject => return Ok((DnsEgressKey::Reject, self.rejection(false))),
            DnsRoute::RejectDrop => return Ok((DnsEgressKey::RejectDrop, self.rejection(true))),
            _ => {}
        }
        let DnsEgress::Routed {
            proxies,
            direct,
            rules,
        } = &self.egress
        else {
            let DnsEgress::Single(dispatcher) = &self.egress else {
                unreachable!()
            };
            return Ok((DnsEgressKey::Single, dispatcher.clone()));
        };
        let destination = match &nameserver.address {
            DnsAddress::Ip(_) => Destination::Ip(nameserver.endpoint()),
            DnsAddress::Domain(host) => {
                Destination::domain(host, nameserver.port).map_err(AttemptError::Io)?
            }
            DnsAddress::Source(_) => {
                return Err(AttemptError::Io(super::source::unavailable()));
            }
        };
        let inspect = |id| {
            proxies.inspect_rule_target(
                id,
                network == Network::Udp,
                !reuse(DnsEgressKey::Route(id)),
                Some(internal_source(nameserver.endpoint.ip())),
                Some(&destination),
                None,
            )
        };
        match nameserver.route {
            DnsRoute::Reject | DnsRoute::RejectDrop => {
                unreachable!("handled before egress selection")
            }
            DnsRoute::Direct => Ok((DnsEgressKey::Direct, direct.clone())),
            DnsRoute::Route(id) => match inspect(id).map_err(AttemptError::Dispatch)? {
                InspectedRuleTarget::Egress(leaf) => Ok((DnsEgressKey::Route(id), leaf.dispatcher)),
                InspectedRuleTarget::Control(_)
                | InspectedRuleTarget::Rematch(_)
                | InspectedRuleTarget::Unavailable => {
                    Err(AttemptError::Dispatch(DispatchError::NotAllowed))
                }
            },
            DnsRoute::Rules => {
                let mut context = RoutingContext::new(network, &destination)
                    .map_err(|_| AttemptError::Dispatch(DispatchError::HostUnreachable))?;
                context.pin_ip(nameserver.endpoint.ip());
                context.set_source(internal_source(nameserver.endpoint.ip()));
                let snapshot = self.geo_matcher.routing_snapshot();
                let geo = snapshot.as_deref().unwrap_or(self.geo_matcher.as_ref());
                let mut selected = None;
                let mut error = None;
                let evaluation =
                    rules.evaluate_program(&mut context, geo, None, None, |action, _| {
                        let RuleAction::Route(id) = action else {
                            return RuleTargetEffect::Accept;
                        };
                        match inspect(id) {
                            Ok(InspectedRuleTarget::Rematch(_)) if !rules.filters_udp() => {
                                error = Some(DispatchError::NotAllowed);
                                RuleTargetEffect::Accept
                            }
                            Ok(InspectedRuleTarget::Rematch(target)) => {
                                RuleTargetEffect::Rematch(target)
                            }
                            Ok(InspectedRuleTarget::Control(_)) if !rules.filters_udp() => {
                                error = Some(DispatchError::NotAllowed);
                                RuleTargetEffect::Accept
                            }
                            Ok(InspectedRuleTarget::Control(control)) => {
                                RuleTargetEffect::Control(control)
                            }
                            Ok(InspectedRuleTarget::Egress(leaf)) => {
                                selected = Some((DnsEgressKey::Route(id), leaf.dispatcher));
                                RuleTargetEffect::Accept
                            }
                            Ok(InspectedRuleTarget::Unavailable) if rules.filters_udp() => {
                                RuleTargetEffect::Skip
                            }
                            Ok(InspectedRuleTarget::Unavailable) => {
                                error = Some(DispatchError::NotAllowed);
                                RuleTargetEffect::Accept
                            }
                            Err(failure) => {
                                error = Some(failure);
                                RuleTargetEffect::Accept
                            }
                        }
                    });
                if let Some(error) = error {
                    return Err(AttemptError::Dispatch(error));
                }
                match evaluation {
                    ProgramEvaluation::Failed(failure) => {
                        Err(AttemptError::RuleEvaluation(failure))
                    }
                    ProgramEvaluation::Matched(rule_match) => match rule_match.action {
                        RuleAction::Route(_) => {
                            Ok(selected.expect("accepted DNS route owns a leaf"))
                        }
                        RuleAction::Direct => Ok((DnsEgressKey::Direct, direct.clone())),
                        RuleAction::Reject => {
                            Err(AttemptError::Dispatch(DispatchError::NotAllowed))
                        }
                        RuleAction::RejectDrop => {
                            Ok((DnsEgressKey::RejectDrop, self.rejection(true)))
                        }
                    },
                    ProgramEvaluation::NeedsIpResolution(_)
                    | ProgramEvaluation::NeedsProcessLookup(_) => {
                        Err(AttemptError::Dispatch(DispatchError::HostUnreachable))
                    }
                }
            }
        }
    }

    fn rejection(&self, drop: bool) -> Arc<dyn Dispatcher> {
        let reject = if drop {
            crate::outbound::RejectOutbound::with_drop_cancellation(
                self.tcp_pool.reaper_cancel.child_token(),
            )
        } else {
            crate::outbound::RejectOutbound::default()
        };
        Arc::new(crate::outbound::ConnectorDispatcher::new(Arc::new(reject)))
    }

    /// Resolves A and AAAA concurrently, retaining IPv4 first and waiting at
    /// most `dns.ipv6-timeout` for IPv6 after A completes. Dropping this future
    /// cancels both lookups; no detached query outlives its caller.
    pub async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, RuntimeDnsError> {
        let decision = crate::config::RuleDecision::default();
        decision.check()?;
        let result = decision.scope(self.resolve_inner(host)).await;
        decision.check()?;
        result
    }

    async fn resolve_inner(&self, host: &str) -> Result<Vec<IpAddr>, RuntimeDnsError> {
        super::trace::record("resolve");
        let host = canonicalize_name(host).map_err(RuntimeDnsError::InvalidQuery)?;
        let host =
            match self
                .hosts
                .lookup(&host)
                .map_err(|_| RuntimeDnsError::UpstreamsExhausted {
                    last_error: "hosts alias cycle".into(),
                })? {
                HostValue::Addresses(mut addresses) => {
                    addresses.retain(|ip| self.ipv6 || ip.is_ipv4());
                    return Ok(addresses);
                }
                HostValue::Alias(host) => host,
                HostValue::Lan => {
                    return Err(RuntimeDnsError::UpstreamsExhausted {
                        last_error: "hosts snapshot unavailable".into(),
                    });
                }
            };
        if !self.enabled {
            use crate::dialer::Resolver;
            let endpoint = tokio::time::timeout(
                QUERY_TIMEOUT,
                crate::dialer::SystemResolver.resolve(&host, 53),
            )
            .await
            .map_err(|_| RuntimeDnsError::UpstreamsExhausted {
                last_error: "system resolver timed out".into(),
            })?
            .map_err(|_| RuntimeDnsError::UpstreamsExhausted {
                last_error: "system resolver failed".into(),
            })?;
            return Ok(endpoint
                .addresses
                .into_iter()
                .map(|address| address.ip())
                .filter(|ip| self.ipv6 || ip.is_ipv4())
                .collect());
        }
        let deadline = super::resolution::inherited_deadline(TokioInstant::now() + QUERY_TIMEOUT);
        let ipv4 = self.resolve_type(&host, QueryType::A, deadline);
        if !self.ipv6 {
            return match ipv4.await? {
                LookupResult::Positive(addresses) => Ok(addresses),
                LookupResult::NoData | LookupResult::NxDomain => Ok(Vec::new()),
            };
        }
        let ipv6 = self.resolve_type(&host, QueryType::Aaaa, deadline);
        tokio::pin!(ipv4, ipv6);
        let mut ipv6_result = None;
        let ipv4_result = tokio::select! {
            biased;
            result = &mut ipv4 => result,
            result = &mut ipv6 => {
                ipv6_result = Some(result);
                ipv4.await
            }
        };
        if ipv6_result.is_none() {
            let wait_until = TokioInstant::now()
                .checked_add(self.ipv6_timeout)
                .unwrap_or(deadline)
                .min(deadline);
            ipv6_result = timeout_at(wait_until, &mut ipv6).await.ok();
        }
        if let Err(RuntimeDnsError::RuleEvaluation(failure)) = &ipv4_result {
            return Err(RuntimeDnsError::RuleEvaluation(*failure));
        }
        if let Some(Err(RuntimeDnsError::RuleEvaluation(failure))) = &ipv6_result {
            return Err(RuntimeDnsError::RuleEvaluation(*failure));
        }
        let mut addresses = match ipv4_result {
            Ok(LookupResult::Positive(addresses)) => addresses,
            Ok(LookupResult::NoData | LookupResult::NxDomain) => Vec::new(),
            Err(error) => {
                return match ipv6_result {
                    Some(Ok(LookupResult::Positive(addresses))) => Ok(addresses),
                    _ => Err(error),
                };
            }
        };
        match ipv6_result {
            Some(Ok(LookupResult::Positive(mut values))) => addresses.append(&mut values),
            Some(Err(error)) if addresses.is_empty() => return Err(error),
            _ => {}
        }
        Ok(addresses)
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub async fn resolve_proxy(&self, host: &str) -> Result<Vec<IpAddr>, RuntimeDnsError> {
        super::trace::record("proxy-role");
        self.proxy_resolver
            .as_deref()
            .unwrap_or(self)
            .resolve(host)
            .await
    }
    pub async fn resolve_direct(&self, host: &str) -> Result<Vec<IpAddr>, RuntimeDnsError> {
        super::trace::record("direct-role");
        self.direct_resolver
            .as_deref()
            .unwrap_or(self)
            .resolve(host)
            .await
    }
    async fn resolve_nameserver(
        &self,
        nameserver: &DnsNameserver,
    ) -> Result<ResolvedNameserver, AttemptError> {
        let physical = if let Some(interface) = &nameserver.options.interface {
            if matches!(self.egress, DnsEgress::Single(_)) {
                return Err(AttemptError::Io(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "private DNS cannot select a physical interface",
                )));
            }
            let dialer = self
                .source_dialer
                .as_ref()
                .ok_or_else(|| {
                    AttemptError::Io(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "DNS interface binding is unavailable",
                    ))
                })?
                .clone()
                .with_egress(&crate::config::EgressOptions {
                    interface: Some(interface.clone()),
                    routing_mark: 0,
                });
            dialer.validate_egress().map_err(AttemptError::Io)?;
            Some(dialer)
        } else {
            None
        };
        let address = match &nameserver.address {
            DnsAddress::Ip(ip) => *ip,
            DnsAddress::Source(_) => return Err(AttemptError::Io(super::source::unavailable())),
            DnsAddress::Domain(host) => {
                super::trace::record("bootstrap");
                if let Some(context) = &self.node_bootstrap {
                    let destination = Destination::domain(host.clone(), nameserver.port)?;
                    context
                        .resolve_proxy(
                            &destination,
                            super::resolution::inherited_deadline(
                                TokioInstant::now() + QUERY_TIMEOUT,
                            ),
                        )
                        .await?
                        .addresses
                        .into_iter()
                        .next()
                        .ok_or_else(|| io::Error::other("DNS bootstrap returned no address"))?
                        .ip()
                } else {
                    let resolver = self
                        .bootstrap
                        .as_ref()
                        .ok_or_else(|| io::Error::other("DNS bootstrap is unavailable"))?;
                    Box::pin(resolver.resolve(host))
                        .await
                        .map_err(|_| io::Error::other("DNS bootstrap failed"))?
                        .into_iter()
                        .next()
                        .ok_or_else(|| io::Error::other("DNS bootstrap returned no address"))?
                }
            }
        };
        self.resolved_server(
            nameserver.clone(),
            SocketAddr::new(address, nameserver.port),
            physical,
            0,
            None,
        )
    }

    fn resolved_server(
        &self,
        config: DnsNameserver,
        endpoint: SocketAddr,
        physical: Option<crate::dialer::Dialer>,
        source_generation: u64,
        source_binding: Option<super::source::DnsBinding>,
    ) -> Result<ResolvedNameserver, AttemptError> {
        #[cfg(any(
            feature = "invoke",
            all(
                feature = "tun",
                any(target_os = "linux", target_vendor = "apple", windows, test)
            )
        ))]
        let path = if config.route == DnsRoute::Direct
            && endpoint.ip().to_canonical().is_loopback()
            && source_binding.is_none()
        {
            DnsPath::Stable
        } else if let Some(dialer) = physical.as_ref().or_else(|| {
            self.source_dialer.as_ref().filter(|_| {
                config.route == DnsRoute::Direct && matches!(self.egress, DnsEgress::Routed { .. })
            })
        }) {
            dialer
                .egress_lease(endpoint)?
                .map(DnsPath::Direct)
                .or_else(|| self.sources.revision().map(DnsPath::Dispatched))
                .unwrap_or(DnsPath::Stable)
        } else {
            self.sources
                .revision()
                .map_or(DnsPath::Stable, DnsPath::Dispatched)
        };
        Ok(ResolvedNameserver {
            config,
            endpoint,
            physical: physical.map(|dialer| {
                Arc::new(crate::outbound::DirectOutbound::new(dialer)) as Arc<dyn Dispatcher>
            }),
            source_generation,
            source_binding,
            #[cfg(any(
                feature = "invoke",
                all(
                    feature = "tun",
                    any(target_os = "linux", target_vendor = "apple", windows, test)
                )
            ))]
            path,
        })
    }

    /// Exchanges one structurally valid single-question IN query. A/AAAA keep
    /// the typed address cache and redir-host behavior; every other qtype uses
    /// the bounded opaque wire cache and never creates a routing hint.
    pub async fn exchange(&self, query: &[u8]) -> Result<Vec<u8>, RuntimeDnsError> {
        self.exchange_retained(query)
            .await
            .map(DnsWireResponse::into_wire)
    }

    /// Node-role HTTPS query, bypassing fake-IP/hosts address middleware. The
    /// caller owns cancellation and the original absolute setup deadline.
    pub(crate) async fn query_proxy_ech(
        &self,
        name: &str,
        deadline: TokioInstant,
    ) -> io::Result<Vec<u8>> {
        let resolver = if self.enabled {
            self.proxy_resolver.as_deref().unwrap_or(self)
        } else {
            self.ech_system_resolver.as_deref().unwrap_or(self)
        };
        let query = super::build_wire_query(resolver.next_upstream_id(), name, 65)
            .map_err(|_| io::Error::other("invalid ECH DNS query"))?;
        let classified =
            classify_query(&query).map_err(|_| io::Error::other("invalid ECH DNS query"))?;
        let permit = resolver.begin_query();
        let deadline = deadline.min(permit.deadline);
        permit.decision.set_deadline(deadline.into_std());
        let exchange: std::pin::Pin<
            Box<dyn Future<Output = Result<Vec<u8>, RuntimeDnsError>> + Send + '_>,
        > = Box::pin(permit.decision.scope(async {
            permit.decision.check()?;
            resolver
                .exchange_opaque(&query, &classified, deadline, FailureMode::BoundedError)
                .await
        }));
        let response = timeout_at(deadline, exchange)
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
            .map_err(|_| io::Error::other("ECH DNS query failed"))?;
        super::https_ech_config(&query, &response)
            .map_err(|_| io::Error::other("invalid ECH DNS response"))
    }

    #[cfg(any(feature = "invoke", test))]
    pub(crate) fn measurement_ech(
        dialer: crate::dialer::Dialer,
        security: crate::security::SecurityContext,
    ) -> Self {
        let mut dns = Self::assemble_leaf(
            &system_ech_config(),
            DnsEgress::Single(Arc::new(crate::outbound::DirectOutbound::new(
                dialer.clone(),
            ))),
            Arc::new(EmptyGeoMatcher),
            64,
            0,
            dialer.dns_sources(),
            security,
        );
        let pool = Arc::get_mut(&mut dns.tcp_pool).expect("fresh measurement ECH pool");
        pool.max_idle = 0;
        pool.max_idle_per_key = 0;
        pool.http2.disable_idle();
        #[cfg(feature = "dns-quic")]
        pool.quic.disable_idle();
        let stats = Arc::get_mut(&mut pool.stats).expect("fresh measurement ECH counters");
        stats.idle_limit = 0;
        stats.idle_per_key_limit = 0;
        dns.with_network_sources(dialer, Default::default())
    }

    /// Controller queries inspect the upstream resolver, as in Mihomo, without
    /// the DNS listener's hosts, fake-IP or IPv6 response middleware.
    pub(crate) async fn query_upstream(&self, query: &[u8]) -> Result<Vec<u8>, RuntimeDnsError> {
        if !self.enabled {
            return Err(RuntimeDnsError::Disabled);
        }
        let classified = classify_query(query).map_err(RuntimeDnsError::InvalidQuery)?;
        let permit = self.begin_query();
        // Keep the nested resolver future type bounded at the Controller boundary.
        let exchange: std::pin::Pin<
            Box<dyn Future<Output = Result<Vec<u8>, RuntimeDnsError>> + Send + '_>,
        > = Box::pin(permit.decision.scope(async {
            permit.decision.check()?;
            match classified.kind {
                DnsQueryKind::Address(_) => {
                    let parsed = parse_query(query).map_err(RuntimeDnsError::InvalidQuery)?;
                    self.exchange_address_upstream(
                        query,
                        &classified,
                        &parsed,
                        permit.deadline,
                        FailureMode::BoundedError,
                    )
                    .await
                }
                DnsQueryKind::Opaque => {
                    self.exchange_opaque(
                        query,
                        &classified,
                        permit.deadline,
                        FailureMode::BoundedError,
                    )
                    .await
                }
            }
        }));
        timeout_at(permit.deadline, exchange).await.map_err(|_| {
            RuntimeDnsError::UpstreamsExhausted {
                last_error: "runtime DNS total query deadline expired".into(),
            }
        })?
    }

    /// Keeps an observed query attached to the returned wire response. TUN TCP
    /// uses this until the framed response write completes.
    pub(crate) async fn exchange_retained(
        &self,
        query: &[u8],
    ) -> Result<DnsWireResponse, RuntimeDnsError> {
        if !self.enabled {
            return Err(RuntimeDnsError::Disabled);
        }
        let classified = classify_query(query).map_err(RuntimeDnsError::InvalidQuery)?;
        let permit = self.begin_query();
        let wire = self
            .exchange_classified_admitted(query, &classified, &permit, FailureMode::WireServfail)
            .await?;
        Ok(DnsWireResponse::tracked(wire, permit))
    }

    /// Begins observing a query before the caller creates its task. This is the
    /// entry point used by the TUN DNS fast path.
    pub(crate) fn begin_query(&self) -> DnsQueryPermit {
        let deadline = TokioInstant::now() + QUERY_TIMEOUT;
        let decision = crate::config::RuleDecision::default();
        decision.set_deadline(deadline.into_std());
        DnsQueryPermit {
            _activity: self.resource_stats.begin(ResourceActivity::DnsRequest),
            deadline,
            decision,
        }
    }

    fn next_upstream_id(&self) -> u16 {
        loop {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }

    /// Exchanges a query whose lifetime is already being observed. The caller
    /// retains the permit through TUN response delivery to avoid double
    /// counting.
    pub(crate) async fn exchange_admitted(
        &self,
        query: &[u8],
        classified: &ClassifiedDnsQuery,
        permit: &DnsQueryPermit,
    ) -> Result<Vec<u8>, RuntimeDnsError> {
        if !self.enabled {
            return Err(RuntimeDnsError::Disabled);
        }
        self.exchange_classified_admitted(query, classified, permit, FailureMode::WireServfail)
            .await
    }

    async fn exchange_classified_admitted(
        &self,
        query: &[u8],
        classified: &ClassifiedDnsQuery,
        permit: &DnsQueryPermit,
        failure_mode: FailureMode,
    ) -> Result<Vec<u8>, RuntimeDnsError> {
        let deadline = permit.deadline;
        // Transport variants make this future large. Keep it out of nested
        // decision/deadline and node-resolution stack frames without spawning
        // a task or changing caller-owned cancellation.
        let exchange = Box::pin(async {
            permit.decision.check()?;
            match classified.kind {
                DnsQueryKind::Address(_) => {
                    self.exchange_address(query, classified, deadline, failure_mode)
                        .await
                }
                DnsQueryKind::Opaque => {
                    if matches!(failure_mode, FailureMode::WireServfail)
                        && matches!(classified.question.query_type, 64 | 65)
                        && self.use_fake_ip(&classified.question.name)?
                    {
                        return super::synthesize_empty_response(classified, 0)
                            .map_err(RuntimeDnsError::InvalidResponse);
                    }
                    self.exchange_opaque(query, classified, deadline, failure_mode)
                        .await
                }
            }
        });
        match timeout_at(deadline, permit.decision.scope(exchange)).await {
            Ok(Err(RuntimeDnsError::RuleEvaluation(_)))
                if matches!(failure_mode, FailureMode::WireServfail) =>
            {
                Ok(synthesize_servfail_response(classified))
            }
            Ok(result) => result,
            Err(_) => {
                tracing::warn!(
                    qname = %classified.question.name,
                    qtype = classified.question.query_type,
                    timeout_ms = QUERY_TIMEOUT.as_millis() as u64,
                    event = "runtime_dns_total_deadline",
                    "runtime DNS total query deadline expired"
                );
                match failure_mode {
                    FailureMode::WireServfail => Ok(synthesize_servfail_response(classified)),
                    FailureMode::BoundedError => Err(RuntimeDnsError::UpstreamsExhausted {
                        last_error: "runtime DNS total query deadline expired".into(),
                    }),
                }
            }
        }
    }

    fn synthetic_answer(&self, query: &DnsMessage, host: &str) -> Result<Vec<u8>, RuntimeDnsError> {
        super::trace::record("fake-ip");
        match self
            .fake_pools
            .as_ref()
            .expect("enabled fake-IP pool")
            .lookup(host, query.question.query_type == QueryType::Aaaa)
        {
            Ok(address) => {
                let mut wire = synthesize_response(
                    query,
                    &CacheValue::Positive(address.into_iter().collect()),
                    self.fake_config.ttl,
                )?;
                wire[2] |= 0x04;
                Ok(wire)
            }
            Err(_) => synthesize_response(query, &CacheValue::Negative { rcode: 2 }, 0),
        }
    }

    async fn exchange_address(
        &self,
        query: &[u8],
        classified: &ClassifiedDnsQuery,
        deadline: TokioInstant,
        failure_mode: FailureMode,
    ) -> Result<Vec<u8>, RuntimeDnsError> {
        let parsed_query = parse_query(query).map_err(RuntimeDnsError::InvalidQuery)?;

        if parsed_query.question.query_type == QueryType::Aaaa && !self.ipv6 {
            return synthesize_response(&parsed_query, &CacheValue::Negative { rcode: 0 }, 0);
        }

        let addresses = match self
            .hosts
            .lookup(&parsed_query.question.name)
            .map_err(|_| RuntimeDnsError::UpstreamsExhausted {
                last_error: "hosts alias cycle".into(),
            })? {
            HostValue::Addresses(addresses) => Some(addresses),
            HostValue::Alias(alias) if alias != parsed_query.question.name => {
                if matches!(failure_mode, FailureMode::WireServfail) && self.use_fake_ip(&alias)? {
                    return self.synthetic_answer(&parsed_query, &alias);
                }
                Some(Box::pin(self.resolve(&alias)).await?)
            }
            _ => None,
        };
        if let Some(addresses) = addresses {
            super::trace::record("hosts");
            let addresses: Vec<_> = addresses
                .into_iter()
                .filter(|ip| match parsed_query.question.query_type {
                    QueryType::A => ip.is_ipv4(),
                    QueryType::Aaaa => ip.is_ipv6(),
                })
                .collect();
            return synthesize_response(&parsed_query, &CacheValue::Positive(addresses), 600);
        }

        if matches!(failure_mode, FailureMode::WireServfail)
            && self.use_fake_ip(&parsed_query.question.name)?
        {
            let _epoch = self.cache_epoch.read().await;
            return self.synthetic_answer(&parsed_query, &parsed_query.question.name);
        }

        self.exchange_address_upstream(query, classified, &parsed_query, deadline, failure_mode)
            .await
    }

    async fn exchange_address_upstream(
        &self,
        query: &[u8],
        classified: &ClassifiedDnsQuery,
        parsed_query: &DnsMessage,
        deadline: TokioInstant,
        failure_mode: FailureMode,
    ) -> Result<Vec<u8>, RuntimeDnsError> {
        loop {
            let (role, epoch) = {
                let epoch = self.read_epoch().await;
                // Keep the cache lock through registry selection. A completing
                // leader populates this cache before removing its registry
                // entry, so a caller cannot observe a miss and then create a
                // duplicate flight after that leader has disappeared.
                let mut cache = self.cache.lock().await;
                let allow_stale = self
                    .refresh
                    .get()
                    .is_some_and(|binding| !binding.owner.is_closed());
                let cached = if classified.needs_wire_cache {
                    cache
                        .lookup_wire(classified, Instant::now(), allow_stale)
                        .map(Ok)
                } else {
                    cache
                        .lookup_with_ttl(
                            &parsed_query.question.name,
                            parsed_query.question.query_type,
                            Instant::now(),
                            allow_stale,
                        )
                        .map(|(value, ttl)| synthesize_response(parsed_query, &value, ttl))
                };
                match cached {
                    super::CacheLookup::Fresh(wire) => {
                        super::trace::record("cache");
                        self.resource_stats.dns_cache_hit();
                        return wire;
                    }
                    super::CacheLookup::Stale(wire) => {
                        let wire = wire?;
                        let response =
                            parse_response(&wire).map_err(RuntimeDnsError::InvalidResponse)?;
                        self.stale_hints(&response)?;
                        self.refresh_stale(query, classified, *epoch, &mut cache);
                        super::trace::record("stale-cache");
                        self.resource_stats.dns_cache_hit();
                        return Ok(wire);
                    }
                    super::CacheLookup::Miss => {}
                }
                if self.nameservers.is_empty() {
                    return finish_shared_result(
                        Err(RuntimeDnsError::NoNameserver),
                        classified,
                        failure_mode,
                    );
                }
                (
                    self.singleflight
                        .join(SingleflightKey::new(classified, *epoch)),
                    *epoch,
                )
            };
            match role {
                FlightRole::Leader(leader) => {
                    let result = self
                        .exchange_address_leader(query, classified, deadline, epoch)
                        .await
                        .map(Arc::<[u8]>::from);
                    leader.complete(result.clone());
                    return finish_shared_result(result, classified, failure_mode);
                }
                FlightRole::Follower(updates) => {
                    super::trace::record("shared-query");
                    let Some(result) = wait_for_flight(updates).await else {
                        continue;
                    };
                    return finish_shared_result(result, classified, failure_mode);
                }
            }
        }
    }

    async fn exchange_address_leader(
        &self,
        query: &[u8],
        classified: &ClassifiedDnsQuery,
        deadline: TokioInstant,
        epoch: u64,
    ) -> Result<Vec<u8>, RuntimeDnsError> {
        let upstream_query = rewrite_query_id(query, self.next_upstream_id());
        let upstream_parsed_query =
            parse_query(&upstream_query).map_err(RuntimeDnsError::InvalidQuery)?;
        let (mut response, parsed_response, cacheable) =
            if let Some(policy) = self.policy_for(classified)? {
                super::trace::record("nameserver-policy");
                self.exchange_upstreams(policy, &upstream_query, &upstream_parsed_query, deadline)
                    .await?
            } else if self.fallback.nameservers.is_empty() {
                super::trace::record("nameserver");
                self.exchange_upstreams(
                    &self.nameservers,
                    &upstream_query,
                    &upstream_parsed_query,
                    deadline,
                )
                .await?
            } else if self.fallback_domain(&classified.question.name)? {
                super::trace::record("fallback-domain");
                self.exchange_upstreams(
                    &self.fallback.nameservers,
                    &upstream_query,
                    &upstream_parsed_query,
                    deadline,
                )
                .await?
            } else {
                // Reserve the two racing queries only when fallback is used.
                // Keeping this state inline inflates every ordinary DNS flight.
                Box::pin(super::fallback::choose(
                    self.exchange_upstreams(
                        &self.nameservers,
                        &upstream_query,
                        &upstream_parsed_query,
                        deadline,
                    ),
                    self.exchange_upstreams(
                        &self.fallback.nameservers,
                        &upstream_query,
                        &upstream_parsed_query,
                        deadline,
                    ),
                    self.fallback.lazy,
                    |answer| self.accepts_primary(answer),
                ))
                .await?
            };
        if cacheable {
            self.cache_response(&parsed_response, classified, &response, epoch)
                .await?;
        }
        restore_response_id(&mut response, 0);
        Ok(response)
    }

    async fn exchange_opaque(
        &self,
        query: &[u8],
        classified: &ClassifiedDnsQuery,
        deadline: TokioInstant,
        failure_mode: FailureMode,
    ) -> Result<Vec<u8>, RuntimeDnsError> {
        loop {
            let (role, epoch) = {
                let epoch = self.read_epoch().await;
                let mut cache = self.cache.lock().await;
                let allow_stale = self
                    .refresh
                    .get()
                    .is_some_and(|binding| !binding.owner.is_closed());
                match cache.lookup_wire(classified, Instant::now(), allow_stale) {
                    super::CacheLookup::Fresh(wire) => {
                        super::trace::record("cache");
                        self.resource_stats.dns_cache_hit();
                        return Ok(wire);
                    }
                    super::CacheLookup::Stale(wire) => {
                        self.refresh_stale(query, classified, *epoch, &mut cache);
                        super::trace::record("stale-cache");
                        self.resource_stats.dns_cache_hit();
                        return Ok(wire);
                    }
                    super::CacheLookup::Miss => {}
                }
                if self.nameservers.is_empty() {
                    return finish_shared_result(
                        Err(RuntimeDnsError::NoNameserver),
                        classified,
                        failure_mode,
                    );
                }
                (
                    self.singleflight
                        .join(SingleflightKey::new(classified, *epoch)),
                    *epoch,
                )
            };
            match role {
                FlightRole::Leader(leader) => {
                    let result = self
                        .exchange_opaque_leader(query, classified, deadline, epoch)
                        .await
                        .map(Arc::<[u8]>::from);
                    leader.complete(result.clone());
                    return finish_shared_result(result, classified, failure_mode);
                }
                FlightRole::Follower(updates) => {
                    super::trace::record("shared-query");
                    let Some(result) = wait_for_flight(updates).await else {
                        continue;
                    };
                    return finish_shared_result(result, classified, failure_mode);
                }
            }
        }
    }

    async fn exchange_opaque_leader(
        &self,
        query: &[u8],
        classified: &ClassifiedDnsQuery,
        deadline: TokioInstant,
        epoch: u64,
    ) -> Result<Vec<u8>, RuntimeDnsError> {
        let upstream_query = rewrite_query_id(query, self.next_upstream_id());
        let upstream_classified =
            classify_query(&upstream_query).map_err(RuntimeDnsError::InvalidQuery)?;
        let response = if let Some(policy) = self.policy_for(classified)? {
            super::trace::record("nameserver-policy");
            self.exchange_opaque_upstreams(policy, &upstream_query, &upstream_classified, deadline)
                .await?
        } else if !self.fallback.nameservers.is_empty()
            && self.fallback_domain(&classified.question.name)?
        {
            super::trace::record("fallback-domain");
            self.exchange_opaque_upstreams(
                &self.fallback.nameservers,
                &upstream_query,
                &upstream_classified,
                deadline,
            )
            .await?
        } else {
            super::trace::record("nameserver");
            let primary_deadline = if self.fallback.nameservers.is_empty() {
                deadline
            } else {
                // Keep fallback headroom when > 4 primary nameservers hang.
                deadline.min(TokioInstant::now() + UPSTREAM_TIMEOUT)
            };
            match self
                .exchange_opaque_upstreams(
                    &self.nameservers,
                    &upstream_query,
                    &upstream_classified,
                    primary_deadline,
                )
                .await
            {
                Ok(response) => response,
                Err(error)
                    if !self.fallback.nameservers.is_empty()
                        && !matches!(error, RuntimeDnsError::RuleEvaluation(_))
                        && TokioInstant::now() < deadline =>
                {
                    super::trace::record("fallback");
                    self.exchange_opaque_upstreams(
                        &self.fallback.nameservers,
                        &upstream_query,
                        &upstream_classified,
                        deadline,
                    )
                    .await?
                }
                Err(error) => return Err(error),
            }
        };
        {
            let current_epoch = self.read_epoch().await;
            if *current_epoch == epoch {
                self.cache
                    .lock()
                    .await
                    .insert_opaque(&response, Instant::now());
            }
        }
        let mut response = response.into_wire();
        restore_response_id(&mut response, 0);
        Ok(response)
    }

    /// Returns the best-effort domain associated with an address previously
    /// resolved by this runtime.
    pub async fn domain_hint(&self, address: IpAddr) -> Option<String> {
        if !self.enabled {
            return None;
        }
        let hints = self.hints.as_ref()?;
        #[cfg(any(
            feature = "invoke",
            all(
                feature = "tun",
                any(target_os = "linux", target_vendor = "apple", windows, test)
            )
        ))]
        self.sources.synchronize().await;
        hints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(address, Instant::now())
    }

    async fn resolve_type(
        &self,
        host: &str,
        query_type: QueryType,
        deadline: TokioInstant,
    ) -> Result<LookupResult, RuntimeDnsError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let query = build_query(id, host, query_type).map_err(RuntimeDnsError::InvalidQuery)?;
        let classified = classify_query(&query).map_err(RuntimeDnsError::InvalidQuery)?;
        let permit = DnsQueryPermit {
            deadline,
            ..self.begin_query()
        };
        let response = self
            .exchange_classified_admitted(&query, &classified, &permit, FailureMode::BoundedError)
            .await?;
        let parsed = parse_response(&response).map_err(RuntimeDnsError::InvalidResponse)?;
        if parsed.id != id
            || parsed.question.name != host
            || parsed.question.query_type != query_type
        {
            return Err(RuntimeDnsError::UpstreamsExhausted {
                last_error: "cached or upstream response does not match the query".into(),
            });
        }

        match parsed.rcode {
            RCODE_NOERROR => {
                let answers =
                    matching_answer_set(&parsed).map_err(RuntimeDnsError::InvalidResponse)?;
                if answers.addresses.is_empty() {
                    Ok(LookupResult::NoData)
                } else {
                    Ok(LookupResult::Positive(answers.addresses))
                }
            }
            RCODE_NXDOMAIN => Ok(LookupResult::NxDomain),
            rcode => Err(RuntimeDnsError::ResponseCode(rcode)),
        }
    }

    async fn exchange_upstreams(
        &self,
        nameservers: &[DnsNameserver],
        query: &[u8],
        parsed_query: &DnsMessage,
        deadline: TokioInstant,
    ) -> Result<(Vec<u8>, DnsMessage, bool), RuntimeDnsError> {
        let cacheable = !nameservers
            .iter()
            .any(|server| matches!(server.transport, DnsTransport::Rcode(_)));
        let permits = Semaphore::new(4);
        let (wire, response) = exchange_nameservers(
            nameservers,
            deadline,
            |nameserver| {
                self.exchange_nameserver_limited(nameserver, query, parsed_query, &permits)
            },
            |(_, response): &(Vec<u8>, DnsMessage)| {
                matches!(response.rcode, RCODE_SERVFAIL | RCODE_REFUSED)
                    .then_some(u16::from(response.rcode))
            },
        )
        .await?;
        Ok((wire, response, cacheable))
    }

    async fn exchange_opaque_upstreams(
        &self,
        nameservers: &[DnsNameserver],
        query: &[u8],
        classified: &ClassifiedDnsQuery,
        deadline: TokioInstant,
    ) -> Result<ValidatedOpaqueResponse, RuntimeDnsError> {
        let permits = Semaphore::new(4);
        exchange_nameservers(
            nameservers,
            deadline,
            |nameserver| self.exchange_opaque_nameserver(nameserver, query, classified, &permits),
            |response: &ValidatedOpaqueResponse| {
                matches!(
                    response.rcode(),
                    rcode if rcode == u16::from(RCODE_SERVFAIL)
                        || rcode == u16::from(RCODE_REFUSED)
                )
                .then_some(response.rcode())
            },
        )
        .await
    }

    #[cfg(test)]
    async fn exchange_nameserver(
        &self,
        nameserver: DnsNameserver,
        query: &[u8],
        parsed: &DnsMessage,
    ) -> Result<(Vec<u8>, DnsMessage), AttemptError> {
        self.exchange_nameserver_limited(nameserver, query, parsed, &Semaphore::new(4))
            .await
    }

    async fn exchange_nameserver_limited(
        &self,
        nameserver: DnsNameserver,
        query: &[u8],
        parsed: &DnsMessage,
        permits: &Semaphore,
    ) -> Result<(Vec<u8>, DnsMessage), AttemptError> {
        self.exchange_validated(
            nameserver,
            query,
            |wire| udp_response_matches_query(parsed, wire),
            |wire| validate_complete_response(parsed, wire),
            permits,
        )
        .await
    }

    async fn exchange_opaque_nameserver(
        &self,
        nameserver: DnsNameserver,
        query: &[u8],
        parsed: &ClassifiedDnsQuery,
        permits: &Semaphore,
    ) -> Result<ValidatedOpaqueResponse, AttemptError> {
        let local = matches!(nameserver.transport, DnsTransport::Rcode(_));
        self.exchange_validated(
            nameserver,
            query,
            |wire| udp_response_matches_classified_query(parsed, wire),
            |wire| validate_opaque_response(parsed, wire).map_err(AttemptError::from),
            permits,
        )
        .await
        .map(|(_, mut parsed)| {
            if local {
                parsed.cache_policy = super::OpaqueCachePolicy::NotCacheable;
            }
            parsed
        })
    }

    async fn exchange_validated<R, M, V>(
        &self,
        nameserver: DnsNameserver,
        query: &[u8],
        matches: M,
        validate: V,
        permits: &Semaphore,
    ) -> Result<(Vec<u8>, R), AttemptError>
    where
        M: Fn(&[u8]) -> Result<bool, AttemptError>,
        V: Fn(&[u8]) -> Result<R, AttemptError>,
    {
        if nameserver.options.disabled_types.is_empty() {
            let wrapped = super::options::with_ecs(query, &nameserver.options)?;
            return self
                .exchange_raw_validated(nameserver, &wrapped, matches, validate, permits)
                .await;
        }
        let classified = classify_query(query)?;
        if super::options::question_disabled(&nameserver.options, classified.question.query_type) {
            let mut response = super::synthesize_empty_response(&classified, RCODE_NOERROR)?;
            response[2] |= 0x04; // AA, matching Mihomo's disable-type wrapper.
            let parsed = validate(&response)?;
            return Ok((response, parsed));
        }
        let wrapped = super::options::with_ecs(query, &nameserver.options)?;
        let disabled = nameserver.options.disabled_types.clone();
        let (wire, ()) = self
            .exchange_raw_validated(
                nameserver,
                &wrapped,
                matches,
                |wire| validate(wire).map(|_| ()),
                permits,
            )
            .await?;
        let wire = super::options::filter_response(&wire, &disabled)?;
        let parsed = validate(&wire)?;
        Ok((wire, parsed))
    }

    async fn exchange_raw_validated<R, M, V>(
        &self,
        nameserver: DnsNameserver,
        query: &[u8],
        matches: M,
        validate: V,
        permits: &Semaphore,
    ) -> Result<(Vec<u8>, R), AttemptError>
    where
        M: Fn(&[u8]) -> Result<bool, AttemptError>,
        V: Fn(&[u8]) -> Result<R, AttemptError>,
    {
        if let DnsTransport::Rcode(rcode) = nameserver.transport {
            super::trace::record("rcode");
            let mut response = query.to_vec();
            let flags = u16::from_be_bytes([response[2], response[3]]);
            let flags = (flags | DNS_FLAG_RESPONSE) & !0x000f | u16::from(rcode);
            response[2..4].copy_from_slice(&flags.to_be_bytes());
            let parsed = validate(&response)?;
            return Ok((response, parsed));
        }
        if let DnsAddress::Source(source) = &nameserver.address {
            use futures_util::{StreamExt, stream};
            let selection = self
                .sources
                .select(source, self.source_dialer.as_ref(), &self.source_exclusions)
                .await?;
            let mut attempts = stream::iter(selection.endpoints.to_vec())
                .map(|endpoint| {
                    let mut config = nameserver.clone();
                    config.address = DnsAddress::Ip(endpoint.endpoint.ip());
                    config.route = DnsRoute::Direct;
                    let physical = self
                        .source_dialer
                        .as_ref()
                        .map(|dialer| {
                            dialer.for_dns_source(endpoint.binding.clone(), endpoint.endpoint)
                        })
                        .transpose();
                    let generation = selection.generation;
                    let matches = &matches;
                    let validate = &validate;
                    async move {
                        let _attempt = permits
                            .acquire()
                            .await
                            .map_err(|_| super::source::unavailable())?;
                        let resolved = self.resolved_server(
                            config,
                            endpoint.endpoint,
                            physical?,
                            generation,
                            Some(endpoint.binding),
                        )?;
                        self.exchange_resolved_validated(resolved, query, matches, validate)
                            .await
                    }
                })
                .buffer_unordered(4);
            let mut last = None;
            while let Some(result) = attempts.next().await {
                match result {
                    Ok((wire, parsed))
                        if !matches!(wire[3] & 0x0f, RCODE_SERVFAIL | RCODE_REFUSED) =>
                    {
                        return Ok((wire, parsed));
                    }
                    Ok(response) => last = Some(Ok(response)),
                    Err(error) => {
                        if !matches!(last, Some(Ok(_))) {
                            last = Some(Err(error));
                        }
                    }
                }
            }
            return last.unwrap_or_else(|| Err(super::source::unavailable().into()));
        }
        super::trace::record(match nameserver.transport {
            DnsTransport::Rcode(_) => unreachable!("local response handled above"),
            DnsTransport::Udp => "udp",
            DnsTransport::Tcp => "tcp",
            DnsTransport::Tls => "tls",
            DnsTransport::Https => "https",
            DnsTransport::Http => "http",
            DnsTransport::Quic => "quic",
        });
        let server = self.resolve_nameserver(&nameserver).await?;
        let _attempt = permits
            .acquire()
            .await
            .map_err(|_| super::source::unavailable())?;
        self.exchange_resolved_validated(server, query, matches, validate)
            .await
    }

    async fn exchange_resolved_validated<R, M, V>(
        &self,
        mut server: ResolvedNameserver,
        query: &[u8],
        matches: M,
        validate: V,
    ) -> Result<(Vec<u8>, R), AttemptError>
    where
        M: Fn(&[u8]) -> Result<bool, AttemptError>,
        V: Fn(&[u8]) -> Result<R, AttemptError>,
    {
        #[cfg(any(
            feature = "invoke",
            all(
                feature = "tun",
                any(target_os = "linux", target_vendor = "apple", windows, test)
            )
        ))]
        if !server.path.current(self.sources.revision()) {
            return Err(super::source::unavailable().into());
        }
        if server.transport == DnsTransport::Quic {
            #[cfg(feature = "dns-quic")]
            return Box::pin(self.exchange_quic(&server, query, validate, super::quic::Kind::Doq))
                .await;
            #[cfg(not(feature = "dns-quic"))]
            return Err(io::Error::from(io::ErrorKind::Unsupported).into());
        }
        if server.transport == DnsTransport::Udp {
            let (_, egress) = self.egress_for(&server, Network::Udp, |_| false)?;
            let response = self.exchange_udp(&server, &egress, query, matches).await?;
            if response.get(2).is_some_and(|flags| flags & 0x02 != 0) {
                server.config.transport = DnsTransport::Tcp;
            } else {
                let parsed = validate(&response)?;
                return Ok((response, parsed));
            }
        }
        // TCP/TLS/H3 handshake states are only needed after selecting them.
        // Keeping them inline would inflate every racing UDP attempt as well.
        Box::pin(self.exchange_tcp(&server, query, validate)).await
    }

    async fn exchange_udp<F>(
        &self,
        nameserver: &ResolvedNameserver,
        egress: &Arc<dyn Dispatcher>,
        query: &[u8],
        response_matches: F,
    ) -> Result<Vec<u8>, AttemptError>
    where
        F: Fn(&[u8]) -> Result<bool, AttemptError>,
    {
        let endpoint = nameserver.endpoint();
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if nameserver.options.udp_reuse
            && nameserver.route == DnsRoute::Direct
            && matches!(nameserver.address, DnsAddress::Ip(IpAddr::V4(ip))
                if ip.is_private() || (cfg!(target_os = "linux") && ip.is_loopback()))
            && nameserver.physical.is_none()
            && matches!(self.egress, DnsEgress::Routed { .. })
            && let Some(dialer) = self.source_dialer.as_ref()
            && dialer.permits_dns_udp_reuse()
        {
            return self
                .udp_pool
                .exchange(dialer, &self.sources, endpoint, query)
                .await;
        }
        let mut transport = egress
            .open_datagram(DatagramSession::new(
                InboundKind::InternalDns,
                internal_source(nameserver.endpoint.ip()),
            ))
            .await?;
        let payload = Bytes::copy_from_slice(query);
        let result = async {
            transport
                .send(Datagram {
                    remote: Destination::Ip(endpoint),
                    payload: payload.clone(),
                    sniffed_domain: None,
                })
                .await?;
            let retry_at = TokioInstant::now() + UDP_RETRY_DELAY;
            let mut retried = false;
            let mut ignored = 0_usize;

            loop {
                let response = if retried {
                    transport.receive().await?
                } else {
                    tokio::select! {
                        response = transport.receive() => response?,
                        () = sleep_until(retry_at) => {
                            tracing::debug!(
                                event = "runtime_dns_udp_resend",
                                "runtime DNS is resending on the current UDP transport"
                            );
                            transport.send(Datagram {
                                remote: Destination::Ip(endpoint),
                                payload: payload.clone(),
                                sniffed_domain: None,
                            }).await?;
                            retried = true;
                            continue;
                        }
                    }
                };

                if response.remote != Destination::Ip(endpoint) {
                    ignored += 1;
                } else {
                    if response.payload.len() > MAX_MESSAGE_SIZE {
                        return Err(AttemptError::MessageTooLarge);
                    }
                    if response_matches(&response.payload)? {
                        return Ok(response.payload.to_vec());
                    }
                    ignored += 1;
                }

                if ignored >= MAX_IGNORED_UDP_RESPONSES {
                    tracing::warn!(
                        ignored,
                        event = "runtime_dns_udp_mismatch_limit",
                        "runtime DNS UDP attempt reached the mismatched response limit"
                    );
                    return Err(AttemptError::TooManyIgnoredUdpResponses);
                }
            }
        }
        .await;
        let _ = transport.close().await;
        result
    }

    async fn exchange_tcp<R, F>(
        &self,
        nameserver: &ResolvedNameserver,
        query: &[u8],
        validate: F,
    ) -> Result<(Vec<u8>, R), AttemptError>
    where
        F: Fn(&[u8]) -> Result<R, AttemptError>,
    {
        if nameserver.transport == DnsTransport::Https {
            return self.exchange_https(nameserver, query, validate).await;
        }
        let mut lease = self
            .tcp_pool
            .checkout_for(nameserver, |state| {
                self.egress_for(nameserver, Network::Tcp, |egress| {
                    !dot_reuse_disabled(&nameserver.config) && {
                        let key = nameserver.pool_key(egress);
                        state.idle.iter().any(|idle| idle.key == key)
                    }
                })
            })
            .await?;
        let first_was_reused = lease.reused;

        let mut result = exchange_stream_validated(
            &mut lease
                .connection
                .as_mut()
                .expect("TCP lease always owns a connection")
                .stream,
            nameserver,
            query,
            &validate,
        )
        .await;
        if first_was_reused && result.as_ref().is_err_and(stale_reuse_is_retryable) {
            tracing::debug!(
                event = "runtime_dns_tcp_pool_stale_retry",
                "runtime DNS is rebuilding one stale reused TCP connection"
            );
            let (key, egress) = self.egress_for(nameserver, Network::Tcp, |_| false)?;
            lease.key.egress = key;
            self.tcp_pool
                .replace_stale(&mut lease, nameserver, &egress)
                .await?;
            result = exchange_stream_validated(
                &mut lease
                    .connection
                    .as_mut()
                    .expect("replacement TCP lease owns a connection")
                    .stream,
                nameserver,
                query,
                &validate,
            )
            .await;
        }

        let (response, validated, reusable) = result?;
        if reusable {
            self.tcp_pool
                .check_in(
                    lease,
                    #[cfg(any(
                        feature = "invoke",
                        all(
                            feature = "tun",
                            any(target_os = "linux", target_vendor = "apple", windows, test)
                        )
                    ))]
                    self.sources.revision(),
                )
                .await;
        }
        Ok((response, validated))
    }

    async fn exchange_https<R, F>(
        &self,
        nameserver: &ResolvedNameserver,
        query: &[u8],
        validate: F,
    ) -> Result<(Vec<u8>, R), AttemptError>
    where
        F: Fn(&[u8]) -> Result<R, AttemptError>,
    {
        #[cfg(feature = "dns-quic")]
        if nameserver.options.force_h3 {
            return self
                .exchange_quic(nameserver, query, validate, super::quic::Kind::H3)
                .await;
        }
        #[cfg(not(feature = "dns-quic"))]
        if nameserver.options.force_h3 || self.prefer_h3 {
            return Err(io::Error::from(io::ErrorKind::Unsupported).into());
        }
        let resolve = |state: &TcpPoolState| {
            self.egress_for(nameserver, Network::Tcp, |egress| {
                let key = nameserver.pool_key(egress);
                self.tcp_pool.http2.has(&key) || state.idle.iter().any(|idle| idle.key == key)
            })
        };
        // Only a stale reused HTTP/1 connection gets one retry. Each fresh
        // handshake branches on actual ALPN, including a changed server choice.
        for attempt in 0..2 {
            #[cfg(feature = "dns-quic")]
            if self.prefer_h3
                && let Some(lease) = self.cached_quic(nameserver)?
            {
                let result = lease
                    .exchange(&nameserver.config, query, |wire| {
                        validate(wire)
                            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
                    })
                    .await
                    .map_err(AttemptError::Io);
                return result;
            }
            let key = {
                let state = self.tcp_pool.state.lock().await;
                let (egress, _) = resolve(&state)?;
                nameserver.pool_key(egress)
            };
            if let Some(lease) = self.tcp_pool.http2.get(&key) {
                self.tcp_pool
                    .stats
                    .reuse_hits
                    .fetch_add(1, Ordering::Relaxed);
                let result = lease
                    .exchange(&nameserver.config, query, |wire| {
                        validate(wire)
                            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
                    })
                    .await
                    .map_err(AttemptError::Io);
                #[cfg(feature = "dns-quic")]
                if result.is_err() {
                    self.tcp_pool.forget_tcp(&key);
                }
                return result;
            }
            let initialization = self.tcp_pool.http2.initialization(key.clone());
            let gate = initialization.lock().await;
            #[cfg(feature = "dns-quic")]
            if self.prefer_h3
                && let Some(lease) = self.cached_quic(nameserver)?
            {
                drop(gate);
                return lease
                    .exchange(&nameserver.config, query, |wire| {
                        validate(wire)
                            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
                    })
                    .await
                    .map_err(AttemptError::Io);
            }
            if let Some(lease) = self.tcp_pool.http2.get(&key) {
                drop(gate);
                self.tcp_pool
                    .stats
                    .reuse_hits
                    .fetch_add(1, Ordering::Relaxed);
                let result = lease
                    .exchange(&nameserver.config, query, |wire| {
                        validate(wire)
                            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
                    })
                    .await
                    .map_err(AttemptError::Io);
                #[cfg(feature = "dns-quic")]
                if result.is_err() {
                    self.tcp_pool.forget_tcp(&key);
                }
                return result;
            }
            #[cfg(feature = "dns-quic")]
            let mut lease = if self.prefer_h3 && !self.tcp_pool.tcp_selected(&key) {
                let mut quic = self.start_quic(nameserver, super::quic::Kind::H3)?;
                let mut tcp = Box::pin(self.tcp_pool.checkout_for(nameserver, &resolve));
                tokio::select! {
                    result = &mut tcp => match result {
                    Ok(lease) => {
                        drop(tcp);
                        quic.cancel().await;
                        if self.path_is_current(&lease.key) {
                            self.tcp_pool.select_tcp(lease.key.clone());
                        }
                        lease
                    }
                    Err(_) => {
                        drop(tcp);
                        if let Err(error) = quic.wait_ready().await {
                            quic.cancel().await;
                            return Err(error.into());
                        }
                        let lease = quic.publish(|| self.path_is_current(&key))?;
                        drop(gate);
                        return lease
                            .exchange(&nameserver.config, query, |wire| {
                                validate(wire).map_err(|error| {
                                    io::Error::new(io::ErrorKind::InvalidData, error)
                                })
                            })
                            .await
                            .map_err(AttemptError::Io);
                    }
                    },
                    result = quic.wait_ready() => match result {
                    Ok(()) => {
                        drop(tcp);
                        let lease = quic.publish(|| self.path_is_current(&key))?;
                        drop(gate);
                        return lease
                            .exchange(&nameserver.config, query, |wire| {
                                validate(wire).map_err(|error| {
                                    io::Error::new(io::ErrorKind::InvalidData, error)
                                })
                            })
                            .await
                            .map_err(AttemptError::Io);
                    }
                    Err(_) => {
                        let tcp = tcp.await;
                        quic.cancel().await;
                        let lease = tcp?;
                        if self.path_is_current(&lease.key) {
                            self.tcp_pool.select_tcp(lease.key.clone());
                        }
                        lease
                    }
                }
                }
            } else {
                self.tcp_pool.checkout_for(nameserver, &resolve).await?
            };
            #[cfg(not(feature = "dns-quic"))]
            let mut lease = self.tcp_pool.checkout_for(nameserver, &resolve).await?;
            let alpn = lease
                .connection
                .as_ref()
                .expect("TCP lease owns a connection")
                .negotiated_alpn
                .as_deref();
            if alpn == Some(b"h2") {
                let connection = lease
                    .connection
                    .take()
                    .expect("TCP lease owns a connection");
                lease.busy.take();
                let PooledTcpConnection {
                    stream,
                    _slot,
                    _observation,
                    ..
                } = connection;
                let h2_key = lease.key.clone();
                let h2 = self
                    .tcp_pool
                    .http2
                    .connect(h2_key.clone(), stream, (_slot, _observation), || {
                        self.path_is_current(&h2_key)
                    })
                    .await?;
                drop(gate);
                let result = h2
                    .exchange(&nameserver.config, query, |wire| {
                        validate(wire)
                            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
                    })
                    .await
                    .map_err(AttemptError::Io);
                #[cfg(feature = "dns-quic")]
                if result.is_err() {
                    self.tcp_pool.forget_tcp(&key);
                }
                return result;
            }
            if alpn.is_some_and(|protocol| protocol != b"http/1.1") {
                return Err(io::Error::from(io::ErrorKind::InvalidData).into());
            }
            drop(gate);
            let result = exchange_stream_validated(
                &mut lease
                    .connection
                    .as_mut()
                    .expect("TCP lease owns a connection")
                    .stream,
                nameserver,
                query,
                &validate,
            )
            .await;
            if attempt == 0 && lease.reused && result.as_ref().is_err_and(stale_reuse_is_retryable)
            {
                #[cfg(feature = "dns-quic")]
                self.tcp_pool.forget_tcp(&key);
                self.tcp_pool
                    .stats
                    .stale_retries
                    .fetch_add(1, Ordering::Relaxed);
                drop(lease);
                continue;
            }
            #[cfg(feature = "dns-quic")]
            if result.is_err() {
                self.tcp_pool.forget_tcp(&key);
            }
            let (response, validated, reusable) = result?;
            if reusable {
                self.tcp_pool
                    .check_in(
                        lease,
                        #[cfg(any(
                            feature = "invoke",
                            all(
                                feature = "tun",
                                any(target_os = "linux", target_vendor = "apple", windows, test)
                            )
                        ))]
                        self.sources.revision(),
                    )
                    .await;
            }
            return Ok((response, validated));
        }
        unreachable!("stale HTTP/1 reuse retries once")
    }

    fn path_is_current(&self, key: &TcpPoolKey) -> bool {
        #[cfg(any(
            feature = "invoke",
            all(
                feature = "tun",
                any(target_os = "linux", target_vendor = "apple", windows, test)
            )
        ))]
        {
            key.path.current(self.sources.revision())
        }
        #[cfg(not(any(
            feature = "invoke",
            all(
                feature = "tun",
                any(target_os = "linux", target_vendor = "apple", windows, test)
            )
        )))]
        {
            let _ = key;
            true
        }
    }

    #[cfg(feature = "dns-quic")]
    fn quic_route(
        &self,
        nameserver: &ResolvedNameserver,
    ) -> Result<(TcpPoolKey, Arc<dyn Dispatcher>), AttemptError> {
        let (egress, dispatcher) = self.egress_for(nameserver, Network::Udp, |egress| {
            self.tcp_pool.quic.has(&nameserver.pool_key(egress))
        })?;
        Ok((nameserver.pool_key(egress), dispatcher))
    }

    #[cfg(feature = "dns-quic")]
    fn cached_quic(
        &self,
        nameserver: &ResolvedNameserver,
    ) -> Result<Option<super::quic::Lease<TcpPoolKey>>, AttemptError> {
        // UDP-disabled rules must not prevent an otherwise valid H1/H2 path.
        let Ok((key, _)) = self.quic_route(nameserver) else {
            return Ok(None);
        };
        Ok(self.tcp_pool.quic.get(&key))
    }

    #[cfg(feature = "dns-quic")]
    fn start_quic(
        &self,
        nameserver: &ResolvedNameserver,
        kind: super::quic::Kind,
    ) -> Result<super::quic::Pending<TcpPoolKey>, AttemptError> {
        let route = self.quic_route(nameserver);
        let key = route.as_ref().map_or_else(
            |_| nameserver.pool_key(DnsEgressKey::Single),
            |(key, _)| key.clone(),
        );
        let nameserver = nameserver.clone();
        let security = self.tcp_pool.security.clone();
        let open = async move {
            let (_, dispatcher) =
                route.map_err(|error| io::Error::new(io::ErrorKind::ConnectionAborted, error))?;
            let alpn = match kind {
                super::quic::Kind::Doq => b"doq".to_vec(),
                super::quic::Kind::H3 => b"h3".to_vec(),
            };
            let client = crate::security::StandardTlsClient::with_options(
                &security,
                nameserver.address.to_string(),
                crate::security::TlsClientOptions {
                    certificate: crate::config::TlsCertificatePolicy {
                        verification_name: nameserver.options.verification_name.clone(),
                        skip_cert_verify: nameserver.options.skip_cert_verify,
                        fingerprint: None,
                    },
                    alpn: vec![alpn.clone()],
                    required_alpn: Some(alpn),
                    versions: crate::security::TlsVersions::Tls13,
                    ..Default::default()
                },
                0,
                64 * 1024,
            )?;
            let (tls, server_name) = client.quic_config()?;
            let transport = dispatcher
                .open_datagram(DatagramSession::new(
                    InboundKind::InternalDns,
                    internal_source(nameserver.endpoint.ip()),
                ))
                .await
                .map_err(|error| io::Error::new(io::ErrorKind::ConnectionAborted, error))?;
            let budget = transport.payload_budget(&Destination::Ip(nameserver.endpoint()));
            Ok(super::quic::Raw {
                transport,
                peer: nameserver.endpoint(),
                budget,
                tls,
                server_name,
            })
        };
        self.tcp_pool
            .quic
            .start(key, kind, open)
            .map_err(AttemptError::Io)
    }

    #[cfg(feature = "dns-quic")]
    async fn exchange_quic<R>(
        &self,
        nameserver: &ResolvedNameserver,
        query: &[u8],
        validate: impl Fn(&[u8]) -> Result<R, AttemptError>,
        kind: super::quic::Kind,
    ) -> Result<(Vec<u8>, R), AttemptError> {
        let (key, _) = self.quic_route(nameserver)?;
        let lease = if let Some(lease) = self.tcp_pool.quic.get(&key) {
            lease
        } else {
            let initialization = self.tcp_pool.quic.initialization(key.clone());
            let _gate = initialization.lock().await;
            if let Some(lease) = self.tcp_pool.quic.get(&key) {
                lease
            } else {
                self.start_quic(nameserver, kind)?
                    .finish(|| self.path_is_current(&key))
                    .await?
            }
        };
        lease
            .exchange(&nameserver.config, query, |wire| {
                validate(wire).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
            })
            .await
            .map_err(AttemptError::Io)
    }

    async fn cache_response(
        &self,
        response: &DnsMessage,
        query: &ClassifiedDnsQuery,
        wire: &[u8],
        epoch: u64,
    ) -> Result<(), RuntimeDnsError> {
        let current_epoch = self.read_epoch().await;
        if *current_epoch != epoch {
            return Ok(());
        }
        let mut cache = self.cache.lock().await;
        let now = Instant::now();
        if query.needs_wire_cache {
            let mut upstream_query = query.clone();
            upstream_query.id = response.id;
            let validated = super::validate_wire_response(&upstream_query, wire)
                .map_err(RuntimeDnsError::InvalidResponse)?;
            cache.insert_opaque(&validated, now);
        }
        let name = &response.question.name;
        let query_type = response.question.query_type;
        if response.rcode == RCODE_NXDOMAIN && !query.needs_wire_cache {
            cache
                .insert_negative(name, query_type, RCODE_NXDOMAIN, now)
                .map_err(RuntimeDnsError::Cache)?;
            return Ok(());
        }
        if response.rcode != RCODE_NOERROR {
            return Ok(());
        }

        let answers = matching_answer_set(response).map_err(RuntimeDnsError::InvalidResponse)?;
        if answers.addresses.is_empty() {
            if !query.needs_wire_cache {
                cache
                    .insert_negative(name, query_type, RCODE_NOERROR, now)
                    .map_err(RuntimeDnsError::Cache)?;
            }
            return Ok(());
        }

        let ttl = answers.ttl.unwrap_or(MIN_TTL_SECS);
        if !query.needs_wire_cache {
            cache
                .insert_positive(name, query_type, &answers.addresses, ttl, now)
                .map_err(RuntimeDnsError::Cache)?;
        }
        if self.hints_writable.load(Ordering::Acquire)
            && let Some(hints) = &self.hints
        {
            let mut hints = hints
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for address in answers.addresses {
                hints
                    .insert(address, name, ttl, now)
                    .map_err(RuntimeDnsError::Cache)?;
            }
        }
        Ok(())
    }
}

async fn exchange_tcp_framed(
    stream: &mut BoxStream,
    query: &[u8],
) -> Result<Vec<u8>, AttemptError> {
    let query_length = u16::try_from(query.len()).map_err(|_| AttemptError::MessageTooLarge)?;
    let mut framed = Vec::with_capacity(2 + query.len());
    framed.extend_from_slice(&query_length.to_be_bytes());
    framed.extend_from_slice(query);
    stream.write_all(&framed).await?;
    drop(framed);
    stream.flush().await?;

    let response_length = stream.read_u16().await? as usize;
    if response_length > MAX_MESSAGE_SIZE {
        return Err(AttemptError::MessageTooLarge);
    }
    let mut response = vec![0_u8; response_length];
    stream.read_exact(&mut response).await?;
    Ok(response)
}

async fn exchange_stream_validated<R, F>(
    stream: &mut BoxStream,
    server: &ResolvedNameserver,
    query: &[u8],
    validate: &F,
) -> Result<(Vec<u8>, R, bool), AttemptError>
where
    F: Fn(&[u8]) -> Result<R, AttemptError>,
{
    if matches!(server.transport, DnsTransport::Http | DnsTransport::Https) {
        let (wire, reusable) = super::https::exchange(stream, server, query).await?;
        let response = validate(&wire)?;
        Ok((wire, response, reusable))
    } else {
        exchange_tcp_validated(stream, query, validate)
            .await
            .map(|(wire, response)| (wire, response, true))
    }
}

async fn exchange_tcp_validated<R, F>(
    stream: &mut BoxStream,
    query: &[u8],
    validate: &F,
) -> Result<(Vec<u8>, R), AttemptError>
where
    F: Fn(&[u8]) -> Result<R, AttemptError>,
{
    let response = exchange_tcp_framed(stream, query).await?;
    let validated = validate(&response)?;
    Ok((response, validated))
}

fn stale_reuse_is_retryable(error: &AttemptError) -> bool {
    matches!(error, AttemptError::Io(_) | AttemptError::ResponseMismatch)
}

fn finish_shared_result(
    result: SharedDnsResult,
    classified: &ClassifiedDnsQuery,
    failure_mode: FailureMode,
) -> Result<Vec<u8>, RuntimeDnsError> {
    match result {
        Ok(response) => {
            let mut response = response.as_ref().to_vec();
            restore_response_id(&mut response, classified.id);
            Ok(response)
        }
        Err(
            error @ (RuntimeDnsError::NoNameserver | RuntimeDnsError::UpstreamsExhausted { .. }),
        ) => match failure_mode {
            FailureMode::WireServfail => Ok(synthesize_servfail_response(classified)),
            FailureMode::BoundedError => Err(error),
        },
        Err(error) => Err(error),
    }
}

async fn exchange_nameservers<T, Attempt, AttemptFuture, RetryableResponse>(
    nameservers: &[DnsNameserver],
    deadline: TokioInstant,
    mut attempt: Attempt,
    retryable_response: RetryableResponse,
) -> Result<T, RuntimeDnsError>
where
    Attempt: FnMut(DnsNameserver) -> AttemptFuture,
    AttemptFuture: Future<Output = Result<T, AttemptError>>,
    RetryableResponse: Fn(&T) -> Option<u16>,
{
    use futures_util::{StreamExt, stream};
    if let Some(server) = nameservers
        .iter()
        .find(|server| matches!(server.transport, DnsTransport::Rcode(_)))
    {
        let result = timeout_at(deadline, Box::pin(attempt(server.clone()))).await;
        crate::config::RuleDecision::default().check()?;
        return match result {
            Ok(Ok(response)) => {
                crate::config::RuleDecision::default().check()?;
                Ok(response)
            }
            Ok(Err(AttemptError::RuleEvaluation(failure))) => {
                Err(RuntimeDnsError::RuleEvaluation(failure))
            }
            Ok(Err(error)) => Err(RuntimeDnsError::UpstreamsExhausted {
                last_error: error.summary(0),
            }),
            Err(_) => Err(RuntimeDnsError::UpstreamsExhausted {
                last_error: "local DNS response timed out".into(),
            }),
        };
    }
    let mut last_error: Box<str> = "no nameserver attempted".into();
    let mut attempts = stream::iter(nameservers.iter().cloned().enumerate())
        .map(|(index, server)| {
            let future = attempt(server);
            async move {
                (
                    index,
                    timeout_at(deadline.min(TokioInstant::now() + UPSTREAM_TIMEOUT), future).await,
                )
            }
        })
        .buffer_unordered(4);
    while let Some((index, result)) = attempts.next().await {
        crate::config::RuleDecision::default().check()?;
        match result {
            Ok(Ok(response)) if retryable_response(&response).is_none() => {
                crate::config::RuleDecision::default().check()?;
                return Ok(response);
            }
            Ok(Ok(_)) => {
                last_error = format!("nameserver {index} returned a retryable response").into()
            }
            Ok(Err(AttemptError::RuleEvaluation(failure))) => {
                return Err(RuntimeDnsError::RuleEvaluation(failure));
            }
            Ok(Err(error)) => last_error = error.summary(index),
            Err(_) => last_error = format!("nameserver {index} timed out").into(),
        }
    }
    Err(RuntimeDnsError::UpstreamsExhausted { last_error })
}

#[derive(Clone)]
struct ResolvedNameserver {
    config: DnsNameserver,
    endpoint: SocketAddr,
    physical: Option<Arc<dyn Dispatcher>>,
    source_generation: u64,
    source_binding: Option<super::source::DnsBinding>,
    #[cfg(any(
        feature = "invoke",
        all(
            feature = "tun",
            any(target_os = "linux", target_vendor = "apple", windows, test)
        )
    ))]
    path: DnsPath,
}
impl std::ops::Deref for ResolvedNameserver {
    type Target = DnsNameserver;
    fn deref(&self) -> &Self::Target {
        &self.config
    }
}
impl ResolvedNameserver {
    fn pool_key(&self, egress: DnsEgressKey) -> TcpPoolKey {
        TcpPoolKey {
            upstream: self.config.clone(),
            endpoint: self.endpoint(),
            egress,
            source_generation: self.source_generation,
            source_binding: self.source_binding.clone(),
            #[cfg(any(
                feature = "invoke",
                all(
                    feature = "tun",
                    any(target_os = "linux", target_vendor = "apple", windows, test)
                )
            ))]
            path: self.path.clone(),
        }
    }
    fn endpoint(&self) -> SocketAddr {
        self.endpoint
    }
}
#[cfg(test)]
impl DnsNameserver {
    fn endpoint(&self) -> SocketAddr {
        match self.address {
            DnsAddress::Ip(ip) => SocketAddr::new(ip, self.port),
            _ => panic!("test requires literal DNS endpoint"),
        }
    }
}
impl fmt::Display for DnsNameserver {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{:?}://{}:{}",
            self.transport, self.address, self.port
        )
    }
}

#[derive(Debug)]
enum LookupResult {
    Positive(Vec<IpAddr>),
    NoData,
    NxDomain,
}

#[derive(Debug, thiserror::Error)]
enum AttemptError {
    #[error("DNS rule evaluation failed: {0}")]
    RuleEvaluation(crate::config::MatchFailure),
    #[error("dispatcher failed: {0}")]
    Dispatch(DispatchError),
    #[error("stream I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("invalid response: {0}")]
    InvalidResponse(#[from] DnsError),
    #[error("response ID or question does not match the query")]
    ResponseMismatch,
    #[error("more than three unrelated UDP responses were ignored")]
    TooManyIgnoredUdpResponses,
    #[error("DNS response exceeds 4096 bytes")]
    MessageTooLarge,
}

impl From<DispatchError> for AttemptError {
    fn from(error: DispatchError) -> Self {
        match error {
            DispatchError::RuleEvaluation(failure) => Self::RuleEvaluation(failure),
            error => Self::Dispatch(error),
        }
    }
}

impl AttemptError {
    fn category(&self) -> &'static str {
        match self {
            Self::RuleEvaluation(_) => "rule evaluation",
            Self::Dispatch(_) => "dispatcher",
            Self::Io(_) => "I/O",
            Self::InvalidResponse(_) => "invalid response",
            Self::ResponseMismatch => "response mismatch",
            Self::TooManyIgnoredUdpResponses => "too many unrelated responses",
            Self::MessageTooLarge => "response too large",
        }
    }

    fn summary(&self, nameserver_index: usize) -> Box<str> {
        format!("nameserver {nameserver_index} failed: {}", self.category()).into()
    }
}

fn udp_response_matches_query(query: &DnsMessage, response: &[u8]) -> Result<bool, AttemptError> {
    match validate_response_identity(query, response) {
        Ok(_) | Err(DnsError::TruncatedResponse) => Ok(true),
        Err(DnsError::ResponseMismatch | DnsError::NotAResponse | DnsError::UnsupportedOpcode) => {
            Ok(false)
        }
        Err(error) => Err(AttemptError::InvalidResponse(error)),
    }
}

fn udp_response_matches_classified_query(
    query: &ClassifiedDnsQuery,
    response: &[u8],
) -> Result<bool, AttemptError> {
    match validate_opaque_response(query, response) {
        Ok(_) => Ok(true),
        Err(DnsError::ResponseMismatch | DnsError::NotAResponse | DnsError::UnsupportedOpcode) => {
            Ok(false)
        }
        Err(DnsError::TruncatedResponse) => Ok(true),
        Err(error) => Err(AttemptError::InvalidResponse(error)),
    }
}

fn validate_complete_response(
    query: &DnsMessage,
    response: &[u8],
) -> Result<DnsMessage, AttemptError> {
    let parsed = parse_response(response)?;
    if parsed.id != query.id || parsed.question != query.question {
        return Err(AttemptError::ResponseMismatch);
    }
    matching_answer_set(&parsed)?;
    Ok(parsed)
}

struct MatchingAnswerSet {
    addresses: Vec<IpAddr>,
    ttl: Option<u32>,
}

/// Follows only the CNAME chain reachable from the question and accepts address
/// records owned by its terminal name. The complete response scan accepts at
/// most 64 records, while only the first 16 unique terminal addresses are
/// retained for cache and redir-host hints.
fn matching_answer_set(response: &DnsMessage) -> Result<MatchingAnswerSet, DnsError> {
    if usize::from(response.answer_count) > MAX_RESPONSE_RECORDS
        || response.answers.len() > MAX_RESPONSE_RECORDS
    {
        return Err(DnsError::TooManyAnswers);
    }
    let mut current = response.question.name.as_str();
    let mut visited = Vec::with_capacity(MAX_RESPONSE_RECORDS + 1);
    visited.push(current);
    let mut ttl = None;

    for _ in 0..MAX_RESPONSE_RECORDS {
        let mut target = None;
        let mut link_ttl = None;
        for answer in &response.answers {
            if answer.name != current {
                continue;
            }
            let RecordData::Cname(candidate) = &answer.data else {
                continue;
            };
            if target.is_some_and(|existing| existing != candidate.as_str()) {
                return Err(DnsError::InvalidCnameChain);
            }
            target = Some(candidate.as_str());
            link_ttl = Some(link_ttl.map_or(answer.ttl, |value: u32| value.min(answer.ttl)));
        }

        let Some(next) = target else {
            break;
        };
        if visited.contains(&next) {
            return Err(DnsError::InvalidCnameChain);
        }
        let link_ttl = link_ttl.expect("a CNAME target has a TTL");
        ttl = Some(ttl.map_or(link_ttl, |value: u32| value.min(link_ttl)));
        visited.push(next);
        current = next;
    }

    let mut addresses = Vec::with_capacity(response.answers.len().min(MAX_ANSWERS));
    for answer in &response.answers {
        if answer.name != current {
            continue;
        }
        let address = match (response.question.query_type, &answer.data) {
            (QueryType::A, RecordData::A(address)) => IpAddr::V4(*address),
            (QueryType::Aaaa, RecordData::Aaaa(address)) => IpAddr::V6(*address),
            _ => continue,
        };
        ttl = Some(ttl.map_or(answer.ttl, |value: u32| value.min(answer.ttl)));
        if addresses.len() < MAX_ANSWERS && !addresses.contains(&address) {
            addresses.push(address);
        }
    }
    Ok(MatchingAnswerSet { addresses, ttl })
}

fn internal_source(upstream: IpAddr) -> SocketAddr {
    match upstream {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    }
}

fn rewrite_query_id(query: &[u8], upstream_id: u16) -> Vec<u8> {
    debug_assert!(query.len() >= 2, "classified DNS query has a header");
    debug_assert_ne!(upstream_id, 0, "upstream DNS ID must be non-zero");
    let mut rewritten = query.to_vec();
    rewritten[..2].copy_from_slice(&upstream_id.to_be_bytes());
    rewritten
}

fn restore_response_id(response: &mut [u8], client_id: u16) {
    debug_assert!(response.len() >= 2, "validated DNS response has a header");
    response[..2].copy_from_slice(&client_id.to_be_bytes());
}

fn synthesize_response(
    query: &DnsMessage,
    value: &CacheValue,
    answer_ttl: u32,
) -> Result<Vec<u8>, RuntimeDnsError> {
    let (rcode, addresses): (u8, &[IpAddr]) = match value {
        CacheValue::Positive(addresses) => (RCODE_NOERROR, addresses),
        CacheValue::Negative { rcode } => (*rcode, &[]),
    };
    let answer_count = u16::try_from(addresses.len())
        .map_err(|_| RuntimeDnsError::Cache(DnsError::TooManyCacheAddresses))?;
    let mut response = Vec::with_capacity(64 + addresses.len() * 28);
    response.extend_from_slice(&query.id.to_be_bytes());
    let mut flags = DNS_FLAG_RESPONSE | DNS_FLAG_RECURSION_AVAILABLE | u16::from(rcode);
    if query.recursion_desired {
        flags |= DNS_FLAG_RECURSION_DESIRED;
    }
    response.extend_from_slice(&flags.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&answer_count.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    encode_name(&query.question.name, &mut response);
    response.extend_from_slice(&(query.question.query_type as u16).to_be_bytes());
    response.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());

    for address in addresses {
        response.extend_from_slice(&[0xc0, 0x0c]);
        let (record_type, record_data): (u16, &[u8]) = match address {
            IpAddr::V4(address) => (QueryType::A as u16, &address.octets()),
            IpAddr::V6(address) => (QueryType::Aaaa as u16, &address.octets()),
        };
        response.extend_from_slice(&record_type.to_be_bytes());
        response.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        response.extend_from_slice(&answer_ttl.to_be_bytes());
        response.extend_from_slice(&(record_data.len() as u16).to_be_bytes());
        response.extend_from_slice(record_data);
    }
    if response.len() > MAX_MESSAGE_SIZE {
        return Err(RuntimeDnsError::Cache(DnsError::MessageTooLarge));
    }
    Ok(response)
}

fn encode_name(name: &str, output: &mut Vec<u8>) {
    for label in name.split('.') {
        output.push(label.len() as u8);
        output.extend_from_slice(label.as_bytes());
    }
    output.push(0);
}

#[cfg(test)]
#[path = "runtime_tests.rs"]
mod tests;
