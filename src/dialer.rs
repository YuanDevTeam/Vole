#[path = "dialer_connections.rs"]
mod connections;
#[cfg(all(feature = "tun", target_os = "linux"))]
#[path = "dialer_ping.rs"]
mod ping;
#[cfg(all(feature = "tun", target_os = "linux"))]
pub(crate) use ping::{PhysicalPing, PingReceipt};
#[cfg(target_os = "linux")]
#[path = "dialer_fast_open.rs"]
mod fast_open;
#[cfg(target_os = "linux")]
#[path = "dialer_mptcp.rs"]
mod mptcp;
#[cfg(all(target_os = "linux", test, feature = "tun"))]
#[path = "dialer_mptcp_gate.rs"]
mod mptcp_gate;
#[cfg(target_os = "linux")]
#[path = "dialer_native.rs"]
mod native;
#[cfg(any(test, feature = "tun", feature = "invoke"))]
#[path = "dialer_egress.rs"]
mod physical;
#[path = "dialer_server_tcp.rs"]
mod server_tcp;
#[cfg(all(target_os = "linux", feature = "sing-mux"))]
#[path = "dialer_tcp_control.rs"]
pub(crate) mod tcp_control;
#[cfg(all(
    windows,
    any(
        all(test, feature = "windows-wintun"),
        all(any(test, feature = "interop-test"), feature = "windows-uwp")
    )
))]
mod windows_binding;
#[cfg(all(windows, feature = "windows-uwp", feature = "interop-test"))]
pub(crate) mod windows_binding_probe;
#[cfg(all(
    test,
    windows,
    any(feature = "windows-uwp", feature = "windows-wintun")
))]
mod windows_binding_tests;
#[cfg(all(windows, any(feature = "windows-uwp", feature = "windows-wintun")))]
#[path = "dialer_windows.rs"]
pub(crate) mod windows_egress;
pub(crate) use connections::race_connections;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs as _},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
        mpsc::{SyncSender, sync_channel},
    },
    thread,
    time::Duration,
};
#[cfg(all(
    test,
    windows,
    any(feature = "windows-uwp", feature = "windows-wintun")
))]
pub(crate) use windows_egress::udp_batch::unsupported_udp_segmentation_errors;
#[cfg(all(windows, any(feature = "windows-uwp", feature = "windows-wintun")))]
pub(crate) use windows_egress::udp_batch::{
    is_udp_segmentation_unavailable, send_segmented_datagrams,
};
#[cfg(all(windows, not(any(feature = "windows-uwp", feature = "windows-wintun"))))]
pub(crate) fn is_udp_segmentation_unavailable(_error: &io::Error) -> bool {
    false
}
#[cfg(all(windows, not(any(feature = "windows-uwp", feature = "windows-wintun"))))]
pub(crate) fn send_segmented_datagrams(
    _socket: &PhysicalDatagram,
    _peer: SocketAddr,
    _buffers: &[io::IoSlice<'_>],
    _segment_len: u32,
) -> io::Result<usize> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        crate::dispatch::UdpSegmentationUnavailable,
    ))
}

#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(all(windows, any(feature = "windows-uwp", feature = "windows-wintun")))]
use std::{
    num::NonZeroU32,
    os::windows::io::{AsRawSocket, RawSocket},
};

use async_trait::async_trait;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::{
    net::{TcpSocket, UdpSocket},
    sync::{Notify, Semaphore},
    time::timeout,
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};
#[cfg(all(windows, any(feature = "windows-uwp", feature = "windows-wintun")))]
use windows::Win32::Networking::WinSock::{
    IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SOCKET, SOCKET_ERROR,
    WSAGetLastError, setsockopt,
};

use crate::limits::{DNS_WORKER_STACK_BYTES, MAX_DNS_WORKERS, MAX_SOCKET_INITIALIZATIONS};
use crate::resources::observation::{ObservedIo, ResourceKind, track};

pub type PhysicalStream = ObservedIo<tokio::net::TcpStream>;
pub type PhysicalDatagram = ObservedIo<UdpSocket>;
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct UdpSocketOptions {
    pub receive_buffer: Option<usize>,
    #[cfg(target_vendor = "apple")]
    pub min_receive_buffer: Option<usize>,
}

const MAX_RESOLVED_ADDRESSES: usize = 8;

static DNS_WORKER_POOL: OnceLock<DnsWorkerPool> = OnceLock::new();

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedEndpoint {
    pub logical_host: String,
    pub port: u16,
    pub addresses: Vec<SocketAddr>,
}

#[async_trait]
pub trait Resolver: Send + Sync {
    async fn resolve(&self, host: &str, port: u16) -> io::Result<ResolvedEndpoint>;
}

#[derive(Debug, Default)]
pub struct SystemResolver;

#[derive(Debug)]
struct DnsWorker {
    requests: SyncSender<DnsRequest>,
    busy: Arc<AtomicBool>,
}

#[derive(Debug)]
struct DnsWorkerPool {
    workers: Mutex<Vec<DnsWorker>>,
    available: Arc<Notify>,
}

#[derive(Debug)]
struct DnsWorkerLease {
    requests: SyncSender<DnsRequest>,
    busy: Arc<AtomicBool>,
}

#[derive(Debug)]
struct DnsRequest {
    host: String,
    port: u16,
    response: tokio::sync::oneshot::Sender<io::Result<Vec<SocketAddr>>>,
}

impl DnsWorker {
    fn spawn(slot: usize, available: Arc<Notify>) -> io::Result<Self> {
        let (requests, receiver) = sync_channel::<DnsRequest>(1);
        let busy = Arc::new(AtomicBool::new(false));
        let worker_busy = busy.clone();
        thread::Builder::new()
            .name(format!("vole-bootstrap-dns-{slot}"))
            .stack_size(DNS_WORKER_STACK_BYTES)
            .spawn(move || {
                while let Ok(request) = receiver.recv() {
                    let result = std::panic::catch_unwind(|| {
                        (request.host.as_str(), request.port)
                            .to_socket_addrs()
                            .map(take_resolved_addresses)
                    })
                    .unwrap_or_else(|_| Err(io::Error::other("bootstrap DNS worker panicked")));
                    worker_busy.store(false, Ordering::Release);
                    available.notify_one();
                    let _ = request.response.send(result);
                }
            })?;
        Ok(Self { requests, busy })
    }

    fn try_claim(&self) -> Option<DnsWorkerLease> {
        if self
            .busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return None;
        }

        Some(DnsWorkerLease {
            requests: self.requests.clone(),
            busy: self.busy.clone(),
        })
    }
}

impl DnsWorkerPool {
    async fn claim_worker(&self) -> io::Result<DnsWorkerLease> {
        loop {
            // Register before inspecting worker state so a completion between
            // the scan and await cannot be lost.
            let notified = self.available.notified();
            {
                let mut workers = self
                    .workers
                    .lock()
                    .map_err(|_| io::Error::other("bootstrap DNS worker pool lock is poisoned"))?;

                // Always scan from slot zero so sequential lookups reuse the
                // first worker. A new thread is created only when every
                // existing slot is still occupied by getaddrinfo.
                if let Some(lease) = workers.iter().find_map(DnsWorker::try_claim) {
                    return Ok(lease);
                }
                if workers.len() < MAX_DNS_WORKERS {
                    let worker = DnsWorker::spawn(workers.len(), Arc::clone(&self.available))?;
                    let lease = worker.try_claim().ok_or_else(|| {
                        io::Error::other("new bootstrap DNS worker is unexpectedly busy")
                    })?;
                    workers.push(worker);
                    return Ok(lease);
                }
            }
            notified.await;
        }
    }

    async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        let worker = self.claim_worker().await?;

        let (response, receiver) = tokio::sync::oneshot::channel();
        if worker
            .requests
            .try_send(DnsRequest {
                host: host.to_owned(),
                port,
                response,
            })
            .is_err()
        {
            worker.busy.store(false, Ordering::Release);
            self.available.notify_one();
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "bootstrap DNS worker is unavailable",
            ));
        }
        receiver.await.map_err(|_| {
            io::Error::new(
                io::ErrorKind::BrokenPipe,
                "bootstrap DNS worker stopped before replying",
            )
        })?
    }

    #[cfg(test)]
    fn worker_count(&self) -> usize {
        self.workers.lock().unwrap().len()
    }
}

impl Default for DnsWorkerPool {
    fn default() -> Self {
        Self {
            workers: Mutex::new(Vec::new()),
            available: Arc::new(Notify::new()),
        }
    }
}

fn take_resolved_addresses(addresses: impl IntoIterator<Item = SocketAddr>) -> Vec<SocketAddr> {
    addresses.into_iter().take(MAX_RESOLVED_ADDRESSES).collect()
}

fn dns_worker_pool() -> &'static DnsWorkerPool {
    DNS_WORKER_POOL.get_or_init(DnsWorkerPool::default)
}

#[async_trait]
impl Resolver for SystemResolver {
    async fn resolve(&self, host: &str, port: u16) -> io::Result<ResolvedEndpoint> {
        if port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "server port is zero",
            ));
        }
        let mut addresses = if let Ok(ip) = host.parse::<IpAddr>() {
            vec![SocketAddr::new(ip, port)]
        } else {
            let addresses = dns_worker_pool().resolve(host, port).await?;
            if addresses.iter().any(|address| address.ip().is_loopback()) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "proxy server hostname resolved to a loopback address",
                ));
            }
            addresses
        };
        addresses.sort_unstable();
        addresses.dedup();
        if addresses.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "server did not resolve to an address",
            ));
        }
        Ok(ResolvedEndpoint {
            logical_host: host.to_owned(),
            port,
            addresses,
        })
    }
}

/// Result of querying the host platform for the local OS UID owning a TUN socket.
#[cfg(any(target_os = "android", test))]
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionOwnerUid {
    /// Host platform or protector does not support owner-UID resolution.
    Unavailable,
    /// Host resolved the socket to a concrete local UID.
    Resolved(u32),
    /// Host resolver ran but reported no visible owner (for example when the
    /// OS hides sockets outside the active VPN's configured UID scope).
    Unknown,
}

/// Platform hook invoked after socket creation and before connect.
pub trait SocketProtector: Send + Sync {
    fn protect(&self, socket: i32) -> io::Result<()>;

    /// An explicitly selected physical network `(registration_id, handle, revoked)`.
    /// Legacy protect callbacks supply no route ownership proof.
    #[cfg(target_os = "android")]
    #[doc(hidden)]
    fn bound_android_network(&self) -> Option<(i64, u64, CancellationToken)> {
        None
    }

    #[cfg(target_os = "android")]
    #[doc(hidden)]
    fn invalidate_bound_android_network(&self, _registration_id: i64) -> bool {
        false
    }

    #[cfg(target_os = "android")]
    #[doc(hidden)]
    fn update_bound_android_network(
        &self,
        _registration_id: i64,
        _new_network_handle: u64,
    ) -> Option<i64> {
        None
    }

    /// Resolves the local OS UID owning a TUN socket tuple when supported by
    /// the host platform (for example Android `ConnectivityManager.getConnectionOwnerUid`).
    #[cfg(any(target_os = "android", test))]
    #[doc(hidden)]
    fn connection_owner_uid(
        &self,
        _network: crate::config::Network,
        _source: SocketAddr,
        _destination: SocketAddr,
    ) -> ConnectionOwnerUid {
        ConnectionOwnerUid::Unavailable
    }
}

#[cfg(target_os = "android")]
#[link(name = "android")]
unsafe extern "C" {
    fn android_setsocknetwork(handle: u64, socket: libc::c_int) -> libc::c_int;
}

#[cfg(target_os = "android")]
fn android_network_revoked() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "Android network binding revoked",
    )
}

#[cfg(any(target_os = "android", test))]
const MAX_OWNER_UID_LOOKUPS: usize = 16;

/// Owns synchronous socket setup and its shutdown barrier. Platform/custom
/// work stays on blocking workers; verified Linux native setup may instead
/// hold the same owner through a short, typed executor-local operation.
/// A started syscall cannot be aborted; shutdown must wait for its result to
/// be delivered or destroyed before releasing any platform callback lease.
#[derive(Debug)]
struct SocketInitialization {
    closed: Mutex<bool>,
    cancellation: CancellationToken,
    // A graph owns only this child of the host's current network registration.
    // Synchronized on lookup so dynamic network rotation cancels the previous
    // child token and issues a fresh child for the newly bound network.
    #[cfg(target_os = "android")]
    android_network: Mutex<Option<(i64, u64, CancellationToken)>>,
    tasks: TaskTracker,
    submissions: Arc<Semaphore>,
    process_submissions: Arc<Semaphore>,
    #[cfg(any(target_os = "android", test))]
    owner_uid_submissions: Arc<Semaphore>,
}

impl Default for SocketInitialization {
    fn default() -> Self {
        Self {
            closed: Mutex::new(false),
            cancellation: CancellationToken::new(),
            #[cfg(target_os = "android")]
            android_network: Mutex::new(None),
            tasks: TaskTracker::new(),
            submissions: Arc::new(Semaphore::new(MAX_SOCKET_INITIALIZATIONS)),
            process_submissions: Arc::new(Semaphore::new(4)),
            #[cfg(any(target_os = "android", test))]
            owner_uid_submissions: Arc::new(Semaphore::new(MAX_OWNER_UID_LOOKUPS)),
        }
    }
}

#[must_use = "keep socket admission until setup has completed or failed"]
struct SocketAdmission {
    // Release observation, then the tracker token, then submission capacity.
    _observation: crate::resources::observation::Guard,
    _token: tokio_util::task::task_tracker::TaskTrackerToken,
    _permit: tokio::sync::OwnedSemaphorePermit,
    cancellation: CancellationToken,
}

impl SocketAdmission {
    fn check(&self) -> io::Result<()> {
        if self.cancellation.is_cancelled() {
            Err(socket_initialization_cancelled())
        } else {
            Ok(())
        }
    }
}

impl SocketInitialization {
    #[cfg(any(target_os = "linux", test))]
    async fn admit(&self) -> io::Result<SocketAdmission> {
        self.admit_with(&self.submissions).await
    }

    async fn admit_with(&self, capacity: &Arc<Semaphore>) -> io::Result<SocketAdmission> {
        let permit = tokio::select! {
            biased;
            () = self.cancellation.cancelled() => return Err(socket_initialization_cancelled()),
            permit = Arc::clone(capacity).acquire_owned() => {
                permit.map_err(|_| socket_initialization_cancelled())?
            }
        };
        let token = {
            let closed = self
                .closed
                .lock()
                .map_err(|_| io::Error::other("socket initialization lock is poisoned"))?;
            if *closed {
                return Err(socket_initialization_cancelled());
            }
            // TaskTracker::close permits new tokens. Register under the
            // same lock as begin_shutdown so Stop cannot miss this work.
            self.tasks.token()
        };
        Ok(SocketAdmission {
            _observation: track(ResourceKind::Task),
            _token: token,
            _permit: permit,
            cancellation: self.cancellation.clone(),
        })
    }

    async fn run<T, F>(&self, operation: F) -> io::Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&dyn Fn() -> io::Result<()>) -> io::Result<T> + Send + 'static,
    {
        self.run_with(&self.submissions, operation).await
    }

    async fn run_with<T, F>(&self, capacity: &Arc<Semaphore>, operation: F) -> io::Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&dyn Fn() -> io::Result<()>) -> io::Result<T> + Send + 'static,
    {
        let admission = self.admit_with(capacity).await?;
        let (response, receiver) = tokio::sync::oneshot::channel();
        // Drop the operation and its response before releasing admission,
        // including when Tokio aborts the blocking job before it starts.
        struct Job<T, F> {
            operation: F,
            response: tokio::sync::oneshot::Sender<io::Result<T>>,
            admission: SocketAdmission,
        }
        impl<T, F> Job<T, F>
        where
            F: FnOnce(&dyn Fn() -> io::Result<()>) -> io::Result<T>,
        {
            fn run(self) {
                let check = || {
                    self.admission.check()?;
                    if self.response.is_closed() {
                        return Err(socket_initialization_cancelled());
                    }
                    Ok(())
                };
                let result = check().and_then(|()| (self.operation)(&check));
                // Tokio must never retain a returned socket past admission.
                // A cancelled receiver destroys the result in this job.
                drop(self.response.send(result));
            }
        }
        let job = Job {
            operation,
            response,
            admission,
        };
        let task =
            tokio::task::spawn_blocking(crate::resources::observation::inherit_thread(move || {
                job.run()
            }));
        let abort = tokio_util::task::AbortOnDropHandle::new(task);
        let result = tokio::select! {
            biased;
            () = self.cancellation.cancelled() => return Err(socket_initialization_cancelled()),
            result = receiver => result.map_err(|_| io::Error::other("socket initialization task failed"))?,
        };
        // Wait for the blocking job epilogue to release SocketAdmission before
        // returning so callers do not overlap a finished init guard with new tasks.
        let _ = abort.await;
        result
    }

    fn begin_shutdown(&self) {
        let mut closed = self
            .closed
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        *closed = true;
        self.cancellation.cancel();
        #[cfg(target_os = "android")]
        if let Some((_, _, revoked)) = self
            .android_network
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .as_ref()
        {
            revoked.cancel();
        }
        self.submissions.close();
        self.tasks.close();
    }

    async fn shutdown(&self) {
        self.begin_shutdown();
        self.tasks.wait().await;
    }
}

fn socket_initialization_cancelled() -> io::Error {
    io::Error::new(
        io::ErrorKind::Interrupted,
        "socket initialization cancelled",
    )
}

fn new_plain_tcp_socket(ipv6: bool) -> io::Result<TcpSocket> {
    if ipv6 {
        TcpSocket::new_v6()
    } else {
        TcpSocket::new_v4()
    }
}

#[derive(Debug, Clone, Copy)]
struct SourceBinding {
    ipv4: Option<Ipv4Addr>,
    ipv6: Option<Ipv6Addr>,
}

#[cfg(all(windows, feature = "windows-uwp"))]
#[derive(Debug, Clone, Copy)]
struct InterfaceBinding {
    ipv4: Option<(Ipv4Addr, NonZeroU32)>,
    ipv6: Option<(Ipv6Addr, NonZeroU32)>,
}

#[cfg(all(windows, feature = "windows-uwp", feature = "interop-test"))]
#[derive(Clone)]
struct TestIpv4Egress {
    destinations: Arc<[Ipv4Addr]>,
    binding: (Ipv4Addr, NonZeroU32),
}

#[derive(Clone)]
pub struct Dialer {
    tfo: bool,
    mptcp: bool,
    egress: crate::config::EgressOptions,
    dns_sources: Arc<crate::dns::source::NetworkSources>,
    dns_binding: Option<crate::dns::source::DnsBinding>,
    dns_tun_interface: Option<Arc<str>>,
    #[cfg(all(windows, feature = "windows-uwp"))]
    physical_adapter: Option<Arc<str>>,
    #[cfg(all(target_os = "linux", feature = "tun"))]
    linux_policy: Option<Arc<crate::platform::linux_network::SocketPolicy>>,
    #[cfg(all(windows, any(feature = "windows-uwp", feature = "windows-wintun")))]
    windows_egress: Option<Arc<crate::egress::EgressManager>>,
    #[cfg(all(feature = "tun", any(target_os = "linux", windows)))]
    pub(crate) bound_path: Option<crate::egress::Lease>,
    #[cfg(any(
        feature = "invoke",
        all(
            feature = "tun",
            any(target_os = "linux", target_vendor = "apple", windows, test)
        )
    ))]
    connection_reset: Option<Arc<crate::egress::ConnectionReset>>,
    ip_version: crate::config::IpVersion,
    connections: crate::config::ConnectionSettings,
    initialization: Arc<SocketInitialization>,
    protector: Option<Arc<dyn SocketProtector>>,
    #[cfg(target_os = "android")]
    bind_direct_tcp: bool,
    #[cfg(all(target_os = "android", feature = "outbound-mieru"))]
    pub(crate) proxy_tcp_notsent_lowat: Option<u32>,
    // Physical legs of a registered proxy graph bind both TCP and carrier UDP.
    #[cfg(all(target_os = "android", feature = "inbound-http", feature = "tun"))]
    bind_proxy_sockets: bool,
    // One per-attempt registration snapshot so socket pinning and revocation
    // wrappers always refer to the same Android network even across rotations.
    #[cfg(target_os = "android")]
    pinned_android_network: Option<(u64, CancellationToken)>,
    source_binding: Option<SourceBinding>,
    #[cfg(all(target_vendor = "apple", feature = "inbound-http", feature = "tun"))]
    http_bound_interface: Option<u32>,
    #[cfg(all(windows, feature = "windows-uwp"))]
    interface_binding: Option<InterfaceBinding>,
    #[cfg(all(windows, feature = "windows-uwp"))]
    windows_route_epoch: Option<Arc<crate::windows::route_epoch::WindowsRouteEpoch>>,
    #[cfg(all(windows, feature = "windows-uwp", feature = "interop-test"))]
    test_ipv4_egress: Option<TestIpv4Egress>,
    ipv6: bool,
    connect_timeout: Duration,
}

impl std::fmt::Debug for Dialer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug = formatter.debug_struct("Dialer");
        debug
            .field("has_dns_binding", &self.dns_binding.is_some())
            .field("has_protector", &self.protector.is_some())
            .field("source_binding", &self.source_binding);
        #[cfg(all(windows, feature = "windows-uwp"))]
        debug.field("interface_binding", &self.interface_binding);
        debug
            .field("tfo", &self.tfo)
            .field("mptcp", &self.mptcp)
            .field("ipv6", &self.ipv6)
            .field("connect_timeout", &self.connect_timeout)
            .finish()
    }
}

impl Default for Dialer {
    fn default() -> Self {
        Self {
            tfo: false,
            mptcp: false,
            egress: Default::default(),
            dns_sources: Arc::new(crate::dns::source::NetworkSources::default()),
            dns_binding: None,
            dns_tun_interface: None,
            #[cfg(all(windows, feature = "windows-uwp"))]
            physical_adapter: None,
            #[cfg(all(target_os = "linux", feature = "tun"))]
            linux_policy: None,
            #[cfg(all(windows, any(feature = "windows-uwp", feature = "windows-wintun")))]
            windows_egress: None,
            #[cfg(all(feature = "tun", any(target_os = "linux", windows)))]
            bound_path: None,
            #[cfg(any(
                feature = "invoke",
                all(
                    feature = "tun",
                    any(target_os = "linux", target_vendor = "apple", windows, test)
                )
            ))]
            connection_reset: None,
            ip_version: crate::config::IpVersion::Dual,
            connections: crate::config::ConnectionSettings::default(),
            initialization: Arc::new(SocketInitialization::default()),
            protector: None,
            #[cfg(target_os = "android")]
            bind_direct_tcp: false,
            #[cfg(all(target_os = "android", feature = "outbound-mieru"))]
            proxy_tcp_notsent_lowat: None,
            #[cfg(all(target_os = "android", feature = "inbound-http", feature = "tun"))]
            bind_proxy_sockets: false,
            #[cfg(target_os = "android")]
            pinned_android_network: None,
            source_binding: None,
            #[cfg(all(target_vendor = "apple", feature = "inbound-http", feature = "tun"))]
            http_bound_interface: None,
            #[cfg(all(windows, feature = "windows-uwp"))]
            interface_binding: None,
            #[cfg(all(windows, feature = "windows-uwp"))]
            windows_route_epoch: None,
            #[cfg(all(windows, feature = "windows-uwp", feature = "interop-test"))]
            test_ipv4_egress: None,
            ipv6: true,
            connect_timeout: Duration::from_secs(10),
        }
    }
}

impl Dialer {
    /// Only immutable direct egress may donate a private active H2 connection.
    #[cfg(feature = "outbound-vless")]
    pub(crate) fn permits_static_h2_reuse(&self) -> bool {
        self.permits_static_http_reuse()
    }
    #[cfg(feature = "inbound-http")]
    pub(crate) fn http_reuse_cancelled(&self) -> bool {
        self.initialization.cancellation.is_cancelled()
    }
    #[cfg(any(feature = "outbound-vless", feature = "inbound-http"))]
    pub(crate) fn permits_static_http_reuse(&self) -> bool {
        self.protector.is_none() && self.permits_static_http_path()
    }

    #[cfg(feature = "inbound-http")]
    pub(crate) fn permits_static_direct_http_reuse(&self) -> bool {
        #[cfg(target_os = "android")]
        if let Some((_, revoked)) = self.bound_android_network() {
            return !revoked.is_cancelled() && self.permits_static_http_path();
        }
        self.permits_static_http_reuse()
    }

    #[cfg(any(feature = "outbound-vless", feature = "inbound-http"))]
    fn permits_static_http_path(&self) -> bool {
        self.egress.interface.is_none() && self.permits_static_http_path_with_interface()
    }

    #[cfg(any(feature = "outbound-vless", feature = "inbound-http"))]
    fn permits_static_http_path_with_interface(&self) -> bool {
        // Android's protected sockets use ordinary TCP. A live network registration
        // pins that fallback for the lifetime of the reusable connection.
        #[cfg(target_os = "android")]
        let mptcp_changes_path = self.mptcp
            && self
                .registered_android_network()
                .is_none_or(|(_, revoked)| revoked.is_cancelled());
        #[cfg(not(target_os = "android"))]
        let mptcp_changes_path = self.mptcp && !cfg!(target_vendor = "apple");
        let allowed = self.dns_binding.is_none()
            && self.source_binding.is_none()
            && !mptcp_changes_path
            && self.ip_version == crate::config::IpVersion::Dual;
        #[cfg(all(windows, feature = "windows-uwp"))]
        let allowed =
            allowed && self.physical_adapter.is_none() && self.interface_binding.is_none();
        #[cfg(all(target_os = "linux", feature = "tun"))]
        let allowed = allowed
            && !self
                .linux_policy
                .as_ref()
                .is_some_and(|policy| policy.detects_interface());
        #[cfg(all(windows, any(feature = "windows-uwp", feature = "windows-wintun")))]
        let allowed = allowed && self.windows_egress.is_none();
        allowed
    }

    #[cfg(all(target_os = "android", feature = "inbound-http", feature = "tun"))]
    pub(crate) fn with_bound_proxy_sockets(&self, peer: SocketAddr) -> Self {
        let mut dialer = self.clone();
        dialer.pinned_android_network = None;
        dialer.bind_proxy_sockets = !peer.ip().is_loopback()
            && self.egress.routing_mark == 0
            && !self.connections.dialer_ip4p_convert
            && self.permits_static_http_path()
            && self.registered_android_network().is_some();
        dialer
    }

    #[cfg(all(target_os = "android", feature = "inbound-http", feature = "tun"))]
    pub(crate) fn pin_proxy_network(&self) -> io::Result<(Self, Option<CancellationToken>)> {
        if !self.bind_proxy_sockets {
            return Ok((self.clone(), None));
        }
        let (handle, revoked) = match &self.pinned_android_network {
            Some(pinned) => pinned.clone(),
            None => self
                .registered_android_network()
                .ok_or_else(android_network_revoked)?,
        };
        if revoked.is_cancelled() {
            return Err(android_network_revoked());
        }
        let mut dialer = self.clone();
        dialer.pinned_android_network = Some((handle, revoked.clone()));
        Ok((dialer, Some(revoked)))
    }

    #[cfg(all(target_os = "android", feature = "inbound-http", feature = "tun"))]
    pub(crate) fn proxy_network_revocation(&self) -> Option<CancellationToken> {
        self.bind_proxy_sockets
            .then(|| {
                self.pinned_android_network
                    .as_ref()
                    .map(|(_, revoked)| revoked.clone())
                    .or_else(|| {
                        self.registered_android_network()
                            .map(|(_, revoked)| revoked)
                    })
            })
            .flatten()
    }

    #[cfg(all(target_os = "android", feature = "inbound-http", feature = "tun"))]
    pub(crate) fn http_network_registration(
        &self,
    ) -> Option<(crate::dispatch::HttpTcpReuseKey, CancellationToken)> {
        let (id, handle, revoked) = self.registered_android_network_with_id()?;
        let key = crate::dispatch::HttpTcpReuseKey::new((id, handle))
            .with_generation(self.initialization.clone());
        Some((key, revoked))
    }

    #[cfg(all(
        any(target_os = "linux", windows),
        feature = "inbound-http",
        feature = "tun"
    ))]
    pub(crate) fn prepare_bound_http_direct(&self, address: SocketAddr) -> Option<(Self, u32)> {
        if address.ip().is_loopback()
            || self.protector.is_some()
            || self.connections.dialer_ip4p_convert
            || self.tfo
            || self.mptcp
            || self.dns_binding.is_some()
            || self.source_binding.is_some()
            || self.ip_version != crate::config::IpVersion::Dual
            || self.http_reuse_cancelled()
        {
            return None;
        }
        let dialer = self.pin_egress(address).ok()?;
        let index = dialer.bound_path.as_ref()?.route().index;
        Some((dialer, index))
    }

    #[cfg(all(target_vendor = "apple", feature = "inbound-http", feature = "tun"))]
    pub(crate) fn prepare_bound_http_direct(&self, address: SocketAddr) -> Option<(Self, u32)> {
        if !address.is_ipv4()
            || address.ip().is_loopback()
            || self.protector.is_some()
            || self.egress.routing_mark != 0
            || self.connections.dialer_ip4p_convert
            || !self.permits_static_http_path_with_interface()
            || self.http_reuse_cancelled()
        {
            return None;
        }
        let interface = self.egress.interface.as_deref()?;
        let name = std::ffi::CString::new(interface).ok()?;
        let index = interface_index(&name).ok()?;
        let mut dialer = self.clone();
        dialer.http_bound_interface = Some(index);
        Some((dialer, index))
    }

    #[cfg(all(
        target_os = "linux",
        feature = "inbound-http",
        feature = "outbound-vless"
    ))]
    pub(crate) fn permits_static_mptcp_http_reuse(&self, address: SocketAddr) -> bool {
        !self.tfo
            && self.ip_version == crate::config::IpVersion::Dual
            && self.permits_mptcp()
            && !self.http_reuse_cancelled()
            && self.connected_address(address).is_ok()
    }

    #[cfg(feature = "outbound-vless")]
    pub(crate) fn h2_reuse_cancellation(&self) -> CancellationToken {
        self.initialization.cancellation.clone()
    }

    pub(crate) fn with_egress(mut self, options: &crate::config::EgressOptions) -> Self {
        self.egress = self.egress.overlay(options);
        self
    }

    pub(crate) fn validate_egress(&self) -> io::Result<()> {
        #[cfg(not(target_os = "linux"))]
        if self.egress.routing_mark != 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "routing-mark requires Linux",
            ));
        }
        #[cfg(not(any(
            target_os = "linux",
            target_vendor = "apple",
            all(windows, any(feature = "windows-uwp", feature = "windows-wintun"))
        )))]
        if self.egress.interface.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "interface-name binding is unavailable on this target",
            ));
        }
        Ok(())
    }
    pub(crate) fn with_dns_sources(
        mut self,
        sources: Arc<crate::dns::source::NetworkSources>,
    ) -> Self {
        self.dns_sources = sources;
        self
    }
    pub(crate) fn dns_sources(&self) -> Arc<crate::dns::source::NetworkSources> {
        self.dns_sources.clone()
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn with_dns_tun_interface(mut self, interface: Option<Arc<str>>) -> Self {
        self.dns_tun_interface = interface;
        self
    }
    pub(crate) fn dns_tun_interface(&self) -> Option<Arc<str>> {
        self.dns_tun_interface.clone()
    }
    pub(crate) fn for_dns_source(
        &self,
        binding: crate::dns::source::DnsBinding,
        endpoint: SocketAddr,
    ) -> io::Result<Self> {
        #[cfg(all(windows, feature = "windows-uwp"))]
        if self.windows_egress.is_none()
            && (self.physical_adapter.as_deref() != Some(binding.interface.as_ref())
                || self.interface_binding.is_none())
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "DNS source is outside the physical network binding",
            ));
        }
        #[cfg(all(windows, feature = "windows-uwp"))]
        if self.windows_egress.is_none()
            && let SocketAddr::V6(endpoint) = endpoint
            && endpoint.scope_id() != 0
            && self
                .interface_binding
                .and_then(|binding| binding.ipv6.map(|(_, index)| index.get()))
                != Some(endpoint.scope_id())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DNS source scope does not match its binding",
            ));
        }
        #[cfg(all(windows, feature = "windows-wintun"))]
        if self.windows_egress.is_none() {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let _ = endpoint;
        #[cfg(all(windows, not(any(feature = "windows-uwp", feature = "windows-wintun"))))]
        let _ = binding;
        #[cfg(all(windows, not(any(feature = "windows-uwp", feature = "windows-wintun"))))]
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "exact physical DNS interface binding is unavailable",
        ));
        #[cfg(target_os = "android")]
        {
            let Some((_, revoked)) = self.registered_android_network() else {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "exact physical DNS interface binding is unavailable",
                ));
            };
            if revoked.is_cancelled() {
                return Err(android_network_revoked());
            }
            let mut dialer = self.clone();
            dialer.bind_direct_tcp = true;
            dialer.dns_binding = Some(binding);
            Ok(dialer)
        }
        #[cfg(not(any(
            target_os = "android",
            all(windows, not(any(feature = "windows-uwp", feature = "windows-wintun")))
        )))]
        {
            let mut dialer = self.clone();
            dialer.dns_binding = Some(binding);
            Ok(dialer)
        }
    }
    #[cfg(all(windows, feature = "windows-uwp"))]
    pub(crate) fn with_physical_adapter(mut self, adapter: Arc<str>) -> Self {
        self.physical_adapter = Some(adapter);
        self
    }

    #[cfg(windows)]
    pub(crate) fn permits_windows_udp_send_batch(&self, peer: SocketAddr) -> bool {
        let address = peer.ip();
        if self.connections.quic.disable_gso
            || self.dns_binding.is_some()
            || peer.port() == 0
            || address.is_loopback()
            || address.is_unspecified()
            || address.is_multicast()
            || address != address.to_canonical()
            || matches!(peer, SocketAddr::V4(peer) if peer.ip().is_broadcast())
        {
            return false;
        }
        #[cfg(feature = "windows-uwp")]
        {
            // The first ordinary send still sets the source and interface on the
            // socket, including any scoped auxiliary binding selected by the Provider.
            let Some(binding) = self.interface_binding else {
                return false;
            };
            if self.physical_adapter.is_none() || self.egress.interface.is_some() {
                return false;
            }
            match peer {
                SocketAddr::V4(_) => binding.ipv4.is_some(),
                SocketAddr::V6(peer) => binding.ipv6.is_some_and(|(_, index)| {
                    peer.scope_id() == 0 || peer.scope_id() == index.get()
                }),
            }
        }
        #[cfg(all(feature = "windows-wintun", not(feature = "windows-uwp")))]
        {
            true
        }
        #[cfg(not(any(feature = "windows-uwp", feature = "windows-wintun")))]
        {
            false
        }
    }

    #[cfg(all(windows, feature = "windows-uwp"))]
    pub(crate) fn with_windows_route_epoch(
        mut self,
        epoch: Arc<crate::windows::route_epoch::WindowsRouteEpoch>,
    ) -> Self {
        self.windows_route_epoch = Some(epoch);
        self
    }

    #[cfg(all(windows, feature = "windows-uwp"))]
    pub(crate) fn has_windows_route_epoch(&self) -> bool {
        if self.windows_egress.is_some() {
            return false;
        }
        if self.tfo
            || self.mptcp
            || self.protector.is_some()
            || self.dns_binding.is_some()
            || self.source_binding.is_some()
            || self.egress.interface.is_some()
            || self.validate_egress().is_err()
            || self.initialization.cancellation.is_cancelled()
            || self
                .interface_binding
                .and_then(|binding| binding.ipv4)
                .is_none()
        {
            return false;
        }
        self.windows_route_epoch
            .as_ref()
            .is_some_and(|epoch| epoch.is_active())
    }

    #[cfg(all(windows, feature = "windows-uwp"))]
    pub(crate) fn windows_route_lease(
        &self,
        peer: SocketAddr,
    ) -> Option<crate::windows::route_epoch::WindowsRouteLease> {
        if self.windows_egress.is_some() {
            return None;
        }
        let SocketAddr::V4(ipv4) = peer else {
            return None;
        };
        let address = ipv4.ip();
        if ipv4.port() == 0
            || address.is_loopback()
            || address.is_unspecified()
            || address.is_multicast()
            || address.is_broadcast()
            || self.tfo
            || self.mptcp
            || self.protector.is_some()
            || self.dns_binding.is_some()
            || self.source_binding.is_some()
            || self.egress.interface.is_some()
            || self.validate_egress().is_err()
            || self.connected_address(peer).ok()? != peer
            || self.initialization.cancellation.is_cancelled()
        {
            return None;
        }
        let binding = self.interface_binding?;
        #[cfg(feature = "interop-test")]
        let binding = if self.uses_test_ipv4_egress(peer) {
            self.clone()
                .with_test_ipv4_binding_for(peer)
                .ok()?
                .interface_binding?
        } else {
            binding
        };
        let (source, index) = binding.ipv4?;
        if source == *address {
            return None;
        }
        self.windows_route_epoch
            .as_ref()?
            .lease(ipv4, source, index.get())
    }

    #[cfg(all(windows, any(feature = "windows-wintun", feature = "windows-uwp")))]
    pub(crate) fn physical_dns_adapter(&self) -> Option<Arc<str>> {
        if let Some(manager) = &self.windows_egress {
            let index = self
                .egress
                .interface
                .as_deref()
                .map(windows_egress::interface_index)
                .transpose()
                .ok()?
                .map(NonZeroU32::get);
            return manager.default_interface(index);
        }
        #[cfg(feature = "windows-uwp")]
        return self.physical_adapter.clone();
        #[cfg(not(feature = "windows-uwp"))]
        None
    }
    #[cfg(any(
        target_os = "linux",
        all(windows, any(feature = "windows-uwp", feature = "windows-wintun"))
    ))]
    pub(crate) async fn run_dns_discovery<T, F>(&self, operation: F) -> io::Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&dyn Fn() -> io::Result<()>) -> io::Result<T> + Send + 'static,
    {
        self.initialization.run(operation).await
    }
    #[cfg(unix)]
    fn apply_socket_policy(
        &self,
        socket: &impl AsRawFd,
        destination: SocketAddr,
    ) -> io::Result<()> {
        self.validate_egress()?;
        #[cfg(target_os = "android")]
        if self.dns_binding.is_some() {
            // Android binds DNS source sockets to the host-selected physical
            // Network via `android_setsocknetwork` in `protect_and_pin_android_socket`.
            return Ok(());
        }
        #[cfg(all(target_vendor = "apple", feature = "inbound-http", feature = "tun"))]
        if self.http_bound_interface.is_some()
            && (!destination.is_ipv4() || destination.ip().is_loopback())
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if destination.ip().is_loopback() && self.dns_binding.is_none() {
            // Local proxies must remain reachable when a physical default
            // interface is selected. Keep native TUN's private isolation.
            #[cfg(all(target_os = "linux", feature = "tun"))]
            if let Some(policy) = &self.linux_policy {
                return policy.apply(socket, destination, 0, None, None);
            }
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        if self.egress.routing_mark != 0 {
            let value = self.egress.routing_mark;
            // SAFETY: the live socket and u32 match Linux SO_MARK.
            if unsafe {
                libc::setsockopt(
                    socket.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_MARK,
                    (&raw const value).cast(),
                    std::mem::size_of_val(&value) as libc::socklen_t,
                )
            } < 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        let binding = self.dns_binding.clone().or_else(|| {
            self.egress
                .interface
                .clone()
                .map(|interface| crate::dns::source::DnsBinding {
                    interface,
                    interface_index: None,
                })
        });
        let Some(binding) = binding else {
            #[cfg(all(target_os = "linux", feature = "tun"))]
            if let Some(policy) = &self.linux_policy {
                return policy.apply(
                    socket,
                    destination,
                    self.egress.routing_mark,
                    None,
                    self.bound_path.as_ref(),
                );
            }
            return Ok(());
        };
        let name = std::ffi::CString::new(binding.interface.as_ref())
            .map_err(|_| io::ErrorKind::InvalidInput)?;
        let index = interface_index(&name)?;
        #[cfg(all(target_vendor = "apple", feature = "inbound-http", feature = "tun"))]
        if self
            .http_bound_interface
            .is_some_and(|expected| expected != index)
        {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "HTTP outbound interface index changed",
            ));
        }
        if binding
            .interface_index
            .is_some_and(|expected| expected.get() != index)
        {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "DNS source interface generation changed",
            ));
        }
        if let SocketAddr::V6(address) = destination
            && address.scope_id() != 0
            && address.scope_id() != index
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DNS source scope does not match its interface",
            ));
        }
        #[cfg(all(target_os = "linux", feature = "tun"))]
        if let Some(policy) = &self.linux_policy {
            return policy.apply(
                socket,
                destination,
                self.egress.routing_mark,
                Some(binding.interface.as_ref()),
                self.bound_path.as_ref(),
            );
        }
        #[cfg(target_os = "linux")]
        let status = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                name.as_ptr().cast(),
                name.as_bytes_with_nul().len() as libc::socklen_t,
            )
        };
        #[cfg(target_vendor = "apple")]
        let status = {
            let (level, option) = if destination.is_ipv6() {
                (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF)
            } else {
                (libc::IPPROTO_IP, libc::IP_BOUND_IF)
            };
            // SAFETY: the option is a live u32 and socket is initialized here.
            unsafe {
                libc::setsockopt(
                    socket.as_raw_fd(),
                    level,
                    option,
                    (&raw const index).cast(),
                    std::mem::size_of_val(&index) as libc::socklen_t,
                )
            }
        };
        #[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
        {
            let _ = socket;
            Err(io::ErrorKind::Unsupported.into())
        }
        #[cfg(any(target_os = "linux", target_vendor = "apple"))]
        {
            if status < 0 {
                return Err(io::Error::last_os_error());
            }
            #[cfg(all(target_vendor = "apple", feature = "inbound-http", feature = "tun"))]
            if let Some(expected) = self.http_bound_interface {
                verify_ipv4_socket_interface(socket, expected)?;
            }
            Ok(())
        }
    }
    pub(crate) fn with_connections(mut self, settings: crate::config::ConnectionSettings) -> Self {
        self.connections = settings;
        self
    }
    pub(crate) fn connections(&self) -> crate::config::ConnectionSettings {
        self.connections
    }
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub(crate) fn with_linux_policy(
        mut self,
        policy: Arc<crate::platform::linux_network::SocketPolicy>,
    ) -> Self {
        self.linux_policy = Some(policy);
        self
    }

    /// Exact node policy: false does not inherit another node's TFO setting.
    pub(crate) fn with_tfo(mut self, tfo: bool) -> Self {
        self.tfo = tfo;
        self
    }

    pub(crate) fn with_mptcp(mut self, mptcp: bool) -> Self {
        self.mptcp = mptcp;
        self
    }

    pub(crate) fn with_ip_version(mut self, version: crate::config::IpVersion) -> Self {
        self.ip_version = version;
        self
    }
    pub(crate) fn ip_version(&self) -> crate::config::IpVersion {
        self.ip_version
    }
    pub(crate) fn ordered_addresses(&self, addresses: &[SocketAddr]) -> Vec<SocketAddr> {
        let mut addresses = addresses
            .iter()
            .copied()
            .filter(|address| self.ipv6 || address.is_ipv4())
            .collect();
        self.ip_version.order(&mut addresses);
        addresses
    }

    /// Connected TCP and explicitly opted-in UDP node endpoints use physical
    /// IP4P addresses before family/source/interface selection. Generic UDP
    /// ordering and bind_udp_for deliberately retain their original addresses.
    pub(crate) fn ordered_connected_addresses(&self, addresses: &[SocketAddr]) -> Vec<SocketAddr> {
        let mut addresses = addresses
            .iter()
            .filter_map(|address| self.connected_address(*address).ok())
            .collect();
        self.ip_version.order(&mut addresses);
        addresses
    }
    pub(crate) fn ip4p_loopback_restricted(&self) -> bool {
        #[cfg(all(windows, feature = "windows-uwp"))]
        {
            self.interface_binding.is_some()
        }
        #[cfg(not(all(windows, feature = "windows-uwp")))]
        {
            false
        }
    }
    pub(crate) fn connected_address(&self, original: SocketAddr) -> io::Result<SocketAddr> {
        let actual = self.connections.convert_ip4p_endpoint(original);
        preserve_ip4p_loopback(original, actual, !self.ip4p_loopback_restricted())?;
        self.require_permitted(actual)?;
        Ok(actual)
    }

    pub(crate) fn validate_connected_endpoint(
        &self,
        endpoint: &ResolvedEndpoint,
    ) -> io::Result<()> {
        if !self.connections.dialer_ip4p_convert {
            return Ok(());
        }
        let allow_loopback =
            endpoint.logical_host.parse::<IpAddr>().is_ok() && !self.ip4p_loopback_restricted();
        for original in &endpoint.addresses {
            preserve_ip4p_loopback(
                *original,
                self.connections.convert_ip4p_endpoint(*original),
                allow_loopback,
            )?;
        }
        Ok(())
    }

    /// Start a new owner for a Running Session or private measurement. Policy
    /// is retained, but stopping one graph must not close another session.
    pub(crate) fn with_fresh_initialization(mut self) -> Self {
        let initialization = SocketInitialization::default();
        #[cfg(target_os = "android")]
        let initialization = SocketInitialization {
            android_network: Mutex::new(
                self.protector
                    .as_ref()
                    .and_then(|protector| protector.bound_android_network())
                    .map(|(id, handle, revoked)| (id, handle, revoked.child_token())),
            ),
            ..initialization
        };
        self.initialization = Arc::new(initialization);
        self
    }

    pub(crate) fn begin_shutdown(&self) {
        self.initialization.begin_shutdown();
    }

    pub(crate) async fn shutdown(&self) {
        self.initialization.shutdown().await;
    }
    pub(crate) async fn process_identity(
        &self,
        query: crate::process::Query,
    ) -> io::Result<crate::process::Identity> {
        #[cfg(target_os = "android")]
        match self
            .connection_owner_uid(query.network, query.source, query.destination)
            .await
        {
            ConnectionOwnerUid::Resolved(uid) => {
                return Ok(crate::process::Identity {
                    uid: Some(uid),
                    name: None,
                    path: None,
                });
            }
            ConnectionOwnerUid::Unknown => return Ok(crate::process::Identity::default()),
            ConnectionOwnerUid::Unavailable => {}
        }
        self.inspect_process(move |check| crate::process::lookup(query, check))
            .await
    }

    #[cfg(any(target_os = "android", test))]
    pub(crate) async fn connection_owner_uid(
        &self,
        network: crate::config::Network,
        source: SocketAddr,
        destination: SocketAddr,
    ) -> ConnectionOwnerUid {
        let Some(protector) = self.protector.clone() else {
            return ConnectionOwnerUid::Unavailable;
        };
        let deadline = tokio::time::Instant::now() + Duration::from_millis(200);
        let lookup =
            self.initialization
                .run_with(&self.initialization.owner_uid_submissions, move |_| {
                    let owner = protector.connection_owner_uid(network, source, destination);
                    // Enforce the lookup deadline at blocking-call completion so a
                    // genuinely slow callback is rejected even if polling was
                    // delayed, without penalizing a fast lookup behind a slow send.
                    if tokio::time::Instant::now() < deadline {
                        Ok(owner)
                    } else {
                        Ok(ConnectionOwnerUid::Unknown)
                    }
                });
        match tokio::time::timeout_at(deadline, lookup).await {
            Ok(Ok(owner)) => owner,
            _ => ConnectionOwnerUid::Unknown,
        }
    }
    async fn inspect_process<F>(&self, operation: F) -> io::Result<crate::process::Identity>
    where
        F: FnOnce(&dyn Fn() -> io::Result<()>) -> io::Result<crate::process::Identity>
            + Send
            + 'static,
    {
        // Four ordinary simultaneous lookups wait briefly instead of silently
        // losing identity due to a single busy scanner. No detached waiter/task.
        let capacity = self.initialization.process_submissions.clone();
        let permit = tokio::select! {
            biased;
            () = self.initialization.cancellation.cancelled() => return Err(socket_initialization_cancelled()),
            permit = tokio::time::timeout(crate::process::LOOKUP_TIME, capacity.acquire_owned()) => {
                match permit { Ok(Ok(permit)) => permit, _ => return Ok(Default::default()) }
            }
        };
        let result = tokio::time::timeout(
            crate::process::LOOKUP_TIME,
            self.initialization.run(move |check| {
                let _permit = permit;
                operation(check)
            }),
        )
        .await;
        result
            .unwrap_or_else(|_| Ok(Default::default()))
            .or_else(|error| {
                if error.kind() == io::ErrorKind::Interrupted {
                    Err(error)
                } else {
                    Ok(Default::default())
                }
            })
    }

    #[must_use]
    pub(crate) const fn with_ipv6(mut self, ipv6: bool) -> Self {
        self.ipv6 = ipv6;
        self
    }

    #[must_use]
    pub fn with_protector(mut self, protector: Arc<dyn SocketProtector>) -> Self {
        #[cfg(target_os = "android")]
        let changes_network_scope = self
            .initialization
            .android_network
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .is_some()
            || protector.bound_android_network().is_some();
        self.protector = Some(protector);
        #[cfg(target_os = "android")]
        if changes_network_scope {
            return self.with_fresh_initialization();
        }
        self
    }

    #[cfg(target_os = "android")]
    pub(crate) const fn with_bound_direct_tcp(mut self) -> Self {
        self.bind_direct_tcp = true;
        self
    }

    #[cfg(target_os = "android")]
    pub(crate) fn bound_android_network(&self) -> Option<(u64, CancellationToken)> {
        #[cfg(all(feature = "inbound-http", feature = "tun"))]
        if self.bind_proxy_sockets {
            return self
                .pinned_android_network
                .clone()
                .or_else(|| self.registered_android_network());
        }
        self.bind_direct_tcp
            .then(|| {
                self.pinned_android_network
                    .clone()
                    .or_else(|| self.registered_android_network())
            })
            .flatten()
    }

    #[cfg(target_os = "android")]
    fn registered_android_network_with_id(&self) -> Option<(i64, u64, CancellationToken)> {
        let protector = self.protector.as_ref()?;
        // Keep lock order consistent with `SocketInitialization::begin_shutdown`
        // (`closed` -> `android_network`) and read the protector snapshot while
        // holding `android_network` so concurrent rotations cannot replace a
        // newer cached registration with an older snapshot.
        let closed = self
            .initialization
            .closed
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let mut cached = self
            .initialization
            .android_network
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let (id, handle, parent_revoked) = protector.bound_android_network()?;
        if *closed {
            if let Some((cached_id, cached_handle, revoked)) = cached.as_ref() {
                return Some((*cached_id, *cached_handle, revoked.clone()));
            }
            let cancelled = CancellationToken::new();
            cancelled.cancel();
            return Some((id, handle, cancelled));
        }
        if let Some((cached_id, cached_handle, cached_revoked)) = cached.as_ref()
            && *cached_id == id
            && *cached_handle == handle
        {
            return Some((*cached_id, *cached_handle, cached_revoked.clone()));
        }
        if let Some((_, _, previous)) = cached.take() {
            previous.cancel();
        }
        let child = parent_revoked.child_token();
        *cached = Some((id, handle, child.clone()));
        Some((id, handle, child))
    }

    #[cfg(target_os = "android")]
    fn registered_android_network(&self) -> Option<(u64, CancellationToken)> {
        self.registered_android_network_with_id()
            .map(|(_, handle, revoked)| (handle, revoked))
    }

    #[cfg(target_os = "android")]
    pub(crate) fn dns_udp_network_revocation(&self) -> Option<CancellationToken> {
        self.registered_android_network()
            .map(|(_, revoked)| revoked)
    }

    #[must_use]
    pub const fn with_source_ip(mut self, source_ip: IpAddr) -> Self {
        self.source_binding = Some(match source_ip {
            IpAddr::V4(ipv4) => SourceBinding {
                ipv4: Some(ipv4),
                ipv6: None,
            },
            IpAddr::V6(ipv6) => SourceBinding {
                ipv4: None,
                ipv6: Some(ipv6),
            },
        });
        #[cfg(all(windows, feature = "windows-uwp"))]
        {
            self.interface_binding = None;
        }
        self
    }

    #[cfg(all(windows, feature = "windows-uwp"))]
    #[must_use]
    pub(crate) const fn with_windows_interface(
        mut self,
        ipv4: Option<(Ipv4Addr, NonZeroU32)>,
        ipv6: Option<(Ipv6Addr, NonZeroU32)>,
    ) -> Self {
        self.source_binding = None;
        self.interface_binding = Some(InterfaceBinding { ipv4, ipv6 });
        self
    }

    #[cfg(all(windows, feature = "windows-uwp", feature = "interop-test"))]
    pub(crate) fn with_test_ipv4_egress(
        mut self,
        destinations: Vec<Ipv4Addr>,
        binding: (Ipv4Addr, NonZeroU32),
    ) -> Self {
        self.test_ipv4_egress = Some(TestIpv4Egress {
            destinations: destinations.into(),
            binding,
        });
        self
    }

    #[cfg(all(windows, feature = "windows-uwp", feature = "interop-test"))]
    fn test_ipv4_binding(&self, destination: SocketAddr) -> Option<(Ipv4Addr, NonZeroU32)> {
        let IpAddr::V4(address) = destination.ip().to_canonical() else {
            return None;
        };
        self.test_ipv4_egress.as_ref().and_then(|egress| {
            egress
                .destinations
                .contains(&address)
                .then_some(egress.binding)
        })
    }

    #[cfg(all(windows, feature = "windows-uwp", feature = "interop-test"))]
    fn with_test_ipv4_binding_for(mut self, destination: SocketAddr) -> io::Result<Self> {
        if let Some(binding) = self.test_ipv4_binding(destination) {
            if self.egress.interface.is_some()
                || self.dns_binding.is_some()
                || destination.is_ipv6()
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "test IPv4 egress requires a native IPv4 socket without a configured interface",
                ));
            }
            let interfaces = self.interface_binding.as_mut().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "test IPv4 egress requires a Provider binding",
                )
            })?;
            interfaces.ipv4 = Some(binding);
        }
        Ok(self)
    }

    #[cfg(all(windows, feature = "windows-uwp", feature = "interop-test"))]
    pub(crate) fn uses_test_ipv4_egress(&self, destination: SocketAddr) -> bool {
        self.test_ipv4_binding(destination).is_some()
    }

    #[must_use]
    pub const fn with_timeout(mut self, connect_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self
    }

    pub async fn connect(&self, endpoint: &ResolvedEndpoint) -> io::Result<PhysicalStream> {
        // DNS resolution may precede physical conversion; keep the resolver's
        // hostname -> loopback denial after decoding too. Literal loopback
        // nodes retain their existing exemption.
        self.validate_connected_endpoint(endpoint)?;
        let addresses = self.ordered_connected_addresses(&endpoint.addresses);
        self.guard_tcp_dial(&addresses, self.connect_candidates(endpoint, &addresses))
            .await
    }

    // One reset generation covers a full dial, including sequential retries
    // and a connected fallback waiting for its preferred address family.
    async fn guard_tcp_dial<T>(
        &self,
        addresses: &[SocketAddr],
        dial: impl Future<Output = io::Result<T>>,
    ) -> io::Result<T> {
        #[cfg(any(
            feature = "invoke",
            all(
                feature = "tun",
                any(target_os = "linux", target_vendor = "apple", windows, test)
            )
        ))]
        {
            let token = self.connection_reset.as_deref().and_then(|reset| {
                addresses
                    .iter()
                    .any(|address| reset.tracks_destination(address.ip()))
                    .then(|| reset.dial_token())
            });
            let cancelled = async {
                match &token {
                    Some(token) => token.cancelled().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                biased;
                () = cancelled => Err(io::ErrorKind::ConnectionAborted.into()),
                result = dial => if token.as_ref().is_some_and(CancellationToken::is_cancelled) {
                    Err(io::ErrorKind::ConnectionAborted.into())
                } else {
                    result
                },
            }
        }
        #[cfg(not(any(
            feature = "invoke",
            all(
                feature = "tun",
                any(target_os = "linux", target_vendor = "apple", windows, test)
            )
        )))]
        {
            let _ = addresses;
            dial.await
        }
    }

    async fn connect_candidates(
        &self,
        endpoint: &ResolvedEndpoint,
        addresses: &[SocketAddr],
    ) -> io::Result<PhysicalStream> {
        if self.connections.tcp_concurrent && !addresses.is_empty() {
            let preferred = match self.ip_version {
                crate::config::IpVersion::Ipv4Prefer => Some(false),
                crate::config::IpVersion::Ipv6Prefer => Some(true),
                _ => None,
            };
            // A successful fallback can still lose to the preferred family.
            // Only the returned socket belongs to the caller's carrier.
            let race = race_connections(addresses, preferred, |address| self.connect_one(address));
            #[cfg(any(
                feature = "invoke",
                all(
                    feature = "tun",
                    any(target_os = "linux", target_vendor = "apple", windows, test)
                )
            ))]
            {
                let winner = crate::resources::CarrierPaths::independent(race).await?;
                if let Some(path) = winner.path() {
                    path.check()?;
                    crate::resources::CarrierPaths::record(path);
                }
                return Ok(winner);
            }
            #[cfg(not(any(
                feature = "invoke",
                all(
                    feature = "tun",
                    any(target_os = "linux", target_vendor = "apple", windows, test)
                )
            )))]
            return race.await;
        }
        let mut last_error = None;
        for &address in addresses {
            match self.connect_one(address).await {
                Ok(stream) => return Ok(stream),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| {
            if endpoint.addresses.is_empty() {
                io::Error::new(io::ErrorKind::NotFound, "endpoint has no addresses")
            } else {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "endpoint has no permitted addresses",
                )
            }
        }))
    }

    /// Connects a direct TCP socket while applying the same platform protect
    /// hook and timeout used for the proxy-server dial path.
    pub async fn connect_address(&self, address: SocketAddr) -> io::Result<PhysicalStream> {
        self.guard_tcp_dial(&[address], self.connect_one(address))
            .await
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn permits_dns_udp_reuse(&self) -> bool {
        #[cfg(target_os = "linux")]
        let stable_egress = self.protector.is_none();
        // A revoked registration still belongs to its old pool. The stopped
        // pool rejects it instead of silently opening a new unbound socket.
        #[cfg(target_os = "android")]
        let stable_egress = self.registered_android_network().is_some();
        stable_egress
            && self.source_binding.is_none()
            && self.dns_binding.is_none()
            && self.egress.interface.is_none()
    }

    /// Creates a direct UDP socket for one destination and applies the
    /// platform protect or binding policy before exposing it to the caller.
    pub async fn bind_udp_for(&self, destination: SocketAddr) -> io::Result<PhysicalDatagram> {
        self.bind_udp_for_with_receive_buffer(destination, None)
            .await
    }

    pub(crate) async fn bind_udp_for_with_receive_buffer(
        &self,
        destination: SocketAddr,
        receive_buffer_size: Option<usize>,
    ) -> io::Result<PhysicalDatagram> {
        self.bind_udp_for_with_options(
            destination,
            UdpSocketOptions {
                receive_buffer: receive_buffer_size,
                #[cfg(target_vendor = "apple")]
                min_receive_buffer: None,
            },
        )
        .await
    }
    pub(crate) async fn bind_udp_for_with_options(
        &self,
        destination: SocketAddr,
        options: UdpSocketOptions,
    ) -> io::Result<PhysicalDatagram> {
        self.bind_udp(
            destination,
            options,
            #[cfg(target_os = "android")]
            false,
        )
        .await
    }

    #[cfg(target_os = "android")]
    pub(crate) async fn bind_dns_udp_for(
        &self,
        destination: SocketAddr,
    ) -> io::Result<PhysicalDatagram> {
        self.bind_udp(destination, UdpSocketOptions::default(), true)
            .await
    }

    #[cfg(any(
        feature = "invoke",
        all(
            feature = "tun",
            any(target_os = "linux", target_vendor = "apple", windows, test)
        )
    ))]
    pub(super) fn configured_source_ip(&self, destination: SocketAddr) -> Option<IpAddr> {
        let binding = self.source_binding?;
        if destination.is_ipv6() {
            binding.ipv6.map(IpAddr::V6)
        } else {
            binding.ipv4.map(IpAddr::V4)
        }
    }

    #[cfg(all(
        target_vendor = "apple",
        any(
            feature = "outbound-masque",
            feature = "outbound-wireguard",
            feature = "outbound-tuic"
        )
    ))]
    pub(crate) async fn bind_connected_udp_for_with_options(
        &self,
        destination: SocketAddr,
        options: UdpSocketOptions,
    ) -> io::Result<PhysicalDatagram> {
        #[cfg(any(
            feature = "invoke",
            all(
                feature = "tun",
                any(target_os = "linux", target_vendor = "apple", windows, test)
            )
        ))]
        let reset_dial = self
            .connection_reset
            .as_deref()
            .filter(|reset| reset.tracks_destination(destination.ip()))
            .map(crate::egress::ConnectionReset::dial_guard);
        let operation = async {
            let socket = self.bind_udp_socket(destination, options).await?;
            socket.connect(destination).await?;
            #[cfg(any(
                feature = "invoke",
                all(
                    feature = "tun",
                    any(target_os = "linux", target_vendor = "apple", windows, test)
                )
            ))]
            let socket = if socket.path().is_none()
                && let Some(reset) = self.connection_reset.as_deref()
                && let Some((generation, _)) = reset_dial.as_ref()
            {
                let local_ip = socket
                    .local_addr()
                    .ok()
                    .map(|addr| addr.ip())
                    .filter(|ip| !ip.is_unspecified());
                let lease = reset
                    .lease_if_current(*generation, local_ip)
                    .ok_or_else(|| io::Error::from(io::ErrorKind::ConnectionAborted))?;
                socket.track_path(Some(lease))?
            } else {
                socket
            };
            Ok(socket)
        };
        #[cfg(any(
            feature = "invoke",
            all(
                feature = "tun",
                any(target_os = "linux", target_vendor = "apple", windows, test)
            )
        ))]
        if let Some((_, dial_token)) = reset_dial.as_ref() {
            return tokio::select! {
                biased;
                () = dial_token.cancelled() => Err(io::ErrorKind::ConnectionAborted.into()),
                result = operation => {
                    if dial_token.is_cancelled() {
                        Err(io::ErrorKind::ConnectionAborted.into())
                    } else {
                        result
                    }
                }
            };
        }
        operation.await
    }

    async fn bind_udp(
        &self,
        destination: SocketAddr,
        options: UdpSocketOptions,
        #[cfg(target_os = "android")] bind_registered_dns_network: bool,
    ) -> io::Result<PhysicalDatagram> {
        #[cfg(any(
            feature = "invoke",
            all(
                feature = "tun",
                any(target_os = "linux", target_vendor = "apple", windows, test)
            )
        ))]
        let reset_dial = self
            .connection_reset
            .as_deref()
            .filter(|reset| reset.tracks_destination(destination.ip()))
            .map(crate::egress::ConnectionReset::dial_guard);
        let operation = async {
            #[cfg(all(feature = "tun", any(target_os = "linux", windows)))]
            let socket = {
                let pinned = self.pin_egress(destination)?;
                let socket = pinned
                    .guard_setup(pinned.bind_udp_socket(destination, options))
                    .await?;
                socket.track_path(pinned.bound_path)?
            };
            #[cfg(not(all(feature = "tun", any(target_os = "linux", windows))))]
            let socket = self
                .bind_udp_socket(
                    destination,
                    options,
                    #[cfg(target_os = "android")]
                    bind_registered_dns_network,
                )
                .await?;
            #[cfg(any(
                feature = "invoke",
                all(
                    feature = "tun",
                    any(target_os = "linux", target_vendor = "apple", windows, test)
                )
            ))]
            let socket = if socket.path().is_none()
                && let Some(reset) = self.connection_reset.as_deref()
                && let Some((generation, _)) = reset_dial.as_ref()
            {
                let local_ip = socket
                    .local_addr()
                    .ok()
                    .map(|addr| addr.ip())
                    .filter(|ip| !ip.is_unspecified());
                let lease = reset
                    .lease_if_current(*generation, local_ip)
                    .ok_or_else(|| io::Error::from(io::ErrorKind::ConnectionAborted))?;
                socket.track_path(Some(lease))?
            } else {
                socket
            };
            Ok(socket)
        };
        #[cfg(any(
            feature = "invoke",
            all(
                feature = "tun",
                any(target_os = "linux", target_vendor = "apple", windows, test)
            )
        ))]
        if let Some((_, dial_token)) = reset_dial.as_ref() {
            return tokio::select! {
                biased;
                () = dial_token.cancelled() => Err(io::ErrorKind::ConnectionAborted.into()),
                result = operation => {
                    if dial_token.is_cancelled() {
                        Err(io::ErrorKind::ConnectionAborted.into())
                    } else {
                        result
                    }
                }
            };
        }
        operation.await
    }

    async fn bind_udp_socket(
        &self,
        destination: SocketAddr,
        options: UdpSocketOptions,
        #[cfg(target_os = "android")] bind_registered_dns_network: bool,
    ) -> io::Result<PhysicalDatagram> {
        self.require_permitted(destination)?;
        self.validate_egress()?;
        #[cfg(target_os = "linux")]
        if self.permits_plain_native_socket_setup() {
            return self
                .bind_plain_native_udp_socket(
                    destination,
                    self.udp_bind_address(destination)?,
                    options,
                )
                .await;
        }
        let dialer = self.clone();
        #[cfg(all(windows, feature = "windows-uwp", feature = "interop-test"))]
        let dialer = dialer.with_test_ipv4_binding_for(destination)?;
        let bind_address = dialer.udp_bind_address(destination)?;
        let (socket, guard) = self
            .initialization
            .run(move |check| {
                dialer.configure_udp_socket(
                    destination,
                    bind_address,
                    options,
                    check,
                    #[cfg(target_os = "android")]
                    bind_registered_dns_network,
                )
            })
            .await?;
        Ok(ObservedIo::with_guard(UdpSocket::from_std(socket)?, guard))
    }

    fn udp_bind_address(&self, destination: SocketAddr) -> io::Result<SocketAddr> {
        Ok(self
            .source_address_for(destination)?
            .unwrap_or_else(|| wildcard_address(destination.is_ipv6())))
    }

    fn configure_udp_socket(
        &self,
        destination: SocketAddr,
        bind_address: SocketAddr,
        options: UdpSocketOptions,
        check: &dyn Fn() -> io::Result<()>,
        #[cfg(target_os = "android")] bind_registered_dns_network: bool,
    ) -> io::Result<(std::net::UdpSocket, crate::resources::observation::Guard)> {
        let socket = Socket::new(
            if destination.is_ipv6() {
                Domain::IPV6
            } else {
                Domain::IPV4
            },
            Type::DGRAM,
            Some(Protocol::UDP),
        )?;
        let guard = track(ResourceKind::Socket);
        check()?;
        #[cfg(all(windows, feature = "windows-uwp"))]
        self.apply_interface_binding(socket.as_raw_socket(), destination)?;
        #[cfg(all(windows, any(feature = "windows-uwp", feature = "windows-wintun")))]
        self.apply_configured_interface(socket.as_raw_socket(), destination)?;
        socket.bind(&bind_address.into())?;
        // Buffer sizing is a performance hint. Keep this same
        // owned socket and its platform policy if the OS refuses it.
        // socket2 converts usize to c_int, so skip invalid hints.
        if let Some(size) = options
            .receive_buffer
            .filter(|&size| size > 0 && size <= i32::MAX as usize)
        {
            let _ = socket.set_recv_buffer_size(size);
        }
        #[cfg(target_vendor = "apple")]
        if options.receive_buffer.is_none()
            && let Some(minimum) = options.min_receive_buffer
            && let Ok(before) = socket.recv_buffer_size()
            && before < minimum
        {
            let _ = socket.set_recv_buffer_size(minimum);
        }
        socket.set_nonblocking(true)?;
        check()?;
        #[cfg(target_os = "android")]
        {
            let network = {
                #[cfg(all(feature = "inbound-http", feature = "tun"))]
                let pinned = self
                    .bind_proxy_sockets
                    .then(|| self.pinned_android_network.clone())
                    .flatten();
                #[cfg(not(all(feature = "inbound-http", feature = "tun")))]
                let pinned: Option<(u64, CancellationToken)> = None;
                if let Some(pinned) = pinned {
                    Some(pinned)
                } else {
                    let mut bind_network =
                        bind_registered_dns_network || self.dns_binding.is_some();
                    #[cfg(all(feature = "inbound-http", feature = "tun"))]
                    {
                        bind_network |= self.bind_proxy_sockets;
                    }
                    if bind_network {
                        Some(
                            self.registered_android_network()
                                .ok_or_else(android_network_revoked)?,
                        )
                    } else {
                        None
                    }
                }
            };
            self.protect_and_pin_android_socket(&socket, network)?;
        }
        #[cfg(not(target_os = "android"))]
        self.protect_socket(&socket)?;
        #[cfg(unix)]
        self.apply_socket_policy(&socket, destination)?;
        check()?;
        Ok((std::net::UdpSocket::from(socket), guard))
    }

    fn source_address_for(&self, destination: SocketAddr) -> io::Result<Option<SocketAddr>> {
        #[cfg(all(windows, feature = "windows-uwp"))]
        if self.interface_binding.is_some() && destination.ip().is_loopback() {
            return Ok(Some(loopback_address(destination.is_ipv6())));
        }
        #[cfg(all(feature = "tun", any(target_os = "linux", windows)))]
        if let Some(path) = &self.bound_path {
            path.check()?;
            return Ok(Some(SocketAddr::new(path.route().address, 0)));
        }
        self.source_address(destination.is_ipv6())
    }

    fn source_address(&self, ipv6: bool) -> io::Result<Option<SocketAddr>> {
        #[cfg(all(windows, feature = "windows-uwp"))]
        if let Some(binding) = self.interface_binding {
            let source_ip = if ipv6 {
                binding.ipv6.map(|(ip, _)| IpAddr::V6(ip))
            } else {
                binding.ipv4.map(|(ip, _)| IpAddr::V4(ip))
            };
            return source_ip.map(|ip| SocketAddr::new(ip, 0)).map_or_else(
                || {
                    Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "no physical interface is bound for the destination address family",
                    ))
                },
                |address| Ok(Some(address)),
            );
        }
        let Some(binding) = self.source_binding else {
            return Ok(None);
        };
        let source_ip = if ipv6 {
            binding.ipv6.map(IpAddr::V6)
        } else {
            binding.ipv4.map(IpAddr::V4)
        };
        source_ip.map(|ip| SocketAddr::new(ip, 0)).map_or_else(
            || {
                Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "no source IP is bound for the destination address family",
                ))
            },
            |address| Ok(Some(address)),
        )
    }

    #[cfg(all(windows, feature = "windows-uwp"))]
    fn apply_interface_binding(
        &self,
        socket: RawSocket,
        destination: SocketAddr,
    ) -> io::Result<()> {
        let Some(binding) = self.interface_binding else {
            return Ok(());
        };
        if destination.ip().is_loopback() {
            return Ok(());
        }
        let ipv6 = destination.is_ipv6();
        let index = if ipv6 {
            binding.ipv6.map(|(_, index)| index)
        } else {
            binding.ipv4.map(|(_, index)| index)
        }
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "no interface index is bound for the destination address family",
            )
        })?;
        let value = interface_option_value(index, ipv6);
        let (level, option) = if ipv6 {
            (IPPROTO_IPV6.0, IPV6_UNICAST_IF)
        } else {
            (IPPROTO_IP.0, IP_UNICAST_IF)
        };
        let socket = usize::try_from(socket)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid Windows socket"))?;
        // SAFETY: `socket` is live for the call and `value` is the required DWORD.
        if unsafe { setsockopt(SOCKET(socket), level, option, Some(&value)) } == SOCKET_ERROR {
            // SAFETY: this immediately reads the calling thread's WinSock error.
            return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }.0));
        }
        Ok(())
    }

    // Returns explicitly pending single-address I/O and the converted physical
    // address. Ordinary connect()/address races keep their eager TCP contract.
    #[cfg(target_os = "linux")]
    pub(crate) async fn prepare_tcp_fast_open(
        &self,
        address: SocketAddr,
        deadline: tokio::time::Instant,
    ) -> io::Result<(ObservedIo<fast_open::PendingFastOpen>, SocketAddr)> {
        let deadline = deadline.min(tokio::time::Instant::now() + self.connect_timeout);
        let converted = self.connected_address(address)?;
        #[cfg(all(feature = "tun", any(target_os = "linux", windows)))]
        let pinned = self.pin_egress(converted)?;
        #[cfg(not(all(feature = "tun", any(target_os = "linux", windows))))]
        let pinned = self;
        #[cfg(any(feature = "invoke", feature = "tun"))]
        let reset_dial = self
            .connection_reset
            .as_deref()
            .filter(|reset| reset.tracks_destination(converted.ip()))
            .map(crate::egress::ConnectionReset::dial_guard);
        let operation = async {
            let (socket, guard, address) = pinned.prepare_tcp_socket(address).await?;
            let stream = tokio_tfo::TfoStream::connect_with_socket(socket, address).await?;
            stream.set_nodelay(true)?;
            let stream = fast_open::PendingFastOpen::new(stream, deadline, &self.initialization)?;
            let stream = ObservedIo::with_guard(stream, guard);
            #[cfg(all(feature = "tun", any(target_os = "linux", windows)))]
            let stream = stream.track_path(pinned.bound_path.clone())?;
            #[cfg(any(feature = "invoke", feature = "tun"))]
            let stream = if stream.path().is_none()
                && let Some(reset) = self.connection_reset.as_deref()
                && let Some((generation, _)) = reset_dial.as_ref()
            {
                let local_ip = stream
                    .local_addr()
                    .ok()
                    .map(|addr| addr.ip())
                    .filter(|ip| !ip.is_unspecified());
                let lease = reset
                    .lease_if_current(*generation, local_ip)
                    .ok_or_else(|| io::Error::from(io::ErrorKind::ConnectionAborted))?;
                stream.track_path(Some(lease))?
            } else {
                stream
            };
            Ok((stream, address))
        };
        #[cfg(feature = "tun")]
        let operation = pinned.guard_setup(operation);
        #[cfg(any(feature = "invoke", feature = "tun"))]
        let operation = async {
            if let Some((_, dial_token)) = reset_dial.as_ref() {
                return tokio::select! {
                    biased;
                    () = dial_token.cancelled() => Err(io::ErrorKind::ConnectionAborted.into()),
                    result = operation => {
                        if dial_token.is_cancelled() {
                            Err(io::ErrorKind::ConnectionAborted.into())
                        } else {
                            result
                        }
                    }
                };
            }
            operation.await
        };
        tokio::select! {
            biased;
            () = self.initialization.cancellation.cancelled() => Err(socket_initialization_cancelled()),
            result = tokio::time::timeout_at(deadline, operation) => {
                result.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timed out"))?
            }
        }
    }

    async fn connect_one(&self, address: SocketAddr) -> io::Result<PhysicalStream> {
        #[cfg(all(feature = "tun", any(target_os = "linux", windows)))]
        let pinned = self.pin_egress(self.connected_address(address)?)?;
        #[cfg(target_os = "android")]
        let (pinned, android_network) = {
            let network = self.bound_android_network();
            let mut dialer = self.clone();
            dialer.pinned_android_network = network.clone();
            (dialer, network)
        };
        #[cfg(not(any(
            target_os = "android",
            all(feature = "tun", any(target_os = "linux", windows))
        )))]
        let pinned = self;
        #[cfg(any(
            feature = "invoke",
            all(
                feature = "tun",
                any(target_os = "linux", target_vendor = "apple", windows, test)
            )
        ))]
        let reset_generation = self
            .connection_reset
            .as_deref()
            .filter(|reset| reset.tracks_destination(address.ip()))
            .map(|reset| reset.dial_guard().0);
        let operation = async {
            let (socket, guard, address) = pinned.prepare_tcp_socket(address).await?;
            let stream = timeout(self.connect_timeout, socket.connect(address))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timed out"))??;
            // WinRT VPN egress already applies TCP_NODELAY before connecting.
            #[cfg(not(all(windows, feature = "windows-uwp")))]
            stream.set_nodelay(true)?;
            let stream = ObservedIo::with_guard(stream, guard);
            #[cfg(all(feature = "tun", any(target_os = "linux", windows)))]
            let stream = stream.track_path(pinned.bound_path.clone())?;
            #[cfg(any(
                feature = "invoke",
                all(
                    feature = "tun",
                    any(target_os = "linux", target_vendor = "apple", windows, test)
                )
            ))]
            let stream = if stream.path().is_none()
                && let Some(reset) = self.connection_reset.as_deref()
                && let Some(generation) = reset_generation
            {
                let local_ip = stream
                    .local_addr()
                    .ok()
                    .map(|addr| addr.ip())
                    .filter(|ip| !ip.is_unspecified());
                let lease = reset
                    .lease_if_current(generation, local_ip)
                    .ok_or_else(|| io::Error::from(io::ErrorKind::ConnectionAborted))?;
                stream.track_path(Some(lease))?
            } else {
                stream
            };
            Ok(stream)
        };
        #[cfg(target_os = "android")]
        let run_guarded = async {
            if let Some((_, revoked)) = android_network {
                return tokio::select! {
                    biased;
                    () = revoked.cancelled() => Err(android_network_revoked()),
                    result = operation => {
                        if revoked.is_cancelled() {
                            Err(android_network_revoked())
                        } else {
                            result
                        }
                    },
                };
            }
            operation.await
        };
        #[cfg(all(feature = "tun", any(target_os = "linux", windows)))]
        let run_guarded = pinned.guard_setup(operation);
        #[cfg(not(any(
            target_os = "android",
            all(feature = "tun", any(target_os = "linux", windows))
        )))]
        let run_guarded = operation;
        run_guarded.await
    }

    async fn prepare_tcp_socket(
        &self,
        address: SocketAddr,
    ) -> io::Result<(TcpSocket, crate::resources::observation::Guard, SocketAddr)> {
        #[cfg(target_os = "linux")]
        if self.permits_plain_native_socket_setup() {
            return self.prepare_plain_native_tcp_socket(address).await;
        }
        #[cfg(target_os = "linux")]
        let mptcp = self.permits_mptcp();
        self.prepare_tcp_socket_with(address, move |ipv6| {
            #[cfg(target_os = "linux")]
            if mptcp {
                return mptcp::socket(ipv6);
            }
            new_plain_tcp_socket(ipv6)
        })
        .await
    }

    async fn prepare_tcp_socket_with<F>(
        &self,
        address: SocketAddr,
        create: F,
    ) -> io::Result<(TcpSocket, crate::resources::observation::Guard, SocketAddr)>
    where
        F: FnOnce(bool) -> io::Result<TcpSocket> + Send + 'static,
    {
        let address = self.connected_address(address)?;
        self.validate_egress()?;
        let ipv6 = address.is_ipv6();
        let dialer = self.clone();
        #[cfg(all(windows, feature = "windows-uwp", feature = "interop-test"))]
        let dialer = dialer.with_test_ipv4_binding_for(address)?;
        let source_address = dialer.source_address_for(address)?;
        let (socket, guard) = self
            .initialization
            .run(move |check| {
                let socket = create(ipv6)?;
                dialer.configure_tcp_socket(socket, address, source_address, check)
            })
            .await?;
        Ok((socket, guard, address))
    }

    fn configure_tcp_socket(
        &self,
        socket: TcpSocket,
        address: SocketAddr,
        source_address: Option<SocketAddr>,
        check: &dyn Fn() -> io::Result<()>,
    ) -> io::Result<(TcpSocket, crate::resources::observation::Guard)> {
        let guard = track(ResourceKind::Socket);
        check()?;
        self.connections.apply(&socket2::SockRef::from(&socket))?;
        #[cfg(target_os = "android")]
        self.protect_and_pin_android_socket(&socket, self.bound_android_network())?;
        #[cfg(not(target_os = "android"))]
        self.protect_socket(&socket)?;
        #[cfg(unix)]
        self.apply_socket_policy(&socket, address)?;
        check()?;
        #[cfg(all(windows, feature = "windows-uwp"))]
        self.apply_interface_binding(socket.as_raw_socket(), address)?;
        #[cfg(all(windows, any(feature = "windows-uwp", feature = "windows-wintun")))]
        self.apply_configured_interface(socket.as_raw_socket(), address)?;
        #[cfg(not(any(
            unix,
            all(windows, any(feature = "windows-uwp", feature = "windows-wintun"))
        )))]
        let _ = address;
        if let Some(source_address) = source_address {
            socket.bind(source_address)?;
        }
        check()?;
        Ok((socket, guard))
    }

    #[cfg(target_os = "android")]
    fn protect_and_pin_android_socket(
        &self,
        socket: &impl AsRawFd,
        network: Option<(u64, CancellationToken)>,
    ) -> io::Result<()> {
        if network
            .as_ref()
            .is_some_and(|(_, revoked)| revoked.is_cancelled())
        {
            return Err(android_network_revoked());
        }
        self.protect_socket(socket)?;
        if let Some((handle, revoked)) = network {
            if revoked.is_cancelled() {
                return Err(android_network_revoked());
            }
            // SAFETY: the socket is live, protected and not yet connected.
            // The host supplies the handle of its selected physical Network.
            if unsafe { android_setsocknetwork(handle, socket.as_raw_fd()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            if revoked.is_cancelled() {
                return Err(android_network_revoked());
            }
        }
        Ok(())
    }

    #[cfg(unix)]
    fn protect_socket(&self, socket: &impl AsRawFd) -> io::Result<()> {
        self.protector
            .as_ref()
            .map_or(Ok(()), |protector| protector.protect(socket.as_raw_fd()))
    }

    #[cfg(not(unix))]
    fn protect_socket<T>(&self, _socket: &T) -> io::Result<()> {
        if self.protector.is_some() {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "socket protection is only supported on Unix platforms",
            ))
        } else {
            Ok(())
        }
    }

    fn require_permitted(&self, address: SocketAddr) -> io::Result<()> {
        if (!self.ipv6 && address.is_ipv6()) || !self.ip_version.permits(address.ip()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "address family is disabled",
            ));
        }
        Ok(())
    }
}

#[cfg(unix)]
fn interface_index(name: &std::ffi::CStr) -> io::Result<u32> {
    // SAFETY: The name is NUL-terminated and the kernel only inspects it.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "outbound interface is unavailable",
        ))
    } else {
        Ok(index)
    }
}

#[cfg(all(target_vendor = "apple", feature = "inbound-http", feature = "tun"))]
fn verify_ipv4_socket_interface(socket: &impl AsRawFd, expected: u32) -> io::Result<()> {
    let mut actual = 0_u32;
    let mut size = size_of::<u32>() as libc::socklen_t;
    // SAFETY: The socket is live and both output pointers are valid for this call.
    let status = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_BOUND_IF,
            (&raw mut actual).cast(),
            &raw mut size,
        )
    };
    if status < 0 {
        return Err(io::Error::last_os_error());
    }
    if size as usize != size_of::<u32>() || actual != expected {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "HTTP outbound socket interface does not match the plan",
        ));
    }
    Ok(())
}

/// Conversion cannot grant a loopback exemption forbidden by the original
/// logical/source policy. This runs before any physical socket acquisition.
pub(crate) fn preserve_ip4p_loopback(
    original: SocketAddr,
    actual: SocketAddr,
    allow: bool,
) -> io::Result<()> {
    if !allow && actual.ip().is_loopback() && !original.ip().is_loopback() {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "IP4P endpoint violates loopback policy",
        ))
    } else {
        Ok(())
    }
}

fn wildcard_address(ipv6: bool) -> SocketAddr {
    if ipv6 {
        SocketAddr::from(([0_u16; 8], 0))
    } else {
        SocketAddr::from(([0_u8; 4], 0))
    }
}

#[cfg(all(windows, feature = "windows-uwp"))]
fn loopback_address(ipv6: bool) -> SocketAddr {
    if ipv6 {
        SocketAddr::from((Ipv6Addr::LOCALHOST, 0))
    } else {
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
    }
}

#[cfg(all(windows, any(feature = "windows-uwp", feature = "windows-wintun")))]
fn interface_option_value(index: NonZeroU32, ipv6: bool) -> [u8; 4] {
    if ipv6 {
        index.get().to_ne_bytes()
    } else {
        index.get().to_be_bytes()
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::{IpAddr, Ipv4Addr, Ipv6Addr},
        sync::atomic::{AtomicUsize, Ordering},
    };

    use tokio::net::TcpListener;

    #[test]
    fn egress_clones_keep_the_protection_and_stop_owner() {
        struct UncalledProtector;
        impl SocketProtector for UncalledProtector {
            fn protect(&self, _: i32) -> io::Result<()> {
                unreachable!("memory-only test");
            }
        }
        let initial = Dialer::default().with_protector(Arc::new(UncalledProtector));
        let node = initial.clone().with_egress(&crate::config::EgressOptions {
            interface: Some("Ethernet 网络 2".into()),
            routing_mark: 0,
        });
        assert_eq!(node.egress.interface.as_deref(), Some("Ethernet 网络 2"));
        assert!(Arc::ptr_eq(&initial.initialization, &node.initialization));
        assert!(Arc::ptr_eq(&initial.dns_sources, &node.dns_sources));
        assert!(Arc::ptr_eq(
            initial.protector.as_ref().unwrap(),
            node.protector.as_ref().unwrap()
        ));
        node.begin_shutdown();
        assert!(*initial.initialization.closed.lock().unwrap());
        let fresh = node.with_fresh_initialization();
        assert!(!Arc::ptr_eq(&initial.initialization, &fresh.initialization));
        assert_eq!(fresh.egress.interface.as_deref(), Some("Ethernet 网络 2"));
    }

    use super::*;

    #[cfg(all(unix, feature = "tun"))]
    #[tokio::test]
    async fn reset_cancels_queued_serial_and_concurrent_dials_without_retrying() {
        let reset = Arc::new(crate::egress::ConnectionReset::default());
        let dialer = Dialer::default()
            .with_protector(Arc::new(CountingProtector(AtomicUsize::new(0))))
            .with_connection_reset(reset.clone());
        // Hold all setup slots. Neither candidate can create a real socket.
        let _occupied = dialer
            .initialization
            .submissions
            .clone()
            .acquire_many_owned(MAX_SOCKET_INITIALIZATIONS as u32)
            .await
            .unwrap();
        let endpoint = ResolvedEndpoint {
            logical_host: "peer.example".into(),
            port: 443,
            addresses: vec![
                "192.0.2.1:443".parse().unwrap(),
                "192.0.2.2:443".parse().unwrap(),
            ],
        };
        let local = dialer.connect_address("127.0.0.1:443".parse().unwrap());
        tokio::pin!(local);
        for tcp_concurrent in [false, true] {
            let dialer = dialer
                .clone()
                .with_connections(crate::config::ConnectionSettings {
                    tcp_concurrent,
                    ..Default::default()
                });
            let pending = dialer.connect(&endpoint);
            tokio::pin!(pending);
            assert!(futures_util::poll!(&mut pending).is_pending());
            assert!(futures_util::poll!(&mut local).is_pending());
            reset.reset(&["192.0.2.10".parse().unwrap()]);
            assert!(matches!(futures_util::poll!(&mut pending),
                std::task::Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::ConnectionAborted));
            assert!(futures_util::poll!(&mut local).is_pending());
        }
    }

    #[cfg(unix)]
    struct CountingProtector(AtomicUsize);

    #[cfg(unix)]
    impl SocketProtector for CountingProtector {
        fn protect(&self, _socket: i32) -> io::Result<()> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    #[cfg(unix)]
    struct RejectingProtector;

    #[cfg(unix)]
    impl SocketProtector for RejectingProtector {
        fn protect(&self, _socket: i32) -> io::Result<()> {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "protect rejected",
            ))
        }
    }

    #[tokio::test]
    async fn source_ip_is_selected_and_binds_tcp_and_udp() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let source = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let dialer = Dialer::default().with_source_ip(source);
        assert_eq!(
            dialer
                .source_address_for(listener.local_addr().unwrap())
                .unwrap(),
            Some(SocketAddr::new(source, 0))
        );

        let stream = dialer
            .connect_address(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (_, peer) = listener.accept().await.unwrap();
        assert_eq!(stream.local_addr().unwrap().ip(), source);
        assert_eq!(peer.ip(), source);

        let udp = dialer
            .bind_udp_for(SocketAddr::from(([127, 0, 0, 1], 9)))
            .await
            .unwrap();
        assert_eq!(udp.local_addr().unwrap().ip(), source);
    }

    #[tokio::test]
    async fn source_ip_rejects_another_address_family() {
        let dialer = Dialer::default().with_source_ip(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let error = dialer
            .connect_address(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 9))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(
            dialer
                .bind_udp_for("[2001:db8::1]:9".parse().unwrap())
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[tokio::test]
    async fn disabled_ipv6_rejects_all_physical_socket_paths() {
        let dialer = Dialer::default().with_ipv6(false);
        let address = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 9);
        let endpoint = ResolvedEndpoint {
            logical_host: "localhost".to_owned(),
            port: address.port(),
            addresses: vec![address],
        };

        assert_eq!(
            dialer.connect(&endpoint).await.unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            dialer.connect_address(address).await.unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            dialer.bind_udp_for(address).await.unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[cfg(all(windows, feature = "windows-uwp"))]
    #[tokio::test]
    async fn interface_binding_rejects_missing_non_loopback_address_family() {
        let ipv4_only = Dialer::default().with_windows_interface(
            Some((Ipv4Addr::new(192, 0, 2, 10), NonZeroU32::new(10).unwrap())),
            None,
        );
        assert_eq!(
            ipv4_only
                .bind_udp_for("[2001:db8::1]:9".parse().unwrap())
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[cfg(all(windows, feature = "windows-uwp"))]
    #[test]
    fn winrt_udp_send_prefix_requires_provider_and_bound_peer_family() {
        let peer = "192.0.2.11:443".parse().unwrap();
        let dialer = Dialer::default().with_windows_interface(
            Some((Ipv4Addr::new(192, 0, 2, 10), NonZeroU32::new(10).unwrap())),
            None,
        );
        assert!(!dialer.permits_windows_udp_send_batch(peer));

        let provider = dialer.with_physical_adapter("test-provider".into());
        assert!(provider.permits_windows_udp_send_batch(peer));
        let mut settings = provider.connections();
        settings.quic.disable_gso = true;
        assert!(
            !provider
                .clone()
                .with_connections(settings)
                .permits_windows_udp_send_batch(peer)
        );
        for peer in [
            "127.0.0.1:443",
            "[::ffff:192.0.2.11]:443",
            "[2001:db8::11]:443",
            "192.0.2.11:0",
            "255.255.255.255:443",
        ] {
            assert!(!provider.permits_windows_udp_send_batch(peer.parse().unwrap()));
        }
    }

    #[cfg(all(windows, feature = "windows-uwp"))]
    #[tokio::test]
    async fn windows_physical_binding_exempts_explicit_loopback_tcp_and_udp() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dialer = Dialer::default().with_windows_interface(
            Some((Ipv4Addr::new(192, 0, 2, 10), NonZeroU32::new(10).unwrap())),
            None,
        );

        let stream = dialer
            .connect_address(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (_, peer) = listener.accept().await.unwrap();
        assert!(stream.local_addr().unwrap().ip().is_loopback());
        assert!(peer.ip().is_loopback());

        let udp = dialer
            .bind_udp_for(SocketAddr::from(([127, 0, 0, 1], 9)))
            .await
            .unwrap();
        assert_eq!(
            udp.local_addr().unwrap().ip(),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
    }

    #[cfg(all(windows, feature = "windows-uwp", feature = "interop-test"))]
    #[test]
    fn windows_test_egress_changes_only_the_exact_native_ipv4_destination() {
        let primary = (Ipv4Addr::new(192, 0, 2, 10), NonZeroU32::new(10).unwrap());
        let secondary = (Ipv4Addr::new(172, 20, 0, 1), NonZeroU32::new(20).unwrap());
        let target = Ipv4Addr::new(172, 20, 0, 7);
        let dialer = Dialer::default()
            .with_windows_interface(Some(primary), None)
            .with_test_ipv4_egress(vec![target], secondary);

        for port in [80, 53, 443] {
            let destination = SocketAddr::from((target, port));
            assert!(dialer.uses_test_ipv4_egress(destination));
            let selected = dialer
                .clone()
                .with_test_ipv4_binding_for(destination)
                .unwrap();
            assert_eq!(selected.interface_binding.unwrap().ipv4, Some(secondary));
            assert_eq!(
                selected.udp_bind_address(destination).unwrap(),
                SocketAddr::from((secondary.0, 0))
            );
        }
        let other = dialer
            .clone()
            .with_test_ipv4_binding_for("172.20.0.8:80".parse().unwrap())
            .unwrap();
        assert_eq!(other.interface_binding.unwrap().ipv4, Some(primary));
        assert_eq!(dialer.interface_binding.unwrap().ipv4, Some(primary));
        assert_eq!(
            dialer
                .with_test_ipv4_binding_for("[::ffff:172.20.0.7]:53".parse().unwrap())
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            Dialer::default()
                .with_test_ipv4_egress(vec![target], secondary)
                .with_test_ipv4_binding_for(SocketAddr::from((target, 53)))
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[cfg(all(windows, feature = "windows-uwp"))]
    #[test]
    fn windows_interface_index_uses_win_sock_byte_order() {
        let index = NonZeroU32::new(0x0102_0304).unwrap();
        assert_eq!(interface_option_value(index, false), [1, 2, 3, 4]);
        assert_eq!(
            interface_option_value(index, true),
            0x0102_0304_u32.to_ne_bytes()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn protector_runs_before_connect() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let protector = Arc::new(CountingProtector(AtomicUsize::new(0)));
        let dialer = Dialer::default().with_protector(protector.clone());
        let endpoint = ResolvedEndpoint {
            logical_host: "localhost".to_owned(),
            port: address.port(),
            addresses: vec![address],
        };

        let _stream = dialer.connect(&endpoint).await.unwrap();
        assert_eq!(protector.0.load(Ordering::Relaxed), 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn protect_failure_prevents_connect() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let dialer = Dialer::default().with_protector(Arc::new(RejectingProtector));
        let endpoint = ResolvedEndpoint {
            logical_host: "localhost".to_owned(),
            port: address.port(),
            addresses: vec![address],
        };

        let error = dialer.connect(&endpoint).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn literal_loopback_addresses_do_not_require_dns() {
        for host in ["127.0.0.1", "127.0.0.2", "::1"] {
            let endpoint = SystemResolver.resolve(host, 443).await.unwrap();
            assert_eq!(endpoint.logical_host, host);
            assert_eq!(endpoint.addresses.len(), 1);
            assert!(endpoint.addresses[0].ip().is_loopback());
        }
    }

    #[tokio::test]
    async fn hostnames_resolving_to_loopback_fail_closed() {
        for _ in 0..2 {
            let error = SystemResolver.resolve("localhost", 443).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        }
        assert!(std::ptr::eq(dns_worker_pool(), dns_worker_pool()));
    }

    #[tokio::test]
    async fn worker_pool_resolves_localhost_concurrently() {
        let pool = Arc::new(DnsWorkerPool::default());
        let barrier = Arc::new(tokio::sync::Barrier::new(MAX_DNS_WORKERS));
        let mut tasks = Vec::new();

        for _ in 0..MAX_DNS_WORKERS {
            let pool = pool.clone();
            let barrier = barrier.clone();
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                pool.resolve("localhost", 443).await
            }));
        }

        for task in tasks {
            let addresses = task.await.unwrap().unwrap();
            assert!(!addresses.is_empty());
            assert!(addresses.len() <= MAX_RESOLVED_ADDRESSES);
            assert!(addresses.iter().all(|address| address.port() == 443));
        }
        assert!((1..=MAX_DNS_WORKERS).contains(&pool.worker_count()));
    }

    #[tokio::test]
    async fn sequential_lookups_lazily_reuse_the_first_worker() {
        let pool = DnsWorkerPool::default();
        assert_eq!(pool.worker_count(), 0);

        for _ in 0..3 {
            let addresses = pool.resolve("localhost", 443).await.unwrap();
            assert!(!addresses.is_empty());
        }

        assert_eq!(pool.worker_count(), 1);
    }

    #[tokio::test]
    async fn worker_pool_waits_instead_of_rejecting_after_four_claimed_slots() {
        let pool = Arc::new(DnsWorkerPool::default());
        let mut leases = Vec::new();
        for _ in 0..MAX_DNS_WORKERS {
            leases.push(pool.claim_worker().await.unwrap());
        }
        assert_eq!(pool.worker_count(), MAX_DNS_WORKERS);

        let waiting_pool = Arc::clone(&pool);
        let mut waiting = tokio::spawn(async move { waiting_pool.claim_worker().await });
        assert!(
            timeout(Duration::from_millis(20), &mut waiting)
                .await
                .is_err(),
            "worker request unexpectedly bypassed occupied slots"
        );

        let released = leases.pop().unwrap();
        released.busy.store(false, Ordering::Release);
        pool.available.notify_one();
        let acquired = timeout(Duration::from_secs(1), waiting)
            .await
            .expect("waiting worker was not notified")
            .unwrap()
            .unwrap();
        acquired.busy.store(false, Ordering::Release);

        for lease in leases {
            lease.busy.store(false, Ordering::Release);
        }
    }

    #[test]
    fn resolved_address_collection_enforces_the_limit() {
        let addresses = (1..=MAX_RESOLVED_ADDRESSES + 3)
            .map(|port| SocketAddr::from(([127, 0, 0, 1], port as u16)));
        let addresses = take_resolved_addresses(addresses);

        assert_eq!(addresses.len(), MAX_RESOLVED_ADDRESSES);
        assert_eq!(
            addresses.last().unwrap().port(),
            MAX_RESOLVED_ADDRESSES as u16
        );
    }

    #[tokio::test]
    async fn process_inspection_small_concurrency_preserves_identity_and_joins_stop() {
        let dialer = Dialer::default();
        let mut work = tokio::task::JoinSet::new();
        for uid in 1..=4 {
            let dialer = dialer.clone();
            work.spawn(async move {
                dialer
                    .inspect_process(move |check| {
                        check()?;
                        Ok(crate::process::Identity {
                            uid: Some(uid),
                            ..Default::default()
                        })
                    })
                    .await
                    .unwrap()
            });
        }
        let mut seen = std::collections::BTreeSet::new();
        while let Some(identity) = work.join_next().await {
            seen.insert(identity.unwrap().uid.unwrap());
        }
        assert_eq!(seen, [1, 2, 3, 4].into_iter().collect());
        let (entered, entering) = tokio::sync::oneshot::channel();
        let (release, released) = std::sync::mpsc::channel();
        let owned = dialer.clone();
        let caller = tokio::spawn(async move {
            owned
                .inspect_process(move |_check| {
                    let _ = entered.send(());
                    let _ = released.recv_timeout(Duration::from_secs(2));
                    Ok(Default::default())
                })
                .await
        });
        entering.await.unwrap();
        caller.abort();
        let _ = caller.await;
        let mut stopped = Box::pin(dialer.shutdown());
        assert!(
            tokio::time::timeout(Duration::from_millis(10), &mut stopped)
                .await
                .is_err()
        );
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(1), stopped)
            .await
            .unwrap();
        assert!(
            dialer
                .inspect_process(|_| Ok(Default::default()))
                .await
                .is_err()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn owner_uid_keeps_fast_result_when_polled_late_and_rejects_slow_completion() {
        struct Owner(Mutex<std::sync::mpsc::Receiver<()>>);
        impl SocketProtector for Owner {
            fn protect(&self, _: i32) -> io::Result<()> {
                unreachable!()
            }
            fn connection_owner_uid(
                &self,
                _: crate::config::Network,
                _: SocketAddr,
                _: SocketAddr,
            ) -> ConnectionOwnerUid {
                self.0
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(2))
                    .unwrap();
                ConnectionOwnerUid::Resolved(10)
            }
        }
        // 1. A fast lookup (completed before deadline) remains valid even if
        //    a previous outbound send delays polling past 200 ms, and is
        //    isolated from the 4-slot socket-setup semaphore.
        let (release, held) = std::sync::mpsc::channel();
        let dialer = Dialer::default().with_protector(Arc::new(Owner(Mutex::new(held))));
        let _socket_slots = dialer
            .initialization
            .submissions
            .clone()
            .acquire_many_owned(MAX_SOCKET_INITIALIZATIONS as u32)
            .await
            .unwrap();
        let fast = dialer.connection_owner_uid(
            crate::config::Network::Udp,
            "192.0.2.10:12001".parse().unwrap(),
            "198.51.100.20:443".parse().unwrap(),
        );
        tokio::pin!(fast);
        assert!(futures_util::poll!(&mut fast).is_pending());
        release.send(()).unwrap();
        let _owner_slots = dialer
            .initialization
            .owner_uid_submissions
            .clone()
            .acquire_many_owned(MAX_OWNER_UID_LOOKUPS as u32)
            .await
            .unwrap();
        drop(_owner_slots);
        tokio::time::advance(Duration::from_millis(201)).await;
        assert_eq!(fast.await, ConnectionOwnerUid::Resolved(10));

        // 2. A lookup that itself completes after the 200 ms deadline is
        //    rejected as Unknown even if polled after it becomes ready.
        let (release_slow, held_slow) = std::sync::mpsc::channel();
        let slow_dialer = Dialer::default().with_protector(Arc::new(Owner(Mutex::new(held_slow))));
        let slow = slow_dialer.connection_owner_uid(
            crate::config::Network::Udp,
            "192.0.2.10:12001".parse().unwrap(),
            "198.51.100.20:443".parse().unwrap(),
        );
        tokio::pin!(slow);
        assert!(futures_util::poll!(&mut slow).is_pending());
        tokio::time::advance(Duration::from_millis(201)).await;
        release_slow.send(()).unwrap();
        let _slow_slots = slow_dialer
            .initialization
            .owner_uid_submissions
            .clone()
            .acquire_many_owned(MAX_OWNER_UID_LOOKUPS as u32)
            .await
            .unwrap();
        assert_eq!(slow.await, ConnectionOwnerUid::Unknown);

        drop(_socket_slots);
        dialer.shutdown().await;
        slow_dialer.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn process_inspection_shared_socket_capacity_has_its_own_deadline() {
        let dialer = Dialer::default();
        // Hold capacity directly: no socket/protect callback or OS lookup.
        let occupied = dialer
            .initialization
            .submissions
            .clone()
            .acquire_many_owned(MAX_SOCKET_INITIALIZATIONS as u32)
            .await
            .unwrap();
        let called = Arc::new(AtomicUsize::new(0));
        let calls = called.clone();
        let result = dialer
            .inspect_process(move |_| {
                calls.fetch_add(1, Ordering::Relaxed);
                Ok(crate::process::Identity {
                    uid: Some(1001),
                    ..Default::default()
                })
            })
            .await
            .unwrap();
        assert!(result.uid.is_none());
        assert_eq!(called.load(Ordering::Relaxed), 0);
        assert_eq!(
            dialer
                .initialization
                .process_submissions
                .available_permits(),
            4
        );
        drop(occupied);
        dialer.shutdown().await;
    }

    #[cfg(all(unix, feature = "ffi"))]
    #[test]
    fn socket_initialization_churn_reclaims_completed_work() {
        use crate::resources::observation::ResourceProbe;

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(4)
            .enable_all()
            .build()
            .unwrap();
        let probe = ResourceProbe::default();
        runtime.block_on(probe.scope(async {
            let protector = Arc::new(CountingProtector(AtomicUsize::new(0)));
            let dialer = Dialer::default().with_protector(protector.clone());
            let destination = SocketAddr::from(([192, 0, 2, 1], 443));
            // Client-only socket setup: no listener, send, or network peer.
            for _ in 0..32 {
                let mut attempts = tokio::task::JoinSet::new();
                for _ in 0..256 {
                    let dialer = dialer.clone();
                    let probe = probe.clone();
                    attempts.spawn(async move {
                        probe
                            .scope(async move {
                                drop(dialer.bind_udp_for(destination).await.unwrap());
                            })
                            .await;
                    });
                }
                while let Some(result) = attempts.join_next().await {
                    result.unwrap();
                }
            }
            dialer.shutdown().await;
            assert_eq!(protector.0.load(Ordering::Relaxed), 8192);
            assert!(probe.snapshot().peak(ResourceKind::Task) <= MAX_SOCKET_INITIALIZATIONS);
            assert!(probe.snapshot().is_idle(), "{:?}", probe.snapshot());
        }));
    }

    #[cfg(all(unix, feature = "ffi"))]
    #[test]
    fn socket_initialization_cancellation_joins_started_and_queued_work() {
        use crate::resources::observation::ResourceProbe;
        use std::sync::Condvar;

        #[derive(Default)]
        struct GatedProtector {
            released: Mutex<bool>,
            wake: Condvar,
            entered: AtomicUsize,
        }
        impl GatedProtector {
            fn release(&self) {
                *self.released.lock().unwrap() = true;
                self.wake.notify_all();
            }
        }
        impl SocketProtector for GatedProtector {
            fn protect(&self, _socket: i32) -> io::Result<()> {
                self.entered.fetch_add(1, Ordering::Release);
                let released = self.released.lock().unwrap();
                // A timeout keeps even a failing regression from trapping the
                // runtime's synchronous destructor indefinitely.
                let (_released, _) = self
                    .wake
                    .wait_timeout_while(released, Duration::from_secs(5), |released| !*released)
                    .unwrap();
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "test protector rejected before network connect",
                ))
            }
        }
        struct ReleaseOnDrop(Arc<GatedProtector>);
        impl Drop for ReleaseOnDrop {
            fn drop(&mut self) {
                self.0.release();
            }
        }

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(4)
            .enable_all()
            .build()
            .unwrap();
        let probe = ResourceProbe::default();
        runtime.block_on(probe.scope(async {
            let protector = Arc::new(GatedProtector::default());
            let _release = ReleaseOnDrop(protector.clone());
            let dialer = Dialer::default().with_protector(protector.clone());
            let destination = SocketAddr::from(([192, 0, 2, 1], 443));
            let callers_started = Arc::new(AtomicUsize::new(0));
            let mut attempts = tokio::task::JoinSet::new();
            for index in 0..4096 {
                let dialer = dialer.clone();
                let probe = probe.clone();
                let callers_started = callers_started.clone();
                attempts.spawn(async move {
                    probe
                        .scope(async move {
                            callers_started.fetch_add(1, Ordering::Release);
                            if index % 2 == 0 {
                                dialer.connect_address(destination).await.map(drop)
                            } else {
                                dialer.bind_udp_for(destination).await.map(drop)
                            }
                        })
                        .await
                });
            }
            timeout(Duration::from_secs(3), async {
                while callers_started.load(Ordering::Acquire) != 4096
                    || probe.snapshot().current(ResourceKind::Task) < MAX_SOCKET_INITIALIZATIONS
                    || protector.entered.load(Ordering::Acquire) < 4
                {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert!(probe.snapshot().current(ResourceKind::Task) <= MAX_SOCKET_INITIALIZATIONS);
            assert!(probe.snapshot().peak(ResourceKind::Task) <= MAX_SOCKET_INITIALIZATIONS);

            attempts.abort_all();
            while let Some(result) = attempts.join_next().await {
                assert!(result.unwrap_err().is_cancelled());
            }
            let mut stopped = Box::pin(dialer.shutdown());
            assert!(
                timeout(Duration::from_millis(20), &mut stopped)
                    .await
                    .is_err(),
                "Stop must not detach a started protect callback"
            );
            protector.release();
            timeout(Duration::from_secs(3), &mut stopped).await.unwrap();
            drop(stopped);
            assert!(probe.snapshot().is_idle(), "{:?}", probe.snapshot());
            assert_eq!(protector.entered.load(Ordering::Acquire), 4);
            assert_eq!(
                dialer.bind_udp_for(destination).await.unwrap_err().kind(),
                io::ErrorKind::Interrupted
            );

            let fresh = dialer
                .with_fresh_initialization()
                .with_protector(Arc::new(CountingProtector(AtomicUsize::new(0))));
            drop(fresh.bind_udp_for(destination).await.unwrap());
            fresh.shutdown().await;
            assert!(probe.snapshot().is_idle(), "{:?}", probe.snapshot());
        }));
    }

    #[cfg(all(unix, feature = "ffi"))]
    #[test]
    fn socket_initialization_shared_pool_contention_reclaims_cancelled_work() {
        use crate::resources::observation::ResourceProbe;
        use std::sync::Condvar;

        #[derive(Default)]
        struct BlockingGate {
            released: Mutex<bool>,
            wake: Condvar,
            entered: AtomicUsize,
        }
        impl BlockingGate {
            fn wait(&self) -> bool {
                self.entered.fetch_add(1, Ordering::Release);
                let released = self.released.lock().unwrap();
                // Test-only unrelated work, not a slow protect callback. The
                // timeout and RAII release also cover assertion failures.
                let (released, _) = self
                    .wake
                    .wait_timeout_while(released, Duration::from_secs(10), |released| !*released)
                    .unwrap();
                *released
            }

            fn release(&self) {
                *self.released.lock().unwrap() = true;
                self.wake.notify_all();
            }
        }
        struct ReleaseOnDrop(Arc<BlockingGate>);
        impl Drop for ReleaseOnDrop {
            fn drop(&mut self) {
                self.0.release();
            }
        }
        struct FastRejectingProtector(AtomicUsize);
        impl SocketProtector for FastRejectingProtector {
            fn protect(&self, _socket: i32) -> io::Result<()> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "test protector rejected before network connect",
                ))
            }
        }

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .max_blocking_threads(4)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            for submitted in [512, 4096] {
                let probe = ResourceProbe::default();
                let gate = Arc::new(BlockingGate::default());
                let _release = ReleaseOnDrop(gate.clone());
                let mut blockers = Vec::new();
                for _ in 0..4 {
                    let gate = gate.clone();
                    // Deliberately do not inherit the initialization probe:
                    // these jobs belong to the test, not to this Dialer.
                    blockers.push(tokio::task::spawn_blocking(move || gate.wait()));
                }
                timeout(Duration::from_secs(3), async {
                    while gate.entered.load(Ordering::Acquire) != 4 {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .unwrap();

                let protector = Arc::new(FastRejectingProtector(AtomicUsize::new(0)));
                let protector_lease = Arc::downgrade(&protector);
                let dialer = Dialer::default().with_protector(protector.clone());
                let destination = SocketAddr::from(([192, 0, 2, 1], 443));
                let callers_started = Arc::new(AtomicUsize::new(0));
                let mut attempts = tokio::task::JoinSet::new();
                for index in 0..submitted {
                    let dialer = dialer.clone();
                    let probe = probe.clone();
                    let callers_started = callers_started.clone();
                    attempts.spawn(async move {
                        probe
                            .scope(async move {
                                callers_started.fetch_add(1, Ordering::Release);
                                if index % 2 == 0 {
                                    dialer.connect_address(destination).await.map(drop)
                                } else {
                                    dialer.bind_udp_for(destination).await.map(drop)
                                }
                            })
                            .await
                    });
                }
                timeout(Duration::from_secs(3), async {
                    while callers_started.load(Ordering::Acquire) != submitted
                        || probe.snapshot().current(ResourceKind::Task) < MAX_SOCKET_INITIALIZATIONS
                    {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .unwrap();
                let before_cancel = probe.snapshot();
                assert!(before_cancel.current(ResourceKind::Task) <= MAX_SOCKET_INITIALIZATIONS);
                assert!(before_cancel.peak(ResourceKind::Task) <= MAX_SOCKET_INITIALIZATIONS);
                assert_eq!(before_cancel.current(ResourceKind::Socket), 0);
                assert_eq!(protector.0.load(Ordering::Relaxed), 0);

                // Scope Stop must wake permit waiters without waiting for
                // unrelated blocking jobs or requiring caller aborts.
                dialer.begin_shutdown();
                timeout(Duration::from_secs(3), async {
                    while let Some(result) = attempts.join_next().await {
                        assert_eq!(
                            result.unwrap().unwrap_err().kind(),
                            io::ErrorKind::Interrupted
                        );
                    }
                })
                .await
                .unwrap();
                let after_cancel = probe.snapshot();
                assert!(after_cancel.current(ResourceKind::Task) <= MAX_SOCKET_INITIALIZATIONS);
                assert!(after_cancel.peak(ResourceKind::Task) <= MAX_SOCKET_INITIALIZATIONS);
                assert_eq!(after_cancel.current(ResourceKind::Socket), 0);
                assert_eq!(protector.0.load(Ordering::Relaxed), 0);
                gate.release();
                timeout(Duration::from_secs(3), dialer.shutdown())
                    .await
                    .unwrap();
                for blocker in blockers {
                    assert!(
                        timeout(Duration::from_secs(3), blocker)
                            .await
                            .unwrap()
                            .unwrap()
                    );
                }
                assert!(probe.snapshot().is_idle(), "{:?}", probe.snapshot());
                assert_eq!(protector.0.load(Ordering::Relaxed), 0);
                assert_eq!(
                    dialer.bind_udp_for(destination).await.unwrap_err().kind(),
                    io::ErrorKind::Interrupted
                );

                // A new lifecycle owner works after the shared pool recovers;
                // the rejecting protector still prevents any TCP connect.
                let fresh = dialer.clone().with_fresh_initialization();
                assert_eq!(
                    probe
                        .scope(fresh.bind_udp_for(destination))
                        .await
                        .unwrap_err()
                        .kind(),
                    io::ErrorKind::PermissionDenied
                );
                fresh.shutdown().await;
                assert_eq!(protector.0.load(Ordering::Relaxed), 1);
                assert!(probe.snapshot().is_idle(), "{:?}", probe.snapshot());
                drop(fresh);
                drop(dialer);
                drop(protector);
                assert!(protector_lease.upgrade().is_none());
            }
        });
    }
    #[test]
    fn connected_ip4p_conversion_precedes_family_and_source_binding_only_at_opted_in_seams() {
        let encoded: SocketAddr = "[2001:0::1bb:c000:201]:8443".parse().unwrap();
        let physical: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let dialer = Dialer::default()
            .with_ipv6(false)
            .with_ip_version(crate::config::IpVersion::Ipv4)
            .with_connections(crate::config::ConnectionSettings {
                dialer_ip4p_convert: true,
                ..Default::default()
            })
            .with_source_ip("192.0.2.2".parse().unwrap());
        assert_eq!(dialer.ordered_connected_addresses(&[encoded]), [physical]);
        assert_eq!(
            dialer.source_address_for(physical).unwrap(),
            Some("192.0.2.2:0".parse().unwrap())
        );
        assert!(dialer.require_permitted(physical).is_ok());
        assert!(dialer.ordered_addresses(&[encoded]).is_empty());
        assert!(dialer.require_permitted(encoded).is_err());
        assert!(dialer.source_address_for(encoded).is_err());
        assert_eq!(
            Dialer::default().ordered_connected_addresses(&[encoded]),
            [encoded]
        );
    }
    #[test]
    fn ip4p_loopback_mapping_cannot_acquire_a_new_literal_exemption() {
        let original: SocketAddr = "[2001:0::1bb:7f00:1]:8443".parse().unwrap();
        let actual: SocketAddr = "127.0.0.1:443".parse().unwrap();
        assert!(preserve_ip4p_loopback(original, actual, false).is_err());
        assert!(preserve_ip4p_loopback(original, actual, true).is_ok());
        assert!(preserve_ip4p_loopback(actual, actual, false).is_ok());
        assert!(preserve_ip4p_loopback(original, "192.0.2.1:443".parse().unwrap(), false).is_ok());
    }

    #[cfg(all(target_os = "android", feature = "inbound-http", feature = "tun"))]
    #[test]
    fn pin_proxy_network_retains_original_registration_across_rotation() {
        struct RotatingProtector {
            current: std::sync::Mutex<(i64, u64, CancellationToken)>,
        }
        impl SocketProtector for RotatingProtector {
            fn protect(&self, _socket: i32) -> io::Result<()> {
                Ok(())
            }
            fn bound_android_network(&self) -> Option<(i64, u64, CancellationToken)> {
                Some(self.current.lock().unwrap().clone())
            }
        }

        let revoked_a = CancellationToken::new();
        let protector = Arc::new(RotatingProtector {
            current: std::sync::Mutex::new((1, 0x1111, revoked_a.clone())),
        });
        let peer: SocketAddr = "198.51.100.1:443".parse().unwrap();
        let dialer = Dialer::default()
            .with_protector(protector.clone())
            .with_bound_proxy_sockets(peer);

        let (pinned, pinned_revoked) = dialer.pin_proxy_network().unwrap();
        let pinned_revoked = pinned_revoked.expect("pinned revocation token");
        assert!(!pinned_revoked.is_cancelled());

        // Rotate active registration A -> B and cancel A.
        let revoked_b = CancellationToken::new();
        *protector.current.lock().unwrap() = (2, 0x2222, revoked_b.clone());
        revoked_a.cancel();

        // Pinned dialer keeps A's handle and cancelled token; unpinned dialer sees B.
        assert!(pinned_revoked.is_cancelled());
        let (handle, bound_revoked) = pinned.bound_android_network().unwrap();
        assert_eq!(handle, 0x1111);
        assert!(bound_revoked.is_cancelled());
        assert!(pinned.pin_proxy_network().is_err());

        let latest_revoked = dialer.proxy_network_revocation().unwrap();
        assert!(!latest_revoked.is_cancelled());
        assert_eq!(dialer.bound_android_network().unwrap().0, 0x2222);
    }
}

#[cfg(test)]
#[path = "dialer_native_init_memory_tests.rs"]
mod native_init_memory_tests;

#[cfg(all(test, target_os = "linux", feature = "tun"))]
#[path = "dialer_native_init_fd_tests.rs"]
mod native_init_fd_tests;
