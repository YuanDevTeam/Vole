//! Node-owned gRPC physical connections. Policy matches Mihomo's two threshold
//! branches; bounded idle retention does not impose a business-flow quota.
use super::h2_write::{Payload, Sender, Writes};
use crate::{config::GrpcOptions, dispatch::BoxStream};
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc, Mutex as SyncMutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::Mutex,
    time::{Instant, timeout_at},
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

const MAX_IDLE_CONNECTIONS: usize = crate::limits::GRPC_IDLE_CONNECTIONS;
const PING_TIMEOUT: Duration = Duration::from_secs(crate::limits::GRPC_PING_TIMEOUT_SECONDS as u64);

#[derive(Clone, Copy)]
pub(super) enum ResponsePolicy {
    SetupDeadline,
    #[cfg(any(
        feature = "outbound-vmess",
        feature = "outbound-vless",
        feature = "outbound-trojan"
    ))]
    ClientFirst,
}

enum RequestKind<'a> {
    Grpc(&'a str),
    #[cfg(feature = "outbound-trusttunnel")]
    Connect(http::Request<()>, Option<Arc<dyn Fn() + Send + Sync>>),
    #[cfg(feature = "outbound-masque")]
    #[cfg_attr(windows, allow(dead_code))]
    ConnectAdmitted(http::Request<()>),
}

pub struct GrpcPool {
    options: GrpcOptions,
    stream_receive_window: u32,
    send_buffer_size: usize,
    max_frame_size: u32,
    response_policy: ResponsePolicy,
    half_close: bool,
    empty_data: bool,
    connections: Arc<SyncMutex<Vec<Connection>>>,
    opening: Mutex<()>,
    admission: SyncMutex<()>,
    idle_timeout: Option<Duration>,
    cancellation: CancellationToken,
    tasks: TaskTracker,
}
impl GrpcPool {
    pub fn new(options: GrpcOptions) -> Self {
        Self {
            options,
            stream_receive_window: super::STREAM_BUFFER_BYTES as u32,
            send_buffer_size: super::STREAM_CHUNK_BYTES,
            max_frame_size: super::STREAM_CHUNK_BYTES as u32,
            response_policy: ResponsePolicy::SetupDeadline,
            half_close: false,
            empty_data: false,
            connections: Arc::default(),
            opening: Mutex::default(),
            admission: SyncMutex::default(),
            idle_timeout: None,
            cancellation: CancellationToken::new(),
            tasks: TaskTracker::new(),
        }
    }
    /// Callers bound complete protocol request submission with the setup deadline.
    /// Keep the client-first response policy fixed across pooled connections.
    #[cfg(any(feature = "outbound-vmess", feature = "outbound-vless"))]
    pub(crate) fn new_client_first(options: GrpcOptions) -> Self {
        let mut pool = Self::new(options);
        pool.response_policy = ResponsePolicy::ClientFirst;
        pool
    }
    #[cfg(feature = "outbound-trusttunnel")]
    pub(crate) fn connect_client() -> Self {
        let mut pool = Self::new(GrpcOptions {
            max_connections: 1,
            min_streams: 0,
            ..Default::default()
        });
        pool.idle_timeout = Some(Duration::from_secs(30));
        pool.empty_data = true;
        pool
    }
    #[cfg(feature = "outbound-masque")]
    pub(crate) fn masque_ip() -> Self {
        let mut pool = Self::new(GrpcOptions {
            max_connections: 1,
            min_streams: 0,
            ping_interval: 30,
            ..Default::default()
        });
        // One CONNECT-IP response carries the node's inner IP traffic.
        // Match its stream and connection receive credit at establishment.
        pool.stream_receive_window = if cfg!(windows) {
            8 * 1024 * 1024
        } else {
            512 * 1024
        };
        if cfg!(windows) {
            pool.send_buffer_size = 512 * 1024;
            pool.max_frame_size = 64 * 1024;
        }
        pool
    }
    /// Trojan keeps its response and lease after upload END_STREAM.
    #[cfg(any(test, feature = "outbound-trojan"))]
    pub(crate) fn duplex(options: GrpcOptions) -> Self {
        let mut pool = Self::new(options);
        pool.half_close = true;
        pool
    }
    /// Trojan bounds authentication submission separately and keeps receiving
    /// after upload END_STREAM while waiting for the first HTTP response.
    #[cfg(feature = "outbound-trojan")]
    pub(crate) fn duplex_client_first(options: GrpcOptions) -> Self {
        let mut pool = Self::duplex(options);
        pool.response_policy = ResponsePolicy::ClientFirst;
        pool
    }
    /// The factory is invoked only for a new physical connection. A reused
    /// transport keeps its original upstream selection and TLS identity.
    pub async fn open<F, Fut>(
        &self,
        uri: &str,
        deadline: Instant,
        connect: F,
    ) -> io::Result<BoxStream>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = io::Result<BoxStream>>,
    {
        self.open_request(RequestKind::Grpc(uri), deadline, connect)
            .await
    }
    /// An unframed CONNECT stream shares the same physical-IO ownership and
    /// pool policy as gRPC, without importing gRPC headers or record framing.
    #[cfg(feature = "outbound-trusttunnel")]
    pub(crate) async fn open_connect<F, Fut>(
        &self,
        request: http::Request<()>,
        deadline: Instant,
        connect: F,
    ) -> io::Result<BoxStream>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = io::Result<BoxStream>>,
    {
        self.open_request(RequestKind::Connect(request, None), deadline, connect)
            .await
    }
    #[cfg(feature = "outbound-trusttunnel")]
    pub(crate) async fn open_connect_observed<F, Fut>(
        &self,
        request: http::Request<()>,
        deadline: Instant,
        observer: Arc<dyn Fn() + Send + Sync>,
        connect: F,
    ) -> io::Result<BoxStream>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = io::Result<BoxStream>>,
    {
        self.open_request(
            RequestKind::Connect(request, Some(observer)),
            deadline,
            connect,
        )
        .await
    }
    #[cfg(feature = "outbound-masque")]
    #[cfg_attr(windows, allow(dead_code))]
    pub(crate) async fn open_connect_admitted<F, Fut>(
        &self,
        request: http::Request<()>,
        deadline: Instant,
        connect: F,
    ) -> io::Result<BoxStream>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = io::Result<BoxStream>>,
    {
        self.open_request(RequestKind::ConnectAdmitted(request), deadline, connect)
            .await
    }
    #[cfg(all(windows, feature = "outbound-masque"))]
    pub(crate) async fn open_connect_admitted_split<F, Fut>(
        &self,
        request: http::Request<()>,
        deadline: Instant,
        connect: F,
    ) -> io::Result<(super::grpc::H2ConnectRead, super::grpc::H2ConnectWrite)>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = io::Result<BoxStream>>,
    {
        let operation = async {
            let (sender, lease) = self.acquire(connect).await?;
            super::grpc::pooled_connect_admitted_split(
                sender,
                request,
                deadline,
                lease,
                self.max_frame_size as usize,
            )
            .await
        };
        tokio::select! {biased;
            ()=self.cancellation.cancelled()=>Err(io::ErrorKind::ConnectionAborted.into()),
            result=timeout_at(deadline,operation)=>result.map_err(|_|io::Error::from(io::ErrorKind::TimedOut))?,
        }
    }
    #[cfg(feature = "outbound-trusttunnel")]
    pub(crate) async fn probe<F, Fut>(
        &self,
        request: http::Request<()>,
        deadline: Instant,
        connect: F,
    ) -> io::Result<()>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = io::Result<BoxStream>>,
    {
        let operation = async {
            let (sender, lease) = self.acquire(connect).await?;
            super::grpc::connect_probe(sender, request, deadline, lease).await
        };
        tokio::select! {biased;
            ()=self.cancellation.cancelled()=>Err(io::ErrorKind::ConnectionAborted.into()),
            result=timeout_at(deadline,operation)=>result.map_err(|_|io::Error::from(io::ErrorKind::TimedOut))?,
        }
    }
    async fn open_request<F, Fut>(
        &self,
        request: RequestKind<'_>,
        deadline: Instant,
        connect: F,
    ) -> io::Result<BoxStream>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = io::Result<BoxStream>>,
    {
        let operation = async {
            // Only physical creation is serialized; waiting callers own their
            // deadline/cancellation and no detached queue or worker is created.
            let (sender, lease) = self.acquire(connect).await?;
            match request {
                RequestKind::Grpc(uri) => {
                    super::grpc::pooled_stream(
                        sender,
                        uri,
                        &self.options.user_agent,
                        self.half_close,
                        deadline,
                        self.response_policy,
                        lease,
                    )
                    .await
                }
                #[cfg(feature = "outbound-trusttunnel")]
                RequestKind::Connect(request, observer) => {
                    let (stream, response) =
                        super::grpc::pooled_connect(sender, request, deadline, lease, observer)
                            .await?;
                    let _admission = self.admission.lock().unwrap();
                    if self.cancellation.is_cancelled() {
                        return Err(io::ErrorKind::ConnectionAborted.into());
                    }
                    let cancellation = self.cancellation.clone();
                    self.tasks.spawn(crate::resources::observation::task(async move {
                        tokio::select! {biased; ()=cancellation.cancelled()=>{}, ()=response=>{}}
                    }));
                    Ok(stream)
                }
                #[cfg(feature = "outbound-masque")]
                RequestKind::ConnectAdmitted(request) => {
                    super::grpc::pooled_connect_admitted(sender, request, deadline, lease).await
                }
            }
        };
        tokio::select! {biased;
            ()=self.cancellation.cancelled()=>Err(io::ErrorKind::ConnectionAborted.into()),
            result=timeout_at(deadline,operation)=>result.map_err(|_|io::Error::from(io::ErrorKind::TimedOut))?,
        }
    }
    async fn acquire<F, Fut>(&self, connect: F) -> io::Result<(Sender, Lease)>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = io::Result<BoxStream>>,
    {
        let _opening = self.opening.lock().await;
        let existing = {
            let mut connections = self.connections.lock().unwrap();
            connections.retain(|connection| {
                !connection.closed.load(Ordering::Acquire)
                    && (connection.active.load(Ordering::Acquire) > 0 || connection.paths.current())
            });
            connections
                .iter()
                .filter(|c| c.paths.current())
                .min_by_key(|connection| connection.active.load(Ordering::Acquire))
                .filter(|connection| {
                    let active = connection.active.load(Ordering::Acquire);
                    active == 0
                        || if self.options.max_connections > 0 {
                            connections.len() >= self.options.max_connections
                                || active < self.options.min_streams
                        } else {
                            self.options.max_streams > 0 && active < self.options.max_streams
                        }
                })
                .map(|connection| connection.reserve(&self.connections))
                .transpose()?
        };
        match existing {
            Some(pair) => Ok(pair),
            None => Box::pin(self.open_connection(connect)).await,
        }
    }
    async fn open_connection<F, Fut>(&self, connect: F) -> io::Result<(Sender, Lease)>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = io::Result<BoxStream>>,
    {
        let (raw, paths) = crate::resources::CarrierPaths::capture(connect()).await?;
        let mut connection = self.establish(raw).await?;
        connection.paths = paths;
        let pair = connection.reserve(&self.connections)?;
        let _admission = self.admission.lock().unwrap();
        if self.cancellation.is_cancelled() {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        self.connections.lock().unwrap().push(connection);
        Ok(pair)
    }
    async fn establish(&self, raw: BoxStream) -> io::Result<Connection> {
        let empty = self.empty_data.then(super::h2_empty::Registry::default);
        let raw = match &empty {
            Some(registry) => registry.wrap(raw),
            None => raw,
        };
        let last_read = Arc::new(SyncMutex::new(Instant::now()));
        let (raw, writes) = Writes::wrap(raw);
        let mut builder = h2::client::Builder::new();
        builder
            .enable_push(false)
            .initial_window_size(self.stream_receive_window)
            .initial_connection_window_size(
                self.stream_receive_window
                    .max((2 * super::STREAM_BUFFER_BYTES) as u32),
            )
            .max_frame_size(self.max_frame_size)
            .max_header_list_size(super::STREAM_CHUNK_BYTES as u32)
            .max_concurrent_streams(0)
            .max_send_buffer_size(self.send_buffer_size);
        let retain_recent_resets = match self.response_policy {
            ResponsePolicy::SetupDeadline => empty.is_some(),
            #[cfg(any(
                feature = "outbound-vmess",
                feature = "outbound-vless",
                feature = "outbound-trojan"
            ))]
            ResponsePolicy::ClientFirst => {
                cfg!(any(target_vendor = "apple", windows)) || empty.is_some()
            }
        };
        // A burst of completed Gun exchanges can leave valid peer frames in
        // flight after local cancellation. Retain bounded reset history so
        // those frames do not turn into new connection-level errors.
        if retain_recent_resets {
            builder.max_concurrent_reset_streams(super::h2_empty::RECENT_RESET_STREAMS);
        }
        #[cfg(any(
            feature = "outbound-vmess",
            feature = "outbound-vless",
            feature = "outbound-trojan"
        ))]
        if matches!(self.response_policy, ResponsePolicy::ClientFirst) {
            // A queued request is not a completed H2 handshake. Keep request
            // flush pending until peer SETTINGS, under the caller's deadline.
            builder.initial_max_send_streams(0);
        }
        let (sender, mut connection) = builder
            .handshake(ActivityIo {
                raw: Box::new(raw),
                last_read: last_read.clone(),
            })
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::ConnectionAborted))?;
        let mut ping = connection.ping_pong().expect("single PING owner");
        let closed = Arc::new(AtomicBool::new(false));
        let lifetime = Lifetime(closed.clone(), empty.clone());
        let token = self.cancellation.child_token();
        let cancellation = token.clone();
        let interval = self.options.ping_interval;
        let active = Arc::new(AtomicUsize::new(0));
        let idle_since = Arc::new(SyncMutex::new(Some(Instant::now())));
        let activity = Arc::new(tokio::sync::Notify::new());
        let idle = idle_since.clone();
        let idle_timeout = self.idle_timeout;
        let registry = Arc::downgrade(&self.connections);
        let driver_closed = closed.clone();
        let driver_active = active.clone();
        let observation =
            crate::resources::observation::track(crate::resources::observation::ResourceKind::Task);
        let _admission = self.admission.lock().unwrap();
        if self.cancellation.is_cancelled() {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        let driver_activity = activity.clone();
        self.tasks.spawn(crate::resources::observation::bind(async move {
            let _observation=observation;
            let _lifetime=lifetime;
            if interval==0 {
                loop {
                    let notified = driver_activity.notified();
                    let expires = idle_timeout.and_then(|timeout| idle.lock().unwrap().map(|since| since + timeout));
                    tokio::select! {biased;
                        ()=cancellation.cancelled()=>break,
                        _=&mut connection=>break,
                        ()=notified=>{},
                        ()=async { match expires { Some(deadline)=>tokio::time::sleep_until(deadline).await, None=>std::future::pending().await } }=>{
                            // Reserve and retire share the registry barrier.
                            // Publish retirement before a caller can reserve
                            // this connection after the idle decision.
                            let Some(registry) = registry.upgrade() else { break; };
                            let _connections = registry.lock().unwrap();
                            if driver_active.load(Ordering::Acquire)==0 && idle_timeout.zip(*idle.lock().unwrap()).is_some_and(|(timeout,since)|Instant::now()>=since+timeout) {
                                driver_closed.store(true, Ordering::Release);
                                break;
                            }
                        }
                    }
                }
                return;
            }
            loop {
                let idle_at=*last_read.lock().unwrap()+Duration::from_secs(interval);
                tokio::select! {biased;
                    ()=cancellation.cancelled()=>break,
                    _=&mut connection=>break,
                    ()=tokio::time::sleep_until(idle_at)=>{
                        if Instant::now()<*last_read.lock().unwrap()+Duration::from_secs(interval) {continue;}
                        tokio::select! {biased;
                            ()=cancellation.cancelled()=>break,
                            _=&mut connection=>break,
                            result=tokio::time::timeout(PING_TIMEOUT,ping.ping(h2::Ping::opaque()))=>{
                                if !matches!(result,Ok(Ok(_))) {break;}
                            }
                        }
                    }
                }
            }
        }));
        Ok(Connection {
            paths: Default::default(),
            sender: Sender {
                request: sender,
                writes,
            },
            empty,
            closed,
            active,
            idle_since,
            activity,
            token,
            _observation: crate::resources::observation::track(
                crate::resources::observation::ResourceKind::Pool,
            ),
        })
    }
    pub fn begin_shutdown(&self) {
        let _admission = self.admission.lock().unwrap();
        for connection in self.connections.lock().unwrap().iter() {
            if let Some(registry) = &connection.empty {
                registry.stop();
            }
        }
        self.cancellation.cancel();
        self.tasks.close();
    }
    pub async fn shutdown(&self) {
        self.begin_shutdown();
        self.tasks.wait().await;
        self.connections.lock().unwrap().clear();
    }
}
impl Drop for GrpcPool {
    fn drop(&mut self) {
        self.begin_shutdown();
    }
}

#[cfg(test)]
#[path = "grpc_pool_tests.rs"]
mod tests;
struct Connection {
    paths: crate::resources::CarrierPaths,
    sender: Sender,
    empty: Option<super::h2_empty::Registry>,
    active: Arc<AtomicUsize>,
    closed: Arc<AtomicBool>,
    token: CancellationToken,
    idle_since: Arc<SyncMutex<Option<Instant>>>,
    activity: Arc<tokio::sync::Notify>,
    _observation: crate::resources::observation::Guard,
}
impl Connection {
    fn reserve(&self, pool: &Arc<SyncMutex<Vec<Connection>>>) -> io::Result<(Sender, Lease)> {
        self.paths.admit()?;
        self.active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                count.checked_add(1)
            })
            .map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
        *self.idle_since.lock().unwrap() = None;
        self.activity.notify_one();
        Ok((
            self.sender.clone(),
            Lease {
                active: self.active.clone(),
                closed: self.closed.clone(),
                pool: Arc::downgrade(pool),
                idle_since: self.idle_since.clone(),
                activity: self.activity.clone(),
                empty: self.empty.clone(),
                ticket: None,
            },
        ))
    }
}
impl Drop for Connection {
    fn drop(&mut self) {
        if let Some(registry) = &self.empty {
            registry.stop();
        }
        self.token.cancel();
    }
}
struct Lifetime(Arc<AtomicBool>, Option<super::h2_empty::Registry>);
impl Drop for Lifetime {
    fn drop(&mut self) {
        if let Some(registry) = &self.1 {
            registry.stop();
        }
        self.0.store(true, Ordering::Release);
    }
}

pub(super) struct Lease {
    active: Arc<AtomicUsize>,
    closed: Arc<AtomicBool>,
    pool: std::sync::Weak<SyncMutex<Vec<Connection>>>,
    idle_since: Arc<SyncMutex<Option<Instant>>>,
    activity: Arc<tokio::sync::Notify>,
    empty: Option<super::h2_empty::Registry>,
    ticket: Option<super::h2_empty::Ticket>,
}
impl Lease {
    pub(super) fn request(
        &mut self,
        sender: &mut h2::client::SendRequest<Payload>,
        request: http::Request<()>,
        end: bool,
    ) -> Result<(h2::client::ResponseFuture, super::h2_empty::Send), h2::Error> {
        if let Some(registry) = &self.empty {
            let (response, send, ticket) = registry.request(sender, request, end)?;
            self.ticket = Some(ticket);
            Ok((response, send))
        } else {
            sender
                .send_request(request, end)
                .map(|(response, send)| (response, send.into()))
        }
    }
    pub(super) fn admission(&self) -> Option<super::h2_empty::Admission> {
        self.ticket.as_ref().map(super::h2_empty::Ticket::admission)
    }
    pub(super) fn close_stream(&self) {
        if let Some(ticket) = &self.ticket {
            ticket.close();
        }
    }
    pub(super) fn stopped(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        self.ticket.take();
        let pool = self.pool.upgrade();
        let mut connections = pool.as_ref().map(|pool| pool.lock().unwrap());
        if self.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            *self.idle_since.lock().unwrap() = Some(Instant::now());
            self.activity.notify_one();
            let Some(connections) = &mut connections else {
                return;
            };
            let mut idle = 0;
            connections.retain(|connection| {
                if connection.closed.load(Ordering::Acquire) {
                    return false;
                }
                if connection.active.load(Ordering::Acquire) > 0 {
                    return true;
                }
                if !connection.paths.current() {
                    return false;
                }
                idle += 1;
                idle <= MAX_IDLE_CONNECTIONS
            });
        }
    }
}

struct ActivityIo {
    raw: BoxStream,
    last_read: Arc<SyncMutex<Instant>>,
}
impl AsyncRead for ActivityIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.raw).poll_read(cx, buf);
        if buf.filled().len() > before {
            *self.last_read.lock().unwrap() = Instant::now();
        }
        result
    }
}
impl AsyncWrite for ActivityIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.raw).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.raw).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.raw).poll_shutdown(cx)
    }
}
