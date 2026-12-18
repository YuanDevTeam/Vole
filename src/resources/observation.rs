//! Test-only per-run RAII counters. No global allocator, admission limit or
//! process-global reset; concurrent tests use independent scopes.
use std::{
    future::Future,
    io,
    ops::Deref,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    Task,
    Socket,
    Session,
    Association,
    Reassembly,
    Pool,
    Waiter,
    Handshake,
}
impl ResourceKind {
    pub const ALL: [Self; 8] = [
        Self::Task,
        Self::Socket,
        Self::Session,
        Self::Association,
        Self::Reassembly,
        Self::Pool,
        Self::Waiter,
        Self::Handshake,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum QueueKind {
    SocksUdp,
    Hysteria2Udp,
    QuicIncoming,
    QuicOutgoing,
    TuicUdp,
}
impl QueueKind {
    pub const ALL: [Self; 5] = [
        Self::SocksUdp,
        Self::Hysteria2Udp,
        Self::QuicIncoming,
        Self::QuicOutgoing,
        Self::TuicUdp,
    ];
}

#[cfg(any(test, feature = "interop-test"))]
mod enabled {
    use super::*;
    use crate::resources::ActivityStats;
    use std::{
        cell::RefCell,
        sync::{Arc, atomic::Ordering},
    };

    tokio::task_local! { static ACTIVE: ResourceProbe; }
    thread_local! { static SYNCHRONOUS: RefCell<Option<ResourceProbe>> = const { RefCell::new(None) }; }

    fn current() -> Option<ResourceProbe> {
        ACTIVE
            .try_with(Clone::clone)
            .ok()
            .or_else(|| SYNCHRONOUS.with(|slot| slot.borrow().clone()))
    }

    pub fn inherit_thread<F: FnOnce() -> T, T>(operation: F) -> impl FnOnce() -> T {
        let probe = current();
        move || match probe {
            Some(probe) => probe.scope_sync(operation),
            None => operation(),
        }
    }

    #[derive(Debug, Clone)]
    pub struct ResourceProbe {
        counters: Arc<[ActivityStats; 8]>,
        queues: Arc<[ActivityStats; QueueKind::ALL.len()]>,
    }
    impl Default for ResourceProbe {
        fn default() -> Self {
            Self {
                counters: Arc::new(std::array::from_fn(|_| ActivityStats::default())),
                queues: Arc::new(std::array::from_fn(|_| ActivityStats::default())),
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
    pub struct ResourceCount {
        pub kind: ResourceKind,
        pub current: usize,
        pub peak: usize,
    }
    #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
    pub struct ResourceSnapshot {
        pub counts: [ResourceCount; 8],
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
    pub struct QueueCount {
        pub kind: QueueKind,
        pub capacity: usize,
        pub peak: usize,
    }
    impl ResourceSnapshot {
        pub fn current(&self, kind: ResourceKind) -> usize {
            self.counts[kind as usize].current
        }
        pub fn peak(&self, kind: ResourceKind) -> usize {
            self.counts[kind as usize].peak
        }
        pub fn is_idle(&self) -> bool {
            self.counts.iter().all(|count| count.current == 0)
        }
    }
    impl ResourceProbe {
        /// Observe a synchronous Invoke entry and its explicitly inherited
        /// engine thread. Async task-local scopes take precedence. Restores the
        /// caller's previous scope on both success and panic; no global reset.
        pub fn scope_sync<F: FnOnce() -> T, T>(&self, operation: F) -> T {
            struct Restore(Option<ResourceProbe>);
            impl Drop for Restore {
                fn drop(&mut self) {
                    SYNCHRONOUS.with(|slot| {
                        slot.replace(self.0.take());
                    });
                }
            }
            let _restore = Restore(SYNCHRONOUS.with(|slot| slot.replace(Some(self.clone()))));
            operation()
        }
        pub fn scope<F: Future>(&self, future: F) -> impl Future<Output = F::Output> {
            ACTIVE.scope(self.clone(), future)
        }
        pub fn snapshot(&self) -> ResourceSnapshot {
            ResourceSnapshot {
                counts: std::array::from_fn(|i| ResourceCount {
                    kind: ResourceKind::ALL[i],
                    current: self.counters[i].current.load(Ordering::Acquire),
                    peak: self.counters[i].peak.load(Ordering::Relaxed),
                }),
            }
        }
        /// Maximum occupancy of an individual queue in each category, not the
        /// sum across queues. Reserved send permits count as occupied slots.
        pub fn queues(&self) -> [QueueCount; QueueKind::ALL.len()] {
            std::array::from_fn(|i| QueueCount {
                kind: QueueKind::ALL[i],
                capacity: self.queues[i].current.load(Ordering::Relaxed),
                peak: self.queues[i].peak.load(Ordering::Relaxed),
            })
        }
    }
    pub fn observe_queue(kind: QueueKind, occupied: usize, capacity: usize) {
        if let Some(probe) = current() {
            let queue = &probe.queues[kind as usize];
            queue.current.fetch_max(capacity, Ordering::Relaxed);
            queue.peak.fetch_max(occupied, Ordering::Relaxed);
        }
    }
    #[derive(Debug)]
    pub struct Guard {
        probe: Option<ResourceProbe>,
        kind: ResourceKind,
    }
    pub fn track(kind: ResourceKind) -> Guard {
        let probe = current();
        if let Some(probe) = &probe {
            let count = &probe.counters[kind as usize];
            let current = count.current.fetch_add(1, Ordering::AcqRel) + 1;
            count.peak.fetch_max(current, Ordering::Relaxed);
        }
        Guard { probe, kind }
    }
    impl Drop for Guard {
        fn drop(&mut self) {
            if let Some(probe) = &self.probe {
                probe.counters[self.kind as usize]
                    .current
                    .fetch_sub(1, Ordering::AcqRel);
            }
        }
    }
    pub fn bind<F: Future>(future: F) -> impl Future<Output = F::Output> {
        #[cfg(debug_assertions)]
        let future = Box::pin(future);
        match current() {
            Some(probe) => futures_util::future::Either::Left(ACTIVE.scope(probe, future)),
            None => futures_util::future::Either::Right(future),
        }
    }
}

#[cfg(any(test, feature = "interop-test"))]
pub(crate) use enabled::inherit_thread;
#[cfg(any(test, feature = "interop-test"))]
pub(crate) use enabled::{Guard, bind, observe_queue, track};
#[cfg(any(test, feature = "interop-test"))]
pub use enabled::{QueueCount, ResourceCount, ResourceProbe, ResourceSnapshot};

#[cfg(not(any(test, feature = "interop-test")))]
pub(crate) fn observe_queue(_: QueueKind, _: usize, _: usize) {}

#[cfg(not(any(test, feature = "interop-test")))]
#[derive(Debug)]
pub(crate) struct Guard;
// Callers may end a tracked lifetime explicitly. Keep that RAII contract when
// observation is disabled, without adding state, counters, or allocations.
#[cfg(not(any(test, feature = "interop-test")))]
impl Drop for Guard {
    fn drop(&mut self) {}
}
#[cfg(not(any(test, feature = "interop-test")))]
pub(crate) fn track(_: ResourceKind) -> Guard {
    Guard
}
#[cfg(not(any(test, feature = "interop-test")))]
pub(crate) fn bind<F: Future>(future: F) -> F {
    future
}

#[cfg(not(any(test, feature = "interop-test")))]
pub(crate) fn inherit_thread<F: FnOnce() -> T, T>(operation: F) -> F {
    operation
}

pub(crate) fn spawn<F>(future: F) -> tokio::task::JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    tokio::spawn(task(future))
}

pub(crate) fn task<F: Future>(future: F) -> impl Future<Output = F::Output> {
    use tracing::instrument::WithSubscriber;
    let guard = track(ResourceKind::Task);
    #[cfg(debug_assertions)]
    let future = Box::pin(future);
    bind(async move {
        let _guard = guard;
        future.await
    })
    .with_current_subscriber()
}

/// IO plus a test-only lifetime guard. In release builds the guard is a ZST;
/// it adds no allocation, shared counter or admission behavior.
#[derive(Debug)]
pub struct ObservedIo<T> {
    inner: T,
    _guard: Guard,
    #[cfg(any(
        feature = "invoke",
        all(
            feature = "tun",
            any(target_os = "linux", target_vendor = "apple", windows, test)
        )
    ))]
    path: Option<crate::egress::Lease>,
    #[cfg(any(
        feature = "invoke",
        all(
            feature = "tun",
            any(target_os = "linux", target_vendor = "apple", windows, test)
        )
    ))]
    waiters: [Option<Pin<Box<tokio_util::sync::WaitForCancellationFutureOwned>>>; 2],
}
impl<T> ObservedIo<T> {
    #[cfg(any(
        feature = "invoke",
        all(
            feature = "tun",
            any(target_os = "linux", target_vendor = "apple", windows, test)
        )
    ))]
    pub(crate) fn track_path(mut self, path: Option<crate::egress::Lease>) -> io::Result<Self> {
        if let Some(lease) = &path {
            lease.check()?;
            crate::resources::CarrierPaths::record(lease);
        }
        self.path = path;
        Ok(self)
    }

    #[cfg(any(
        feature = "invoke",
        all(
            feature = "tun",
            any(target_os = "linux", target_vendor = "apple", windows, test)
        )
    ))]
    #[cfg_attr(
        not(any(
            feature = "invoke",
            target_os = "linux",
            target_vendor = "apple",
            windows
        )),
        allow(dead_code)
    )]
    pub(crate) fn path(&self) -> Option<&crate::egress::Lease> {
        self.path.as_ref()
    }

    // Do not poll the shared cancellation token for every successful IO.
    // A retired source may still drain. Only a revoked source aborts IO.
    #[inline]
    fn poll_bound<R>(
        &mut self,
        cx: &mut Context<'_>,
        writing: bool,
        op: impl FnOnce(Pin<&mut T>, &mut Context<'_>) -> Poll<io::Result<R>>,
    ) -> Poll<io::Result<R>>
    where
        T: Unpin,
    {
        #[cfg(any(
            feature = "invoke",
            all(
                feature = "tun",
                any(target_os = "linux", target_vendor = "apple", windows, test)
            )
        ))]
        if self
            .path
            .as_ref()
            .is_some_and(|path| !path.is_current() && path.revoked().is_cancelled())
        {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        let result = op(Pin::new(&mut self.inner), cx);
        // Register after Pending. The initial poll also observes revocation
        // during the IO itself. Split streams need independent wakers.
        #[cfg(any(
            feature = "invoke",
            all(
                feature = "tun",
                any(target_os = "linux", target_vendor = "apple", windows, test)
            )
        ))]
        if result.is_pending()
            && let Some(path) = &self.path
        {
            let wait = self.waiters[usize::from(writing)]
                .get_or_insert_with(|| Box::pin(path.revoked().clone().cancelled_owned()));
            if wait.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
            }
        }
        #[cfg(not(any(
            feature = "invoke",
            all(
                feature = "tun",
                any(target_os = "linux", target_vendor = "apple", windows, test)
            )
        )))]
        let _ = writing;
        result
    }

    pub(crate) fn with_guard(inner: T, guard: Guard) -> Self {
        Self {
            inner,
            _guard: guard,
            #[cfg(any(
                feature = "invoke",
                all(
                    feature = "tun",
                    any(target_os = "linux", target_vendor = "apple", windows, test)
                )
            ))]
            path: None,
            #[cfg(any(
                feature = "invoke",
                all(
                    feature = "tun",
                    any(target_os = "linux", target_vendor = "apple", windows, test)
                )
            ))]
            waiters: [None, None],
        }
    }
    pub(crate) fn new(inner: T, kind: ResourceKind) -> Self {
        Self::with_guard(inner, track(kind))
    }
}
impl<T> Deref for ObservedIo<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.inner
    }
}
impl<T: AsyncRead + Unpin> AsyncRead for ObservedIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_bound(cx, false, |io, cx| io.poll_read(cx, buffer))
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for ObservedIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_bound(cx, true, |io, cx| io.poll_write(cx, buffer))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_bound(cx, true, |io, cx| io.poll_flush(cx))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffers: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.poll_bound(cx, true, |io, cx| io.poll_write_vectored(cx, buffers))
    }
}

#[cfg(all(test, feature = "tun"))]
#[tokio::test]
async fn active_io_drains_until_revocation_wakes_both_halves() {
    use crate::egress::{EgressManager, Route};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let manager = EgressManager::default();
    let route = |index: u32| Route {
        interface: format!("lan{index}"),
        index,
        address: std::net::Ipv4Addr::new(192, 0, 2, index as u8).into(),
        prefix: 0,
        gateway: None,
        metric: index.into(),
    };
    manager.publish(vec![route(2)]);
    let lease = manager.select("203.0.113.7".parse().unwrap()).unwrap();
    let (client, mut peer) = tokio::io::duplex(1);
    let mut io = ObservedIo::new(client, ResourceKind::Socket)
        .track_path(Some(lease))
        .unwrap();
    manager.publish(vec![route(1), route(2)]);
    io.write_u8(1).await.unwrap();
    assert_eq!(peer.read_u8().await.unwrap(), 1);
    io.write_u8(2).await.unwrap();
    let (mut read, mut write) = tokio::io::split(io);
    let task = tokio::spawn(async move { tokio::join!(read.read_u8(), write.write_u8(3)) });
    tokio::task::yield_now().await;
    assert!(!task.is_finished());
    manager.publish(vec![route(1)]);
    let (r, w) = tokio::time::timeout(std::time::Duration::from_secs(1), task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
    assert_eq!(w.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
}
