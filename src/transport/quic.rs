//! Single-connection, bounded public DatagramTransport to AsyncUdpSocket adapter.

mod runtime;
pub(crate) use runtime::OwnedRuntime;

#[cfg(all(
    target_os = "linux",
    any(feature = "outbound-tuic", feature = "quinn-h3-transport")
))]
mod linux_udp;
#[cfg(all(
    target_os = "linux",
    any(feature = "outbound-tuic", feature = "quinn-h3-transport")
))]
mod physical;
mod policy;
pub(crate) use policy::datagram_payload_limit;
pub use policy::{RECEIVE_WINDOW_POLICY, ReceiveWindowPolicy, configure_receive_windows};

use std::{
    collections::VecDeque,
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use crate::{
    dispatch::{DatagramBudget, DatagramTransport, DispatchError},
    session::{Datagram, Destination},
};
use bytes::Bytes;
use futures_util::{FutureExt, task::AtomicWaker};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::{sync::Notify, task::JoinHandle};
use tokio_util::sync::CancellationToken;

pub const QUEUE_LIMIT: usize = 32;
pub const CLOSE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

#[cfg(all(test, any(target_vendor = "apple", windows)))]
#[path = "quic/send_batch_memory_tests.rs"]
mod send_batch_memory_tests;

#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    pub sent: usize,
    pub received: usize,
    pub rejected_source: usize,
    pub rejected_oversize: usize,
    pub dropped_full: usize,
    pub peak_outgoing: usize,
    pub peak_incoming: usize,
}

#[derive(Default)]
struct State {
    incoming: VecDeque<Bytes>,
    outgoing: VecDeque<Bytes>,
    // A rejected Quinn transmit must be able to reserve all its packet slots on retry.
    writable_slots: usize,
    closed: bool,
    error: Option<io::ErrorKind>,
    stats: Stats,
}

struct Shared {
    state: Mutex<State>,
    changed: Notify,
    reader: AtomicWaker,
    writer: AtomicWaker,
    incoming_limit: usize,
    outgoing_limit: usize,
}

impl Default for Shared {
    fn default() -> Self {
        Self::with_queue_limits(QUEUE_LIMIT, QUEUE_LIMIT)
    }
}

impl Shared {
    fn with_queue_limits(incoming_limit: usize, outgoing_limit: usize) -> Self {
        Self {
            state: Mutex::new(State::default()),
            changed: Notify::new(),
            reader: AtomicWaker::new(),
            writer: AtomicWaker::new(),
            incoming_limit: incoming_limit.max(1),
            outgoing_limit: outgoing_limit.max(1),
        }
    }

    fn finish(&self, error: Option<io::ErrorKind>) {
        let mut state = self.state.lock().unwrap();
        state.closed = true;
        state.error = state.error.or(error);
        state.incoming.clear();
        state.outgoing.clear();
        drop(state);
        self.reader.wake();
        self.writer.wake();
        self.changed.notify_waiters();
    }
}

/// One QUIC connection to one logical peer; no implicit socket creation or DNS.
pub struct DatagramSocket {
    peer: SocketAddr,
    budget: DatagramBudget,
    #[cfg(windows)]
    windows_transmit_segments: usize,
    shared: Arc<Shared>,
    #[cfg(all(
        target_os = "linux",
        any(feature = "outbound-tuic", feature = "quinn-h3-transport")
    ))]
    physical: Option<Box<physical::Socket>>,
}

impl std::fmt::Debug for DatagramSocket {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        output
            .debug_struct("ControlledDatagramSocket")
            .finish_non_exhaustive()
    }
}

impl DatagramSocket {
    #[cfg(any(feature = "outbound-tuic", feature = "quinn-h3-transport"))]
    pub(crate) fn configure_transport(&self, limits: &mut quinn::TransportConfig) {
        limits.enable_segmentation_offload(self.max_transmit_segments() > 1);
    }

    /// The endpoint must configure its QUIC MTU no larger than this budget.
    pub fn budget(&self) -> DatagramBudget {
        self.budget
    }

    pub fn stats(&self) -> Stats {
        self.shared.state.lock().unwrap().stats
    }

    /// Transfers one validated packet to an owner which can consume storage.
    /// The borrowed AsyncUdpSocket path remains available to other engines.
    #[cfg(feature = "quiche-h3-transport")]
    pub(crate) fn poll_recv_owned(&self, cx: &mut Context<'_>) -> Poll<io::Result<Bytes>> {
        let mut state = self.shared.state.lock().unwrap();
        if state.closed {
            return Poll::Ready(Err(state.error.unwrap_or(io::ErrorKind::BrokenPipe).into()));
        }
        let was_full = state.incoming.len() == self.shared.incoming_limit;
        let Some(payload) = state.incoming.pop_front() else {
            self.shared.reader.register(cx.waker());
            return Poll::Pending;
        };
        drop(state);
        if was_full {
            self.shared.changed.notify_one();
        }
        Poll::Ready(Ok(payload))
    }

    /// Enqueues a bounded prefix of ready QUIC packets under one lock so the
    /// datagram driver wakes to a full ready batch rather than one packet.
    #[cfg(feature = "quiche-h3-transport")]
    pub(crate) fn try_send_owned_batch(&self, packets: &mut VecDeque<Bytes>) -> io::Result<usize> {
        let mut state = self.shared.state.lock().unwrap();
        if state.closed {
            return Err(state.error.unwrap_or(io::ErrorKind::BrokenPipe).into());
        }
        let available = self
            .shared
            .outgoing_limit
            .saturating_sub(state.outgoing.len());
        if available == 0 {
            state.writable_slots = state.writable_slots.max(1);
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let was_empty = state.outgoing.is_empty();
        let mut accepted = 0;
        while accepted < available {
            let Some(payload) = packets.front() else {
                break;
            };
            if payload.len() > usize::from(self.budget.transmit()) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let payload = packets.pop_front().unwrap();
            state.outgoing.push_back(payload);
            accepted += 1;
        }
        if !packets.is_empty() {
            state.writable_slots = state.writable_slots.max(1);
        }
        if accepted != 0 {
            state.stats.peak_outgoing = state.stats.peak_outgoing.max(state.outgoing.len());
            crate::resources::observation::observe_queue(
                crate::resources::observation::QueueKind::QuicOutgoing,
                state.outgoing.len(),
                self.shared.outgoing_limit,
            );
        }
        drop(state);
        if was_empty && accepted != 0 {
            self.shared.changed.notify_one();
        }
        Ok(accepted)
    }

    /// Waits for previously enqueued packets to pass the controlled transport.
    /// This is local IO progress, not acknowledgement by the QUIC peer.
    pub(crate) fn poll_transmitted(
        &self,
        cx: &mut Context<'_>,
        count: usize,
    ) -> Poll<io::Result<()>> {
        let state = self.shared.state.lock().unwrap();
        if state.closed {
            return Poll::Ready(Err(state.error.unwrap_or(io::ErrorKind::BrokenPipe).into()));
        }
        if state.stats.sent >= count {
            Poll::Ready(Ok(()))
        } else {
            // Progress is published under the same lock, so register only
            // the blocked operation without a gap for a lost notification.
            self.shared.writer.register(cx.waker());
            Poll::Pending
        }
    }
}

pub struct DatagramDriver {
    shared: Arc<Shared>,
    cancel: CancellationToken,
    task: Option<JoinHandle<io::Result<()>>>,
    #[cfg(all(
        target_os = "linux",
        any(feature = "outbound-tuic", feature = "quinn-h3-transport")
    ))]
    physical: Option<physical::Retirement>,
}

impl DatagramDriver {
    pub async fn stop(mut self) -> io::Result<()> {
        self.join().await
    }

    /// Cancellation-safe join for an owner which retains this driver during
    /// a retiring-path grace period. A cancelled join can be awaited again.
    pub(crate) async fn join(&mut self) -> io::Result<()> {
        self.cancel.cancel();
        let Some(task) = self.task.as_mut() else {
            return Ok(());
        };
        let result = task.await;
        self.task.take();
        result.map_err(|_| io::Error::from(io::ErrorKind::Other))?
    }
}

impl Drop for DatagramDriver {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.shared.finish(None);
        #[cfg(all(
            target_os = "linux",
            any(feature = "outbound-tuic", feature = "quinn-h3-transport")
        ))]
        if let Some(physical) = &self.physical {
            physical.retire();
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Protected physical IO remains owned by its original transport and Dialer.
/// This lease does not provide another socket factory or expose descriptor IO.
#[cfg(all(
    target_os = "linux",
    any(feature = "outbound-tuic", feature = "quinn-h3-transport")
))]
#[doc(hidden)]
pub struct PhysicalQuicLease {
    pub(crate) socket: Arc<crate::dialer::PhysicalDatagram>,
    pub(crate) settings: crate::config::QuicSocketSettings,
}

#[cfg(any(feature = "outbound-tuic", feature = "quinn-h3-transport"))]
pub(crate) async fn attach_quinn(
    transport: Box<dyn DatagramTransport>,
    peer: SocketAddr,
    budget: DatagramBudget,
) -> io::Result<(Arc<DatagramSocket>, DatagramDriver)> {
    #[cfg(all(
        target_os = "linux",
        any(feature = "outbound-tuic", feature = "quinn-h3-transport")
    ))]
    let mut transport = transport;
    if peer.port() == 0 || peer.ip().is_unspecified() || peer.ip().is_multicast() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let budget = budget.intersect(transport.payload_budget(&Destination::Ip(peer)));
    budget.quic_payload_limit()?;
    #[cfg(all(
        target_os = "linux",
        any(feature = "outbound-tuic", feature = "quinn-h3-transport")
    ))]
    if let Some(lease) = transport
        .lease_quic_socket(peer)
        .await
        .map_err(dispatch_error)?
    {
        let shared = Arc::new(Shared::default());
        #[cfg(any(feature = "invoke", feature = "tun"))]
        let revoked = lease.socket.path().map(|path| path.revoked().clone());
        let physical = match physical::Socket::new(lease, peer, budget, shared.clone()) {
            Ok(Some(socket)) => socket,
            // Optional receive-ECN metadata is unavailable. Retain this same
            // protected transport and its original bounded packet path.
            Ok(None) => return attach(transport, peer, budget),
            Err(error) => {
                let _ = tokio::time::timeout(CLOSE_TIMEOUT, transport.close()).await;
                return Err(error);
            }
        };
        let retirement = physical.retirement();
        let task_retirement = retirement.clone();
        let socket = Arc::new(DatagramSocket {
            peer,
            budget,
            shared: shared.clone(),
            physical: Some(Box::new(physical)),
        });
        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();
        let task_shared = shared.clone();
        let task = crate::resources::observation::spawn(async move {
            // The native endpoint directly polls the same protected socket;
            // no packet queue, auxiliary receive pump, or keepalive is added.
            // QUIC reads the native UDP socket directly. Wake the endpoint
            // on source loss, while still allowing a retired route to drain.
            #[cfg(any(feature = "invoke", feature = "tun"))]
            let error = match revoked {
                Some(token) => tokio::select! {
                    () = task_cancel.cancelled() => None,
                    () = token.cancelled() => Some(io::ErrorKind::ConnectionAborted),
                },
                None => {
                    task_cancel.cancelled().await;
                    None
                }
            };
            #[cfg(not(any(feature = "invoke", feature = "tun")))]
            let error = {
                task_cancel.cancelled().await;
                None
            };
            task_shared.finish(error);
            task_retirement.retire();
            let result = tokio::time::timeout(CLOSE_TIMEOUT, transport.close()).await;
            drop(transport);
            result
                .map_err(|_| io::ErrorKind::TimedOut)?
                .map_err(dispatch_error)
        });
        return Ok((
            socket,
            DatagramDriver {
                shared,
                cancel,
                task: Some(task),
                physical: Some(retirement),
            },
        ));
    }
    attach(transport, peer, budget)
}

pub fn attach(
    transport: Box<dyn DatagramTransport>,
    peer: SocketAddr,
    budget: DatagramBudget,
) -> io::Result<(Arc<DatagramSocket>, DatagramDriver)> {
    attach_mapped(transport, peer, peer, budget)
}

/// Keep one logical QUIC peer while this transport owns exactly one physical
/// endpoint. Each hop uses a fresh Vole transport; no direct socket creation.
pub fn attach_mapped(
    transport: Box<dyn DatagramTransport>,
    logical_peer: SocketAddr,
    physical_peer: SocketAddr,
    budget: DatagramBudget,
) -> io::Result<(Arc<DatagramSocket>, DatagramDriver)> {
    attach_mapped_on_network(transport, logical_peer, physical_peer, budget, None)
}

struct AttachOptions {
    incoming_limit: usize,
    outgoing_limit: usize,
    #[cfg(any(target_vendor = "apple", windows))]
    send_batch_limit: usize,
    network_revoked: Option<tokio_util::sync::WaitForCancellationFutureOwned>,
}

impl Default for AttachOptions {
    fn default() -> Self {
        Self {
            incoming_limit: QUEUE_LIMIT,
            outgoing_limit: QUEUE_LIMIT,
            #[cfg(target_vendor = "apple")]
            send_batch_limit: crate::dispatch::DATAGRAM_SEND_BATCH_LIMIT,
            #[cfg(windows)]
            send_batch_limit: 0,
            network_revoked: None,
        }
    }
}

pub(crate) fn attach_mapped_on_network(
    transport: Box<dyn DatagramTransport>,
    logical_peer: SocketAddr,
    physical_peer: SocketAddr,
    budget: DatagramBudget,
    network_revoked: Option<tokio_util::sync::WaitForCancellationFutureOwned>,
) -> io::Result<(Arc<DatagramSocket>, DatagramDriver)> {
    attach_mapped_inner(
        transport,
        logical_peer,
        physical_peer,
        budget,
        AttachOptions {
            network_revoked,
            ..AttachOptions::default()
        },
    )
}

#[cfg(windows)]
pub(crate) fn attach_windows_udp_batch(
    transport: Box<dyn DatagramTransport>,
    peer: SocketAddr,
    budget: DatagramBudget,
) -> io::Result<(Arc<DatagramSocket>, DatagramDriver)> {
    attach_mapped_inner(
        transport,
        peer,
        peer,
        budget,
        AttachOptions {
            send_batch_limit: crate::dispatch::DATAGRAM_SEND_BATCH_LIMIT,
            ..AttachOptions::default()
        },
    )
}

#[cfg(windows)]
pub(crate) fn attach_windows_h3_datagrams(
    transport: Box<dyn DatagramTransport>,
    peer: SocketAddr,
    budget: DatagramBudget,
) -> io::Result<(Arc<DatagramSocket>, DatagramDriver)> {
    // Keep RX deep (128) to absorb downlink bursts while smoothing TX into
    // 8-packet USO bursts with a 16-slot TX queue matching the peer's budget.
    attach_mapped_inner(
        transport,
        peer,
        peer,
        budget,
        AttachOptions {
            incoming_limit: 128,
            outgoing_limit: 16,
            send_batch_limit: 8.min(crate::dispatch::DATAGRAM_SEND_BATCH_LIMIT),
            network_revoked: None,
        },
    )
}

#[cfg(all(target_os = "linux", feature = "quiche-h3-transport"))]
pub(crate) fn attach_linux_h3_datagrams(
    transport: Box<dyn DatagramTransport>,
    peer: SocketAddr,
    budget: DatagramBudget,
) -> io::Result<(Arc<DatagramSocket>, DatagramDriver)> {
    // Keep RX deep (128) to absorb downlink bursts while keeping TX compact (16)
    // so QUIC pacing and congestion control react promptly without queue bloat.
    attach_mapped_inner(
        transport,
        peer,
        peer,
        budget,
        AttachOptions {
            incoming_limit: 128,
            outgoing_limit: 16,
            network_revoked: None,
        },
    )
}

#[cfg(all(windows, feature = "outbound-hysteria2"))]
pub(crate) fn attach_mapped_windows_udp_batch(
    transport: Box<dyn DatagramTransport>,
    logical_peer: SocketAddr,
    physical_peer: SocketAddr,
    budget: DatagramBudget,
) -> io::Result<(Arc<DatagramSocket>, DatagramDriver)> {
    attach_mapped_inner(
        transport,
        logical_peer,
        physical_peer,
        budget,
        AttachOptions {
            send_batch_limit: crate::dispatch::DATAGRAM_SEND_BATCH_LIMIT,
            ..AttachOptions::default()
        },
    )
}

fn attach_mapped_inner(
    mut transport: Box<dyn DatagramTransport>,
    logical_peer: SocketAddr,
    physical_peer: SocketAddr,
    budget: DatagramBudget,
    options: AttachOptions,
) -> io::Result<(Arc<DatagramSocket>, DatagramDriver)> {
    if [logical_peer, physical_peer]
        .iter()
        .any(|peer| peer.port() == 0 || peer.ip().is_unspecified() || peer.ip().is_multicast())
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let budget = budget.intersect(transport.payload_budget(&Destination::Ip(physical_peer)));
    budget.quic_payload_limit()?;
    let shared = Arc::new(Shared::with_queue_limits(
        options.incoming_limit,
        options.outgoing_limit,
    ));
    let socket = Arc::new(DatagramSocket {
        peer: logical_peer,
        budget,
        #[cfg(windows)]
        windows_transmit_segments: if options.send_batch_limit > 0 {
            (crate::dispatch::DATAGRAM_SEND_BATCH_BYTES / usize::from(budget.transmit()))
                .clamp(1, options.send_batch_limit)
        } else {
            1
        },
        shared: shared.clone(),
        #[cfg(all(
            target_os = "linux",
            any(feature = "outbound-tuic", feature = "quinn-h3-transport")
        ))]
        physical: None,
    });
    let cancel = CancellationToken::new();
    let task_shared = shared.clone();
    let task_cancel = cancel.clone();
    #[cfg(any(target_vendor = "apple", windows))]
    let send_batch_limit = options.send_batch_limit;
    let network_revoked = options.network_revoked;
    let task = crate::resources::observation::spawn(async move {
        let result = {
            let io = drive(
                &mut *transport,
                physical_peer,
                budget,
                &task_shared,
                &task_cancel,
                #[cfg(any(target_vendor = "apple", windows))]
                send_batch_limit,
            );
            match network_revoked {
                // Graph Stop revokes the registration before joining the outbound.
                // Retire its path before the same revocation wakes a protected read.
                Some(revoked) => tokio::select! {
                    biased;
                    () = revoked => Ok(()),
                    result = io => result,
                },
                None => io.await,
            }
        };
        task_shared.finish(result.as_ref().err().map(io::Error::kind));
        // The owned upstream must not hold synchronous Stop indefinitely.
        let closed = tokio::time::timeout(CLOSE_TIMEOUT, transport.close()).await;
        drop(transport);
        result?;
        closed
            .map_err(|_| io::ErrorKind::TimedOut)?
            .map_err(dispatch_error)
    });
    Ok((
        socket,
        DatagramDriver {
            shared,
            cancel,
            task: Some(task),
            #[cfg(all(
                target_os = "linux",
                any(feature = "outbound-tuic", feature = "quinn-h3-transport")
            ))]
            physical: None,
        },
    ))
}

enum PendingSend {
    Single(crate::dispatch::OwnedDatagramSend),
    #[cfg(any(target_vendor = "apple", windows))]
    Batch {
        operation: crate::dispatch::OwnedDatagramBatchSend,
        submitted: usize,
    },
}
enum SendCompletion {
    Single,
    #[cfg(any(target_vendor = "apple", windows))]
    Batch(usize),
    #[cfg(windows)]
    SegmentationUnavailable,
}
impl PendingSend {
    async fn complete(&mut self) -> io::Result<SendCompletion> {
        match self {
            Self::Single(operation) => {
                operation.as_mut().await.map_err(dispatch_error)?;
                Ok(SendCompletion::Single)
            }
            #[cfg(any(target_vendor = "apple", windows))]
            Self::Batch {
                operation,
                submitted,
            } => match crate::dispatch::classify_batch_send_result(
                operation.as_mut().await,
                *submitted,
            )? {
                crate::dispatch::BatchSendResult::Accepted(accepted) => {
                    Ok(SendCompletion::Batch(accepted))
                }
                #[cfg(windows)]
                crate::dispatch::BatchSendResult::Unavailable => {
                    Ok(SendCompletion::SegmentationUnavailable)
                }
            },
        }
    }
}

#[cfg(any(target_vendor = "apple", windows))]
fn ready_send_batch(shared: &Shared, peer: SocketAddr, limit: usize) -> Vec<Datagram> {
    let state = shared.state.lock().unwrap();
    if state.closed || state.outgoing.len() < 2 {
        return Vec::new();
    }
    #[cfg(windows)]
    {
        let count = crate::dispatch::windows_segmented_prefix_len(
            state.outgoing.iter().map(Bytes::len),
            limit,
        );
        state
            .outgoing
            .iter()
            .take(count)
            .map(|payload| Datagram {
                remote: peer.into(),
                payload: payload.clone(),
                sniffed_domain: None,
            })
            .collect()
    }
    #[cfg(not(windows))]
    {
        let mut bytes = 0usize;
        state
            .outgoing
            .iter()
            .take(limit)
            .take_while(|payload| {
                bytes += payload.len();
                bytes <= crate::dispatch::DATAGRAM_SEND_BATCH_BYTES
            })
            .map(|payload| Datagram {
                remote: peer.into(),
                payload: payload.clone(),
                sniffed_domain: None,
            })
            .collect()
    }
}

async fn drive(
    transport: &mut dyn DatagramTransport,
    peer: SocketAddr,
    budget: DatagramBudget,
    shared: &Shared,
    cancel: &CancellationToken,
    #[cfg(any(target_vendor = "apple", windows))] send_batch_limit: usize,
) -> io::Result<()> {
    let mut has_sent = false;
    let mut receive_scratch = Vec::new();
    let mut pending_send: Option<PendingSend> = None;
    #[cfg(any(target_vendor = "apple", windows))]
    let mut batch_available = send_batch_limit > 0;
    let mut received_batch = Vec::new();
    loop {
        let (rx_space, can_send) = {
            let state = shared.state.lock().unwrap();
            (
                shared.incoming_limit.saturating_sub(state.incoming.len()),
                pending_send.is_none() && !state.outgoing.is_empty(),
            )
        };
        let can_receive = rx_space > 0;
        tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            _ = shared.changed.notified() => {},
            sent = async { pending_send.as_mut().expect("owned send branch").complete().await }, if pending_send.is_some() => {
                let sent = sent?;
                pending_send.take();
                has_sent = true;
                let mut state = shared.state.lock().unwrap();
                match sent {
                    SendCompletion::Single => state.stats.sent += 1,
                    #[cfg(windows)]
                    SendCompletion::SegmentationUnavailable => {
                        // No packet left the socket. Keep the FIFO and use the same socket's ordinary path.
                        batch_available = false;
                        continue;
                    }
                    #[cfg(any(target_vendor = "apple", windows))]
                    SendCompletion::Batch(accepted) => {
                        // Driver Drop may have cleared the queue while IO completed.
                        if state.closed { return Ok(()); }
                        if state.outgoing.len() < accepted {
                            return Err(io::ErrorKind::InvalidData.into());
                        }
                        drop(state.outgoing.drain(..accepted));
                        state.stats.sent += accepted;
                    }
                }
                drop(state);
                shared.writer.wake();
            },
            // Notify permits coalesce. A producer may have queued several
            // packets before this owner runs, so queued TX is itself ready.
            _ = std::future::ready(()), if can_send => {},
            received = receive_packet(transport, &mut receive_scratch), if has_sent && can_receive => {
                received_batch.clear();
                received_batch.push(received.map_err(dispatch_error)?);
                if transport.supports_poll_receive() {
                    let max_extra = if shared.incoming_limit > QUEUE_LIMIT {
                        31
                    } else {
                        15
                    };
                    let extra = rx_space.saturating_sub(1).min(max_extra);
                    for _ in 0..extra {
                        let Some(next) = std::future::poll_fn(|context| {
                            transport.poll_receive(context, &mut receive_scratch)
                        })
                        .now_or_never() else {
                            break;
                        };
                        received_batch.push(next.map_err(dispatch_error)?);
                    }
                }
                let mut state = shared.state.lock().unwrap();
                let mut woke = false;
                for datagram in received_batch.drain(..) {
                    if datagram.remote != Destination::Ip(peer) {
                        state.stats.rejected_source += 1;
                    } else if datagram.payload.len() > usize::from(budget.receive()) {
                        state.stats.rejected_oversize += 1;
                    } else if state.incoming.len() == shared.incoming_limit {
                        state.stats.dropped_full += 1;
                    } else {
                        state.incoming.push_back(datagram.payload);
                        state.stats.received += 1;
                        state.stats.peak_incoming = state.stats.peak_incoming.max(state.incoming.len());
                        crate::resources::observation::observe_queue(
                            crate::resources::observation::QueueKind::QuicIncoming,
                            state.incoming.len(),
                            shared.incoming_limit,
                        );
                        woke = true;
                    }
                }
                drop(state);
                if woke {
                    shared.reader.wake();
                }
            }
        }
        if pending_send.is_none() {
            // Windows DIRECT's ordinary first send establishes the physical
            // socket. The prefix operation never initializes a socket.
            #[cfg(any(target_vendor = "apple", windows))]
            if batch_available && (!cfg!(windows) || has_sent) {
                // Clone handles only. The original FIFO remains the capacity
                // ledger until a positive physical completion consumes a prefix.
                let packets = ready_send_batch(shared, peer, send_batch_limit);
                if packets.len() >= 2 {
                    let submitted = packets.len();
                    match transport.send_batch_owned(packets) {
                        Ok(operation) => {
                            pending_send = Some(PendingSend::Batch {
                                operation,
                                submitted,
                            });
                            continue;
                        }
                        // DIRECT may become eligible after its ordinary first
                        // send initializes IO. Later refusal is stable here.
                        Err(_) if has_sent => batch_available = false,
                        Err(_) => {}
                    }
                }
            }
            let payload = shared.state.lock().unwrap().outgoing.pop_front();
            if let Some(payload) = payload {
                shared.writer.wake();
                let packet = Datagram {
                    remote: Destination::Ip(peer),
                    payload,
                    sniffed_domain: None,
                };
                match transport.send_owned(packet) {
                    Ok(send) => pending_send = Some(PendingSend::Single(send)),
                    Err(packet) => {
                        // An upstream without an owned path keeps its existing
                        // cancellation-safe send; never open another socket.
                        tokio::select! {
                            _ = cancel.cancelled() => return Ok(()),
                            sent = transport.send(packet) => sent.map_err(dispatch_error)?,
                        }
                        has_sent = true;
                        let mut state = shared.state.lock().unwrap();
                        state.stats.sent += 1;
                        shared.writer.wake();
                    }
                }
            }
        }
    }
}

async fn receive_packet(
    transport: &mut dyn DatagramTransport,
    scratch: &mut Vec<u8>,
) -> Result<Datagram, DispatchError> {
    if transport.supports_poll_receive() {
        std::future::poll_fn(|context| transport.poll_receive(context, scratch)).await
    } else {
        transport.receive().await
    }
}

fn dispatch_error(error: DispatchError) -> io::Error {
    match error {
        DispatchError::NotAllowed => io::ErrorKind::PermissionDenied,
        DispatchError::TimedOut => io::ErrorKind::TimedOut,
        _ => io::ErrorKind::ConnectionAborted,
    }
    .into()
}

struct PacketPoller(Arc<Shared>);

impl std::fmt::Debug for PacketPoller {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        output.write_str("PacketPoller")
    }
}

impl UdpPoller for PacketPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.0.state.lock().unwrap();
        if state.closed {
            return Poll::Ready(Err(state.error.unwrap_or(io::ErrorKind::BrokenPipe).into()));
        }
        if self.0.outgoing_limit - state.outgoing.len() >= state.writable_slots.max(1) {
            state.writable_slots = 0;
            Poll::Ready(Ok(()))
        } else {
            self.0.writer.register(cx.waker());
            Poll::Pending
        }
    }
}

impl AsyncUdpSocket for DatagramSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        #[cfg(all(
            target_os = "linux",
            any(feature = "outbound-tuic", feature = "quinn-h3-transport")
        ))]
        if let Some(socket) = &self.physical {
            return socket.create_io_poller();
        }
        Box::pin(PacketPoller(self.shared.clone()))
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> io::Result<()> {
        #[cfg(all(
            target_os = "linux",
            any(feature = "outbound-tuic", feature = "quinn-h3-transport")
        ))]
        if let Some(socket) = &self.physical {
            return socket.try_send(transmit);
        }
        let limit = self.max_transmit_segments();
        let len = transmit.contents.len();
        let stride = transmit.segment_size.unwrap_or(len);
        if transmit.destination != self.peer
            || transmit.src_ip.is_some()
            || stride > usize::from(self.budget.transmit())
            || (transmit.segment_size.is_some() && (limit == 1 || stride == 0 || len == 0))
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let count = transmit.segment_size.map_or(1, |size| len.div_ceil(size));
        if count > limit {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut state = self.shared.state.lock().unwrap();
        if state.closed {
            return Err(state.error.unwrap_or(io::ErrorKind::BrokenPipe).into());
        }
        if count > self.shared.outgoing_limit - state.outgoing.len() {
            state.writable_slots = state.writable_slots.max(count);
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let was_empty = state.outgoing.is_empty();
        // Each slice owns its place in the FIFO. The physical driver can send
        // the confirmed prefix or fall back to individual UDP datagrams.
        let mut payload = Bytes::copy_from_slice(transmit.contents);
        for _ in 1..count {
            state.outgoing.push_back(payload.split_to(stride));
        }
        state.outgoing.push_back(payload);
        state.stats.peak_outgoing = state.stats.peak_outgoing.max(state.outgoing.len());
        crate::resources::observation::observe_queue(
            crate::resources::observation::QueueKind::QuicOutgoing,
            state.outgoing.len(),
            self.shared.outgoing_limit,
        );
        drop(state);
        if was_empty {
            self.shared.changed.notify_one();
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        #[cfg(all(
            target_os = "linux",
            any(feature = "outbound-tuic", feature = "quinn-h3-transport")
        ))]
        if let Some(socket) = &self.physical {
            return socket.poll_recv(cx, buffers, meta);
        }
        let mut state = self.shared.state.lock().unwrap();
        if state.closed {
            return Poll::Ready(Err(state.error.unwrap_or(io::ErrorKind::BrokenPipe).into()));
        }
        let Some(payload) = state.incoming.front() else {
            self.shared.reader.register(cx.waker());
            return Poll::Pending;
        };
        if buffers.is_empty() || meta.is_empty() || buffers[0].len() < payload.len() {
            return Poll::Ready(Err(io::ErrorKind::InvalidInput.into()));
        }
        let was_full = state.incoming.len() == self.shared.incoming_limit;
        let mut received = 0;
        for (buffer, metadata) in buffers.iter_mut().zip(meta.iter_mut()) {
            let Some(payload) = state.incoming.front() else {
                break;
            };
            // A short later buffer must not discard a packet or hide the
            // packets already copied into the caller's batch.
            if buffer.len() < payload.len() {
                break;
            }
            buffer[..payload.len()].copy_from_slice(payload);
            *metadata = quinn::udp::RecvMeta {
                addr: self.peer,
                len: payload.len(),
                stride: payload.len(),
                ecn: None,
                dst_ip: None,
            };
            state.incoming.pop_front();
            received += 1;
        }
        drop(state);
        // Only a full queue suppresses the owner's physical receive. Other
        // consumption must leave its already pending receive undisturbed.
        if was_full {
            self.shared.changed.notify_one();
        }
        Poll::Ready(Ok(received))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        #[cfg(all(
            target_os = "linux",
            any(feature = "outbound-tuic", feature = "quinn-h3-transport")
        ))]
        if let Some(socket) = &self.physical {
            return socket.local_addr();
        }
        // Logical socket metadata only. Vole's public datagram transport owns
        // physical sockets and intentionally does not expose their bound ports.
        Ok(if self.peer.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        }
        .parse()
        .unwrap())
    }

    fn may_fragment(&self) -> bool {
        #[cfg(all(
            target_os = "linux",
            any(feature = "outbound-tuic", feature = "quinn-h3-transport")
        ))]
        if let Some(socket) = &self.physical {
            return socket.may_fragment();
        }
        false
    }
    fn max_transmit_segments(&self) -> usize {
        #[cfg(all(
            target_os = "linux",
            any(feature = "outbound-tuic", feature = "quinn-h3-transport")
        ))]
        if let Some(socket) = &self.physical {
            return socket.transmit_segments();
        }
        #[cfg(windows)]
        {
            self.windows_transmit_segments
        }
        #[cfg(not(windows))]
        {
            1
        }
    }
    // GRO is explicitly disabled on the native owned socket. Keep the same
    // per-datagram receive allocation and packet boundaries on every path.
    fn max_receive_segments(&self) -> usize {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn mapped_path_joins_on_owner_revocation_and_reports_live_io_failure() {
        struct BoundRead {
            started: Arc<Notify>,
            closed: Arc<Notify>,
            failure: CancellationToken,
        }
        #[async_trait::async_trait]
        impl DatagramTransport for BoundRead {
            fn supports_shared_destinations(&self) -> bool {
                false
            }
            async fn send(&mut self, _: Datagram) -> Result<(), DispatchError> {
                Ok(())
            }
            async fn receive(&mut self) -> Result<Datagram, DispatchError> {
                self.started.notify_one();
                self.failure.cancelled().await;
                Err(DispatchError::NetworkUnreachable)
            }
            async fn close(&mut self) -> Result<(), DispatchError> {
                self.closed.notify_one();
                Ok(())
            }
        }

        let peer = "192.0.2.1:443".parse().unwrap();
        for revoke in [true, false] {
            let owner = CancellationToken::new();
            let failure = if revoke {
                owner.clone()
            } else {
                CancellationToken::new()
            };
            let started = Arc::new(Notify::new());
            let closed = Arc::new(Notify::new());
            let (socket, driver) = attach_mapped_on_network(
                Box::new(BoundRead {
                    started: started.clone(),
                    closed: closed.clone(),
                    failure: failure.clone(),
                }),
                peer,
                peer,
                DatagramBudget::new(1400, 1400),
                Some(owner.clone().cancelled_owned()),
            )
            .unwrap();
            socket
                .try_send(&quinn::udp::Transmit {
                    destination: peer,
                    ecn: None,
                    contents: b"packet",
                    segment_size: None,
                    src_ip: None,
                })
                .unwrap();
            tokio::time::timeout(CLOSE_TIMEOUT, started.notified())
                .await
                .unwrap();
            failure.cancel();
            tokio::time::timeout(CLOSE_TIMEOUT, closed.notified())
                .await
                .unwrap();
            let joined = driver.stop().await;
            if revoke {
                joined.unwrap();
            } else {
                assert_eq!(joined.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
                assert!(!owner.is_cancelled());
            }
        }
    }

    struct Sink {
        sent: Arc<AtomicUsize>,
        changed: Arc<Notify>,
    }
    #[async_trait::async_trait]
    impl DatagramTransport for Sink {
        fn supports_shared_destinations(&self) -> bool {
            false
        }

        async fn send(&mut self, _: Datagram) -> Result<(), DispatchError> {
            self.sent.fetch_add(1, Ordering::AcqRel);
            self.changed.notify_one();
            Ok(())
        }
        async fn receive(&mut self) -> Result<Datagram, DispatchError> {
            std::future::pending().await
        }
    }
    #[tokio::test]
    async fn quic_memory_coalesced_notifications_drain_all_queued_packets_without_rx() {
        let sent = Arc::new(AtomicUsize::new(0));
        let changed = Arc::new(Notify::new());
        let peer = "192.0.2.1:443".parse().unwrap();
        let (socket, driver) = attach(
            Box::new(Sink {
                sent: sent.clone(),
                changed: changed.clone(),
            }),
            peer,
            DatagramBudget::new(1400, 1400),
        )
        .unwrap();
        // No await until all notifications have coalesced. The peer never
        // replies, so queued output must itself keep the owner runnable.
        for _ in 0..16 {
            socket
                .try_send(&quinn::udp::Transmit {
                    destination: peer,
                    ecn: None,
                    contents: b"packet",
                    segment_size: None,
                    src_ip: None,
                })
                .unwrap();
        }
        let result = tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while sent.load(Ordering::Acquire) < 16 {
                changed.notified().await;
            }
        })
        .await;
        driver.stop().await.unwrap();
        assert!(result.is_ok());
        assert_eq!(sent.load(Ordering::Acquire), 16);
    }
}

#[cfg(test)]
mod pending_waker_tests {
    use super::*;
    use std::{
        future::Future,
        sync::atomic::{AtomicUsize, Ordering},
        task::{Wake, Waker},
        time::Duration,
    };
    use tokio::sync::{Semaphore, mpsc};

    #[derive(Default)]
    struct Count(AtomicUsize);
    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    impl Count {
        fn get(&self) -> usize {
            self.0.load(Ordering::Relaxed)
        }
    }
    struct Carrier {
        input: mpsc::Receiver<Datagram>,
        credit: Arc<Semaphore>,
        starts: Arc<AtomicUsize>,
        reads: Arc<AtomicUsize>,
        closed: Arc<AtomicUsize>,
        leases: Arc<AtomicUsize>,
        owned: bool,
        polled: bool,
    }
    struct SendLease(Arc<AtomicUsize>);
    impl Drop for SendLease {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::Relaxed);
        }
    }
    #[async_trait::async_trait]
    impl DatagramTransport for Carrier {
        fn supports_shared_destinations(&self) -> bool {
            false
        }

        fn supports_poll_receive(&self) -> bool {
            self.polled
        }
        fn poll_receive(
            &mut self,
            context: &mut Context<'_>,
            _: &mut Vec<u8>,
        ) -> Poll<Result<Datagram, DispatchError>> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            self.input
                .poll_recv(context)
                .map(|packet| packet.ok_or(DispatchError::ConnectionRefused))
        }
        fn send_owned(
            &mut self,
            datagram: Datagram,
        ) -> Result<crate::dispatch::OwnedDatagramSend, Datagram> {
            if !self.owned {
                return Err(datagram);
            }
            let starts = self.starts.clone();
            let credit = self.credit.clone();
            self.leases.fetch_add(1, Ordering::Relaxed);
            let lease = SendLease(self.leases.clone());
            Ok(Box::pin(async move {
                let _lease = lease;
                starts.fetch_add(1, Ordering::Relaxed);
                credit
                    .acquire_owned()
                    .await
                    .map_err(|_| DispatchError::ConnectionRefused)?
                    .forget();
                Ok(())
            }))
        }
        async fn send(&mut self, _: Datagram) -> Result<(), DispatchError> {
            self.starts.fetch_add(1, Ordering::Relaxed);
            self.credit
                .acquire()
                .await
                .map_err(|_| DispatchError::ConnectionRefused)?
                .forget();
            Ok(())
        }
        async fn receive(&mut self) -> Result<Datagram, DispatchError> {
            assert!(
                !self.polled,
                "polled carrier used boxed asynchronous receive"
            );
            self.reads.fetch_add(1, Ordering::Relaxed);
            self.input
                .recv()
                .await
                .ok_or(DispatchError::ConnectionRefused)
        }
        async fn close(&mut self) -> Result<(), DispatchError> {
            assert_eq!(
                self.leases.load(Ordering::Relaxed),
                0,
                "physical send survived close"
            );
            self.closed.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }
    struct Fixture {
        socket: Arc<DatagramSocket>,
        driver: DatagramDriver,
        input: mpsc::Sender<Datagram>,
        credit: Arc<Semaphore>,
        starts: Arc<AtomicUsize>,
        reads: Arc<AtomicUsize>,
        closed: Arc<AtomicUsize>,
        leases: Arc<AtomicUsize>,
        peer: SocketAddr,
    }
    fn fixture(gated: bool) -> io::Result<Fixture> {
        fixture_mode(gated, false)
    }
    fn fixture_mode(gated: bool, owned: bool) -> io::Result<Fixture> {
        fixture_polled(gated, owned, false)
    }
    fn fixture_polled(gated: bool, owned: bool, polled: bool) -> io::Result<Fixture> {
        let (input, receive) = mpsc::channel(64);
        let credit = Arc::new(Semaphore::new(if gated { 0 } else { 64 }));
        let starts = Arc::new(AtomicUsize::new(0));
        let reads = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(AtomicUsize::new(0));
        let leases = Arc::new(AtomicUsize::new(0));
        let peer = "192.0.2.1:443".parse().unwrap();
        let (socket, driver) = attach(
            Box::new(Carrier {
                input: receive,
                credit: credit.clone(),
                starts: starts.clone(),
                reads: reads.clone(),
                closed: closed.clone(),
                leases: leases.clone(),
                owned,
                polled,
            }),
            peer,
            DatagramBudget::new(1400, 1400),
        )?;
        Ok(Fixture {
            socket,
            driver,
            input,
            credit,
            starts,
            reads,
            closed,
            leases,
            peer,
        })
    }
    fn send(fixture: &Fixture) -> io::Result<()> {
        fixture.socket.try_send(&quinn::udp::Transmit {
            destination: fixture.peer,
            ecn: None,
            contents: b"outbound",
            segment_size: None,
            src_ip: None,
        })
    }
    fn inject(fixture: &Fixture, payload: &'static [u8]) -> io::Result<()> {
        fixture
            .input
            .try_send(Datagram {
                remote: Destination::Ip(fixture.peer),
                payload: Bytes::from_static(payload),
                sniffed_domain: None,
            })
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
    }
    async fn wait_for(mut condition: impl FnMut() -> bool) -> io::Result<()> {
        tokio::time::timeout(Duration::from_secs(1), async {
            while !condition() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .map_err(|_| io::ErrorKind::TimedOut.into())
    }
    fn ready<T>(poll: Poll<io::Result<T>>) -> io::Result<T> {
        match poll {
            Poll::Ready(result) => result,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
    #[tokio::test]
    async fn quic_memory_owned_send_keeps_receive_live_while_physical_write_waits() {
        let fixture = fixture_mode(true, true).unwrap();
        let result = async {
            fixture.credit.add_permits(1);
            send(&fixture)?;
            wait_for(|| fixture.socket.stats().sent == 1).await?;
            send(&fixture)?;
            wait_for(|| fixture.starts.load(Ordering::Relaxed) == 2).await?;
            inject(&fixture, b"reply while write waits")?;
            wait_for(|| fixture.socket.stats().received == 1).await?;
            let completed_while_blocked = fixture.socket.stats().sent;
            fixture.credit.add_permits(1);
            wait_for(|| fixture.socket.stats().sent == 2).await?;
            Ok::<_, io::Error>(completed_while_blocked)
        }
        .await;
        fixture.driver.stop().await.unwrap();
        assert_eq!(fixture.closed.load(Ordering::Relaxed), 1);
        assert_eq!(fixture.leases.load(Ordering::Relaxed), 0);
        assert_eq!(fixture.starts.load(Ordering::Relaxed), 2);
        assert_eq!(
            result.expect("blocked physical send hid a ready receive"),
            1
        );
    }
    #[tokio::test]
    async fn quic_memory_uses_polled_carrier_without_boxed_receive() {
        let fixture = fixture_polled(false, true, true).unwrap();
        let result = async {
            send(&fixture)?;
            wait_for(|| fixture.socket.stats().sent == 1).await?;
            inject(&fixture, b"polled reply")?;
            wait_for(|| fixture.socket.stats().received == 1).await
        }
        .await;
        let stopped = fixture.driver.stop().await;
        result.unwrap();
        stopped.unwrap();
        assert_eq!(fixture.closed.load(Ordering::Relaxed), 1);
        assert!(fixture.reads.load(Ordering::Relaxed) > 0);
    }
    #[tokio::test]
    async fn quic_memory_receive_batches_ready_packets_in_order() {
        let fixture = fixture(false).unwrap();
        let waker = Waker::from(Arc::new(Count::default()));
        let result = async {
            send(&fixture)?;
            wait_for(|| fixture.socket.stats().sent == 1).await?;
            inject(&fixture, b"first")?;
            inject(&fixture, b"second")?;
            wait_for(|| fixture.socket.stats().received == 2).await?;
            let mut first = [0; 1400];
            let mut second = [0; 1400];
            let mut meta = [quinn::udp::RecvMeta::default(); 2];
            let received = ready(fixture.socket.poll_recv(
                &mut Context::from_waker(&waker),
                &mut [IoSliceMut::new(&mut first), IoSliceMut::new(&mut second)],
                &mut meta,
            ))?;
            Ok::<_, io::Error>((received, first, second, meta))
        }
        .await;
        fixture.driver.stop().await.unwrap();
        let (received, first, second, meta) = result.unwrap();
        assert_eq!(
            received, 2,
            "ready packet batch was split into separate polls"
        );
        for (bytes, expected, metadata) in [
            (&first[..], b"first".as_slice(), meta[0]),
            (&second[..], b"second".as_slice(), meta[1]),
        ] {
            assert_eq!(&bytes[..metadata.len], expected);
            assert_eq!(metadata.addr, fixture.peer);
            assert_eq!(metadata.stride, metadata.len);
        }
        assert_eq!(fixture.closed.load(Ordering::Relaxed), 1);
    }
    #[tokio::test]
    async fn quic_memory_stop_drops_owned_send_before_closing_carrier() {
        let fixture = fixture_mode(true, true).unwrap();
        send(&fixture).unwrap();
        let result = wait_for(|| fixture.starts.load(Ordering::Relaxed) == 1).await;
        let leases = fixture.leases.load(Ordering::Relaxed);
        fixture.driver.stop().await.unwrap();
        result.unwrap();
        assert_eq!(leases, 1);
        assert_eq!(fixture.leases.load(Ordering::Relaxed), 0);
        assert_eq!(fixture.closed.load(Ordering::Relaxed), 1);
        assert_eq!(fixture.socket.stats().sent, 0);
    }
    #[tokio::test]
    async fn quic_memory_nonfull_receive_keeps_the_pending_carrier_read() {
        let fixture = fixture(false).unwrap();
        let waker = Waker::from(Arc::new(Count::default()));
        let result = async {
            send(&fixture)?;
            wait_for(|| fixture.socket.stats().sent == 1).await?;
            inject(&fixture, b"first")?;
            wait_for(|| fixture.socket.stats().received == 1).await?;
            let before = fixture.reads.load(Ordering::Relaxed);
            let mut bytes = [0; 1400];
            let mut meta = [quinn::udp::RecvMeta::default()];
            ready(fixture.socket.poll_recv(
                &mut Context::from_waker(&waker),
                &mut [IoSliceMut::new(&mut bytes)],
                &mut meta,
            ))?;
            assert_eq!(&bytes[..meta[0].len], b"first");
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
            let after = fixture.reads.load(Ordering::Relaxed);
            inject(&fixture, b"second")?;
            wait_for(|| fixture.socket.stats().received == 2).await?;
            Ok::<_, io::Error>((before, after))
        }
        .await;
        fixture.driver.stop().await.unwrap();
        assert_eq!(fixture.closed.load(Ordering::Relaxed), 1);
        let (before, after) = result.unwrap();
        assert_eq!(after, before, "consumption restarted an unblocked read");
    }
    // These three RED cases exercise the real attached carrier and owner. No
    // setter manufactures queue/credit/readiness, and no AtomicWaker is taken
    // or cleared by the assertion. Stop is awaited before each failing assert.
    #[tokio::test]
    async fn quic_memory_ready_receive_does_not_register_for_next_packet() {
        let fixture = fixture(false).unwrap();
        let count = Arc::new(Count::default());
        let waker = Waker::from(count.clone());
        let result = async {
            send(&fixture)?;
            wait_for(|| fixture.socket.stats().sent == 1).await?;
            inject(&fixture, b"first")?;
            wait_for(|| fixture.socket.stats().received == 1).await?;
            let mut bytes = [0; 1400];
            let mut meta = [quinn::udp::RecvMeta::default()];
            let received = ready(fixture.socket.poll_recv(
                &mut Context::from_waker(&waker),
                &mut [IoSliceMut::new(&mut bytes)],
                &mut meta,
            ))?;
            let first = bytes[..meta[0].len].to_vec();
            inject(&fixture, b"second")?;
            wait_for(|| fixture.socket.stats().received == 2).await?;
            Ok::<_, io::Error>((received, first, count.get()))
        }
        .await;
        fixture.driver.stop().await.unwrap();
        assert_eq!(fixture.closed.load(Ordering::Relaxed), 1);
        let (received, payload, wakes) = result.unwrap();
        assert_eq!(received, 1);
        assert_eq!(payload, b"first");
        assert_eq!(
            wakes, 0,
            "Ready receive retained a registration for later ingress"
        );
    }
    #[tokio::test]
    async fn quic_memory_ready_writable_does_not_register_for_later_send() {
        let fixture = fixture(false).unwrap();
        let count = Arc::new(Count::default());
        let waker = Waker::from(count.clone());
        let mut poller = fixture.socket.clone().create_io_poller();
        let result = async {
            ready(
                poller
                    .as_mut()
                    .poll_writable(&mut Context::from_waker(&waker)),
            )?;
            send(&fixture)?;
            wait_for(|| fixture.socket.stats().sent == 1).await?;
            Ok::<_, io::Error>(count.get())
        }
        .await;
        fixture.driver.stop().await.unwrap();
        assert_eq!(fixture.closed.load(Ordering::Relaxed), 1);
        assert_eq!(
            result.unwrap(),
            0,
            "Ready writable retained a registration for later egress"
        );
    }
    #[tokio::test]
    async fn quic_memory_ready_transmitted_does_not_register_for_later_send() {
        let fixture = fixture(false).unwrap();
        let count = Arc::new(Count::default());
        let waker = Waker::from(count.clone());
        let result = async {
            send(&fixture)?;
            wait_for(|| fixture.socket.stats().sent == 1).await?;
            ready(
                fixture
                    .socket
                    .poll_transmitted(&mut Context::from_waker(&waker), 1),
            )?;
            send(&fixture)?;
            wait_for(|| fixture.socket.stats().sent == 2).await?;
            Ok::<_, io::Error>(count.get())
        }
        .await;
        fixture.driver.stop().await.unwrap();
        assert_eq!(fixture.closed.load(Ordering::Relaxed), 1);
        assert_eq!(
            result.unwrap(),
            0,
            "Ready transmission barrier retained a registration"
        );
    }
    // Cancellation drops only the waiting future; the carrier/driver stays
    // owned. A subsequent Pending caller gets the next real progress wake.
    #[tokio::test]
    async fn quic_memory_cancelled_receive_wait_replaced_by_pending_reader_is_woken() {
        let fixture = fixture(false).unwrap();
        let cancelled = Arc::new(Count::default());
        let count = Arc::new(Count::default());
        let first_waker = Waker::from(cancelled);
        let waker = Waker::from(count.clone());
        let result = async {
            send(&fixture)?;
            wait_for(|| fixture.socket.stats().sent == 1).await?;
            let mut bytes = [0; 1400];
            let mut meta = [quinn::udp::RecvMeta::default()];
            let mut wait = Box::pin(std::future::poll_fn(|cx| {
                fixture
                    .socket
                    .poll_recv(cx, &mut [IoSliceMut::new(&mut bytes)], &mut meta)
            }));
            let first_pending = wait
                .as_mut()
                .poll(&mut Context::from_waker(&first_waker))
                .is_pending();
            drop(wait);
            let pending = fixture
                .socket
                .poll_recv(
                    &mut Context::from_waker(&waker),
                    &mut [IoSliceMut::new(&mut bytes)],
                    &mut meta,
                )
                .is_pending();
            inject(&fixture, b"resumed")?;
            wait_for(|| count.get() > 0).await?;
            let delivered = ready(fixture.socket.poll_recv(
                &mut Context::from_waker(&waker),
                &mut [IoSliceMut::new(&mut bytes)],
                &mut meta,
            ))?;
            Ok::<_, io::Error>((
                first_pending,
                pending,
                delivered,
                bytes[..meta[0].len].to_vec(),
            ))
        }
        .await;
        fixture.driver.stop().await.unwrap();
        assert_eq!(fixture.closed.load(Ordering::Relaxed), 1);
        let (first_pending, pending, delivered, payload) = result.unwrap();
        assert!(first_pending && pending);
        assert_eq!(delivered, 1);
        assert_eq!(payload, b"resumed");
    }
    #[tokio::test]
    async fn quic_memory_pending_writable_wakes_on_real_queue_capacity() {
        let fixture = fixture(true).unwrap();
        let count = Arc::new(Count::default());
        let waker = Waker::from(count.clone());
        let mut poller = fixture.socket.clone().create_io_poller();
        let result = async {
            send(&fixture)?;
            wait_for(|| fixture.starts.load(Ordering::Relaxed) == 1).await?;
            for _ in 0..QUEUE_LIMIT {
                send(&fixture)?;
            }
            let overflow = send(&fixture).err().map(|error| error.kind());
            let pending = poller
                .as_mut()
                .poll_writable(&mut Context::from_waker(&waker))
                .is_pending();
            fixture.credit.add_permits(1);
            wait_for(|| fixture.starts.load(Ordering::Relaxed) >= 2 && count.get() > 0).await?;
            ready(
                poller
                    .as_mut()
                    .poll_writable(&mut Context::from_waker(&waker)),
            )?;
            Ok::<_, io::Error>((overflow, pending))
        }
        .await;
        fixture.driver.stop().await.unwrap();
        assert_eq!(fixture.closed.load(Ordering::Relaxed), 1);
        let (overflow, pending) = result.unwrap();
        assert_eq!(overflow, Some(io::ErrorKind::WouldBlock));
        assert!(pending);
    }
    #[tokio::test]
    async fn quic_memory_pending_transmission_wakes_on_real_send_completion() {
        let fixture = fixture(true).unwrap();
        let count = Arc::new(Count::default());
        let waker = Waker::from(count.clone());
        let result = async {
            send(&fixture)?;
            wait_for(|| fixture.starts.load(Ordering::Relaxed) == 1).await?;
            let pending = fixture
                .socket
                .poll_transmitted(&mut Context::from_waker(&waker), 1)
                .is_pending();
            fixture.credit.add_permits(1);
            wait_for(|| fixture.socket.stats().sent == 1 && count.get() > 0).await?;
            ready(
                fixture
                    .socket
                    .poll_transmitted(&mut Context::from_waker(&waker), 1),
            )?;
            Ok::<_, io::Error>(pending)
        }
        .await;
        fixture.driver.stop().await.unwrap();
        assert_eq!(fixture.closed.load(Ordering::Relaxed), 1);
        assert!(result.unwrap());
    }

    #[cfg(feature = "quiche-h3-transport")]
    fn inject_payload(fixture: &Fixture, payload: Bytes) -> io::Result<()> {
        fixture
            .input
            .try_send(Datagram {
                remote: Destination::Ip(fixture.peer),
                payload,
                sniffed_domain: None,
            })
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
    }

    #[cfg(feature = "quiche-h3-transport")]
    #[tokio::test]
    async fn quic_memory_owned_receive_keeps_unique_storage_and_real_wakes() {
        let fixture = fixture(false).unwrap();
        let count = Arc::new(Count::default());
        let waker = Waker::from(count.clone());
        let result = async {
            send(&fixture)?;
            wait_for(|| fixture.socket.stats().sent == 1).await?;
            let pending = fixture
                .socket
                .poll_recv_owned(&mut Context::from_waker(&waker))
                .is_pending();
            let payload = Bytes::copy_from_slice(b"owned allocation");
            let pointer = payload.as_ptr() as usize;
            inject_payload(&fixture, payload)?;
            wait_for(|| fixture.socket.stats().received == 1 && count.get() > 0).await?;
            let payload = ready(
                fixture
                    .socket
                    .poll_recv_owned(&mut Context::from_waker(&waker)),
            )?;
            let same_storage = payload.as_ptr() as usize == pointer;
            let bytes = payload.to_vec();
            let mutable = payload
                .try_into_mut()
                .map_err(|_| io::Error::other("owned input lost uniqueness"))?;
            let same_mutable_storage = mutable.as_ptr() as usize == pointer;
            drop(mutable);
            let before = count.get();
            inject(&fixture, b"next")?;
            wait_for(|| fixture.socket.stats().received == 2).await?;
            let next = ready(
                fixture
                    .socket
                    .poll_recv_owned(&mut Context::from_waker(&waker)),
            )?;
            let quiet_after_ready = count.get() == before;
            let stopped_pending = fixture
                .socket
                .poll_recv_owned(&mut Context::from_waker(&waker))
                .is_pending();
            Ok::<_, io::Error>((
                pending,
                same_storage,
                same_mutable_storage,
                bytes,
                next,
                quiet_after_ready,
                stopped_pending,
                count.get(),
            ))
        }
        .await;
        fixture.driver.stop().await.unwrap();
        let stopped = fixture
            .socket
            .poll_recv_owned(&mut Context::from_waker(&waker));
        let state = fixture.socket.shared.state.lock().unwrap();
        assert!(state.closed && state.incoming.is_empty() && state.outgoing.is_empty());
        drop(state);
        assert_eq!(fixture.closed.load(Ordering::Relaxed), 1);
        let (
            pending,
            same_storage,
            same_mutable_storage,
            bytes,
            next,
            quiet_after_ready,
            stopped_pending,
            before_stop,
        ) = result.unwrap();
        assert!(pending && stopped_pending && quiet_after_ready);
        assert!(
            same_storage && same_mutable_storage,
            "owned receive copied the real carrier allocation"
        );
        assert_eq!(bytes, b"owned allocation");
        assert_eq!(next.as_ref(), b"next");
        assert!(
            count.get() > before_stop,
            "Stop did not wake the actual pending reader"
        );
        assert!(
            matches!(stopped, Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::BrokenPipe)
        );
    }

    #[cfg(feature = "quiche-h3-transport")]
    #[tokio::test]
    async fn quic_memory_owned_receive_resumes_full_carrier_and_preserves_shared_inputs() {
        let fixture = fixture(false).unwrap();
        let count = Arc::new(Count::default());
        let waker = Waker::from(count);
        let result = async {
            send(&fixture)?;
            wait_for(|| fixture.socket.stats().sent == 1).await?;
            let shared = Bytes::copy_from_slice(b"shared input");
            inject_payload(&fixture, shared.clone())?;
            inject(&fixture, b"static input")?;
            inject_payload(&fixture, Bytes::from_owner(vec![0x42; 17]))?;
            for _ in 3..=QUEUE_LIMIT {
                inject(&fixture, b"queued")?;
            }
            wait_for(|| fixture.socket.stats().received == QUEUE_LIMIT).await?;
            let full = fixture.socket.shared.state.lock().unwrap().incoming.len();
            let first = ready(
                fixture
                    .socket
                    .poll_recv_owned(&mut Context::from_waker(&waker)),
            )?;
            let same_shared_storage = first.as_ptr() == shared.as_ptr();
            let shared_bytes = first.to_vec();
            let shared_is_readonly = first.try_into_mut().is_err();
            wait_for(|| fixture.socket.stats().received == QUEUE_LIMIT + 1).await?;
            let second = ready(
                fixture
                    .socket
                    .poll_recv_owned(&mut Context::from_waker(&waker)),
            )?;
            let static_bytes = second.to_vec();
            let static_is_readonly = second.try_into_mut().is_err();
            let third = ready(
                fixture
                    .socket
                    .poll_recv_owned(&mut Context::from_waker(&waker)),
            )?;
            let owner_bytes = third.to_vec();
            let owner_is_readonly = third.try_into_mut().is_err();
            Ok::<_, io::Error>((
                full,
                same_shared_storage,
                shared_bytes,
                shared.to_vec(),
                shared_is_readonly,
                static_bytes,
                static_is_readonly,
                owner_bytes,
                owner_is_readonly,
            ))
        }
        .await;
        fixture.driver.stop().await.unwrap();
        let state = fixture.socket.shared.state.lock().unwrap();
        assert!(state.closed && state.incoming.is_empty() && state.outgoing.is_empty());
        drop(state);
        assert_eq!(fixture.closed.load(Ordering::Relaxed), 1);
        let (
            full,
            same_shared_storage,
            shared_bytes,
            original_bytes,
            shared_is_readonly,
            static_bytes,
            static_is_readonly,
            owner_bytes,
            owner_is_readonly,
        ) = result.unwrap();
        assert_eq!(full, QUEUE_LIMIT);
        assert_eq!(fixture.socket.stats().received, QUEUE_LIMIT + 1);
        assert!(
            same_shared_storage && shared_is_readonly && static_is_readonly && owner_is_readonly
        );
        assert_eq!(shared_bytes, b"shared input");
        assert_eq!(original_bytes, b"shared input");
        assert_eq!(static_bytes, b"static input");
        assert_eq!(owner_bytes, [0x42; 17]);
    }
}
