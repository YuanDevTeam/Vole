//! Timer-driven bounded aggregation. Writes acknowledge admitted bytes; flush
//! waits for their POST responses. The node owns and joins the timer/IO driver.
#[path = "packet_up_overlap.rs"]
mod overlap;
use super::{ConnectionGuard, DriverOwner, RequestTemplate, SendRequest, connection_closed};
use bytes::{Buf, Bytes};
use futures_util::task::AtomicWaker;
use std::{
    io,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{io::AsyncWrite, sync::Notify, time::Instant};

#[derive(Default)]
struct BackpressuredBatch {
    waiting_writer: bool,
    first_byte: Option<Instant>,
}

struct State {
    after_backpressure: Option<BackpressuredBatch>,
    buffer: Vec<u8>,
    accepted: u64,
    committed: u64,
    error: Option<Arc<io::Error>>,
    closed: bool,
    in_flight: bool,
    #[cfg(test)]
    occupied_responses: usize,
    #[cfg(test)]
    ready_responses: usize,
    #[cfg(test)]
    ready_out_of_order: bool,
}
struct Shared {
    state: Mutex<State>,
    changed: Notify,
    finishing: AtomicBool,
    finish: Notify,
    writer: AtomicWaker,
    flush: AtomicWaker,
    reader: AtomicWaker,
}
impl Shared {
    fn wake(&self) {
        self.writer.wake();
        self.flush.wake();
        self.reader.wake();
    }
}
impl State {
    fn check(&self) -> io::Result<()> {
        if let Some(error) = &self.error {
            return Err(io::Error::new(error.kind(), error.clone()));
        }
        if self.closed {
            return Err(connection_closed());
        }
        Ok(())
    }
}
struct Lifetime(Arc<Shared>);
impl Drop for Lifetime {
    fn drop(&mut self) {
        self.0.state.lock().unwrap().closed = true;
        self.0.wake();
    }
}

#[cfg(test)]
pub(super) struct Snapshot {
    pub(super) buffer_ptr: usize,
    pub(super) buffer_len: usize,
    pub(super) buffer_capacity: usize,
    pub(super) accepted: u64,
    pub(super) committed: u64,
    pub(super) in_flight: bool,
    pub(super) occupied_responses: usize,
    pub(super) ready_responses: usize,
    pub(super) ready_out_of_order: bool,
}

pub(super) struct Writer {
    shared: Arc<Shared>,
    capacity: usize,
    chunk: usize,
    notify_at_bytes: Option<usize>,
    _task: ConnectionGuard,
}
pub(super) const DEFAULT_OVERLAP_DELAY: Duration = Duration::from_millis(2);

pub(super) const DEFAULT_OVERLAP: Overlap = Overlap::shared(DEFAULT_OVERLAP_DELAY);

#[cfg(all(windows, feature = "outbound-vless", feature = "sing-mux"))]
pub(super) const WINRT_H2MUX_OVERLAP: Overlap = Overlap {
    default_delay: Duration::from_millis(1),
    early_post_bytes: Some(64 * 1024),
    prefill_response_slots: Some(3),
    ..DEFAULT_OVERLAP
};

#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(super) struct Overlap {
    pub(super) default_delay: Duration,
    pub(super) batch_limit: usize,
    pub(super) early_post_bytes: Option<usize>,
    // Allow the returned body to fill while this many responses await ordered ACKs.
    pub(super) prefill_response_slots: Option<u8>,
}

impl Overlap {
    pub(super) const fn shared(default_delay: Duration) -> Self {
        Self {
            default_delay,
            batch_limit: crate::limits::XHTTP_H3_PACKET_BATCH_BYTES,
            early_post_bytes: None,
            prefill_response_slots: None,
        }
    }
}

impl Writer {
    pub(super) fn new(
        sender: SendRequest,
        request: RequestTemplate,
        session: Arc<str>,
        chunk: usize,
        owner: &DriverOwner,
    ) -> io::Result<Self> {
        Self::with_responses(sender, request, session, chunk, owner, None)
    }

    pub(super) fn new_overlapping(
        sender: SendRequest,
        request: RequestTemplate,
        session: Arc<str>,
        chunk: usize,
        owner: &DriverOwner,
        overlap: Overlap,
    ) -> io::Result<Self> {
        Self::with_responses(sender, request, session, chunk, owner, Some(overlap))
    }

    fn with_responses(
        sender: SendRequest,
        request: RequestTemplate,
        session: Arc<str>,
        chunk: usize,
        owner: &DriverOwner,
        overlap: Option<Overlap>,
    ) -> io::Result<Self> {
        // Mihomo samples this maximum once per logical writer. Never allocate
        // the configurable (up to 16 MiB) maximum per connection.
        let batch_limit = if matches!(&sender, SendRequest::H3(_)) {
            overlap.as_ref().map_or(
                crate::limits::XHTTP_H3_SERIAL_PACKET_BATCH_BYTES,
                |overlap| overlap.batch_limit,
            )
        } else if matches!(&sender, SendRequest::H1 { .. }) {
            crate::limits::XHTTP_H1_PACKET_BATCH_BYTES
        } else {
            crate::limits::XHTTP_PACKET_BATCH_BYTES
        };
        let capacity = request.options.post_bytes.sample().min(batch_limit);
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                after_backpressure: None,
                buffer: Vec::new(),
                accepted: 0,
                committed: 0,
                error: None,
                closed: false,
                in_flight: false,
                #[cfg(test)]
                occupied_responses: 0,
                #[cfg(test)]
                ready_responses: 0,
                #[cfg(test)]
                ready_out_of_order: false,
            }),
            changed: Notify::new(),
            finishing: AtomicBool::new(false),
            finish: Notify::new(),
            writer: AtomicWaker::new(),
            flush: AtomicWaker::new(),
            reader: AtomicWaker::new(),
        });
        // Early submission changes the wake threshold only. A producer can still
        // fill the entire sampled POST capacity before this worker runs.
        let notify_at_bytes = overlap
            .as_ref()
            .and_then(|policy| policy.early_post_bytes)
            .filter(|_| !request.options.post_interval_explicit)
            .map(|early| capacity.min(early));
        let eager_capacity = (!request.options.post_interval_explicit)
            .then_some(notify_at_bytes.unwrap_or(capacity));
        let lifetime = Lifetime(shared.clone());
        let worker = shared.clone();
        // Branch before spawning: ordinary writers keep the original future layout.
        let task = if let Some(policy) = overlap {
            owner.spawn(async move {
                let _lifetime = lifetime;
                if let Err(error) =
                    overlap::transmit(&worker, sender, request, session, eager_capacity, policy)
                        .await
                {
                    worker.state.lock().unwrap().error = Some(Arc::new(error));
                }
            })?
        } else {
            owner.spawn(async move {
                let _lifetime = lifetime;
                if let Err(error) =
                    transmit(&worker, sender, request, session, eager_capacity).await
                {
                    worker.state.lock().unwrap().error = Some(Arc::new(error));
                }
            })?
        };
        Ok(Self {
            shared,
            capacity,
            chunk,
            notify_at_bytes,
            _task: task,
        })
    }
    #[cfg(all(windows, feature = "outbound-vless", feature = "tun"))]
    pub(super) fn coalesce_after_backpressure(self) -> Self {
        self.shared.state.lock().unwrap().after_backpressure = Some(BackpressuredBatch::default());
        self
    }

    #[cfg(all(test, windows))]
    pub(super) fn take_change_notification(&self) -> bool {
        use futures_util::FutureExt;
        self.shared.changed.notified().now_or_never().is_some()
    }

    #[cfg(test)]
    pub(super) fn snapshot(&self) -> Snapshot {
        let state = self.shared.state.lock().unwrap();
        Snapshot {
            buffer_ptr: state.buffer.as_ptr() as usize,
            buffer_len: state.buffer.len(),
            buffer_capacity: state.buffer.capacity(),
            accepted: state.accepted,
            committed: state.committed,
            in_flight: state.in_flight,
            occupied_responses: state.occupied_responses,
            ready_responses: state.ready_responses,
            ready_out_of_order: state.ready_out_of_order,
        }
    }

    pub(super) fn check_read(&self, cx: &mut Context<'_>) -> io::Result<()> {
        self.shared.reader.register(cx.waker());
        self.shared.state.lock().unwrap().check()
    }
}
impl AsyncWrite for Writer {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.shared.writer.register(cx.waker());
        if self.shared.finishing.load(Ordering::Acquire) {
            return Poll::Ready(Err(connection_closed()));
        }
        let mut state = self.shared.state.lock().unwrap();
        state.check()?;
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if state.in_flight {
            if let Some(batch) = &mut state.after_backpressure {
                batch.waiting_writer = true;
            }
            return Poll::Pending;
        }
        let count = input
            .len()
            .min(self.chunk)
            .min(self.capacity - state.buffer.len());
        if count == 0 {
            return Poll::Pending;
        }
        let accepted = state
            .accepted
            .checked_add(count as u64)
            .ok_or_else(connection_closed)?;
        let previous = state.buffer.len();
        if previous == 0
            && let Some(batch) = &mut state.after_backpressure
            && std::mem::take(&mut batch.waiting_writer)
        {
            batch.first_byte = Some(Instant::now());
        }
        let needed = previous + count;
        // The partial-batch timer stays armed between the first byte and the
        // early POST threshold. Only these two transitions need its owner.
        let notify = previous == 0
            || self
                .notify_at_bytes
                .is_none_or(|threshold| previous < threshold && needed >= threshold);
        if state.buffer.capacity() < needed {
            // Irregular packet sizes must not double the allocation past the
            // batch limit. Keep amortized growth without reserving an idle
            // writer's entire configured POST maximum.
            let capacity = needed.next_power_of_two().min(self.capacity);
            let additional = capacity - state.buffer.len();
            state.buffer.reserve_exact(additional);
        }
        state.buffer.extend_from_slice(&input[..count]);
        state.accepted = accepted;
        drop(state);
        if notify {
            self.shared.changed.notify_one();
        }
        Poll::Ready(Ok(count))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.shared.flush.register(cx.waker());
        let state = self.shared.state.lock().unwrap();
        state.check()?;
        if state.committed == state.accepted {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.shared.finishing.store(true, Ordering::Release);
        self.shared.finish.notify_one();
        self.poll_flush(cx)
    }
}

async fn transmit(
    shared: &Shared,
    sender: SendRequest,
    request: RequestTemplate,
    session: Arc<str>,
    eager_capacity: Option<usize>,
) -> io::Result<()> {
    let mut sequence = 0_u64;
    let mut last_post_started = None;
    loop {
        let interval_start = loop {
            let changed = shared.changed.notified();
            {
                let mut state = shared.state.lock().unwrap();
                if !state.buffer.is_empty() {
                    // A blocked producer could not aggregate while HTTP held the
                    // only body. Use the first byte it admitted after the ACK.
                    break state
                        .after_backpressure
                        .as_mut()
                        .and_then(|batch| batch.first_byte.take())
                        .or(last_post_started);
                }
            }
            changed.await;
        };
        let delay = || Duration::from_millis(request.options.post_interval_ms.sample() as u64);
        wait_interval(shared, interval_start, delay(), eager_capacity).await;
        // Only one bounded batch, including while HTTP owns its immutable body.
        // Keep writes backpressured until the POSTs have acknowledged this batch.
        let mut batch = {
            let mut state = shared.state.lock().unwrap();
            state.in_flight = true;
            Bytes::from(std::mem::take(&mut state.buffer))
        };
        while !batch.is_empty() {
            let headers =
                request.build(http::Method::POST, Some(&session), Some(sequence), false)?;
            let (headers, payload, count) =
                super::request::packet_payload(headers, &batch, &request.options.data)?;
            sequence = sequence.checked_add(1).ok_or_else(connection_closed)?;
            batch.advance(count);
            last_post_started = Some(Instant::now());
            super::post_packet(sender.clone(), headers, payload).await?;
            shared.state.lock().unwrap().committed += count as u64;
            shared.flush.wake();
            if !batch.is_empty() {
                wait_interval(shared, last_post_started, delay(), None).await;
            }
        }
        // The consumed Bytes retains its backing. Recover it only if HTTP has
        // released every reference; never copy a still-shared body to recycle it.
        let recycled = batch.try_into_mut().map(Vec::from).unwrap_or_default();
        {
            let mut state = shared.state.lock().unwrap();
            state.buffer = recycled;
            state.in_flight = false;
        }
        shared.writer.wake();
    }
}

async fn wait_interval(
    shared: &Shared,
    interval_start: Option<Instant>,
    delay: Duration,
    eager_capacity: Option<usize>,
) {
    // A partial default batch keeps its original deadline; filling it need not
    // pay another aggregation delay. Explicit user intervals remain unchanged.
    let deadline = interval_start.unwrap_or_else(Instant::now) + delay;
    loop {
        let finish = shared.finish.notified();
        let changed = shared.changed.notified();
        if shared.finishing.load(Ordering::Acquire)
            || eager_capacity
                .is_some_and(|capacity| shared.state.lock().unwrap().buffer.len() >= capacity)
        {
            return;
        }
        tokio::select! { biased;
            () = finish => return,
            () = changed, if eager_capacity.is_some() => {},
            () = tokio::time::sleep_until(deadline) => return,
        }
    }
}

#[cfg(test)]
#[path = "packet_up_timing_tests.rs"]
mod timing_tests;
