//! Strong receipts at the supplied IO's flush boundary. Private autonomous
//! h2mux writers coalesce confirmation state without per-DATA oneshots.
#![cfg_attr(
    not(any(feature = "sing-mux", all(windows, feature = "outbound-masque"))),
    allow(dead_code)
)]
use crate::dispatch::BoxStream;
use bytes::{Buf, Bytes};
use futures_util::task::AtomicWaker;
use std::sync::{
    Weak,
    atomic::{AtomicBool, Ordering},
};
use std::{
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::oneshot,
};

pub(super) type Receipt = oneshot::Receiver<io::Result<()>>;
type Completion = oneshot::Sender<io::Result<()>>;

#[derive(Clone, Debug)]
pub(super) struct Sender {
    pub request: h2::client::SendRequest<Payload>,
    pub writes: Writes,
}

#[derive(Clone, Default, Debug)]
pub(super) struct Writes(Arc<Mutex<State>>);

#[derive(Debug)]
enum Done {
    Strong(Completion),
    Coalesced(Arc<CoalescedAck>, u64),
}

#[derive(Debug)]
enum Encoded {
    Strong(Completion),
    Coalesced(Weak<CoalescedAck>),
}

// A cohort is detached only at a codec-drained physical flush boundary.
// Later Payload::advance calls must not change its confirmation watermark.
// Fair-drain caps additional raw admission, not retained payload memory.
const PRIVATE_PENDING_FLUSH_WRITE_BYTES: usize = crate::limits::XHTTP_H3_PACKET_BATCH_BYTES;

#[derive(Debug)]
enum Frozen {
    Strong(Completion),
    Coalesced(Weak<CoalescedAck>, u64),
}

#[derive(Default, Debug)]
struct State {
    closed: bool,
    encoded: Vec<Encoded>,
    prune_remaining: usize,
}

#[derive(Default, Debug)]
pub(super) struct CoalescedAck {
    state: Mutex<AckState>,
    wake: AtomicWaker,
    barrier_requested: AtomicBool,
}

#[derive(Default, Debug)]
struct AckState {
    submitted: u64,
    encoded: u64,
    flushed: u64,
    registered: bool,
    error: Option<io::ErrorKind>,
}

impl CoalescedAck {
    pub(super) fn check(&self, cx: &mut Context<'_>) -> io::Result<()> {
        self.wake.register(cx.waker());
        self.state
            .lock()
            .unwrap()
            .error
            .map_or(Ok(()), |error| Err(error.into()))
    }

    pub(super) fn poll_flushed(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.wake.register(cx.waker());
        let state = self.state.lock().unwrap();
        let result = if let Some(error) = state.error {
            Poll::Ready(Err(error.into()))
        } else if state.flushed == state.submitted {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        };
        // Record an explicit logical flush/FIN request, not ordinary DATA.
        // Set and clear under AckState so an old completion cannot erase a
        // later caller's request. Cancellation may conservatively leave it set.
        self.barrier_requested
            .store(result.is_pending(), Ordering::Release);
        result
    }

    pub(super) fn fail(&self, error: io::ErrorKind) {
        {
            let mut state = self.state.lock().unwrap();
            state.error.get_or_insert(error);
            self.barrier_requested.store(false, Ordering::Release);
        }
        self.wake.wake();
    }
}

impl State {
    // Always called under Writes; nested lock order is Writes -> Ack.
    fn record(&mut self, done: Done) -> Option<Done> {
        match done {
            Done::Strong(done) => {
                if self.closed {
                    Some(Done::Strong(done))
                } else {
                    self.encoded.push(Encoded::Strong(done));
                    None
                }
            }
            Done::Coalesced(ack, ticket) => {
                let mut progress = ack.state.lock().unwrap();
                if self.closed || progress.error.is_some() {
                    progress.error.get_or_insert(io::ErrorKind::BrokenPipe);
                    drop(progress);
                    return Some(Done::Coalesced(ack, ticket));
                }
                progress.encoded = ticket;
                if !progress.registered {
                    progress.registered = true;
                    // Only a newly registered writer reaches this branch.
                    // Amortize scans over the surviving list, not tiny DATA.
                    if self.prune_remaining == 0 {
                        self.encoded.retain(|entry| match entry {
                            Encoded::Strong(_) => true,
                            Encoded::Coalesced(weak) => weak.strong_count() != 0,
                        });
                        self.prune_remaining = self.encoded.len().max(16);
                    }
                    self.prune_remaining -= 1;
                    self.encoded.push(Encoded::Coalesced(Arc::downgrade(&ack)));
                }
                None
            }
        }
    }

    fn freeze_private(&mut self) -> Option<Vec<Frozen>> {
        if !self
            .encoded
            .iter()
            .any(|entry| matches!(entry, Encoded::Coalesced(weak) if weak.strong_count() != 0))
        {
            return None;
        }
        self.prune_remaining = 0;
        Some(
            std::mem::take(&mut self.encoded)
                .into_iter()
                .filter_map(|entry| match entry {
                    Encoded::Strong(done) => Some(Frozen::Strong(done)),
                    Encoded::Coalesced(weak) => {
                        let ack = weak.upgrade()?;
                        let mut progress = ack.state.lock().unwrap();
                        let ticket = progress.encoded;
                        // New tickets can register in the next current cohort.
                        // Completing this frozen cohort must not clear that flag.
                        progress.registered = false;
                        Some(Frozen::Coalesced(weak, ticket))
                    }
                })
                .collect(),
        )
    }

    // Only the h2 Connection advances Payloads and flushes its supplied IO.
    // Its codec drains encoded bytes before entering raw.poll_flush. Marking
    // and deregistration stay in one Writes critical section; wake outside it.
    fn finish(&mut self, _error: Option<io::ErrorKind>) -> Vec<Encoded> {
        let encoded = std::mem::take(&mut self.encoded);
        {
            self.prune_remaining = 0;
        }
        for entry in &encoded {
            if let Encoded::Coalesced(weak) = entry
                && let Some(ack) = weak.upgrade()
            {
                let mut progress = ack.state.lock().unwrap();
                progress.registered = false;
                if let Some(error) = _error {
                    progress.error.get_or_insert(error);
                } else if progress.error.is_none() {
                    progress.flushed = progress.encoded;
                }
            }
        }
        encoded
    }
}

fn notify_finished(encoded: Vec<Encoded>, error: Option<io::ErrorKind>, strong: bool) {
    for entry in encoded {
        match entry {
            Encoded::Strong(done) => {
                if strong {
                    let _ = done.send(error.map_or(Ok(()), |error| Err(error.into())));
                }
                // Driver Drop still cancels the legacy oneshot as before.
            }
            Encoded::Coalesced(weak) => {
                if let Some(ack) = weak.upgrade() {
                    ack.wake.wake();
                }
            }
        }
    }
}

fn notify_frozen(encoded: Vec<Frozen>, error: Option<io::ErrorKind>, strong: bool) {
    for entry in encoded {
        match entry {
            Frozen::Strong(done) => {
                if strong {
                    let _ = done.send(error.map_or(Ok(()), |error| Err(error.into())));
                }
            }
            Frozen::Coalesced(weak, ticket) => {
                if let Some(ack) = weak.upgrade() {
                    let mut progress = ack.state.lock().unwrap();
                    if let Some(error) = error {
                        progress.error.get_or_insert(error);
                    } else if progress.error.is_none() {
                        // Frozen cohorts complete FIFO, before current state.
                        progress.flushed = ticket;
                    }
                    drop(progress);
                    ack.wake.wake();
                }
            }
        }
    }
}

impl Writes {
    pub fn wrap(raw: BoxStream) -> (impl AsyncRead + AsyncWrite + Unpin + Send, Self) {
        let writes = Self::default();
        (
            FlushIo {
                raw,
                writes: writes.clone(),
                wrote_since_flush: false,
                pending_flush: None,
                pending_write_bytes: 0,
            },
            writes,
        )
    }

    pub fn payload(&self, bytes: Bytes) -> (Payload, Receipt) {
        assert!(!bytes.is_empty());
        let (done, receipt) = oneshot::channel();
        (
            Payload {
                bytes,
                done: Some(Done::Strong(done)),
                writes: self.clone(),
            },
            receipt,
        )
    }

    pub(super) fn coalesced_payload(
        &self,
        bytes: Bytes,
        ack: &Arc<CoalescedAck>,
    ) -> io::Result<Payload> {
        assert!(!bytes.is_empty());
        let ticket = {
            let state = self.0.lock().unwrap();
            if state.closed {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            let mut progress = ack.state.lock().unwrap();
            if let Some(error) = progress.error {
                return Err(error.into());
            }
            // FIFO tickets wrap; equality tracks bounded outstanding progress.
            progress.submitted = progress.submitted.wrapping_add(1);
            progress.submitted
        };
        Ok(Payload {
            bytes,
            done: Some(Done::Coalesced(ack.clone(), ticket)),
            writes: self.clone(),
        })
    }
}

pub(super) struct Payload {
    bytes: Bytes,
    done: Option<Done>,
    writes: Writes,
}

impl Payload {
    pub fn empty() -> Self {
        Self {
            bytes: Bytes::new(),
            done: None,
            writes: Writes::default(),
        }
    }
}

impl Drop for Payload {
    fn drop(&mut self) {
        if let Some(Done::Coalesced(ack, _)) = &self.done {
            ack.fail(io::ErrorKind::BrokenPipe);
        }
    }
}

impl std::fmt::Debug for Payload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("H2Payload")
            .field("remaining", &self.bytes.len())
            .finish()
    }
}

impl Buf for Payload {
    fn remaining(&self) -> usize {
        self.bytes.remaining()
    }
    fn chunk(&self) -> &[u8] {
        let bytes = self.bytes.chunk();
        // Keep a whole packet-up POST in one backing, but feed HTTP's supplied
        // IO in streaming-sized pieces instead of buffering 64 KiB in TLS.
        &bytes[..bytes.len().min(crate::limits::XHTTP_BODY_CHUNK)]
    }
    fn advance(&mut self, count: usize) {
        self.bytes.advance(count);
        if self.bytes.is_empty()
            && let Some(done) = self.done.take()
        {
            let notification = self.writes.0.lock().unwrap().record(done);
            if let Some(Done::Coalesced(ack, _)) = &notification {
                ack.wake.wake();
            }
            drop(notification); // Legacy cancellation also happens lock-free.
        }
    }
}

struct FlushIo {
    raw: BoxStream,
    writes: Writes,
    wrote_since_flush: bool,
    pending_flush: Option<Vec<Frozen>>,
    pending_write_bytes: usize,
}
impl FlushIo {
    fn has_requested_barrier(&self) -> bool {
        if self.pending_flush.as_ref().is_some_and(|cohort| {
            cohort.iter().any(|entry| match entry {
                Frozen::Strong(_) => true,
                Frozen::Coalesced(weak, _) => weak
                    .upgrade()
                    .is_some_and(|ack| ack.barrier_requested.load(Ordering::Acquire)),
            })
        }) {
            return true;
        }
        self.writes
            .0
            .lock()
            .unwrap()
            .encoded
            .iter()
            .any(|entry| match entry {
                Encoded::Strong(_) => true,
                Encoded::Coalesced(weak) => weak
                    .upgrade()
                    .is_some_and(|ack| ack.barrier_requested.load(Ordering::Acquire)),
            })
    }

    fn finish_pending(&mut self, error: Option<io::ErrorKind>, strong: bool) {
        if let Some(encoded) = self.pending_flush.take() {
            self.pending_write_bytes = 0;
            notify_frozen(encoded, error, strong);
        }
    }

    fn finish_current(&mut self, error: Option<io::ErrorKind>, strong: bool) {
        let encoded = self.writes.0.lock().unwrap().finish(error);
        notify_finished(encoded, error, strong);
    }
}
impl Drop for FlushIo {
    fn drop(&mut self) {
        self.writes.0.lock().unwrap().closed = true;
        self.finish_pending(Some(io::ErrorKind::BrokenPipe), false);
        self.finish_current(Some(io::ErrorKind::BrokenPipe), false);
    }
}
impl AsyncRead for FlushIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.raw).poll_read(cx, out)
    }
}
impl AsyncWrite for FlushIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !input.is_empty() && self.pending_flush.is_some() {
            // The codec may already have advanced a new Payload into current
            // state, even though none of that frame has reached rawWrite yet.
            // A ready old flush may confirm only its previously frozen cohort.
            if let Poll::Ready(result) = Pin::new(&mut self.raw).poll_flush(cx) {
                let error = result.as_ref().err().map(io::Error::kind);
                self.finish_pending(error, true);
                self.wrote_since_flush = false;
                if let Err(error) = result {
                    self.finish_current(Some(error.kind()), true);
                    return Poll::Ready(Err(error));
                }
            }
            // Pending permits bounded productive writes. Once that allowance
            // is exhausted, the raw flush waker/timer must create a quiet gap.
        }
        let input = if !input.is_empty() && self.pending_flush.is_some() {
            let remaining =
                PRIVATE_PENDING_FLUSH_WRITE_BYTES.saturating_sub(self.pending_write_bytes);
            if remaining == 0 {
                // A late logical waiter is checked against both current and
                // frozen owners. Ordinary DATA needs only PacketUp backpressure.
                if self.has_requested_barrier() {
                    // The real raw flush above already registered its waker.
                    return Poll::Pending;
                }
                input
            } else {
                &input[..input.len().min(remaining)]
            }
        } else {
            input
        };
        let result = Pin::new(&mut self.raw).poll_write(cx, input);
        if matches!(&result, Poll::Ready(Ok(count)) if *count > 0) {
            self.wrote_since_flush = true;
            if self.pending_flush.is_some()
                && let Poll::Ready(Ok(count)) = &result
            {
                // Ordinary DATA can continue beyond this observation threshold;
                // keep only saturated metadata for a later explicit barrier.
                self.pending_write_bytes = self
                    .pending_write_bytes
                    .saturating_add(*count)
                    .min(PRIVATE_PENDING_FLUSH_WRITE_BYTES);
            }
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.raw).poll_flush(cx);
        {
            if result.is_pending() && self.pending_flush.is_none() {
                // Only this entry point is codec-drained. Do not snapshot
                // current encoded markers at the pre-write probe above.
                let pending = self.writes.0.lock().unwrap().freeze_private();
                self.pending_flush = pending;
                self.pending_write_bytes = 0;
            }
            // A chained h2 DATA can drain before its stronger IO flush is
            // ready. Re-poll productive private owners once so already queued
            // frames can fill the same bounded PacketUp batch.
            let repoll = result.is_pending()
                && std::mem::take(&mut self.wrote_since_flush)
                && {
                    let state = self.writes.0.lock().unwrap();
                    state.encoded.iter().any(
                    |entry| matches!(entry, Encoded::Coalesced(weak) if weak.strong_count() != 0),
                ) || self.pending_flush.as_ref().is_some_and(|cohort| {
                    cohort.iter().any(
                        |entry| matches!(entry, Frozen::Coalesced(weak, _) if weak.strong_count() != 0),
                    )
                })
                };
            if repoll {
                cx.waker().wake_by_ref();
            }
        }
        let result = std::task::ready!(result);
        {
            self.wrote_since_flush = false;
        }
        let error = result.as_ref().err().map(io::Error::kind);
        self.finish_pending(error, true);
        // Normal poll_flush follows a fully drained codec, so current markers
        // are now written too. Preserve pending -> current confirmation order.
        self.finish_current(error, true);
        Poll::Ready(result)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.raw).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        future::poll_fn,
        sync::atomic::{AtomicU8, Ordering},
    };
    use tokio::io::AsyncWriteExt;

    struct Gate(Arc<AtomicU8>);
    impl AsyncRead for Gate {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }
    impl AsyncWrite for Gate {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(data.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            match self.0.load(Ordering::SeqCst) {
                0 => Poll::Pending,
                1 => Poll::Ready(Ok(())),
                _ => Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())),
            }
        }
        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.poll_flush(cx)
        }
    }

    #[tokio::test]
    async fn receipt_waits_for_every_byte_and_the_supplied_io_flush() {
        let gate = Arc::new(AtomicU8::new(1));
        let (mut raw, writes) = Writes::wrap(Box::new(Gate(gate.clone())));
        let (mut data, mut receipt) = writes.payload(Bytes::from_static(b"data"));
        data.advance(2);
        raw.flush().await.unwrap();
        assert!(matches!(
            receipt.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        gate.store(0, Ordering::SeqCst);
        data.advance(2);
        assert!(
            poll_fn(|cx| Poll::Ready(Pin::new(&mut raw).poll_flush(cx)))
                .await
                .is_pending()
        );
        assert!(matches!(
            receipt.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        gate.store(1, Ordering::SeqCst);
        raw.flush().await.unwrap();
        receipt.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn failed_flush_and_dropped_payload_or_driver_never_report_success() {
        let (mut raw, writes) = Writes::wrap(Box::new(Gate(Arc::new(AtomicU8::new(2)))));
        let (mut data, receipt) = writes.payload(Bytes::from_static(b"data"));
        data.advance(4);
        assert!(raw.flush().await.is_err());
        assert_eq!(
            receipt.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );
        let (data, receipt) = writes.payload(Bytes::from_static(b"reset before encoding"));
        drop(data);
        assert!(receipt.await.is_err());
        let (mut data, receipt) = writes.payload(Bytes::from_static(b"data"));
        data.advance(4);
        drop(raw);
        assert!(receipt.await.is_err());
    }

    #[tokio::test]
    async fn coalesced_writer_bounds_markers_and_never_flushes_unencoded_or_failed_payloads() {
        use std::{
            sync::atomic::AtomicUsize,
            task::{Wake, Waker},
        };
        #[derive(Default)]
        struct Count(AtomicUsize);
        impl Wake for Count {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let counter = Arc::new(Count::default());
        let waker = Waker::from(counter.clone());
        let mut cx = Context::from_waker(&waker);
        let gate = Arc::new(AtomicU8::new(0));
        let (mut raw, writes) = Writes::wrap(Box::new(Gate(gate.clone())));
        let ack = Arc::new(CoalescedAck::default());
        for _ in 0..256 {
            let mut payload = writes
                .coalesced_payload(Bytes::from_static(b"a"), &ack)
                .unwrap();
            payload.advance(1);
            drop(payload);
        }
        let markers = writes.0.lock().unwrap().encoded.len();
        for _ in 0..1024 {
            let short = Arc::new(CoalescedAck::default());
            let mut payload = writes
                .coalesced_payload(Bytes::from_static(b"s"), &short)
                .unwrap();
            payload.advance(1);
            drop(payload);
            drop(short);
        }
        let short_flow_markers = writes.0.lock().unwrap().encoded.len();
        assert!(ack.poll_flushed(&mut cx).is_pending());
        assert!(Pin::new(&mut raw).poll_flush(&mut cx).is_pending());
        assert!(ack.poll_flushed(&mut cx).is_pending());
        let sibling = Arc::new(CoalescedAck::default());
        let mut partial = writes
            .coalesced_payload(Bytes::from_static(b"xy"), &sibling)
            .unwrap();
        partial.advance(1);
        gate.store(1, Ordering::SeqCst);
        raw.flush().await.unwrap();
        assert!(matches!(ack.poll_flushed(&mut cx), Poll::Ready(Ok(()))));
        assert!(
            sibling.poll_flushed(&mut cx).is_pending(),
            "a sibling flush acknowledged unencoded bytes"
        );
        partial.advance(1);
        drop(partial);
        raw.flush().await.unwrap();
        assert!(matches!(sibling.poll_flushed(&mut cx), Poll::Ready(Ok(()))));
        let unencoded = Arc::new(CoalescedAck::default());
        let payload = writes
            .coalesced_payload(Bytes::from_static(b"cancel"), &unencoded)
            .unwrap();
        assert!(unencoded.poll_flushed(&mut cx).is_pending());
        let before_cancel = counter.0.load(Ordering::SeqCst);
        drop(payload);
        assert!(counter.0.load(Ordering::SeqCst) > before_cancel);
        assert!(matches!(
            unencoded.poll_flushed(&mut cx),
            Poll::Ready(Err(_))
        ));
        let failed = Arc::new(CoalescedAck::default());
        let mut payload = writes
            .coalesced_payload(Bytes::from_static(b"fail"), &failed)
            .unwrap();
        payload.advance(4);
        gate.store(2, Ordering::SeqCst);
        assert!(failed.poll_flushed(&mut cx).is_pending());
        let before_failure = counter.0.load(Ordering::SeqCst);
        assert_eq!(
            raw.flush().await.unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );
        assert!(counter.0.load(Ordering::SeqCst) > before_failure);
        assert!(
            matches!(failed.poll_flushed(&mut cx), Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::ConnectionReset)
        );
        let stopped = Arc::new(CoalescedAck::default());
        let mut payload = writes
            .coalesced_payload(Bytes::from_static(b"stop"), &stopped)
            .unwrap();
        payload.advance(4);
        assert!(stopped.poll_flushed(&mut cx).is_pending());
        let before_stop = counter.0.load(Ordering::SeqCst);
        drop(raw);
        assert!(counter.0.load(Ordering::SeqCst) > before_stop);
        assert!(matches!(stopped.poll_flushed(&mut cx), Poll::Ready(Err(_))));
        assert_eq!(
            markers, 1,
            "one logical writer accumulated per-payload completion markers"
        );
        assert!(
            short_flow_markers < 64,
            "blocked flush retained short-flow markers without cleanup: {short_flow_markers}"
        );
    }
}
