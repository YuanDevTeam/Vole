//! Reliable UDP carrier. One owned driver serializes physical IO and all timers.
//! Datagram loss never advances the receiver or releases unacknowledged bytes.
use super::{
    crypto,
    pattern::{EffectivePattern, NonceState},
    reliability::{Cubic, Rtt},
    stream::{ReceivedChunk, State, closed},
    tcp::{Shared, WriterCommand},
    wire::{
        DataKind, DataMetadata, Frame, Metadata, PacketDecoder, PacketEncoder, SessionKind,
        SessionMetadata,
    },
};
use crate::{
    config::{MieruOutboundConfig, MieruTransport},
    dispatch::{DatagramBudget, DatagramTransport},
    outbound::{DatagramRequest, EstablishContext, UpstreamPath, server_destination},
    resources::observation::{self, ResourceKind},
    session::{Datagram, DatagramSession, Destination, StreamSession},
};
use bytes::Bytes;
use futures_util::FutureExt;
use std::{
    collections::{BTreeMap, VecDeque},
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
    time::{Duration, Instant, timeout_at},
};
const MTU: u16 = 1400;
const EMPTY_OVERHEAD: usize = super::wire::PACKET_HEADER_LEN;
const DATA_OVERHEAD: usize = super::wire::PACKET_OVERHEAD;
const SEGMENTS: usize = 4096;
const TX_LIMIT: u32 = 20;
const ACK_DELAY: Duration = Duration::from_millis(1);
#[cfg(windows)]
const WINRT_ACK_DELAY: Duration = Duration::from_millis(4);
#[cfg(windows)]
const WINRT_ACK_SEGMENTS: u16 = 8;
#[cfg(windows)]
const WINRT_LOW_ENTROPY_ACK_SEGMENTS: u16 = 16;
#[cfg(windows)]
const WINRT_LOW_ENTROPY_MAX_RTO: Duration = Duration::from_millis(500);
const FIRST_CHECK: Duration = Duration::from_millis(10);
const CLOSE_RECEIVE_GRACE: Duration = Duration::from_millis(100);
const RECEIVE_BATCH: u8 = 8;
const OUTPUT_QUANTUM: usize = 8;
const CLOSE_RETRY_CAPACITY: usize = 16;
const CLOSE_RETRY_INTERVAL: Duration = Duration::from_millis(100);
const REORDER_SLACK: usize = 32768;

struct WriteLease {
    _bytes: OwnedSemaphorePermit,
    remaining: AtomicUsize,
    done: Mutex<Option<oneshot::Sender<io::Result<()>>>>,
}
impl WriteLease {
    fn sent(&self) {
        if self.remaining.fetch_sub(1, Ordering::AcqRel) == 1
            && let Some(done) = self.done.lock().unwrap().take()
        {
            let _ = done.send(Ok(()));
        }
    }
}
impl Drop for WriteLease {
    fn drop(&mut self) {
        if let Some(done) = self.done.get_mut().unwrap().take() {
            let _ = done.send(Err(closed()));
        }
    }
}
struct Segment {
    metadata: Metadata,
    payload: Bytes,
    lease: Option<Arc<WriteLease>>,
    #[cfg(windows)]
    extra_leases: Vec<Arc<WriteLease>>,
    sent: Option<Instant>,
    // Used after successful UDP-associate sends; the <=10s value is exact in u64 ns.
    timeout_nanos: u64,
    tx_count: u32,
    ack_count: u32,
}
impl Segment {
    fn mark_sent(&self) {
        if let Some(lease) = &self.lease {
            lease.sent();
        }
        #[cfg(windows)]
        for lease in &self.extra_leases {
            lease.sent();
        }
    }
}
struct Inbound {
    frame: Frame,
    permit: OwnedSemaphorePermit,
}
// The physical driver may retain one authenticated packet independently of
// application byte credit. Copying bounds the retained allocation by RX MTU,
// even when an upstream supplied a slice backed by a larger allocation.
struct Partial {
    session_id: u32,
    sequence: u32,
    payload: Bytes,
    offset: usize,
}
struct PacketPattern<'a> {
    pattern: &'a EffectivePattern,
    nonce: NonceState,
    wire_budget: usize,
    remaining: usize,
    truncated: bool,
}
#[derive(Clone, Copy)]
struct CloseRetry {
    metadata: SessionMetadata,
    due: Instant,
    remaining: u8,
}
#[derive(Default)]
struct CloseRetries {
    entries: Option<Box<[Option<CloseRetry>; CLOSE_RETRY_CAPACITY]>>,
}
impl CloseRetries {
    fn remove(&mut self, id: u32) {
        let Some(entries) = self.entries.as_mut() else {
            return;
        };
        if let Some(index) = entries
            .iter()
            .position(|entry| entry.is_some_and(|entry| entry.metadata.session_id == id))
        {
            entries[index..].rotate_left(1);
            entries[CLOSE_RETRY_CAPACITY - 1] = None;
        }
    }
    fn insert(&mut self, metadata: SessionMetadata, now: Instant) {
        self.remove(metadata.session_id);
        let entries = self
            .entries
            .get_or_insert_with(|| Box::new([None; CLOSE_RETRY_CAPACITY]));
        let retry = Some(CloseRetry {
            metadata,
            due: now + CLOSE_RETRY_INTERVAL,
            remaining: 2,
        });
        if let Some(slot) = entries.iter_mut().find(|entry| entry.is_none()) {
            *slot = retry;
        } else {
            entries.rotate_left(1); // Evict only the oldest best-effort record.
            entries[CLOSE_RETRY_CAPACITY - 1] = retry;
        }
    }
    fn deadline(&self) -> Option<Instant> {
        self.entries
            .as_ref()?
            .iter()
            .flatten()
            .map(|entry| entry.due)
            .min()
    }
    fn due(&self, now: Instant) -> Option<(usize, CloseRetry)> {
        self.entries
            .as_ref()?
            .iter()
            .enumerate()
            .filter_map(|(index, entry)| entry.as_ref().map(|entry| (index, *entry)))
            .filter(|(_, entry)| entry.due <= now)
            .min_by_key(|(_, entry)| entry.due)
    }
    fn attempted(&mut self, index: usize, retry: CloseRetry, success: bool, now: Instant) {
        if success && retry.remaining > 1 {
            if let Some(entries) = self.entries.as_mut() {
                entries[index] = Some(CloseRetry {
                    due: now + CLOSE_RETRY_INTERVAL,
                    remaining: retry.remaining - 1,
                    ..retry
                });
            }
        } else {
            self.remove(retry.metadata.session_id);
        }
    }
}

#[derive(Clone, Copy)]
struct CloseGrace {
    end: u32,
    until: Instant,
}
struct Reliable {
    state: Arc<State>,
    pending: VecDeque<Segment>,
    outstanding: BTreeMap<u32, Segment>,
    reorder: BTreeMap<u32, Inbound>,
    // Authenticated pending DATA and application unread bytes own separate
    // bounded leases. A blocked reader must not spend the missing head's credit.
    reorder_bytes: Arc<Semaphore>,
    // Fixed extra retention for normal windows; never advertised to the peer.
    reorder_slack: usize,
    established: bool,
    remote_window: u32,
    rtt: Rtt,
    cubic: Cubic,
    // One timeout response for the pre-epoch flight across bounded TX slices.
    timeout_epoch: Option<Instant>,
    ack_due: Option<Instant>,
    #[cfg(windows)]
    unacked_rx: u16,
    #[cfg(windows)]
    low_entropy: bool,
    heartbeat: Instant,
    heartbeat_interval: Duration,
    first_check: Option<Instant>,
    last_window: u16,
    receive_chunk: usize,
    // A remote Close must not truncate the one already authenticated packet
    // being delivered through a smaller application byte budget.
    remote_close: Option<bool>,
    // Fixed in-flight DATA opportunity, never a reliable FIN or added credit.
    close_grace: Option<CloseGrace>,
}
impl Drop for Reliable {
    fn drop(&mut self) {
        // Publish before the original pending/outstanding fields release leases.
        self.state.mark_ack_terminal();
    }
}

fn heartbeat_interval() -> Duration {
    Duration::from_millis(4000 + rand::random_range(0..=2000u64))
}
fn sequence(metadata: Metadata) -> u32 {
    match metadata {
        Metadata::Session(m) => m.sequence,
        Metadata::Data(m) => m.sequence,
    }
}
fn session_id(metadata: Metadata) -> u32 {
    match metadata {
        Metadata::Session(m) => m.session_id,
        Metadata::Data(m) => m.session_id,
    }
}
fn close_metadata(state: &State, kind: SessionKind) -> Metadata {
    Metadata::Session(SessionMetadata {
        kind,
        session_id: state.id,
        sequence: state.sequence.fetch_add(1, Ordering::AcqRel),
        status: 0,
    })
}
impl Reliable {
    fn new(state: Arc<State>, receive_chunk: usize) -> Self {
        let now = Instant::now();
        let interval = heartbeat_interval();
        let capacity = state.receive_capacity();
        let reorder_slack = if state.business == super::tcp::Business::TcpConnect
            && capacity >= REORDER_SLACK
            && capacity >= receive_chunk
        {
            REORDER_SLACK
        } else {
            0
        };
        let reorder_bytes = Arc::new(Semaphore::new(capacity + reorder_slack));
        Self {
            state,
            reorder_bytes,
            reorder_slack,
            pending: VecDeque::new(),
            outstanding: BTreeMap::new(),
            reorder: BTreeMap::new(),
            established: false,
            remote_window: 16,
            rtt: Rtt::new(),
            cubic: Cubic::new(),
            timeout_epoch: None,
            ack_due: None,
            #[cfg(windows)]
            unacked_rx: 0,
            #[cfg(windows)]
            low_entropy: false,
            heartbeat: now + interval,
            heartbeat_interval: interval,
            first_check: None,
            last_window: 0,
            receive_chunk,
            remote_close: None,
            close_grace: None,
        }
    }
    #[cfg(windows)]
    fn ack_segments(&self) -> u16 {
        if self.low_entropy {
            WINRT_LOW_ENTROPY_ACK_SEGMENTS
        } else {
            WINRT_ACK_SEGMENTS
        }
    }
    #[cfg(windows)]
    fn ack_delay(&self) -> Duration {
        WINRT_ACK_DELAY
    }
    fn segment_retransmit_delay(
        &self,
        segment: &Segment,
        saved_timeout: bool,
        single_segment: bool,
        base_rto: &mut Option<Duration>,
    ) -> Duration {
        #[cfg(windows)]
        let cap_rto = self.low_entropy && self.state.business == super::tcp::Business::TcpConnect;
        segment_retransmit_delay(
            segment,
            &self.rtt,
            saved_timeout,
            single_segment,
            base_rto,
            #[cfg(windows)]
            cap_rto,
        )
    }
    fn small_budget(&self) -> bool {
        self.state.receive_capacity() < self.receive_chunk
    }
    fn window(&self, partial_available: bool) -> u16 {
        let count = self.reorder.len() + self.state.unread_segments();
        let segment_space = SEGMENTS.saturating_sub(count);
        let small_budget = self.small_budget();
        let bytes = if small_budget {
            self.state.receive_bytes.available_permits()
        } else {
            self.reorder_bytes.available_permits()
        };
        let byte_space = if small_budget {
            // A single physical parser slot, plus real app byte credit,
            // permits incremental delivery without pretending the queue can
            // buffer a complete peer segment. While occupied, advertise zero.
            usize::from(partial_available && bytes > 0)
        } else {
            // New DATA must leave the same missing-head credit as input().
            let reserve = if self
                .reorder
                .first_key_value()
                .is_some_and(|(seq, _)| *seq > self.state.next_receive.load(Ordering::Acquire))
            {
                self.receive_chunk
            } else {
                0
            };
            // Advertise only original capacity minus actual retained bytes.
            // Taking min(bytes, capacity) would silently reuse the extra slack.
            bytes
                .saturating_sub(self.reorder_slack)
                .saturating_sub(reserve)
                / self.receive_chunk
        };
        segment_space.min(byte_space).min(u16::MAX as usize) as u16
    }
    fn request_ack(&mut self, now: Instant) {
        self.request_ack_in(now, ACK_DELAY);
    }
    fn request_ack_in(&mut self, now: Instant, delay: Duration) {
        let due = now + delay;
        self.ack_due = Some(self.ack_due.map_or(due, |old| old.min(due)));
    }
    fn enqueue(&mut self, command: WriterCommand, chunk: usize, allow_piggyback: bool) {
        self.state.mark_ack_pending();
        let first = !self.state.opened.swap(true, Ordering::AcqRel);
        let piggyback = first
            && allow_piggyback
            && command.piggyback
            && command.data.len() <= 1024
            && command.data.len() <= chunk;
        #[cfg(windows)]
        let coalesce_take = if !piggyback
            && !first
            && self.low_entropy
            && !command.data.is_empty()
            && let Some(back) = self.pending.back()
            && matches!(
                back.metadata,
                Metadata::Data(meta) if meta.kind == DataKind::ClientData && meta.fragment == 0
            )
            && back.payload.len() < chunk
        {
            (chunk - back.payload.len()).min(command.data.len())
        } else {
            0
        };
        #[cfg(not(windows))]
        let coalesce_take = 0usize;
        let remaining_len = command.data.len() - coalesce_take;
        let extra_fragments = if piggyback {
            0
        } else {
            remaining_len.div_ceil(chunk)
        };
        let count = if piggyback {
            1
        } else {
            usize::from(coalesce_take > 0) + extra_fragments
        };
        let lease = Arc::new(WriteLease {
            _bytes: command._bytes,
            remaining: AtomicUsize::new(count),
            done: Mutex::new(Some(command.done)),
        });
        if first {
            let metadata = Metadata::Session(SessionMetadata {
                kind: SessionKind::OpenRequest,
                session_id: self.state.id,
                sequence: self.state.sequence.fetch_add(1, Ordering::AcqRel),
                status: 0,
            });
            self.pending.push_back(Segment {
                metadata,
                payload: if piggyback {
                    command.data.clone()
                } else {
                    Bytes::new()
                },
                lease: if piggyback { Some(lease.clone()) } else { None },
                #[cfg(windows)]
                extra_leases: Vec::new(),
                sent: None,
                timeout_nanos: 0,
                tx_count: 0,
                ack_count: 0,
            });
        }
        if !piggyback {
            #[cfg(windows)]
            if coalesce_take > 0 {
                let back = self.pending.back_mut().expect("tail segment checked above");
                let mut merged = bytes::BytesMut::with_capacity(back.payload.len() + coalesce_take);
                merged.extend_from_slice(&back.payload);
                merged.extend_from_slice(&command.data[..coalesce_take]);
                back.payload = merged.freeze();
                back.extra_leases.push(lease.clone());
            }
            for (index, part) in command.data[coalesce_take..].chunks(chunk).enumerate() {
                let start = coalesce_take + index * chunk;
                let metadata = Metadata::Data(DataMetadata {
                    kind: DataKind::ClientData,
                    session_id: self.state.id,
                    sequence: self.state.sequence.fetch_add(1, Ordering::AcqRel),
                    unack_sequence: self.state.next_receive.load(Ordering::Acquire),
                    window: 0,
                    fragment: (extra_fragments - index - 1) as u8,
                });
                self.pending.push_back(Segment {
                    metadata,
                    payload: command.data.slice(start..start + part.len()),
                    lease: Some(lease.clone()),
                    #[cfg(windows)]
                    extra_leases: Vec::new(),
                    sent: None,
                    timeout_nanos: 0,
                    tx_count: 0,
                    ack_count: 0,
                });
            }
        }
    }
    fn acknowledge(&mut self, unack: u32, window: u16, only_ack: bool, now: Instant) {
        while self
            .outstanding
            .first_key_value()
            .is_some_and(|(seq, _)| *seq < unack)
        {
            let (_, segment) = self.outstanding.pop_first().unwrap();
            self.rtt
                .update(now.saturating_duration_since(segment.sent.unwrap()));
            self.cubic.on_ack(now);
        }
        self.remote_window = u32::from(window);
        if only_ack && let Some(segment) = self.outstanding.get_mut(&unack) {
            segment.ack_count = segment.ack_count.saturating_add(1);
        }
        // Only a real cumulative ACK may publish successful drain. First-send
        // completion, lease drop, and terminal tree clearing are not ACKs.
        if self.pending.is_empty() && self.outstanding.is_empty() {
            self.state.mark_ack_drained();
        }
    }
    fn input(&mut self, frame: Frame, now: Instant, partial: &mut Option<Partial>) {
        if self.remote_close.is_some()
            && !(self.close_grace.is_some_and(|grace| {
                now < grace.until
                    && matches!(frame.metadata, Metadata::Data(meta)
                        if meta.kind == DataKind::ServerData && meta.sequence < grace.end)
            }) && !self.state.cancel.is_cancelled()
                && !self.state.local_closed.load(Ordering::Acquire))
        {
            return;
        }
        if let Metadata::Data(meta) = frame.metadata {
            self.acknowledge(
                meta.unack_sequence,
                meta.window,
                meta.kind == DataKind::ServerAck,
                now,
            );
            if meta.kind == DataKind::ServerAck {
                return;
            }
        }
        let seq = sequence(frame.metadata);
        let next_receive = self.state.next_receive.load(Ordering::Acquire);
        #[cfg(windows)]
        {
            let in_order_data = matches!(
                frame.metadata,
                Metadata::Data(meta) if meta.kind == DataKind::ServerData
            ) && seq == next_receive
                && !self.reorder.contains_key(&seq);
            if in_order_data {
                self.unacked_rx = self.unacked_rx.saturating_add(1);
                if self.unacked_rx >= self.ack_segments() {
                    self.request_ack_in(now, Duration::ZERO);
                } else {
                    self.request_ack_in(now, self.ack_delay());
                }
            } else {
                self.request_ack(now);
            }
        }
        #[cfg(not(windows))]
        self.request_ack(now);
        if seq < next_receive || self.reorder.contains_key(&seq) {
            return;
        }
        if partial
            .as_ref()
            .is_some_and(|pending| pending.session_id == self.state.id && pending.sequence == seq)
        {
            return; // A retransmission must never deliver the prefix twice.
        }
        let segment_limit = SEGMENTS - usize::from(seq != next_receive);
        if self.reorder.len() + self.state.unread_segments() >= segment_limit {
            return;
        }
        if self.small_budget() && !frame.payload.is_empty() {
            // Future DATA must not consume the byte credit needed by the
            // missing preceding frame. Its peer retains it until cumulative ACK.
            if seq != self.state.next_receive.load(Ordering::Acquire) || partial.is_some() {
                return;
            }
            if matches!(frame.metadata,Metadata::Session(meta) if meta.kind==SessionKind::OpenResponse)
            {
                self.established = true;
            }
            *partial = Some(Partial {
                session_id: self.state.id,
                sequence: seq,
                payload: Bytes::copy_from_slice(&frame.payload),
                offset: 0,
            });
            return;
        }
        // Tiny budgets keep the existing physical Partial slot and app leases.
        // Normal DATA first owns reorder credit, independent of app unread bytes.
        let receive_bytes = if self.small_budget() {
            &self.state.receive_bytes
        } else {
            &self.reorder_bytes
        };
        if !frame.payload.is_empty() {
            let reserve = if seq == next_receive {
                0
            } else {
                self.receive_chunk
            };
            let required = frame.payload.len().saturating_add(reserve);
            let available = receive_bytes.available_permits();
            if available < required {
                let reclaimable = self
                    .reorder
                    .iter()
                    .rev()
                    .take_while(|(queued, _)| **queued > seq)
                    .map(|(_, inbound)| inbound.frame.payload.len())
                    .sum::<usize>();
                if available.saturating_add(reclaimable) < required {
                    return;
                }
                while receive_bytes.available_permits() < required
                    && self
                        .reorder
                        .last_key_value()
                        .is_some_and(|(queued, _)| *queued > seq)
                {
                    drop(self.reorder.pop_last());
                }
            }
        }
        let Ok(permit) = receive_bytes
            .clone()
            .try_acquire_many_owned(frame.payload.len() as u32)
        else {
            return;
        };
        if matches!(frame.metadata,Metadata::Session(meta) if meta.kind==SessionKind::OpenResponse)
        {
            self.established = true;
        }
        self.reorder.insert(seq, Inbound { frame, permit });
        self.deliver_contiguous();
    }
    fn deliver_contiguous(&mut self) -> bool {
        let mut advanced = false;
        if self.small_budget() {
            // Preserve the tiny path's existing app permit ownership exactly.
            while let Some(inbound) = self
                .reorder
                .remove(&self.state.next_receive.load(Ordering::Acquire))
            {
                self.state.next_receive.fetch_add(1, Ordering::AcqRel);
                self.state.deliver_reserved(ReceivedChunk {
                    bytes: inbound.frame.payload,
                    permit: inbound.permit,
                });
                advanced = true;
            }
            return advanced;
        }
        loop {
            let next = self.state.next_receive.load(Ordering::Acquire);
            let Some(inbound) = self.reorder.get(&next) else {
                break;
            };
            let Ok(permit) = self
                .state
                .receive_bytes
                .clone()
                .try_acquire_many_owned(inbound.frame.payload.len() as u32)
            else {
                break;
            };
            // Clone only the Bytes handle, retaining the same allocation and
            // reorder lease until the app enqueue has actually committed.
            let delivered = self.state.try_deliver_reserved(ReceivedChunk {
                bytes: inbound.frame.payload.clone(),
                permit,
            });
            if !delivered {
                break;
            }
            drop(self.reorder.remove(&next));
            // The cumulative ACK commits only bytes actually queued for the app.
            self.state.next_receive.fetch_add(1, Ordering::AcqRel);
            advanced = true;
        }
        advanced
    }
    fn retain_contiguous_on_close(&mut self) {
        let mut next = self.state.next_receive.load(Ordering::Acquire);
        let mut gap = false;
        self.reorder.retain(|sequence, _| {
            if gap || *sequence != next {
                gap = true;
                return false;
            }
            next = next.wrapping_add(1);
            true
        });
    }
    fn converge_close_grace(&mut self, now: Instant) {
        if self.close_grace.is_some_and(|grace| {
            now >= grace.until
                || self.state.next_receive.load(Ordering::Acquire) >= grace.end
                || self.state.cancel.is_cancelled()
                || self.state.local_closed.load(Ordering::Acquire)
        }) {
            // Clear before app-prefix draining: a blocked app may not keep
            // choosing an expired deadline in a busy loop.
            self.close_grace = None;
            self.retain_contiguous_on_close();
        }
    }
    fn next_deadline(&self, now: Instant) -> Instant {
        let mut next = now + Duration::from_secs(5);
        if self.remote_close.is_some() {
            return self.close_grace.map_or(next, |grace| next.min(grace.until));
        }
        if let Some(first) = self.first_check {
            next = next.min(first);
        }
        // RTT is unchanged within this read-only SID scan. Compute its base
        // lazily, so empty scans and fast-ACK-only scans still do no RTO work.
        let saved_timeout = self.state.business == super::tcp::Business::UdpAssociate;
        let single_segment = self.outstanding.len() == 1;
        let mut base_rto = None;
        for segment in self.outstanding.values() {
            let due = if segment.ack_count >= 3 && segment.tx_count <= 1 {
                now
            } else {
                segment.sent.unwrap()
                    + self.segment_retransmit_delay(
                        segment,
                        saved_timeout,
                        single_segment,
                        &mut base_rto,
                    )
            };
            next = next.min(due);
        }
        if self.established {
            next = next.min(self.heartbeat);
            if let Some(ack) = self.ack_due {
                next = next.min(ack);
            }
        }
        next
    }
}

fn advance_partial(
    partial: &mut Option<Partial>,
    sessions: &mut BTreeMap<u32, Reliable>,
) -> Option<u32> {
    let pending = partial.as_mut()?;
    let Some(state) = sessions.get_mut(&pending.session_id) else {
        *partial = None;
        return None;
    };
    if state.state.cancel.is_cancelled() {
        *partial = None;
        return None;
    }
    let count = (pending.payload.len() - pending.offset)
        .min(state.state.receive_capacity())
        .min(state.state.receive_bytes.available_permits());
    if count == 0 {
        return None;
    }
    let Ok(permit) = state
        .state
        .receive_bytes
        .clone()
        .try_acquire_many_owned(count as u32)
    else {
        return None;
    };
    state.state.deliver_reserved(ReceivedChunk {
        // Never let an app chunk retain the larger parser allocation.
        bytes: Bytes::copy_from_slice(&pending.payload[pending.offset..pending.offset + count]),
        permit,
    });
    pending.offset += count;
    if pending.offset == pending.payload.len() {
        debug_assert_eq!(
            state.state.next_receive.load(Ordering::Acquire),
            pending.sequence
        );
        state.state.next_receive.fetch_add(1, Ordering::AcqRel);
        state.deliver_contiguous();
        state.request_ack(Instant::now());
        if let Some(failure) = state.remote_close {
            state.state.finish(failure);
            let id = pending.session_id;
            *partial = None;
            sessions.remove(&id);
            return Some(id);
        }
        *partial = None;
    }
    None
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn drive(
    config: &MieruOutboundConfig,
    upstream: &UpstreamPath,
    pattern: &EffectivePattern,
    session: StreamSession,
    context: EstablishContext,
    shared: &Arc<Shared>,
    commands: mpsc::Receiver<WriterCommand>,
    ready: oneshot::Sender<io::Result<()>>,
    #[cfg(all(feature = "inbound-http", feature = "tun"))] bound_route: Option<
        &crate::outbound::bound_route::BoundRouteLease,
    >,
) {
    let setup = async {
        let _guard = observation::track(ResourceKind::Handshake);
        let port = rand::random_range(config.port..=config.port_end);
        let server = server_destination(&config.address, port)?;
        let upstream = upstream.for_server(&server, true);
        let destination = upstream
            .datagram_server(&server, &context)
            .await
            .map_err(|_| closed())?;
        let peer = context
            .resolve_ip(&destination)
            .await
            .map_err(|_| closed())?;
        #[cfg(all(feature = "inbound-http", feature = "tun"))]
        if let Some(route) = bound_route
            && !route.matches_peer(peer)
        {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        let mut datagram = DatagramSession::new(session.inbound, session.source);
        datagram.metadata = session.metadata;
        let receive_buffer = if cfg!(windows) {
            2 * 1024 * 1024
        } else {
            512 * 1024
        };
        let request = DatagramRequest::new(datagram).with_udp_receive_buffer_size(receive_buffer);
        let transport = upstream
            .open_datagram(request.with_budget(DatagramBudget::new(MTU, MTU)), &context)
            .await
            .map_err(|_| closed())?;
        let peer = Destination::Ip(peer);
        let budget = DatagramBudget::new(MTU, MTU).intersect(transport.payload_budget(&peer));
        if usize::from(budget.transmit()) <= DATA_OVERHEAD
            || usize::from(budget.receive()) < EMPTY_OVERHEAD
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Mieru UDP path budget is too small",
            ));
        }
        let chunk = pattern
            .plaintext_fragment_limit(MieruTransport::Udp, usize::from(budget.transmit()))?;
        shared.set_maximum_write((chunk * 255).min(32768));
        let key = crypto::derive_packet_key(&config.username, &config.password, super::tcp::now()?);
        Ok((
            transport,
            peer,
            budget,
            // BodyEncoding applies the pattern independently of the AEAD backend.
            PacketEncoder::new(&key, false)?,
            PacketDecoder::new(&key, false)?,
        ))
    };
    // A DIRECT UDP socket may not open until the first send. Capture the
    // resolved server path as well as any carrier admitted by a proxy chain.
    let setup = crate::resources::CarrierPaths::capture(setup);
    let result = tokio::select! {biased;()=shared.cancel.cancelled()=>Err(closed()),result=timeout_at(context.deadline(),setup)=>result.map_err(|_|io::Error::from(io::ErrorKind::TimedOut)).and_then(|result|result)};
    match result {
        Ok(((mut transport, peer, budget, mut encoder, mut decoder), paths)) => {
            if shared.ready(&paths, ready) {
                let driver = run(
                    &mut *transport,
                    &peer,
                    budget,
                    &mut encoder,
                    &mut decoder,
                    &config.username,
                    pattern,
                    shared,
                    commands,
                );
                tokio::select! {
                    biased;
                    () = paths.revoked() => {}
                    _ = driver => {}
                }
            }
            shared.fail();
            let _ = tokio::time::timeout(Duration::from_secs(1), transport.close()).await;
        }
        Err(error) => {
            let _ = ready.send(Err(error));
        }
    }
}
async fn receive_packet(
    transport: &mut dyn DatagramTransport,
    scratch: &mut Vec<u8>,
) -> Result<Datagram, crate::dispatch::DispatchError> {
    if transport.supports_poll_receive() {
        std::future::poll_fn(|context| transport.poll_receive(context, scratch)).await
    } else {
        transport.receive().await
    }
}

#[allow(clippy::too_many_arguments)]
async fn send(
    transport: &mut dyn DatagramTransport,
    peer: &Destination,
    encoder: &mut PacketEncoder,
    username: &str,
    shared: &Shared,
    pattern: &mut PacketPattern<'_>,
    metadata: Metadata,
    payload: &[u8],
    output: &mut Vec<u8>,
) -> io::Result<()> {
    let mut nonce = rand::random();
    pattern
        .pattern
        .rewrite_nonce(&mut pattern.nonce, &mut nonce, MieruTransport::Udp);
    let nonce = crypto::make_client_nonce(username, nonce);
    let prepared = pattern.pattern.prepare_frame(
        metadata,
        payload.len(),
        MieruTransport::Udp,
        pattern.wire_budget,
    )?;
    encoder.encode_frame(
        metadata,
        payload,
        prepared.encoding(),
        nonce,
        super::tcp::now()?,
        output,
    )?;
    tokio::select! {biased;()=shared.cancel.cancelled()=>return Err(closed()),result=tokio::time::timeout(Duration::from_secs(10),transport.send(Datagram{remote:peer.clone(),payload:Bytes::copy_from_slice(output),sniffed_domain:None}))=>result.map_err(|_|io::ErrorKind::TimedOut)?.map_err(|_|closed())?}
    pattern.remaining -= 1;
    shared.count_output(output.len());
    Ok(())
}

#[cfg(any(target_vendor = "apple", windows))]
fn accept_ready_data(
    state: &mut Reliable,
    metadata: Metadata,
    wire_len: usize,
    shared: &Shared,
    pattern: &mut PacketPattern<'_>,
) {
    // Only a known successful physical prefix consumes the original FIFO.
    pattern.remaining -= 1;
    shared.count_output(wire_len);
    let mut segment = state
        .pending
        .pop_front()
        .expect("prepared DATA remains pending");
    segment.metadata = metadata;
    segment.sent = Some(Instant::now());
    state.heartbeat = segment.sent.unwrap() + state.heartbeat_interval;
    segment.tx_count = 1;
    if state.state.business == super::tcp::Business::UdpAssociate {
        segment.timeout_nanos = state.rtt.retransmit_delay(1).as_nanos() as u64;
    }
    if let Metadata::Data(meta) = metadata {
        state.last_window = meta.window;
        #[cfg(windows)]
        {
            state.ack_due = None;
            state.unacked_rx = 0;
        }
    }
    segment.mark_sent();
    if state.outstanding.is_empty() {
        state.first_check = Some(Instant::now() + FIRST_CHECK);
    }
    state.outstanding.insert(sequence(metadata), segment);
}

#[cfg(any(target_vendor = "apple", windows))]
#[allow(clippy::too_many_arguments)]
fn encode_batch_packet(
    peer: &Destination,
    encoder: &mut PacketEncoder,
    username: &str,
    shared: &Shared,
    pattern: &mut PacketPattern<'_>,
    mut metadata: Metadata,
    payload: &[u8],
    unack_sequence: u32,
    window: u16,
    unix_secs: u64,
    wire_bytes: &mut usize,
    buffer: &mut Vec<u8>,
) -> io::Result<(Metadata, Datagram)> {
    if shared.cancel.is_cancelled() {
        return Err(closed());
    }
    if let Metadata::Data(ref mut meta) = metadata {
        meta.unack_sequence = unack_sequence;
        meta.window = window;
    }
    let mut nonce = rand::random();
    pattern
        .pattern
        .rewrite_nonce(&mut pattern.nonce, &mut nonce, MieruTransport::Udp);
    let nonce = crypto::make_client_nonce(username, nonce);
    let prepared = pattern.pattern.prepare_frame(
        metadata,
        payload.len(),
        MieruTransport::Udp,
        pattern.wire_budget,
    )?;
    encoder.encode_frame(
        metadata,
        payload,
        prepared.encoding(),
        nonce,
        unix_secs,
        buffer,
    )?;
    *wire_bytes = wire_bytes
        .checked_add(buffer.len())
        .filter(|size| *size <= crate::dispatch::DATAGRAM_SEND_BATCH_BYTES)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
    Ok((
        metadata,
        Datagram {
            remote: peer.clone(),
            payload: Bytes::copy_from_slice(buffer),
            sniffed_domain: None,
        },
    ))
}

#[cfg(any(target_vendor = "apple", windows))]
async fn send_encoded_batch<T>(
    transport: &mut dyn DatagramTransport,
    shared: &Shared,
    packets: Vec<(T, Datagram)>,
    #[cfg(windows)] batch_available: &mut bool,
    mut on_sent: impl FnMut(T, usize),
) -> io::Result<()> {
    // Keep original ciphertext; the lease clones only Bytes handles.
    let owned = packets.iter().map(|(_, packet)| packet.clone()).collect();
    let mut accepted = 0usize;
    if let Ok(operation) = transport.send_batch_owned(owned) {
        let outcome = tokio::select! {biased;
            () = shared.cancel.cancelled() => return Err(closed()),
            result = tokio::time::timeout(Duration::from_secs(10), operation) => {
                result.map_err(|_| io::ErrorKind::TimedOut)?
            }
        };
        match crate::dispatch::classify_batch_send_result(outcome, packets.len()) {
            Ok(crate::dispatch::BatchSendResult::Accepted(count)) => accepted = count,
            #[cfg(windows)]
            Ok(crate::dispatch::BatchSendResult::Unavailable) => {
                // Winsock rejected the control message before accepting any datagram.
                *batch_available = false;
            }
            Err(error) if error.kind() == io::ErrorKind::InvalidData => return Err(error),
            Err(_) => return Err(closed()),
        }
    }
    // Capability refusal did no IO. A positive partial leaves only this exact
    // ciphertext suffix; future errors/cancellation above never fall back here.
    for (offset, (item, packet)) in packets.into_iter().enumerate() {
        let wire_len = packet.payload.len();
        if offset >= accepted {
            tokio::select! {biased;
                () = shared.cancel.cancelled() => return Err(closed()),
                result = tokio::time::timeout(Duration::from_secs(10), transport.send(packet)) => {
                    result.map_err(|_| io::ErrorKind::TimedOut)?.map_err(|_| closed())?
                }
            }
        }
        on_sent(item, wire_len);
    }
    Ok(())
}

#[cfg(any(target_vendor = "apple", windows))]
#[allow(clippy::too_many_arguments)]
async fn output_ready_data(
    transport: &mut dyn DatagramTransport,
    peer: &Destination,
    encoder: &mut PacketEncoder,
    username: &str,
    shared: &Shared,
    pattern: &mut PacketPattern<'_>,
    state: &mut Reliable,
    partial_available: bool,
    available: u32,
    buffer: &mut Vec<u8>,
    #[cfg(windows)] batch_available: &mut bool,
) -> io::Result<u32> {
    // Preparation never admits another command or removes its byte lease.
    let limit = crate::dispatch::DATAGRAM_SEND_BATCH_LIMIT
        .min(crate::dispatch::DATAGRAM_SEND_BATCH_BYTES / pattern.wire_budget.max(1))
        .min(pattern.remaining)
        .min(available as usize)
        .min((SEGMENTS - 1).saturating_sub(state.outstanding.len()));
    let count = state
        .pending
        .iter()
        .take(limit)
        .take_while(|segment| {
            matches!(segment.metadata, Metadata::Data(meta) if meta.kind == DataKind::ClientData)
        })
        .count();
    if count < 2 {
        return Ok(0);
    }
    let mut packets = Vec::with_capacity(count);
    let mut wire_bytes = 0usize;
    let unix_secs = super::tcp::now()?;
    let window = state.window(partial_available);
    for segment in state.pending.iter().take(count) {
        packets.push(encode_batch_packet(
            peer,
            encoder,
            username,
            shared,
            pattern,
            segment.metadata,
            &segment.payload,
            state.state.next_receive.load(Ordering::Acquire),
            window,
            unix_secs,
            &mut wire_bytes,
            buffer,
        )?);
    }
    send_encoded_batch(
        transport,
        shared,
        packets,
        #[cfg(windows)]
        batch_available,
        |metadata, wire_len| accept_ready_data(state, metadata, wire_len, shared, pattern),
    )
    .await?;
    Ok(count as u32)
}
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn output(
    transport: &mut dyn DatagramTransport,
    peer: &Destination,
    encoder: &mut PacketEncoder,
    username: &str,
    shared: &Shared,
    pattern: &mut PacketPattern<'_>,
    state: &mut Reliable,
    partial_available: bool,
    buffer: &mut Vec<u8>,
) -> io::Result<bool> {
    #[cfg(windows)]
    let mut batch_available = true;
    output_with_batch(
        transport,
        peer,
        encoder,
        username,
        shared,
        pattern,
        state,
        partial_available,
        buffer,
        #[cfg(windows)]
        &mut batch_available,
    )
    .await
}
fn segment_retransmit_delay(
    segment: &Segment,
    rtt: &Rtt,
    saved_timeout: bool,
    single_segment: bool,
    base_rto: &mut Option<Duration>,
    #[cfg(windows)] cap_rto: bool,
) -> Duration {
    let delay = if saved_timeout {
        Duration::from_nanos(segment.timeout_nanos)
    } else if single_segment {
        rtt.retransmit_delay(segment.tx_count)
    } else {
        Rtt::retransmit_delay_from_rto(*base_rto.get_or_insert_with(|| rtt.rto()), segment.tx_count)
    };
    #[cfg(windows)]
    if cap_rto {
        return delay.min(WINRT_LOW_ENTROPY_MAX_RTO);
    }
    delay
}

#[allow(clippy::too_many_arguments)]
async fn output_with_batch(
    transport: &mut dyn DatagramTransport,
    peer: &Destination,
    encoder: &mut PacketEncoder,
    username: &str,
    shared: &Shared,
    pattern: &mut PacketPattern<'_>,
    state: &mut Reliable,
    partial_available: bool,
    buffer: &mut Vec<u8>,
    #[cfg(windows)] batch_available: &mut bool,
) -> io::Result<bool> {
    let now = Instant::now();
    let mut had_timeout = false;
    let mut new_timeout = false;
    let timeout_epoch = state.timeout_epoch;
    let mut had_loss = false;
    let mut new_sent = 0u32;
    state.first_check = None;
    // This owner cannot process incoming ACKs while output holds the SID.
    // Keep the base local to this scan, including across its physical sends.
    let saved_timeout = state.state.business == super::tcp::Business::UdpAssociate;
    let single_segment = state.outstanding.len() == 1;
    let mut base_rto = None;
    #[cfg(windows)]
    let can_piggyback_ack = state.established
        && state.ack_due.is_some_and(|due| now >= due)
        && now < state.heartbeat
        && matches!(
            state.pending.front().map(|segment| segment.metadata),
            Some(Metadata::Data(meta)) if meta.kind == DataKind::ClientData
        )
        && state.outstanding.len() < SEGMENTS - 1
        && state
            .cubic
            .window()
            .saturating_sub(state.outstanding.len() as u32)
            .min(state.remote_window)
            > 0
        && !state.outstanding.values().any(|segment| {
            (segment.ack_count >= 3 && segment.tx_count <= 1)
                || now
                    >= segment.sent.unwrap()
                        + state.segment_retransmit_delay(
                            segment,
                            saved_timeout,
                            single_segment,
                            &mut base_rto,
                        )
        });
    #[cfg(not(windows))]
    let can_piggyback_ack = false;
    if state.established
        && ((!can_piggyback_ack && state.ack_due.is_some_and(|due| now >= due))
            || now >= state.heartbeat)
    {
        if pattern.remaining == 0 {
            pattern.truncated = true;
            return Ok(true);
        }
        let window = state.window(partial_available);
        let metadata = Metadata::Data(DataMetadata {
            kind: DataKind::ClientAck,
            session_id: state.state.id,
            sequence: state.state.sequence.load(Ordering::Acquire).wrapping_sub(1),
            unack_sequence: state.state.next_receive.load(Ordering::Acquire),
            window,
            fragment: 0,
        });
        send(
            transport,
            peer,
            encoder,
            username,
            shared,
            pattern,
            metadata,
            &[],
            buffer,
        )
        .await?;
        state.last_window = window;
        state.ack_due = None;
        #[cfg(windows)]
        {
            state.unacked_rx = 0;
        }
        state.heartbeat_interval = heartbeat_interval();
        state.heartbeat = Instant::now() + state.heartbeat_interval;
    }
    #[cfg(windows)]
    let fresh_window = state.window(partial_available);
    #[cfg(windows)]
    let mut retransmitted_window = None;
    let mut record_retransmit = |segment: &mut Segment,
                                 rtt: &Rtt,
                                 heartbeat_interval: Duration,
                                 heartbeat: &mut Instant,
                                 fast: bool,
                                 sent: Instant| {
        #[cfg(windows)]
        if let Metadata::Data(meta) = segment.metadata {
            retransmitted_window = Some(meta.window);
        }
        had_loss |= fast;
        had_timeout |= !fast;
        new_timeout |= !fast && timeout_epoch.is_none_or(|epoch| sent >= epoch);
        segment.ack_count = 0;
        segment.tx_count += 1;
        segment.sent = Some(Instant::now());
        *heartbeat = segment.sent.unwrap() + heartbeat_interval;
        if saved_timeout {
            segment.timeout_nanos = rtt.retransmit_delay(segment.tx_count).as_nanos() as u64;
        }
    };
    #[cfg(windows)]
    let ran_batch = if state.established && *batch_available {
        let mut due_keys: Vec<(u32, bool, Instant)> = Vec::new();
        let mut hit_tx_limit = false;
        for (&seq, segment) in &state.outstanding {
            let fast = segment.ack_count >= 3 && segment.tx_count <= 1;
            let sent = segment.sent.unwrap();
            let delay = state.segment_retransmit_delay(
                segment,
                saved_timeout,
                single_segment,
                &mut base_rto,
            );
            if !fast && now < sent + delay {
                continue;
            }
            if due_keys.len() >= pattern.remaining {
                pattern.truncated = true;
                break;
            }
            if segment.tx_count >= TX_LIMIT {
                hit_tx_limit = true;
                break;
            }
            due_keys.push((seq, fast, sent));
        }
        let batch_cap = crate::dispatch::DATAGRAM_SEND_BATCH_LIMIT
            .min(crate::dispatch::DATAGRAM_SEND_BATCH_BYTES / pattern.wire_budget.max(1));
        let mut idx = 0usize;
        while idx < due_keys.len() {
            let chunk_end = if *batch_available && batch_cap >= 2 {
                let mut end = idx;
                while end < due_keys.len() && end - idx < batch_cap {
                    let seg = &state.outstanding[&due_keys[end].0];
                    if matches!(seg.metadata, Metadata::Data(meta) if meta.kind == DataKind::ClientData)
                    {
                        end += 1;
                    } else {
                        break;
                    }
                }
                end
            } else {
                idx
            };
            if chunk_end >= idx + 2 {
                let mut packets = Vec::with_capacity(chunk_end - idx);
                let mut wire_bytes = 0usize;
                let unix_secs = super::tcp::now()?;
                for &(seq, fast, sent) in &due_keys[idx..chunk_end] {
                    let segment = &state.outstanding[&seq];
                    let (metadata, packet) = encode_batch_packet(
                        peer,
                        encoder,
                        username,
                        shared,
                        pattern,
                        segment.metadata,
                        &segment.payload,
                        state.state.next_receive.load(Ordering::Acquire),
                        fresh_window,
                        unix_secs,
                        &mut wire_bytes,
                        buffer,
                    )?;
                    packets.push(((seq, fast, sent, metadata), packet));
                }
                send_encoded_batch(
                    transport,
                    shared,
                    packets,
                    batch_available,
                    |(seq, fast, sent, metadata), wire_len| {
                        pattern.remaining -= 1;
                        shared.count_output(wire_len);
                        let segment = state.outstanding.get_mut(&seq).unwrap();
                        segment.metadata = metadata;
                        record_retransmit(
                            segment,
                            &state.rtt,
                            state.heartbeat_interval,
                            &mut state.heartbeat,
                            fast,
                            sent,
                        );
                    },
                )
                .await?;
                idx = chunk_end;
                continue;
            }
            let (seq, fast, sent) = due_keys[idx];
            idx += 1;
            let segment = state.outstanding.get_mut(&seq).unwrap();
            if let Metadata::Data(ref mut meta) = segment.metadata {
                meta.unack_sequence = state.state.next_receive.load(Ordering::Acquire);
                meta.window = fresh_window;
            }
            send(
                transport,
                peer,
                encoder,
                username,
                shared,
                pattern,
                segment.metadata,
                &segment.payload,
                buffer,
            )
            .await?;
            record_retransmit(
                segment,
                &state.rtt,
                state.heartbeat_interval,
                &mut state.heartbeat,
                fast,
                sent,
            );
        }
        if hit_tx_limit {
            return Ok(false);
        }
        true
    } else {
        false
    };
    #[cfg(not(windows))]
    let ran_batch = false;
    if !ran_batch {
        let next_receive = &state.state.next_receive;
        let heartbeat_interval = state.heartbeat_interval;
        #[cfg(windows)]
        let cap_rto = state.low_entropy && state.state.business == super::tcp::Business::TcpConnect;
        let rtt = &state.rtt;
        #[cfg(not(windows))]
        let last_window = state.last_window;
        for segment in state.outstanding.values_mut() {
            let fast = segment.ack_count >= 3 && segment.tx_count <= 1;
            let sent = segment.sent.unwrap();
            let delay = segment_retransmit_delay(
                segment,
                rtt,
                saved_timeout,
                single_segment,
                &mut base_rto,
                #[cfg(windows)]
                cap_rto,
            );
            if !fast && now < sent + delay {
                continue;
            }
            if pattern.remaining == 0 {
                pattern.truncated = true;
                break;
            }
            if segment.tx_count >= TX_LIMIT {
                return Ok(false);
            }
            if let Metadata::Data(ref mut meta) = segment.metadata {
                meta.unack_sequence = next_receive.load(Ordering::Acquire);
                #[cfg(windows)]
                {
                    meta.window = fresh_window;
                }
                #[cfg(not(windows))]
                {
                    meta.window = last_window;
                }
            }
            send(
                transport,
                peer,
                encoder,
                username,
                shared,
                pattern,
                segment.metadata,
                &segment.payload,
                buffer,
            )
            .await?;
            record_retransmit(
                segment,
                rtt,
                heartbeat_interval,
                &mut state.heartbeat,
                fast,
                sent,
            );
        }
    }
    drop(record_retransmit);
    #[cfg(windows)]
    if let Some(window) = retransmitted_window {
        state.last_window = window;
        state.ack_due = None;
        state.unacked_rx = 0;
    }
    if had_timeout {
        if new_timeout {
            state.cubic.on_timeout();
            state.timeout_epoch = Some(now);
        }
    } else if had_loss {
        state.cubic.on_loss(now);
    }
    if pattern.truncated {
        return Ok(true);
    }
    let available = state
        .cubic
        .window()
        .saturating_sub(state.outstanding.len() as u32)
        .min(state.remote_window);
    loop {
        if new_sent >= available || state.outstanding.len() >= SEGMENTS - 1 {
            break;
        }
        let Some(front) = state.pending.front() else {
            break;
        };
        if !state.established && matches!(front.metadata, Metadata::Data(_)) {
            break;
        }
        if pattern.remaining == 0 {
            pattern.truncated = true;
            break;
        }
        #[cfg(any(target_vendor = "apple", windows))]
        {
            #[cfg(target_vendor = "apple")]
            let try_batch = pattern.pattern.low_entropy_enabled();
            #[cfg(windows)]
            let try_batch = *batch_available;
            if state.established && try_batch {
                let sent = output_ready_data(
                    transport,
                    peer,
                    encoder,
                    username,
                    shared,
                    pattern,
                    state,
                    partial_available,
                    available - new_sent,
                    buffer,
                    #[cfg(windows)]
                    batch_available,
                )
                .await?;
                if sent != 0 {
                    new_sent += sent;
                    continue;
                }
            }
        }
        let mut segment = state.pending.pop_front().unwrap();
        if let Metadata::Data(ref mut meta) = segment.metadata {
            meta.unack_sequence = state.state.next_receive.load(Ordering::Acquire);
            meta.window = state.window(partial_available);
        }
        send(
            transport,
            peer,
            encoder,
            username,
            shared,
            pattern,
            segment.metadata,
            &segment.payload,
            buffer,
        )
        .await?;
        segment.sent = Some(Instant::now());
        state.heartbeat = segment.sent.unwrap() + state.heartbeat_interval;
        segment.tx_count = 1;
        if saved_timeout {
            segment.timeout_nanos = state.rtt.retransmit_delay(segment.tx_count).as_nanos() as u64;
        }
        if let Metadata::Data(meta) = segment.metadata {
            state.last_window = meta.window;
            #[cfg(windows)]
            {
                state.ack_due = None;
                state.unacked_rx = 0;
            }
        }
        segment.mark_sent();
        if state.outstanding.is_empty() {
            state.first_check = Some(Instant::now() + FIRST_CHECK);
        }
        state
            .outstanding
            .insert(sequence(segment.metadata), segment);
        new_sent += 1;
    }
    Ok(true)
}
fn valid_direction(metadata: Metadata) -> bool {
    match metadata {
        Metadata::Data(m) => matches!(m.kind, DataKind::ServerData | DataKind::ServerAck),
        Metadata::Session(m) => matches!(
            m.kind,
            SessionKind::OpenResponse | SessionKind::CloseRequest | SessionKind::CloseResponse
        ),
    }
}
fn input_command(
    command: WriterCommand,
    sessions: &mut BTreeMap<u32, Reliable>,
    chunk: usize,
    receive_chunk: usize,
    allow_piggyback: bool,
) {
    if command.state.cancel.is_cancelled() {
        let _ = command.done.send(Err(closed()));
        return;
    }
    let state = sessions
        .entry(command.state.id)
        .or_insert_with(|| Reliable::new(command.state.clone(), receive_chunk));
    if state.remote_close.is_some() {
        let _ = command.done.send(Err(closed()));
    } else {
        state.enqueue(command, chunk, allow_piggyback);
    }
}

#[allow(clippy::too_many_arguments)]
async fn input_packet(
    packet: Datagram,
    transport: &mut dyn DatagramTransport,
    peer: &Destination,
    budget: DatagramBudget,
    encoder: &mut PacketEncoder,
    decoder: &mut PacketDecoder,
    username: &str,
    shared: &Shared,
    pattern: &mut PacketPattern<'_>,
    sessions: &mut BTreeMap<u32, Reliable>,
    partial: &mut Option<Partial>,
    buffer: &mut Vec<u8>,
    close_retries: &mut CloseRetries,
    unix_secs: u64,
) -> io::Result<bool> {
    if &packet.remote != peer || packet.payload.len() > usize::from(budget.receive()) {
        return Ok(false);
    }
    shared.count_input(packet.payload.len());
    let frame = match decoder.decode_frame(packet.payload, unix_secs) {
        Ok(frame) => frame,
        Err(_) => return Ok(false),
    };
    if !valid_direction(frame.metadata) {
        return Ok(false);
    }
    let id = session_id(frame.metadata);
    if matches!(frame.metadata, Metadata::Session(meta) if meta.kind == SessionKind::CloseResponse)
    {
        close_retries.remove(id); // Only after the original peer/auth/direction checks.
    }
    if let Some(state) = sessions.get_mut(&id) {
        match frame.metadata {
            Metadata::Session(meta)
                if matches!(
                    meta.kind,
                    SessionKind::CloseRequest | SessionKind::CloseResponse
                ) =>
            {
                state.state.mark_ack_terminal();
                // Anchor before the original timely response send; never renew.
                let received_at = Instant::now();
                if meta.kind == SessionKind::CloseRequest {
                    let metadata = close_metadata(&state.state, SessionKind::CloseResponse);
                    send(
                        transport,
                        peer,
                        encoder,
                        username,
                        shared,
                        pattern,
                        metadata,
                        &[],
                        buffer,
                    )
                    .await?;
                }
                if partial
                    .as_ref()
                    .is_some_and(|pending| pending.session_id == id)
                {
                    state.remote_close =
                        Some(state.remote_close.unwrap_or(false) || meta.status != 0);
                    state.pending.clear();
                    state.outstanding.clear();
                    state.reorder.clear();
                } else if !state.small_budget() {
                    let first_close = state.remote_close.is_none();
                    let normal_tcp_request = meta.kind == SessionKind::CloseRequest
                        && meta.status == 0
                        && state.state.business == super::tcp::Business::TcpConnect
                        && state.established
                        && !state.state.cancel.is_cancelled()
                        && !state.state.local_closed.load(Ordering::Acquire);
                    // Keep the original TX gate closed during RX grace.
                    state.remote_close =
                        Some(state.remote_close.unwrap_or(false) || meta.status != 0);
                    state.pending.clear();
                    state.outstanding.clear();
                    if first_close
                        && normal_tcp_request
                        && meta.sequence > state.state.next_receive.load(Ordering::Acquire)
                    {
                        state.close_grace = Some(CloseGrace {
                            end: meta.sequence,
                            until: received_at + CLOSE_RECEIVE_GRACE,
                        });
                    } else if !normal_tcp_request {
                        state.close_grace = None;
                    }
                    if state.close_grace.is_none() {
                        state.retain_contiguous_on_close();
                    }
                } else {
                    state.state.finish(meta.status != 0);
                    sessions.remove(&id);
                    shared.sessions.lock().unwrap().remove(&id);
                }
            }
            _ => state.input(frame, Instant::now(), partial),
        }
    } else if let Metadata::Data(meta) = frame.metadata {
        let close = Metadata::Session(SessionMetadata {
            kind: SessionKind::CloseRequest,
            session_id: id,
            sequence: meta.unack_sequence,
            status: 0,
        });
        send(
            transport,
            peer,
            encoder,
            username,
            shared,
            pattern,
            close,
            &[],
            buffer,
        )
        .await?;
    }
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
async fn run(
    transport: &mut dyn DatagramTransport,
    peer: &Destination,
    budget: DatagramBudget,
    encoder: &mut PacketEncoder,
    decoder: &mut PacketDecoder,
    username: &str,
    pattern: &EffectivePattern,
    shared: &Shared,
    mut commands: mpsc::Receiver<WriterCommand>,
) -> io::Result<()> {
    let chunk =
        pattern.plaintext_fragment_limit(MieruTransport::Udp, usize::from(budget.transmit()))?;
    let low_entropy_winrt = cfg!(windows) && pattern.low_entropy_enabled();
    let output_quantum = if low_entropy_winrt {
        16
    } else {
        OUTPUT_QUANTUM
    };
    let receive_batch = if low_entropy_winrt {
        24u8
    } else {
        RECEIVE_BATCH
    };
    let mut packet_pattern = PacketPattern {
        pattern,
        nonce: NonceState::new(),
        wire_budget: usize::from(budget.transmit()),
        remaining: output_quantum,
        truncated: false,
    };
    let receive_chunk = usize::from(budget.receive())
        .saturating_sub(DATA_OVERHEAD)
        .max(1);
    let mut sessions = BTreeMap::<u32, Reliable>::new();
    let mut ids = Vec::<u32>::new();
    let mut close_retries = CloseRetries::default();
    let mut partial = None;
    let mut buffer = Vec::with_capacity(usize::from(budget.transmit()));
    let mut receive_scratch = Vec::new();
    // Give application readers a turn before a ready burst consumes their credit.
    let mut received_since_yield = 0u8;
    let mut has_output = false;
    let mut last_output = None;
    #[cfg(windows)]
    let mut batch_available = true;
    'driver: loop {
        if sessions.is_empty() && shared.clean() {
            return Ok(());
        }
        // Direct receive requires its first successful physical send.
        has_output |= packet_pattern.remaining < output_quantum;
        packet_pattern.remaining = output_quantum;
        packet_pattern.truncated = false;
        if let Some(id) = advance_partial(&mut partial, &mut sessions) {
            shared.sessions.lock().unwrap().remove(&id);
        }
        let now = Instant::now();
        let mut received = None;
        tokio::select! {biased;
            ()=shared.cancel.cancelled()=>return Ok(()),
            command=commands.recv()=>{
                let Some(command)=command else{return Ok(());};
                let id=command.state.id;
                close_retries.remove(id);
                input_command(command,&mut sessions,chunk,receive_chunk,!pattern.low_entropy_enabled());
                #[cfg(windows)]
                if let Some(state)=sessions.get_mut(&id){
                    state.low_entropy=pattern.low_entropy_enabled();
                }
                if low_entropy_winrt {
                    for _ in 0..7 {
                        let Ok(command) = commands.try_recv() else {
                            break;
                        };
                        let id = command.state.id;
                        close_retries.remove(id);
                        input_command(command, &mut sessions, chunk, receive_chunk, false);
                        #[cfg(windows)]
                        if let Some(state) = sessions.get_mut(&id) {
                            state.low_entropy = true;
                        }
                    }
                }
            },
            ()=shared.activity.notified()=>{},
            ()=async {
                let deadline = sessions
                    .values()
                    .map(|state| state.next_deadline(now))
                    .min()
                    .unwrap_or(now + Duration::from_secs(5))
                    .min(now + Duration::from_secs(5));
                let deadline = close_retries.deadline().map_or(deadline, |due| deadline.min(due));
                tokio::time::sleep_until(deadline).await;
            }=>{},
            packet=receive_packet(transport, &mut receive_scratch),if has_output=>{received=Some(packet.map_err(|_|closed())?);}
        }
        let mut received_in_turn = 0u8;
        let mut rx_unix_secs = None;
        while received_in_turn < receive_batch {
            if shared.cancel.is_cancelled() {
                return Ok(());
            }
            let selected_receive = received.is_some();
            let packet = if let Some(packet) = received.take() {
                packet
            } else if has_output {
                // The receive contract permits dropping a pending future. A
                // ready Datagram owns its complete payload before we borrow TX.
                let Some(packet) = receive_packet(transport, &mut receive_scratch)
                    .now_or_never()
                    .transpose()
                    .map_err(|_| closed())?
                else {
                    break;
                };
                packet
            } else {
                break;
            };
            received_in_turn += 1;
            received_since_yield += 1;
            let defer_yield = low_entropy_winrt && !sessions.is_empty();
            if !defer_yield && received_since_yield >= receive_batch {
                received_since_yield = 0;
                tokio::task::yield_now().await;
            }
            if shared.cancel.is_cancelled() {
                return Ok(());
            }
            let unix_secs = match rx_unix_secs {
                Some(secs) => secs,
                None => {
                    let secs = super::tcp::now()?;
                    rx_unix_secs = Some(secs);
                    secs
                }
            };
            if !input_packet(
                packet,
                transport,
                peer,
                budget,
                encoder,
                decoder,
                username,
                shared,
                &mut packet_pattern,
                &mut sessions,
                &mut partial,
                &mut buffer,
                &mut close_retries,
                unix_secs,
            )
            .await?
            {
                if selected_receive {
                    continue 'driver;
                }
                // An extra invalid packet must not discard the selected
                // command or due timer's output turn.
                continue;
            }
        }
        if let Some(id) = advance_partial(&mut partial, &mut sessions) {
            shared.sessions.lock().unwrap().remove(&id);
        }
        shared.reap_unopened();
        if shared.clean() {
            return Ok(());
        }
        // One due retry gets one original TX opportunity after authenticated RX.
        // This intentionally leaves at least seven slots when RX used none.
        if packet_pattern.remaining != 0
            && let Some((index, retry)) = close_retries.due(Instant::now())
        {
            let id = retry.metadata.session_id;
            let live =
                sessions.contains_key(&id) || shared.sessions.lock().unwrap().contains_key(&id);
            if live {
                close_retries.remove(id);
            } else {
                let result = send(
                    transport,
                    peer,
                    encoder,
                    username,
                    shared,
                    &mut packet_pattern,
                    Metadata::Session(retry.metadata),
                    &[],
                    &mut buffer,
                )
                .await;
                if shared.cancel.is_cancelled() {
                    return Ok(());
                }
                // A failed best-effort retry must not fail healthy sibling SIDs.
                close_retries.attempted(index, retry, result.is_ok(), Instant::now());
            }
        }
        // Reuse the ID scan with fresh post-await time, before OUTPUT_QUANTUM
        // can stop the following loop. No new timer task or receive budget.
        ids.clear();
        let grace_now = sessions
            .values()
            .any(|state| state.close_grace.is_some())
            .then(Instant::now);
        ids.extend(sessions.iter_mut().map(|(id, state)| {
            if let Some(now) = grace_now
                && state.close_grace.is_some()
            {
                state.converge_close_grace(now);
            }
            *id
        }));
        if let Some(last) = last_output {
            let first = ids.partition_point(|id| *id <= last);
            ids.rotate_left(first);
        }
        for &id in &ids {
            if packet_pattern.remaining == 0 {
                packet_pattern.truncated = true;
                break;
            }
            last_output = Some(id);
            let state = sessions.get_mut(&id).unwrap();
            if state.state.cancel.is_cancelled() {
                let mut retry = None;
                if state.remote_close.is_none() && state.state.opened.load(Ordering::Acquire) {
                    let metadata = close_metadata(&state.state, SessionKind::CloseRequest);
                    send(
                        transport,
                        peer,
                        encoder,
                        username,
                        shared,
                        &mut packet_pattern,
                        metadata,
                        &[],
                        &mut buffer,
                    )
                    .await?;
                    if state.state.business == super::tcp::Business::TcpConnect
                        && let Metadata::Session(metadata) = metadata
                    {
                        retry = Some(metadata);
                    }
                }
                sessions.remove(&id);
                shared.sessions.lock().unwrap().remove(&id);
                if let Some(metadata) = retry {
                    close_retries.insert(metadata, Instant::now());
                }
                continue;
            }
            // App reads notify this driver. Retry delivery before every window
            // calculation, including when the window floor would stay unchanged.
            if !state.small_budget() && state.deliver_contiguous() {
                #[cfg(windows)]
                if state.low_entropy {
                    state.request_ack_in(Instant::now(), state.ack_delay());
                } else {
                    state.request_ack(Instant::now());
                }
                #[cfg(not(windows))]
                state.request_ack(Instant::now());
            }
            if let Some(failure) = state.remote_close {
                if state.close_grace.is_some() {
                    // App space may have let deliver_contiguous reach the hint.
                    state.converge_close_grace(Instant::now());
                }
                // Only the original accepted app prefix may outlive the grace.
                if state.close_grace.is_none() && !state.small_budget() && state.reorder.is_empty()
                {
                    state.state.finish(failure);
                    sessions.remove(&id);
                    shared.sessions.lock().unwrap().remove(&id);
                }
                continue;
            }
            let window = state.window(partial.is_none());
            #[cfg(windows)]
            if window != state.last_window {
                if state.last_window == 0 && window > 0 {
                    state.request_ack_in(Instant::now(), Duration::ZERO);
                } else if state.small_budget()
                    || state.last_window < 16
                    || window.saturating_sub(state.last_window) >= state.ack_segments()
                {
                    state.request_ack(Instant::now());
                }
            }
            #[cfg(not(windows))]
            if window != state.last_window {
                state.request_ack(Instant::now());
            }
            if !output_with_batch(
                transport,
                peer,
                encoder,
                username,
                shared,
                &mut packet_pattern,
                state,
                partial.is_none(),
                &mut buffer,
                #[cfg(windows)]
                &mut batch_available,
            )
            .await?
            {
                state.state.finish(true);
                let metadata = close_metadata(&state.state, SessionKind::CloseRequest);
                send(
                    transport,
                    peer,
                    encoder,
                    username,
                    shared,
                    &mut packet_pattern,
                    metadata,
                    &[],
                    &mut buffer,
                )
                .await?;
                sessions.remove(&id);
                shared.sessions.lock().unwrap().remove(&id);
            }
            if packet_pattern.truncated {
                break;
            }
        }
        if packet_pattern.truncated {
            shared.activity.notify_one();
        }
        // Yield after actual TX budget exhaustion (or deferred WinRT low-entropy RX batch).
        if packet_pattern.remaining == 0
            || (low_entropy_winrt && received_since_yield >= receive_batch)
        {
            received_since_yield = 0;
            tokio::task::yield_now().await;
        }
    }
}
#[cfg(test)]
mod tests {
    use super::super::wire::Padding;
    use super::*;
    use crate::{
        dispatch::DispatchError,
        outbound::OutboundConnector,
        resources::observation::ResourceProbe,
        session::{DatagramSession, InboundKind},
    };
    use async_trait::async_trait;
    use std::sync::atomic::AtomicBool;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        task::JoinHandle,
    };
    use tokio_util::{sync::CancellationToken, task::TaskTracker};
    include!("udp_upload_shutdown_tests.rs");
    #[cfg(target_vendor = "apple")]
    include!("udp_ready_batch_client_stop_memory_tests.rs");

    #[derive(Default)]
    struct ReceiveCalls {
        polls: AtomicUsize,
        boxed: AtomicUsize,
    }

    struct Peer {
        polled_receive: bool,
        receive_calls: Arc<ReceiveCalls>,
        upload: Option<Arc<UploadFixture>>,
        drop_open: bool,
        drop_response: bool,
        response_dropped: AtomicBool,
        response_transmissions: AtomicUsize,
        large_response: bool,
        close_after_response: bool,
        close_replied: tokio::sync::Notify,
        stall: bool,
        tasks: TaskTracker,
        cancel: CancellationToken,
        opens: AtomicUsize,
        nonces: Mutex<Vec<[u8; 24]>>,
        transmit_limit: u16,
        received: Mutex<Vec<(u8, usize, usize)>>,
        #[cfg(target_vendor = "apple")]
        ready_batch_stop_gate: Option<Arc<ReadyBatchStopGate>>,
    }
    struct Memory {
        polled_receive: bool,
        receive_calls: Arc<ReceiveCalls>,
        input: mpsc::Receiver<Datagram>,
        output: mpsc::Sender<Datagram>,
        cancel: CancellationToken,
        task: Option<JoinHandle<()>>,
        budget: DatagramBudget,
        quiet_close: Option<(Arc<UploadFixture>, PacketDecoder)>,
        #[cfg(target_vendor = "apple")]
        ready_batch_stop_gate: Option<Arc<ReadyBatchStopGate>>,
    }
    impl Memory {
        fn quiet_close_input(&self) -> bool {
            self.quiet_close.as_ref().is_some_and(|(upload, _)| {
                let sends = upload.physical_close_sends.load(Ordering::Acquire);
                sends == 1 || (sends != 0 && upload.drop_all_close.load(Ordering::Acquire))
            })
        }
        fn record_quiet_input(&self) {
            if self.quiet_close_input() {
                self.quiet_close
                    .as_ref()
                    .unwrap()
                    .0
                    .input_before_close_retry
                    .fetch_add(1, Ordering::AcqRel);
            }
        }
    }
    #[async_trait]
    impl DatagramTransport for Memory {
        fn supports_shared_destinations(&self) -> bool {
            false
        }

        fn supports_poll_receive(&self) -> bool {
            self.polled_receive
        }

        fn poll_receive(
            &mut self,
            context: &mut std::task::Context<'_>,
            _: &mut Vec<u8>,
        ) -> std::task::Poll<Result<Datagram, DispatchError>> {
            self.receive_calls.polls.fetch_add(1, Ordering::Relaxed);
            if self.quiet_close_input() {
                return std::task::Poll::Pending;
            }
            let result = self
                .input
                .poll_recv(context)
                .map(|packet| packet.ok_or(DispatchError::NotAllowed));
            if matches!(&result, std::task::Poll::Ready(Ok(_))) {
                self.record_quiet_input();
            }
            result
        }

        fn payload_budget(&self, _: &Destination) -> DatagramBudget {
            self.budget
        }
        #[cfg(target_vendor = "apple")]
        fn send_batch_owned(
            &mut self,
            packets: Vec<Datagram>,
        ) -> Result<crate::dispatch::OwnedDatagramBatchSend, Vec<Datagram>> {
            let Some(gate) = &self.ready_batch_stop_gate else {
                return Err(packets);
            };
            gate.send_owned(packets)
        }
        async fn send(&mut self, packet: Datagram) -> Result<(), DispatchError> {
            let close = if let Some((upload, decoder)) = &mut self.quiet_close {
                let frame = decoder
                    .decode_frame(
                        packet.payload.clone(),
                        super::super::tcp::now().map_err(|_| DispatchError::NotAllowed)?,
                    )
                    .map_err(|_| DispatchError::NotAllowed)?;
                matches!(frame.metadata, Metadata::Session(meta)
                    if meta.kind == SessionKind::CloseRequest && upload.is_target(meta.session_id))
            } else {
                false
            };
            self.output
                .send(packet)
                .await
                .map_err(|_| DispatchError::NotAllowed)?;
            // Count only original transport Ready-OK, never an attempted poll.
            if close {
                self.quiet_close
                    .as_ref()
                    .unwrap()
                    .0
                    .physical_close_sends
                    .fetch_add(1, Ordering::AcqRel);
            }
            Ok(())
        }
        async fn receive(&mut self) -> Result<Datagram, DispatchError> {
            self.receive_calls.boxed.fetch_add(1, Ordering::Relaxed);
            if self.quiet_close_input() {
                // Original driver timer/cancel may drop this unconsumed RX future.
                std::future::pending::<()>().await;
            }
            let packet = self.input.recv().await.ok_or(DispatchError::NotAllowed)?;
            self.record_quiet_input();
            Ok(packet)
        }
        async fn close(&mut self) -> Result<(), DispatchError> {
            #[cfg(target_vendor = "apple")]
            if let Some(gate) = &self.ready_batch_stop_gate {
                gate.closes.fetch_add(1, Ordering::AcqRel);
                gate.close_with_owner
                    .fetch_or(gate.active.load(Ordering::Acquire) != 0, Ordering::AcqRel);
            }
            self.cancel.cancel();
            if let Some(task) = self.task.take() {
                let _ = task.await;
            }
            #[cfg(target_vendor = "apple")]
            if let Some(gate) = &self.ready_batch_stop_gate {
                gate.memory_joined.fetch_add(1, Ordering::AcqRel);
            }
            Ok(())
        }
    }
    impl Drop for Memory {
        fn drop(&mut self) {
            self.cancel.cancel();
            if let Some(task) = self.task.take() {
                task.abort();
            }
        }
    }
    impl Peer {
        fn new(drop_open: bool, stall: bool) -> Arc<Self> {
            Self::with_response_loss(drop_open, false, stall)
        }
        fn with_response_loss(drop_open: bool, drop_response: bool, stall: bool) -> Arc<Self> {
            Arc::new(Self {
                polled_receive: false,
                receive_calls: Arc::default(),
                upload: None,
                drop_open,
                drop_response,
                response_dropped: AtomicBool::new(false),
                response_transmissions: AtomicUsize::new(0),
                large_response: false,
                close_after_response: false,
                close_replied: tokio::sync::Notify::new(),
                stall,
                tasks: TaskTracker::new(),
                cancel: CancellationToken::new(),
                opens: AtomicUsize::new(0),
                nonces: Mutex::new(Vec::new()),
                transmit_limit: MTU,
                received: Mutex::new(Vec::new()),
                #[cfg(target_vendor = "apple")]
                ready_batch_stop_gate: None,
            })
        }
        async fn stop(&self) {
            self.cancel.cancel();
            self.tasks.close();
            self.tasks.wait().await;
        }
    }
    #[async_trait]
    impl OutboundConnector for Arc<Peer> {
        async fn connect_stream(
            &self,
            _session: StreamSession,
            _context: &EstablishContext,
        ) -> Result<crate::outbound::ConnectedStream, DispatchError> {
            Err(DispatchError::NotAllowed)
        }
        async fn open_datagram(
            &self,
            _request: DatagramRequest,
            _context: &EstablishContext,
        ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
            let (output, incoming) = mpsc::channel(64);
            let (outgoing, input) = mpsc::channel(64);
            if let Some(upload) = &self.upload {
                upload.physical_opens.fetch_add(1, Ordering::AcqRel);
                *upload.outgoing.lock().unwrap() = Some(outgoing.clone());
            }
            let quiet_close =
                if let Some(upload) = self.upload.as_ref().filter(|u| u.quiet_close_loss) {
                    let key = crypto::derive_packet_key(
                        "vole",
                        "fixture-password",
                        super::super::tcp::now().map_err(|_| DispatchError::NotAllowed)?,
                    );
                    Some((
                        upload.clone(),
                        PacketDecoder::new(&key, false).map_err(|_| DispatchError::NotAllowed)?,
                    ))
                } else {
                    None
                };
            let cancel = self.cancel.child_token();
            let server_cancel = cancel.clone();
            let peer = self.clone();
            let task=self.tasks.spawn(observation::task(async move{tokio::select!{()=server_cancel.cancelled()=>{},_=serve(&peer,incoming,outgoing)=>{}}}));
            Ok(Box::new(Memory {
                polled_receive: self.polled_receive,
                receive_calls: self.receive_calls.clone(),
                input,
                output,
                cancel,
                task: Some(task),
                budget: DatagramBudget::new(self.transmit_limit, MTU),
                quiet_close,
                #[cfg(target_vendor = "apple")]
                ready_batch_stop_gate: self.ready_batch_stop_gate.clone(),
            }))
        }
    }
    struct ServerSession {
        next: u32,
        client_next: u32,
        request: Vec<u8>,
        ready: bool,
        pending: BTreeMap<u32, Frame>,
        peer: Destination,
        outstanding: BTreeMap<u32, ServerSegment>,
        rtt: Rtt,
        ack_due: Option<Instant>,
    }
    struct ServerSegment {
        metadata: Metadata,
        payload: Bytes,
        sent: Instant,
        transmissions: u32,
    }
    impl ServerSession {
        fn acknowledge(&mut self, next_missing: u32, now: Instant) {
            while self
                .outstanding
                .first_key_value()
                .is_some_and(|(sequence, _)| *sequence < next_missing)
            {
                let (_, sent) = self.outstanding.pop_first().unwrap();
                self.rtt.update(now.saturating_duration_since(sent.sent));
            }
        }
        fn deadline(&self) -> Instant {
            self.outstanding
                .values()
                .map(|segment| segment.sent + self.rtt.retransmit_delay(segment.transmissions))
                .chain(self.ack_due)
                .min()
                .unwrap_or_else(|| Instant::now() + Duration::from_secs(10))
        }
    }
    async fn emit(
        send: &mpsc::Sender<Datagram>,
        encoder: &mut PacketEncoder,
        peer: &Destination,
        metadata: Metadata,
        payload: &[u8],
        duplicate: bool,
    ) -> io::Result<()> {
        let mut packet = Vec::new();
        encoder.encode_frame(
            metadata,
            payload,
            Padding {
                prefix: &[],
                suffix: &[],
            },
            rand::random(),
            super::super::tcp::now()?,
            &mut packet,
        )?;
        let datagram = Datagram {
            remote: peer.clone(),
            payload: packet.into(),
            sniffed_domain: None,
        };
        if duplicate {
            let mut wrong = Vec::new();
            encoder.encode_frame(
                metadata,
                b"wrong source",
                Padding {
                    prefix: &[],
                    suffix: &[],
                },
                rand::random(),
                super::super::tcp::now()?,
                &mut wrong,
            )?;
            send.send(Datagram {
                remote: Destination::Ip("192.0.2.99:2000".parse().unwrap()),
                payload: wrong.into(),
                sniffed_domain: None,
            })
            .await
            .map_err(|_| closed())?;
            send.send(datagram.clone()).await.map_err(|_| closed())?;
        }
        send.send(datagram).await.map_err(|_| closed())
    }
    async fn emit_server(
        peer: &Peer,
        send: &mpsc::Sender<Datagram>,
        encoder: &mut PacketEncoder,
        remote: &Destination,
        metadata: Metadata,
        payload: &[u8],
        duplicate: bool,
    ) -> io::Result<()> {
        if let Some(upload) = &peer.upload {
            upload.observe_server(metadata);
            if upload.withholds(metadata) {
                return Ok(());
            }
        }
        if matches!(metadata, Metadata::Session(m) if m.kind == SessionKind::OpenResponse) {
            peer.response_transmissions.fetch_add(1, Ordering::Relaxed);
        }
        if peer.drop_response && !peer.response_dropped.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        emit(send, encoder, remote, metadata, payload, duplicate).await
    }
    async fn emit_reliable(
        peer: &Peer,
        send: &mpsc::Sender<Datagram>,
        encoder: &mut PacketEncoder,
        state: &mut ServerSession,
        metadata: Metadata,
        payload: &[u8],
        duplicate: bool,
    ) -> io::Result<()> {
        state.outstanding.insert(
            sequence(metadata),
            ServerSegment {
                metadata,
                payload: Bytes::copy_from_slice(payload),
                sent: Instant::now(),
                transmissions: 1,
            },
        );
        emit_server(
            peer,
            send,
            encoder,
            &state.peer,
            metadata,
            payload,
            duplicate,
        )
        .await
    }
    async fn serve(
        peer: &Peer,
        mut receive: mpsc::Receiver<Datagram>,
        send: mpsc::Sender<Datagram>,
    ) -> io::Result<()> {
        let key = crypto::derive_packet_key("vole", "fixture-password", super::super::tcp::now()?);
        let mut decoder = PacketDecoder::new(&key, false)?;
        let mut header_cipher = crypto::PacketCipher::new(&key, false)?;
        let mut encoder = PacketEncoder::new(&key, false)?;
        let mut sessions = BTreeMap::<u32, ServerSession>::new();
        let mut dropped = false;
        loop {
            let deadline = sessions
                .values()
                .map(ServerSession::deadline)
                .min()
                .unwrap_or_else(|| Instant::now() + Duration::from_secs(10));
            let packet = tokio::select! {
                packet = receive.recv() => {
                    let Some(packet) = packet else { return Ok(()); };
                    packet
                },
                () = tokio::time::sleep_until(deadline) => {
                    let now = Instant::now();
                    for (&id, state) in &mut sessions {
                        // Reference output ordering: due retransmissions, then
                        // independent cumulative ACKs. Re-encode every retry.
                        for segment in state.outstanding.values_mut() {
                            if now < segment.sent + state.rtt.retransmit_delay(segment.transmissions) {
                                continue;
                            }
                            assert!(segment.transmissions < 20);
                            if let Metadata::Data(ref mut metadata) = segment.metadata {
                                metadata.unack_sequence = state.client_next;
                            }
                            emit_server(peer, &send, &mut encoder, &state.peer, segment.metadata, &segment.payload, false).await?;
                            segment.sent = Instant::now();
                            segment.transmissions += 1;
                        }
                        if state.ack_due.is_some_and(|due| now >= due) {
                            emit_server(peer, &send, &mut encoder, &state.peer, Metadata::Data(DataMetadata {
                                kind: DataKind::ServerAck,
                                session_id: id,
                                sequence: state.next.saturating_sub(1),
                                unack_sequence: state.client_next,
                                window: 64,
                                fragment: 0,
                            }), &[], false).await?;
                            state.ack_due = None;
                        }
                    }
                    continue;
                }
            };
            let mut nonce = [0; 24];
            nonce.copy_from_slice(&packet.payload[..24]);
            peer.nonces.lock().unwrap().push(nonce);
            let wire_len = packet.payload.len();
            let mut header = packet.payload[24..56].to_vec();
            let mut tag = [0; 16];
            tag.copy_from_slice(&packet.payload[56..72]);
            header_cipher.open(nonce, &mut header, tag)?;
            let frame = decoder.decode_frame(packet.payload, super::super::tcp::now()?)?;
            peer.received
                .lock()
                .unwrap()
                .push((header[0], wire_len, frame.payload.len()));
            let id = session_id(frame.metadata);
            if matches!(frame.metadata,Metadata::Session(m) if m.kind==SessionKind::CloseResponse) {
                peer.close_replied.notify_one();
                if let Some(upload) = &peer.upload {
                    upload.close_origin(id).await;
                }
                sessions.remove(&id);
                continue;
            }
            if matches!(frame.metadata,Metadata::Session(m) if m.kind==SessionKind::OpenRequest) {
                if let Some(upload) = &peer.upload {
                    upload.select(id, &packet.remote);
                }
                peer.opens.fetch_add(1, Ordering::Relaxed);
                if peer.stall {
                    continue;
                }
                if peer.drop_open && !dropped {
                    dropped = true;
                    continue;
                }
                if !sessions.contains_key(&id) {
                    sessions.insert(
                        id,
                        ServerSession {
                            next: 1,
                            client_next: 0,
                            request: Vec::new(),
                            ready: false,
                            pending: BTreeMap::new(),
                            peer: packet.remote.clone(),
                            outstanding: BTreeMap::new(),
                            rtt: Rtt::new(),
                            ack_due: None,
                        },
                    );
                    emit_reliable(
                        peer,
                        &send,
                        &mut encoder,
                        sessions.get_mut(&id).unwrap(),
                        Metadata::Session(SessionMetadata {
                            kind: SessionKind::OpenResponse,
                            session_id: id,
                            sequence: 0,
                            status: 0,
                        }),
                        &[],
                        false,
                    )
                    .await?;
                }
            }
            let Some(state) = sessions.get_mut(&id) else {
                continue;
            };
            if let Some(upload) = &peer.upload
                && upload.drop_or_observe(id, &frame, state.ready)
            {
                continue;
            }
            if let Metadata::Data(metadata) = frame.metadata {
                state.acknowledge(metadata.unack_sequence, Instant::now());
            }
            if let Metadata::Session(m) = frame.metadata {
                if m.kind == SessionKind::CloseRequest {
                    emit(
                        &send,
                        &mut encoder,
                        &packet.remote,
                        Metadata::Session(SessionMetadata {
                            kind: SessionKind::CloseResponse,
                            session_id: id,
                            sequence: state.next,
                            status: 0,
                        }),
                        &[],
                        false,
                    )
                    .await?;
                    if let Some(upload) = &peer.upload {
                        upload.close_origin(id).await;
                    }
                    sessions.remove(&id);
                    continue;
                }
            }
            if matches!(frame.metadata,Metadata::Data(m) if m.kind==DataKind::ClientAck) {
                continue;
            }
            let seq = sequence(frame.metadata);
            if seq >= state.client_next {
                state.pending.entry(seq).or_insert(frame);
            }
            let mut body = Vec::new();
            while let Some(frame) = state.pending.remove(&state.client_next) {
                state.client_next += 1;
                body.extend_from_slice(&frame.payload);
            }
            let due = Instant::now() + Duration::from_millis(1);
            state.ack_due = Some(state.ack_due.map_or(due, |previous| previous.min(due)));
            if body.is_empty() {
                continue;
            }
            if !state.ready {
                state.request.extend_from_slice(&body);
                if state.request.len() < 10 {
                    continue;
                }
                let command = state.request[1];
                assert!(command == 1 || command == 3);
                let mut address = &state.request[3..];
                crate::socks5::read_destination(&mut address, true).await?;
                let header = state.request.len() - address.len();
                body = state.request.split_off(header);
                state.ready = true;
                let mut reply = vec![5, 0, 0, 1, 0, 0, 0, 0, 0, 0];
                let metadata = Metadata::Data(DataMetadata {
                    kind: DataKind::ServerData,
                    session_id: id,
                    sequence: state.next,
                    unack_sequence: state.client_next,
                    window: 64,
                    fragment: 0,
                });
                state.next += 1;
                if peer.large_response {
                    reply.extend_from_slice(&[0x91; 128]);
                    if !peer.close_after_response {
                        let future = Metadata::Data(DataMetadata {
                            kind: DataKind::ServerData,
                            session_id: id,
                            sequence: state.next,
                            unack_sequence: state.client_next,
                            window: 64,
                            fragment: 0,
                        });
                        state.next += 1;
                        // A future small frame must not steal all credit from the
                        // preceding frame, which is larger than the app queue.
                        emit_reliable(peer, &send, &mut encoder, state, future, &[0x92; 4], false)
                            .await?;
                    }
                }
                emit_reliable(
                    peer,
                    &send,
                    &mut encoder,
                    state,
                    metadata,
                    &reply,
                    peer.large_response && !peer.close_after_response,
                )
                .await?;
                if peer.close_after_response {
                    emit(
                        &send,
                        &mut encoder,
                        &packet.remote,
                        Metadata::Session(SessionMetadata {
                            kind: SessionKind::CloseRequest,
                            session_id: id,
                            sequence: state.next,
                            status: 0,
                        }),
                        &[],
                        false,
                    )
                    .await?;
                    sessions.remove(&id);
                    continue;
                }
            }
            if !body.is_empty() {
                if let Some(upload) = &peer.upload
                    && upload.is_target(id)
                {
                    upload.write_origin(&body).await?;
                    continue;
                }
                let parts: Vec<_> = body.chunks(1000).collect();
                let mut frames = Vec::new();
                for part in parts {
                    let meta = Metadata::Data(DataMetadata {
                        kind: DataKind::ServerData,
                        session_id: id,
                        sequence: state.next,
                        unack_sequence: state.client_next,
                        window: 64,
                        fragment: 0,
                    });
                    state.next += 1;
                    frames.push((meta, part));
                }
                for (meta, part) in frames.into_iter().rev() {
                    emit_reliable(peer, &send, &mut encoder, state, meta, part, true).await?;
                }
            }
        }
    }
    fn config() -> MieruOutboundConfig {
        let mut c = super::super::tests::config(crate::config::MieruHandshake::NoWait);
        c.address = "127.0.0.1".into();
        c.transport = crate::config::MieruTransport::Udp;
        c
    }
    #[tokio::test]
    async fn mieru_udp_physical_poll_and_fallback_keep_reliability_and_stop() {
        const PAYLOAD: &[u8] = b"physical carrier roundtrip";
        for polled in [false, true] {
            let probe = ResourceProbe::default();
            let (result, calls, loss) = probe
                .scope(async {
                    let mut peer = Peer::with_response_loss(true, true, false);
                    Arc::get_mut(&mut peer).unwrap().polled_receive = polled;
                    let calls = peer.receive_calls.clone();
                    let mut configuration = config();
                    configuration.handshake_mode = crate::config::MieruHandshake::Standard;
                    let node = super::super::MieruOutbound::new(
                        &configuration,
                        UpstreamPath::proxy(Arc::new(peer.clone())),
                        32768,
                    )
                    .unwrap();
                    let result = tokio::time::timeout(Duration::from_secs(10), async {
                        let context = EstablishContext::with_timeout(Duration::from_secs(10));
                        let mut stream = node
                            .connect_stream(super::super::tests::session(), &context)
                            .await
                            .map_err(|_| closed())?
                            .io;
                        stream.write_all(PAYLOAD).await?;
                        let mut echoed = [0; PAYLOAD.len()];
                        stream.read_exact(&mut echoed).await?;
                        Ok::<_, io::Error>(echoed)
                    })
                    .await;
                    node.shutdown().await;
                    drop(node);
                    peer.stop().await;
                    let loss = (
                        peer.opens.load(Ordering::Acquire),
                        peer.response_dropped.load(Ordering::Acquire),
                        peer.response_transmissions.load(Ordering::Acquire),
                    );
                    (result, calls, loss)
                })
                .await;
            // Validate business progress and joined ownership before path selection.
            assert!(probe.snapshot().is_idle());
            assert_eq!(
                result
                    .expect("memory physical carrier timed out")
                    .expect("memory physical carrier failed"),
                PAYLOAD
            );
            assert!(loss.0 >= 2, "first OPEN was not retried");
            assert!(loss.1, "first response was not dropped");
            assert!(loss.2 >= 2, "first response was not retried");
            let polls = calls.polls.load(Ordering::Relaxed);
            let boxed = calls.boxed.load(Ordering::Relaxed);
            if polled {
                assert!(polls > 0, "polled physical carrier was never polled");
                assert_eq!(boxed, 0, "polled carrier used boxed async receive");
            } else {
                assert_eq!(polls, 0, "fallback unexpectedly used optional poll");
                assert!(boxed > 0, "fallback never used its async receive");
            }
        }
    }

    #[tokio::test]
    async fn mieru_udp_pattern_consumes_nonce_low_entropy_and_actual_path_budget() {
        // Independently encoded MODE32 pattern with no padding/control
        // fragmentation; fixed nonce prefix applies to every UDP attempt.
        const PATTERN: &str = "CAAaBAgAEAAiEAgDEAEYACAAKgZhYWJiY2MqBAgAEAAyBAgBEAA=";
        let probe = ResourceProbe::default();
        probe
            .scope(async {
                let mut peer = Peer::new(true, false);
                Arc::get_mut(&mut peer).unwrap().transmit_limit = 128;
                let mut configuration = config();
                configuration.traffic_pattern = Some(PATTERN.into());
                let node = super::super::MieruOutbound::new(
                    &configuration,
                    UpstreamPath::proxy(Arc::new(peer.clone())),
                    4096,
                )
                .unwrap();
                let context = EstablishContext::with_timeout(Duration::from_secs(5));
                let mut stream = node
                    .connect_stream(super::super::tests::session(), &context)
                    .await
                    .unwrap()
                    .io;
                super::super::tests::echo(&mut stream, &vec![0x69; 400]).await;
                assert!(
                    peer.opens.load(Ordering::Acquire) >= 2,
                    "OPEN loss was not retried"
                );
                {
                    let received = peer.received.lock().unwrap();
                    assert!(received.iter().all(|(_, wire_len, _)| *wire_len <= 128));
                    let data: Vec<_> = received
                        .iter()
                        .filter(|(protocol, _, _)| *protocol == 10)
                        .collect();
                    assert!(!data.is_empty(), "production DATA did not use low entropy");
                    assert!(data.iter().all(|(_, _, payload_len)| *payload_len <= 20));
                    assert!(
                        received
                            .iter()
                            .filter(|(protocol, _, _)| *protocol == 2)
                            .all(|(_, _, size)| *size == 0)
                    );
                    let nonces = peer.nonces.lock().unwrap();
                    assert!(nonces.iter().all(|nonce| nonce[..3] == [0xaa, 0xbb, 0xcc]));
                    assert!(nonces.iter().all(|nonce| {
                        nonce[20..] == crypto::make_client_nonce("vole", *nonce)[20..]
                    }));
                    assert!(nonces.windows(2).all(|pair| pair[0] != pair[1]));
                }
                drop(stream);
                node.shutdown().await;
                drop(node);
                peer.stop().await;
            })
            .await;
        assert!(probe.snapshot().is_idle());
    }
    #[tokio::test]
    async fn mieru_udp_remote_close_preserves_small_budget_partial_frame() {
        let probe = ResourceProbe::default();
        probe
            .scope(async {
                let mut peer = Peer::new(false, false);
                let fixture = Arc::get_mut(&mut peer).unwrap();
                fixture.large_response = true;
                fixture.close_after_response = true;
                let mut configuration = config();
                configuration.handshake_mode = crate::config::MieruHandshake::Standard;
                configuration.multiplexing = crate::config::MieruMultiplexing::Off;
                let node = super::super::MieruOutbound::new(
                    &configuration,
                    UpstreamPath::proxy(Arc::new(peer.clone())),
                    8,
                )
                .unwrap();
                let result: io::Result<crate::dispatch::BoxStream> = async {
                    let context = EstablishContext::with_timeout(Duration::from_secs(5));
                    let mut stream = node
                        .connect_stream(super::super::tests::session(), &context)
                        .await
                        .map_err(io::Error::other)?
                        .io;
                    // This response witnesses that remote Close was consumed
                    // before the app releases credit for the remaining DATA.
                    tokio::time::timeout(Duration::from_secs(1), peer.close_replied.notified())
                        .await
                        .map_err(|_| io::ErrorKind::TimedOut)?;
                    let mut got = [0; 128];
                    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut got))
                        .await
                        .map_err(|_| io::ErrorKind::TimedOut)??;
                    assert_eq!(got, [0x91; 128]);
                    let mut last = [0];
                    let count =
                        tokio::time::timeout(Duration::from_secs(1), stream.read(&mut last))
                            .await
                            .map_err(|_| io::ErrorKind::TimedOut)??;
                    assert_eq!(count, 0, "remote close did not finish after DATA");
                    drop(stream);
                    let context = EstablishContext::with_timeout(Duration::from_secs(5));
                    let stream = node
                        .connect_stream(super::super::tests::session(), &context)
                        .await
                        .map_err(io::Error::other)?
                        .io;
                    tokio::time::timeout(Duration::from_secs(1), peer.close_replied.notified())
                        .await
                        .map_err(|_| io::ErrorKind::TimedOut)?;
                    // Keep a remotely closed partial frame unread. Node Stop
                    // must still cancel and join without waiting for byte credit.
                    Ok(stream)
                }
                .await;
                let failure = result.as_ref().err().map(ToString::to_string);
                tokio::time::timeout(Duration::from_secs(2), node.shutdown())
                    .await
                    .unwrap();
                drop(result);
                drop(node);
                peer.stop().await;
                assert!(
                    failure.is_none(),
                    "remote Close lost DATA tail: {failure:?}"
                );
            })
            .await;
        assert!(probe.snapshot().is_idle());
    }
    #[tokio::test]
    async fn mieru_udp_small_byte_budget_delivers_large_reordered_frames_and_stops() {
        let probe = ResourceProbe::default();
        probe
            .scope(async {
                let mut peer = Peer::new(false, false);
                Arc::get_mut(&mut peer).unwrap().large_response = true;
                let mut configuration = config();
                configuration.handshake_mode = crate::config::MieruHandshake::Standard;
                configuration.multiplexing = crate::config::MieruMultiplexing::Off;
                let node = super::super::MieruOutbound::new(
                    &configuration,
                    UpstreamPath::proxy(Arc::new(peer.clone())),
                    8,
                )
                .unwrap();
                let result: io::Result<crate::dispatch::BoxStream> = async {
                    let context = EstablishContext::with_timeout(Duration::from_secs(5));
                    let mut stream = node
                        .connect_stream(super::super::tests::session(), &context)
                        .await
                        .map_err(io::Error::other)?
                        .io;
                    let mut expected = vec![0x91; 128];
                    expected.extend_from_slice(&[0x92; 4]);
                    let mut got = vec![0; expected.len()];
                    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut got))
                        .await
                        .map_err(|_| io::ErrorKind::TimedOut)??;
                    if got != expected {
                        return Err(io::Error::other(
                            "small-budget frame was reordered or duplicated",
                        ));
                    }
                    let data = b"small-budget roundtrip";
                    stream.write_all(data).await?;
                    let mut echo = vec![0; data.len()];
                    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut echo))
                        .await
                        .map_err(|_| io::ErrorKind::TimedOut)??;
                    if echo != data {
                        return Err(io::Error::other("small-budget business bytes changed"));
                    }
                    drop(stream);
                    let context = EstablishContext::with_timeout(Duration::from_secs(5));
                    // Leave the server-first frame partially unread so Stop must
                    // release both queued byte permits and the physical frame slot.
                    Ok(node
                        .connect_stream(super::super::tests::session(), &context)
                        .await
                        .map_err(io::Error::other)?
                        .io)
                }
                .await;
                let failure = result.as_ref().err().map(ToString::to_string);
                tokio::time::timeout(Duration::from_secs(2), node.shutdown())
                    .await
                    .unwrap();
                drop(result);
                drop(node);
                peer.stop().await;
                assert!(
                    failure.is_none(),
                    "capacity 8 UDP stream failed: {failure:?}"
                );
            })
            .await;
        assert!(probe.snapshot().is_idle());
    }
    #[test]
    fn mieru_udp_reorder_gap_keeps_receive_credit() {
        const CHUNK: usize = 32;
        const CAPACITY: usize = 3 * CHUNK;
        let cancellation = CancellationToken::new();
        let state = State::new(
            1,
            CAPACITY,
            &cancellation,
            Arc::new(tokio::sync::Notify::new()),
        );
        let mut reliable = Reliable::new(state.clone(), CHUNK);
        let mut partial = None;
        reliable.input(
            Frame {
                metadata: Metadata::Session(SessionMetadata {
                    kind: SessionKind::OpenResponse,
                    session_id: 1,
                    sequence: 0,
                    status: 0,
                }),
                payload: Bytes::new(),
            },
            Instant::now(),
            &mut partial,
        );
        let frame = |sequence: u32| Frame {
            metadata: Metadata::Data(DataMetadata {
                kind: DataKind::ServerData,
                session_id: 1,
                sequence,
                unack_sequence: 0,
                window: 16,
                fragment: 0,
            }),
            payload: Bytes::from(vec![sequence as u8; CHUNK]),
        };
        assert!(!reliable.small_budget());
        assert_eq!(reliable.window(true), 3);
        // A missing seq1 followed by a burst of future DATA must not consume
        // the credit seq1 needs to unblock the actual receive queue.
        for sequence in 2..=4 {
            reliable.input(frame(sequence), Instant::now(), &mut partial);
        }
        assert_eq!(state.next_receive.load(Ordering::Acquire), 1);
        assert_eq!(reliable.reorder_bytes.available_permits(), CHUNK);
        assert_eq!(reliable.window(true), 0);
        reliable.input(frame(1), Instant::now(), &mut partial);
        assert_eq!(
            state.next_receive.load(Ordering::Acquire),
            4,
            "future DATA exhausted the missing segment's receive credit"
        );
        assert_eq!(reliable.window(true), 3);
        let waker = futures_util::task::noop_waker();
        let mut context = std::task::Context::from_waker(&waker);
        for sequence in 1..=3 {
            let mut bytes = [0; CHUNK];
            let mut read = tokio::io::ReadBuf::new(&mut bytes);
            assert!(matches!(
                state.poll_read(&mut context, &mut read),
                std::task::Poll::Ready(Ok(()))
            ));
            assert_eq!(read.filled(), &[sequence; CHUNK]);
        }
        assert_eq!(state.receive_bytes.available_permits(), CAPACITY);
        // The future seq4 may be dropped to keep the missing-segment credit.
        // Its real retransmission succeeds once application reads free bytes.
        reliable.input(frame(4), Instant::now(), &mut partial);
        let mut bytes = [0; CHUNK];
        let mut read = tokio::io::ReadBuf::new(&mut bytes);
        assert!(matches!(
            state.poll_read(&mut context, &mut read),
            std::task::Poll::Ready(Ok(()))
        ));
        assert_eq!(read.filled(), &[4; CHUNK]);
        assert_eq!(state.next_receive.load(Ordering::Acquire), 5);
        assert!(reliable.reorder.is_empty());
        assert!(partial.is_none());
        assert_eq!(state.receive_bytes.available_permits(), CAPACITY);
        state.close();
    }

    #[test]
    fn mieru_udp_hidden_reorder_slack_preserves_original_credit_and_all_data() {
        const CAPACITY: usize = 32768;
        const CHUNK: usize = 1312;
        let cancellation = CancellationToken::new();
        let state = State::new(
            1,
            CAPACITY,
            &cancellation,
            Arc::new(tokio::sync::Notify::new()),
        );
        let mut reliable = Reliable::new(state.clone(), CHUNK);
        let mut partial = None;
        reliable.input(
            Frame {
                metadata: Metadata::Session(SessionMetadata {
                    kind: SessionKind::OpenResponse,
                    session_id: 1,
                    sequence: 0,
                    status: 0,
                }),
                payload: Bytes::new(),
            },
            Instant::now(),
            &mut partial,
        );
        let frame = |sequence: u32| Frame {
            metadata: Metadata::Data(DataMetadata {
                kind: DataKind::ServerData,
                session_id: 1,
                sequence,
                unack_sequence: 0,
                window: 16,
                fragment: 0,
            }),
            payload: Bytes::from(vec![sequence as u8; CHUNK]),
        };
        assert_eq!(reliable.window(true), 24);
        // 40 future frames retain 52,480 payload bytes: beyond original
        // credit, but below the bounded original + 32KiB reorder capacity.
        for sequence in 2..=41 {
            reliable.input(frame(sequence), Instant::now(), &mut partial);
        }
        assert_eq!(state.next_receive.load(Ordering::Acquire), 1);
        assert_eq!(state.unread_bytes(), 0);
        assert_eq!(state.receive_bytes.available_permits(), CAPACITY);
        assert_eq!(
            reliable.window(true),
            0,
            "hidden slack enlarged wire credit"
        );
        reliable.input(frame(1), Instant::now(), &mut partial);

        let waker = futures_util::task::noop_waker();
        let mut context = std::task::Context::from_waker(&waker);
        for sequence in 1..=41 {
            let mut bytes = [0; CHUNK];
            let mut read = tokio::io::ReadBuf::new(&mut bytes);
            assert!(
                matches!(
                    state.poll_read(&mut context, &mut read),
                    std::task::Poll::Ready(Ok(()))
                ),
                "future frame {sequence} was not retained through the hole"
            );
            assert_eq!(read.filled(), &[sequence as u8; CHUNK]);
            // This is the driver's original app-read recovery seam, not a
            // second implementation of queue transfer or window arithmetic.
            reliable.deliver_contiguous();
            assert!(
                reliable.window(true) <= 24,
                "hidden slack enlarged wire credit"
            );
        }
        assert_eq!(state.next_receive.load(Ordering::Acquire), 42);
        assert!(reliable.reorder.is_empty());
        assert!(partial.is_none());
        assert_eq!(state.unread_bytes(), 0);
        assert_eq!(state.receive_bytes.available_permits(), CAPACITY);
        assert_eq!(reliable.reorder_bytes.available_permits(), CAPACITY + 32768);
        assert_eq!(reliable.window(true), 24);
        let mut bytes = [0; 1];
        let mut read = tokio::io::ReadBuf::new(&mut bytes);
        assert!(matches!(
            state.poll_read(&mut context, &mut read),
            std::task::Poll::Pending
        ));
        state.close();
    }

    #[test]
    fn mieru_udp_associate_keeps_original_receive_budget() {
        const CAPACITY: usize = 32768;
        const CHUNK: usize = 1312;
        let cancel = CancellationToken::new();
        let state = State::new_for_business(
            1,
            CAPACITY,
            super::super::tcp::Business::UdpAssociate,
            &cancel,
            Arc::new(tokio::sync::Notify::new()),
        );
        let mut reliable = Reliable::new(state.clone(), CHUNK);
        assert_eq!(
            state.business.command(),
            crate::socks5::COMMAND_UDP_ASSOCIATE
        );
        assert_eq!(state.receive_bytes.available_permits(), CAPACITY);
        assert_eq!(reliable.reorder_bytes.available_permits(), CAPACITY);
        let mut partial = None;
        reliable.input(
            Frame {
                metadata: Metadata::Session(SessionMetadata {
                    kind: SessionKind::OpenResponse,
                    session_id: 1,
                    sequence: 0,
                    status: 0,
                }),
                payload: Bytes::new(),
            },
            Instant::now(),
            &mut partial,
        );
        let frame = |sequence: u32| Frame {
            metadata: Metadata::Data(DataMetadata {
                kind: DataKind::ServerData,
                session_id: 1,
                sequence,
                unack_sequence: 0,
                window: 16,
                fragment: 0,
            }),
            payload: Bytes::from(vec![sequence as u8; CHUNK]),
        };
        assert_eq!(reliable.window(true), 24);
        for sequence in 2..=41 {
            reliable.input(frame(sequence), Instant::now(), &mut partial);
        }
        assert_eq!(state.unread_bytes(), 0);
        assert_eq!(reliable.window(true), 0);
        reliable.input(frame(1), Instant::now(), &mut partial);
        let waker = futures_util::task::noop_waker();
        let mut cx = std::task::Context::from_waker(&waker);
        for sequence in 1..=41 {
            // Beyond the original retention budget, peer DATA is retried.
            if sequence >= 25 {
                reliable.input(frame(sequence), Instant::now(), &mut partial);
            }
            let mut bytes = [0; CHUNK];
            let mut read = tokio::io::ReadBuf::new(&mut bytes);
            assert!(matches!(
                state.poll_read(&mut cx, &mut read),
                std::task::Poll::Ready(Ok(()))
            ));
            assert_eq!(read.filled(), &[sequence as u8; CHUNK]);
            reliable.deliver_contiguous();
            assert!(reliable.window(true) <= 24);
        }
        assert_eq!(state.next_receive.load(Ordering::Acquire), 42);
        assert!(reliable.reorder.is_empty());
        assert_eq!(state.unread_bytes(), 0);
        assert_eq!(state.receive_bytes.available_permits(), CAPACITY);
        assert_eq!(reliable.reorder_bytes.available_permits(), CAPACITY);
        state.close();

        let connect = State::new_for_business(
            2,
            CAPACITY,
            super::super::tcp::Business::TcpConnect,
            &cancel,
            Arc::new(tokio::sync::Notify::new()),
        );
        let reliable = Reliable::new(connect.clone(), CHUNK);
        assert_eq!(reliable.reorder_bytes.available_permits(), 2 * CAPACITY);
        assert_eq!(connect.receive_bytes.available_permits(), CAPACITY);
        assert_eq!(reliable.window(true), 24);
        connect.close();
    }

    #[test]
    fn mieru_udp_partial_slot_keeps_byte_credit_and_control_live() {
        let cancellation = CancellationToken::new();
        let state = State::new(1, 8, &cancellation, Arc::new(tokio::sync::Notify::new()));
        let mut sessions = BTreeMap::from([(1, Reliable::new(state.clone(), 1312))]);
        let mut partial = None;
        let data = |sequence, payload: Bytes| Frame {
            metadata: Metadata::Data(DataMetadata {
                kind: DataKind::ServerData,
                session_id: 1,
                sequence,
                unack_sequence: 0,
                window: 64,
                fragment: 0,
            }),
            payload,
        };
        assert_eq!(sessions[&1].window(true), 1);
        sessions.get_mut(&1).unwrap().input(
            data(1, Bytes::from_static(b"late")),
            Instant::now(),
            &mut partial,
        );
        assert_eq!(state.receive_bytes.available_permits(), 8);
        assert!(sessions[&1].reorder.is_empty());
        let expected = b"abcdefghijklmnopqrstuvwxyz12";
        let mut allocation = vec![0; 8192];
        allocation[1024..1024 + expected.len()].copy_from_slice(expected);
        let large = Bytes::from(allocation).slice(1024..1024 + expected.len());
        let original = large.as_ptr();
        sessions
            .get_mut(&1)
            .unwrap()
            .input(data(0, large), Instant::now(), &mut partial);
        assert_ne!(partial.as_ref().unwrap().payload.as_ptr(), original);
        let _ = advance_partial(&mut partial, &mut sessions);
        assert_eq!(state.receive_bytes.available_permits(), 0);
        assert_eq!(state.next_receive.load(Ordering::Acquire), 0);
        assert_eq!(sessions[&1].window(false), 0);
        sessions.get_mut(&1).unwrap().input(
            data(0, Bytes::copy_from_slice(expected)),
            Instant::now(),
            &mut partial,
        );
        assert_eq!(partial.as_ref().unwrap().offset, 8);
        sessions.get_mut(&1).unwrap().input(
            Frame {
                metadata: Metadata::Session(SessionMetadata {
                    kind: SessionKind::OpenResponse,
                    session_id: 1,
                    sequence: 1,
                    status: 0,
                }),
                payload: Bytes::new(),
            },
            Instant::now(),
            &mut partial,
        );
        sessions.get_mut(&1).unwrap().input(
            Frame {
                metadata: Metadata::Data(DataMetadata {
                    kind: DataKind::ServerAck,
                    session_id: 1,
                    sequence: 1,
                    unack_sequence: 0,
                    window: 77,
                    fragment: 0,
                }),
                payload: Bytes::new(),
            },
            Instant::now(),
            &mut partial,
        );
        assert!(sessions[&1].established);
        assert_eq!(sessions[&1].remote_window, 77);
        let waker = futures_util::task::noop_waker();
        let mut context = std::task::Context::from_waker(&waker);
        let mut got = Vec::new();
        loop {
            let mut bytes = [0; 8];
            let mut buffer = tokio::io::ReadBuf::new(&mut bytes);
            assert!(matches!(
                state.poll_read(&mut context, &mut buffer),
                std::task::Poll::Ready(Ok(()))
            ));
            got.extend_from_slice(buffer.filled());
            assert_eq!(state.receive_bytes.available_permits(), 8);
            if partial.is_none() {
                break;
            }
            let _ = advance_partial(&mut partial, &mut sessions);
        }
        assert_eq!(got, expected);
        assert_eq!(state.next_receive.load(Ordering::Acquire), 2);
        sessions.get_mut(&1).unwrap().input(
            data(2, Bytes::copy_from_slice(expected)),
            Instant::now(),
            &mut partial,
        );
        let _ = advance_partial(&mut partial, &mut sessions);
        state.close();
        let _ = advance_partial(&mut partial, &mut sessions);
        assert!(partial.is_none());
        assert_eq!(state.receive_bytes.available_permits(), 8);
    }
    #[tokio::test]
    async fn mieru_udp_standard_recovers_first_packet_loss_in_both_directions() {
        let probe = ResourceProbe::default();
        probe
            .scope(async {
                let peer = Peer::with_response_loss(true, true, false);
                let mut configuration = config();
                configuration.handshake_mode = crate::config::MieruHandshake::Standard;
                let node = super::super::MieruOutbound::new(
                    &configuration,
                    UpstreamPath::proxy(Arc::new(peer.clone())),
                    32768,
                )
                .unwrap();
                let context = EstablishContext::with_timeout(Duration::from_secs(10));
                let result = node
                    .connect_stream(super::super::tests::session(), &context)
                    .await;
                assert!(
                    peer.opens.load(Ordering::Relaxed) >= 2,
                    "client first OPEN was not retried"
                );
                assert!(
                    peer.response_dropped.load(Ordering::Acquire),
                    "server first response was not dropped"
                );
                assert!(
                    peer.response_transmissions.load(Ordering::Relaxed) >= 2,
                    "server OPEN response was not retried"
                );
                let mut stream = result
                    .expect("STANDARD SOCKS handshake failed under one loss per direction")
                    .io;
                super::super::tests::echo(&mut stream, b"standard double-loss echo").await;
                drop(stream);
                node.shutdown().await;
                drop(node);
                peer.stop().await;
            })
            .await;
        assert!(probe.snapshot().is_idle());
    }
    #[tokio::test]
    async fn mieru_udp_lost_open_reorders_duplicate_data_and_business_packets() {
        let probe = ResourceProbe::default();
        probe
            .scope(async {
                let peer = Peer::new(true, false);
                let node = super::super::MieruOutbound::new(
                    &config(),
                    UpstreamPath::proxy(Arc::new(peer.clone())),
                    32768,
                )
                .unwrap();
                let context = EstablishContext::with_timeout(Duration::from_secs(5));
                let mut stream = node
                    .connect_stream(super::super::tests::session(), &context)
                    .await
                    .unwrap()
                    .io;
                let data: Vec<_> = (0..5000).map(|i| (i % 251) as u8).collect();
                tokio::time::timeout(Duration::from_secs(8), async {
                    stream.write_all(&data).await.unwrap();
                    let mut got = vec![0; data.len()];
                    stream.read_exact(&mut got).await.unwrap();
                    assert_eq!(got, data);
                })
                .await
                .unwrap();
                assert!(peer.opens.load(Ordering::Relaxed) >= 2);
                let nonces = peer.nonces.lock().unwrap().clone();
                assert_eq!(
                    nonces.len(),
                    nonces
                        .iter()
                        .collect::<std::collections::HashSet<_>>()
                        .len()
                );
                let request = DatagramRequest::new(DatagramSession::new(
                    InboundKind::Socks5,
                    "192.0.2.10:1000".parse().unwrap(),
                ));
                let mut packet = node.open_datagram(request, &context).await.unwrap();
                let payload = Bytes::from(vec![9; 1200]);
                let remote = Destination::Ip("198.51.100.1:53".parse().unwrap());
                packet
                    .send(Datagram {
                        remote: remote.clone(),
                        payload: payload.clone(),
                        sniffed_domain: None,
                    })
                    .await
                    .unwrap();
                let echoed = tokio::time::timeout(Duration::from_secs(3), packet.receive())
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(echoed.payload, payload);
                assert_eq!(echoed.remote, remote);
                packet.close().await.unwrap();
                drop(packet);
                drop(stream);
                node.shutdown().await;
                drop(node);
                peer.stop().await;
            })
            .await;
        assert!(probe.snapshot().is_idle());
    }
    #[tokio::test]
    async fn mieru_udp_stop_releases_unacked_bytes_and_open_deadline() {
        let probe = ResourceProbe::default();
        probe.scope(async{
            let peer=Peer::new(false,true);let node=super::super::MieruOutbound::new(&config(),UpstreamPath::proxy(Arc::new(peer.clone())),32768).unwrap();let context=EstablishContext::with_timeout(Duration::from_secs(5));let mut stream=node.connect_stream(super::super::tests::session(),&context).await.unwrap().io;let data=vec![1;32768];{let writing=stream.write_all(&data);tokio::pin!(writing);tokio::select!{result=&mut writing=>panic!("unacknowledged opening unexpectedly wrote: {result:?}"),()=tokio::time::sleep(Duration::from_millis(20))=>{}}
            tokio::time::timeout(Duration::from_secs(2),node.shutdown()).await.unwrap();assert!(writing.await.is_err());}drop(stream);drop(node);peer.stop().await;
        }).await;
        assert!(probe.snapshot().is_idle());
    }
    #[tokio::test]
    async fn mieru_udp_reorder_unread_and_unacknowledged_credit_are_independent() {
        let cancellation = CancellationToken::new();
        let state = State::new(1, 8, &cancellation, Arc::new(tokio::sync::Notify::new()));
        let mut reliable = Reliable::new(state.clone(), 2);
        let mut partial = None;
        let frame = |sequence, bytes: &'static [u8]| Frame {
            metadata: Metadata::Data(DataMetadata {
                kind: DataKind::ServerData,
                session_id: 1,
                sequence,
                unack_sequence: 0,
                window: 16,
                fragment: 0,
            }),
            payload: Bytes::from_static(bytes),
        };
        reliable.input(frame(1, b"AAAA"), Instant::now(), &mut partial);
        assert_eq!(state.receive_bytes.available_permits(), 8);
        assert_eq!(reliable.reorder_bytes.available_permits(), 4);
        reliable.input(frame(0, b"BBBB"), Instant::now(), &mut partial);
        assert!(reliable.reorder.is_empty());
        assert_eq!(state.receive_bytes.available_permits(), 0);
        assert_eq!(reliable.reorder_bytes.available_permits(), 8);
        assert_eq!(reliable.window(true), 4);
        reliable.input(frame(1, b"wrong"), Instant::now(), &mut partial);
        let mut buffer = [0; 4];
        let mut read = tokio::io::ReadBuf::new(&mut buffer);
        futures_util::future::poll_fn(|cx| state.poll_read(cx, &mut read))
            .await
            .unwrap();
        assert_eq!(buffer, *b"BBBB");
        assert_eq!(state.receive_bytes.available_permits(), 4);
        let mut read = tokio::io::ReadBuf::new(&mut buffer);
        futures_util::future::poll_fn(|cx| state.poll_read(cx, &mut read))
            .await
            .unwrap();
        assert_eq!(buffer, *b"AAAA");
        assert_eq!(state.receive_bytes.available_permits(), 8);
        let permits = Arc::new(tokio::sync::Semaphore::new(8));
        let permit = permits.clone().acquire_many_owned(8).await.unwrap();
        let (done, result) = oneshot::channel();
        reliable.enqueue(
            WriterCommand {
                state: state.clone(),
                data: Bytes::from_static(b"12345678"),
                piggyback: true,
                done,
                _bytes: permit,
            },
            2,
            true,
        );
        while let Some(mut segment) = reliable.pending.pop_front() {
            segment.sent = Some(Instant::now());
            segment.tx_count = 1;
            if let Some(lease) = &segment.lease {
                lease.sent();
            }
            reliable
                .outstanding
                .insert(sequence(segment.metadata), segment);
        }
        result.await.unwrap().unwrap();
        assert_eq!(permits.available_permits(), 0);
        reliable.acknowledge(3, 16, true, Instant::now());
        assert_eq!(permits.available_permits(), 0);
        reliable.acknowledge(3, 16, true, Instant::now());
        reliable.acknowledge(3, 16, true, Instant::now());
        assert_eq!(reliable.outstanding.get(&3).unwrap().ack_count, 3);
        reliable.acknowledge(5, 16, true, Instant::now());
        assert_eq!(permits.available_permits(), 8);
        state.close();
        drop(reliable);
        drop(state);
    }
    // These tests use the actual reliable writer/output and Close rejection paths.
    // Replaced completion receivers own no payload credit and are not cancellation.
    struct LookaheadPackets {
        decoder: PacketDecoder,
        frames: Vec<Frame>,
        latest: Option<oneshot::Receiver<io::Result<()>>>,
    }
    #[async_trait]
    impl DatagramTransport for LookaheadPackets {
        fn supports_shared_destinations(&self) -> bool {
            false
        }
        async fn send(&mut self, packet: Datagram) -> Result<(), DispatchError> {
            if let Some(latest) = self.latest.as_mut() {
                assert!(
                    matches!(latest.try_recv(), Err(oneshot::error::TryRecvError::Empty)),
                    "latest cannot complete before its final physical fragment is sent"
                );
            }
            self.frames.push(
                self.decoder
                    .decode_frame(packet.payload, super::super::tcp::now().unwrap())
                    .map_err(|_| DispatchError::NotAllowed)?,
            );
            Ok(())
        }
        async fn receive(&mut self) -> Result<Datagram, DispatchError> {
            std::future::pending().await
        }
        async fn close(&mut self) -> Result<(), DispatchError> {
            Ok(())
        }
    }
    fn lookahead_command(
        state: &Arc<State>,
        credit: &Arc<Semaphore>,
        data: &'static [u8],
    ) -> (WriterCommand, oneshot::Receiver<io::Result<()>>) {
        let (done, response) = oneshot::channel();
        (
            WriterCommand {
                state: state.clone(),
                data: Bytes::from_static(data),
                piggyback: false,
                done,
                _bytes: credit
                    .clone()
                    .try_acquire_many_owned(data.len() as u32)
                    .unwrap(),
            },
            response,
        )
    }

    #[tokio::test(start_paused = true)]
    async fn mieru_udp_admission_depth4_latest_first_send_covers_older_actual_fifo_fragments() {
        let shared = Shared::output_test_shared(CancellationToken::new());
        let state = State::new_for_business(
            7,
            32768,
            super::super::tcp::Business::UdpAssociate,
            &shared.cancel,
            shared.activity.clone(),
        );
        state.opened.store(true, Ordering::Release);
        shared.sessions.lock().unwrap().insert(7, state.clone());
        let credit = Arc::new(Semaphore::new(32768));
        let (writer, mut commands) = mpsc::channel(2);
        assert_eq!(writer.max_capacity(), 2);
        assert_eq!(OUTPUT_QUANTUM, 8);
        const DATA: [&[u8]; 4] = [&[b'A'; 1214], &[b'B'; 1214], &[b'C'; 1214], &[b'D'; 1214]];
        let mut sessions = BTreeMap::new();
        let mut latest = None;
        for data in DATA {
            let (command, completion) = lookahead_command(&state, &credit, data);
            writer.try_send(command).unwrap();
            latest = Some(completion); // Drop old witnesses, never their byte permits.
            if writer.capacity() == 0 {
                for _ in 0..2 {
                    input_command(
                        commands.try_recv().unwrap(),
                        &mut sessions,
                        656,
                        1312,
                        false,
                    );
                }
            }
        }
        assert!(commands.try_recv().is_err());
        let reliable = sessions.get_mut(&7).unwrap();
        reliable.established = true;
        let key = crypto::derive_packet_key(
            "vole",
            "fixture-password",
            super::super::tcp::now().unwrap(),
        );
        let mut encoder = PacketEncoder::new(&key, false).unwrap();
        let mut packets = LookaheadPackets {
            decoder: PacketDecoder::new(&key, false).unwrap(),
            frames: Vec::new(),
            latest,
        };
        let pattern =
            EffectivePattern::compile(None, super::super::pattern::HostProfile::capture(), "vole")
                .unwrap();
        let peer = Destination::Ip("192.0.2.1:2000".parse().unwrap());
        let mut patterned = PacketPattern {
            pattern: &pattern,
            nonce: NonceState::new(),
            wire_budget: usize::from(MTU),
            remaining: OUTPUT_QUANTUM,
            truncated: false,
        };
        assert!(
            output(
                &mut packets,
                &peer,
                &mut encoder,
                "vole",
                &shared,
                &mut patterned,
                reliable,
                true,
                &mut Vec::new()
            )
            .await
            .unwrap()
        );
        assert_eq!(packets.frames.len(), OUTPUT_QUANTUM);
        assert_eq!(patterned.remaining, 0);
        packets
            .latest
            .as_mut()
            .unwrap()
            .try_recv()
            .unwrap()
            .unwrap();
        let mut payload = Vec::new();
        for (sequence, frame) in packets.frames.iter().enumerate() {
            assert!(matches!(frame.metadata, Metadata::Data(meta)
                if meta.session_id == 7 && meta.sequence == sequence as u32 && meta.fragment == (1 - sequence % 2) as u8));
            payload.extend_from_slice(&frame.payload);
        }
        assert_eq!(payload, DATA.concat());
        assert_eq!(
            credit.available_permits(),
            32768 - 4 * 1214,
            "first-send does not release ACK-owned credit"
        );
        reliable.acknowledge(8, 16, false, Instant::now());
        assert_eq!(credit.available_permits(), 32768);
        state.close();
    }
    #[tokio::test(start_paused = true)]
    async fn mieru_udp_admission_depth4_deferred_close_rejects_latest_without_immediate_state_cancel()
     {
        let shared = Shared::output_test_shared(CancellationToken::new());
        let state = State::new_for_business(
            7,
            8,
            super::super::tcp::Business::UdpAssociate,
            &shared.cancel,
            shared.activity.clone(),
        );
        state.opened.store(true, Ordering::Release);
        shared.sessions.lock().unwrap().insert(7, state.clone());
        let credit = Arc::new(Semaphore::new(32));
        let (first, older) = lookahead_command(&state, &credit, b"AAAA");
        let (second, second_done) = lookahead_command(&state, &credit, b"BBBB");
        let (third, third_done) = lookahead_command(&state, &credit, b"CCCC");
        let (fourth, mut latest) = lookahead_command(&state, &credit, b"DDDD");
        drop((older, second_done, third_done));
        let mut sessions = BTreeMap::new();
        input_command(first, &mut sessions, 2, 4, false);
        let mut partial = None;
        state
            .deliver(Bytes::from_static(b"12345678"))
            .await
            .unwrap();
        let reliable = sessions.get_mut(&7).unwrap();
        reliable.established = true;
        reliable.input(
            Frame {
                metadata: Metadata::Data(DataMetadata {
                    kind: DataKind::ServerData,
                    session_id: 7,
                    sequence: 0,
                    unack_sequence: 0,
                    window: 16,
                    fragment: 0,
                }),
                payload: Bytes::from_static(b"tail"),
            },
            Instant::now(),
            &mut partial,
        );
        assert_eq!(
            reliable.reorder.len(),
            1,
            "application credit forces the accepted tail to remain"
        );
        let key = crypto::derive_packet_key(
            "vole",
            "fixture-password",
            super::super::tcp::now().unwrap(),
        );
        let mut encoder = PacketEncoder::new(&key, false).unwrap();
        let mut decoder = PacketDecoder::new(&key, false).unwrap();
        let mut packets = LookaheadPackets {
            decoder: PacketDecoder::new(&key, false).unwrap(),
            frames: Vec::new(),
            latest: None,
        };
        let pattern =
            EffectivePattern::compile(None, super::super::pattern::HostProfile::capture(), "vole")
                .unwrap();
        let peer = Destination::Ip("192.0.2.1:2000".parse().unwrap());
        let mut patterned = PacketPattern {
            pattern: &pattern,
            nonce: NonceState::new(),
            wire_budget: usize::from(MTU),
            remaining: OUTPUT_QUANTUM,
            truncated: false,
        };
        let mut wire = Vec::new();
        PacketEncoder::new(&key, false)
            .unwrap()
            .encode_frame(
                Metadata::Session(SessionMetadata {
                    kind: SessionKind::CloseRequest,
                    session_id: 7,
                    sequence: 1,
                    status: 0,
                }),
                &[],
                Padding {
                    prefix: &[],
                    suffix: &[],
                },
                rand::random(),
                super::super::tcp::now().unwrap(),
                &mut wire,
            )
            .unwrap();
        assert!(
            input_packet(
                Datagram {
                    remote: peer.clone(),
                    payload: Bytes::from(wire),
                    sniffed_domain: None
                },
                &mut packets,
                &peer,
                DatagramBudget::new(MTU, MTU),
                &mut encoder,
                &mut decoder,
                "vole",
                &shared,
                &mut patterned,
                &mut sessions,
                &mut partial,
                &mut Vec::new(),
                &mut CloseRetries::default(),
                super::super::tcp::now().unwrap(),
            )
            .await
            .unwrap()
        );
        assert_eq!(sessions[&7].remote_close, Some(false));
        assert_eq!(sessions[&7].reorder.len(), 1);
        assert!(
            !state.cancel.is_cancelled(),
            "Close defers State.finish until the accepted tail is delivered"
        );
        assert!(sessions[&7].pending.is_empty());
        assert!(matches!(
            latest.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        input_command(second, &mut sessions, 2, 4, false);
        input_command(third, &mut sessions, 2, 4, false);
        assert!(matches!(
            latest.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        input_command(fourth, &mut sessions, 2, 4, false);
        assert!(
            matches!(latest.try_recv().unwrap(), Err(error) if error.kind() == io::ErrorKind::BrokenPipe)
        );
        assert!(
            !state.cancel.is_cancelled(),
            "the retained latest itself propagates this rejection"
        );
        assert_eq!(credit.available_permits(), 32);
        state.close();
    }

    // Two business SIDs deliberately use the same output owner, wire codec and
    // byte credit. Eligibility must come from each State, not Shared's creator.
    struct QualifiedRtoPackets {
        inner: LookaheadPackets,
        delay: Duration,
        fail: bool,
    }
    #[async_trait]
    impl DatagramTransport for QualifiedRtoPackets {
        fn supports_shared_destinations(&self) -> bool {
            false
        }
        async fn send(&mut self, packet: Datagram) -> Result<(), DispatchError> {
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            if self.fail {
                return Err(DispatchError::ConnectionRefused);
            }
            self.inner.send(packet).await
        }
        async fn receive(&mut self) -> Result<Datagram, DispatchError> {
            std::future::pending().await
        }
        async fn close(&mut self) -> Result<(), DispatchError> {
            Ok(())
        }
    }
    struct QualifiedRtoFixture {
        shared: Arc<Shared>,
        credit: Arc<Semaphore>,
        encoder: PacketEncoder,
        ack_encoder: PacketEncoder,
        ack_decoder: PacketDecoder,
        packets: QualifiedRtoPackets,
        pattern: EffectivePattern,
        wire: Vec<u8>,
    }
    impl QualifiedRtoFixture {
        fn new() -> Self {
            let key = crypto::derive_packet_key(
                "vole",
                "fixture-password",
                super::super::tcp::now().unwrap(),
            );
            Self {
                shared: Shared::output_test_shared(CancellationToken::new()),
                credit: Arc::new(Semaphore::new(64)),
                encoder: PacketEncoder::new(&key, false).unwrap(),
                ack_encoder: PacketEncoder::new(&key, false).unwrap(),
                ack_decoder: PacketDecoder::new(&key, false).unwrap(),
                packets: QualifiedRtoPackets {
                    inner: LookaheadPackets {
                        decoder: PacketDecoder::new(&key, false).unwrap(),
                        frames: Vec::new(),
                        latest: None,
                    },
                    delay: Duration::ZERO,
                    fail: false,
                },
                pattern: EffectivePattern::compile(
                    None,
                    super::super::pattern::HostProfile::capture(),
                    "vole",
                )
                .unwrap(),
                wire: Vec::new(),
            }
        }
        fn session(
            &self,
            id: u32,
            business: super::super::tcp::Business,
            rtt: Duration,
        ) -> Reliable {
            let state = State::new_for_business(
                id,
                64,
                business,
                &self.shared.cancel,
                self.shared.activity.clone(),
            );
            state.opened.store(true, Ordering::Release);
            self.shared
                .sessions
                .lock()
                .unwrap()
                .insert(id, state.clone());
            let mut reliable = Reliable::new(state, 1312);
            reliable.established = true;
            reliable.heartbeat_interval = Duration::from_secs(30);
            reliable.heartbeat = Instant::now() + reliable.heartbeat_interval;
            reliable.rtt.update(rtt);
            reliable
        }
        fn enqueue(
            &self,
            reliable: &mut Reliable,
            data: &'static [u8],
            chunk: usize,
        ) -> oneshot::Receiver<io::Result<()>> {
            let (command, done) = lookahead_command(&reliable.state, &self.credit, data);
            reliable.enqueue(command, chunk, false);
            done
        }
        fn ack(&mut self, reliable: &mut Reliable, unack: u32, nonce: u8) {
            timeout_epoch_codec_ack(
                reliable,
                &mut self.ack_encoder,
                &mut self.ack_decoder,
                unack,
                nonce,
            );
        }
        async fn output(&mut self, reliable: &mut Reliable) -> io::Result<bool> {
            let mut pattern = PacketPattern {
                pattern: &self.pattern,
                nonce: NonceState::new(),
                wire_budget: MTU.into(),
                remaining: OUTPUT_QUANTUM,
                truncated: false,
            };
            output(
                &mut self.packets,
                &Destination::Ip("192.0.2.1:2000".parse().unwrap()),
                &mut self.encoder,
                "vole",
                &self.shared,
                &mut pattern,
                reliable,
                true,
                &mut self.wire,
            )
            .await
        }
    }

    #[tokio::test(start_paused = true)]
    async fn mieru_udp_saved_rto_qualifies_each_business_with_live_tcp_control() {
        let probe = ResourceProbe::default();
        probe
            .scope(async {
                for (initial, sample, rises) in [(100, 1000, true), (1000, 800, false)] {
                    let mut fixture = QualifiedRtoFixture::new();
                    let mut udp = fixture.session(
                        7,
                        super::super::tcp::Business::UdpAssociate,
                        Duration::from_millis(initial),
                    );
                    let mut tcp = fixture.session(
                        9,
                        super::super::tcp::Business::TcpConnect,
                        Duration::from_millis(initial),
                    );
                    let mut completions = [
                        fixture.enqueue(&mut udp, b"A", 1312),
                        fixture.enqueue(&mut udp, b"B", 1312),
                        fixture.enqueue(&mut tcp, b"A", 1312),
                        fixture.enqueue(&mut tcp, b"B", 1312),
                    ];
                    assert!(fixture.output(&mut udp).await.unwrap());
                    assert!(fixture.output(&mut tcp).await.unwrap());
                    for done in &mut completions {
                        done.try_recv().unwrap().unwrap();
                    }
                    let sent = udp.outstanding[&1].sent.unwrap();
                    assert_eq!(tcp.outstanding[&1].sent, Some(sent));
                    let frozen = udp.outstanding[&1].timeout_nanos;
                    assert!(frozen > 0);
                    assert!(
                        tcp.outstanding
                            .values()
                            .all(|segment| segment.timeout_nanos == 0)
                    );
                    tokio::time::advance(FIRST_CHECK).await;
                    assert!(fixture.output(&mut udp).await.unwrap());
                    assert!(fixture.output(&mut tcp).await.unwrap());
                    assert!(udp.first_check.is_none() && tcp.first_check.is_none());
                    assert_eq!(fixture.packets.inner.frames.len(), 4);
                    tokio::time::advance(sent + Duration::from_millis(sample) - Instant::now())
                        .await;
                    fixture.ack(&mut udp, 1, 1);
                    fixture.ack(&mut tcp, 1, 2);
                    assert_eq!(fixture.credit.available_permits(), 62);
                    assert_eq!(udp.outstanding.len(), 1);
                    assert_eq!(tcp.outstanding.len(), 1);
                    assert_eq!(udp.rtt.rto(), tcp.rtt.rto());
                    let frozen_due = sent + Duration::from_nanos(frozen);
                    let live_due = sent + tcp.rtt.retransmit_delay(1);
                    assert_eq!(live_due > frozen_due, rises);
                    assert_eq!(udp.outstanding[&1].timeout_nanos, frozen);
                    assert_eq!(udp.next_deadline(Instant::now()), frozen_due);
                    assert_eq!(tcp.next_deadline(Instant::now()), live_due);
                    let earlier = frozen_due.min(live_due).max(Instant::now());
                    assert!(earlier < frozen_due.max(live_due));
                    tokio::time::advance(earlier - Instant::now()).await;
                    assert!(fixture.output(&mut udp).await.unwrap());
                    assert!(fixture.output(&mut tcp).await.unwrap());
                    assert_eq!(udp.outstanding[&1].tx_count, if rises { 2 } else { 1 });
                    assert_eq!(tcp.outstanding[&1].tx_count, if rises { 1 } else { 2 });
                    assert_eq!(fixture.packets.inner.frames.len(), 5);
                    tokio::time::advance(frozen_due.max(live_due) - Instant::now()).await;
                    assert!(fixture.output(&mut udp).await.unwrap());
                    assert!(fixture.output(&mut tcp).await.unwrap());
                    assert_eq!(udp.outstanding[&1].tx_count, 2);
                    assert_eq!(tcp.outstanding[&1].tx_count, 2);
                    assert_eq!(fixture.packets.inner.frames.len(), 6);
                    let mut retry_ids: Vec<_> = fixture.packets.inner.frames[4..]
                        .iter()
                        .map(|frame| {
                            assert!(matches!(frame.metadata, Metadata::Data(meta)
                        if meta.kind == DataKind::ClientData && meta.sequence == 1));
                            assert_eq!(frame.payload.as_ref(), b"B");
                            session_id(frame.metadata)
                        })
                        .collect();
                    retry_ids.sort_unstable();
                    assert_eq!(retry_ids, [7, 9]);
                    fixture.ack(&mut udp, 2, 3);
                    fixture.ack(&mut tcp, 2, 4);
                    assert_eq!(fixture.credit.available_permits(), 64);
                    fixture.shared.cancel.cancel();
                    udp.state.close();
                    tcp.state.close();
                    fixture.shared.sessions.lock().unwrap().clear();
                    drop((udp, tcp));
                }
            })
            .await;
        assert!(probe.snapshot().is_idle());
    }

    #[tokio::test(start_paused = true)]
    async fn mieru_udp_saved_rto_publishes_only_success_and_keeps_fast_retry_leases() {
        let probe = ResourceProbe::default();
        probe.scope(async {
            let mut fixture = QualifiedRtoFixture::new();
            let mut failed = fixture.session(11, super::super::tcp::Business::UdpAssociate, Duration::from_secs(1));
            let mut failed_done = fixture.enqueue(&mut failed, b"X", 1);
            let heartbeat = failed.heartbeat;
            fixture.packets.fail = true;
            fixture.packets.delay = Duration::from_millis(13);
            assert!(fixture.output(&mut failed).await.is_err());
            assert!(failed.outstanding.is_empty());
            assert!(fixture.packets.inner.frames.is_empty());
            assert_eq!(failed.heartbeat, heartbeat);
            assert!(failed_done.try_recv().unwrap().is_err());
            assert_eq!(fixture.credit.available_permits(), 64);
            failed.state.close();
            fixture.shared.sessions.lock().unwrap().remove(&11);
            drop(failed);

            fixture.packets.fail = false;
            fixture.packets.delay = Duration::ZERO;
            let mut reliable = fixture.session(7, super::super::tcp::Business::UdpAssociate, Duration::from_secs(1));
            let mut done = fixture.enqueue(&mut reliable, b"AB", 1);
            assert!(fixture.output(&mut reliable).await.unwrap());
            done.try_recv().unwrap().unwrap();
            assert_eq!(fixture.packets.inner.frames.len(), 2);
            let sent = reliable.outstanding[&1].sent.unwrap();
            let first_timeout = reliable.outstanding[&1].timeout_nanos;
            tokio::time::advance(FIRST_CHECK).await;
            assert!(fixture.output(&mut reliable).await.unwrap());
            assert!(reliable.first_check.is_none());
            tokio::time::advance(sent + Duration::from_millis(800) - Instant::now()).await;
            fixture.ack(&mut reliable, 1, 1);
            let rto = reliable.rtt.rto();
            assert_eq!(fixture.credit.available_permits(), 62, "the retained tail owns the whole fragmented write");
            assert_eq!(reliable.outstanding[&1].timeout_nanos, first_timeout);
            fixture.ack(&mut reliable, 1, 2);
            fixture.ack(&mut reliable, 1, 3);
            assert_eq!(reliable.rtt.rto(), rto);
            assert_eq!(reliable.outstanding[&1].ack_count, 3);
            assert!(Instant::now() < sent + Duration::from_nanos(first_timeout));
            assert_eq!(reliable.next_deadline(Instant::now()), Instant::now());
            let old = &reliable.outstanding[&1];
            let previous = (old.sent, old.timeout_nanos, old.tx_count, old.ack_count);
            let heartbeat = reliable.heartbeat;
            fixture.packets.delay = Duration::from_millis(13);
            fixture.packets.fail = true;
            assert!(fixture.output(&mut reliable).await.is_err());
            let old = &reliable.outstanding[&1];
            assert_eq!((old.sent, old.timeout_nanos, old.tx_count, old.ack_count), previous);
            assert_eq!(reliable.heartbeat, heartbeat);
            assert_eq!(fixture.packets.inner.frames.len(), 2);
            assert_eq!(fixture.credit.available_permits(), 62);
            fixture.packets.fail = false;
            let before_send = Instant::now();
            let refreshed = reliable.rtt.retransmit_delay(2);
            assert_ne!(refreshed, Duration::from_nanos(first_timeout));
            assert!(fixture.output(&mut reliable).await.unwrap());
            let retried = &reliable.outstanding[&1];
            assert_eq!(retried.sent, Some(Instant::now()));
            assert!(retried.sent.unwrap() >= before_send + Duration::from_millis(13));
            assert_eq!(Duration::from_nanos(retried.timeout_nanos), refreshed);
            assert_eq!((retried.tx_count, retried.ack_count), (2, 0));
            assert!(reliable.timeout_epoch.is_none(), "fast-only must remain loss, not timeout");
            assert_eq!(fixture.packets.inner.frames.len(), 3);
            let frame = fixture.packets.inner.frames.last().unwrap();
            assert!(matches!(frame.metadata, Metadata::Data(meta)
                if meta.kind == DataKind::ClientData && meta.session_id == 7 && meta.sequence == 1 && meta.fragment == 0));
            assert_eq!(frame.payload.as_ref(), b"B");
            assert_eq!(fixture.credit.available_permits(), 62);
            fixture.ack(&mut reliable, 2, 4);
            assert!(reliable.outstanding.is_empty());
            assert_eq!(fixture.credit.available_permits(), 64);
            fixture.shared.cancel.cancel(); reliable.state.close();
            fixture.shared.sessions.lock().unwrap().clear();
            drop(reliable);
        }).await;
        assert!(probe.snapshot().is_idle());
    }

    fn timeout_epoch_codec_ack(
        reliable: &mut Reliable,
        encoder: &mut PacketEncoder,
        decoder: &mut PacketDecoder,
        unack: u32,
        nonce: u8,
    ) {
        let mut wire = Vec::new();
        encoder
            .encode_frame(
                Metadata::Data(DataMetadata {
                    kind: DataKind::ServerAck,
                    session_id: reliable.state.id,
                    sequence: 0,
                    unack_sequence: unack,
                    window: 4096,
                    fragment: 0,
                }),
                &[],
                Padding {
                    prefix: &[],
                    suffix: &[],
                },
                [nonce; 24],
                super::super::tcp::now().unwrap(),
                &mut wire,
            )
            .unwrap();
        let frame = decoder
            .decode_frame(Bytes::from(wire), super::super::tcp::now().unwrap())
            .unwrap();
        reliable.input(frame, Instant::now(), &mut None);
    }

    #[tokio::test(start_paused = true)]
    async fn mieru_udp_timeout_epoch_preserves_cross_slice_ack_growth_and_repeated_loss() {
        let probe = ResourceProbe::default();
        probe
            .scope(async {
                let shared = Shared::output_test_shared(CancellationToken::new());
                let state = State::new_for_business(
                    7,
                    64,
                    super::super::tcp::Business::UdpAssociate,
                    &shared.cancel,
                    shared.activity.clone(),
                );
                state.opened.store(true, Ordering::Release);
                shared.sessions.lock().unwrap().insert(7, state.clone());
                let credit = Arc::new(Semaphore::new(64));
                let mut reliable = Reliable::new(state.clone(), 1312);
                reliable.established = true;
                reliable.rtt.update(Duration::from_nanos(100_000_015));
                let delay = Duration::from_nanos(451_500_064);
                assert_eq!(reliable.rtt.retransmit_delay(1), delay);
                let (command, mut completion) =
                    lookahead_command(&state, &credit, b"ABCDEFGHIJKLMNOP");
                reliable.enqueue(command, 1, false);
                let pattern = EffectivePattern::compile(
                    None,
                    super::super::pattern::HostProfile::capture(),
                    "vole",
                )
                .unwrap();
                let mut patterned = PacketPattern {
                    pattern: &pattern,
                    nonce: NonceState::new(),
                    wire_budget: MTU.into(),
                    remaining: OUTPUT_QUANTUM,
                    truncated: false,
                };
                let key = crypto::derive_packet_key(
                    "vole",
                    "fixture-password",
                    super::super::tcp::now().unwrap(),
                );
                let mut encoder = PacketEncoder::new(&key, false).unwrap();
                let mut packets = LookaheadPackets {
                    decoder: PacketDecoder::new(&key, false).unwrap(),
                    frames: Vec::new(),
                    latest: None,
                };
                let mut ack_encoder = PacketEncoder::new(&key, false).unwrap();
                let mut ack_decoder = PacketDecoder::new(&key, false).unwrap();
                let peer = Destination::Ip("192.0.2.1:2000".parse().unwrap());
                let mut wire = Vec::new();
                for expected in [8, 16] {
                    patterned.remaining = OUTPUT_QUANTUM;
                    patterned.truncated = false;
                    assert!(
                        output(
                            &mut packets,
                            &peer,
                            &mut encoder,
                            "vole",
                            &shared,
                            &mut patterned,
                            &mut reliable,
                            true,
                            &mut wire
                        )
                        .await
                        .unwrap()
                    );
                    assert_eq!(packets.frames.len(), expected);
                }
                completion.try_recv().unwrap().unwrap();
                assert_eq!(reliable.outstanding.len(), 16);
                assert_eq!(credit.available_permits(), 48);
                let first_sent = reliable.outstanding[&0].sent.unwrap();
                let sent_delay = Duration::from_nanos(reliable.outstanding[&0].timeout_nanos);
                assert_eq!(sent_delay, delay);
                tokio::time::advance(first_sent + sent_delay - Instant::now()).await;
                patterned.remaining = OUTPUT_QUANTUM;
                patterned.truncated = false;
                assert!(
                    output(
                        &mut packets,
                        &peer,
                        &mut encoder,
                        "vole",
                        &shared,
                        &mut patterned,
                        &mut reliable,
                        true,
                        &mut wire
                    )
                    .await
                    .unwrap()
                );
                assert_eq!(packets.frames.len(), 24);
                assert_eq!(patterned.remaining, 0);
                assert!(patterned.truncated);
                assert_eq!(reliable.cubic.window(), 16);
                let epoch_send = Instant::now();
                timeout_epoch_codec_ack(&mut reliable, &mut ack_encoder, &mut ack_decoder, 8, 1);
                assert_eq!(reliable.outstanding.len(), 8);
                assert_eq!(reliable.cubic.window(), 24);
                assert_eq!(
                    credit.available_permits(),
                    48,
                    "the unacked tail still owns the whole write"
                );
                patterned.remaining = OUTPUT_QUANTUM;
                patterned.truncated = false;
                assert!(
                    output(
                        &mut packets,
                        &peer,
                        &mut encoder,
                        "vole",
                        &shared,
                        &mut patterned,
                        &mut reliable,
                        true,
                        &mut wire
                    )
                    .await
                    .unwrap()
                );
                assert_eq!(packets.frames.len(), 32);
                // Declared oracle: DD resets again to 16; the old-flight continuation
                // must retain the eight real ACK increments, not emulate CUBIC math.
                assert_eq!(reliable.cubic.window(), 24);
                assert!(
                    reliable
                        .outstanding
                        .values()
                        .all(|s| s.tx_count == 2 && s.sent == Some(epoch_send))
                );
                let retried = &reliable.outstanding[&8];
                let repeated_due =
                    retried.sent.unwrap() + Duration::from_nanos(retried.timeout_nanos);
                assert!(
                    reliable
                        .outstanding
                        .values()
                        .all(|segment| segment.timeout_nanos > 0
                            && segment.sent.unwrap() + Duration::from_nanos(segment.timeout_nanos)
                                == repeated_due)
                );
                tokio::time::advance(repeated_due - Instant::now()).await;
                patterned.remaining = OUTPUT_QUANTUM;
                patterned.truncated = false;
                assert!(
                    output(
                        &mut packets,
                        &peer,
                        &mut encoder,
                        "vole",
                        &shared,
                        &mut patterned,
                        &mut reliable,
                        true,
                        &mut wire
                    )
                    .await
                    .unwrap()
                );
                assert_eq!(packets.frames.len(), 40);
                assert_eq!(
                    reliable.cubic.window(),
                    16,
                    "a genuinely repeated timeout still resets"
                );
                assert!(
                    reliable
                        .outstanding
                        .values()
                        .all(|s| s.tx_count == 3 && s.sent == Some(repeated_due))
                );
                for (index, frame) in packets.frames.iter().enumerate() {
                    let expected_sequence = match index {
                        0..=15 => index,
                        16..=23 => index - 16,
                        24..=31 => index - 16,
                        _ => index - 24,
                    };
                    assert!(matches!(frame.metadata, Metadata::Data(meta)
                    if meta.kind == DataKind::ClientData && meta.session_id == 7
                    && meta.sequence == expected_sequence as u32
                    && meta.fragment == 15 - expected_sequence as u8));
                    assert_eq!(
                        frame.payload.as_ref(),
                        &b"ABCDEFGHIJKLMNOP"[expected_sequence..expected_sequence + 1]
                    );
                }
                timeout_epoch_codec_ack(&mut reliable, &mut ack_encoder, &mut ack_decoder, 16, 2);
                assert!(reliable.outstanding.is_empty());
                assert_eq!(credit.available_permits(), 64);
                shared.cancel.cancel();
                state.close();
                shared.sessions.lock().unwrap().clear();
                drop((reliable, state));
            })
            .await;
        assert!(probe.snapshot().is_idle());
    }

    #[tokio::test(start_paused = true)]
    async fn mieru_udp_timeout_epoch_keeps_timeout_priority_fast_loss_and_stop_ownership() {
        let probe = ResourceProbe::default();
        probe
            .scope(async {
                let shared = Shared::output_test_shared(CancellationToken::new());
                let state = State::new_for_business(
                    7,
                    64,
                    super::super::tcp::Business::UdpAssociate,
                    &shared.cancel,
                    shared.activity.clone(),
                );
                state.opened.store(true, Ordering::Release);
                shared.sessions.lock().unwrap().insert(7, state.clone());
                let credit = Arc::new(Semaphore::new(64));
                let mut reliable = Reliable::new(state.clone(), 1312);
                reliable.established = true;
                reliable.rtt.update(Duration::from_nanos(100_000_015));
                let delay = Duration::from_nanos(451_500_064);
                assert_eq!(reliable.rtt.retransmit_delay(1), delay);
                let (command, mut completion) = lookahead_command(&state, &credit, b"ABC");
                reliable.enqueue(command, 1, false);
                let pattern = EffectivePattern::compile(
                    None,
                    super::super::pattern::HostProfile::capture(),
                    "vole",
                )
                .unwrap();
                let mut patterned = PacketPattern {
                    pattern: &pattern,
                    nonce: NonceState::new(),
                    wire_budget: MTU.into(),
                    remaining: OUTPUT_QUANTUM,
                    truncated: false,
                };
                let key = crypto::derive_packet_key(
                    "vole",
                    "fixture-password",
                    super::super::tcp::now().unwrap(),
                );
                let mut encoder = PacketEncoder::new(&key, false).unwrap();
                let mut packets = LookaheadPackets {
                    decoder: PacketDecoder::new(&key, false).unwrap(),
                    frames: Vec::new(),
                    latest: None,
                };
                let mut ack_encoder = PacketEncoder::new(&key, false).unwrap();
                let mut ack_decoder = PacketDecoder::new(&key, false).unwrap();
                let peer = Destination::Ip("192.0.2.1:2000".parse().unwrap());
                let mut wire = Vec::new();
                assert!(
                    output(
                        &mut packets,
                        &peer,
                        &mut encoder,
                        "vole",
                        &shared,
                        &mut patterned,
                        &mut reliable,
                        true,
                        &mut wire
                    )
                    .await
                    .unwrap()
                );
                completion.try_recv().unwrap().unwrap();
                assert_eq!(packets.frames.len(), 3);
                let first_sent = reliable.outstanding[&0].sent.unwrap();
                let sent_delay = Duration::from_nanos(reliable.outstanding[&0].timeout_nanos);
                assert_eq!(sent_delay, delay);
                tokio::time::advance(first_sent + sent_delay - Instant::now()).await;
                // Seven earlier sends of the shared TX8 can leave this SID one slot.
                patterned.remaining = 1;
                patterned.truncated = false;
                assert!(
                    output(
                        &mut packets,
                        &peer,
                        &mut encoder,
                        "vole",
                        &shared,
                        &mut patterned,
                        &mut reliable,
                        true,
                        &mut wire
                    )
                    .await
                    .unwrap()
                );
                assert_eq!(packets.frames.len(), 4);
                assert!(patterned.truncated);
                for nonce in 1..=3 {
                    timeout_epoch_codec_ack(
                        &mut reliable,
                        &mut ack_encoder,
                        &mut ack_decoder,
                        1,
                        nonce,
                    );
                }
                assert_eq!(reliable.cubic.window(), 17);
                assert_eq!(reliable.outstanding[&1].ack_count, 3);
                patterned.remaining = OUTPUT_QUANTUM;
                patterned.truncated = false;
                assert!(
                    output(
                        &mut packets,
                        &peer,
                        &mut encoder,
                        "vole",
                        &shared,
                        &mut patterned,
                        &mut reliable,
                        true,
                        &mut wire
                    )
                    .await
                    .unwrap()
                );
                assert_eq!(packets.frames.len(), 6);
                assert_eq!(patterned.remaining, 6);
                // The old timeout on seq2 keeps priority over fast seq1 even when
                // its repeated timeout response is coalesced; do not call OnLoss.
                assert_eq!(reliable.cubic.window(), 17);
                for (frame, sequence) in packets.frames[4..].iter().zip([1, 2]) {
                    assert!(matches!(frame.metadata, Metadata::Data(meta)
                    if meta.kind == DataKind::ClientData && meta.sequence == sequence));
                    assert_eq!(reliable.outstanding[&sequence].tx_count, 2);
                }
                assert_eq!(credit.available_permits(), 61);
                timeout_epoch_codec_ack(&mut reliable, &mut ack_encoder, &mut ack_decoder, 3, 4);
                assert_eq!(reliable.cubic.window(), 19);
                assert_eq!(credit.available_permits(), 64);
                let (command, mut done) = lookahead_command(&state, &credit, b"D");
                reliable.enqueue(command, 1, false);
                patterned.remaining = OUTPUT_QUANTUM;
                patterned.truncated = false;
                assert!(
                    output(
                        &mut packets,
                        &peer,
                        &mut encoder,
                        "vole",
                        &shared,
                        &mut patterned,
                        &mut reliable,
                        true,
                        &mut wire
                    )
                    .await
                    .unwrap()
                );
                done.try_recv().unwrap().unwrap();
                for nonce in 5..=7 {
                    timeout_epoch_codec_ack(
                        &mut reliable,
                        &mut ack_encoder,
                        &mut ack_decoder,
                        3,
                        nonce,
                    );
                }
                tokio::time::advance(Duration::from_millis(1)).await;
                assert!(
                    Instant::now()
                        < reliable.outstanding[&3].sent.unwrap() + reliable.rtt.retransmit_delay(1)
                );
                patterned.remaining = OUTPUT_QUANTUM;
                patterned.truncated = false;
                assert!(
                    output(
                        &mut packets,
                        &peer,
                        &mut encoder,
                        "vole",
                        &shared,
                        &mut patterned,
                        &mut reliable,
                        true,
                        &mut wire
                    )
                    .await
                    .unwrap()
                );
                assert_eq!(packets.frames.len(), 8);
                assert_eq!(reliable.outstanding[&3].tx_count, 2);
                assert_eq!(reliable.cubic.window(), 16);
                timeout_epoch_codec_ack(&mut reliable, &mut ack_encoder, &mut ack_decoder, 4, 8);
                assert_eq!(
                    reliable.cubic.window(),
                    16,
                    "fast-only retains loss recovery; a timeout reset would ACK-grow to 17"
                );
                let (command, mut done) = lookahead_command(&state, &credit, b"E");
                reliable.enqueue(command, 1, false);
                patterned.remaining = OUTPUT_QUANTUM;
                patterned.truncated = false;
                assert!(
                    output(
                        &mut packets,
                        &peer,
                        &mut encoder,
                        "vole",
                        &shared,
                        &mut patterned,
                        &mut reliable,
                        true,
                        &mut wire
                    )
                    .await
                    .unwrap()
                );
                done.try_recv().unwrap().unwrap();
                assert_eq!(credit.available_permits(), 63);
                assert_eq!(reliable.outstanding.len(), 1);
                shared.cancel.cancel();
                state.close();
                drop(reliable);
                shared.sessions.lock().unwrap().clear();
                assert_eq!(credit.available_permits(), 64);
                drop(state);
            })
            .await;
        assert!(probe.snapshot().is_idle());
    }

    #[tokio::test(start_paused = true)]
    async fn mieru_udp_send_credit96_two_sids_keep_fragment_leases_until_their_acks() {
        let probe = ResourceProbe::default();
        probe.scope(async {
            let shared = Shared::output_test_shared(CancellationToken::new());
            let credit = Arc::new(Semaphore::new(98304));
            let (writer, mut commands) = mpsc::channel(2);
            let mut states = Vec::new();
            let mut completions = Vec::new();
            for (id, data) in [(7, &[b'A'; 32768][..]), (8, &[b'B'; 32768][..])] {
                let state = State::new_for_business(
                    id, 32768, super::super::tcp::Business::UdpAssociate,
                    &shared.cancel, shared.activity.clone(),
                );
                state.opened.store(true, Ordering::Release);
                shared.sessions.lock().unwrap().insert(id, state.clone());
                let (command, done) = lookahead_command(&state, &credit, data);
                writer.try_send(command).unwrap();
                states.push(state);
                completions.push(done);
            }
            assert_eq!(credit.available_permits(), 32768);
            assert_eq!(writer.max_capacity(), 2);
            let pattern = EffectivePattern::compile(
                None, super::super::pattern::HostProfile::capture(), "vole",
            ).unwrap();
            let chunk = pattern.plaintext_fragment_limit(MieruTransport::Udp, MTU.into()).unwrap();
            let fragments = 32768_usize.div_ceil(chunk);
            assert!(fragments > 16 && fragments <= 32);
            let mut sessions = BTreeMap::new();
            for _ in 0..2 {
                input_command(commands.try_recv().unwrap(), &mut sessions, chunk, 1312, false);
            }
            for reliable in sessions.values_mut() {
                reliable.established = true;
            }
            let key = crypto::derive_packet_key("vole", "fixture-password", super::super::tcp::now().unwrap());
            let mut encoder = PacketEncoder::new(&key, false).unwrap();
            let mut packets = LookaheadPackets {
                decoder: PacketDecoder::new(&key, false).unwrap(),
                frames: Vec::new(), latest: None,
            };
            let peer = Destination::Ip("192.0.2.1:2000".parse().unwrap());
            let mut patterned = PacketPattern {
                pattern: &pattern, nonce: NonceState::new(), wire_budget: MTU.into(),
                remaining: OUTPUT_QUANTUM, truncated: false,
            };
            let mut buffer = Vec::new();
            for _ in 0..2 {
                for id in [7, 8] {
                    patterned.remaining = OUTPUT_QUANTUM;
                    patterned.truncated = false;
                    let before = packets.frames.len();
                    assert!(output(&mut packets, &peer, &mut encoder, "vole", &shared,
                        &mut patterned, sessions.get_mut(&id).unwrap(), true, &mut buffer)
                        .await.unwrap());
                    assert!(packets.frames.len() - before <= 8);
                }
            }
            for done in &mut completions {
                assert!(matches!(done.try_recv(), Err(oneshot::error::TryRecvError::Empty)));
            }
            for reliable in sessions.values_mut() {
                assert_eq!(reliable.outstanding.len(), 16);
                reliable.acknowledge(16, 16, true, Instant::now());
                reliable.acknowledge(16, 16, true, Instant::now());
            }
            assert_eq!(credit.available_permits(), 32768,
                "partial and duplicate ACKs retain the shared whole-write leases");
            for _ in 0..2 {
                for id in [7, 8] {
                    patterned.remaining = OUTPUT_QUANTUM;
                    patterned.truncated = false;
                    let before = packets.frames.len();
                    assert!(output(&mut packets, &peer, &mut encoder, "vole", &shared,
                        &mut patterned, sessions.get_mut(&id).unwrap(), true, &mut buffer)
                        .await.unwrap());
                    assert!(packets.frames.len() - before <= 8);
                }
            }
            for done in &mut completions { done.try_recv().unwrap().unwrap(); }
            assert_eq!(credit.available_permits(), 32768, "first-send success is not an ACK");
            for (id, expected) in [(7, b'A'), (8, b'B')] {
                let mut payload = Vec::new();
                let mut next = 0;
                for frame in &packets.frames {
                    if matches!(frame.metadata, Metadata::Data(meta) if meta.session_id == id) {
                        assert!(matches!(frame.metadata, Metadata::Data(meta)
                            if meta.sequence == next && meta.fragment as usize == fragments - 1 - next as usize));
                        payload.extend_from_slice(&frame.payload);
                        next += 1;
                    }
                }
                assert_eq!(next as usize, fragments);
                assert_eq!(payload, vec![expected; 32768]);
            }
            sessions.get_mut(&7).unwrap().acknowledge(fragments as u32, 16, true, Instant::now());
            assert_eq!(credit.available_permits(), 65536,
                "ACK for one SID retires only that SID's shared-carrier lease");
            shared.cancel.cancel();
            sessions.clear(); // Terminal clearing releases the unacked sibling, not a false ACK.
            shared.sessions.lock().unwrap().clear();
            for state in &states { state.close(); }
            drop(states);
            assert_eq!(credit.available_permits(), 98304);
        }).await;
        assert!(probe.snapshot().is_idle());
    }

    #[cfg(windows)]
    #[test]
    fn mieru_udp_low_entropy_coalesces_pending_segments_and_preserves_leases() {
        let cancel = CancellationToken::new();
        let activity = Arc::new(tokio::sync::Notify::new());
        let state = State::new(7, 32 * 1024, &cancel, activity);
        let mut reliable = Reliable::new(state.clone(), 1324);
        reliable.low_entropy = true;
        let credit = Arc::new(Semaphore::new(4096));
        let chunk = 656;
        // First write opens the session (1 segment) + 1214 bytes -> 656 + 558.
        let p1 = credit.clone().try_acquire_many_owned(1214).unwrap();
        let (tx1, mut rx1) = oneshot::channel();
        reliable.enqueue(
            WriterCommand {
                state: state.clone(),
                data: Bytes::from(vec![b'A'; 1214]),
                piggyback: false,
                done: tx1,
                _bytes: p1,
            },
            chunk,
            false,
        );
        assert_eq!(reliable.pending.len(), 3); // Open + 656 + 558
        // Second 1214-byte write packs 98 bytes into the 558-byte tail -> 656 + 656 + 460.
        let p2 = credit.clone().try_acquire_many_owned(1214).unwrap();
        let (tx2, mut rx2) = oneshot::channel();
        reliable.enqueue(
            WriterCommand {
                state: state.clone(),
                data: Bytes::from(vec![b'B'; 1214]),
                piggyback: false,
                done: tx2,
                _bytes: p2,
            },
            chunk,
            false,
        );
        assert_eq!(reliable.pending.len(), 5); // Open + 656 + 656 + 656 + 460 (saved 1 segment)
        let _open = reliable.pending.pop_front().unwrap();
        let mut combined = Vec::new();
        let mut lengths = Vec::new();
        while let Some(seg) = reliable.pending.pop_front() {
            lengths.push(seg.payload.len());
            combined.extend_from_slice(&seg.payload);
            seg.mark_sent();
        }
        assert_eq!(lengths, vec![656, 656, 656, 460]);
        assert_eq!(&combined[..1214], vec![b'A'; 1214].as_slice());
        assert_eq!(&combined[1214..], vec![b'B'; 1214].as_slice());
        rx1.try_recv().unwrap().unwrap();
        rx2.try_recv().unwrap().unwrap();
        assert_eq!(credit.available_permits(), 4096);
    }
}

#[cfg(test)]
include!("udp_split_receive_tests.rs");

#[cfg(test)]
include!("udp_balanced_driver_tests.rs");

#[cfg(all(test, any(target_vendor = "apple", windows)))]
#[path = "udp_ready_batch_memory_tests.rs"]
mod ready_batch_memory_tests;
