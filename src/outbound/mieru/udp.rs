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
#[path = "udp_tests.rs"]
mod tests;
