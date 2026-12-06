use std::{
    collections::{
        HashMap,
        hash_map::{Entry, RandomState},
    },
    hash::BuildHasher,
    net::SocketAddr,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use tokio::time::Instant;
use vole_netstack::UdpPacketView;

use crate::dns::runtime::RuntimeDns;

const MAX_TRACKED_DNS_FLIGHTS: usize = 128;
const IP_COPY_WINDOW: Duration = Duration::from_millis(100);

pub(super) struct DnsFlights {
    pending: Arc<Mutex<HashMap<u64, Request>>>,
    hasher: RandomState,
    recent: Vec<Option<RecentPacket>>,
}

struct RecentPacket {
    request: Request,
    header: Box<[u8]>,
    first_seen: Instant,
    viable: Arc<AtomicBool>,
}

struct Request {
    resolver: Weak<RuntimeDns>,
    epoch: u64,
    source: SocketAddr,
    destination: SocketAddr,
    wire: Bytes,
}

impl Request {
    fn matches(&self, datagram: UdpPacketView<'_>, resolver: &Arc<RuntimeDns>, epoch: u64) -> bool {
        self.resolver.as_ptr() == Arc::as_ptr(resolver)
            && self.epoch == epoch
            && self.source == datagram.source
            && self.destination == datagram.destination
            && self.wire.as_ref() == datagram.payload
    }

    fn new(
        datagram: UdpPacketView<'_>,
        resolver: &Arc<RuntimeDns>,
        epoch: u64,
        wire: Bytes,
    ) -> Self {
        Self {
            resolver: Arc::downgrade(resolver),
            epoch,
            source: datagram.source,
            destination: datagram.destination,
            wire,
        }
    }
}

// A new DNS transaction can reuse its ID, ports and question. Only an entire
// unfragmented IPv4 datagram carrying an identification value can qualify
// as a recently seen IP copy after the first response was written.
fn identified_header(packet: &[u8], payload_len: usize) -> Option<(u16, &[u8])> {
    let ipv4 = packet.get(..20)?;
    let header_len = usize::from(ipv4[0] & 15) * 4;
    let identification = u16::from_be_bytes([ipv4[4], ipv4[5]]);
    if ipv4[0] >> 4 != 4
        || header_len < 20
        || ipv4[9] != 17
        || identification == 0
        || u16::from_be_bytes([ipv4[6], ipv4[7]]) & 0x3fff != 0
        || usize::from(u16::from_be_bytes([ipv4[2], ipv4[3]])) != packet.len()
        || header_len + 8 + payload_len != packet.len()
    {
        return None;
    }
    Some((identification, &packet[..header_len + 8]))
}

impl DnsFlights {
    pub(super) fn new(response_capacity: usize) -> Self {
        Self {
            pending: Arc::default(),
            hasher: RandomState::new(),
            recent: std::iter::repeat_with(|| None)
                .take(response_capacity.min(MAX_TRACKED_DNS_FLIGHTS))
                .collect(),
        }
    }

    pub(super) fn admit(
        &mut self,
        datagram: UdpPacketView<'_>,
        resolver: &Arc<RuntimeDns>,
        epoch: Option<u64>,
        packet: &[u8],
    ) -> Option<(Bytes, Option<DnsFlight>)> {
        let replay = epoch
            .zip(identified_header(packet, datagram.payload.len()))
            .and_then(|(epoch, (id, header))| {
                let slot = usize::from(id).checked_rem(self.recent.len())?;
                Some((slot, header, epoch, Instant::now()))
            });
        if let Some((slot, header, epoch, now)) = replay
            && let Some(previous) = &self.recent[slot]
            && now.duration_since(previous.first_seen) <= IP_COPY_WINDOW
            && previous.header.as_ref() == header
            && previous.request.matches(datagram, resolver, epoch)
            && previous.viable.load(Ordering::Acquire)
        {
            return None;
        }
        let (wire, pending) = self.admit_pending(datagram, resolver, epoch)?;
        let replay = replay.map(|(slot, header, epoch, now)| {
            let viable = Arc::new(AtomicBool::new(true));
            self.recent[slot] = Some(RecentPacket {
                request: Request::new(datagram, resolver, epoch, wire.clone()),
                header: Box::from(header),
                first_seen: now,
                viable: viable.clone(),
            });
            viable
        });
        let tracked = pending.is_some() || replay.is_some();
        Some((wire, tracked.then_some(DnsFlight { pending, replay })))
    }

    fn admit_pending(
        &self,
        datagram: UdpPacketView<'_>,
        resolver: &Arc<RuntimeDns>,
        epoch: Option<u64>,
    ) -> Option<(Bytes, Option<PendingFlight>)> {
        if let Some(epoch) = epoch {
            let resolver_address = Arc::as_ptr(resolver);
            let fingerprint = self.hasher.hash_one((
                resolver_address,
                epoch,
                datagram.source,
                datagram.destination,
                datagram.payload,
            ));
            let mut pending = self.pending.lock().unwrap();
            let has_capacity = pending.len() < self.recent.len();
            match pending.entry(fingerprint) {
                Entry::Occupied(entry) => {
                    let existing = entry.get();
                    if existing.matches(datagram, resolver, epoch) {
                        return None;
                    }
                }
                Entry::Vacant(entry) if has_capacity => {
                    let wire = Bytes::copy_from_slice(datagram.payload);
                    entry.insert(Request::new(datagram, resolver, epoch, wire.clone()));
                    return Some((
                        wire,
                        Some(PendingFlight {
                            pending: self.pending.clone(),
                            fingerprint,
                        }),
                    ));
                }
                Entry::Vacant(_) => {}
            }
        }
        Some((Bytes::copy_from_slice(datagram.payload), None))
    }
}

pub(super) struct DnsFlight {
    pending: Option<PendingFlight>,
    replay: Option<Arc<AtomicBool>>,
}

impl DnsFlight {
    // A successful write keeps the IP copy recognizable for the rest of its
    // original window. Every other exit immediately makes a retry eligible.
    pub(super) fn delivered(mut self) {
        self.replay.take();
    }
}

impl Drop for DnsFlight {
    fn drop(&mut self) {
        if let Some(viable) = self.replay.take() {
            viable.store(false, Ordering::Release);
        }
        self.pending.take();
    }
}

struct PendingFlight {
    pending: Arc<Mutex<HashMap<u64, Request>>>,
    fingerprint: u64,
}

impl Drop for PendingFlight {
    fn drop(&mut self) {
        self.pending.lock().unwrap().remove(&self.fingerprint);
    }
}
