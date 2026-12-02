use std::{
    collections::{
        HashMap,
        hash_map::{Entry, RandomState},
    },
    hash::BuildHasher,
    net::SocketAddr,
    sync::{Arc, Mutex, Weak},
};

use bytes::Bytes;
use vole_netstack::UdpPacketView;

use crate::dns::runtime::RuntimeDns;

const MAX_TRACKED_DNS_FLIGHTS: usize = 128;

pub(super) struct DnsFlights {
    pending: Arc<Mutex<HashMap<u64, Request>>>,
    hasher: RandomState,
    capacity: usize,
}

struct Request {
    resolver: Weak<RuntimeDns>,
    epoch: u64,
    source: SocketAddr,
    destination: SocketAddr,
    wire: Bytes,
}

impl DnsFlights {
    pub(super) fn new(response_capacity: usize) -> Self {
        Self {
            pending: Arc::default(),
            hasher: RandomState::new(),
            capacity: response_capacity.min(MAX_TRACKED_DNS_FLIGHTS),
        }
    }

    /// Copy a new datagram just once. A full table or a hash collision leaves
    /// the request on the usual path without adding tracking.
    pub(super) fn admit(
        &self,
        datagram: UdpPacketView<'_>,
        resolver: &Arc<RuntimeDns>,
        epoch: Option<u64>,
    ) -> Option<(Bytes, Option<DnsFlight>)> {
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
            let has_capacity = pending.len() < self.capacity;
            match pending.entry(fingerprint) {
                Entry::Occupied(entry) => {
                    let existing = entry.get();
                    if existing.resolver.as_ptr() == resolver_address
                        && existing.epoch == epoch
                        && existing.source == datagram.source
                        && existing.destination == datagram.destination
                        && existing.wire.as_ref() == datagram.payload
                    {
                        return None;
                    }
                }
                Entry::Vacant(entry) if has_capacity => {
                    let wire = Bytes::copy_from_slice(datagram.payload);
                    entry.insert(Request {
                        resolver: Arc::downgrade(resolver),
                        epoch,
                        source: datagram.source,
                        destination: datagram.destination,
                        wire: wire.clone(),
                    });
                    return Some((
                        wire,
                        Some(DnsFlight {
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

/// Held while the original query still owns potential TUN delivery.
pub(super) struct DnsFlight {
    pending: Arc<Mutex<HashMap<u64, Request>>>,
    fingerprint: u64,
}

impl Drop for DnsFlight {
    fn drop(&mut self) {
        self.pending.lock().unwrap().remove(&self.fingerprint);
    }
}
