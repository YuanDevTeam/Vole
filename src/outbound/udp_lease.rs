//! One independent UDP port table per raw-IP tunnel engine.
use crate::{
    dispatch::DispatchError,
    resources::observation::{self, ResourceKind},
    session::{Datagram, Destination},
};
use bytes::Bytes;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex, Weak},
};
use tokio::sync::mpsc;

const FIRST_PORT: u16 = 1024;
pub(super) const RESPONSE_QUEUE: usize = if cfg!(any(windows, target_os = "linux")) {
    256
} else {
    64
};

struct Entry {
    id: u64,
    slot: Weak<Slot>,
}
struct State {
    next_port: u16,
    next_id: u64,
    entries: HashMap<u16, Entry>,
}
impl Default for State {
    fn default() -> Self {
        Self {
            next_port: 49152,
            next_id: 0,
            entries: HashMap::new(),
        }
    }
}

#[derive(Default)]
pub(super) struct Registry(Mutex<State>);

pub(super) struct Slot {
    pub(super) port: u16,
    id: u64,
    registry: Arc<Registry>,
    sender: mpsc::Sender<Datagram>,
    maximum: u16,
    _observation: observation::Guard,
}
impl Registry {
    pub(super) fn open(
        self: &Arc<Self>,
        protocol: &'static str,
        maximum: u16,
    ) -> Result<(Arc<Slot>, mpsc::Receiver<Datagram>), DispatchError> {
        let mut state = self.0.lock().unwrap();
        for _ in FIRST_PORT..=u16::MAX {
            let port = state.next_port;
            state.next_port = if port == u16::MAX {
                FIRST_PORT
            } else {
                port + 1
            };
            if state
                .entries
                .get(&port)
                .is_some_and(|entry| entry.slot.strong_count() > 0)
            {
                continue;
            }
            state.next_id = state.next_id.checked_add(1).ok_or_else(|| {
                DispatchError::Other(format!("{protocol} UDP lease identifiers exhausted"))
            })?;
            let id = state.next_id;
            let (sender, receiver) = mpsc::channel(RESPONSE_QUEUE);
            let slot = Arc::new(Slot {
                port,
                id,
                registry: self.clone(),
                sender,
                maximum,
                _observation: observation::track(ResourceKind::Association),
            });
            state.entries.insert(
                port,
                Entry {
                    id,
                    slot: Arc::downgrade(&slot),
                },
            );
            return Ok((slot, receiver));
        }
        Err(DispatchError::Other(format!(
            "{protocol} UDP source ports exhausted"
        )))
    }

    pub(super) fn deliver(&self, source: SocketAddr, destination: SocketAddr, payload: &[u8]) {
        let slot = self
            .0
            .lock()
            .unwrap()
            .entries
            .get(&destination.port())
            .and_then(|entry| entry.slot.upgrade());
        let Some(slot) = slot.filter(|slot| payload.len() <= usize::from(slot.maximum)) else {
            return;
        };
        // Reserve before copying: a slow consumer drops this UDP reply without
        // allocating another packet or blocking TCP/control ingress.
        if let Ok(permit) = slot.sender.try_reserve() {
            permit.send(Datagram {
                remote: Destination::Ip(source),
                payload: Bytes::copy_from_slice(payload),
                sniffed_domain: None,
            });
        }
    }
}
impl Drop for Slot {
    fn drop(&mut self) {
        let mut state = self.registry.0.lock().unwrap();
        if state
            .entries
            .get(&self.port)
            .is_some_and(|entry| entry.id == self.id)
        {
            state.entries.remove(&self.port);
        }
        if state.entries.capacity() > state.entries.len().saturating_mul(4).max(64) {
            state.entries.shrink_to_fit();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_lease_does_not_remove_the_next_owner_of_a_reused_port() {
        let registry = Arc::new(Registry::default());
        let (original, mut previous) = registry.open("test", 4).unwrap();
        // Simulate the last Arc releasing its strong count while Slot::drop
        // is still waiting for the registry lock.
        let retiring = Arc::into_inner(original).unwrap();
        registry.0.lock().unwrap().next_port = retiring.port;
        let (current, mut replies) = registry.open("test", 4).unwrap();
        assert_eq!(current.port, retiring.port);
        drop(retiring);

        let remote = "192.0.2.1:53".parse().unwrap();
        let local = SocketAddr::new("10.0.0.2".parse().unwrap(), current.port);
        registry.deliver(remote, local, b"new");
        assert_eq!(replies.try_recv().unwrap().payload.as_ref(), b"new");
        assert!(matches!(
            previous.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        ));
        drop(current);
        assert!(registry.0.lock().unwrap().entries.is_empty());
    }
}
