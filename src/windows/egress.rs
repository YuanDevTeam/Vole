//! The Provider authorizes the system transport and a set of usable local
//! endpoints. Only the Session Host sees business destinations or picks routes.
use std::{
    io,
    net::IpAddr,
    num::{NonZeroU32, NonZeroU64},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

use super::packet_channel::PhysicalBinding;
use crate::{
    egress::{EgressManager, Route},
    windows_network::Monitor,
};

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Endpoint {
    pub(super) adapter_id: String,
    pub(super) index: NonZeroU32,
    pub(super) address: IpAddr,
}

impl Endpoint {
    pub(super) fn transport(binding: &PhysicalBinding) -> io::Result<Self> {
        let address = binding.transport_address()?;
        let index = match address {
            IpAddr::V4(_) => binding.ipv4.as_ref().map(|a| a.interface_index),
            IpAddr::V6(_) => binding.ipv6.as_ref().map(|a| a.interface_index),
        };
        Ok(Self {
            adapter_id: binding.adapter_id.to_ascii_uppercase(),
            index: index
                .and_then(NonZeroU32::new)
                .ok_or(io::ErrorKind::InvalidData)?,
            address,
        })
    }

    fn matches(&self, route: &Route) -> bool {
        self.index.get() == route.index
            && self.address == route.address
            && self.adapter_id.eq_ignore_ascii_case(&route.interface)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Revision {
    // Snapshot tokens identify configuration. The same configuration can
    // start twice, so grants instead carry a fresh per-channel identity.
    pub(super) channel_id: [u8; 16],
    pub(super) sequence: NonZeroU64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Proposal {
    pub(super) revision: Revision,
    pub(super) transport: Endpoint,
    pub(super) candidates: Vec<Endpoint>,
    pub(super) wake_confirmed: bool,
    pub(super) wake_failed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Approval {
    pub(super) revision: Revision,
    pub(super) approved: Vec<Endpoint>,
}

pub(super) const WAKE_CHALLENGE: u8 = 0x56;

/// Even generations await a fresh challenge. An echo received during withdrawal
/// cannot grant access to the next generation of the same adapter.
#[derive(Default)]
pub(super) struct WakeProof {
    generation: AtomicU64,
    failed: AtomicBool,
    pub(super) probe: Notify,
    pub(super) changed: Notify,
}

impl WakeProof {
    pub(super) fn pending(&self) -> Option<u64> {
        let generation = self.generation.load(Ordering::Acquire);
        (generation & 1 == 0).then_some(generation)
    }

    fn invalidate(&self) {
        self.generation
            .update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n | 1).wrapping_add(1)
            });
    }

    pub(super) fn echoed(&self, generation: u64) {
        if self
            .generation
            .compare_exchange(
                generation,
                generation | 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            self.changed.notify_one();
        }
    }

    pub(super) fn failed(&self) {
        self.failed.store(true, Ordering::Release);
        self.changed.notify_one();
    }
}

// A network callback may supersede the pending proposal while its response is
// in the pipe. Never publish an old response, even across an A -> B -> A change.
struct Selection {
    manager: Arc<EgressManager>,
    proposal: Proposal,
    routes: Vec<Route>,
    approved: Vec<Endpoint>,
    wake: Arc<WakeProof>,
    last_proposed: u64,
    retries: u8,
    pending: Option<Revision>,
}

impl Selection {
    fn new(channel_id: [u8; 16], transport: Endpoint, manager: Arc<EgressManager>) -> Self {
        Self {
            manager,
            proposal: Proposal {
                revision: Revision {
                    channel_id,
                    sequence: NonZeroU64::MIN,
                },
                transport,
                candidates: Vec::new(),
                wake_confirmed: false,
                wake_failed: false,
            },
            approved: Vec::new(),
            routes: Vec::new(),
            wake: Arc::default(),
            last_proposed: 0,
            retries: 0,
            pending: None,
        }
    }

    fn advance(&mut self) {
        self.proposal.revision.sequence = self
            .proposal
            .revision
            .sequence
            .checked_add(1)
            .expect("exhausted Windows egress revisions");
    }

    fn withdraw(&mut self) {
        self.wake.invalidate();
        self.proposal.wake_confirmed = false;
        self.approved.clear();
    }

    fn observe(&mut self, routes: Vec<Route>, deleted: &[u32]) -> bool {
        if routes == self.routes && deleted.is_empty() {
            return false;
        }
        self.advance();
        self.routes = routes;
        // Keep the alternatives in the proposal even when the wake adapter
        // disappeared. Only approved endpoints enter the business dialer.
        let mut candidates = Vec::new();
        for route in &self.routes {
            if let Some(index) = NonZeroU32::new(route.index) {
                candidates.push(Endpoint {
                    adapter_id: route.interface.to_ascii_uppercase(),
                    index,
                    address: route.address,
                });
            }
        }
        candidates.sort_unstable();
        candidates.dedup();
        if deleted.contains(&0)
            || deleted.contains(&self.proposal.transport.index.get())
            || !candidates.contains(&self.proposal.transport)
            || self.proposal.candidates.is_empty()
        {
            self.withdraw();
        } else {
            self.approved
                .retain(|ep| !deleted.contains(&ep.index.get()) && candidates.contains(ep));
        }
        self.proposal.candidates = candidates;
        self.publish(deleted);
        true
    }

    fn publish(&self, deleted: &[u32]) {
        let routes = self
            .routes
            .iter()
            .filter(|route| self.approved.iter().any(|ep| ep.matches(route)))
            .cloned()
            .collect();
        if deleted.is_empty() {
            self.manager.publish(routes);
        } else {
            self.manager.reset(routes, deleted);
        }
    }

    fn propose(&mut self) -> Option<Proposal> {
        if !self.proposal.wake_failed && self.wake.failed.load(Ordering::Acquire) {
            self.advance();
            self.proposal.wake_failed = true;
            self.withdraw();
            self.publish(&[]);
        } else if !self.proposal.wake_confirmed
            && !self.proposal.wake_failed
            && self.approved.contains(&self.proposal.transport)
            && self.wake.pending().is_none()
        {
            self.advance();
            self.proposal.wake_confirmed = true;
        }
        if self.pending.is_some() || self.last_proposed == self.proposal.revision.sequence.get() {
            return None;
        }
        self.pending = Some(self.proposal.revision.clone());
        self.last_proposed = self.proposal.revision.sequence.get();
        Some(self.proposal.clone())
    }

    fn ready(&self) -> bool {
        self.approved.contains(&self.proposal.transport)
    }

    // Returns true if the same topology needs a bounded recheck.
    fn confirm(&mut self, approval: Approval) -> io::Result<bool> {
        let current = &self.proposal.revision;
        if self.pending.as_ref() != Some(&approval.revision) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.pending = None;
        if approval.revision.sequence < current.sequence {
            return Ok(false);
        }
        if !approval.approved.iter().all(|ep| {
            self.proposal.candidates.contains(ep)
                && !self.proposal.wake_failed
                && (self.proposal.wake_confirmed
                    || ep.adapter_id == self.proposal.transport.adapter_id)
        }) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if !approval.approved.contains(&self.proposal.transport) {
            self.withdraw();
            self.publish(&[]);
            // The Windows profile may become usable again without another
            // IP Helper notification. Never reuse the failed revision.
            if self.retries == 12 {
                return Err(io::ErrorKind::NetworkUnreachable.into());
            }
            self.retries += 1;
            self.advance();
            return Ok(true);
        }
        self.approved = approval.approved;
        if !self.proposal.wake_confirmed
            && self
                .proposal
                .candidates
                .iter()
                .any(|ep| ep.adapter_id != self.proposal.transport.adapter_id)
        {
            self.wake.probe.notify_one();
        }
        self.retries = 0;
        self.publish(&[]);
        Ok(false)
    }
}

pub(super) struct BusinessEgress {
    _monitor: Monitor,
    state: Arc<Mutex<Selection>>,
    pub(super) wake: Arc<WakeProof>,
}

impl BusinessEgress {
    pub(super) fn start(channel_id: [u8; 16], binding: &PhysicalBinding) -> io::Result<Self> {
        let transport = Endpoint::transport(binding)?;
        let selection = Selection::new(channel_id, transport, Arc::default());
        let wake = selection.wake.clone();
        let state = Arc::new(Mutex::new(selection));
        let signal = wake.clone();
        let updates = state.clone();
        let monitor = Monitor::start_with_reset(None, move |routes, deleted| {
            if updates
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .observe(routes, deleted)
            {
                signal.changed.notify_one();
            }
        })?;
        Ok(Self {
            _monitor: monitor,
            state,
            wake,
        })
    }

    pub(super) fn ready_manager(&self) -> io::Result<Arc<EgressManager>> {
        let state = self.state.lock().map_err(|_| io::ErrorKind::BrokenPipe)?;
        if !state.ready() {
            return Err(io::Error::new(
                io::ErrorKind::NetworkUnreachable,
                "Windows VPN egress changed before activation",
            ));
        }
        Ok(state.manager.clone())
    }

    pub(super) fn propose(&self) -> io::Result<Option<Proposal>> {
        Ok(self
            .state
            .lock()
            .map_err(|_| io::ErrorKind::BrokenPipe)?
            .propose())
    }

    pub(super) fn confirm(&self, approval: Approval) -> io::Result<bool> {
        self.state
            .lock()
            .map_err(|_| io::ErrorKind::BrokenPipe)?
            .confirm(approval)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(id: u8, metric: u64) -> Route {
        Route {
            interface: format!("card-{id}"),
            index: id.into(),
            address: IpAddr::from([192, 0, 2, id]),
            prefix: 0,
            gateway: None,
            metric,
        }
    }

    fn session() -> Selection {
        Selection::new(
            [1; 16],
            Endpoint {
                adapter_id: "CARD-1".to_owned(),
                index: NonZeroU32::MIN,
                address: route(1, 0).address,
            },
            Arc::new(EgressManager::default()),
        )
    }

    fn approved(selection: &mut Selection) -> Approval {
        let proposal = selection.propose().unwrap();
        Approval {
            revision: proposal.revision,
            approved: proposal
                .candidates
                .into_iter()
                .filter(|ep| {
                    proposal.wake_confirmed || ep.adapter_id == proposal.transport.adapter_id
                })
                .collect(),
        }
    }

    #[test]
    fn new_adapter_waits_for_provider_and_its_past_reply_cannot_restore_a_lost_route() {
        let mut session = session();
        let target = IpAddr::from([203, 0, 113, 9]);
        let a = route(1, 10);
        let b = route(2, 1);
        session.observe(vec![a.clone()], &[]);
        let initial = approved(&mut session);
        assert!(session.manager.select(target).is_err());
        session.confirm(initial).unwrap();
        let original = session.manager.select(target).unwrap();

        session.observe(vec![a.clone(), b.clone()], &[]);
        let initial = approved(&mut session);
        session.confirm(initial).unwrap();
        assert!(session.manager.select(target).unwrap().same(&original));
        session.wake.echoed(session.wake.pending().unwrap());
        let late = approved(&mut session);
        assert!(session.manager.select(target).unwrap().same(&original));
        session.observe(vec![a.clone()], &[]);
        session.observe(vec![a.clone(), b.clone()], &[]);
        session.confirm(late).unwrap();
        assert!(session.manager.select(target).unwrap().same(&original));
        let current = approved(&mut session);
        session.confirm(current).unwrap();
        let switched = session.manager.select(target).unwrap();
        assert_eq!(switched.route().index, b.index);
        assert!(!original.is_current());
        assert!(!original.revoked().is_cancelled());

        // A deleted-then-recreated interface can have exactly the same fields.
        session.observe(vec![a, b], &[2]);
        assert!(switched.revoked().is_cancelled());
        assert_eq!(session.manager.select(target).unwrap().route().index, 1);
        session.observe(vec![route(2, 1)], &[]);
        assert!(session.manager.select(target).is_err());
    }

    #[test]
    fn both_cards_online_follow_priority_and_a_lost_wake_revokes_both() {
        let mut session = session();
        let target = IpAddr::from([203, 0, 113, 9]);
        session.observe(vec![route(1, 5), route(2, 20)], &[]);
        let first = approved(&mut session);
        session.confirm(first).unwrap();
        let a = session.manager.select(target).unwrap();
        assert_eq!(a.route().index, 1);
        session.wake.echoed(session.wake.pending().unwrap());
        let grant = approved(&mut session);
        session.confirm(grant).unwrap();
        session.observe(vec![route(1, 30), route(2, 20)], &[]);
        let b = session.manager.select(target).unwrap();
        assert_eq!(b.route().index, 2);
        assert!(!a.revoked().is_cancelled());
        session.observe(vec![route(1, 5), route(2, 20)], &[]);
        let new_a = session.manager.select(target).unwrap();
        assert_eq!(new_a.route().index, 1);
        assert!(!b.revoked().is_cancelled());
        session.wake.failed();
        let lost = session.propose().unwrap();
        assert!(lost.wake_failed && !lost.wake_confirmed);
        assert!(!session.ready());
        assert!(session.manager.select(target).is_err());
        assert!(new_a.revoked().is_cancelled() && b.revoked().is_cancelled());
    }

    #[test]
    fn grant_cannot_bypass_the_initial_wake_proof() {
        let mut session = session();
        session.observe(vec![route(1, 10), route(2, 5)], &[]);
        let proposal = session.propose().unwrap();
        assert!(
            session
                .confirm(Approval {
                    revision: proposal.revision,
                    approved: proposal.candidates
                })
                .is_err()
        );
        assert!(!session.ready());
    }

    #[test]
    fn stale_initial_grant_cannot_publish_ready_and_a_denied_anchor_needs_a_new_wake() {
        let mut session = session();
        let routes = vec![route(1, 10)];
        session.observe(routes.clone(), &[]);
        let stale = approved(&mut session);
        session.observe(routes.clone(), &[1]);
        session.confirm(stale).unwrap();
        assert!(!session.ready());

        let initial = approved(&mut session);
        session.confirm(initial).unwrap();
        assert!(session.ready());
        let old = session.wake.pending().unwrap();
        session.wake.echoed(old);
        let proof = session.propose().unwrap();
        assert!(proof.wake_confirmed);
        assert!(
            session
                .confirm(Approval {
                    revision: proof.revision.clone(),
                    approved: Vec::new()
                })
                .unwrap()
        );
        assert!(!session.ready());

        // WinRT recovered, but IP Helper returned the identical snapshot.
        assert!(!session.observe(routes, &[]));
        let fresh = session.propose().unwrap();
        assert!(fresh.revision.sequence > proof.revision.sequence);
        assert!(!fresh.wake_confirmed);
        session
            .confirm(Approval {
                revision: fresh.revision,
                approved: fresh.candidates,
            })
            .unwrap();
        assert!(session.ready());
        session.wake.echoed(old);
        assert!(session.propose().is_none());
        session.wake.echoed(session.wake.pending().unwrap());
        assert!(session.propose().unwrap().wake_confirmed);
    }

    #[test]
    fn repeated_empty_grants_eventually_stop_instead_of_retrying_forever() {
        let mut session = session();
        session.observe(vec![route(1, 10)], &[]);
        for _ in 0..16 {
            let proposal = session.propose().unwrap();
            if let Err(error) = session.confirm(Approval {
                revision: proposal.revision,
                approved: Vec::new(),
            }) {
                assert_eq!(error.kind(), io::ErrorKind::NetworkUnreachable);
                assert!(!session.ready());
                return;
            }
        }
        panic!("rejected grants did not stop the session");
    }

    #[test]
    fn foreign_duplicate_and_unoffered_approvals_never_authorize_new_sources() {
        let mut session = session();
        session.observe(vec![route(1, 1)], &[]);
        let valid = approved(&mut session);
        let mut foreign = valid.clone();
        foreign.revision.channel_id = [2; 16];
        assert!(session.confirm(foreign).is_err());
        let mut wrong = valid.clone();
        wrong.approved[0].index = NonZeroU32::new(2).unwrap();
        assert!(session.confirm(wrong).is_err());
        assert!(session.manager.select(route(1, 1).address).is_err());
        assert!(session.confirm(valid).is_err());
    }
}
