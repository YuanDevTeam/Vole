//! Physical first-hop selection. A new stream must use the current lease.
//! A live stream can drain until its interface/address actually disappears.
use std::{
    cmp::Reverse,
    collections::HashMap,
    io,
    net::IpAddr,
    sync::{
        Arc, RwLock, Weak,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) struct Route {
    pub(crate) interface: String,
    pub(crate) index: u32,
    /// Local address, including on a default (prefix zero) route.
    pub(crate) address: IpAddr,
    pub(crate) prefix: u8,
    pub(crate) gateway: Option<IpAddr>,
    pub(crate) metric: u64,
}

impl Route {
    fn matches(&self, destination: IpAddr) -> bool {
        match (self.address, destination) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                (u32::from(a) ^ u32::from(b)).leading_zeros() >= u32::from(self.prefix)
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                (u128::from(a) ^ u128::from(b)).leading_zeros() >= u32::from(self.prefix)
            }
            _ => false,
        }
    }

    fn same_source(&self, other: &Self) -> bool {
        self.index == other.index
            && self.address == other.address
            && self.interface == other.interface
    }
}

#[derive(Debug, Copy, Clone, Hash, PartialEq, Eq)]
struct Target {
    ip: IpAddr,
    interface: Option<u32>,
}

impl Target {
    fn best(self, routes: &[Route]) -> Option<&Route> {
        routes
            .iter()
            .filter(|r| self.interface.is_none_or(|index| index == r.index) && r.matches(self.ip))
            .min_by_key(|r| {
                (
                    r.address != self.ip,
                    Reverse(r.prefix),
                    r.metric,
                    r.index,
                    r.address,
                )
            })
    }
}

#[derive(Debug)]
struct Path {
    target: Target,
    route: Route,
    retired: AtomicBool,
    revoked: CancellationToken,
}

#[derive(Clone, Debug)]
pub(crate) struct Lease(Arc<Path>);

impl PartialEq for Lease {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for Lease {}
impl std::hash::Hash for Lease {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write_usize(self.id());
    }
}

impl Lease {
    pub(crate) fn id(&self) -> usize {
        Arc::as_ptr(&self.0) as usize
    }

    pub(crate) fn permits_scope(&self, addr: std::net::SocketAddr) -> bool {
        !matches!(addr, std::net::SocketAddr::V6(v6) if v6.scope_id()!=0 && self.route().index!=v6.scope_id())
    }

    pub(crate) fn for_destination(&self, ip: IpAddr) -> bool {
        self.0.target.ip == ip
    }

    pub(crate) fn route(&self) -> &Route {
        &self.0.route
    }

    pub(crate) fn is_current(&self) -> bool {
        !self.0.retired.load(Ordering::Acquire)
    }

    pub(crate) fn check(&self) -> io::Result<()> {
        if self.is_current() {
            Ok(())
        } else {
            Err(io::ErrorKind::NetworkUnreachable.into())
        }
    }

    pub(crate) fn revoked(&self) -> &CancellationToken {
        &self.0.revoked
    }

    pub(crate) fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0) && self.is_current()
    }
}

#[derive(Default)]
struct State {
    routes: Vec<Route>,
    // Entries have no ownership of a flow. Prune weak slots on publication
    // and amortize collection on misses during long stable network periods.
    active: HashMap<Target, Weak<Path>>,
    draining: Vec<Weak<Path>>,
    misses: usize,
}

#[derive(Default)]
pub(crate) struct EgressManager {
    state: RwLock<State>,
    revision: tokio::sync::watch::Sender<u64>,
}

impl Drop for EgressManager {
    fn drop(&mut self) {
        self.reset(Vec::new(), &[0]);
    }
}

impl EgressManager {
    pub(crate) fn subscribe(&self) -> tokio::sync::watch::Receiver<u64> {
        self.revision.subscribe()
    }

    #[cfg(any(test, windows))]
    pub(crate) fn publish(&self, routes: Vec<Route>) {
        self.reset(routes, &[]);
    }

    /// The monitor serializes capture and publication. An observed link
    /// deletion invalidates even a replacement with an identical index.
    pub(crate) fn reset(&self, routes: Vec<Route>, deleted: &[u32]) {
        self.refresh(routes, deleted, &[]);
    }

    pub(crate) fn refresh(
        &self,
        mut routes: Vec<Route>,
        deleted: &[u32],
        addresses: &[(u32, IpAddr)],
    ) {
        let removed = |r: &Route| {
            deleted.contains(&0)
                || deleted.contains(&r.index)
                || addresses.contains(&(r.index, r.address))
        };
        routes.sort_unstable();
        routes.dedup();
        let mut state = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.routes == routes && !deleted.contains(&0) && !state.routes.iter().any(removed) {
            return;
        }
        let State {
            active, draining, ..
        } = &mut *state;
        let mut revoke = Vec::new();
        active.retain(|target, entry| {
            let Some(path) = entry.upgrade() else {
                return false;
            };
            let old = &path.route;
            if !removed(old)
                && target.best(&routes).is_some_and(|new| {
                    old.same_source(new) && old.gateway == new.gateway && old.prefix == new.prefix
                })
            {
                return true;
            }
            path.retired.store(true, Ordering::Release);
            draining.push(entry.clone());
            false
        });
        draining.retain(|entry| {
            let Some(path) = entry.upgrade() else {
                return false;
            };
            if removed(&path.route)
                || !routes
                    .iter()
                    .any(|new| path.route.same_source(new) && new.matches(path.target.ip))
            {
                revoke.push(path);
                return false;
            }
            true
        });
        state.routes = routes;
        drop(state);
        for path in revoke {
            path.revoked.cancel();
        }
        self.revision
            .send_modify(|value| *value = value.wrapping_add(1));
    }

    #[cfg(all(windows, any(feature = "windows-wintun", feature = "windows-uwp")))]
    pub(crate) fn default_interface(&self, index: Option<u32>) -> Option<Arc<str>> {
        let state = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state
            .routes
            .iter()
            .filter(|r| r.prefix == 0 && index.is_none_or(|i| r.index == i))
            .min_by_key(|r| (r.address.is_ipv6(), r.metric, r.index, r.address))
            .map(|r| Arc::from(r.interface.as_str()))
    }

    // A connectionless socket can serve multiple destinations on exactly
    // the same path. Never perform interface name lookups on the send path.
    pub(crate) fn permits_datagram(&self, lease: &Lease, ip: IpAddr) -> bool {
        if !lease.is_current() {
            return false;
        }
        if lease.for_destination(ip) {
            return true;
        }
        let state = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Target {
            ip,
            interface: lease.0.target.interface,
        }
        .best(&state.routes)
        .is_some_and(|route| {
            lease.route().same_source(route) && lease.route().gateway == route.gateway
        })
    }

    pub(crate) fn select(&self, ip: IpAddr) -> io::Result<Lease> {
        self.lookup(Target {
            ip,
            interface: None,
        })
    }

    pub(crate) fn select_on(&self, ip: IpAddr, index: u32) -> io::Result<Lease> {
        self.lookup(Target {
            ip,
            interface: Some(index),
        })
    }

    fn lookup(&self, target: Target) -> io::Result<Lease> {
        if let Some(path) = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .active
            .get(&target)
            .and_then(Weak::upgrade)
        {
            return Ok(Lease(path));
        }
        let mut state = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(path) = state.active.get(&target).and_then(Weak::upgrade) {
            return Ok(Lease(path));
        }
        let route = target
            .best(&state.routes)
            .ok_or(io::ErrorKind::NetworkUnreachable)?
            .clone();
        state.misses += 1;
        if state.misses >= (state.active.len() / 2).max(256) {
            state.active.retain(|_, path| path.strong_count() != 0);
            state.misses = 0;
        }
        let path = Arc::new(Path {
            target,
            route,
            retired: AtomicBool::new(false),
            revoked: CancellationToken::new(),
        });
        state.active.insert(target, Arc::downgrade(&path));
        Ok(Lease(path))
    }

    /// Revokes every active and draining lease whose source address is not in
    /// `keep_local_addrs`, while preserving the installed route table so new
    /// connections immediately dial on the current routes.
    pub(crate) fn reset_active(&self, keep_local_addrs: &[IpAddr]) {
        let mut revoke = Vec::new();
        {
            let mut state = self
                .state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let State {
                active, draining, ..
            } = &mut *state;
            active.retain(|_, entry| {
                let Some(path) = entry.upgrade() else {
                    return false;
                };
                if keep_local_addrs
                    .iter()
                    .any(|addr| addr.to_canonical() == path.route.address.to_canonical())
                {
                    return true;
                }
                path.retired.store(true, Ordering::Release);
                revoke.push(path);
                false
            });
            draining.retain(|entry| {
                let Some(path) = entry.upgrade() else {
                    return false;
                };
                if keep_local_addrs
                    .iter()
                    .any(|addr| addr.to_canonical() == path.route.address.to_canonical())
                {
                    return true;
                }
                path.retired.store(true, Ordering::Release);
                revoke.push(path);
                false
            });
        }
        for path in revoke {
            path.revoked.cancel();
        }
        self.revision
            .send_modify(|value| *value = value.wrapping_add(1));
    }
}

/// Epoch- and local-address-keyed outbound connection reset tracker.
///
/// Shares one `Arc<Path>` per active local IP address (O(1) memory regardless
/// of open socket count) so host-triggered resets immediately abort stale
/// outbound sockets, cancel in-flight dials, retire pooled carriers, and
/// notify DNS pool watchers without restarting Core.
pub(crate) struct ConnectionReset {
    state: RwLock<ResetState>,
    revision: tokio::sync::watch::Sender<u64>,
    #[cfg(test)]
    track_loopback: AtomicBool,
}

struct ResetState {
    generation: u64,
    active: HashMap<Option<IpAddr>, Weak<Path>>,
    dial_cancel: CancellationToken,
}

impl Default for ConnectionReset {
    fn default() -> Self {
        Self {
            state: RwLock::new(ResetState {
                generation: 0,
                active: HashMap::new(),
                dial_cancel: CancellationToken::new(),
            }),
            revision: tokio::sync::watch::Sender::new(0),
            #[cfg(test)]
            track_loopback: AtomicBool::new(false),
        }
    }
}

impl Drop for ConnectionReset {
    fn drop(&mut self) {
        self.reset(&[]);
    }
}

impl ConnectionReset {
    pub(crate) fn subscribe(&self) -> tokio::sync::watch::Receiver<u64> {
        self.revision.subscribe()
    }

    #[cfg(test)]
    pub(crate) fn set_track_loopback(&self, enabled: bool) {
        self.track_loopback.store(enabled, Ordering::Release);
    }

    pub(crate) fn tracks_destination(&self, ip: IpAddr) -> bool {
        let loopback = ip.to_canonical().is_loopback();
        #[cfg(test)]
        {
            !loopback || self.track_loopback.load(Ordering::Acquire)
        }
        #[cfg(not(test))]
        {
            !loopback
        }
    }

    pub(crate) fn dial_token(&self) -> CancellationToken {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .dial_cancel
            .clone()
    }

    pub(crate) fn dial_guard(&self) -> (u64, CancellationToken) {
        let state = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (state.generation, state.dial_cancel.clone())
    }

    fn canonical_local(local_ip: Option<IpAddr>) -> Option<IpAddr> {
        local_ip.map(|ip| ip.to_canonical())
    }

    pub(crate) fn lease_for(&self, local_ip: Option<IpAddr>) -> Lease {
        self.lease_inner(None, local_ip)
            .expect("unconditional lease always succeeds")
    }

    /// Atomically returns a lease only if `generation` is still the current
    /// reset generation, eliminating TOCTOU races between socket setup and reset.
    pub(crate) fn lease_if_current(
        &self,
        generation: u64,
        local_ip: Option<IpAddr>,
    ) -> Option<Lease> {
        self.lease_inner(Some(generation), local_ip)
    }

    fn lease_inner(
        &self,
        expected_generation: Option<u64>,
        local_ip: Option<IpAddr>,
    ) -> Option<Lease> {
        let local_ip = Self::canonical_local(local_ip);
        {
            let state = self
                .state
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if expected_generation.is_some_and(|generation| state.generation != generation) {
                return None;
            }
            if let Some(path) = state.active.get(&local_ip).and_then(Weak::upgrade) {
                return Some(Lease(path));
            }
        }
        let mut state = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if expected_generation.is_some_and(|generation| state.generation != generation) {
            return None;
        }
        if let Some(path) = state.active.get(&local_ip).and_then(Weak::upgrade) {
            return Some(Lease(path));
        }
        state.active.retain(|_, weak| weak.strong_count() != 0);
        let address = local_ip.unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        let path = Arc::new(Path {
            target: Target {
                ip: address,
                interface: None,
            },
            route: Route {
                interface: String::new(),
                index: 0,
                address,
                prefix: 0,
                gateway: None,
                metric: 0,
            },
            retired: AtomicBool::new(false),
            revoked: CancellationToken::new(),
        });
        state.active.insert(local_ip, Arc::downgrade(&path));
        Some(Lease(path))
    }

    /// Cancels in-flight dials, revokes tracked leases whose local IP is not in
    /// `keep_local_addrs`, and bumps the revision watch for DNS/carrier pools.
    pub(crate) fn reset(&self, keep_local_addrs: &[IpAddr]) {
        let mut revoke = Vec::new();
        let old_dial = {
            let mut state = self
                .state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.generation = state.generation.wrapping_add(1);
            let old_dial = std::mem::replace(&mut state.dial_cancel, CancellationToken::new());
            state.active.retain(|local_ip, entry| {
                let Some(path) = entry.upgrade() else {
                    return false;
                };
                if local_ip.is_some_and(|ip| {
                    keep_local_addrs
                        .iter()
                        .any(|keep| keep.to_canonical() == ip.to_canonical())
                }) {
                    return true;
                }
                path.retired.store(true, Ordering::Release);
                revoke.push(path);
                false
            });
            old_dial
        };
        old_dial.cancel();
        for path in revoke {
            path.revoked.cancel();
        }
        self.revision
            .send_modify(|value| *value = value.wrapping_add(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(index: u32, address: &str, prefix: u8, metric: u64) -> Route {
        Route {
            index,
            interface: format!("eth{index}"),
            address: address.parse().unwrap(),
            prefix,
            gateway: None,
            metric,
        }
    }

    #[test]
    fn switch_drains_live_connections_without_reviving_old_leases() {
        let manager = EgressManager::default();
        let dest = "203.0.113.9".parse().unwrap();
        let a = route(2, "192.0.2.2", 0, 30);
        let b = route(3, "192.0.2.3", 0, 10);
        manager.publish(vec![a.clone()]);
        let old = manager.select(dest).unwrap();
        let pinned = manager.select_on(dest, 2).unwrap();
        manager.publish(vec![a.clone(), b.clone()]);
        assert!(old.check().is_err());
        assert!(!old.revoked().is_cancelled());
        assert!(pinned.same(&manager.select_on(dest, 2).unwrap()));
        assert_eq!(manager.select(dest).unwrap().route().index, 3);
        manager.publish(vec![a.clone()]);
        let back = manager.select(dest).unwrap();
        assert!(!old.same(&back));
        manager.reset(vec![a], &[2]);
        assert!(back.revoked().is_cancelled() && old.revoked().is_cancelled());
        assert!(pinned.revoked().is_cancelled());
        manager.publish(vec![b]);
        assert!(manager.select_on(dest, 2).is_err());
        manager.publish(vec![]);
        assert!(manager.select(dest).is_err());
    }

    #[test]
    fn stop_revokes_both_current_and_draining_sockets() {
        let m = EgressManager::default();
        let dest = "192.0.2.1".parse().unwrap();
        let a = route(2, "10.0.0.2", 0, 10);
        m.publish(vec![a.clone()]);
        let first = m.select(dest).unwrap();
        m.publish(vec![a, route(3, "10.0.1.2", 0, 1)]);
        let current = m.select(dest).unwrap();
        assert!(first.check().is_err() && !first.revoked().is_cancelled());
        drop(m);
        assert!(current.check().is_err());
        assert!(first.revoked().is_cancelled() && current.revoked().is_cancelled());
    }

    #[test]
    fn losing_a_gateway_revokes_remote_connections_only() {
        let m = EgressManager::default();
        let local = route(1, "10.0.0.2", 24, 1);
        m.publish(vec![local.clone(), route(1, "10.0.0.2", 0, 1)]);
        let lan = m.select("10.0.0.4".parse().unwrap()).unwrap();
        let wan = m.select("198.51.100.3".parse().unwrap()).unwrap();
        m.publish(vec![local]);
        assert!(lan.is_current());
        assert!(wan.revoked().is_cancelled());
    }

    #[test]
    fn a_stable_network_does_not_retain_every_past_destination() {
        let m = EgressManager::default();
        m.publish(vec![route(1, "10.0.0.2", 0, 1)]);
        let kept = (1..=8u32)
            .map(|ip| m.select(std::net::Ipv4Addr::from(ip).into()).unwrap())
            .collect::<Vec<_>>();
        for ip in 100..8100u32 {
            drop(m.select(std::net::Ipv4Addr::from(ip).into()).unwrap());
        }
        assert!(m.state.read().unwrap().active.len() < 512);
        assert!(kept.iter().all(Lease::is_current));
    }

    #[test]
    fn notification_only_retires_affected_destinations() {
        let m = Arc::new(EgressManager::default());
        let dest = "192.0.2.44".parse().unwrap();
        let other = "198.51.100.8".parse().unwrap();
        let v6 = "2001:db8::1".parse().unwrap();
        let a = route(2, "10.0.0.2", 0, 1);
        let b = route(3, "192.0.2.1", 24, 20);
        let c = route(4, "2001:db8::3", 0, 1);
        let mut events = m.subscribe();
        m.publish(vec![a.clone(), c.clone()]);
        events.borrow_and_update();
        let first = m.select(dest).unwrap();
        let steady = m.select(other).unwrap();
        let ipv6 = m.select(v6).unwrap();
        m.publish(vec![c.clone(), a.clone()]);
        assert!(!events.has_changed().unwrap());
        let task = Arc::clone(&m);
        std::thread::spawn(move || task.publish(vec![a, b, c]))
            .join()
            .unwrap();
        assert!(!first.is_current());
        assert_eq!(m.select(dest).unwrap().route().index, 3);
        assert!(steady.same(&m.select(other).unwrap()));
        assert!(ipv6.same(&m.select(v6).unwrap()));
    }

    #[test]
    fn connection_reset_honors_keep_local_addrs_and_cancels_in_flight_dials() {
        let tracker = ConnectionReset::default();
        let mut changes = tracker.subscribe();
        changes.borrow_and_update();

        let old_ip: IpAddr = "192.0.2.10".parse().unwrap();
        let new_ip: IpAddr = "198.51.100.20".parse().unwrap();
        let dial_before = tracker.dial_token();
        let old_a = tracker.lease_for(Some(old_ip));
        let old_b = tracker.lease_for(Some(old_ip));
        let kept = tracker.lease_for(Some(new_ip));
        let unbound = tracker.lease_for(None);
        assert!(old_a.same(&old_b));

        tracker.reset(&[new_ip]);
        assert!(dial_before.is_cancelled());
        assert!(!tracker.dial_token().is_cancelled());
        assert!(!old_a.is_current() && old_a.revoked().is_cancelled());
        assert!(!unbound.is_current() && unbound.revoked().is_cancelled());
        assert!(kept.is_current() && !kept.revoked().is_cancelled());
        assert!(changes.has_changed().unwrap());
        changes.borrow_and_update();

        // A subsequent full reset revokes even previously kept leases.
        tracker.reset(&[]);
        assert!(!kept.is_current() && kept.revoked().is_cancelled());
        assert!(changes.has_changed().unwrap());

        // New leases on the same address are fresh and unrevoked.
        let fresh = tracker.lease_for(Some(new_ip));
        assert!(fresh.is_current() && !fresh.revoked().is_cancelled());
        assert!(!fresh.same(&kept));

        // Atomic generation guard rejects stale dials and canonicalizes mapped IPs.
        let (generation, token) = tracker.dial_guard();
        let mapped_new: IpAddr = "::ffff:198.51.100.20".parse().unwrap();
        let kept_mapped = tracker
            .lease_if_current(generation, Some(mapped_new))
            .unwrap();
        assert!(kept_mapped.same(&fresh));
        assert!(!tracker.tracks_destination("::ffff:127.0.0.1".parse().unwrap()));
        tracker.reset(&[mapped_new]);
        assert!(token.is_cancelled());
        assert!(kept_mapped.is_current());
        assert!(tracker.lease_if_current(generation, Some(new_ip)).is_none());
    }

    #[test]
    fn egress_manager_reset_active_preserves_routes_and_filters_kept_sources() {
        let m = EgressManager::default();
        let a = route(2, "10.0.0.2", 0, 20);
        let b = route(3, "10.0.1.2", 0, 10);
        m.publish(vec![a.clone(), b.clone()]);
        let lease_a = m.select_on("192.0.2.1".parse().unwrap(), 2).unwrap();
        let lease_b = m.select_on("192.0.2.1".parse().unwrap(), 3).unwrap();

        m.reset_active(&[b.address]);
        assert!(!lease_a.is_current() && lease_a.revoked().is_cancelled());
        assert!(lease_b.is_current() && !lease_b.revoked().is_cancelled());

        // Route table remains installed for immediate redial.
        let fresh_a = m.select_on("192.0.2.1".parse().unwrap(), 2).unwrap();
        assert!(fresh_a.is_current() && !fresh_a.same(&lease_a));
    }
}
