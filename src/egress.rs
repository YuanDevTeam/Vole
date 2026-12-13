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

#[derive(Copy, Clone, Hash, PartialEq, Eq)]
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
    route: Route,
    retired: AtomicBool,
    revoked: CancellationToken,
}

#[derive(Clone, Debug)]
pub(crate) struct Lease(Arc<Path>);

impl Lease {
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

    pub(crate) fn publish(&self, routes: Vec<Route>) {
        self.reset(routes, &[]);
    }

    /// The monitor serializes capture and publication. An observed link
    /// deletion invalidates even a replacement with an identical index.
    pub(crate) fn reset(&self, mut routes: Vec<Route>, deleted: &[u32]) {
        routes.sort_unstable();
        routes.dedup();
        let mut state = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if deleted.is_empty() && state.routes == routes {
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
            if !deleted.contains(&0)
                && !deleted.contains(&old.index)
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
            if deleted.contains(&0)
                || deleted.contains(&path.route.index)
                || !routes.iter().any(|new| path.route.same_source(new))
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
        if state.misses >= state.active.len().max(256) {
            state.active.retain(|_, path| path.strong_count() != 0);
            state.misses = 0;
        }
        let path = Arc::new(Path {
            route,
            retired: AtomicBool::new(false),
            revoked: CancellationToken::new(),
        });
        state.active.insert(target, Arc::downgrade(&path));
        Ok(Lease(path))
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
}
