//! A pooled connection can be built through a proxy chain, a racing dial or
//! a second download leg. Record the successful physical legs in the creating
//! future. A nested pool hit contributes its own legs to the outer carrier.
use std::{future::Future, io};

#[cfg(any(
    feature = "invoke",
    all(
        feature = "tun",
        any(target_os = "linux", target_vendor = "apple", windows, test)
    )
))]
use {
    crate::egress::Lease,
    std::{cell::RefCell, sync::Arc},
};

#[cfg(any(
    feature = "invoke",
    all(
        feature = "tun",
        any(target_os = "linux", target_vendor = "apple", windows, test)
    )
))]
tokio::task_local! {
    static BUILDING: RefCell<Option<Vec<Lease>>>;
}

#[derive(Debug, Clone, Default)]
pub(crate) struct CarrierPaths {
    #[cfg(any(
        feature = "invoke",
        all(
            feature = "tun",
            any(target_os = "linux", target_vendor = "apple", windows, test)
        )
    ))]
    paths: Arc<[Lease]>,
}

impl CarrierPaths {
    #[cfg(any(
        feature = "invoke",
        all(
            feature = "tun",
            any(target_os = "linux", target_vendor = "apple", windows, test)
        )
    ))]
    pub(crate) fn record(path: &Lease) {
        let _ = BUILDING.try_with(|entries| {
            if let Some(entries) = entries.borrow_mut().as_mut()
                && !entries.contains(path)
            {
                entries.push(path.clone());
            }
        });
    }

    // DNS and other auxiliary dials have their own lifetime. Nested pools
    // still collect their own proof without donating it to the caller.
    #[cfg(any(
        feature = "invoke",
        all(
            feature = "tun",
            any(target_os = "linux", target_vendor = "apple", windows, test)
        )
    ))]
    pub(crate) fn independent<F: Future>(work: F) -> impl Future<Output = F::Output> {
        BUILDING.scope(RefCell::new(None), work)
    }

    #[cfg(not(any(
        feature = "invoke",
        all(
            feature = "tun",
            any(target_os = "linux", target_vendor = "apple", windows, test)
        )
    )))]
    pub(crate) fn independent<F: Future>(work: F) -> impl Future<Output = F::Output> {
        work
    }

    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub(crate) fn bound_to(&self, (peer, index): (std::net::SocketAddr, u32)) -> bool {
        self.paths.iter().any(|path| {
            path.for_destination(peer.ip()) && path.route().index == index && path.is_current()
        })
    }

    #[cfg(any(
        feature = "invoke",
        all(
            feature = "tun",
            any(target_os = "linux", target_vendor = "apple", windows, test)
        )
    ))]
    pub(crate) fn capture<F, T, E>(creation: F) -> impl Future<Output = Result<(T, Self), E>>
    where
        F: Future<Output = Result<T, E>>,
    {
        BUILDING.scope(RefCell::new(Some(Vec::new())), async move {
            let result = creation.await?;
            let paths =
                BUILDING.with(|entries| entries.borrow_mut().take().unwrap_or_default().into());
            Ok((result, Self { paths }))
        })
    }

    #[cfg(not(any(
        feature = "invoke",
        all(
            feature = "tun",
            any(target_os = "linux", target_vendor = "apple", windows, test)
        )
    )))]
    pub(crate) async fn capture<F, T, E>(creation: F) -> Result<(T, Self), E>
    where
        F: Future<Output = Result<T, E>>,
    {
        Ok((creation.await?, Self::default()))
    }

    #[cfg(any(
        feature = "outbound-tuic",
        feature = "outbound-hysteria2",
        feature = "outbound-mieru",
        feature = "outbound-masque",
        feature = "outbound-wireguard"
    ))]
    pub(crate) async fn revoked(&self) {
        #[cfg(any(
            feature = "invoke",
            all(
                feature = "tun",
                any(target_os = "linux", target_vendor = "apple", windows, test)
            )
        ))]
        if !self.paths.is_empty() {
            let waits = self
                .paths
                .iter()
                .map(|path| Box::pin(path.revoked().cancelled()));
            futures_util::future::select_all(waits).await;
            return;
        }
        std::future::pending::<()>().await;
    }

    pub(crate) fn current(&self) -> bool {
        #[cfg(any(
            feature = "invoke",
            all(
                feature = "tun",
                any(target_os = "linux", target_vendor = "apple", windows, test)
            )
        ))]
        return self.paths.iter().all(Lease::is_current);
        #[cfg(not(any(
            feature = "invoke",
            all(
                feature = "tun",
                any(target_os = "linux", target_vendor = "apple", windows, test)
            )
        )))]
        true
    }

    pub(crate) fn admit(&self) -> io::Result<()> {
        if !self.current() {
            return Err(io::ErrorKind::NetworkUnreachable.into());
        }
        #[cfg(any(
            feature = "invoke",
            all(
                feature = "tun",
                any(target_os = "linux", target_vendor = "apple", windows, test)
            )
        ))]
        for path in self.paths.iter() {
            Self::record(path);
        }
        Ok(())
    }
}

#[cfg(all(test, feature = "tun"))]
mod tests {
    use super::*;
    use crate::egress::{EgressManager, Route};

    #[tokio::test]
    async fn resolver_route_does_not_retire_a_business_carrier() {
        let manager = EgressManager::default();
        manager.publish(vec![Route {
            interface: "wan".into(),
            index: 1,
            address: "192.0.2.2".parse().unwrap(),
            prefix: 0,
            gateway: None,
            metric: 1,
        }]);
        let resolver = manager.select("198.51.100.53".parse().unwrap()).unwrap();
        let (dns, carrier) = CarrierPaths::capture(async {
            CarrierPaths::independent(async {
                let (_, dns) = CarrierPaths::capture(async {
                    CarrierPaths::record(&resolver);
                    Ok::<_, io::Error>(())
                })
                .await?;
                dns.admit()?;
                Ok::<_, io::Error>(dns)
            })
            .await
        })
        .await
        .unwrap();
        manager.publish(Vec::new());
        assert!(!dns.current() && carrier.current());
    }

    #[tokio::test]
    async fn nested_pool_hit_cannot_renew_a_retired_first_hop() {
        let m = EgressManager::default();
        let route = |index| Route {
            interface: format!("lan{index}"),
            index,
            address: std::net::Ipv4Addr::new(192, 0, 2, index as u8).into(),
            prefix: 0,
            gateway: None,
            metric: index as u64,
        };
        m.publish(vec![route(2)]);
        let lease = m.select("198.51.100.10".parse().unwrap()).unwrap();
        let (_, inner) = CarrierPaths::capture(async {
            CarrierPaths::record(&lease);
            Ok::<_, io::Error>(())
        })
        .await
        .unwrap();
        let (_, outer) = CarrierPaths::capture(async { inner.admit() })
            .await
            .unwrap();
        m.publish(vec![route(1), route(2)]);
        assert!(outer.admit().is_err() && !lease.revoked().is_cancelled());
        m.publish(vec![route(2)]);
        assert!(inner.admit().is_err() && outer.admit().is_err());
    }
}
