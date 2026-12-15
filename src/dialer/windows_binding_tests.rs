//! Opt-in IPv4 socket checks. No data is sent. Only the explicit Wintun test
//! opens a capture adapter and installs a temporary destination route.
use super::windows_binding::{Sockets, check_binding};
use super::*;
use crate::egress::{EgressManager, Route};

// A numeric, off-link destination for route lookups only.
const DST: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)), 443);

fn interface(key: &str) -> u32 {
    std::env::var(key)
        .ok()
        .and_then(|s| s.parse::<NonZeroU32>().ok())
        .unwrap_or_else(|| panic!("NOT RUN: set {key} to an IPv4 interface index"))
        .get()
}

fn default_route(snapshot: &[Route], key: &str) -> Route {
    let index = interface(key);
    let candidates = snapshot
        .iter()
        .filter(|r| r.index == index && r.address.is_ipv4());
    assert!(
        !candidates.clone().any(|r| r.prefix != 0
            && crate::config::IpCidr {
                network: r.address,
                prefix_len: r.prefix,
            }
            .contains(DST.ip())),
        "NOT RUN: lookup destination is local to {key}"
    );
    candidates
        .filter(|r| r.prefix == 0 && r.gateway.is_some())
        .min_by_key(|r| (r.metric, r.address))
        .unwrap_or_else(|| panic!("NOT RUN: no usable IPv4 default via {key}"))
        .clone()
}

async fn check_outage(
    dialer: &Dialer,
    manager: &EgressManager,
    old: Sockets,
    a: Route,
) -> io::Result<()> {
    manager.publish(Vec::new());
    assert!(old.path.revoked().is_cancelled());
    assert_eq!(
        dialer.pin_egress(DST).unwrap_err().kind(),
        io::ErrorKind::NetworkUnreachable
    );
    assert_eq!(
        dialer.bind_udp_for(DST).await.unwrap_err().kind(),
        io::ErrorKind::NetworkUnreachable
    );
    manager.publish(vec![a.clone()]);
    check_binding(dialer, &a, DST).await?;
    assert!(!old.path.is_current());
    Ok(())
}

#[tokio::test]
#[ignore = "single-interface Winsock binding only, requires VOLE_WINDOWS_IF_A"]
async fn single_interface_no_send() -> io::Result<()> {
    let a = default_route(
        &crate::windows_network::snapshot(None)?,
        "VOLE_WINDOWS_IF_A",
    );
    let manager = Arc::new(EgressManager::default());
    let dialer = Dialer::default().with_windows_egress(manager.clone());
    manager.publish(vec![a.clone()]);
    let old = check_binding(&dialer, &a, DST).await?;
    check_outage(&dialer, &manager, old, a).await
}

#[tokio::test]
#[ignore = "two online Winsock interfaces, requires VOLE_WINDOWS_IF_A and VOLE_WINDOWS_IF_B"]
async fn dual_interface_no_send() -> io::Result<()> {
    let snapshot = crate::windows_network::snapshot(None)?;
    let mut a = default_route(&snapshot, "VOLE_WINDOWS_IF_A");
    let mut b = default_route(&snapshot, "VOLE_WINDOWS_IF_B");
    assert!(
        a.index != b.index && a.interface != b.interface && a.address != b.address,
        "NOT RUN: choose distinct adapters with distinct IPv4 sources"
    );
    let manager = Arc::new(EgressManager::default());
    let dialer = Dialer::default().with_windows_egress(manager.clone());
    manager.publish(vec![a.clone(), b.clone()]);
    let initial = if (a.metric, a.index) < (b.metric, b.index) {
        &a
    } else {
        &b
    };
    check_binding(&dialer, initial, DST).await?;

    // Simulated preference changes allow live flows to drain.
    a.metric = 1;
    b.metric = 2;
    manager.publish(vec![a.clone(), b.clone()]);
    let first = check_binding(&dialer, &a, DST).await?;
    a.metric = 3;
    manager.publish(vec![a.clone(), b.clone()]);
    check_binding(&dialer, &b, DST).await?;
    assert!(!first.path.is_current() && !first.path.revoked().is_cancelled());
    a.metric = 1;
    manager.publish(vec![a.clone(), b.clone()]);
    check_binding(&dialer, &a, DST).await?;
    assert!(!first.path.is_current());

    // Removing A must revoke its draining paths, even with a shared gateway.
    manager.publish(vec![b.clone()]);
    assert!(first.path.revoked().is_cancelled());
    check_binding(&dialer, &b, DST).await?;
    manager.publish(vec![a.clone(), b]);
    let old = check_binding(&dialer, &a, DST).await?;
    check_outage(&dialer, &manager, old, a).await
}

async fn wait_binding(
    dialer: &Dialer,
    manager: &EgressManager,
    changes: &mut tokio::sync::watch::Receiver<u64>,
    dst: SocketAddr,
    index: u32,
    previous: Option<&Sockets>,
) -> io::Result<(u64, Sockets, &'static str)> {
    loop {
        // After the initial snapshot require a new monitor revision for every change.
        changes.changed().await.map_err(io::Error::other)?;
        let revision = *changes.borrow_and_update();
        let Ok(selected) = manager.select(dst.ip()) else {
            continue;
        };
        if selected.route().index != index || selected.route().prefix != 0 {
            continue;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        if !selected.is_current() || *changes.borrow() != revision {
            continue;
        }
        // Cross-check the complete live IPv4 default set, including third adapters.
        let snapshot = crate::windows_network::snapshot(None)?;
        let best = snapshot
            .iter()
            .filter(|r| r.prefix == 0 && r.address.is_ipv4())
            .min_by_key(|r| (r.metric, r.index, r.address));
        let Some(best) = best.filter(|r| r.index == index && r.gateway.is_some()) else {
            continue;
        };
        let bound = check_binding(dialer, best, dst).await;
        if !selected.is_current() || *changes.borrow() != revision {
            continue;
        }
        let bound = bound?;
        assert!(selected.same(&bound.path));
        assert!(
            selected.route().interface == best.interface
                && selected.route().gateway == best.gateway
        );
        let old = previous.map_or("none", |previous| {
            let path = &previous.path;
            let r = path.route();
            assert!(r.index != index && r.interface != best.interface && r.address != best.address);
            assert!(!path.is_current() && !manager.permits_datagram(path, dst.ip()));
            let available = snapshot.iter().any(|other| {
                other.prefix == 0
                    && other.index == r.index
                    && other.interface == r.interface
                    && other.address == r.address
            });
            assert_eq!(path.revoked().is_cancelled(), !available);
            if available { "draining" } else { "revoked" }
        });
        return Ok((revision, bound, old));
    }
}

fn interface_steps() -> Vec<(char, u32)> {
    let a = interface("VOLE_WINDOWS_IF_A");
    let b = interface("VOLE_WINDOWS_IF_B");
    assert_ne!(a, b, "NOT RUN: choose two distinct interfaces");
    let steps = std::env::var("VOLE_WINDOWS_STEPS").expect("NOT RUN: set VOLE_WINDOWS_STEPS");
    assert!(
        (2..=32).contains(&steps.len())
            && steps
                .as_bytes()
                .windows(2)
                .all(|s| s == b"AB" || s == b"BA"),
        "NOT RUN: alternate A and B, e.g. ABA"
    );
    steps
        .chars()
        .map(|role| (role, if role == 'A' { a } else { b }))
        .collect()
}

async fn observe_steps(
    dialer: &Dialer,
    dst: SocketAddr,
    steps: &[(char, u32)],
    verify_capture: impl Fn() -> io::Result<()>,
) -> io::Result<()> {
    let manager = dialer
        .egress_manager()
        .expect("missing Windows egress manager");
    let mut changes = manager.subscribe();
    // Both monitors take their initial snapshot before returning.
    changes.mark_changed();
    let mut previous = None;
    // Allow time for physical unplug/replug and DHCP. Automated metric
    // sweeps still have a short, separate deadline.
    let step_timeout = if std::env::var("VOLE_WINDOWS_MANUAL").as_deref() == Ok("1") {
        Duration::from_secs(150)
    } else {
        Duration::from_secs(45)
    };
    for (i, &(role, index)) in steps.iter().enumerate() {
        let step = i + 1;
        let (revision, bound, old) = timeout(
            step_timeout,
            wait_binding(dialer, manager, &mut changes, dst, index, previous.as_ref()),
        )
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("step={step} role={role} ifIndex={index} timed out"),
            )
        })??;
        verify_capture()?;
        previous = Some(bound);
        println!(
            "VOLE_WINDOWS_STEP step={step} role={role} ifIndex={index} revision={revision} tcp=ok udp=ok old={old}"
        );
        std::io::Write::flush(&mut io::stdout())?;
    }
    Ok(())
}

#[tokio::test]
#[ignore = "live IP Helper changes, requires VOLE_WINDOWS_IF_A, VOLE_WINDOWS_IF_B and VOLE_WINDOWS_STEPS"]
async fn real_interface_no_send() -> io::Result<()> {
    let steps = interface_steps();
    let manager = Arc::new(EgressManager::default());
    let dialer = Dialer::default().with_windows_egress(manager.clone());
    let _monitor =
        crate::windows_network::Monitor::start_with_reset(None, move |routes, deleted| {
            manager.reset(routes, deleted)
        })?;
    observe_steps(&dialer, DST, &steps, || Ok(())).await
}

#[cfg(feature = "windows-wintun")]
#[tokio::test]
#[ignore = "creates a temporary Wintun device and a 10.253.0.5/32 capture route"]
async fn wintun_interface_no_send() -> io::Result<()> {
    use crate::config::{DnsConfig, IpCidr, TunConfig, TunNetworkConfig};
    use windows::Win32::NetworkManagement::IpHelper::{GetBestRoute, MIB_IPFORWARDROW};

    let steps = interface_steps();
    let target = Ipv4Addr::new(10, 253, 0, 5);
    let tun = TunConfig {
        enable: true,
        device: "VoleUplinkTest".into(),
        mtu: 1400,
        auto_route: true,
        auto_detect_interface: true,
        network: TunNetworkConfig {
            route_address: vec![IpCidr {
                network: target.into(),
                prefix_len: 32,
            }],
            inet6_address: vec![],
            ..Default::default()
        },
        ..Default::default()
    };
    let dns = DnsConfig {
        enable: false,
        ipv6: false,
        ..Default::default()
    };
    // open checks for name conflicts and verifies ownership before changing anything.
    // The device owns both the rollback lease and the only IP Helper monitor.
    let (device, dialer) =
        crate::windows_network::open(&tun, &dns, false, Dialer::default().with_ipv6(false), None)?;
    let index = windows_egress::interface_index(&tun.device)?.get();
    assert!(device.network.is_some() && steps.iter().all(|&(_, i)| i != index));
    let verify_capture = || {
        let dst = u32::from_ne_bytes(target.octets());
        let mut row = MIB_IPFORWARDROW::default();
        // SAFETY: GetBestRoute writes this owned row synchronously. No source is pinned.
        let status = unsafe { GetBestRoute(dst, None, &mut row) };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        if row.dwForwardDest != dst
            || row.dwForwardMask != u32::MAX
            || row.dwForwardIfIndex != index
        {
            return Err(io::Error::other(
                "Wintun does not own the active /32 capture route",
            ));
        }
        Ok(())
    };
    verify_capture()?;
    println!(
        "VOLE_WINDOWS_WINTUN device={} ifIndex={index} capture={target}/32 mtu={} dns=off ipv6=off",
        tun.device, tun.mtu
    );
    std::io::Write::flush(&mut io::stdout())?;
    let result = observe_steps(&dialer, (target, 443).into(), &steps, verify_capture).await;
    drop(device);
    result
}
