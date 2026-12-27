use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::atomic::{AtomicUsize, Ordering},
};

#[test]
fn egress_clones_keep_the_protection_and_stop_owner() {
    struct UncalledProtector;
    impl SocketProtector for UncalledProtector {
        fn protect(&self, _: i32) -> io::Result<()> {
            unreachable!("memory-only test");
        }
    }
    let initial = Dialer::default().with_protector(Arc::new(UncalledProtector));
    let node = initial.clone().with_egress(&crate::config::EgressOptions {
        interface: Some("Ethernet 网络 2".into()),
        routing_mark: 0,
    });
    assert_eq!(node.egress.interface.as_deref(), Some("Ethernet 网络 2"));
    assert!(Arc::ptr_eq(&initial.initialization, &node.initialization));
    assert!(Arc::ptr_eq(&initial.dns_sources, &node.dns_sources));
    assert!(Arc::ptr_eq(
        initial.protector.as_ref().unwrap(),
        node.protector.as_ref().unwrap()
    ));
    node.begin_shutdown();
    assert!(*initial.initialization.closed.lock().unwrap());
    let fresh = node.with_fresh_initialization();
    assert!(!Arc::ptr_eq(&initial.initialization, &fresh.initialization));
    assert_eq!(fresh.egress.interface.as_deref(), Some("Ethernet 网络 2"));
}

use super::*;

#[cfg(all(unix, feature = "tun"))]
#[tokio::test]
async fn reset_cancels_queued_serial_and_concurrent_dials_without_retrying() {
    let reset = Arc::new(crate::egress::ConnectionReset::default());
    let dialer = Dialer::default()
        .with_protector(Arc::new(CountingProtector(AtomicUsize::new(0))))
        .with_connection_reset(reset.clone());
    // Hold all setup slots. Neither candidate can create a real socket.
    let _occupied = dialer
        .initialization
        .submissions
        .clone()
        .acquire_many_owned(MAX_SOCKET_INITIALIZATIONS as u32)
        .await
        .unwrap();
    let endpoint = ResolvedEndpoint {
        logical_host: "peer.example".into(),
        port: 443,
        addresses: vec![
            "192.0.2.1:443".parse().unwrap(),
            "192.0.2.2:443".parse().unwrap(),
        ],
    };
    let local = dialer.connect_address("127.0.0.1:443".parse().unwrap());
    tokio::pin!(local);
    for tcp_concurrent in [false, true] {
        let dialer = dialer
            .clone()
            .with_connections(crate::config::ConnectionSettings {
                tcp_concurrent,
                ..Default::default()
            });
        let pending = dialer.connect(&endpoint);
        tokio::pin!(pending);
        assert!(futures_util::poll!(&mut pending).is_pending());
        assert!(futures_util::poll!(&mut local).is_pending());
        reset.reset(&["192.0.2.10".parse().unwrap()]);
        assert!(matches!(futures_util::poll!(&mut pending),
                std::task::Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::ConnectionAborted));
        assert!(futures_util::poll!(&mut local).is_pending());
    }
}

#[cfg(unix)]
struct CountingProtector(AtomicUsize);

#[cfg(unix)]
impl SocketProtector for CountingProtector {
    fn protect(&self, _socket: i32) -> io::Result<()> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

#[tokio::test]
async fn source_ip_rejects_another_address_family() {
    let dialer = Dialer::default().with_source_ip(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let error = dialer
        .connect_address(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 9))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(
        dialer
            .bind_udp_for("[2001:db8::1]:9".parse().unwrap())
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
}

#[tokio::test]
async fn disabled_ipv6_rejects_all_physical_socket_paths() {
    let dialer = Dialer::default().with_ipv6(false);
    let address = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 9);
    let endpoint = ResolvedEndpoint {
        logical_host: "localhost".to_owned(),
        port: address.port(),
        addresses: vec![address],
    };

    assert_eq!(
        dialer.connect(&endpoint).await.unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        dialer.connect_address(address).await.unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        dialer.bind_udp_for(address).await.unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
}

#[cfg(all(windows, feature = "windows-uwp"))]
#[tokio::test]
async fn interface_binding_rejects_missing_non_loopback_address_family() {
    let ipv4_only = Dialer::default().with_windows_interface(
        Some((Ipv4Addr::new(192, 0, 2, 10), NonZeroU32::new(10).unwrap())),
        None,
    );
    assert_eq!(
        ipv4_only
            .bind_udp_for("[2001:db8::1]:9".parse().unwrap())
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
}

#[cfg(all(windows, feature = "windows-uwp"))]
#[test]
fn winrt_udp_send_prefix_requires_provider_and_bound_peer_family() {
    let peer = "192.0.2.11:443".parse().unwrap();
    let dialer = Dialer::default().with_windows_interface(
        Some((Ipv4Addr::new(192, 0, 2, 10), NonZeroU32::new(10).unwrap())),
        None,
    );
    assert!(!dialer.permits_windows_udp_send_batch(peer));

    let provider = dialer.with_physical_adapter("test-provider".into());
    assert!(provider.permits_windows_udp_send_batch(peer));
    let mut settings = provider.connections();
    settings.quic.disable_gso = true;
    assert!(
        !provider
            .clone()
            .with_connections(settings)
            .permits_windows_udp_send_batch(peer)
    );
    for peer in [
        "127.0.0.1:443",
        "[::ffff:192.0.2.11]:443",
        "[2001:db8::11]:443",
        "192.0.2.11:0",
        "255.255.255.255:443",
    ] {
        assert!(!provider.permits_windows_udp_send_batch(peer.parse().unwrap()));
    }
}

#[cfg(all(windows, feature = "windows-uwp", feature = "interop-test"))]
#[test]
fn windows_test_egress_changes_only_the_exact_native_ipv4_destination() {
    let primary = (Ipv4Addr::new(192, 0, 2, 10), NonZeroU32::new(10).unwrap());
    let secondary = (Ipv4Addr::new(172, 20, 0, 1), NonZeroU32::new(20).unwrap());
    let target = Ipv4Addr::new(172, 20, 0, 7);
    let dialer = Dialer::default()
        .with_windows_interface(Some(primary), None)
        .with_test_ipv4_egress(vec![target], secondary);

    for port in [80, 53, 443] {
        let destination = SocketAddr::from((target, port));
        assert!(dialer.uses_test_ipv4_egress(destination));
        let selected = dialer
            .clone()
            .with_test_ipv4_binding_for(destination)
            .unwrap();
        assert_eq!(selected.interface_binding.unwrap().ipv4, Some(secondary));
        assert_eq!(
            selected.udp_bind_address(destination).unwrap(),
            SocketAddr::from((secondary.0, 0))
        );
    }
    let other = dialer
        .clone()
        .with_test_ipv4_binding_for("172.20.0.8:80".parse().unwrap())
        .unwrap();
    assert_eq!(other.interface_binding.unwrap().ipv4, Some(primary));
    assert_eq!(dialer.interface_binding.unwrap().ipv4, Some(primary));
    assert_eq!(
        dialer
            .with_test_ipv4_binding_for("[::ffff:172.20.0.7]:53".parse().unwrap())
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        Dialer::default()
            .with_test_ipv4_egress(vec![target], secondary)
            .with_test_ipv4_binding_for(SocketAddr::from((target, 53)))
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
}

#[cfg(all(windows, feature = "windows-uwp"))]
#[test]
fn windows_interface_index_uses_win_sock_byte_order() {
    let index = NonZeroU32::new(0x0102_0304).unwrap();
    assert_eq!(interface_option_value(index, false), [1, 2, 3, 4]);
    assert_eq!(
        interface_option_value(index, true),
        0x0102_0304_u32.to_ne_bytes()
    );
}

#[tokio::test]
async fn literal_loopback_addresses_do_not_require_dns() {
    for host in ["127.0.0.1", "127.0.0.2", "::1"] {
        let endpoint = SystemResolver.resolve(host, 443).await.unwrap();
        assert_eq!(endpoint.logical_host, host);
        assert_eq!(endpoint.addresses.len(), 1);
        assert!(endpoint.addresses[0].ip().is_loopback());
    }
}

#[tokio::test]
async fn hostnames_resolving_to_loopback_fail_closed() {
    for _ in 0..2 {
        let error = SystemResolver.resolve("localhost", 443).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }
    assert!(std::ptr::eq(dns_worker_pool(), dns_worker_pool()));
}

#[tokio::test]
async fn worker_pool_resolves_localhost_concurrently() {
    let pool = Arc::new(DnsWorkerPool::default());
    let barrier = Arc::new(tokio::sync::Barrier::new(MAX_DNS_WORKERS));
    let mut tasks = Vec::new();

    for _ in 0..MAX_DNS_WORKERS {
        let pool = pool.clone();
        let barrier = barrier.clone();
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            pool.resolve("localhost", 443).await
        }));
    }

    for task in tasks {
        let addresses = task.await.unwrap().unwrap();
        assert!(!addresses.is_empty());
        assert!(addresses.len() <= MAX_RESOLVED_ADDRESSES);
        assert!(addresses.iter().all(|address| address.port() == 443));
    }
    assert!((1..=MAX_DNS_WORKERS).contains(&pool.worker_count()));
}

#[tokio::test]
async fn sequential_lookups_lazily_reuse_the_first_worker() {
    let pool = DnsWorkerPool::default();
    assert_eq!(pool.worker_count(), 0);

    for _ in 0..3 {
        let addresses = pool.resolve("localhost", 443).await.unwrap();
        assert!(!addresses.is_empty());
    }

    assert_eq!(pool.worker_count(), 1);
}

#[tokio::test]
async fn worker_pool_waits_instead_of_rejecting_after_four_claimed_slots() {
    let pool = Arc::new(DnsWorkerPool::default());
    let mut leases = Vec::new();
    for _ in 0..MAX_DNS_WORKERS {
        leases.push(pool.claim_worker().await.unwrap());
    }
    assert_eq!(pool.worker_count(), MAX_DNS_WORKERS);

    let waiting_pool = Arc::clone(&pool);
    let mut waiting = tokio::spawn(async move { waiting_pool.claim_worker().await });
    assert!(
        timeout(Duration::from_millis(20), &mut waiting)
            .await
            .is_err(),
        "worker request unexpectedly bypassed occupied slots"
    );

    let released = leases.pop().unwrap();
    released.busy.store(false, Ordering::Release);
    pool.available.notify_one();
    let acquired = timeout(Duration::from_secs(1), waiting)
        .await
        .expect("waiting worker was not notified")
        .unwrap()
        .unwrap();
    acquired.busy.store(false, Ordering::Release);

    for lease in leases {
        lease.busy.store(false, Ordering::Release);
    }
}

#[test]
fn resolved_address_collection_enforces_the_limit() {
    let addresses = (1..=MAX_RESOLVED_ADDRESSES + 3)
        .map(|port| SocketAddr::from(([127, 0, 0, 1], port as u16)));
    let addresses = take_resolved_addresses(addresses);

    assert_eq!(addresses.len(), MAX_RESOLVED_ADDRESSES);
    assert_eq!(
        addresses.last().unwrap().port(),
        MAX_RESOLVED_ADDRESSES as u16
    );
}

#[tokio::test]
async fn process_inspection_small_concurrency_preserves_identity_and_joins_stop() {
    let dialer = Dialer::default();
    let mut work = tokio::task::JoinSet::new();
    for uid in 1..=4 {
        let dialer = dialer.clone();
        work.spawn(async move {
            dialer
                .inspect_process(move |check| {
                    check()?;
                    Ok(crate::process::Identity {
                        uid: Some(uid),
                        ..Default::default()
                    })
                })
                .await
                .unwrap()
        });
    }
    let mut seen = std::collections::BTreeSet::new();
    while let Some(identity) = work.join_next().await {
        seen.insert(identity.unwrap().uid.unwrap());
    }
    assert_eq!(seen, [1, 2, 3, 4].into_iter().collect());
    let (entered, entering) = tokio::sync::oneshot::channel();
    let (release, released) = std::sync::mpsc::channel();
    let owned = dialer.clone();
    let caller = tokio::spawn(async move {
        owned
            .inspect_process(move |_check| {
                let _ = entered.send(());
                let _ = released.recv_timeout(Duration::from_secs(2));
                Ok(Default::default())
            })
            .await
    });
    entering.await.unwrap();
    caller.abort();
    let _ = caller.await;
    let mut stopped = Box::pin(dialer.shutdown());
    assert!(
        tokio::time::timeout(Duration::from_millis(10), &mut stopped)
            .await
            .is_err()
    );
    release.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(1), stopped)
        .await
        .unwrap();
    assert!(
        dialer
            .inspect_process(|_| Ok(Default::default()))
            .await
            .is_err()
    );
}

#[tokio::test(start_paused = true)]
async fn owner_uid_keeps_fast_result_when_polled_late_and_rejects_slow_completion() {
    struct Owner(Mutex<std::sync::mpsc::Receiver<()>>);
    impl SocketProtector for Owner {
        fn protect(&self, _: i32) -> io::Result<()> {
            unreachable!()
        }
        fn connection_owner_uid(
            &self,
            _: crate::config::Network,
            _: SocketAddr,
            _: SocketAddr,
        ) -> ConnectionOwnerUid {
            self.0
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(2))
                .unwrap();
            ConnectionOwnerUid::Resolved(10)
        }
    }
    // 1. A fast lookup (completed before deadline) remains valid even if
    //    a previous outbound send delays polling past 200 ms, and is
    //    isolated from the 4-slot socket-setup semaphore.
    let (release, held) = std::sync::mpsc::channel();
    let dialer = Dialer::default().with_protector(Arc::new(Owner(Mutex::new(held))));
    let _socket_slots = dialer
        .initialization
        .submissions
        .clone()
        .acquire_many_owned(MAX_SOCKET_INITIALIZATIONS as u32)
        .await
        .unwrap();
    let fast = dialer.connection_owner_uid(
        crate::config::Network::Udp,
        "192.0.2.10:12001".parse().unwrap(),
        "198.51.100.20:443".parse().unwrap(),
    );
    tokio::pin!(fast);
    assert!(futures_util::poll!(&mut fast).is_pending());
    release.send(()).unwrap();
    let _owner_slots = dialer
        .initialization
        .owner_uid_submissions
        .clone()
        .acquire_many_owned(MAX_OWNER_UID_LOOKUPS as u32)
        .await
        .unwrap();
    drop(_owner_slots);
    tokio::time::advance(Duration::from_millis(201)).await;
    assert_eq!(fast.await, ConnectionOwnerUid::Resolved(10));

    // 2. A lookup that itself completes after the 200 ms deadline is
    //    rejected as Unknown even if polled after it becomes ready.
    let (release_slow, held_slow) = std::sync::mpsc::channel();
    let slow_dialer = Dialer::default().with_protector(Arc::new(Owner(Mutex::new(held_slow))));
    let slow = slow_dialer.connection_owner_uid(
        crate::config::Network::Udp,
        "192.0.2.10:12001".parse().unwrap(),
        "198.51.100.20:443".parse().unwrap(),
    );
    tokio::pin!(slow);
    assert!(futures_util::poll!(&mut slow).is_pending());
    tokio::time::advance(Duration::from_millis(201)).await;
    release_slow.send(()).unwrap();
    let _slow_slots = slow_dialer
        .initialization
        .owner_uid_submissions
        .clone()
        .acquire_many_owned(MAX_OWNER_UID_LOOKUPS as u32)
        .await
        .unwrap();
    assert_eq!(slow.await, ConnectionOwnerUid::Unknown);

    drop(_socket_slots);
    dialer.shutdown().await;
    slow_dialer.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn process_inspection_shared_socket_capacity_has_its_own_deadline() {
    let dialer = Dialer::default();
    // Hold capacity directly: no socket/protect callback or OS lookup.
    let occupied = dialer
        .initialization
        .submissions
        .clone()
        .acquire_many_owned(MAX_SOCKET_INITIALIZATIONS as u32)
        .await
        .unwrap();
    let called = Arc::new(AtomicUsize::new(0));
    let calls = called.clone();
    let result = dialer
        .inspect_process(move |_| {
            calls.fetch_add(1, Ordering::Relaxed);
            Ok(crate::process::Identity {
                uid: Some(1001),
                ..Default::default()
            })
        })
        .await
        .unwrap();
    assert!(result.uid.is_none());
    assert_eq!(called.load(Ordering::Relaxed), 0);
    assert_eq!(
        dialer
            .initialization
            .process_submissions
            .available_permits(),
        4
    );
    drop(occupied);
    dialer.shutdown().await;
}

#[cfg(all(unix, feature = "ffi"))]
#[test]
fn socket_initialization_churn_reclaims_completed_work() {
    use crate::resources::observation::ResourceProbe;

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let probe = ResourceProbe::default();
    runtime.block_on(probe.scope(async {
        let protector = Arc::new(CountingProtector(AtomicUsize::new(0)));
        let dialer = Dialer::default().with_protector(protector.clone());
        let destination = SocketAddr::from(([192, 0, 2, 1], 443));
        // Client-only socket setup: no listener, send, or network peer.
        for _ in 0..32 {
            let mut attempts = tokio::task::JoinSet::new();
            for _ in 0..256 {
                let dialer = dialer.clone();
                let probe = probe.clone();
                attempts.spawn(async move {
                    probe
                        .scope(async move {
                            drop(dialer.bind_udp_for(destination).await.unwrap());
                        })
                        .await;
                });
            }
            while let Some(result) = attempts.join_next().await {
                result.unwrap();
            }
        }
        dialer.shutdown().await;
        assert_eq!(protector.0.load(Ordering::Relaxed), 8192);
        assert!(probe.snapshot().peak(ResourceKind::Task) <= MAX_SOCKET_INITIALIZATIONS);
        assert!(probe.snapshot().is_idle(), "{:?}", probe.snapshot());
    }));
}

#[cfg(all(unix, feature = "ffi"))]
#[test]
fn socket_initialization_cancellation_joins_started_and_queued_work() {
    use crate::resources::observation::ResourceProbe;
    use std::sync::Condvar;

    #[derive(Default)]
    struct GatedProtector {
        released: Mutex<bool>,
        wake: Condvar,
        entered: AtomicUsize,
    }
    impl GatedProtector {
        fn release(&self) {
            *self.released.lock().unwrap() = true;
            self.wake.notify_all();
        }
    }
    impl SocketProtector for GatedProtector {
        fn protect(&self, _socket: i32) -> io::Result<()> {
            self.entered.fetch_add(1, Ordering::Release);
            let released = self.released.lock().unwrap();
            // A timeout keeps even a failing regression from trapping the
            // runtime's synchronous destructor indefinitely.
            let (_released, _) = self
                .wake
                .wait_timeout_while(released, Duration::from_secs(5), |released| !*released)
                .unwrap();
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "test protector rejected before network connect",
            ))
        }
    }
    struct ReleaseOnDrop(Arc<GatedProtector>);
    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            self.0.release();
        }
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let probe = ResourceProbe::default();
    runtime.block_on(probe.scope(async {
        let protector = Arc::new(GatedProtector::default());
        let _release = ReleaseOnDrop(protector.clone());
        let dialer = Dialer::default().with_protector(protector.clone());
        let destination = SocketAddr::from(([192, 0, 2, 1], 443));
        let callers_started = Arc::new(AtomicUsize::new(0));
        let mut attempts = tokio::task::JoinSet::new();
        for index in 0..4096 {
            let dialer = dialer.clone();
            let probe = probe.clone();
            let callers_started = callers_started.clone();
            attempts.spawn(async move {
                probe
                    .scope(async move {
                        callers_started.fetch_add(1, Ordering::Release);
                        if index % 2 == 0 {
                            dialer.connect_address(destination).await.map(drop)
                        } else {
                            dialer.bind_udp_for(destination).await.map(drop)
                        }
                    })
                    .await
            });
        }
        timeout(Duration::from_secs(3), async {
            while callers_started.load(Ordering::Acquire) != 4096
                || probe.snapshot().current(ResourceKind::Task) < MAX_SOCKET_INITIALIZATIONS
                || protector.entered.load(Ordering::Acquire) < 4
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(probe.snapshot().current(ResourceKind::Task) <= MAX_SOCKET_INITIALIZATIONS);
        assert!(probe.snapshot().peak(ResourceKind::Task) <= MAX_SOCKET_INITIALIZATIONS);

        attempts.abort_all();
        while let Some(result) = attempts.join_next().await {
            assert!(result.unwrap_err().is_cancelled());
        }
        let mut stopped = Box::pin(dialer.shutdown());
        assert!(
            timeout(Duration::from_millis(20), &mut stopped)
                .await
                .is_err(),
            "Stop must not detach a started protect callback"
        );
        protector.release();
        timeout(Duration::from_secs(3), &mut stopped).await.unwrap();
        drop(stopped);
        assert!(probe.snapshot().is_idle(), "{:?}", probe.snapshot());
        assert_eq!(protector.entered.load(Ordering::Acquire), 4);
        assert_eq!(
            dialer.bind_udp_for(destination).await.unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );

        let fresh = dialer
            .with_fresh_initialization()
            .with_protector(Arc::new(CountingProtector(AtomicUsize::new(0))));
        drop(fresh.bind_udp_for(destination).await.unwrap());
        fresh.shutdown().await;
        assert!(probe.snapshot().is_idle(), "{:?}", probe.snapshot());
    }));
}

#[cfg(all(unix, feature = "ffi"))]
#[test]
fn socket_initialization_shared_pool_contention_reclaims_cancelled_work() {
    use crate::resources::observation::ResourceProbe;
    use std::sync::Condvar;

    #[derive(Default)]
    struct BlockingGate {
        released: Mutex<bool>,
        wake: Condvar,
        entered: AtomicUsize,
    }
    impl BlockingGate {
        fn wait(&self) -> bool {
            self.entered.fetch_add(1, Ordering::Release);
            let released = self.released.lock().unwrap();
            // Test-only unrelated work, not a slow protect callback. The
            // timeout and RAII release also cover assertion failures.
            let (released, _) = self
                .wake
                .wait_timeout_while(released, Duration::from_secs(10), |released| !*released)
                .unwrap();
            *released
        }

        fn release(&self) {
            *self.released.lock().unwrap() = true;
            self.wake.notify_all();
        }
    }
    struct ReleaseOnDrop(Arc<BlockingGate>);
    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            self.0.release();
        }
    }
    struct FastRejectingProtector(AtomicUsize);
    impl SocketProtector for FastRejectingProtector {
        fn protect(&self, _socket: i32) -> io::Result<()> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "test protector rejected before network connect",
            ))
        }
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .max_blocking_threads(4)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        for submitted in [512, 4096] {
            let probe = ResourceProbe::default();
            let gate = Arc::new(BlockingGate::default());
            let _release = ReleaseOnDrop(gate.clone());
            let mut blockers = Vec::new();
            for _ in 0..4 {
                let gate = gate.clone();
                // Deliberately do not inherit the initialization probe:
                // these jobs belong to the test, not to this Dialer.
                blockers.push(tokio::task::spawn_blocking(move || gate.wait()));
            }
            timeout(Duration::from_secs(3), async {
                while gate.entered.load(Ordering::Acquire) != 4 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();

            let protector = Arc::new(FastRejectingProtector(AtomicUsize::new(0)));
            let protector_lease = Arc::downgrade(&protector);
            let dialer = Dialer::default().with_protector(protector.clone());
            let destination = SocketAddr::from(([192, 0, 2, 1], 443));
            let callers_started = Arc::new(AtomicUsize::new(0));
            let mut attempts = tokio::task::JoinSet::new();
            for index in 0..submitted {
                let dialer = dialer.clone();
                let probe = probe.clone();
                let callers_started = callers_started.clone();
                attempts.spawn(async move {
                    probe
                        .scope(async move {
                            callers_started.fetch_add(1, Ordering::Release);
                            if index % 2 == 0 {
                                dialer.connect_address(destination).await.map(drop)
                            } else {
                                dialer.bind_udp_for(destination).await.map(drop)
                            }
                        })
                        .await
                });
            }
            timeout(Duration::from_secs(3), async {
                while callers_started.load(Ordering::Acquire) != submitted
                    || probe.snapshot().current(ResourceKind::Task) < MAX_SOCKET_INITIALIZATIONS
                {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            let before_cancel = probe.snapshot();
            assert!(before_cancel.current(ResourceKind::Task) <= MAX_SOCKET_INITIALIZATIONS);
            assert!(before_cancel.peak(ResourceKind::Task) <= MAX_SOCKET_INITIALIZATIONS);
            assert_eq!(before_cancel.current(ResourceKind::Socket), 0);
            assert_eq!(protector.0.load(Ordering::Relaxed), 0);

            // Scope Stop must wake permit waiters without waiting for
            // unrelated blocking jobs or requiring caller aborts.
            dialer.begin_shutdown();
            timeout(Duration::from_secs(3), async {
                while let Some(result) = attempts.join_next().await {
                    assert_eq!(
                        result.unwrap().unwrap_err().kind(),
                        io::ErrorKind::Interrupted
                    );
                }
            })
            .await
            .unwrap();
            let after_cancel = probe.snapshot();
            assert!(after_cancel.current(ResourceKind::Task) <= MAX_SOCKET_INITIALIZATIONS);
            assert!(after_cancel.peak(ResourceKind::Task) <= MAX_SOCKET_INITIALIZATIONS);
            assert_eq!(after_cancel.current(ResourceKind::Socket), 0);
            assert_eq!(protector.0.load(Ordering::Relaxed), 0);
            gate.release();
            timeout(Duration::from_secs(3), dialer.shutdown())
                .await
                .unwrap();
            for blocker in blockers {
                assert!(
                    timeout(Duration::from_secs(3), blocker)
                        .await
                        .unwrap()
                        .unwrap()
                );
            }
            assert!(probe.snapshot().is_idle(), "{:?}", probe.snapshot());
            assert_eq!(protector.0.load(Ordering::Relaxed), 0);
            assert_eq!(
                dialer.bind_udp_for(destination).await.unwrap_err().kind(),
                io::ErrorKind::Interrupted
            );

            // A new lifecycle owner works after the shared pool recovers;
            // the rejecting protector still prevents any TCP connect.
            let fresh = dialer.clone().with_fresh_initialization();
            assert_eq!(
                probe
                    .scope(fresh.bind_udp_for(destination))
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied
            );
            fresh.shutdown().await;
            assert_eq!(protector.0.load(Ordering::Relaxed), 1);
            assert!(probe.snapshot().is_idle(), "{:?}", probe.snapshot());
            drop(fresh);
            drop(dialer);
            drop(protector);
            assert!(protector_lease.upgrade().is_none());
        }
    });
}
#[test]
fn connected_ip4p_conversion_precedes_family_and_source_binding_only_at_opted_in_seams() {
    let encoded: SocketAddr = "[2001:0::1bb:c000:201]:8443".parse().unwrap();
    let physical: SocketAddr = "192.0.2.1:443".parse().unwrap();
    let dialer = Dialer::default()
        .with_ipv6(false)
        .with_ip_version(crate::config::IpVersion::Ipv4)
        .with_connections(crate::config::ConnectionSettings {
            dialer_ip4p_convert: true,
            ..Default::default()
        })
        .with_source_ip("192.0.2.2".parse().unwrap());
    assert_eq!(dialer.ordered_connected_addresses(&[encoded]), [physical]);
    assert_eq!(
        dialer.source_address_for(physical).unwrap(),
        Some("192.0.2.2:0".parse().unwrap())
    );
    assert!(dialer.require_permitted(physical).is_ok());
    assert!(dialer.ordered_addresses(&[encoded]).is_empty());
    assert!(dialer.require_permitted(encoded).is_err());
    assert!(dialer.source_address_for(encoded).is_err());
    assert_eq!(
        Dialer::default().ordered_connected_addresses(&[encoded]),
        [encoded]
    );
}
#[test]
fn ip4p_loopback_mapping_cannot_acquire_a_new_literal_exemption() {
    let original: SocketAddr = "[2001:0::1bb:7f00:1]:8443".parse().unwrap();
    let actual: SocketAddr = "127.0.0.1:443".parse().unwrap();
    assert!(preserve_ip4p_loopback(original, actual, false).is_err());
    assert!(preserve_ip4p_loopback(original, actual, true).is_ok());
    assert!(preserve_ip4p_loopback(actual, actual, false).is_ok());
    assert!(preserve_ip4p_loopback(original, "192.0.2.1:443".parse().unwrap(), false).is_ok());
}

#[cfg(all(target_os = "android", feature = "inbound-http", feature = "tun"))]
#[test]
fn pin_proxy_network_retains_original_registration_across_rotation() {
    struct RotatingProtector {
        current: std::sync::Mutex<(i64, u64, CancellationToken)>,
    }
    impl SocketProtector for RotatingProtector {
        fn protect(&self, _socket: i32) -> io::Result<()> {
            Ok(())
        }
        fn bound_android_network(&self) -> Option<(i64, u64, CancellationToken)> {
            Some(self.current.lock().unwrap().clone())
        }
    }

    let revoked_a = CancellationToken::new();
    let protector = Arc::new(RotatingProtector {
        current: std::sync::Mutex::new((1, 0x1111, revoked_a.clone())),
    });
    let peer: SocketAddr = "198.51.100.1:443".parse().unwrap();
    let dialer = Dialer::default()
        .with_protector(protector.clone())
        .with_bound_proxy_sockets(peer);

    let (pinned, pinned_revoked) = dialer.pin_proxy_network().unwrap();
    let pinned_revoked = pinned_revoked.expect("pinned revocation token");
    assert!(!pinned_revoked.is_cancelled());

    // Rotate active registration A -> B and cancel A.
    let revoked_b = CancellationToken::new();
    *protector.current.lock().unwrap() = (2, 0x2222, revoked_b.clone());
    revoked_a.cancel();

    // Pinned dialer keeps A's handle and cancelled token; unpinned dialer sees B.
    assert!(pinned_revoked.is_cancelled());
    let (handle, bound_revoked) = pinned.bound_android_network().unwrap();
    assert_eq!(handle, 0x1111);
    assert!(bound_revoked.is_cancelled());
    assert!(pinned.pin_proxy_network().is_err());

    let latest_revoked = dialer.proxy_network_revocation().unwrap();
    assert!(!latest_revoked.is_cancelled());
    assert_eq!(dialer.bound_android_network().unwrap().0, 0x2222);
}
