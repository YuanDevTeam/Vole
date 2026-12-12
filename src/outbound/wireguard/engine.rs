use super::{channel::Channel, datagram::Registry, peer, routes::Routes};
use crate::{
    config::WireGuardOutboundConfig,
    dispatch::DispatchError,
    dns::resolution::ResolutionContext,
    outbound::{EstablishContext, UpstreamPath},
    resources::observation,
    session::DatagramSession,
};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, Mutex, OnceLock},
};
use tokio::{sync::Mutex as AsyncMutex, task::JoinHandle};
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use vole_netstack::{
    ClientAddresses, ClientNetStackParts, NetStack, NetStackConfig, NetStackControl, PacketSink,
    PacketStream, TcpConnector,
};
#[cfg(all(feature = "inbound-http", feature = "tun"))]
use {
    super::channel::BoundHttpRoute, crate::outbound::bound_route::BoundRouteLease,
    crate::session::InboundKind,
};
#[derive(Default)]
struct PeerSlot {
    gate: AsyncMutex<()>,
    current: Mutex<Option<Arc<Channel>>>,
}
pub(super) struct Engine {
    pub security: crate::security::SecurityContext,
    pub cancel: CancellationToken,
    pub tcp: TcpConnector,
    pub registry: Arc<Registry>,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    pub mtu: usize,
    pub resolution: ResolutionContext,
    pub remote: OnceLock<Arc<crate::dns::runtime::RuntimeDns>>,
    pub config: Arc<WireGuardOutboundConfig>,
    routes: Arc<Routes>,
    upstream: UpstreamPath,
    slots: Arc<[PeerSlot]>,
    sink: PacketSink,
    control: NetStackControl,
    router: Mutex<Option<JoinHandle<()>>>,
    retired: TaskTracker,
    admission: Mutex<()>,
    stop: AsyncMutex<()>,
}
impl Engine {
    pub fn start(
        config: Arc<WireGuardOutboundConfig>,
        upstream: UpstreamPath,
        context: EstablishContext,
        cancel: CancellationToken,
        security: crate::security::SecurityContext,
    ) -> Result<Arc<Self>, DispatchError> {
        let windows = cfg!(windows);
        let netstack_config = NetStackConfig {
            mtu: usize::from(config.mtu),
            packet_queue: if windows { 256 } else { 32 },
            tcp_recv_buffer: if windows { 512 * 1024 } else { 128 * 1024 },
            map_tcp_recv_buffer: cfg!(target_vendor = "apple"),
            tcp_send_buffer: if windows { 256 * 1024 } else { 64 * 1024 },
            tcp_ack_delay: windows.then_some(std::time::Duration::from_millis(2)),
            ..Default::default()
        };
        let addresses = ClientAddresses {
            ipv4: config.ipv4,
            ipv6: config.ipv6,
        };
        let ClientNetStackParts {
            packet_sink,
            packet_stream,
            tcp_connector,
            control,
            ..
        } = if windows {
            NetStack::start_client_with_fair_egress(netstack_config, addresses)
        } else {
            NetStack::start_client(netstack_config, addresses)
        }
        .map_err(|_| DispatchError::Other("WireGuard stack initialization failed".into()))?;
        let routes = Arc::new(Routes::new(&config));
        let slots: Arc<[PeerSlot]> = (0..config.peers.len())
            .map(|_| PeerSlot::default())
            .collect();
        let engine = Arc::new(Self {
            security,
            cancel: cancel.clone(),
            tcp: tcp_connector,
            registry: Arc::new(Registry::default()),
            ipv4: config.ipv4,
            ipv6: config.ipv6,
            mtu: usize::from(config.mtu),
            resolution: context.resolution(),
            remote: OnceLock::new(),
            config,
            routes: routes.clone(),
            upstream,
            slots: slots.clone(),
            sink: packet_sink,
            control,
            router: Mutex::new(None),
            retired: TaskTracker::new(),
            admission: Mutex::new(()),
            stop: AsyncMutex::new(()),
        });
        *engine.router.lock().unwrap() = Some(observation::spawn(pump_output(
            packet_stream,
            slots,
            routes,
            cancel,
        )));
        Ok(engine)
    }
    pub fn local(&self, ip: IpAddr) -> Result<IpAddr, DispatchError> {
        match ip {
            IpAddr::V4(_) => self.ipv4.map(IpAddr::V4),
            IpAddr::V6(_) => self.ipv6.map(IpAddr::V6),
        }
        .ok_or(DispatchError::HostUnreachable)
    }

    #[cfg(all(feature = "inbound-http", feature = "tun"))]
    fn bound_http_path(&self, inbound: InboundKind) -> Option<(UpstreamPath, BoundRouteLease)> {
        if self.cancel.is_cancelled()
            || inbound != InboundKind::Tun
            || !self.config.dns.is_empty()
            || self.config.refresh_server_ip_interval != 0
        {
            return None;
        }
        let [peer] = self.config.peers.as_slice() else {
            return None;
        };
        let server = crate::outbound::server_destination(&peer.address, peer.port).ok()?;
        self.upstream
            .for_server(&server, false)
            .acquire_bound_http_route(&server)
    }

    #[cfg(all(feature = "inbound-http", feature = "tun"))]
    pub(super) fn ready_bound_http(&self, ip: IpAddr) -> Option<(Arc<Channel>, BoundHttpRoute)> {
        self.local(ip).ok()?;
        let slot = &self.slots[self.routes.select(ip)?];
        let channel = slot.current.lock().unwrap().as_ref()?.clone();
        // Ready refers to the Noise handshake on this Channel's actual socket.
        let route = channel.bound_http.as_ref()?.clone();
        if !channel.is_ready() {
            return None;
        }
        let current = self
            .bound_http_path(InboundKind::Tun)
            .map(|(_, lease)| lease);
        if !current.as_ref().is_some_and(|lease| route.same(lease))
            || route.verify_current().is_err()
        {
            channel.cancel.cancel();
            return None;
        }
        (channel.is_ready() && !self.cancel.is_cancelled()).then_some((channel, route))
    }

    pub async fn peer(
        &self,
        ip: IpAddr,
        session: DatagramSession,
        context: &EstablishContext,
    ) -> Result<Arc<Channel>, DispatchError> {
        self.local(ip)?;
        let index = self
            .routes
            .select(ip)
            .ok_or(DispatchError::HostUnreachable)?;
        let slot = &self.slots[index];
        let channel = tokio::select! {biased;()=self.cancel.cancelled()=>return Err(DispatchError::NotAllowed),result=context.run("WireGuard peer initialize",async{
            let _gate=slot.gate.lock().await;let mut current=slot.current.lock().unwrap();
            if let Some(channel)=current.as_ref().filter(|c|!c.cancel.is_cancelled()){return Ok(channel.clone());}
            let _admission=self.admission.lock().unwrap();if self.cancel.is_cancelled(){return Err(DispatchError::NotAllowed);}
            if let Some(old)=current.take(){self.retired.spawn(observation::task(async move{old.stop().await;}));}
            let upstream=self.upstream.clone();
            #[cfg(all(feature = "inbound-http", feature = "tun"))]
            let (upstream, bound_http) = self
                .bound_http_path(session.inbound)
                .map_or((upstream, None), |(path, route)| (path, Some(Arc::new(route))));
            let channel=Channel::start(self.config.clone(),index,upstream,session,context.clone(),self.cancel.child_token(),self.sink.clone(),self.registry.clone(),self.routes.clone(),
                #[cfg(all(feature = "inbound-http", feature = "tun"))]
                bound_http);
            *current=Some(channel.clone());Ok(channel)
        })=>result?};
        channel.wait_ready(context).await?;
        self.refresh_active(context).await;
        channel.wait_ready(context).await?;
        Ok(channel)
    }
    async fn refresh_active(&self, context: &EstablishContext) {
        let interval = self.config.refresh_server_ip_interval;
        if interval == 0 {
            return;
        }
        // A business call can refresh every live peer, including one whose
        // route has not recently carried traffic. Unused peers stay lazy.
        let channels = self
            .slots
            .iter()
            .filter_map(|slot| {
                slot.current
                    .lock()
                    .unwrap()
                    .as_ref()
                    .filter(|channel| channel.is_ready())
                    .cloned()
            })
            .collect::<Vec<_>>();
        futures_util::future::join_all(
            channels
                .iter()
                .map(|channel| channel.refresh_if_due(interval, context)),
        )
        .await;
    }

    pub async fn stop(&self) {
        let _stop = self.stop.lock().await;
        {
            let _admission = self.admission.lock().unwrap();
            self.cancel.cancel();
            self.retired.close();
        }
        if let Some(remote) = self.remote.get() {
            remote.shutdown().await;
        }
        let channels = self
            .slots
            .iter()
            .filter_map(|slot| slot.current.lock().unwrap().take())
            .collect::<Vec<_>>();
        for channel in channels {
            channel.stop().await;
        }
        self.retired.wait().await;
        let router = self.router.lock().unwrap().take();
        if let Some(router) = router {
            let _ = router.await;
        }
        self.control.stop().await;
    }
}
impl Drop for Engine {
    fn drop(&mut self) {
        if let Some(remote) = self.remote.get() {
            remote.begin_shutdown();
        }
        self.cancel.cancel();
        self.control.cancel();
        if let Some(router) = self.router.get_mut().unwrap().take() {
            router.abort();
        }
    }
}
async fn pump_output(
    mut packets: PacketStream,
    slots: Arc<[PeerSlot]>,
    routes: Arc<Routes>,
    cancel: CancellationToken,
) {
    #[cfg(windows)]
    packets.defer_receive_notifications();
    loop {
        let packet = tokio::select! {biased;()=cancel.cancelled()=>break,packet=packets.recv()=>match packet{Some(p)=>p,None=>break}};
        let mut next = Some(packet);
        #[cfg(windows)]
        let mut batch = 0usize;
        while let Some(packet) = next.take() {
            #[cfg(windows)]
            {
                batch += 1;
            }
            if let Some((_, dst)) = peer::addresses(packet.data())
                && let Some(index) = routes.select(dst)
            {
                let pending = {
                    let current = slots[index].current.lock().unwrap();
                    if let Some(channel) = current.as_ref().filter(|c| c.is_ready()) {
                        match channel.tx.try_send(packet) {
                            Err(tokio::sync::mpsc::error::TrySendError::Full(packet)) => {
                                Some((channel.clone(), packet))
                            }
                            _ => None,
                        }
                    } else {
                        None
                    }
                };
                if let Some((channel, packet)) = pending {
                    #[cfg(windows)]
                    packets.flush_receive_notification();
                    // Keep only this Full packet and its original peer generation.
                    // One peer can wait for space; multiple peers get one cooperative
                    // handoff so a full peer cannot block a sibling.
                    let offer = async {
                        let send = channel.tx.send(packet);
                        if slots.len() == 1 {
                            let _ = send.await;
                            return;
                        }
                        tokio::pin!(send);
                        if futures_util::poll!(send.as_mut()).is_ready() {
                            return;
                        }
                        tokio::task::yield_now().await;
                        let _ = futures_util::poll!(send.as_mut());
                    };
                    tokio::select! { biased;
                        () = cancel.cancelled() => {
                            cancel.cancel();
                            return;
                        }
                        () = channel.cancel.cancelled() => {},
                        () = offer => {},
                    }
                    break;
                }
            }
            #[cfg(windows)]
            if batch < 32 && !cancel.is_cancelled() {
                next = packets.try_recv().ok();
            }
        }
        #[cfg(windows)]
        packets.flush_receive_notification();
    }
    cancel.cancel();
}

#[cfg(all(
    test,
    target_vendor = "apple",
    feature = "inbound-http",
    feature = "tun"
))]
#[tokio::test]
async fn wireguard_bound_http_uses_only_the_ready_channel_generation() {
    use super::WireGuardOutbound;
    use crate::{
        config::EgressOptions,
        dialer::Dialer,
        outbound::OutboundConnector,
        session::{Destination, InboundMetadata, StreamSession},
    };

    let dialer = Dialer::default().with_egress(&EgressOptions {
        interface: Some("lo0".into()),
        ..Default::default()
    });
    let node = Arc::new(
        WireGuardOutbound::new_with_path(
            &super::tests::config(),
            UpstreamPath::LazyDirect { dialer },
        )
        .unwrap(),
    );
    let context = EstablishContext::default();
    let engine = node.engine(&context).await.unwrap();
    let session = StreamSession {
        inbound: InboundKind::Tun,
        source: "198.18.0.2:31000".parse().unwrap(),
        destination: Destination::Ip("10.0.0.1:443".parse().unwrap()),
        metadata: InboundMetadata::new(443),
        sniffed_domain: None,
    };
    let prepare = |inbound| {
        node.clone().prepare_bound_http_tcp(
            StreamSession {
                inbound,
                ..session.clone()
            },
            context.clone(),
        )
    };
    let slot = &engine.slots[0].current;
    let (ordinary, _) = Channel::memory_ready(engine.cancel.child_token());
    *slot.lock().unwrap() = Some(ordinary);
    assert!(prepare(InboundKind::Tun).is_none());

    let (_, lease) = engine.bound_http_path(InboundKind::Tun).unwrap();
    let install = |route| {
        let (mut channel, _) = Channel::memory_ready(engine.cancel.child_token());
        Arc::get_mut(&mut channel).unwrap().bound_http = Some(Arc::new(route));
        if let Some(old) = slot.lock().unwrap().replace(channel.clone()) {
            old.cancel.cancel();
        }
        channel
    };
    install(lease.clone());
    let first = prepare(InboundKind::Tun).unwrap();
    let same = prepare(InboundKind::Tun).unwrap();
    assert!(first.reuse_key().unwrap().same(same.reuse_key().unwrap()));
    assert!(prepare(InboundKind::Http).is_none());

    install(lease.clone());
    let replacement = prepare(InboundKind::Tun).unwrap();
    assert!(
        !first
            .reuse_key()
            .unwrap()
            .same(replacement.reuse_key().unwrap())
    );
    assert!(matches!(
        first.connect().await,
        Err(DispatchError::NotAllowed)
    ));

    let (peer, idx) = lease.apple_binding();
    let stale = install(BoundRouteLease::from_apple((peer, idx.wrapping_add(1))));
    assert!(prepare(InboundKind::Tun).is_none());
    assert!(stale.cancel.is_cancelled());
    node.shutdown().await;
    assert!(prepare(InboundKind::Tun).is_none());
}

#[cfg(all(target_vendor = "apple", feature = "inbound-http", feature = "tun"))]
#[tokio::test]
async fn wireguard_bound_http_route_loss_still_cancels_stale_channel_via_dispatcher() {
    use super::WireGuardOutbound;
    use crate::{
        config::EgressOptions,
        dialer::Dialer,
        dispatch::Dispatcher,
        outbound::{ConnectorDispatcher, OutboundConnector},
        session::{Destination, InboundMetadata, StreamSession},
    };

    let dialer = Dialer::default().with_egress(&EgressOptions {
        interface: Some("lo0".into()),
        ..Default::default()
    });
    let node = Arc::new(
        WireGuardOutbound::new_with_path(
            &super::tests::config(),
            UpstreamPath::LazyDirect {
                dialer: dialer.clone(),
            },
        )
        .unwrap(),
    );
    let adapted = ConnectorDispatcher::new(node.clone());
    let context = EstablishContext::default();
    let engine = node.engine(&context).await.unwrap();
    let (_, lease) = engine.bound_http_path(InboundKind::Tun).unwrap();
    let (mut channel, _) = Channel::memory_ready(engine.cancel.child_token());
    Arc::get_mut(&mut channel).unwrap().bound_http = Some(Arc::new(lease));
    *engine.slots[0].current.lock().unwrap() = Some(channel.clone());

    let session = StreamSession {
        inbound: InboundKind::Tun,
        source: "198.18.0.2:31001".parse().unwrap(),
        destination: Destination::Ip("10.0.0.1:443".parse().unwrap()),
        metadata: InboundMetadata::new(443),
        sniffed_domain: None,
    };
    assert!(Dispatcher::may_prepare_bound_http_leaf(&adapted));
    assert!(
        Dispatcher::prepare_http_tcp(&adapted, session.clone())
            .await
            .unwrap()
            .is_some()
    );

    // Revoking the bound route must not short-circuit leaf preparation before
    // ready_bound_http can cancel the stale WireGuard channel.
    dialer.begin_shutdown();
    assert!(Dispatcher::may_prepare_bound_http_leaf(&adapted));
    assert!(
        Dispatcher::prepare_http_tcp(&adapted, session)
            .await
            .unwrap()
            .is_none()
    );
    assert!(channel.cancel.is_cancelled());

    node.shutdown().await;
    assert!(!Dispatcher::may_prepare_bound_http_leaf(&adapted));
}

#[cfg(test)]
pub(super) fn pending_memory_pump(
    packets: PacketStream,
    channel: Arc<Channel>,
    routes: Arc<Routes>,
    cancel: CancellationToken,
) -> impl std::future::Future<Output = ()> {
    let slot = PeerSlot::default();
    *slot.current.lock().unwrap() = Some(channel);
    pump_output(packets, vec![slot].into(), routes, cancel)
}

#[cfg(test)]
mod full_handoff_memory_tests {
    use super::*;
    use bytes::Bytes;
    use futures_util::task::noop_waker;
    use std::{
        future::Future,
        net::SocketAddr,
        task::{Context, Poll, Wake, Waker},
        time::Duration,
    };
    use tokio::sync::Notify;
    use vole_netstack::Packet;

    #[derive(Default)]
    struct PumpWake(Notify);
    impl Wake for PumpWake {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.notify_one();
        }
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Case {
        Release,
        StillFull,
        PeerStop,
        GlobalStop,
    }

    fn is_syn(packet: &Packet, destination: SocketAddr) -> bool {
        let bytes = packet.data();
        if bytes.len() < 40 || bytes[0] >> 4 != 4 || bytes[9] != 6 {
            return false;
        }
        let offset = usize::from(bytes[0] & 15) * 4;
        offset >= 20
            && bytes.len() >= offset + 20
            && peer::addresses(bytes).is_some_and(|(_, dst)| dst == destination.ip())
            && u16::from_be_bytes([bytes[offset + 2], bytes[offset + 3]]) == destination.port()
            && bytes[offset + 13] & 0x17 == 2
    }

    async fn exercise(case: Case, single_peer: bool) -> usize {
        let first: SocketAddr = "10.0.0.1:443".parse().unwrap();
        let other: SocketAddr = "10.1.0.1:443".parse().unwrap();
        let mut config = super::super::tests::config();
        config.routes = vec![
            (
                crate::config::IpCidr {
                    network: first.ip(),
                    prefix_len: 32,
                },
                0,
            ),
            (
                crate::config::IpCidr {
                    network: other.ip(),
                    prefix_len: 32,
                },
                1,
            ),
        ];
        if single_peer {
            config.routes.truncate(1);
        }
        let routes = Arc::new(Routes::new(&config));
        assert_eq!(routes.select(first.ip()), Some(0));
        assert_eq!(routes.select(other.ip()), (!single_peer).then_some(1));
        let cancel = CancellationToken::new();
        let (a, mut a_rx) = Channel::memory_ready(cancel.child_token());
        let (b, mut b_rx) = Channel::memory_ready(cancel.child_token());
        let slots: Arc<[PeerSlot]> = if single_peer {
            vec![PeerSlot::default()].into()
        } else {
            vec![PeerSlot::default(), PeerSlot::default()].into()
        };
        *slots[0].current.lock().unwrap() = Some(a.clone());
        if !single_peer {
            *slots[1].current.lock().unwrap() = Some(b.clone());
        }
        let filler = Packet::new(Bytes::from_static(b"existing-queued-packet"));
        for _ in 0..32 {
            a.tx.try_send(filler.clone()).unwrap();
        }
        assert!(a.is_ready() && b.is_ready());
        assert_eq!(
            a.tx.capacity(),
            0,
            "fixture did not fill the actual 32-slot peer"
        );
        let ClientNetStackParts {
            packet_sink,
            packet_stream,
            tcp_connector,
            control,
            stats,
        } = NetStack::start_client(
            NetStackConfig {
                mtu: 1408,
                packet_queue: 32,
                ..Default::default()
            },
            ClientAddresses {
                ipv4: config.ipv4,
                ipv6: None,
            },
        )
        .unwrap();
        let wake = Arc::new(PumpWake::default());
        let waker = Waker::from(wake.clone());
        let mut cx = Context::from_waker(&waker);
        let caller = noop_waker();
        let mut caller_cx = Context::from_waker(&caller);
        let mut pump = Box::pin(pump_output(
            packet_stream,
            slots.clone(),
            routes,
            cancel.clone(),
        ));
        assert!(
            pump.as_mut().poll(&mut cx).is_pending(),
            "fixture empty pump ended"
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let mut connect = Box::pin(tcp_connector.connect(first, deadline));
        let mut connect_other = Box::pin(tcp_connector.connect(other, deadline));
        assert!(
            connect.as_mut().poll(&mut caller_cx).is_pending(),
            "fixture TCP connect did not pend"
        );
        tokio::time::timeout(Duration::from_secs(2), wake.0.notified())
            .await
            .expect("fixture never emitted the first SYN into PacketStream");

        // Current-thread runtime: no await from the packet-ready barrier through
        // the captured result. The netstack cannot run again to retransmit here.
        let single_socket = stats.snapshot().active_tcp == 1;
        let first_pending = pump.as_mut().poll(&mut cx).is_pending();
        // Keep the actual queue Full across more polls than the multi-peer
        // cooperative offer permits. No await can let TCP retransmit the SYN.
        let retained_pending =
            !single_peer || (0..3).all(|_| pump.as_mut().poll(&mut cx).is_pending());
        let slot_unlocked = slots[0].current.try_lock().is_ok();
        let release_slot = case != Case::StillFull && (!single_peer || case == Case::Release);
        if release_slot {
            assert_eq!(a_rx.try_recv().unwrap(), filler);
        }
        if case == Case::PeerStop {
            a.cancel.cancel();
        }
        if case == Case::GlobalStop {
            cancel.cancel();
        }
        let after = if first_pending {
            pump.as_mut().poll(&mut cx)
        } else {
            Poll::Ready(())
        };
        let already_joined = after.is_ready();
        let continuing = case == Case::GlobalStop || after.is_pending();
        let global_joined = case != Case::GlobalStop || already_joined;
        let mut seen = Vec::new();
        while let Ok(packet) = a_rx.try_recv() {
            seen.push(packet);
        }
        let admitted = seen.iter().filter(|packet| is_syn(packet, first)).count();
        let fifo = seen.iter().take_while(|packet| **packet == filler).count()
            == if release_slot { 31 } else { 32 };
        let exact_packets = seen
            .iter()
            .all(|packet| *packet == filler || is_syn(packet, first));
        // Do not free a Full peer and accidentally admit A while testing B.
        if case == Case::StillFull && !single_peer {
            for packet in seen.iter().cloned() {
                a.tx.try_send(packet).unwrap();
            }
        }
        let mut other_progress = true;
        if !single_peer && matches!(case, Case::StillFull | Case::PeerStop) {
            // Re-arm PacketStream with a fresh waker after A's offer ended;
            // an old deferred yield wake cannot impersonate B's output barrier.
            let sibling_wake = Arc::new(PumpWake::default());
            let sibling_waker = Waker::from(sibling_wake.clone());
            let mut sibling_cx = Context::from_waker(&sibling_waker);
            assert!(
                pump.as_mut().poll(&mut sibling_cx).is_pending(),
                "fixture sibling re-arm ended pump"
            );
            assert!(
                connect_other.as_mut().poll(&mut caller_cx).is_pending(),
                "fixture sibling connect did not pend"
            );
            tokio::time::timeout(Duration::from_secs(2), sibling_wake.0.notified())
                .await
                .expect("fixture never emitted the sibling SYN");
            for _ in 0..4 {
                let _ = pump.as_mut().poll(&mut sibling_cx);
            }
            let mut sibling = Vec::new();
            while let Ok(packet) = b_rx.try_recv() {
                sibling.push(packet);
            }
            other_progress = sibling.iter().any(|packet| is_syn(packet, other));
        }
        cancel.cancel();
        let joined = already_joined || pump.as_mut().poll(&mut cx).is_ready();
        drop((pump, connect, connect_other));
        a.stop().await;
        b.stop().await;
        control.stop().await;
        let sockets_released = stats.snapshot().active_tcp == 0;
        drop((a_rx, b_rx, slots, a, b, tcp_connector, packet_sink));
        assert!(
            joined && global_joined && sockets_released,
            "fixture did not join/release: {case:?}"
        );
        assert!(
            single_socket
                && first_pending
                && retained_pending
                && continuing
                && slot_unlocked
                && fifo
                && exact_packets,
            "fixture/lock/FIFO boundary failed: {case:?}"
        );
        assert!(
            other_progress,
            "still-full/stopped peer blocked a sibling: {case:?}"
        );
        if case != Case::Release {
            assert_eq!(
                admitted, 0,
                "full/cancelled peer unexpectedly admitted A: {case:?}"
            );
        }
        admitted
    }

    #[tokio::test(flavor = "current_thread")]
    async fn full_packet_gets_one_cooperative_handoff_without_blocking_stop_or_sibling() {
        let admitted = exercise(Case::Release, false).await;
        for case in [Case::StillFull, Case::PeerStop, Case::GlobalStop] {
            exercise(case, false).await;
        }
        assert_eq!(
            admitted, 1,
            "a ready WireGuard peer must retain its Full SYN for one cooperative handoff when one slot opens"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn single_peer_full_packet_waits_for_space_without_blocking_cancel_or_release() {
        let admitted = exercise(Case::Release, true).await;
        for case in [Case::StillFull, Case::PeerStop, Case::GlobalStop] {
            exercise(case, true).await;
        }
        assert_eq!(
            admitted, 1,
            "a single WireGuard peer must retain the original Full SYN until a slot opens"
        );
    }
}
