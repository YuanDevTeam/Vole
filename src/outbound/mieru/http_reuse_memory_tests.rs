//! Query real Mieru constructors without opening a carrier, socket or resolver.
use super::*;
use crate::{
    config::{Config, EgressOptions, IpVersion, MieruHandshake, MieruMultiplexing},
    dialer::{Dialer, ResolvedEndpoint},
    outbound::{SelectUpstream, SelectUpstreamMember},
    routing::GroupSelection,
};
use std::sync::Arc;

fn server() -> Destination {
    Destination::Ip("192.0.2.10:443".parse().unwrap())
}
fn direct(dialer: Dialer) -> UpstreamPath {
    UpstreamPath::LazyDirect { dialer }
}
fn endpoint() -> ResolvedEndpoint {
    ResolvedEndpoint {
        logical_host: "192.0.2.10".into(),
        port: 443,
        addresses: vec!["192.0.2.10:443".parse().unwrap()],
    }
}
fn config(transport: &str) -> MieruOutboundConfig {
    let parsed = Config::parse_yaml(
        format!(
            "proxies:\n  - name: memory\n    type: mieru\n    server: 192.0.2.10\n    port: 443\n    username: synthetic-user\n    password: synthetic-password\n    transport: {transport}\n    udp: true\n"
        ).as_bytes(),
    ).unwrap();
    let crate::config::ProxyProtocol::Mieru(config) = &parsed.proxies[0].protocol else {
        panic!("Mieru memory configuration")
    };
    config.clone()
}
fn outbound(config: &MieruOutboundConfig, path: UpstreamPath) -> MieruOutbound {
    MieruOutbound::new(config, path, 32 * 1024).unwrap()
}

#[test]
fn mieru_real_factory_static_path_keeps_fixed_pattern_and_mode_identity() {
    // Mux policy controls carrier allocation; a held business stream retains
    // the same factory, target and cancellation owner in every mode.
    for transport in ["TCP", "UDP"] {
        for multiplexing in [
            MieruMultiplexing::Off,
            MieruMultiplexing::Low,
            MieruMultiplexing::Middle,
            MieruMultiplexing::High,
        ] {
            for handshake in [MieruHandshake::Standard, MieruHandshake::NoWait] {
                for pattern in [None, Some("CAc=".to_owned())] {
                    let mut config = config(transport);
                    config.multiplexing = multiplexing;
                    config.handshake_mode = handshake;
                    config.traffic_pattern = pattern;
                    let node = outbound(&config, direct(Dialer::default()));
                    assert!(node.permits_http_tcp_reuse());
                    node.begin_shutdown();
                    assert!(!node.permits_http_tcp_reuse());
                }
            }
        }
        assert!(
            outbound(
                &config(transport),
                UpstreamPath::direct(endpoint(), Dialer::default())
            )
            .permits_http_tcp_reuse()
        );
    }
}

struct Opaque;
#[async_trait]
impl OutboundConnector for Opaque {
    async fn connect_stream(
        &self,
        _: StreamSession,
        _: &EstablishContext,
    ) -> Result<ConnectedStream, DispatchError> {
        panic!("structural proof must not open opaque IO")
    }
    async fn open_datagram(
        &self,
        _: DatagramRequest,
        _: &EstablishContext,
    ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
        panic!("structural proof must not open opaque datagrams")
    }
}

struct MustNotProtect;
impl crate::dialer::SocketProtector for MustNotProtect {
    fn protect(&self, _: i32) -> io::Result<()> {
        panic!("structural proof must not allocate a physical socket")
    }
}

#[test]
fn mieru_factory_rejects_endpoint_selection_groups_and_stopped_dependencies() {
    for transport in ["TCP", "UDP"] {
        let baseline = config(transport);
        let mut range = baseline.clone();
        range.port_end += 1;
        assert!(!outbound(&range, direct(Dialer::default())).permits_http_tcp_reuse());
        let mut named = baseline.clone();
        named.address = "dynamic.memory.invalid".into();
        assert!(!outbound(&named, direct(Dialer::default())).permits_http_tcp_reuse());
        let mut mismatch = endpoint();
        mismatch.addresses.push("192.0.2.11:443".parse().unwrap());
        assert!(
            !outbound(&baseline, UpstreamPath::direct(mismatch, Dialer::default()))
                .permits_http_tcp_reuse()
        );
        let selection = Arc::new(GroupSelection::new(0));
        let group = UpstreamPath::Group {
            server: server(),
            group: Arc::new(SelectUpstream::new(
                selection.clone(),
                vec![SelectUpstreamMember::Direct, SelectUpstreamMember::Reject],
            )),
            endpoint: Some(endpoint()),
            dialer: Dialer::default(),
        };
        let grouped = outbound(&baseline, group);
        assert!(!grouped.permits_http_tcp_reuse());
        selection.store(1, std::sync::atomic::Ordering::Release);
        assert!(!grouped.permits_http_tcp_reuse());
        assert!(
            !outbound(&baseline, UpstreamPath::proxy(Arc::new(Opaque))).permits_http_tcp_reuse()
        );
        let egress = EgressOptions {
            interface: Some("memory-interface".into()),
            ..Default::default()
        };
        for dialer in [
            #[cfg(not(target_vendor = "apple"))]
            Dialer::default().with_mptcp(true),
            Dialer::default().with_ip_version(IpVersion::Ipv4),
            Dialer::default().with_source_ip("192.0.2.20".parse().unwrap()),
            Dialer::default().with_protector(Arc::new(MustNotProtect)),
            Dialer::default().with_egress(&egress),
        ] {
            assert!(!outbound(&baseline, direct(dialer)).permits_http_tcp_reuse());
        }
        let dialer = Dialer::default();
        let node = outbound(&baseline, direct(dialer.clone()));
        assert!(node.permits_http_tcp_reuse());
        dialer.begin_shutdown();
        assert!(!node.permits_http_tcp_reuse());
    }
}

#[cfg(feature = "outbound-socks5")]
#[test]
fn mieru_tcp_graph_proof_does_not_authorize_the_same_proxied_udp_carrier() {
    let parsed = Config::parse_yaml(
        b"proxies: [{name: upstream, type: socks5, server: 192.0.2.20, port: 1080, udp: true}]",
    )
    .unwrap();
    let crate::config::ProxyProtocol::Socks5(config) = &parsed.proxies[0].protocol else {
        panic!("SOCKS5 memory upstream")
    };
    let upstream = Arc::new(
        crate::outbound::Socks5Outbound::new_with_path(config, direct(Dialer::default())).unwrap(),
    );
    assert!(OutboundConnector::permits_http_tcp_reuse(upstream.as_ref()));
    assert!(
        outbound(&self::config("TCP"), UpstreamPath::proxy(upstream.clone()))
            .permits_http_tcp_reuse()
    );
    assert!(
        !outbound(&self::config("UDP"), UpstreamPath::proxy(upstream)).permits_http_tcp_reuse()
    );
}

#[cfg(all(
    any(target_vendor = "apple", all(windows, feature = "windows-uwp")),
    feature = "tun"
))]
#[tokio::test]
async fn bound_mieru_plan_tracks_route_lease_and_revokes_on_change() {
    use crate::session::{InboundKind, InboundMetadata};
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    #[cfg(target_vendor = "apple")]
    let dialer = Dialer::default().with_egress(&EgressOptions {
        interface: Some("lo0".into()),
        ..Default::default()
    });
    #[cfg(windows)]
    let (dialer, revoke) = crate::windows::route_epoch::memory_dialer();
    let session = StreamSession {
        inbound: InboundKind::Tun,
        source: "198.18.0.2:31000".parse().unwrap(),
        destination: Destination::Ip("192.0.2.20:443".parse().unwrap()),
        metadata: InboundMetadata::new(443),
        sniffed_domain: None,
    };
    let plan = |node: &Arc<MieruOutbound>, session: StreamSession| {
        node.clone()
            .prepare_bound_http_tcp(session, EstablishContext::default())
    };
    let fixed = config("UDP");
    let node = Arc::new(outbound(&fixed, direct(dialer.clone())));
    assert!(node.supports_bound_http_tcp());
    let first = plan(&node, session.clone()).unwrap();
    let second = plan(&node, session.clone()).unwrap();
    assert!(first.reuse_key().unwrap().same(second.reuse_key().unwrap()));

    let sibling = Arc::new(outbound(&fixed, direct(dialer.clone())));
    let third = plan(&sibling, session.clone()).unwrap();
    assert!(!first.reuse_key().unwrap().same(third.reuse_key().unwrap()));

    let mut non_tun = session.clone();
    non_tun.inbound = InboundKind::Http;
    assert!(plan(&node, non_tun).is_none());

    let pattern = |enabled: u8, delay: u8| {
        // Delayed TCP control fragmentation and rotating LE32 DATA.
        STANDARD.encode([0x1a, 4, 8, enabled, 16, delay, 0x32, 4, 8, 1, 16, 7])
    };
    let mut tcp_pattern = config("TCP");
    tcp_pattern.traffic_pattern = Some(pattern(1, 1));
    let patterned = Arc::new(outbound(&tcp_pattern, direct(dialer.clone())));
    assert!(patterned.supports_bound_http_tcp());
    let patterned_first = plan(&patterned, session.clone()).unwrap();
    let patterned_second = plan(&patterned, session.clone()).unwrap();
    assert!(
        patterned_first
            .reuse_key()
            .unwrap()
            .same(patterned_second.reuse_key().unwrap())
    );
    assert!(
        !first
            .reuse_key()
            .unwrap()
            .same(patterned_first.reuse_key().unwrap())
    );

    let mut udp_pattern = fixed.clone();
    udp_pattern.traffic_pattern = Some(pattern(1, 1));
    let patterned_udp = Arc::new(outbound(&udp_pattern, direct(dialer.clone())));
    assert!(patterned_udp.supports_bound_http_tcp());
    let udp_first = plan(&patterned_udp, session.clone()).unwrap();
    let udp_second = plan(&patterned_udp, session.clone()).unwrap();
    assert!(
        udp_first
            .reuse_key()
            .unwrap()
            .same(udp_second.reuse_key().unwrap())
    );
    assert!(
        !first
            .reuse_key()
            .unwrap()
            .same(udp_first.reuse_key().unwrap())
    );

    let mut range = fixed.clone();
    range.port_end += 1;
    let mut no_wait = tcp_pattern.clone();
    no_wait.handshake_mode = MieruHandshake::NoWait;
    let mut no_delay = tcp_pattern.clone();
    no_delay.traffic_pattern = Some(pattern(1, 0));
    let mut disabled = tcp_pattern;
    disabled.traffic_pattern = Some(pattern(0, 1));
    for ineligible in [range, config("TCP"), no_wait, no_delay, disabled] {
        let excluded = Arc::new(outbound(&ineligible, direct(dialer.clone())));
        assert!(!excluded.supports_bound_http_tcp());
        assert!(plan(&excluded, session.clone()).is_none());
    }

    node.begin_shutdown();
    assert!(!node.supports_bound_http_tcp());
    assert!(plan(&node, session.clone()).is_none());
    #[cfg(windows)]
    assert!(!first.reuse_key().unwrap().same(second.reuse_key().unwrap()));
    assert!(first.connect().await.is_err());

    #[cfg(target_vendor = "apple")]
    dialer.begin_shutdown();
    #[cfg(windows)]
    revoke.cancel();
    assert!(!sibling.supports_bound_http_tcp());
    assert!(!patterned.supports_bound_http_tcp());
    assert!(!patterned_udp.supports_bound_http_tcp());
    assert!(plan(&sibling, session.clone()).is_none());
    assert!(plan(&patterned, session).is_none());
    #[cfg(windows)]
    assert!(
        !patterned_first
            .reuse_key()
            .unwrap()
            .same(patterned_second.reuse_key().unwrap())
    );
    assert!(patterned_first.connect().await.is_err());
}
