use crate::session::{Datagram, InboundKind};
use bytes::Bytes;
use std::future::pending;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::Semaphore,
};

use super::*;

#[cfg(all(feature = "inbound-http", feature = "tun"))]
#[tokio::test]
async fn bound_http_plan_opens_only_when_consumed() {
    let openings = Arc::new(AtomicUsize::new(0));
    let key = HttpTcpReuseKey::new(1_u32);
    let prepare = || {
        let openings = openings.clone();
        BoundHttpTcpPlan::new(key.clone(), move || {
            openings.fetch_add(1, Ordering::Relaxed);
            std::future::ready(Err::<BoxStream, _>(DispatchError::NotAllowed))
        })
    };

    let unused = prepare();
    assert!(unused.reuse_key().unwrap().same(&key));
    drop(unused);
    assert_eq!(openings.load(Ordering::Relaxed), 0);
    assert!(matches!(
        Box::new(prepare()).connect().await,
        Err(DispatchError::NotAllowed)
    ));
    assert_eq!(openings.load(Ordering::Relaxed), 1);
}

#[cfg(feature = "outbound-hysteria2")]
#[tokio::test]
async fn authenticated_continuation_keeps_group_choice_but_has_a_new_io_deadline() {
    let selection = Arc::new(GroupSelection::new(0));
    let path = selected_path(
        selection.clone(),
        vec![
            SelectUpstreamMember::Proxy(Arc::new(MarkedConnector {
                marker: 1,
                ..Default::default()
            })),
            SelectUpstreamMember::Proxy(Arc::new(MarkedConnector {
                marker: 2,
                ..Default::default()
            })),
        ],
    );
    let context = EstablishContext::with_timeout(Duration::from_millis(1));
    let request = DatagramRequest::new(DatagramSession::new(
        InboundKind::InternalMeasure,
        test_session().source,
    ));
    let mut initial = path.open_datagram(request.clone(), &context).await.unwrap();
    assert_eq!(initial.receive().await.unwrap().payload[0], 1);
    tokio::time::sleep(Duration::from_millis(2)).await;
    selection.store(1, Ordering::Release);
    let continuation = context.authenticated_continuation();
    assert!(context.deadline() < Instant::now());
    assert!(continuation.deadline() > Instant::now());
    let mut old = path
        .open_datagram(request.clone(), &continuation)
        .await
        .unwrap();
    assert_eq!(old.receive().await.unwrap().payload[0], 1);
    let mut new = path
        .open_datagram(request, &EstablishContext::default())
        .await
        .unwrap();
    assert_eq!(new.receive().await.unwrap().payload[0], 2);
}

struct UnreachableConnector;

#[derive(Default)]
struct MarkedConnector {
    marker: u8,
    calls: Mutex<Vec<(Destination, Instant)>>,
    budgets: Mutex<Vec<u16>>,
    sends: Arc<AtomicUsize>,
    gate: Option<Arc<Semaphore>>,
    reject_udp: bool,
}

#[async_trait]
impl OutboundConnector for MarkedConnector {
    async fn connect_stream(
        &self,
        session: StreamSession,
        context: &EstablishContext,
    ) -> Result<ConnectedStream, DispatchError> {
        self.calls
            .lock()
            .unwrap()
            .push((session.destination.clone(), context.deadline()));
        if let Some(gate) = &self.gate {
            context
                .run("test gated upstream", async {
                    gate.acquire().await.unwrap().forget();
                    Ok(())
                })
                .await?;
        }
        let (client, mut peer) = tokio::io::duplex(16);
        peer.write_all(&[self.marker; 2]).await.unwrap();
        Ok(ConnectedStream {
            io: Box::new(client),
            effective_peer: session.destination,
        })
    }

    async fn open_datagram(
        &self,
        request: DatagramRequest,
        _context: &EstablishContext,
    ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
        self.budgets
            .lock()
            .unwrap()
            .push(request.max_response_payload_size());
        if self.reject_udp {
            return Err(DispatchError::NotAllowed);
        }
        Ok(Box::new(MarkedDatagrams {
            marker: self.marker,
            sends: self.sends.clone(),
        }))
    }
}

struct MarkedDatagrams {
    marker: u8,
    sends: Arc<AtomicUsize>,
}

#[async_trait]
impl DatagramTransport for MarkedDatagrams {
    fn supports_shared_destinations(&self) -> bool {
        false
    }

    async fn send(&mut self, _datagram: Datagram) -> Result<(), DispatchError> {
        self.sends.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    async fn receive(&mut self) -> Result<Datagram, DispatchError> {
        Ok(Datagram {
            remote: test_session().destination,
            payload: Bytes::from(vec![self.marker]),
            sniffed_domain: None,
        })
    }
}

fn test_session() -> StreamSession {
    StreamSession {
        metadata: Default::default(),
        inbound: InboundKind::Http,
        source: "127.0.0.1:10000".parse().unwrap(),
        destination: Destination::domain("business.invalid", 443).unwrap(),
        sniffed_domain: None,
    }
}

#[cfg(all(windows, feature = "outbound-vless"))]
#[tokio::test]
async fn windows_tun_upload_hint_only_follows_successful_routed_tun() {
    use crate::{dispatch::windows_tun_upload::capture, outbound::RejectOutbound};

    let capable = Arc::new(MarkedConnector::default());
    let selected =
        ConnectorDispatcher::new(capable.clone()).with_windows_tun_upload_buffer(Some(16 * 1024));
    let ordinary = ConnectorDispatcher::new(capable.clone());
    let rejected = Arc::new(RejectOutbound::default());
    rejected.begin_shutdown();
    let failing =
        ConnectorDispatcher::new(rejected).with_windows_tun_upload_buffer(Some(16 * 1024));
    let tun = StreamSession {
        inbound: InboundKind::Tun,
        ..test_session()
    };

    let ((tun_result, hint), (ordinary_result, ordinary_hint)) = tokio::join!(
        capture(selected.connect_tcp(tun.clone())),
        capture(ordinary.connect_tcp(tun.clone())),
    );
    assert!(tun_result.is_ok());
    assert_eq!(hint, Some(16 * 1024));
    assert!(ordinary_result.is_ok());
    assert_eq!(ordinary_hint, None);
    assert_eq!(capture(selected.connect_tcp(test_session())).await.1, None);
    let (result, hint) = capture(failing.connect_tcp(tun.clone())).await;
    assert!(matches!(result, Err(DispatchError::NotAllowed)));
    assert_eq!(hint, None);

    let context = EstablishContext::default();
    let (upstream, upstream_hint) = capture(capable.connect_stream(tun, &context)).await;
    assert!(upstream.is_ok());
    assert_eq!(upstream_hint, None);
}

fn test_request() -> DatagramRequest {
    DatagramRequest::new(DatagramSession::new(
        InboundKind::Tun,
        test_session().source,
    ))
    .with_max_response_payload_size(1714)
}

fn selected_path(
    selection: Arc<GroupSelection>,
    members: Vec<SelectUpstreamMember>,
) -> UpstreamPath {
    UpstreamPath::Group {
        server: Destination::domain("server.example", 443).unwrap(),
        group: Arc::new(SelectUpstream::new(selection, members)),
        endpoint: None,
        dialer: Dialer::default(),
    }
}

#[cfg(all(
    target_vendor = "apple",
    any(
        feature = "outbound-masque",
        feature = "outbound-wireguard",
        feature = "outbound-tuic"
    )
))]
#[tokio::test]
async fn fixed_udp_memory_upstream_scope_keeps_groups_proxies_and_snapshots_original() {
    let peer = "192.0.2.1:443".parse().unwrap();
    for path in [
        UpstreamPath::LazyDirect {
            dialer: Dialer::default(),
        },
        UpstreamPath::Direct {
            endpoint: ResolvedEndpoint {
                logical_host: "192.0.2.1".to_owned(),
                port: 443,
                addresses: vec![peer],
            },
            dialer: Dialer::default(),
        },
    ] {
        let context = EstablishContext::default();
        let mut ordinary = path.open_datagram(test_request(), &context).await.unwrap();
        assert!(ordinary.supports_shared_destinations());
        ordinary.close().await.unwrap();
        let mut fixed = path
            .open_fixed_peer_datagram(test_request(), peer, &context)
            .await
            .unwrap();
        assert!(!fixed.supports_shared_destinations());
        assert_eq!(fixed.payload_budget(&Destination::Ip(peer)).receive(), 1714);
        fixed.close().await.unwrap();
    }
    let proxy = Arc::new(MarkedConnector {
        marker: 17,
        ..Default::default()
    });
    let path = UpstreamPath::Proxy(proxy.clone());
    let mut transport = path
        .open_fixed_peer_datagram(test_request(), peer, &EstablishContext::default())
        .await
        .unwrap();
    assert_eq!(transport.receive().await.unwrap().payload[0], 17);
    assert_eq!(*proxy.budgets.lock().unwrap(), [1714]);
    transport.close().await.unwrap();

    let selection = Arc::new(GroupSelection::new(0));
    let path = selected_path(
        selection.clone(),
        vec![SelectUpstreamMember::Direct, SelectUpstreamMember::Reject],
    );
    let context = EstablishContext::default();
    let mut first = path
        .open_fixed_peer_datagram(test_request(), peer, &context)
        .await
        .unwrap();
    assert!(
        first.supports_shared_destinations(),
        "a group currently choosing DIRECT must stay unconnected"
    );
    first.close().await.unwrap();
    selection.store(1, Ordering::Release);
    let mut pinned = path
        .open_fixed_peer_datagram(test_request(), peer, &context)
        .await
        .unwrap();
    assert!(
        pinned.supports_shared_destinations(),
        "same context keeps its original group snapshot"
    );
    pinned.close().await.unwrap();
    assert!(matches!(
        path.open_fixed_peer_datagram(test_request(), peer, &EstablishContext::default())
            .await,
        Err(DispatchError::NotAllowed)
    ));
}

#[tokio::test]
async fn ingress_sticky_upstream_keeps_source_ip_and_authenticated_user_precedence() {
    struct Carrier(UpstreamPath);
    #[async_trait]
    impl OutboundConnector for Carrier {
        async fn connect_stream(
            &self,
            session: StreamSession,
            context: &EstablishContext,
        ) -> Result<ConnectedStream, DispatchError> {
            assert_eq!(context.source, Some(session.source));
            self.0
                .connect_server(
                    session,
                    &Destination::domain("server.example", 443).unwrap(),
                    context,
                )
                .await
        }
        async fn open_datagram(
            &self,
            request: DatagramRequest,
            context: &EstablishContext,
        ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
            assert_eq!(context.source, Some(request.session.source));
            let continuation = context.authenticated_continuation();
            assert_eq!(continuation.source, context.source);
            #[cfg(feature = "outbound-hysteria2")]
            assert_eq!(
                context.hysteria2_handshake(Duration::from_secs(1))?.source,
                context.source
            );
            #[cfg(feature = "outbound-masque")]
            assert_eq!(context.masque_handshake(1).source, context.source);
            self.0.open_datagram(request, &continuation).await
        }
    }

    for hash_key in ["", "in-user"] {
        let config = crate::config::Config::parse_yaml(
                format!(
                    "mixed-port: 1080\nproxy-groups:\n  - {{name: balance, type: load-balance, strategy: sticky-sessions, hash-key: '{hash_key}', proxies: [DIRECT,REJECT]}}\n"
                )
                .as_bytes(),
            )
            .unwrap();
        let selection = Arc::new(GroupSelection::new(0));
        selection.configure_balance(&config.proxy_groups[0]);
        let server = Destination::domain("server.example", 443).unwrap();
        let sources: [SocketAddr; 3] = [
            "198.51.100.1:10000".parse().unwrap(),
            "198.51.100.2:10000".parse().unwrap(),
            "198.51.100.1:20000".parse().unwrap(),
        ];
        // Pin two address keys to different members without depending on
        // the strategy's random first choice. Restore health afterwards.
        for (index, source) in sources[..2].iter().enumerate() {
            let mut healthy = [None; 2];
            healthy[index] = Some(10);
            selection.balance_health(&healthy);
            assert_eq!(
                selection.choose_for(Some(*source), Some(&server), None),
                index
            );
        }
        selection.balance_health(&[Some(10), Some(10)]);
        let path = selected_path(
            selection.clone(),
            [1, 2]
                .map(|marker| {
                    SelectUpstreamMember::Proxy(Arc::new(MarkedConnector {
                        marker,
                        ..Default::default()
                    }))
                })
                .into(),
        );
        let dispatcher = ConnectorDispatcher::new(Arc::new(Carrier(path)));
        for (source, expected) in sources.into_iter().zip([1, 2, 1]) {
            let mut session = test_session();
            session.source = source;
            let mut stream = dispatcher.connect_tcp(session).await.unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), expected);
            let mut udp = dispatcher
                .open_datagram(DatagramSession::new(InboundKind::Socks5, source))
                .await
                .unwrap();
            assert_eq!(udp.receive().await.unwrap().payload[0], expected);
        }
        if hash_key == "in-user" {
            selection.balance_health(&[None, Some(10)]);
            assert_eq!(
                selection.choose_for(Some(sources[0]), Some(&server), Some("verified")),
                1
            );
            selection.balance_health(&[Some(10), Some(10)]);
            for source in sources {
                let mut session = test_session();
                session.source = source;
                session.metadata.user = Some(Arc::from("verified"));
                let udp_session = DatagramSession::new(InboundKind::Socks5, source)
                    .with_metadata(session.metadata.clone());
                let mut stream = dispatcher.connect_tcp(session).await.unwrap();
                assert_eq!(stream.read_u8().await.unwrap(), 2);
                let mut udp = dispatcher.open_datagram(udp_session).await.unwrap();
                assert_eq!(udp.receive().await.unwrap().payload[0], 2);
            }
        }
    }
}

#[tokio::test]
async fn ingress_connector_dispatcher_preserves_user_for_dialer_proxy_and_continuations() {
    struct Carrier {
        path: UpstreamPath,
        user: Arc<str>,
    }
    #[async_trait]
    impl OutboundConnector for Carrier {
        async fn connect_stream(
            &self,
            session: StreamSession,
            context: &EstablishContext,
        ) -> Result<ConnectedStream, DispatchError> {
            assert_eq!(context.inbound.user.as_deref(), Some(self.user.as_ref()));
            assert_eq!(session.metadata, context.inbound);
            self.path
                .connect_server(
                    session,
                    &Destination::domain("server.example", 443).unwrap(),
                    context,
                )
                .await
        }
        async fn open_datagram(
            &self,
            request: DatagramRequest,
            context: &EstablishContext,
        ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
            assert_eq!(context.inbound, request.session.metadata);
            let continuation = context.authenticated_continuation();
            assert_eq!(continuation.inbound, context.inbound);
            self.path.open_datagram(request, &continuation).await
        }
    }
    let config = crate::config::Config::parse_yaml(
        br#"
mixed-port: 1080
proxies:
  - {name: a, type: socks5, server: 192.0.2.10, port: 1080, udp: true}
  - {name: b, type: socks5, server: 192.0.2.11, port: 1080, udp: true}
proxy-groups:
  - {name: balance, type: load-balance, proxies: [a,b], hash-key: in-user}
"#,
    )
    .unwrap();
    let selection = Arc::new(GroupSelection::new(0));
    selection.configure_balance(&config.proxy_groups[0]);
    let server = Destination::domain("server.example", 443).unwrap();
    let fallback = selection.choose_for(None, Some(&server), None);
    let user: Arc<str> = Arc::from(
        (0..256)
            .map(|i| format!("verified-{i}"))
            .find(|user| selection.choose_for(None, Some(&server), Some(user)) != fallback)
            .unwrap(),
    );
    let expected = selection.choose_for(None, Some(&server), Some(&user)) as u8 + 1;
    let path = selected_path(
        selection,
        vec![
            SelectUpstreamMember::Proxy(Arc::new(MarkedConnector {
                marker: 1,
                ..Default::default()
            })),
            SelectUpstreamMember::Proxy(Arc::new(MarkedConnector {
                marker: 2,
                ..Default::default()
            })),
        ],
    );
    let dispatcher = ConnectorDispatcher::new(Arc::new(Carrier {
        path,
        user: user.clone(),
    }));
    let metadata = crate::session::InboundMetadata {
        local_port: 1080,
        user: Some(user),
        ..Default::default()
    };
    let mut session = test_session();
    session.metadata = metadata.clone();
    let mut stream = dispatcher.connect_tcp(session).await.unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), expected);
    let mut udp = dispatcher
        .open_datagram(
            DatagramSession::new(InboundKind::Socks5, test_session().source)
                .with_metadata(metadata),
        )
        .await
        .unwrap();
    assert_eq!(udp.receive().await.unwrap().payload[0], expected);
}

#[tokio::test]
async fn group_upstream_pins_nested_choices_and_preserves_metadata_budget_and_deadline() {
    let first = Arc::new(MarkedConnector {
        marker: 1,
        ..Default::default()
    });
    let second = Arc::new(MarkedConnector {
        marker: 2,
        ..Default::default()
    });
    let selection = Arc::new(GroupSelection::new(0));
    let nested = Arc::new(SelectUpstream::new(
        selection.clone(),
        vec![
            SelectUpstreamMember::Proxy(first.clone()),
            SelectUpstreamMember::Proxy(second.clone()),
        ],
    ));
    let outer_selection = Arc::new(GroupSelection::new(0));
    let path = selected_path(
        outer_selection.clone(),
        vec![
            SelectUpstreamMember::Group(nested),
            SelectUpstreamMember::Reject,
        ],
    );
    let context = EstablishContext::with_timeout(Duration::from_secs(1));
    let server = Destination::domain("proxy.invalid", 1080).unwrap();
    let mut stream = path
        .connect_server(test_session(), &server, &context)
        .await
        .unwrap();
    assert_eq!(stream.effective_peer, server);
    assert_eq!(*first.calls.lock().unwrap(), [(server, context.deadline())]);

    selection.store(1, Ordering::Release);
    outer_selection.store(1, Ordering::Release);
    // The same setup cannot re-read either group between control and data.
    let mut old_udp = path.open_datagram(test_request(), &context).await.unwrap();
    assert_eq!(old_udp.receive().await.unwrap().payload.as_ref(), &[1]);
    assert_eq!(*first.budgets.lock().unwrap(), [1714]);
    assert!(matches!(
        path.open_datagram(test_request(), &EstablishContext::default())
            .await,
        Err(DispatchError::NotAllowed)
    ));

    outer_selection.store(0, Ordering::Release);
    let mut new_udp = path
        .open_datagram(test_request(), &EstablishContext::default())
        .await
        .unwrap();
    assert_eq!(new_udp.receive().await.unwrap().payload.as_ref(), &[2]);
    assert_eq!(*second.budgets.lock().unwrap(), [1714]);
    assert_eq!(stream.io.read_u8().await.unwrap(), 1);
    old_udp
        .send(Datagram {
            remote: test_session().destination,
            payload: Bytes::from_static(b"old"),
            sniffed_domain: None,
        })
        .await
        .unwrap();
    assert_eq!(first.sends.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn group_change_during_connect_keeps_old_path_and_does_not_reset_deadline() {
    let gate = Arc::new(Semaphore::new(0));
    let old = Arc::new(MarkedConnector {
        marker: 1,
        gate: Some(gate.clone()),
        ..Default::default()
    });
    let new = Arc::new(MarkedConnector {
        marker: 2,
        ..Default::default()
    });
    let selection = Arc::new(GroupSelection::new(0));
    let path = selected_path(
        selection.clone(),
        vec![
            SelectUpstreamMember::Proxy(old.clone()),
            SelectUpstreamMember::Proxy(new.clone()),
        ],
    );
    let server = Destination::domain("proxy.invalid", 1080).unwrap();
    let context = EstablishContext::default();
    let mut connecting = Box::pin(path.connect_server(test_session(), &server, &context));
    assert!(
        tokio::time::timeout(Duration::from_millis(10), &mut connecting)
            .await
            .is_err()
    );
    assert_eq!(old.calls.lock().unwrap().len(), 1);
    selection.store(1, Ordering::Release);
    gate.add_permits(1);
    assert_eq!(connecting.await.unwrap().io.read_u8().await.unwrap(), 1);
    assert_eq!(
        path.connect_server(test_session(), &server, &EstablishContext::default())
            .await
            .unwrap()
            .io
            .read_u8()
            .await
            .unwrap(),
        2
    );

    selection.store(0, Ordering::Release);
    let context = EstablishContext::with_timeout(Duration::from_millis(10));
    assert!(matches!(
        path.connect_server(test_session(), &server, &context).await,
        Err(DispatchError::TimedOut)
    ));
    assert_eq!(
        old.calls.lock().unwrap().last().unwrap().1,
        context.deadline()
    );
}

#[tokio::test]
async fn cancelled_group_setup_releases_connector_and_selection_snapshot() {
    let connector = Arc::new(MarkedConnector {
        gate: Some(Arc::new(Semaphore::new(0))),
        ..Default::default()
    });
    let selection = Arc::new(GroupSelection::new(0));
    let connector_weak = Arc::downgrade(&connector);
    let selection_weak = Arc::downgrade(&selection);
    let path = selected_path(selection, vec![SelectUpstreamMember::Proxy(connector)]);
    let server = Destination::domain("proxy.invalid", 1080).unwrap();
    let context = EstablishContext::default();
    let mut connecting = Box::pin(path.connect_server(test_session(), &server, &context));
    assert!(futures_util::poll!(&mut connecting).is_pending());
    drop(connecting);
    drop(path);
    assert!(connector_weak.upgrade().is_none());
    assert!(selection_weak.upgrade().is_some());
    drop(context);
    assert!(selection_weak.upgrade().is_none());
}

#[tokio::test]
async fn dynamic_udp_capability_affects_only_new_associations() {
    let enabled = Arc::new(MarkedConnector {
        marker: 1,
        ..Default::default()
    });
    let disabled = Arc::new(MarkedConnector {
        reject_udp: true,
        ..Default::default()
    });
    let selection = Arc::new(GroupSelection::new(0));
    let path = selected_path(
        selection.clone(),
        vec![
            SelectUpstreamMember::Proxy(enabled.clone()),
            SelectUpstreamMember::Proxy(disabled.clone()),
        ],
    );
    let mut old = path
        .open_datagram(test_request(), &EstablishContext::default())
        .await
        .unwrap();
    selection.store(1, Ordering::Release);
    assert!(matches!(
        path.open_datagram(test_request(), &EstablishContext::default())
            .await,
        Err(DispatchError::NotAllowed)
    ));
    assert_eq!(old.receive().await.unwrap().payload.as_ref(), &[1]);
    assert!(
        path.connect_server(
            test_session(),
            &test_session().destination,
            &EstablishContext::default()
        )
        .await
        .is_ok()
    );
    // Concrete and grouped upstreams expose the same actual transport capability.
    assert!(matches!(
        UpstreamPath::proxy(disabled)
            .open_datagram(test_request(), &EstablishContext::default())
            .await,
        Err(DispatchError::NotAllowed)
    ));
}

#[async_trait]
impl OutboundConnector for UnreachableConnector {
    async fn connect_stream(
        &self,
        _session: StreamSession,
        _context: &EstablishContext,
    ) -> Result<ConnectedStream, DispatchError> {
        unreachable!()
    }

    async fn open_datagram(
        &self,
        _request: DatagramRequest,
        _context: &EstablishContext,
    ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
        unreachable!()
    }
}

#[test]
fn server_destination_keeps_domains_and_literals_distinct() {
    assert!(matches!(
        server_destination("example.com", 443).unwrap(),
        Destination::Domain { .. }
    ));
    assert!(matches!(
        server_destination("2001:db8::1", 443).unwrap(),
        Destination::Ip(_)
    ));
    assert!(server_destination("example.com", 0).is_err());
}

#[test]
fn nested_datagram_budget_is_explicit_and_saturating_at_callers() {
    let session = DatagramSession::new(
        crate::session::InboundKind::Tun,
        "127.0.0.1:10000".parse().unwrap(),
    );
    let request = DatagramRequest::new(session);
    assert_eq!(request.udp_socket_options().receive_buffer, None);
    #[cfg(any(
        feature = "outbound-mieru",
        feature = "outbound-hysteria2",
        feature = "outbound-tuic",
        feature = "outbound-masque"
    ))]
    {
        let request = request.with_udp_receive_buffer_size(512 * 1024);
        for adjusted in [
            request.with_budget(crate::dispatch::DatagramBudget::new(1_200, 1_400)),
            request.with_max_response_payload_size(1_714),
            request.with_envelope(32, 64),
        ] {
            assert_eq!(
                adjusted.udp_socket_options().receive_buffer,
                Some(512 * 1024)
            );
        }
    }
    assert_eq!(request.max_response_payload_size(), 1_452);
    assert_eq!(
        request
            .with_max_response_payload_size(1_714)
            .max_response_payload_size(),
        1_714
    );
}

#[tokio::test]
async fn establish_deadline_remains_a_typed_timeout() {
    let result = EstablishContext::with_timeout(Duration::ZERO)
        .run("test operation", pending::<Result<(), DispatchError>>())
        .await;
    assert!(matches!(result, Err(DispatchError::TimedOut)));
}

#[tokio::test]
async fn routed_udp_capability_does_not_open_the_raw_connector() {
    let dispatcher =
        ConnectorDispatcher::with_udp_capability(Arc::new(UnreachableConnector), false);
    let session = DatagramSession::new(
        crate::session::InboundKind::Tun,
        "127.0.0.1:10000".parse().unwrap(),
    );

    assert!(matches!(
        dispatcher.open_datagram(session).await,
        Err(DispatchError::NotAllowed)
    ));
}

#[tokio::test]
async fn diagnostic_capture_keeps_the_first_stage_and_bounds_utf8_error_text() {
    let context = EstablishContext::default();
    let raw = format!("握手失败\r\nInjected: yes {}", "界".repeat(100));
    let (result, diagnostic) = capture_outbound_diagnostic(context.run(
        "physical proxy-server connect",
        context.run_io("VLESS TLS/REALITY handshake", async move {
            Err::<(), _>(io::Error::new(io::ErrorKind::InvalidData, raw))
        }),
    ))
    .await;

    assert!(matches!(result, Err(DispatchError::Other(_))));
    let diagnostic = diagnostic.unwrap();
    assert_eq!(diagnostic.stage(), "vless-security");
    assert_eq!(diagnostic.kind(), "invalid_data");
    assert!(
        diagnostic
            .message()
            .starts_with("握手失败\r\nInjected: yes ")
    );
    assert!(diagnostic.message().ends_with("..."));
    assert!(diagnostic.message().len() <= MAX_OUTBOUND_DIAGNOSTIC_MESSAGE_BYTES);
    assert!(std::str::from_utf8(diagnostic.message().as_bytes()).is_ok());
}

#[tokio::test]
async fn diagnostic_capture_preserves_timeout_status_and_stage() {
    let context = EstablishContext::with_timeout(Duration::ZERO);
    let (result, diagnostic) = capture_outbound_diagnostic(context.run(
        "physical proxy-server connect",
        pending::<Result<(), DispatchError>>(),
    ))
    .await;

    assert!(matches!(result, Err(DispatchError::TimedOut)));
    let diagnostic = diagnostic.unwrap();
    assert_eq!(diagnostic.stage(), "physical-connect");
    assert_eq!(diagnostic.kind(), "timed_out");
    assert_eq!(diagnostic.message(), "outbound setup deadline expired");
}

#[tokio::test]
async fn nested_diagnostic_capture_propagates_to_outer_scope() {
    let context = EstablishContext::default();
    let ((result, inner), outer) = capture_outbound_diagnostic(capture_outbound_diagnostic(
        context.run_io("VLESS TLS/REALITY handshake", async {
            Err::<(), _>(io::Error::new(io::ErrorKind::InvalidData, "bad handshake"))
        }),
    ))
    .await;
    assert!(result.is_err());
    let inner = inner.unwrap();
    let outer = outer.unwrap();
    assert_eq!(inner, outer);
    assert_eq!(inner.stage(), "vless-security");
    assert_eq!(inner.message(), "bad handshake");
}
#[cfg(any(feature = "outbound-shadowsocks", feature = "outbound-wireguard"))]
#[tokio::test]
async fn ip4p_udp_node_endpoint_retains_chain_identity_and_uses_actual_reply_peer() {
    let encoded: std::net::SocketAddr = "[2001:0::1bb:c000:201]:8443".parse().unwrap();
    let server = Destination::Ip(encoded);
    let endpoint = ResolvedEndpoint {
        logical_host: encoded.ip().to_string(),
        port: encoded.port(),
        addresses: vec![encoded],
    };
    let dialer = Dialer::default()
        .with_ipv6(false)
        .with_ip_version(crate::config::IpVersion::Ipv4)
        .with_connections(crate::config::ConnectionSettings {
            dialer_ip4p_convert: true,
            ..Default::default()
        });
    let path = UpstreamPath::direct(endpoint.clone(), dialer);
    let context = EstablishContext::default();
    let actual = path.ip4p_datagram_server(&server, &context).await.unwrap();
    assert_eq!(actual, Destination::Ip("192.0.2.1:443".parse().unwrap()));
    assert_eq!(server, Destination::Ip(encoded));
    assert_eq!(endpoint.logical_host, encoded.ip().to_string());
    assert_eq!(endpoint.port, 8443);
    let remote = UpstreamPath::proxy(Arc::new(UnreachableConnector));
    assert_eq!(
        remote
            .ip4p_datagram_server(&server, &context)
            .await
            .unwrap(),
        server
    );
    #[cfg(feature = "outbound-socks5")]
    {
        assert_eq!(
            path.ip4p_datagram_relay(server.clone(), &context).unwrap(),
            actual
        );
        assert_eq!(
            remote
                .ip4p_datagram_relay(server.clone(), &context)
                .unwrap(),
            server
        );
    }
}
#[cfg(all(target_os = "linux", feature = "sing-mux"))]
#[tokio::test]
async fn brutal_capture_does_not_cross_a_proxy_hop() {
    struct Check;
    #[async_trait]
    impl OutboundConnector for Check {
        async fn connect_stream(
            &self,
            session: StreamSession,
            context: &EstablishContext,
        ) -> Result<ConnectedStream, DispatchError> {
            assert!(context.tcp_control.is_none());
            let (io, _) = tokio::io::duplex(1);
            Ok(ConnectedStream {
                io: Box::new(io),
                effective_peer: session.destination,
            })
        }
        async fn open_datagram(
            &self,
            _: DatagramRequest,
            _: &EstablishContext,
        ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
            panic!("no datagram IO in physical TCP policy test")
        }
    }
    let capture = crate::dialer::tcp_control::Capture::default();
    let context = EstablishContext::default().capture_tcp_control(capture.clone());
    let path = UpstreamPath::proxy(Arc::new(Check));
    let server = Destination::domain("proxy.invalid", 443).unwrap();
    let io = path
        .connect_server(test_session(), &server, &context)
        .await
        .unwrap();
    assert!(capture.finish().is_none());
    assert_eq!(io.effective_peer, server);
}
