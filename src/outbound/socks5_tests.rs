use std::{
    collections::VecDeque,
    future::pending,
    sync::{
        Mutex,
        atomic::{AtomicU16, AtomicUsize, Ordering},
    },
    time::Duration,
};

use super::*;

#[derive(Clone)]
struct MockUpstream {
    command: u8,
    auth: Option<(String, String)>,
    relay: Destination,
    close_control: bool,
    fragment_response: bool,
    opened_limit: Arc<AtomicU16>,
    associates: Arc<AtomicUsize>,
    udp_opens: Arc<AtomicUsize>,
    switch_after_handshake: Option<Arc<crate::routing::GroupSelection>>,
}

impl MockUpstream {
    fn new(command: u8) -> Self {
        Self {
            command,
            auth: None,
            relay: Destination::Ip("192.0.2.2:53000".parse().unwrap()),
            close_control: false,
            fragment_response: false,
            opened_limit: Arc::new(AtomicU16::new(0)),
            associates: Arc::new(AtomicUsize::new(0)),
            udp_opens: Arc::new(AtomicUsize::new(0)),
            switch_after_handshake: None,
        }
    }
}

#[async_trait]
impl OutboundConnector for MockUpstream {
    async fn connect_stream(
        &self,
        session: StreamSession,
        _context: &EstablishContext,
    ) -> Result<ConnectedStream, DispatchError> {
        assert_eq!(session.destination.port(), 1080);
        let (client, mut server) = tokio::io::duplex(4 * 1024);
        let command = self.command;
        let auth = self.auth.clone();
        let relay = self.relay.clone();
        let close_control = self.close_control;
        let associates = self.associates.clone();
        let switch_after_handshake = self.switch_after_handshake.clone();
        tokio::spawn(async move {
            let mut greeting = [0_u8; 3];
            server.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting[..2], [VERSION, 1]);
            let method = if auth.is_some() {
                AUTH_USERNAME_PASSWORD
            } else {
                AUTH_NO_AUTH
            };
            assert_eq!(greeting[2], method);
            server.write_all(&[VERSION, method]).await.unwrap();

            if let Some((username, password)) = auth {
                assert_eq!(server.read_u8().await.unwrap(), USERNAME_PASSWORD_VERSION);
                let username_length = usize::from(server.read_u8().await.unwrap());
                let mut received_username = vec![0_u8; username_length];
                server.read_exact(&mut received_username).await.unwrap();
                let password_length = usize::from(server.read_u8().await.unwrap());
                let mut received_password = vec![0_u8; password_length];
                server.read_exact(&mut received_password).await.unwrap();
                assert_eq!(received_username, username.as_bytes());
                assert_eq!(received_password, password.as_bytes());
                server
                    .write_all(&[USERNAME_PASSWORD_VERSION, 0])
                    .await
                    .unwrap();
            }

            let mut header = [0_u8; 3];
            server.read_exact(&mut header).await.unwrap();
            assert_eq!(header, [VERSION, command, 0]);
            let destination = read_destination(&mut server, command == COMMAND_UDP_ASSOCIATE)
                .await
                .unwrap();
            if command == COMMAND_UDP_ASSOCIATE {
                assert_eq!(destination.port(), 0);
                associates.fetch_add(1, Ordering::Relaxed);
            } else {
                assert_eq!(
                    destination,
                    Destination::domain("target.example", 443).unwrap()
                );
            }

            let mut response = vec![VERSION, REPLY_SUCCEEDED, 0];
            if let Some(selection) = switch_after_handshake {
                selection.store(1, Ordering::Release);
            }
            encode_address(&relay, &mut response).unwrap();
            server.write_all(&response).await.unwrap();
            server.flush().await.unwrap();
            if close_control {
                return;
            }
            if command == COMMAND_CONNECT {
                let mut buffer = [0_u8; 32];
                loop {
                    let read = server.read(&mut buffer).await.unwrap();
                    if read == 0 {
                        return;
                    }
                    server.write_all(&buffer[..read]).await.unwrap();
                }
            } else {
                // TCP control EOF ends the fixture along with the association.
                let _ = server.read_u8().await;
            }
        });
        Ok(ConnectedStream {
            io: Box::new(client),
            effective_peer: Destination::Ip("192.0.2.1:1080".parse().unwrap()),
        })
    }

    async fn open_datagram(
        &self,
        request: DatagramRequest,
        _context: &EstablishContext,
    ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
        self.udp_opens.fetch_add(1, Ordering::Relaxed);
        self.opened_limit
            .store(request.max_response_payload_size(), Ordering::Relaxed);
        Ok(Box::new(MockDatagrams {
            responses: Mutex::new(VecDeque::new()),
            fragment_response: self.fragment_response,
        }))
    }
}

struct MockDatagrams {
    responses: Mutex<VecDeque<Datagram>>,
    fragment_response: bool,
}

struct NestedSocksUpstream {
    connection_index: AtomicUsize,
    opened_limit: AtomicU16,
}

impl NestedSocksUpstream {
    fn new() -> Self {
        Self {
            connection_index: AtomicUsize::new(0),
            opened_limit: AtomicU16::new(0),
        }
    }
}

#[async_trait]
impl OutboundConnector for NestedSocksUpstream {
    async fn connect_stream(
        &self,
        _session: StreamSession,
        _context: &EstablishContext,
    ) -> Result<ConnectedStream, DispatchError> {
        let index = self.connection_index.fetch_add(1, Ordering::Relaxed);
        let (client, mut server) = tokio::io::duplex(8 * 1024);
        tokio::spawn(async move {
            match index {
                0 => {
                    serve_no_auth_request(
                        &mut server,
                        COMMAND_CONNECT,
                        Destination::Ip("192.0.2.10:41000".parse().unwrap()),
                    )
                    .await;
                    // The outer SOCKS CONNECT now acts as a transparent
                    // stream to the inner SOCKS server.
                    serve_no_auth_request(
                        &mut server,
                        COMMAND_UDP_ASSOCIATE,
                        Destination::Ip("0.0.0.0:54000".parse().unwrap()),
                    )
                    .await;
                }
                1 => {
                    serve_no_auth_request(
                        &mut server,
                        COMMAND_UDP_ASSOCIATE,
                        Destination::Ip("192.0.2.20:55000".parse().unwrap()),
                    )
                    .await;
                }
                _ => panic!("unexpected nested SOCKS control connection {index}"),
            }
            pending::<()>().await;
        });
        Ok(ConnectedStream {
            io: Box::new(client),
            effective_peer: Destination::Ip("192.0.2.1:1080".parse().unwrap()),
        })
    }

    async fn open_datagram(
        &self,
        request: DatagramRequest,
        _context: &EstablishContext,
    ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
        self.opened_limit
            .store(request.max_response_payload_size(), Ordering::Relaxed);
        Ok(Box::new(MockDatagrams {
            responses: Mutex::new(VecDeque::new()),
            fragment_response: false,
        }))
    }
}

async fn serve_no_auth_request(
    stream: &mut tokio::io::DuplexStream,
    expected_command: u8,
    bound: Destination,
) {
    let mut greeting = [0_u8; 3];
    stream.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [VERSION, 1, AUTH_NO_AUTH]);
    stream.write_all(&[VERSION, AUTH_NO_AUTH]).await.unwrap();

    let mut header = [0_u8; 3];
    stream.read_exact(&mut header).await.unwrap();
    assert_eq!(header, [VERSION, expected_command, 0]);
    let destination = read_destination(stream, expected_command == COMMAND_UDP_ASSOCIATE)
        .await
        .unwrap();
    if expected_command == COMMAND_CONNECT {
        assert_eq!(
            destination,
            Destination::domain("inner.example", 1080).unwrap()
        );
    } else {
        assert_eq!(destination.port(), 0);
    }

    let mut response = vec![VERSION, REPLY_SUCCEEDED, 0];
    encode_address(&bound, &mut response).unwrap();
    stream.write_all(&response).await.unwrap();
    stream.flush().await.unwrap();
}

#[async_trait]
impl DatagramTransport for MockDatagrams {
    fn supports_shared_destinations(&self) -> bool {
        false
    }

    async fn send(&mut self, mut datagram: Datagram) -> Result<(), DispatchError> {
        if self.fragment_response {
            let mut payload = datagram.payload.to_vec();
            payload[2] = 1;
            datagram.payload = Bytes::from(payload);
        }
        self.responses.lock().unwrap().push_back(datagram);
        Ok(())
    }

    async fn receive(&mut self) -> Result<Datagram, DispatchError> {
        if let Some(response) = self.responses.lock().unwrap().pop_front() {
            return Ok(response);
        }
        pending().await
    }
}

fn config(auth: Option<(&str, &str)>) -> Socks5OutboundConfig {
    Socks5OutboundConfig {
        tls: None,
        address: "socks.example".to_owned(),
        port: 1080,
        username: auth.map(|(username, _)| username.to_owned()),
        password: auth.map(|(_, password)| password.to_owned()),
    }
}

fn stream_session() -> StreamSession {
    StreamSession {
        metadata: Default::default(),
        inbound: crate::session::InboundKind::Http,
        source: "127.0.0.1:10000".parse().unwrap(),
        destination: Destination::domain("target.example", 443).unwrap(),
        sniffed_domain: None,
    }
}

fn datagram_request() -> DatagramRequest {
    DatagramRequest::new(DatagramSession::new(
        crate::session::InboundKind::Tun,
        "127.0.0.1:10000".parse().unwrap(),
    ))
}

#[test]
fn auth_requires_non_empty_bounded_utf8_fields() {
    assert!(Socks5Auth::new("user", "password").is_ok());
    assert!(Socks5Auth::new("", "password").is_err());
    assert!(Socks5Auth::new("user", "").is_err());
    assert!(Socks5Auth::new("u".repeat(256), "password").is_err());
    assert!(Socks5Auth::new("user", "p".repeat(256)).is_err());
}

#[tokio::test]
async fn tcp_connect_supports_no_auth_and_username_password() {
    for credentials in [None, Some(("user", "password"))] {
        let mut upstream = MockUpstream::new(COMMAND_CONNECT);
        upstream.auth =
            credentials.map(|(username, password)| (username.to_owned(), password.to_owned()));
        let outbound =
            Socks5Outbound::new_with_upstream(&config(credentials), Arc::new(upstream)).unwrap();
        let mut connected = OutboundConnector::connect_stream(
            &outbound,
            stream_session(),
            &EstablishContext::default(),
        )
        .await
        .unwrap();
        assert_eq!(
            connected.effective_peer,
            Destination::domain("target.example", 443).unwrap()
        );
        connected.io.write_all(b"ping").await.unwrap();
        connected.io.flush().await.unwrap();
        let mut echoed = [0_u8; 4];
        connected.io.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"ping");
    }
}

#[tokio::test]
async fn udp_associate_round_trips_domain_and_ipv6_and_widens_wire_limit() {
    let upstream = MockUpstream::new(COMMAND_UDP_ASSOCIATE);
    let opened_limit = upstream.opened_limit.clone();
    let outbound = Socks5Outbound::new_with_upstream(&config(None), Arc::new(upstream)).unwrap();
    let mut transport = OutboundConnector::open_datagram(
        &outbound,
        datagram_request(),
        &EstablishContext::default(),
    )
    .await
    .unwrap();
    assert_eq!(opened_limit.load(Ordering::Relaxed), 1_714);

    for destination in [
        Destination::domain("target.example", 53).unwrap(),
        Destination::Ip("[2001:db8::1]:53".parse().unwrap()),
    ] {
        transport
            .send(Datagram {
                remote: destination.clone(),
                payload: Bytes::from_static(b"query"),
                sniffed_domain: None,
            })
            .await
            .unwrap();
        let response = transport.receive().await.unwrap();
        assert_eq!(response.remote, destination);
        assert_eq!(&response.payload[..], b"query");
    }
}

#[tokio::test]
async fn managed_udp_shares_socks_association_and_isolates_closed_members() {
    use crate::{
        connections::Registry,
        dispatch::observe_sessions_with_stats,
        outbound::{ConnectorDispatcher, RejectOutbound},
        resources::RuntimeResourceStats,
        routing::{
            EmptyGeoMatcher, ProxyDispatchers, RoutingDispatcher, RuleSet, diagnostics::Diagnostics,
        },
    };

    tokio::time::timeout(Duration::from_secs(2), async {
        let upstream = MockUpstream::new(COMMAND_UDP_ASSOCIATE);
        let associates = upstream.associates.clone();
        let udp_opens = upstream.udp_opens.clone();
        let opens = || {
            (
                associates.load(Ordering::Relaxed),
                udp_opens.load(Ordering::Relaxed),
            )
        };
        let node =
            Arc::new(Socks5Outbound::new_with_upstream(&config(None), Arc::new(upstream)).unwrap());
        let leaf = observe_sessions_with_stats(
            Arc::new(ConnectorDispatcher::new(node)),
            RuntimeResourceStats::new("socks_managed_memory"),
        );
        let parsed = crate::config::Config::parse_yaml(
            br#"
proxies: [{name: edge, type: socks5, server: socks.example, port: 1080, udp: true}]
rules: ["MATCH,edge"]
"#,
        )
        .unwrap();
        let rules = RuleSet::compile(parsed.rules.clone()).unwrap();
        let registry = Arc::new(Registry::default());
        let diagnostics = Arc::new(Diagnostics::new(&parsed, &rules, registry.clone()));
        let router = RoutingDispatcher::new(
            ProxyDispatchers::new(vec![leaf]).unwrap(),
            Arc::new(ConnectorDispatcher::new(Arc::new(
                RejectOutbound::drop_connections(),
            ))),
            None,
            rules,
            Arc::new(EmptyGeoMatcher),
        )
        .with_diagnostics(diagnostics);
        let mut first = router
            .open_datagram(DatagramSession::for_tun(
                "127.0.0.1:10000".parse().unwrap(),
                1500,
            ))
            .await
            .unwrap();
        let mut second = router
            .open_datagram(DatagramSession::for_tun(
                "127.0.0.1:10001".parse().unwrap(),
                1500,
            ))
            .await
            .unwrap();
        let a: std::net::SocketAddr = "198.51.100.1:443".parse().unwrap();
        let b: std::net::SocketAddr = "198.51.100.2:53".parse().unwrap();
        let packet = |remote: std::net::SocketAddr, body: &'static [u8]| Datagram {
            remote: Destination::Ip(remote),
            payload: Bytes::from_static(body),
            sniffed_domain: None,
        };
        first.send(packet(a, b"stale")).await.unwrap();
        first.send(packet(b, b"sibling")).await.unwrap();
        assert_eq!(opens(), (1, 1), "same-source targets share one wire");
        second.send(packet(a, b"separate")).await.unwrap();
        assert_eq!(opens(), (2, 2), "different sources keep independent wires");

        let snapshot = serde_json::to_value(registry.snapshot()).unwrap();
        let closed = snapshot["connections"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| {
                entry["metadata"]["sourcePort"] == "10000"
                    && entry["metadata"]["destinationIP"] == "198.51.100.1"
                    && entry["metadata"]["destinationPort"] == "443"
            })
            .unwrap();
        registry.close(closed["id"].as_str().unwrap());
        first.send(packet(a, b"fresh")).await.unwrap();
        assert_eq!(opens(), (3, 3), "recreated target needs a new wire");

        // Both old replies remain queued: the retired wire must deliver
        // its sibling's frame while isolating the closed target's reply.
        let mut replies = std::collections::HashMap::new();
        for _ in 0..2 {
            let reply = first.receive().await.unwrap();
            assert!(replies.insert(reply.remote, reply.payload).is_none());
        }
        assert_eq!(replies[&Destination::Ip(a)].as_ref(), b"fresh");
        assert_eq!(replies[&Destination::Ip(b)].as_ref(), b"sibling");
        let reply = second.receive().await.unwrap();
        assert_eq!(reply.remote, Destination::Ip(a));
        assert_eq!(reply.payload.as_ref(), b"separate");
        first.close().await.unwrap();
        second.close().await.unwrap();
        assert!(
            serde_json::to_value(registry.snapshot()).unwrap()["connections"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    })
    .await
    .expect("managed SOCKS memory IO must not wait on network or shutdown");
}

#[tokio::test]
async fn group_switch_during_udp_handshake_keeps_control_and_relay_on_one_upstream() {
    use crate::outbound::{SelectUpstream, SelectUpstreamMember};

    let selection = Arc::new(crate::routing::GroupSelection::new(0));
    let mut first = MockUpstream::new(COMMAND_UDP_ASSOCIATE);
    first.switch_after_handshake = Some(selection.clone());
    let first_budget = first.opened_limit.clone();
    let second = MockUpstream::new(COMMAND_UDP_ASSOCIATE);
    let second_budget = second.opened_limit.clone();
    let child = Arc::new(SelectUpstream::new(
        selection.clone(),
        vec![
            SelectUpstreamMember::Proxy(Arc::new(first)),
            SelectUpstreamMember::Proxy(Arc::new(second)),
            SelectUpstreamMember::Reject,
        ],
    ));
    let group = Arc::new(SelectUpstream::new(
        Arc::new(crate::routing::GroupSelection::new(0)),
        vec![SelectUpstreamMember::Group(child)],
    ));
    let outbound = Socks5Outbound::new_with_path(
        &config(None),
        UpstreamPath::Group {
            server: crate::session::Destination::domain("server.example", 443).unwrap(),
            group,
            endpoint: None,
            dialer: Dialer::default(),
        },
    )
    .unwrap();
    let mut old = OutboundConnector::open_datagram(
        &outbound,
        datagram_request(),
        &EstablishContext::default(),
    )
    .await
    .unwrap();
    assert_eq!(selection.load(Ordering::Acquire), 1);
    assert_eq!(first_budget.load(Ordering::Relaxed), 1714);
    assert_eq!(second_budget.load(Ordering::Relaxed), 0);
    let mut new = OutboundConnector::open_datagram(
        &outbound,
        datagram_request(),
        &EstablishContext::default(),
    )
    .await
    .unwrap();
    assert_eq!(second_budget.load(Ordering::Relaxed), 1714);
    selection.store(2, Ordering::Release);
    assert!(matches!(
        OutboundConnector::open_datagram(
            &outbound,
            datagram_request(),
            &EstablishContext::default()
        )
        .await,
        Err(DispatchError::NotAllowed)
    ));
    // No migration of already established associations after a switch.
    for transport in [&mut old, &mut new] {
        transport
            .send(Datagram {
                remote: Destination::domain("target.example", 53).unwrap(),
                payload: Bytes::from_static(b"query"),
                sniffed_domain: None,
            })
            .await
            .unwrap();
        assert_eq!(
            transport.receive().await.unwrap().payload.as_ref(),
            b"query"
        );
        transport.close().await.unwrap();
    }
}

#[tokio::test]
async fn udp_control_eof_terminates_the_association() {
    let mut upstream = MockUpstream::new(COMMAND_UDP_ASSOCIATE);
    upstream.close_control = true;
    let outbound = Socks5Outbound::new_with_upstream(&config(None), Arc::new(upstream)).unwrap();
    let mut transport = OutboundConnector::open_datagram(
        &outbound,
        datagram_request(),
        &EstablishContext::default(),
    )
    .await
    .unwrap();
    let error = tokio::time::timeout(Duration::from_secs(1), transport.receive())
        .await
        .expect("control EOF must wake receive")
        .unwrap_err();
    assert!(error.to_string().contains("control connection closed"));
}

#[tokio::test]
async fn udp_control_eof_wins_over_a_queued_relay_response() {
    let relay = Destination::Ip("192.0.2.2:53000".parse().unwrap());
    let remote = Destination::domain("target.example", 53).unwrap();
    let response = encode_udp_packet(&remote, b"stale", 1_714).unwrap();
    let (control, control_peer) = tokio::io::duplex(64);
    drop(control_peer);
    let mut transport = Socks5DatagramTransport {
        control: Box::new(control),
        inner: Box::new(MockDatagrams {
            responses: Mutex::new(VecDeque::from([Datagram {
                remote: relay.clone(),
                payload: Bytes::from(response),
                sniffed_domain: None,
            }])),
            fragment_response: false,
        }),
        relay,
        max_response_payload_size: 1_452,
        max_wire_response_size: 1_714,
    };

    let error = transport.receive().await.unwrap_err();
    assert!(error.to_string().contains("control connection closed"));
}

#[tokio::test]
async fn udp_fragmented_response_is_rejected() {
    let mut upstream = MockUpstream::new(COMMAND_UDP_ASSOCIATE);
    upstream.fragment_response = true;
    let outbound = Socks5Outbound::new_with_upstream(&config(None), Arc::new(upstream)).unwrap();
    let mut transport = OutboundConnector::open_datagram(
        &outbound,
        datagram_request(),
        &EstablishContext::default(),
    )
    .await
    .unwrap();
    transport
        .send(Datagram {
            remote: Destination::domain("target.example", 53).unwrap(),
            payload: Bytes::from_static(b"query"),
            sniffed_domain: None,
        })
        .await
        .unwrap();
    let error = transport.receive().await.unwrap_err();
    assert!(error.to_string().contains("fragmented"));
}

#[tokio::test]
async fn socks_over_socks_udp_nests_control_relay_and_wire_budgets() {
    let physical = Arc::new(NestedSocksUpstream::new());
    let outer_config = Socks5OutboundConfig {
        tls: None,
        address: "outer.example".to_owned(),
        port: 1080,
        username: None,
        password: None,
    };
    let outer =
        Arc::new(Socks5Outbound::new_with_upstream(&outer_config, physical.clone()).unwrap());
    let inner_config = Socks5OutboundConfig {
        tls: None,
        address: "inner.example".to_owned(),
        port: 1080,
        username: None,
        password: None,
    };
    let inner = Socks5Outbound::new_with_upstream(&inner_config, outer).unwrap();

    let mut transport =
        OutboundConnector::open_datagram(&inner, datagram_request(), &EstablishContext::default())
            .await
            .unwrap();
    assert_eq!(physical.connection_index.load(Ordering::Relaxed), 2);
    assert_eq!(physical.opened_limit.load(Ordering::Relaxed), 1_976);

    let destination = Destination::domain("target.example", 53).unwrap();
    transport
        .send(Datagram {
            remote: destination.clone(),
            payload: Bytes::from_static(b"nested"),
            sniffed_domain: None,
        })
        .await
        .unwrap();
    let response = transport.receive().await.unwrap();
    assert_eq!(response.remote, destination);
    assert_eq!(&response.payload[..], b"nested");
}

#[tokio::test]
async fn decoded_udp_payload_ceiling_drops_oversize_without_truncation() {
    let relay = Destination::Ip("192.0.2.2:53000".parse().unwrap());
    let remote = Destination::domain("target.example", 53).unwrap();
    let oversized = encode_udp_packet(&remote, &[7_u8; 1_453], 1_714).unwrap();
    let allowed = encode_udp_packet(&remote, b"ok", 1_714).unwrap();
    let responses = VecDeque::from([
        Datagram {
            remote: relay.clone(),
            payload: Bytes::from(oversized),
            sniffed_domain: None,
        },
        Datagram {
            remote: relay.clone(),
            payload: Bytes::from(allowed),
            sniffed_domain: None,
        },
    ]);
    let (control, control_peer) = tokio::io::duplex(64);
    tokio::spawn(async move {
        pending::<()>().await;
        drop(control_peer);
    });
    let mut transport = Socks5DatagramTransport {
        control: Box::new(control),
        inner: Box::new(MockDatagrams {
            responses: Mutex::new(responses),
            fragment_response: false,
        }),
        relay,
        max_response_payload_size: 1_452,
        max_wire_response_size: 1_714,
    };

    let response = transport.receive().await.unwrap();
    assert_eq!(response.remote, remote);
    assert_eq!(&response.payload[..], b"ok");
}

#[test]
fn wildcard_relay_uses_the_effective_control_peer() {
    let relay = Destination::Ip("0.0.0.0:53000".parse().unwrap());
    let peer = Destination::Ip("192.0.2.1:1080".parse().unwrap());
    let server = Destination::domain("socks.example", 1080).unwrap();
    assert_eq!(
        normalize_udp_relay(relay, &peer, &server, true).unwrap(),
        Destination::Ip("192.0.2.1:53000".parse().unwrap())
    );
}

#[test]
fn nested_wire_limit_adds_one_maximum_socks_header() {
    let request = DatagramRequest::new(DatagramSession::new(
        crate::session::InboundKind::Tun,
        "127.0.0.1:10000".parse().unwrap(),
    ));
    assert_eq!(
        request
            .max_response_payload_size()
            .saturating_add(MAX_UDP_HEADER_SIZE),
        1_714
    );
    assert_eq!(u16::MAX.saturating_add(MAX_UDP_HEADER_SIZE), u16::MAX);
}

#[test]
fn direct_mode_rejects_an_unprepared_relay_domain() {
    let relay = Destination::domain("relay.example", 53000).unwrap();
    let peer = Destination::Ip("192.0.2.1:1080".parse().unwrap());
    let server = Destination::domain("socks.example", 1080).unwrap();
    assert!(normalize_udp_relay(relay, &peer, &server, true).is_err());
}

#[test]
fn proxy_mode_keeps_a_domain_relay_for_remote_resolution() {
    let relay = Destination::domain("relay.example", 53000).unwrap();
    let peer = Destination::domain("socks.example", 1080).unwrap();
    let server = peer.clone();
    assert_eq!(
        normalize_udp_relay(relay.clone(), &peer, &server, false).unwrap(),
        relay
    );
}

#[test]
fn domain_relay_accepts_remote_resolution_but_keeps_the_relay_port_locked() {
    let relay = Destination::domain("relay.example", 53_000).unwrap();
    assert!(relay_source_matches(
        &relay,
        &Destination::Ip("192.0.2.2:53000".parse().unwrap())
    ));
    assert!(relay_source_matches(
        &relay,
        &Destination::domain("RELAY.EXAMPLE", 53_000).unwrap()
    ));
    assert!(!relay_source_matches(
        &relay,
        &Destination::Ip("192.0.2.2:53001".parse().unwrap())
    ));
    assert!(!relay_source_matches(
        &relay,
        &Destination::domain("other.example", 53_000).unwrap()
    ));
}
#[test]
fn ip4p_udp_relay_source_check_uses_the_actual_endpoint() {
    let encoded: std::net::SocketAddr = "[2001:0::1bb:c000:201]:8443".parse().unwrap();
    let dialer = Dialer::default().with_connections(crate::config::ConnectionSettings {
        dialer_ip4p_convert: true,
        ..Default::default()
    });
    let path = UpstreamPath::direct(
        ResolvedEndpoint {
            logical_host: encoded.ip().to_string(),
            port: 8443,
            addresses: vec![encoded],
        },
        dialer,
    );
    let expected = path
        .ip4p_datagram_relay(Destination::Ip(encoded), &EstablishContext::default())
        .unwrap();
    assert!(relay_source_matches(
        &expected,
        &Destination::Ip("192.0.2.1:443".parse().unwrap())
    ));
    assert!(!relay_source_matches(&expected, &Destination::Ip(encoded)));
    assert!(!relay_source_matches(
        &expected,
        &Destination::Ip("192.0.2.2:443".parse().unwrap())
    ));
}
