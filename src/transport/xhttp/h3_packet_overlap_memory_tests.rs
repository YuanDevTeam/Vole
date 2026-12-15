//! Production PacketUp factory over real H3 and bounded in-memory datagrams.
//! This is a feedback/ownership fixture, not a process-RSS or TUN capacity test.
use super::*;
use crate::{
    dispatch::{DatagramBudget, DatagramTransport, DispatchError},
    outbound::{OutboundConnector, VlessOutbound},
    session::{Datagram, Destination},
    transport::{quic::OwnedRuntime, quinn_h3::tests::memory_socket},
};
use async_trait::async_trait;
use base64::Engine as _;
use futures_util::FutureExt;
use std::{
    future::Future,
    net::SocketAddr,
    panic::{AssertUnwindSafe, resume_unwind},
    sync::atomic::{AtomicUsize, Ordering},
};
use tokio::{
    io::AsyncWriteExt,
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::timeout,
};
use tokio_util::sync::CancellationToken;

const BATCH: usize = 128 * 1024;
const LIMIT: Duration = Duration::from_secs(10);
type Peer = h3::server::Connection<h3_quinn::Connection, Bytes>;
type PeerStream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

#[derive(Default)]
struct AckGate {
    held: std::sync::atomic::AtomicBool,
    changed: tokio::sync::Notify,
}
impl AckGate {
    fn set(&self, held: bool) {
        self.held.store(held, Ordering::SeqCst);
        self.changed.notify_one();
    }
}

struct Packets {
    send: mpsc::Sender<Bytes>,
    receive: mpsc::Receiver<Bytes>,
    pending: Option<Bytes>,
    gate: Arc<AckGate>,
    peer: SocketAddr,
    closed: Arc<AtomicUsize>,
}
#[async_trait]
impl DatagramTransport for Packets {
    fn supports_shared_destinations(&self) -> bool {
        false
    }
    fn payload_budget(&self, _: &Destination) -> DatagramBudget {
        DatagramBudget::new(1400, 1400)
    }
    async fn send(&mut self, packet: Datagram) -> Result<(), DispatchError> {
        assert_eq!(packet.remote, self.peer.into());
        self.send
            .send(packet.payload)
            .await
            .map_err(|_| DispatchError::NotAllowed)
    }
    async fn receive(&mut self) -> Result<Datagram, DispatchError> {
        if self.pending.is_none() {
            self.pending = Some(self.receive.recv().await.ok_or(DispatchError::NotAllowed)?);
        }
        loop {
            let changed = self.gate.changed.notified();
            if !self.gate.held.load(Ordering::SeqCst) {
                break;
            }
            changed.await;
        }
        Ok(Datagram {
            remote: self.peer.into(),
            payload: self.pending.take().unwrap(),
            sniffed_domain: None,
        })
    }
    async fn close(&mut self) -> Result<(), DispatchError> {
        self.closed.fetch_add(1, Ordering::SeqCst);
        self.pending = None;
        self.receive.close();
        Ok(())
    }
}

struct Fixture {
    client: XHttpClient,
    raw: Option<QuicTransport>,
    gate: Arc<AckGate>,
    native_peer: Option<quinn::Connection>,
    endpoint: quinn::Endpoint,
    runtime: Arc<OwnedRuntime>,
    sender: Option<SendRequest>,
    lease: Option<ConnectionLease>,
    cancel: CancellationToken,
    tasks: Vec<JoinHandle<()>>,
    closed: Arc<AtomicUsize>,
    download: bool,
}
impl Fixture {
    fn new(client: XHttpClient, download: bool, streams: u32, receive_window: u32) -> Self {
        let identity = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(identity.cert.der().clone()).unwrap();
        let mut client_tls = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut server_tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![identity.cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(
                    identity.signing_key.serialize_der().into(),
                ),
            )
            .unwrap();
        server_tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut server = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap(),
        ));
        Arc::get_mut(&mut server.transport)
            .unwrap()
            .max_concurrent_bidi_streams(streams.into())
            .stream_receive_window(receive_window.into())
            .receive_window((1024_u32 * 1024).into())
            .mtu_discovery_config(None);
        let peer: SocketAddr = "192.0.2.2:443".parse().unwrap();
        let local: SocketAddr = "192.0.2.1:44001".parse().unwrap();
        let (to_server, from_client) = mpsc::channel(32);
        let (to_client, from_server) = mpsc::channel(32);
        let runtime = Arc::new(OwnedRuntime::new(CancellationToken::new()));
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(server),
            memory_socket(to_client, from_client, peer, local),
            runtime.clone(),
        )
        .unwrap();
        let closed = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(AckGate::default());
        Self {
            client,
            gate: gate.clone(),
            native_peer: None,
            endpoint,
            runtime,
            download,
            raw: Some(QuicTransport {
                transport: Box::new(Packets {
                    send: to_server,
                    receive: from_server,
                    pending: None,
                    gate,
                    peer,
                    closed: closed.clone(),
                }),
                peer,
                budget: DatagramBudget::new(1400, 1400),
                tls: Arc::new(client_tls),
                server_name: "localhost".into(),
                #[cfg(windows)]
                winrt_send_batch: false,
                #[cfg(all(
                    windows,
                    feature = "windows-uwp",
                    feature = "outbound-vless",
                    feature = "sing-mux",
                    feature = "inbound-http",
                    feature = "tun"
                ))]
                mux_route: None,
                #[cfg(all(
                    any(target_vendor = "apple", target_os = "linux"),
                    feature = "inbound-http",
                    feature = "tun",
                    feature = "sing-mux"
                ))]
                bound_smux_peer: None,
            }),
            sender: None,
            lease: None,
            cancel: CancellationToken::new(),
            tasks: Vec::new(),
            closed,
        }
    }
    async fn initialize(&mut self) -> Peer {
        let raw = self.raw.take().unwrap();
        let (connected, (accepted, peer)) = tokio::join!(
            self.client.acquire(self.download, || async move {
                Ok(TransportIo::Quic(Box::new(raw)))
            }),
            accept_h3(&self.endpoint),
        );
        let (sender, lease) = connected.unwrap();
        assert!(
            matches!(&sender, SendRequest::H3(_)),
            "must use the production H3 driver"
        );
        self.sender = Some(sender);
        self.lease = Some(lease);
        self.native_peer = Some(accepted);
        peer
    }
    fn writer(&self, session: &str) -> packet_up::Writer {
        self.writer_with(session, packet_up::DEFAULT_OVERLAP)
    }
    fn writer_with(&self, session: &str, overlap: packet_up::Overlap) -> packet_up::Writer {
        self.client
            .packet_up_writer(
                self.sender.as_ref().unwrap().clone(),
                Arc::from(session),
                overlap,
            )
            .unwrap()
    }
    fn spawn(&mut self, future: impl Future<Output = ()> + Send + 'static) {
        let cancel = self.cancel.clone();
        self.tasks.push(tokio::spawn(async move {
            tokio::select! { biased; () = cancel.cancelled() => {}, () = future => {} }
        }));
    }
    async fn stop(&mut self) {
        self.gate.set(false);
        // Never abort the managed client driver: it owns nested endpoint,
        // runtime and DatagramTransport retirement. Re-await a timed-out barrier.
        let client_stop = timeout(Duration::from_secs(3), self.client.stop()).await;
        self.cancel.cancel();
        self.endpoint.close(0_u8.into(), b"");
        let peer_idle = timeout(Duration::from_secs(2), self.endpoint.wait_idle()).await;
        let peer_stop = timeout(Duration::from_secs(2), self.runtime.stop()).await;
        self.client.stop().await;
        self.runtime.stop().await;
        let mut panic = None;
        for task in self.tasks.drain(..) {
            if let Err(error) = task.await {
                if panic.is_none() {
                    panic = Some(error);
                }
            }
        }
        self.lease.take();
        self.sender.take();
        if let Some(error) = panic {
            resume_unwind(error.into_panic());
        }
        assert!(
            client_stop.is_ok(),
            "managed client Stop exceeded its original bound"
        );
        assert!(
            peer_idle.is_ok() && peer_stop.is_ok(),
            "peer retirement exceeded fixture bound"
        );
        assert_eq!(
            self.closed.load(Ordering::SeqCst),
            1,
            "physical datagram owner must close exactly once"
        );
    }
}

#[cfg(all(
    any(target_vendor = "apple", all(windows, feature = "windows-uwp")),
    feature = "inbound-http",
    feature = "tun"
))]
#[tokio::test]
async fn bound_http_h3_opens_its_own_carrier_beside_the_active_pool() {
    let outbound = node(None, "body", false);
    let (client, _) = outbound.test_xhttp_clients().unwrap();
    assert!(client.permits_bound_h3_http_reuse());
    let mut ordinary = Fixture::new(client.clone(), false, 8, BATCH as u32);
    let ordinary_peer = ordinary.initialize().await;
    let mut bound = Fixture::new(client, false, 8, BATCH as u32);
    let raw = bound.raw.take().unwrap();
    let deadline = tokio::time::Instant::now() + LIMIT;
    #[cfg(windows)]
    let route = CancellationToken::new();
    #[cfg(windows)]
    let route_ref = Some(&route);
    #[cfg(not(windows))]
    let route_ref: Option<&CancellationToken> = None;
    let (stream, bound_peer) = timeout(LIMIT, async {
        tokio::join!(
            bound
                .client
                .open_exclusive_bound_h3(deadline, route_ref, async {
                    Ok(TransportIo::Quic(Box::new(raw)))
                }),
            async { bound.endpoint.accept().await.unwrap().await.unwrap() },
        )
    })
    .await
    .expect("bound HTTP must start a new QUIC connection");
    let stream = stream.unwrap();
    #[cfg(windows)]
    {
        route.cancel();
        timeout(LIMIT, bound_peer.closed()).await.expect(
            "route loss must retire the private connection while the business stream is held",
        );
        assert!(
            ordinary
                .native_peer
                .as_ref()
                .unwrap()
                .close_reason()
                .is_none()
        );
        assert!(
            bound
                .client
                .open_exclusive_bound_h3(deadline, Some(&route), async {
                    panic!("a retired route must not dial")
                })
                .await
                .is_err()
        );
    }
    let (_, pooled_lease) = ordinary
        .client
        .acquire(false, || async {
            panic!("ordinary H3 must reuse its active carrier")
        })
        .await
        .unwrap();
    assert!(Arc::ptr_eq(
        &ordinary.lease.as_ref().unwrap()._driver,
        &pooled_lease._driver,
    ));
    drop(pooled_lease);
    drop(stream);
    drop(bound_peer);
    drop(ordinary_peer);
    bound.stop().await;
    ordinary.stop().await;
}

#[cfg(all(
    any(target_vendor = "apple", all(windows, feature = "windows-uwp")),
    feature = "inbound-http",
    feature = "tun"
))]
#[tokio::test]
async fn bound_http_h3_split_opens_two_carriers_beside_the_active_pools() {
    let outbound = node(None, "body", true);
    let (upload, download) = outbound.test_xhttp_clients().unwrap();
    let download = download.unwrap();
    let mut pooled_upload = Fixture::new(upload.clone(), false, 8, BATCH as u32);
    let mut pooled_download = Fixture::new(download.clone(), true, 8, BATCH as u32);
    let pooled_peers = tokio::join!(pooled_upload.initialize(), pooled_download.initialize());
    let mut bound_upload = Fixture::new(upload, false, 8, BATCH as u32);
    let mut bound_download = Fixture::new(download, true, 8, BATCH as u32);
    let upload_raw = bound_upload.raw.take().unwrap();
    let download_raw = bound_download.raw.take().unwrap();
    let deadline = tokio::time::Instant::now() + LIMIT;
    #[cfg(windows)]
    let route = CancellationToken::new();
    #[cfg(windows)]
    let route_ref = Some(&route);
    #[cfg(not(windows))]
    let route_ref: Option<&CancellationToken> = None;
    let (stream, upload_peer, download_peer) = timeout(LIMIT, async {
        tokio::join!(
            bound_upload.client.open_exclusive_bound_h3_with_download(
                deadline,
                &bound_download.client,
                route_ref,
                async { Ok(TransportIo::Quic(Box::new(upload_raw))) },
                async { Ok(TransportIo::Quic(Box::new(download_raw))) },
            ),
            async { bound_upload.endpoint.accept().await.unwrap().await.unwrap() },
            async {
                bound_download
                    .endpoint
                    .accept()
                    .await
                    .unwrap()
                    .await
                    .unwrap()
            },
        )
    })
    .await
    .expect("bound split HTTP must start two new QUIC connections");
    let stream = stream.unwrap();
    #[cfg(windows)]
    {
        route.cancel();
        timeout(LIMIT, async { tokio::join!(upload_peer.closed(), download_peer.closed()) }).await
            .expect("route retirement must close both private H3 connections before the HTTP stream is dropped");
        assert!(
            pooled_upload
                .native_peer
                .as_ref()
                .unwrap()
                .close_reason()
                .is_none()
        );
        assert!(
            pooled_download
                .native_peer
                .as_ref()
                .unwrap()
                .close_reason()
                .is_none()
        );
    }
    drop(stream);
    drop((upload_peer, download_peer, pooled_peers));
    bound_upload.stop().await;
    bound_download.stop().await;
    pooled_upload.stop().await;
    pooled_download.stop().await;
}

async fn accept_h3(endpoint: &quinn::Endpoint) -> (quinn::Connection, Peer) {
    let conn = endpoint.accept().await.unwrap().await.unwrap();
    let peer = h3::server::builder()
        .max_field_section_size(16 * 1024)
        .build::<_, Bytes>(h3_quinn::Connection::new(conn.clone()))
        .await
        .unwrap();
    (conn, peer)
}

async fn next_req(peer: &mut Peer) -> (http::Request<()>, PeerStream) {
    peer.accept()
        .await
        .unwrap()
        .unwrap()
        .resolve_request()
        .await
        .unwrap()
}

#[cfg(all(
    windows,
    feature = "windows-uwp",
    feature = "inbound-http",
    feature = "tun"
))]
#[tokio::test]
async fn windows_bound_h3_stream_up_pairs_post_and_get() {
    use tokio::io::AsyncReadExt;

    // Separate upload/download connections.
    let split = configured_node(None, "h3", "body", true, "stream-up", false);
    let (up, down) = split.test_xhttp_clients().unwrap();
    let down = down.unwrap();
    assert!(up.permits_bound_h3_http_reuse() && down.permits_bound_h3_http_reuse());
    let mut upload = Fixture::new(up, false, 8, BATCH as u32);
    let mut download = Fixture::new(down, true, 8, BATCH as u32);
    let (up_raw, down_raw) = (upload.raw.take().unwrap(), download.raw.take().unwrap());
    let route = CancellationToken::new();
    let (stream, (_, mut up_peer), (_, mut down_peer)) = timeout(LIMIT, async {
        tokio::join!(
            upload.client.open_exclusive_bound_h3_with_download(
                tokio::time::Instant::now() + LIMIT,
                &download.client,
                Some(&route),
                async { Ok(TransportIo::Quic(Box::new(up_raw))) },
                async { Ok(TransportIo::Quic(Box::new(down_raw))) },
            ),
            accept_h3(&upload.endpoint),
            accept_h3(&download.endpoint),
        )
    })
    .await
    .expect("both configured physical H3 peers must observe the stream-up session");
    let stream = stream.unwrap();
    let (sent, received) = timeout(LIMIT, async {
        tokio::join!(next_req(&mut up_peer), next_req(&mut down_peer))
    })
    .await
    .unwrap();
    assert_eq!(sent.0.method(), http::Method::POST);
    assert_eq!(received.0.method(), http::Method::GET);
    let path = sent.0.uri().path();
    assert!(path.strip_prefix("/x/").is_some_and(|id| !id.is_empty()));
    assert_eq!(path, received.0.uri().path());
    drop((stream, sent, received, up_peer, down_peer));
    upload.stop().await;
    download.stop().await;
    split.shutdown().await;

    // Single shared connection with data flow and route retirement.
    let single = configured_node(None, "h3", "body", false, "stream-up", false);
    let (client, download) = single.test_xhttp_clients().unwrap();
    assert!(download.is_none() && client.permits_bound_h3_http_reuse());
    let mut fixture = Fixture::new(client, false, 8, BATCH as u32);
    let raw = fixture.raw.take().unwrap();
    let route = CancellationToken::new();
    let result = AssertUnwindSafe(timeout(LIMIT, async {
        let (stream, (peer, mut server)) = tokio::join!(
            fixture.client.open_exclusive_bound_h3(
                tokio::time::Instant::now() + LIMIT,
                Some(&route),
                async { Ok(TransportIo::Quic(Box::new(raw))) },
            ),
            accept_h3(&fixture.endpoint),
        );
        let mut stream = stream.unwrap();
        let (first, second) = (next_req(&mut server).await, next_req(&mut server).await);
        let (get, mut down, post, mut up) = if first.0.method() == http::Method::GET {
            (first.0, first.1, second.0, second.1)
        } else {
            (second.0, second.1, first.0, first.1)
        };
        assert_eq!(
            (get.method(), post.method()),
            (&http::Method::GET, &http::Method::POST)
        );
        assert!(
            get.uri()
                .path()
                .strip_prefix("/x/")
                .is_some_and(|id| !id.is_empty())
        );
        assert_eq!(get.uri().path(), post.uri().path());
        down.send_response(http::Response::new(())).await.unwrap();
        down.send_data(Bytes::from_static(b"down")).await.unwrap();
        let mut received = [0; 4];
        stream.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"down");
        stream.write_all(b"up").await.unwrap();
        stream.flush().await.unwrap();
        let mut payload = up.recv_data().await.unwrap().unwrap();
        assert_eq!(payload.copy_to_bytes(payload.remaining()), &b"up"[..]);
        route.cancel();
        peer.closed().await;
    }))
    .catch_unwind()
    .await;
    fixture.stop().await;
    single.shutdown().await;
    finish(result);
}

fn node(smux: Option<serde_json::Value>, placement: &str, split: bool) -> VlessOutbound {
    configured_node(smux, "h3", placement, split, "packet-up", false)
}

fn configured_node(
    smux: Option<serde_json::Value>,
    alpn: &str,
    placement: &str,
    split: bool,
    mode: &str,
    encryption: bool,
) -> VlessOutbound {
    let mut raw = serde_json::json!({
        "proxies":[{"name":"fixture", "type":"vless", "server":"example.com", "port":443,
            "uuid":"00000000-0000-0000-0000-000000000001", "tls":true, "alpn":[alpn],
            "network":"xhttp", "xhttp-opts":{"path":"/x", "mode":mode,
                "uplink-data-placement":placement}}], "rules":["MATCH,DIRECT"]
    });
    if let Some(smux) = smux {
        raw["proxies"][0]["smux"] = smux;
    }
    if matches!(placement, "header" | "cookie") {
        raw["proxies"][0]["xhttp-opts"]["uplink-data-key"] = "payload".into();
    }
    if split {
        raw["proxies"][0]["xhttp-opts"]["download-settings"] = serde_json::json!({
            "server":"download.example", "port":8443, "tls":true, "alpn":[alpn]});
    }
    if encryption {
        raw["proxies"][0]["encryption"] = serde_json::json!(format!(
            "mlkem768x25519plus.native.1rtt.{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([9_u8; 32])
        ));
    }
    let config = crate::config::Config::parse_yaml(raw.to_string().as_bytes()).unwrap();
    let proxy = &config.proxies[0];
    let crate::config::ProxyProtocol::Vless(settings) = &proxy.protocol else {
        panic!("not VLESS")
    };
    let endpoint = |name: &str, port| crate::dialer::ResolvedEndpoint {
        logical_host: name.into(),
        port,
        addresses: vec![SocketAddr::from(([192, 0, 2, 2], port))],
    };
    let mut node = VlessOutbound::new_with_endpoints(
        settings,
        endpoint("example.com", 443),
        split.then(|| endpoint("download.example", 8443)),
        crate::dialer::Dialer::default(),
    )
    .unwrap();
    node.configure_shared_xhttp_transport(proxy.smux.as_ref());
    node
}
fn shared_node(protocol: &str, placement: &str) -> VlessOutbound {
    node(
        Some(
            serde_json::json!({"enabled":true, "protocol":protocol, "only-tcp":false,
        "padding":false}),
        ),
        placement,
        false,
    )
}

fn overlap_version_mode_node(protocol: &str, alpn: &str, mode: &str) -> VlessOutbound {
    let smux =
        serde_json::json!({"enabled":true,"protocol":protocol,"only-tcp":false,"padding":false});
    configured_node(Some(smux), alpn, "auto", false, mode, false)
}

#[test]
fn overlap_other_http_versions_and_stream_modes_keep_original_factories() {
    for protocol in ["yamux", "smux"] {
        for (alpn, mode) in [
            ("http/1.1", "packet-up"),
            ("h2", "packet-up"),
            ("h3", "stream-up"),
            ("h3", "stream-one"),
        ] {
            let node = overlap_version_mode_node(protocol, alpn, mode);
            let (client, download) = node.test_xhttp_clients().unwrap();
            assert!(download.is_none());
            assert!(client.packet_up_policy.is_none());
            assert!(!client.shared_packet_up);
            assert!(!client.udp_budget_qualified());
            OutboundConnector::begin_shutdown(&node);
        }
    }
}

fn payload(sequence: usize) -> Vec<u8> {
    payload_len(sequence, BATCH)
}
fn payload_len(sequence: usize, length: usize) -> Vec<u8> {
    (0..length).map(|offset| byte(sequence, offset)).collect()
}
fn byte(sequence: usize, offset: usize) -> u8 {
    ((offset + 17 * sequence) % 251) as u8
}
async fn accept(peer: &mut Peer, session: &str, sequence: usize) -> PeerStream {
    let (request, stream) = next_req(peer).await;
    assert_eq!(request.method(), http::Method::POST);
    assert_eq!(request.uri().path(), format!("/x/{session}/{sequence}"));
    stream
}
async fn body(stream: &mut PeerStream, sequence: usize) {
    body_len(stream, sequence, BATCH).await;
}
async fn body_len(stream: &mut PeerStream, sequence: usize, length: usize) {
    let mut count = 0;
    while let Some(mut data) = stream.recv_data().await.unwrap() {
        while data.has_remaining() {
            assert!(count < length, "body exceeded its one bounded batch");
            assert_eq!(data.get_u8(), byte(sequence, count));
            count += 1;
        }
    }
    assert_eq!(count, length);
    assert!(stream.recv_trailers().await.unwrap().is_none());
}
async fn respond(stream: &mut PeerStream, status: u16) {
    stream
        .send_response(http::Response::builder().status(status).body(()).unwrap())
        .await
        .unwrap();
    stream.finish().await.unwrap();
}
async fn pending_write(writer: &mut packet_up::Writer) {
    assert!(
        std::future::poll_fn(|cx| Poll::Ready(Pin::new(&mut *writer).poll_write(cx, b"third")))
            .await
            .is_pending(),
        "nonempty third write crossed the response bound"
    );
}
async fn pending_flush(writer: &mut packet_up::Writer) {
    assert!(
        std::future::poll_fn(|cx| Poll::Ready(Pin::new(&mut *writer).poll_flush(cx)))
            .await
            .is_pending(),
        "unacknowledged bytes crossed strong flush"
    );
}
fn finish(result: Result<Result<(), tokio::time::error::Elapsed>, Box<dyn std::any::Any + Send>>) {
    match result {
        Ok(result) => result.expect("actual H3 feedback fixture timed out"),
        Err(panic) => resume_unwind(panic),
    }
}

#[cfg(all(
    windows,
    feature = "windows-uwp",
    feature = "inbound-http",
    feature = "tun"
))]
#[tokio::test]
async fn winrt_bound_carrier_origin_is_independent_of_h2mux_tuning() {
    use crate::transport::sing_mux::{Pool, SuppliedStream};
    use tokio::io::AsyncReadExt;
    let outbound = shared_node("h2mux", "body");
    assert!(outbound.can_capture_winrt_mux_origin());
    let (client, _) = outbound.test_xhttp_clients().unwrap();
    let mut fixture = Fixture::new(client, false, 8, BATCH as u32);
    let (dialer, revoked) = crate::windows::route_epoch::memory_dialer();
    let raw = fixture.raw.as_mut().unwrap();
    let address = raw.peer;
    raw.mux_route = dialer.windows_route_lease(address);
    let peer = fixture.initialize().await;
    let Some(SendRequest::H3(sender)) = &fixture.sender else {
        panic!("missing H3 sender");
    };
    let control = sender.udp_control.as_ref().unwrap();
    assert_eq!(control.winrt_http_peer(), Some((address, 9)));
    let wire = Arc::downgrade(control);
    for (tuned, explicit, expected) in [
        (false, false, packet_up::DEFAULT_OVERLAP),
        (true, false, packet_up::WINRT_H2MUX_OVERLAP),
        (true, true, packet_up::DEFAULT_OVERLAP),
    ] {
        let capture = UdpAssociationCapture {
            prove_winrt_origin: true,
            winrt_h2mux_tuning: tuned,
            ..Default::default()
        };
        assert_eq!(
            capture.winrt_packet_up_overlap(Some(&wire), explicit),
            expected
        );
    }
    let pool = Pool::new(crate::config::SingMuxConfig {
        enabled: true,
        max_connections: 2,
        ..Default::default()
    });
    let target = Destination::domain("origin.invalid", 443).unwrap();
    let deadline = tokio::time::Instant::now() + LIMIT;
    let mut servers = Vec::new();
    let mut make = || {
        let (io, mut peer) = tokio::io::duplex(65536);
        servers.push(tokio::spawn(async move {
            let mut preface = [0; 2];
            peer.read_exact(&mut preface).await.unwrap();
            assert_eq!(preface, [0, 2]);
            let mut server = h2::server::handshake(peer).await.unwrap();
            let mut held = Vec::new();
            while let Some(Ok((request, mut reply))) = server.accept().await {
                let mut response = reply.send_response(http::Response::new(()), false).unwrap();
                response
                    .send_data(Bytes::from_static(b"\0"), false)
                    .unwrap();
                held.push((request, response));
            }
        }));
        let supplied = SuppliedStream {
            io: Box::new(io),
            h3_udp: Some(wire.clone()),
            bound_http: None,
        };
        async move { Ok(supplied) }
    };
    let (first, _) = pool
        .open(&target, false, deadline, &mut make)
        .await
        .unwrap();
    assert!(
        pool.winrt_http_carrier().is_none(),
        "the normal pool would open a second carrier"
    );
    let (second, _) = pool
        .open(&target, false, deadline, &mut make)
        .await
        .unwrap();
    let previous = pool.winrt_http_carrier().unwrap();
    drop(second);
    let selected = pool.winrt_http_carrier().unwrap();
    assert!(
        previous != selected,
        "two carriers may have the same physical peer"
    );
    assert!(
        pool.open_warm_http(&target, deadline, &previous)
            .await
            .is_err()
    );
    let warm = pool
        .open_warm_http(&target, deadline, &selected)
        .await
        .unwrap();
    revoked.cancel();
    assert!(control.winrt_http_peer().is_none());
    assert!(pool.winrt_http_carrier().is_none());
    drop((first, warm));
    pool.stop().await;
    for server in servers {
        timeout(LIMIT, server).await.unwrap().unwrap();
    }
    drop(peer);
    fixture.stop().await;
    outbound.shutdown().await;

    // Smux and yamux also track WinRT mux route proof without granting UDP credit.
    for protocol in ["smux", "yamux"] {
        let node = shared_node(protocol, "body");
        assert!(node.can_capture_winrt_mux_origin());
        let (client, _) = node.test_xhttp_clients().unwrap();
        let mut fixture = Fixture::new(client, false, 8, BATCH as u32);
        let (dialer, revoke) = crate::windows::route_epoch::memory_dialer();
        let raw = fixture.raw.as_mut().unwrap();
        let address = raw.peer;
        raw.mux_route = dialer.windows_route_lease(address);
        let peer = fixture.initialize().await;
        let Some(SendRequest::H3(sender)) = &fixture.sender else {
            panic!("missing H3 sender");
        };
        let proof = sender.udp_control.as_ref().unwrap();
        assert!(!proof.udp_qualified);
        assert_eq!(proof.winrt_http_peer(), Some((address, 9)));
        revoke.cancel();
        assert!(proof.winrt_http_peer().is_none());
        drop(peer);
        fixture.stop().await;
        node.shutdown().await;
    }
}

#[tokio::test(start_paused = true)]
async fn qualified_default_partial_post_reaches_h3_before_ten_ms_with_strong_receipt() {
    for protocol in ["h2mux", "yamux", "smux"] {
        let node = shared_node(protocol, "body");
        let (client, _) = node.test_xhttp_clients().unwrap();
        let mut fixture = Fixture::new(client, false, 16, 256 * 1024);
        let result = AssertUnwindSafe(timeout(LIMIT, async {
            let mut peer = fixture.initialize().await;
            #[cfg(windows)]
            if let Some(SendRequest::H3(sender)) = &fixture.sender {
                assert_eq!(sender.udp_control.is_some(), protocol == "h2mux");
                #[cfg(all(feature = "windows-uwp", feature = "inbound-http", feature = "tun"))]
                if let Some(control) = &sender.udp_control {
                    assert!(control.winrt_http_peer().is_none());
                }
                let capture = UdpAssociationCapture {
                    winrt_h2mux_tuning: true,
                    ..Default::default()
                };
                let wire = sender.udp_control.as_ref().map(Arc::downgrade);
                for (explicit, expected) in [
                    (
                        false,
                        if protocol == "h2mux" {
                            packet_up::WINRT_H2MUX_OVERLAP
                        } else {
                            packet_up::DEFAULT_OVERLAP
                        },
                    ),
                    (true, packet_up::DEFAULT_OVERLAP),
                ] {
                    assert_eq!(
                        capture.winrt_packet_up_overlap(wire.as_ref(), explicit),
                        expected
                    );
                }
            }
            #[cfg(any(target_os = "linux", target_vendor = "apple"))]
            {
                let Some(SendRequest::H3(sender)) = &fixture.sender else {
                    unreachable!("fixture has a real H3 sender");
                };
                let capture = UdpAssociationCapture::default();
                let actual_control = sender.udp_control.is_some();
                assert_eq!(
                    capture.packet_up_delay(actual_control),
                    packet_up::DEFAULT_OVERLAP_DELAY
                );
                let capture = capture.with_short_tun_packet_up_delay();
                let expected = if protocol == "h2mux" {
                    Duration::from_millis(1)
                } else {
                    packet_up::DEFAULT_OVERLAP_DELAY
                };
                assert_eq!(capture.packet_up_delay(actual_control), expected);
            }
            let (arrived, arrival) = oneshot::channel();
            let (release, released) = oneshot::channel();
            fixture.spawn(async move {
                let mut first = accept(&mut peer, "default-five", 0).await;
                let at = tokio::time::Instant::now();
                body_len(&mut first, 0, 64).await;
                arrived.send(at).unwrap();
                released.await.unwrap();
                respond(&mut first, 200).await;
                let _ = peer.accept().await;
            });
            let mut writer = fixture.writer("default-five");
            let began = tokio::time::Instant::now();
            writer.write_all(&payload_len(0, 64)).await.unwrap();
            let at = arrival.await.unwrap();
            // Real peer headers/body/FIN are observed, not the delay expression.
            // Arrival may include transport service; the preceding 5 ms default
            // cannot pass this bound even when its transport service is immediate.
            let elapsed = at - began;
            assert!(
                elapsed >= Duration::from_millis(2),
                "partial POST bypassed aggregation"
            );
            assert!(
                elapsed < Duration::from_millis(5),
                "qualified default still waited five ms"
            );
            assert_eq!(writer.snapshot().accepted, 64);
            assert_eq!(writer.snapshot().committed, 0);
            pending_flush(&mut writer).await;
            release.send(()).unwrap();
            writer.flush().await.unwrap();
            assert_eq!(writer.snapshot().committed, 64);
            writer.shutdown().await.unwrap();
        }))
        .catch_unwind()
        .await;
        fixture.stop().await;
        node.shutdown().await;
        finish(result);
    }
}

#[cfg(windows)]
#[tokio::test(start_paused = true)]
async fn winrt_h2mux_submits_a_ready_64k_post_and_keeps_the_full_batch_capacity() {
    let early = 64 * 1024;
    for (overlap, explicit, length, immediate) in [
        (packet_up::WINRT_H2MUX_OVERLAP, false, early - 1, false),
        (packet_up::WINRT_H2MUX_OVERLAP, false, early, true),
        (packet_up::WINRT_H2MUX_OVERLAP, false, BATCH, true),
        (packet_up::WINRT_H2MUX_OVERLAP, true, early, false),
        (
            packet_up::Overlap::shared(Duration::from_millis(1)),
            false,
            early,
            false,
        ),
    ] {
        let node = shared_node("h2mux", "body");
        let (mut client, _) = node.test_xhttp_clients().unwrap();
        Arc::make_mut(&mut client.request.options).post_interval_explicit = explicit;
        let mut fixture = Fixture::new(client, false, 16, 256 * 1024);
        let result = AssertUnwindSafe(timeout(LIMIT, async {
            let mut peer = fixture.initialize().await;
            let (seen, arrived) = oneshot::channel();
            let (release, released) = oneshot::channel();
            fixture.spawn(async move {
                let mut post = accept(&mut peer, "threshold", 0).await;
                body_len(&mut post, 0, length).await;
                seen.send(()).unwrap();
                released.await.unwrap();
                respond(&mut post, 200).await;
                let _ = peer.accept().await;
            });
            let mut writer = fixture.writer_with("threshold", overlap);
            let bytes = payload_len(0, length);
            let began = tokio::time::Instant::now();
            let prefix = (early - 1).min(length - 1);
            writer.write_all(&bytes[..prefix]).await.unwrap();
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            assert_eq!(writer.snapshot().buffer_len, prefix);
            writer.write_all(&bytes[prefix..]).await.unwrap();
            for _ in 0..32 {
                tokio::task::yield_now().await;
            }
            assert_eq!(tokio::time::Instant::now(), began);
            assert_eq!(writer.snapshot().buffer_len == 0, immediate);
            arrived.await.unwrap();
            pending_flush(&mut writer).await;
            release.send(()).unwrap();
            writer.flush().await.unwrap();
            writer.shutdown().await.unwrap();
        }))
        .catch_unwind()
        .await;
        fixture.stop().await;
        node.shutdown().await;
        finish(result);
    }
}

#[cfg(windows)]
#[tokio::test(start_paused = true)]
async fn winrt_h2mux_only_wakes_the_post_owner_on_first_data_and_threshold_crossing() {
    for (overlap, explicit, threshold_wakes) in [
        (packet_up::WINRT_H2MUX_OVERLAP, false, true),
        (packet_up::WINRT_H2MUX_OVERLAP, true, false),
        (packet_up::DEFAULT_OVERLAP, false, false),
    ] {
        let node = shared_node("h2mux", "body");
        let (mut client, _) = node.test_xhttp_clients().unwrap();
        Arc::make_mut(&mut client.request.options).post_interval_explicit = explicit;
        let mut fixture = Fixture::new(client, false, 16, BATCH as u32);
        let result = AssertUnwindSafe(timeout(LIMIT, async {
            let mut peer = fixture.initialize().await;
            let bytes = payload_len(0, 66 * 1024);
            let length = bytes.len();
            fixture.spawn(async move {
                let mut post = accept(&mut peer, "wake", 0).await;
                body_len(&mut post, 0, length).await;
                respond(&mut post, 200).await;
                let _ = peer.accept().await;
            });
            let mut writer = fixture.writer_with("wake", overlap);
            // Inspect each actual Notify permit before yielding to the POST task.
            for (index, chunk) in bytes.chunks_exact(1024).enumerate() {
                writer.write_all(chunk).await.unwrap();
                assert_eq!(
                    writer.take_change_notification(),
                    !threshold_wakes || index == 0 || index == 63
                );
            }
            writer.flush().await.unwrap();
            assert_eq!(writer.snapshot().committed, length as u64);
            writer.shutdown().await.unwrap();
        }))
        .catch_unwind()
        .await;
        fixture.stop().await;
        node.shutdown().await;
        finish(result);
    }
}

#[cfg(windows)]
#[tokio::test]
async fn winrt_h2mux_holds_three_ordered_responses_with_one_default_body() {
    for (explicit, first_status) in [(false, 200), (false, 500), (true, 200)] {
        let depth = if explicit { 2 } else { 3 };
        let accepted = depth + usize::from(!explicit);
        let node = shared_node("h2mux", "body");
        let (mut client, _) = node.test_xhttp_clients().unwrap();
        Arc::make_mut(&mut client.request.options).post_interval_explicit = explicit;
        let mut fixture = Fixture::new(client, false, 16, 256 * 1024);
        let result = AssertUnwindSafe(timeout(LIMIT, async {
            let mut peer = fixture.initialize().await;
            let (checked, filled) = oneshot::channel();
            fixture.spawn(async move {
                let mut first = accept(&mut peer, "prefill", 0).await;
                body(&mut first, 0).await;
                let mut later = Vec::new();
                for sequence in 1..depth {
                    let mut post = accept(&mut peer, "prefill", sequence).await;
                    body(&mut post, sequence).await;
                    later.push(post);
                }
                for mut post in later.into_iter().rev() {
                    respond(&mut post, 200).await;
                }
                filled.await.unwrap();
                assert!(futures_util::poll!(std::pin::pin!(peer.accept())).is_pending());
                respond(&mut first, first_status).await;
                if first_status == 200 && !explicit {
                    let mut last = accept(&mut peer, "prefill", depth).await;
                    body(&mut last, depth).await;
                    respond(&mut last, 200).await;
                }
                let mut control = accept(&mut peer, "after-prefill", 0).await;
                body(&mut control, 0).await;
                respond(&mut control, 200).await;
                let _ = peer.accept().await;
            });
            let mut writer = fixture.writer_with("prefill", packet_up::WINRT_H2MUX_OVERLAP);
            writer.write_all(&payload(0)).await.unwrap();
            let backing = writer.snapshot().buffer_ptr;
            for sequence in 1..accepted {
                writer.write_all(&payload(sequence)).await.unwrap();
            }
            loop {
                let seen = writer.snapshot();
                if seen.ready_out_of_order && seen.ready_responses == depth - 1 {
                    assert_eq!(seen.occupied_responses, depth);
                    assert_eq!(seen.committed, 0);
                    if !explicit {
                        assert_eq!(seen.buffer_ptr, backing);
                        assert_eq!((seen.buffer_len, seen.buffer_capacity), (BATCH, BATCH));
                    }
                    break;
                }
                tokio::task::yield_now().await;
            }
            pending_write(&mut writer).await;
            pending_flush(&mut writer).await;
            checked.send(()).unwrap();
            if first_status == 200 {
                writer.flush().await.unwrap();
                assert_eq!(writer.snapshot().committed, (accepted * BATCH) as u64);
                writer.shutdown().await.unwrap();
            } else {
                assert!(
                    writer
                        .flush()
                        .await
                        .unwrap_err()
                        .to_string()
                        .contains("HTTP status 500")
                );
                assert_eq!(writer.snapshot().committed, 0);
                assert!(writer.write_all(b"after error").await.is_err());
            }
            let mut control = fixture.writer("after-prefill");
            control.write_all(&payload(0)).await.unwrap();
            control.shutdown().await.unwrap();
        }))
        .catch_unwind()
        .await;
        fixture.stop().await;
        node.shutdown().await;
        finish(result);
    }
}

#[tokio::test]
async fn two_held_post_responses_reuse_one_body_backing_and_bound_the_third_write() {
    for protocol in ["h2mux", "yamux", "smux"] {
        for placement in ["body", "auto"] {
            let node = shared_node(protocol, placement);
            let (client, download) = node.test_xhttp_clients().unwrap();
            assert!(download.is_none());
            check_two_held_post_responses(client, BATCH).await;
            node.shutdown().await;
        }
    }
}

#[cfg(all(windows, feature = "tun"))]
#[tokio::test]
async fn winrt_xudp_rearms_a_partial_batch_after_a_blocked_write() {
    let node = node(None, "body", false);
    let client = node
        .tun_xudp_xhttp(crate::session::InboundKind::Tun)
        .unwrap();
    let mut fixture = Fixture::new(client, false, 16, 256 * 1024);
    let batch = crate::limits::XHTTP_H3_SERIAL_PACKET_BATCH_BYTES;
    let result = AssertUnwindSafe(timeout(LIMIT, async {
        let mut peer = fixture.initialize().await;
        let (seen, ready) = oneshot::channel();
        let (release, released) = oneshot::channel();
        fixture.spawn(async move {
            let mut full = accept(&mut peer, "clock", 0).await;
            body_len(&mut full, 0, batch).await;
            seen.send(()).unwrap();
            released.await.unwrap();
            respond(&mut full, 200).await;
            let mut combined = accept(&mut peer, "clock", 1).await;
            body_len(&mut combined, 1, 2400).await;
            respond(&mut combined, 200).await;
            let mut idle = accept(&mut peer, "clock", 2).await;
            body_len(&mut idle, 2, 800).await;
            respond(&mut idle, 200).await;
            let _ = peer.accept().await;
        });
        let mut writer = fixture.writer("clock");
        writer.write_all(&payload_len(0, batch)).await.unwrap();
        ready.await.unwrap();
        pending_write(&mut writer).await;
        pending_flush(&mut writer).await;
        // No storage for the next batch is available during this response.
        tokio::time::sleep(Duration::from_millis(25)).await;
        release.send(()).unwrap();
        writer.flush().await.unwrap();
        let next = payload_len(1, 2400);
        tokio::time::pause();
        writer.write_all(&next[..1200]).await.unwrap();
        for _ in 0..48 {
            tokio::task::yield_now().await;
        }
        let held = writer.snapshot().buffer_len == 1200;
        if held {
            tokio::time::advance(Duration::from_millis(9)).await;
            writer.write_all(&next[1200..]).await.unwrap();
        }
        let combined = writer.snapshot().buffer_len == next.len();
        tokio::time::resume();
        assert!(
            held && combined,
            "response wait consumed the next datagram batch interval"
        );
        writer.flush().await.unwrap();
        assert_eq!(writer.snapshot().committed, (batch + 2400) as u64);
        // An idle writer still receives credit for elapsed time when no write
        // was blocked by the previous response.
        tokio::time::sleep(Duration::from_millis(25)).await;
        tokio::time::pause();
        writer.write_all(&payload_len(2, 800)).await.unwrap();
        for _ in 0..48 {
            tokio::task::yield_now().await;
        }
        let idle_submitted = writer.snapshot().buffer_len == 0;
        tokio::time::resume();
        assert!(idle_submitted, "an idle datagram paid an extra interval");
        writer.shutdown().await.unwrap();
    }))
    .catch_unwind()
    .await;
    fixture.stop().await;
    node.shutdown().await;
    finish(result);
}

#[cfg(all(any(target_vendor = "apple", windows), feature = "tun"))]
fn assert_tun_xudp_eligibility(placement: &str) -> (VlessOutbound, XHttpClient, XHttpClient) {
    use crate::session::InboundKind;
    let plain = node(None, placement, false);
    let (ordinary, _) = plain.test_xhttp_clients().unwrap();
    let datagrams = plain.tun_xudp_xhttp(InboundKind::Tun).unwrap();
    assert!(matches!(
        datagrams.packet_up_policy,
        Some(PacketUpPolicy::TunXudp)
    ));
    assert!(ordinary.packet_up_policy.is_none());
    assert!(Arc::ptr_eq(&ordinary.pool, &datagrams.pool));
    assert!(Arc::ptr_eq(&ordinary.owner, &datagrams.owner));
    assert!(plain.tun_xudp_xhttp(InboundKind::Socks5).is_none());
    for ineligible in [
        node(None, "body", true),
        node(None, "header", false),
        shared_node("smux", "body"),
    ] {
        assert!(ineligible.tun_xudp_xhttp(InboundKind::Tun).is_none());
    }
    (plain, ordinary, datagrams)
}

#[cfg(all(windows, feature = "tun"))]
#[test]
fn winrt_xudp_batch_clock_requires_an_implicit_serial_datagram_writer() {
    let (_plain, mut ordinary, _datagrams) = assert_tun_xudp_eligibility("body");
    Arc::make_mut(&mut ordinary.request.options).post_interval_explicit = true;
    assert!(ordinary.for_tun_xudp_packet_up().is_none());
}

#[cfg(all(target_vendor = "apple", feature = "tun"))]
#[tokio::test]
async fn apple_tun_xudp_overlaps_responses_with_one_48k_body() {
    let (plain, ordinary, client) = assert_tun_xudp_eligibility("auto");
    assert_eq!(
        client.h3_initial_send_window(),
        ordinary.h3_initial_send_window()
    );
    check_two_held_post_responses(client, crate::limits::XHTTP_H3_SERIAL_PACKET_BATCH_BYTES).await;
    plain.shutdown().await;
}

#[cfg(all(
    windows,
    feature = "windows-uwp",
    feature = "inbound-http",
    feature = "tun"
))]
#[tokio::test(start_paused = true)]
async fn winrt_bound_http_packet_up_waits_for_two_ordered_responses() {
    for explicit in [false, true] {
        let batch = if explicit {
            crate::limits::XHTTP_H3_SERIAL_PACKET_BATCH_BYTES
        } else {
            80 * 1024
        };
        let outbound = node(None, "body", false);
        let (mut client, _) = outbound.test_xhttp_clients().unwrap();
        Arc::make_mut(&mut client.request.options).post_interval_explicit = explicit;
        let mut fixture = Fixture::new(client, false, 8, 256 * 1024);
        let route = CancellationToken::new();
        let result = AssertUnwindSafe(timeout(LIMIT, async {
            let raw = fixture.raw.take().unwrap();
            let (acquired, (accepted, mut peer)) = tokio::join!(
                fixture.client.acquire_exclusive_h3(Some(&route), async {
                    Ok(TransportIo::Quic(Box::new(raw)))
                }),
                accept_h3(&fixture.endpoint),
            );
            let (sender, lease) = acquired.unwrap();
            fixture.sender = Some(sender);
            fixture.lease = Some(lease);
            #[cfg(feature = "interop-test")]
            {
                fixture.native_peer = Some(accepted);
                let SendRequest::H3(sender) = fixture.sender.as_ref().unwrap() else {
                    panic!("expected a private H3 connection")
                };
                let retained = if explicit {
                    1..=64 * 1024
                } else {
                    batch..=96 * 1024
                };
                udp_budget::native_prefix_in(&fixture, &sender.observation, retained).await;
            }
            #[cfg(not(feature = "interop-test"))]
            let _ = accepted;
            {
                let mut partial = fixture.writer("partial");
                let began = tokio::time::Instant::now();
                partial.write_all(&payload_len(0, 64)).await.unwrap();
                let mut post = accept(&mut peer, "partial", 0).await;
                let elapsed = began.elapsed();
                body_len(&mut post, 0, 64).await;
                if explicit {
                    assert!(elapsed >= Duration::from_millis(10));
                } else {
                    assert!(
                        (packet_up::DEFAULT_OVERLAP_DELAY..Duration::from_millis(10))
                            .contains(&elapsed),
                        "partial bound HTTP POST reached the peer after {elapsed:?}"
                    );
                }
                respond(&mut post, 200).await;
                partial.shutdown().await.unwrap();
            }
            let mut writer = fixture.writer("bound");
            writer.write_all(&payload_len(0, batch)).await.unwrap();
            let first = writer.snapshot();
            let mut a = accept(&mut peer, "bound", 0).await;
            body_len(&mut a, 0, batch).await;
            if explicit {
                pending_write(&mut writer).await;
                pending_flush(&mut writer).await;
                respond(&mut a, 200).await;
                writer.shutdown().await.unwrap();
                assert_eq!(writer.snapshot().committed, batch as u64);
                return;
            }
            timeout(
                Duration::from_secs(2),
                writer.write_all(&payload_len(1, batch)),
            )
            .await
            .expect("bound HTTP waited for the first response before admitting the second POST")
            .unwrap();
            let second = writer.snapshot();
            assert_eq!(first.buffer_ptr, second.buffer_ptr);
            assert_eq!(second.buffer_capacity, batch);
            let mut b = accept(&mut peer, "bound", 1).await;
            body_len(&mut b, 1, batch).await;
            timeout(
                Duration::from_secs(2),
                writer.write_all(&payload_len(2, batch)),
            )
            .await
            .expect("two outstanding responses blocked reuse of the returned body")
            .unwrap();
            respond(&mut b, 200).await;
            loop {
                let seen = writer.snapshot();
                if seen.ready_out_of_order {
                    assert_eq!(seen.occupied_responses, 2);
                    assert_eq!(seen.committed, 0);
                    assert_eq!((seen.buffer_len, seen.buffer_capacity), (batch, batch));
                    assert_eq!(seen.buffer_ptr, first.buffer_ptr);
                    break;
                }
                tokio::task::yield_now().await;
            }
            pending_flush(&mut writer).await;
            pending_write(&mut writer).await;
            assert!(futures_util::poll!(std::pin::pin!(peer.accept())).is_pending());
            respond(&mut a, 200).await;
            let mut c = accept(&mut peer, "bound", 2).await;
            body_len(&mut c, 2, batch).await;
            respond(&mut c, 200).await;
            writer.flush().await.unwrap();
            assert_eq!(writer.snapshot().committed, (3 * batch) as u64);
            writer.shutdown().await.unwrap();
        }))
        .catch_unwind()
        .await;
        fixture.stop().await;
        finish(result);
    }
}

async fn check_two_held_post_responses(client: XHttpClient, batch: usize) {
    let mut fixture = Fixture::new(client, false, 16, 256 * 1024);
    let result = AssertUnwindSafe(timeout(LIMIT, async {
        let mut peer = fixture.initialize().await;
        let (first, arrived_first) = oneshot::channel();
        let (second, arrived_second) = oneshot::channel();
        let (release, released) = oneshot::channel();
        fixture.spawn(async move {
            let mut a = accept(&mut peer, "two", 0).await;
            body_len(&mut a, 0, batch).await;
            first.send(()).unwrap();
            let mut b = accept(&mut peer, "two", 1).await;
            body_len(&mut b, 1, batch).await;
            second.send(()).unwrap();
            released.await.unwrap();
            respond(&mut a, 200).await;
            respond(&mut b, 200).await;
            let _ = peer.accept().await;
        });
        let mut writer = fixture.writer("two");
        writer.write_all(&payload_len(0, batch)).await.unwrap();
        // Read before the current-thread worker takes the Vec.
        let first = writer.snapshot();
        assert_eq!(first.buffer_len, batch);
        assert_eq!(first.buffer_capacity, batch);
        arrived_first.await.unwrap();
        writer.write_all(&payload_len(1, batch)).await.unwrap();
        let second = writer.snapshot();
        assert_eq!(second.buffer_len, batch);
        assert_eq!(second.buffer_capacity, batch);
        assert_eq!(second.buffer_ptr, first.buffer_ptr);
        arrived_second.await.unwrap();
        pending_write(&mut writer).await;
        pending_flush(&mut writer).await;
        assert_eq!(writer.snapshot().accepted, (2 * batch) as u64);
        assert_eq!(writer.snapshot().committed, 0);
        release.send(()).unwrap();
        writer.flush().await.unwrap();
        writer.shutdown().await.unwrap();
        assert_eq!(writer.snapshot().committed, (2 * batch) as u64);
    }))
    .catch_unwind()
    .await;
    fixture.stop().await;
    finish(result);
}

#[tokio::test]
async fn consumed_second_response_cannot_cross_a_failed_first_response_hole() {
    for protocol in ["h2mux", "yamux", "smux"] {
        let node = shared_node(protocol, "body");
        let (client, _) = node.test_xhttp_clients().unwrap();
        let mut fixture = Fixture::new(client, false, 16, 256 * 1024);
        let result = AssertUnwindSafe(timeout(LIMIT, async {
            let mut peer = fixture.initialize().await;
            let (second, arrived_second) = oneshot::channel();
            let (fail_first, failed_first) = oneshot::channel();
            fixture.spawn(async move {
                let mut a = accept(&mut peer, "hole", 0).await;
                body(&mut a, 0).await;
                let mut b = accept(&mut peer, "hole", 1).await;
                body(&mut b, 1).await;
                respond(&mut b, 200).await;
                second.send(()).unwrap();
                failed_first.await.unwrap();
                respond(&mut a, 500).await;
                // A fresh writer on this same live H3 connection is a positive
                // barrier: a replayed failed session would not match this request.
                let mut control = accept(&mut peer, "control", 0).await;
                body(&mut control, 0).await;
                respond(&mut control, 200).await;
                let _ = peer.accept().await;
            });
            let mut writer = fixture.writer("hole");
            writer.write_all(&payload(0)).await.unwrap();
            writer.write_all(&payload(1)).await.unwrap();
            arrived_second.await.unwrap();
            loop {
                let seen = writer.snapshot();
                if seen.ready_out_of_order {
                    assert_eq!(seen.occupied_responses, 2);
                    assert_eq!(seen.ready_responses, 1);
                    assert_eq!(seen.committed, 0);
                    break;
                }
                tokio::task::yield_now().await;
            }
            // These are checks after actual response consumption, not a race with
            // an unpolled response future. Pending alone would be insufficient.
            pending_write(&mut writer).await;
            pending_flush(&mut writer).await;
            fail_first.send(()).unwrap();
            let failure = writer.flush().await.unwrap_err();
            assert!(
                failure.to_string().contains("HTTP status 500"),
                "wrong failure: {failure}"
            );
            assert_eq!(writer.snapshot().committed, 0);
            assert!(writer.write_all(b"no replay").await.is_err());
            let mut control = fixture.writer("control");
            control.write_all(&payload(0)).await.unwrap();
            control.flush().await.unwrap();
            control.shutdown().await.unwrap();
        }))
        .catch_unwind()
        .await;
        fixture.stop().await;
        node.shutdown().await;
        finish(result);
    }
}

#[tokio::test]
async fn one_peer_stream_credit_jointly_drives_old_response_and_next_open() {
    for protocol in ["h2mux", "yamux", "smux"] {
        let node = shared_node(protocol, "body");
        let (client, _) = node.test_xhttp_clients().unwrap();
        let mut fixture = Fixture::new(client, false, 1, 256 * 1024);
        let result = AssertUnwindSafe(timeout(LIMIT, async {
            let mut peer = fixture.initialize().await;
            let (first, arrived_first) = oneshot::channel();
            let (release, released) = oneshot::channel();
            let (second, arrived_second) = oneshot::channel();
            fixture.spawn(async move {
                let mut a = accept(&mut peer, "credit", 0).await;
                body(&mut a, 0).await;
                first.send(()).unwrap();
                released.await.unwrap();
                respond(&mut a, 200).await;
                drop(a);
                let mut b = accept(&mut peer, "credit", 1).await;
                body(&mut b, 1).await;
                second.send(()).unwrap();
                respond(&mut b, 200).await;
                let _ = peer.accept().await;
            });
            let mut writer = fixture.writer("credit");
            writer.write_all(&payload(0)).await.unwrap();
            arrived_first.await.unwrap();
            writer.write_all(&payload(1)).await.unwrap();
            pending_write(&mut writer).await;
            pending_flush(&mut writer).await;
            release.send(()).unwrap();
            arrived_second.await.unwrap();
            writer.flush().await.unwrap();
            writer.shutdown().await.unwrap();
            assert_eq!(writer.snapshot().committed, (2 * BATCH) as u64);
        }))
        .catch_unwind()
        .await;
        fixture.stop().await;
        node.shutdown().await;
        finish(result);
    }
}

#[tokio::test]
async fn early_rejection_of_a_credit_blocked_body_cancels_and_joins_stop() {
    for protocol in ["h2mux", "yamux", "smux"] {
        let node = shared_node(protocol, "body");
        let (client, _) = node.test_xhttp_clients().unwrap();
        let mut fixture = Fixture::new(client, false, 16, 32 * 1024);
        let result = AssertUnwindSafe(timeout(LIMIT, async {
            let mut peer = fixture.initialize().await;
            let (prefix, saw_prefix) = oneshot::channel();
            let (reject, rejected) = oneshot::channel();
            fixture.spawn(async move {
                let mut a = accept(&mut peer, "early", 0).await;
                let data = a.recv_data().await.unwrap().unwrap();
                let count = data.remaining();
                assert!(count > 0 && count < BATCH);
                drop(data);
                prefix.send(count).unwrap();
                // No further request reads: the 32 KiB stream credit plus that
                // one consumed prefix cannot deliver this full 128 KiB body/FIN.
                rejected.await.unwrap();
                respond(&mut a, 500).await;
                let _ = peer.accept().await;
                drop(a);
            });
            let mut writer = fixture.writer("early");
            writer.write_all(&payload(0)).await.unwrap();
            assert!(saw_prefix.await.unwrap() < BATCH);
            assert!(writer.snapshot().in_flight);
            pending_write(&mut writer).await;
            pending_flush(&mut writer).await;
            reject.send(()).unwrap();
            let failure = writer.flush().await.unwrap_err();
            assert!(
                failure.to_string().contains("HTTP status 500"),
                "early status must be consumed while body is blocked: {failure}"
            );
            fixture.client.stop().await;
            assert!(writer.write_all(b"after Stop").await.is_err());
        }))
        .catch_unwind()
        .await;
        fixture.stop().await;
        node.shutdown().await;
        finish(result);
    }
}

#[tokio::test]
async fn dropping_a_completed_upload_preserves_its_fin_sibling_and_active_stop() {
    for protocol in ["h2mux", "yamux", "smux"] {
        let node = shared_node(protocol, "body");
        let (client, _) = node.test_xhttp_clients().unwrap();
        let mut fixture = Fixture::new(client, false, 16, 256 * 1024);
        let result = AssertUnwindSafe(timeout(LIMIT, async {
            let mut peer = fixture.initialize().await;
            let (first, arrived_first) = oneshot::channel();
            let (check, checked) = oneshot::channel();
            let (fin, fin_checked) = oneshot::channel();
            let (active, arrived_active) = oneshot::channel();
            fixture.spawn(async move {
                let mut a = accept(&mut peer, "drop", 0).await;
                body(&mut a, 0).await;
                first.send(()).unwrap();
                let mut b = accept(&mut peer, "sibling", 0).await;
                body(&mut b, 0).await;
                checked.await.unwrap();
                assert!(
                    a.recv_data().await.unwrap().is_none(),
                    "completed request FIN became a reset/error"
                );
                fin.send(()).unwrap();
                respond(&mut b, 200).await;
                let mut c = accept(&mut peer, "active", 0).await;
                body(&mut c, 0).await;
                active.send(()).unwrap();
                // Hold both pending responses until the owner's real Stop.
                let _ = peer.accept().await;
                drop((a, c));
            });
            let mut dropped = fixture.writer("drop");
            dropped.write_all(&payload(0)).await.unwrap();
            arrived_first.await.unwrap();
            pending_flush(&mut dropped).await;
            drop(dropped);
            let mut sibling = fixture.writer("sibling");
            sibling.write_all(&payload(0)).await.unwrap();
            check.send(()).unwrap();
            fin_checked.await.unwrap();
            sibling.flush().await.unwrap();
            sibling.shutdown().await.unwrap();
            let mut active = fixture.writer("active");
            active.write_all(&payload(0)).await.unwrap();
            arrived_active.await.unwrap();
            pending_flush(&mut active).await;
            fixture.client.stop().await;
            assert!(active.flush().await.is_err());
            assert!(active.write_all(b"after Stop").await.is_err());
        }))
        .catch_unwind()
        .await;
        fixture.stop().await;
        node.shutdown().await;
        finish(result);
    }
}

async fn serial_post(peer: &mut Peer, placement: &str, sequence: usize) -> PeerStream {
    let (request, mut stream) = next_req(peer).await;
    assert_eq!(request.method(), http::Method::POST);
    assert_eq!(request.uri().path(), format!("/x/serial/{sequence}"));
    if placement == "body" {
        body_len(&mut stream, sequence, 64).await;
    } else {
        let encoded = if placement == "header" {
            request
                .headers()
                .get("payload-0")
                .unwrap()
                .to_str()
                .unwrap()
        } else {
            request
                .headers()
                .get(http::header::COOKIE)
                .unwrap()
                .to_str()
                .unwrap()
                .split("; ")
                .find_map(|entry| entry.strip_prefix("payload_0="))
                .unwrap()
        };
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded)
            .unwrap();
        assert_eq!(bytes, payload_len(sequence, 64));
        assert!(
            stream.recv_data().await.unwrap().is_none(),
            "metadata payload has no HTTP body"
        );
        assert!(stream.recv_trailers().await.unwrap().is_none());
    }
    stream
}

#[tokio::test]
async fn normalized_ineligible_factories_keep_one_unacknowledged_body() {
    // Small writes avoid conflating the header/cookie request budget with the
    // serial-response gate. Full 128 KiB body geometry is tested separately.
    let shared = || serde_json::json!({"enabled":true,"protocol":"h2mux","only-tcp":false});
    let cases = [
        (None, false, "body"),
        (
            Some(serde_json::json!({"enabled":true,"protocol":"h2mux","only-tcp":true})),
            false,
            "body",
        ),
        (
            Some(serde_json::json!({"enabled":true,"protocol":"h2mux","padding":true})),
            false,
            "body",
        ),
        (
            Some(serde_json::json!({"enabled":true,"protocol":"yamux","only-tcp":true})),
            false,
            "body",
        ),
        (
            Some(serde_json::json!({"enabled":true,"protocol":"yamux","padding":true})),
            false,
            "body",
        ),
        (
            Some(serde_json::json!({"enabled":false,"protocol":"yamux","only-tcp":false})),
            false,
            "body",
        ),
        (
            Some(serde_json::json!({"enabled":true,"protocol":"yamux","only-tcp":false})),
            true,
            "body",
        ),
        (
            Some(serde_json::json!({"enabled":true,"protocol":"yamux","only-tcp":false})),
            false,
            "header",
        ),
        (
            Some(serde_json::json!({"enabled":true,"protocol":"yamux","only-tcp":false})),
            false,
            "cookie",
        ),
        (
            Some(serde_json::json!({"enabled":true,"protocol":"smux","only-tcp":true})),
            false,
            "body",
        ),
        (
            Some(serde_json::json!({"enabled":true,"protocol":"smux","padding":true})),
            false,
            "body",
        ),
        (
            Some(serde_json::json!({"enabled":false,"protocol":"smux","only-tcp":false})),
            false,
            "body",
        ),
        (
            Some(serde_json::json!({"enabled":true,"protocol":"smux","only-tcp":false})),
            true,
            "body",
        ),
        (
            Some(serde_json::json!({"enabled":true,"protocol":"smux","only-tcp":false})),
            false,
            "header",
        ),
        (
            Some(serde_json::json!({"enabled":true,"protocol":"smux","only-tcp":false})),
            false,
            "cookie",
        ),
        (
            Some(serde_json::json!({"enabled":false,"protocol":"h2mux","only-tcp":false})),
            false,
            "body",
        ),
        (Some(shared()), true, "body"),
        (Some(shared()), false, "header"),
        (Some(shared()), false, "cookie"),
    ];
    let ordinary = cases
        .into_iter()
        .map(|(smux, split, placement)| (node(smux, placement, split), placement));
    let encrypted = ["yamux", "smux"].into_iter().map(|protocol| {
        (
            configured_node(
                Some(serde_json::json!({"enabled":true,"protocol":protocol,"only-tcp":false})),
                "h3",
                "body",
                false,
                "packet-up",
                true,
            ),
            "body",
        )
    });
    for (node, placement) in ordinary.chain(encrypted) {
        let (upload, download) = node.test_xhttp_clients().unwrap();
        for (client, is_download) in
            std::iter::once((upload, false)).chain(download.map(|c| (c, true)))
        {
            let mut fixture = Fixture::new(client, is_download, 16, 256 * 1024);
            let result = AssertUnwindSafe(timeout(LIMIT, async {
                let mut peer = fixture.initialize().await;
                #[cfg(feature = "interop-test")]
                udp_budget::assert_default_send_retention(&fixture).await;
                if let SendRequest::H3(sender) = fixture.sender.as_ref().unwrap() {
                    assert!(
                        sender.udp_control.is_none(),
                        "excluded physical got a UDP raise control"
                    );
                }
                let (first, arrived_first) = oneshot::channel();
                let (release, released) = oneshot::channel();
                fixture.spawn(async move {
                    let mut a = serial_post(&mut peer, placement, 0).await;
                    first.send(()).unwrap();
                    released.await.unwrap();
                    respond(&mut a, 200).await;
                    let mut b = serial_post(&mut peer, placement, 1).await;
                    respond(&mut b, 200).await;
                    let _ = peer.accept().await;
                });
                let mut writer = fixture.writer("serial");
                writer.write_all(&payload_len(0, 64)).await.unwrap();
                arrived_first.await.unwrap();
                assert_eq!(writer.snapshot().accepted, 64);
                assert_eq!(writer.snapshot().committed, 0);
                assert!(
                    std::future::poll_fn(|cx| Poll::Ready(
                        Pin::new(&mut writer).poll_write(cx, &payload_len(1, 64))
                    ))
                    .await
                    .is_pending(),
                    "ineligible factory admitted a second write while first status was held"
                );
                pending_flush(&mut writer).await;
                release.send(()).unwrap();
                writer.write_all(&payload_len(1, 64)).await.unwrap();
                writer.flush().await.unwrap();
                writer.shutdown().await.unwrap();
                assert_eq!(writer.snapshot().committed, 128);
            }))
            .catch_unwind()
            .await;
            fixture.stop().await;
            if !matches!(&result, Ok(Ok(()))) {
                node.shutdown().await;
                finish(result);
            }
        }
        node.shutdown().await;
    }
}

#[cfg(feature = "interop-test")]
#[tokio::test]
async fn qualified_smux_overlap_keeps_native_send64_and_no_udp_raise_control() {
    for placement in ["body", "auto"] {
        let node = shared_node("smux", placement);
        let (client, download) = node.test_xhttp_clients().unwrap();
        assert!(download.is_none());
        let mut fixture = Fixture::new(client, false, 16, 256 * 1024);
        let result = AssertUnwindSafe(timeout(LIMIT, async {
            let peer = fixture.initialize().await;
            assert!(fixture.client.packet_up_policy.is_some());
            assert!(!fixture.client.shared_packet_up);
            assert!(!fixture.client.yamux_packet_up_send_retention);
            assert!(!fixture.client.udp_budget_qualified());
            // Actual Quinn send acceptance under the existing held-ACK probe,
            // not just comparison with a copied configuration constant.
            udp_budget::assert_default_send_retention(&fixture).await;
            let SendRequest::H3(sender) = fixture.sender.as_ref().unwrap() else {
                panic!("not H3")
            };
            assert!(sender.udp_control.is_none());
            drop(peer);
        }))
        .catch_unwind()
        .await;
        fixture.stop().await;
        node.shutdown().await;
        finish(result);
    }
}

#[cfg(feature = "interop-test")]
#[path = "h3_udp_budget_memory_tests.rs"]
mod udp_budget;
