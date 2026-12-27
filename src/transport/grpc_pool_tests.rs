use super::*;
use crate::resources::observation::{ResourceKind, ResourceProbe};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[cfg(feature = "outbound-masque")]
#[tokio::test(start_paused = true)]
async fn masque_h2_scoped_receive_window_reaches_wire_and_joins_stop() {
    let observation = ResourceProbe::default();
    let advertised = observation
        .scope(async {
            let mut owners = vec![
                ("generic", GrpcPool::new(GrpcOptions::default()), 64 * 1024),
                (
                    "masque-ip",
                    GrpcPool::masque_ip(),
                    if cfg!(windows) {
                        8 * 1024 * 1024
                    } else {
                        512 * 1024
                    },
                ),
            ];
            #[cfg(feature = "outbound-trusttunnel")]
            owners.push(("trusttunnel", GrpcPool::connect_client(), 64 * 1024));
            #[cfg(any(feature = "outbound-vmess", feature = "outbound-vless"))]
            owners.push((
                "client-first",
                GrpcPool::new_client_first(GrpcOptions::default()),
                64 * 1024,
            ));
            let mut advertised = Vec::new();
            for (name, pool, expected) in owners {
                let (raw, mut peer) = tokio::io::duplex(65536);
                // Supply the peer's empty SETTINGS; inspect the real h2
                // client's preface, SETTINGS and connection WINDOW_UPDATE.
                peer.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await.unwrap();
                let connection = pool.establish(Box::new(raw)).await.unwrap();
                let (window, connection_window) =
                    timeout_at(Instant::now() + Duration::from_secs(5), async {
                        let mut preface = [0; 24];
                        peer.read_exact(&mut preface).await.unwrap();
                        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
                        let mut window = None;
                        let mut connection_window = None;
                        while window.is_none() || connection_window.is_none() {
                            let mut header = [0; 9];
                            peer.read_exact(&mut header).await.unwrap();
                            let len = (usize::from(header[0]) << 16)
                                | (usize::from(header[1]) << 8)
                                | usize::from(header[2]);
                            assert!(len <= 16 * 1024);
                            let stream =
                                u32::from_be_bytes(header[5..9].try_into().unwrap()) & 0x7fff_ffff;
                            let mut body = vec![0; len];
                            peer.read_exact(&mut body).await.unwrap();
                            match header[3] {
                                4 if stream == 0 && header[4] & 1 == 0 => {
                                    assert_eq!(body.len() % 6, 0);
                                    for setting in body.chunks_exact(6) {
                                        if setting[..2] == [0, 4] {
                                            window = Some(u32::from_be_bytes(
                                                setting[2..].try_into().unwrap(),
                                            ));
                                        }
                                    }
                                }
                                8 if stream == 0 => {
                                    assert_eq!(body.len(), 4);
                                    let increment =
                                        u32::from_be_bytes(body.try_into().unwrap()) & 0x7fff_ffff;
                                    connection_window = Some(65535 + increment);
                                }
                                _ => {}
                            }
                        }
                        (window.unwrap(), connection_window.unwrap())
                    })
                    .await
                    .unwrap();
                pool.shutdown().await;
                assert!(pool.tasks.is_empty());
                assert!(connection.closed.load(Ordering::Acquire));
                assert_eq!(observation.snapshot().current(ResourceKind::Task), 0);
                drop(connection);
                drop(peer);
                advertised.push((name, window, connection_window, expected));
            }
            advertised
        })
        .await;
    assert!(observation.snapshot().is_idle());
    for (name, window, connection_window, expected) in advertised {
        assert_eq!(window, expected, "MASQUE_H2_SCOPED_STREAM_WINDOW: {name}");
        assert_eq!(
            connection_window,
            expected.max(128 * 1024),
            "{name} connection window"
        );
    }
}

#[cfg(feature = "outbound-masque")]
struct MasqueRequest {
    receive: h2::RecvStream,
    response: h2::server::SendResponse<bytes::Bytes>,
}

#[cfg(feature = "outbound-masque")]
fn masque_request(authority: &str) -> http::Request<()> {
    http::Request::builder()
        .method("CONNECT")
        .uri(http::Uri::builder().authority(authority).build().unwrap())
        .header("cf-connect-proto", "cf-connect-ip")
        .header("pq-enabled", "false")
        .header("user-agent", "")
        .body(())
        .unwrap()
}

#[cfg(feature = "outbound-masque")]
async fn masque_peer(
    peer: tokio::io::DuplexStream,
    requests: tokio::sync::mpsc::Sender<MasqueRequest>,
) {
    let mut connection = h2::server::handshake(peer).await.unwrap();
    while let Some(Ok((request, response))) = connection.accept().await {
        assert_eq!(request.method(), "CONNECT");
        assert!(request.uri().scheme().is_none());
        assert!(request.extensions().get::<h2::ext::Protocol>().is_none());
        assert_eq!(request.headers()["cf-connect-proto"], "cf-connect-ip");
        assert_eq!(request.headers()["pq-enabled"], "false");
        assert_eq!(request.headers()["user-agent"], "");
        assert!(!request.headers().contains_key("capsule-protocol"));
        if requests
            .send(MasqueRequest {
                receive: request.into_body(),
                response,
            })
            .await
            .is_err()
        {
            return;
        }
    }
}

#[cfg(feature = "outbound-masque")]
#[tokio::test(start_paused = true)]
async fn masque_h2_admission_preserves_data_and_sibling_until_joined_stop() {
    let observation = ResourceProbe::default();
    observation
        .scope(async {
            let peers = TaskTracker::new();
            let pool = GrpcPool::masque_ip();
            let count = AtomicUsize::new(0);
            let (requests, mut accepted) = tokio::sync::mpsc::channel(4);
            let factory = || async {
                count.fetch_add(1, Ordering::SeqCst);
                let (raw, peer) = tokio::io::duplex(65536);
                peers.spawn(masque_peer(peer, requests.clone()));
                Ok(Box::new(raw) as BoxStream)
            };
            let mut opening = Box::pin(pool.open_connect_admitted(
                masque_request("first.invalid:443"),
                Instant::now() + Duration::from_secs(5),
                factory,
            ));
            let mut first_peer = tokio::select! {
                request=accepted.recv()=>request.unwrap(),
                result=&mut opening=>panic!("CONNECT returned before response: {}", result.is_ok()),
            };
            std::future::poll_fn(|cx| {
                assert!(opening.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            let mut first_send = first_peer
                .response
                .send_response(http::Response::new(()), false)
                .unwrap();
            first_send
                .send_data(bytes::Bytes::from_static(b"server-first"), false)
                .unwrap();
            let mut first = opening.await.unwrap();
            tokio::time::advance(Duration::from_secs(6)).await;
            let mut prefix = [0; 12];
            first.read_exact(&mut prefix).await.unwrap();
            assert_eq!(&prefix, b"server-first");

            let mut opening = Box::pin(pool.open_connect_admitted(
                masque_request("sibling.invalid:443"),
                Instant::now() + Duration::from_secs(5),
                factory,
            ));
            let mut sibling_peer = tokio::select! {
                request=accepted.recv()=>request.unwrap(),
                result=&mut opening=>panic!("CONNECT returned before response: {}", result.is_ok()),
            };
            let mut sibling_send = sibling_peer
                .response
                .send_response(http::Response::new(()), false)
                .unwrap();
            let mut sibling = opening.await.unwrap();

            let mut opening = Box::pin(pool.open_connect_admitted(
                masque_request("reject.invalid:443"),
                Instant::now() + Duration::from_secs(5),
                factory,
            ));
            let mut rejected = tokio::select! {
                request=accepted.recv()=>request.unwrap(),
                result=&mut opening=>panic!("CONNECT returned before response: {}", result.is_ok()),
            };
            let _rejected_send = rejected
                .response
                .send_response(
                    http::Response::builder().status(201).body(()).unwrap(),
                    false,
                )
                .unwrap();
            assert_eq!(
                opening.await.err().unwrap().kind(),
                io::ErrorKind::InvalidData
            );
            assert!(rejected.receive.data().await.unwrap().is_err());

            first.write_all(b"past-deadline").await.unwrap();
            first.flush().await.unwrap();
            let upload = first_peer.receive.data().await.unwrap().unwrap();
            assert_eq!(upload.as_ref(), b"past-deadline");
            first_peer
                .receive
                .flow_control()
                .release_capacity(upload.len())
                .unwrap();
            first.shutdown().await.unwrap();
            assert!(first_peer.receive.data().await.unwrap().is_err());
            sibling_send
                .send_data(bytes::Bytes::from_static(b"alive"), false)
                .unwrap();
            let mut echo = [0; 5];
            sibling.read_exact(&mut echo).await.unwrap();
            assert_eq!(&echo, b"alive");
            assert_eq!(count.load(Ordering::SeqCst), 1);
            assert_eq!(observation.snapshot().current(ResourceKind::Task), 1);
            pool.shutdown().await;
            assert!(pool.tasks.is_empty());
            assert_eq!(observation.snapshot().current(ResourceKind::Task), 0);
            assert!(sibling.write_all(b"stopped").await.is_err());
            drop(first);
            drop(sibling);
            drop(first_send);
            drop(sibling_send);
            peers.close();
            peers.wait().await;
        })
        .await;
    assert!(observation.snapshot().is_idle());
}

#[cfg(feature = "outbound-masque")]
#[tokio::test(start_paused = true)]
async fn masque_h2_cancel_timeout_and_stop_reset_pending_admission() {
    let observation = ResourceProbe::default();
    observation
        .scope(async {
            let peers = TaskTracker::new();
            let pool = GrpcPool::masque_ip();
            let count = AtomicUsize::new(0);
            let (requests, mut accepted) = tokio::sync::mpsc::channel(4);
            let factory = || async {
                count.fetch_add(1, Ordering::SeqCst);
                let (raw, peer) = tokio::io::duplex(65536);
                peers.spawn(masque_peer(peer, requests.clone()));
                Ok(Box::new(raw) as BoxStream)
            };
            let mut opening = Box::pin(pool.open_connect_admitted(
                masque_request("cancel.invalid:443"),
                Instant::now() + Duration::from_secs(5),
                factory,
            ));
            let mut cancelled = tokio::select! {
                request=accepted.recv()=>request.unwrap(),
                result=&mut opening=>panic!("CONNECT returned before response: {}", result.is_ok()),
            };
            drop(opening);
            assert!(cancelled.receive.data().await.unwrap().is_err());

            let mut opening = Box::pin(pool.open_connect_admitted(
                masque_request("timeout.invalid:443"),
                Instant::now() + Duration::from_secs(5),
                factory,
            ));
            let mut expired = tokio::select! {
                request=accepted.recv()=>request.unwrap(),
                result=&mut opening=>panic!("CONNECT returned before response: {}", result.is_ok()),
            };
            tokio::time::advance(Duration::from_secs(6)).await;
            assert_eq!(opening.await.err().unwrap().kind(), io::ErrorKind::TimedOut);
            assert!(expired.receive.data().await.unwrap().is_err());

            let mut opening = Box::pin(pool.open_connect_admitted(
                masque_request("late-ready.invalid:443"),
                Instant::now() + Duration::from_secs(5),
                factory,
            ));
            let mut late = tokio::select! {
                request=accepted.recv()=>request.unwrap(),
                result=&mut opening=>panic!("CONNECT returned before response: {}", result.is_ok()),
            };
            let _late_send = late
                .response
                .send_response(http::Response::new(()), false)
                .unwrap();
            // Let the independent driver process an accepted response,
            // but do not poll admission again until setup has expired.
            tokio::time::advance(Duration::from_secs(6)).await;
            assert_eq!(opening.await.err().unwrap().kind(), io::ErrorKind::TimedOut);
            assert!(late.receive.data().await.unwrap().is_err());
            assert_eq!(count.load(Ordering::SeqCst), 1);

            let mut opening = Box::pin(pool.open_connect_admitted(
                masque_request("stop.invalid:443"),
                Instant::now() + Duration::from_secs(5),
                factory,
            ));
            let _stopped = tokio::select! {
                request=accepted.recv()=>request.unwrap(),
                result=&mut opening=>panic!("CONNECT returned before response: {}", result.is_ok()),
            };
            pool.shutdown().await;
            assert_eq!(
                opening.await.err().unwrap().kind(),
                io::ErrorKind::ConnectionAborted
            );
            assert!(pool.tasks.is_empty());
            assert_eq!(observation.snapshot().current(ResourceKind::Task), 0);
            peers.close();
            peers.wait().await;
        })
        .await;
    assert!(observation.snapshot().is_idle());
}

#[cfg(feature = "outbound-trusttunnel")]
#[tokio::test]
async fn trusttunnel_rejected_headers_wake_a_flow_control_blocked_writer() {
    let pool = GrpcPool::connect_client();
    let peers = TaskTracker::new();
    let reject = Arc::new(tokio::sync::Notify::new());
    let (accepted, ready) = tokio::sync::oneshot::channel();
    let (raw, peer) = tokio::io::duplex(65536);
    let signal = reject.clone();
    let streams = peers.clone();
    peers.spawn(async move {
        let mut connection = h2::server::Builder::new()
            .initial_window_size(0)
            .handshake::<_, bytes::Bytes>(peer)
            .await
            .unwrap();
        let (request, mut response) = connection.accept().await.unwrap().unwrap();
        streams.spawn(async move {
            accepted.send(()).unwrap();
            signal.notified().await;
            let send = response
                .send_response(
                    http::Response::builder().status(403).body(()).unwrap(),
                    false,
                )
                .unwrap();
            let _send = send;
            let mut receive = request.into_body();
            while receive.data().await.is_some_and(|data| data.is_ok()) {}
        });
        while connection.accept().await.is_some() {}
    });
    let request = http::Request::builder()
        .method("CONNECT")
        .uri(
            http::Uri::builder()
                .authority("example.invalid:443")
                .build()
                .unwrap(),
        )
        .body(())
        .unwrap();
    let mut stream = pool
        .open_connect(request, Instant::now() + Duration::from_secs(5), || async {
            Ok(Box::new(raw) as BoxStream)
        })
        .await
        .unwrap();
    ready.await.unwrap();
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    stream.write_all(b"blocked").await.unwrap();
    let (pending, reached) = tokio::sync::oneshot::channel();
    let mut pending = Some(pending);
    let writer = tokio::spawn(async move {
        let mut flush = Box::pin(stream.flush());
        std::future::poll_fn(|cx| {
            let result = flush.as_mut().poll(cx);
            if result.is_pending()
                && let Some(signal) = pending.take()
            {
                let _ = signal.send(());
            }
            result
        })
        .await
    });
    reached.await.unwrap();
    reject.notify_one();
    // Timeout observes the child join; its wake cannot re-poll the blocked
    // flush and hide a missing Close writer notification.
    assert!(
        tokio::time::timeout(Duration::from_secs(1), writer)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    pool.shutdown().await;
    peers.close();
    peers.wait().await;
}

#[cfg(feature = "outbound-trusttunnel")]
#[tokio::test(start_paused = true)]
async fn trusttunnel_h2_probe_idle_retirement_and_stop_admission() {
    let observation = ResourceProbe::default();
    observation
        .scope(async {
            let peers = TaskTracker::new();
            let count = AtomicUsize::new(0);
            let pool = GrpcPool::connect_client();
            let factory = || async {
                count.fetch_add(1, Ordering::SeqCst);
                let (raw, peer) = tokio::io::duplex(65536);
                let streams = peers.clone();
                peers.spawn(async move {
                    let mut connection = h2::server::handshake(peer).await.unwrap();
                    while let Some(Ok((request, mut response))) = connection.accept().await {
                        if request.uri().authority().unwrap().as_str() == "_check" {
                            assert!(request.body().is_end_stream());
                            response
                                .send_response(http::Response::new(()), true)
                                .unwrap();
                        } else {
                            let mut send = response
                                .send_response(http::Response::new(()), false)
                                .unwrap();
                            streams.spawn(async move {
                                let mut receive = request.into_body();
                                while let Some(Ok(data)) = receive.data().await {
                                    receive.flow_control().release_capacity(data.len()).unwrap();
                                    if send.send_data(data, false).is_err() {
                                        return;
                                    }
                                }
                            });
                        }
                    }
                });
                Ok(Box::new(raw) as BoxStream)
            };
            let request = |target| {
                http::Request::builder()
                    .method("CONNECT")
                    .uri(http::Uri::builder().authority(target).build().unwrap())
                    .body(())
                    .unwrap()
            };
            let mut first = pool
                .open_connect(
                    request("example.invalid:443"),
                    Instant::now() + Duration::from_secs(5),
                    factory,
                )
                .await
                .unwrap();
            first.write_all(b"first").await.unwrap();
            first.flush().await.unwrap();
            tokio::time::advance(Duration::from_secs(6)).await;
            // Headers arrived before the read: an expired setup deadline must
            // not invalidate an established CONNECT response.
            let mut echo = [0; 5];
            first.read_exact(&mut echo).await.unwrap();
            assert_eq!(&echo, b"first");
            first.shutdown().await.unwrap();
            drop(first);
            pool.probe(
                request("_check"),
                Instant::now() + Duration::from_secs(7),
                factory,
            )
            .await
            .unwrap();
            assert_eq!(count.load(Ordering::SeqCst), 1);
            tokio::time::advance(Duration::from_secs(31)).await;
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
            let mut second = pool
                .open_connect(
                    request("example.invalid:443"),
                    Instant::now() + Duration::from_secs(5),
                    factory,
                )
                .await
                .unwrap();
            assert_eq!(count.load(Ordering::SeqCst), 2);
            second.write_all(b"again").await.unwrap();
            second.flush().await.unwrap();
            second.read_exact(&mut echo).await.unwrap();
            assert_eq!(&echo, b"again");
            pool.shutdown().await;
            assert!(second.write_all(b"stopped").await.is_err());
            drop(second);
            let (raw, _peer) = tokio::io::duplex(65536);
            assert!(pool.establish(Box::new(raw)).await.is_err());
            assert!(pool.tasks.is_empty());
            assert!(
                pool.open_connect(
                    request("example.invalid:443"),
                    Instant::now() + Duration::from_secs(5),
                    factory
                )
                .await
                .is_err()
            );
            assert_eq!(count.load(Ordering::SeqCst), 2);
            peers.close();
            peers.wait().await;
        })
        .await;
    assert!(observation.snapshot().is_idle());
}

#[tokio::test]
async fn grpc_duplex_pool_keeps_response_and_sibling_after_end_stream_and_joins_stop() {
    let probe = ResourceProbe::default();
    probe
        .scope(async {
            tokio::time::timeout(Duration::from_secs(3), async {
                let tasks = TaskTracker::new();
                let count = Arc::new(AtomicUsize::new(0));
                let pool = GrpcPool::duplex(GrpcOptions::default());
                let factory = || async {
                    count.fetch_add(1, Ordering::SeqCst);
                    let (io, peer) = tokio::io::duplex(65536);
                    let sessions = tasks.clone();
                    tasks.spawn(async move {
                        let mut connection = h2::server::handshake(peer).await.unwrap();
                        while let Some(Ok((request, mut response))) = connection.accept().await {
                            assert_eq!(request.headers()["user-agent"], "grpc-go/1.36.0");
                            let mut send = response
                                .send_response(
                                    http::Response::builder()
                                        .status(200)
                                        .header("content-type", "application/grpc")
                                        .body(())
                                        .unwrap(),
                                    false,
                                )
                                .unwrap();
                            let mut receive = request.into_body();
                            sessions.spawn(async move {
                                while let Some(data) = receive.data().await {
                                    let Ok(data) = data else {
                                        return;
                                    };
                                    receive.flow_control().release_capacity(data.len()).unwrap();
                                    if send.send_data(data, false).is_err() {
                                        return;
                                    }
                                }
                                send.send_data(
                                    bytes::Bytes::from_static(b"\0\0\0\0\x06\x0a\x04tail"),
                                    false,
                                )
                                .unwrap();
                                let mut trailers = http::HeaderMap::new();
                                trailers.insert("grpc-status", "0".parse().unwrap());
                                send.send_trailers(trailers).unwrap();
                            });
                        }
                    });
                    Ok(Box::new(io) as BoxStream)
                };
                let deadline = Instant::now() + Duration::from_secs(2);
                let mut first = pool
                    .open("http://example.com/GunService/Tun", deadline, factory)
                    .await
                    .unwrap();
                let mut sibling = pool
                    .open("http://example.com/GunService/Tun", deadline, factory)
                    .await
                    .unwrap();
                assert_eq!(count.load(Ordering::SeqCst), 1);
                first.write_all(b"first").await.unwrap();
                first.shutdown().await.unwrap();
                first.shutdown().await.unwrap();
                // Upload is closed, but its response and physical lease survive.
                assert!(first.write_all(b"closed").await.is_err());
                assert_eq!(
                    pool.connections.lock().unwrap()[0]
                        .active
                        .load(Ordering::Acquire),
                    2
                );
                let mut response = Vec::new();
                first.read_to_end(&mut response).await.unwrap();
                assert_eq!(response, b"firsttail");
                sibling.write_all(b"alive").await.unwrap();
                sibling.flush().await.unwrap();
                let mut echo = [0; 5];
                sibling.read_exact(&mut echo).await.unwrap();
                assert_eq!(&echo, b"alive");
                assert_eq!(probe.snapshot().current(ResourceKind::Task), 1);
                pool.shutdown().await;
                assert_eq!(probe.snapshot().current(ResourceKind::Task), 0);
                assert_eq!(probe.snapshot().current(ResourceKind::Pool), 0);
                assert!(sibling.write_all(b"stopped").await.is_err());
                drop(first);
                drop(sibling);
                tasks.close();
                tasks.wait().await;
            })
            .await
            .unwrap();
        })
        .await;
    assert!(probe.snapshot().is_idle());
}
