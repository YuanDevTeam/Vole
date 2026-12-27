use std::{
    sync::atomic::{AtomicUsize, Ordering},
    task::{Wake, Waker},
};

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use super::*;

#[derive(Default)]
struct WakeCounter {
    wakes: AtomicUsize,
}

impl Wake for WakeCounter {
    fn wake(self: Arc<Self>) {
        self.wakes.fetch_add(1, Ordering::Relaxed);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.wakes.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn builds_canonical_default_paths() {
    assert_eq!(
        build_uri("example.com", "/x", None, None).unwrap(),
        "https://example.com/x/"
    );
    assert_eq!(
        build_uri("example.com", "/x?ed=1", Some("abc"), Some(7)).unwrap(),
        "https://example.com/x/abc/7?ed=1"
    );
}

#[test]
fn default_and_bounded_clients_keep_distinct_buffer_limits() {
    let config = XHttpConfig::new("example.com", "/x", XHttpMode::PacketUp).unwrap();
    let default = XHttpClient::new(config.clone());
    assert_eq!(default.send_buffer_size, 64 * 1024);
    assert_eq!(default.upload_chunk_size, 64 * 1024);

    let limited = XHttpClient::new_with_limits(config.clone(), 16 * 1024, 16 * 1024).unwrap();
    assert_eq!(limited.send_buffer_size, 16 * 1024);
    assert_eq!(limited.upload_chunk_size, 16 * 1024);
    assert!(XHttpClient::new_with_limits(config.clone(), 0, 16 * 1024).is_err());
    assert!(XHttpClient::new_with_limits(config, 16 * 1024, 0).is_err());
}

#[test]
fn request_templates_share_static_host_and_path_storage() {
    let client =
        XHttpClient::new(XHttpConfig::new("example.com", "/x", XHttpMode::PacketUp).unwrap());
    let cloned = client.request.clone();

    assert!(Arc::ptr_eq(&client.request.host, &cloned.host));
    assert!(Arc::ptr_eq(&client.request.path, &cloned.path));
}

#[test]
fn upload_response_drain_budget_bounds_frames_and_bytes_independently() {
    assert!(!upload_response_drain_budget_exhausted(
        MAX_UPLOAD_RESPONSE_FRAMES_PER_POLL - 1,
        MAX_UPLOAD_RESPONSE_BYTES_PER_POLL - 1,
    ));
    assert!(upload_response_drain_budget_exhausted(
        MAX_UPLOAD_RESPONSE_FRAMES_PER_POLL,
        0,
    ));
    assert!(upload_response_drain_budget_exhausted(
        0,
        MAX_UPLOAD_RESPONSE_BYTES_PER_POLL,
    ));
}

fn open_response_peer(server_io: tokio::io::DuplexStream, mode: XHttpMode) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut connection = h2::server::handshake(server_io).await.unwrap();
        let mut requests = Vec::new();
        let mut responses = Vec::new();
        while let Some(Ok((request, mut respond))) = connection.accept().await {
            let is_download = request.method() == Method::GET || mode == XHttpMode::StreamOne;
            let mut response = respond
                .send_response(http::Response::new(()), !is_download)
                .unwrap();
            if is_download {
                response
                    .send_data(Bytes::from_static(b"ready"), false)
                    .unwrap();
            }
            requests.push(request);
            responses.push(response);
        }
    })
}

#[cfg(all(windows, feature = "outbound-vless"))]
#[tokio::test]
async fn winrt_unified_reuse_opens_each_h2_mode_and_split_leg() {
    use tokio::io::AsyncReadExt;
    for (mode, split) in [
        (XHttpMode::StreamOne, false),
        (XHttpMode::StreamUp, false),
        (XHttpMode::PacketUp, false),
        (XHttpMode::PacketUp, true),
        (XHttpMode::StreamUp, true),
    ] {
        let mut client = XHttpClient::new(XHttpConfig::new("up.example", "/x", mode).unwrap());
        let mut down = XHttpClient::new(XHttpConfig::new("down.example", "/x", mode).unwrap());
        client.enable_active_h2_reuse(4);
        down.enable_active_h2_reuse(4);
        let scope = tokio_util::sync::CancellationToken::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        let mut peers = Vec::new();
        let mut new_io = || {
            let (io, peer) = tokio::io::duplex(65536);
            peers.push(open_response_peer(peer, mode));
            std::future::ready(Ok(Box::new(io) as BoxStream))
        };
        let mut first = if split {
            client
                .open_windows_split_h2(deadline, &down, &scope, || Ok(()), new_io(), new_io())
                .await
                .unwrap()
        } else {
            client
                .open_windows_active_h2(deadline, &scope, || Ok(()), new_io())
                .await
                .unwrap()
        };
        assert_eq!(first.read_u8().await.unwrap(), b'r');
        let no_dial = || async { panic!("live H2 leg unexpectedly dialed again") };
        let mut next = if split {
            client
                .open_windows_split_h2(deadline, &down, &scope, || Ok(()), no_dial(), no_dial())
                .await
                .unwrap()
        } else {
            client
                .open_windows_active_h2(deadline, &scope, || Ok(()), no_dial())
                .await
                .unwrap()
        };
        assert_eq!(next.read_u8().await.unwrap(), b'r');
        scope.cancel();
        drop((next, first));
        client.stop().await;
        down.stop().await;
        for peer in peers {
            tokio::time::timeout_at(deadline, peer)
                .await
                .unwrap()
                .unwrap();
        }
    }
}

#[cfg(all(windows, feature = "outbound-vless"))]
#[tokio::test]
async fn windows_stream_one_shares_only_live_h2_carriers() {
    use std::future::ready;
    use tokio_util::sync::CancellationToken;

    let mut client =
        XHttpClient::new(XHttpConfig::new("example.com", "/x", XHttpMode::StreamOne).unwrap());
    let mut sibling_client = client.clone();
    client.enable_active_h2_reuse(crate::limits::WINRT_H2_LEASES);
    sibling_client.enable_active_h2_reuse(crate::limits::WINRT_H2_LEASES);
    let route = CancellationToken::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let (first_io, first_peer) = tokio::io::duplex(64 * 1024);
    let first_peer = open_response_peer(first_peer, XHttpMode::StreamOne);
    let mut first = client
        .open_windows_active_h2(
            deadline,
            &route,
            || Ok(()),
            ready(Ok(Box::new(first_io) as BoxStream)),
        )
        .await
        .unwrap();
    assert_eq!(first.read_u8().await.unwrap(), b'r');
    let mut multiplexed = Vec::new();
    for _ in 1..12 {
        let mut stream = client
            .open_windows_active_h2(deadline, &route, || Ok(()), async {
                panic!("an available logical lease opened a physical carrier")
            })
            .await
            .unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), b'r');
        multiplexed.push(stream);
    }
    let (overflow_io, overflow_peer) = tokio::io::duplex(64 * 1024);
    let overflow_peer = open_response_peer(overflow_peer, XHttpMode::StreamOne);
    let mut opened = false;
    let mut overflow = client
        .open_windows_active_h2(deadline, &route, || Ok(()), async {
            opened = true;
            Ok(Box::new(overflow_io) as BoxStream)
        })
        .await
        .unwrap();
    assert!(opened, "a thirteenth stream must open another carrier");
    assert_eq!(overflow.read_u8().await.unwrap(), b'r');
    drop(overflow);
    tokio::time::timeout_at(deadline, overflow_peer)
        .await
        .unwrap()
        .unwrap();

    let (sibling_io, sibling_peer) = tokio::io::duplex(64 * 1024);
    let sibling_peer = open_response_peer(sibling_peer, XHttpMode::StreamOne);
    let mut sibling = sibling_client
        .open_windows_active_h2(
            deadline,
            &route,
            || Ok(()),
            ready(Ok(Box::new(sibling_io) as BoxStream)),
        )
        .await
        .unwrap();
    assert_eq!(sibling.read_u8().await.unwrap(), b'r');

    drop(first);
    drop(multiplexed);
    tokio::time::timeout_at(deadline, first_peer)
        .await
        .unwrap()
        .unwrap();
    assert!(!route.is_cancelled());
    assert_eq!(sibling.read_u8().await.unwrap(), b'e');

    route.cancel();
    tokio::time::timeout_at(deadline, sibling_peer)
        .await
        .unwrap()
        .unwrap();
    assert!(
        client
            .open_windows_active_h2(deadline, &route, || Ok(()), async {
                panic!("retired route attempted a physical dial")
            })
            .await
            .is_err()
    );
    client.stop().await;
}

#[cfg(all(windows, feature = "outbound-vless"))]
#[tokio::test]
async fn windows_stream_one_does_not_publish_a_dial_that_lost_its_proof() {
    use std::sync::atomic::AtomicBool;

    let mut client =
        XHttpClient::new(XHttpConfig::new("example.com", "/x", XHttpMode::StreamOne).unwrap());
    client.enable_active_h2_reuse(crate::limits::WINRT_H2_LEASES);
    let route = tokio_util::sync::CancellationToken::new();
    let current = AtomicBool::new(true);
    let (client_io, peer_io) = tokio::io::duplex(64 * 1024);
    let peer = tokio::spawn(async move {
        if let Ok(mut connection) = h2::server::handshake(peer_io).await {
            assert!(!matches!(connection.accept().await, Some(Ok(_))));
        }
    });
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let result = client
        .open_windows_active_h2(
            deadline,
            &route,
            || {
                current
                    .load(Ordering::SeqCst)
                    .then_some(())
                    .ok_or_else(|| io::Error::from(io::ErrorKind::Interrupted))
            },
            async {
                current.store(false, Ordering::SeqCst);
                Ok(Box::new(client_io) as BoxStream)
            },
        )
        .await;
    assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::Interrupted));
    tokio::time::timeout_at(deadline, peer)
        .await
        .unwrap()
        .unwrap();
    client.stop().await;
}

async fn assert_full_shutdown(mode: XHttpMode, independent_download: bool) {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let mut servers = vec![open_response_peer(server_io, mode)];
    let client = XHttpClient::new(XHttpConfig::new("example.com", "/x", mode).unwrap());
    let mut stream = if independent_download {
        let (download_io, download_server) = tokio::io::duplex(64 * 1024);
        servers.push(open_response_peer(download_server, mode));
        client
            .connect_with_download(Box::new(client_io), &client, Box::new(download_io))
            .await
            .unwrap()
    } else {
        client.connect(Box::new(client_io)).await.unwrap()
    };
    let mut greeting = [0; 5];
    stream.read_exact(&mut greeting).await.unwrap();
    assert_eq!(&greeting, b"ready");

    let (mut reader, mut writer) = tokio::io::split(stream);
    let (pending, observed_pending) = tokio::sync::oneshot::channel();
    let read = tokio::spawn(async move {
        let mut pending = Some(pending);
        let mut byte = [0];
        let mut output = ReadBuf::new(&mut byte);
        std::future::poll_fn(|cx| {
            let result = Pin::new(&mut reader).poll_read(cx, &mut output);
            if result.is_pending()
                && let Some(pending) = pending.take()
            {
                let _ = pending.send(());
            }
            result
        })
        .await
    });
    observed_pending.await.unwrap();
    writer.shutdown().await.unwrap();
    let result = tokio::time::timeout(std::time::Duration::from_secs(2), read)
        .await
        .expect("XHTTP shutdown left a blocked downstream reader")
        .unwrap();
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    assert_eq!(
        writer.write_all(b"late").await.unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    writer.shutdown().await.unwrap();
    for server in servers {
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("XHTTP connection survived shutdown")
            .unwrap();
    }
}

#[tokio::test]
async fn stream_one_shutdown_closes_both_directions_without_dropping_the_stream() {
    assert_full_shutdown(XHttpMode::StreamOne, false).await;
}

#[tokio::test]
async fn stream_up_shutdown_closes_both_directions_and_download_connections() {
    assert_full_shutdown(XHttpMode::StreamUp, false).await;
    assert_full_shutdown(XHttpMode::StreamUp, true).await;
}

#[tokio::test]
async fn packet_up_shutdown_closes_both_directions_and_download_connections() {
    assert_full_shutdown(XHttpMode::PacketUp, false).await;
    assert_full_shutdown(XHttpMode::PacketUp, true).await;
}

#[tokio::test]
async fn shutdown_discards_buffered_downlink_bytes() {
    for mode in [
        XHttpMode::StreamOne,
        XHttpMode::StreamUp,
        XHttpMode::PacketUp,
    ] {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = open_response_peer(server_io, mode);
        let client = XHttpClient::new(XHttpConfig::new("example.com", "/x", mode).unwrap());
        let mut stream = client.connect(Box::new(client_io)).await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), b'r');
        stream.shutdown().await.unwrap();
        assert_eq!(
            stream.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn shutdown_before_response_headers_releases_the_connection() {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (accepted, request_accepted) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let mut connection = h2::server::handshake(server_io).await.unwrap();
        let (_request, _respond) = connection.accept().await.unwrap().unwrap();
        accepted.send(()).unwrap();
        assert!(!matches!(connection.accept().await, Some(Ok(_))));
    });
    let client =
        XHttpClient::new(XHttpConfig::new("example.com", "/x", XHttpMode::StreamOne).unwrap());
    let mut stream = client.connect(Box::new(client_io)).await.unwrap();
    request_accepted.await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), stream.shutdown())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        stream.read_u8().await.unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn packet_up_shutdown_bounds_a_pending_post_and_rejects_further_io() {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (accepted, post_accepted) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let mut connection = h2::server::handshake(server_io).await.unwrap();
        let (_download, mut respond) = connection.accept().await.unwrap().unwrap();
        let _response = respond
            .send_response(http::Response::new(()), false)
            .unwrap();
        let (_post, _post_response) = connection.accept().await.unwrap().unwrap();
        accepted.send(()).unwrap();
        // Never acknowledge the POST. This is a real HTTP response wait,
        // not a mock of the internal upload future.
        assert!(!matches!(connection.accept().await, Some(Ok(_))));
    });
    let client =
        XHttpClient::new(XHttpConfig::new("example.com", "/x", XHttpMode::PacketUp).unwrap());
    let mut stream = client.connect(Box::new(client_io)).await.unwrap();
    stream.write_all(b"pending").await.unwrap();
    // Buffered write completion is not a POST acknowledgement. The owned
    // timer sends without further caller IO; the peer never acknowledges.
    post_accepted.await.unwrap();
    let started = std::time::Instant::now();
    tokio::time::timeout(Duration::from_secs(2), stream.shutdown())
        .await
        .expect("pending packet-up POST blocked connection close")
        .unwrap();
    assert!(started.elapsed() >= Duration::from_secs(1));
    assert_eq!(
        stream.read_u8().await.unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    assert_eq!(
        stream.write_all(b"late").await.unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn stream_one_is_a_single_full_duplex_post() {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (close_server, keep_server_alive) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let mut connection = h2::server::handshake(server_io).await.unwrap();
        let (request, mut respond) = connection.accept().await.unwrap().unwrap();
        assert_eq!(request.method(), Method::POST);
        assert_eq!(request.uri().path(), "/x/");
        assert_eq!(request.headers()["content-type"], "application/grpc");
        assert!(
            request.headers()["referer"]
                .to_str()
                .unwrap()
                .contains("x_padding=")
        );

        let handler = tokio::spawn(async move {
            let mut response = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            let mut body = request.into_body();
            let mut received = 0;
            while let Some(data) = body.data().await {
                let data = data.unwrap();
                received += data.len();
                response.send_data(data, false).unwrap();
                if received == 5 {
                    break;
                }
            }
            response.send_data(Bytes::new(), true).unwrap();
            // Retain the request body until the client closes; dropping it
            // now would reset a still-open upload before the reply drains.
            body
        });
        let mut keep_server_alive = keep_server_alive;
        tokio::select! {
            _ = &mut keep_server_alive => {}
            incoming = connection.accept() => {
                assert!(incoming.is_none(), "unexpected second stream-one request");
            }
        }
        let _body = handler.await.unwrap();
    });

    let client =
        XHttpClient::new(XHttpConfig::new("example.com", "/x", XHttpMode::StreamOne).unwrap());
    let mut stream = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        client.connect(Box::new(client_io)),
    )
    .await
    .expect("stream-one connect timed out")
    .unwrap();
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        stream.write_all(b"hello"),
    )
    .await
    .expect("stream-one write timed out")
    .unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        stream.read_to_end(&mut response),
    )
    .await
    .expect("stream-one read timed out")
    .unwrap();
    assert_eq!(response, b"hello");
    stream.shutdown().await.unwrap();
    let _ = close_server.send(());
    server.await.unwrap();
}

#[tokio::test]
async fn packet_up_uses_a_download_stream_and_sequenced_posts() {
    let (client_io, server_io) = tokio::io::duplex(128 * 1024);
    let (close_server, keep_server_alive) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let mut connection = h2::server::handshake(server_io).await.unwrap();
        let (download, mut download_respond) = connection.accept().await.unwrap().unwrap();
        assert_eq!(download.method(), Method::GET);
        let session_path = download.uri().path().to_owned();
        let download_stream = download_respond
            .send_response(http::Response::new(()), false)
            .unwrap();

        let (upload, mut upload_respond) = connection.accept().await.unwrap().unwrap();
        assert_eq!(upload.method(), Method::POST);
        assert_eq!(upload.uri().path(), format!("{session_path}/0"));
        let handler = tokio::spawn(async move {
            let mut payload = Vec::new();
            let mut body = upload.into_body();
            while let Some(data) = body.data().await {
                payload.extend_from_slice(&data.unwrap());
            }
            upload_respond
                .send_response(http::Response::new(()), true)
                .unwrap();
            let mut download_stream = download_stream;
            download_stream
                .send_data(Bytes::from(payload), true)
                .unwrap();
        });
        let mut keep_server_alive = keep_server_alive;
        tokio::select! {
            _ = &mut keep_server_alive => {}
            incoming = connection.accept() => {
                assert!(incoming.is_none(), "unexpected second packet-up POST");
            }
        }
        handler.await.unwrap();
    });

    let client =
        XHttpClient::new(XHttpConfig::new("example.com", "/x", XHttpMode::PacketUp).unwrap());
    let mut stream = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        client.connect(Box::new(client_io)),
    )
    .await
    .expect("packet-up connect timed out")
    .unwrap();
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        stream.write_all(b"packet"),
    )
    .await
    .expect("packet-up write timed out")
    .unwrap();
    stream.flush().await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        stream.read_to_end(&mut response),
    )
    .await
    .expect("packet-up read timed out")
    .unwrap();
    assert_eq!(response, b"packet");
    let _ = close_server.send(());
    server.await.unwrap();
}

#[tokio::test]
async fn stream_up_uses_get_and_continuous_post_on_one_connection() {
    let (client_io, server_io) = tokio::io::duplex(128 * 1024);
    let (close_server, keep_server_alive) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let mut connection = h2::server::handshake(server_io).await.unwrap();
        let (download, mut download_respond) = connection.accept().await.unwrap().unwrap();
        assert_eq!(download.method(), Method::GET);
        let session_path = download.uri().path().to_owned();
        let mut download_stream = download_respond
            .send_response(http::Response::new(()), false)
            .unwrap();

        let (upload, mut upload_respond) = connection.accept().await.unwrap().unwrap();
        assert_eq!(upload.method(), Method::POST);
        assert_eq!(upload.uri().path(), session_path);
        assert_eq!(upload.headers()["content-type"], "application/grpc");
        upload_respond
            .send_response(http::Response::new(()), true)
            .unwrap();

        let handler = async move {
            let mut payload = Vec::new();
            let mut body = upload.into_body();
            while let Some(data) = body.data().await {
                payload.extend_from_slice(&data.unwrap());
                if payload.len() == b"continuous".len() {
                    break;
                }
            }
            download_stream
                .send_data(Bytes::from(payload), true)
                .unwrap();
            body
        };
        tokio::pin!(handler);
        let _body = tokio::select! {
            body = &mut handler => body,
            incoming = connection.accept() => {
                panic!("stream-up connection ended before upload completed: {incoming:?}")
            }
        };
        let mut keep_server_alive = keep_server_alive;
        tokio::select! {
            _ = &mut keep_server_alive => {}
            incoming = connection.accept() => {
                assert!(incoming.is_none(), "unexpected third stream-up request");
            }
        }
    });

    let client =
        XHttpClient::new(XHttpConfig::new("example.com", "/x", XHttpMode::StreamUp).unwrap());
    let mut stream = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        client.connect(Box::new(client_io)),
    )
    .await
    .expect("stream-up connect timed out")
    .unwrap();
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        stream.write_all(b"continuous"),
    )
    .await
    .expect("stream-up write timed out")
    .unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        stream.read_to_end(&mut response),
    )
    .await
    .expect("stream-up read timed out")
    .unwrap();
    assert_eq!(response, b"continuous");
    stream.shutdown().await.unwrap();
    let _ = close_server.send(());
    server.await.unwrap();
}

async fn assert_independent_download(mode: XHttpMode) {
    let (upload_client_io, upload_server_io) = tokio::io::duplex(128 * 1024);
    let (download_client_io, download_server_io) = tokio::io::duplex(128 * 1024);
    let (payload_sender, payload_receiver) = tokio::sync::oneshot::channel::<(String, Vec<u8>)>();

    let upload_server = tokio::spawn(async move {
        let mut connection = h2::server::handshake(upload_server_io).await.unwrap();
        let (request, mut respond) = connection.accept().await.unwrap().unwrap();
        assert_eq!(request.method(), Method::POST);
        assert_eq!(request.uri().authority().unwrap(), "upload.example");

        let path = request.uri().path();
        let suffix = path.strip_prefix("/upload/").unwrap();
        let session_id = match mode {
            XHttpMode::PacketUp => {
                let (session_id, sequence) = suffix.rsplit_once('/').unwrap();
                assert_eq!(sequence, "0");
                assert!(!request.headers().contains_key("content-type"));
                session_id.to_owned()
            }
            XHttpMode::StreamUp => {
                assert!(!suffix.contains('/'));
                assert_eq!(request.headers()["content-type"], "application/grpc");
                suffix.to_owned()
            }
            XHttpMode::StreamOne => unreachable!("split stream-one is rejected"),
        };

        respond
            .send_response(http::Response::new(()), true)
            .unwrap();
        let handler = async move {
            let mut payload = Vec::new();
            let mut body = request.into_body();
            while let Some(data) = body.data().await {
                payload.extend_from_slice(&data.unwrap());
                if mode == XHttpMode::StreamUp && payload.len() == b"uplink".len() {
                    break;
                }
            }
            payload_sender.send((session_id, payload)).unwrap();
            body
        };
        tokio::pin!(handler);
        let _body = tokio::select! {
            body = &mut handler => body,
            incoming = connection.accept() => {
                panic!("upload connection ended before its request body: {incoming:?}")
            }
        };
        match connection.accept().await {
            None | Some(Err(_)) => {}
            Some(Ok(_)) => panic!("unexpected request on upload connection"),
        }
    });

    let download_server = tokio::spawn(async move {
        let mut connection = h2::server::handshake(download_server_io).await.unwrap();
        let (request, mut respond) = connection.accept().await.unwrap().unwrap();
        assert_eq!(request.method(), Method::GET);
        assert_eq!(request.uri().authority().unwrap(), "download.example");
        let session_id = request
            .uri()
            .path()
            .strip_prefix("/download/")
            .unwrap()
            .to_owned();
        assert!(!session_id.contains('/'));

        let handler = async move {
            let (upload_session_id, payload) = payload_receiver.await.unwrap();
            assert_eq!(upload_session_id, session_id);
            assert_eq!(payload, b"uplink");
            let mut response = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            response
                .send_data(Bytes::from_static(b"downlink"), true)
                .unwrap();
        };
        tokio::pin!(handler);
        tokio::select! {
            () = &mut handler => {}
            incoming = connection.accept() => {
                panic!("download connection ended before the response: {incoming:?}")
            }
        }
        match connection.accept().await {
            None | Some(Err(_)) => {}
            Some(Ok(_)) => panic!("unexpected request on download connection"),
        }
    });

    let upload_client =
        XHttpClient::new(XHttpConfig::new("upload.example", "/upload", mode).unwrap());
    let download_client = XHttpClient::new(
        XHttpConfig::new("download.example", "/download", XHttpMode::PacketUp).unwrap(),
    );
    let mut stream = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        upload_client.connect_with_download(
            Box::new(upload_client_io),
            &download_client,
            Box::new(download_client_io),
        ),
    )
    .await
    .expect("split XHTTP connect timed out")
    .unwrap();

    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        stream.write_all(b"uplink"),
    )
    .await
    .expect("split XHTTP write timed out")
    .unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        stream.read_to_end(&mut response),
    )
    .await
    .expect("split XHTTP read timed out")
    .unwrap();
    assert_eq!(response, b"downlink");
    stream.shutdown().await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(2), upload_server)
        .await
        .expect("upload connection task survived the returned stream")
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(2), download_server)
        .await
        .expect("download connection task survived the returned stream")
        .unwrap();
}

#[tokio::test]
async fn packet_up_can_split_upload_and_download_connections() {
    assert_independent_download(XHttpMode::PacketUp).await;
}

#[tokio::test]
async fn stream_up_can_split_upload_and_download_connections() {
    assert_independent_download(XHttpMode::StreamUp).await;
}

#[tokio::test]
async fn stream_up_upload_response_flood_yields_to_split_downlink_and_write() {
    const LARGE_FRAME_BYTES: usize = MAX_UPLOAD_RESPONSE_BYTES_PER_POLL / 2;

    let (upload_client_io, upload_server_io) = tokio::io::duplex(256 * 1024);
    let (download_client_io, download_server_io) = tokio::io::duplex(64 * 1024);
    let (upload_flood_sender, upload_flood_receiver) = tokio::sync::oneshot::channel();
    let (upload_body_sender, upload_body_receiver) = tokio::sync::oneshot::channel();
    let (download_sender, download_receiver) = tokio::sync::oneshot::channel();

    let upload_server = tokio::spawn(async move {
        let mut connection = h2::server::handshake(upload_server_io).await.unwrap();
        let (request, mut respond) = connection.accept().await.unwrap().unwrap();
        assert_eq!(request.method(), Method::POST);

        let handler = async move {
            let mut response = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            // The first client poll reaches the frame limit on tiny DATA.
            for _ in 0..MAX_UPLOAD_RESPONSE_FRAMES_PER_POLL {
                response.send_data(Bytes::from_static(b"x"), false).unwrap();
            }
            // The second reaches the independent byte limit on large DATA.
            // All queued bytes remain below the default HTTP/2 receive
            // window, so both budgets can be exercised without a peer
            // scheduling turn between the two manual client polls.
            for _ in 0..3 {
                response
                    .send_data(Bytes::from(vec![b'x'; LARGE_FRAME_BYTES]), false)
                    .unwrap();
            }
            // Let the concurrently polled connection flush the queued
            // response frames before the client performs one manual poll.
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            upload_flood_sender.send(()).unwrap();

            let mut body = request.into_body();
            let data = body.data().await.unwrap().unwrap();
            body.flow_control().release_capacity(data.len()).unwrap();
            upload_body_sender.send(data.to_vec()).unwrap();
            response.send_data(Bytes::new(), true).unwrap();
        };
        tokio::pin!(handler);
        tokio::select! {
            () = &mut handler => {}
            incoming = connection.accept() => {
                panic!("upload connection ended during response flood: {incoming:?}")
            }
        }
        match connection.accept().await {
            None | Some(Err(_)) => {}
            Some(Ok(_)) => panic!("unexpected request on upload connection"),
        }
    });

    let download_server = tokio::spawn(async move {
        let mut connection = h2::server::handshake(download_server_io).await.unwrap();
        let (request, mut respond) = connection.accept().await.unwrap().unwrap();
        assert_eq!(request.method(), Method::GET);
        let mut response = respond
            .send_response(http::Response::new(()), false)
            .unwrap();
        response
            .send_data(Bytes::from_static(b"downlink"), true)
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        download_sender.send(()).unwrap();
        match connection.accept().await {
            None | Some(Err(_)) => {}
            Some(Ok(_)) => panic!("unexpected request on download connection"),
        }
    });

    let upload_client = XHttpClient::new(
        XHttpConfig::new("upload.example", "/upload", XHttpMode::StreamUp).unwrap(),
    );
    let download_client = XHttpClient::new(
        XHttpConfig::new("download.example", "/download", XHttpMode::PacketUp).unwrap(),
    );
    let mut stream = upload_client
        .connect_with_download(
            Box::new(upload_client_io),
            &download_client,
            Box::new(download_client_io),
        )
        .await
        .unwrap();

    tokio::time::timeout(std::time::Duration::from_secs(2), upload_flood_receiver)
        .await
        .expect("upload response flood was not flushed")
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(2), download_receiver)
        .await
        .expect("split downlink was not flushed")
        .unwrap();

    let counter = Arc::new(WakeCounter::default());
    let waker = Waker::from(counter.clone());
    let mut context = Context::from_waker(&waker);
    let mut bytes = [0_u8; 8];
    let mut output = ReadBuf::new(&mut bytes);
    match Pin::new(stream.as_mut()).poll_read(&mut context, &mut output) {
        Poll::Ready(Ok(())) => {}
        result => panic!("split downlink did not progress in the budgeted poll: {result:?}"),
    }
    assert_eq!(output.filled(), b"downlink");
    assert!(
        counter.wakes.swap(0, Ordering::Relaxed) > 0,
        "frame budget did not self-wake after yielding to the downlink"
    );

    match Pin::new(stream.as_mut()).poll_write(&mut context, b"u") {
        Poll::Ready(Ok(1)) => {}
        result => panic!("split upload did not progress in the budgeted poll: {result:?}"),
    }
    assert!(
        counter.wakes.load(Ordering::Relaxed) > 0,
        "byte budget did not self-wake after yielding to the upload"
    );
    assert_eq!(
        tokio::time::timeout(std::time::Duration::from_secs(2), upload_body_receiver)
            .await
            .expect("split upload did not reach the server")
            .unwrap(),
        b"u"
    );

    drop(stream);
    tokio::time::timeout(std::time::Duration::from_secs(2), upload_server)
        .await
        .expect("upload connection task survived the returned stream")
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(2), download_server)
        .await
        .expect("download connection task survived the returned stream")
        .unwrap();
}

#[tokio::test]
async fn stream_one_rejects_independent_download_before_handshake() {
    let (upload_client_io, _upload_server_io) = tokio::io::duplex(1024);
    let (download_client_io, _download_server_io) = tokio::io::duplex(1024);
    let upload_client = XHttpClient::new(
        XHttpConfig::new("upload.example", "/upload", XHttpMode::StreamOne).unwrap(),
    );
    let download_client = XHttpClient::new(
        XHttpConfig::new("download.example", "/download", XHttpMode::PacketUp).unwrap(),
    );

    let result = tokio::time::timeout(
        std::time::Duration::from_millis(100),
        upload_client.connect_with_download(
            Box::new(upload_client_io),
            &download_client,
            Box::new(download_client_io),
        ),
    )
    .await
    .expect("stream-one validation attempted an HTTP/2 handshake");
    let error = match result {
        Ok(_) => panic!("stream-one unexpectedly accepted download settings"),
        Err(error) => error,
    };
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
}

#[tokio::test]
async fn failed_download_handshake_releases_the_upload_connection() {
    let (upload_client_io, upload_server_io) = tokio::io::duplex(16 * 1024);
    let (download_client_io, download_server_io) = tokio::io::duplex(1024);
    drop(download_server_io);

    let upload_server = tokio::spawn(async move {
        let mut connection = h2::server::handshake(upload_server_io).await.unwrap();
        match connection.accept().await {
            None | Some(Err(_)) => {}
            Some(Ok(_)) => panic!("request leaked after the download handshake failed"),
        }
    });
    let upload_client = XHttpClient::new(
        XHttpConfig::new("upload.example", "/upload", XHttpMode::PacketUp).unwrap(),
    );
    let download_client = XHttpClient::new(
        XHttpConfig::new("download.example", "/download", XHttpMode::PacketUp).unwrap(),
    );

    let result = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        upload_client.connect_with_download(
            Box::new(upload_client_io),
            &download_client,
            Box::new(download_client_io),
        ),
    )
    .await
    .expect("failed download handshake timed out");
    assert!(result.is_err());
    tokio::time::timeout(std::time::Duration::from_secs(2), upload_server)
        .await
        .expect("upload connection leaked after download handshake failure")
        .unwrap();
}
