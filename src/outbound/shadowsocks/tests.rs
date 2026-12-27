use super::*;
use crate::{config::ShadowsocksCipher, session::InboundKind};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use shadowsocks::relay::tcprelay::proxy_stream::ProxyServerStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn config(cipher: ShadowsocksCipher) -> ShadowsocksOutboundConfig {
    ShadowsocksOutboundConfig {
        address: "127.0.0.1".into(),
        port: 12345,
        cipher,
        password: STANDARD.encode(vec![7; cipher.key_len()]),
        plugin: None,
        udp_over_tcp: false,
    }
}

#[cfg(all(
    any(target_vendor = "apple", all(windows, feature = "windows-uwp")),
    feature = "inbound-http",
    feature = "tun"
))]
#[tokio::test]
async fn bound_plan_requires_exclusive_shadowsocks_tcp() {
    use crate::config::{ShadowsocksPlugin, StreamTransport, WebSocketHandshake};

    let dialer = crate::outbound::connector::test_bound_http_dialer();
    let session = StreamSession {
        inbound: InboundKind::Tun,
        source: "198.18.0.2:31000".parse().unwrap(),
        destination: Destination::Ip("192.0.2.20:443".parse().unwrap()),
        metadata: crate::session::InboundMetadata::new(443),
        sniffed_domain: None,
    };
    let plan = |node: &Arc<ShadowsocksOutbound>| {
        node.clone()
            .prepare_bound_http_tcp(session.clone(), EstablishContext::default())
    };
    let outbound = |config, dialer| {
        Arc::new(
            ShadowsocksOutbound::new_with_path(&config, UpstreamPath::LazyDirect { dialer })
                .unwrap(),
        )
    };
    let mut bare = config(ShadowsocksCipher::Aes128Gcm);
    bare.address = "192.0.2.10".into();
    bare.udp_over_tcp = true;
    let uot = outbound(bare.clone(), dialer.clone());
    let first = plan(&uot).unwrap();
    let second = plan(&uot).unwrap();
    assert!(first.reuse_key().unwrap().same(second.reuse_key().unwrap()));
    bare.udp_over_tcp = false;
    assert!(plan(&outbound(bare.clone(), dialer.clone())).is_some());

    let mut obfs = bare.clone();
    obfs.plugin = Some(ShadowsocksPlugin::Obfs {
        tls: true,
        host: "cover.invalid".into(),
    });
    let obfs = outbound(obfs, dialer.clone());
    assert!(plan(&obfs).is_some());
    obfs.begin_shutdown();
    assert!(plan(&obfs).is_none());

    let websocket = |gost, mux, max_early_data, handshake| {
        let mut config = bare.clone();
        config.plugin = Some(ShadowsocksPlugin::WebSocket {
            gost,
            mux,
            tls: None,
            transport: StreamTransport::WebSocket {
                uri: "ws://cover.invalid/".into(),
                headers: Default::default(),
                max_early_data,
                early_data_header_name: if max_early_data == 0 {
                    String::new()
                } else {
                    "Sec-WebSocket-Protocol".into()
                },
                handshake,
            },
        });
        config
    };
    let fixed = websocket(false, true, 0, WebSocketHandshake::WebSocket);
    let mux = outbound(fixed.clone(), dialer.clone());
    let first = plan(&mux).unwrap();
    let second = plan(&mux).unwrap();
    assert!(first.reuse_key().unwrap().same(second.reuse_key().unwrap()));
    mux.begin_shutdown();
    assert!(plan(&mux).is_none());
    assert!(matches!(
        first.connect().await,
        Err(DispatchError::NotAllowed)
    ));

    let mut dynamic = fixed.clone();
    dynamic.address = "proxy.invalid".into();
    for excluded in [
        dynamic,
        websocket(false, false, 0, WebSocketHandshake::WebSocket),
        websocket(true, true, 0, WebSocketHandshake::WebSocket),
        websocket(false, true, 128, WebSocketHandshake::WebSocket),
        websocket(
            false,
            true,
            0,
            WebSocketHandshake::HttpUpgrade { fast_open: false },
        ),
    ] {
        assert!(plan(&outbound(excluded, dialer.clone())).is_none());
    }
    let mux = outbound(fixed, dialer.clone());
    dialer.begin_shutdown();
    assert!(plan(&mux).is_none());
    assert!(plan(&outbound(bare, dialer)).is_none());
}

#[tokio::test]
async fn official_tcp_codecs_all_ciphers_first_payload_read_first_and_backpressure() {
    for cipher in [
        ShadowsocksCipher::Aes128Gcm,
        ShadowsocksCipher::Aes256Gcm,
        ShadowsocksCipher::Chacha20Poly1305,
    ] {
        for start in ["payload", "read", "empty-write"] {
            let config = config(cipher);
            let method = cipher.as_str().parse().unwrap();
            let key = vec![7; cipher.key_len()];
            let server_config =
                ServerConfig::new(("127.0.0.1", 12345), config.password, method).unwrap();
            let target = Destination::domain("fixture.invalid", 443).unwrap();
            let (client, server) = tokio::io::duplex(4096);
            let mut client = stream::SsStream::new(
                Context::new_shared(ServerType::Local),
                Box::new(client) as BoxStream,
                &server_config,
                address(&target),
            );
            let mut server = ProxyServerStream::from_stream(
                Context::new_shared(ServerType::Server),
                server,
                method,
                &key,
            );
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                tokio::join!(
                    async {
                        if start == "empty-write" {
                            assert_eq!(client.write(&[]).await.unwrap(), 0);
                        }
                        if start != "payload" {
                            let mut hello = [0; 5];
                            client.read_exact(&mut hello).await.unwrap();
                            assert_eq!(&hello, b"hello");
                        }
                        tokio::task::yield_now().await;
                        let payload = vec![0x5a; 128 * 1024];
                        client.write_all(&payload).await.unwrap();
                        client.shutdown().await.unwrap();
                        let mut result = Vec::new();
                        client.read_to_end(&mut result).await.unwrap();
                        assert_eq!(result, b"response");
                    },
                    async {
                        assert_eq!(server.handshake().await.unwrap(), address(&target));
                        if start != "payload" {
                            server.write_all(b"hello").await.unwrap();
                        }
                        let mut payload = Vec::new();
                        server.read_to_end(&mut payload).await.unwrap();
                        assert_eq!(payload, vec![0x5a; 128 * 1024]);
                        server.write_all(b"response").await.unwrap();
                        server.shutdown().await.unwrap();
                    }
                );
            })
            .await
            .unwrap();
        }
    }
}

#[tokio::test]
async fn official_tcp_codecs_all_ciphers_empty_half_close_keeps_response() {
    use std::{future::poll_fn, pin::Pin, task::Poll};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    for cipher in [
        ShadowsocksCipher::Aes128Gcm,
        ShadowsocksCipher::Aes256Gcm,
        ShadowsocksCipher::Chacha20Poly1305,
    ] {
        for start in ["fresh", "pending-read", "pending-shutdown"] {
            let config = config(cipher);
            let method = cipher.as_str().parse().unwrap();
            let server_config =
                ServerConfig::new(("127.0.0.1", 12345), config.password, method).unwrap();
            let target = Destination::domain("fixture.invalid", 443).unwrap();
            let (mut socket, mut peer) = tokio::io::duplex(4096);
            // Leave exactly one byte available so the first handshake makes
            // partial progress, then deterministically encounters backpressure.
            let mut prefill = [0x5a; 4095];
            if start != "fresh" {
                socket.write_all(&prefill).await.unwrap();
            }
            let mut client = stream::SsStream::new(
                Context::new_shared(ServerType::Local),
                Box::new(socket) as BoxStream,
                &server_config,
                address(&target),
            );
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                if start != "fresh" {
                    // Cancel after one poll, then let shutdown resume the same
                    // empty first write once transport capacity is available.
                    let pending = poll_fn(|cx| {
                        Poll::Ready(if start == "pending-read" {
                            Pin::new(&mut client).poll_read(cx, &mut ReadBuf::new(&mut [0]))
                        } else {
                            Pin::new(&mut client).poll_shutdown(cx)
                        })
                    })
                    .await;
                    assert!(pending.is_pending(), "{cipher:?}: {start}");
                    // Remove only fixture bytes; the partially written encrypted
                    // handshake remains queued for the official server codec.
                    peer.read_exact(&mut prefill).await.unwrap();
                    assert_eq!(prefill, [0x5a; 4095]);
                }
                client.shutdown().await.unwrap();
                let mut server = ProxyServerStream::from_stream(
                    Context::new_shared(ServerType::Server),
                    peer,
                    method,
                    &vec![7; cipher.key_len()],
                );
                tokio::join!(
                    async {
                        let mut response = Vec::new();
                        client.read_to_end(&mut response).await.unwrap();
                        assert_eq!(response, b"hello");
                    },
                    async {
                        assert_eq!(server.handshake().await.unwrap(), address(&target));
                        let mut payload = Vec::new();
                        server.read_to_end(&mut payload).await.unwrap();
                        assert!(payload.is_empty());
                        server.write_all(b"hello").await.unwrap();
                        server.shutdown().await.unwrap();
                    }
                );
            })
            .await
            .unwrap();
        }
    }
}

#[test]
fn official_eih_config_keeps_multiple_identities_in_declared_order() {
    for cipher in [ShadowsocksCipher::Aes128Gcm, ShadowsocksCipher::Aes256Gcm] {
        let mut cfg = config(cipher);
        cfg.password = [1, 2, 3]
            .map(|value| STANDARD.encode(vec![value; cipher.key_len()]))
            .join(":");
        let server = ServerConfig::new(
            ("127.0.0.1", 12345),
            cfg.password.clone(),
            cipher.as_str().parse().unwrap(),
        )
        .unwrap();
        assert_eq!(server.identity_keys().len(), 2);
        assert_eq!(
            server.identity_keys()[0].as_ref(),
            vec![1; cipher.key_len()]
        );
        assert_eq!(
            server.identity_keys()[1].as_ref(),
            vec![2; cipher.key_len()]
        );
        assert_eq!(server.key(), vec![3; cipher.key_len()]);
    }
}

#[tokio::test]
async fn tcp_response_header_time_salt_auth_and_fragmentation_follow_official_codec() {
    use shadowsocks::crypto::v2::tcp::TcpCipher;
    use std::time::{SystemTime, UNIX_EPOCH};
    for method in [
        ShadowsocksCipher::Aes128Gcm,
        ShadowsocksCipher::Aes256Gcm,
        ShadowsocksCipher::Chacha20Poly1305,
    ] {
        for case in [
            "valid-split-body",
            "stale",
            "future",
            "wrong-type",
            "wrong-request-salt",
            "wrong-request-salt-empty-response",
            "wrong-request-salt-header-only",
            "corrupt",
            "short-fixed-header",
        ] {
            let key = vec![7; method.key_len()];
            let cipher = method.as_str().parse().unwrap();
            let server =
                ServerConfig::new(("127.0.0.1", 12345), STANDARD.encode(&key), cipher).unwrap();
            let (client, mut peer) = tokio::io::duplex(4096);
            let mut client = stream::SsStream::new(
                Context::new_shared(ServerType::Local),
                Box::new(client) as BoxStream,
                &server,
                ("private-target.invalid".to_owned(), 80).into(),
            );
            client.write_all(b"private-payload").await.unwrap();
            let mut request_salt = vec![0; method.key_len()];
            peer.read_exact(&mut request_salt).await.unwrap();
            if case.starts_with("wrong-request-salt") {
                request_salt[0] ^= 1;
            }
            let response_salt = vec![9; method.key_len()];
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let timestamp = match case {
                "stale" => now - 120,
                "future" => now + 120,
                _ => now,
            };
            let mut header = vec![if case == "wrong-type" { 0 } else { 1 }];
            header.extend_from_slice(&timestamp.to_be_bytes());
            header.extend_from_slice(&request_salt);
            let body_length = u16::from(case != "wrong-request-salt-empty-response");
            header.extend_from_slice(&body_length.to_be_bytes());
            header.extend_from_slice(&[0; 16]);
            let mut codec = TcpCipher::new(cipher, &key, &response_salt);
            codec.encrypt_packet(&mut header);
            if case == "corrupt" {
                *header.last_mut().unwrap() ^= 1;
            }
            let mut wire = response_salt;
            wire.extend_from_slice(&header);
            if case == "short-fixed-header" {
                wire.truncate(wire.len() - 1);
            }
            peer.write_all(&wire).await.unwrap();
            let mut body = vec![0x5a; usize::from(body_length)];
            body.extend_from_slice(&[0; 16]);
            codec.encrypt_packet(&mut body);
            tokio::time::timeout(std::time::Duration::from_secs(1), async {
                if case == "valid-split-body" {
                    tokio::join!(
                        async {
                            let mut value = [0];
                            client.read_exact(&mut value).await.unwrap();
                            assert_eq!(value, [0x5a]);
                        },
                        async {
                            for byte in body {
                                peer.write_all(&[byte]).await.unwrap();
                                tokio::task::yield_now().await;
                            }
                        }
                    );
                } else if case == "wrong-request-salt-header-only" {
                    let error = client.read(&mut [0; 1]).await.unwrap_err();
                    assert_eq!(error.to_string(), "Shadowsocks stream operation failed");
                } else {
                    if case == "wrong-request-salt-empty-response" {
                        peer.write_all(&body).await.unwrap();
                    }
                    peer.shutdown().await.unwrap();
                    let error = client.read(&mut [0; 1]).await.unwrap_err();
                    assert_eq!(error.to_string(), "Shadowsocks stream operation failed");
                }
            })
            .await
            .unwrap();
        }
    }
}
