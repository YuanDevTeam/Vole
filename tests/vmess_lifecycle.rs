#![cfg(all(unix, feature = "outbound-vmess"))]
#[path = "support/outbound_lifecycle.rs"]
mod lifecycle;

use std::time::Duration;
use vole::{
    config::{Config, ProxyProtocol},
    outbound::{EstablishContext, OutboundConnector, UpstreamPath, vmess::VmessOutbound},
};

#[tokio::test(start_paused = true)]
async fn vmess_all_handshakes_keep_the_original_deadline_and_join_cancelled_io() {
    // Plain TCP has already submitted its request before business IO;
    // a delayed VMess response is not an unfinished transport handshake.
    for mode in ["tls", "ws", "grpc", "http", "h2", "upgrade", "upgrade-fast"] {
        let network = if mode == "tls" {
            "tcp"
        } else if mode.starts_with("upgrade") {
            "ws"
        } else {
            mode
        };
        let mut node = serde_json::json!({"name":"edge","type":"vmess","server":"fixture.invalid","port":443,"uuid":"07070707-0707-0707-0707-070707070707","network":network});
        match mode {
            "tls" => {
                node["tls"] = serde_json::json!(true);
            }
            "grpc" => node["grpc-opts"] = serde_json::json!({"grpc-service-name":"edge"}),
            "h2" => node["h2-opts"] = serde_json::json!({"host":["fixture.invalid"]}),
            "upgrade" | "upgrade-fast" => {
                node["ws-opts"] = serde_json::json!({"v2ray-http-upgrade":true,"v2ray-http-upgrade-fast-open":mode=="upgrade-fast"})
            }
            _ => {}
        }
        let parsed = Config::parse_yaml(
            serde_json::json!({"mixed-port":1080,"proxies":[node],"rules":["MATCH,edge"]})
                .to_string()
                .as_bytes(),
        )
        .unwrap();
        let ProxyProtocol::Vmess(node) = &parsed.proxies[0].protocol else {
            unreachable!()
        };
        // HTTP's request prefix stays unsubmitted. The other transports still
        // reach their original handshake-response or HTTP/2 SETTINGS wait.
        let capacity = if mode == "http" { 1 } else { 65536 };
        lifecycle::check_handshake_deadline(mode, capacity, |path| {
            VmessOutbound::new_with_path(node, path).unwrap()
        })
        .await;
    }
}

#[tokio::test]
async fn vmess_expired_deadline_and_protect_failure_never_fall_back() {
    let parsed = Config::parse_yaml(b"mixed-port: 1080\nproxies: [{name: edge, type: vmess, server: 192.0.2.1, port: 443, uuid: 07070707-0707-0707-0707-070707070707}]\nrules: ['MATCH,edge']").unwrap();
    let ProxyProtocol::Vmess(config) = &parsed.proxies[0].protocol else {
        unreachable!()
    };
    lifecycle::check_protect_failure(|path| VmessOutbound::new_with_path(config, path).unwrap())
        .await;
}

// This tests the actual outbound call site and complete-request submission,
// rather than retaining a post-establishment response-header timeout.
#[tokio::test(start_paused = true)]
async fn vmess_unsubmitted_request_keeps_original_deadline_and_releases_partial_io() {
    use tokio::io::AsyncReadExt;

    let parsed = Config::parse_yaml(br#"proxies:
  - {name: edge, type: vmess, server: fixture.invalid, port: 443, uuid: 07070707-0707-0707-0707-070707070707}
rules: ['MATCH,edge']
"#).unwrap();
    let ProxyProtocol::Vmess(node) = &parsed.proxies[0].protocol else {
        unreachable!()
    };
    // A complete authenticated VMess request cannot fit this unread pipe.
    let (supplied, mut peer) = lifecycle::memory_upstream(1);
    let outbound = VmessOutbound::new_with_path(node, UpstreamPath::proxy(supplied)).unwrap();
    let session = lifecycle::session();
    let context = EstablishContext::with_timeout(Duration::from_millis(250));
    {
        let connect = outbound.connect_stream(session, &context);
        tokio::pin!(connect);
        assert!(futures_util::poll!(connect.as_mut()).is_pending());
        tokio::time::advance(Duration::from_millis(151)).await;
        assert!(futures_util::poll!(connect.as_mut()).is_pending());
        tokio::time::advance(Duration::from_millis(100)).await;
        assert!(
            connect.await.is_err(),
            "request-prefix timeout cannot be released before successful submission"
        );
    }
    outbound.shutdown().await;
    let mut prefix = Vec::new();
    peer.read_to_end(&mut prefix).await.unwrap();
    assert_eq!(prefix.len(), 1);
}
