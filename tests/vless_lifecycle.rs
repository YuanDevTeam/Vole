#![cfg(all(unix, feature = "outbound-vless"))]
#[path = "support/outbound_lifecycle.rs"]
mod lifecycle;

use std::io;
use vole::{
    config::{
        Config, ProxyProtocol, SecurityConfig, StreamTransport, VlessEncryption,
        VlessOutboundConfig, VlessTransport,
    },
    dialer::Dialer,
    outbound::{EstablishContext, OutboundConnector, UpstreamPath, VlessOutbound},
};

#[tokio::test(start_paused = true)]
async fn vless_all_handshakes_keep_the_original_deadline_and_join_cancelled_io() {
    for mode in ["tcp", "tls", "ws", "grpc", "http", "vision", "xhttp"] {
        let mut node = serde_json::json!({"name":"edge","type":"vless","server":"fixture.invalid","port":443,"uuid":"07070707-0707-0707-0707-070707070707","network":if mode=="tls" || mode=="vision" {"tcp"}else{mode}});
        match mode {
            "tls" | "xhttp" | "vision" => {
                if mode == "vision" {
                    node["flow"] = serde_json::json!("xtls-rprx-vision");
                }
                node["tls"] = serde_json::json!(true);
            }
            "grpc" => node["grpc-opts"] = serde_json::json!({"grpc-service-name":"edge"}),
            _ => {}
        }
        let parsed = Config::parse_yaml(
            serde_json::json!({"mixed-port":1080,"proxies":[node],"rules":["MATCH,edge"]})
                .to_string()
                .as_bytes(),
        )
        .unwrap();
        let ProxyProtocol::Vless(node) = &parsed.proxies[0].protocol else {
            unreachable!()
        };
        // Keep request submission blocked; a fully committed request may wait
        // for application data beyond the setup deadline.
        lifecycle::check_handshake_deadline(mode, 1, |path| {
            VlessOutbound::new_with_path(node, path).unwrap()
        })
        .await;
    }
}

#[test]
fn vless_rust_constructor_rejects_retired_transports() {
    let construct = |transport| {
        let config = VlessOutboundConfig {
            address: "fixture.invalid".into(),
            port: 443,
            id: uuid::Uuid::from_bytes([7; 16]),
            encryption: VlessEncryption::None,
            flow: String::new(),
            security: SecurityConfig::None,
            transport: VlessTransport::Stream(transport),
            packet_encoding: Default::default(),
            stream_options: Default::default(),
        };
        VlessOutbound::new_with_path(
            &config,
            UpstreamPath::LazyDirect {
                dialer: Dialer::default(),
            },
        )
    };
    let websocket = |header: &str| StreamTransport::WebSocket {
        uri: "ws://fixture.invalid/ws".into(),
        headers: Default::default(),
        max_early_data: 64,
        early_data_header_name: header.into(),
        handshake: Default::default(),
    };

    for (transport, message) in [
        (
            StreamTransport::H2 {
                uris: vec!["http://fixture.invalid/h2".into()],
            },
            "VLESS network h2 is unsupported",
        ),
        (
            websocket("X-Early-Data"),
            "VLESS WebSocket early data requires Sec-WebSocket-Protocol",
        ),
        (
            websocket(""),
            "VLESS WebSocket early data requires Sec-WebSocket-Protocol",
        ),
    ] {
        let error = construct(transport).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(error.to_string(), message);
    }
    assert!(construct(websocket("sEc-WeBsOcKeT-pRoToCoL")).is_ok());
}

#[test]
fn split_xhttp_construction_uses_default_stack_and_protect_failure_has_no_fallback() {
    // Use the default Rust thread stack. No server or outbound packet:
    // the first socket is rejected by the host-owned protection boundary.
    std::thread::Builder::new()
        .spawn(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                for alpn in ["h3", "h2", "http/1.1"] {
                    let raw = serde_json::json!({
                        "mixed-port": 1080,
                        "proxies": [{
                            "name": "edge", "type": "vless", "server": "192.0.2.1", "port": 443,
                            "uuid": "07070707-0707-0707-0707-070707070707",
                            "network": "xhttp", "tls": true, "alpn": [alpn],
                            "xhttp-opts": {
                                "mode": "packet-up", "reuse-settings": {},
                                "download-settings": {"reuse-settings": {}}
                            }
                        }],
                        "rules": ["MATCH,edge"]
                    });
                    let parsed = Config::parse_yaml(raw.to_string().as_bytes()).unwrap();
                    let ProxyProtocol::Vless(config) = &parsed.proxies[0].protocol else {
                        unreachable!()
                    };
                    let (endpoint, dialer, protect) = lifecycle::protected_endpoint();
                    let outbound = VlessOutbound::new(config, endpoint, dialer).unwrap();
                    assert!(
                        outbound
                            .connect_stream(lifecycle::session(), &EstablishContext::default())
                            .await
                            .is_err()
                    );
                    assert!((1..=2).contains(&protect.calls()));
                    outbound.shutdown().await;
                }
            });
        })
        .unwrap()
        .join()
        .unwrap();
}

#[tokio::test]
async fn vless_expired_deadline_and_protect_failure_never_fall_back() {
    let parsed = Config::parse_yaml(b"mixed-port: 1080\nproxies: [{name: edge, type: vless, server: 192.0.2.1, port: 443, uuid: 07070707-0707-0707-0707-070707070707}]\nrules: ['MATCH,edge']").unwrap();
    let ProxyProtocol::Vless(config) = &parsed.proxies[0].protocol else {
        unreachable!()
    };
    lifecycle::check_protect_failure(|path| VlessOutbound::new_with_path(config, path).unwrap())
        .await;
}
