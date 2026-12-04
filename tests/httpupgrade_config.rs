#![cfg(any(feature = "outbound-vmess", feature = "outbound-trojan"))]

use serde_json::{Value, json};
use vole::config::{
    Config, ProxyProtocol, TrojanOutboundConfig, TrojanTransport, VmessOutboundConfig,
    VmessTransport, WebSocketHandshake,
};

const PROTOCOLS: &[&str] = &[
    #[cfg(feature = "outbound-vmess")]
    "vmess",
    #[cfg(feature = "outbound-trojan")]
    "trojan",
];

fn document(protocol: &str, options: Value) -> Vec<u8> {
    let mut node = json!({"name":"edge","type":protocol,"server":"example.com","port":443,"network":"ws","ws-opts":options});
    if protocol == "trojan" {
        node["password"] = json!("synthetic-upgrade");
    } else {
        node["uuid"] = json!("07070707-0707-0707-0707-070707070707");
    }
    serde_json::to_vec(&json!({"mixed-port":1080,"proxies":[node],"rules":["MATCH,edge"]})).unwrap()
}

#[test]
fn httpupgrade_rejects_ambiguous_modes_and_early_data_before_io() {
    for &protocol in PROTOCOLS {
        for fast in [false, true] {
            for early in [0, 1, 2048, 2049, 4096, u16::MAX] {
                let opts = json!({"v2ray-http-upgrade":true,"v2ray-http-upgrade-fast-open":fast,"max-early-data":early});
                assert!(Config::parse_yaml(&document(protocol, opts.clone())).is_ok());
                if early > 0 {
                    let mut explicit = opts;
                    explicit["early-data-header-name"] = json!("sEc-WeBsOcKeT-pRoToCoL");
                    assert!(Config::parse_yaml(&document(protocol, explicit)).is_ok());
                }
            }
        }
        for extra in [
            json!({"v2ray-http-upgrade":false,"v2ray-http-upgrade-fast-open":true}),
            json!({"v2ray-http-upgrade":null}),
            json!({"v2ray-http-upgrade":"true"}),
            json!({"v2ray-http-upgrade-fast-open":null}),
            json!({"v2ray-http-upgrade-fast-open":1}),
            json!({"max-early-data":65536}),
            json!({"max-early-data":-1}),
            json!({"max-early-data":null}),
            json!({"max-early-data":1,"early-data-header-name":""}),
            json!({"max-early-data":1,"early-data-header-name":"X-ED"}),
            json!({"max-early-data":0,"early-data-header-name":"Sec-WebSocket-Protocol"}),
            json!({"max-early-data":1,"early-data-header-name":null}),
            json!({"headers":{"Sec-WebSocket-Protocol":"override"}}),
            json!({"headers":{"Upgrade":"override"}}),
            json!({"headers":{"Host":"one.invalid","host":"two.invalid"}}),
            json!({"path":"relative"}),
        ] {
            let mut opts = json!({"v2ray-http-upgrade":true});
            opts.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            assert!(
                Config::parse_yaml(&document(protocol, opts.clone())).is_err(),
                "accepted {protocol} {opts}"
            );
        }
        let mut config: Value =
            serde_json::from_slice(&document(protocol, json!({"v2ray-http-upgrade":true})))
                .unwrap();
        for network in ["tcp", "grpc", "httpupgrade"] {
            config["proxies"][0]["network"] = json!(network);
            assert!(Config::parse_yaml(config.to_string().as_bytes()).is_err());
        }
    }
}

#[test]
fn httpupgrade_configuration_selects_raw_upgrade_and_normalizes_http_target() {
    for &protocol in PROTOCOLS {
        for fast_open in [false, true] {
            let config = Config::parse_yaml(&document(
                protocol,
                json!({
                    "path":"/upgrade?q=1#client-only","headers":{"Host":"cover.invalid:443"},
                    "v2ray-http-upgrade":true,"v2ray-http-upgrade-fast-open":fast_open,
                    "unexpected":true
                }),
            ))
            .unwrap();
            let (uri, headers, handshake) = match &config.proxies[0].protocol {
                ProxyProtocol::Trojan(TrojanOutboundConfig {
                    transport:
                        TrojanTransport::WebSocket {
                            uri,
                            headers,
                            handshake,
                            ..
                        },
                    ..
                })
                | ProxyProtocol::Vmess(VmessOutboundConfig {
                    transport:
                        VmessTransport::WebSocket {
                            uri,
                            headers,
                            handshake,
                            ..
                        },
                    ..
                }) => (uri, headers, handshake),
                _ => panic!("expected an HTTP Upgrade transport for {protocol}"),
            };
            assert_eq!(
                *handshake,
                WebSocketHandshake::HttpUpgrade { fast_open },
                "{protocol}"
            );
            assert!(uri.ends_with("/upgrade?q=1"), "{protocol}: {uri}");
            assert!(headers.iter().any(|(name, value)| {
                name.eq_ignore_ascii_case("host") && value == "cover.invalid:443"
            }));
        }
    }
}
