#![cfg(feature = "outbound-vless")]
use serde_json::{Value, json};
use vole::config::Config;

#[test]
fn inline_client_identity_is_validated_and_redacted_before_io() {
    use base64::Engine as _;
    let pem = |kind: &str, der: &[u8]| {
        format!(
            "-----BEGIN {kind}-----\n{}\n-----END {kind}-----\n",
            base64::engine::general_purpose::STANDARD.encode(der)
        )
    };
    let identity = rcgen::generate_simple_self_signed(vec!["fixture.invalid".into()]).unwrap();
    let certificate = pem("CERTIFICATE", identity.cert.der());
    let private_key = pem("PRIVATE KEY", &identity.signing_key.serialize_der());
    let config = Config::parse_yaml(&document(
        json!({"tls":true,"certificate":certificate,"private-key":private_key}),
    ))
    .unwrap();
    assert!(!format!("{config:?}").contains("BEGIN"));
    let other = rcgen::generate_simple_self_signed(vec!["other.invalid".into()]).unwrap();
    assert!(Config::parse_yaml(&document(json!({"tls":true,"certificate":certificate,"private-key":pem("PRIVATE KEY",&other.signing_key.serialize_der())}))).is_err());
    assert!(Config::parse_yaml(&document(json!({"tls":true,"certificate":certificate,"private-key":format!("{private_key}{private_key}")}))).is_err());
}

fn document(extra: Value) -> Vec<u8> {
    let mut node = json!({"name":"edge","type":"vless","server":"example.com","port":443,"uuid":"07070707-0707-0707-0707-070707070707"});
    node.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    serde_json::to_vec(&json!({"mixed-port":1080,"proxies":[node],"rules":["MATCH,edge"]})).unwrap()
}

#[test]
fn vision_requires_tcp_tls13_and_xudp_before_any_io() {
    use vole::config::{ProxyProtocol, SecurityConfig};
    let config =
        Config::parse_yaml(&document(json!({"flow":"xtls-rprx-vision","tls":true}))).unwrap();
    let ProxyProtocol::Vless(node) = &config.proxies[0].protocol else {
        unreachable!()
    };
    let SecurityConfig::Tls(tls) = &node.security else {
        unreachable!()
    };
    assert!(tls.tls13_only);
    for fields in [
        json!({"flow":"xtls-rprx-vision"}),
        json!({"flow":"xtls-rprx-vision","tls":true,"packet-encoding":"packetaddr"}),
        json!({"flow":"xtls-rprx-vision","tls":true,"network":"ws"}),
        json!({"flow":"xtls-rprx-vision","tls":true,"network":"grpc","grpc-opts":{"grpc-service-name":"test"}}),
        json!({"flow":"xtls-rprx-vision","tls":true,"network":"xhttp"}),
        json!({"flow":"xtls-rprx-vision-udp443"}),
        json!({"flow":"xtls-rprx-vision-udp443","tls":true,"network":"ws"}),
    ] {
        assert!(Config::parse_yaml(&document(fields)).is_err());
    }
    let udp443 = Config::parse_yaml(&document(
        json!({"flow":"xtls-rprx-vision-udp443","tls":true}),
    ))
    .unwrap();
    let ProxyProtocol::Vless(udp443_node) = &udp443.proxies[0].protocol else {
        unreachable!()
    };
    assert_eq!(udp443_node.flow, "xtls-rprx-vision");
}

#[test]
fn default_tcp_and_supported_udp_encodings_are_accepted_without_io() {
    let config = Config::parse_yaml(&document(json!({}))).expect("default plaintext TCP");
    assert!(!config.proxies[0].udp);
    assert!(!format!("{config:?}").contains("07070707"));
    for encoding in ["xudp", "none", "packetaddr", "packet"] {
        for tls in [false, true] {
            Config::parse_yaml(&document(
                json!({"network":"tcp","tls":tls,"udp":true,"packet-encoding":encoding}),
            ))
            .expect("VLESS TCP UDP encoding");
        }
    }
}

#[test]
fn omitted_null_and_empty_flow_use_plain_grpc() {
    use vole::config::{ProxyProtocol, StreamTransport, VlessTransport};
    let mut documents = [json!({}), json!({"flow": null}), json!({"flow": ""})]
        .into_iter()
        .map(|mut fields| {
            fields["network"] = json!("grpc");
            fields["grpc-opts"] = json!({"grpc-service-name": "edge"});
            document(fields)
        })
        .collect::<Vec<_>>();
    documents.push(
        br#"mixed-port: 1080
proxies:
  - name: edge
    type: vless
    server: example.com
    port: 443
    uuid: 07070707-0707-0707-0707-070707070707
    flow:
    network: grpc
    grpc-opts: {grpc-service-name: edge}
rules: ['MATCH,edge']
"#
        .to_vec(),
    );
    for yaml in documents {
        let config = Config::parse_yaml(&yaml).unwrap();
        let ProxyProtocol::Vless(node) = &config.proxies[0].protocol else {
            unreachable!()
        };
        assert!(node.flow.is_empty());
        assert!(matches!(
            node.transport,
            VlessTransport::Stream(StreamTransport::Grpc { .. })
        ));
    }
}

#[test]
fn tcp_and_existing_xhttp_reject_mismatched_and_future_options() {
    for fields in [
        json!({"network":"tcp","xhttp-opts":{}}),
        json!({"network":"xhttp","tls":false,"fingerprint":"ab".repeat(32)}),
        json!({"tls":false,"servername":"secret.invalid"}),
        json!({"tls":false,"alpn":[]}),
        json!({"packet-encoding":""}),
        json!({"packet-encoding":"raw"}),
        json!({"flow":"invalid-flow"}),
        json!({"flow":false}),
        json!({"encryption":"auto"}),
    ] {
        assert!(Config::parse_yaml(&document(fields)).is_err());
    }
    for key in [
        "name",
        "server",
        "port",
        "uuid",
        "tls",
        "udp",
        "xhttp-opts",
        "reality-opts",
    ] {
        assert!(
            Config::parse_yaml(&document(json!({key:null}))).is_err(),
            "null {key}"
        );
    }
    for key in [
        "network",
        "encryption",
        "packet-encoding",
        "servername",
        "alpn",
        "dialer-proxy",
    ] {
        assert!(
            Config::parse_yaml(&document(json!({key:null}))).is_ok(),
            "optional null {key}"
        );
    }
    Config::parse_yaml(&document(
        json!({"network":"xhttp","tls":true,"alpn":["h2"],"xhttp-opts":{"mode":"auto"},"future":true}),
    ))
    .expect("existing XHTTP");
}

#[test]
fn stream_transports_and_explicit_tls_policy_validate_supported_fields() {
    for transport in [
        json!({"network":"ws","ws-opts":{"path":"/vless","headers":{"Host":"localhost:443"},"max-early-data":64}}),
        json!({"network":"grpc","grpc-opts":{"grpc-service-name":"vless","future":1}}),
        json!({"network":"http","http-opts":{"method":"POST","path":["/one","/two"]}}),
    ] {
        for tls in [false, true] {
            let mut fields = transport.clone();
            fields["tls"] = json!(tls);
            if tls {
                fields["skip-cert-verify"] = json!(true);
                fields["name-cert-verify"] = json!("verified.invalid");
                fields["fingerprint"] = json!("ab".repeat(32));
            }
            Config::parse_yaml(&document(fields)).expect("shared transport and TLS policy");
        }
    }
    for field in ["skip-cert-verify", "ws-opts", "grpc-opts", "http-opts"] {
        assert!(Config::parse_yaml(&document(json!({"tls":true,field:null}))).is_err());
    }
    for field in [
        "fingerprint",
        "name-cert-verify",
        "certificate",
        "private-key",
    ] {
        assert!(Config::parse_yaml(&document(json!({"tls":true,field:null}))).is_ok());
    }
    for fields in [
        json!({"skip-cert-verify":false}),
        json!({"tls":false,"servername":"","fingerprint":"","certificate":"","private-key":""}),
        json!({"tls":true,"reality-opts":{},"client-fingerprint":""}),
        json!({"tls":true,"fingerprint":"invalid"}),
        json!({"tls":true,"name-cert-verify":"bad\nname"}),
        json!({"tls":true,"certificate":"bad"}),
        json!({"tls":true,"certificate":"bad","private-key":"bad"}),
        json!({"network":"tcp","ws-opts":{}}),
    ] {
        assert!(Config::parse_yaml(&document(fields)).is_err());
    }
}

#[test]
fn empty_network_and_servername_keep_transport_fallbacks_and_grpc_authority() {
    use vole::config::{ProxyProtocol, SecurityConfig, StreamTransport, VlessTransport};
    let config =
        Config::parse_yaml(&document(json!({"network":"","tls":true,"servername":""}))).unwrap();
    let ProxyProtocol::Vless(node) = &config.proxies[0].protocol else {
        unreachable!()
    };
    assert!(matches!(
        node.transport,
        VlessTransport::Stream(StreamTransport::Tcp)
    ));
    for (server, servername, authority) in [
        ("127.0.0.1", "", "127.0.0.1:443"),
        ("::1", "", "[::1]:443"),
        ("127.0.0.1", "cover.invalid", "cover.invalid"),
        ("127.0.0.1", "2001:db8::1", "[2001:db8::1]"),
    ] {
        let config = Config::parse_yaml(&document(json!({
            "server":server, "servername":servername, "tls":true, "network":"grpc",
            "name-cert-verify":"verify.invalid", "grpc-opts":{"grpc-service-name":"edge"}
        })))
        .unwrap();
        let ProxyProtocol::Vless(node) = &config.proxies[0].protocol else {
            unreachable!()
        };
        let VlessTransport::Stream(StreamTransport::Grpc { uri, .. }) = &node.transport else {
            unreachable!()
        };
        let SecurityConfig::Tls(tls) = &node.security else {
            unreachable!()
        };
        assert_eq!(uri, &format!("https://{authority}/edge/Tun"));
        assert_eq!(
            tls.server_name,
            if servername.is_empty() {
                server
            } else {
                servername
            }
        );
        assert_eq!((node.address.as_str(), node.port), (server, 443));
    }
    let config = Config::parse_yaml(&document(json!({
        "tls":true,"servername":"","network":"ws","ws-opts":{"headers":{"Host":"cover.invalid:443"}}
    })))
    .unwrap();
    let ProxyProtocol::Vless(node) = &config.proxies[0].protocol else {
        unreachable!()
    };
    let SecurityConfig::Tls(tls) = &node.security else {
        unreachable!()
    };
    assert_eq!(tls.server_name, "cover.invalid");
}

#[test]
fn extended_ws_and_grpc_fields_are_scoped_and_bounded() {
    for fields in [
        json!({"network":"ws","ws-opts":{"v2ray-http-upgrade":true,"v2ray-http-upgrade-fast-open":true,"max-early-data":1}}),
        json!({"network":"grpc","grpc-opts":{"grpc-service-name":"test","grpc-user-agent":"probe","ping-interval":1,"max-connections":2,"min-streams":3}}),
        json!({"network":"grpc","grpc-opts":{"grpc-service-name":"test","max-streams":2}}),
    ] {
        Config::parse_yaml(&document(fields)).expect("VLESS transport extension");
    }
    for fields in [
        json!({"network":"ws","ws-opts":{"v2ray-http-upgrade-fast-open":true}}),
        json!({"network":"ws","ws-opts":{"v2ray-http-upgrade":true,"max-early-data":1,"early-data-header-name":"x-ed"}}),
        json!({"network":"ws","ws-opts":{"v2ray-http-upgrade":null}}),
        json!({"network":"grpc","grpc-opts":{"grpc-service-name":"test","grpc-user-agent":"bad\r\nvalue"}}),
    ] {
        assert!(Config::parse_yaml(&document(fields)).is_err());
    }
}

#[test]
fn legacy_h2_is_rejected_with_or_without_options() {
    for tls in [false, true] {
        let fields = json!({"network":"h2","tls":tls});
        let error = Config::parse_yaml(&document(fields.clone())).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("VLESS network h2 is unsupported")
        );
        for options in [json!({}), json!({"host":["cover.invalid"],"path":"/vless"})] {
            let mut fields = fields.clone();
            fields["h2-opts"] = options;
            let error = Config::parse_yaml(&document(fields)).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("VLESS network h2 is unsupported"),
                "{error}"
            );
        }
    }
}

#[test]
fn websocket_early_data_uses_the_standard_header_after_query_normalization() {
    use vole::config::{ProxyProtocol, StreamTransport, VlessTransport};
    for (options, path, maximum, expected_header) in [
        (json!({"path":"/edge","max-early-data":64}), "/edge", 64, ""),
        (
            json!({"path":"/edge","max-early-data":64,"early-data-header-name":""}),
            "/edge",
            64,
            "",
        ),
        (
            json!({"path":"/edge","max-early-data":64,"early-data-header-name":"sEc-WeBsOcKeT-pRoToCoL"}),
            "/edge",
            64,
            "Sec-WebSocket-Protocol",
        ),
        (
            json!({"path":"/edge?keep=yes&ed=4096","max-early-data":1,"early-data-header-name":"X-Explicit-Unused"}),
            "/edge?keep=yes",
            4096,
            "Sec-WebSocket-Protocol",
        ),
    ] {
        let config =
            Config::parse_yaml(&document(json!({"network":"ws","ws-opts":options}))).unwrap();
        let ProxyProtocol::Vless(node) = &config.proxies[0].protocol else {
            unreachable!()
        };
        let VlessTransport::Stream(StreamTransport::WebSocket {
            uri,
            max_early_data,
            early_data_header_name,
            ..
        }) = &node.transport
        else {
            unreachable!()
        };
        assert_eq!(uri, &format!("ws://example.com{path}"));
        assert_eq!(*max_early_data, maximum);
        assert!(early_data_header_name.eq_ignore_ascii_case(expected_header));
    }
    let error = Config::parse_yaml(&document(json!({
        "network":"ws",
        "ws-opts":{"path":"/edge/","max-early-data":256,"early-data-header-name":"X-Interop-Early-Data"},
    })))
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("VLESS WebSocket early data requires Sec-WebSocket-Protocol"),
        "{error}"
    );
}

#[test]
fn legacy_xudp_and_packet_addr_booleans_follow_mihomo_precedence() {
    use vole::config::{ProxyProtocol, VlessPacketEncoding};
    let parse_encoding = |fields: Value| {
        let config = Config::parse_yaml(&document(fields)).unwrap();
        let ProxyProtocol::Vless(node) = &config.proxies[0].protocol else {
            unreachable!()
        };
        node.packet_encoding
    };
    assert_eq!(parse_encoding(json!({})), VlessPacketEncoding::Xudp);
    assert_eq!(
        parse_encoding(json!({"packet-addr":true})),
        VlessPacketEncoding::PacketAddr
    );
    assert_eq!(
        parse_encoding(json!({"xudp":true,"packet-addr":true})),
        VlessPacketEncoding::Xudp
    );
    assert_eq!(
        parse_encoding(json!({"packet-encoding":"none","packet-addr":true})),
        VlessPacketEncoding::PacketAddr
    );
    assert_eq!(
        parse_encoding(json!({"packet-encoding":"xudp","packet-addr":true})),
        VlessPacketEncoding::Xudp
    );
    assert_eq!(
        parse_encoding(json!({"packet-encoding":"packetaddr","xudp":true})),
        VlessPacketEncoding::PacketAddr
    );
    assert_eq!(
        parse_encoding(json!({"packet-encoding":"packet","xudp":true})),
        VlessPacketEncoding::PacketAddr
    );
    // Vision rejects packetaddr even when enabled through legacy packet-addr.
    assert!(
        Config::parse_yaml(&document(
            json!({"flow":"xtls-rprx-vision","tls":true,"packet-addr":true})
        ))
        .is_err()
    );
    assert_eq!(
        parse_encoding(
            json!({"flow":"xtls-rprx-vision","tls":true,"xudp":true,"packet-addr":true})
        ),
        VlessPacketEncoding::Xudp
    );
    for bad in [
        json!({"xudp":null}),
        json!({"xudp":"true"}),
        json!({"xudp":1}),
        json!({"packet-addr":null}),
        json!({"packet-addr":"true"}),
        json!({"packet-addr":1}),
    ] {
        assert!(Config::parse_yaml(&document(bad.clone())).is_err(), "{bad}");
    }
}
