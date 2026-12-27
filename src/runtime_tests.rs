use crate::config::ProxyGroupId;
use std::net::IpAddr;

#[cfg(all(feature = "tun", any(unix, all(windows, feature = "windows-uwp"))))]
use std::net::Ipv4Addr;

#[cfg(all(unix, feature = "tun"))]
use std::{os::fd::AsRawFd, os::unix::net::UnixDatagram};

use tempfile::tempdir;

use super::*;
#[cfg(all(unix, feature = "tun"))]
use crate::config::TunInboundConfig;
#[cfg(all(windows, feature = "tun", feature = "windows-uwp"))]
use crate::platform::TunIo;

fn live_fake_ip_configuration(enabled: bool, persistent: bool) -> Config {
    Config::parse_yaml(
            format!(
                "ipv6: true\nprofile: {{store-fake-ip: {persistent}}}\ndns:\n  enable: {enabled}\n  ipv6: false\n  enhanced-mode: fake-ip\n  fake-ip-range: 198.18.0.1/24\n  use-hosts: false\n  use-system-hosts: false\n  nameserver: [rcode://success]\n"
            )
            .as_bytes(),
        )
        .unwrap()
}

fn build_live_fake_ip_parts(
    config: &Config,
    previous_dns: Option<Arc<RuntimeDns>>,
    directory: Option<&std::path::Path>,
) -> BuiltRuntimeParts {
    let mut config = config.clone();
    let rules = RuleSet::compile_config(&mut config).unwrap();
    assert!(config.proxies.is_empty());
    assert!(config.inbounds.is_empty());
    assert!(config.external_controller.is_none());
    GraphBuilder {
        security: SecurityContext::new(),
        connections: Arc::default(),
        config,
        limits: ResourceLimits::default(),
        rules,
        geo_matcher: Arc::new(crate::routing::EmptyGeoMatcher),
        previous_dns,
        data_dir: directory.map(std::path::Path::to_path_buf),
    }
    .build(Dialer::default())
    .unwrap()
}

async fn live_fake_ip_answers(
    parts: &BuiltRuntimeParts,
    host: &str,
    query_type: crate::dns::QueryType,
) -> Vec<IpAddr> {
    let query = crate::dns::build_query(947, host, query_type).unwrap();
    let response = parts.dns.as_ref().unwrap().exchange(&query).await.unwrap();
    let response = crate::dns::parse_response(&response).unwrap();
    assert_eq!(response.id, 947);
    assert_eq!(response.rcode, 0);
    assert_eq!(response.question.name, host);
    assert_eq!(response.question.query_type, query_type);
    response
        .answers
        .into_iter()
        .filter_map(|record| match record.data {
            crate::dns::RecordData::A(ip) => Some(IpAddr::V4(ip)),
            crate::dns::RecordData::Aaaa(ip) => Some(IpAddr::V6(ip)),
            _ => None,
        })
        .collect()
}

async fn stop_live_fake_ip_parts(parts: BuiltRuntimeParts) {
    parts.dns.as_ref().unwrap().shutdown().await;
    parts.proxy_graph.begin_shutdown();
    parts.proxy_graph.shutdown().await;
}

#[tokio::test]
async fn live_dns_toggle_preserves_fake_ip_pool_with_distinct_system_ipv6() {
    let enabled = live_fake_ip_configuration(true, false);
    let disabled = live_fake_ip_configuration(false, false);
    assert!(crate::config::live_update::startup_compatible(
        &enabled, &disabled
    ));
    assert!(crate::config::live_update::startup_compatible(
        &disabled, &enabled
    ));
    let first: IpAddr = "198.18.0.4".parse().unwrap();
    let second: IpAddr = "198.18.0.5".parse().unwrap();
    let before = build_live_fake_ip_parts(&enabled, None, None);
    assert_eq!(
        live_fake_ip_answers(&before, "first.example", crate::dns::QueryType::A).await,
        [first]
    );
    assert_eq!(
        live_fake_ip_answers(&before, "second.example", crate::dns::QueryType::A).await,
        [second]
    );
    let paused = build_live_fake_ip_parts(&disabled, before.dns.clone(), None);
    assert!(!paused.dns.as_ref().unwrap().is_enabled());
    let resumed = build_live_fake_ip_parts(&enabled, paused.dns.clone(), None);
    // Ask in reverse allocation order: a fresh pool would incorrectly
    // assign the first address to the second name after the toggle.
    assert_eq!(
        live_fake_ip_answers(&resumed, "second.example", crate::dns::QueryType::A).await,
        [second]
    );
    assert_eq!(
        live_fake_ip_answers(&resumed, "first.example", crate::dns::QueryType::A).await,
        [first]
    );
    assert!(
        live_fake_ip_answers(&resumed, "second.example", crate::dns::QueryType::Aaaa)
            .await
            .is_empty()
    );
    for parts in [&before, &paused, &resumed] {
        assert_eq!(
            parts
                .dns
                .as_ref()
                .unwrap()
                .recover_fake_ip(second)
                .unwrap()
                .as_deref(),
            Some("second.example")
        );
    }
    stop_live_fake_ip_parts(resumed).await;
    stop_live_fake_ip_parts(paused).await;
    stop_live_fake_ip_parts(before).await;
}

#[tokio::test]
async fn live_dns_enable_loads_and_persists_fake_ip_store() {
    let directory = tempdir().unwrap();
    let enabled = live_fake_ip_configuration(true, true);
    let disabled = live_fake_ip_configuration(false, true);
    assert!(crate::config::live_update::startup_compatible(
        &disabled, &enabled
    ));
    let first: IpAddr = "198.18.0.4".parse().unwrap();
    let second: IpAddr = "198.18.0.5".parse().unwrap();
    let third: IpAddr = "198.18.0.6".parse().unwrap();
    let seed = build_live_fake_ip_parts(&enabled, None, Some(directory.path()));
    for (name, address) in [("first.example", first), ("second.example", second)] {
        assert_eq!(
            live_fake_ip_answers(&seed, name, crate::dns::QueryType::A).await,
            [address]
        );
    }
    stop_live_fake_ip_parts(seed).await;
    assert!(directory.path().join("fake-ip.redb").is_file());

    let paused = build_live_fake_ip_parts(&disabled, None, Some(directory.path()));
    assert!(!paused.dns.as_ref().unwrap().is_enabled());
    let active = build_live_fake_ip_parts(&enabled, paused.dns.clone(), Some(directory.path()));
    // The pre-existing durable second binding must load before allocating
    // anything; a newly empty in-memory pool would return the first IP.
    assert_eq!(
        live_fake_ip_answers(&active, "second.example", crate::dns::QueryType::A).await,
        [second]
    );
    assert_eq!(
        live_fake_ip_answers(&active, "third.example", crate::dns::QueryType::A).await,
        [third]
    );

    // A later compatible replacement must retain the open store instead
    // of trying to open its locked path for a second database owner.
    let replaced = build_live_fake_ip_parts(&enabled, active.dns.clone(), Some(directory.path()));
    assert_eq!(
        live_fake_ip_answers(&replaced, "first.example", crate::dns::QueryType::A).await,
        [first]
    );
    assert_eq!(
        live_fake_ip_answers(&replaced, "fourth.example", crate::dns::QueryType::A).await,
        ["198.18.0.7".parse::<IpAddr>().unwrap()]
    );
    stop_live_fake_ip_parts(replaced).await;
    stop_live_fake_ip_parts(active).await;
    stop_live_fake_ip_parts(paused).await;

    let restarted = build_live_fake_ip_parts(&enabled, None, Some(directory.path()));
    assert_eq!(
        live_fake_ip_answers(&restarted, "third.example", crate::dns::QueryType::A).await,
        [third]
    );
    assert_eq!(
        live_fake_ip_answers(&restarted, "fifth.example", crate::dns::QueryType::A).await,
        ["198.18.0.8".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(
        restarted
            .dns
            .as_ref()
            .unwrap()
            .recover_fake_ip(second)
            .unwrap()
            .as_deref(),
        Some("second.example")
    );
    assert!(
        live_fake_ip_answers(&restarted, "third.example", crate::dns::QueryType::Aaaa)
            .await
            .is_empty()
    );
    stop_live_fake_ip_parts(restarted).await;
}

#[cfg(feature = "outbound-masque")]
#[tokio::test]
async fn masque_runtime_graph_owns_the_node_without_creating_physical_io() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use boring::{
        ec::{EcGroup, EcKey},
        nid::Nid,
        pkey::PKey,
    };
    use serde_json::json;

    let key = EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap();
    let private = STANDARD.encode(key.private_key_to_der().unwrap());
    let public = STANDARD.encode(PKey::from_ec_key(key).unwrap().public_key_to_der().unwrap());
    let config = Config::parse_yaml(
        &serde_json::to_vec(&json!({
            "proxies": [{
                "name": "edge", "type": "masque", "server": "unresolved.invalid", "port": 443,
                "private-key": private, "public-key": public, "network": "h3-l4proxy",
                "udp": true, "dialer-proxy": "upstream"
            }],
            "proxy-groups": [{"name": "upstream", "type": "select", "proxies": ["DIRECT"]}]
        }))
        .unwrap(),
    )
    .unwrap();
    assert!(!config.proxies[0].udp);
    let graph = build_proxy_graph(
        &config.proxies,
        &config.proxy_groups,
        None,
        ResourceLimits::default(),
        Dialer::default(),
        ResolutionContext::default(),
        &SecurityContext::new(),
        None,
    )
    .unwrap();
    assert_eq!(graph.len(), 1);
    graph.begin_shutdown();
    graph.shutdown().await;
}

#[tokio::test]
async fn integration_feature_admission_is_explicit_without_opening_sockets() {
    #[cfg(feature = "outbound-masque")]
    let masque_fields = {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        use boring::{
            ec::{EcGroup, EcKey},
            nid::Nid,
            pkey::PKey,
        };

        let key =
            EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap();
        let private = STANDARD.encode(key.private_key_to_der().unwrap());
        let public = STANDARD.encode(PKey::from_ec_key(key).unwrap().public_key_to_der().unwrap());
        format!(", network: h3-l4proxy, private-key: '{private}', public-key: '{public}'")
    };
    #[cfg(not(feature = "outbound-masque"))]
    let masque_fields = ", network: h3-l4proxy, private-key: '', public-key: ''".to_owned();
    let variants = [
        ("socks5", "", cfg!(feature = "outbound-socks5")),
        ("trusttunnel", "", cfg!(feature = "outbound-trusttunnel")),
        (
            "mieru",
            ", transport: TCP, username: fixture, password: fixture",
            cfg!(feature = "outbound-mieru"),
        ),
        (
            "masque",
            masque_fields.as_str(),
            cfg!(feature = "outbound-masque"),
        ),
        (
            "anytls",
            ", password: fixture",
            cfg!(feature = "outbound-anytls"),
        ),
        (
            "ss",
            ", cipher: 2022-blake3-aes-128-gcm, password: BwcHBwcHBwcHBwcHBwcHBw==",
            cfg!(feature = "outbound-shadowsocks"),
        ),
        (
            "trojan",
            ", password: fixture",
            cfg!(feature = "outbound-trojan"),
        ),
        (
            "vmess",
            ", uuid: 08080808-0808-0808-0808-080808080808",
            cfg!(feature = "outbound-vmess"),
        ),
        (
            "vless",
            ", uuid: 08080808-0808-0808-0808-080808080808",
            cfg!(feature = "outbound-vless"),
        ),
        (
            "hysteria2",
            ", password: fixture",
            cfg!(feature = "outbound-hysteria2"),
        ),
        (
            "tuic",
            ", uuid: 08080808-0808-0808-0808-080808080808, password: fixture",
            cfg!(feature = "outbound-tuic"),
        ),
        (
            "wireguard",
            ", ip: 10.84.0.2, private-key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=, public-key: AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
            cfg!(feature = "outbound-wireguard"),
        ),
    ];
    for (protocol, fields, enabled) in variants {
        let yaml = format!(
            "mixed-port: 1080\nproxies:\n  - {{name: peer, type: {protocol}, server: 127.0.0.1, port: 443{fields}}}\nrules: ['MATCH,peer']\n"
        );
        let core = PreparedCore::prepare(yaml.as_bytes(), ResourceLimits::default())
            .await
            .unwrap_or_else(|error| panic!("{protocol} configuration: {error}"));
        let graph = core
            .build_proxy_graph(Dialer::default())
            .unwrap_or_else(|error| panic!("{protocol} graph: {error}"));
        assert_eq!(graph.len(), usize::from(enabled), "{protocol}");
        let action = if enabled {
            crate::config::RuleAction::Route(crate::config::RouteTargetId::Proxy(
                ProxyId::new(0).unwrap(),
            ))
        } else {
            crate::config::RuleAction::Reject
        };
        assert_eq!(
            core.rules.rule(0).map(|rule| rule.action),
            Some(action),
            "{protocol}"
        );
    }
}

const CONFIG: &str = r#"mixed-port: 18080
authentication:
  - measure:secret
proxies:
  - name: proxy
    type: vless
    server: server.test
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    udp: true
    tls: true
    network: xhttp
    encryption: none
    servername: example.com
    alpn: [h2]
    xhttp-opts:
      path: /x
      mode: packet-up
rules:
  - MATCH,proxy
"#;

#[cfg(all(windows, feature = "outbound-vless"))]
#[test]
fn windows_upload_buffer_only_tunes_h2_stream_one() {
    let yaml = CONFIG.replace("mode: packet-up", "mode: stream-one");
    let parsed = Config::parse_yaml(yaml.as_bytes()).unwrap();
    let proxy = &parsed.proxies[0];
    assert_eq!(windows_tun_upload_buffer(proxy, 64 * 1024), Some(16 * 1024));
    assert_eq!(windows_tun_upload_buffer(proxy, 8 * 1024), Some(8 * 1024));
    for yaml in [
        CONFIG.to_owned(),
        yaml.replace("alpn: [h2]", "alpn: [h3]"),
        yaml.replace("alpn: [h2]", "alpn: [http/1.1]"),
    ] {
        let parsed = Config::parse_yaml(yaml.as_bytes()).unwrap();
        assert_eq!(
            windows_tun_upload_buffer(&parsed.proxies[0], 64 * 1024),
            None
        );
    }
    let mut chained = proxy.clone();
    chained.dialer_proxy = Some(RouteTargetId::Proxy(ProxyId::new(0).unwrap()));
    assert_eq!(windows_tun_upload_buffer(&chained, 64 * 1024), None);
    let mut multiplexed = proxy.clone();
    multiplexed.smux = Some(crate::config::SingMuxConfig {
        enabled: true,
        ..Default::default()
    });
    assert_eq!(windows_tun_upload_buffer(&multiplexed, 64 * 1024), None);
    let mut encrypted = proxy.clone();
    let ProxyProtocol::Vless(config) = &mut encrypted.protocol else {
        panic!("expected VLESS proxy");
    };
    config.encryption = crate::config::VlessEncryption::MlKem768X25519Plus(String::new());
    assert_eq!(windows_tun_upload_buffer(&encrypted, 64 * 1024), None);
}

#[cfg(all(windows, feature = "outbound-vless", feature = "sing-mux"))]
#[test]
fn winrt_h2mux_tuning_requires_one_plain_h3_packet_up_carrier() {
    use crate::config::{SingMuxConfig, SingMuxProtocol};
    let yaml = CONFIG.replace("alpn: [h2]", "alpn: [h3]");
    let mux = SingMuxConfig {
        enabled: true,
        max_connections: 1,
        ..Default::default()
    };
    let path = |yaml: &str, options: SingMuxConfig| {
        let mut proxy = Config::parse_yaml(yaml.as_bytes())
            .unwrap()
            .proxies
            .remove(0);
        proxy.smux = Some(options);
        proxy.permits_winrt_h2mux_tuning()
    };
    assert!(path(&yaml, mux.clone()));
    for options in [
        SingMuxConfig {
            protocol: SingMuxProtocol::Yamux,
            ..mux.clone()
        },
        SingMuxConfig {
            protocol: SingMuxProtocol::Smux,
            ..mux.clone()
        },
        SingMuxConfig {
            padding: true,
            ..mux.clone()
        },
        SingMuxConfig {
            only_tcp: true,
            ..mux.clone()
        },
        SingMuxConfig {
            max_connections: 2,
            ..mux.clone()
        },
    ] {
        assert!(!path(&yaml, options));
    }
    for field in ["download-settings: {}", "reuse-settings: {}"] {
        let changed = yaml.replace(
            "mode: packet-up",
            &format!("mode: packet-up\n      {field}"),
        );
        assert!(!path(&changed, mux.clone()));
    }
    assert!(!path(CONFIG, mux));
}

fn config_with_rules(rules: &str) -> String {
    CONFIG.replacen("rules:\n  - MATCH,proxy\n", rules, 1)
}

fn config_with_download(fields: &str) -> String {
    CONFIG.replace(
        "      mode: packet-up\n",
        &format!("      mode: packet-up\n      download-settings:\n{fields}\n"),
    )
}

#[tokio::test]
async fn controller_diagnostics_are_opt_in_for_business_routes() {
    for controller in [false, true] {
        let mut yaml = String::from(
            "mixed-port: 1080\nproxy-groups: [{name: local, type: select, proxies: [REJECT]}]\nrules: ['MATCH,REJECT']\n",
        );
        if controller {
            yaml.push_str("external-controller: 127.0.0.1:9090\nsecret: test-token\n");
        }
        let prepared = PreparedCore::prepare(yaml.as_bytes(), ResourceLimits::default())
            .await
            .unwrap();
        let parts = prepared.build_dispatcher(Dialer::default()).unwrap();
        let result = parts
            .dispatcher
            .connect_tcp(crate::session::StreamSession {
                metadata: Default::default(),
                inbound: crate::session::InboundKind::Socks5,
                source: "127.0.0.1:12345".parse().unwrap(),
                destination: crate::session::Destination::Ip("192.0.2.1:443".parse().unwrap()),
                sniffed_domain: None,
            })
            .await;
        assert!(matches!(
            result,
            Err(crate::dispatch::DispatchError::NotAllowed)
        ));
        // REJECT exercises the assembled business path without opening a socket.
        assert_eq!(parts.diagnostics.is_some(), controller);
        let snapshot = serde_json::to_value(parts.connections.snapshot()).unwrap();
        assert_eq!(
            snapshot["errors"].as_array().unwrap().len(),
            usize::from(controller)
        );
        if let Some(diagnostics) = &parts.diagnostics {
            assert_eq!(diagnostics.rules()["rules"][0]["extra"]["hitCount"], 1);
        }
        parts.proxy_graph.shutdown().await;
    }
}

#[tokio::test]
async fn prepares_udp_capabilities_through_runtime_wrappers() {
    let prepared = PreparedCore::prepare(
        br#"
mixed-port: 1080
proxies: [{name: tcp-only, type: socks5, server: 192.0.2.1, port: 1080}]
proxy-groups:
  - {name: selected, type: select, proxies: [tcp-only, DIRECT]}
  - {name: disabled, type: select, proxies: [DIRECT], disable-udp: true}
  - {name: balanced, type: load-balance, proxies: [tcp-only]}
"#,
        ResourceLimits::default(),
    )
    .await
    .unwrap();
    let parts = prepared.build_dispatcher(Dialer::default()).unwrap();
    assert!(
        !parts
            .resource_targets
            .get(ProxyId::new(0).unwrap())
            .unwrap()
            .supports_udp()
    );
    for (index, expected) in [false, false, true].into_iter().enumerate() {
        let route = RouteTargetId::Group(ProxyGroupId::new(index).unwrap());
        assert_eq!(
            parts
                .resource_targets
                .get_route(route)
                .unwrap()
                .supports_udp(),
            expected
        );
    }
    parts.proxy_groups.select("selected", "DIRECT").unwrap();
    assert!(
        parts
            .resource_targets
            .get_route(RouteTargetId::Group(ProxyGroupId::new(0).unwrap()))
            .unwrap()
            .supports_udp()
    );
    parts.proxy_graph.shutdown().await;
}

#[cfg(all(
    feature = "sing-mux",
    feature = "outbound-http",
    feature = "outbound-socks5"
))]
#[tokio::test]
async fn prepares_shared_mux_capabilities_and_registers_only_final_graph_nodes() {
    let prepared = PreparedCore::prepare(
            br#"
mixed-port: 1080
proxies:
  - {name: mux-http, type: http, server: 192.0.2.1, port: 1080, smux: {enabled: true}}
  - {name: native-udp, type: socks5, server: 192.0.2.2, port: 1080, udp: false, smux: {enabled: true, only-tcp: true}}
proxy-groups:
  - {name: selected, type: select, proxies: [mux-http, native-udp]}
  - {name: disabled, type: select, proxies: [mux-http], disable-udp: true}
"#,
            ResourceLimits::default(),
        ).await.unwrap();
    let parts = prepared.build_dispatcher(Dialer::default()).unwrap();
    for (index, expected) in [true, false].into_iter().enumerate() {
        assert_eq!(
            parts
                .resource_targets
                .get(ProxyId::new(index).unwrap())
                .unwrap()
                .supports_udp(),
            expected
        );
        let node = &parts.proxy_graph.nodes[index];
        assert_eq!(parts.proxy_graph.lifecycle_order.iter().filter(|target| {
                matches!(target, BuiltRouteTarget::Proxy(registered) if Arc::ptr_eq(node, registered))
            }).count(), 1);
    }
    assert_eq!(
        parts
            .proxy_graph
            .lifecycle_order
            .iter()
            .filter(|target| matches!(target, BuiltRouteTarget::Proxy(_)))
            .count(),
        2
    );
    for (index, expected) in [true, false].into_iter().enumerate() {
        assert_eq!(
            parts
                .resource_targets
                .get_route(RouteTargetId::Group(ProxyGroupId::new(index).unwrap()))
                .unwrap()
                .supports_udp(),
            expected
        );
    }
    parts.proxy_groups.select("selected", "native-udp").unwrap();
    assert!(
        !parts
            .resource_targets
            .get_route(RouteTargetId::Group(ProxyGroupId::new(0).unwrap()))
            .unwrap()
            .supports_udp()
    );
    parts.proxy_graph.begin_shutdown();
    parts.proxy_graph.shutdown().await;
}

#[tokio::test]
async fn prepares_builtin_routes_without_static_nodes_or_bootstrap() {
    for (groups, target) in [
        ("", "DIRECT"),
        ("", "REJECT"),
        (
            "proxy-groups:\n  - name: local\n    type: select\n    proxies: [DIRECT, REJECT]\n",
            "local",
        ),
    ] {
        let yaml = format!(
            "mixed-port: 1080\n{groups}dns:\n  enable: true\n  nameserver: [1.1.1.1]\n  nameserver-policy:\n    '+.example.com': 223.5.5.5\nrules: ['MATCH,{target}']\n"
        );
        let prepared = PreparedCore::prepare(yaml.as_bytes(), ResourceLimits::default())
            .await
            .unwrap();
        let parts = prepared.build_dispatcher(Dialer::default()).unwrap();
        assert_eq!(parts.proxy_graph.len(), 0);
        assert!(parts.dns.is_some());
        parts.proxy_graph.shutdown().await;
    }
}

#[tokio::test]
async fn prepared_program_routes_to_the_configured_proxy() {
    let prepared = PreparedCore::prepare(CONFIG.as_bytes(), ResourceLimits::default())
        .await
        .unwrap();
    let id = ProxyId::new(0).unwrap();
    assert_eq!(prepared.rules.len(), 1);
    assert_eq!(
        prepared.rules.rule(0).map(|rule| rule.action),
        Some(crate::config::RuleAction::Route(
            crate::config::RouteTargetId::Proxy(id)
        )),
        "moving the normalized rules must preserve the compiled default route"
    );
}

#[cfg(feature = "invoke")]
#[tokio::test]
async fn measurement_resolves_only_the_physical_root_and_its_download_leg() {
    struct ProbeResolver;
    #[async_trait::async_trait]
    impl Resolver for ProbeResolver {
        async fn resolve(&self, host: &str, port: u16) -> io::Result<ResolvedEndpoint> {
            let last = match (host, port) {
                ("server.test", 443) => 1,
                ("download.test", 8443) => 2,
                _ => return Err(io::Error::other("unexpected physical destination")),
            };
            Ok(ResolvedEndpoint {
                logical_host: host.to_owned(),
                port,
                addresses: vec![SocketAddr::from(([192, 0, 2, last], port))],
            })
        }
    }
    for (fields, expected) in [
        ("        {}", "192.0.2.1:443"),
        (
            "        server: download.test\n        port: 8443",
            "192.0.2.2:8443",
        ),
    ] {
        let yaml = config_with_download(fields);
        let nodes = yaml
            .split_once("proxies:\n")
            .unwrap()
            .1
            .split_once("rules:\n")
            .unwrap()
            .0;
        let yaml = format!(
            "proxies:\n  - {{name: child, type: socks5, server: logical.invalid, port: 1080, dialer-proxy: proxy}}\n{nodes}"
        );
        let config = MeasureConfig::parse_yaml(yaml.as_bytes()).unwrap();
        let prepared =
            PreparedMeasurement::prepare_config(config, &ProbeResolver, ResourceLimits::default())
                .await
                .unwrap();
        let pair = prepared.endpoints.as_ref().unwrap();
        assert_eq!(
            pair.upload.addresses[0],
            "192.0.2.1:443".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            pair.download.as_ref().unwrap().addresses[0],
            expected.parse::<SocketAddr>().unwrap()
        );
        let runtime = prepared.into_runtime(Dialer::default()).unwrap();
        runtime.shutdown().await;
    }
}

#[test]
#[cfg(any(
    feature = "outbound-http",
    feature = "outbound-socks5",
    feature = "outbound-anytls",
    feature = "outbound-vless"
))]
fn security_budget_counts_every_vless_transport_leg() {
    let yaml = config_with_download("        server: download.test\n        port: 8443");
    let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
    assert_eq!(security_counts(&config.proxies), (2, 2));
    assert_eq!(standard_tls_resumption_sessions(2), 2);
}

#[tokio::test]
async fn production_tun_sniffer_is_independent_of_domain_rules() {
    let domain_rules = r#"
rules:
  - DOMAIN-SUFFIX,example.com,DIRECT
  - MATCH,proxy
"#;
    let tun = r#"
tun:
  enable: true
  mtu: 1500
"#;
    let sniffer = r#"
sniffer:
  enable: true
  sniff:
    HTTP:
      ports: [8080]
    TLS:
      ports: ["8443-8444"]
"#;

    let no_tun = PreparedCore::prepare(
        format!("{}{sniffer}", config_with_rules(domain_rules)).as_bytes(),
        ResourceLimits::default(),
    )
    .await
    .unwrap();
    assert!(no_tun.domain_sniffer_config().is_none());

    let no_domain_rules = PreparedCore::prepare(
        format!("{CONFIG}{tun}{sniffer}").as_bytes(),
        ResourceLimits::default(),
    )
    .await
    .unwrap();
    assert!(no_domain_rules.domain_sniffer_config().is_some());

    let disabled = PreparedCore::prepare(
        format!(
            "{}{tun}sniffer:\n  enable: false\n  sniff:\n    HTTP: {{}}\n",
            config_with_rules(domain_rules)
        )
        .as_bytes(),
        ResourceLimits::default(),
    )
    .await
    .unwrap();
    assert!(disabled.domain_sniffer_config().is_none());

    let enabled = PreparedCore::prepare(
        format!("{}{tun}{sniffer}", config_with_rules(domain_rules)).as_bytes(),
        ResourceLimits::default(),
    )
    .await
    .unwrap();
    let normalized = enabled
        .domain_sniffer_config()
        .expect("the TUN sniffer is enabled");
    assert!(normalized.matches_http_port(8080));
    assert!(!normalized.matches_http_port(80));
    assert!(normalized.matches_tls_port(8444));
    assert!(!normalized.matches_tls_port(443));
}

#[test]
fn nameserver_policy_validation_does_not_require_geosite_asset() {
    let yaml = format!(
        r#"{CONFIG}
dns:
  enable: true
  nameserver: ["tcp://1.1.1.1:53#proxy"]
  nameserver-policy:
    "geosite:private,cn,apple":
      - "tcp://223.5.5.5:53#DIRECT"
"#
    );
    let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
    PreparedCore::validate_config(config).unwrap();
}

#[cfg(feature = "outbound-vless")]
#[tokio::test]
async fn geodata_updater_fetches_missing_assets_and_requires_actual_demand() {
    fn configured(auto_update: bool, geodata_rule: bool) -> String {
        let fields = format!(
            r#"geodata-mode: true
geox-url:
  geoip: https://downloads.example.test/custom-geoip.dat
  geosite: https://downloads.example.test/custom-geosite.dat
geo-auto-update: {auto_update}
geo-update-interval: 24
"#
        );
        if geodata_rule {
            config_with_rules("rules:\n  - GEOSITE,cn,proxy\n  - MATCH,proxy\n").replacen(
                "mixed-port: 18080\n",
                &format!("{fields}mixed-port: 18080\n"),
                1,
            )
        } else {
            CONFIG.replacen(
                "mixed-port: 18080\n",
                &format!("{fields}mixed-port: 18080\n"),
                1,
            )
        }
    }

    async fn updater_for(yaml: &str) -> Option<GeoDataUpdateService> {
        PreparedCore::prepare(yaml.as_bytes(), ResourceLimits::default())
            .await
            .unwrap()
            .build_dispatcher(Dialer::default())
            .unwrap()
            .geodata_updater
    }

    let missing_config_with_demand =
        config_with_rules("rules:\n  - GEOIP,cn,proxy\n  - MATCH,proxy\n");
    assert!(updater_for(&missing_config_with_demand).await.is_some());
    let asn_only = config_with_rules("rules:\n  - IP-ASN,0,proxy\n  - MATCH,proxy\n");
    assert!(updater_for(&asn_only).await.is_some());
    assert!(updater_for(&configured(false, true)).await.is_some());
    // Live configuration can introduce the first GeoData dependency later.
    let idle = PreparedCore::prepare(
        configured(true, false).as_bytes(),
        ResourceLimits::default(),
    )
    .await
    .unwrap()
    .build_dispatcher(Dialer::default())
    .unwrap();
    assert!(idle.geodata_updater.is_some());
    assert!(!*idle.resources.unwrap().geo_demand().borrow());

    let updater = updater_for(&configured(true, true))
        .await
        .expect("enabled explicit GeoData config plus demand starts the updater");
    assert_eq!(
        updater.urls().geoip,
        "https://downloads.example.test/custom-geoip.dat"
    );
    assert_eq!(
        updater.urls().geosite,
        "https://downloads.example.test/custom-geosite.dat"
    );
}

#[cfg(feature = "outbound-vless")]
#[tokio::test]
async fn a_manager_rejects_a_second_prepared_configuration() {
    fn configured(auto_update: bool, rule: &str, source: &str) -> String {
        let fields = format!(
            r#"geodata-mode: true
geox-url:
  geoip: https://{source}/geoip.dat
  geosite: https://{source}/geosite.dat
geo-auto-update: {auto_update}
geo-update-interval: 24
"#
        );
        config_with_rules(&format!("rules:\n  - {rule},proxy\n  - MATCH,proxy\n")).replacen(
            "mixed-port: 18080\n",
            &format!("{fields}mixed-port: 18080\n"),
            1,
        )
    }

    let directory = tempdir().unwrap();
    let manager =
        GeoDataManager::open(directory.path(), Duration::from_secs(24 * 60 * 60)).unwrap();
    let _active = PreparedCore::prepare_config(
        Config::parse_yaml(configured(true, "GEOSITE,enabled", "enabled.example.test").as_bytes())
            .unwrap(),
        manager.clone(),
        ResourceLimits::default(),
    )
    .await
    .unwrap();
    let second = PreparedCore::prepare_config(
        Config::parse_yaml(configured(false, "GEOIP,disabled", "disabled.example.test").as_bytes())
            .unwrap(),
        manager.clone(),
        ResourceLimits::default(),
    )
    .await
    .unwrap_err();

    assert!(second.to_string().contains("active registration"));
}

#[cfg(feature = "outbound-trusttunnel")]
#[tokio::test]
async fn trusttunnel_graph_defers_resolution_and_shares_tls_budget() {
    let yaml = br#"proxies:
  - name: tunnel-child
    type: trusttunnel
    server: child.test
    port: 443
    dialer-proxy: upstream
  - name: tunnel-root
    type: trusttunnel
    server: root.test
    port: 443
proxy-groups:
  - name: upstream
    type: select
    proxies: [DIRECT, tunnel-root]
rules: ["MATCH,tunnel-child"]
"#;
    let prepared = PreparedCore::prepare(yaml, ResourceLimits::default())
        .await
        .unwrap();
    assert_eq!(security_counts(&prepared.config.proxies), (2, 2));
    assert_eq!(standard_tls_resumption_sessions(2), 2);
    let graph = prepared.build_proxy_graph(Dialer::default()).unwrap();
    assert_eq!(graph.len(), 2);
    graph.begin_shutdown();
    graph.shutdown().await;
}

#[cfg(all(feature = "outbound-socks5", feature = "outbound-vless"))]
#[tokio::test]
async fn split_vless_behind_dialer_proxy_does_not_resolve_either_child_leg() {
    let yaml = r#"mixed-port: 18080
authentication:
  - measure:secret
proxies:
  - name: vless-child
    type: vless
    server: upload-child.test
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    udp: true
    tls: true
    network: xhttp
    encryption: none
    servername: upload-child.test
    alpn: [h2]
    dialer-proxy: socks-root
    xhttp-opts:
      host: upload-child.test
      path: /upload
      mode: packet-up
      download-settings:
        server: download-child.test
        port: 8443
  - name: socks-root
    type: socks5
    server: socks-root.test
    port: 1080
rules:
  - MATCH,vless-child
"#;
    let prepared = PreparedCore::prepare(yaml.as_bytes(), ResourceLimits::default())
        .await
        .unwrap();
    assert_eq!(
        prepared.build_proxy_graph(Dialer::default()).unwrap().len(),
        2
    );
}

#[cfg(all(
    feature = "outbound-http",
    feature = "outbound-anytls",
    feature = "outbound-socks5",
    feature = "outbound-vless"
))]
#[tokio::test]
async fn proxy_graph_builds_protocol_combinations_and_long_chains() {
    assert_eq!(standard_tls_resumption_sessions(1), 4);
    assert_eq!(standard_tls_resumption_sessions(2), 2);
    assert_eq!(standard_tls_resumption_sessions(3), 1);
    assert_eq!(standard_tls_resumption_sessions(4), 1);
    assert_eq!(standard_tls_resumption_sessions(5), 0);
    assert_eq!(standard_tls_resumption_sessions(64), 0);

    fn vless(tag: &str) -> ProxyConfig {
        let mut proxy = Config::parse_yaml(CONFIG.as_bytes())
            .unwrap()
            .proxies
            .into_iter()
            .next()
            .unwrap();
        proxy.tag = tag.to_owned();
        proxy
    }

    fn socks5(tag: &str) -> ProxyConfig {
        ProxyConfig {
            tfo: false,
            mptcp: false,
            egress: Default::default(),
            smux: None,
            ip_version: crate::config::IpVersion::Dual,
            tag: tag.to_owned(),
            dialer_proxy: None,
            udp: false,
            protocol: ProxyProtocol::Socks5(crate::config::Socks5OutboundConfig {
                tls: None,
                address: "127.0.0.1".to_owned(),
                port: 1080,
                username: None,
                password: None,
            }),
        }
    }

    fn anytls(tag: &str) -> ProxyConfig {
        ProxyConfig {
            tfo: false,
            mptcp: false,
            egress: Default::default(),
            smux: None,
            ip_version: crate::config::IpVersion::Dual,
            tag: tag.to_owned(),
            dialer_proxy: None,
            udp: true,
            protocol: ProxyProtocol::AnyTls(crate::config::AnyTlsOutboundConfig {
                address: "127.0.0.1".to_owned(),
                port: 443,
                password: "secret".to_owned(),
                server_name: "example.com".to_owned(),
                security: crate::config::SecurityConfig::Tls(crate::config::TlsConfig {
                    server_name: "example.com".into(),
                    ech: None,
                    client_fingerprint: None,
                    alpn: Vec::new(),
                    tls13_only: false,
                    required_alpn: None,
                    certificate: Default::default(),
                    identity: None,
                }),
                session: Default::default(),
            }),
        }
    }

    let mut mixed_security = vec![vless("tls")];
    for index in 0..8 {
        let mut reality = vless(&format!("reality-{index}"));
        let ProxyProtocol::Vless(config) = &mut reality.protocol else {
            unreachable!("vless test helper always creates VLESS")
        };
        config.security = crate::config::SecurityConfig::Reality(crate::config::RealityConfig {
            support_x25519mlkem768: false,
            client_fingerprint: None,
            server_name: "example.com".to_owned(),
            public_key: [7; 32],
            short_id: vec![1, 2, 3, 4],
            alpn: vec![b"h2".to_vec()],
        });
        mixed_security.push(reality);
    }
    mixed_security.push(anytls("anytls"));
    let (security_client_count, standard_tls_count) = security_counts(&mixed_security);
    assert_eq!(security_client_count, 10);
    assert_eq!(standard_tls_count, 2);
    assert_eq!(standard_tls_resumption_sessions(standard_tls_count), 2);

    async fn build(proxies: Vec<ProxyConfig>) -> usize {
        let graph = build_proxy_graph(
            &proxies,
            &[],
            None,
            ResourceLimits::default(),
            Dialer::default(),
            ResolutionContext::default(),
            &SecurityContext::new(),
            None,
        )
        .unwrap();
        graph.begin_shutdown();
        graph.shutdown().await;
        graph.len()
    }

    assert_eq!(build(vec![vless("selected")]).await, 1);
    assert_eq!(build(vec![socks5("selected")]).await, 1);
    assert_eq!(build(vec![anytls("selected")]).await, 1);

    for (mut selected, upstream) in [
        (vless("selected"), vless("upstream")),
        (vless("selected"), socks5("upstream")),
        (vless("selected"), anytls("upstream")),
        (socks5("selected"), vless("upstream")),
        (socks5("selected"), socks5("upstream")),
        (socks5("selected"), anytls("upstream")),
        (anytls("selected"), vless("upstream")),
        (anytls("selected"), socks5("upstream")),
        (anytls("selected"), anytls("upstream")),
    ] {
        // `selected -> upstream` means selected.dialer-proxy references
        // the second node; the wire path reaches upstream first.
        selected.dialer_proxy = ProxyId::new(1).map(RouteTargetId::Proxy);
        assert_eq!(build(vec![selected, upstream]).await, 2);
    }

    let mut chain = (0..6)
        .map(|index| socks5(&format!("node-{index}")))
        .collect::<Vec<_>>();
    for (index, proxy) in chain.iter_mut().take(5).enumerate() {
        proxy.dialer_proxy = ProxyId::new(index + 1).map(RouteTargetId::Proxy);
    }
    assert_eq!(build(chain).await, 6);
}

#[cfg(all(windows, feature = "windows-uwp"))]
#[tokio::test]
async fn windows_packet_adapter_runs_the_tun_runtime() {
    let prepared = PreparedCore::prepare(
        CURRENT_TUN_CONFIG
            .replace("mtu: 1500", "mtu: 1400")
            .as_bytes(),
        ResourceLimits::default(),
    )
    .await
    .unwrap();
    let (tun, adapter) = TunIo::new(4, 4, 1400, || Ok(())).unwrap();
    let running = prepared.start_tun(tun, Dialer::default()).await.unwrap();

    assert!(adapter.try_send(icmpv4_echo_request()));
    let reply = tokio::time::timeout(Duration::from_millis(100), async {
        loop {
            if let Some(reply) = adapter.pop_egress() {
                break reply;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("Windows packet adapter did not return the ICMP reply");
    assert_eq!(reply[20], 0);

    running.stop().await.unwrap();
}

#[cfg(all(unix, feature = "tun"))]
#[tokio::test]
async fn start_tun_requires_exactly_one_tun_listener() {
    let prepared = PreparedCore::prepare(CONFIG.as_bytes(), ResourceLimits::default())
        .await
        .unwrap();
    let (tun, _peer) = test_tun();
    let error = prepared
        .start_tun(tun, Dialer::default())
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

    let mut prepared = PreparedCore::prepare(CONFIG.as_bytes(), ResourceLimits::default())
        .await
        .unwrap();
    prepared.config.inbounds.extend([
        InboundConfig::Tun(TunInboundConfig {
            tag: "tun-a".to_owned(),
            mtu: 1_500,
        }),
        InboundConfig::Tun(TunInboundConfig {
            tag: "tun-b".to_owned(),
            mtu: 1_500,
        }),
    ]);
    let (tun, _peer) = test_tun();
    let error = prepared
        .start_tun(tun, Dialer::default())
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

    let mut prepared = PreparedCore::prepare(CONFIG.as_bytes(), ResourceLimits::default())
        .await
        .unwrap();
    prepared
        .config
        .inbounds
        .push(InboundConfig::Tun(TunInboundConfig {
            tag: "tun".to_owned(),
            mtu: 1_500,
        }));
    let (tun, _peer) = test_tun();
    let error = prepared
        .start_tun(tun, Dialer::default())
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

    let mut prepared = PreparedCore::prepare(CONFIG.as_bytes(), ResourceLimits::default())
        .await
        .unwrap();
    prepared.config.tun.enable = true;
    prepared
        .config
        .inbounds
        .push(InboundConfig::Tun(TunInboundConfig {
            tag: "tun".to_owned(),
            mtu: 1_500,
        }));
    let (tun, _peer) = test_tun();
    let running = prepared.start_tun(tun, Dialer::default()).await.unwrap();
    running.stop().await.unwrap();
}

#[cfg(all(unix, feature = "tun"))]
#[tokio::test]
async fn current_tun_enables_local_icmp_echo() {
    let prepared = PreparedCore::prepare(CURRENT_TUN_CONFIG.as_bytes(), ResourceLimits::default())
        .await
        .unwrap();
    #[cfg(target_os = "linux")]
    let prepared = {
        let mut prepared = prepared;
        // Linux forwards non-local ICMP echo over real ping sockets by default.
        prepared.config.tun.disable_icmp_forwarding = true;
        prepared
    };
    let reply = tun_echo_reply(prepared)
        .await
        .expect("TUN did not answer ICMP echo");
    assert_eq!(reply[0], 0x45);
    assert_eq!(reply[8], 64);
    assert_eq!(reply[9], 1);
    assert_eq!(&reply[12..16], &[198, 51, 100, 20]);
    assert_eq!(&reply[16..20], &[192, 0, 2, 10]);
    assert_eq!(reply[20], 0);
    assert_eq!(&reply[24..], &[0x12, 0x34, 0x56, 0x78, b'o', b'd', b'd']);
}

#[cfg(all(feature = "tun", any(unix, all(windows, feature = "windows-uwp"))))]
const CURRENT_TUN_CONFIG: &str = r#"tun:
  enable: true
proxies:
  - name: proxy
    type: vless
    server: server.test
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    udp: true
    tls: true
    network: xhttp
    encryption: none
    servername: example.com
    alpn: [h2]
    xhttp-opts:
      path: /x
      mode: packet-up
rules:
  - MATCH,proxy
"#;

#[cfg(all(unix, feature = "tun"))]
async fn tun_echo_reply(prepared: PreparedCore) -> Option<Vec<u8>> {
    let (tun, peer) = test_tun();
    peer.set_nonblocking(true).unwrap();
    let peer = tokio::net::UnixDatagram::from_std(peer).unwrap();
    let running = prepared.start_tun(tun, Dialer::default()).await.unwrap();
    peer.send(&icmpv4_echo_request()).await.unwrap();

    let mut reply = vec![0_u8; 1_500];
    let received = tokio::time::timeout(Duration::from_millis(100), peer.recv(&mut reply)).await;
    running.stop().await.unwrap();
    match received {
        Ok(Ok(length)) => {
            reply.truncate(length);
            Some(reply)
        }
        Ok(Err(error)) => panic!("TUN peer receive failed: {error}"),
        Err(_) => None,
    }
}

#[cfg(all(feature = "tun", any(unix, all(windows, feature = "windows-uwp"))))]
fn icmpv4_echo_request() -> Vec<u8> {
    let mut message = vec![8, 0, 0, 0, 0x12, 0x34, 0x56, 0x78, b'o', b'd', b'd'];
    let checksum = test_checksum(&message);
    message[2..4].copy_from_slice(&checksum.to_be_bytes());

    let mut packet = vec![0_u8; 20 + message.len()];
    packet[0] = 0x45;
    let packet_len = u16::try_from(packet.len()).unwrap();
    packet[2..4].copy_from_slice(&packet_len.to_be_bytes());
    packet[6..8].copy_from_slice(&0x4000_u16.to_be_bytes());
    packet[8] = 32;
    packet[9] = 1;
    packet[12..16].copy_from_slice(&Ipv4Addr::new(192, 0, 2, 10).octets());
    packet[16..20].copy_from_slice(&Ipv4Addr::new(198, 51, 100, 20).octets());
    packet[20..].copy_from_slice(&message);
    let checksum = test_checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    packet
}

#[cfg(all(feature = "tun", any(unix, all(windows, feature = "windows-uwp"))))]
fn test_checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0_u32;
    let (chunks, remainder) = bytes.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    if let Some(byte) = remainder.first() {
        sum += u32::from(*byte) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !u16::try_from(sum).unwrap()
}

#[cfg(all(unix, feature = "tun"))]
fn test_tun() -> (TunIo, UnixDatagram) {
    let (host, peer) = UnixDatagram::pair().unwrap();
    host.set_nonblocking(true).unwrap();
    let fd = crate::platform::TunFd::duplicate_mock(host.as_raw_fd()).unwrap();
    (TunIo::new_mock(fd, crate::TunFraming::RawIp).unwrap(), peer)
}

#[test]
fn tun_dns_excluded_addresses_follow_configured_inet6_address() {
    let custom = Config::parse_yaml(
        br#"
tun:
  enable: true
  inet6-address: ["fd12:3456:789a::1/126"]
rules: ['MATCH,DIRECT']
"#,
    )
    .unwrap();
    let excluded = tun_dns_excluded_addresses(&custom);
    assert!(excluded.contains(&"fd12:3456:789a::1".parse().unwrap()));
    assert!(excluded.contains(&"fd12:3456:789a::2".parse().unwrap()));
    assert!(!excluded.contains(&"fdfe:dcba:9876::1".parse().unwrap()));

    let disabled_v6 = Config::parse_yaml(
        br#"
tun:
  enable: true
  inet6-address: []
rules: ['MATCH,DIRECT']
"#,
    )
    .unwrap();
    let excluded = tun_dns_excluded_addresses(&disabled_v6);
    assert!(excluded.iter().all(IpAddr::is_ipv4));
}
