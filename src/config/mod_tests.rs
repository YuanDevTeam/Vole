use super::*;

#[test]
fn client_uuid_preserves_uuid_bytes_and_maps_named_credentials() {
    let expected = Uuid::parse_str("00000000-0000-4000-8000-000000000001").unwrap();
    for input in [
        "00000000-0000-4000-8000-000000000001",
        "00000000000040008000000000000001",
        "{00000000-0000-4000-8000-000000000001}",
        "urn:uuid:00000000-0000-4000-8000-000000000001",
    ] {
        assert_eq!(parse_client_uuid(input), expected);
    }
    assert_eq!(
        parse_client_uuid("synthetic-user").hyphenated().to_string(),
        "d17c2bfe-ad7e-5a4e-8ea9-f3158f5f8aec"
    );
    assert_ne!(
        parse_client_uuid("synthetic-user"),
        parse_client_uuid(" synthetic-user")
    );
}

#[test]
fn modes_and_global_group_work_without_a_final_match() {
    use crate::routing::{RoutingContext, RuleEvaluation, RuleSet};
    let destination = crate::session::Destination::Ip("192.0.2.1:443".parse().unwrap());
    let context = RoutingContext::new(Network::Tcp, &destination).unwrap();
    for mode in ["rule", "DIRECT", "global"] {
        let mut config = Config::parse_yaml(
            format!("mixed-port: 1080\nmode: {mode}\nlog-level: Warning\n").as_bytes(),
        )
        .unwrap();
        assert_eq!(config.log_level, LogLevel::Warning);
        assert_eq!(config.proxy_groups[0].name, "GLOBAL");
        assert_eq!(
            config.proxy_groups[0]
                .members
                .iter()
                .map(|m| m.name.as_str())
                .collect::<Vec<_>>(),
            vec!["DIRECT"]
        );
        let expected = if config.mode == Mode::Global {
            RuleAction::Route(RouteTargetId::Group(ProxyGroupId::from_index(0)))
        } else {
            RuleAction::Direct
        };
        let RuleEvaluation::Matched(result) = RuleSet::compile(config.take_runtime_rules())
            .unwrap()
            .evaluate(&context)
        else {
            panic!("mode must select an action")
        };
        assert_eq!(result.action, expected);
    }
    let config = Config::parse_yaml(
        br#"
mixed-port: 1080
proxies:
  - {name: node-a, type: socks5, server: 192.0.2.1, port: 1080}
  - {name: node-b, type: socks5, server: 192.0.2.2, port: 1080}
proxy-groups:
  - {name: internal, type: select, proxies: [node-a], hidden: true}
  - {name: PROXY, type: select, proxies: [node-a, node-b]}
  - {name: AUTO, type: url-test, proxies: [node-a, node-b]}
"#,
    )
    .unwrap();
    let generated_global = config
        .proxy_groups
        .iter()
        .find(|g| g.name == "GLOBAL")
        .unwrap();
    assert_eq!(
        generated_global
            .members
            .iter()
            .map(|m| m.name.as_str())
            .collect::<Vec<_>>(),
        vec!["PROXY", "AUTO", "node-a", "node-b"]
    );
    assert_eq!(generated_global.initial_member, 0);

    let hidden_only = Config::parse_yaml(
            b"mixed-port: 1080\nproxy-groups: [{name: internal, type: select, proxies: [DIRECT], hidden: true}]\n",
        )
        .unwrap();
    let hidden_global = hidden_only
        .proxy_groups
        .iter()
        .find(|g| g.name == "GLOBAL")
        .unwrap();
    assert_eq!(
        hidden_global
            .members
            .iter()
            .map(|m| m.name.as_str())
            .collect::<Vec<_>>(),
        vec!["DIRECT"]
    );

    let config = Config::parse_yaml(b"mixed-port: 1080\nproxy-groups: [{name: GLOBAL, type: select, proxies: [REJECT, DIRECT]}]\n").unwrap();
    assert_eq!(config.proxy_groups.len(), 1);
    assert_eq!(
        config.proxy_groups[0]
            .members
            .iter()
            .map(|m| m.name.as_str())
            .collect::<Vec<_>>(),
        vec!["REJECT", "DIRECT"]
    );
}

#[test]
fn ingress_source_params_types_users_ports_and_hash_schema() {
    let mut config = Config::parse_yaml(
        br#"
mixed-port: 1080
proxy-groups: [{name: pool, type: load-balance, proxies: [DIRECT], hash-key: in-user}]
rules:
  - SRC-GEOIP,CN,DIRECT
  - GEOIP,CN,DIRECT,no-resolve,src
  - GEOIP,CN,DIRECT,src,no-resolve
  - IP-CIDR,2001:db8::/32,DIRECT,src
  - IP-CIDR6,192.0.2.0/24,DIRECT,src
  - IN-TYPE,HTTP / https / SOCKS / TUN / INNER,DIRECT
  - IN-USER, Alice / Bob ,DIRECT
  - IN-PORT,0/1081-1080//65535,DIRECT
"#,
    )
    .unwrap();
    assert_eq!(config.proxy_groups[0].hash_key, BalanceHashKey::InUser);
    assert!(config.rules[..5].iter().all(|rule| rule.no_resolve));
    assert_eq!(config.rules[0].kind, RuleKind::SrcGeoIp("cn".into()));
    assert_eq!(config.rules[1], config.rules[2]);
    assert!(matches!(
        config.rules[3].kind,
        RuleKind::SrcIpCidr(IpCidr {
            network: IpAddr::V6(_),
            ..
        })
    ));
    assert!(matches!(
        config.rules[4].kind,
        RuleKind::SrcIpCidr(IpCidr {
            network: IpAddr::V4(_),
            ..
        })
    ));
    assert_eq!(
        config.rules[7].kind,
        RuleKind::InPorts(vec![
            PortRange { start: 0, end: 0 },
            PortRange {
                start: 1080,
                end: 1081
            },
            PortRange {
                start: 65535,
                end: 65535
            }
        ])
    );
    crate::routing::RuleSet::compile(config.take_runtime_rules()).unwrap();
    // Authentication hashing has no meaning for round robin.
    assert!(Config::parse_yaml(b"mixed-port: 1080\nproxy-groups: [{name: pool, type: load-balance, strategy: round-robin, hash-key: in-user, proxies: [DIRECT]}]").is_err());
}

#[test]
fn yaml_templates_feed_logical_domain_and_source_rules() {
    use crate::routing::{RoutingContext, RuleEvaluation, RuleSet};
    let yaml = r#"
mixed-port: 0
allow-lan: true
authentication: [user:password]
tun: {enable: true}
proxies:
  - &base {name: "first/#%", type: socks5, server: 192.0.2.1, port: 1080}
  - {<<: *base, name: second, port: 1081}
rules:
  - AND,((DOMAIN-WILDCARD,*.example.com),(SRC-IP-CIDR,10.0.0.0/8),(SRC-PORT,1000-2000),(NOT,((NETWORK,UDP)))),REJECT
  - 'DOMAIN-REGEX,^a{1,2}\.example\.com$,second'
"#;
    let mut config = Config::parse_yaml(yaml.as_bytes()).unwrap();
    assert_eq!(
        config.proxies[1].server_endpoint(),
        Some(("192.0.2.1", 1081))
    );
    let rules = RuleSet::compile(config.take_runtime_rules()).unwrap();
    let destination = crate::session::Destination::domain("AA.example.com", 443).unwrap();
    let mut context = RoutingContext::new(Network::Tcp, &destination).unwrap();
    context.set_source("10.1.2.3:1500".parse().unwrap());
    let RuleEvaluation::Matched(result) = rules.evaluate(&context) else {
        panic!("rule match")
    };
    assert_eq!(result.action, RuleAction::Reject);
    // A completed flow's budget must not be reused by another source tuple.
    context.decision().set_deadline(std::time::Instant::now());
    let mut context = RoutingContext::new(Network::Tcp, &destination).unwrap();
    context
        .decision()
        .set_fixed_match_duration(std::time::Duration::ZERO);
    context.set_source("192.0.2.2:1500".parse().unwrap());
    let evaluation = rules.evaluate(&context);
    let RuleEvaluation::Matched(result) = evaluation else {
        panic!("regex match: {evaluation:?}")
    };
    assert_eq!(
        result.action,
        RuleAction::Route(RouteTargetId::Proxy(ProxyId::from_index(1)))
    );
    assert!(Config::parse_yaml(b"mixed-port: 1080\nproxies: &recursive [*recursive]\n").is_err());
}

const CURRENT_TLS: &str = r#"mixed-port: 1080
authentication:
  - measure:secret
tun:
  enable: true
  mtu: 1500
rules:
  - MATCH,proxy
proxies:
  - name: proxy
    type: vless
    server: 203.0.113.1
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    udp: true
    tls: true
    network: xhttp
    encryption: none
    flow: ""
    servername: example.com
    alpn: [h2]
    xhttp-opts:
      path: /x
      host: example.com
      mode: auto
"#;

const CURRENT_PROXY: &str = r#"
proxies:
  - name: proxy
    type: vless
    server: edge.example.com
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    udp: true
    tls: true
    network: xhttp
    encryption: none
    flow: ""
    servername: edge.example.com
    alpn: [h2]
    xhttp-opts:
      host: edge.example.com
      path: /onev
      mode: auto
"#;

const SOCKS_PROXY_ENTRY: &str = r#"  - name: socks-hop
    type: socks5
    server: socks.example.com
    port: 1080
    udp: true
    username: user
    password: password
"#;

const CURRENT_ANYTLS: &str = r#"mixed-port: 1080
authentication:
  - measure:secret
rules:
  - MATCH,anytls-node
proxies:
  - name: anytls-node
    type: anytls
    server: anytls.example.com
    port: 443
    password: private-anytls-password
"#;

fn current_yaml(fields: &str) -> String {
    let default_rules = if fields
        .lines()
        .any(|line| line.trim_ascii_start().starts_with("rules:"))
    {
        ""
    } else {
        "rules:\n  - MATCH,proxy\n"
    };
    format!("{fields}\n{default_rules}{CURRENT_PROXY}")
}

fn with_sniffer(sniffer: &str) -> String {
    CURRENT_TLS.replacen("proxies:\n", &format!("sniffer:\n{sniffer}\nproxies:\n"), 1)
}

fn with_geodata(fields: &str) -> String {
    current_yaml(&format!(
        "geodata-mode: true\n{fields}\nmixed-port: 1080\nauthentication:\n  - measure:secret"
    ))
}

fn two_proxy_yaml(fields: &str) -> String {
    format!("{}{SOCKS_PROXY_ENTRY}", current_yaml(fields))
}

fn with_proxy_groups(groups: &str, fields: &str) -> String {
    current_yaml(fields).replacen(
        "\nproxies:",
        &format!("\nproxy-groups:\n{groups}\nproxies:"),
        1,
    )
}

fn second_vless_entry() -> String {
    CURRENT_PROXY
        .strip_prefix("\nproxies:\n")
        .expect("CURRENT_PROXY starts with its collection key")
        .replace("name: proxy", "name: vless-two")
        .replace("edge.example.com", "second.example.com")
        .replace(
            "00000000-0000-4000-8000-000000000001",
            "00000000-0000-4000-8000-000000000002",
        )
}

fn socks_proxy_entries(count: usize, chained: bool) -> String {
    assert!(count > 0);
    let mut entries = String::new();
    for index in 0..count {
        entries.push_str(&format!("  - name: node-{index}\n    type: socks5\n"));
        if chained && index > 0 {
            entries.push_str(&format!("    dialer-proxy: node-{}\n", index - 1));
        }
        entries.push_str(&format!(
            "    server: node-{index}.example.com\n    port: 1080\n    udp: true\n"
        ));
    }
    entries
}

fn first_vless(config: &Config) -> &VlessOutboundConfig {
    let ProxyProtocol::Vless(vless) = &config.proxies[0].protocol else {
        panic!("expected VLESS proxy");
    };
    vless
}

fn first_xhttp_download(config: &Config) -> &XHttpDownloadConfig {
    first_vless(config)
        .download()
        .expect("expected XHTTP download settings")
}

fn reality_yaml() -> String {
    let key = URL_SAFE_NO_PAD.encode([7_u8; 32]);
    CURRENT_TLS.replace(
            "    servername: example.com\n",
            &format!(
                "    servername: example.com\n    client-fingerprint: chrome\n    reality-opts:\n      public-key: {key}\n      short-id: 01a2\n"
            ),
        )
}

fn with_xhttp_download(yaml: &str, fields: &str) -> String {
    let download = if fields.is_empty() {
        "      download-settings: {}\n".to_owned()
    } else {
        let fields = fields
            .lines()
            .map(|line| format!("        {line}\n"))
            .collect::<String>();
        format!("      download-settings:\n{fields}")
    };
    yaml.replacen(
        "      mode: auto\n",
        &format!("      mode: auto\n{download}"),
        1,
    )
}

#[test]
fn parses_the_strict_tls_subset() {
    let config = Config::parse_yaml(CURRENT_TLS.as_bytes()).unwrap();
    assert_eq!(config.inbounds.len(), 2);
    assert_eq!(config.proxies[0].tag, "proxy");
    assert!(config.proxies[0].udp);
    assert_eq!(
        config.rules.last().unwrap().action,
        RuleAction::Route(RouteTargetId::Proxy(ProxyId::new(0).unwrap()))
    );
    assert_eq!(first_vless(&config).address, "203.0.113.1");
    assert!(matches!(
        &first_vless(&config).security,
        SecurityConfig::Tls(TlsConfig { server_name, .. }) if server_name == "example.com"
    ));
    assert_eq!(
        first_vless(&config).xhttp().unwrap().mode,
        XHttpMode::PacketUp
    );
    assert!(first_vless(&config).xhttp().unwrap().download.is_none());
}

#[test]
fn parses_the_complete_geodata_update_contract() {
    let config = Config::parse_yaml(
        with_geodata(
            r#"geox-url:
  geoip: https://geo.example.test/custom-geoip.dat?channel=stable
  geosite: https://geo.example.test/custom-geosite.dat
geo-auto-update: true
geo-update-interval: 24"#,
        )
        .as_bytes(),
    )
    .unwrap();
    let update = config
        .geodata_update
        .expect("complete GeoData fields normalize into an update config");
    assert!(update.auto_update);
    assert_eq!(update.interval_hours, GEO_UPDATE_INTERVAL_HOURS);
    assert_eq!(
        update.urls.geoip,
        "https://geo.example.test/custom-geoip.dat?channel=stable"
    );
    assert_eq!(
        update.urls.geosite,
        "https://geo.example.test/custom-geosite.dat"
    );

    let disabled = Config::parse_yaml(
        with_geodata(
            r#"geox-url:
  geoip: https://geo.example.test/geoip.dat
  geosite: https://geo.example.test/geosite.dat
geo-auto-update: false
geo-update-interval: 24"#,
        )
        .as_bytes(),
    )
    .unwrap();
    assert!(
        !disabled
            .geodata_update
            .expect("disabled updater remains explicit configuration")
            .auto_update
    );
    let defaults = Config::parse_yaml(CURRENT_TLS.as_bytes()).unwrap();
    assert!(!defaults.geodata_update.unwrap().auto_update);
    assert!(defaults.etag_support);
}

#[test]
fn geodata_mode_defaults_to_mmdb_and_urls_remain_independent() {
    let default = Config::parse_yaml(b"rules: ['GEOIP,CN,DIRECT']").unwrap();
    let update = default.geodata_update.unwrap();
    assert!(!update.geodata_mode);
    assert_eq!(update.urls.mmdb, default_mmdb_url());
    let explicit = Config::parse_yaml(b"geodata-mode: true\ngeox-url: {mmdb: https://assets.example.test/country}\nrules: ['GEOIP,CN,DIRECT']").unwrap();
    let update = explicit.geodata_update.unwrap();
    assert!(update.geodata_mode);
    assert_eq!(update.urls.mmdb, "https://assets.example.test/country");
    assert_eq!(update.urls.geoip, default_geoip_url());
}

#[test]
fn geodata_fields_have_independent_defaults_and_configurable_intervals() {
    let config = Config::parse_yaml(with_geodata("geo-auto-update: true\ngeo-update-interval: 6\netag-support: false\nglobal-ua: custom-agent\ngeox-url:\n  geosite: https://rules.example.test/site.dat").as_bytes()).unwrap();
    assert!(!config.etag_support);
    assert_eq!(config.global_ua, "custom-agent");
    let update = config.geodata_update.unwrap();
    assert!(update.auto_update);
    assert_eq!(update.interval_hours, 6);
    assert_eq!(update.urls.geoip, default_geoip_url());
    assert_eq!(update.urls.geosite, "https://rules.example.test/site.dat");
    assert_eq!(
        Config::parse_yaml(with_geodata("geo-update-interval: 0").as_bytes())
            .unwrap()
            .geodata_update
            .unwrap()
            .interval_hours,
        0
    );
}

#[test]
fn global_ua_defaults_to_mihomo_compat_and_supports_overrides() {
    let expected_default = concat!(
        "clash.meta/",
        env!("CARGO_PKG_VERSION"),
        " mihomo/",
        env!("CARGO_PKG_VERSION"),
        " vole/",
        env!("CARGO_PKG_VERSION"),
    );
    assert_eq!(default_global_ua(), expected_default);

    let default_yaml = "\
proxy-providers:
  sub:
    type: http
    url: https://sub.example.test/nodes.yaml
proxy-groups:
  - name: select-sub
    type: select
    use: [sub]
rules:
  - MATCH,select-sub
";
    let default_config = Config::parse_yaml(default_yaml.as_bytes()).unwrap();
    assert_eq!(default_config.global_ua, expected_default);
    let default_providers = default_config.providers.as_ref().unwrap();
    assert_eq!(default_providers.request_user_agent(), expected_default);

    let override_yaml = "\
global-ua: custom-global-ua/2.0
proxy-providers:
  sub:
    type: http
    url: https://sub.example.test/nodes.yaml
    header:
      User-Agent:
        - custom-provider-ua/3.0
proxy-groups:
  - name: select-sub
    type: select
    use: [sub]
rules:
  - MATCH,select-sub
";
    let override_config = Config::parse_yaml(override_yaml.as_bytes()).unwrap();
    assert_eq!(override_config.global_ua, "custom-global-ua/2.0");
    let override_providers = override_config.providers.as_ref().unwrap();
    assert_eq!(
        override_providers.request_user_agent(),
        "custom-global-ua/2.0"
    );
    assert_eq!(
        override_providers.proxies[0].1.headers(),
        vec![("User-Agent".into(), "custom-provider-ua/3.0".into())]
    );
}

#[test]
fn validates_geodata_update_interval_and_url_shape() {
    let complete = |geoip: &str, geosite: &str, interval: &str| {
        with_geodata(&format!(
            "geox-url:\n  geoip: {geoip}\n  geosite: {geosite}\ngeo-auto-update: true\ngeo-update-interval: {interval}"
        ))
    };
    for yaml in [
        complete(
            "https://geo.example.test/geoip.dat",
            "https://geo.example.test/geosite.dat",
            "24.0",
        ),
        complete(
            "ftp://geo.example.test/geoip.dat",
            "https://geo.example.test/geosite.dat",
            "24",
        ),
        complete(
            "https://127.0.0.1/geoip.dat",
            "https://geo.example.test/geosite.dat",
            "24",
        ),
        complete(
            "https://[::1]/geoip.dat",
            "https://geo.example.test/geosite.dat",
            "24",
        ),
        complete(
            "https://user%GG:password@geo.example.test/geoip.dat",
            "https://geo.example.test/geosite.dat",
            "24",
        ),
        complete(
            "https://user%3Aname:password@geo.example.test/geoip.dat",
            "https://geo.example.test/geosite.dat",
            "24",
        ),
        complete(
            "https://geo.example.test/geoip.dat#latest",
            "https://geo.example.test/geosite.dat",
            "24",
        ),
    ] {
        assert!(Config::parse_yaml(yaml.as_bytes()).is_err(), "{yaml}");
    }

    let prefix = "https://geo.example.test/";
    let maximum = format!("{prefix}{}", "g".repeat(MAX_GEOX_URL_BYTES - prefix.len()));
    assert_eq!(maximum.len(), MAX_GEOX_URL_BYTES);
    assert!(
        Config::parse_yaml(
            complete(&maximum, "https://geo.example.test/geosite.dat", "24").as_bytes()
        )
        .is_ok()
    );
    let oversized = format!("{maximum}x");
    let error = Config::parse_yaml(
        complete(&oversized, "https://geo.example.test/geosite.dat", "24").as_bytes(),
    )
    .unwrap_err();
    assert!(error.to_string().contains("4096-byte limit"), "{error}");
}

#[test]
fn geodata_update_requires_https() {
    for url in [
        "http://geo.example.test/geoip.dat",
        "http://geo.example.test:8080/geosite.dat",
    ] {
        assert!(normalize_geox_url(url.to_owned(), "geox-url.geoip").is_err());
    }
    for url in [
        "http://127.0.0.1/geoip.dat",
        "http://[::1]/geoip.dat",
        "http://user:password@geo.example.test/geoip.dat",
        "http://@geo.example.test/geoip.dat",
        "http://geo.example.test/geoip.dat#latest",
    ] {
        assert!(normalize_geox_url(url.to_owned(), "geox-url.geoip").is_err());
    }
}

#[test]
fn geodata_url_basic_auth_keeps_validation_and_debug_private() {
    let yaml = with_geodata(
        "geox-url: {geoip: 'https://subscriber:password@geo.example.test/private-path?token=private-query'}",
    );
    let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
    let debug = format!("{:?}", config.geodata_update.as_ref().unwrap());
    for secret in ["subscriber", "password", "private-path", "private-query"] {
        assert!(!debug.contains(secret));
    }
    assert!(debug.contains("https://geo.example.test"));
    let raw: RawGeoDataUrls = crate::config::yaml::from_str(
        "geoip: 'https://subscriber:password@geo.example.test/private-path?token=private-query'",
    )
    .unwrap();
    let debug = format!("{raw:?}");
    assert!(!debug.contains("password"));
    assert!(!debug.contains("private-query"));
}

#[test]
fn defaults_documented_fields() {
    let yaml = CURRENT_TLS
        .replace("    flow: \"\"\n", "")
        .replace("    encryption: none\n", "")
        .replace("    alpn: [h2]\n", "")
        .replace(
            "    xhttp-opts:\n      path: /x\n      host: example.com\n      mode: auto\n",
            "",
        );
    let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
    assert_eq!(first_vless(&config).flow, "");
    assert_eq!(first_vless(&config).xhttp().unwrap().path, "/");
    assert_eq!(first_vless(&config).xhttp().unwrap().host, "example.com");
    assert_eq!(
        first_vless(&config).xhttp().unwrap().mode,
        XHttpMode::PacketUp
    );
    assert!(matches!(
        config.inbounds[1],
        InboundConfig::Tun(TunInboundConfig { mtu: 1_500, .. })
    ));
    assert_eq!(config.sniffer, SnifferConfig::disabled());
}

#[test]
fn parses_and_normalizes_the_strict_mihomo_style_sniffer_subset() {
    let config = Config::parse_yaml(
        with_sniffer(
            r#"  enable: true
  sniff:
    HTTP:
    TLS:
      ports: [443, "8443", "8444-8446", "8445-8447"]
    QUIC:"#,
        )
        .as_bytes(),
    )
    .unwrap();
    assert!(config.sniffer.enable);
    assert_eq!(
        config.sniffer.http_ports.as_ref(),
        &[PortRange { start: 80, end: 80 }]
    );
    assert_eq!(
        config.sniffer.tls_ports.as_ref(),
        &[
            PortRange {
                start: 443,
                end: 443
            },
            PortRange {
                start: 8_443,
                end: 8_447
            }
        ]
    );
    assert!(config.sniffer.matches_http_port(80));
    assert!(!config.sniffer.matches_http_port(8080));
    assert!(config.sniffer.matches_tls_port(8445));
    assert!(!config.sniffer.matches_tls_port(8448));
    assert_eq!(
        config.sniffer.quic_ports.as_ref(),
        &[PortRange {
            start: 443,
            end: 443
        }]
    );
    assert!(config.sniffer.matches_quic_port(443));
    assert!(!config.sniffer.matches_quic_port(8443));

    let http_only =
        Config::parse_yaml(with_sniffer("  enable: true\n  sniff:\n    HTTP: {}").as_bytes())
            .unwrap();
    assert!(http_only.sniffer.enable);
    assert!(http_only.sniffer.matches_http_port(80));
    assert!(http_only.sniffer.tls_ports.is_empty());
    assert!(http_only.sniffer.quic_ports.is_empty());

    let quic_only =
        Config::parse_yaml(with_sniffer("  enable: true\n  sniff:\n    QUIC: {}").as_bytes())
            .unwrap();
    assert!(quic_only.sniffer.matches_quic_port(443));
    assert!(quic_only.sniffer.http_ports.is_empty());
    assert!(quic_only.sniffer.tls_ports.is_empty());

    let shared_port = Config::parse_yaml(
            with_sniffer(
                "  enable: true\n  sniff:\n    HTTP:\n      ports: [443]\n    TLS:\n      ports: [8443]\n    QUIC:\n      ports: [443, 8443]",
            )
            .as_bytes(),
        )
        .unwrap();
    assert!(shared_port.sniffer.matches_http_port(443));
    assert!(shared_port.sniffer.matches_tls_port(8443));
    assert!(shared_port.sniffer.matches_quic_port(443));
    assert!(shared_port.sniffer.matches_quic_port(8443));
}

#[test]
fn disabled_sniffer_may_omit_or_preconfigure_protocols() {
    let omitted = Config::parse_yaml(CURRENT_TLS.as_bytes()).unwrap();
    assert_eq!(omitted.sniffer, SnifferConfig::disabled());

    let configured = Config::parse_yaml(
        with_sniffer(
            r#"  enable: false
  sniff:
    HTTP:
      ports: ["8080-8081"]
    QUIC:
      ports: ["8443-8444"]"#,
        )
        .as_bytes(),
    )
    .unwrap();
    assert!(!configured.sniffer.enable);
    assert_eq!(
        configured.sniffer.http_ports.as_ref(),
        &[PortRange {
            start: 8080,
            end: 8081
        }]
    );
    assert!(configured.sniffer.tls_ports.is_empty());
    assert_eq!(
        configured.sniffer.quic_ports.as_ref(),
        &[PortRange {
            start: 8443,
            end: 8444
        }]
    );
}

#[test]
fn rejects_invalid_sniffer_shapes_and_ports() {
    let too_many_ports = (1..=MAX_SNIFFER_PORT_ITEMS + 1)
        .map(|port| port.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    for yaml in [
        with_sniffer("  enable: \"true\"\n  sniff:\n    HTTP: {}"),
        with_sniffer("  enable: true\n  sniff:\n    HTTP:\n      ports: [65536]"),
        with_sniffer("  enable: true\n  sniff:\n    HTTP:\n      ports: [\"\"]"),
        with_sniffer("  enable: true\n  sniff:\n    HTTP:\n      ports: [\"+80\"]"),
        with_sniffer("  enable: true\n  sniff:\n    HTTP:\n      ports: [\" 80\"]"),
        with_sniffer("  enable: true\n  sniff:\n    HTTP:\n      ports: [\"80 \"]"),
        with_sniffer("  enable: true\n  sniff:\n    HTTP:\n      ports: [\"８０\"]"),
        with_sniffer("  enable: true\n  sniff:\n    HTTP:\n      ports: [\"443-\"]"),
        with_sniffer("  enable: true\n  sniff:\n    HTTP:\n      ports: [\"444-443\"]"),
        with_sniffer("  enable: true\n  sniff:\n    QUIC:\n      ports: [\"444-443\"]"),
        with_sniffer(&format!(
            "  enable: true\n  sniff:\n    HTTP:\n      ports: [{too_many_ports}]"
        )),
        with_sniffer(&format!(
            "  enable: true\n  sniff:\n    QUIC:\n      ports: [{too_many_ports}]"
        )),
    ] {
        assert!(Config::parse_yaml(yaml.as_bytes()).is_err(), "{yaml}");
    }
}

#[test]
fn brackets_an_ipv6_server_name_used_as_the_default_xhttp_host() {
    let yaml = CURRENT_TLS
        .replace("servername: example.com", "servername: '::1'")
        .replace("      host: example.com\n", "");
    let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
    assert_eq!(first_vless(&config).xhttp().unwrap().host, "[::1]");
}

#[test]
fn parses_and_decodes_reality() {
    let yaml = reality_yaml().replace(
        "      public-key:",
        "      unknown-reality-option: true\n      public-key:",
    );
    let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
    let SecurityConfig::Reality(reality) = &first_vless(&config).security else {
        panic!("expected REALITY");
    };
    assert_eq!(reality.server_name, "example.com");
    assert_eq!(reality.public_key, [7_u8; 32]);
    assert_eq!(reality.short_id, [1, 0xa2]);
    assert_eq!(
        first_vless(&config).xhttp().unwrap().mode,
        XHttpMode::StreamOne
    );
}

#[test]
fn auto_mode_tracks_the_security_transport() {
    let tls = Config::parse_yaml(CURRENT_TLS.as_bytes()).unwrap();
    assert_eq!(first_vless(&tls).xhttp().unwrap().mode, XHttpMode::PacketUp);
    let reality = Config::parse_yaml(reality_yaml().as_bytes()).unwrap();
    assert_eq!(
        first_vless(&reality).xhttp().unwrap().mode,
        XHttpMode::StreamOne
    );
    let reality_with_download = with_xhttp_download(&reality_yaml(), "");
    let reality_with_download = Config::parse_yaml(reality_with_download.as_bytes()).unwrap();
    assert_eq!(
        first_vless(&reality_with_download).xhttp().unwrap().mode,
        XHttpMode::StreamUp
    );
}

#[test]
fn accepts_explicit_supported_xhttp_modes() {
    let packet_up = CURRENT_TLS.replace("mode: auto", "mode: packet-up");
    let packet_up = Config::parse_yaml(packet_up.as_bytes()).unwrap();
    assert_eq!(
        first_vless(&packet_up).xhttp().unwrap().mode,
        XHttpMode::PacketUp
    );
    let stream_one = CURRENT_TLS.replace("mode: auto", "mode: stream-one");
    let stream_one = Config::parse_yaml(stream_one.as_bytes()).unwrap();
    assert_eq!(
        first_vless(&stream_one).xhttp().unwrap().mode,
        XHttpMode::StreamOne
    );
    let stream_up = CURRENT_TLS.replace("mode: auto", "mode: stream-up");
    let stream_up = Config::parse_yaml(stream_up.as_bytes()).unwrap();
    assert_eq!(
        first_vless(&stream_up).xhttp().unwrap().mode,
        XHttpMode::StreamUp
    );

    for (mode, expected) in [
        ("packet-up", XHttpMode::PacketUp),
        ("stream-up", XHttpMode::StreamUp),
    ] {
        let yaml =
            with_xhttp_download(CURRENT_TLS, "").replace("mode: auto", &format!("mode: {mode}"));
        let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
        assert_eq!(first_vless(&config).xhttp().unwrap().mode, expected);
    }
}

#[test]
fn normalizes_xhttp_download_security_inheritance_and_reality_override() {
    let tls_inherited = with_xhttp_download(CURRENT_TLS, "");
    let tls_inherited = Config::parse_yaml(tls_inherited.as_bytes()).unwrap();
    let download = first_xhttp_download(&tls_inherited);
    assert_eq!(download.address, "203.0.113.1");
    assert_eq!(download.port, 443);
    assert_eq!(download.path, "/x");
    assert_eq!(download.host, "example.com");
    assert!(matches!(
        &download.security,
        SecurityConfig::Tls(TlsConfig { server_name, .. }) if server_name == "example.com"
    ));
    assert_eq!(
        first_vless(&tls_inherited).xhttp().unwrap().mode,
        XHttpMode::PacketUp
    );

    let download_reality_key = URL_SAFE_NO_PAD.encode([9_u8; 32]);
    let tls_to_reality = with_xhttp_download(
        CURRENT_TLS,
        &format!(
            "server: download.example.com\nport: 8443\ntls: true\nservername: reality-download.example.com\nclient-fingerprint: chrome\nalpn: [h2]\npath: /down\nhost: cdn.example.com\nreality-opts:\n  public-key: {download_reality_key}\n  short-id: 02a3"
        ),
    );
    let tls_to_reality_without_explicit_tls = tls_to_reality.replace("        tls: true\n", "");
    let inherited_tls = Config::parse_yaml(tls_to_reality_without_explicit_tls.as_bytes()).unwrap();
    assert!(matches!(
        &first_xhttp_download(&inherited_tls).security,
        SecurityConfig::Reality(_)
    ));
    let tls_to_reality = Config::parse_yaml(tls_to_reality.as_bytes()).unwrap();
    let download = first_xhttp_download(&tls_to_reality);
    assert_eq!(download.address, "download.example.com");
    assert_eq!(download.port, 8_443);
    assert_eq!(download.path, "/down");
    assert_eq!(download.host, "cdn.example.com");
    let SecurityConfig::Reality(download_reality) = &download.security else {
        panic!("expected download REALITY");
    };
    assert_eq!(download_reality.server_name, "reality-download.example.com");
    assert_eq!(download_reality.public_key, [9_u8; 32]);
    assert_eq!(download_reality.short_id, [2, 0xa3]);
    assert_eq!(
        first_vless(&tls_to_reality).xhttp().unwrap().mode,
        XHttpMode::PacketUp
    );

    let reality_inherited = with_xhttp_download(&reality_yaml(), "");
    let reality_inherited = Config::parse_yaml(reality_inherited.as_bytes()).unwrap();
    assert_eq!(
        &first_xhttp_download(&reality_inherited).security,
        &first_vless(&reality_inherited).security
    );
    assert_eq!(
        first_vless(&reality_inherited).xhttp().unwrap().mode,
        XHttpMode::StreamUp
    );

    let reality_with_explicit_tls = with_xhttp_download(
        &reality_yaml(),
        "tls: true\nservername: tls-download.example.com",
    );
    let reality_with_explicit_tls =
        Config::parse_yaml(reality_with_explicit_tls.as_bytes()).unwrap();
    let SecurityConfig::Reality(download_reality) =
        &first_xhttp_download(&reality_with_explicit_tls).security
    else {
        panic!("explicit download tls must not clear inherited REALITY");
    };
    assert_eq!(download_reality.server_name, "tls-download.example.com");
    assert_eq!(
        first_vless(&reality_with_explicit_tls)
            .xhttp()
            .unwrap()
            .mode,
        XHttpMode::StreamUp
    );
}

#[test]
fn xhttp_download_defaults_follow_raw_mihomo_fallback_order() {
    let implicit_outer = CURRENT_TLS
        .replace("    servername: example.com\n", "")
        .replace("      host: example.com\n", "");
    let implicit_outer =
        with_xhttp_download(&implicit_outer, "server: download.example.com\nport: 8443");
    let implicit_outer = Config::parse_yaml(implicit_outer.as_bytes()).unwrap();
    let download = first_xhttp_download(&implicit_outer);
    assert_eq!(download.address, "download.example.com");
    assert_eq!(download.port, 8_443);
    assert_eq!(download.security.server_name(), "download.example.com");
    assert_eq!(download.host, "download.example.com");

    let inherited_sni = CURRENT_TLS.replace("      host: example.com\n", "");
    let inherited_sni =
        with_xhttp_download(&inherited_sni, "server: download.example.com\nport: 8443");
    let inherited_sni = Config::parse_yaml(inherited_sni.as_bytes()).unwrap();
    let download = first_xhttp_download(&inherited_sni);
    assert_eq!(download.security.server_name(), "example.com");
    assert_eq!(download.host, "example.com");

    let inherited_host = CURRENT_TLS.replace("    servername: example.com\n", "");
    let inherited_host =
        with_xhttp_download(&inherited_host, "server: download.example.com\nport: 8443");
    let inherited_host = Config::parse_yaml(inherited_host.as_bytes()).unwrap();
    let download = first_xhttp_download(&inherited_host);
    assert_eq!(download.security.server_name(), "download.example.com");
    assert_eq!(download.host, "example.com");

    let ipv6_download = CURRENT_TLS
        .replace("    servername: example.com\n", "")
        .replace("      host: example.com\n", "");
    let ipv6_download = with_xhttp_download(&ipv6_download, "server: '2001:db8::10'\nport: 8443");
    let ipv6_download = Config::parse_yaml(ipv6_download.as_bytes()).unwrap();
    let download = first_xhttp_download(&ipv6_download);
    assert_eq!(download.security.server_name(), "2001:db8::10");
    assert_eq!(download.host, "[2001:db8::10]");
}

#[test]
fn rejects_stream_one_with_xhttp_download_settings() {
    let yaml = with_xhttp_download(CURRENT_TLS, "").replace("mode: auto", "mode: stream-one");
    let error = Config::parse_yaml(yaml.as_bytes()).unwrap_err();
    assert!(
        error.to_string().contains("stream-one") && error.to_string().contains("download-settings"),
        "{error}"
    );
}

#[test]
fn rejects_invalid_or_null_xhttp_download_fields() {
    let download_null = CURRENT_TLS.replace(
        "      mode: auto\n",
        "      mode: auto\n      download-settings: null\n",
    );
    assert!(Config::parse_yaml(download_null.as_bytes()).is_err());

    for field in ["server", "port", "tls", "reality-opts"] {
        let yaml = with_xhttp_download(CURRENT_TLS, &format!("{field}: null"));
        assert!(Config::parse_yaml(yaml.as_bytes()).is_err(), "{field}");
    }
    for field in ["servername", "alpn", "path", "host"] {
        let yaml = with_xhttp_download(CURRENT_TLS, &format!("{field}: null"));
        assert!(Config::parse_yaml(yaml.as_bytes()).is_ok(), "{field}");
    }

    for fields in [
        "tls: 'false'",
        "alpn: [unknown]",
        "alpn: [h3, h2]",
        "server: 'bad host'",
        "port: 0",
        "servername: 'bad host'",
        "path: 'bad-path'",
        "host: '[broken'",
    ] {
        let yaml = with_xhttp_download(CURRENT_TLS, fields);
        assert!(Config::parse_yaml(yaml.as_bytes()).is_err(), "{fields}");
    }
}

#[test]
fn unknown_fields_leave_supported_settings_effective() {
    let yaml = with_sniffer(
            "  enable: true\n  typo: true\n  sniff:\n    HTTP: {ports: [8080], typo: true}\n    SSH: {ports: [22]}",
        )
        .replace("tun:\n", "tun:\n  typo: true\n")
        .replace("  - name: proxy\n", "  - typo: true\n    name: proxy\n")
        .replace("    server: ", "    vnext: []\n    server: ")
        .replace("      path: /x", "      typo: true\n      path: /x");
    let yaml = with_xhttp_download(
        &yaml,
        "restls-opts: {}\nmode: stream-up\ntypo: true\npath: /download",
    );
    let yaml = format!(
        "log: {{}}\nipv6: false\nipv6-mode: true\n{yaml}dns:\n  enable: true\n  listen: 127.0.0.1:53\n  nameserver: [192.0.2.53]\n"
    );
    let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
    assert_eq!(config.mixed_port, Some(1080));
    assert!(!config.ipv6);
    assert!(config.tun.enable && config.tun.mtu == 1500);
    assert!(config.sniffer.enable && config.sniffer.matches_http_port(8080));
    assert!(!config.sniffer.matches_http_port(22));
    assert!(config.dns.enable);
    assert_eq!(
        config.dns.nameservers[0].address,
        DnsAddress::Ip(Ipv4Addr::new(192, 0, 2, 53).into())
    );
    assert_eq!(
        config.proxies[0].server_endpoint(),
        Some(("203.0.113.1", 443))
    );
    assert_eq!(first_vless(&config).xhttp().unwrap().path, "/x");
    assert_eq!(first_xhttp_download(&config).path, "/download");
}

#[test]
fn rejects_removed_xray_style_vless_shapes() {
    for yaml in [
        CURRENT_TLS.replace("    type: vless", "    protocol: vless"),
        CURRENT_TLS.replace("  - name: proxy", "  - tag: proxy"),
        CURRENT_TLS.replace("    server: ", "    address: "),
        CURRENT_TLS.replace("    uuid: ", "    id: "),
    ] {
        assert!(Config::parse_yaml(yaml.as_bytes()).is_err());
    }
}

#[test]
fn ignores_removed_default_proxy_and_inbound_outbound_fields() {
    let yaml = CURRENT_TLS.replacen(
        "mixed-port: 1080\n",
        "default-proxy: proxy\nmixed-port: 1080\n",
        1,
    );
    let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
    assert_eq!(config.proxies.len(), 1);

    let old = r#"inbounds: []
outbounds: []
"#;
    let config = Config::parse_yaml(old.as_bytes()).unwrap();
    assert!(config.inbounds.is_empty());
    assert!(config.proxies.is_empty());
}

#[test]
fn validates_listener_and_tun_constraints() {
    assert!(Config::parse_yaml(CURRENT_TLS.replace("mtu: 1500", "mtu: 1279").as_bytes()).is_err());
    let disabled = CURRENT_TLS
        .replace("enable: true", "enable: false")
        .replace(
            "mixed-port: 1080\nauthentication:\n  - measure:secret\n",
            "",
        );
    let config = Config::parse_yaml(disabled.as_bytes()).unwrap();
    assert!(config.inbounds.is_empty());
    assert!(!config.tun.enable);
}

#[test]
fn parses_the_strict_mihomo_style_traffic_controller_subset() {
    let authenticated = Config::parse_yaml(
        current_yaml(
            r#"external-controller: "127.0.0.1:19090"
secret: "random token"
tun:
  enable: true"#,
        )
        .as_bytes(),
    )
    .unwrap();
    let controller = authenticated
        .external_controller
        .expect("configured controller");
    assert_eq!(controller.listen, "127.0.0.1:19090".parse().unwrap());
    assert_eq!(controller.secret.as_deref(), Some("random token"));

    let unauthenticated = Config::parse_yaml(
        current_yaml(
            r#"external-controller: "[::1]:19091"
tun:
  enable: true"#,
        )
        .as_bytes(),
    )
    .unwrap();
    let controller = unauthenticated
        .external_controller
        .expect("configured controller");
    assert_eq!(controller.listen, "[::1]:19091".parse().unwrap());
    assert!(controller.secret.is_none());

    for (address, expected) in [
        ("0.0.0.0:9090", "0.0.0.0:9090"),
        ("[::]:9090", "[::]:9090"),
        ("192.0.2.1:9090", "192.0.2.1:9090"),
        ("127.0.0.1:0", "127.0.0.1:0"),
        ("localhost:0", "127.0.0.1:0"),
        (":0", "[::]:0"),
    ] {
        let fields = format!("external-controller: '{address}'\nsecret: ''");
        let config = Config::parse_yaml(current_yaml(&fields).as_bytes()).unwrap();
        let controller = config.external_controller.unwrap();
        assert_eq!(controller.listen, expected.parse().unwrap());
        assert!(controller.secret.is_none());
    }
    let secret = "s".repeat(crate::inbound::DEFAULT_HEADER_LIMIT + 1);
    let fields = format!("external-controller: '127.0.0.1:0'\nsecret: '{secret}'");
    let config = Config::parse_yaml(current_yaml(&fields).as_bytes()).unwrap();
    assert_eq!(
        config.external_controller.unwrap().secret.as_deref(),
        Some(secret.as_str())
    );

    let debug = format!(
        "{:?}",
        ExternalControllerConfig {
            listen: "127.0.0.1:19090".parse().unwrap(),
            secret: Some("private-token".to_owned()),
            ..ExternalControllerConfig::default()
        }
    );
    assert!(debug.contains("authenticated: true"));
    assert!(!debug.contains("private-token"));
}

#[test]
fn admits_mixed_only_direct_controller() {
    let config = Config::parse_yaml(
        b"mixed-port: 1080\nexternal-controller: 127.0.0.1:19090\nrules:\n  - MATCH,DIRECT\n",
    )
    .unwrap();
    assert!(config.external_controller.is_some());
    assert!(config.proxies.is_empty());
    for controller in ["", "external-controller: \"\"\n"] {
        let yaml = format!("{controller}secret: token\nrules: ['MATCH,DIRECT']\n");
        let disabled = Config::parse_yaml(yaml.as_bytes()).unwrap();
        assert!(disabled.external_controller.is_none());
    }
}

#[test]
fn rejects_malformed_traffic_controller_addresses() {
    for address in [
        "127.0.0.1",
        "127.0.0.1:65536",
        "localhost:not-a-port",
        "controller.example:9090",
        "::1:9090",
    ] {
        let fields = format!("external-controller: '{address}'");
        let error = Config::parse_yaml(current_yaml(&fields).as_bytes()).unwrap_err();
        assert!(
            error.to_string().contains("external-controller"),
            "unexpected error for {address:?}: {error}"
        );
    }

    assert!(
        Config::parse_yaml(
            current_yaml("external-controller: null\ntun:\n  enable: true").as_bytes()
        )
        .is_err()
    );
}

#[test]
fn validates_strict_mixed_port_authentication_contract() {
    let yaml = current_yaml(
        r#"mixed-port: 1080
authentication:
  - "用户:密:码""#,
    );
    let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
    let [InboundConfig::Mixed(mixed)] = config.inbounds.as_slice() else {
        panic!("mixed-only config must normalize exactly one mixed inbound");
    };
    assert!(
        mixed
            .auth
            .as_ref()
            .unwrap()
            .matches("用户".as_bytes(), "密:码".as_bytes())
    );

    for (user, password) in [
        ("", ""),
        ("", "secret"),
        ("user", ""),
        (&"u".repeat(600), &"p".repeat(600)),
    ] {
        let config = Config::parse_yaml(
            current_yaml(&format!(
                "mixed-port: 1080\nauthentication: ['{user}:{password}']"
            ))
            .as_bytes(),
        )
        .unwrap();
        let [InboundConfig::Mixed(mixed)] = config.inbounds.as_slice() else {
            panic!("missing mixed inbound");
        };
        assert!(
            mixed
                .auth
                .as_ref()
                .unwrap()
                .matches(user.as_bytes(), password.as_bytes())
        );
    }
    let error = Config::parse_yaml(
        current_yaml("mixed-port: 1080\nauthentication: [missing-separator]").as_bytes(),
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("authentication entry must use user:password")
    );
    assert!(
        Config::parse_yaml(
            current_yaml("mixed-port: 1080\nauthentication: measure:secret").as_bytes()
        )
        .is_err()
    );
}

#[test]
fn mixed_localhost_and_null_inputs_keep_reference_defaults() {
    for authentication in ["null", "[]"] {
        let config = Config::parse_yaml(current_yaml(&format!(
                "mixed-port: 1080\nallow-lan: true\nbind-address: localhost\nauthentication: {authentication}"
            )).as_bytes()).unwrap();
        let [InboundConfig::Mixed(mixed)] = config.inbounds.as_slice() else {
            panic!("missing mixed inbound");
        };
        assert!(!mixed.access.allow_lan);
        assert!(mixed.access.bind_address.is_none());
        assert!(mixed.auth.is_none());
    }
    let yaml = with_proxy_groups(
        "  - name: choice\n    type: select\n    proxies: [DIRECT, proxy]\n    default-selected: null",
        "rules: ['MATCH,choice']",
    );
    let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
    assert_eq!(config.proxy_groups[0].initial_member, 0);
}

#[test]
fn mixed_port_supports_local_and_tun_runtime_shapes() {
    for fields in [
        "mixed-port: 1080",
        "mixed-port: 65535\nauthentication: []",
        "mixed-port: 1080\nallow-lan: true\nauthentication: ['用户:密:码']",
        "mixed-port: 1080\ntun: {enable: true}",
    ] {
        let config = Config::parse_yaml(current_yaml(fields).as_bytes()).unwrap();
        assert!(config.mixed_port.is_some());
        let mixed = config
            .inbounds
            .iter()
            .find_map(|inbound| match inbound {
                InboundConfig::Mixed(config) => Some(config),
                InboundConfig::Tun(_) => None,
            })
            .unwrap();
        assert_eq!(mixed.tag, "mixed-in");
        assert_eq!(Some(mixed.port), config.mixed_port);
        assert_eq!(config.inbounds.len(), if config.tun.enable { 2 } else { 1 });
    }
}

#[test]
fn mixed_port_ignores_retired_ports_and_independent_listener_settings() {
    for (field, value) in [
        ("port", "1080"),
        ("socks-port", "1080"),
        ("mix-port", "1080"),
        ("listeners", "[]"),
        ("udp", "true"),
        ("udp", "false"),
        ("mixed-udp", "false"),
    ] {
        let fields = format!("mixed-port: 1080\n{field}: {value}");
        let config = Config::parse_yaml(current_yaml(&fields).as_bytes()).unwrap();
        assert!(
            matches!(config.inbounds.as_slice(), [InboundConfig::Mixed(mixed)] if mixed.port == 1080)
        );
    }
}

#[test]
fn mixed_port_lan_access_does_not_require_credentials() {
    for authentication in ["", "\nauthentication: []"] {
        let fields = format!("mixed-port: 1080\nallow-lan: true{authentication}");
        let config = Config::parse_yaml(current_yaml(&fields).as_bytes()).unwrap();
        let [InboundConfig::Mixed(mixed)] = config.inbounds.as_slice() else {
            panic!("mixed listener");
        };
        assert!(mixed.access.allow_lan);
        assert!(mixed.auth.is_none());
    }
}

#[test]
fn mixed_listener_defaults_disabled_port_and_optional_lan_authentication() {
    for fields in [
        "mixed-port: 1",
        "mixed-port: 65535",
        "mixed-port: 1080\nauthentication: []",
    ] {
        let config = Config::parse_yaml(current_yaml(fields).as_bytes()).unwrap();
        let [InboundConfig::Mixed(mixed)] = config.inbounds.as_slice() else {
            panic!("mixed listener")
        };
        assert!(mixed.auth.is_none());
        assert!(!mixed.access.allow_lan);
        assert!(mixed.access.ipv6);
    }
    for fields in [
        "",
        "mixed-port: 0",
        "tun: {enable: false}",
        "tun: {enable: true}",
        "mixed-port: 0\ntun: {enable: true}",
    ] {
        let config = Config::parse_yaml(current_yaml(fields).as_bytes()).unwrap();
        assert_eq!(config.mixed_port, None);
        assert!(
            !config
                .inbounds
                .iter()
                .any(|inbound| matches!(inbound, InboundConfig::Mixed(_)))
        );
    }
    let yaml = current_yaml(
        "mixed-port: 1080\nipv6: false\nallow-lan: true\nauthentication: ['用户:密:码']",
    );
    let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
    let [InboundConfig::Mixed(mixed)] = config.inbounds.as_slice() else {
        panic!("mixed listener")
    };
    assert_eq!(
        mixed.access,
        ProxyAccess {
            bind_address: None,
            allow_lan: true,
            ipv6: false
        }
    );
    assert!(
        mixed
            .auth
            .as_ref()
            .unwrap()
            .matches("用户".as_bytes(), "密:码".as_bytes())
    );
    for fields in [
        "mixed-port: -1",
        "mixed-port: 65536",
        "mixed-port: 1.0",
        "mixed-port: null",
        "mixed-port: 1080\nallow-lan: null",
    ] {
        assert!(
            Config::parse_yaml(current_yaml(fields).as_bytes()).is_err(),
            "{fields}"
        );
    }
    for length in [85, 86] {
        let yaml = current_yaml(&format!(
            "mixed-port: 1080\nauthentication: ['{}:{}']",
            "用".repeat(length),
            "密".repeat(length)
        ));
        assert!(Config::parse_yaml(yaml.as_bytes()).is_ok());
    }
}

#[test]
fn mixed_inbound_debug_redacts_credentials() {
    let inbound = MixedInboundConfig {
        access_rules: Default::default(),
        tag: "mixed-in".to_owned(),
        port: 1080,
        access: ProxyAccess {
            bind_address: None,
            allow_lan: false,
            ipv6: true,
        },
        auth: Some(ProxyCredentials::new("private-user", "private-password").unwrap()),
    };
    let debug = format!("{inbound:?}");
    assert!(debug.contains("MixedInboundConfig"));
    assert!(debug.contains("mixed-in"));
    assert!(debug.contains("1080"));
    assert!(!debug.contains("private-user"));
    assert!(!debug.contains("private-password"));
    // Deserializer diagnostics must not echo even malformed credential values.
    for authentication in [
        "private-auth-fixture",
        "[{private-auth-fixture: secret}]",
        "[123]",
    ] {
        let error = Config::parse_yaml(
            current_yaml(&format!(
                "mixed-port: 1080\nauthentication: {authentication}"
            ))
            .as_bytes(),
        )
        .unwrap_err();
        assert!(!error.to_string().contains("private-auth-fixture"));
        assert!(!error.to_string().contains("secret"));
    }
}

#[test]
fn parses_the_strict_anytls_subset() {
    let config = Config::parse_yaml(CURRENT_ANYTLS.as_bytes()).unwrap();
    assert_eq!(
        config.rules.last().unwrap().action,
        RuleAction::Route(RouteTargetId::Proxy(ProxyId::new(0).unwrap()))
    );
    let proxy = &config.proxies[0];
    assert_eq!(proxy.tag, "anytls-node");
    assert!(!proxy.udp);
    assert_eq!(proxy.server_endpoint(), Some(("anytls.example.com", 443)));
    let ProxyProtocol::AnyTls(anytls) = &proxy.protocol else {
        panic!("expected AnyTLS proxy");
    };
    assert_eq!(anytls.password, "private-anytls-password");
    assert_eq!(anytls.server_name, "anytls.example.com");
    let debug = format!("{anytls:?}");
    assert!(debug.contains("AnyTlsOutboundConfig"));
    assert!(debug.contains("anytls.example.com"));
    assert!(!debug.contains("private-anytls-password"));

    let explicit = CURRENT_ANYTLS.replace(
        "    password: private-anytls-password",
        "    password: private-anytls-password\n    udp: true\n    sni: front.example.com",
    );
    let config = Config::parse_yaml(explicit.as_bytes()).unwrap();
    assert!(config.proxies[0].udp);
    let ProxyProtocol::AnyTls(anytls) = &config.proxies[0].protocol else {
        panic!("expected AnyTLS proxy");
    };
    assert_eq!(anytls.server_name, "front.example.com");
}

#[test]
fn supports_anytls_as_a_chain_head() {
    let yaml = CURRENT_ANYTLS
        .replacen("proxies:\n", &format!("proxies:\n{SOCKS_PROXY_ENTRY}"), 1)
        .replace(
            "    password: private-anytls-password",
            "    password: private-anytls-password\n    dialer-proxy: socks-hop",
        );
    let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
    assert_eq!(
        config.rules.last().unwrap().action,
        RuleAction::Route(RouteTargetId::Proxy(ProxyId::new(1).unwrap()))
    );
    assert_eq!(
        config.proxies[1].dialer_proxy,
        ProxyId::new(0).map(RouteTargetId::Proxy),
        "AnyTLS must participate in the same protocol-agnostic proxy graph"
    );
    assert!(matches!(
        config.proxies[1].protocol,
        ProxyProtocol::AnyTls(_)
    ));
}

#[test]
fn validates_anytls_required_fields() {
    for yaml in [
        CURRENT_ANYTLS.replace("server: anytls.example.com", "server: 'bad host'"),
        CURRENT_ANYTLS.replace("port: 443", "port: 0"),
        CURRENT_ANYTLS.replace("    password: private-anytls-password\n", ""),
        CURRENT_ANYTLS.replace("password: private-anytls-password", "password: \"\""),
        CURRENT_ANYTLS.replace(
            "password: private-anytls-password",
            "password: private-anytls-password\n    sni: 'bad host'",
        ),
        CURRENT_ANYTLS.replace(
            "password: private-anytls-password",
            &format!("password: {}", "p".repeat(MAX_ANYTLS_PASSWORD_BYTES + 1)),
        ),
    ] {
        assert!(Config::parse_yaml(yaml.as_bytes()).is_err(), "{yaml}");
    }
    assert!(
        Config::parse_yaml(
            CURRENT_ANYTLS
                .replace(
                    "password: private-anytls-password",
                    "password: private-anytls-password\n    sni: null",
                )
                .as_bytes()
        )
        .is_ok()
    );
}

#[test]
fn ignores_anytls_fields_outside_the_supported_subset() {
    let yaml = CURRENT_ANYTLS.replace(
        "    password: private-anytls-password",
        "    password: private-anytls-password\n    tls: true",
    );
    assert!(matches!(
        Config::parse_yaml(yaml.as_bytes()).unwrap().proxies[0].protocol,
        ProxyProtocol::AnyTls(_)
    ));
}

#[test]
fn anytls_alpn_and_certificate_policy_are_strict_and_preserve_order() {
    let configured = |fields: &str| {
        CURRENT_ANYTLS.replace(
            "    password: private-anytls-password",
            &format!("    password: private-anytls-password\n    {fields}"),
        )
    };
    for fields in [
        "alpn: []",
        "alpn: null",
        "skip-cert-verify: false",
        "fingerprint: ''",
        "fingerprint: null",
    ] {
        let config = Config::parse_yaml(configured(fields).as_bytes()).unwrap();
        let ProxyProtocol::AnyTls(anytls) = &config.proxies[0].protocol else {
            panic!()
        };
        let tls = anytls.security.as_tls().unwrap();
        assert!(tls.alpn.is_empty());
        assert_eq!(tls.certificate, TlsCertificatePolicy::default());
        assert!(tls.identity.is_none() && tls.ech.is_none() && tls.client_fingerprint.is_none());
    }
    let plain = "aB".repeat(32);
    let colon = std::iter::repeat_n("AB", 32).collect::<Vec<_>>().join(":");
    for pin in [plain, colon] {
        let config = Config::parse_yaml(
            configured(&format!(
                "alpn: [h2, http/1.1, h2]\n    skip-cert-verify: true\n    fingerprint: '{pin}'"
            ))
            .as_bytes(),
        )
        .unwrap();
        let ProxyProtocol::AnyTls(anytls) = &config.proxies[0].protocol else {
            panic!()
        };
        assert_eq!(
            anytls.security.as_tls().unwrap().alpn,
            [b"h2".to_vec(), b"http/1.1".to_vec(), b"h2".to_vec()]
        );
        assert!(
            anytls
                .security
                .as_tls()
                .unwrap()
                .certificate
                .skip_cert_verify
        );
        assert_eq!(
            anytls.security.as_tls().unwrap().certificate.fingerprint,
            Some([0xab; 32])
        );
    }
    for fields in [
        "alpn: h2",
        "alpn: ['']",
        "skip-cert-verify: null",
        "skip-cert-verify: 'true'",
        "fingerprint: chrome",
        "fingerprint: aa:bb",
    ] {
        assert!(
            Config::parse_yaml(configured(fields).as_bytes()).is_err(),
            "{fields}"
        );
    }
    assert!(
        Config::parse_yaml(configured(&format!("alpn: ['{}']", "x".repeat(255))).as_bytes())
            .is_ok()
    );
    assert!(
        Config::parse_yaml(configured(&format!("alpn: ['{}']", "x".repeat(256))).as_bytes())
            .is_err()
    );
    let oversized = std::iter::repeat_n(format!("'{}'", "x".repeat(255)), 256)
        .collect::<Vec<_>>()
        .join(",");
    assert!(Config::parse_yaml(configured(&format!("alpn: [{oversized}]")).as_bytes()).is_err());
}

#[test]
fn validates_simplified_vless_settings() {
    for yaml in [
        CURRENT_TLS.replace("server: 203.0.113.1", "server: 'bad host'"),
        CURRENT_TLS.replace("port: 443", "port: 0"),
        CURRENT_TLS.replace("encryption: none", "encryption: auto"),
        CURRENT_TLS.replace("flow: \"\"", "flow: xtls-rprx-vision"),
    ] {
        assert!(Config::parse_yaml(yaml.as_bytes()).is_err());
    }
    assert!(
        Config::parse_yaml(
            CURRENT_TLS
                .replace("encryption: none", "encryption: \"\"")
                .as_bytes()
        )
        .is_ok()
    );
}

#[test]
fn validates_flat_vless_transport_combinations() {
    for yaml in [
        CURRENT_TLS.replace("network: xhttp", "network: ws"),
        CURRENT_TLS.replace("tls: true", "tls: false"),
        CURRENT_TLS.replace("    xhttp-opts:\n", "    xhttp-opts: null\n"),
        CURRENT_TLS.replace(
            "    xhttp-opts:\n",
            "    reality-opts: null\n    xhttp-opts:\n",
        ),
        reality_yaml().replace("    reality-opts:\n", "    reality-opts: {}\n"),
    ] {
        assert!(Config::parse_yaml(yaml.as_bytes()).is_err());
    }
}

#[test]
fn validates_supported_tls_and_xhttp_fields() {
    for yaml in [
        CURRENT_TLS.replace("alpn: [h2]", "alpn: [unknown]"),
        CURRENT_TLS.replace(
            "    alpn: [h2]",
            "    alpn: [h2]\n    skip-cert-verify: null",
        ),
        CURRENT_TLS.replace("path: /x", "path: '/bad path'"),
        CURRENT_TLS.replace("host: example.com", "host: '[broken'"),
    ] {
        assert!(Config::parse_yaml(yaml.as_bytes()).is_err());
    }
    assert!(
        Config::parse_yaml(
            CURRENT_TLS
                .replace("host: example.com", "host: null")
                .as_bytes()
        )
        .is_ok()
    );
}

#[test]
fn validates_reality_key_and_short_id() {
    for yaml in [
        reality_yaml().replace(&URL_SAFE_NO_PAD.encode([7_u8; 32]), "not-base64url"),
        reality_yaml().replace("short-id: 01a2", "short-id: abc"),
        reality_yaml().replace("short-id: 01a2", "short-id: 0123456789abcdef00"),
        reality_yaml().replace("short-id: 01a2", "short-id: zz"),
    ] {
        assert!(Config::parse_yaml(yaml.as_bytes()).is_err());
    }
}

#[test]
fn rejects_non_json_yaml_features() {
    for yaml in [
        CURRENT_TLS.replacen("proxies:\n", "1: value\nproxies:\n", 1),
        CURRENT_TLS.replace("name: proxy", "name: !custom proxy"),
        CURRENT_TLS.replace("    xhttp-opts:\n", "    xhttp-opts: *defaults\n"),
        CURRENT_TLS.replacen("proxies:\n", "proxies: []\nproxies:\n", 1),
        format!("{CURRENT_TLS}\n---\n{CURRENT_TLS}"),
    ] {
        assert!(Config::parse_yaml(yaml.as_bytes()).is_err());
    }

    let quoted_anchor = CURRENT_TLS.replace("path: /x", "path: \"/&proxy\"");
    assert!(Config::parse_yaml(quoted_anchor.as_bytes()).is_ok());
}

#[test]
fn rejects_invalid_utf8() {
    assert!(Config::parse_yaml(b"{}\n#\xff").is_err());
}

#[test]
fn parses_and_normalizes_current_config() {
    let yaml = current_yaml(
        r#"mixed-port: 1080
authentication:
  - measure:secret
tun:
  enable: true
  mtu: 1500
dns:
  enable: true
  ipv6: false
  nameserver:
    - 1.1.1.1
    - udp://[2001:db8::1]:5353
    - tcp://8.8.8.8
    - tcp://[::1]
rules:
  - domain,Example.COM.,DIRECT
  - DOMAIN-SUFFIX,example.cn,DIRECT
  - DOMAIN-KEYWORD,Tracker,REJECT
  - GEOSITE,GEOLOCATION-!CN,REJECT
  - GEOIP,CN,DIRECT,no-resolve
  - IP-CIDR,192.168.1.42/24,DIRECT,no-resolve
  - IP-CIDR6,2001:db8::1/64,DIRECT
  - DST-PORT,25/100-110,REJECT
  - NETWORK,udp,proxy
  - MATCH,proxy"#,
    );
    let config = Config::parse_yaml(yaml.as_bytes()).unwrap();

    assert_eq!(config.proxies[0].tag, "proxy");
    assert_eq!(config.inbounds.len(), 2);
    assert!(matches!(
        &config.inbounds[..],
        [
            InboundConfig::Mixed(MixedInboundConfig {
                access: ProxyAccess {
                    bind_address: None,
                    allow_lan: false,
                    ipv6: true
                },
                port: 1080,
                ..
            }),
            InboundConfig::Tun(TunInboundConfig { mtu: 1500, .. })
        ]
    ));
    let InboundConfig::Mixed(mixed) = &config.inbounds[0] else {
        unreachable!("first inbound is the normalized mixed listener");
    };
    assert!(mixed.auth.as_ref().unwrap().matches(b"measure", b"secret"));

    assert_eq!(config.mixed_port, Some(1080));
    assert_eq!(
        config.tun,
        TunConfig {
            enable: true,
            mtu: 1500,
            ..TunConfig::default()
        }
    );
    assert!(!config.dns.ipv6);
    assert_eq!(
        config.dns.nameservers,
        [
            DnsNameserver {
                path: None,
                http_auth: None,
                options: Default::default(),
                transport: DnsTransport::Udp,
                address: "1.1.1.1".parse().unwrap(),
                port: 53,
                route: DnsRoute::Direct,
            },
            DnsNameserver {
                path: None,
                http_auth: None,
                options: Default::default(),
                transport: DnsTransport::Udp,
                address: "2001:db8::1".parse().unwrap(),
                port: 5353,
                route: DnsRoute::Direct,
            },
            DnsNameserver {
                path: None,
                http_auth: None,
                options: Default::default(),
                transport: DnsTransport::Tcp,
                address: "8.8.8.8".parse().unwrap(),
                port: 53,
                route: DnsRoute::Direct,
            },
            DnsNameserver {
                path: None,
                http_auth: None,
                options: Default::default(),
                transport: DnsTransport::Tcp,
                address: "::1".parse().unwrap(),
                port: 53,
                route: DnsRoute::Direct,
            },
        ]
    );
    assert_eq!(
        config.rules[0],
        RuleSpec {
            kind: RuleKind::Domain("example.com".to_owned()),
            action: RuleAction::Direct,
            no_resolve: false,
        }
    );
    assert_eq!(
        config.rules[3].kind,
        RuleKind::GeoSite("geolocation-!cn".to_owned())
    );
    assert_eq!(
        config.rules[4],
        RuleSpec {
            kind: RuleKind::GeoIp("cn".to_owned()),
            action: RuleAction::Direct,
            no_resolve: true,
        }
    );
    assert_eq!(
        config.rules[5].kind,
        RuleKind::IpCidr(IpCidr {
            network: "192.168.1.0".parse().unwrap(),
            prefix_len: 24,
        })
    );
    assert_eq!(
        config.rules[6].kind,
        RuleKind::IpCidr(IpCidr {
            network: "2001:db8::".parse().unwrap(),
            prefix_len: 64,
        })
    );
    assert_eq!(
        config.rules[7].kind,
        RuleKind::DstPorts(vec![
            PortRange { start: 25, end: 25 },
            PortRange {
                start: 100,
                end: 110
            }
        ])
    );
    assert_eq!(config.rules[8].kind, RuleKind::Network(Network::Udp));
    assert_eq!(config.rules.last().unwrap().kind, RuleKind::Match);
}

#[test]
fn documented_current_examples_stay_parseable() {
    Config::parse_yaml(include_bytes!("../../docs/config.yaml")).unwrap();
    Config::parse_yaml(include_bytes!("../../example/windows-uwp/demo.yaml")).unwrap();
}

#[test]
fn current_rules_share_runtime_domain_normalization() {
    let yaml = current_yaml(
            "mixed-port: 1080
authentication:
  - measure:secret\nrules:\n  - DOMAIN,XN--WCVS22D1M.HK,DIRECT\n  - DOMAIN-SUFFIX,例子.中国,proxy\n  - MATCH,proxy",
        );
    let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
    let rules = &config.rules;
    assert_eq!(
        rules[0].kind,
        RuleKind::Domain("xn--wcvs22d1m.hk".to_owned())
    );
    assert_eq!(
        rules[1].kind,
        RuleKind::DomainSuffix("xn--fsqu00a.xn--fiqs8s".to_owned())
    );
}

#[test]
fn linux_network_options_keep_borrowed_descriptor_ownership() {
    let config = Config::parse_yaml(b"tun:\n  enable: true\n  file-descriptor: 9\n  auto-route: false\n  auto-detect-interface: false\n").unwrap();
    assert_eq!(config.tun.file_descriptor, 9);
    assert!(!config.tun.auto_route);
    assert!(!config.tun.auto_detect_interface);
}

#[test]
fn tun_config_uses_mihomo_defaults_and_zero_sentinels() {
    for fields in ["", "  mtu: 0\n  udp-timeout: 0"] {
        let yaml = current_yaml(&format!("tun:\n  enable: true\n{fields}"));
        let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
        assert_eq!(
            config.tun,
            TunConfig {
                enable: true,
                ..TunConfig::default()
            }
        );
        assert_eq!(config.tun.mtu, 9000);
        assert_eq!(config.tun.udp_timeout, Duration::from_secs(300));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn tun_icmp_options_normalize_and_use_the_existing_reconnect_boundary() {
    let baseline = Config::parse_yaml(b"tun: {enable: true}").unwrap();
    assert_eq!(baseline.tun.icmp_timeout, Duration::from_secs(10));
    assert!(!baseline.tun.disable_icmp_forwarding);
    for (fields, seconds, disabled, compatible) in [
        ("icmp-timeout: 0", 10, false, true),
        ("icmp-timeout: 7", 7, false, false),
        ("disable-icmp-forwarding: true", 10, true, false),
    ] {
        let yaml = format!("tun:\n  enable: true\n  {fields}\n");
        let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
        assert_eq!(config.tun.icmp_timeout, Duration::from_secs(seconds));
        assert_eq!(config.tun.disable_icmp_forwarding, disabled);
        assert_eq!(
            live_update::startup_compatible(&baseline, &config),
            compatible
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn tun_icmp_options_reject_negative_and_unrepresentable_timeouts() {
    for (seconds, reason) in [
        ("-1", "nonnegative"),
        ("9223372036854775807", "clock range"),
        ("9223372036854775808", ""),
    ] {
        let yaml = format!("tun:\n  icmp-timeout: {seconds}\n");
        let error = Config::parse_yaml(yaml.as_bytes()).unwrap_err();
        if !reason.is_empty() {
            assert!(error.to_string().contains(reason), "{error}");
        }
    }
}

#[cfg(not(target_os = "linux"))]
#[test]
fn tun_icmp_options_are_ignored_without_the_linux_consumer() {
    for fields in ["icmp-timeout: 0", "disable-icmp-forwarding: false"] {
        let yaml = format!("tun:\n  {fields}\n");
        assert!(Config::parse_yaml(yaml.as_bytes()).is_ok());
    }
}

#[test]
fn tun_config_normalizes_config_owned_resources_and_dns_targets() {
    let yaml = current_yaml(
        "tun:\n  enable: true\n  mtu: 1400\n  file-descriptor: 23\n  device: host-tun\n  dns-hijack: [any:5353, 'tcp://192.0.2.53:5353', '[2001:db8::53]:53']\n  udp-timeout: 7",
    );
    let tun = Config::parse_yaml(yaml.as_bytes()).unwrap().tun;
    assert_eq!(tun.file_descriptor, 23);
    assert_eq!(tun.device, "host-tun");
    assert_eq!(tun.mtu, 1400);
    assert_eq!(tun.udp_timeout, Duration::from_secs(7));
    assert!(tun.hijacks_dns("[2001:db8::1]:53".parse().unwrap()));
    assert!(tun.hijacks_dns("192.0.2.53:5353".parse().unwrap()));
    assert!(!tun.hijacks_dns("192.0.2.54:5353".parse().unwrap()));
    let disabled =
        Config::parse_yaml(current_yaml("tun:\n  enable: true\n  dns-hijack: []").as_bytes())
            .unwrap();
    assert!(!disabled.tun.hijacks_dns("1.1.1.1:53".parse().unwrap()));
}

#[test]
fn tun_config_rejects_invalid_known_values() {
    for fields in [
        "mtu: 1279",
        "mtu: 65536",
        "file-descriptor: -1",
        "file-descriptor: 2147483648",
        "device: null",
        "device: \"bad\\nname\"",
        "udp-timeout: -1",
        "udp-timeout: null",
        "dns-hijack: [name.example:53]",
        "dns-hijack: null",
    ] {
        let yaml = current_yaml(&format!("tun:\n  enable: true\n  {fields}"));
        assert!(
            Config::parse_yaml(yaml.as_bytes()).is_err(),
            "invalid TUN field accepted: {fields}"
        );
    }
}

#[test]
fn current_config_defaults_disabled_dns_and_tun() {
    let config = Config::parse_yaml(
        current_yaml(
            "mixed-port: 1080
authentication:
  - measure:secret",
        )
        .as_bytes(),
    )
    .unwrap();
    assert!(config.ipv6);
    assert_eq!(
        config.tun,
        TunConfig {
            enable: false,
            ..TunConfig::default()
        }
    );
    assert_eq!(config.dns, DnsConfig::disabled().unwrap());
    assert_eq!(
        config.rules,
        [RuleSpec {
            kind: RuleKind::Match,
            action: RuleAction::Route(RouteTargetId::Proxy(ProxyId::new(0).unwrap())),
            no_resolve: false,
        }]
    );
    assert_eq!(config.inbounds.len(), 1);

    let tun_only = Config::parse_yaml(current_yaml("tun:\n  enable: true").as_bytes()).unwrap();
    assert_eq!(tun_only.inbounds.len(), 1);
    assert!(matches!(tun_only.inbounds[0], InboundConfig::Tun(_)));
}

#[test]
fn current_config_combines_global_and_dns_ipv6_switches() {
    let global_disabled = Config::parse_yaml(
            current_yaml(
                "ipv6: false\nmixed-port: 1080\nauthentication:\n  - measure:secret\ndns:\n  enable: true\n  ipv6: true\n  nameserver: [1.1.1.1]",
            )
            .as_bytes(),
        )
        .unwrap();
    assert!(!global_disabled.ipv6);
    assert!(!global_disabled.dns.ipv6);

    let dns_disabled = Config::parse_yaml(
            current_yaml(
                "ipv6: true\nmixed-port: 1080\nauthentication:\n  - measure:secret\ndns:\n  enable: true\n  ipv6: false\n  nameserver: [1.1.1.1]",
            )
            .as_bytes(),
        )
        .unwrap();
    assert!(dns_disabled.ipv6);
    assert!(!dns_disabled.dns.ipv6);
}

#[test]
fn dns_ipv6_timeout_uses_milliseconds_and_zero_retains_the_default() {
    for (field, milliseconds) in [
        ("", 100),
        ("  ipv6-timeout: 0\n", 100),
        ("  ipv6-timeout: 37\n", 37),
    ] {
        let config =
            Config::parse_yaml(format!("mixed-port: 1080\ndns:\n  ipv6: true\n{field}").as_bytes())
                .unwrap();
        assert_eq!(config.dns.ipv6_timeout, Duration::from_millis(milliseconds));
    }
    assert!(Config::parse_yaml(b"mixed-port: 1080\ndns:\n  ipv6-timeout: -1\n").is_err());
}

#[test]
fn dns_cache_max_size_uses_entries_and_zero_retains_the_default() {
    for (field, entries) in [
        ("", 4096),
        ("  cache-max-size: 0\n", 4096),
        ("  cache-max-size: 2\n", 2),
        ("  cache-max-size: 8192\n", 8192),
    ] {
        let config =
            Config::parse_yaml(format!("mixed-port: 1080\ndns:\n{field}").as_bytes()).unwrap();
        assert_eq!(config.dns.cache_max_size, entries);
    }
    assert!(Config::parse_yaml(b"mixed-port: 1080\ndns:\n  cache-max-size: -1\n").is_err());
}

#[test]
fn dns_cache_algorithm_activates_arc_only_for_the_exact_name() {
    for (field, algorithm) in [
        ("", DnsCacheAlgorithm::Lru),
        ("  cache-algorithm: lru\n", DnsCacheAlgorithm::Lru),
        ("  cache-algorithm: arc\n", DnsCacheAlgorithm::Arc),
        ("  cache-algorithm: ARC\n", DnsCacheAlgorithm::Lru),
        ("  cache-algorithm: other\n", DnsCacheAlgorithm::Lru),
    ] {
        let config =
            Config::parse_yaml(format!("mixed-port: 1080\ndns:\n{field}").as_bytes()).unwrap();
        assert_eq!(config.dns.cache_algorithm, algorithm);
    }
}

#[test]
fn current_config_requires_valid_references() {
    for yaml in [
        current_yaml("tun:\n  enable: true\n  mtu: 1279"),
        CURRENT_TLS.replace("MATCH,proxy", "MATCH,PROXY"),
        CURRENT_TLS.replace("MATCH,proxy", "MATCH,unknown"),
    ] {
        assert!(Config::parse_yaml(yaml.as_bytes()).is_err(), "{yaml}");
    }

    let missing_proxy = "mixed-port: 1080
authentication:
  - measure:secret\nrules:\n  - MATCH,proxy\n";
    assert!(Config::parse_yaml(missing_proxy.as_bytes()).is_err());
    let empty_proxies = "mixed-port: 1080
authentication:
  - measure:secret\nrules:\n  - MATCH,proxy\nproxies: []\n";
    assert!(Config::parse_yaml(empty_proxies.as_bytes()).is_err());
    assert!(
        Config::parse_yaml(
            two_proxy_yaml(
                "mixed-port: 1080
authentication:
  - measure:secret"
            )
            .as_bytes()
        )
        .is_ok()
    );
}

#[test]
fn parses_strict_socks5_settings_and_utf8_credentials() {
    let yaml = two_proxy_yaml(
        "mixed-port: 1080
authentication:
  - measure:secret\nrules:\n  - MATCH,socks-hop",
    );
    let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
    assert_eq!(config.proxies.len(), 2);
    assert_eq!(
        config.rules.last().unwrap().action,
        RuleAction::Route(RouteTargetId::Proxy(ProxyId::new(1).unwrap()))
    );
    let ProxyProtocol::Socks5(socks5) = &config.proxies[1].protocol else {
        panic!("expected SOCKS5 proxy");
    };
    assert_eq!(socks5.address, "socks.example.com");
    assert_eq!(socks5.port, 1080);
    assert_eq!(socks5.username.as_deref(), Some("user"));
    assert_eq!(socks5.password.as_deref(), Some("password"));

    let no_auth = two_proxy_yaml(
        "mixed-port: 1080
authentication:
  - measure:secret",
    )
    .replace("    username: user\n    password: password\n", "");
    let config = Config::parse_yaml(no_auth.as_bytes()).unwrap();
    let ProxyProtocol::Socks5(socks5) = &config.proxies[1].protocol else {
        panic!("expected SOCKS5 proxy");
    };
    assert_eq!(
        (socks5.username.as_ref(), socks5.password.as_ref()),
        (None, None)
    );

    let username = "用".repeat(85);
    let password = "密".repeat(85);
    let utf8 = two_proxy_yaml(
        "mixed-port: 1080
authentication:
  - measure:secret",
    )
    .replace("username: user", &format!("username: '{username}'"))
    .replace("password: password", &format!("password: '{password}'"));
    assert!(Config::parse_yaml(utf8.as_bytes()).is_ok());
}

#[test]
fn rejects_invalid_socks5_settings() {
    let oversized = "a".repeat(256);
    let single_socks = |extra: &str| {
        format!(
            "mixed-port: 1080\nauthentication:\n  - measure:secret\nrules:\n  - MATCH,socks-hop\nproxies:\n  - name: socks-hop\n    type: socks5\n    server: socks.example.com\n    port: 1080\n    udp: true\n{extra}"
        )
    };
    for yaml in [
        single_socks("    username: user\n"),
        single_socks("    password: password\n"),
        single_socks("    username: ''\n    password: password\n"),
        single_socks("    username: user\n    password: ''\n"),
        single_socks("    username: null\n    password: password\n"),
        single_socks("    username: user\n    password: null\n"),
        single_socks(&format!(
            "    username: '{oversized}'\n    password: password\n"
        )),
        single_socks("    username: user\n    password: password\n")
            .replace("    port: 1080", "    port: 0"),
        single_socks("    username: user\n    password: password\n")
            .replace("server: socks.example.com", "server: 'bad host'"),
    ] {
        assert!(Config::parse_yaml(yaml.as_bytes()).is_err(), "{yaml}");
    }
    // In a multi-node config, an invalid socks5 node is omitted without failing valid peers.
    let mixed = two_proxy_yaml(
        "mixed-port: 1080
authentication:
  - measure:secret",
    )
    .replace("    password: password\n", "");
    let parsed = Config::parse_yaml(mixed.as_bytes()).unwrap();
    assert_eq!(parsed.proxies.len(), 1);
    assert_eq!(parsed.proxies[0].tag, "proxy");
}

#[test]
fn resolves_default_rules_tags_and_dialer_proxy_graph() {
    let yaml = two_proxy_yaml(
            "mixed-port: 1080
authentication:
  - measure:secret\nrules:\n  - DOMAIN-SUFFIX,example.com,proxy\n  - NETWORK,UDP,socks-hop\n  - MATCH,socks-hop",
        )
        .replacen(
            "    server: edge.example.com\n",
            "    dialer-proxy: socks-hop\n    server: edge.example.com\n",
            1,
        );
    let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
    let first = ProxyId::new(0).unwrap();
    let second = ProxyId::new(1).unwrap();
    assert_eq!(
        config.rules.last().unwrap().action,
        RuleAction::Route(RouteTargetId::Proxy(second))
    );
    assert_eq!(
        config.proxies[0].dialer_proxy,
        Some(RouteTargetId::Proxy(second))
    );
    assert_eq!(config.proxies[1].dialer_proxy, None);
    let direct = Config::parse_yaml(
        yaml.replace("dialer-proxy: socks-hop", "dialer-proxy: DIRECT")
            .as_bytes(),
    )
    .unwrap();
    assert_eq!(direct.proxies[0].dialer_proxy, None);
    let default = Config::parse_yaml(
        yaml.replace("dialer-proxy: socks-hop", "dialer-proxy: \"\"")
            .as_bytes(),
    )
    .unwrap();
    assert_eq!(default.proxies[0].dialer_proxy, None);
    assert_eq!(
        config.rules[0].action,
        RuleAction::Route(RouteTargetId::Proxy(first))
    );
    assert_eq!(
        config.rules[1].action,
        RuleAction::Route(RouteTargetId::Proxy(second))
    );
    assert_eq!(
        config.rules[2].action,
        RuleAction::Route(RouteTargetId::Proxy(second))
    );

    let proxy_default = two_proxy_yaml(
        "mixed-port: 1080
authentication:
  - measure:secret",
    );
    let config = Config::parse_yaml(proxy_default.as_bytes()).unwrap();
    assert_eq!(
        config.rules,
        [RuleSpec {
            kind: RuleKind::Match,
            action: RuleAction::Route(RouteTargetId::Proxy(first)),
            no_resolve: false,
        }]
    );
}

#[test]
fn normalizes_select_groups_in_declaration_order() {
    let yaml = with_proxy_groups(
        r#"  - name: 主线路
    type: select
    proxies: [proxy, 备用线路, DIRECT, REJECT, proxy]
    default-selected: 备用线路
  - name: 备用线路
    type: select
    proxies: [proxy, proxy, DIRECT]
    default-selected: proxy"#,
        r#"mixed-port: 1080
authentication:
  - measure:secret
dns:
  enable: true
  nameserver: ["tcp://1.1.1.1:53#主线路"]
rules:
  - DOMAIN-SUFFIX,example.com,备用线路
  - MATCH,主线路"#,
    );
    let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
    let main = ProxyGroupId::new(0).unwrap();
    let backup = ProxyGroupId::new(1).unwrap();

    assert_eq!(config.proxy_groups.len(), 3);
    assert_eq!(config.proxy_groups[0].name, "主线路");
    assert_eq!(config.proxy_groups[0].initial_member, 1);
    assert_eq!(
        config.proxy_groups[0]
            .members
            .iter()
            .map(|member| member.name.as_str())
            .collect::<Vec<_>>(),
        ["proxy", "备用线路", "DIRECT", "REJECT", "proxy"]
    );
    assert_eq!(
        config.proxy_groups[0].members[1].target,
        ProxyGroupMemberTarget::Route(RouteTargetId::Group(backup))
    );
    assert_eq!(
        config.proxy_groups[0].members[2].target,
        ProxyGroupMemberTarget::Direct
    );
    assert_eq!(
        config.proxy_groups[0].members[3].target,
        ProxyGroupMemberTarget::Reject
    );
    assert_eq!(config.proxy_groups[1].initial_member, 0);
    assert_eq!(
        config.proxy_groups[1]
            .members
            .iter()
            .map(|member| member.name.as_str())
            .collect::<Vec<_>>(),
        ["proxy", "proxy", "DIRECT"]
    );
    assert_eq!(
        config.rules.last().unwrap().action,
        RuleAction::Route(RouteTargetId::Group(main))
    );
    assert_eq!(
        config.rules[0].action,
        RuleAction::Route(RouteTargetId::Group(backup))
    );
    assert_eq!(
        config.dns.nameservers[0].route,
        DnsRoute::Route(RouteTargetId::Group(main))
    );
}

#[test]
fn rejects_invalid_select_group_shapes_and_graphs() {
    let fields = "mixed-port: 1080\nauthentication:\n  - measure:secret\nrules:\n  - MATCH,主线路";
    for groups in [r#"  - name: 主线路
    type: select
    proxies: []"#]
    {
        let yaml = with_proxy_groups(groups, fields);
        assert!(Config::parse_yaml(yaml.as_bytes()).is_err(), "{yaml}");
    }

    let cycle = with_proxy_groups(
        r#"  - name: 主线路
    type: select
    proxies: [备用线路]
  - name: 备用线路
    type: select
    proxies: [主线路]"#,
        fields,
    );
    let error = Config::parse_yaml(cycle.as_bytes()).unwrap_err();
    assert!(error.to_string().contains("circular member dependency"));

    let duplicate = with_proxy_groups(
        r#"  - name: 主线路
    type: select
    proxies: [proxy]
  - name: 主线路
    type: select
    proxies: [DIRECT]"#,
        fields,
    );
    assert!(Config::parse_yaml(duplicate.as_bytes()).is_err());

    let shared_name = with_proxy_groups(
        r#"  - name: proxy
    type: select
    proxies: [DIRECT]"#,
        "mixed-port: 1080\nauthentication:\n  - measure:secret\nrules:\n  - MATCH,proxy",
    );
    assert!(Config::parse_yaml(shared_name.as_bytes()).is_err());

    let null_groups = current_yaml("mixed-port: 1080\nauthentication:\n  - measure:secret")
        .replacen("\nproxies:", "\nproxy-groups: null\nproxies:", 1);
    assert!(Config::parse_yaml(null_groups.as_bytes()).is_err());
}

#[test]
fn rejects_mixed_dialer_cycles_and_secures_group_controller() {
    let groups = r#"  - name: 主线路
    type: select
    proxies: [proxy, DIRECT]"#;
    let dialer_group = with_proxy_groups(
        groups,
        "mixed-port: 1080\nauthentication:\n  - measure:secret\nrules:\n  - MATCH,主线路",
    )
    .replacen(
        "    server: edge.example.com\n",
        "    dialer-proxy: 主线路\n    server: edge.example.com\n",
        1,
    );
    let error = Config::parse_yaml(dialer_group.as_bytes()).unwrap_err();
    assert!(
        error.to_string().contains("circular dialer-proxy"),
        "{error}"
    );
    let direct_group = dialer_group.replace("proxies: [proxy, DIRECT]", "proxies: [DIRECT]");
    assert_eq!(
        Config::parse_yaml(direct_group.as_bytes()).unwrap().proxies[0].dialer_proxy,
        Some(RouteTargetId::Group(ProxyGroupId::new(0).unwrap()))
    );

    let no_controller = with_proxy_groups(
        groups,
        "mixed-port: 1080\nauthentication:\n  - measure:secret\nrules:\n  - MATCH,主线路",
    );
    assert!(Config::parse_yaml(no_controller.as_bytes()).is_ok());

    let controller = with_proxy_groups(
        groups,
        "mixed-port: 1080\nauthentication:\n  - measure:secret\nexternal-controller: '127.0.0.1:19090'\nsecret: token\nrules:\n  - MATCH,主线路",
    );
    assert!(Config::parse_yaml(controller.as_bytes()).is_ok());

    let missing_secret = controller.replace("secret: token\n", "");
    let config = Config::parse_yaml(missing_secret.as_bytes()).unwrap();
    assert!(config.external_controller.unwrap().secret.is_none());
}

#[test]
fn accepts_many_proxies_and_resolves_rule_and_dns_tags() {
    let yaml = format!(
        r#"mixed-port: 1080
authentication:
  - measure:secret
dns:
  enable: true
  nameserver:
    - 1.1.1.1#node-0
    - 8.8.8.8#node-1
    - 9.9.9.9#node-2
    - 4.4.4.4#node-3
rules:
  - DOMAIN,one.example,node-1
  - DOMAIN,two.example,node-2
  - MATCH,node-3
proxies:
{}"#,
        socks_proxy_entries(4, false)
    );
    let config = Config::parse_yaml(yaml.as_bytes()).unwrap();

    assert_eq!(config.proxies.len(), 4);
    assert_eq!(
        config.rules.last().unwrap().action,
        RuleAction::Route(RouteTargetId::Proxy(ProxyId::from_index(3)))
    );
    assert_eq!(
        config
            .dns
            .nameservers
            .iter()
            .map(|nameserver| nameserver.route)
            .collect::<Vec<_>>(),
        [
            DnsRoute::Route(RouteTargetId::Proxy(ProxyId::from_index(0))),
            DnsRoute::Route(RouteTargetId::Proxy(ProxyId::from_index(1))),
            DnsRoute::Route(RouteTargetId::Proxy(ProxyId::from_index(2))),
            DnsRoute::Route(RouteTargetId::Proxy(ProxyId::from_index(3))),
        ]
    );
    assert_eq!(
        config
            .rules
            .iter()
            .map(|rule| rule.action)
            .collect::<Vec<_>>(),
        [
            RuleAction::Route(RouteTargetId::Proxy(ProxyId::from_index(1))),
            RuleAction::Route(RouteTargetId::Proxy(ProxyId::from_index(2))),
            RuleAction::Route(RouteTargetId::Proxy(ProxyId::from_index(3))),
        ]
    );
}

#[test]
fn validates_long_proxy_chains_beyond_u8_indices() {
    let entries = socks_proxy_entries(300, true);
    let yaml = format!(
        "mixed-port: 1080\nauthentication:\n  - measure:secret\n\
             rules:\n  - MATCH,node-299\nproxies:\n{entries}"
    );
    assert!(yaml.len() <= MAX_CONFIG_BYTES);
    let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
    assert_eq!(config.proxies.len(), 300);
    assert_eq!(
        config.rules.last().unwrap().action,
        RuleAction::Route(RouteTargetId::Proxy(ProxyId::from_index(299)))
    );
    assert_eq!(
        config.proxies[299].dialer_proxy,
        Some(RouteTargetId::Proxy(ProxyId::new(298).unwrap()))
    );

    let cycle_entries = entries.replacen(
        "    type: socks5\n",
        "    type: socks5\n    dialer-proxy: node-299\n",
        1,
    );
    let cycle = format!(
        "mixed-port: 1080\nauthentication:\n  - measure:secret\n\
             rules:\n  - MATCH,node-299\nproxies:\n{cycle_entries}"
    );
    let error = Config::parse_yaml(cycle.as_bytes()).unwrap_err();
    assert!(
        error.to_string().contains("circular dialer-proxy"),
        "{error}"
    );
}

#[test]
fn rejects_invalid_proxy_tags_references_and_cycles() {
    for tag in [
        "DIRECT",
        "REJECT",
        "REJECT-DROP",
        "COMPATIBLE",
        "PASS",
        "PASS-RULE",
    ] {
        let yaml = CURRENT_TLS.replace("name: proxy", &format!("name: '{tag}'"));
        assert!(Config::parse_yaml(yaml.as_bytes()).is_err());
    }
    for tag in [
        "RULES", "edge,one", "edge#one", "edge/one", "edge?one", "edge%one", ".", "..", " edge",
        "edge ",
    ] {
        let yaml = CURRENT_TLS
            .replace("name: proxy", &format!("name: '{tag}'"))
            .replace("MATCH,proxy", "MATCH,DIRECT");
        assert!(Config::parse_yaml(yaml.as_bytes()).is_ok(), "{tag}");
    }
    let tag = "a".repeat(256);
    let yaml = CURRENT_TLS
        .replace("name: proxy", &format!("name: '{tag}'"))
        .replace("MATCH,proxy", &format!("MATCH,{tag}"));
    assert!(Config::parse_yaml(yaml.as_bytes()).is_ok());

    let duplicate = two_proxy_yaml(
        "mixed-port: 1080
authentication:
  - measure:secret",
    )
    .replace("name: socks-hop", "name: proxy");
    assert!(Config::parse_yaml(duplicate.as_bytes()).is_err());

    let unknown = two_proxy_yaml(
        "mixed-port: 1080
authentication:
  - measure:secret",
    )
    .replacen(
        "    server: edge.example.com\n",
        "    dialer-proxy: unknown\n    server: edge.example.com\n",
        1,
    );
    assert!(Config::parse_yaml(unknown.as_bytes()).is_err());

    let null_dialer = two_proxy_yaml(
        "mixed-port: 1080
authentication:
  - measure:secret",
    )
    .replacen(
        "    server: edge.example.com\n",
        "    dialer-proxy: null\n    server: edge.example.com\n",
        1,
    );
    assert!(
        Config::parse_yaml(null_dialer.as_bytes()).unwrap().proxies[0]
            .dialer_proxy
            .is_none()
    );

    for invalid_reference in ["'bad#name'"] {
        let yaml = two_proxy_yaml(
            "mixed-port: 1080
authentication:
  - measure:secret",
        )
        .replacen(
            "    server: edge.example.com\n",
            &format!("    dialer-proxy: {invalid_reference}\n    server: edge.example.com\n"),
            1,
        );
        assert!(Config::parse_yaml(yaml.as_bytes()).is_err(), "{yaml}");
    }

    let self_reference = two_proxy_yaml(
        "mixed-port: 1080
authentication:
  - measure:secret",
    )
    .replacen(
        "    server: edge.example.com\n",
        "    dialer-proxy: proxy\n    server: edge.example.com\n",
        1,
    );
    assert!(Config::parse_yaml(self_reference.as_bytes()).is_err());

    let cycle = two_proxy_yaml(
        "mixed-port: 1080
authentication:
  - measure:secret",
    )
    .replacen(
        "    server: edge.example.com\n",
        "    dialer-proxy: socks-hop\n    server: edge.example.com\n",
        1,
    )
    .replace(
        "  - name: socks-hop\n    type: socks5\n    server:",
        "  - name: socks-hop\n    type: socks5\n    dialer-proxy: proxy\n    server:",
    );
    assert!(Config::parse_yaml(cycle.as_bytes()).is_err());
}

#[test]
fn accepts_all_two_hop_protocol_combinations() {
    let vless_socks = two_proxy_yaml(
        "mixed-port: 1080
authentication:
  - measure:secret",
    )
    .replacen(
        "    server: edge.example.com\n",
        "    dialer-proxy: socks-hop\n    server: edge.example.com\n",
        1,
    );
    assert!(Config::parse_yaml(vless_socks.as_bytes()).is_ok());

    let socks_vless = two_proxy_yaml(
        "mixed-port: 1080
authentication:
  - measure:secret\nrules:\n  - MATCH,socks-hop",
    )
    .replace(
        "  - name: socks-hop\n    type: socks5\n    server:",
        "  - name: socks-hop\n    type: socks5\n    dialer-proxy: proxy\n    server:",
    );
    assert!(Config::parse_yaml(socks_vless.as_bytes()).is_ok());

    let vless_vless = format!(
        "{}{}",
        current_yaml(
            "mixed-port: 1080
authentication:
  - measure:secret"
        ),
        second_vless_entry()
    )
    .replacen(
        "    server: edge.example.com\n",
        "    dialer-proxy: vless-two\n    server: edge.example.com\n",
        1,
    );
    assert!(Config::parse_yaml(vless_vless.as_bytes()).is_ok());

    let first_socks = SOCKS_PROXY_ENTRY
        .replace("name: socks-hop", "name: socks-one")
        .replace("server: socks.example.com", "server: first.example.com")
        .replace(
            "    server: first.example.com\n",
            "    dialer-proxy: socks-hop\n    server: first.example.com\n",
        );
    let socks_socks = format!(
        "mixed-port: 1080
authentication:
  - measure:secret\nrules:\n  - MATCH,socks-one\nproxies:\n{first_socks}{SOCKS_PROXY_ENTRY}"
    );
    assert!(Config::parse_yaml(socks_socks.as_bytes()).is_ok());
}

#[test]
fn current_config_validates_dns_upstreams_and_roles() {
    let config = Config::parse_yaml(b"mixed-port: 1080\ndns: {enable: true}\n").unwrap();
    assert!(!config.dns.ipv6);
    assert_eq!(config.dns.default_nameservers.len(), 3);
    assert_eq!(
        config.dns.default_nameservers[0].address,
        DnsAddress::Source(DnsSource::System)
    );
    assert_eq!(
        config.dns.default_nameservers[1].transport,
        DnsTransport::Tcp
    );
    assert_eq!(
        config.dns.default_nameservers[1].address,
        DnsAddress::Ip("8.8.8.8".parse().unwrap())
    );
    assert_eq!(
        config.dns.default_nameservers[2].transport,
        DnsTransport::Tcp
    );
    assert_eq!(
        config.dns.default_nameservers[2].address,
        DnsAddress::Ip("1.1.1.1".parse().unwrap())
    );
    assert_eq!(config.dns.nameservers.len(), 2);
    assert_eq!(config.dns.nameservers[0].transport, DnsTransport::Https);
    assert_eq!(
        config.dns.nameservers[0].address,
        DnsAddress::Ip("8.8.8.8".parse().unwrap())
    );
    assert_eq!(config.dns.nameservers[1].transport, DnsTransport::Https);
    assert_eq!(
        config.dns.nameservers[1].address,
        DnsAddress::Ip("1.1.1.1".parse().unwrap())
    );
    for dns in [
        "{enable: true, nameserver: []}",
        "{default-nameserver: [dns.example]}",
        "{nameserver: ['tls://1.1.1.1:0']}",
        "{respect-rules: true}",
    ] {
        assert!(Config::parse_yaml(format!("mixed-port: 1080\ndns: {dns}\n").as_bytes()).is_err());
    }
    let config = Config::parse_yaml(b"mixed-port: 1080\ndns: {enable: false, nameserver: ['udp://dns.example', 'https://dns.example/query'], enhanced-mode: redir-host}\n").unwrap();
    assert!(!config.dns.enable);
}

#[test]
fn dns_source_aliases_preserve_mihomo_roles_and_bootstrap_rules() {
    for alias in ["system", "system://", "dhcp://system"] {
        let yaml = format!(
            "mixed-port: 1080\ndns:\n  enable: true\n  default-nameserver: ['{alias}']\n  nameserver: ['{alias}#unknown']\n  fallback: ['{alias}']\n  proxy-server-nameserver: ['{alias}']\n  direct-nameserver: ['{alias}']\n  nameserver-policy: {{example.com: '{alias}'}}\n"
        );
        let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
        for server in config
            .dns
            .default_nameservers
            .iter()
            .chain(&config.dns.nameservers)
            .chain(&config.dns.fallback.nameservers)
            .chain(&config.dns.proxy_nameservers)
            .chain(&config.dns.direct_nameservers)
            .chain(config.dns.nameserver_policies[0].nameservers.iter())
        {
            assert_eq!(server.address, DnsAddress::Source(DnsSource::System));
            assert_eq!(server.route, DnsRoute::Direct);
        }
    }
    let parsed =
        Config::parse_yaml(b"mixed-port: 1080\ndns: {nameserver: ['dhcp://physical0#unknown']}\n")
            .unwrap();
    assert_eq!(
        parsed.dns.nameservers[0].address,
        DnsAddress::Source(DnsSource::Dhcp("physical0".into()))
    );
    for invalid in ["dhcp://", "dhcp://physical0/", "system://physical0"] {
        let yaml = format!("mixed-port: 1080\ndns: {{nameserver: ['{invalid}']}}\n");
        assert!(Config::parse_yaml(yaml.as_bytes()).is_err());
    }
    assert!(
        Config::parse_yaml(b"mixed-port: 1080\ndns: {default-nameserver: ['dhcp://physical0']}\n")
            .is_err()
    );
}

#[test]
fn dns_rcode_nameserver_uses_the_mihomo_names_and_existing_policy_schema() {
    for (name, rcode) in [
        ("success", 0),
        ("format_error", 1),
        ("server_failure", 2),
        ("name_error", 3),
        ("not_implemented", 4),
        ("refused", 5),
    ] {
        let yaml = format!(
            "mixed-port: 1080\ndns:\n  enable: true\n  nameserver: [rcode://{name}]\n  nameserver-policy:\n    example.com: rcode://{name}\n"
        );
        let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
        assert_eq!(
            config.dns.nameservers[0].transport,
            DnsTransport::Rcode(rcode)
        );
        assert_eq!(
            config.dns.nameserver_policies[0].nameservers[0].transport,
            DnsTransport::Rcode(rcode)
        );
    }
    for endpoint in ["rcode://NXDOMAIN", "rcode://6", "rcode://success:53"] {
        let yaml = format!("mixed-port: 1080\ndns:\n  nameserver: [{endpoint}]\n");
        assert!(Config::parse_yaml(yaml.as_bytes()).is_err());
    }
    assert!(
        Config::parse_yaml(b"mixed-port: 1080\ndns:\n  default-nameserver: [rcode://success]\n")
            .is_err()
    );
}

#[test]
fn current_config_normalizes_dns_nameserver_routes() {
    let yaml = current_yaml(
        r#"mixed-port: 1080
authentication:
  - measure:secret
dns:
  enable: true
  nameserver:
    - 1.1.1.1
    - udp://[2001:db8::1]:5353#DIRECT
    - tcp://8.8.8.8#RULES
    - tcp://[::1]#proxy"#,
    );
    let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
    let dns = &config.dns;
    assert_eq!(
        dns.nameservers
            .iter()
            .map(|nameserver| nameserver.route)
            .collect::<Vec<_>>(),
        [
            DnsRoute::Direct,
            DnsRoute::Direct,
            DnsRoute::Rules,
            DnsRoute::Route(RouteTargetId::Proxy(ProxyId::new(0).unwrap())),
        ]
    );

    let yaml = current_yaml(
        "mixed-port: 1080
authentication:
  - measure:secret\ndns:\n  enable: true\n  nameserver: [udp://1.1.1.1:53#PROXY]",
    );
    let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
    assert_eq!(config.dns.nameservers[0].route, DnsRoute::Direct);
    assert_eq!(
        config.dns.nameservers[0].options.interface.as_deref(),
        Some("PROXY")
    );

    let yaml = current_yaml(
        "mixed-port: 1080
authentication:
  - measure:secret\ndns:\n  enable: true\n  nameserver: [udp://1.1.1.1:53#PROXY]",
    )
    .replace("name: proxy", "name: PROXY")
    .replace("MATCH,proxy", "MATCH,PROXY");
    let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
    assert_eq!(
        config.dns.nameservers[0].route,
        DnsRoute::Route(RouteTargetId::Proxy(ProxyId::new(0).unwrap()))
    );
    assert!(config.dns.nameservers[0].options.interface.is_none());

    let yaml = two_proxy_yaml(
            "mixed-port: 1080
authentication:
  - measure:secret\nrules:\n  - MATCH,socks-hop\ndns:\n  enable: true\n  nameserver: [8.8.8.8#proxy, 9.9.9.9#socks-hop, 4.4.4.4#RULES]",
        );
    let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
    assert_eq!(
        config
            .dns
            .nameservers
            .iter()
            .map(|nameserver| nameserver.route)
            .collect::<Vec<_>>(),
        [
            DnsRoute::Route(RouteTargetId::Proxy(ProxyId::new(0).unwrap())),
            DnsRoute::Route(RouteTargetId::Proxy(ProxyId::new(1).unwrap())),
            DnsRoute::Rules,
        ]
    );
}

#[test]
fn accepts_builtin_final_actions_without_static_proxies() {
    for proxies in ["", "proxies: []\n"] {
        for (target, action) in [
            ("DIRECT", RuleAction::Direct),
            ("REJECT", RuleAction::Reject),
        ] {
            let yaml = format!("mixed-port: 1080\n{proxies}rules: ['MATCH,{target}']\n");
            let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
            assert!(config.proxies.is_empty());
            assert_eq!(config.rules.last().unwrap().action, action);
            assert_eq!(config.rules[0].action, action);
        }
    }
    let config = Config::parse_yaml(b"mixed-port: 1080\nproxy-groups:\n  - name: local\n    type: select\n    proxies: [DIRECT, REJECT]\nrules: ['MATCH,local']\n").unwrap();
    assert!(config.proxies.is_empty());
    assert_eq!(
        config.proxy_groups[0].members[0].target,
        ProxyGroupMemberTarget::Direct
    );
}

#[test]
fn ignores_deprecated_fallback_filter_geosite() {
    for enable in [false, true] {
        let yaml = format!(
            "rules: ['MATCH,DIRECT']\ndns:\n  enable: {enable}\n  fallback-filter:\n    geosite: []\n"
        );
        let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
        assert_eq!(config.dns.enable, enable);
    }
}

#[test]
fn current_config_parses_ordered_geosite_nameserver_policies() {
    let yaml = current_yaml(
        r#"mixed-port: 1080
authentication:
  - measure:secret
dns:
  enable: true
  nameserver: ["tcp://1.1.1.1:53#proxy"]
  nameserver-policy:
    "geosite:APPLE,CN":
      - "tcp://223.5.5.5:53#DIRECT"
    "geosite:private":
      - "udp://192.0.2.53:5353"
      - "tcp://198.51.100.53:53#proxy""#,
    );
    let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
    let dns = config.dns;
    assert_eq!(
        dns.nameservers[0].route,
        DnsRoute::Route(RouteTargetId::Proxy(ProxyId::new(0).unwrap()))
    );
    assert_eq!(dns.nameserver_policies.len(), 2);
    assert_eq!(dns.nameserver_policies[0].geosite_codes(), ["apple", "cn"]);
    assert_eq!(
        dns.nameserver_policies[0].nameservers.as_ref(),
        [DnsNameserver {
            path: None,
            http_auth: None,
            options: Default::default(),
            transport: DnsTransport::Tcp,
            address: "223.5.5.5".parse().unwrap(),
            port: 53,
            route: DnsRoute::Direct,
        }]
    );
    assert_eq!(dns.nameserver_policies[1].geosite_codes(), ["private"]);
    assert_eq!(
        dns.nameserver_policies[1]
            .nameservers
            .iter()
            .map(|nameserver| nameserver.route)
            .collect::<Vec<_>>(),
        [
            DnsRoute::Direct,
            DnsRoute::Route(RouteTargetId::Proxy(ProxyId::new(0).unwrap()))
        ]
    );
}

#[test]
fn current_config_parses_geodata_attributes_and_inversion() {
    let yaml = current_yaml(
        r#"mixed-port: 1080
authentication:
  - measure:secret
dns:
  enable: true
  nameserver: [1.1.1.1]
  nameserver-policy:
    "geosite:GOOGLE@ads@CN,!GOOGLE@ads": ["tcp://223.5.5.5"]
rules:
  - GEOSITE,!GOOGLE@CN@ADS@cn,DIRECT
  - GEOSITE,geolocation-!cn,DIRECT
  - GEOIP,!CN,DIRECT,no-resolve
  - MATCH,proxy"#,
    );
    let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
    assert_eq!(
        config.rules[0].kind,
        RuleKind::GeoSite("!google@ads@cn".to_owned())
    );
    assert_eq!(
        config.rules[1].kind,
        RuleKind::GeoSite("geolocation-!cn".to_owned())
    );
    assert_eq!(config.rules[2].kind, RuleKind::GeoIp("!cn".to_owned()));
    assert!(config.rules[2].no_resolve);
    assert_eq!(
        config.dns.nameserver_policies[0].geosite_codes(),
        ["google@ads@cn", "!google@ads"]
    );
}

#[test]
fn current_config_strictly_validates_nameserver_policy_schema_and_limits() {
    for policy in [
        r#"    "rule-set:cn": ["tcp://223.5.5.5"]"#,
        r#"    "example.com": null"#,
        r#"    "example.com": {server: 1.1.1.1}"#,
        r#"    "example.com": [false]"#,
        r#"    "foo..example": "1.1.1.1""#,
        r#"    "foo.*bar.example": "1.1.1.1""#,
        r#"    "foo.+.example": "1.1.1.1""#,
        r#"    "example.com.": "1.1.1.1""#,
        r#"    "example.com,": "1.1.1.1""#,
        r#"    "geosite:": ["tcp://223.5.5.5"]"#,
        r#"    "geosite:cn,": ["tcp://223.5.5.5"]"#,
        r#"    "geosite:cn, apple": ["tcp://223.5.5.5"]"#,
        r#"    "geosite:cn": []"#,
    ] {
        let yaml = current_yaml(&format!(
            "mixed-port: 1080
authentication:
  - measure:secret\ndns:\n  enable: true\n  nameserver: [1.1.1.1]\n  nameserver-policy:\n{policy}"
        ));
        assert!(Config::parse_yaml(yaml.as_bytes()).is_err(), "{yaml}");
    }

    let duplicate = current_yaml(
        r#"mixed-port: 1080
authentication:
  - measure:secret
dns:
  enable: true
  nameserver: [1.1.1.1]
  nameserver-policy:
    "geosite:CN": ["tcp://223.5.5.5"]
    "geosite:cn": ["tcp://8.8.8.8"]"#,
    );
    assert_eq!(
        Config::parse_yaml(duplicate.as_bytes())
            .unwrap()
            .dns
            .nameserver_policies
            .len(),
        2
    );

    let many_codes = (0..=16)
        .map(|index| format!("code{index}"))
        .collect::<Vec<_>>()
        .join(",");
    let yaml = current_yaml(&format!(
            "mixed-port: 1080
authentication:
  - measure:secret\ndns:\n  enable: true\n  nameserver: [1.1.1.1]\n  nameserver-policy:\n    \"geosite:{many_codes}\": [tcp://223.5.5.5]"
        ));
    assert_eq!(
        Config::parse_yaml(yaml.as_bytes())
            .unwrap()
            .dns
            .nameserver_policies[0]
            .geosite_codes()
            .len(),
        17
    );

    let many_policies = (0..=16)
        .map(|index| format!("    \"geosite:code{index}\": [tcp://223.5.5.5]"))
        .collect::<Vec<_>>()
        .join("\n");
    let yaml = current_yaml(&format!(
            "mixed-port: 1080
authentication:
  - measure:secret\ndns:\n  enable: true\n  nameserver: [1.1.1.1]\n  nameserver-policy:\n{many_policies}"
        ));
    assert_eq!(
        Config::parse_yaml(yaml.as_bytes())
            .unwrap()
            .dns
            .nameserver_policies
            .len(),
        17
    );

    let disabled = current_yaml(
        r#"mixed-port: 1080
authentication:
  - measure:secret
dns:
  enable: false
  nameserver-policy:
    "geosite:cn": ["tcp://223.5.5.5"]"#,
    );
    assert!(Config::parse_yaml(disabled.as_bytes()).is_ok());

    let missing_main = current_yaml(
        r#"mixed-port: 1080
authentication:
  - measure:secret
dns:
  enable: true
  nameserver-policy:
    "geosite:cn": ["tcp://223.5.5.5"]"#,
    );
    assert!(Config::parse_yaml(missing_main.as_bytes()).is_ok());
}

#[test]
fn current_config_strictly_rejects_invalid_dns_route_fragments() {
    for nameserver in [
        "udp://1.1.1.1:53#bad%00interface",
        "udp://1.1.1.1:53#unknown-option=true",
    ] {
        let yaml = current_yaml(&format!(
            "mixed-port: 1080
authentication:
  - measure:secret\ndns:\n  enable: true\n  nameserver: [\"{nameserver}\"]"
        ));
        assert!(Config::parse_yaml(yaml.as_bytes()).is_err(), "{yaml}");
    }

    for reserved_tag in ["DIRECT", "REJECT", "RULES"] {
        let yaml = current_yaml(
            "mixed-port: 1080
authentication:
  - measure:secret",
        )
        .replace("  - name: proxy\n", &format!("  - name: {reserved_tag}\n"));
        assert!(Config::parse_yaml(yaml.as_bytes()).is_err(), "{yaml}");
    }
}

#[test]
fn current_config_rejects_invalid_supported_dns_switches() {
    for fields in [
        "mixed-port: 1080
authentication:
  - measure:secret\ndns:\n  enable: true\n  enhanced-mode: invalid-mode\n  nameserver: [1.1.1.1]",
        "mixed-port: 1080
authentication:
  - measure:secret\ndns:\n  enable: true\n  respect-rules: true\n  nameserver: [1.1.1.1]",
    ] {
        let yaml = current_yaml(fields);
        assert!(Config::parse_yaml(yaml.as_bytes()).is_err(), "{yaml}");
    }
    for mode in ["normal", "NORMAL", "redir-host", "REDIR-HOST"] {
        let yaml = current_yaml(&format!(
            "mixed-port: 1080\nauthentication:\n  - measure:secret\ndns:\n  enable: true\n  enhanced-mode: {mode}\n  nameserver: [1.1.1.1]"
        ));
        let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
        assert!(!config.dns.fake_ip.enabled, "{mode}");
    }
    let fake_ip = current_yaml(
        "mixed-port: 1080\nauthentication:\n  - measure:secret\ndns:\n  enable: true\n  enhanced-mode: FAKE-IP\n  nameserver: [1.1.1.1]",
    );
    assert!(
        Config::parse_yaml(fake_ip.as_bytes())
            .unwrap()
            .dns
            .fake_ip
            .enabled
    );
}

#[test]
fn current_config_rejects_invalid_rule_shapes_and_ordering() {
    for rules in [
        "  - DOMAIN,example.com,BLOCK\n  - MATCH,proxy",
        "  - DOMAIN,example.com,unknown\n  - MATCH,proxy",
        "  - DOMAIN,example.com,DIRECT,no-resolve\n  - MATCH,proxy",
        "  - GEOIP,CN,DIRECT,NO-RESOLVE\n  - MATCH,proxy",
        "  - GEOIP,CN@ads,DIRECT\n  - MATCH,proxy",
        "  - GEOSITE,!,DIRECT\n  - MATCH,proxy",
        "  - GEOSITE,@ads,DIRECT\n  - MATCH,proxy",
        "  - IP-CIDR,192.0.2.0/33,DIRECT\n  - MATCH,proxy",
        "  - NETWORK,ICMP,REJECT\n  - MATCH,proxy",
        "  - MATCH,PROXY\n  - DOMAIN,example.com,DIRECT",
        "  - MATCH,PROXY\n  - MATCH,DIRECT",
    ] {
        let yaml = current_yaml(&format!(
            "mixed-port: 1080
authentication:
  - measure:secret\nrules:\n{rules}"
        ));
        assert!(Config::parse_yaml(yaml.as_bytes()).is_err(), "{yaml}");
    }

    let explicit_empty = current_yaml(
        "mixed-port: 1080
authentication:
  - measure:secret\nrules: []",
    );
    assert!(Config::parse_yaml(explicit_empty.as_bytes()).is_ok());

    let non_ascii_whitespace = current_yaml(
        "mixed-port: 1080
authentication:
  - measure:secret\nrules:\n  - MATCH,\u{a0}PROXY",
    );
    assert!(Config::parse_yaml(non_ascii_whitespace.as_bytes()).is_err());
}

#[test]
fn current_config_enforces_rule_count_and_byte_limits() {
    let too_many = (0..=MAX_RULES)
        .map(|_| "  - NETWORK,TCP,proxy\n")
        .collect::<String>();
    let yaml = current_yaml(&format!(
        "mixed-port: 1080
authentication:
  - measure:secret\nrules:\n{too_many}  - MATCH,proxy"
    ));
    assert!(Config::parse_yaml(yaml.as_bytes()).is_err());

    let oversized = "a".repeat(MAX_RULE_BYTES + 1);
    let yaml = current_yaml(&format!(
        "mixed-port: 1080
authentication:
  - measure:secret\nrules:\n  - {oversized}\n  - MATCH,proxy"
    ));
    assert!(Config::parse_yaml(yaml.as_bytes()).is_err());

    let keyword = "a".repeat(240);
    let many_rules = (0..600)
        .map(|_| format!("  - DOMAIN-KEYWORD,{keyword},proxy\n"))
        .collect::<String>();
    let yaml = current_yaml(&format!(
        "mixed-port: 1080
authentication:
  - measure:secret\nrules:\n{many_rules}  - MATCH,proxy"
    ));
    assert!(Config::parse_yaml(yaml.as_bytes()).is_ok());
}

#[test]
fn default_fake_ip_filter_uses_msftncsi_spelling() {
    let config = Config::parse_yaml(
        br#"
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver: [1.1.1.1]
rules: ['MATCH,DIRECT']
"#,
    )
    .unwrap();
    let rendered: Vec<&str> = config
        .dns
        .fake_ip
        .filter
        .iter()
        .filter_map(|selector| match selector {
            DnsPolicySelector::Domains(domains) => Some(domains.as_ref()),
            _ => None,
        })
        .flatten()
        .map(String::as_str)
        .collect();
    assert_eq!(
        rendered,
        [
            "dns.msftncsi.com",
            "www.msftncsi.com",
            "www.msftconnecttest.com",
        ]
    );
}

#[test]
fn sniffer_empty_ports_lists_default_to_protocol_standard_ports() {
    let config = Config::parse_yaml(
            with_sniffer(
                "  enable: true\n  sniff:\n    HTTP:\n      ports: []\n    TLS:\n      ports: []\n    QUIC:\n      ports: []",
            )
            .as_bytes(),
        )
        .unwrap();
    assert_eq!(
        config.sniffer.http_ports.as_ref(),
        &[PortRange { start: 80, end: 80 }]
    );
    assert_eq!(
        config.sniffer.tls_ports.as_ref(),
        &[PortRange {
            start: 443,
            end: 443
        }]
    );
    assert_eq!(
        config.sniffer.quic_ports.as_ref(),
        &[PortRange {
            start: 443,
            end: 443
        }]
    );
}

#[test]
fn rule_set_prefix_is_case_insensitive_in_dns_policy_fake_ip_and_sniffer() {
    let config = Config::parse_yaml(
        br#"
rule-providers:
  cn: {type: inline, behavior: domain, payload: ['+.example.cn']}
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver: [1.1.1.1]
  nameserver-policy:
    'RULE-SET:cn': 223.5.5.5
  fake-ip-filter:
    - 'Rule-Set:cn'
sniffer:
  enable: true
  force-domain: ['RULE-SET:cn']
  sniff:
    TLS: {}
rules: ['MATCH,DIRECT']
"#,
    )
    .unwrap();
    assert!(matches!(
        &config.dns.nameserver_policies[0].selector,
        DnsPolicySelector::RuleSets { names, .. } if names.as_ref() == ["cn"]
    ));
    assert!(matches!(
        &config.dns.fake_ip.filter[0],
        DnsPolicySelector::RuleSets { names, .. } if names.as_ref() == ["cn"]
    ));
    assert!(matches!(
        &config.sniffer.force_domain[0],
        DnsPolicySelector::RuleSets { names, .. } if names.as_ref() == ["cn"]
    ));
}

#[test]
fn compatibility_aliases_and_nullable_optional_node_scalars_normalize() {
    let config = Config::parse_yaml(
        br#"
proxies:
  - name: vless-vision
    type: vless
    server: vless.example.com
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    tls: true
    flow: xtls-rprx-vision-udp443
    servername: null
    alpn: null
    fingerprint: null
  - name: vmess-packet
    type: vmess
    server: vmess.example.com
    port: 443
    uuid: 00000000-0000-4000-8000-000000000002
    alterId: 0
    cipher: auto
    udp: true
    packet-encoding: packet
    servername: null
  - name: tuic-meta-v1
    type: tuic
    server: tuic.example.com
    port: 443
    uuid: 00000000-0000-4000-8000-000000000003
    congestion-controller: bbr_meta_v1
    sni: null
  - name: tuic-meta-v2
    type: tuic
    server: tuic.example.com
    port: 443
    uuid: 00000000-0000-4000-8000-000000000004
    congestion-controller: bbr_meta_v2
  - name: hy2-int-port
    type: hysteria2
    server: hy2.example.com
    ports: 8443
    password: secret
    sni: null
    obfs: null
  - name: socks-null-auth
    type: socks5
    server: socks.example.com
    port: 1080
    username: null
    password: null
  - name: vless-xhttp-int-reuse
    type: vless
    server: xhttp.example.com
    port: 443
    uuid: 00000000-0000-4000-8000-000000000005
    tls: true
    network: xhttp
    xhttp-opts:
      mode: packet-up
      x-padding-bytes: 0
      reuse-settings:
        max-concurrency: 8
        max-connections: 0
        c-max-reuse-times: null
        h-max-request-times: 100
        h-max-reusable-secs: 60
rules:
  - PROCESS-NAME-REGEX,foo,bar,PASS
  - PROCESS-PATH-REGEX,/a,b/app,PASS-RULE
  - DSCP,0/8-15/46,DIRECT
  - DSCP,*,DIRECT
  - MATCH,DIRECT
"#,
    )
    .unwrap();
    let ProxyProtocol::Vless(vless) = &config.proxies[0].protocol else {
        panic!("expected vless")
    };
    assert_eq!(vless.flow, "xtls-rprx-vision");
    let ProxyProtocol::Vmess(vmess) = &config.proxies[1].protocol else {
        panic!("expected vmess")
    };
    assert_eq!(vmess.packet_encoding, VmessPacketEncoding::PacketAddr);
    for index in [2, 3] {
        let ProxyProtocol::Tuic(tuic) = &config.proxies[index].protocol else {
            panic!("expected tuic")
        };
        assert_eq!(tuic.congestion, TuicCongestion::Bbr);
    }
    let ProxyProtocol::Hysteria2(hy2) = &config.proxies[4].protocol else {
        panic!("expected hysteria2")
    };
    assert_eq!(hy2.port, 8443);
    let ProxyProtocol::Socks5(socks) = &config.proxies[5].protocol else {
        panic!("expected socks5")
    };
    assert!(socks.username.is_none() && socks.password.is_none());
    let ProxyProtocol::Vless(xhttp_vless) = &config.proxies[6].protocol else {
        panic!("expected vless xhttp")
    };
    let VlessTransport::Xhttp(xhttp) = &xhttp_vless.transport else {
        panic!("expected xhttp")
    };
    assert_eq!(xhttp.request.padding.bytes.min, 0);
    assert_eq!(xhttp.request.padding.bytes.max, 0);
    let reuse = xhttp.reuse.as_ref().expect("reuse settings");
    assert_eq!(reuse.concurrency, xhttp::IntegerRange { min: 8, max: 8 });
    assert_eq!(reuse.requests, xhttp::IntegerRange { min: 100, max: 100 });
    assert_eq!(reuse.age_seconds, xhttp::IntegerRange { min: 60, max: 60 });
    assert_eq!(reuse.reuse_times, xhttp::IntegerRange { min: 0, max: 0 });

    assert!(matches!(
        &config.rules[0].kind,
        RuleKind::Flow { predicate, control: RuleControl::Pass }
            if matches!(
                &predicate.kind,
                RuleKind::Process(rule)
                    if rule.field == process::ProcessField::Name && rule.pattern == "foo,bar"
            )
    ));
    assert!(matches!(
        &config.rules[1].kind,
        RuleKind::Flow { predicate, control: RuleControl::PassRule }
            if matches!(
                &predicate.kind,
                RuleKind::Process(rule)
                    if rule.field == process::ProcessField::Path && rule.pattern == "/a,b/app"
            )
    ));
    assert!(matches!(
        &config.rules[2].kind,
        RuleKind::Dscp(value) if value == "0/8-15/46"
    ));
    assert!(matches!(
        &config.rules[3].kind,
        RuleKind::Dscp(value) if value == "*"
    ));
    for bad_dscp in ["DSCP,64,DIRECT", "DSCP,,DIRECT", "DSCP,abc,DIRECT"] {
        let yaml = format!("rules: ['{bad_dscp}', 'MATCH,DIRECT']\n");
        assert!(Config::parse_yaml(yaml.as_bytes()).is_err(), "{bad_dscp}");
    }
    // Vision udp443 still enforces Vision transport constraints (rejects WS/XHTTP).
    let bad_vision = br#"
proxies:
  - name: bad
    type: vless
    server: vless.example.com
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    tls: true
    network: ws
    flow: xtls-rprx-vision-udp443
rules: ['MATCH,bad']
"#;
    assert!(Config::parse_yaml(bad_vision).is_err());
}

#[test]
fn mihomo_default_values_align_for_null_collections_groups_and_transports() {
    // 1. lan-allowed-ips: null denies all (does not fall back to allow-all); common empty YAML keys accept null.
    let nullable_yaml = br#"
mixed-port: 1080
lan-allowed-ips: null
lan-disallowed-ips: null
skip-auth-prefixes: null
external-controller-cors:
  allow-origins: null
hosts: null
rules: null
sub-rules: null
dns:
  enable: true
  fallback: null
  fallback-filter:
    ipcidr: null
    domain: null
  nameserver-policy: null
  proxy-server-nameserver: null
  proxy-server-nameserver-policy: null
  direct-nameserver: null
  fake-ip-filter: null
tun:
  enable: true
  inet6-address: null
  route-address: null
  include-interface: null
  exclude-interface: null
sniffer:
  enable: true
  force-domain: null
  skip-domain: null
  skip-src-address: null
  skip-dst-address: null
  sniff:
    HTTP:
      ports: null
"#;
    let nullable = Config::parse_yaml(nullable_yaml).unwrap();
    let mixed = nullable
        .inbounds
        .iter()
        .find_map(|inbound| match inbound {
            InboundConfig::Mixed(mixed) => Some(mixed),
            _ => None,
        })
        .unwrap();
    assert!(mixed.access_rules.allowed.is_empty());
    assert!(nullable.dns.fake_ip.filter.is_empty());
    assert!(nullable.tun.network.inet6_address.is_empty());
    assert!(nullable.sniffer.matches_http_port(80));
    assert!(nullable.rules.is_empty());

    // 2. ipv6: false clears fake-ip-range6 before validation.
    let v6_only_fake_ip_disabled = br#"
ipv6: false
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: ""
  fake-ip-range6: "fc00::/18"
"#;
    assert!(Config::parse_yaml(v6_only_fake_ip_disabled).is_err());

    // 3. rule-providers[].format: "", proxy-groups[].empty-fallback: "", ip-version: "",
    //    auto-generated GLOBAL excludes provider nodes, and pure use: groups keep interval 0.
    let providers_yaml = br#"
proxies:
  - name: static-node
    type: socks5
    server: 192.0.2.1
    port: 1080
    ip-version: ""
proxy-providers:
  sub:
    type: inline
    payload:
      - name: prov-node
        type: socks5
        server: 192.0.2.2
        port: 1080
    health-check:
      enable: true
      url: http://example.test/hc
      interval: 600
      expected-status: 204
  quiet:
    type: inline
    payload:
      - name: quiet-node
        type: socks5
        server: 192.0.2.3
        port: 1080
    health-check:
      enable: false
rule-providers:
  empty-format:
    type: inline
    behavior: domain
    format: ""
    payload:
      - example.test
proxy-groups:
  - name: filtered
    type: select
    use: [sub]
    filter: "^no-match$"
    empty-fallback: ""
  - name: auto-sub
    type: url-test
    use: [sub]
  - name: auto-quiet
    type: fallback
    use: [quiet]
rules:
  - RULE-SET,empty-format,auto-sub
  - MATCH,filtered
"#;
    let pcfg = Config::parse_yaml(providers_yaml).unwrap();
    assert_eq!(pcfg.proxies[0].ip_version, IpVersion::Dual);
    let filtered = pcfg
        .proxy_groups
        .iter()
        .find(|g| g.name == "filtered")
        .unwrap();
    assert_eq!(filtered.members.len(), 1);
    assert_eq!(filtered.members[0].name, "COMPATIBLE");
    assert!(!filtered.health.enable);
    let auto_sub = pcfg
        .proxy_groups
        .iter()
        .find(|g| g.name == "auto-sub")
        .unwrap();
    assert_eq!(auto_sub.health.interval, 0);
    assert!(auto_sub.health.enable);
    assert_eq!(auto_sub.health.url, "http://example.test/hc");
    assert_eq!(auto_sub.health.expected_status, "204");
    let auto_quiet = pcfg
        .proxy_groups
        .iter()
        .find(|g| g.name == "auto-quiet")
        .unwrap();
    assert_eq!(auto_quiet.health.interval, 0);
    assert!(!auto_quiet.health.enable);
    let global = pcfg
        .proxy_groups
        .iter()
        .find(|g| g.name == "GLOBAL")
        .unwrap();
    assert!(!global.health.enable);
    assert!(global.health.url.is_empty());
    let global_names: Vec<&str> = global.members.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(
        global_names,
        vec!["filtered", "auto-sub", "auto-quiet", "static-node"]
    );

    // 4. WS/HTTP default Host without :port, WS omitted early-data-header-name -> "",
    //    ShadowTLS/JLS/REALITY/fingerprinted TLS default ALPN ["h2", "http/1.1"], HTTP TLS ALPN [].
    let key = URL_SAFE_NO_PAD.encode([7_u8; 32]);
    let transport_yaml = format!(
        r#"
proxies:
  - name: vless-ws
    type: vless
    server: ws.example.test
    port: 8443
    uuid: 00000000-0000-4000-8000-000000000001
    tls: true
    network: ws
    ws-opts:
      path: /ws
      max-early-data: 2048
  - name: vless-ws-ed
    type: vless
    server: ws.example.test
    port: 8443
    uuid: 00000000-0000-4000-8000-000000000001
    tls: true
    network: ws
    ws-opts:
      path: /ws?ed=2048
  - name: vless-fp
    type: vless
    server: fp.example.test
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    tls: true
    client-fingerprint: chrome
  - name: vless-fp-empty-alpn
    type: vless
    server: fp.example.test
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    tls: true
    client-fingerprint: chrome
    alpn: []
  - name: vless-reality
    type: vless
    server: real.example.test
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    tls: true
    client-fingerprint: chrome
    reality-opts:
      public-key: {key}
  - name: vmess-shadowtls
    type: vmess
    server: stls.example.test
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    tls: true
    shadow-tls-opts:
      version: 3
      password: secret
  - name: anytls-jls
    type: anytls
    server: jls.example.test
    port: 443
    password: secret
    jls-opts:
      username: jls-user
      password: jls-password
  - name: anytls-plain
    type: anytls
    server: plain.example.test
    port: 443
    password: secret
  - name: http-tls
    type: http
    server: proxy.example.test
    port: 8443
    tls: true
rules:
  - MATCH,DIRECT
"#
    );
    let tcfg = Config::parse_yaml(transport_yaml.as_bytes()).unwrap();
    let ProxyProtocol::Vless(vless_ws) = &tcfg.proxies[0].protocol else {
        panic!("vless-ws");
    };
    let VlessTransport::Stream(vmess::StreamTransport::WebSocket {
        uri,
        early_data_header_name,
        ..
    }) = &vless_ws.transport
    else {
        panic!("ws");
    };
    assert_eq!(uri, "wss://ws.example.test/ws");
    assert!(early_data_header_name.is_empty());

    let ProxyProtocol::Vless(vless_ws_ed) = &tcfg.proxies[1].protocol else {
        panic!("vless-ws-ed");
    };
    let VlessTransport::Stream(vmess::StreamTransport::WebSocket {
        early_data_header_name,
        ..
    }) = &vless_ws_ed.transport
    else {
        panic!("ws-ed");
    };
    assert_eq!(early_data_header_name, "Sec-WebSocket-Protocol");

    let expected_browser_alpn = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let ProxyProtocol::Vless(vless_fp) = &tcfg.proxies[2].protocol else {
        panic!("vless-fp");
    };
    let SecurityConfig::Tls(tls) = &vless_fp.security else {
        panic!("tls");
    };
    assert_eq!(tls.alpn, expected_browser_alpn);

    let ProxyProtocol::Vless(vless_fp_empty) = &tcfg.proxies[3].protocol else {
        panic!("vless-fp-empty");
    };
    let SecurityConfig::Tls(tls) = &vless_fp_empty.security else {
        panic!("tls");
    };
    assert!(tls.alpn.is_empty());

    let ProxyProtocol::Vless(vless_reality) = &tcfg.proxies[4].protocol else {
        panic!("vless-reality");
    };
    let SecurityConfig::Reality(reality) = &vless_reality.security else {
        panic!("reality");
    };
    assert_eq!(reality.alpn, expected_browser_alpn);

    let ProxyProtocol::Vmess(vmess_stls) = &tcfg.proxies[5].protocol else {
        panic!("vmess-stls");
    };
    let SecurityConfig::ShadowTls(stls) = &vmess_stls.security else {
        panic!("shadowtls");
    };
    assert_eq!(stls.alpn, expected_browser_alpn);

    let ProxyProtocol::AnyTls(anytls_jls) = &tcfg.proxies[6].protocol else {
        panic!("anytls-jls");
    };
    let SecurityConfig::Jls(jls) = &anytls_jls.security else {
        panic!("jls");
    };
    assert_eq!(jls.tls.alpn, expected_browser_alpn);

    let ProxyProtocol::AnyTls(anytls_plain) = &tcfg.proxies[7].protocol else {
        panic!("anytls-plain");
    };
    let SecurityConfig::Tls(tls) = &anytls_plain.security else {
        panic!("tls");
    };
    assert!(tls.alpn.is_empty());

    let ProxyProtocol::Http(http_tls) = &tcfg.proxies[8].protocol else {
        panic!("http-tls");
    };
    assert!(http_tls.tls.as_ref().unwrap().alpn.is_empty());
}
