use vole::config::{Config, ProxyId, RouteTargetId, RuleAction};

fn assert_node_admission(yaml: &[u8], enabled: bool, name: &str) {
    let config = Config::parse_yaml(yaml).unwrap();
    if enabled {
        assert_eq!(config.proxies.len(), 1, "{name}");
        assert_eq!(config.proxies[0].tag, name);
        assert_eq!(
            config.rules[0].action,
            RuleAction::Route(RouteTargetId::Proxy(ProxyId::new(0).unwrap()))
        );
    } else {
        assert!(config.proxies.is_empty(), "{name}");
        assert_eq!(config.rules[0].action, RuleAction::Reject, "{name}");
    }
}

#[test]
fn wireguard_yaml_follows_its_own_feature() {
    let yaml = b"mixed-port: 1080\nproxies: [{name: wg, type: wireguard, server: 192.0.2.1, port: 51820, ip: 10.84.0.2, private-key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=, public-key: AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=}]\nrules: ['MATCH,wg']\n";
    assert_node_admission(yaml, cfg!(feature = "outbound-wireguard"), "wg");
}

#[test]
fn selected_fingerprints_follow_protocol_feature_admission() {
    for (protocol, authentication, enabled) in [
        (
            "anytls",
            "password: fixture",
            cfg!(feature = "outbound-anytls"),
        ),
        (
            "trojan",
            "password: fixture",
            cfg!(feature = "outbound-trojan"),
        ),
        (
            "vmess",
            "uuid: 00000000-0000-4000-8000-000000000001, tls: true",
            cfg!(feature = "outbound-vmess"),
        ),
        (
            "vless",
            "uuid: 00000000-0000-4000-8000-000000000001, tls: true",
            cfg!(feature = "outbound-vless"),
        ),
    ] {
        let yaml_for_profile = |name: &str| {
            format!(
                "mixed-port: 1080\nproxies: [{{name: node, type: {protocol}, server: localhost, port: 443, {authentication}, client-fingerprint: {name:?}}}]\nrules: ['MATCH,node']\n"
            )
        };
        for name in [
            "none", "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random",
        ] {
            assert_node_admission(yaml_for_profile(name).as_bytes(), enabled, "node");
        }
        if enabled {
            let invalid = yaml_for_profile("unsupported-profile");
            assert!(
                Config::parse_yaml(invalid.as_bytes()).is_err(),
                "{protocol}"
            );
        }
    }
}

#[test]
fn vless_yaml_follows_its_own_feature() {
    let yaml=b"mixed-port: 1080\nproxies: [{name: node, type: vless, server: localhost, port: 443, uuid: 07070707-0707-0707-0707-070707070707}]\nrules: ['MATCH,node']\n";
    assert_node_admission(yaml, cfg!(feature = "outbound-vless"), "node");
}

#[test]
fn vmess_yaml_follows_its_own_feature() {
    let yaml=b"mixed-port: 1080\nproxies: [{name: node, type: vmess, server: localhost, port: 443, uuid: 07070707-0707-0707-0707-070707070707}]\nrules: ['MATCH,node']\n";
    assert_node_admission(yaml, cfg!(feature = "outbound-vmess"), "node");
}

#[test]
fn trojan_yaml_follows_its_own_feature() {
    let yaml = b"mixed-port: 1080\nproxies: [{name: node, type: trojan, server: localhost, port: 443, password: fixture}]\nrules: ['MATCH,node']\n";
    assert_node_admission(yaml, cfg!(feature = "outbound-trojan"), "node");
}

#[test]
fn removed_fields_and_unknown_protocols_are_ignored() {
    let config = Config::parse_yaml(b"listeners: [{name: retired, port: 8080}]\n").unwrap();
    assert!(config.inbounds.is_empty());
    assert_node_admission(
        b"proxies:\n  - name: s\n    type: socks4\n    server: example.com\n    port: 1080\nrules: ['MATCH,s']\n",
        false,
        "s",
    );
}

#[test]
fn over_limit_documents_remain_rejected() {
    let mut yaml = b"{}\n#".to_vec();
    yaml.resize(vole::config::MAX_CONFIG_BYTES, b'x');
    Config::parse_yaml(&yaml).unwrap();
    yaml.push(b'x');
    assert!(matches!(
        Config::parse_yaml(&yaml),
        Err(vole::VoleError::InvalidConfig(_))
    ));
}
