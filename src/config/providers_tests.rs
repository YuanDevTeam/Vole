use super::*;

#[test]
fn age_provider_identities_are_validated_before_content_read() {
    let key = include_str!("../../tests/fixtures/provider-age/x25519.key").trim_end();
    let yaml = format!("proxy-providers:\n  nodes: {{type: inline, age-secret-key: '{key}'}}\n");
    let template =
        ProviderTemplate::extract(crate::config::yaml::from_str(&yaml).unwrap()).unwrap();
    let spec = &template.proxies[0].1;
    assert!(spec.age_identities.is_some());
    for bytes in [
        include_bytes!("../../tests/fixtures/provider-age/x25519.age").as_slice(),
        include_bytes!("../../tests/fixtures/provider-age/provider.yaml").as_slice(),
    ] {
        let ProviderContent::Proxies(nodes) = template.parse_content(spec, bytes).unwrap() else {
            panic!("proxy provider content");
        };
        assert_eq!(nodes[0]["name"].as_str(), Some("age-node"));
    }
    for value in ["null", "''"] {
        let yaml =
            format!("proxy-providers:\n  nodes: {{type: inline, age-secret-key: {value}}}\n");
        ProviderTemplate::extract(crate::config::yaml::from_str(&yaml).unwrap()).unwrap();
    }
    for yaml in [
        "proxy-providers:\n  nodes: {type: inline, age-secret-key: invalid-private-fixture}\n",
        "rule-providers:\n  nodes: {type: inline, behavior: domain, age-secret-key: null}\n",
    ] {
        let error =
            ProviderTemplate::extract(crate::config::yaml::from_str(yaml).unwrap()).unwrap_err();
        assert!(!error.to_string().contains("invalid-private-fixture"));
    }
}
#[test]
fn override_expr_materializes_after_filters_and_structured_names() {
    let yaml = br#"
mixed-port: 1080
proxy-providers:
  nodes:
    type: inline
    filter: '^keep'
    override:
      udp: true
      proxy-name: [{pattern: '^keep-', target: ''}]
      additional-prefix: 'PRE-'
      additional-suffix: '-END'
      override-expr:
        - '.name = ([.name, (.udp | tostring)] | join("/"))'
        - '.name |= (split("-") | map(downcase) | join("_"))'
        - '.port += ([1, [2, 3]] | flatten | length)'
    payload:
      - {name: keep-east, type: socks5, server: 192.0.2.1, port: 1080}
      - {name: omit-west, type: socks5, server: 192.0.2.1, port: 1080}
proxy-groups: [{name: choice, type: select, use: [nodes]}]
"#;
    let config = Config::parse_yaml(yaml).unwrap();
    assert_eq!(config.proxies.len(), 1);
    assert_eq!(config.proxies[0].tag, "pre_east_end/true");
    assert_eq!(config.proxy_groups[0].members[0].name, "pre_east_end/true");
    let template = config.providers.as_ref().unwrap();
    let expressions = &template.proxies[0].1.compiled_override_exprs;
    assert_eq!(expressions.len(), 3);
    let cloned = template.proxies[0].1.clone();
    assert!(Arc::ptr_eq(expressions, &cloned.compiled_override_exprs));
    let cancelled = tokio_util::sync::CancellationToken::new();
    cancelled.cancel();
    assert!(
        template
            .materialize_with_cancel(&ProviderContents::new(), Some(&cancelled))
            .is_err()
    );

    for expression in [".port = .password", ".dialer-proxy = .name"] {
        let source = format!(
            "proxy-providers:\n  nodes:\n    type: inline\n    override:\n      override-expr: ['{expression}']\n    payload: [{{name: original, type: socks5, server: 192.0.2.1, port: 1080, username: account, password: private-node-value}}]\n"
        );
        let error = Config::parse_yaml(source.as_bytes())
            .unwrap_err()
            .to_string();
        assert!(!error.contains("private-node-value"));
        assert!(!error.contains(expression));
    }
    assert!(Config::parse_yaml(b"proxy-providers: {nodes: {type: inline, payload: [], override: {override-expr: ['.port = (']}}}").is_err());
}

#[test]
fn rule_providers_ignore_proxy_only_settings() {
    let config = Config::parse_yaml(
        br#"
rule-providers:
  domains:
    type: inline
    behavior: domain
    payload: [example.org]
    proxy: DIRECT
    size-limit: 1234
    dialer-proxy: [unused]
    exclude-filter: [unused]
    exclude-type: [unused]
    filter: '['
    health-check: [unused]
    override: {override-expr: ['.port = (']}
rules: ['RULE-SET,domains,REJECT']
"#,
    )
    .unwrap();
    let template = config.providers.as_ref().unwrap();
    let (_, spec) = &template.rules[0];
    assert_eq!(spec.behavior, Some(RuleBehavior::Domain));
    assert_eq!(spec.proxy, "DIRECT");
    assert_eq!(spec.size_limit, 1234);
    assert_eq!(spec.health_check, HealthCheckConfig::default());
    assert!(spec.compiled_override_exprs.is_empty());
}

#[test]
fn materialization_prunes_unsupported_nodes_from_groups_and_providers() {
    let config = Config::parse_yaml(
            br#"
proxies:
  - {name: usable, type: direct}
  - {name: unavailable, type: future-protocol}
dns: {nameserver: ['1.1.1.1#unavailable', '1.1.1.1#from-discarded']}
rules: ['DOMAIN,unavailable.example,unavailable', 'DOMAIN,provider.example,from-discarded', 'MATCH,mixed']
proxy-providers:
  nodes:
    type: inline
    ignored-provider-field: [anything]
    override:
      ignored-override: {arbitrary: true}
      additional-prefix: 'from-'
      proxy-name: [{pattern: '^incompatible$', target: discarded}]
    payload:
      - {name: provider-node, type: direct}
      - {name: incompatible, type: future-protocol, port: [ignored]}
      - {type: future-protocol}
  rewritten:
    type: inline
    override: {override-expr: ['.name = "transformed" | .type = "future-protocol"']}
    payload: [{name: overridden, type: direct}]
  recovered:
    type: inline
    override: {override-expr: ['.type = "direct"']}
    payload: [{name: restored, type: future-protocol}, {type: future-protocol}]
proxy-groups:
  - {name: mixed, type: select, proxies: [unavailable, usable, missing, PASS, nested], use: [nodes], default-selected: unavailable}
  - {name: nested, type: select, proxies: [unavailable]}
  - {name: explicit, type: select, proxies: [unavailable], empty-fallback: DIRECT}
  - {name: dynamic, type: select, use: [rewritten], filter: '^transformed$'}
  - {name: filtered, type: select, proxies: [from-discarded], exclude-filter: from-}
  - {name: dynamic-filtered, type: select, use: [rewritten], exclude-type: Future-Protocol}
  - {name: dynamic-original, type: select, use: [rewritten], filter: '^overridden$'}
"#,
        )
        .unwrap();
    assert_eq!(
        config
            .proxies
            .iter()
            .map(|node| node.tag.as_str())
            .collect::<Vec<_>>(),
        ["usable", "from-provider-node", "restored"]
    );
    let members = |index: usize| {
        config.proxy_groups[index]
            .members
            .iter()
            .map(|member| member.name.as_str())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        members(0),
        ["usable", "PASS", "nested", "from-provider-node"]
    );
    assert_eq!(config.proxy_groups[0].initial_member, 0);
    assert_eq!(config.rules[0].action, super::super::RuleAction::Reject);
    assert_eq!(config.rules[1].action, super::super::RuleAction::Reject);
    assert_eq!(
        config.dns.nameservers[0].route,
        super::super::DnsRoute::Reject
    );
    assert_eq!(
        config.dns.nameservers[1].route,
        super::super::DnsRoute::Reject
    );
    assert_eq!(members(1), ["REJECT"]);
    assert_eq!(members(2), ["DIRECT"]);
    assert_eq!(members(3), ["REJECT"]);
    assert_eq!(members(4), ["REJECT"]);
    assert_eq!(members(5), ["COMPATIBLE"]);
    assert_eq!(members(6), ["COMPATIBLE"]);
    assert_eq!(config.provider_members["nodes"], ["from-provider-node"]);
    assert!(config.provider_members["rewritten"].is_empty());
    assert_eq!(config.provider_members["recovered"], ["restored"]);

    let updated = config
        .providers
        .as_ref()
        .unwrap()
        .materialize(&ProviderContents::from([(
            ProviderTemplate::key(false, "nodes"),
            ProviderContent::Proxies(vec![
                crate::config::yaml::from_str("{name: incompatible, type: future-protocol}")
                    .unwrap(),
            ]),
        )]))
        .unwrap();
    assert!(updated.provider_members["nodes"].is_empty());
    assert_eq!(updated.proxy_groups[0].members.len(), 3);
}

#[test]
fn omitted_provider_names_respect_expansion_budget() {
    let prefix = "x".repeat(256 * 1024);
    let nodes = (0..129)
        .map(|index| format!("      - {{name: node-{index}, type: future-protocol}}\n"))
        .collect::<String>();
    let yaml = format!(
        "proxy-providers:\n  nodes:\n    type: inline\n    override:\n      additional-prefix: '{prefix}'\n    payload:\n{nodes}"
    );
    let error = Config::parse_yaml(yaml.as_bytes()).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("omitted provider names exceed the configuration memory limit")
    );
}

#[test]
fn dynamic_groups_distinguish_unsupported_updates_from_empty_sources() {
    let config = Config::parse_yaml(
        br#"
proxy-providers:
  live:
    type: file
    path: nodes.yaml
    filter: '^live-'
    exclude-filter: '^live-provider-excluded$'
    exclude-type: ignored-protocol
    override: {additional-prefix: from-}
  empty: {type: inline, payload: []}
proxy-groups:
  - {name: selected, type: select, use: [live], filter: '^from-live-node$'}
  - {name: explicit, type: select, use: [live], empty-fallback: DIRECT}
  - {name: unrelated, type: select, use: [empty]}
  - {name: all, type: select, include-all-providers: true}
  - {name: original, type: select, use: [live], filter: '^live-node$'}
  - {name: excluded-name, type: select, use: [live], exclude-filter: '^from-live-node$'}
  - {name: excluded-type, type: select, include-all-providers: true, exclude-type: Future-Protocol}
"#,
    )
    .unwrap();
    let group_members = |config: &Config| {
        config
            .proxy_groups
            .iter()
            .filter(|group| group.name != "GLOBAL")
            .map(|group| group.members[0].name.clone())
            .collect::<Vec<_>>()
    };
    let empty_groups = [
        "COMPATIBLE",
        "DIRECT",
        "COMPATIBLE",
        "COMPATIBLE",
        "COMPATIBLE",
        "COMPATIBLE",
        "COMPATIBLE",
    ];
    assert_eq!(group_members(&config), empty_groups);
    let template = config.providers.as_ref().unwrap();
    let update = |source: &str| {
        template
            .materialize(&ProviderContents::from([(
                ProviderTemplate::key(false, "live"),
                ProviderContent::Proxies(crate::config::yaml::from_str(source).unwrap()),
            )]))
            .unwrap()
    };
    assert_eq!(
        group_members(&update("[{name: live-node, type: direct}]")),
        [
            "from-live-node",
            "from-live-node",
            "COMPATIBLE",
            "from-live-node",
            "COMPATIBLE",
            "COMPATIBLE",
            "from-live-node",
        ]
    );
    assert_eq!(
        group_members(&update("[{name: live-node, type: future-protocol}]")),
        [
            "REJECT",
            "DIRECT",
            "COMPATIBLE",
            "REJECT",
            "COMPATIBLE",
            "COMPATIBLE",
            "COMPATIBLE",
        ]
    );
    for source in [
        "[]",
        "[{name: other, type: future-protocol}]",
        "[{name: live-provider-excluded, type: future-protocol}]",
        "[{name: live-node, type: ignored-protocol}]",
    ] {
        assert_eq!(group_members(&update(source)), empty_groups, "{source}");
    }
}

#[cfg(feature = "outbound-socks5")]
#[test]
fn unsupported_dialers_remove_dependents_instead_of_disabling_upstream() {
    let yaml = br#"
proxies:
  - {name: unavailable, type: future-protocol}
  - {name: middle, type: socks5, server: 192.0.2.1, port: 1080, dialer-proxy: unavailable}
  - {name: safe, type: socks5, server: 192.0.2.2, port: 1080, dialer-proxy: DIRECT}
proxy-providers:
  nodes:
    type: inline
    payload:
      - {name: leaf, type: socks5, server: 192.0.2.3, port: 1080, dialer-proxy: middle}
proxy-groups:
  - {name: only-leaf, type: select, proxies: [leaf], empty-fallback: unavailable}
  - {name: provider-leaf, type: select, use: [nodes]}
  - {name: static-middle, type: select, include-all-proxies: true, filter: '^middle$'}
  - {name: provider-excluded, type: select, use: [nodes], exclude-type: Socks5}
  - {name: static-excluded, type: select, include-all-proxies: true, filter: '^middle$', exclude-filter: '^middle$'}
  - {name: static-unmatched, type: select, include-all-proxies: true, filter: '^other$'}
  - {name: static-type-excluded, type: select, include-all-proxies: true, exclude-type: 'Socks5|Future-Protocol'}
"#;
    let config = Config::parse_yaml(yaml).unwrap();
    assert_eq!(config.proxies.len(), 1);
    assert_eq!(config.proxies[0].tag, "safe");
    assert!(config.provider_members["nodes"].is_empty());
    assert_eq!(config.proxy_groups[0].members[0].name, "REJECT");
    assert_eq!(config.proxy_groups[1].members[0].name, "REJECT");
    assert_eq!(config.proxy_groups[2].members[0].name, "REJECT");
    for group in &config.proxy_groups[3..7] {
        assert_eq!(group.members[0].name, "COMPATIBLE", "{}", group.name);
    }

    let unrelated = String::from_utf8(yaml.to_vec())
        .unwrap()
        .replace("dialer-proxy: DIRECT", "dialer-proxy: never-declared");
    assert!(Config::parse_yaml(unrelated.as_bytes()).is_err());
}

#[cfg(feature = "outbound-vless")]
#[test]
fn vless_provider_nodes_are_validated_after_filters_and_overrides_and_uris_are_rejected() {
    use base64::Engine as _;

    const PROVIDER: &str = "proxy-providers:\n  nodes:\n    type: file\n    path: fixture.yaml\n";
    let template = |yaml: &str| {
        Arc::new(ProviderTemplate::extract(crate::config::yaml::from_str(yaml).unwrap()).unwrap())
    };
    let materialize = |template: &Arc<ProviderTemplate>, yaml: &str| {
        let content = template
            .parse_content(&template.proxies[0].1, yaml.as_bytes())
            .expect("YAML provider parsing precedes node validation");
        template.materialize(&ProviderContents::from([(
            ProviderTemplate::key(false, "nodes"),
            content,
        )]))
    };
    let unmodified = template(PROVIDER);
    let raw_uri = "vless://00000000-0000-4000-8000-000000000001@proxy.invalid:443?type=tcp#edge";
    let b64_uri = base64::engine::general_purpose::STANDARD.encode(raw_uri);
    assert!(
        unmodified
            .parse_content(&unmodified.proxies[0].1, raw_uri.as_bytes())
            .is_err()
    );
    assert!(
        unmodified
            .parse_content(&unmodified.proxies[0].1, b64_uri.as_bytes())
            .is_err()
    );

    for invalid_node in [
        "proxies:\n  - {name: edge, type: vless, server: proxy.invalid, port: 443, uuid: 00000000-0000-4000-8000-000000000001, network: h2}\n",
        "proxies:\n  - {name: edge, type: vless, server: proxy.invalid, port: 443, uuid: 00000000-0000-4000-8000-000000000001, network: h2, tls: true}\n",
        "proxies:\n  - {name: edge, type: vless, server: proxy.invalid, port: 443, uuid: 00000000-0000-4000-8000-000000000001, network: ws, ws-opts: {max-early-data: 256, early-data-header-name: X-Early}}\n",
    ] {
        assert!(
            materialize(&unmodified, invalid_node).is_err(),
            "{invalid_node}"
        );
    }
    assert!(
        materialize(
            &unmodified,
            "proxies:\n  - {name: edge, type: vless, server: proxy.invalid, port: 443, uuid: 00000000-0000-4000-8000-000000000001, network: http}\n",
        )
        .is_ok()
    );

    let overrides = r#"    filter: '^keep$'
    override:
      override-expr: ['."ws-opts"."early-data-header-name" = "Sec-WebSocket-Protocol"']
"#;
    let source = concat!(
        "proxies:\n",
        "  - {name: omit, type: vless, server: proxy.invalid, port: 443, uuid: 00000000-0000-4000-8000-000000000001, network: h2}\n",
        "  - {name: keep, type: vless, server: proxy.invalid, port: 443, uuid: 00000000-0000-4000-8000-000000000001, network: ws, ws-opts: {max-early-data: 256, early-data-header-name: X-Early}}\n",
    );
    let candidate = materialize(&template(&format!("{PROVIDER}{overrides}")), source).unwrap();
    assert_eq!(candidate.proxies.len(), 1);
    assert_eq!(candidate.proxies[0].tag, "keep");
}

#[test]
fn static_members_filtered_to_empty_use_the_declared_fallback() {
    for (fallback, expected) in [
        ("", "COMPATIBLE"),
        (", empty-fallback: DIRECT", "DIRECT"),
        (", empty-fallback: edge", "edge"),
    ] {
        let yaml = format!(
            "mixed-port: 1080\nproxies: [{{name: edge, type: socks5, server: 192.0.2.1, port: 1080}}]\nproxy-groups: [{{name: filtered, type: select, proxies: [edge], exclude-filter: '^edge'{fallback}}}]\nrules: ['MATCH,filtered']\n"
        );
        let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
        assert_eq!(config.proxy_groups[0].members.len(), 1);
        assert_eq!(config.proxy_groups[0].members[0].name, expected);
        assert!(
            Config::parse_yaml(yaml.replace("proxies: [edge]", "proxies: []").as_bytes()).is_err()
        );
    }
}

#[test]
fn provider_names_keep_order_across_refreshes_and_reject_collisions() {
    let config = Config::parse_yaml(
        br#"
proxy-providers:
  live:
    type: file
    path: live.yaml
    filter: '^live-'
    override:
      proxy-name:
        - {pattern: '^live-', target: 'live-stage-'}
        - {pattern: '^live-', target: ''}
        - {pattern: '-[0-9]+$', target: ''}
      additional-prefix: 'from-'
proxy-groups: [{name: choice, type: select, use: [live]}]
"#,
    )
    .unwrap();
    let template = config.providers.unwrap();
    let refresh = |source: &str| {
        template.materialize(&ProviderContents::from([(
            ProviderTemplate::key(false, "live"),
            ProviderContent::Proxies(crate::config::yaml::from_str(source).unwrap()),
        )]))
    };
    let first = refresh("[{name: live-a-1, type: direct}]").unwrap();
    assert!(refresh("[{name: live-a-1, type: direct}, {name: live-a-2, type: direct}]").is_err());
    let next = refresh("[{name: live-b-1, type: direct}, {name: skip, type: direct}]").unwrap();
    assert_eq!(first.provider_members["live"], ["from-stage-a"]);
    assert_eq!(next.provider_members["live"], ["from-stage-b"]);
}

#[test]
fn provider_pattern_retention_does_not_limit_execution_or_validation() {
    let mut replacements = (0..MAX_RETAINED_NAME_PATTERNS)
        .map(|i| format!("{{pattern: '^unused-{i}$', target: ignored}}"))
        .collect::<Vec<_>>();
    let parse = |rules: &[String], payload: &str| {
        let yaml = format!(
            "proxy-providers:\n  nodes:\n    type: inline\n    override:\n      proxy-name: [{}]\n    payload: [{payload}]\n",
            rules.join(", ")
        );
        Config::parse_yaml(yaml.as_bytes())
    };
    replacements.push("{pattern: '^original$', target: renamed}".into());
    let config = parse(&replacements, "{name: original, type: direct}").unwrap();
    assert_eq!(config.provider_members["nodes"], ["renamed"]);
    replacements.push("{pattern: 'private-pattern(', target: ignored}".into());
    let error = parse(&replacements, "").unwrap_err();
    assert!(!error.to_string().contains("private-pattern"));
}

#[test]
fn provider_and_group_name_expressions_materialize_real_templates() {
    let config = Config::parse_yaml(
        r#"
mixed-port: 1080
proxy-providers:
  nodes:
    type: inline
    filter: '^(?!.*(流量|到期)).*(HK|SG)'
    exclude-filter: '(?<=HK-)99$'
    override:
      proxy-name:
        - {pattern: '(?<=HK-)(\d+)', target: '${1}x'}
    payload:
      - {name: HK-01, type: socks5, server: 192.0.2.1, port: 1080}
      - {name: HK-99, type: socks5, server: 192.0.2.1, port: 1080}
      - {name: SG-SG, type: socks5, server: 192.0.2.1, port: 1080}
      - {name: SG-SG到期, type: socks5, server: 192.0.2.1, port: 1080}
proxy-groups:
  - {name: choose, type: select, use: [nodes], filter: '^(SG)-\1$`HK', exclude-filter: '(?<=HK-)02'}
"#
        .as_bytes(),
    )
    .unwrap();
    assert_eq!(
        config
            .proxies
            .iter()
            .map(|p| p.tag.as_str())
            .collect::<Vec<_>>(),
        ["HK-01x", "SG-SG"]
    );
    assert_eq!(
        config.proxy_groups[0]
            .members
            .iter()
            .map(|m| m.name.as_str())
            .collect::<Vec<_>>(),
        ["SG-SG", "HK-01x"]
    );
    let template = config.providers.unwrap();
    let cancelled = tokio_util::sync::CancellationToken::new();
    cancelled.cancel();
    assert!(
        template
            .materialize_with_cancel(&ProviderContents::new(), Some(&cancelled))
            .is_err()
    );
}

#[test]
fn provider_socket_overrides_replace_tcp_fast_open_and_mptcp_flags() {
    for (tfo, mptcp) in [(false, true), (true, false)] {
        let yaml = format!(
            r#"proxy-providers:
  nodes:
    type: inline
    override: {{tfo: {tfo}, mptcp: {mptcp}}}
    payload:
      - {{name: explicit, type: direct, tfo: true, mptcp: true}}
      - {{name: default, type: direct}}
"#,
        );
        let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
        assert_eq!(config.proxies.len(), 2);
        for node in &config.proxies {
            assert_eq!(node.tfo, tfo, "{}", node.tag);
            assert_eq!(node.mptcp, mptcp, "{}", node.tag);
        }
    }
    for (field, value) in [("tfo", "'true'"), ("mptcp", "null"), ("mptcp", "1")] {
        let yaml = format!(
            "proxy-providers: {{nodes: {{type: inline, override: {{{field}: {value}}}, payload: []}}}}"
        );
        assert!(
            Config::parse_yaml(yaml.as_bytes()).is_err(),
            "{field}: {value}"
        );
    }
}

#[test]
fn provider_dialer_and_certificate_overrides_materialize_in_reference_order() {
    for (kind, source) in [
        ("inline", ""),
        ("file", "path: nodes.yaml"),
        ("http", "url: https://subscription.invalid/nodes.yaml"),
    ] {
        for (provider, override_dialer, expected) in [
            ("", "", "node-path"),
            ("provider-path", "", "provider-path"),
            ("provider-path", "override-path", "override-path"),
        ] {
            let yaml = format!(
                r#"
mixed-port: 1080
proxy-providers:
  remote:
    type: {kind}
    {source}
    proxy: node-path
    dialer-proxy: '{provider}'
    override:
      name-cert-verify: verified.invalid
      skip-cert-verify: true
      {override_entry}
    payload:
      - {{name: edge, type: socks5, tls: true, server: cover.invalid, port: 443, dialer-proxy: node-path}}
      - {{name: plain-socks, type: socks5, server: 192.0.2.1, port: 1080}}
      - {{name: plain-http, type: http, server: 192.0.2.2, port: 8080}}
      - {{name: plain-vmess, type: vmess, server: 192.0.2.3, port: 1080, uuid: 00000000-0000-4000-8000-000000000001}}
      - {{name: plain-vless, type: vless, server: 192.0.2.4, port: 1080, uuid: 00000000-0000-4000-8000-000000000001}}
proxy-groups:
  - {{name: node-path, type: select, proxies: [DIRECT]}}
  - {{name: provider-path, type: select, proxies: [DIRECT]}}
  - {{name: override-path, type: select, proxies: [DIRECT]}}
"#,
                override_entry = if override_dialer.is_empty() {
                    String::new()
                } else {
                    format!("dialer-proxy: {override_dialer}")
                },
            );
            let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
            let group = config
                .proxy_groups
                .iter()
                .position(|group| group.name == expected)
                .unwrap();
            assert_eq!(
                config.proxies[0].dialer_proxy,
                Some(RouteTargetId::Group(ProxyGroupId::from_index(group)))
            );
            let ProxyProtocol::Socks5(node) = &config.proxies[0].protocol else {
                panic!("SOCKS provider node")
            };
            let certificate = &node.tls.as_ref().unwrap().certificate;
            assert_eq!(
                certificate.verification_name.as_deref(),
                Some("verified.invalid")
            );
            assert!(certificate.skip_cert_verify);
            assert_eq!(node.address, "cover.invalid");
            assert_eq!(
                config.providers.as_ref().unwrap().proxies[0].1.proxy,
                "node-path"
            );
        }
    }
}

#[test]
fn quic_provider_certificate_name_override_uses_existing_certificate_policy() {
    for (kind, credentials) in [
        ("hysteria2", "password: fixture"),
        (
            "tuic",
            "uuid: 00000000-0000-4000-8000-000000000001, password: fixture",
        ),
    ] {
        let config = Config::parse_yaml(format!(
                "mixed-port: 1080\nproxy-providers:\n  nodes:\n    type: inline\n    override: {{name-cert-verify: verified.invalid}}\n    payload:\n      - {{name: edge, type: {kind}, server: cover.invalid, port: 443, {credentials}}}\n"
            ).as_bytes()).unwrap();
        let tls = match &config.proxies[0].protocol {
            ProxyProtocol::Hysteria2(node) => &node.tls,
            ProxyProtocol::Tuic(node) => &node.tls,
            _ => unreachable!(),
        };
        assert_eq!(
            tls.certificate.verification_name.as_deref(),
            Some("verified.invalid")
        );
        assert_eq!(tls.server_name, "cover.invalid");
    }
}

#[test]
fn subrule_provider_candidate_rebinds_without_replacing_old_snapshot() {
    use crate::{
        routing::{EmptyGeoMatcher, RoutingContext, RuleEvaluation, RuleMatch, RuleSet},
        session::Destination,
    };
    let mut config = Config::parse_yaml(
        br#"
mixed-port: 1080
rule-providers:
  domains: {type: inline, behavior: classical, payload: ['DOMAIN,old.example','GEOSITE,cn']}
rules: ['SUB-RULE,(NETWORK,TCP),child', 'MATCH,DIRECT']
sub-rules:
  child: ['RULE-SET,domains,REJECT']
  unused: ['GEOSITE,us,DIRECT']
"#,
    )
    .unwrap();
    let template = config.providers.clone().unwrap();
    let requirements = crate::geodata::GeoRequirements::for_config(&config).unwrap();
    assert_eq!(requirements.total_codes(), 2);
    let RuleKind::RuleSet {
        content: Some(set), ..
    } = &config
        .sub_rules
        .iter()
        .find(|program| program.name == "child")
        .unwrap()
        .rules[0]
        .kind
    else {
        panic!("unbound child provider");
    };
    let old_set = Arc::downgrade(set);
    let old = RuleSet::compile_config(&mut config).unwrap();
    drop(config);
    let mut contents = ProviderContents::new();
    contents.insert(
        ProviderTemplate::key(true, "domains"),
        template
            .parse_content(
                &template.rules[0].1,
                b"payload: ['DOMAIN,new.example','GEOSITE,cn']\n",
            )
            .unwrap(),
    );
    let mut candidate = template.materialize(&contents).unwrap();
    let new = RuleSet::compile_config(&mut candidate).unwrap();
    let action = |rules: &RuleSet, host| {
        let context =
            RoutingContext::new(Network::Tcp, &Destination::domain(host, 443).unwrap()).unwrap();
        rules.evaluate_with_geo(&context, &EmptyGeoMatcher)
    };
    let rejected = RuleEvaluation::Matched(RuleMatch {
        action: RuleAction::Reject,
        rule_index: 0,
    });
    assert_eq!(action(&old, "old.example"), rejected);
    assert_eq!(action(&new, "new.example"), rejected);
    assert_eq!(
        action(&new, "old.example"),
        RuleEvaluation::Matched(RuleMatch {
            action: RuleAction::Direct,
            rule_index: 1
        })
    );
    assert!(old_set.upgrade().is_some());
    drop(old);
    assert!(old_set.upgrade().is_none());
}

#[test]
fn inline_provider_groups_and_rule_policies_share_materialized_content() {
    let config = Config::parse_yaml(
        br#"
mixed-port: 1080
proxy-providers:
  nodes:
    type: inline
    filter: '^keep'
    override: {udp: true, skip-cert-verify: true, additional-prefix: 'P-'}
    payload:
      - {name: keep-one, type: socks5, server: 192.0.2.1, port: 1080}
      - {name: discard, type: socks5, server: 192.0.2.2, port: 1080}
proxy-groups:
  - {name: choose, type: select, use: [nodes], hidden: true, icon: icon, disable-udp: true}
  - {name: empty, type: select, use: [nodes], filter: absent}
rule-providers:
  domains: {type: inline, behavior: domain, payload: ['+.example.com']}
  custom: {type: inline, behavior: classical, payload: ['DOMAIN,internal.example']}
dns:
  enable: true
  nameserver: [1.1.1.1]
  nameserver-policy: {'rule-set:domains,custom': [8.8.8.8]}
rules: ['RULE-SET,domains,choose', 'RULE-SET,custom,DIRECT,no-resolve']
"#,
    )
    .unwrap();
    assert_eq!(config.proxies.len(), 1);
    assert_eq!(config.proxies[0].tag, "P-keep-one");
    assert!(config.proxies[0].udp);
    assert!(config.proxy_groups[0].disable_udp);
    assert!(config.proxy_groups[0].hidden);
    assert_eq!(config.proxy_groups[1].members[0].name, "COMPATIBLE");
    let RuleKind::RuleSet {
        content: Some(set), ..
    } = &config.rules[0].kind
    else {
        panic!("unbound set")
    };
    assert!(
        set.matches_domain(
            "sub.example.com",
            &crate::routing::EmptyGeoMatcher,
            &Default::default()
        )
        .unwrap()
    );
    let DnsPolicySelector::RuleSets { sets, .. } = &config.dns.nameserver_policies[0].selector
    else {
        panic!("unbound policy")
    };
    assert!(Arc::ptr_eq(set, &sets[0]));
}

#[test]
fn exclude_type_matches_raw_and_display_types_in_providers_and_groups() {
    let config = Config::parse_yaml(
            br#"
proxies:
  - {name: ss-node, type: ss, server: 192.0.2.1, port: 8388, cipher: 2022-blake3-aes-128-gcm, password: BwcHBwcHBwcHBwcHBwcHBw==}
  - {name: socks-node, type: socks5, server: 192.0.2.2, port: 1080}
proxy-providers:
  raw-filter:
    type: inline
    exclude-type: ss
    payload:
      - {name: p-ss, type: ss, server: 192.0.2.3, port: 8388, cipher: 2022-blake3-aes-128-gcm, password: BwcHBwcHBwcHBwcHBwcHBw==}
      - {name: p-socks, type: socks5, server: 192.0.2.4, port: 1080}
  display-filter:
    type: inline
    exclude-type: Shadowsocks
    payload:
      - {name: d-ss, type: ss, server: 192.0.2.5, port: 8388, cipher: 2022-blake3-aes-128-gcm, password: BwcHBwcHBwcHBwcHBwcHBw==}
      - {name: d-socks, type: socks5, server: 192.0.2.6, port: 1080}
proxy-groups:
  - {name: auto-group, type: url-test, proxies: [socks-node]}
  - {name: backup-group, type: fallback, proxies: [socks-node]}
  - {name: bal-group, type: load-balance, proxies: [socks-node]}
  - {name: manual-group, type: select, proxies: [socks-node]}
  - name: filtered-group
    type: select
    use: [raw-filter, display-filter]
    proxies: [ss-node, socks-node, auto-group, backup-group, bal-group, manual-group, DIRECT, REJECT, REJECT-DROP, PASS, PASS-RULE]
    exclude-type: "ss|URLTest|Fallback|LoadBalance|RejectDrop|PassRule"
  - name: empty-pass
    type: select
    use: [raw-filter]
    filter: "^absent$"
    empty-fallback: PASS
  - name: empty-pass-rule
    type: select
    use: [raw-filter]
    filter: "^absent$"
    empty-fallback: PASS-RULE
rules: ['MATCH,filtered-group']
"#,
        )
        .unwrap();
    let filtered = config
        .proxy_groups
        .iter()
        .find(|group| group.name == "filtered-group")
        .unwrap();
    let names: Vec<&str> = filtered.members.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "socks-node",
            "manual-group",
            "DIRECT",
            "REJECT",
            "PASS",
            "p-socks",
            "d-socks",
        ]
    );
    let empty_pass = config
        .proxy_groups
        .iter()
        .find(|group| group.name == "empty-pass")
        .unwrap();
    assert_eq!(empty_pass.members[0].name, "PASS");
    let empty_pass_rule = config
        .proxy_groups
        .iter()
        .find(|group| group.name == "empty-pass-rule")
        .unwrap();
    assert_eq!(empty_pass_rule.members[0].name, "PASS-RULE");
}

#[test]
fn proxy_providers_inherit_global_age_identities_and_allow_bundled_file_without_path() {
    let x_key = include_str!("../../tests/fixtures/provider-age/x25519.key").trim_end();
    let pq_key = include_str!("../../tests/fixtures/provider-age/hybrid.key").trim_end();
    let x_bytes = include_bytes!("../../tests/fixtures/provider-age/x25519.age");
    let pq_bytes = include_bytes!("../../tests/fixtures/provider-age/hybrid.age");
    let yaml = format!(
        "proxy-providers:\n  inherited: {{type: inline}}\n  combined: {{type: inline, age-secret-key: '{pq_key}'}}\nrule-providers:\n  bundled: {{type: file, behavior: ipcidr, format: mrs, path-in-bundle: rules/cn.mrs}}\n"
    );
    let mut template =
        ProviderTemplate::extract(crate::config::yaml::from_str(&yaml).unwrap()).unwrap();
    assert_eq!(template.rules[0].1.path, "");
    assert_eq!(template.rules[0].1.path_in_bundle, "rules/cn.mrs");
    // Without global key, inherited fails while combined only decrypts pq_bytes.
    assert!(
        template
            .parse_content(&template.proxies[0].1, x_bytes)
            .is_err()
    );
    assert!(
        template
            .parse_content(&template.proxies[1].1, x_bytes)
            .is_err()
    );
    assert!(
        template
            .parse_content(&template.proxies[1].1, pq_bytes)
            .is_ok()
    );
    // With global key set, both inherited and combined (fallback) decrypt x_bytes.
    template.global_age_identities =
        Some(crate::resource::age_provider::Identities::parse(x_key).unwrap());
    for index in [0, 1] {
        let ProviderContent::Proxies(nodes) = template
            .parse_content(&template.proxies[index].1, x_bytes)
            .unwrap()
        else {
            panic!("proxy provider content");
        };
        assert_eq!(nodes[0]["name"].as_str(), Some("age-node"));
    }
    // Combined still decrypts with its own per-provider key as well.
    assert!(
        template
            .parse_content(&template.proxies[1].1, pq_bytes)
            .is_ok()
    );
}

#[test]
fn invalid_single_nodes_are_omitted_without_rejecting_valid_peers() {
    let yaml = br#"
mixed-port: 1080
proxies:
  - {name: valid-direct, type: direct}
  - {name: legacy-ss, type: ss, server: 192.0.2.1, port: 8388, cipher: aes-256-gcm, password: secret}
  - {name: bad-hy2, type: hysteria2, server: 192.0.2.2, port: 443, password: secret, sni: 'https://invalid.example/bad'}
  - {name: chained-on-bad, type: socks5, server: 192.0.2.3, port: 1080, dialer-proxy: bad-hy2}
proxy-providers:
  sub:
    type: inline
    payload:
      - {name: sub-ok, type: direct}
      - {name: sub-bad-ss, type: ss, server: 192.0.2.4, port: 8388, cipher: chacha20-ietf-poly1305, password: secret}
proxy-groups:
  - {name: main, type: select, proxies: [legacy-ss, bad-hy2, chained-on-bad, valid-direct], use: [sub]}
  - {name: only-bad, type: select, proxies: [bad-hy2]}
dns:
  nameserver: ['1.1.1.1#bad-hy2']
rules:
  - 'DOMAIN,bad.example,bad-hy2'
  - 'DOMAIN,chained.example,chained-on-bad'
  - 'MATCH,main'
"#;
    let config = Config::parse_yaml(yaml).unwrap();
    let tags: Vec<&str> = config.proxies.iter().map(|p| p.tag.as_str()).collect();
    assert_eq!(tags, ["valid-direct", "sub-ok"]);
    let main_members: Vec<&str> = config.proxy_groups[0]
        .members
        .iter()
        .map(|m| m.name.as_str())
        .collect();
    assert_eq!(main_members, ["valid-direct", "sub-ok"]);
    assert_eq!(config.proxy_groups[1].members[0].name, "REJECT");
    assert_eq!(config.rules[0].action, super::super::RuleAction::Reject);
    assert_eq!(config.rules[1].action, super::super::RuleAction::Reject);
    assert_eq!(
        config.dns.nameservers[0].route,
        super::super::DnsRoute::Reject
    );
}

#[test]
fn all_invalid_supported_nodes_still_fail_with_node_diagnostic() {
    let yaml = br#"
proxies:
  - {name: bad-hy2, type: hysteria2, server: 192.0.2.2, port: 443, password: secret, sni: 'https://invalid.example/bad'}
  - {name: legacy-ss, type: ss, server: 192.0.2.1, port: 8388, cipher: aes-256-gcm, password: secret}
"#;
    let err = Config::parse_yaml(yaml).unwrap_err();
    assert!(
        err.to_string().contains("Hysteria2 sni"),
        "unexpected error: {err}"
    );
}

#[cfg(all(
    feature = "outbound-vless",
    feature = "outbound-vmess",
    feature = "outbound-trojan"
))]
#[test]
fn network_raw_normalizes_to_tcp_across_vless_vmess_and_trojan() {
    let yaml = br#"
proxies:
  - name: vless-raw-vision
    type: vless
    server: edge.example.com
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    tls: true
    network: raw
    flow: xtls-rprx-vision
  - name: vmess-raw
    type: vmess
    server: edge.example.com
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    network: RAW
  - name: trojan-raw
    type: trojan
    server: edge.example.com
    port: 443
    password: secret
    network: raw
rules:
  - MATCH,vless-raw-vision
"#;
    let config = Config::parse_yaml(yaml).unwrap();
    assert_eq!(config.proxies.len(), 3);
}

#[test]
fn omitted_malformed_proxy_warning_does_not_leak_raw_scalar_values() {
    let secret = "super-secret-scalar-9f8e7d";
    let yaml = format!(
        r#"
proxies:
  - {{name: valid-direct, type: direct}}
  - {{name: bad-socks, type: socks5, server: 192.0.2.1, port: '{secret}'}}
rules: ['MATCH,valid-direct']
"#
    );
    let dispatch = crate::logging::dispatch(crate::config::LogLevel::Warning);
    let logs = tracing::dispatcher::with_default(&dispatch, || {
        let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
        assert_eq!(config.proxies.len(), 1);
        assert_eq!(config.proxies[0].tag, "valid-direct");
        crate::logging::current().unwrap()
    });
    let history = logs.history(crate::config::LogLevel::Warning, None, 16);
    assert!(
        !history.records.is_empty(),
        "expected warning log for omitted invalid proxy"
    );
    let rendered: String = history
        .records
        .iter()
        .map(|entry| entry.json(true).to_string())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        rendered.contains("invalid proxy field schema"),
        "expected fixed schema failure category in logs: {rendered}"
    );
    assert!(
        !rendered.contains(secret),
        "raw scalar value leaked into warning log: {rendered}"
    );
}
