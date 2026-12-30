//! Default completion for node-only YAML configurations inside `composeConfig`.

use super::{InvokeFailure, fail};
use crate::config::yaml::{Mapping, Value};
use crate::config::{
    DEFAULT_DNS_BOOTSTRAP, DEFAULT_DNS_NAMESERVERS, outbound_type_supported, yaml,
};
use std::collections::HashSet;

const RESERVED_NAMES: &[&str] = &[
    "DIRECT",
    "COMPATIBLE",
    "REJECT",
    "REJECT-DROP",
    "PASS",
    "PASS-RULE",
    "GLOBAL",
];

const DEFAULT_URL_TEST_INTERVAL: u64 = 300;
const DEFAULT_URL_TEST_TOLERANCE: u64 = 50;

/// Parses `source_yaml` as a YAML configuration mapping.
pub(super) fn parse_source(source_yaml: &str, budget: &mut usize) -> Result<Value, InvokeFailure> {
    match yaml::parse_with_budget(source_yaml.as_bytes(), budget) {
        Ok(value) if value.is_mapping() => Ok(value),
        Ok(_) => Err(fail("source", "configuration must be a mapping")),
        Err(_) => Err(fail("source", "invalid or oversized YAML")),
    }
}

fn is_absent_or_empty_seq(map: &Mapping, key: &str) -> bool {
    match map.get(key) {
        None | Some(Value::Null) => true,
        Some(Value::Sequence(items)) => items.is_empty(),
        _ => false,
    }
}

fn is_absent_or_empty_map(map: &Mapping, key: &str) -> bool {
    match map.get(key) {
        None | Some(Value::Null) => true,
        Some(Value::Mapping(entries)) => entries.is_empty(),
        _ => false,
    }
}

fn is_absent_or_null(map: &Mapping, key: &str) -> bool {
    matches!(map.get(key), None | Some(Value::Null))
}

fn pick_unique_name(
    preferred: &str,
    fallback_prefix: &str,
    occupied: &mut HashSet<String>,
) -> String {
    if occupied.insert(preferred.to_owned()) {
        return preferred.to_owned();
    }
    if occupied.insert(fallback_prefix.to_owned()) {
        return fallback_prefix.to_owned();
    }
    for index in 2u32.. {
        let candidate = format!("{fallback_prefix}-{index}");
        if occupied.insert(candidate.clone()) {
            return candidate;
        }
    }
    unreachable!("unbounded u32 suffix")
}

fn string_seq(items: &[&str]) -> Value {
    Value::Sequence(
        items
            .iter()
            .map(|s| Value::String((*s).to_owned()))
            .collect(),
    )
}

fn system_plus_nameservers() -> Value {
    let mut items = Vec::with_capacity(1 + DEFAULT_DNS_NAMESERVERS.len());
    items.push(Value::String("system".into()));
    items.extend(
        DEFAULT_DNS_NAMESERVERS
            .iter()
            .map(|s| Value::String((*s).to_owned())),
    );
    Value::Sequence(items)
}

fn default_dns_mapping() -> Value {
    let mut dns = Mapping::new();
    dns.insert("enable".into(), Value::Bool(true));
    dns.insert("ipv6".into(), Value::Bool(true));
    dns.insert("enhanced-mode".into(), Value::String("redir-host".into()));
    dns.insert("respect-rules".into(), Value::Bool(true));
    dns.insert(
        "default-nameserver".into(),
        string_seq(DEFAULT_DNS_BOOTSTRAP),
    );
    dns.insert("proxy-server-nameserver".into(), system_plus_nameservers());
    dns.insert("direct-nameserver".into(), system_plus_nameservers());
    dns.insert("nameserver".into(), string_seq(DEFAULT_DNS_NAMESERVERS));
    Value::Mapping(dns)
}

fn default_sniffer_mapping() -> Value {
    let mut http = Mapping::new();
    http.insert(
        "ports".into(),
        Value::Sequence(vec![
            Value::Number(80u64.into()),
            Value::Number(8080u64.into()),
            Value::Number(8880u64.into()),
        ]),
    );

    let mut tls = Mapping::new();
    tls.insert(
        "ports".into(),
        Value::Sequence(vec![
            Value::Number(443u64.into()),
            Value::Number(8443u64.into()),
        ]),
    );

    let mut quic = Mapping::new();
    quic.insert(
        "ports".into(),
        Value::Sequence(vec![
            Value::Number(443u64.into()),
            Value::Number(8443u64.into()),
        ]),
    );

    let mut sniff = Mapping::new();
    sniff.insert("HTTP".into(), Value::Mapping(http));
    sniff.insert("TLS".into(), Value::Mapping(tls));
    sniff.insert("QUIC".into(), Value::Mapping(quic));

    let mut sniffer = Mapping::new();
    sniffer.insert("enable".into(), Value::Bool(true));
    sniffer.insert("force-dns-mapping".into(), Value::Bool(true));
    sniffer.insert("parse-pure-ip".into(), Value::Bool(true));
    sniffer.insert("override-destination".into(), Value::Bool(true));
    sniffer.insert("sniff".into(), Value::Mapping(sniff));
    Value::Mapping(sniffer)
}

/// If `root` is a node-only configuration (contains at least one usable proxy
/// node or `proxy-providers` entry, and declares no `proxy-groups`, `rules`, or
/// `sub-rules`), populates ready-to-use defaults for missing sections:
///
/// - `mode: rule` (if absent)
/// - `proxy-groups`: `PROXY` (`select`) + `AUTO` (`url-test`, 300s interval, 50ms tolerance when 2+ nodes or providers)
/// - `rules`: `["MATCH,<PROXY>"]`
/// - `dns`: `enable: true`, `ipv6: true`, `enhanced-mode: redir-host`, `respect-rules: true` with global upstreams (if absent)
/// - `sniffer`: `enable: true` for HTTP/TLS/QUIC (if absent)
///
/// Returns `true` when defaults were synthesized.
pub(super) fn apply_node_only_defaults(root: &mut Value) -> bool {
    let Some(map) = root.as_mapping_mut() else {
        return false;
    };

    if !is_absent_or_empty_seq(map, "proxy-groups")
        || !is_absent_or_empty_seq(map, "rules")
        || !is_absent_or_empty_map(map, "sub-rules")
    {
        return false;
    }

    let has_providers = map
        .get("proxy-providers")
        .and_then(Value::as_mapping)
        .is_some_and(|providers| !providers.is_empty());

    let mut all_proxy_names = Vec::new();
    let mut routable_nodes = Vec::new();
    let mut seen_routable = HashSet::new();
    if let Some(entries) = map.get("proxies").and_then(Value::as_sequence) {
        for item in entries {
            let Some(name) = item.get("name").and_then(Value::as_str) else {
                continue;
            };
            if name.is_empty() {
                continue;
            }
            all_proxy_names.push(name.to_owned());
            let proxy_type = item.get("type").and_then(Value::as_str).unwrap_or_default();
            if outbound_type_supported(proxy_type)
                && !proxy_type.eq_ignore_ascii_case("rematch")
                && !proxy_type.eq_ignore_ascii_case("dns")
                && !proxy_type.eq_ignore_ascii_case("reject")
                && seen_routable.insert(name.to_owned())
            {
                routable_nodes.push(name.to_owned());
            }
        }
    }

    if routable_nodes.is_empty() && !has_providers {
        return false;
    }

    let mut occupied: HashSet<String> = RESERVED_NAMES.iter().map(|s| (*s).to_owned()).collect();
    occupied.extend(all_proxy_names);

    let proxy_group_name = pick_unique_name("PROXY", "Vole-PROXY", &mut occupied);
    let need_auto = has_providers || routable_nodes.len() >= 2;
    let auto_group_name = need_auto.then(|| pick_unique_name("AUTO", "Vole-AUTO", &mut occupied));

    let mut groups = Vec::with_capacity(if need_auto { 2 } else { 1 });

    // 1. Primary select group: [AUTO?, <nodes...>, DIRECT]
    let mut proxy_members = Vec::new();
    if let Some(auto_name) = &auto_group_name {
        proxy_members.push(Value::String(auto_name.clone()));
    }
    for node in &routable_nodes {
        proxy_members.push(Value::String(node.clone()));
    }
    proxy_members.push(Value::String("DIRECT".into()));

    let mut select_group = Mapping::new();
    select_group.insert("name".into(), Value::String(proxy_group_name.clone()));
    select_group.insert("type".into(), Value::String("select".into()));
    select_group.insert("proxies".into(), Value::Sequence(proxy_members));
    if has_providers {
        select_group.insert("include-all-providers".into(), Value::Bool(true));
    }
    groups.push(Value::Mapping(select_group));

    // 2. Automatic latency url-test group (when multiple nodes or providers)
    if let Some(auto_name) = auto_group_name {
        let mut auto_group = Mapping::new();
        auto_group.insert("name".into(), Value::String(auto_name));
        auto_group.insert("type".into(), Value::String("url-test".into()));
        if !routable_nodes.is_empty() {
            auto_group.insert(
                "proxies".into(),
                Value::Sequence(routable_nodes.into_iter().map(Value::String).collect()),
            );
        }
        if has_providers {
            auto_group.insert("include-all-providers".into(), Value::Bool(true));
        }
        auto_group.insert(
            "interval".into(),
            Value::Number(DEFAULT_URL_TEST_INTERVAL.into()),
        );
        auto_group.insert(
            "tolerance".into(),
            Value::Number(DEFAULT_URL_TEST_TOLERANCE.into()),
        );
        groups.push(Value::Mapping(auto_group));
    }

    if is_absent_or_null(map, "mode") {
        map.insert("mode".into(), Value::String("rule".into()));
    }
    map.insert("proxy-groups".into(), Value::Sequence(groups));
    map.insert(
        "rules".into(),
        Value::Sequence(vec![Value::String(format!("MATCH,{proxy_group_name}"))]),
    );
    if is_absent_or_empty_map(map, "dns") {
        map.insert("dns".into(), default_dns_mapping());
    }
    if is_absent_or_empty_map(map, "sniffer") {
        map.insert("sniffer".into(), default_sniffer_mapping());
    }

    true
}
