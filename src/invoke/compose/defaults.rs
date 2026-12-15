//! Normalization and default completion for node-only configurations and
//! URI/Base64 proxy subscriptions inside `composeConfig`.

use super::{InvokeFailure, fail};
use crate::{
    config::{outbound_type_supported, yaml},
    resource::{age_provider::DecodeControl, provider_input},
};
use serde_yaml_ng::{Mapping, Value};
use std::{collections::HashSet, time::Instant};

const RESERVED_NAMES: &[&str] = &[
    "DIRECT",
    "COMPATIBLE",
    "REJECT",
    "REJECT-DROP",
    "PASS",
    "PASS-RULE",
    "GLOBAL",
];

const DEFAULT_URL_TEST_TARGET: &str = "https://www.gstatic.com/generate_204";
const DEFAULT_URL_TEST_INTERVAL: u64 = 300;
const DEFAULT_URL_TEST_TOLERANCE: u64 = 50;

const DEFAULT_BOOTSTRAP_DNS: &[&str] = &["223.5.5.5", "119.29.29.29", "1.1.1.1", "8.8.8.8"];
const DEFAULT_PROXY_SERVER_DNS: &[&str] = &[
    "https://223.5.5.5/dns-query",
    "https://1.12.12.12/dns-query",
    "https://1.1.1.1/dns-query",
    "https://8.8.8.8/dns-query",
];
const DEFAULT_DIRECT_DNS: &[&str] = &["223.5.5.5", "119.29.29.29", "1.1.1.1", "8.8.8.8"];
const DEFAULT_NAMESERVER_DNS: &[&str] = &["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"];

fn looks_like_uri_list(text: &str) -> bool {
    let Some(first) = text.lines().map(str::trim).find(|line| !line.is_empty()) else {
        return false;
    };
    let Some((scheme, _)) = first.split_once("://") else {
        return false;
    };
    if scheme.len() > 16 {
        return false;
    }
    matches!(
        scheme.to_ascii_lowercase().as_str(),
        "hysteria2"
            | "hy2"
            | "tuic"
            | "trojan"
            | "vless"
            | "vmess"
            | "ss"
            | "socks"
            | "socks5"
            | "socks5h"
            | "http"
            | "https"
            | "anytls"
            | "mierus"
    )
}

fn wrap_proxy_nodes(nodes: Vec<Value>) -> Value {
    let mut map = Mapping::new();
    map.insert(Value::String("proxies".into()), Value::Sequence(nodes));
    Value::Mapping(map)
}

/// Parses `source_yaml` as either a YAML configuration mapping or a plain/Base64
/// proxy URI list (reusing Core's bounded `provider_input` converter).
///
/// Returns `(root_mapping, normalized_from_subscription)`.
pub(super) fn parse_source(
    source_yaml: &str,
    budget: &mut usize,
    until: Instant,
) -> Result<(Value, bool), InvokeFailure> {
    let control = DecodeControl::new(None, until);
    if looks_like_uri_list(source_yaml) {
        let nodes = provider_input::parse(source_yaml.as_bytes(), &control).map_err(|_| {
            fail(
                "source",
                "invalid or unsupported proxy subscription content",
            )
        })?;
        return Ok((wrap_proxy_nodes(nodes), true));
    }

    match yaml::parse_with_budget(source_yaml.as_bytes(), budget) {
        Ok(value) if value.is_mapping() => Ok((value, false)),
        Ok(_) => {
            let trimmed = source_yaml.trim();
            if !trimmed.is_empty()
                && let Ok(nodes) = provider_input::parse(trimmed.as_bytes(), &control)
            {
                return Ok((wrap_proxy_nodes(nodes), true));
            }
            Err(fail("source", "configuration must be a mapping"))
        }
        Err(_) => {
            let trimmed = source_yaml.trim();
            if !trimmed.is_empty()
                && let Ok(nodes) = provider_input::parse(trimmed.as_bytes(), &control)
            {
                return Ok((wrap_proxy_nodes(nodes), true));
            }
            Err(fail("source", "invalid or oversized YAML"))
        }
    }
}

/// Best-effort scan of override documents to collect proxy/group names declared
/// in `merge.proxies` and `merge.proxy-groups`, so synthesized default group
/// names never collide with user-declared overrides. Malformed documents are
/// skipped here and reported in exact evaluation order by the main loop.
pub(super) fn scan_override_target_names(
    yamls: impl IntoIterator<Item = impl AsRef<str>>,
) -> HashSet<String> {
    let mut names = HashSet::new();
    for text in yamls {
        let mut budget = crate::config::MAX_CONFIG_BYTES;
        let Ok(Value::Mapping(doc)) =
            yaml::parse_with_budget(text.as_ref().as_bytes(), &mut budget)
        else {
            continue;
        };
        let Some(merge) = doc.get("merge").and_then(Value::as_mapping) else {
            continue;
        };
        for field in ["proxies", "proxy-groups"] {
            if let Some(entries) = merge.get(field).and_then(Value::as_sequence) {
                for item in entries {
                    if let Some(name) = item.get("name").and_then(Value::as_str)
                        && !name.is_empty()
                    {
                        names.insert(name.to_owned());
                    }
                }
            }
        }
    }
    names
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

fn default_dns_mapping() -> Value {
    let mut dns = Mapping::new();
    dns.insert("enable".into(), Value::Bool(true));
    dns.insert("enhanced-mode".into(), Value::String("redir-host".into()));
    dns.insert("respect-rules".into(), Value::Bool(true));
    dns.insert(
        "default-nameserver".into(),
        string_seq(DEFAULT_BOOTSTRAP_DNS),
    );
    dns.insert(
        "proxy-server-nameserver".into(),
        string_seq(DEFAULT_PROXY_SERVER_DNS),
    );
    dns.insert("direct-nameserver".into(), string_seq(DEFAULT_DIRECT_DNS));
    dns.insert("nameserver".into(), string_seq(DEFAULT_NAMESERVER_DNS));
    Value::Mapping(dns)
}

fn default_sniffer_mapping() -> Value {
    let mut http = Mapping::new();
    http.insert(
        "ports".into(),
        Value::Sequence(vec![
            Value::Number(80u64.into()),
            Value::String("8080-8880".into()),
        ]),
    );
    http.insert("override-destination".into(), Value::Bool(true));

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
/// - `proxy-groups`: `PROXY` (`select`) + `AUTO` (`url-test` when 2+ nodes or providers)
/// - `rules`: `["MATCH,<PROXY>"]`
/// - `dns`: `enable: true`, `enhanced-mode: redir-host`, `respect-rules: true` (if absent)
/// - `sniffer`: `enable: true` for HTTP/TLS/QUIC (if absent)
///
/// Returns `true` when defaults were synthesized.
pub(super) fn apply_node_only_defaults(root: &mut Value, override_names: &HashSet<String>) -> bool {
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
    occupied.extend(override_names.iter().cloned());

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
            auto_group.insert("empty-fallback".into(), Value::String("DIRECT".into()));
        }
        auto_group.insert("url".into(), Value::String(DEFAULT_URL_TEST_TARGET.into()));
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
    if is_absent_or_null(map, "dns") {
        map.insert("dns".into(), default_dns_mapping());
    }
    if is_absent_or_null(map, "sniffer") {
        map.insert("sniffer".into(), default_sniffer_mapping());
    }

    true
}
