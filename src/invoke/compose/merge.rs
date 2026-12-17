use super::{InvokeFailure, fail};
use serde_yaml_ng::{Mapping, Value};
use std::collections::{HashMap, HashSet};

const BUILTINS: &[&str] = &[
    "DIRECT",
    "COMPATIBLE",
    "REJECT",
    "REJECT-DROP",
    "PASS",
    "PASS-RULE",
];

#[derive(Default)]
pub(super) struct Origins {
    targets: HashMap<String, String>,
    providers: HashMap<String, String>,
    rules: HashMap<String, String>,
    sub_rules: HashMap<String, String>,
    removed_sub_rules: HashSet<String>,
    last_graph_change: Option<String>,
    removed_targets: HashSet<String>,
    removed_providers: HashSet<String>,
    removed_proxy_providers: HashMap<String, String>,
}

pub(super) fn ordered_mapping(key: &str) -> bool {
    matches!(
        key,
        "nameserver-policy"
            | "proxy-server-nameserver-policy"
            | "proxy-providers"
            | "rule-providers"
    )
}

pub(super) fn equivalent(a: &Value, b: &Value, key: &str) -> bool {
    match (a, b) {
        (Value::Mapping(x), Value::Mapping(y)) => {
            x.len() == y.len()
                && (!ordered_mapping(key) || x.keys().eq(y.keys()))
                && x.iter().all(|(k, v)| {
                    y.get(k)
                        .is_some_and(|other| equivalent(v, other, k.as_str().unwrap_or_default()))
                })
        }
        (Value::Sequence(x), Value::Sequence(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(a, b)| equivalent(a, b, ""))
        }
        _ => a == b,
    }
}

// JSON has a single number type. Retain the exact YAML scalar for an
// unchanged value (e.g. 1.0), including when the script edited a sibling.
pub(super) fn restore_yaml_numbers(before: &Value, after: &mut Value) {
    match (before, after) {
        (Value::Mapping(x), Value::Mapping(y)) => {
            for (key, value) in y {
                if let Some(original) = x.get(key) {
                    restore_yaml_numbers(original, value);
                }
            }
        }
        (Value::Sequence(x), Value::Sequence(y)) => {
            for (old, new) in x.iter().zip(y) {
                restore_yaml_numbers(old, new);
            }
        }
        (Value::Number(x), Value::Number(y)) if x.is_f64() && x.as_f64() == y.as_f64() => {
            *y = x.clone();
        }
        _ => {}
    }
}

fn structure(key: &str, v: &Value, id: &str) -> Result<(), InvokeFailure> {
    let valid = match key {
        "proxies" | "proxy-groups" => v.as_sequence().is_some_and(|entries| {
            entries
                .iter()
                .all(|e| e["name"].as_str().is_some_and(|s| !s.is_empty()) && e["type"].is_string())
        }),
        "rules" => v
            .as_sequence()
            .is_some_and(|a| a.iter().all(Value::is_string)),
        "sub-rules" => v.as_mapping().is_some_and(|m| {
            m.iter().all(|(k, v)| {
                k.as_str().is_some_and(|s| !s.is_empty())
                    && v.as_sequence()
                        .is_some_and(|s| s.iter().all(Value::is_string))
            })
        }),
        "rule-providers" => v
            .as_mapping()
            .is_some_and(|m| m.values().all(Value::is_mapping)),
        "hosts" | "dns" => v.is_mapping(),
        _ => true,
    };
    if valid {
        Ok(())
    } else {
        Err(fail(id, &format!("invalid {key} declaration")))
    }
}

fn dns_fields<'a>(
    fields: impl IntoIterator<Item = (&'a Value, &'a Value)>,
    id: &str,
) -> Result<(), InvokeFailure> {
    for (k, v) in fields {
        let field = k.as_str().unwrap();
        let valid = match field {
            "enable" | "use-hosts" => v.is_bool(),
            "listen" => v.is_string(),
            "nameserver-policy" | "proxy-server-nameserver-policy" => {
                v.as_mapping().is_some_and(|m| {
                    m.values().all(|v| {
                        v.is_string()
                            || v.as_sequence()
                                .is_some_and(|s| s.iter().all(Value::is_string))
                    })
                })
            }
            "nameserver"
            | "default-nameserver"
            | "proxy-server-nameserver"
            | "direct-nameserver"
            | "fallback" => v
                .as_sequence()
                .is_some_and(|s| s.iter().all(Value::is_string)),
            _ => true,
        };
        if !valid {
            return Err(fail(id, &format!("invalid dns.{field}")));
        }
    }
    Ok(())
}

fn merge_value(base: &mut Value, overlay: Value) {
    match (base, overlay) {
        (Value::Mapping(current), Value::Mapping(fields)) => {
            for (key, value) in fields {
                merge_value(current.entry(key).or_insert(Value::Null), value);
            }
        }
        (current, value) => *current = value,
    }
}

fn names(v: Option<&Value>) -> HashMap<&str, &Value> {
    v.and_then(Value::as_sequence)
        .into_iter()
        .flatten()
        .filter_map(|item| Some((item["name"].as_str()?, item)))
        .collect()
}

pub(super) fn layer(
    root: &mut Value,
    fields: Mapping,
    id: &str,
    origins: &mut Origins,
) -> Result<(), InvokeFailure> {
    let root = root.as_mapping_mut().unwrap();
    for (key, value) in fields {
        let field = key.as_str().unwrap();
        structure(field, &value, id)?;
        match (field, value) {
            ("hosts", map) => {
                root.insert(key, map);
            }
            ("dns", Value::Mapping(map)) => {
                dns_fields(&map, id)?;
                if !map.is_empty() {
                    let dns = root
                        .entry(key)
                        .or_insert_with(|| Value::Mapping(Mapping::new()))
                        .as_mapping_mut()
                        .ok_or_else(|| fail(id, "source DNS is not a mapping"))?;
                    for (k, v) in map {
                        dns.insert(k, v);
                    }
                }
            }
            ("rule-providers", Value::Mapping(map)) if !map.is_empty() => {
                let dst = root
                    .entry(key)
                    .or_insert_with(|| Value::Mapping(Mapping::new()))
                    .as_mapping_mut()
                    .ok_or_else(|| fail(id, "invalid source rule-providers"))?;
                for (k, v) in map {
                    let name = k.as_str().unwrap();
                    if dst.contains_key(&k) {
                        return Err(fail(
                            id,
                            &format!(
                                "rule-providers name conflicts with {}",
                                origins.providers.get(name).map_or("source", String::as_str)
                            ),
                        ));
                    }
                    origins.providers.insert(name.into(), id.into());
                    dst.insert(k, v);
                }
                origins.last_graph_change = Some(id.into());
            }
            ("rules", Value::Sequence(mut new)) if !new.is_empty() => {
                for rule in &new {
                    origins
                        .rules
                        .insert(rule.as_str().unwrap().into(), id.into());
                }
                let existing = root
                    .entry(key)
                    .or_insert_with(|| Value::Sequence(vec![]))
                    .as_sequence_mut()
                    .ok_or_else(|| fail(id, "invalid source rules"))?;
                new.append(existing);
                *existing = new;
                origins.last_graph_change = Some(id.into());
            }
            ("proxies" | "proxy-groups", Value::Sequence(new)) if !new.is_empty() => {
                let mut occupied: HashSet<String> = ["proxies", "proxy-groups"]
                    .into_iter()
                    .flat_map(|k| names(root.get(k)).into_keys().map(str::to_owned))
                    .collect();
                for item in &new {
                    let name = item["name"].as_str().unwrap();
                    if BUILTINS.contains(&name) || !occupied.insert(name.into()) {
                        return Err(fail(
                            id,
                            &format!(
                                "{field} name conflicts with {}",
                                origins.targets.get(name).map_or("source", String::as_str)
                            ),
                        ));
                    }
                    origins.targets.insert(name.into(), id.into());
                }
                root.entry(key)
                    .or_insert_with(|| Value::Sequence(vec![]))
                    .as_sequence_mut()
                    .ok_or_else(|| fail(id, "invalid source target list"))?
                    .extend(new);
                origins.last_graph_change = Some(id.into());
            }
            // Empty additive sections contribute no declarations.
            ("rule-providers" | "rules" | "proxies" | "proxy-groups", _) => {}
            ("sub-rules", Value::Mapping(map)) => {
                if !map.is_empty() {
                    for name in map.keys() {
                        origins
                            .sub_rules
                            .insert(name.as_str().unwrap().into(), id.into());
                    }
                    origins.last_graph_change = Some(id.into());
                }
                merge_value(root.entry(key).or_insert(Value::Null), Value::Mapping(map));
            }
            (_, value) => merge_value(root.entry(key).or_insert(Value::Null), value),
        }
    }
    Ok(())
}

pub(super) fn script(
    root: &mut Value,
    next: Value,
    id: &str,
    origins: &mut Origins,
) -> Result<(), InvokeFailure> {
    let out = next
        .as_mapping()
        .ok_or_else(|| fail(id, "main must return a configuration mapping"))?;
    let base = root.as_mapping().unwrap();
    // Only these fields need declaration diagnostics. The entire returned object
    // becomes the input to the next step, including additions and omissions.
    for k in [
        "proxies",
        "proxy-groups",
        "rules",
        "sub-rules",
        "rule-providers",
        "proxy-providers",
        "dns",
        "hosts",
    ] {
        let (before, after) = (base.get(k), out.get(k));
        match (before, after) {
            (None, None) => continue,
            (Some(a), Some(b)) if equivalent(a, b, k) => continue,
            _ => {}
        }
        if let Some(value) = after {
            structure(k, value, id)?;
        }
        if k == "dns" {
            let empty = Mapping::new();
            let old = before.and_then(Value::as_mapping).unwrap_or(&empty);
            let new = after.and_then(Value::as_mapping).unwrap_or(&empty);
            dns_fields(
                new.iter().filter(|(f, v)| {
                    old.get(*f)
                        .is_none_or(|prev| !equivalent(prev, v, f.as_str().unwrap()))
                }),
                id,
            )?;
        }
        if matches!(k, "proxies" | "proxy-groups") {
            let old = names(before);
            let current = names(after);
            origins.removed_targets.extend(
                old.keys()
                    .filter(|n| !current.contains_key(**n))
                    .map(|n| (*n).to_owned()),
            );
            for (n, v) in current {
                if old.get(n).is_none_or(|p| !equivalent(p, v, "")) {
                    origins.targets.insert(n.into(), id.into());
                }
            }
        }
        if k == "rules" {
            let old: HashSet<_> = before
                .and_then(Value::as_sequence)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            for rule in after
                .and_then(Value::as_sequence)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                if !old.contains(rule) {
                    origins.rules.insert(rule.into(), id.into());
                }
            }
        }
        if k == "sub-rules" {
            for name in before
                .and_then(Value::as_mapping)
                .into_iter()
                .flat_map(Mapping::keys)
            {
                if after.and_then(|programs| programs.get(name)).is_none()
                    && let Some(name) = name.as_str()
                {
                    origins.removed_sub_rules.insert(name.into());
                }
            }
            for (key, val) in after.and_then(Value::as_mapping).into_iter().flatten() {
                if before
                    .and_then(|programs| programs.get(key))
                    .is_none_or(|old| !equivalent(old, val, ""))
                {
                    origins
                        .sub_rules
                        .insert(key.as_str().unwrap().into(), id.into());
                }
            }
        }
        if k == "rule-providers" {
            origins.removed_providers.extend(
                before
                    .and_then(Value::as_mapping)
                    .into_iter()
                    .flat_map(|m| m.keys())
                    .filter(|key| after.and_then(|m| m.get(*key)).is_none())
                    .filter_map(Value::as_str)
                    .map(str::to_owned),
            );
            for (key, val) in after.and_then(Value::as_mapping).into_iter().flatten() {
                if before
                    .and_then(|p| p.get(key))
                    .is_none_or(|old| !equivalent(old, val, ""))
                {
                    origins
                        .providers
                        .insert(key.as_str().unwrap().into(), id.into());
                }
            }
        }
        if k == "proxy-providers" {
            for name in before
                .and_then(Value::as_mapping)
                .into_iter()
                .flat_map(Mapping::keys)
            {
                if after.and_then(|providers| providers.get(name)).is_none() {
                    origins
                        .removed_proxy_providers
                        .insert(name.as_str().unwrap().into(), id.into());
                }
            }
        }
        if !matches!(k, "dns" | "hosts") {
            origins.last_graph_change = Some(id.into());
        }
    }
    *root = next;
    Ok(())
}

pub(super) fn check_references(root: &Value, origins: &Origins) -> Result<(), InvokeFailure> {
    let Some(last) = origins.last_graph_change.as_deref() else {
        return Ok(());
    };
    let proxies = names(root.get("proxies"));
    let groups = names(root.get("proxy-groups"));
    let targets: HashSet<_> = proxies.keys().chain(groups.keys()).copied().collect();
    // Inline providers expose their declared names. File/HTTP resources and
    // provider name rewrites are resolved by the host's final Core validation.
    let mut inline_targets = HashSet::new();
    let mut deferred_provider_names = false;
    for provider in root["proxy-providers"]
        .as_mapping()
        .into_iter()
        .flat_map(Mapping::values)
    {
        if matches!(provider["type"].as_str(), Some("file" | "http"))
            || [
                "additional-prefix",
                "additional-suffix",
                "proxy-name",
                "override-expr",
            ]
            .iter()
            .any(|key| provider["override"].get(*key).is_some())
        {
            deferred_provider_names = true;
        } else if provider["type"].as_str() == Some("inline") {
            inline_targets.extend(
                provider["payload"]
                    .as_sequence()
                    .into_iter()
                    .flatten()
                    .filter_map(|node| node["name"].as_str()),
            );
        }
    }
    let provider_can_supply = |name: &str| {
        inline_targets.contains(name)
            || (deferred_provider_names && !origins.removed_targets.contains(name))
    };
    let origin = |n: &str| origins.targets.get(n).map_or(last, String::as_str);
    for k in ["proxies", "proxy-groups"] {
        let mut seen = HashSet::new();
        for item in root[k].as_sequence().into_iter().flatten() {
            let Some(n) = item["name"].as_str() else {
                continue;
            };
            if !seen.insert(n) || (proxies.contains_key(n) && groups.contains_key(n)) {
                return Err(fail(origin(n), "duplicate proxy or group name"));
            }
            if origins.targets.contains_key(n) {
                if BUILTINS.contains(&n)
                    || (k == "proxies"
                        && !crate::config::outbound_type_supported(
                            item["type"].as_str().unwrap_or_default(),
                        ))
                {
                    return Err(fail(origin(n), "reserved name or unsupported proxy type"));
                }
                if k == "proxy-groups" {
                    if serde_yaml_ng::from_value::<crate::config::GroupKind>(item["type"].clone())
                        .is_err()
                    {
                        return Err(fail(origin(n), "unsupported proxy group type"));
                    }
                    for field in ["proxies", "use"] {
                        if item.get(field).is_some_and(|v| {
                            v.as_sequence()
                                .is_none_or(|s| !s.iter().all(Value::is_string))
                        }) {
                            return Err(fail(
                                origin(n),
                                "group member/provider names must be a list of strings",
                            ));
                        }
                    }
                }
            }
        }
    }
    let main_rules = root["rules"].as_sequence().map_or(0, Vec::len);
    let total_rules = root["sub-rules"]
        .as_mapping()
        .into_iter()
        .flat_map(Mapping::values)
        .filter_map(Value::as_sequence)
        .try_fold(main_rules, |count, rules| count.checked_add(rules.len()));
    if total_rules.is_none_or(|count| count > crate::config::MAX_RULES) {
        return Err(fail(last, "rule count exceeds Core limit"));
    }
    let omitted_proxies: HashSet<&str> = proxies
        .iter()
        .filter(|(_, v)| {
            !crate::config::outbound_type_supported(v["type"].as_str().unwrap_or_default())
        })
        .map(|(&n, _)| n)
        .collect();
    let mut graph: HashMap<&str, Vec<&str>> = HashMap::new();
    for (&n, &item) in proxies.iter().chain(&groups) {
        if omitted_proxies.contains(n) {
            continue;
        }
        let mut edges = Vec::new();
        let strict = origins.targets.contains_key(n);
        for dep in item["proxies"]
            .as_sequence()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .chain(item["empty-fallback"].as_str())
            .chain(item["dialer-proxy"].as_str())
        {
            if omitted_proxies.contains(dep) {
                if strict {
                    return Err(fail(origin(n), "target depends on an unsupported proxy"));
                }
            } else if targets.contains(dep) {
                edges.push(dep);
            } else if !BUILTINS.contains(&dep)
                && dep != "GLOBAL"
                && (strict || origins.removed_targets.contains(dep))
                && !provider_can_supply(dep)
            {
                return Err(fail(origin(n), "unresolved proxy or group reference"));
            }
        }
        for p in item["use"]
            .as_sequence()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            if root["proxy-providers"].get(p).is_none() {
                if let Some(step) = origins.removed_proxy_providers.get(p) {
                    return Err(fail(step, "unresolved proxy provider"));
                }
                if strict {
                    return Err(fail(origin(n), "unresolved proxy provider"));
                }
            }
        }
        graph.insert(n, edges);
    }
    let mut complete = HashSet::new();
    let mut active = HashSet::new();
    for &n in graph.keys() {
        let mut stack = vec![(n, 0)];
        while let Some((name, i)) = stack.last_mut() {
            if complete.contains(name) {
                stack.pop();
                continue;
            }
            active.insert(*name);
            if let Some(&dep) = graph[*name].get(*i) {
                *i += 1;
                if active.contains(dep) {
                    return Err(fail(origin(name), "proxy/group dependency cycle"));
                }
                if !complete.contains(dep) {
                    stack.push((dep, 0));
                }
            } else {
                active.remove(*name);
                complete.insert(*name);
                stack.pop();
            }
        }
    }
    // Core accepts additional names supplied by downloaded proxy providers. Offline
    // composition cannot enumerate them. Recheck unchanged source rules only
    // when a script actually removed a declaration they might reference.
    let removed = origins
        .removed_targets
        .iter()
        .any(|n| !targets.contains(n.as_str()))
        || origins
            .removed_providers
            .iter()
            .any(|n| root["rule-providers"].get(n.as_str()).is_none())
        || origins
            .removed_proxy_providers
            .keys()
            .any(|n| root["proxy-providers"].get(n.as_str()).is_none())
        || origins
            .removed_sub_rules
            .iter()
            .any(|n| root["sub-rules"].get(n.as_str()).is_none());
    let check_call_graph = removed || !origins.sub_rules.is_empty();
    crate::config::check_composed_rules(
        root,
        &targets,
        provider_can_supply,
        |rule| removed || origins.rules.contains_key(rule),
        |program| removed || origins.sub_rules.contains_key(program),
        check_call_graph,
        |failure| match failure {
            crate::config::ComposedRuleFailure::Main(idx) => {
                let rule = root["rules"][idx].as_str().unwrap_or_default();
                fail(
                    origins.rules.get(rule).map_or(last, String::as_str),
                    &format!("invalid rule or unresolved reference at rules[{idx}]"),
                )
            }
            crate::config::ComposedRuleFailure::SubRule { program, index } => fail(
                origins.sub_rules.get(program).map_or(last, String::as_str),
                &format!("invalid rule or unresolved reference at sub-rules.{program}[{index}]"),
            ),
            crate::config::ComposedRuleFailure::SubRuleGraph => {
                fail(last, "invalid sub-rules call graph or nesting limit")
            }
        },
    )
}
