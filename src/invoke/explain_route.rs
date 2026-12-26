//! Pure, bounded static explanation of Vole routing rules for diagnostics UI.
//!
//! Uses Vole's canonical rule parser, domain normalizer, CIDR/IP-suffix/wildcard/regex
//! matchers, and built-in LAN GeoIP rules. Never performs DNS or network I/O; only
//! reads already-cached local GeoData read-only when an explicit `dataDir` is supplied.
//! Stops conservatively at the first undecidable rule so a later `MATCH` never invents
//! a misleading path.

use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv6Addr},
    path::Path,
    sync::Arc,
};

use crate::config::yaml::Value as YamlValue;
use serde::{Deserialize, Serialize};
use url::{Host, Url};

use crate::{
    config::{
        GeoDataUrls, MAX_CONFIG_BYTES, Network, ProxyId, RouteTargetId, RuleAction, RuleControl,
        RuleDecision, RuleKind, RuleSpec, SubRuleId, outbound_type_supported,
        rules::parse_program_rule, yaml,
    },
    geodata::{GeoData, GeoRequirements, lan_selector, matches_lan},
    routing::{
        GeoMatcher, cidr_contains, domain_suffix_matches, normalize_domain_name, wildcard_matches,
    },
};

use super::{InvokeFailure, InvokePath};

// Two YAML documents (configYaml + activeConfigYaml), worst-case 6x JSON escaping,
// plus bounded metadata fields.
pub const MAX_PAYLOAD: usize = 6 * 2 * MAX_CONFIG_BYTES + 256 * 1024;
const MAX_SUBRULE_DEPTH: usize = 32;
const MAX_GROUP_HOPS: usize = 64;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct ExplainRoutePayload {
    pub host: String,
    pub config_yaml: String,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub active_config_yaml: Option<String>,
    #[serde(default)]
    pub disabled: Vec<usize>,
    #[serde(default)]
    pub runtime_targets: Option<Vec<String>>,
    #[serde(default)]
    pub groups: Option<HashMap<String, RuntimeGroup>>,
    #[serde(default)]
    pub choices: HashMap<String, String>,
    #[serde(default)]
    pub delays: HashMap<String, u64>,
    #[serde(default)]
    pub data_dir: Option<InvokePath>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct RuntimeGroup {
    pub kind: String,
    #[serde(default)]
    pub members: Vec<String>,
    #[serde(default)]
    pub selected: Option<String>,
    #[serde(default)]
    pub hidden: bool,
    #[serde(default)]
    pub has_providers: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(super) struct ExplainRouteResult {
    pub host: String,
    pub mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_index: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_payload: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub path: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
}

impl ExplainRouteResult {
    fn base(host: &str, mode: &str) -> Self {
        Self {
            host: host.to_owned(),
            mode: mode.to_owned(),
            rule_index: None,
            rule_type: None,
            rule_payload: None,
            rule: None,
            target: None,
            path: Vec::new(),
            group: None,
            reason: None,
        }
    }

    fn with_reason(mut self, reason: &'static str) -> Self {
        self.reason = Some(reason);
        self
    }

    fn with_rule(mut self, index: usize, kind: String, payload: String) -> Self {
        let display = if payload.is_empty() {
            kind.clone()
        } else {
            format!("{kind} {payload}")
        };
        self.rule_index = Some(index);
        self.rule_type = Some(kind);
        self.rule_payload = Some(payload);
        self.rule = Some(display);
        self
    }
}

#[derive(Debug, Clone)]
enum HostTarget {
    Domain(String),
    Ip(IpAddr),
}

impl HostTarget {
    fn as_str(&self) -> String {
        match self {
            Self::Domain(domain) => domain.clone(),
            Self::Ip(ip) => ip.to_string(),
        }
    }

    fn domain(&self) -> Option<&str> {
        match self {
            Self::Domain(domain) => Some(domain.as_str()),
            Self::Ip(_) => None,
        }
    }

    fn ip(&self) -> Option<IpAddr> {
        match self {
            Self::Domain(_) => None,
            Self::Ip(ip) => Some(*ip),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TriMatch {
    Yes,
    No,
    Uncertain(&'static str),
}

/// Normalizes a user-supplied domain, IP, or HTTP(S) URL for route lookup while
/// rejecting credentials, ambiguous/abbreviated IPv4, non-HTTP schemes, and invalid labels.
fn normalize_lookup_host(value: &str) -> Option<HostTarget> {
    let input = value.trim();
    if input.is_empty()
        || input.len() > 2048
        || input
            .chars()
            .any(|ch| ch.is_whitespace() || ch == '@' || ch == '\\')
    {
        return None;
    }
    if !input.contains('%')
        && let Ok(ip) = input.parse::<Ipv6Addr>()
    {
        return Some(HostTarget::Ip(IpAddr::V6(ip)));
    }
    let has_scheme = input.contains("://");
    if has_scheme {
        let lower = input.to_ascii_lowercase();
        if !lower.starts_with("http://") && !lower.starts_with("https://") {
            return None;
        }
    }
    let url_str = if has_scheme {
        input.to_owned()
    } else {
        format!("https://{input}")
    };
    let parsed = Url::parse(&url_str).ok()?;
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return None;
    }
    match parsed.host()? {
        Host::Ipv6(v6) => {
            if input.contains('%') {
                return None;
            }
            Some(HostTarget::Ip(IpAddr::V6(v6)))
        }
        Host::Ipv4(v4) => {
            let authority = if has_scheme {
                let after = input.find("://")? + 3;
                &input[after..]
            } else {
                input
            };
            let raw_host = authority
                .split(['/', '?', '#'])
                .next()
                .unwrap_or("")
                .split(':')
                .next()
                .unwrap_or("");
            if raw_host == v4.to_string() {
                Some(HostTarget::Ip(IpAddr::V4(v4)))
            } else {
                None
            }
        }
        Host::Domain(domain) => {
            let trimmed = domain.strip_suffix('.').unwrap_or(domain);
            let normalized = normalize_domain_name(trimmed).ok()?;
            if normalized.len() > 253 {
                return None;
            }
            let labels: Vec<&str> = normalized.split('.').collect();
            let last = *labels.last()?;
            if last.bytes().all(|b| b.is_ascii_digit())
                || (last.starts_with("0x")
                    && last.len() > 2
                    && last[2..].bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return None;
            }
            if !labels.iter().all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }) {
                return None;
            }
            Some(HostTarget::Domain(normalized))
        }
    }
}

pub(super) fn explain_route(
    payload: ExplainRoutePayload,
) -> Result<ExplainRouteResult, InvokeFailure> {
    let target_host = normalize_lookup_host(&payload.host)
        .ok_or_else(|| InvokeFailure::invalid_request("invalid route lookup host"))?;
    let host_text = target_host.as_str();
    let data_dir = match payload.data_dir {
        Some(path) => {
            let path = path.into_path();
            if path.as_os_str().is_empty() {
                return Err(InvokeFailure::invalid_request("dataDir is empty"));
            }
            Some(path)
        }
        None => None,
    };

    let fallback_mode = payload
        .mode
        .as_deref()
        .map(str::to_ascii_lowercase)
        .unwrap_or_else(|| "rule".to_owned());

    let root = match yaml::parse(payload.config_yaml.as_bytes()) {
        Ok(YamlValue::Mapping(map)) => map,
        _ => {
            return Ok(
                ExplainRouteResult::base(&host_text, &fallback_mode).with_reason("unsupported")
            );
        }
    };

    let declared_mode = root
        .get("mode")
        .and_then(YamlValue::as_str)
        .map(str::to_ascii_lowercase)
        .unwrap_or_else(|| "rule".to_owned());

    let changed_mode = payload.active_config_yaml.as_deref().is_some_and(|active| {
        if active == payload.config_yaml {
            return false;
        }
        let active_mode = yaml::parse(active.as_bytes())
            .ok()
            .and_then(|val| {
                val.get("mode")
                    .and_then(YamlValue::as_str)
                    .map(str::to_ascii_lowercase)
            })
            .unwrap_or_else(|| "rule".to_owned());
        active_mode != declared_mode
    });

    let mode = if changed_mode {
        declared_mode
    } else {
        payload
            .mode
            .as_deref()
            .map(str::to_ascii_lowercase)
            .unwrap_or(declared_mode)
    };

    if !matches!(mode.as_str(), "rule" | "direct" | "global") {
        return Ok(ExplainRouteResult::base(&host_text, &mode).with_reason("unsupported"));
    }

    let declared_groups = collect_declared_group_names(&root);
    let proxy_providers_present = has_proxy_providers(&root);
    let extracted = extract_proxies(&root, &declared_groups);
    let runtime_groups_provided = payload.groups.is_some();
    let groups = match payload.groups {
        Some(groups) => groups
            .into_iter()
            .map(|(name, mut g)| {
                g.kind = g.kind.to_ascii_lowercase();
                (name, g)
            })
            .collect(),
        None => extract_static_groups(
            &root,
            &extracted.nodes,
            &declared_groups,
            extracted.had_omissions,
            proxy_providers_present,
            &payload.choices,
        ),
    };

    let mut terminals: HashSet<String> = extracted.nodes.into_iter().collect();
    for builtin in [
        "DIRECT",
        "REJECT",
        "REJECT-DROP",
        "PASS",
        "PASS-RULE",
        "COMPATIBLE",
    ] {
        terminals.insert(builtin.to_owned());
    }

    let disabled: HashSet<usize> = payload.disabled.into_iter().collect();
    let resolver = TargetResolver {
        groups: &groups,
        terminals: &terminals,
        rematch_nodes: &extracted.rematch_nodes,
        omitted_nodes: &extracted.omitted_nodes,
        proxy_providers_present,
        delays: &payload.delays,
        runtime_groups_provided,
    };

    if mode == "direct" || mode == "global" {
        if disabled.contains(&0) {
            return Ok(ExplainRouteResult::base(&host_text, &mode).with_reason("noMatch"));
        }
        let initial = if mode == "direct" { "DIRECT" } else { "GLOBAL" };
        let mut res = resolver.resolve(initial, ExplainRouteResult::base(&host_text, &mode));
        match res.path.last().map(String::as_str) {
            Some("PASS") => {
                res.path = vec!["DIRECT".to_owned()];
                res.reason = None;
            }
            Some("PASS-RULE") => {
                res.path = vec!["REJECT".to_owned()];
                res.reason = None;
            }
            _ => {}
        }
        return Ok(res);
    }

    let lines: Vec<String> = match root.get("rules") {
        None | Some(YamlValue::Null) => Vec::new(),
        Some(YamlValue::Sequence(seq)) => {
            let mut out = Vec::with_capacity(seq.len());
            for item in seq {
                let Some(line) = item.as_str() else {
                    return Ok(
                        ExplainRouteResult::base(&host_text, &mode).with_reason("unsupported")
                    );
                };
                out.push(line.to_owned());
            }
            out
        }
        Some(_) => {
            return Ok(ExplainRouteResult::base(&host_text, &mode).with_reason("unsupported"));
        }
    };

    if let Some(ref rt) = payload.runtime_targets
        && rt.len() != lines.len()
    {
        return Ok(ExplainRouteResult::base(&host_text, &mode).with_reason("unsupported"));
    }

    let mut sub_rule_names: Vec<String> = Vec::new();
    let mut sub_rule_ids: HashMap<String, SubRuleId> = HashMap::new();
    let mut sub_rule_programs: Vec<Option<Vec<String>>> = Vec::new();
    if let Some(YamlValue::Mapping(sub_map)) = root.get("sub-rules") {
        for (key, value) in sub_map {
            let (Some(name), Some(seq)) = (key.as_str(), value.as_sequence()) else {
                continue;
            };
            let id = SubRuleId::from_index(sub_rule_names.len());
            sub_rule_names.push(name.to_owned());
            sub_rule_ids.insert(name.to_owned(), id);
            let mut program = Vec::with_capacity(seq.len());
            let mut valid = true;
            for item in seq {
                if let Some(s) = item.as_str() {
                    program.push(s.to_owned());
                } else {
                    valid = false;
                    break;
                }
            }
            sub_rule_programs.push(if valid { Some(program) } else { None });
        }
    }

    let geodata = data_dir.as_deref().and_then(|dir| {
        load_cached_geodata(
            dir,
            &root,
            &lines,
            &disabled,
            &sub_rule_programs,
            &sub_rule_ids,
        )
    });

    let decision = RuleDecision::default();
    let mut evaluator = Evaluator {
        host: &target_host,
        host_text: &host_text,
        mode: &mode,
        resolver: &resolver,
        sub_rule_names: &mut sub_rule_names,
        sub_rule_ids: &mut sub_rule_ids,
        sub_rule_programs: &mut sub_rule_programs,
        decision: &decision,
        geodata: geodata.as_ref(),
    };

    for (index, line) in lines.iter().enumerate() {
        let parsed = evaluator.parse_line(line);
        if let Some(ref rt) = payload.runtime_targets {
            let canonical = match &parsed {
                Ok(entry) => entry.canonical_target.as_str(),
                Err(_) => raw_canonical_target(line),
            };
            if rt[index] != canonical {
                return Ok(ExplainRouteResult::base(&host_text, &mode).with_reason("unsupported"));
            }
        }
        if disabled.contains(&index) {
            continue;
        }
        let entry = match parsed {
            Ok(entry) => entry,
            Err((kind, raw_payload)) => {
                return Ok(ExplainRouteResult::base(&host_text, &mode)
                    .with_rule(index, kind, raw_payload)
                    .with_reason("unsupported"));
            }
        };
        match evaluator.match_spec(&entry.spec) {
            TriMatch::No => continue,
            TriMatch::Uncertain(reason) => {
                return Ok(ExplainRouteResult::base(&host_text, &mode)
                    .with_rule(index, entry.kind, entry.payload)
                    .with_reason(reason));
            }
            TriMatch::Yes => match &entry.spec.kind {
                RuleKind::SubRule { target, .. } => {
                    match evaluator.eval_subrule(*target, index, 1) {
                        SubOutcome::Matched(res) => return Ok(*res),
                        SubOutcome::Escaped | SubOutcome::Fallthrough => continue,
                    }
                }
                RuleKind::Flow {
                    control: RuleControl::Pass,
                    ..
                } => continue,
                RuleKind::Flow {
                    control: RuleControl::PassRule,
                    ..
                } => {
                    let mut res = ExplainRouteResult::base(&host_text, &mode).with_rule(
                        index,
                        entry.kind,
                        entry.payload,
                    );
                    res.target = Some("PASS-RULE".to_owned());
                    res.path = vec!["REJECT".to_owned()];
                    return Ok(res);
                }
                _ => {
                    let mut res = ExplainRouteResult::base(&host_text, &mode).with_rule(
                        index,
                        entry.kind,
                        entry.payload,
                    );
                    res.target = Some(entry.canonical_target.clone());
                    res = evaluator.resolver.resolve(&entry.canonical_target, res);
                    match res.path.last().map(String::as_str) {
                        Some("PASS") => continue,
                        Some("PASS-RULE") => {
                            res.path = vec!["REJECT".to_owned()];
                            res.reason = None;
                        }
                        _ => {}
                    }
                    return Ok(res);
                }
            },
        }
    }

    Ok(ExplainRouteResult::base(&host_text, &mode).with_reason("noMatch"))
}

struct ParsedLine {
    spec: RuleSpec,
    kind: String,
    payload: String,
    canonical_target: String,
}

enum SubOutcome {
    Matched(Box<ExplainRouteResult>),
    Escaped,
    Fallthrough,
}

struct Evaluator<'a> {
    host: &'a HostTarget,
    host_text: &'a str,
    mode: &'a str,
    resolver: &'a TargetResolver<'a>,
    sub_rule_names: &'a mut Vec<String>,
    sub_rule_ids: &'a mut HashMap<String, SubRuleId>,
    sub_rule_programs: &'a mut Vec<Option<Vec<String>>>,
    decision: &'a RuleDecision,
    geodata: Option<&'a GeoData>,
}

impl Evaluator<'_> {
    fn parse_line(&mut self, line: &str) -> Result<ParsedLine, (String, String)> {
        let (kind, payload) = raw_rule_parts(line);
        // Ensure any SUB-RULE target name has an id so condition parsing succeeds even if missing.
        if kind == "SUB-RULE"
            && let Some((_, rest)) = line.split_once(',')
            && let Some((_, target_name)) = rest.rsplit_once(',')
        {
            let name = target_name.trim();
            if !name.is_empty() && !self.sub_rule_ids.contains_key(name) {
                let id = SubRuleId::from_index(self.sub_rule_names.len());
                self.sub_rule_names.push(name.to_owned());
                self.sub_rule_ids.insert(name.to_owned(), id);
                self.sub_rule_programs.push(None);
            }
        }
        let targets = RefCell::new(Vec::<String>::new());
        let resolve = |raw: &str| -> crate::Result<RuleAction> {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed == "MATCH" {
                return Err(crate::VoleError::InvalidConfig(
                    "invalid rule target".into(),
                ));
            }
            match trimmed {
                "DIRECT" | "COMPATIBLE" => Ok(RuleAction::Direct),
                "REJECT" => Ok(RuleAction::Reject),
                "REJECT-DROP" => Ok(RuleAction::RejectDrop),
                other => {
                    let mut list = targets.borrow_mut();
                    let idx = list.len();
                    list.push(other.to_owned());
                    Ok(RuleAction::Route(RouteTargetId::Proxy(
                        ProxyId::new(idx).expect("proxy id"),
                    )))
                }
            }
        };
        let spec = parse_program_rule(line, &resolve, self.sub_rule_ids)
            .map_err(|_| (kind.clone(), payload.clone()))?;
        let targets = targets.into_inner();
        let canonical_target = match &spec.kind {
            RuleKind::Flow { control, .. } => control.name().to_owned(),
            RuleKind::SubRule { target, .. } => self
                .sub_rule_names
                .get(target.index())
                .cloned()
                .unwrap_or_default(),
            _ => match spec.action {
                RuleAction::Direct => "DIRECT".to_owned(),
                RuleAction::Reject => "REJECT".to_owned(),
                RuleAction::RejectDrop => "REJECT-DROP".to_owned(),
                RuleAction::Route(RouteTargetId::Proxy(id)) => {
                    targets.get(id.index()).cloned().unwrap_or_default()
                }
                RuleAction::Route(RouteTargetId::Group(_)) => String::new(),
            },
        };
        Ok(ParsedLine {
            spec,
            kind,
            payload,
            canonical_target,
        })
    }

    fn eval_subrule(&mut self, id: SubRuleId, outer_index: usize, depth: usize) -> SubOutcome {
        let name = self
            .sub_rule_names
            .get(id.index())
            .cloned()
            .unwrap_or_default();
        if depth > MAX_SUBRULE_DEPTH {
            return SubOutcome::Matched(Box::new(
                ExplainRouteResult::base(self.host_text, self.mode)
                    .with_rule(outer_index, "SUB-RULE".to_owned(), name)
                    .with_reason("unsupported"),
            ));
        }
        let Some(program) = self
            .sub_rule_programs
            .get(id.index())
            .and_then(Clone::clone)
        else {
            return SubOutcome::Matched(Box::new(
                ExplainRouteResult::base(self.host_text, self.mode)
                    .with_rule(outer_index, "SUB-RULE".to_owned(), name)
                    .with_reason("unsupported"),
            ));
        };
        for child_line in &program {
            let entry = match self.parse_line(child_line) {
                Ok(entry) => entry,
                Err((kind, raw_payload)) => {
                    return SubOutcome::Matched(Box::new(
                        ExplainRouteResult::base(self.host_text, self.mode)
                            .with_rule(outer_index, kind, raw_payload)
                            .with_reason("unsupported"),
                    ));
                }
            };
            match self.match_spec(&entry.spec) {
                TriMatch::No => continue,
                TriMatch::Uncertain(reason) => {
                    return SubOutcome::Matched(Box::new(
                        ExplainRouteResult::base(self.host_text, self.mode)
                            .with_rule(outer_index, entry.kind, entry.payload)
                            .with_reason(reason),
                    ));
                }
                TriMatch::Yes => match &entry.spec.kind {
                    RuleKind::SubRule { target, .. } => {
                        match self.eval_subrule(*target, outer_index, depth + 1) {
                            SubOutcome::Matched(res) => return SubOutcome::Matched(res),
                            SubOutcome::Escaped => return SubOutcome::Escaped,
                            SubOutcome::Fallthrough => continue,
                        }
                    }
                    RuleKind::Flow {
                        control: RuleControl::Pass,
                        ..
                    } => return SubOutcome::Escaped,
                    RuleKind::Flow {
                        control: RuleControl::PassRule,
                        ..
                    } => continue,
                    _ => {
                        let mut res = ExplainRouteResult::base(self.host_text, self.mode)
                            .with_rule(outer_index, entry.kind, entry.payload);
                        res.target = Some(entry.canonical_target.clone());
                        res = self.resolver.resolve(&entry.canonical_target, res);
                        match res.path.last().map(String::as_str) {
                            Some("PASS") => return SubOutcome::Escaped,
                            Some("PASS-RULE") => continue,
                            _ => return SubOutcome::Matched(Box::new(res)),
                        }
                    }
                },
            }
        }
        SubOutcome::Fallthrough
    }

    // Compare rule predicates across TCP and UDP so explicit NETWORK rules remain
    // flagged as unsupported, while target resolution explains standard TCP routing
    // instead of degrading default `udp: false` nodes or HTTP proxies on host lookups.
    fn match_spec(&self, spec: &RuleSpec) -> TriMatch {
        let tcp = self.match_predicate(spec, Network::Tcp);
        let udp = self.match_predicate(spec, Network::Udp);
        match (tcp, udp) {
            (TriMatch::Yes, TriMatch::Yes) => TriMatch::Yes,
            (TriMatch::No, TriMatch::No) => TriMatch::No,
            (TriMatch::Uncertain(reason), _) | (_, TriMatch::Uncertain(reason)) => {
                TriMatch::Uncertain(reason)
            }
            _ => TriMatch::Uncertain("unsupported"),
        }
    }

    fn match_predicate(&self, spec: &RuleSpec, network: Network) -> TriMatch {
        if self.decision.visit().is_err() {
            return TriMatch::Uncertain("unsupported");
        }
        match &spec.kind {
            RuleKind::Flow { predicate, .. } | RuleKind::SubRule { predicate, .. } => {
                self.match_predicate(predicate, network)
            }
            RuleKind::Match => TriMatch::Yes,
            RuleKind::Domain(value) => match self.host.domain() {
                Some(domain) if domain == value.as_str() => TriMatch::Yes,
                _ => TriMatch::No,
            },
            RuleKind::DomainSuffix(value) => match self.host.domain() {
                Some(domain) if domain_suffix_matches(domain, value) => TriMatch::Yes,
                _ => TriMatch::No,
            },
            RuleKind::DomainKeyword(value) => match self.host.domain() {
                Some(domain) if domain.contains(value.as_str()) => TriMatch::Yes,
                _ => TriMatch::No,
            },
            RuleKind::DomainWildcard(value) => match self.host.domain() {
                Some(domain) if wildcard_matches(value, domain) => TriMatch::Yes,
                _ => TriMatch::No,
            },
            RuleKind::DomainRegex(regex) => match self.host.domain() {
                Some(domain) => match regex.is_match(domain, self.decision) {
                    Ok(true) => TriMatch::Yes,
                    Ok(false) => TriMatch::No,
                    Err(_) => TriMatch::Uncertain("unsupported"),
                },
                None => TriMatch::No,
            },
            RuleKind::IpCidr(cidr) => match self.host.ip() {
                Some(ip) => {
                    if cidr_contains(cidr, ip) {
                        TriMatch::Yes
                    } else {
                        TriMatch::No
                    }
                }
                None if spec.no_resolve => TriMatch::No,
                None => TriMatch::Uncertain("dns"),
            },
            RuleKind::IpSuffix(suffix) => match self.host.ip() {
                Some(ip) => {
                    if suffix.matches(ip) {
                        TriMatch::Yes
                    } else {
                        TriMatch::No
                    }
                }
                None if spec.no_resolve => TriMatch::No,
                None => TriMatch::Uncertain("dns"),
            },
            RuleKind::GeoSite(code) => {
                if let Some(domain) = self.host.domain() {
                    if let Some(geodata) = self.geodata
                        && geodata.geosite_available(code)
                    {
                        match geodata.matches_geosite_bounded(code, domain, self.decision) {
                            Ok(true) => TriMatch::Yes,
                            Ok(false) => TriMatch::No,
                            Err(_) => TriMatch::Uncertain("unsupported"),
                        }
                    } else {
                        TriMatch::Uncertain("external")
                    }
                } else {
                    TriMatch::No
                }
            }
            RuleKind::GeoIp(code) => {
                if lan_selector(code) {
                    match self.host.ip() {
                        Some(ip) => match matches_lan(code, ip) {
                            Some(true) => TriMatch::Yes,
                            Some(false) => TriMatch::No,
                            None => TriMatch::Uncertain("external"),
                        },
                        None if spec.no_resolve => TriMatch::No,
                        None => TriMatch::Uncertain("dns"),
                    }
                } else if let Some(ip) = self.host.ip() {
                    if let Some(geodata) = self.geodata
                        && geodata.geoip_available(code)
                    {
                        if geodata.matches_geoip(code, ip) {
                            TriMatch::Yes
                        } else {
                            TriMatch::No
                        }
                    } else {
                        TriMatch::Uncertain("external")
                    }
                } else if spec.no_resolve {
                    TriMatch::No
                } else {
                    TriMatch::Uncertain("dns")
                }
            }
            RuleKind::IpAsn(code) => {
                if let Some(ip) = self.host.ip() {
                    if let Some(geodata) = self.geodata
                        && geodata.asn_available()
                    {
                        if geodata.matches_asn(code, ip) {
                            TriMatch::Yes
                        } else {
                            TriMatch::No
                        }
                    } else {
                        TriMatch::Uncertain("external")
                    }
                } else if spec.no_resolve {
                    TriMatch::No
                } else {
                    TriMatch::Uncertain("dns")
                }
            }
            RuleKind::RuleSet { source, .. } => {
                if *source {
                    TriMatch::Uncertain("unsupported")
                } else {
                    TriMatch::Uncertain("external")
                }
            }
            RuleKind::Network(expected) => {
                if *expected == network {
                    TriMatch::Yes
                } else {
                    TriMatch::No
                }
            }
            RuleKind::And(children) => {
                let mut uncertain = None;
                for child in children {
                    match self.match_predicate(child, network) {
                        TriMatch::No => return TriMatch::No,
                        TriMatch::Uncertain(reason) => {
                            if uncertain.is_none() {
                                uncertain = Some(reason);
                            }
                        }
                        TriMatch::Yes => {}
                    }
                }
                uncertain.map_or(TriMatch::Yes, TriMatch::Uncertain)
            }
            RuleKind::Or(children) => {
                let mut uncertain = None;
                for child in children {
                    match self.match_predicate(child, network) {
                        TriMatch::Yes => return TriMatch::Yes,
                        TriMatch::Uncertain(reason) => {
                            if uncertain.is_none() {
                                uncertain = Some(reason);
                            }
                        }
                        TriMatch::No => {}
                    }
                }
                uncertain.map_or(TriMatch::No, TriMatch::Uncertain)
            }
            RuleKind::Not(child) => match self.match_predicate(child, network) {
                TriMatch::Yes => TriMatch::No,
                TriMatch::No => TriMatch::Yes,
                TriMatch::Uncertain(reason) => TriMatch::Uncertain(reason),
            },
            RuleKind::SrcGeoIp(_)
            | RuleKind::SrcIpCidr(_)
            | RuleKind::SrcIpAsn(_)
            | RuleKind::SrcIpSuffix(_)
            | RuleKind::SrcPorts(_)
            | RuleKind::DstPorts(_)
            | RuleKind::InPorts(_)
            | RuleKind::InTypes(_)
            | RuleKind::InNames(_)
            | RuleKind::InUsers(_)
            | RuleKind::Process(_)
            | RuleKind::Uid(_)
            | RuleKind::Dscp(_)
            | RuleKind::RematchNames(_) => TriMatch::Uncertain("unsupported"),
        }
    }
}

struct TargetResolver<'a> {
    groups: &'a HashMap<String, RuntimeGroup>,
    terminals: &'a HashSet<String>,
    rematch_nodes: &'a HashSet<String>,
    omitted_nodes: &'a HashSet<String>,
    proxy_providers_present: bool,
    delays: &'a HashMap<String, u64>,
    runtime_groups_provided: bool,
}

impl TargetResolver<'_> {
    fn resolve(&self, raw_target: &str, mut result: ExplainRouteResult) -> ExplainRouteResult {
        let mut current = if raw_target == "COMPATIBLE" {
            "DIRECT".to_owned()
        } else {
            raw_target.to_owned()
        };
        if let Some(first_group) = self.groups.get(&current)
            && !first_group.hidden
        {
            result.group = Some(current.clone());
        }
        let mut hops = 0;
        while let Some(group) = self.groups.get(&current) {
            if hops >= MAX_GROUP_HOPS || result.path.contains(&current) {
                result.reason = Some("dynamic");
                return result;
            }
            hops += 1;
            result.path.push(current.clone());
            let can_select = matches!(
                group.kind.as_str(),
                "select" | "selector" | "url-test" | "urltest" | "fallback"
            );
            let mut next = group
                .selected
                .as_ref()
                .filter(|sel| can_select && group.members.contains(*sel))
                .cloned();
            if next.is_none() && !group.has_providers {
                match group.kind.as_str() {
                    "select" | "selector" => {
                        next = group.members.first().cloned();
                    }
                    "url-test" | "urltest" | "fallback" => {
                        if group.members.len() == 1 {
                            next = group.members.first().cloned();
                        } else if group.kind == "fallback" {
                            next = group
                                .members
                                .iter()
                                .find(|m| self.delays.contains_key(*m))
                                .cloned();
                        } else {
                            next = group
                                .members
                                .iter()
                                .filter_map(|m| self.delays.get(m).map(|d| (m, *d)))
                                .min_by_key(|(_, d)| *d)
                                .map(|(m, _)| m.clone());
                        }
                    }
                    _ => {}
                }
            }
            let Some(chosen) = next else {
                result.reason = Some("dynamic");
                return result;
            };
            current = if chosen == "COMPATIBLE" {
                "DIRECT".to_owned()
            } else {
                chosen
            };
        }
        if self.rematch_nodes.contains(&current) {
            result.path.clear();
            result.group = None;
            result.reason = Some("unsupported");
            return result;
        }
        if self.terminals.contains(&current)
            || (self.runtime_groups_provided && !result.path.is_empty())
        {
            result.path.push(current);
        } else if !self.proxy_providers_present && self.omitted_nodes.contains(&current) {
            result.path.push("REJECT".to_owned());
        } else {
            result.reason = Some("dynamic");
        }
        result
    }
}

fn load_cached_geodata(
    data_dir: &Path,
    root: &crate::config::yaml::Mapping,
    lines: &[String],
    disabled: &HashSet<usize>,
    sub_rule_programs: &[Option<Vec<String>>],
    sub_rule_ids: &HashMap<String, SubRuleId>,
) -> Option<GeoData> {
    let mut specs = Vec::new();
    let resolve = |raw: &str| -> crate::Result<RuleAction> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "MATCH" {
            return Err(crate::VoleError::InvalidConfig(
                "invalid rule target".into(),
            ));
        }
        Ok(match trimmed {
            "DIRECT" | "COMPATIBLE" => RuleAction::Direct,
            "REJECT" => RuleAction::Reject,
            "REJECT-DROP" => RuleAction::RejectDrop,
            _ => RuleAction::Route(RouteTargetId::Proxy(ProxyId::new(0).expect("proxy id"))),
        })
    };
    for (index, line) in lines.iter().enumerate() {
        if disabled.contains(&index) {
            continue;
        }
        if let Ok(spec) = parse_program_rule(line, &resolve, sub_rule_ids) {
            specs.push(spec);
        }
    }
    for program in sub_rule_programs.iter().flatten() {
        for line in program {
            if let Ok(spec) = parse_program_rule(line, &resolve, sub_rule_ids) {
                specs.push(spec);
            }
        }
    }
    if specs.is_empty() {
        return None;
    }
    let mut requirements = GeoRequirements::collect(&[], &[]).ok()?;
    for spec in &specs {
        if let Ok(req) = GeoRequirements::collect(std::slice::from_ref(spec), &[]) {
            let _ = requirements.extend(&req);
        }
    }
    if requirements.is_empty() {
        return None;
    }
    let geodata_mode = root
        .get("geodata-mode")
        .and_then(YamlValue::as_bool)
        .unwrap_or(false);
    let mut urls = GeoDataUrls::default();
    if let Some(YamlValue::Mapping(geox)) = root.get("geox-url") {
        if let Some(value) = geox
            .get("geosite")
            .and_then(YamlValue::as_str)
            .filter(|v| !v.is_empty())
        {
            urls.geosite = value.to_owned();
        }
        if let Some(value) = geox
            .get("geoip")
            .and_then(YamlValue::as_str)
            .filter(|v| !v.is_empty())
        {
            urls.geoip = value.to_owned();
        }
        if let Some(value) = geox
            .get("mmdb")
            .and_then(YamlValue::as_str)
            .filter(|v| !v.is_empty())
        {
            urls.mmdb = value.to_owned();
        }
        if let Some(value) = geox
            .get("asn")
            .and_then(YamlValue::as_str)
            .filter(|v| !v.is_empty())
        {
            urls.asn = value.to_owned();
        }
    }
    let requirements = requirements
        .with_geodata_mode(geodata_mode)
        .with_sources(Some(Arc::new(urls)));
    let loaded = GeoData::load_readonly_cached(data_dir, &requirements);
    (!loaded.is_empty()).then_some(loaded)
}

fn is_builtin_group_member(name: &str) -> bool {
    matches!(
        name,
        "DIRECT" | "COMPATIBLE" | "REJECT" | "REJECT-DROP" | "PASS" | "PASS-RULE"
    )
}

fn collect_declared_group_names(root: &crate::config::yaml::Mapping) -> HashSet<String> {
    let mut names = HashSet::new();
    if let Some(YamlValue::Sequence(items)) = root.get("proxy-groups") {
        for item in items {
            if let Some(name) = item.get("name").and_then(YamlValue::as_str) {
                names.insert(name.to_owned());
            }
        }
    }
    names
}

fn has_proxy_providers(root: &crate::config::yaml::Mapping) -> bool {
    root.get("proxy-providers")
        .and_then(YamlValue::as_mapping)
        .is_some_and(|map| !map.is_empty())
}

struct ExtractedProxies {
    nodes: Vec<String>,
    rematch_nodes: HashSet<String>,
    omitted_nodes: HashSet<String>,
    had_omissions: bool,
}

fn extract_proxies(
    root: &crate::config::yaml::Mapping,
    group_names: &HashSet<String>,
) -> ExtractedProxies {
    let mut kept: Vec<&YamlValue> = Vec::new();
    let mut omitted = HashSet::new();
    let mut had_omissions = false;
    if let Some(YamlValue::Sequence(items)) = root.get("proxies") {
        for item in items {
            if item
                .get("type")
                .and_then(YamlValue::as_str)
                .is_some_and(|kind| !outbound_type_supported(kind))
            {
                had_omissions = true;
                if let Some(name) = item
                    .get("name")
                    .and_then(YamlValue::as_str)
                    .filter(|v| !v.is_empty())
                {
                    omitted.insert(name.to_owned());
                }
                continue;
            }
            kept.push(item);
        }
    }

    // Transitively omit nodes whose dialer-proxy was omitted, matching ProviderTemplate.
    let mut omitted_indexes = HashSet::new();
    if !omitted.is_empty() {
        let mut remaining_names = HashMap::<&str, usize>::new();
        let mut dependents = HashMap::<&str, Vec<usize>>::new();
        for (index, node) in kept.iter().enumerate() {
            if let Some(name) = node
                .get("name")
                .and_then(YamlValue::as_str)
                .filter(|v| !v.is_empty())
            {
                *remaining_names.entry(name).or_default() += 1;
            }
            let kind = node.get("type").and_then(YamlValue::as_str);
            if kind.is_some_and(|kind| !matches!(kind, "direct" | "dns" | "reject" | "rematch"))
                && let Some(dialer) = node.get("dialer-proxy").and_then(YamlValue::as_str)
                && !dialer.is_empty()
            {
                dependents.entry(dialer).or_default().push(index);
            }
        }
        let can_be_omitted =
            |name: &str| !is_builtin_group_member(name) && !group_names.contains(name);
        omitted.retain(|name| can_be_omitted(name) && !remaining_names.contains_key(name.as_str()));
        let mut pending: Vec<String> = omitted.iter().cloned().collect();
        while let Some(omitted_dialer) = pending.pop() {
            for index in dependents
                .remove(omitted_dialer.as_str())
                .into_iter()
                .flatten()
            {
                omitted_indexes.insert(index);
                if let Some(name) = kept[index]
                    .get("name")
                    .and_then(YamlValue::as_str)
                    .filter(|v| !v.is_empty())
                {
                    let remaining = remaining_names.get_mut(name).expect("counted proxy name");
                    *remaining -= 1;
                    if *remaining == 0 && can_be_omitted(name) && omitted.insert(name.to_owned()) {
                        pending.push(name.to_owned());
                    }
                }
            }
        }
    }

    let mut nodes = Vec::new();
    let mut rematch_nodes = HashSet::new();
    for (index, item) in kept.into_iter().enumerate() {
        if omitted_indexes.contains(&index) {
            continue;
        }
        let Some(name) = item.get("name").and_then(YamlValue::as_str) else {
            continue;
        };
        nodes.push(name.to_owned());
        if item
            .get("type")
            .and_then(YamlValue::as_str)
            .is_some_and(|t| t.eq_ignore_ascii_case("rematch"))
        {
            rematch_nodes.insert(name.to_owned());
        }
    }

    ExtractedProxies {
        nodes,
        rematch_nodes,
        omitted_nodes: omitted,
        had_omissions,
    }
}

fn extract_static_groups(
    root: &crate::config::yaml::Mapping,
    nodes: &[String],
    declared_groups: &HashSet<String>,
    had_omissions: bool,
    proxy_providers_present: bool,
    choices: &HashMap<String, String>,
) -> HashMap<String, RuntimeGroup> {
    let mut groups = HashMap::new();
    let mut declarations = Vec::new();
    let node_set: HashSet<&str> = nodes.iter().map(String::as_str).collect();
    if let Some(YamlValue::Sequence(items)) = root.get("proxy-groups") {
        for item in items {
            let (Some(name), Some(kind)) = (
                item.get("name").and_then(YamlValue::as_str),
                item.get("type").and_then(YamlValue::as_str),
            ) else {
                continue;
            };
            let hidden = item.get("hidden").and_then(YamlValue::as_bool) == Some(true);
            if !hidden {
                declarations.push(name.to_owned());
            }
            let mut raw_members: Vec<String> = item
                .get("proxies")
                .and_then(YamlValue::as_sequence)
                .map(|seq| {
                    seq.iter()
                        .filter_map(YamlValue::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let include_all = item.get("include-all").and_then(YamlValue::as_bool) == Some(true);
            let all_proxies = include_all
                || item.get("include-all-proxies").and_then(YamlValue::as_bool) == Some(true);
            if all_proxies {
                for node in nodes {
                    if !raw_members.contains(node) {
                        raw_members.push(node.clone());
                    }
                }
            }
            let mut filtered = item.get("filter").is_some()
                || item.get("exclude-filter").is_some()
                || item
                    .get("exclude-type")
                    .is_some_and(|value| !value.is_null() && value.as_str() != Some(""))
                || item.get("use").is_some()
                || (include_all && proxy_providers_present)
                || item
                    .get("include-all-providers")
                    .and_then(YamlValue::as_bool)
                    == Some(true);
            let mut members = Vec::with_capacity(raw_members.len());
            if !filtered {
                let mut missing_member = false;
                for member in raw_members {
                    if node_set.contains(member.as_str())
                        || declared_groups.contains(member.as_str())
                        || is_builtin_group_member(&member)
                    {
                        members.push(member);
                    } else if proxy_providers_present {
                        // A member absent from static proxies may still come from a proxy-provider.
                        filtered = true;
                        members.clear();
                        break;
                    } else {
                        missing_member = true;
                    }
                }
                if !filtered && members.is_empty() {
                    let raw_fallback = item
                        .get("empty-fallback")
                        .and_then(YamlValue::as_str)
                        .filter(|value| !value.is_empty());
                    let explicit_fallback = raw_fallback.is_some();
                    let fallback = raw_fallback.unwrap_or("COMPATIBLE");
                    let valid_fallback =
                        is_builtin_group_member(fallback) || node_set.contains(fallback);
                    if !missing_member && !explicit_fallback && all_proxies && had_omissions {
                        missing_member = true;
                    }
                    if valid_fallback && (explicit_fallback || !missing_member) {
                        members.push(fallback.to_owned());
                    } else {
                        members.push("REJECT".to_owned());
                    }
                }
            }
            let selected = choices.get(name).cloned().or_else(|| {
                item.get("default-selected")
                    .and_then(YamlValue::as_str)
                    .map(str::to_owned)
            });
            groups.insert(
                name.to_owned(),
                RuntimeGroup {
                    kind: kind.to_ascii_lowercase(),
                    members,
                    selected,
                    hidden,
                    has_providers: filtered,
                },
            );
        }
    }
    if !groups.contains_key("GLOBAL") {
        let mut members = Vec::with_capacity(declarations.len() + nodes.len());
        members.extend(declarations);
        members.extend(nodes.iter().cloned());
        if members.is_empty() {
            members.push("DIRECT".to_owned());
        }
        groups.insert(
            "GLOBAL".to_owned(),
            RuntimeGroup {
                kind: "select".to_owned(),
                members,
                selected: choices.get("GLOBAL").cloned(),
                hidden: false,
                has_providers: false,
            },
        );
    }
    groups
}

fn raw_rule_parts(line: &str) -> (String, String) {
    let Some((kind_raw, rest)) = line.split_once(',') else {
        return (line.trim().to_ascii_uppercase(), String::new());
    };
    let kind = kind_raw.trim().to_ascii_uppercase();
    if kind == "MATCH" {
        return (kind, String::new());
    }
    let payload = if matches!(
        kind.as_str(),
        "AND"
            | "OR"
            | "NOT"
            | "SUB-RULE"
            | "DOMAIN-REGEX"
            | "PROCESS-NAME-REGEX"
            | "PROCESS-PATH-REGEX"
    ) {
        rest.rsplit_once(',').map_or(rest.trim(), |(p, _)| p.trim())
    } else {
        rest.split(',').next().unwrap_or("").trim()
    };
    (kind, payload.to_owned())
}

fn raw_canonical_target(line: &str) -> &str {
    let Some((kind_raw, rest)) = line.split_once(',') else {
        return "";
    };
    let kind = kind_raw.trim();
    let target = if kind.eq_ignore_ascii_case("MATCH") {
        rest.split(',').next().unwrap_or("").trim()
    } else if matches!(
        kind.to_ascii_uppercase().as_str(),
        "AND"
            | "OR"
            | "NOT"
            | "SUB-RULE"
            | "DOMAIN-REGEX"
            | "PROCESS-NAME-REGEX"
            | "PROCESS-PATH-REGEX"
    ) {
        rest.rsplit_once(',').map_or("", |(_, t)| t.trim())
    } else {
        rest.split(',').nth(1).map_or("", str::trim)
    };
    if target == "COMPATIBLE" {
        "DIRECT"
    } else {
        target
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eval(host: &str, yaml: &str) -> ExplainRouteResult {
        explain_route(ExplainRoutePayload {
            host: host.to_owned(),
            config_yaml: yaml.to_owned(),
            mode: None,
            active_config_yaml: None,
            disabled: Vec::new(),
            runtime_targets: None,
            groups: None,
            choices: HashMap::new(),
            delays: HashMap::new(),
            data_dir: None,
        })
        .unwrap()
    }

    #[test]
    fn normalizes_urls_ipv6_idn_and_rejects_invalid_hosts() {
        assert_eq!(
            normalize_lookup_host(" https://ExAmPlE.com.:8443/my/path ")
                .unwrap()
                .as_str(),
            "example.com"
        );
        assert_eq!(
            normalize_lookup_host("2001:0db8::1").unwrap().as_str(),
            "2001:db8::1"
        );
        assert_eq!(
            normalize_lookup_host("[2001:db8::1]:443").unwrap().as_str(),
            "2001:db8::1"
        );
        assert_eq!(
            normalize_lookup_host("例子.测试").unwrap().as_str(),
            "xn--fsqu00a.xn--0zwm56d"
        );
        for invalid in [
            "",
            "https://user:password@example.com",
            "bad domain",
            "127.1",
            "0177.0.0.1",
            "ftp://x",
            "192.168.999.0",
            "fe80::1%en0",
        ] {
            assert!(
                normalize_lookup_host(invalid).is_none(),
                "expected invalid: {invalid}"
            );
        }
    }

    #[test]
    fn ordered_domains_disabled_pass_and_malformed_yaml() {
        let domains = "\
rules:
  - DOMAIN,example.com,PASS
  - DOMAIN-SUFFIX,example.com,DIRECT
  - DOMAIN-KEYWORD,example,REJECT
  - MATCH,DIRECT
";
        assert_eq!(eval("example.com", domains).rule_index, Some(1));
        assert_eq!(eval("sub.example.com", domains).rule_index, Some(1));
        assert_eq!(eval("notexample.com", domains).rule_index, Some(2));
        let disabled = explain_route(ExplainRoutePayload {
            host: "example.com".into(),
            config_yaml: domains.into(),
            mode: Some("rule".into()),
            active_config_yaml: None,
            disabled: vec![1],
            runtime_targets: Some(vec![
                "PASS".into(),
                "DIRECT".into(),
                "REJECT".into(),
                "DIRECT".into(),
            ]),
            groups: None,
            choices: HashMap::new(),
            delays: HashMap::new(),
            data_dir: None,
        })
        .unwrap();
        assert_eq!(disabled.rule_index, Some(2));
        assert_eq!(
            eval("example.com", "rules: ['MATCH,PASS-RULE']").path,
            ["REJECT"]
        );
        assert_eq!(eval("example.com", "rules: []").reason, Some("noMatch"));
        assert_eq!(
            eval("example.com", "rules: malformed").reason,
            Some("unsupported")
        );
        assert_eq!(
            eval("example.com", ": invalid: [").reason,
            Some("unsupported")
        );
        // Stale runtime targets rejected
        let stale = explain_route(ExplainRoutePayload {
            host: "example.com".into(),
            config_yaml: "rules: ['MATCH,DIRECT']".into(),
            mode: Some("rule".into()),
            active_config_yaml: None,
            disabled: vec![1],
            runtime_targets: Some(vec!["PASS".into(), "DIRECT".into()]),
            groups: None,
            choices: HashMap::new(),
            delays: HashMap::new(),
            data_dir: None,
        })
        .unwrap();
        assert_eq!(stale.reason, Some("unsupported"));
    }

    #[test]
    fn ip_prefixes_wildcard_regex_lan_and_uncertain_stops() {
        let prefixes = "\
rules:
  - IP-CIDR,10.0.0.0/9,DIRECT,no-resolve
  - IP-CIDR6,2001:db8::/32,DIRECT,no-resolve
  - DOMAIN-WILDCARD,*.wild.test,REJECT
  - DOMAIN-REGEX,^re-[0-9]+\\.test$,DIRECT
  - MATCH,REJECT
";
        assert_eq!(eval("10.127.255.255", prefixes).rule_index, Some(0));
        assert_eq!(eval("10.128.0.1", prefixes).rule_index, Some(4));
        assert_eq!(eval("2001:db8::1", prefixes).rule_index, Some(1));
        assert_eq!(eval("2001:db9::1", prefixes).rule_index, Some(4));
        assert_eq!(eval("a.wild.test", prefixes).rule_index, Some(2));
        assert_eq!(eval("re-42.test", prefixes).rule_index, Some(3));
        assert_eq!(eval("example.com", prefixes).rule_index, Some(4));

        for (rule, reason) in [
            ("GEOSITE,cn,DIRECT", "external"),
            ("RULE-SET,local,DIRECT", "external"),
            ("IP-CIDR,10.0.0.0/8,DIRECT", "dns"),
            ("GEOIP,cn,DIRECT", "dns"),
            ("PROCESS-NAME,app,DIRECT", "unsupported"),
            ("GEOIP,CN,DIRECT,src,no-resolve", "unsupported"),
            ("IP-CIDR,192.168.0.0/16,DIRECT,src", "unsupported"),
        ] {
            let res = eval("example.com", &format!("rules: ['{rule}', 'MATCH,REJECT']"));
            assert_eq!(res.rule_index, Some(0), "{rule}");
            assert_eq!(res.reason, Some(reason), "{rule}");
            assert!(res.path.is_empty(), "{rule}");
        }

        // Built-in GEOIP,LAN & trailing dots & IDN & COMPATIBLE
        assert_eq!(
            eval("192.168.1.5", "rules: ['GEOIP,LAN,DIRECT','MATCH,REJECT']").rule_index,
            Some(0)
        );
        assert_eq!(
            eval(
                "::ffff:10.0.0.1",
                "rules: ['GEOIP,LAN,DIRECT','MATCH,REJECT']"
            )
            .rule_index,
            Some(0)
        );
        assert_eq!(
            eval("1.1.1.1", "rules: ['GEOIP,LAN,DIRECT','MATCH,REJECT']").rule_index,
            Some(1)
        );
        assert_eq!(
            eval("1.1.1.1", "rules: ['GEOIP,!LAN,REJECT','MATCH,DIRECT']").rule_index,
            Some(0)
        );
        assert_eq!(
            eval(
                "example.com",
                "rules: ['GEOIP,LAN,DIRECT,no-resolve','MATCH,REJECT']"
            )
            .rule_index,
            Some(1)
        );
        assert_eq!(
            eval("example.com", "rules: ['GEOIP,LAN,DIRECT','MATCH,REJECT']").reason,
            Some("dns")
        );
        assert_eq!(
            eval(
                "example.com",
                "rules: ['DOMAIN,example.com.,REJECT','MATCH,DIRECT']"
            )
            .rule_index,
            Some(0)
        );
        assert_eq!(
            eval(
                "例子.测试",
                "rules: ['DOMAIN,例子.测试,REJECT','MATCH,DIRECT']"
            )
            .rule_index,
            Some(0)
        );
        assert_eq!(
            eval("example.com", "rules: ['MATCH,COMPATIBLE']").path,
            ["DIRECT"]
        );
    }

    #[test]
    fn groups_delays_modes_rematch_and_subrules() {
        let proxy = "\
proxies:
  - {name: a, type: ss}
  - {name: b, type: ss}
  - {name: jump, type: rematch}
proxy-groups:
  - {name: pick, type: select, proxies: [auto, DIRECT]}
  - {name: auto, type: url-test, proxies: [a, b]}
  - {name: spread, type: load-balance, proxies: [a, b]}
rules:
  - MATCH,pick
";
        let unmeasured = eval("example.com", proxy);
        assert_eq!(unmeasured.path, ["pick", "auto"]);
        assert_eq!(unmeasured.reason, Some("dynamic"));

        let measured = explain_route(ExplainRoutePayload {
            host: "example.com".into(),
            config_yaml: proxy.into(),
            mode: None,
            active_config_yaml: None,
            disabled: Vec::new(),
            runtime_targets: None,
            groups: None,
            choices: HashMap::new(),
            delays: HashMap::from([("a".into(), 90), ("b".into(), 30)]),
            data_dir: None,
        })
        .unwrap();
        assert_eq!(measured.path, ["pick", "auto", "b"]);
        assert_eq!(measured.reason, None);
        assert_eq!(measured.group.as_deref(), Some("pick"));

        let rematch = eval("example.com", &proxy.replace("MATCH,pick", "MATCH,jump"));
        assert_eq!(rematch.reason, Some("unsupported"));
        assert!(rematch.path.is_empty());

        // Candidate changed mode overrides active mode
        let changed = explain_route(ExplainRoutePayload {
            host: "example.com".into(),
            config_yaml: format!("mode: direct\n{proxy}"),
            mode: Some("global".into()),
            active_config_yaml: Some(proxy.into()),
            disabled: Vec::new(),
            runtime_targets: None,
            groups: None,
            choices: HashMap::new(),
            delays: HashMap::new(),
            data_dir: None,
        })
        .unwrap();
        assert_eq!(changed.mode, "direct");
        assert_eq!(changed.path, ["DIRECT"]);

        // Sub-rules with PASS escaping to outer rule and PASS-RULE advancing inside sub-rule
        let subrule_yaml = "\
proxies: [{name: Exit, type: ss}]
sub-rules:
  vole-smart-override:
    - DOMAIN-SUFFIX,corp.example.com,DIRECT
    - DOMAIN-SUFFIX,mytool.cn,PASS
    - DOMAIN-SUFFIX,ads.tracker.io,REJECT
    - GEOSITE,CN,DIRECT
  outer:
    - SUB-RULE,(DOMAIN-SUFFIX,escape.test),inner
    - MATCH,REJECT
  inner:
    - DOMAIN,skip.escape.test,PASS-RULE
    - DOMAIN,skip.escape.test,DIRECT
    - MATCH,PASS
rules:
  - SUB-RULE,(OR,((NETWORK,TCP),(NETWORK,UDP))),vole-smart-override
  - SUB-RULE,(OR,((NETWORK,TCP),(NETWORK,UDP))),outer
  - MATCH,Exit
";
        let direct = eval("corp.example.com", subrule_yaml);
        assert_eq!(direct.rule_index, Some(0));
        assert_eq!(direct.path, ["DIRECT"]);

        let escaped = eval("mytool.cn", subrule_yaml);
        assert_eq!(escaped.rule_index, Some(1)); // enters outer -> MATCH,REJECT
        assert_eq!(escaped.path, ["REJECT"]);

        let uncertain = eval("other.example.com", subrule_yaml);
        assert_eq!(uncertain.rule_index, Some(0));
        assert_eq!(uncertain.reason, Some("external"));

        let nested_escape = explain_route(ExplainRoutePayload {
            host: "go.escape.test".into(),
            config_yaml: subrule_yaml.into(),
            mode: None,
            active_config_yaml: None,
            disabled: vec![0],
            runtime_targets: None,
            groups: None,
            choices: HashMap::new(),
            delays: HashMap::new(),
            data_dir: None,
        })
        .unwrap();
        assert_eq!(nested_escape.rule_index, Some(2));
        assert_eq!(nested_escape.path, ["Exit"]);

        let pass_rule = explain_route(ExplainRoutePayload {
            host: "skip.escape.test".into(),
            config_yaml: subrule_yaml.into(),
            mode: None,
            active_config_yaml: None,
            disabled: vec![0],
            runtime_targets: None,
            groups: None,
            choices: HashMap::new(),
            delays: HashMap::new(),
            data_dir: None,
        })
        .unwrap();
        assert_eq!(pass_rule.rule_index, Some(1));
        assert_eq!(pass_rule.path, ["DIRECT"]);

        // Protocol-dependent SUB-RULE stays unsupported
        let tcp_only = eval(
            "example.com",
            "proxies: [{name: Exit, type: ss}]\nsub-rules: {outer: ['MATCH,DIRECT']}\nrules: ['SUB-RULE,(NETWORK,TCP),outer','MATCH,Exit']",
        );
        assert_eq!(tcp_only.reason, Some("unsupported"));

        // Static groups using exclude-type are treated as dynamic when runtime groups are absent.
        let excluded_type = eval(
            "example.com",
            "proxies:\n  - {name: socks-node, type: socks5}\n  - {name: http-node, type: http}\nproxy-groups:\n  - {name: Pick, type: select, proxies: [socks-node, http-node], exclude-type: socks5}\nrules: ['MATCH,Pick']",
        );
        assert_eq!(excluded_type.path, ["Pick"]);
        assert_eq!(excluded_type.reason, Some("dynamic"));

        // Unsupported proxy protocols and their dialer-proxy dependents are omitted before resolving groups.
        let omitted_member = eval(
            "example.com",
            "proxies:\n  - {name: legacy, type: ssr}\n  - {name: chained, type: ss, dialer-proxy: legacy}\nproxy-groups:\n  - {name: selector, type: select, proxies: [legacy, chained, DIRECT]}\nrules: ['MATCH,selector']",
        );
        assert_eq!(omitted_member.path, ["selector", "DIRECT"]);
        assert_eq!(omitted_member.reason, None);

        // Groups whose only members were omitted fall back to REJECT unless empty-fallback is explicit.
        let omitted_only = eval(
            "example.com",
            "proxies:\n  - {name: legacy, type: ssr}\nproxy-groups:\n  - {name: selector, type: select, proxies: [legacy]}\nrules: ['MATCH,selector']",
        );
        assert_eq!(omitted_only.path, ["selector", "REJECT"]);
        assert_eq!(omitted_only.reason, None);

        let omitted_direct_rule = eval(
            "example.com",
            "proxies:\n  - {name: legacy, type: ssr}\nrules: ['MATCH,legacy']",
        );
        assert_eq!(omitted_direct_rule.path, ["REJECT"]);
        assert_eq!(omitted_direct_rule.reason, None);

        // When proxy-providers are declared, an unresolved static member may come from a provider.
        let provider_shadow = eval(
            "example.com",
            "proxies:\n  - {name: legacy, type: ssr}\nproxy-providers:\n  sub: {type: inline, payload: []}\nproxy-groups:\n  - {name: selector, type: select, proxies: [legacy, DIRECT]}\nrules: ['MATCH,selector']",
        );
        assert_eq!(provider_shadow.path, ["selector"]);
        assert_eq!(provider_shadow.reason, Some("dynamic"));

        // include-all pulls in proxy-providers too, so it must resolve dynamically when providers exist.
        let include_all_provider = eval(
            "example.com",
            "proxy-providers:\n  sub:\n    type: inline\n    payload:\n      - {name: remote, type: ss}\nproxy-groups:\n  - {name: pick, type: select, include-all: true}\nrules: ['MATCH,pick']",
        );
        assert_eq!(include_all_provider.path, ["pick"]);
        assert_eq!(include_all_provider.reason, Some("dynamic"));

        // Without proxy-providers, include-all still resolves statically from declared proxies.
        let include_all_static = eval(
            "example.com",
            "proxies:\n  - {name: local, type: ss}\nproxy-groups:\n  - {name: pick, type: select, include-all: true}\nrules: ['MATCH,pick']",
        );
        assert_eq!(include_all_static.path, ["pick", "local"]);
        assert_eq!(include_all_static.reason, None);

        // Generated GLOBAL orders visible declared groups before static proxies and omits DIRECT/REJECT.
        let global_default = explain_route(ExplainRoutePayload {
            host: "example.com".into(),
            config_yaml: "mode: global\nproxies:\n  - {name: node-a, type: ss}\nproxy-groups:\n  - {name: hidden-g, type: select, proxies: [DIRECT], hidden: true}\n  - {name: PROXY, type: select, proxies: [node-a]}\n".into(),
            mode: Some("global".into()),
            active_config_yaml: None,
            disabled: Vec::new(),
            runtime_targets: None,
            groups: None,
            choices: HashMap::new(),
            delays: HashMap::new(),
            data_dir: None,
        })
        .unwrap();
        assert_eq!(global_default.path, ["GLOBAL", "PROXY", "node-a"]);
        assert_eq!(global_default.reason, None);

        // Empty config falls back to DIRECT for generated GLOBAL.
        let global_empty = explain_route(ExplainRoutePayload {
            host: "example.com".into(),
            config_yaml: "mode: global\n".into(),
            mode: Some("global".into()),
            active_config_yaml: None,
            disabled: Vec::new(),
            runtime_targets: None,
            groups: None,
            choices: HashMap::new(),
            delays: HashMap::new(),
            data_dir: None,
        })
        .unwrap();
        assert_eq!(global_empty.path, ["GLOBAL", "DIRECT"]);
        assert_eq!(global_empty.reason, None);

        // Explicit YAML GLOBAL is preserved verbatim.
        let global_explicit = explain_route(ExplainRoutePayload {
            host: "example.com".into(),
            config_yaml: "mode: global\nproxies:\n  - {name: node-a, type: ss}\nproxy-groups:\n  - {name: GLOBAL, type: select, proxies: [REJECT, node-a]}\n".into(),
            mode: Some("global".into()),
            active_config_yaml: None,
            disabled: Vec::new(),
            runtime_targets: None,
            groups: None,
            choices: HashMap::new(),
            delays: HashMap::new(),
            data_dir: None,
        })
        .unwrap();
        assert_eq!(global_explicit.path, ["GLOBAL", "REJECT"]);
        assert_eq!(global_explicit.reason, None);
    }

    fn varint(mut value: u64) -> Vec<u8> {
        let mut output = Vec::new();
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            output.push(byte);
            if value == 0 {
                return output;
            }
        }
    }

    fn field_varint(field: u32, value: u64) -> Vec<u8> {
        let mut output = varint(u64::from(field) << 3);
        output.extend(varint(value));
        output
    }

    fn field_bytes(field: u32, value: &[u8]) -> Vec<u8> {
        let mut output = varint((u64::from(field) << 3) | 2);
        output.extend(varint(value.len() as u64));
        output.extend(value);
        output
    }

    fn build_geosite_dat(code: &str, domain_suffix: &str) -> Vec<u8> {
        let mut domain_rec = field_varint(1, 2); // Domain suffix
        domain_rec.extend(field_bytes(2, domain_suffix.as_bytes()));
        let mut site_rec = field_bytes(1, code.as_bytes());
        site_rec.extend(field_bytes(2, &domain_rec));
        field_bytes(1, &site_rec)
    }

    fn build_geoip_dat(code: &str, ipv4: [u8; 4], prefix: u64) -> Vec<u8> {
        let mut cidr_rec = field_bytes(1, &ipv4);
        cidr_rec.extend(field_varint(2, prefix));
        let mut entry = field_bytes(1, code.as_bytes());
        entry.extend(field_bytes(2, &cidr_rec));
        field_bytes(1, &entry)
    }

    #[test]
    fn offline_cached_geodata_resolves_geosite_geoip_mmdb_dat_and_asn_readonly() {
        let dir = tempfile::tempdir().unwrap();
        let geodata_dir = dir.path().join("geodata");
        std::fs::create_dir_all(&geodata_dir).unwrap();

        // Pre-seeded GeoSite DAT, Country MMDB, and ASN MMDB fixtures
        std::fs::write(
            geodata_dir.join("geosite.dat"),
            build_geosite_dat("cn", "cn.example"),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("Country.mmdb"),
            include_bytes!("../../tests/fixtures/geodata/Country-Test.mmdb"),
        )
        .unwrap();
        std::fs::write(
            geodata_dir.join("ASN.mmdb"),
            include_bytes!("../../tests/fixtures/geodata/GeoLite2-ASN-Test.mmdb"),
        )
        .unwrap();

        let yaml = "\
rules:
  - GEOSITE,cn,DIRECT
  - IP-ASN,6730,DIRECT
  - IP-ASN,15169,DIRECT
  - GEOIP,CN,REJECT
  - MATCH,DIRECT
";
        let run = |host: &str, config: &str, data_dir: Option<&Path>| {
            explain_route(ExplainRoutePayload {
                host: host.into(),
                config_yaml: config.into(),
                mode: None,
                active_config_yaml: None,
                disabled: Vec::new(),
                runtime_targets: None,
                groups: None,
                choices: HashMap::new(),
                delays: HashMap::new(),
                data_dir: data_dir.map(|p| InvokePath::from(p.to_path_buf())),
            })
            .unwrap()
        };

        // Without dataDir, GEOSITE stops at external
        let no_dir = run("sub.cn.example", yaml, None);
        assert_eq!(no_dir.rule_index, Some(0));
        assert_eq!(no_dir.reason, Some("external"));

        // With cached dataDir, GEOSITE matches cn.example locally
        let matched_site = run("sub.cn.example", yaml, Some(dir.path()));
        assert_eq!(matched_site.rule_index, Some(0));
        assert_eq!(matched_site.path, ["DIRECT"]);
        assert_eq!(matched_site.reason, None);

        // Non-matching domain passes GEOSITE, then stops at IP-ASN (requires DNS without no-resolve)
        let missed_site = run("other.example", yaml, Some(dir.path()));
        assert_eq!(missed_site.rule_index, Some(1));
        assert_eq!(missed_site.reason, Some("dns"));

        // IP targets resolve IP-ASN (ASN MMDB) and GEOIP (Country MMDB) locally
        let matched_asn_v6 = run("2001:1700::1", yaml, Some(dir.path()));
        assert_eq!(matched_asn_v6.rule_index, Some(1));
        assert_eq!(matched_asn_v6.path, ["DIRECT"]);
        assert_eq!(matched_asn_v6.reason, None);

        let matched_asn_v4 = run("1.0.0.1", yaml, Some(dir.path()));
        assert_eq!(matched_asn_v4.rule_index, Some(2));
        assert_eq!(matched_asn_v4.path, ["DIRECT"]);
        assert_eq!(matched_asn_v4.reason, None);

        // 1.2.3.4 misses ASN 6730/15169 and matches GEOIP,CN in Country-Test.mmdb
        let matched_geoip = run("1.2.3.4", yaml, Some(dir.path()));
        assert_eq!(matched_geoip.rule_index, Some(3));
        assert_eq!(matched_geoip.path, ["REJECT"]);
        assert_eq!(matched_geoip.reason, None);

        // Disabling rule 2 lets 1.0.0.1 fall through to GEOIP,CN
        let disabled_asn = explain_route(ExplainRoutePayload {
            host: "1.0.0.1".into(),
            config_yaml: yaml.into(),
            mode: None,
            active_config_yaml: None,
            disabled: vec![2],
            runtime_targets: None,
            groups: None,
            choices: HashMap::new(),
            delays: HashMap::new(),
            data_dir: Some(InvokePath::from(dir.path().to_path_buf())),
        })
        .unwrap();
        assert_eq!(disabled_asn.rule_index, Some(3));
        assert_eq!(disabled_asn.path, ["REJECT"]);
        assert_eq!(disabled_asn.reason, None);

        // 8000::1 misses ASN and GEOIP,CN -> MATCH,DIRECT
        let missed_all_ip = run("8000::1", yaml, Some(dir.path()));
        assert_eq!(missed_all_ip.rule_index, Some(4));
        assert_eq!(missed_all_ip.path, ["DIRECT"]);
        assert_eq!(missed_all_ip.reason, None);

        // geodata-mode: true uses cached geoip.dat
        std::fs::write(
            geodata_dir.join("geoip.dat"),
            build_geoip_dat("cn", [203, 0, 113, 0], 24),
        )
        .unwrap();
        let dat_yaml = "geodata-mode: true\nrules:\n  - GEOIP,CN,DIRECT\n  - MATCH,REJECT\n";
        let dat_hit = run("203.0.113.42", dat_yaml, Some(dir.path()));
        assert_eq!(dat_hit.rule_index, Some(0));
        assert_eq!(dat_hit.path, ["DIRECT"]);
        assert_eq!(dat_hit.reason, None);

        // Downloaded hashed cache layout under geodata/<slot>/<sha256(url)>/<file>
        let hashed_root = tempfile::tempdir().unwrap();
        let custom_url = "https://assets.example.test/custom-geosite.dat";
        let digest = {
            use sha2::{Digest, Sha256};
            let mut out = String::with_capacity(64);
            for byte in Sha256::digest(custom_url.as_bytes()) {
                use std::fmt::Write as _;
                let _ = write!(&mut out, "{byte:02x}");
            }
            out
        };
        let slot_dir = hashed_root.path().join("geodata/geosite").join(&digest);
        std::fs::create_dir_all(&slot_dir).unwrap();
        std::fs::write(
            slot_dir.join("geosite.dat"),
            build_geosite_dat("custom", "hashed.example"),
        )
        .unwrap();
        let hashed_yaml = format!(
            "geox-url:\n  geosite: {custom_url}\nrules:\n  - GEOSITE,custom,DIRECT\n  - MATCH,REJECT\n"
        );
        let hashed_hit = run("app.hashed.example", &hashed_yaml, Some(hashed_root.path()));
        assert_eq!(hashed_hit.rule_index, Some(0));
        assert_eq!(hashed_hit.path, ["DIRECT"]);
        assert_eq!(hashed_hit.reason, None);
        // Read-only guarantee: no lock or state files created
        assert!(!hashed_root.path().join("geodata/state.json").exists());
        assert!(!hashed_root.path().join("geodata/update.lock").exists());
        assert!(!slot_dir.join("use.lock").exists());

        // Missing dataDir does not create directories and falls back to external
        let absent = dir.path().join("does-not-exist");
        let missing = run("sub.cn.example", yaml, Some(&absent));
        assert_eq!(missing.reason, Some("external"));
        assert!(!absent.exists());

        // Empty dataDir is rejected as invalid request
        let empty_err = explain_route(ExplainRoutePayload {
            host: "example.com".into(),
            config_yaml: "rules: ['MATCH,DIRECT']".into(),
            mode: None,
            active_config_yaml: None,
            disabled: Vec::new(),
            runtime_targets: None,
            groups: None,
            choices: HashMap::new(),
            delays: HashMap::new(),
            data_dir: Some(InvokePath::Text(String::new())),
        })
        .unwrap_err();
        assert!(empty_err.message.contains("dataDir is empty"));
    }
}
