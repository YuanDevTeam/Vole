//! Provider declarations and deterministic materialization of one resource generation.
use super::name_regex::{Budget, NameRegex};
use super::*;
use crate::config::yaml::{Mapping, Value};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::Arc,
};

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProviderType {
    Http,
    File,
    Inline,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleBehavior {
    Domain,
    Ipcidr,
    Classical,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleFormat {
    #[default]
    #[serde(alias = "")]
    Yaml,
    Text,
    Mrs,
}

#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct ProviderSpec {
    #[serde(skip)]
    pub(crate) age_identities: Option<crate::resource::age_provider::Identities>,
    #[serde(skip)]
    pub(super) compiled_override_exprs: Arc<[super::override_expr::Expr]>,
    #[serde(rename = "type")]
    pub kind: ProviderType,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub path_in_bundle: String,
    #[serde(default)]
    pub interval: u64,
    #[serde(default)]
    pub proxy: String,
    #[serde(default)]
    pub dialer_proxy: String,
    #[serde(default)]
    pub header: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub size_limit: u64,
    #[serde(default)]
    pub payload: Vec<Value>,
    #[serde(default)]
    pub health_check: HealthCheckConfig,
    pub behavior: Option<RuleBehavior>,
    #[serde(default)]
    pub format: RuleFormat,
    #[serde(default)]
    pub filter: String,
    #[serde(default)]
    pub exclude_filter: String,
    #[serde(default)]
    pub exclude_type: String,
    #[serde(default, rename = "override")]
    pub overrides: BTreeMap<String, Value>,
}
impl std::fmt::Debug for ProviderSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderSpec")
            .field("kind", &self.kind)
            .field("behavior", &self.behavior)
            .finish_non_exhaustive()
    }
}
impl ProviderSpec {
    fn validate(&mut self, is_rule: bool, patterns: &mut NamePatterns) -> Result<()> {
        self.overrides.retain(|key, _| {
            matches!(
                key.as_str(),
                "ip-version"
                    | "tfo"
                    | "mptcp"
                    | "interface-name"
                    | "routing-mark"
                    | "udp"
                    | "udp-over-tcp"
                    | "up"
                    | "down"
                    | "dialer-proxy"
                    | "skip-cert-verify"
                    | "name-cert-verify"
                    | "additional-prefix"
                    | "additional-suffix"
                    | "proxy-name"
                    | "override-expr"
            )
        });
        if is_rule != self.behavior.is_some() {
            return invalid(
                "rule providers require behavior; proxy providers do not accept behavior",
            );
        }
        if self.behavior == Some(RuleBehavior::Classical) && self.format == RuleFormat::Mrs {
            return invalid("classical providers do not support mrs");
        }
        if !is_rule && !self.path_in_bundle.is_empty() {
            return invalid("path-in-bundle is only supported by rule providers");
        }
        if is_rule
            && self.kind != ProviderType::Inline
            && !self.path_in_bundle.is_empty()
            && !crate::resource::bundle::valid_member(&self.path_in_bundle)
        {
            return invalid("invalid rule provider bundle member");
        }
        if !is_rule && self.format != RuleFormat::Yaml {
            return invalid("proxy providers use YAML");
        }
        if !self.dialer_proxy.is_empty() {
            validate_route_target_name(&self.dialer_proxy, "provider dialer-proxy")?;
        }
        match self.kind {
            ProviderType::Http => {
                let options = crate::resource::http::HttpOptions {
                    allow_http: true,
                    allow_ip: true,
                    ..Default::default()
                };
                crate::resource::http::parse_url(&self.url, &options).map_err(|_| {
                    VoleError::InvalidConfig(
                        "provider requires a valid absolute HTTP(S) URL".into(),
                    )
                })?;
            }
            ProviderType::File
                if self.path.is_empty() && !(is_rule && !self.path_in_bundle.is_empty()) =>
            {
                return invalid("file provider requires path");
            }
            _ => {}
        }
        self.health_check.validate()?;
        for pattern in filter_patterns(&self.filter).chain(filter_patterns(&self.exclude_filter)) {
            patterns.prepare(pattern)?;
        }
        validate_overrides(&self.overrides, patterns)?;
        // Validate request metadata even when the initial content comes from cache.
        crate::resource::http::validate_options(&crate::resource::http::HttpOptions {
            headers: self.headers(),
            ..Default::default()
        })
        .map_err(|_| VoleError::InvalidConfig("invalid provider header".into()))?;
        Ok(())
    }
    pub(crate) fn headers(&self) -> Vec<(String, String)> {
        self.header
            .iter()
            .flat_map(|(name, values)| {
                values
                    .iter()
                    .map(move |value| (name.clone(), value.clone()))
            })
            .collect()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ProviderTemplate {
    name_patterns: Arc<NamePatterns>,
    pub(crate) resource_paths: Arc<crate::resource::paths::ProviderPaths>,
    pub(crate) http_policy: Option<Arc<crate::http_processing::Policy>>,
    pub(crate) config_digest: Option<String>,
    pub(crate) raw_tun_mtu: Option<u16>,
    pub(crate) runtime_overrides: Option<super::live_update::RuntimeOverrides>,
    pub(crate) global_age_identities: Option<crate::resource::age_provider::Identities>,
    pub(super) base: Value,
    pub(super) identity_directory: Option<std::path::PathBuf>,
    pub proxies: Vec<(String, ProviderSpec)>,
    pub rules: Vec<(String, ProviderSpec)>,
}
impl std::fmt::Debug for ProviderTemplate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderTemplate")
            .field("proxies", &self.proxies.len())
            .field("rules", &self.rules.len())
            .finish_non_exhaustive()
    }
}
#[derive(Clone, PartialEq, Eq)]
pub enum ProviderContent {
    Proxies(Vec<Value>),
    Rules(Arc<RuleCollection>),
}
impl std::fmt::Debug for ProviderContent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Proxies(nodes) => f
                .debug_struct("Proxies")
                .field("count", &nodes.len())
                .finish(),
            Self::Rules(rules) => f
                .debug_struct("Rules")
                .field("count", &rules.len())
                .finish(),
        }
    }
}
pub type ProviderContents = BTreeMap<String, ProviderContent>;

impl ProviderTemplate {
    /// Concrete foreground defaults must survive provider re-materialization.
    /// This does not expose arbitrary overrides or write back the source document.
    #[cfg(any(feature = "invoke", test))]
    pub(crate) fn override_controller(
        &mut self,
        http: Option<std::net::SocketAddr>,
        tls: Option<std::net::SocketAddr>,
        unix: Option<&str>,
        mark: Option<u32>,
        secret: Option<&str>,
    ) {
        use zeroize::Zeroize as _;
        let base = self.base.as_mapping_mut().expect("validated mapping");
        for (key, value) in [
            ("external-controller", http.map(|value| value.to_string())),
            (
                "external-controller-tls",
                tls.map(|value| value.to_string()),
            ),
            ("external-controller-unix", unix.map(str::to_owned)),
            ("secret", secret.map(str::to_owned)),
        ] {
            if let Some(value) = value
                && let Some(Value::String(mut old)) = base.insert(key.into(), Value::String(value))
            {
                old.zeroize();
            }
        }
        if let Some(mark) = mark {
            base.insert(
                "external-controller-routing-mark".into(),
                Value::Number(mark.into()),
            );
        }
        if http.is_some() || tls.is_some() || unix.is_some() || mark.is_some() || secret.is_some() {
            let overrides = self.runtime_overrides.get_or_insert_with(Default::default);
            let controller = overrides.controller.get_or_insert_with(Default::default);
            if let Some(http) = http {
                controller.http = Some(http.to_string());
            }
            if let Some(tls) = tls {
                controller.tls = Some(tls.to_string());
            }
            if let Some(unix) = unix {
                controller.unix = Some(unix.to_owned());
            }
            if let Some(mark) = mark {
                controller.routing_mark = Some(mark);
            }
            if let Some(secret) = secret {
                controller.secret = Some(zeroize::Zeroizing::new(secret.to_owned()));
            }
        }
    }
    #[cfg(any(feature = "invoke", test))]
    pub(crate) fn controller_secret(&self) -> Option<&str> {
        self.base
            .get("secret")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
    }
    #[cfg(any(feature = "invoke", test))]
    pub(crate) fn controller_routing_mark(&self) -> u32 {
        self.base
            .get("external-controller-routing-mark")
            .and_then(Value::as_i64)
            .and_then(|value| super::normalize_controller_mark(value).ok())
            .unwrap_or_default()
    }
    #[cfg(any(feature = "invoke", test))]
    pub(crate) fn controller_cors(&self) -> super::ControllerCors {
        self.base
            .get("external-controller-cors")
            .map_or_else(Default::default, |value| {
                crate::config::yaml::from_value(value.clone()).expect("validated Controller CORS")
            })
    }
    pub(crate) fn request_user_agent(&self) -> String {
        self.base
            .get("global-ua")
            .and_then(Value::as_str)
            .map_or_else(super::default_global_ua, str::to_owned)
    }
    pub(super) fn extract(mut base: Value) -> Result<Self> {
        let map = base
            .as_mapping_mut()
            .ok_or_else(|| VoleError::InvalidConfig("configuration must be a mapping".into()))?;
        let mut expression_compilation = super::override_expr::CompileBudget::default();
        let mut name_patterns = NamePatterns::default();
        let mut take = |key: &str, is_rule| -> Result<Vec<(String, ProviderSpec)>> {
            let Some(value) = map.remove(key) else {
                return Ok(Vec::new());
            };
            let Value::Mapping(entries) = value else {
                return invalid("providers must be a mapping");
            };
            entries
                .into_iter()
                .map(|(name, mut spec)| {
                    let name = name
                        .as_str()
                        .filter(|name| !name.is_empty())
                        .ok_or_else(|| {
                            VoleError::InvalidConfig(
                                "provider name must be a nonempty string".into(),
                            )
                        })?
                        .to_owned();
                    let age = spec
                        .as_mapping_mut()
                        .and_then(|map| map.remove("age-secret-key"));
                    if is_rule && age.is_some() {
                        if let Some(Value::String(secret)) = age {
                            let _ = zeroize::Zeroizing::new(secret);
                        }
                        return invalid("rule providers do not accept age-secret-key");
                    }
                    let identities = age
                        .map(crate::resource::age_provider::Identities::from_value)
                        .transpose()?
                        .flatten();
                    if is_rule && let Some(fields) = spec.as_mapping_mut() {
                        for field in [
                            "dialer-proxy",
                            "exclude-filter",
                            "exclude-type",
                            "filter",
                            "health-check",
                            "override",
                        ] {
                            fields.remove(field);
                        }
                    }
                    let mut spec: ProviderSpec = crate::config::yaml::from_value(spec)
                        .map_err(|error| VoleError::InvalidConfig(error.to_string()))?;
                    spec.age_identities = identities;
                    spec.validate(is_rule, &mut name_patterns)?;
                    if let Some(expressions) = spec
                        .overrides
                        .get("override-expr")
                        .and_then(Value::as_sequence)
                    {
                        spec.compiled_override_exprs = expressions
                            .iter()
                            .map(|source| {
                                super::override_expr::Expr::parse_with_budget(
                                    source.as_str().expect("validated expression string"),
                                    &mut expression_compilation,
                                )
                            })
                            .collect::<Result<Vec<_>>>()?
                            .into();
                    }
                    Ok((name, spec))
                })
                .collect()
        };
        let proxies = take("proxy-providers", false)?;
        let rules = take("rule-providers", true)?;
        Ok(Self {
            name_patterns: Arc::new(name_patterns),
            resource_paths: Arc::new(crate::resource::paths::ProviderPaths::default()),
            http_policy: None,
            config_digest: None,
            raw_tun_mtu: None,
            runtime_overrides: None,
            global_age_identities: None,
            base,
            identity_directory: None,
            proxies,
            rules,
        })
    }
    pub(crate) fn key(is_rule: bool, name: &str) -> String {
        format!("{}/{name}", if is_rule { "rules" } else { "proxies" })
    }
    #[cfg(test)]
    pub(crate) fn parse_content(
        &self,
        spec: &ProviderSpec,
        bytes: &[u8],
    ) -> Result<ProviderContent> {
        self.parse_content_with_control(
            spec,
            bytes,
            &crate::resource::age_provider::DecodeControl::new(
                None,
                std::time::Instant::now() + crate::resource::http::DEFAULT_DOWNLOAD_TIMEOUT,
            ),
        )
    }
    pub(crate) fn parse_content_with_control(
        &self,
        spec: &ProviderSpec,
        bytes: &[u8],
        control: &crate::resource::age_provider::DecodeControl<'_>,
    ) -> Result<ProviderContent> {
        control.check()?;
        if let Some(behavior) = spec.behavior {
            return RuleCollection::parse(bytes, behavior, spec.format)
                .map(|data| ProviderContent::Rules(Arc::new(data)));
        }
        #[derive(Deserialize)]
        struct Payload {
            proxies: Vec<Value>,
        }
        let decoded = crate::resource::age_provider::decode_with_fallback(
            bytes,
            spec.age_identities.as_ref(),
            self.global_age_identities.as_ref(),
            control,
            MAX_CONFIG_BYTES,
        )?;
        let proxies = yaml::parse(decoded.as_ref())
            .and_then(|raw| {
                crate::config::yaml::from_value::<Payload>(raw)
                    .map(|payload| payload.proxies)
                    .map_err(|_| VoleError::InvalidConfig("invalid proxy provider YAML".into()))
            })
            .or_else(|_| crate::resource::provider_input::parse(decoded.as_ref(), control))?;
        control.check()?;
        Ok(ProviderContent::Proxies(proxies))
    }
    fn bundled(&self, spec: &ProviderSpec) -> Result<ProviderContent> {
        if let Some(behavior) = spec.behavior {
            let items = spec
                .payload
                .iter()
                .map(|v| {
                    v.as_str().map(str::to_owned).ok_or_else(|| {
                        VoleError::InvalidConfig(
                            "rule provider payload must contain strings".into(),
                        )
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(ProviderContent::Rules(Arc::new(
                RuleCollection::from_payload(items, behavior)?,
            )))
        } else {
            Ok(ProviderContent::Proxies(spec.payload.clone()))
        }
    }
    pub fn materialize(self: &Arc<Self>, contents: &ProviderContents) -> Result<Config> {
        self.materialize_with_cancel(contents, None)
    }
    pub(crate) fn materialize_with_cancel(
        self: &Arc<Self>,
        contents: &ProviderContents,
        cancellation: Option<&tokio_util::sync::CancellationToken>,
    ) -> Result<Config> {
        let mut budget = Budget::new(cancellation);
        let mut expression_budget = super::override_expr::Budget::new(cancellation);
        let has_expressions = self
            .proxies
            .iter()
            .any(|(_, spec)| !spec.compiled_override_exprs.is_empty());
        budget.check()?;
        let mut value = self.base.clone();
        let base = value.as_mapping_mut().expect("validated mapping");
        let raw_static_proxies: Vec<Value> = base
            .remove("proxies")
            .map(crate::config::yaml::from_value)
            .transpose()
            .map_err(|error| VoleError::InvalidConfig(error.to_string()))?
            .unwrap_or_default();
        let mut identities =
            super::identity_files::IdentityFiles::new(self.identity_directory.as_deref());
        let mut omitted_nodes = OmittedNodeNames::new();
        // As with expanded YAML, bound output that can grow far beyond the input.
        let mut omitted_name_budget = MAX_CONFIG_BYTES * 4;
        let mut static_omissions = Vec::new();
        let mut validated_proxies = Vec::with_capacity(raw_static_proxies.len());
        let mut first_node_error: Option<VoleError> = None;
        let mut omitted_invalid_count = 0usize;
        for node in raw_static_proxies {
            budget.check()?;
            admit_node(
                node,
                &mut identities,
                &mut omitted_nodes,
                &mut static_omissions,
                &mut validated_proxies,
                &mut first_node_error,
                &mut omitted_invalid_count,
            )?;
        }
        let static_count = validated_proxies.len();
        let mut provider_ranges = Vec::with_capacity(self.proxies.len());
        for (name, spec) in &self.proxies {
            let fallback = self.bundled(spec)?;
            let ProviderContent::Proxies(nodes) =
                contents.get(&Self::key(false, name)).unwrap_or(&fallback)
            else {
                return invalid("provider content kind mismatch");
            };
            let filter = Filter::new(
                &spec.filter,
                &spec.exclude_filter,
                &spec.exclude_type,
                &self.name_patterns,
            )?;
            let names = NameOverrides::new(&spec.overrides, &self.name_patterns)?;
            let mut omissions = Vec::new();
            let mut candidates = Vec::with_capacity(nodes.len());
            for node in nodes {
                budget.check()?;
                if unsupported_node(node)
                    && (spec.compiled_override_exprs.is_empty()
                        || node_name_if_present(node).is_none())
                {
                    let name = node_name_if_present(node);
                    let kind = node_kind(node);
                    let selected = filter.matches_omission(name, kind, &mut budget)?;
                    // References and group filters use the name after provider overrides.
                    let name = name
                        .map(|name| {
                            names.apply(
                                name.to_owned(),
                                &mut budget,
                                Some(&mut omitted_name_budget),
                            )
                        })
                        .transpose()?
                        .as_deref()
                        .map(|name| shared_omitted_name(&omitted_nodes, name));
                    let omitted = OmittedMember {
                        name,
                        kind: kind.to_owned(),
                    };
                    omitted.record_name(&mut omitted_nodes);
                    if selected {
                        omissions.push(omitted);
                    }
                    continue;
                }
                candidates.push(node.clone());
            }
            let nodes = filter.select(candidates, &mut budget)?;
            let start = validated_proxies.len();
            for mut node in nodes {
                budget.check()?;
                if !spec.dialer_proxy.is_empty() {
                    node.as_mapping_mut()
                        .ok_or_else(|| {
                            VoleError::InvalidConfig("provider node must be a mapping".into())
                        })?
                        .insert("dialer-proxy".into(), spec.dialer_proxy.clone().into());
                }
                let name = names.apply(node_name(&node)?, &mut budget, None)?;
                apply_overrides(&mut node, &spec.overrides, name)?;
                for expression in spec.compiled_override_exprs.iter() {
                    expression.apply(&mut node, &mut expression_budget)?;
                }
                admit_node(
                    node,
                    &mut identities,
                    &mut omitted_nodes,
                    &mut omissions,
                    &mut validated_proxies,
                    &mut first_node_error,
                    &mut omitted_invalid_count,
                )?;
            }
            provider_ranges.push((name, start..validated_proxies.len(), omissions));
        }
        let mut group_types: HashMap<String, String> = base
            .get("proxy-groups")
            .and_then(Value::as_sequence)
            .into_iter()
            .flatten()
            .filter_map(|group| {
                let name = group.get("name").and_then(Value::as_str)?;
                let kind = group
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("select");
                Some((name.to_owned(), kind.to_owned()))
            })
            .collect();
        // Normalization generates GLOBAL in every mode unless it is declared.
        group_types
            .entry("GLOBAL".to_owned())
            .or_insert_with(|| "select".to_owned());
        let group_names: HashSet<String> = group_types.keys().cloned().collect();
        let omitted_indexes = omit_dialer_dependents(
            &validated_proxies,
            &group_names,
            &mut omitted_nodes,
            &budget,
        )?;
        let names = |range: std::ops::Range<usize>, omissions: &mut Vec<OmittedMember>| {
            let mut names = Vec::new();
            for index in range {
                let node = &validated_proxies[index];
                if omitted_indexes.contains(&index) {
                    omissions.push(OmittedMember::from_validated(node, &omitted_nodes));
                } else {
                    names.push(node.pending.tag.clone());
                }
            }
            names
        };
        let static_names = names(0..static_count, &mut static_omissions);
        let mut providers = HashMap::with_capacity(provider_ranges.len());
        let mut provider_omissions = HashMap::new();
        for (name, range, mut omissions) in provider_ranges {
            providers.insert(name.clone(), names(range, &mut omissions));
            if !omissions.is_empty() {
                provider_omissions.insert(name.as_str(), omissions);
            }
        }
        if !omitted_indexes.is_empty() {
            let mut index = 0;
            validated_proxies.retain(|_| {
                let keep = !omitted_indexes.contains(&index);
                index += 1;
                keep
            });
            identities.retain_indices(|index| !omitted_indexes.contains(&index));
        }
        if validated_proxies.is_empty()
            && let Some(error) = first_node_error
        {
            return Err(if has_expressions {
                VoleError::InvalidConfig("invalid provider override candidate schema".into())
            } else {
                error
            });
        }
        if omitted_invalid_count > MAX_OMITTED_NODE_WARNINGS {
            tracing::warn!(
                target: "vole::config",
                omitted = omitted_invalid_count,
                remaining = validated_proxies.len(),
                "omitted invalid proxy nodes during configuration materialization"
            );
        }
        let types = validated_proxies
            .iter()
            .map(|node| (node.pending.tag.clone(), node.kind.clone()))
            .collect::<HashMap<_, _>>();
        let mut use_only_groups = HashMap::new();
        let group_values = base
            .get_mut("proxy-groups")
            .and_then(Value::as_sequence_mut);
        if let Some(groups) = group_values {
            for group in groups {
                let map = group.as_mapping_mut().ok_or_else(|| {
                    VoleError::InvalidConfig("proxy group must be a mapping".into())
                })?;
                let group_name = map
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let declared: Vec<String> = take_or(map, "proxies", Vec::new())?;
                let mut used: Vec<String> = take_or(map, "use", Vec::new())?;
                let all = take_or(map, "include-all", false)?;
                let all_proxies = take_or(map, "include-all-proxies", false)? || all;
                let all_providers = take_or(map, "include-all-providers", false)? || all;
                let raw_fallback: Option<String> = take_or(map, "empty-fallback", None)?;
                let raw_fallback = raw_fallback.filter(|value| !value.is_empty());
                let explicit_fallback = raw_fallback.is_some();
                let fallback = raw_fallback.unwrap_or_else(|| "COMPATIBLE".to_owned());
                let filter = Filter::new(
                    &take_or(map, "filter", String::new())?,
                    &take_or(map, "exclude-filter", String::new())?,
                    &take_or(map, "exclude-type", String::new())?,
                    &self.name_patterns,
                )?;
                if all_providers {
                    used = self.proxies.iter().map(|(name, _)| name.clone()).collect();
                }
                let had_static_proxies =
                    !declared.is_empty() || (all_proxies && !static_names.is_empty());
                let use_only = !had_static_proxies && !used.is_empty();
                let explicit_url = map
                    .get("url")
                    .and_then(Value::as_str)
                    .is_some_and(|url| !url.is_empty());
                let inherited_provider = (!explicit_url)
                    .then(|| {
                        used.iter()
                            .filter_map(|name| self.proxies.iter().find(|(n, _)| n == name))
                            .find(|(_, spec)| {
                                spec.health_check.enable && !spec.health_check.url.is_empty()
                            })
                            .or_else(|| {
                                used.iter()
                                    .filter_map(|name| self.proxies.iter().find(|(n, _)| n == name))
                                    .find(|(_, spec)| !spec.health_check.url.is_empty())
                            })
                    })
                    .flatten();
                if let Some((_, spec)) = inherited_provider {
                    map.insert("url".into(), spec.health_check.url.clone().into());
                    if use_only
                        && !spec.health_check.expected_status.is_empty()
                        && map.get("expected-status").is_none_or(|value| {
                            value.is_null() || value.as_str().is_some_and(str::is_empty)
                        })
                    {
                        map.insert(
                            "expected-status".into(),
                            spec.health_check.expected_status.clone().into(),
                        );
                    }
                }
                if use_only && !group_name.is_empty() {
                    let explicit_timeout = map
                        .get("timeout")
                        .and_then(Value::as_u64)
                        .filter(|&timeout| timeout > 0);
                    let any_provider_health_check = used
                        .iter()
                        .filter_map(|name| self.proxies.iter().find(|(n, _)| n == name))
                        .any(|(_, spec)| {
                            spec.health_check.enable && !spec.health_check.url.is_empty()
                        });
                    let inherited_url = inherited_provider
                        .map(|(_, spec)| spec.health_check.url.as_str())
                        .filter(|url| !url.is_empty());
                    let all_providers_cover_group = !explicit_url
                        && inherited_url.is_some_and(|url| {
                            used.iter().all(|name| {
                                self.proxies.iter().find(|(n, _)| n == name).is_some_and(
                                    |(_, spec)| {
                                        let provider_timeout = if spec.health_check.timeout == 0 {
                                            5000
                                        } else {
                                            spec.health_check.timeout
                                        };
                                        spec.health_check.enable
                                            && spec.health_check.url == url
                                            && explicit_timeout
                                                .is_none_or(|timeout| provider_timeout >= timeout)
                                    },
                                )
                            })
                        });
                    use_only_groups.insert(
                        group_name,
                        super::UseOnlyGroupHealth {
                            explicit_url,
                            any_provider_health_check,
                            all_providers_cover_group,
                        },
                    );
                }
                let dynamic = !used.is_empty() || all_proxies || all_providers;
                if declared.is_empty() && !dynamic {
                    return invalid("proxy group requires proxies or use");
                }
                let mut names = declared;
                let mut missing_member = false;
                if all_proxies {
                    for name in &static_names {
                        if filter.includes(name, &mut budget)? {
                            names.push(name.clone());
                        }
                    }
                }
                let mut dynamic_names = Vec::new();
                for provider in &used {
                    let members = providers.get(provider).ok_or_else(|| {
                        VoleError::InvalidConfig(format!("unknown proxy provider `{provider}`"))
                    })?;
                    for name in members {
                        if filter.includes(name, &mut budget)? {
                            dynamic_names.push(name.clone());
                        }
                    }
                }
                filter.sort_matches(&mut dynamic_names, &mut budget)?;
                names.extend(dynamic_names);
                let mut selected = Vec::with_capacity(names.len());
                for name in names {
                    validate_route_target_name(&name, "proxy group member")?;
                    let kind = types
                        .get(&name)
                        .or_else(|| group_types.get(&name))
                        .map(String::as_str)
                        .or_else(|| is_builtin_group_member(&name).then_some(name.as_str()));
                    let Some(kind) = kind else {
                        missing_member = true;
                        continue;
                    };
                    if !filter.excludes(&name, kind, &mut budget)? {
                        selected.push(name);
                    }
                }
                let mut names = selected;
                // An empty fallback cannot itself be a group, avoiding hidden dependency cycles.
                let valid_fallback = matches!(
                    fallback.as_str(),
                    "COMPATIBLE" | "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "PASS-RULE"
                ) || types.contains_key(&fallback);
                if !valid_fallback && group_names.contains(&fallback) {
                    return invalid("empty-fallback must be a proxy node or built-in target");
                }
                if names.is_empty() {
                    if valid_fallback && !explicit_fallback && !missing_member {
                        let omitted_static = all_proxies.then_some(&static_omissions);
                        let omitted_provided = used
                            .iter()
                            .filter_map(|provider| provider_omissions.get(provider.as_str()))
                            .flatten();
                        for omitted in omitted_static.into_iter().flatten().chain(omitted_provided)
                        {
                            if filter.matches_omission(
                                omitted.name.as_deref(),
                                &omitted.kind,
                                &mut budget,
                            )? {
                                missing_member = true;
                                break;
                            }
                        }
                    }
                    if valid_fallback && (explicit_fallback || !missing_member) {
                        names.push(fallback);
                    } else {
                        // A removed route must not turn a proxy group into a direct route.
                        names.push("REJECT".to_owned());
                    }
                }
                if let Some(default) = map.get("default-selected").and_then(Value::as_str)
                    && dynamic
                    && !names.iter().any(|name| name == default)
                {
                    map.remove("default-selected");
                }
                map.insert(
                    "proxies".into(),
                    crate::config::yaml::to_value(names).expect("string sequence"),
                );
            }
        }
        let raw: RawVoleConfig = crate::config::yaml::from_value(value).map_err(|error| {
            if has_expressions {
                VoleError::InvalidConfig("invalid provider override candidate schema".into())
            } else {
                VoleError::InvalidConfig(error.to_string())
            }
        })?;
        let provider_proxy_names: HashSet<String> = providers
            .values()
            .flat_map(|names| names.iter().cloned())
            .collect();
        let normalize_context = ProviderNormalizeContext {
            omitted_nodes: &omitted_nodes,
            provider_proxy_names: &provider_proxy_names,
            use_only_groups: &use_only_groups,
        };
        let pending_proxies = validated_proxies
            .into_iter()
            .map(|node| node.pending)
            .collect();
        let mut config = raw
            .normalize_with_proxies(&normalize_context, pending_proxies)
            .map_err(|error| {
                if has_expressions {
                    VoleError::InvalidConfig("invalid provider override candidate graph".into())
                } else {
                    error
                }
            })?;
        identities.attach(&mut config.proxies);
        let mut sets = HashMap::new();
        for (name, spec) in &self.rules {
            let fallback = self.bundled(spec)?;
            let ProviderContent::Rules(rules) =
                contents.get(&Self::key(true, name)).unwrap_or(&fallback)
            else {
                return invalid("provider content kind mismatch");
            };
            sets.insert(name.clone(), rules.clone());
        }
        bind_rules(&mut config.rules, &sets)?;
        for sub in &mut config.sub_rules {
            bind_rules(&mut sub.rules, &sets)?;
        }
        bind_rules(&mut config.sniffer.skip_src_address, &sets)?;
        bind_rules(&mut config.sniffer.skip_dst_address, &sets)?;
        for rule in config
            .sniffer
            .skip_src_address
            .iter()
            .chain(&config.sniffer.skip_dst_address)
        {
            if let RuleKind::RuleSet {
                content: Some(set), ..
            } = &rule.kind
                && set.behavior() == RuleBehavior::Domain
            {
                return invalid(
                    "sniffer address filter requires an ipcidr or classical rule provider",
                );
            }
        }
        for selector in config
            .sniffer
            .force_domain
            .iter_mut()
            .chain(&mut config.sniffer.skip_domain)
        {
            bind_domain_selector(selector, &sets)?;
        }
        bind_rules(&mut config.dns.fake_ip.rules, &sets)?;
        for rule in &config.dns.fake_ip.rules {
            if let RuleKind::RuleSet {
                content: Some(set), ..
            } = &rule.kind
                && set.behavior() == RuleBehavior::Ipcidr
            {
                return invalid("fake-IP filter requires a domain or classical rule provider");
            }
        }
        for selector in &mut config.dns.fake_ip.filter {
            bind_domain_selector(selector, &sets)?;
        }
        for policy in config
            .dns
            .nameserver_policies
            .iter_mut()
            .chain(&mut config.dns.proxy_policies)
        {
            bind_domain_selector(&mut policy.selector, &sets)?;
        }
        config.provider_members = providers;
        config.providers = Some(self.clone());
        Ok(config)
    }
}
fn bind_domain_selector(
    selector: &mut DnsPolicySelector,
    sets: &HashMap<String, Arc<RuleCollection>>,
) -> Result<()> {
    if let DnsPolicySelector::RuleSets { names, sets: bound } = selector {
        for name in names.iter() {
            let set = sets.get(name).ok_or_else(|| {
                VoleError::InvalidConfig(format!("unknown rule provider `{name}`"))
            })?;
            if set.behavior() == RuleBehavior::Ipcidr {
                return invalid("domain selector requires a domain or classical rule provider");
            }
            bound.push(set.clone());
        }
    }
    Ok(())
}
fn bind_rules(rules: &mut [RuleSpec], sets: &HashMap<String, Arc<RuleCollection>>) -> Result<()> {
    for rule in rules {
        match &mut rule.kind {
            RuleKind::RuleSet { name, content, .. } => {
                *content = Some(
                    sets.get(name)
                        .ok_or_else(|| {
                            VoleError::InvalidConfig(format!("unknown rule provider `{name}`"))
                        })?
                        .clone(),
                )
            }
            RuleKind::And(children) | RuleKind::Or(children) => bind_rules(children, sets)?,
            RuleKind::Not(child)
            | RuleKind::Flow {
                predicate: child, ..
            }
            | RuleKind::SubRule {
                predicate: child, ..
            } => bind_rules(std::slice::from_mut(child), sets)?,
            _ => {}
        }
    }
    Ok(())
}
fn take_or<T: serde::de::DeserializeOwned>(map: &mut Mapping, key: &str, default: T) -> Result<T> {
    map.remove(key)
        .map(|v| {
            crate::config::yaml::from_value(v)
                .map_err(|error| VoleError::InvalidConfig(error.to_string()))
        })
        .unwrap_or(Ok(default))
}
fn node_name(value: &Value) -> Result<String> {
    node_name_if_present(value)
        .map(str::to_owned)
        .ok_or_else(|| VoleError::InvalidConfig("provider node requires name".into()))
}

fn node_name_if_present(value: &Value) -> Option<&str> {
    value
        .get("name")
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
}

fn is_builtin_group_member(name: &str) -> bool {
    matches!(
        name,
        "DIRECT" | "COMPATIBLE" | "REJECT" | "REJECT-DROP" | "PASS" | "PASS-RULE"
    )
}

fn unsupported_node(node: &Value) -> bool {
    node.get("type")
        .and_then(Value::as_str)
        .is_some_and(|kind| !super::outbound_type_supported(kind))
}

fn node_kind(node: &Value) -> &str {
    node.get("type").and_then(Value::as_str).unwrap_or_default()
}

fn shared_omitted_name(omitted_nodes: &OmittedNodeNames, name: &str) -> Arc<str> {
    omitted_nodes
        .get(name)
        .cloned()
        .unwrap_or_else(|| Arc::from(name))
}

const MAX_OMITTED_NODE_WARNINGS: usize = 5;

struct ValidatedNode {
    pending: super::PendingProxyConfig,
    kind: String,
}

fn admit_node(
    mut node: Value,
    identities: &mut super::identity_files::IdentityFiles<'_>,
    omitted_nodes: &mut OmittedNodeNames,
    omissions: &mut Vec<OmittedMember>,
    validated_proxies: &mut Vec<ValidatedNode>,
    first_node_error: &mut Option<VoleError>,
    omitted_invalid_count: &mut usize,
) -> Result<()> {
    if !node.is_mapping() {
        return Err(VoleError::InvalidConfig("proxy requires a mapping".into()));
    }
    if unsupported_node(&node) {
        let omitted = OmittedMember::from_node(&node, omitted_nodes);
        omitted.record_name(omitted_nodes);
        omissions.push(omitted);
        return Ok(());
    }
    identities.inline_node(&mut node)?;
    let kind = node_kind(&node).to_owned();
    let validated = match crate::config::yaml::from_value::<super::RawOutbound>(node.clone()) {
        Ok(raw) => raw.normalize().map_err(|error| (error, None)),
        Err(error) => Err((
            VoleError::InvalidConfig(error.to_string()),
            Some("invalid proxy field schema"),
        )),
    };
    match validated {
        Ok(pending) => {
            validated_proxies.push(ValidatedNode { pending, kind });
        }
        Err((error, fixed_reason)) => {
            identities.discard_last();
            *omitted_invalid_count += 1;
            if *omitted_invalid_count <= MAX_OMITTED_NODE_WARNINGS {
                let reason = fixed_reason.map_or_else(|| error.to_string(), str::to_owned);
                tracing::warn!(
                    target: "vole::config",
                    proxy_type = kind.as_str(),
                    reason = reason.as_str(),
                    "omitting invalid proxy node"
                );
            }
            if first_node_error.is_none() {
                *first_node_error = Some(error);
            }
            let omitted = OmittedMember::from_node(&node, omitted_nodes);
            omitted.record_name(omitted_nodes);
            omissions.push(omitted);
        }
    }
    Ok(())
}

struct OmittedMember {
    name: Option<Arc<str>>,
    kind: String,
}

impl OmittedMember {
    fn from_node(node: &Value, omitted_nodes: &OmittedNodeNames) -> Self {
        Self {
            name: node_name_if_present(node).map(|name| shared_omitted_name(omitted_nodes, name)),
            kind: node_kind(node).to_owned(),
        }
    }

    fn from_validated(node: &ValidatedNode, omitted_nodes: &OmittedNodeNames) -> Self {
        Self {
            name: (!node.pending.tag.is_empty())
                .then(|| shared_omitted_name(omitted_nodes, &node.pending.tag)),
            kind: node.kind.clone(),
        }
    }

    fn record_name(&self, omitted_nodes: &mut OmittedNodeNames) {
        if let Some(name) = &self.name {
            omitted_nodes.insert(Arc::clone(name));
        }
    }
}

fn omit_dialer_dependents(
    proxies: &[ValidatedNode],
    group_names: &HashSet<String>,
    omitted: &mut OmittedNodeNames,
    budget: &Budget<'_>,
) -> Result<HashSet<usize>> {
    let mut omitted_indexes = HashSet::new();
    if omitted.is_empty() {
        return Ok(omitted_indexes);
    }
    let mut remaining_names = HashMap::<&str, usize>::new();
    let mut dependents = HashMap::<&str, Vec<usize>>::new();
    for (index, node) in proxies.iter().enumerate() {
        budget.check()?;
        let name = node.pending.tag.as_str();
        if !name.is_empty() {
            *remaining_names.entry(name).or_default() += 1;
        }
        if !matches!(node.kind.as_str(), "direct" | "dns" | "reject" | "rematch")
            && let Some(dialer) = node.pending.dialer_proxy.as_deref()
            && !dialer.is_empty()
        {
            dependents.entry(dialer).or_default().push(index);
        }
    }
    let can_be_omitted = |name: &str| !is_builtin_group_member(name) && !group_names.contains(name);
    omitted.retain(|name| can_be_omitted(name) && !remaining_names.contains_key(name.as_ref()));
    let mut pending: Vec<_> = omitted.iter().cloned().collect();
    while let Some(omitted_dialer) = pending.pop() {
        budget.check()?;
        for index in dependents
            .remove(omitted_dialer.as_ref())
            .into_iter()
            .flatten()
        {
            omitted_indexes.insert(index);
            let name = proxies[index].pending.tag.as_str();
            if !name.is_empty() {
                let remaining = remaining_names.get_mut(name).expect("counted proxy name");
                *remaining -= 1;
                if *remaining == 0 && can_be_omitted(name) {
                    let name: Arc<str> = Arc::from(name);
                    if omitted.insert(Arc::clone(&name)) {
                        pending.push(name);
                    }
                }
            }
        }
    }
    Ok(omitted_indexes)
}

// Keep a bounded set of distinct programs per immutable template. Additional
// expressions still validate and execute with the same per-candidate budget.
const MAX_RETAINED_NAME_PATTERNS: usize = 16;
#[derive(Default)]
struct NamePatterns(BTreeMap<String, Arc<NameRegex>>);
impl PartialEq for NamePatterns {
    fn eq(&self, other: &Self) -> bool {
        self.0.keys().eq(other.0.keys())
    }
}
impl Eq for NamePatterns {}
impl NamePatterns {
    fn prepare(&mut self, pattern: &str) -> Result<()> {
        if !self.0.contains_key(pattern) {
            let regex = NameRegex::new(pattern)?;
            if self.0.len() < MAX_RETAINED_NAME_PATTERNS {
                self.0.insert(pattern.to_owned(), Arc::new(regex));
            }
        }
        Ok(())
    }
    fn get(&self, pattern: &str) -> Result<Arc<NameRegex>> {
        self.0
            .get(pattern)
            .cloned()
            .map_or_else(|| NameRegex::new(pattern).map(Arc::new), Ok)
    }
}

fn filter_patterns(text: &str) -> impl Iterator<Item = &str> {
    text.split('`').filter(|_| !text.is_empty())
}

struct Filter {
    include: Vec<Arc<NameRegex>>,
    exclude: Vec<Arc<NameRegex>>,
    types: Vec<String>,
}
impl Filter {
    fn new(include: &str, exclude: &str, types: &str, patterns: &NamePatterns) -> Result<Self> {
        let compile = |s: &str| -> Result<Vec<_>> {
            filter_patterns(s)
                .map(|pattern| patterns.get(pattern))
                .collect()
        };
        Ok(Self {
            include: compile(include)?,
            exclude: compile(exclude)?,
            types: types
                .split('|')
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect(),
        })
    }
    fn match_index(&self, name: &str, budget: &mut Budget<'_>) -> Result<Option<usize>> {
        if self.include.is_empty() {
            return Ok(Some(0));
        }
        for (index, regex) in self.include.iter().enumerate() {
            if regex.is_match(name, budget)? {
                return Ok(Some(index));
            }
        }
        Ok(None)
    }
    fn includes(&self, name: &str, budget: &mut Budget<'_>) -> Result<bool> {
        Ok(self.match_index(name, budget)?.is_some())
    }
    fn matches_omission(
        &self,
        name: Option<&str>,
        kind: &str,
        budget: &mut Budget<'_>,
    ) -> Result<bool> {
        budget.check()?;
        match name.filter(|name| !name.is_empty()) {
            Some(name) => Ok(self.includes(name, budget)? && !self.excludes(name, kind, budget)?),
            None => Ok(self.include.is_empty() && !self.excludes_type(kind)),
        }
    }
    fn excludes(&self, name: &str, kind: &str, budget: &mut Budget<'_>) -> Result<bool> {
        for regex in &self.exclude {
            if regex.is_match(name, budget)? {
                return Ok(true);
            }
        }
        Ok(self.excludes_type(kind))
    }
    fn excludes_type(&self, kind: &str) -> bool {
        let display = protocol_type(kind);
        self.types
            .iter()
            .any(|ty| ty.eq_ignore_ascii_case(kind) || ty.eq_ignore_ascii_case(display))
    }
    fn sort_matches(&self, names: &mut Vec<String>, budget: &mut Budget<'_>) -> Result<()> {
        if self.include.len() > 1 {
            let mut keyed = names
                .drain(..)
                .map(|name| Ok((self.match_index(&name, budget)?.unwrap_or(usize::MAX), name)))
                .collect::<Result<Vec<_>>>()?;
            keyed.sort_by_key(|(index, _)| *index);
            let mut seen = HashSet::new();
            names.extend(
                keyed
                    .into_iter()
                    .map(|(_, name)| name)
                    .filter(|name| seen.insert(name.clone())),
            );
        }
        Ok(())
    }
    fn select(&self, nodes: Vec<Value>, budget: &mut Budget<'_>) -> Result<Vec<Value>> {
        let mut result = Vec::new();
        for node in nodes {
            budget.check()?;
            let name = node_name(&node)?;
            let kind = node.get("type").and_then(Value::as_str).unwrap_or_default();
            if !self.excludes(&name, kind, budget)?
                && let Some(index) = self.match_index(&name, budget)?
            {
                result.push((index, node));
            }
        }
        if self.include.len() > 1 {
            result.sort_by_key(|(index, _)| *index);
        }
        Ok(result.into_iter().map(|(_, node)| node).collect())
    }
}
fn protocol_type(kind: &str) -> &str {
    match kind {
        "ss" => "Shadowsocks",
        "ssr" => "ShadowsocksR",
        "gost-relay" => "GostRelay",
        "socks5" => "Socks5",
        "http" => "Http",
        "select" => "Selector",
        "url-test" => "URLTest",
        "fallback" => "Fallback",
        "load-balance" => "LoadBalance",
        "REJECT-DROP" => "RejectDrop",
        "PASS-RULE" => "PassRule",
        other => other,
    }
}
#[derive(Deserialize)]
struct Replacement<'a> {
    pattern: &'a str,
    target: &'a str,
}
fn parse_replacements(value: &Value) -> Result<Vec<Replacement<'_>>> {
    Vec::deserialize(value)
        .map_err(|_| VoleError::InvalidConfig("invalid provider name replacements".into()))
}
fn validate_overrides(
    overrides: &BTreeMap<String, Value>,
    patterns: &mut NamePatterns,
) -> Result<()> {
    for (key, value) in overrides {
        let valid = match key.as_str() {
            "routing-mark" => value
                .as_i64()
                .is_some_and(|mark| EgressOptions::normalize(String::new(), mark).is_ok()),
            "tfo" | "mptcp" | "udp" | "udp-over-tcp" | "skip-cert-verify" => value.is_bool(),
            "override-expr" => value
                .as_sequence()
                .is_some_and(|values| values.iter().all(Value::is_string)),
            "proxy-name" => {
                for replacement in parse_replacements(value)? {
                    patterns.prepare(replacement.pattern)?;
                }
                true
            }
            _ => value.is_string(),
        };
        if !valid {
            return invalid(format!("invalid provider override `{key}`"));
        }
    }
    Ok(())
}
fn apply_overrides(
    node: &mut Value,
    overrides: &BTreeMap<String, Value>,
    name: String,
) -> Result<()> {
    let map = node
        .as_mapping_mut()
        .ok_or_else(|| VoleError::InvalidConfig("provider node must be a mapping".into()))?;
    for (key, value) in overrides {
        if [
            "additional-prefix",
            "additional-suffix",
            "proxy-name",
            "override-expr",
        ]
        .contains(&key.as_str())
        {
            continue;
        }
        let kind = map.get("type").and_then(Value::as_str).unwrap_or_default();
        let applicable = match key.as_str() {
            "udp" => kind != "http",
            "up" | "down" => kind == "hysteria2",
            "udp-over-tcp" => kind == "ss",
            "skip-cert-verify" | "name-cert-verify" => match kind {
                "hysteria2" | "tuic" | "trusttunnel" | "masque" => true,
                "trojan" | "anytls" => {
                    !map.contains_key("reality-opts") && !map.contains_key("jls-opts")
                }
                "http" | "socks5" => map.get("tls").and_then(Value::as_bool) == Some(true),
                "vmess" | "vless" => {
                    map.get("tls").and_then(Value::as_bool) == Some(true)
                        && !map.contains_key("reality-opts")
                        && !map.contains_key("jls-opts")
                }
                _ => false,
            },
            _ => true,
        };
        if applicable {
            map.insert(Value::String(key.clone()), value.clone());
        }
    }
    map.insert("name".into(), name.into());
    Ok(())
}

struct NameOverrides<'a> {
    prefix: &'a str,
    suffix: &'a str,
    replacements: Option<Vec<Replacement<'a>>>,
    patterns: &'a NamePatterns,
}

impl<'a> NameOverrides<'a> {
    fn new(overrides: &'a BTreeMap<String, Value>, patterns: &'a NamePatterns) -> Result<Self> {
        let text = |key| -> Result<&str> {
            overrides
                .get(key)
                .map(|v| {
                    v.as_str().ok_or_else(|| {
                        VoleError::InvalidConfig("provider name affix must be a string".into())
                    })
                })
                .unwrap_or(Ok(""))
        };
        Ok(Self {
            prefix: text("additional-prefix")?,
            suffix: text("additional-suffix")?,
            replacements: overrides
                .get("proxy-name")
                .map(parse_replacements)
                .transpose()?,
            patterns,
        })
    }

    fn apply(
        &self,
        mut name: String,
        budget: &mut Budget<'_>,
        output_budget: Option<&mut usize>,
    ) -> Result<String> {
        for replacement in self.replacements.as_deref().unwrap_or_default() {
            let regex = self.patterns.get(replacement.pattern)?;
            name = regex.replace(&name, replacement.target, budget)?;
        }
        let (prefix, suffix) = (self.prefix, self.suffix);
        if let Some(remaining) = output_budget
            && (!prefix.is_empty() || !suffix.is_empty() || self.replacements.is_some())
        {
            *remaining = remaining
                .checked_sub(prefix.len() + name.len() + suffix.len())
                .ok_or_else(|| {
                    VoleError::InvalidConfig(
                        "omitted provider names exceed the configuration memory limit".into(),
                    )
                })?;
        }
        if prefix.is_empty() && suffix.is_empty() {
            return Ok(name);
        }
        Ok(format!("{prefix}{name}{suffix}"))
    }
}

#[cfg(test)]
#[path = "providers_tests.rs"]
mod tests;
