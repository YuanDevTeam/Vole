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
    let validated = crate::config::yaml::from_value::<super::RawOutbound>(node.clone())
        .map_err(|error| VoleError::InvalidConfig(error.to_string()))
        .and_then(super::RawOutbound::normalize);
    match validated {
        Ok(pending) => {
            validated_proxies.push(ValidatedNode { pending, kind });
        }
        Err(error) => {
            identities.discard_last();
            *omitted_invalid_count += 1;
            if *omitted_invalid_count <= MAX_OMITTED_NODE_WARNINGS {
                tracing::warn!(
                    target: "vole::config",
                    proxy_type = kind.as_str(),
                    reason = %error,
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
mod tests {
    use super::*;

    #[test]
    fn age_provider_identities_are_validated_before_content_read() {
        let key = include_str!("../../tests/fixtures/provider-age/x25519.key").trim_end();
        let yaml =
            format!("proxy-providers:\n  nodes: {{type: inline, age-secret-key: '{key}'}}\n");
        let template =
            ProviderTemplate::extract(crate::config::yaml::from_str(&yaml).unwrap()).unwrap();
        let spec = &template.proxies[0].1;
        assert!(spec.age_identities.is_some());
        for bytes in [
            include_bytes!("../../tests/fixtures/provider-age/x25519.age").as_slice(),
            include_bytes!("../../tests/fixtures/provider-age/provider.yaml").as_slice(),
        ] {
            let ProviderContent::Proxies(nodes) = template.parse_content(spec, bytes).unwrap()
            else {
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
            let error = ProviderTemplate::extract(crate::config::yaml::from_str(yaml).unwrap())
                .unwrap_err();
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
    fn vless_subscription_nodes_are_validated_after_filters_and_overrides() {
        const PROVIDER: &str =
            "proxy-providers:\n  nodes:\n    type: file\n    path: fixture.yaml\n";
        const LINK: &str = "vless://00000000-0000-4000-8000-000000000001@proxy.invalid:443?";
        let template = |yaml: &str| {
            Arc::new(
                ProviderTemplate::extract(crate::config::yaml::from_str(yaml).unwrap()).unwrap(),
            )
        };
        let materialize = |template: &Arc<ProviderTemplate>, uri: &str| {
            let content = template
                .parse_content(&template.proxies[0].1, uri.as_bytes())
                .expect("URI conversion precedes node validation");
            template.materialize(&ProviderContents::from([(
                ProviderTemplate::key(false, "nodes"),
                content,
            )]))
        };
        let unmodified = template(PROVIDER);
        for query in [
            "type=h2",
            "type=http&security=tls",
            "type=ws&ed=256&eh=X-Early",
        ] {
            assert!(
                materialize(&unmodified, &format!("{LINK}{query}#edge")).is_err(),
                "{query}"
            );
        }
        assert!(materialize(&unmodified, &format!("{LINK}type=tcp&headerType=http#edge")).is_ok());

        let overrides = r#"    filter: '^keep$'
    override:
      override-expr: ['."ws-opts"."early-data-header-name" = "Sec-WebSocket-Protocol"']
"#;
        let source = format!("{LINK}type=h2#omit\n{LINK}type=ws&ed=256&eh=X-Early#keep");
        let candidate = materialize(&template(&format!("{PROVIDER}{overrides}")), &source).unwrap();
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
                Config::parse_yaml(yaml.replace("proxies: [edge]", "proxies: []").as_bytes())
                    .is_err()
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
        assert!(
            refresh("[{name: live-a-1, type: direct}, {name: live-a-2, type: direct}]").is_err()
        );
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
                RoutingContext::new(Network::Tcp, &Destination::domain(host, 443).unwrap())
                    .unwrap();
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
}
