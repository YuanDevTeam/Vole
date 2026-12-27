//! Shared HTTP rewrite plugin YAML parsing and static validation.
use super::{
    MAX_ADDENDUM, MAX_DOCUMENTS, MAX_PLUGIN_SCRIPT_URLS, MAX_PLUGIN_SCRIPTS_BYTES,
    MAX_SCRIPT_SOURCE_BYTES, MAX_TOTAL_SCRIPTS_BYTES, PluginInput, PolicyCandidate, invalid,
};
use crate::config::yaml::{Mapping, Value};
use crate::{
    config::{i18n, yaml},
    http_processing::{
        origin::{MitmHost, PortDomainIndex},
        rules::{
            Phase, PluginScope, RewriteAction, RewriteRule, StaticResponse, compile_regex,
            extract_plain_http_ports, validate_redirect_template,
        },
        script_config::{
            BodyMode, CompiledScript, DEFAULT_SCRIPT_TIMEOUT_MS, MAX_SCRIPT_TIMEOUT_MS,
            MIN_SCRIPT_TIMEOUT_MS,
        },
        scripts,
    },
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    sync::Arc,
    time::Duration,
};
use url::Url;

const MAX_MITM_PER_PLUGIN: usize = 128;
const MAX_MITM_TOTAL: usize = 512;
const MAX_REWRITES_PER_PLUGIN: usize = 256;
const MAX_SCRIPTS_PER_PLUGIN: usize = 64;
const MAX_ARGUMENT_BYTES: usize = 4 * 1024;
const MAX_SCRIPT_NAME_BYTES: usize = 128;

pub(crate) struct PluginDoc {
    pub(crate) id: Option<String>,
    pub(crate) name: Option<String>,
    pub(crate) description: Option<String>,
    pub(crate) i18n: Option<BTreeMap<String, i18n::LocalizedEntry>>,
    pub(crate) mitm_hosts: Vec<MitmHost>,
    pub(crate) rewrite_count: usize,
    pub(crate) script_count: usize,
    pub(crate) script_urls: Vec<String>,
    pub(crate) missing_script_urls: Vec<String>,
    pub(crate) plain_ports: BTreeSet<u16>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PluginSummary {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) i18n: Option<BTreeMap<String, i18n::LocalizedEntry>>,
    pub(crate) mitm_hosts: Vec<String>,
    pub(crate) rewrite_count: usize,
    pub(crate) script_count: usize,
    pub(crate) script_urls: Vec<String>,
    pub(crate) missing_script_urls: Vec<String>,
    pub(crate) has_scripts: bool,
}

pub(crate) struct Document {
    identity: [u8; 32],
    pub(crate) plugins: Arc<[PluginDoc]>,
    rules: Arc<[RewriteRule]>,
    scripts: Arc<[CompiledScript]>,
}

impl Document {
    #[cfg(test)]
    pub(crate) fn parse(input: &str) -> io::Result<Self> {
        Self::parse_documents(&[input])
    }

    pub(crate) fn parse_documents(documents: &[impl AsRef<str>]) -> io::Result<Self> {
        Self::parse_raw(documents, false)
    }

    pub(crate) fn parse_documents_with_options(
        documents: &[impl AsRef<str>],
        allow_missing_scripts: bool,
    ) -> io::Result<Self> {
        Self::parse_raw(documents, allow_missing_scripts)
    }

    fn parse_raw(documents: &[impl AsRef<str>], allow_missing_scripts: bool) -> io::Result<Self> {
        let empty = BTreeMap::new();
        let entries: Vec<(&str, Option<&str>, &BTreeMap<String, String>)> = documents
            .iter()
            .map(|doc| (doc.as_ref(), None, &empty))
            .collect();
        Self::parse_entries(&entries, allow_missing_scripts)
    }

    #[cfg(any(test, all(windows, feature = "windows-uwp")))]
    pub(crate) fn parse_managed(plugins: &[PluginInput]) -> io::Result<Self> {
        Self::parse_managed_with_options(plugins, false)
    }

    pub(crate) fn parse_managed_with_options(
        plugins: &[PluginInput],
        allow_missing_scripts: bool,
    ) -> io::Result<Self> {
        let mut seen_ids = BTreeSet::new();
        let mut entries = Vec::with_capacity(plugins.len());
        let mut total_scripts_bytes = 0usize;
        for plugin in plugins {
            if plugin.id.is_empty()
                || plugin.id.len() > 64
                || plugin.id.chars().any(char::is_control)
                || !seen_ids.insert(plugin.id.as_str())
            {
                return Err(invalid());
            }
            let expected_digest = hex_sha256(plugin.yaml.as_bytes());
            if !plugin.digest.eq_ignore_ascii_case(&expected_digest) {
                return Err(invalid());
            }
            if plugin.scripts.len() > MAX_PLUGIN_SCRIPT_URLS {
                return Err(invalid());
            }
            let mut scripts_total = 0usize;
            for (url, source) in &plugin.scripts {
                validate_script_url(url)?;
                if source.len() > MAX_SCRIPT_SOURCE_BYTES || source.as_bytes().contains(&0) {
                    return Err(invalid());
                }
                scripts_total = scripts_total
                    .checked_add(source.len())
                    .filter(|n| *n <= MAX_PLUGIN_SCRIPTS_BYTES)
                    .ok_or_else(invalid)?;
                total_scripts_bytes = total_scripts_bytes
                    .checked_add(source.len())
                    .filter(|n| *n <= MAX_TOTAL_SCRIPTS_BYTES)
                    .ok_or_else(invalid)?;
            }
            entries.push((
                plugin.yaml.as_str(),
                Some(plugin.id.as_str()),
                &plugin.scripts,
            ));
        }
        Self::parse_entries(&entries, allow_missing_scripts)
    }

    fn parse_entries(
        entries: &[(&str, Option<&str>, &BTreeMap<String, String>)],
        allow_missing_scripts: bool,
    ) -> io::Result<Self> {
        if entries.len() > MAX_DOCUMENTS {
            return Err(invalid());
        }
        let mut total_yaml = 0usize;
        let mut total_mitm = 0usize;
        let mut total_scripts_bytes = 0usize;
        let mut budget = MAX_ADDENDUM * 4;
        let mut identity = Sha256::new();
        let mut plugins = Vec::with_capacity(entries.len());
        let mut rules = Vec::new();
        let mut compiled_scripts = Vec::new();

        let reject_200 = StaticResponse::reject_200();
        let reject_dict = StaticResponse::reject_dict();
        let reject_array = StaticResponse::reject_array();

        for (plugin_index, (raw_yaml, id, cached_scripts)) in entries.iter().enumerate() {
            total_yaml = total_yaml
                .checked_add(raw_yaml.len())
                .filter(|n| *n <= MAX_ADDENDUM)
                .ok_or_else(invalid)?;

            identity.update((raw_yaml.len() as u64).to_le_bytes());
            identity.update(raw_yaml.as_bytes());

            let yaml_body = raw_yaml.strip_prefix('\u{feff}').unwrap_or(raw_yaml);
            let parsed = yaml::parse_with_budget(yaml_body.as_bytes(), &mut budget)
                .map_err(|_| invalid())?;
            let Value::Mapping(mut map) = parsed else {
                return Err(invalid());
            };

            let name = parse_optional_name(&mut map)?;
            let description = parse_optional_description(&mut map)?;
            let localized = parse_optional_i18n(&mut map)?;
            let mitm_hosts = parse_mitm(&mut map, &mut total_mitm)?;
            let scope = Arc::new(PluginScope {
                mitm: Arc::new(PortDomainIndex::compile(mitm_hosts.clone())),
            });

            let mut plain_ports = BTreeSet::new();
            let rewrite_count = parse_rewrites(
                &mut map,
                plugin_index,
                &scope,
                &reject_200,
                &reject_dict,
                &reject_array,
                &mut plain_ports,
                &mut rules,
            )?;

            let mut plugin_scripts_bytes = 0usize;
            for source in cached_scripts.values() {
                plugin_scripts_bytes = plugin_scripts_bytes
                    .checked_add(source.len())
                    .filter(|n| *n <= MAX_PLUGIN_SCRIPTS_BYTES)
                    .ok_or_else(invalid)?;
                total_scripts_bytes = total_scripts_bytes
                    .checked_add(source.len())
                    .filter(|n| *n <= MAX_TOTAL_SCRIPTS_BYTES)
                    .ok_or_else(invalid)?;
            }

            let mut script_urls_set = BTreeSet::new();
            let mut missing_urls_set = BTreeSet::new();
            let script_count = parse_scripts(
                &mut map,
                plugin_index,
                &scope,
                cached_scripts,
                allow_missing_scripts,
                &mut identity,
                &mut script_urls_set,
                &mut missing_urls_set,
                &mut plain_ports,
                &mut plugin_scripts_bytes,
                &mut total_scripts_bytes,
                &mut compiled_scripts,
            )?;

            if rewrite_count == 0 && script_count == 0 {
                return Err(invalid());
            }

            plugins.push(PluginDoc {
                id: id.map(str::to_owned),
                name,
                description,
                i18n: localized,
                mitm_hosts,
                rewrite_count,
                script_count,
                script_urls: script_urls_set.into_iter().collect(),
                missing_script_urls: missing_urls_set.into_iter().collect(),
                plain_ports,
            });
        }

        Ok(Self {
            identity: identity.finalize().into(),
            plugins: plugins.into(),
            rules: rules.into(),
            scripts: compiled_scripts.into(),
        })
    }

    pub(crate) fn identity(&self) -> [u8; 32] {
        self.identity
    }

    pub(crate) fn candidate(self) -> Arc<PolicyCandidate> {
        let rules = self.rules.clone();
        let scripts = self.scripts.clone();
        Arc::new(PolicyCandidate {
            document: Arc::new(self),
            rules,
            scripts,
        })
    }

    #[cfg(test)]
    pub(crate) fn static_policy(self) -> io::Result<Arc<super::Policy>> {
        super::Policy::for_evaluation(self.candidate(), &super::HttpSettings::default())
    }

    pub(crate) fn plugin_summary(&self) -> Vec<PluginSummary> {
        self.plugins
            .iter()
            .map(|plugin| PluginSummary {
                id: plugin.id.clone(),
                name: plugin.name.clone(),
                description: plugin.description.clone(),
                i18n: plugin.i18n.clone(),
                mitm_hosts: plugin.mitm_hosts.iter().map(MitmHost::canonical).collect(),
                rewrite_count: plugin.rewrite_count,
                script_count: plugin.script_count,
                script_urls: plugin.script_urls.clone(),
                missing_script_urls: plugin.missing_script_urls.clone(),
                has_scripts: plugin.script_count > 0,
            })
            .collect()
    }
}

fn parse_optional_name(map: &mut Mapping) -> io::Result<Option<String>> {
    match map.shift_remove("name") {
        None => Ok(None),
        Some(Value::String(text)) if i18n::valid_title(&text) => Ok(Some(text)),
        Some(_) => Err(invalid()),
    }
}

fn parse_optional_description(map: &mut Mapping) -> io::Result<Option<String>> {
    match map.shift_remove("description") {
        None => Ok(None),
        Some(Value::String(text)) if i18n::valid_description(&text) => Ok(Some(text)),
        Some(_) => Err(invalid()),
    }
}

fn parse_optional_i18n(
    map: &mut Mapping,
) -> io::Result<Option<BTreeMap<String, i18n::LocalizedEntry>>> {
    match map.shift_remove("i18n") {
        None => Ok(None),
        Some(value) => i18n::localized_map::<_, i18n::LocalizedEntry>(value)
            .map(Some)
            .map_err(|_| invalid()),
    }
}

fn parse_mitm(map: &mut Mapping, total: &mut usize) -> io::Result<Vec<MitmHost>> {
    let Some(raw) = map.shift_remove("mitm") else {
        return Ok(Vec::new());
    };
    let Value::Sequence(items) = raw else {
        return Err(invalid());
    };
    if items.len() > MAX_MITM_PER_PLUGIN {
        return Err(invalid());
    }
    let mut seen = BTreeSet::new();
    let mut hosts = Vec::with_capacity(items.len());
    for item in items {
        let Value::String(text) = item else {
            return Err(invalid());
        };
        let host = MitmHost::parse(&text)?;
        if seen.insert(host.clone()) {
            *total = total
                .checked_add(1)
                .filter(|n| *n <= MAX_MITM_TOTAL)
                .ok_or_else(invalid)?;
            hosts.push(host);
        }
    }
    Ok(hosts)
}

#[allow(clippy::too_many_arguments)]
fn parse_rewrites(
    map: &mut Mapping,
    plugin_index: usize,
    scope: &Arc<PluginScope>,
    reject_200: &Arc<StaticResponse>,
    reject_dict: &Arc<StaticResponse>,
    reject_array: &Arc<StaticResponse>,
    plain_ports: &mut BTreeSet<u16>,
    out: &mut Vec<RewriteRule>,
) -> io::Result<usize> {
    let Some(raw) = map.shift_remove("rewrites") else {
        return Ok(0);
    };
    let Value::Sequence(items) = raw else {
        return Err(invalid());
    };
    if items.len() > MAX_REWRITES_PER_PLUGIN {
        return Err(invalid());
    }
    for (rule_index, item) in items.into_iter().enumerate() {
        let Value::Mapping(mut entry) = item else {
            return Err(invalid());
        };
        let Some(Value::String(pattern)) = entry.shift_remove("match") else {
            return Err(invalid());
        };
        let Some(Value::String(action_name)) = entry.shift_remove("action") else {
            return Err(invalid());
        };
        let target = match entry.shift_remove("target") {
            None => None,
            Some(Value::String(text)) => Some(text),
            Some(_) => return Err(invalid()),
        };
        if !entry.is_empty() {
            return Err(invalid());
        }
        let regex = compile_regex(&pattern)?;
        let action = match action_name.as_str() {
            "reject" if target.is_none() => RewriteAction::Reject,
            "reject-200" if target.is_none() => RewriteAction::Reject200(Arc::clone(reject_200)),
            "reject-dict" if target.is_none() => RewriteAction::RejectDict(Arc::clone(reject_dict)),
            "reject-array" if target.is_none() => {
                RewriteAction::RejectArray(Arc::clone(reject_array))
            }
            "302" | "307" => {
                let target = target.ok_or_else(invalid)?;
                validate_redirect_template(&regex, &target)?;
                let status = if action_name == "302" { 302 } else { 307 };
                RewriteAction::Redirect {
                    status,
                    target: target.into(),
                }
            }
            _ => return Err(invalid()),
        };
        for port in extract_plain_http_ports(&pattern) {
            plain_ports.insert(port);
        }
        out.push(RewriteRule {
            plugin_index,
            rule_index,
            scope: Arc::clone(scope),
            regex,
            action,
        });
    }
    Ok(out
        .iter()
        .filter(|r| r.plugin_index == plugin_index)
        .count())
}

#[allow(clippy::too_many_arguments)]
fn parse_scripts(
    map: &mut Mapping,
    plugin_index: usize,
    scope: &Arc<PluginScope>,
    cached_scripts: &BTreeMap<String, String>,
    allow_missing_scripts: bool,
    identity: &mut Sha256,
    script_urls: &mut BTreeSet<String>,
    missing_script_urls: &mut BTreeSet<String>,
    plain_ports: &mut BTreeSet<u16>,
    plugin_scripts_bytes: &mut usize,
    total_scripts_bytes: &mut usize,
    out: &mut Vec<CompiledScript>,
) -> io::Result<usize> {
    let Some(raw) = map.shift_remove("scripts") else {
        return Ok(0);
    };
    let Value::Sequence(items) = raw else {
        return Err(invalid());
    };
    if items.len() > MAX_SCRIPTS_PER_PLUGIN {
        return Err(invalid());
    }
    let count = items.len();
    for (script_index, item) in items.into_iter().enumerate() {
        let Value::Mapping(mut entry) = item else {
            return Err(invalid());
        };
        let name = match entry.shift_remove("name") {
            None => format!("script-{script_index}"),
            Some(Value::String(text))
                if !text.trim().is_empty()
                    && text.len() <= MAX_SCRIPT_NAME_BYTES
                    && !text.chars().any(char::is_control) =>
            {
                text
            }
            Some(_) => return Err(invalid()),
        };
        let Some(Value::String(pattern)) = entry.shift_remove("match") else {
            return Err(invalid());
        };
        let Some(Value::String(phase_str)) = entry.shift_remove("type") else {
            return Err(invalid());
        };
        let phase = match phase_str.as_str() {
            "request" => Phase::Request,
            "response" => Phase::Response,
            _ => return Err(invalid()),
        };
        let require_body = match entry.shift_remove("require-body") {
            None => false,
            Some(Value::Bool(v)) => v,
            Some(_) => return Err(invalid()),
        };
        let binary_mode = match entry.shift_remove("binary-mode") {
            None => false,
            Some(Value::Bool(v)) => v,
            Some(_) => return Err(invalid()),
        };
        let body = if !require_body {
            if binary_mode {
                return Err(invalid());
            }
            BodyMode::None
        } else if binary_mode {
            BodyMode::Bytes
        } else {
            BodyMode::Text
        };
        let argument = match entry.shift_remove("argument") {
            None => String::new(),
            Some(Value::String(text))
                if text.len() <= MAX_ARGUMENT_BYTES && !text.as_bytes().contains(&0) =>
            {
                text
            }
            Some(_) => return Err(invalid()),
        };
        let timeout_ms = match entry.shift_remove("timeout") {
            None => DEFAULT_SCRIPT_TIMEOUT_MS,
            Some(Value::Number(n)) => {
                let v = n.as_u64().ok_or_else(invalid)?;
                if !(MIN_SCRIPT_TIMEOUT_MS..=MAX_SCRIPT_TIMEOUT_MS).contains(&v) {
                    return Err(invalid());
                }
                v
            }
            Some(_) => return Err(invalid()),
        };
        let inline_source = match entry.shift_remove("source") {
            None => None,
            Some(Value::String(text)) => Some(text),
            Some(_) => return Err(invalid()),
        };
        let script_url = match entry.shift_remove("script-url") {
            None => None,
            Some(Value::String(text)) => Some(text),
            Some(_) => return Err(invalid()),
        };
        if !entry.is_empty() {
            return Err(invalid());
        }
        let regex = compile_regex(&pattern)?;
        for port in extract_plain_http_ports(&pattern) {
            plain_ports.insert(port);
        }

        let resolved_source = match (inline_source, script_url) {
            (Some(src), None) => {
                scripts::validate_source(&src)?;
                *plugin_scripts_bytes = plugin_scripts_bytes
                    .checked_add(src.len())
                    .filter(|n| *n <= MAX_PLUGIN_SCRIPTS_BYTES)
                    .ok_or_else(invalid)?;
                *total_scripts_bytes = total_scripts_bytes
                    .checked_add(src.len())
                    .filter(|n| *n <= MAX_TOTAL_SCRIPTS_BYTES)
                    .ok_or_else(invalid)?;
                Some(src)
            }
            (None, Some(url)) => {
                validate_script_url(&url)?;
                script_urls.insert(url.clone());
                if script_urls.len() > MAX_PLUGIN_SCRIPT_URLS {
                    return Err(invalid());
                }
                if let Some(cached) = cached_scripts.get(&url) {
                    scripts::validate_source(cached)?;
                    identity.update((url.len() as u64).to_le_bytes());
                    identity.update(url.as_bytes());
                    identity.update((cached.len() as u64).to_le_bytes());
                    identity.update(cached.as_bytes());
                    Some(cached.clone())
                } else if allow_missing_scripts {
                    missing_script_urls.insert(url);
                    None
                } else {
                    return Err(invalid());
                }
            }
            _ => return Err(invalid()),
        };

        if let Some(source) = resolved_source {
            out.push(CompiledScript {
                plugin_index,
                script_index,
                name,
                phase,
                body,
                argument: source_arc(argument),
                timeout: Duration::from_millis(timeout_ms),
                source: source_arc(source),
                scope: Arc::clone(scope),
                regex,
            });
        }
    }
    Ok(count)
}

fn source_arc(s: String) -> Arc<str> {
    Arc::from(s)
}

pub(crate) fn validate_script_url(raw: &str) -> io::Result<()> {
    if raw.is_empty()
        || raw.len() > 2048
        || raw
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace() || ch == '\\')
    {
        return Err(invalid());
    }
    let url = Url::parse(raw).map_err(|_| invalid())?;
    if url.scheme() != "https"
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.port() == Some(0)
    {
        return Err(invalid());
    }
    Ok(())
}

fn hex_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

#[cfg(all(windows, feature = "windows-uwp"))]
pub(crate) fn nonnull<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    <Option<T> as serde::Deserialize>::deserialize(deserializer)?
        .ok_or_else(|| serde::de::Error::custom("null is not an omitted HTTP setting"))
}
