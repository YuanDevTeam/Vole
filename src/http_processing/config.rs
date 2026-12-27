//! Business HTTP policy compiled from shared plugins and host-local settings.
#[path = "document.rs"]
mod document;
pub(crate) use document::Document;
#[cfg(all(windows, feature = "windows-uwp"))]
pub(crate) use document::nonnull;

#[cfg(feature = "inbound-http")]
use super::mitm;
use super::{
    mitm::Patterns,
    origin::{MitmHost, PortDomainIndex},
    private_context::CaMaterial,
    rules::{RewriteRule, StaticResponse, UrlAction},
    script_config::CompiledScript,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, io,
    sync::Arc,
};
use tokio_util::sync::CancellationToken;
use url::Url;

pub(crate) const MAX_ADDENDUM: usize = 1024 * 1024;
pub(crate) const MAX_DOCUMENTS: usize = 64;
pub(crate) const MAX_PLUGIN_SCRIPT_URLS: usize = 16;
pub(crate) const MAX_SCRIPT_SOURCE_BYTES: usize = 256 * 1024;
pub(crate) const MAX_PLUGIN_SCRIPTS_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_TOTAL_SCRIPTS_BYTES: usize = 3 * 1024 * 1024;

use super::rules;
pub(super) use rules::MAX_URL;
#[cfg(feature = "inbound-http")]
pub(super) use rules::checked_url;

pub(super) fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid HTTP processing configuration",
    )
}

pub(super) fn require_http_adapter() -> io::Result<()> {
    if !cfg!(feature = "inbound-http") {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "HTTP processing is not compiled in",
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct HttpSettings {
    pub(crate) mitm_enabled: bool,
    pub(crate) exclude_domains: Vec<String>,
    pub(crate) rewrite_enabled: bool,
}

impl Default for HttpSettings {
    fn default() -> Self {
        Self {
            mitm_enabled: false,
            exclude_domains: Vec::new(),
            rewrite_enabled: true,
        }
    }
}

/// Host-local plugin installation input. Only the YAML and pre-fetched scripts are passed;
/// Core performs zero network I/O for plugins.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct PluginInput {
    pub(crate) id: String,
    pub(crate) yaml: String,
    pub(crate) digest: String,
    #[serde(default)]
    pub(crate) scripts: BTreeMap<String, String>,
}

pub(crate) struct PolicyCandidate {
    pub(crate) document: Arc<Document>,
    pub(super) rules: Arc<[RewriteRule]>,
    pub(crate) scripts: Arc<[CompiledScript]>,
}

struct Effective {
    mitm_hosts: Arc<PortDomainIndex>,
    exclusions: Arc<Patterns>,
    plain_ports: Box<[u16]>,
    #[cfg(feature = "inbound-http")]
    h3_fallback: Arc<PortDomainIndex>,
}

impl Effective {
    fn requires_ca(&self) -> bool {
        !self.mitm_hosts.is_empty()
    }
}

impl PolicyCandidate {
    pub(crate) fn identity(&self) -> [u8; 32] {
        self.document.identity()
    }

    fn effective(&self, settings: &HttpSettings) -> io::Result<Effective> {
        let exclusions = Arc::new(Patterns::compile(&settings.exclude_domains)?);
        let mut active_mitm: Vec<MitmHost> = Vec::new();
        let mut plain_ports = BTreeSet::new();
        if settings.rewrite_enabled {
            for plugin in self.document.plugins.iter() {
                for port in &plugin.plain_ports {
                    plain_ports.insert(*port);
                }
                if settings.mitm_enabled {
                    for host in &plugin.mitm_hosts {
                        if !exclusions.covers_mitm_host(host) {
                            active_mitm.push(host.clone());
                        }
                    }
                }
            }
        }
        let mitm_hosts = Arc::new(PortDomainIndex::compile(active_mitm));
        #[cfg(feature = "inbound-http")]
        let h3_fallback = Arc::clone(&mitm_hosts);
        Ok(Effective {
            mitm_hosts,
            exclusions,
            plain_ports: plain_ports.into_iter().collect(),
            #[cfg(feature = "inbound-http")]
            h3_fallback,
        })
    }

    pub(crate) fn requires_ca(&self, settings: &HttpSettings) -> io::Result<bool> {
        Ok(self.effective(settings)?.requires_ca())
    }

    pub(crate) fn prepare_platform(
        &self,
        settings: &HttpSettings,
        cancellation: &CancellationToken,
    ) -> io::Result<()> {
        let _ = self.effective(settings)?;
        if settings.rewrite_enabled && !self.scripts.is_empty() {
            super::scripts::ensure_available()?;
            if cancellation.is_cancelled() {
                return Err(io::ErrorKind::Interrupted.into());
            }
        }
        Ok(())
    }

    pub(crate) fn bind_settings(
        self: &Arc<Self>,
        settings: &HttpSettings,
        material: Option<&CaMaterial>,
    ) -> io::Result<Arc<Policy>> {
        require_http_adapter()?;
        let effective = self.effective(settings)?;
        if settings.rewrite_enabled && !self.scripts.is_empty() {
            super::scripts::ensure_available()?;
        }
        #[cfg(feature = "inbound-http")]
        let mitm = mitm::Mitm::compile(
            Arc::clone(&effective.mitm_hosts),
            Arc::clone(&effective.exclusions),
            material,
        )?;
        #[cfg(not(feature = "inbound-http"))]
        let _ = material;
        let hash = policy_hash(self.identity(), settings)?;
        #[cfg(feature = "inbound-http")]
        let hash = {
            let mut hash = hash;
            if let Some(mitm) = &mitm {
                hash.update(mitm.identity());
            }
            hash
        };
        Ok(Arc::new(Policy {
            identity: hash.finalize().into(),
            candidate: self.clone(),
            plain_ports: effective.plain_ports,
            mitm_hosts: effective.mitm_hosts,
            exclusions: effective.exclusions,
            #[cfg(feature = "inbound-http")]
            h3_fallback: effective.h3_fallback,
            settings: settings.clone(),
            prepared: true,
            #[cfg(feature = "inbound-http")]
            mitm,
        }))
    }
}

fn policy_hash(identity: [u8; 32], settings: &HttpSettings) -> io::Result<Sha256> {
    let mut hash = Sha256::new();
    hash.update(identity);
    hash.update(serde_json::to_vec(settings).map_err(|_| invalid())?);
    Ok(hash)
}

pub(crate) struct Policy {
    identity: [u8; 32],
    candidate: Arc<PolicyCandidate>,
    plain_ports: Box<[u16]>,
    mitm_hosts: Arc<PortDomainIndex>,
    exclusions: Arc<Patterns>,
    #[cfg(feature = "inbound-http")]
    h3_fallback: Arc<PortDomainIndex>,
    settings: HttpSettings,
    prepared: bool,
    #[cfg(feature = "inbound-http")]
    mitm: Option<Arc<mitm::Mitm>>,
}

impl fmt::Debug for Policy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpPolicy")
            .field("rules", &self.all_rules().len())
            .field("scripts", &self.all_scripts().len())
            .field("prepared", &self.is_prepared())
            .finish_non_exhaustive()
    }
}
impl PartialEq for Policy {
    fn eq(&self, other: &Self) -> bool {
        self.identity == other.identity
    }
}
impl Eq for Policy {}

pub(super) enum Action {
    Forward(Url),
    Redirect { status: u16, url: Url },
    Reject,
    Respond(Arc<StaticResponse>),
}

impl Policy {
    pub(crate) fn for_evaluation(
        candidate: Arc<PolicyCandidate>,
        settings: &HttpSettings,
    ) -> io::Result<Arc<Self>> {
        let effective = candidate.effective(settings)?;
        let prepared = !effective.requires_ca() && candidate.scripts.is_empty();
        Ok(Arc::new(Self {
            identity: policy_hash(candidate.identity(), settings)?
                .finalize()
                .into(),
            candidate,
            plain_ports: effective.plain_ports,
            mitm_hosts: effective.mitm_hosts,
            exclusions: effective.exclusions,
            #[cfg(feature = "inbound-http")]
            h3_fallback: effective.h3_fallback,
            settings: settings.clone(),
            prepared,
            #[cfg(feature = "inbound-http")]
            mitm: None,
        }))
    }

    #[cfg(test)]
    pub(crate) fn compile(input: &str) -> io::Result<Arc<Self>> {
        Document::parse(input)?.static_policy()
    }

    pub(crate) fn document(&self) -> &Arc<Document> {
        &self.candidate.document
    }
    pub(crate) fn settings(&self) -> &HttpSettings {
        &self.settings
    }
    pub(crate) fn exclusions(&self) -> &Patterns {
        &self.exclusions
    }
    pub(crate) fn is_prepared(&self) -> bool {
        self.prepared
    }
    pub(crate) fn allows_target(&self, url: &Url) -> bool {
        if !self.settings.rewrite_enabled {
            return false;
        }
        match url.scheme() {
            "https" => {
                self.settings.mitm_enabled
                    && self.mitm_hosts.matches_url(url)
                    && !self.exclusions.excludes_url(url)
            }
            "http" => self.plain_port(url.port_or_known_default().unwrap_or(80)),
            _ => false,
        }
    }
    #[cfg(feature = "inbound-http")]
    pub(crate) fn h3_fallback_for_url(&self, url: &Url) -> bool {
        self.h3_fallback.matches_url(url) && !self.exclusions.excludes_url(url)
    }

    #[cfg(feature = "inbound-http")]
    pub(crate) fn h3_fallback_for_udp(&self, port: u16, server_name: Option<&str>) -> bool {
        self.mitm.is_some()
            && server_name.is_none_or(|name| !self.exclusions.matches(name))
            && match server_name {
                Some(name) => self.h3_fallback.matches(name, port),
                None => self.h3_fallback.candidate_port(port),
            }
    }
    pub(crate) fn plain_port(&self, port: u16) -> bool {
        self.plain_ports.binary_search(&port).is_ok()
    }
    pub(crate) fn rules(&self) -> &[RewriteRule] {
        if self.settings.rewrite_enabled {
            self.all_rules()
        } else {
            &[]
        }
    }
    pub(crate) fn all_rules(&self) -> &[RewriteRule] {
        &self.candidate.rules
    }
    pub(crate) fn scripts(&self) -> &[CompiledScript] {
        if self.settings.rewrite_enabled {
            self.all_scripts()
        } else {
            &[]
        }
    }
    pub(crate) fn all_scripts(&self) -> &[CompiledScript] {
        &self.candidate.scripts
    }
    #[cfg(feature = "inbound-http")]
    pub(crate) fn body_budget(&self) -> &super::body_budget::Budget {
        static BUDGET: std::sync::LazyLock<super::body_budget::Budget> =
            std::sync::LazyLock::new(super::body_budget::Budget::default);
        &BUDGET
    }
    #[cfg(feature = "inbound-http")]
    pub(super) fn mitm(&self) -> Option<&Arc<mitm::Mitm>> {
        self.mitm.as_ref()
    }
    pub(super) fn evaluate_url(&self, url: Url, allow_respond: bool) -> io::Result<Action> {
        if url.as_str().len() > MAX_URL {
            return Err(invalid());
        }
        for rule in self.rules() {
            if let Some(action) =
                rule.evaluate(&url, &self.exclusions, self.settings.mitm_enabled)?
            {
                return Ok(match action {
                    UrlAction::Redirect { status, url } => Action::Redirect { status, url },
                    UrlAction::Reject => Action::Reject,
                    UrlAction::Respond(response) if allow_respond => Action::Respond(response),
                    UrlAction::Respond(_) => continue,
                });
            }
        }
        Ok(Action::Forward(url))
    }
}

#[cfg(test)]
#[path = "document_tests.rs"]
mod tests;
