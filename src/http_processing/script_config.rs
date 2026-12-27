//! Compiled Surge/Loon/Stash-style HTTP script entries.
use super::{
    mitm::Patterns,
    rules::{Phase, PluginScope},
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::{sync::Arc, time::Duration};
use url::Url;

pub(crate) const DEFAULT_SCRIPT_TIMEOUT_MS: u64 = 200;
pub(crate) const MIN_SCRIPT_TIMEOUT_MS: u64 = 10;
pub(crate) const MAX_SCRIPT_TIMEOUT_MS: u64 = 1000;

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum BodyMode {
    #[default]
    None,
    Text,
    Bytes,
}

#[derive(Clone)]
pub(crate) struct CompiledScript {
    pub(crate) plugin_index: usize,
    pub(crate) script_index: usize,
    pub(crate) name: String,
    pub(crate) phase: Phase,
    pub(crate) body: BodyMode,
    pub(crate) argument: Arc<str>,
    pub(crate) timeout: Duration,
    pub(crate) source: Arc<str>,
    pub(crate) scope: Arc<PluginScope>,
    pub(crate) regex: Regex,
}

impl CompiledScript {
    pub(crate) fn matches(&self, url: &Url, exclusions: &Patterns, mitm_enabled: bool) -> bool {
        self.scope.matches_url(url, exclusions, mitm_enabled) && self.regex.is_match(url.as_str())
    }
}
