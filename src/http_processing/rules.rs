//! Minimal declarative URL rewrite rules (zero-VM reject / empty mock / redirect).
use super::{config::invalid, headers::Fields, mitm::Patterns, origin::PortDomainIndex};
use bytes::Bytes;
use regex::{Captures, Regex, RegexBuilder};
use std::{io, sync::Arc};
use url::Url;

pub(crate) const MAX_URL: usize = 8 * 1024;
pub(crate) const MAX_REGEX_BYTES: usize = 1024;
pub(crate) const MAX_REGEX_SIZE: usize = 256 * 1024;
pub(crate) const MAX_REDIRECT_TARGET: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Phase {
    Request,
    Response,
}

#[derive(Clone, Debug)]
pub(crate) struct StaticResponse {
    pub(crate) status: u16,
    pub(crate) headers: Fields,
    pub(crate) body: Bytes,
}

impl StaticResponse {
    pub(crate) fn reject_200() -> Arc<Self> {
        Arc::new(Self {
            status: 200,
            headers: Vec::new(),
            body: Bytes::new(),
        })
    }

    pub(crate) fn reject_dict() -> Arc<Self> {
        Arc::new(Self {
            status: 200,
            headers: vec![("content-type".into(), "application/json".into())],
            body: Bytes::from_static(b"{}"),
        })
    }

    pub(crate) fn reject_array() -> Arc<Self> {
        Arc::new(Self {
            status: 200,
            headers: vec![("content-type".into(), "application/json".into())],
            body: Bytes::from_static(b"[]"),
        })
    }
}

/// Per-plugin HTTPS scope: rules and scripts inside a plugin only apply to
/// HTTPS requests whose host:port is declared in that plugin's own `mitm` list.
#[derive(Default)]
pub(crate) struct PluginScope {
    pub(crate) mitm: Arc<PortDomainIndex>,
}

impl PluginScope {
    pub(crate) fn matches_url(&self, url: &Url, exclusions: &Patterns, mitm_enabled: bool) -> bool {
        match url.scheme() {
            "https" => mitm_enabled && self.mitm.matches_url(url) && !exclusions.excludes_url(url),
            "http" => true,
            _ => false,
        }
    }
}

#[derive(Clone)]
pub(crate) enum RewriteAction {
    Reject,
    Reject200(Arc<StaticResponse>),
    RejectDict(Arc<StaticResponse>),
    RejectArray(Arc<StaticResponse>),
    Redirect { status: u16, target: Box<str> },
}

pub(crate) enum UrlAction {
    Reject,
    Respond(Arc<StaticResponse>),
    Redirect { status: u16, url: Url },
}

pub(crate) struct RewriteRule {
    pub(crate) plugin_index: usize,
    pub(crate) rule_index: usize,
    pub(crate) scope: Arc<PluginScope>,
    pub(crate) regex: Regex,
    pub(crate) action: RewriteAction,
}

impl RewriteRule {
    pub(crate) fn evaluate(
        &self,
        url: &Url,
        exclusions: &Patterns,
        mitm_enabled: bool,
    ) -> io::Result<Option<UrlAction>> {
        if !self.scope.matches_url(url, exclusions, mitm_enabled) {
            return Ok(None);
        }
        let Some(captures) = self.regex.captures(url.as_str()) else {
            return Ok(None);
        };
        let action = match &self.action {
            RewriteAction::Reject => UrlAction::Reject,
            RewriteAction::Reject200(reply)
            | RewriteAction::RejectDict(reply)
            | RewriteAction::RejectArray(reply) => UrlAction::Respond(Arc::clone(reply)),
            RewriteAction::Redirect { status, target } => {
                let expanded = expand_redirect(&self.regex, &captures, target)?;
                UrlAction::Redirect {
                    status: *status,
                    url: expanded,
                }
            }
        };
        Ok(Some(action))
    }
}

pub(crate) fn compile_regex(pattern: &str) -> io::Result<Regex> {
    if pattern.is_empty()
        || pattern.len() > MAX_REGEX_BYTES
        || pattern.chars().any(char::is_control)
    {
        return Err(invalid());
    }
    RegexBuilder::new(pattern)
        .size_limit(MAX_REGEX_SIZE)
        .dfa_size_limit(MAX_REGEX_SIZE)
        .build()
        .map_err(|_| invalid())
}

pub(crate) fn validate_redirect_template(regex: &Regex, template: &str) -> io::Result<()> {
    if template.is_empty()
        || template.len() > MAX_REDIRECT_TARGET
        || template.chars().any(char::is_control)
    {
        return Err(invalid());
    }
    let bytes = template.as_bytes();
    let mut i = 0;
    let max_group = regex.captures_len();
    while i < bytes.len() {
        if bytes[i] != b'$' {
            i += 1;
            continue;
        }
        i += 1;
        if i >= bytes.len() {
            return Err(invalid());
        }
        match bytes[i] {
            b'$' => i += 1,
            b'0'..=b'9' => {
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let index: usize = template[start..i].parse().map_err(|_| invalid())?;
                if index >= max_group {
                    return Err(invalid());
                }
            }
            b'{' => {
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != b'}' {
                    i += 1;
                }
                if i >= bytes.len() || start == i {
                    return Err(invalid());
                }
                let token = &template[start..i];
                i += 1;
                if token.bytes().all(|b| b.is_ascii_digit()) {
                    let index: usize = token.parse().map_err(|_| invalid())?;
                    if index >= max_group {
                        return Err(invalid());
                    }
                } else if !regex.capture_names().any(|name| name == Some(token)) {
                    return Err(invalid());
                }
            }
            _ => return Err(invalid()),
        }
    }
    Ok(())
}

fn expand_redirect(regex: &Regex, captures: &Captures<'_>, template: &str) -> io::Result<Url> {
    let bytes = template.as_bytes();
    let mut out = String::with_capacity(template.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'$' {
            let start = i;
            while i < bytes.len() && bytes[i] != b'$' {
                i += 1;
            }
            out.push_str(&template[start..i]);
            if out.len() > MAX_URL {
                return Err(invalid());
            }
            continue;
        }
        i += 1;
        if i >= bytes.len() {
            return Err(invalid());
        }
        match bytes[i] {
            b'$' => {
                out.push('$');
                i += 1;
            }
            b'0'..=b'9' => {
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let index: usize = template[start..i].parse().map_err(|_| invalid())?;
                if let Some(m) = captures.get(index) {
                    out.push_str(m.as_str());
                }
            }
            b'{' => {
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != b'}' {
                    i += 1;
                }
                let token = &template[start..i];
                i += 1;
                let matched = if token.bytes().all(|b| b.is_ascii_digit()) {
                    token
                        .parse::<usize>()
                        .ok()
                        .and_then(|index| captures.get(index))
                } else {
                    let _ = regex;
                    captures.name(token)
                };
                if let Some(m) = matched {
                    out.push_str(m.as_str());
                }
            }
            _ => return Err(invalid()),
        }
        if out.len() > MAX_URL {
            return Err(invalid());
        }
    }
    checked_url(&out)
}

/// Checks whether a regex pattern can plausibly match plain HTTP URLs and extracts
/// candidate plain-HTTP TCP ports (port 80 by default plus any literal `:PORT`).
pub(crate) fn extract_plain_http_ports(pattern: &str) -> Vec<u16> {
    let lower = pattern.to_ascii_lowercase();
    let https_only = lower.starts_with("^https://") || lower.starts_with("^https:\\/\\/");
    if https_only {
        return Vec::new();
    }
    let explicit_http = lower.starts_with("^http://") || lower.starts_with("^http:\\/\\/");
    let mut ports = vec![80];
    let bytes = pattern.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b':' {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            if end > start
                && (end == bytes.len() || matches!(bytes[end], b'/' | b'\\' | b'$' | b'?' | b')'))
                && let Ok(port) = pattern[start..end].parse::<u16>()
                && port > 0
                && (port != 443 || explicit_http)
            {
                ports.push(port);
            }
            i = end;
        } else {
            i += 1;
        }
    }
    ports
}

pub(crate) fn checked_url(input: &str) -> io::Result<Url> {
    if input.is_empty()
        || input.len() > MAX_URL
        || input
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace() || ch == '\\')
    {
        return Err(invalid());
    }
    let url = Url::parse(input).map_err(|_| invalid())?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.port() == Some(0)
        || url.as_str().len() > MAX_URL
    {
        return Err(invalid());
    }
    Ok(url)
}

pub(crate) fn offline_url(input: &str) -> io::Result<Url> {
    let trimmed = input.trim();
    if trimmed.len() > MAX_URL {
        return Err(invalid());
    }
    let without_fragment = trimmed.split('#').next().unwrap_or(trimmed);
    checked_url(without_fragment)
}

pub(crate) fn validate_header_value(value: &str) -> io::Result<()> {
    if value
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0 || (b < 0x20 && b != b'\t') || b == 0x7f)
    {
        return Err(invalid());
    }
    http::header::HeaderValue::from_str(value).map_err(|_| invalid())?;
    Ok(())
}
