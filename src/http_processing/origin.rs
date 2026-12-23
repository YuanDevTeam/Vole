//! Canonical MITM domain+port scopes using Clash explicit domain syntax.
use super::{config::invalid, mitm::compile_pattern};
use crate::dns::policy::DomainIndex;
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
};
use url::Url;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct MitmHost {
    pattern: Box<str>,
    port: u16,
}

impl MitmHost {
    /// Parses `<clash-domain>[:<port>]` (default port `443`).
    pub(crate) fn parse(raw: &str) -> io::Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > 1024 || trimmed.chars().any(char::is_control) {
            return Err(invalid());
        }
        let (domain_part, port) = if let Some((left, right)) = trimmed.rsplit_once(':') {
            if right.is_empty() || !right.bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalid());
            }
            let port: u16 = right.parse().map_err(|_| invalid())?;
            if port == 0 {
                return Err(invalid());
            }
            (left, port)
        } else {
            (trimmed, 443)
        };
        let pattern = compile_pattern(domain_part)?;
        Ok(Self {
            pattern: pattern.into(),
            port,
        })
    }

    pub(crate) fn pattern(&self) -> &str {
        &self.pattern
    }

    #[cfg(test)]
    pub(crate) fn port(&self) -> u16 {
        self.port
    }

    pub(crate) fn canonical(&self) -> String {
        if self.port == 443 {
            self.pattern.to_string()
        } else {
            format!("{}:{}", self.pattern, self.port)
        }
    }
}

#[derive(Default)]
pub(crate) struct PortDomainIndex {
    by_port: BTreeMap<u16, DomainIndex>,
    hosts: Vec<MitmHost>,
}

impl PortDomainIndex {
    pub(crate) fn compile(hosts: impl IntoIterator<Item = MitmHost>) -> Self {
        let mut unique = BTreeSet::new();
        let mut by_port: BTreeMap<u16, DomainIndex> = BTreeMap::new();
        let mut ordered = Vec::new();
        for host in hosts {
            if unique.insert(host.clone()) {
                by_port
                    .entry(host.port)
                    .or_insert_with(DomainIndex::new)
                    .insert(&host.pattern, 0);
                ordered.push(host);
            }
        }
        Self {
            by_port,
            hosts: ordered,
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.hosts.is_empty()
    }

    pub(crate) fn candidate_port(&self, port: u16) -> bool {
        self.by_port.contains_key(&port)
    }

    pub(crate) fn matches(&self, host: &str, port: u16) -> bool {
        let host = host.strip_suffix('.').unwrap_or(host);
        !host.is_empty()
            && self
                .by_port
                .get(&port)
                .is_some_and(|index| index.find(0, host).is_some())
    }

    pub(crate) fn matches_url(&self, url: &Url) -> bool {
        url.scheme() == "https"
            && url
                .port_or_known_default()
                .zip(url.host_str())
                .is_some_and(|(port, host)| self.matches(host, port))
    }
}

pub(crate) fn dns_name(host: &str) -> io::Result<String> {
    let name = crate::routing::normalize_domain_name(host).map_err(|_| invalid())?;
    if !matches!(
        rustls::pki_types::ServerName::try_from(name.as_str()),
        Ok(rustls::pki_types::ServerName::DnsName(_))
    ) {
        return Err(invalid());
    }
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mitm_host_supports_clash_patterns_and_optional_port() {
        let host = MitmHost::parse("+.MEDIA.example.COM.:8443").unwrap();
        assert_eq!(host.pattern(), "+.media.example.com");
        assert_eq!(host.port(), 8443);
        assert_eq!(host.canonical(), "+.media.example.com:8443");

        let index = PortDomainIndex::compile([host, MitmHost::parse("api.example.com").unwrap()]);
        assert!(index.matches("media.example.com", 8443));
        assert!(index.matches("a.b.media.example.com", 8443));
        assert!(!index.matches("media.example.com", 443));
        assert!(index.matches("api.example.com", 443));
        assert!(!index.matches("sub.api.example.com", 443));

        for invalid_entry in [
            "",
            "example.com:0",
            "example.com:99999",
            "example.com:",
            "https://example.com",
            "*.com",
        ] {
            assert!(MitmHost::parse(invalid_entry).is_err(), "{invalid_entry}");
        }
    }
}
