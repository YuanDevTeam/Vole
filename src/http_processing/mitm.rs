//! Selective business TLS termination. Trust installation belongs to the host.
use super::origin::{Origin, dns_name};
use crate::dns::policy::DomainIndex;
use std::{collections::BTreeSet, io};

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid selective TLS policy")
}

/// Compiles one explicit Clash/Mihomo domain pattern (`example.com`,
/// `.example.com`, `+.example.com`, or single-label `*` wildcards such as
/// `*.example.com` and `api.*.example.com`) into its canonical lower-case ASCII
/// form without a trailing dot.
fn compile_pattern(raw: &str) -> io::Result<String> {
    if raw.len() > 1024 || raw.chars().any(char::is_control) {
        return Err(invalid());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return Err(invalid());
    }
    let (prefix, rest) = if let Some(rest) = trimmed.strip_prefix("+.") {
        ("+.", rest)
    } else if let Some(rest) = trimmed.strip_prefix('.') {
        (".", rest)
    } else {
        ("", trimmed)
    };
    let body = rest.strip_suffix('.').unwrap_or(rest);
    if body.is_empty()
        || body.starts_with('.')
        || body.ends_with('.')
        || body.contains("..")
        || body.parse::<std::net::IpAddr>().is_ok()
    {
        return Err(invalid());
    }

    let mut labels = Vec::new();
    let mut concrete_labels = 0_usize;
    for label in body.split('.') {
        if label == "*" {
            labels.push("*".to_owned());
        } else {
            if label.contains('*') || label.contains('+') {
                return Err(invalid());
            }
            let normalized = dns_name(label)?;
            if normalized.contains('.')
                || normalized.is_empty()
                || normalized.len() > 63
                || normalized.starts_with('-')
                || normalized.ends_with('-')
                || !normalized
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err(invalid());
            }
            concrete_labels += 1;
            labels.push(normalized);
        }
    }
    if concrete_labels < 2 {
        return Err(invalid());
    }
    let Some(tld) = labels.last() else {
        return Err(invalid());
    };
    if tld == "*" || tld.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid());
    }
    let normalized_body = labels.join(".");
    if normalized_body.len() > 253 {
        return Err(invalid());
    }
    if !normalized_body.contains('*') {
        dns_name(&normalized_body)?;
    }
    Ok(format!("{prefix}{normalized_body}"))
}

const MAX_EXCLUDE_DOMAINS: usize = 512;

pub(super) struct Patterns(DomainIndex);

impl Patterns {
    pub(super) fn compile(raw: &[String]) -> io::Result<Self> {
        if raw.len() > MAX_EXCLUDE_DOMAINS {
            return Err(invalid());
        }
        let mut seen = BTreeSet::new();
        let mut index = DomainIndex::new();
        for entry in raw {
            let pattern = compile_pattern(entry)?;
            if seen.insert(pattern.clone()) {
                index.insert(&pattern, 0);
            }
        }
        Ok(Self(index))
    }

    pub(super) fn matches(&self, host: &str) -> bool {
        !host.is_empty() && self.0.find(0, host).is_some()
    }

    pub(super) fn covers(&self, origin: &Origin) -> bool {
        if origin.is_wildcard() {
            self.0.covers_subdomains(origin.host())
        } else {
            self.matches(origin.host())
        }
    }

    pub(super) fn excludes_url(&self, url: &url::Url) -> bool {
        url.scheme() == "https"
            && url
                .host_str()
                .is_some_and(|host| self.matches(host.strip_suffix('.').unwrap_or(host)))
    }
}

#[cfg(feature = "inbound-http")]
mod enabled {
    use super::super::{HttpContext, Intercept, Scheme, authority::Authority, io::Replay};
    use super::{Origin, Patterns, dns_name, invalid};
    use crate::{
        http_processing::private_context::CaMaterial,
        session::StreamSession,
        tcp_sniffer::{SniffOutcome, SniffProtocol, TcpSniffer},
    };
    use std::{io, sync::Arc, time::Duration};
    use tokio::io::{AsyncRead, AsyncWrite};
    use tokio_util::sync::CancellationToken;
    use url::Url;

    pub(in crate::http_processing) struct Mitm {
        origins: Box<[Origin]>,
        exclusions: Arc<Patterns>,
        authority: Arc<Authority>,
    }
    impl Mitm {
        pub(in crate::http_processing) fn compile(
            origins: impl Iterator<Item = Origin>,
            exclusions: Arc<Patterns>,
            ca: Option<&CaMaterial>,
        ) -> io::Result<Option<Arc<Self>>> {
            let origins: Box<[_]> = origins.collect();
            if origins.is_empty() {
                return Ok(None);
            }
            let ca = ca.ok_or_else(invalid)?;
            ca.validate_size()?;
            let authority = Authority::load(&ca.certificate, &ca.private_key)?;
            Ok(Some(Arc::new(Self {
                origins,
                exclusions,
                authority,
            })))
        }

        pub(in crate::http_processing) fn identity(&self) -> [u8; 32] {
            self.authority.identity()
        }

        pub(in crate::http_processing) fn candidate_port(&self, port: u16) -> bool {
            self.origins.iter().any(|origin| origin.port() == port)
        }

        pub(in crate::http_processing) fn permits(&self, name: &str, port: u16) -> bool {
            let Ok(name) = dns_name(name) else {
                return false;
            };
            self.origins
                .iter()
                .any(|origin| origin.port() == port && origin.matches_host(&name))
                && !self.exclusions.matches(&name)
        }

        pub(super) fn permits_url(&self, url: &Url, destination_port: u16) -> bool {
            url.port_or_known_default() == Some(destination_port)
                && self.origins.iter().any(|origin| origin.matches_url(url))
                && !self.exclusions.excludes_url(url)
        }
    }
    impl HttpContext {
        pub(in crate::http_processing) async fn intercept_tls<
            S: AsyncRead + AsyncWrite + Unpin + Send,
        >(
            &self,
            stream: &mut S,
            mut session: StreamSession,
            cancellation: CancellationToken,
        ) -> io::Result<Intercept> {
            let Some(policy) = self.policy().mitm() else {
                return Ok(Intercept::Transparent { prefix: Vec::new() });
            };
            if !policy.candidate_port(session.destination.port()) {
                return Ok(Intercept::Transparent { prefix: Vec::new() });
            }
            let mut sniffer = TcpSniffer::with_protocols(vec![SniffProtocol::Tls]);
            let outcome = tokio::select! {biased;()=cancellation.cancelled()=>return Ok(Intercept::Handled),result=sniffer.sniff(stream)=>result?};
            let prefix = sniffer.into_buffered();
            let SniffOutcome::Matched {
                protocol: SniffProtocol::Tls,
                domain,
            } = outcome
            else {
                // Includes both genuine ECH and GREASE. An outer cover name
                // does not authorize decrypting the hidden target.
                if self.policy().plain_port(session.destination.port())
                    && prefix.first().is_some_and(u8::is_ascii_uppercase)
                {
                    let mut replay = Replay::new(prefix, stream);
                    Box::pin(self.serve_h1(&mut replay, session, Scheme::Http, cancellation))
                        .await?;
                    return Ok(Intercept::Handled);
                }
                return Ok(Intercept::Transparent { prefix });
            };
            if !policy.permits(&domain, session.destination.port()) {
                return Ok(Intercept::Transparent { prefix });
            }
            session.capture_original();
            session.sniffed_domain = Some(domain.clone());
            let config = policy.authority.server_config(&domain)?;
            let replay = Replay::new(prefix, stream);
            let operation = async {
                let mut tls = tokio::time::timeout(
                    Duration::from_secs(10),
                    tokio_rustls::TlsAcceptor::from(config).accept_with(replay, |connection| {
                        connection.set_buffer_limit(Some(
                            crate::limits::ResourceLimits::default().tls_buffer_limit,
                        ))
                    }),
                )
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "business TLS handshake timed out")
                })?
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "business TLS handshake failed")
                })?;
                // Keep the unused H1 body/relay state out of an H2 session.
                if tls.get_ref().1.alpn_protocol() == Some(b"h2") {
                    self.serve_h2(&mut tls, session, cancellation.clone()).await
                } else {
                    Box::pin(self.serve_h1(&mut tls, session, Scheme::Https, cancellation.clone()))
                        .await
                }
            };
            tokio::select! {biased;()=cancellation.cancelled()=>{},result=operation=>result?}
            Ok(Intercept::Handled)
        }
        pub(in crate::http_processing) fn permits_https(
            &self,
            url: &Url,
            destination_port: u16,
        ) -> bool {
            self.policy()
                .mitm()
                .is_some_and(|policy| policy.permits_url(url, destination_port))
        }
    }
}
#[cfg(feature = "inbound-http")]
pub(in crate::http_processing) use enabled::Mitm;

#[cfg(all(test, feature = "inbound-http"))]
mod tests {
    use super::{Patterns, compile_pattern};
    use crate::http_processing::{
        config::{Document, HttpSettings},
        private_context::test_material,
    };

    #[test]
    fn selective_domains_follow_clash_explicit_domain_syntax() {
        // Exact domain matches only itself.
        let exact = Patterns::compile(&["Example.COM.".into()]).unwrap();
        assert!(exact.matches("example.com"));
        assert!(!exact.matches("api.example.com"));
        assert!(!exact.matches("notexample.com"));

        // Leading '.' matches one or more subdomain levels, excluding the root.
        let sub = Patterns::compile(&[".Example.COM.".into()]).unwrap();
        assert!(!sub.matches("example.com"));
        assert!(sub.matches("api.example.com"));
        assert!(sub.matches("a.b.example.com"));
        assert!(!sub.matches("notexample.com"));
        assert!(!sub.matches("api.example.com.evil"));

        // Leading '+.' matches both root and all subdomain levels.
        let root_and_sub = Patterns::compile(&["+.Example.COM.".into()]).unwrap();
        assert!(root_and_sub.matches("example.com"));
        assert!(root_and_sub.matches("api.example.com"));
        assert!(root_and_sub.matches("a.b.example.com"));
        assert!(!root_and_sub.matches("notexample.com"));

        // '*' matches exactly one DNS label (single-level wildcard).
        let single = Patterns::compile(&["*.example.com".into()]).unwrap();
        assert!(single.matches("api.example.com"));
        assert!(!single.matches("a.b.example.com"));
        assert!(!single.matches("example.com"));
        assert!(!single.matches("notexample.com"));

        // Middle and repeated single-label wildcards match Clash semantics.
        let middle = Patterns::compile(&["api.*.example.com".into()]).unwrap();
        assert!(middle.matches("api.us.example.com"));
        assert!(!middle.matches("api.example.com"));
        assert!(!middle.matches("api.us.east.example.com"));

        let multi = Patterns::compile(&["*.*.example.com".into()]).unwrap();
        assert!(multi.matches("a.b.example.com"));
        assert!(!multi.matches("a.example.com"));
        assert!(!multi.matches("a.b.c.example.com"));

        // Leading/trailing ASCII spaces are trimmed; internal spaces and control chars are rejected.
        let trimmed = Patterns::compile(&["  Example.COM.  ".into()]).unwrap();
        assert!(trimmed.matches("example.com"));

        // IDNA normalization works across prefixes and wildcards.
        let idna = Patterns::compile(&["+.例子.测试.".into()]).unwrap();
        assert!(idna.matches("xn--fsqu00a.xn--0zwm56d"));
        assert!(idna.matches("sub.xn--fsqu00a.xn--0zwm56d"));
        let idna_wild = Patterns::compile(&["*.例子.测试".into()]).unwrap();
        assert!(idna_wild.matches("sub.xn--fsqu00a.xn--0zwm56d"));
        assert!(!idna_wild.matches("a.b.xn--fsqu00a.xn--0zwm56d"));

        for name in [
            "",
            "   ",
            ".",
            "..",
            "+.",
            "+..",
            "+",
            "*",
            "*.",
            ".*",
            "+.*",
            "*.*",
            "localhost",
            "com",
            ".com",
            "+.com",
            "*.com",
            "*.*.com",
            "example.*",
            "..example.com",
            "+..example.com",
            "example.com..",
            "a..b.com",
            "+example.com",
            "++.example.com",
            "a.+.example.com",
            "a+.example.com",
            "a*b.example",
            "*example.com",
            "foo*.example.com",
            "**.example.com",
            "127.0.0.1",
            "*.127.0.0.1",
            ".127.0.0.1",
            "+.127.0.0.1",
            "[::1]",
            "::1",
            "foo.123",
            "geosite:cn",
            "rule-set:bank",
            "a.com,b.com",
            "https://example.com",
            "example.com:443",
            "example.com/path",
            "a b.example.com",
            "example.com\n",
            "\texample.com",
            "例子。测试",
            "-a.example.com",
            "a-.example.com",
            "_dmarc.example.com",
        ] {
            assert!(
                compile_pattern(name).is_err(),
                "expected rejection for {name:?}"
            );
        }

        // Duplicate canonical patterns deduplicate idempotently; distinct pattern forms are allowed together.
        assert!(Patterns::compile(&["*.example.com".into(), "*.EXAMPLE.COM.".into()]).is_ok());
        assert!(Patterns::compile(&["+.example.com".into(), "+.EXAMPLE.COM.".into()]).is_ok());
        assert!(Patterns::compile(&[".example.com".into(), ".EXAMPLE.COM.".into()]).is_ok());
        assert!(
            Patterns::compile(&[
                "example.com".into(),
                ".example.com".into(),
                "+.example.com".into(),
                "*.example.com".into(),
            ])
            .is_ok()
        );

        let max_valid: Vec<String> = (0..super::MAX_EXCLUDE_DOMAINS)
            .map(|i| format!("host-{i}.example.com"))
            .collect();
        assert!(Patterns::compile(&max_valid).is_ok());

        let mut over_limit = max_valid;
        over_limit.push("overflow.example.com".into());
        assert!(Patterns::compile(&over_limit).is_err());
    }

    #[test]
    fn runtime_mitm_binds_private_identity_and_keeps_existing_authority() {
        let candidate = Document::parse(
            "targets: [{origins: ['https://api.example.com'], intercept-only: true}]",
        )
        .unwrap()
        .candidate();
        let settings = HttpSettings {
            mitm_enabled: true,
            allow_intercept_only: true,
            ..Default::default()
        };
        assert!(candidate.bind_settings(&settings, None).is_err());
        assert!(
            candidate
                .bind_settings(&HttpSettings::default(), None)
                .unwrap()
                .mitm()
                .is_none()
        );

        let material = test_material();
        let first = candidate.bind_settings(&settings, Some(&material)).unwrap();
        let first = first.mitm().unwrap();
        let first_identity = first.identity();
        assert_eq!(first_identity, material.identity().unwrap());
        assert!(first.permits("API.example.com.", 443));
        assert!(!first.permits("example.com", 443));
        assert!(!first.permits("api.example.com", 8443));

        let second = candidate
            .bind_settings(&settings, Some(&test_material()))
            .unwrap();
        assert_ne!(first.identity(), second.mitm().unwrap().identity());
        assert_eq!(first.identity(), first_identity);

        let excluded = HttpSettings {
            exclude_domains: vec!["*.example.com".into()],
            ..settings
        };
        assert!(!candidate.requires_ca(&excluded).unwrap());
        assert!(
            candidate
                .bind_settings(&excluded, None)
                .unwrap()
                .mitm()
                .is_none()
        );
    }

    #[test]
    fn partial_wildcard_exclusions_apply_at_handshake_and_original_authority() {
        let candidate = Document::parse(
            "targets: [{origins: ['https://*.cdn.example.com:8443'], intercept-only: true}]",
        )
        .unwrap()
        .candidate();
        let mut settings = HttpSettings {
            mitm_enabled: true,
            allow_intercept_only: true,
            exclude_domains: vec![
                "blocked.cdn.example.com".into(),
                "*.one.cdn.example.com".into(),
                ".private.cdn.example.com".into(),
                "+.bank.cdn.example.com".into(),
            ],
            ..Default::default()
        };
        let policy = candidate
            .bind_settings(&settings, Some(&test_material()))
            .unwrap();
        let mitm = policy.mitm().unwrap();
        for (host, permitted) in [
            ("open.cdn.example.com", true),
            ("deep.open.cdn.example.com", true),
            ("cdn.example.com", false),
            ("blocked.cdn.example.com", false),
            ("a.one.cdn.example.com", false),
            ("deep.a.one.cdn.example.com", true),
            ("private.cdn.example.com", true),
            ("secret.private.cdn.example.com", false),
            ("deep.secret.private.cdn.example.com", false),
            ("bank.cdn.example.com", false),
            ("pay.bank.cdn.example.com", false),
            ("deep.pay.bank.cdn.example.com", false),
            ("notcdn.example.com", false),
        ] {
            let url = url::Url::parse(&format!("https://{host}:8443/path")).unwrap();
            assert_eq!(mitm.permits(host, 8443), permitted, "{host}");
            assert_eq!(mitm.permits_url(&url, 8443), permitted, "{host}");
            assert_eq!(policy.allows_target(&url), permitted, "{host}");
            assert!(!mitm.permits_url(&url, 443), "{host}");
        }
        // Single-level wildcards do NOT fully cover a multi-level wildcard origin.
        for partial in [
            vec!["*.cdn.example.com".into()],
            vec!["*.example.com".into()],
            vec![".*.cdn.example.com".into()],
            vec!["cdn.example.com".into()],
        ] {
            settings.exclude_domains = partial;
            assert!(
                candidate.requires_ca(&settings).unwrap(),
                "partial exclusion {:?} should still require CA",
                settings.exclude_domains
            );
        }
        // Suffix exclusions (and full wildcard-depth coverage) statically prune the wildcard origin.
        for full in [
            vec![".cdn.example.com".into()],
            vec!["+.cdn.example.com".into()],
            vec![".example.com".into()],
            vec!["+.example.com".into()],
            vec!["+.*.cdn.example.com".into()],
            vec!["*.cdn.example.com".into(), ".*.cdn.example.com".into()],
            vec!["+.cdn.*.com".into()],
        ] {
            settings.exclude_domains = full;
            assert!(
                !candidate.requires_ca(&settings).unwrap(),
                "full exclusion {:?} should not require CA",
                settings.exclude_domains
            );
            assert!(
                candidate
                    .bind_settings(&settings, None)
                    .unwrap()
                    .mitm()
                    .is_none()
            );
        }
    }

    #[test]
    fn h3_fallback_uses_active_rewrites_and_the_original_authority() {
        let candidate = Document::parse(
            r#"
targets:
  - origins: ['https://*.cdn.example.com:8443']
    rules:
      - response:
          headers: [{set: {x-rewritten: yes}}]
  - origins: ['https://diagnostic.example.com:9443']
    intercept-only: true
  - origins: ['http://plain.example.com:8080']
    rules:
      - request: {url: {reject: true}}
  - origins: ['https://empty.example.com']
    rules:
      - response: {body: [{json-patch: []}]}
"#,
        )
        .unwrap()
        .candidate();
        let settings = HttpSettings {
            mitm_enabled: true,
            allow_intercept_only: true,
            exclude_domains: vec!["*.private.cdn.example.com".into()],
            ..Default::default()
        };
        let material = test_material();
        let policy = candidate.bind_settings(&settings, Some(&material)).unwrap();
        for (host, port, expected) in [
            ("sub.cdn.example.com", 8443, true),
            ("deep.sub.cdn.example.com", 8443, true),
            ("cdn.example.com", 8443, false),
            ("a.private.cdn.example.com", 8443, false),
            ("sub.cdn.example.com", 443, false),
            ("diagnostic.example.com", 9443, false),
            ("plain.example.com", 8080, false),
            ("empty.example.com", 443, false),
        ] {
            let url = url::Url::parse(&format!("https://{host}:{port}/path")).unwrap();
            assert_eq!(
                policy.h3_fallback_for_udp(port, Some(host)),
                expected,
                "{url}"
            );
            assert_eq!(policy.h3_fallback_for_url(&url), expected, "{url}");
        }
        assert!(policy.h3_fallback_for_udp(8443, None));
        assert!(!policy.h3_fallback_for_udp(443, None));
        assert!(!policy.h3_fallback_for_udp(9443, None));
        // Single-level '*.cdn.example.com' only excludes 1-label subdomains, leaving deeper subdomains active.
        let single_level = HttpSettings {
            exclude_domains: vec!["*.cdn.example.com".into()],
            ..settings.clone()
        };
        let single_policy = candidate
            .bind_settings(&single_level, Some(&material))
            .unwrap();
        assert!(single_policy.h3_fallback_for_udp(8443, None));
        assert!(!single_policy.h3_fallback_for_udp(8443, Some("sub.cdn.example.com")));
        assert!(single_policy.h3_fallback_for_udp(8443, Some("deep.sub.cdn.example.com")));

        for settings in [
            HttpSettings {
                mitm_enabled: false,
                ..settings.clone()
            },
            HttpSettings {
                rewrite_enabled: false,
                ..settings.clone()
            },
            HttpSettings {
                exclude_domains: vec![".cdn.example.com".into()],
                ..settings.clone()
            },
            HttpSettings {
                exclude_domains: vec!["+.cdn.example.com".into()],
                ..settings
            },
        ] {
            let policy = candidate.bind_settings(&settings, Some(&material)).unwrap();
            assert!(!policy.h3_fallback_for_udp(8443, None));
            assert!(!policy.h3_fallback_for_url(
                &url::Url::parse("https://sub.cdn.example.com:8443/path").unwrap()
            ));
        }
    }
}
