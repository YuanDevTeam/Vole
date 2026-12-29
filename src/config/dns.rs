use super::*;

pub(crate) const DEFAULT_DNS_NAMESERVERS: &[&str] =
    &["https://8.8.8.8/dns-query", "https://1.1.1.1/dns-query"];
pub(crate) const DEFAULT_DNS_BOOTSTRAP: &[&str] = &["system", "tcp://8.8.8.8", "tcp://1.1.1.1"];

pub(super) fn default_nameservers() -> Vec<String> {
    DEFAULT_DNS_NAMESERVERS
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}
pub(super) fn default_bootstrap() -> Vec<String> {
    DEFAULT_DNS_BOOTSTRAP
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}
pub(super) fn redir_host() -> String {
    "redir-host".into()
}
pub(super) fn default_ipv6_timeout() -> u64 {
    100
}

impl Default for DnsConfig {
    fn default() -> Self {
        // Empty targets are sufficient for the built-in DIRECT upstreams.
        let raw: RawDnsConfig = crate::config::yaml::from_str("{}").expect("DNS defaults");
        raw.normalize(
            RouteTargetLookup {
                active: &RouteTargetsByName::new(),
                omitted: &HashSet::new(),
            },
            false,
        )
        .expect("valid DNS defaults")
    }
}
impl DnsConfig {
    pub(super) fn disabled() -> Result<Self> {
        Ok(Self::default())
    }
}

fn parse_dns_listen(listen: Option<&str>) -> Result<Option<SocketAddr>> {
    let Some(listen) = listen.map(str::trim).filter(|listen| !listen.is_empty()) else {
        return Ok(None);
    };
    if let Ok(address) = listen.parse::<SocketAddr>() {
        return Ok(Some(address));
    }
    let parsed = listen
        .strip_prefix("localhost:")
        .map(|port| (IpAddr::V4(Ipv4Addr::LOCALHOST), port))
        .or_else(|| {
            listen
                .strip_prefix(':')
                .map(|port| (IpAddr::V4(Ipv4Addr::UNSPECIFIED), port))
        });
    let Some((host, port)) = parsed else {
        return invalid("dns.listen requires an IP, localhost or empty host and a numeric port");
    };
    let port = port.parse::<u16>().map_err(|_| {
        VoleError::InvalidConfig("dns.listen port must be between 0 and 65535".into())
    })?;
    Ok(Some(SocketAddr::new(host, port)))
}

fn converge_dns_listen(address: SocketAddr, allow_lan: bool) -> SocketAddr {
    if !allow_lan && !address.ip().is_loopback() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), address.port())
    } else {
        address
    }
}

fn is_self_dns_listen(
    server: &DnsNameserver,
    configured: Option<SocketAddr>,
    effective: Option<SocketAddr>,
) -> bool {
    let Some(configured) = configured else {
        return false;
    };
    if !matches!(server.route, DnsRoute::Direct | DnsRoute::Rules) {
        return false;
    }
    if !matches!(server.transport, DnsTransport::Udp | DnsTransport::Tcp) {
        return false;
    }
    if configured.port() == 0 || server.port != configured.port() {
        return false;
    }
    let configured_ip = configured.ip().to_canonical();
    match &server.address {
        DnsAddress::Ip(ip) => {
            let ip = ip.to_canonical();
            ip == configured_ip
                || (configured_ip.is_unspecified()
                    && ip.is_loopback()
                    && configured_ip.is_ipv4() == ip.is_ipv4())
                || effective.is_some_and(|addr| ip == addr.ip().to_canonical())
        }
        DnsAddress::Domain(host) if host.eq_ignore_ascii_case("localhost") => {
            configured_ip.is_loopback()
                || configured_ip.is_unspecified()
                || effective.is_some_and(|addr| addr.ip().is_loopback())
        }
        _ => false,
    }
}

fn filter_self_dns_policies(
    policies: Vec<DnsNameserverPolicy>,
    configured: Option<SocketAddr>,
    effective: Option<SocketAddr>,
) -> Vec<DnsNameserverPolicy> {
    policies
        .into_iter()
        .filter_map(|mut policy| {
            let filtered: Vec<_> = policy
                .nameservers
                .into_vec()
                .into_iter()
                .filter(|server| !is_self_dns_listen(server, configured, effective))
                .collect();
            if filtered.is_empty() {
                None
            } else {
                policy.nameservers = filtered.into_boxed_slice();
                Some(policy)
            }
        })
        .collect()
}

fn direct_proxy_fallback(
    nameservers: &[DnsNameserver],
    default_nameservers: &[DnsNameserver],
) -> Vec<DnsNameserver> {
    let direct: Vec<_> = nameservers
        .iter()
        .filter(|server| matches!(server.route, DnsRoute::Direct | DnsRoute::Rules))
        .cloned()
        .map(|mut server| {
            server.route = DnsRoute::Direct;
            server
        })
        .collect();
    if !direct.is_empty() {
        direct
    } else {
        default_nameservers.to_vec()
    }
}

impl RawDnsConfig {
    pub(super) fn normalize(
        self,
        targets: RouteTargetLookup<'_>,
        allow_lan: bool,
    ) -> Result<DnsConfig> {
        if self.prefer_h3 && !cfg!(feature = "dns-quic") {
            return invalid("DNS HTTP/3 support is disabled at build time");
        }
        let configured_listen = parse_dns_listen(self.listen.as_deref())?;
        let effective_listen =
            configured_listen.map(|address| converge_dns_listen(address, allow_lan));
        let active_configured = self.enable.then_some(configured_listen).flatten();
        let active_effective = self.enable.then_some(effective_listen).flatten();
        let fake_ip = self.fake_ip()?;
        if self.enable && self.nameserver.is_empty() {
            return invalid("enabled DNS requires nameserver");
        }
        if self.default_nameserver.is_empty() {
            return invalid("default-nameserver requires at least one server");
        }
        let parse = |values: Vec<String>, route| {
            values
                .iter()
                .map(|value| parse_dns_nameserver(value, targets, route))
                .collect::<Result<Vec<_>>>()
        };
        let main_route = if self.respect_rules {
            DnsRoute::Rules
        } else {
            DnsRoute::Direct
        };
        let mut default_nameservers = parse(self.default_nameserver, DnsRoute::Direct)?;
        default_nameservers
            .retain(|server| !is_self_dns_listen(server, active_configured, active_effective));
        if default_nameservers.is_empty() {
            return invalid("default-nameserver requires at least one server");
        }
        if default_nameservers.iter().any(|server| {
            matches!(
                server.address,
                DnsAddress::Domain(_) | DnsAddress::Source(DnsSource::Dhcp(_))
            )
        }) {
            return invalid("default-nameserver requires literal IP addresses");
        }
        let mut nameservers = parse(self.nameserver, main_route)?;
        nameservers
            .retain(|server| !is_self_dns_listen(server, active_configured, active_effective));
        if self.enable && nameservers.is_empty() {
            nameservers = default_nameservers.clone();
        }
        let nameserver_policies = filter_self_dns_policies(
            normalize_dns_nameserver_policies(self.nameserver_policies, targets, main_route)?,
            active_configured,
            active_effective,
        );
        let mut fallback_servers = parse(self.fallback, main_route)?;
        fallback_servers
            .retain(|server| !is_self_dns_listen(server, active_configured, active_effective));
        let fallback = self
            .fallback_filter
            .normalize(fallback_servers, self.fallback_lazy_query)?;
        let proxy_policies = filter_self_dns_policies(
            normalize_dns_nameserver_policies(self.proxy_policies, targets, DnsRoute::Direct)?,
            active_configured,
            active_effective,
        );
        let had_proxy_nameservers = !self.proxy_nameserver.is_empty();
        let mut proxy_nameservers = parse(self.proxy_nameserver, DnsRoute::Direct)?;
        proxy_nameservers
            .retain(|server| !is_self_dns_listen(server, active_configured, active_effective));
        if proxy_nameservers.is_empty()
            && had_proxy_nameservers
            && (self.respect_rules || !proxy_policies.is_empty())
        {
            proxy_nameservers = direct_proxy_fallback(&nameservers, &default_nameservers);
        }
        if (self.respect_rules || !proxy_policies.is_empty()) && proxy_nameservers.is_empty() {
            return invalid(
                "respect-rules and proxy-server-nameserver-policy require proxy-server-nameserver",
            );
        }
        let had_direct_nameservers = !self.direct_nameserver.is_empty();
        let mut direct_nameservers = parse(self.direct_nameserver, DnsRoute::Direct)?;
        direct_nameservers
            .retain(|server| !is_self_dns_listen(server, active_configured, active_effective));
        if direct_nameservers.is_empty() && had_direct_nameservers && self.respect_rules {
            direct_nameservers = direct_proxy_fallback(&nameservers, &default_nameservers);
        }
        Ok(DnsConfig {
            fallback,
            fake_ip,
            enable: self.enable,
            listen: effective_listen,
            ipv6: self.ipv6,
            prefer_h3: self.prefer_h3,
            ipv6_timeout: Duration::from_millis(if self.ipv6_timeout == 0 {
                default_ipv6_timeout()
            } else {
                self.ipv6_timeout
            }),
            cache_max_size: if self.cache_max_size == 0 {
                crate::dns::MAX_CACHE_ENTRIES
            } else {
                self.cache_max_size
            },
            cache_algorithm: if self.cache_algorithm == "arc" {
                DnsCacheAlgorithm::Arc
            } else {
                DnsCacheAlgorithm::Lru
            },
            nameservers,
            nameserver_policies,
            default_nameservers,
            proxy_nameservers,
            proxy_policies,
            direct_nameservers,
            direct_follow_policy: self.direct_follow_policy,
            use_hosts: self.use_hosts,
            use_system_hosts: self.use_system_hosts,
            hosts: vec![HostEntry {
                pattern: "localhost".into(),
                value: HostValue::Addresses(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
            }],
        })
    }
}

pub(super) fn parse_dns_nameserver(
    input: &str,
    targets: RouteTargetLookup<'_>,
    default_route: DnsRoute,
) -> Result<DnsNameserver> {
    parse_dns_nameserver_with_route(input, Some(targets), default_route)
}

/// A node's private DNS fixes its dispatcher independently of the URL route
/// token. Keep the original URL so every keyed option is decoded once.
pub(super) fn parse_node_dns_nameserver(input: &str) -> Result<DnsNameserver> {
    parse_dns_nameserver_with_route(input, None, DnsRoute::Direct)
}

fn parse_dns_nameserver_with_route(
    input: &str,
    targets: Option<RouteTargetLookup<'_>>,
    default_route: DnsRoute,
) -> Result<DnsNameserver> {
    let bad = || {
        VoleError::InvalidConfig(
            "invalid DNS upstream; supported transports are UDP, TCP, TLS, HTTP(S), QUIC, RCODE, system and DHCP"
                .into(),
        )
    };
    let (endpoint, fragment) = input.split_once('#').unwrap_or((input, ""));
    let (route_name, mut options) =
        parse_nameserver_options(fragment, !endpoint.starts_with("https://"))?;
    let allow_udp_reuse = cfg!(any(target_os = "linux", target_os = "android"))
        && targets.is_some()
        && route_name == "DIRECT";
    let validate = |server: DnsNameserver| {
        if server.options.udp_reuse
            && !(allow_udp_reuse
                && server.transport == DnsTransport::Udp
                && matches!(
                    server.address,
                    DnsAddress::Ip(IpAddr::V4(ip))
                        if ip.is_private() || (cfg!(target_os = "linux") && ip.is_loopback())
                ))
        {
            return invalid(
                "udp-reuse requires an explicit DIRECT UDP upstream with a private IPv4 address on Linux or Android, or a loopback IPv4 address on Linux",
            );
        }
        Ok(server)
    };
    // Special sources remain physical, but use the same query wrappers.
    let source = match endpoint {
        "system" | "system://" | "dhcp://system" => Some(DnsSource::System),
        endpoint if endpoint.starts_with("dhcp://") => {
            let interface = &endpoint[7..];
            crate::dns::source::validate_interface(interface).map_err(|_| bad())?;
            Some(DnsSource::Dhcp(interface.into()))
        }
        _ => None,
    };
    if let Some(source) = source {
        return validate(DnsNameserver {
            address: DnsAddress::Source(source),
            transport: DnsTransport::Udp,
            port: 53,
            route: DnsRoute::Direct,
            path: None,
            http_auth: None,
            options,
        });
    }
    let route = match targets {
        Some(targets) if !route_name.is_empty() => match route_name.as_str() {
            "DIRECT" | "COMPATIBLE" => DnsRoute::Direct,
            "REJECT" => DnsRoute::Reject,
            "REJECT-DROP" => DnsRoute::RejectDrop,
            "RULES" => DnsRoute::Rules,
            _ => match targets.active.get(&route_name).copied() {
                Some(id) => DnsRoute::Route(id),
                None if targets.omitted.contains(route_name.as_str()) => DnsRoute::Reject,
                None => {
                    options.interface = EgressOptions::normalize(route_name, 0)?.interface;
                    DnsRoute::Direct
                }
            },
        },
        _ => default_route,
    };
    if let Ok(address) = endpoint.parse::<IpAddr>() {
        return validate(DnsNameserver {
            address: address.into(),
            transport: DnsTransport::Udp,
            port: 53,
            route,
            path: None,
            http_auth: None,
            options,
        });
    }
    let endpoint = if endpoint.contains("://") {
        endpoint.to_owned()
    } else {
        format!("udp://{endpoint}")
    };
    let url = Url::parse(&endpoint).map_err(|_| bad())?;
    if url.scheme() == "rcode" {
        let host = url.host_str().ok_or_else(bad)?;
        let rcode = match host {
            "success" => 0,
            "format_error" => 1,
            "server_failure" => 2,
            "name_error" => 3,
            "not_implemented" => 4,
            "refused" => 5,
            _ => return Err(bad()),
        };
        // Mihomo selects the local client by URL host. Paths and query
        // parameters do not modify its behavior; a port changes the host.
        if url.port().is_some() {
            return Err(bad());
        }
        return validate(DnsNameserver {
            transport: DnsTransport::Rcode(rcode),
            address: DnsAddress::Domain(host.to_owned()),
            port: 0,
            route,
            path: None,
            http_auth: None,
            options,
        });
    }
    let (transport, default_port) = match url.scheme() {
        "udp" => (DnsTransport::Udp, 53),
        "tcp" => (DnsTransport::Tcp, 53),
        "tls" => (DnsTransport::Tls, 853),
        "https" => (DnsTransport::Https, 443),
        "http" => (DnsTransport::Http, 80),
        "quic" if cfg!(feature = "dns-quic") => (DnsTransport::Quic, 853),
        "quic" => return invalid("DNS QUIC support is disabled at build time"),
        _ => return Err(bad()),
    };
    let http = matches!(transport, DnsTransport::Http | DnsTransport::Https);
    let has_userinfo = endpoint.split_once("://").is_some_and(|(_, rest)| {
        rest.split(['/', '?'])
            .next()
            .is_some_and(|authority| authority.contains('@'))
    });
    if url.fragment().is_some() {
        return Err(bad());
    }
    let http_auth = if http && has_userinfo {
        use base64::Engine as _;
        let mut value = percent_decode_bytes(url.username())?;
        value.push(b':');
        value.extend_from_slice(&percent_decode_bytes(url.password().unwrap_or_default())?);
        let encoded_len = value.len().div_ceil(3).saturating_mul(4);
        if encoded_len + 6 > crate::dns::MAX_HTTP_HEADER_BYTES {
            return invalid("DNS HTTP authentication exceeds the header budget");
        }
        Some(DnsHttpAuth(
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(value)
            )
            .into(),
        ))
    } else {
        None
    };
    let address = match url.host().ok_or_else(bad)? {
        Host::Ipv4(ip) => DnsAddress::Ip(ip.into()),
        Host::Ipv6(ip) => DnsAddress::Ip(ip.into()),
        Host::Domain(host) => match host.parse::<IpAddr>() {
            Ok(ip) => DnsAddress::Ip(ip),
            Err(_) => DnsAddress::Domain(crate::dns::canonicalize_name(host).map_err(|_| bad())?),
        },
    };
    let path = if http {
        // URL's browser-style parser resolves dot segments; Mihomo's URL.Path
        // keeps them. Decode the original path before rebuilding its escapes.
        let rest = endpoint.split_once("://").expect("DNS URL has a scheme").1;
        let path = rest.find(['/', '?']).map_or("/", |index| {
            let tail = &rest[index..];
            if tail.starts_with('/') {
                tail.split('?').next().unwrap_or("/")
            } else {
                "/"
            }
        });
        Some(normalize_http_path(path)?)
    } else {
        None
    };
    let port = url.port().unwrap_or(default_port);
    validate_port(port, "DNS nameserver")?;
    validate(DnsNameserver {
        transport,
        address,
        port,
        route,
        path,
        http_auth,
        options,
    })
}

fn parse_nameserver_options(
    fragment: &str,
    ignore_h3: bool,
) -> Result<(String, DnsNameserverOptions)> {
    let fragment = percent_decode(fragment)?;
    let mut route = String::new();
    let mut params = std::collections::BTreeMap::new();
    for part in fragment.split('&') {
        if let Some((key, value)) = part.split_once('=') {
            params.insert(key, value);
        } else {
            route = part.to_owned();
        }
    }
    let mut options = DnsNameserverOptions::default();
    let mut disabled = std::collections::BTreeSet::new();
    for (key, value) in params {
        match key {
            "ecs" if !value.is_empty() => {
                let (address, prefix) = value
                    .split_once('/')
                    .map_or((value, None), |(a, p)| (a, Some(p)));
                let address = address
                    .parse::<IpAddr>()
                    .map_err(|_| VoleError::InvalidConfig("invalid DNS ECS address".into()))?;
                let bits = if address.is_ipv4() { 32 } else { 128 };
                let prefix_len = prefix
                    .map_or(Ok(bits), |p| p.parse::<u8>())
                    .map_err(|_| VoleError::InvalidConfig("invalid DNS ECS prefix".into()))?;
                if prefix_len > bits {
                    return invalid("invalid DNS ECS prefix");
                }
                options.ecs = Some(DnsEcs {
                    address,
                    prefix_len,
                });
            }
            "ecs" => {}
            "ecs-override" => options.ecs_override = value == "true",
            "disable-ipv4" if value == "true" => {
                disabled.insert(1);
            }
            "disable-ipv6" if value == "true" => {
                disabled.insert(28);
            }
            "disable-ipv4" | "disable-ipv6" => {}
            key if key.starts_with("disable-qtype-") => {
                if value == "true"
                    && let Ok(kind) = key[14..].parse::<u16>()
                    && valid_disabled_type(kind)
                {
                    disabled.insert(kind);
                }
            }
            "skip-cert-verify" => options.skip_cert_verify = value == "true",
            "name-cert-verify" => {
                options.verification_name = normalize_verification_name(Some(value.to_owned()))?
            }
            "disable-reuse" => options.disable_reuse = value == "true",
            "udp-reuse" => {
                options.udp_reuse = value.parse().map_err(|_| {
                    VoleError::InvalidConfig("udp-reuse must be true or false".into())
                })?;
            }
            "h3" if value != "true" || ignore_h3 => {}
            "h3" if cfg!(feature = "dns-quic") => options.force_h3 = true,
            _ => return invalid("unsupported DNS upstream parameter"),
        }
    }
    options.disabled_types = disabled.into_iter().collect();
    Ok((route, options))
}

fn valid_disabled_type(kind: u16) -> bool {
    // Registered RR constructors in the fixed Mihomo miekg/dns v1.1.63
    // reference. Unknown 16-bit questions remain forwardable, not filters.
    matches!(kind, 1..=10 | 12..=21 | 23..=33 | 35..=37 | 39 | 41..=53 | 55..=65 | 99..=102 | 104..=109 | 128 | 249 | 250 | 255..=258 | 260 | 32768 | 32769)
}

#[cfg(test)]
mod upstream_options_tests {
    use super::*;

    fn parse_dns_nameserver(
        input: &str,
        active: &RouteTargetsByName,
        default_route: DnsRoute,
    ) -> Result<DnsNameserver> {
        super::parse_dns_nameserver(
            input,
            RouteTargetLookup {
                active,
                omitted: &HashSet::new(),
            },
            default_route,
        )
    }

    #[test]
    fn udp_reuse_requires_an_explicit_trusted_endpoint() {
        let targets = RouteTargetsByName::new();
        let parse = |url| parse_dns_nameserver(url, &targets, DnsRoute::Direct);
        for (url, supported) in [
            (
                "udp://192.168.1.53:5353#DIRECT&udp-reuse=true",
                cfg!(any(target_os = "linux", target_os = "android")),
            ),
            ("127.0.0.1#DIRECT&udp-reuse=true", cfg!(target_os = "linux")),
        ] {
            let server = parse(url);
            if supported {
                assert!(server.unwrap().options.udp_reuse);
            } else {
                assert!(server.unwrap_err().to_string().contains("udp-reuse"));
            }
        }
        for url in [
            "udp://192.168.1.53#udp-reuse=true",
            "udp://192.168.1.53#COMPATIBLE&udp-reuse=true",
            "udp://192.168.1.53#eth0&udp-reuse=true",
            "udp://192.168.1.53#RULES&udp-reuse=true",
            "udp://1.1.1.1#DIRECT&udp-reuse=true",
            "udp://[::1]#DIRECT&udp-reuse=true",
            "udp://dns.example#DIRECT&udp-reuse=true",
            "tcp://192.168.1.53#DIRECT&udp-reuse=true",
            "system#DIRECT&udp-reuse=true",
            "dhcp://eth0#DIRECT&udp-reuse=true",
            "rcode://success#DIRECT&udp-reuse=true",
            "udp://192.168.1.53#DIRECT&udp-reuse=1",
        ] {
            assert!(parse(url).unwrap_err().to_string().contains("udp-reuse"));
        }
        assert!(parse_node_dns_nameserver("udp://192.168.1.53#DIRECT&udp-reuse=true").is_err());
        for url in ["1.1.1.1", "1.1.1.1#udp-reuse=false"] {
            assert!(!parse(url).unwrap().options.udp_reuse);
        }
    }

    #[test]
    fn dns_interface_selector_prefers_proxy_names_and_separates_pool_identity() {
        let mut targets = RouteTargetsByName::new();
        let target = RouteTargetId::Proxy(ProxyId::from_index(0));
        targets.insert("eth0".into(), target);
        let proxy =
            parse_dns_nameserver("tls://192.0.2.53#eth0", &targets, DnsRoute::Direct).unwrap();
        assert_eq!(proxy.route, DnsRoute::Route(target));
        assert!(proxy.options.interface.is_none());
        let interface =
            parse_dns_nameserver("tls://192.0.2.53#eth1", &targets, DnsRoute::Rules).unwrap();
        assert_eq!(interface.route, DnsRoute::Direct);
        assert_eq!(interface.options.interface.as_deref(), Some("eth1"));
        let other =
            parse_dns_nameserver("tls://192.0.2.53#eth2", &targets, DnsRoute::Direct).unwrap();
        let mut keys = std::collections::HashSet::new();
        keys.insert(interface);
        keys.insert(other);
        assert_eq!(keys.len(), 2);
        assert_eq!(
            parse_dns_nameserver(
                "tcp://192.0.2.53#Ethernet%202&disable-reuse=true",
                &targets,
                DnsRoute::Direct
            )
            .unwrap()
            .options
            .interface
            .as_deref(),
            Some("Ethernet 2")
        );
    }

    #[test]
    fn dns_quic_feature_gates_and_plain_http_fragment() {
        let targets = RouteTargetsByName::new();
        let quic = parse_dns_nameserver("quic://dns.example", &targets, DnsRoute::Direct);
        let h3 = parse_dns_nameserver(
            "https://dns.example/dns-query#h3=true",
            &targets,
            DnsRoute::Direct,
        );
        let raw: RawDnsConfig = crate::config::yaml::from_str("prefer-h3: true").unwrap();
        let preferred = raw.normalize(
            RouteTargetLookup {
                active: &targets,
                omitted: &HashSet::new(),
            },
            false,
        );
        if cfg!(feature = "dns-quic") {
            let quic = quic.unwrap();
            assert_eq!(quic.port, 853);
            assert_eq!(quic.transport, DnsTransport::Quic);
            assert!(h3.unwrap().options.force_h3);
            assert!(preferred.unwrap().prefer_h3);
        } else {
            assert!(quic.is_err());
            assert!(h3.is_err());
            assert!(preferred.is_err());
        }
        let http = parse_dns_nameserver(
            "http://dns.example/dns-query#h3=true",
            &targets,
            DnsRoute::Direct,
        )
        .unwrap();
        assert_eq!(http.transport, DnsTransport::Http);
        assert!(!http.options.force_h3);
    }

    #[test]
    fn doh_url_clears_query_and_preserves_only_decoded_basic_identity() {
        use base64::Engine as _;
        let server = parse_dns_nameserver(
            "https://a%3Alice:p%40ss@dns.example/a%2Fb%20c?discard=secret#DIRECT&ecs=192.0.2.1",
            &RouteTargetsByName::new(),
            DnsRoute::Direct,
        )
        .unwrap();
        assert_eq!(server.path.as_deref(), Some("/a/b%20c"));
        assert_eq!(server.port, 443);
        let auth = server.http_auth.as_ref().unwrap();
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(auth.0.strip_prefix("Basic ").unwrap())
                .unwrap(),
            b"a:lice:p@ss"
        );
        assert_eq!(format!("{auth:?}"), "DnsHttpAuth([redacted])");
        let dot_path = parse_dns_nameserver(
            "https://dns.example/a/%2e%2e/b",
            &RouteTargetsByName::new(),
            DnsRoute::Direct,
        )
        .unwrap();
        assert_eq!(dot_path.path.as_deref(), Some("/a/../b"));
        for (userinfo, decoded) in [
            ("alice", &b"alice:"[..]),
            ("", &b":"[..]),
            ("%FF:%00", &b"\xff:\0"[..]),
        ] {
            let server = parse_dns_nameserver(
                &format!("http://{userinfo}@192.0.2.1?discard"),
                &RouteTargetsByName::new(),
                DnsRoute::Direct,
            )
            .unwrap();
            assert_eq!(server.path.as_deref(), Some("/"));
            assert_eq!(
                base64::engine::general_purpose::STANDARD
                    .decode(server.http_auth.unwrap().0.strip_prefix("Basic ").unwrap())
                    .unwrap(),
                decoded
            );
        }
    }

    #[test]
    fn non_http_nameservers_ignore_http_only_url_components() {
        for scheme in ["udp", "tcp", "tls", "quic"] {
            if scheme == "quic" && !cfg!(feature = "dns-quic") {
                continue;
            }
            let bare = format!("{scheme}://192.0.2.53#DIRECT&ecs=192.0.2.7/24");
            let decorated = format!(
                "{scheme}://user:password@192.0.2.53/ignored?unused=value#DIRECT&ecs=192.0.2.7/24"
            );
            let targets = RouteTargetsByName::new();
            let expected = parse_dns_nameserver(&bare, &targets, DnsRoute::Direct).unwrap();
            let actual = parse_dns_nameserver(&decorated, &targets, DnsRoute::Direct).unwrap();
            assert_eq!(actual, expected);
            assert_eq!(parse_node_dns_nameserver(&decorated).unwrap(), expected);
            assert!(actual.path.is_none());
            assert!(actual.http_auth.is_none());
        }
    }

    #[test]
    fn upstream_options_decode_fragments_and_use_last_values() {
        let server = parse_dns_nameserver(
            "tls://192.0.2.1#DIRECT%26RULES%26ecs=2001:db8::7/57%26ecs-override=true%26disable-ipv4=true%26disable-ipv6=True%26disable-qtype-16=true%26disable-qtype-65280=true%26skip-cert-verify=false%26skip-cert-verify=true%26name-cert-verify=dns.example%26disable-reuse=true",
            &RouteTargetsByName::new(),
            DnsRoute::Direct,
        ).unwrap();
        assert_eq!(server.route, DnsRoute::Rules);
        assert_eq!(server.options.ecs.unwrap().prefix_len, 57);
        assert!(server.options.ecs_override);
        assert_eq!(&*server.options.disabled_types, &[1, 16]);
        assert!(server.options.skip_cert_verify);
        assert_eq!(
            server.options.verification_name.as_deref(),
            Some("dns.example")
        );
        assert!(server.options.disable_reuse);
        let parameter_only = parse_dns_nameserver(
            "192.0.2.1#disable-ipv6=true",
            &RouteTargetsByName::new(),
            DnsRoute::Rules,
        )
        .unwrap();
        assert_eq!(parameter_only.route, DnsRoute::Rules);
        assert_eq!(&*parameter_only.options.disabled_types, &[28]);
    }

    #[test]
    fn upstream_options_survive_system_dhcp_and_rcode_parsing() {
        for endpoint in [
            "system",
            "system://",
            "dhcp://system",
            "dhcp://en0",
            "rcode://refused",
        ] {
            let server = parse_dns_nameserver(
                &format!("{endpoint}#ecs=192.0.2.9&disable-ipv6=true"),
                &RouteTargetsByName::new(),
                DnsRoute::Direct,
            )
            .unwrap();
            assert_eq!(server.options.ecs.unwrap().prefix_len, 32);
            assert_eq!(&*server.options.disabled_types, &[28]);
            if endpoint == "dhcp://en0" {
                assert!(
                    matches!(server.address, DnsAddress::Source(DnsSource::Dhcp(ref interface)) if interface.as_ref() == "en0")
                );
            }
        }
    }

    #[test]
    fn dns_listen_parsing_and_allow_lan_convergence() {
        let parse = |yaml: &str| Config::parse_yaml(yaml.as_bytes());
        let check = |allow_lan: bool, listen: &str, expected: &str| {
            let yaml = format!(
                "allow-lan: {allow_lan}\ndns:\n  enable: true\n  listen: '{listen}'\n  nameserver: [223.5.5.5]\n"
            );
            let config = parse(&yaml).unwrap();
            assert_eq!(
                config.dns.listen,
                Some(expected.parse::<SocketAddr>().unwrap()),
                "allow_lan={allow_lan}, listen={listen}"
            );
        };

        // allow-lan: false converges non-loopback addresses to 127.0.0.1:PORT.
        check(false, "127.0.0.1:7874", "127.0.0.1:7874");
        check(false, "localhost:5353", "127.0.0.1:5353");
        check(false, "[::1]:7874", "[::1]:7874");
        check(false, "0.0.0.0:1053", "127.0.0.1:1053");
        check(false, ":53", "127.0.0.1:53");
        check(false, "[::]:7874", "127.0.0.1:7874");
        check(false, "192.168.1.1:5353", "127.0.0.1:5353");

        // allow-lan: true preserves non-loopback addresses.
        check(true, "0.0.0.0:1053", "0.0.0.0:1053");
        check(true, ":53", "0.0.0.0:53");
        check(true, "[::]:7874", "[::]:7874");
        check(true, "192.168.1.1:5353", "192.168.1.1:5353");

        // Empty listen disables the standalone listener.
        let empty =
            parse("dns:\n  enable: true\n  listen: ''\n  nameserver: [223.5.5.5]\n").unwrap();
        assert_eq!(empty.dns.listen, None);

        // Invalid syntax is rejected.
        for bad in ["not-an-addr", "127.0.0.1:99999", "example.com:53"] {
            let yaml =
                format!("dns:\n  enable: true\n  listen: '{bad}'\n  nameserver: [223.5.5.5]\n");
            assert!(parse(&yaml).is_err(), "expected invalid dns.listen: {bad}");
        }
    }

    #[test]
    fn dns_listen_self_reference_short_circuits_without_breaking_rules_or_policies() {
        // Subscription pattern: dns.listen: 127.0.0.1:7874 + proxy-server-nameserver: [udp://127.0.0.1:7874].
        let yaml = r#"
dns:
  enable: true
  listen: 127.0.0.1:7874
  nameserver:
    - tls://119.29.29.29
    - https://dns.alidns.com/dns-query
  proxy-server-nameserver:
    - udp://127.0.0.1:7874
"#;
        let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
        assert_eq!(config.dns.listen, Some("127.0.0.1:7874".parse().unwrap()));
        assert!(config.dns.proxy_nameservers.is_empty());
        assert_eq!(config.dns.nameservers.len(), 2);

        // Mixed list keeps only non-self upstreams.
        let mixed = r#"
dns:
  enable: true
  listen: 127.0.0.1:7874
  nameserver: [tls://223.5.5.5]
  proxy-server-nameserver:
    - udp://127.0.0.1:7874
    - 223.5.5.5
"#;
        let config = Config::parse_yaml(mixed.as_bytes()).unwrap();
        assert_eq!(config.dns.proxy_nameservers.len(), 1);
        assert_eq!(
            config.dns.proxy_nameservers[0].address,
            DnsAddress::Ip(Ipv4Addr::new(223, 5, 5, 5).into())
        );

        // Wildcard + port < 1024 + respect-rules: true still short-circuits to direct-routed nameservers.
        let respect = r#"
dns:
  enable: true
  listen: 0.0.0.0:53
  respect-rules: true
  nameserver:
    - tls://223.5.5.5
  proxy-server-nameserver:
    - udp://127.0.0.1:53
  direct-nameserver:
    - tcp://localhost:53
"#;
        let config = Config::parse_yaml(respect.as_bytes()).unwrap();
        assert_eq!(config.dns.listen, Some("127.0.0.1:53".parse().unwrap()));
        assert_eq!(config.dns.proxy_nameservers.len(), 1);
        assert_eq!(config.dns.proxy_nameservers[0].route, DnsRoute::Direct);
        assert_eq!(
            config.dns.proxy_nameservers[0].address,
            DnsAddress::Ip(Ipv4Addr::new(223, 5, 5, 5).into())
        );
        assert_eq!(config.dns.direct_nameservers.len(), 1);
        assert_eq!(config.dns.direct_nameservers[0].route, DnsRoute::Direct);

        // Self-reference in nameserver falls back to default-nameserver instead of looping.
        let loop_main = r#"
dns:
  enable: true
  listen: 127.0.0.1:7874
  default-nameserver: [223.5.5.5]
  nameserver: [udp://127.0.0.1:7874]
"#;
        let config = Config::parse_yaml(loop_main.as_bytes()).unwrap();
        assert_eq!(config.dns.nameservers.len(), 1);
        assert_eq!(
            config.dns.nameservers[0].address,
            DnsAddress::Ip(Ipv4Addr::new(223, 5, 5, 5).into())
        );

        // Proxied loopback upstream targets the proxy's remote network, not Vole's local listener.
        let proxied_loopback = r#"
proxies:
  - {name: remote-socks, type: socks5, server: 198.51.100.1, port: 1080}
dns:
  enable: true
  listen: 127.0.0.1:1053
  default-nameserver: [223.5.5.5]
  nameserver:
    - tcp://127.0.0.1:1053#remote-socks
    - tcp://127.0.0.1:1053#DIRECT
  nameserver-policy:
    corp.example: tcp://127.0.0.1:1053#remote-socks
"#;
        let config = Config::parse_yaml(proxied_loopback.as_bytes()).unwrap();
        assert_eq!(config.dns.nameservers.len(), 1);
        assert_eq!(
            config.dns.nameservers[0].address,
            DnsAddress::Ip(Ipv4Addr::LOCALHOST.into())
        );
        assert_eq!(config.dns.nameservers[0].port, 1053);
        assert!(matches!(
            config.dns.nameservers[0].route,
            DnsRoute::Route(_)
        ));
        assert_eq!(config.dns.nameserver_policies.len(), 1);
        assert_eq!(config.dns.nameserver_policies[0].nameservers.len(), 1);
        assert!(matches!(
            config.dns.nameserver_policies[0].nameservers[0].route,
            DnsRoute::Route(_)
        ));

        // IPv6-only wildcard `[::]` must not strip an independent IPv4 loopback upstream on the same port.
        let v6_wildcard = r#"
allow-lan: true
dns:
  enable: true
  listen: "[::]:1053"
  default-nameserver: [223.5.5.5]
  nameserver:
    - udp://127.0.0.1:1053
    - udp://[::1]:1053
"#;
        let config = Config::parse_yaml(v6_wildcard.as_bytes()).unwrap();
        assert_eq!(config.dns.nameservers.len(), 1);
        assert_eq!(
            config.dns.nameservers[0].address,
            DnsAddress::Ip(Ipv4Addr::LOCALHOST.into())
        );

        // Symmetrically, IPv4 wildcard `0.0.0.0` must not strip an IPv6 loopback upstream.
        let v4_wildcard = r#"
allow-lan: true
dns:
  enable: true
  listen: "0.0.0.0:1053"
  default-nameserver: [223.5.5.5]
  nameserver:
    - udp://127.0.0.1:1053
    - udp://[::1]:1053
"#;
        let config = Config::parse_yaml(v4_wildcard.as_bytes()).unwrap();
        assert_eq!(config.dns.nameservers.len(), 1);
        assert_eq!(
            config.dns.nameservers[0].address,
            DnsAddress::Ip(Ipv6Addr::LOCALHOST.into())
        );
    }
}

fn percent_decode(input: &str) -> Result<String> {
    String::from_utf8(percent_decode_bytes(input)?)
        .map_err(|_| VoleError::InvalidConfig("invalid DNS route encoding".into()))
}

fn percent_decode_bytes(input: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(input.len());
    let mut iter = input.bytes();
    while let Some(byte) = iter.next() {
        if byte == b'%' {
            let a = iter.next().and_then(|b| (b as char).to_digit(16));
            let b = iter.next().and_then(|b| (b as char).to_digit(16));
            match (a, b) {
                (Some(a), Some(b)) => bytes.push((a * 16 + b) as u8),
                _ => return invalid("invalid DNS route encoding"),
            }
        } else {
            bytes.push(byte);
        }
    }
    Ok(bytes)
}

fn normalize_http_path(path: &str) -> Result<String> {
    let mut result = String::new();
    for byte in percent_decode_bytes(path)? {
        // Mihomo rebuilds URL.Path without RawPath. Go encodePath retains
        // whole-path reserved separators except '?', with uppercase escapes.
        if byte.is_ascii_alphanumeric() || b"-_.~$&+,/:;=@".contains(&byte) {
            result.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            write!(result, "%{byte:02X}").expect("writing a String cannot fail");
        }
        if result.len() > crate::dns::MAX_HTTP_HEADER_BYTES {
            return invalid("DNS HTTP path exceeds the header budget");
        }
    }
    if result.is_empty() {
        result.push('/');
    }
    Ok(result)
}

pub(super) fn normalize_hosts(
    raw: std::collections::BTreeMap<String, RawPolicyNameservers>,
) -> Result<Vec<HostEntry>> {
    let mut hosts = vec![HostEntry {
        pattern: "localhost".into(),
        value: HostValue::Addresses(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
    }];
    for (pattern, raw) in raw {
        let DnsPolicySelector::Domains(patterns) = normalize_dns_policy_selector(&pattern)? else {
            return invalid("hosts keys require domain patterns");
        };
        let values = match raw {
            RawPolicyNameservers::One(value) => vec![value],
            RawPolicyNameservers::Many(values) => values,
        };
        let value = if values.as_slice() == ["lan"] {
            HostValue::Lan
        } else if values.len() == 1 && values[0].parse::<IpAddr>().is_err() {
            HostValue::Alias(
                crate::dns::canonicalize_name(&values[0])
                    .map_err(|_| VoleError::InvalidConfig("invalid hosts alias".into()))?,
            )
        } else {
            let addresses = values
                .iter()
                .map(|value| {
                    value.parse::<IpAddr>().map_err(|_| {
                        VoleError::InvalidConfig("hosts requires IP addresses or one alias".into())
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            if addresses.is_empty() {
                return invalid("hosts requires a value");
            }
            HostValue::Addresses(addresses)
        };
        for pattern in patterns {
            hosts.push(HostEntry {
                pattern,
                value: value.clone(),
            });
        }
    }
    crate::dns::hosts::validate(&hosts)
        .map_err(|_| VoleError::InvalidConfig("hosts contains a domain alias cycle".into()))?;
    Ok(hosts)
}
