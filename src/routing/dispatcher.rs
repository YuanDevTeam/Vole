use std::{
    collections::{HashMap, HashSet},
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use async_trait::async_trait;
use futures_util::future::select_all;
use tokio::{sync::Notify, time::Instant};

use crate::{
    config::{Network, ProxyId, RouteTargetId, RuleAction, TunConfig},
    dispatch::{BoxStream, DatagramTransport, DispatchError, Dispatcher},
    dns::runtime::{DnsWireResponse, RuntimeDns},
    session::{Datagram, DatagramSession, Destination, InboundKind, StreamSession},
};

use super::{
    GeoMatcher, ProgramEvaluation, ProxyGroups, ResolvedProxyGroupLeaf, RoutingContext, RuleSet,
    RuleTargetEffect,
    datagram_ready::{ReadyFlow, ReadyQueue},
    proxy_group::InspectedRuleTarget,
};

const UDP_FLOW_CLEANUP_INTERVAL: Duration = Duration::from_secs(10);

#[async_trait]
trait RoutingDns: Send + Sync {
    fn is_enabled(&self) -> bool {
        true
    }
    fn recover_fake_ip(&self, _address: IpAddr) -> Result<Option<String>, DispatchError> {
        Ok(None)
    }
    async fn resolve_direct(&self, host: &str) -> Result<Vec<IpAddr>, DispatchError> {
        self.resolve(host).await
    }
    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, DispatchError>;
    async fn exchange(&self, query: &[u8]) -> Result<DnsWireResponse, DispatchError>;
    async fn domain_hint(&self, address: IpAddr) -> Option<String>;
}

#[async_trait]
impl RoutingDns for RuntimeDns {
    fn recover_fake_ip(&self, address: IpAddr) -> Result<Option<String>, DispatchError> {
        RuntimeDns::recover_fake_ip(self, address).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                DispatchError::HostUnreachable
            } else {
                DispatchError::Other(format!("fake-IP store: {error}"))
            }
        })
    }

    fn is_enabled(&self) -> bool {
        RuntimeDns::is_enabled(self)
    }
    async fn resolve_direct(&self, host: &str) -> Result<Vec<IpAddr>, DispatchError> {
        RuntimeDns::resolve_direct(self, host)
            .await
            .map_err(runtime_dns_error)
    }
    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, DispatchError> {
        RuntimeDns::resolve(self, host)
            .await
            .map_err(runtime_dns_error)
    }

    async fn exchange(&self, query: &[u8]) -> Result<DnsWireResponse, DispatchError> {
        RuntimeDns::exchange_retained(self, query)
            .await
            .map_err(runtime_dns_error)
    }

    async fn domain_hint(&self, address: IpAddr) -> Option<String> {
        RuntimeDns::domain_hint(self, address).await
    }
}

fn runtime_dns_error(error: crate::dns::runtime::RuntimeDnsError) -> DispatchError {
    match error {
        crate::dns::runtime::RuntimeDnsError::RuleEvaluation(failure) => {
            DispatchError::RuleEvaluation(failure)
        }
        error => DispatchError::Other(format!("runtime DNS: {error}")),
    }
}

/// Runtime registry for concrete proxy nodes.
///
/// Group-aware runtime paths use the crate-private [`RouteTargetDispatchers`]
/// name and methods while this type preserves the public node-only API.
#[derive(Clone)]
pub struct ProxyDispatchers {
    entries: Arc<DispatcherRegistry>,
}

struct DispatcherRegistry {
    proxies: Vec<Arc<dyn Dispatcher>>,
    proxy_names: Vec<Arc<str>>,
    groups: Vec<Arc<dyn Dispatcher>>,
    proxy_groups: Option<Arc<ProxyGroups>>,
}

impl std::fmt::Debug for ProxyDispatchers {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProxyDispatchers")
            .field("len", &self.entries.proxies.len())
            .field("groups", &self.entries.groups.len())
            .finish_non_exhaustive()
    }
}

impl ProxyDispatchers {
    pub fn new(proxies: Vec<Arc<dyn Dispatcher>>) -> Result<Self, DispatchError> {
        Ok(Self {
            entries: Arc::new(DispatcherRegistry {
                proxies,
                proxy_names: Vec::new(),
                groups: Vec::new(),
                proxy_groups: None,
            }),
        })
    }

    #[cfg(test)]
    pub(crate) fn with_proxy_groups(
        proxies: Vec<Arc<dyn Dispatcher>>,
        proxy_groups: &Arc<ProxyGroups>,
    ) -> Result<Self, DispatchError> {
        Self::with_named_proxy_groups(proxies, Vec::new(), proxy_groups)
    }

    pub(crate) fn with_named_proxy_groups(
        proxies: Vec<Arc<dyn Dispatcher>>,
        proxy_names: Vec<Arc<str>>,
        proxy_groups: &Arc<ProxyGroups>,
    ) -> Result<Self, DispatchError> {
        let groups = (0..proxy_groups.len())
            .map(|index| {
                proxy_groups.dispatcher(
                    crate::config::ProxyGroupId::new(index)
                        .expect("ProxyGroupId has no count-based ceiling"),
                )
            })
            .collect();
        Ok(Self {
            entries: Arc::new(DispatcherRegistry {
                proxies,
                proxy_names,
                groups,
                proxy_groups: Some(proxy_groups.clone()),
            }),
        })
    }

    fn proxy_name(&self, id: ProxyId) -> Option<&str> {
        self.entries.proxy_names.get(id.index()).map(AsRef::as_ref)
    }

    fn group_name(&self, id: crate::config::ProxyGroupId) -> Option<&str> {
        self.entries
            .proxy_groups
            .as_ref()
            .and_then(|groups| groups.group_name(id))
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.proxies.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.proxies.is_empty()
    }

    pub fn get(&self, id: ProxyId) -> Result<&Arc<dyn Dispatcher>, DispatchError> {
        self.entries
            .proxies
            .get(id.index())
            .ok_or_else(|| DispatchError::Other(format!("unknown proxy id {}", id.index())))
    }

    #[cfg(test)]
    pub(crate) fn get_route(
        &self,
        id: RouteTargetId,
    ) -> Result<&Arc<dyn Dispatcher>, DispatchError> {
        match id {
            RouteTargetId::Proxy(id) => self.get(id),
            RouteTargetId::Group(id) => self.entries.groups.get(id.index()).ok_or_else(|| {
                DispatchError::Other(format!("unknown proxy group id {}", id.index()))
            }),
        }
    }

    pub(crate) fn inspect_rule_target(
        &self,
        id: RouteTargetId,
        udp: bool,
        commit: bool,
        source: Option<SocketAddr>,
        destination: Option<&Destination>,
        user: Option<&str>,
    ) -> Result<InspectedRuleTarget, DispatchError> {
        match id {
            RouteTargetId::Proxy(id) => {
                if let Some(target) = self
                    .entries
                    .proxy_groups
                    .as_ref()
                    .and_then(|groups| groups.rematch(id))
                {
                    return Ok(InspectedRuleTarget::Rematch(target.clone()));
                }
                let dispatcher = self.get(id)?.clone();
                if udp && !dispatcher.supports_udp() {
                    return Ok(InspectedRuleTarget::Unavailable);
                }
                Ok(InspectedRuleTarget::Egress(ResolvedProxyGroupLeaf {
                    chain: Vec::new(),
                    selections: Vec::new(),
                    dispatcher,
                    direct: false,
                }))
            }
            RouteTargetId::Group(id) => self
                .entries
                .proxy_groups
                .as_ref()
                .ok_or(DispatchError::NotAllowed)?
                .inspect_rule_target(id, udp, commit, source, destination, user),
        }
    }

    fn per_flow(&self, id: RouteTargetId) -> bool {
        matches!(id, RouteTargetId::Group(id) if self.entries.proxy_groups.as_ref().is_some_and(|groups| groups.contains_balance(id)))
    }
    fn resolve_for(
        &self,
        id: RouteTargetId,
        udp: bool,
        source: Option<SocketAddr>,
        destination: Option<&Destination>,
        user: Option<&str>,
    ) -> Result<ResolvedProxyGroupLeaf, DispatchError> {
        match id {
            RouteTargetId::Proxy(id) => self
                .entries
                .proxies
                .get(id.index())
                .cloned()
                .map(|dispatcher| ResolvedProxyGroupLeaf {
                    chain: Vec::new(),
                    selections: Vec::new(),
                    dispatcher,
                    direct: false,
                })
                .ok_or_else(|| DispatchError::Other(format!("unknown proxy id {}", id.index()))),
            RouteTargetId::Group(id) => self
                .entries
                .proxy_groups
                .as_ref()
                .ok_or_else(|| {
                    DispatchError::Other(format!("unknown proxy group id {}", id.index()))
                })?
                .resolve_leaf_for(id, udp, source, destination, user),
        }
    }
}

pub(crate) type RouteTargetDispatchers = ProxyDispatchers;

/// Ordered Vole router backed by named route targets, built-in DIRECT, and
/// fail-closed REJECT actions.
///
/// The outer session observer records returned transport lifetimes without
/// admitting or rejecting work. This layer creates at most one transport per
/// route target and one direct transport for each source association. TUN IP
/// flows independently pin a rule action, without owning additional IO.
pub struct RoutingDispatcher {
    route_targets: ProxyDispatchers,
    direct: Arc<dyn Dispatcher>,
    reject_drop: Arc<dyn Dispatcher>,
    dns: Option<Arc<dyn RoutingDns>>,
    ipv6: bool,
    rules: Arc<RuleSet>,
    geo_matcher: Arc<dyn GeoMatcher>,
    tun_config: TunConfig,
    sniffer: Option<Arc<crate::sniffing::Policy>>,
    tcp_concurrent: bool,
    diagnostics: Option<Arc<crate::routing::diagnostics::Diagnostics>>,
    process_mode: crate::config::FindProcessMode,
    process_dialer: Option<crate::dialer::Dialer>,
}

impl RoutingDispatcher {
    pub(crate) fn with_process_lookup(
        mut self,
        mode: crate::config::FindProcessMode,
        dialer: crate::dialer::Dialer,
    ) -> Self {
        self.process_mode = mode;
        self.process_dialer = Some(dialer);
        self
    }
    pub(crate) fn with_reject_drop(mut self, dispatcher: Arc<dyn Dispatcher>) -> Self {
        self.reject_drop = dispatcher;
        self
    }
    pub(crate) fn with_diagnostics(
        mut self,
        diagnostics: Arc<crate::routing::diagnostics::Diagnostics>,
    ) -> Self {
        self.diagnostics = Some(diagnostics);
        self
    }
    pub(crate) fn with_tcp_concurrent(mut self, enabled: bool) -> Self {
        self.tcp_concurrent = enabled;
        self
    }
    pub(crate) fn with_sniffer(mut self, config: &crate::config::SnifferConfig) -> Self {
        self.sniffer = config.enable.then(|| {
            crate::sniffing::Policy::new(Arc::new(config.clone()), self.geo_matcher.clone())
        });
        self
    }
    #[must_use]
    pub fn new(
        route_targets: ProxyDispatchers,
        direct: Arc<dyn Dispatcher>,
        dns: Option<Arc<RuntimeDns>>,
        rules: RuleSet,
        geo_matcher: Arc<dyn GeoMatcher>,
    ) -> Self {
        Self::new_with_ipv6(route_targets, direct, dns, true, rules, geo_matcher)
    }

    #[must_use]
    pub(crate) fn new_with_ipv6(
        route_targets: ProxyDispatchers,
        direct: Arc<dyn Dispatcher>,
        dns: Option<Arc<RuntimeDns>>,
        ipv6: bool,
        rules: RuleSet,
        geo_matcher: Arc<dyn GeoMatcher>,
    ) -> Self {
        Self {
            route_targets,
            direct,
            reject_drop: default_reject_drop(),
            dns: dns.map(|dns| dns as Arc<dyn RoutingDns>),
            ipv6,
            rules: Arc::new(rules),
            geo_matcher,
            tun_config: TunConfig::default(),
            sniffer: None,
            tcp_concurrent: false,
            diagnostics: None,
            process_mode: crate::config::FindProcessMode::Strict,
            process_dialer: None,
        }
    }

    #[cfg(test)]
    fn with_dns_service(
        proxy: Arc<dyn Dispatcher>,
        direct: Arc<dyn Dispatcher>,
        dns: Option<Arc<dyn RoutingDns>>,
        ipv6: bool,
        rules: RuleSet,
        geo_matcher: Arc<dyn GeoMatcher>,
    ) -> Self {
        Self {
            route_targets: ProxyDispatchers::new(vec![proxy])
                .expect("test proxy registry contains one entry"),
            direct,
            reject_drop: default_reject_drop(),
            dns,
            ipv6,
            rules: Arc::new(rules),
            geo_matcher,
            sniffer: None,
            tcp_concurrent: false,
            diagnostics: None,
            process_mode: crate::config::FindProcessMode::Strict,
            process_dialer: None,
            tun_config: TunConfig {
                udp_timeout: Duration::from_secs(30),
                ..TunConfig::default()
            },
        }
    }

    #[must_use]
    pub(crate) fn with_tun_config(mut self, config: &TunConfig) -> Self {
        self.tun_config = config.clone();
        self
    }

    fn ensure_destination_allowed(&self, destination: &Destination) -> Result<(), DispatchError> {
        if !self.ipv6 && matches!(destination, Destination::Ip(address) if address.is_ipv6()) {
            return Err(DispatchError::NetworkUnreachable);
        }
        Ok(())
    }

    async fn resolve_addresses(
        &self,
        dns: &Arc<dyn RoutingDns>,
        host: &str,
    ) -> Result<Vec<IpAddr>, DispatchError> {
        let mut addresses = match dns.resolve(host).await {
            Ok(addresses) => addresses,
            Err(error @ DispatchError::RuleEvaluation(_)) => return Err(error),
            Err(_) => Vec::new(),
        };
        if !self.ipv6 {
            addresses.retain(IpAddr::is_ipv4);
        }
        Ok(addresses)
    }

    async fn route(
        &self,
        network: Network,
        inbound: (InboundKind, &crate::session::InboundMetadata),
        source: SocketAddr,
        destination: &Destination,
        sniffed_domain: Option<&str>,
        mut cached: Option<
            &mut HashMap<(RouteTargetId, Option<Destination>), CachedRouteTransport>,
        >,
    ) -> Result<RouteDecision, DispatchError> {
        let (inbound, inbound_metadata) = inbound;
        let unsaved = (business(inbound) && inbound_metadata.original.is_none())
            .then(|| inbound_metadata.facts(source, inbound, destination));
        let original = inbound_metadata.original.as_deref().or(unsaved.as_ref());
        self.ensure_destination_allowed(destination)?;
        let mut recovered_from_sniff = false;
        let recovered = if matches!(
            inbound,
            InboundKind::Tun | InboundKind::Http | InboundKind::Https | InboundKind::Socks5
        ) {
            match (destination, &self.dns) {
                (Destination::Ip(address), Some(dns)) => match dns.recover_fake_ip(address.ip()) {
                    Ok(host) => host.map(|host| Destination::Domain {
                        host,
                        port: address.port(),
                    }),
                    Err(DispatchError::HostUnreachable) => {
                        if let Some(host) = sniffed_domain {
                            recovered_from_sniff = true;
                            tracing::debug!(
                                target: "vole::routing",
                                ?network,
                                host,
                                destination_port = address.port(),
                                reason = "stale_fake_ip_sniff_recovery",
                                "recovered stale fake-IP via sniffed domain"
                            );
                            Some(Destination::Domain {
                                host: host.to_owned(),
                                port: address.port(),
                            })
                        } else {
                            self.log_stale_fake_ip(network, *address);
                            return Err(DispatchError::HostUnreachable);
                        }
                    }
                    Err(error) => return Err(error),
                },
                _ => None,
            }
        } else {
            None
        };
        let overridden = (network == Network::Udp
            && self
                .sniffer
                .as_ref()
                .is_some_and(|policy| policy.config.quic_override))
        .then(|| {
            sniffed_domain.map(|host| Destination::Domain {
                host: host.to_owned(),
                port: destination.port(),
            })
        })
        .flatten();
        let destination = overridden
            .as_ref()
            .or(recovered.as_ref())
            .unwrap_or(destination);
        let accepts_domain_hint = business(inbound)
            && (self.rules.uses_domain_routing()
                || self.diagnostics.is_some()
                || self
                    .route_targets
                    .entries
                    .proxy_groups
                    .as_ref()
                    .is_some_and(|groups| groups.has_balance()));
        let sniffed_domain = accepts_domain_hint.then_some(sniffed_domain).flatten();
        let dns_domain_hint = match (accepts_domain_hint, destination, &self.dns, sniffed_domain) {
            (true, Destination::Ip(address), Some(dns), None) => {
                dns.domain_hint(address.ip()).await
            }
            _ => None,
        };
        let domain_hint = sniffed_domain.or(dns_domain_hint.as_deref());
        let mut context = RoutingContext::with_domain_hint(network, destination, domain_hint)
            .map_err(|_| DispatchError::HostUnreachable)?;
        if let Some(host) = sniffed_domain {
            context.set_sniffed_domain(host);
        }

        context.set_source(source);
        context.set_inbound(inbound, inbound_metadata);
        context.enable_process_lookup(
            business(inbound)
                && self.process_mode != crate::config::FindProcessMode::Off
                && self.process_dialer.is_some(),
        );
        if business(inbound) && self.process_mode == crate::config::FindProcessMode::Always {
            self.lookup_process(&mut context, network, original).await?;
        }

        // All GeoData rules in this decision see the same immutable view.
        let snapshot = self.geo_matcher.routing_snapshot();
        let geo_matcher = snapshot.as_deref().unwrap_or(self.geo_matcher.as_ref());

        let mut resolved = None;
        let mut selected = None;
        let mut selection_error = None;
        let mut select = |action, candidate: &RoutingContext| {
            let RuleAction::Route(id) = action else {
                return RuleTargetEffect::Accept;
            };
            let metadata = candidate.domain().map_or_else(
                || destination.clone(),
                |host| Destination::Domain {
                    host: host.to_owned(),
                    port: destination.port(),
                },
            );
            let key = (
                id,
                self.route_targets.per_flow(id).then(|| destination.clone()),
            );
            let cached = cached
                .as_deref_mut()
                .and_then(|cached| cached.get(&key))
                .map(|cached| cached.leaf.clone());
            if let Some(leaf) = cached {
                // Existing UDP transports retain their selected leaf even if
                // the group's next member cannot carry UDP.
                selected = Some(Ok(leaf));
                return RuleTargetEffect::Accept;
            }
            match self.route_targets.inspect_rule_target(
                id,
                network == Network::Udp,
                true,
                Some(source),
                Some(&metadata),
                candidate.authenticated_user(),
            ) {
                Ok(InspectedRuleTarget::Rematch(_)) if !self.rules.filters_udp() => {
                    selected = Some(Err(DispatchError::NotAllowed));
                    RuleTargetEffect::Accept
                }
                Ok(InspectedRuleTarget::Rematch(target)) => RuleTargetEffect::Rematch(target),
                Ok(InspectedRuleTarget::Control(_)) if !self.rules.filters_udp() => {
                    selected = Some(Err(DispatchError::NotAllowed));
                    RuleTargetEffect::Accept
                }
                Ok(InspectedRuleTarget::Control(control)) => RuleTargetEffect::Control(control),
                Ok(InspectedRuleTarget::Egress(leaf)) => {
                    selected = Some(Ok(leaf));
                    RuleTargetEffect::Accept
                }
                Ok(InspectedRuleTarget::Unavailable) if self.rules.filters_udp() => {
                    RuleTargetEffect::Skip
                }
                Ok(InspectedRuleTarget::Unavailable) => {
                    selected = Some(Err(DispatchError::NotAllowed));
                    RuleTargetEffect::Accept
                }
                Err(error) => {
                    selection_error = Some(error);
                    RuleTargetEffect::Accept
                }
            }
        };
        let mut cursor = None;
        let evaluation = loop {
            match self.rules.evaluate_program(
                &mut context,
                geo_matcher,
                cursor.take(),
                resolved.as_deref(),
                &mut select,
            ) {
                ProgramEvaluation::NeedsProcessLookup(next) => {
                    self.lookup_process(&mut context, network, original).await?;
                    cursor = Some(next);
                }
                ProgramEvaluation::NeedsIpResolution(next) => {
                    let addresses = match (destination, &self.dns) {
                        (Destination::Domain { host, .. }, Some(dns)) => {
                            context
                                .decision()
                                .scope(self.resolve_addresses(dns, host))
                                .await?
                        }
                        _ => Vec::new(),
                    };
                    resolved = Some(addresses);
                    // Resume the exact predicate, including nested sub-rules.
                    // A process pause may follow DNS (or precede it) once.
                    cursor = Some(next);
                }
                evaluation => break evaluation,
            }
        };
        if let Some(error) = selection_error {
            return Err(error);
        }
        if let ProgramEvaluation::Failed(failure) = evaluation {
            return Err(DispatchError::RuleEvaluation(failure));
        }
        let ProgramEvaluation::Matched(rule_match) = evaluation else {
            return Err(DispatchError::Other(
                "routing rules produced no final action".to_owned(),
            ));
        };

        if business(inbound)
            && let Some(diagnostics) = &self.diagnostics
        {
            diagnostics.hit(rule_match.rule_index);
        }
        if recovered.is_some() {
            crate::dns::trace::record(if recovered_from_sniff {
                "fake-ip-sniff-recovery"
            } else {
                "fake-ip-recovery"
            });
        }
        let routed_destination = match destination {
            Destination::Domain { host, port } => Destination::Domain {
                host: super::normalize_domain_name(host)
                    .map_err(|_| DispatchError::HostUnreachable)?,
                port: *port,
            },
            Destination::Ip(_) => destination.clone(),
        };
        let mut decision = RouteDecision {
            original: inbound_metadata.original.clone().or_else(|| {
                self.diagnostics
                    .as_ref()
                    .and_then(|_| original.cloned().map(Arc::new))
            }),
            process: context.process().cloned().unwrap_or_default(),
            rule_index: rule_match.rule_index,
            dns_mode: if recovered.is_some() {
                "fake-ip"
            } else if dns_domain_hint.is_some() {
                "mapping"
            } else {
                "normal"
            },
            metadata: context.domain().map_or_else(
                || destination.clone(),
                |host| Destination::Domain {
                    host: host.to_owned(),
                    port: destination.port(),
                },
            ),
            action: rule_match.action,
            destination: context.pinned_ip().map_or(routed_destination, |address| {
                Destination::Ip(std::net::SocketAddr::new(address, destination.port()))
            }),
            resolved_addresses: resolved,
            selected,
        };
        if decision.action == RuleAction::Direct {
            self.resolve_direct_destination(&mut decision).await?;
        }
        Ok(decision)
    }
    async fn lookup_process(
        &self,
        context: &mut RoutingContext,
        network: Network,
        original: Option<&crate::session::InboundSnapshot>,
    ) -> Result<(), DispatchError> {
        let query =
            original.and_then(|origin| crate::process::Query::from_snapshot(network, origin));
        let identity = match (query, &self.process_dialer) {
            (Some(query), Some(dialer)) => dialer
                .process_identity(query)
                .await
                .map_err(|_| DispatchError::NotAllowed)?,
            _ => Default::default(),
        };
        context.set_process(identity);
        context
            .decision()
            .check()
            .map_err(DispatchError::RuleEvaluation)
    }

    async fn resolve_direct_destination(
        &self,
        decision: &mut RouteDecision,
    ) -> Result<(), DispatchError> {
        let (host, port) = match &decision.destination {
            Destination::Domain { host, port } => (host.clone(), *port),
            Destination::Ip(_) => return Ok(()),
        };
        let address = if let Some(addresses) = decision.resolved_addresses.as_deref() {
            preferred_address(addresses)
        } else {
            let addresses = match &self.dns {
                Some(dns) => dns
                    .resolve_direct(&host)
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|ip| self.ipv6 || ip.is_ipv4())
                    .collect(),
                None => Vec::new(),
            };
            let address = preferred_address(&addresses);
            decision.resolved_addresses = Some(addresses);
            address
        }
        .ok_or(DispatchError::HostUnreachable)?;
        decision.destination = Destination::Ip(std::net::SocketAddr::new(address, port));
        Ok(())
    }

    fn dns_tcp_stream(&self, dns: Arc<dyn RoutingDns>) -> BoxStream {
        crate::outbound::dns_tcp_stream(
            Arc::new(RoutingDnsExchange(Arc::downgrade(&dns))),
            tokio_util::sync::CancellationToken::new(),
            None,
        )
    }
}

fn default_reject_drop() -> Arc<dyn Dispatcher> {
    Arc::new(crate::outbound::ConnectorDispatcher::new(Arc::new(
        crate::outbound::RejectOutbound::drop_connections(),
    )))
}

struct RoutingDnsExchange(std::sync::Weak<dyn RoutingDns>);

#[async_trait]
impl crate::outbound::DnsExchange for RoutingDnsExchange {
    async fn exchange(&self, query: &[u8]) -> Result<DnsWireResponse, DispatchError> {
        self.0
            .upgrade()
            .ok_or(DispatchError::HostUnreachable)?
            .exchange(query)
            .await
    }
}

struct RouteDecision {
    original: Option<Arc<crate::session::InboundSnapshot>>,
    process: crate::process::Identity,
    rule_index: usize,
    dns_mode: &'static str,
    metadata: Destination,
    action: RuleAction,
    destination: Destination,
    resolved_addresses: Option<Vec<IpAddr>>,
    selected: Option<Result<ResolvedProxyGroupLeaf, DispatchError>>,
}

impl RoutingDispatcher {
    fn log_stale_fake_ip(&self, network: Network, address: SocketAddr) {
        tracing::warn!(
            target: "vole::routing",
            ?network,
            ip_version = if address.is_ipv4() { 4_u8 } else { 6_u8 },
            destination_port = address.port(),
            sniffer_enabled = self
                .sniffer
                .as_ref()
                .is_some_and(|policy| policy.config.enable),
            reason = "stale_fake_ip",
            "fake-IP mapping is unavailable and no sniffed domain could recover it"
        );
    }

    fn log_route_decision(
        &self,
        network: Network,
        decision: &RouteDecision,
        resolved_target: Option<&ResolvedProxyGroupLeaf>,
    ) {
        if !tracing::enabled!(tracing::Level::DEBUG) {
            return;
        }
        let destination_port = decision.destination.port();
        let host_owned;
        let host = match &decision.metadata {
            Destination::Domain { host, .. } => host.as_str(),
            Destination::Ip(addr) => {
                host_owned = addr.ip().to_string();
                &host_owned
            }
        };
        let rule_type = self
            .rules
            .rule(decision.rule_index)
            .map_or("cached", |spec| {
                super::diagnostics::rule_type_name(&spec.kind)
            });
        match decision.action {
            RuleAction::Route(RouteTargetId::Proxy(id)) => {
                let proxy = self
                    .diagnostics
                    .as_ref()
                    .and_then(|diag| diag.proxy_names.get(id.index()).map(AsRef::as_ref))
                    .or_else(|| self.route_targets.proxy_name(id));
                tracing::debug!(
                    target: "vole::routing",
                    ?network,
                    host,
                    destination = %decision.metadata,
                    destination_port,
                    rule_index = decision.rule_index,
                    rule_type,
                    action = "proxy",
                    proxy_index = id.index(),
                    proxy,
                    "routing decision"
                );
            }
            RuleAction::Route(RouteTargetId::Group(id)) => {
                let group = self.route_targets.group_name(id);
                let proxy = resolved_target
                    .and_then(|leaf| leaf.chain.first())
                    .map(String::as_str);
                tracing::debug!(
                    target: "vole::routing",
                    ?network,
                    host,
                    destination = %decision.metadata,
                    destination_port,
                    rule_index = decision.rule_index,
                    rule_type,
                    action = "proxy_group",
                    proxy_group_index = id.index(),
                    group,
                    proxy,
                    "routing decision"
                );
            }
            RuleAction::Direct => tracing::debug!(
                target: "vole::routing",
                ?network,
                host,
                destination = %decision.metadata,
                destination_port,
                rule_index = decision.rule_index,
                rule_type,
                action = "direct",
                proxy = "DIRECT",
                "routing decision"
            ),
            RuleAction::Reject => tracing::debug!(
                target: "vole::routing",
                ?network,
                host,
                destination = %decision.metadata,
                destination_port,
                rule_index = decision.rule_index,
                rule_type,
                action = "reject",
                proxy = "REJECT",
                "routing decision"
            ),
            RuleAction::RejectDrop => tracing::debug!(
                target: "vole::routing",
                ?network,
                host,
                destination = %decision.metadata,
                destination_port,
                rule_index = decision.rule_index,
                rule_type,
                action = "reject_drop",
                proxy = "REJECT-DROP",
                "routing decision"
            ),
        }
    }
}

fn preferred_address(addresses: &[IpAddr]) -> Option<IpAddr> {
    addresses
        .iter()
        .copied()
        .find(IpAddr::is_ipv4)
        .or_else(|| addresses.iter().copied().find(IpAddr::is_ipv6))
}

#[async_trait]
impl Dispatcher for RoutingDispatcher {
    #[cfg(feature = "inbound-http")]
    async fn prepare_http_tcp(
        &self,
        mut session: StreamSession,
    ) -> Result<Option<Box<dyn crate::dispatch::HttpTcpPlan>>, DispatchError> {
        if business(session.inbound) {
            session.capture_original();
        }
        self.ensure_destination_allowed(&session.destination)?;
        // DNS-over-TCP's special stream remains on the original entry point.
        if session.inbound == InboundKind::Tun
            && matches!(&session.destination, Destination::Ip(a) if self.tun_config.hijacks_dns(*a))
            && self.dns.as_ref().is_some_and(|dns| dns.is_enabled())
        {
            return Ok(None);
        }
        let traced = self.diagnostics.is_some() && business(session.inbound);
        let (prepared, trace) = if traced {
            crate::dns::trace::capture(self.prepare_tcp_route(&session)).await
        } else {
            (self.prepare_tcp_route(&session).await, Vec::new())
        };
        let (decision, selected) = prepared?;
        let direct =
            decision.action == RuleAction::Direct || selected.as_ref().is_some_and(|s| s.direct);
        let connector = selected.as_ref().map_or(&self.direct, |s| &s.dispatcher);
        let static_connector = connector.permits_http_tcp_reuse();
        // DIRECT still needs a fixed selected IP without address racing. A
        // proven proxy has its own immutable physical path; its business
        // destination may remain a remotely resolved name. No route is rerun
        // here, and a rejected/keyless leaf cannot borrow DIRECT's permission.
        let stable_route = if direct {
            matches!(decision.destination, Destination::Ip(_))
                && !(self.tcp_concurrent
                    && decision
                        .resolved_addresses
                        .as_ref()
                        .is_some_and(|a| a.len() > 1))
        } else {
            selected.as_ref().is_some_and(|s| !s.direct)
        };
        #[cfg(feature = "tun")]
        let prepare_bound_leaf = stable_route
            && !static_connector
            && session.inbound == InboundKind::Tun
            && connector.may_prepare_bound_http_leaf();
        #[cfg(feature = "tun")]
        let bound_leaf = if prepare_bound_leaf {
            let leaf_session = StreamSession {
                destination: decision.destination.clone(),
                sniffed_domain: None,
                ..session.clone()
            };
            connector
                .prepare_http_tcp(leaf_session)
                .await?
                .filter(|plan| plan.reuse_key().is_some())
        } else {
            None
        };
        #[cfg(feature = "tun")]
        let physical_binding = bound_leaf
            .as_ref()
            .and_then(|plan| plan.reuse_key())
            .cloned();
        #[cfg(feature = "tun")]
        let static_connector = static_connector || physical_binding.is_some();
        let key = if static_connector && stable_route {
            Some(crate::dispatch::HttpTcpReuseKey::new(HttpRouteIdentity {
                rules: self.rules.clone(),
                leaf: connector.clone(),
                session: session.clone(),
                action: decision.action,
                rule_index: decision.rule_index,
                endpoint: decision.destination.clone(),
                resolved: decision.resolved_addresses.clone(),
                metadata: decision.metadata.clone(),
                process: decision.process.clone(),
                dns_mode: decision.dns_mode,
                chain: selected.as_ref().map_or_else(Vec::new, |s| s.chain.clone()),
                #[cfg(feature = "tun")]
                physical_binding,
            }))
        } else {
            None
        };
        Ok(Some(Box::new(RoutingHttpTcpPlan {
            router: self.clone_parts(),
            session,
            decision,
            selected,
            key,
            trace,
            traced,
            #[cfg(feature = "tun")]
            bound_leaf,
        })))
    }

    async fn sniff_plan(
        &self,
        source: SocketAddr,
        destination: &Destination,
    ) -> Result<Option<crate::sniffing::Plan>, DispatchError> {
        let Some(policy) = self.sniffer.as_ref() else {
            return Ok(None);
        };
        // A SOCKS domain address can contain a numeric host. Normalize only
        // sniff admission so it shares IP mapping/exclusion rules without
        // changing the session destination or its original ingress facts.
        let numeric_destination = match destination {
            Destination::Domain { host, port } => host
                .parse::<IpAddr>()
                .ok()
                .map(|ip| Destination::Ip(SocketAddr::new(ip, *port))),
            Destination::Ip(_) => None,
        };
        let destination = numeric_destination.as_ref().unwrap_or(destination);
        match destination {
            Destination::Domain { host, .. } => Ok(Some(policy.plan(
                source,
                destination,
                Some(host.as_str()),
                false,
            )?)),
            Destination::Ip(address) => match self
                .dns
                .as_ref()
                .map(|dns| dns.recover_fake_ip(address.ip()))
            {
                Some(Ok(Some(host))) => Ok(Some(policy.plan(
                    source,
                    destination,
                    Some(host.as_str()),
                    false,
                )?)),
                Some(Err(DispatchError::HostUnreachable)) => {
                    Ok(Some(policy.plan_stale_fake_ip(source, destination)?))
                }
                Some(Ok(None)) | Some(Err(_)) | None => {
                    let hint = if let Some(dns) = &self.dns {
                        dns.domain_hint(address.ip()).await
                    } else {
                        None
                    };
                    let mapped = hint.is_some();
                    Ok(Some(policy.plan(
                        source,
                        destination,
                        hint.as_deref(),
                        mapped,
                    )?))
                }
            },
        }
    }

    async fn connect_tcp(&self, session: StreamSession) -> Result<BoxStream, DispatchError> {
        if self.diagnostics.is_some() && business(session.inbound) {
            crate::dns::trace::capture(self.connect_tcp_inner(session))
                .await
                .0
        } else {
            self.connect_tcp_inner(session).await
        }
    }

    async fn open_datagram(
        &self,
        session: DatagramSession,
    ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
        Ok(Box::new(self.routed_datagrams(session)))
    }
}

#[cfg(feature = "inbound-http")]
struct HttpRouteIdentity {
    rules: Arc<RuleSet>,
    leaf: Arc<dyn Dispatcher>,
    session: StreamSession,
    action: RuleAction,
    rule_index: usize,
    endpoint: Destination,
    resolved: Option<Vec<IpAddr>>,
    metadata: Destination,
    process: crate::process::Identity,
    dns_mode: &'static str,
    chain: Vec<String>,
    #[cfg(feature = "tun")]
    physical_binding: Option<crate::dispatch::HttpTcpReuseKey>,
}
#[cfg(feature = "inbound-http")]
impl PartialEq for HttpRouteIdentity {
    fn eq(&self, other: &Self) -> bool {
        #[cfg(feature = "tun")]
        match (&self.physical_binding, &other.physical_binding) {
            (None, None) => {}
            (Some(left), Some(right)) if left.same(right) => {}
            _ => return false,
        }
        Arc::ptr_eq(&self.rules, &other.rules)
            && Arc::ptr_eq(&self.leaf, &other.leaf)
            && self.session == other.session
            && self.action == other.action
            && self.rule_index == other.rule_index
            && self.endpoint == other.endpoint
            && self.resolved == other.resolved
            && self.metadata == other.metadata
            && self.process == other.process
            && self.dns_mode == other.dns_mode
            && self.chain == other.chain
    }
}
#[cfg(feature = "inbound-http")]
impl Eq for HttpRouteIdentity {}
#[cfg(feature = "inbound-http")]
struct RoutingHttpTcpPlan {
    router: RoutingDispatcher,
    session: StreamSession,
    decision: RouteDecision,
    selected: Option<ResolvedProxyGroupLeaf>,
    key: Option<crate::dispatch::HttpTcpReuseKey>,
    trace: Vec<&'static str>,
    traced: bool,
    #[cfg(feature = "tun")]
    bound_leaf: Option<Box<dyn crate::dispatch::HttpTcpPlan>>,
}
#[cfg(feature = "inbound-http")]
#[async_trait]
impl crate::dispatch::HttpTcpPlan for RoutingHttpTcpPlan {
    fn reuse_key(&self) -> Option<&crate::dispatch::HttpTcpReuseKey> {
        self.key.as_ref()
    }
    async fn connect(self: Box<Self>) -> Result<BoxStream, DispatchError> {
        let Self {
            router,
            session,
            decision,
            selected,
            trace,
            traced,
            #[cfg(feature = "tun")]
            bound_leaf,
            ..
        } = *self;
        let connect = router.connect_tcp_decision(
            session,
            decision,
            selected,
            #[cfg(feature = "tun")]
            bound_leaf,
        );
        if traced {
            crate::dns::trace::capture(async {
                for step in trace {
                    crate::dns::trace::record(step);
                }
                connect.await
            })
            .await
            .0
        } else {
            connect.await
        }
    }
}

impl RoutingDispatcher {
    fn routed_datagrams(&self, session: DatagramSession) -> RoutedDatagramTransport {
        let managed_ready = (self.diagnostics.is_some() && business(session.inbound))
            .then(|| Arc::new(ReadyQueue::default()));
        RoutedDatagramTransport {
            router: self.clone_parts(),
            session,
            route_transports: HashMap::new(),
            fake_flows: HashMap::new(),
            managed_flows: ManagedDatagramFlows::default(),
            managed_shared: HashMap::new(),
            managed_shared_sequence: 0,
            managed_ready,
            managed_receive_buffer: Vec::new(),
            managed_next_cleanup: Instant::now() + UDP_FLOW_CLEANUP_INTERVAL,
            direct_transport: None,
            flows: DatagramRoutes::new(self.tun_config.udp_timeout),
            logged_route_actions: HashSet::new(),
            receive_wakeup: Arc::new(Notify::new()),
            #[cfg(target_vendor = "apple")]
            pending_tun_send: None,
        }
    }

    async fn connect_tcp_inner(
        &self,
        mut session: StreamSession,
    ) -> Result<BoxStream, DispatchError> {
        if business(session.inbound) {
            session.capture_original();
        }
        self.ensure_destination_allowed(&session.destination)?;
        if session.inbound == InboundKind::Tun
            && matches!(&session.destination, Destination::Ip(address) if self.tun_config.hijacks_dns(*address))
            && let Some(dns) = self.dns.as_ref().filter(|dns| dns.is_enabled())
        {
            return Ok(self.dns_tcp_stream(dns.clone()));
        }

        let (decision, resolved_target) = self.prepare_tcp_route(&session).await?;
        self.connect_tcp_decision(
            session,
            decision,
            resolved_target,
            #[cfg(all(feature = "inbound-http", feature = "tun"))]
            None,
        )
        .await
    }

    async fn prepare_tcp_route(
        &self,
        session: &StreamSession,
    ) -> Result<(RouteDecision, Option<ResolvedProxyGroupLeaf>), DispatchError> {
        let mut decision = self
            .route(
                Network::Tcp,
                (session.inbound, &session.metadata),
                session.source,
                &session.destination,
                session.sniffed_domain.as_deref(),
                None,
            )
            .await?;
        let resolved_target = decision.selected.take().transpose()?;
        if resolved_target.as_ref().is_some_and(|target| target.direct) {
            self.resolve_direct_destination(&mut decision).await?;
        }
        self.log_route_decision(Network::Tcp, &decision, resolved_target.as_ref());
        Ok((decision, resolved_target))
    }

    async fn connect_tcp_decision(
        &self,
        mut session: StreamSession,
        decision: RouteDecision,
        resolved_target: Option<ResolvedProxyGroupLeaf>,
        #[cfg(all(feature = "inbound-http", feature = "tun"))] bound_leaf: Option<
            Box<dyn crate::dispatch::HttpTcpPlan>,
        >,
    ) -> Result<BoxStream, DispatchError> {
        let chain = resolved_target
            .as_ref()
            .map_or_else(Vec::new, |target| target.chain.clone());
        let direct = decision.action == RuleAction::Direct
            || resolved_target.as_ref().is_some_and(|target| target.direct);
        let local_direct = direct
            || resolved_target
                .as_ref()
                .is_some_and(|target| target.dispatcher.is_direct());
        let connection = self.connection(
            Network::Tcp,
            session.inbound,
            session.source,
            &session.destination,
            session.sniffed_domain.as_deref(),
            &decision,
            local_direct,
            chain,
        );
        let setup = async {
            #[cfg(all(feature = "inbound-http", feature = "tun"))]
            if let Some(plan) = bound_leaf {
                let result = plan.connect().await;
                if let Some(target) = &resolved_target {
                    target.report(&result);
                }
                return result;
            }
            if direct
                && self.tcp_concurrent
                && let Some(addresses) = &decision.resolved_addresses
                && addresses.len() > 1
            {
                let dispatcher = resolved_target
                    .as_ref()
                    .map_or(&self.direct, |target| &target.dispatcher);
                let addresses = addresses
                    .iter()
                    .map(|&ip| SocketAddr::new(ip, decision.destination.port()))
                    .collect::<Vec<_>>();
                return crate::dialer::race_connections(&addresses, None, |address| {
                    let mut attempt = session.clone();
                    attempt.destination = Destination::Ip(address);
                    attempt.sniffed_domain = None;
                    dispatcher.connect_tcp(attempt)
                })
                .await;
            }
            session.destination = decision.destination;
            session.sniffed_domain = None;
            match decision.action {
                RuleAction::Route(_) => {
                    let target = resolved_target
                        .as_ref()
                        .expect("route target was resolved before dispatch");
                    let result = target.dispatcher.connect_tcp(session).await;
                    target.report(&result);
                    result
                }
                RuleAction::Direct => self.direct.connect_tcp(session).await,
                RuleAction::Reject => Err(DispatchError::NotAllowed),
                RuleAction::RejectDrop => self.reject_drop.connect_tcp(session).await,
            }
        };
        if let Some(connection) = connection {
            let token = connection.token();
            let (result, diagnostic) = crate::outbound::capture_outbound_diagnostic(async {
                tokio::select! { biased; () = token.cancelled() => Err(DispatchError::NotAllowed), result = setup => result }
            })
            .await;
            connection.dns_path(crate::dns::trace::snapshot());
            match result {
                Ok(stream) => Ok(connection.stream(stream)),
                Err(error) => {
                    if !connection.cancelled() {
                        connection.failed_with_diagnostic(&error, diagnostic.as_ref());
                    }
                    Err(error)
                }
            }
        } else {
            setup.await
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn connection(
        &self,
        network: Network,
        inbound: InboundKind,
        source: SocketAddr,
        original: &Destination,
        sniffed: Option<&str>,
        decision: &RouteDecision,
        direct: bool,
        chain: Vec<String>,
    ) -> Option<crate::connections::Connection> {
        if !business(inbound) {
            return None;
        }
        let diagnostics = self.diagnostics.as_ref()?;
        let mut chain = chain
            .iter()
            .map(|name| diagnostics.text(name))
            .collect::<Vec<_>>();
        if chain.is_empty() {
            chain.push(match decision.action {
                RuleAction::Direct => diagnostics.text("DIRECT"),
                RuleAction::Reject => diagnostics.text("REJECT"),
                RuleAction::RejectDrop => diagnostics.text("REJECT-DROP"),
                RuleAction::Route(RouteTargetId::Proxy(id)) => {
                    diagnostics.proxy_names[id.index()].clone()
                }
                RuleAction::Route(RouteTargetId::Group(_)) => {
                    unreachable!("group leaf supplies chain")
                }
            });
        }
        let (rule, rule_payload) = diagnostics.matched(decision.rule_index);
        let host = match &decision.metadata {
            Destination::Domain { host, .. } => diagnostics.text(host),
            _ => diagnostics.text(""),
        };
        let destination_ip = match &decision.destination {
            Destination::Ip(addr) => Some(addr.ip()),
            _ => None,
        };
        let provider_chains = diagnostics.providers(&chain);
        Some(
            diagnostics
                .connections
                .open(crate::connections::ConnectionInfo {
                    direct,
                    metadata: crate::connections::ConnectionMetadata {
                        network: if network == Network::Tcp {
                            "tcp"
                        } else {
                            "udp"
                        },
                        inbound_type: match inbound {
                            InboundKind::Tun => "Tun",
                            InboundKind::Http => "HTTP",
                            InboundKind::Https => "HTTPS",
                            _ => "Socks5",
                        },
                        source,
                        destination_ip,
                        destination_port: original.port(),
                        host,
                        dns_mode: decision.dns_mode,
                        sniff_host: diagnostics.text(sniffed.unwrap_or_default()),
                        process: decision.process.clone(),
                        original: decision.original.clone(),
                    },
                    chains: chain,
                    provider_chains,
                    rule,
                    rule_payload,
                    dns_path: crate::dns::trace::snapshot(),
                }),
        )
    }

    fn clone_parts(&self) -> Self {
        Self {
            route_targets: self.route_targets.clone(),
            direct: self.direct.clone(),
            reject_drop: self.reject_drop.clone(),
            dns: self.dns.clone(),
            ipv6: self.ipv6,
            rules: self.rules.clone(),
            geo_matcher: self.geo_matcher.clone(),
            tun_config: self.tun_config.clone(),
            sniffer: self.sniffer.clone(),
            tcp_concurrent: self.tcp_concurrent,
            diagnostics: self.diagnostics.clone(),
            process_mode: self.process_mode,
            process_dialer: self.process_dialer.clone(),
        }
    }
}

struct RoutedDatagramTransport {
    router: RoutingDispatcher,
    session: DatagramSession,
    route_transports: HashMap<(RouteTargetId, Option<Destination>), CachedRouteTransport>,
    fake_flows: HashMap<SocketAddr, FakeDatagramFlow>,
    managed_flows: ManagedDatagramFlows,
    managed_shared: HashMap<usize, ManagedSharedTransport>,
    managed_shared_sequence: usize,
    managed_ready: Option<Arc<ReadyQueue>>,
    managed_receive_buffer: Vec<u8>,
    managed_next_cleanup: Instant,
    direct_transport: Option<Box<dyn DatagramTransport>>,
    flows: DatagramRoutes,
    logged_route_actions: HashSet<LoggedRouteAction>,
    receive_wakeup: Arc<Notify>,
    #[cfg(target_vendor = "apple")]
    pending_tun_send: Option<PendingRouteSend>,
}

#[cfg(target_vendor = "apple")]
enum PendingTunRoute {
    Managed {
        key: Destination,
        shared: Option<usize>,
        size: usize,
    },
    Cached((RouteTargetId, Option<Destination>)),
}

#[cfg(target_vendor = "apple")]
struct PendingRouteSend {
    route: PendingTunRoute,
    completion: crate::dispatch::TunSendToken,
    cancel: tokio_util::sync::CancellationToken,
    deferred_remove: bool,
}

// Each synthetic target owns an association: two names may resolve to the same
// real endpoint, and replies must still retain their original synthetic address.
struct FakeDatagramFlow {
    transport: Box<dyn DatagramTransport>,
    remote: SocketAddr,
    last_used: Instant,
    flow_id: Option<Box<[u8]>>,
}

struct ManagedReceive {
    wake: Arc<ReadyFlow>,
    cancelled: Pin<Box<tokio_util::sync::WaitForCancellationFutureOwned>>,
}

#[derive(Default)]
struct ManagedDatagramFlows {
    polled: HashMap<Destination, ManagedDatagramFlow>,
    asynchronous: HashMap<Destination, ManagedDatagramFlow>,
}
impl ManagedDatagramFlows {
    fn get(&self, key: &Destination) -> Option<&ManagedDatagramFlow> {
        self.polled.get(key).or_else(|| self.asynchronous.get(key))
    }
    fn get_mut(&mut self, key: &Destination) -> Option<&mut ManagedDatagramFlow> {
        self.polled
            .get_mut(key)
            .or_else(|| self.asynchronous.get_mut(key))
    }
    fn contains_key(&self, key: &Destination) -> bool {
        self.polled.contains_key(key) || self.asynchronous.contains_key(key)
    }
    fn insert(&mut self, key: Destination, flow: ManagedDatagramFlow) {
        if flow.receiver.is_some() {
            self.polled.insert(key, flow);
        } else {
            self.asynchronous.insert(key, flow);
        }
    }
    fn remove(&mut self, key: &Destination) -> Option<ManagedDatagramFlow> {
        self.polled
            .remove(key)
            .or_else(|| self.asynchronous.remove(key))
    }
    fn iter(&self) -> impl Iterator<Item = (&Destination, &ManagedDatagramFlow)> {
        self.polled.iter().chain(self.asynchronous.iter())
    }
    fn drain(&mut self) -> impl Iterator<Item = (Destination, ManagedDatagramFlow)> {
        self.polled.drain().chain(self.asynchronous.drain())
    }
    fn shrink(&mut self) {
        for map in [&mut self.polled, &mut self.asynchronous] {
            if map.capacity() > map.len().saturating_mul(4).max(8) {
                map.shrink_to(map.len().saturating_mul(2));
            }
        }
    }
}

struct ManagedDatagramFlow {
    receiver: Option<ManagedReceive>,
    transport: ManagedTransport,
    connection: crate::connections::Connection,
    destination: Destination,
    restore: bool,
    last_used: Instant,
    flow_id: Option<Box<[u8]>>,
}

enum ManagedTransport {
    Dedicated(Box<dyn DatagramTransport>),
    Shared(usize),
}

struct ManagedSharedTransport {
    // Keep the concrete node and its resource generation alive. Pointer
    // equality alone would permit address reuse after a provider replacement.
    dispatcher: Arc<dyn Dispatcher>,
    transport: Box<dyn DatagramTransport>,
    members: usize,
    accepting: bool,
}

enum ManagedDatagramEvent {
    Flow(Destination, Option<Result<Datagram, DispatchError>>),
    Shared(usize, Result<Datagram, DispatchError>),
}

impl Drop for ManagedDatagramFlow {
    fn drop(&mut self) {
        if let Some(receiver) = &self.receiver {
            receiver.wake.deactivate();
        }
    }
}

struct CachedRouteTransport {
    leaf: ResolvedProxyGroupLeaf,
    last_used: Instant,
    transport: Box<dyn DatagramTransport>,
    direct: bool,
}

/// Source, UDP protocol and inbound are fixed by the association owner; the
/// destination IP/port completes the five-tuple. Entries retain no DNS/GeoData.
struct DatagramRoute {
    action: RuleAction,
    last_used: Instant,
    flow_id: Option<Box<[u8]>>,
}

struct DatagramRoutes {
    entries: HashMap<SocketAddr, DatagramRoute>,
    next_cleanup: Instant,
    idle_timeout: Duration,
}

impl DatagramRoutes {
    fn new(idle_timeout: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            next_cleanup: Instant::now() + UDP_FLOW_CLEANUP_INTERVAL,
            idle_timeout,
        }
    }

    fn expire(&mut self, now: Instant) {
        if now < self.next_cleanup {
            return;
        }
        self.next_cleanup = now + UDP_FLOW_CLEANUP_INTERVAL;
        self.entries
            .retain(|_, route| now.duration_since(route.last_used) < self.idle_timeout);
        // Entry removal alone retains buckets. Reclaim burst capacity without
        // resizing on the hot path or imposing a business-flow count ceiling.
        if self.entries.capacity() > self.entries.len().saturating_mul(4).max(8) {
            self.entries.shrink_to(self.entries.len().saturating_mul(2));
        }
    }

    fn action(&mut self, destination: SocketAddr, now: Instant) -> Option<RuleAction> {
        self.expire(now);
        let route = self.entries.get_mut(&destination)?;
        if now.duration_since(route.last_used) >= self.idle_timeout {
            self.entries.remove(&destination);
            return None;
        }
        route.last_used = now;
        Some(route.action)
    }

    fn observe_response(&mut self, destination: SocketAddr, now: Instant) {
        self.expire(now);
        if let Some(route) = self.entries.get_mut(&destination) {
            // An already expired entry is not revived by a late response.
            if now.duration_since(route.last_used) < self.idle_timeout {
                route.last_used = now;
            } else {
                self.entries.remove(&destination);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum LoggedRouteAction {
    Route(RouteTargetId),
    Direct,
    Reject,
    RejectDrop,
}

impl From<RuleAction> for LoggedRouteAction {
    fn from(action: RuleAction) -> Self {
        match action {
            RuleAction::Route(id) => Self::Route(id),
            RuleAction::Direct => Self::Direct,
            RuleAction::Reject => Self::Reject,
            RuleAction::RejectDrop => Self::RejectDrop,
        }
    }
}

impl RoutedDatagramTransport {
    fn tracked(&self) -> bool {
        self.router.diagnostics.is_some() && business(self.session.inbound)
    }

    #[cfg(target_vendor = "apple")]
    fn tun_send_removal_deferred(&self) -> bool {
        self.pending_tun_send
            .as_ref()
            .is_some_and(|pending| pending.deferred_remove)
    }

    async fn remove_managed(&mut self, key: &Destination) -> Result<(), DispatchError> {
        #[cfg(target_vendor = "apple")]
        if let Some(pending) = self.pending_tun_send.as_mut()
            && matches!(&pending.route, PendingTunRoute::Managed { key: sending, .. } if sending == key)
        {
            // Receive/controller cleanup cannot close a still-leased wire.
            // One flag suffices: normal completion performs original removal.
            pending.deferred_remove = true;
            pending.cancel.cancel();
            return Ok(());
        }
        let Some(mut flow) = self.managed_flows.remove(key) else {
            return Ok(());
        };
        if let Some(receiver) = &flow.receiver {
            receiver.wake.deactivate();
        }
        match &mut flow.transport {
            ManagedTransport::Dedicated(transport) => transport.close().await,
            ManagedTransport::Shared(id) => {
                let shared = self.managed_shared.get_mut(id).expect("shared flow owner");
                // A later connection with this same destination must not receive
                // a delayed reply from the old generation. Existing siblings
                // keep this wire, but new destinations use a new association.
                shared.accepting = false;
                shared.members -= 1;
                if shared.members == 0 {
                    let mut shared = self.managed_shared.remove(id).expect("last shared owner");
                    shared.transport.close().await?;
                }
                Ok(())
            }
        }
    }

    async fn fail_managed_shared(&mut self, id: usize, error: &DispatchError) {
        let keys = self
            .managed_flows
            .iter()
            .filter(|(_, flow)| matches!(flow.transport, ManagedTransport::Shared(owner) if owner == id))
            .map(|(key, flow)| {
                if !flow.connection.cancelled() {
                    flow.connection.failed(error);
                }
                key.clone()
            })
            .collect::<Vec<_>>();
        for key in keys {
            let _ = self.remove_managed(&key).await;
        }
    }

    async fn open_managed_transport(
        &mut self,
        dispatcher: Arc<dyn Dispatcher>,
        connection: &crate::connections::Connection,
        share: bool,
    ) -> Result<ManagedTransport, DispatchError> {
        if share
            && let Some((&id, shared)) = self.managed_shared.iter_mut().find(|(_, shared)| {
                shared.accepting && Arc::ptr_eq(&dispatcher, &shared.dispatcher)
            })
        {
            shared.members += 1;
            return Ok(ManagedTransport::Shared(id));
        }
        let token = connection.token();
        let transport = tokio::select! {
            biased;
            () = token.cancelled() => return Err(DispatchError::NotAllowed),
            result = dispatcher.open_datagram(self.session.clone()) => result?,
        };
        if share && transport.supports_shared_destinations() {
            self.managed_shared_sequence = self
                .managed_shared_sequence
                .checked_add(1)
                .ok_or(DispatchError::NotAllowed)?;
            let id = self.managed_shared_sequence;
            self.managed_shared.insert(
                id,
                ManagedSharedTransport {
                    dispatcher,
                    transport,
                    members: 1,
                    accepting: true,
                },
            );
            Ok(ManagedTransport::Shared(id))
        } else {
            Ok(ManagedTransport::Dedicated(transport))
        }
    }

    async fn clean_managed(&mut self) {
        let now = Instant::now();
        if now < self.managed_next_cleanup {
            return;
        }
        self.managed_next_cleanup = now + UDP_FLOW_CLEANUP_INTERVAL;
        let expired = self
            .managed_flows
            .iter()
            .filter(|(_, flow)| {
                flow.connection.cancelled()
                    || flow.last_used.elapsed() >= self.router.tun_config.udp_timeout
            })
            .map(|(key, _)| key.clone())
            .collect::<Vec<_>>();
        for key in expired {
            let _ = self.remove_managed(&key).await;
        }
        self.managed_flows.shrink();
        if self.managed_shared.capacity() > self.managed_shared.len().saturating_mul(4).max(8) {
            self.managed_shared
                .shrink_to(self.managed_shared.len().saturating_mul(2));
        }
        self.managed_ready
            .as_ref()
            .expect("tracked receive queue")
            .shrink();
    }
    async fn send_managed(&mut self, mut datagram: Datagram) -> Result<(), DispatchError> {
        self.clean_managed().await;
        let key = datagram.remote.clone();
        if self.managed_flows.get(&key).is_some_and(|flow| {
            flow.connection.cancelled()
                || flow.last_used.elapsed() >= self.router.tun_config.udp_timeout
        }) {
            let _ = self.remove_managed(&key).await;
        }
        if !self.managed_flows.contains_key(&key) {
            // Keep route setup state out of the future allocated for each cached send.
            let mut decision = Box::pin(self.router.route(
                Network::Udp,
                (self.session.inbound, &self.session.metadata),
                self.session.source,
                &key,
                datagram.sniffed_domain.as_deref(),
                None,
            ))
            .await?;
            if matches!(decision.action, RuleAction::Reject | RuleAction::RejectDrop) {
                return Ok(());
            }
            let (dispatcher, direct, chain) = match decision.action {
                RuleAction::Direct => {
                    self.router
                        .log_route_decision(Network::Udp, &decision, None);
                    (self.router.direct.clone(), true, Vec::new())
                }
                RuleAction::Route(_) => {
                    let leaf = decision
                        .selected
                        .take()
                        .expect("accepted route owns its selected leaf")?;
                    self.router
                        .log_route_decision(Network::Udp, &decision, Some(&leaf));
                    (leaf.dispatcher, leaf.direct, leaf.chain)
                }
                RuleAction::Reject | RuleAction::RejectDrop => unreachable!(),
            };
            if direct {
                self.router
                    .resolve_direct_destination(&mut decision)
                    .await?;
            }
            let restore = matches!(key, Destination::Ip(_))
                && (decision.dns_mode == "fake-ip"
                    || (datagram.sniffed_domain.is_some()
                        && self
                            .router
                            .sniffer
                            .as_ref()
                            .is_some_and(|p| p.config.quic_override)));
            if restore && let Destination::Domain { host, port } = &decision.destination {
                let dns = self
                    .router
                    .dns
                    .as_ref()
                    .ok_or(DispatchError::HostUnreachable)?;
                let addresses = self.router.resolve_addresses(dns, host).await?;
                decision.destination = Destination::Ip(SocketAddr::new(
                    preferred_address(&addresses).ok_or(DispatchError::HostUnreachable)?,
                    *port,
                ));
            }
            let local_direct = direct || dispatcher.is_direct();
            let connection = self
                .router
                .connection(
                    Network::Udp,
                    self.session.inbound,
                    self.session.source,
                    &key,
                    datagram.sniffed_domain.as_deref(),
                    &decision,
                    local_direct,
                    chain,
                )
                .expect("tracked business flow");
            // Only identical IP addresses can be demultiplexed without a DNS
            // alias table. Fake-IP, QUIC override and domain requests retain
            // dedicated wires, including two names resolving to one endpoint.
            let share =
                !restore && matches!(key, Destination::Ip(_)) && key == decision.destination;
            let (result, diagnostic) = crate::outbound::capture_outbound_diagnostic(
                self.open_managed_transport(dispatcher, &connection, share),
            )
            .await;
            connection.dns_path(crate::dns::trace::snapshot());
            let transport = match result {
                Ok(transport) => transport,
                Err(error) => {
                    if !connection.cancelled() {
                        connection.failed_with_diagnostic(&error, diagnostic.as_ref());
                    }
                    return Err(error);
                }
            };
            let polled = match &transport {
                ManagedTransport::Dedicated(transport) => transport.supports_poll_receive(),
                ManagedTransport::Shared(_) => true, // readiness owns only logical cancellation
            };
            let receiver = polled.then(|| {
                let wake = self
                    .managed_ready
                    .as_ref()
                    .expect("tracked receive queue")
                    .registration(key.clone());
                wake.enqueue();
                ManagedReceive {
                    wake,
                    cancelled: Box::pin(connection.token().cancelled_owned()),
                }
            });
            self.managed_flows.insert(
                key.clone(),
                ManagedDatagramFlow {
                    receiver,
                    transport,
                    connection,
                    destination: decision.destination,
                    restore,
                    last_used: Instant::now(),
                    flow_id: None,
                },
            );
        }
        let flow = self.managed_flows.get_mut(&key).expect("flow created");
        flow.last_used = Instant::now();
        let size = datagram.payload.len();
        datagram.remote = flow.destination.clone();
        datagram.sniffed_domain = None;
        let token = flow.connection.token();
        let (transport, shared_id) = match &mut flow.transport {
            ManagedTransport::Dedicated(transport) => (transport, None),
            ManagedTransport::Shared(id) => (
                &mut self
                    .managed_shared
                    .get_mut(id)
                    .expect("shared flow owner")
                    .transport,
                Some(*id),
            ),
        };
        let result = tokio::select! { biased; () = token.cancelled() => Err(DispatchError::NotAllowed), result = transport.send(datagram) => result };
        match &result {
            Ok(()) => flow.connection.upload(size),
            Err(error) => {
                if shared_id.is_none() && !flow.connection.cancelled() {
                    flow.connection.failed(error);
                }
                if let Some(id) = shared_id
                    && !token.is_cancelled()
                {
                    self.fail_managed_shared(id, error).await;
                } else {
                    let _ = self.remove_managed(&key).await;
                }
            }
        }
        result
    }
    fn poll_managed(
        flows: &mut HashMap<Destination, ManagedDatagramFlow>,
        ready: &ReadyQueue,
        scratch: &mut Vec<u8>,
        idle_timeout: Duration,
        context: &mut Context<'_>,
    ) -> Poll<(Destination, Option<Result<Datagram, DispatchError>>)> {
        ready.register(context.waker());
        for _ in 0..crate::limits::IO_POLL_BUDGET {
            let Some(wake) = ready.pop() else {
                return Poll::Pending;
            };
            let Some(flow) = flows.get_mut(wake.key()) else {
                continue;
            };
            let receiver = flow.receiver.as_mut().expect("polled receiver");
            if !Arc::ptr_eq(&receiver.wake, &wake) {
                continue;
            }
            let waker = futures_util::task::waker_ref(&wake);
            let mut flow_context = Context::from_waker(&waker);
            if receiver
                .cancelled
                .as_mut()
                .poll(&mut flow_context)
                .is_ready()
                || flow.last_used.elapsed() >= idle_timeout
            {
                return Poll::Ready((wake.key().clone(), None));
            }
            let ManagedTransport::Dedicated(transport) = &mut flow.transport else {
                continue;
            };
            match transport.poll_receive(&mut flow_context, scratch) {
                Poll::Pending => {}
                Poll::Ready(Ok(mut datagram)) => {
                    wake.requeue();
                    if flow.restore {
                        if datagram.remote != flow.destination {
                            continue;
                        }
                        datagram.remote = wake.key().clone();
                    }
                    flow.connection.download(datagram.payload.len());
                    flow.last_used = Instant::now();
                    return Poll::Ready((wake.key().clone(), Some(Ok(datagram))));
                }
                Poll::Ready(Err(error)) => {
                    return Poll::Ready((wake.key().clone(), Some(Err(error))));
                }
            }
        }
        if !ready.is_empty() {
            context.waker().wake_by_ref();
        }
        Poll::Pending
    }

    async fn receive_managed_shared(
        transports: &mut HashMap<usize, ManagedSharedTransport>,
    ) -> (usize, Result<Datagram, DispatchError>) {
        if transports.is_empty() {
            return std::future::pending().await;
        }
        if transports.len() == 1 {
            let (&id, shared) = transports.iter_mut().next().expect("one shared transport");
            return (id, shared.transport.receive().await);
        }
        let receives = transports
            .iter_mut()
            .map(|(&id, shared)| {
                Box::pin(async move { (id, shared.transport.receive().await) })
                    as futures_util::future::BoxFuture<'_, _>
            })
            .collect::<Vec<_>>();
        select_all(receives).await.0
    }

    async fn receive_managed(&mut self) -> Result<Datagram, DispatchError> {
        loop {
            self.clean_managed().await;
            #[cfg(target_vendor = "apple")]
            if self.tun_send_removal_deferred() {
                // Yield to the TUN owner even under an unconstrained poll.
                // It must drop IO before completing the deferred removal.
                return Err(DispatchError::NotAllowed);
            }
            let idle_timeout = self.router.tun_config.udp_timeout;
            let result = {
                let polled = std::future::poll_fn(|context| {
                    Self::poll_managed(
                        &mut self.managed_flows.polled,
                        self.managed_ready.as_ref().expect("tracked receive queue"),
                        &mut self.managed_receive_buffer,
                        idle_timeout,
                        context,
                    )
                });
                let asynchronous = async {
                    if self.managed_flows.asynchronous.is_empty() {
                        std::future::pending::<()>().await;
                    }
                    let receives = self.managed_flows.asynchronous.iter_mut().map(|(key, flow)| Box::pin(async move {
                        let token = flow.connection.token();
                        loop {
                            if flow.last_used.elapsed() >= idle_timeout {
                                return (key.clone(), None);
                            }
                            let ManagedTransport::Dedicated(transport) = &mut flow.transport else {
                                unreachable!("shared logical flows use cancellation readiness");
                            };
                            let result = tokio::select! { biased; () = token.cancelled() => None, result = transport.receive() => Some(result) };
                            if let Some(Ok(mut datagram)) = result {
                                if flow.last_used.elapsed() >= idle_timeout {
                                    return (key.clone(), None);
                                }
                                if flow.restore {
                                    if datagram.remote != flow.destination { continue; }
                                    datagram.remote = key.clone();
                                }
                                flow.connection.download(datagram.payload.len());
                                flow.last_used = Instant::now();
                                return (key.clone(), Some(Ok(datagram)));
                            }
                            return (key.clone(), result);
                        }
                    }) as futures_util::future::BoxFuture<'_, _>).collect::<Vec<_>>();
                    select_all(receives).await.0
                };
                let shared = Self::receive_managed_shared(&mut self.managed_shared);
                tokio::select! {
                    (key, result) = polled => Some(ManagedDatagramEvent::Flow(key, result)),
                    (key, result) = asynchronous => Some(ManagedDatagramEvent::Flow(key, result)),
                    (id, result) = shared => Some(ManagedDatagramEvent::Shared(id, result)),
                    () = tokio::time::sleep_until(self.managed_next_cleanup) => None,
                }
            };
            match result {
                Some(ManagedDatagramEvent::Flow(_, Some(Ok(datagram)))) => {
                    return Ok(datagram);
                }
                Some(ManagedDatagramEvent::Flow(key, result)) => {
                    if let Some(Err(error)) = result
                        && let Some(flow) = self.managed_flows.get(&key)
                    {
                        flow.connection.failed(&error);
                    }
                    let _ = self.remove_managed(&key).await;
                    #[cfg(target_vendor = "apple")]
                    if self.tun_send_removal_deferred() {
                        return Err(DispatchError::NotAllowed);
                    }
                }
                Some(ManagedDatagramEvent::Shared(id, Ok(datagram))) => {
                    let key = &datagram.remote;
                    if let Some(flow) = self.managed_flows.get_mut(key)
                        && matches!(flow.transport, ManagedTransport::Shared(owner) if owner == id)
                    {
                        if flow.connection.cancelled() || flow.last_used.elapsed() >= idle_timeout {
                            let _ = self.remove_managed(key).await;
                            #[cfg(target_vendor = "apple")]
                            if self.tun_send_removal_deferred() {
                                return Err(DispatchError::NotAllowed);
                            }
                        } else {
                            flow.connection.download(datagram.payload.len());
                            flow.last_used = Instant::now();
                            return Ok(datagram);
                        }
                    }
                }
                Some(ManagedDatagramEvent::Shared(id, Err(error))) => {
                    self.fail_managed_shared(id, &error).await;
                    #[cfg(target_vendor = "apple")]
                    if self.tun_send_removal_deferred() {
                        return Err(error);
                    }
                }
                None => {}
            }
            tokio::task::consume_budget().await;
        }
    }

    async fn expire_fake_flows(&mut self) {
        let expired = self
            .route_transports
            .iter()
            .filter(|((_, destination), cached)| {
                destination.is_some()
                    && cached.last_used.elapsed() >= self.router.tun_config.udp_timeout
            })
            .map(|(key, _)| key.clone())
            .collect::<Vec<_>>();
        for key in expired {
            #[cfg(target_vendor = "apple")]
            if let Some(pending) = self.pending_tun_send.as_mut()
                && matches!(&pending.route, PendingTunRoute::Cached(sending) if sending == &key)
            {
                pending.deferred_remove = true;
                pending.cancel.cancel();
                continue;
            }
            if let Some(mut cached) = self.route_transports.remove(&key) {
                let _ = cached.transport.close().await;
            }
        }

        let now = Instant::now();
        let expired: Vec<_> = self
            .fake_flows
            .iter()
            .filter_map(|(key, flow)| {
                (now.duration_since(flow.last_used) >= self.router.tun_config.udp_timeout)
                    .then_some(*key)
            })
            .collect();
        for key in expired {
            if let Some(mut flow) = self.fake_flows.remove(&key) {
                let _ = flow.transport.close().await;
            }
        }
    }

    async fn send_fake(
        &mut self,
        original: SocketAddr,
        mut datagram: Datagram,
    ) -> Result<(), DispatchError> {
        if !self.fake_flows.contains_key(&original) {
            let mut decision = Box::pin(self.router.route(
                Network::Udp,
                (self.session.inbound, &self.session.metadata),
                self.session.source,
                &datagram.remote,
                datagram.sniffed_domain.as_deref(),
                None,
            ))
            .await?;
            let (dispatcher, direct) = match decision.action {
                RuleAction::Reject | RuleAction::RejectDrop => return Ok(()),
                RuleAction::Direct => (self.router.direct.clone(), true),
                RuleAction::Route(_) => {
                    let target = decision
                        .selected
                        .take()
                        .expect("accepted route owns its selected leaf")?;
                    (target.dispatcher, target.direct)
                }
            };
            if direct {
                self.router
                    .resolve_direct_destination(&mut decision)
                    .await?;
            }
            let remote = match decision.destination {
                Destination::Ip(address) => address,
                Destination::Domain { host, port } => {
                    let dns = self
                        .router
                        .dns
                        .as_ref()
                        .ok_or(DispatchError::HostUnreachable)?;
                    let addresses = self.router.resolve_addresses(dns, &host).await?;
                    SocketAddr::new(
                        preferred_address(&addresses).ok_or(DispatchError::HostUnreachable)?,
                        port,
                    )
                }
            };
            let transport = dispatcher.open_datagram(self.session.clone()).await?;
            self.fake_flows.insert(
                original,
                FakeDatagramFlow {
                    transport,
                    remote,
                    last_used: Instant::now(),
                    flow_id: None,
                },
            );
            self.receive_wakeup.notify_one();
        }
        let flow = self
            .fake_flows
            .get_mut(&original)
            .expect("fake-IP flow inserted");
        datagram.remote = Destination::Ip(flow.remote);
        datagram.sniffed_domain = None;
        flow.last_used = Instant::now();
        flow.transport.send(datagram).await
    }

    fn should_log_route_action(&mut self, action: RuleAction) -> bool {
        self.logged_route_actions.insert(action.into())
    }

    async fn send_route(
        &mut self,
        id: RouteTargetId,
        mut decision: RouteDecision,
        mut datagram: Datagram,
    ) -> Result<(), DispatchError> {
        let key = (
            id,
            self.router
                .route_targets
                .per_flow(id)
                .then(|| datagram.remote.clone()),
        );
        let direct = self.route_transports.get(&key).map(|cached| cached.direct);
        let direct = match direct {
            Some(direct) => direct,
            None => {
                let target = match decision.selected.take() {
                    Some(target) => target?,
                    None => self.router.route_targets.resolve_for(
                        id,
                        true,
                        Some(self.session.source),
                        Some(&decision.metadata),
                        self.session.metadata.user.as_deref(),
                    )?,
                };
                let direct = target.direct;
                if direct {
                    self.router
                        .resolve_direct_destination(&mut decision)
                        .await?;
                }
                let transport = target
                    .dispatcher
                    .open_datagram(self.session.clone())
                    .await?;
                self.route_transports.insert(
                    key.clone(),
                    CachedRouteTransport {
                        transport,
                        direct,
                        leaf: target,
                        last_used: Instant::now(),
                    },
                );
                self.receive_wakeup.notify_one();
                direct
            }
        };
        if direct && !matches!(decision.destination, Destination::Ip(_)) {
            self.router
                .resolve_direct_destination(&mut decision)
                .await?;
        }
        datagram.remote = decision.destination;
        datagram.sniffed_domain = None;
        let cached = self
            .route_transports
            .get_mut(&key)
            .expect("route transport was inserted");
        cached.last_used = Instant::now();
        cached.transport.send(datagram).await
    }

    async fn send_direct(&mut self, datagram: Datagram) -> Result<(), DispatchError> {
        if self.direct_transport.is_none() {
            self.direct_transport = Some(
                self.router
                    .direct
                    .open_datagram(self.session.clone())
                    .await?,
            );
            self.receive_wakeup.notify_one();
        }
        self.direct_transport
            .as_mut()
            .expect("direct transport initialized")
            .send(datagram)
            .await
    }

    async fn receive_inner(&mut self) -> Result<Datagram, DispatchError> {
        loop {
            // Only send/close can change these caches, and they also require
            // &mut self. The sole backend cannot change during this receive;
            // cancellation releases the borrow before another route is opened.
            if self.fake_flows.is_empty() && self.route_transports.is_empty() {
                if let Some(direct) = self.direct_transport.as_mut() {
                    return direct.receive().await;
                }
            } else if self.fake_flows.is_empty()
                && self.route_transports.len() == 1
                && self.direct_transport.is_none()
            {
                let cached = self
                    .route_transports
                    .values_mut()
                    .next()
                    .expect("the only route transport exists");
                let result = cached.transport.receive().await;
                if result.is_ok() {
                    cached.last_used = Instant::now();
                }
                return result;
            }
            let mut receives: Vec<
                futures_util::future::BoxFuture<'_, Result<Datagram, DispatchError>>,
            > = self
                .route_transports
                .values_mut()
                .map(|cached| {
                    Box::pin(async move {
                        let result = cached.transport.receive().await;
                        if result.is_ok() {
                            cached.last_used = Instant::now();
                        }
                        result
                    }) as futures_util::future::BoxFuture<'_, _>
                })
                .collect::<Vec<_>>();
            if let Some(direct) = self.direct_transport.as_mut() {
                receives.push(direct.receive());
            }
            for (original, flow) in &mut self.fake_flows {
                receives.push(Box::pin(async move {
                    loop {
                        let mut response = flow.transport.receive().await?;
                        if response.remote != Destination::Ip(flow.remote) {
                            continue;
                        }
                        response.remote = Destination::Ip(*original);
                        flow.last_used = Instant::now();
                        return Ok(response);
                    }
                }));
            }
            if receives.is_empty() {
                self.receive_wakeup.notified().await;
                continue;
            }
            tokio::select! {
                _ = self.receive_wakeup.notified() => {}
                (result, _, _) = select_all(receives) => return result,
            }
        }
    }
}

#[async_trait]
impl DatagramTransport for RoutedDatagramTransport {
    fn supports_shared_destinations(&self) -> bool {
        // Owns routing and address restoration; it is not a transparent codec.
        false
    }

    #[cfg(target_vendor = "apple")]
    fn try_begin_tun_send(
        &mut self,
        datagram: Datagram,
        flow_id: Option<&[u8]>,
    ) -> Result<crate::dispatch::TunPendingSend, Datagram> {
        if self.pending_tun_send.is_some()
            || self.session.inbound != InboundKind::Tun
            || datagram.sniffed_domain.is_some()
            || flow_id.is_some_and(|id| id.is_empty() || id.len() > 25)
            || !matches!(datagram.remote, Destination::Ip(_))
        {
            return Err(datagram);
        }
        let now = Instant::now();
        let key = datagram.remote.clone();
        let size = datagram.payload.len();
        let (mut operation, route, connection_cancel) = if self.tracked() {
            if now >= self.managed_next_cleanup {
                return Err(datagram);
            }
            let Some(flow) = self.managed_flows.get_mut(&key) else {
                return Err(datagram);
            };
            if flow.connection.cancelled()
                || flow.last_used.elapsed() >= self.router.tun_config.udp_timeout
                || flow.restore
                || flow.destination != key
                || flow_id.is_some_and(|id| flow.flow_id.as_deref() != Some(id))
            {
                return Err(datagram);
            }
            let connection_cancel = flow.connection.token();
            let (transport, shared) = match &mut flow.transport {
                ManagedTransport::Dedicated(transport) => (transport, None),
                ManagedTransport::Shared(id) => (
                    &mut self
                        .managed_shared
                        .get_mut(id)
                        .expect("shared flow owner")
                        .transport,
                    Some(*id),
                ),
            };
            let operation = transport.try_begin_tun_send(datagram, None)?;
            // Unsupported admission above changes no routing/accounting state.
            flow.last_used = now;
            (
                operation,
                PendingTunRoute::Managed { key, shared, size },
                Some(connection_cancel),
            )
        } else {
            let Destination::Ip(destination) = key else {
                return Err(datagram);
            };
            if now >= self.flows.next_cleanup
                || self.route_transports.iter().any(|((_, target), cached)| {
                    target.is_some()
                        && cached.last_used.elapsed() >= self.router.tun_config.udp_timeout
                })
                || self
                    .fake_flows
                    .values()
                    .any(|flow| flow.last_used.elapsed() >= self.router.tun_config.udp_timeout)
                || self.fake_flows.contains_key(&destination)
                || self
                    .router
                    .dns
                    .as_ref()
                    .is_some_and(|dns| !matches!(dns.recover_fake_ip(destination.ip()), Ok(None)))
            {
                return Err(datagram);
            }
            let Some(flow) = self.flows.entries.get(&destination) else {
                return Err(datagram);
            };
            if now.duration_since(flow.last_used) >= self.flows.idle_timeout
                || flow_id.is_some_and(|id| flow.flow_id.as_deref() != Some(id))
            {
                return Err(datagram);
            }
            let RuleAction::Route(id) = flow.action else {
                return Err(datagram);
            };
            let cache_key = (
                id,
                self.router
                    .route_targets
                    .per_flow(id)
                    .then_some(Destination::Ip(destination)),
            );
            let Some(cached) = self.route_transports.get_mut(&cache_key) else {
                return Err(datagram);
            };
            if cached.direct || cached.last_used.elapsed() >= self.router.tun_config.udp_timeout {
                return Err(datagram);
            }
            let operation = cached.transport.try_begin_tun_send(datagram, None)?;
            cached.last_used = now;
            self.flows
                .entries
                .get_mut(&destination)
                .expect("cached flow")
                .last_used = now;
            (operation, PendingTunRoute::Cached(cache_key), None)
        };
        let cancel = tokio_util::sync::CancellationToken::new();
        let abort = cancel.clone();
        let io = operation.operation;
        operation.operation = Box::pin(async move {
            let connection_cancelled = async {
                match connection_cancel {
                    Some(token) => token.cancelled().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                biased;
                () = abort.cancelled() => Err(DispatchError::NotAllowed),
                () = connection_cancelled => Err(DispatchError::NotAllowed),
                result = io => result,
            }
        });
        self.pending_tun_send = Some(PendingRouteSend {
            route,
            completion: operation.completion.clone(),
            cancel,
            deferred_remove: false,
        });
        Ok(operation)
    }

    #[cfg(target_vendor = "apple")]
    async fn finish_tun_send(
        &mut self,
        completion: crate::dispatch::TunSendToken,
        outcome: crate::dispatch::TunSendOutcome,
    ) -> Result<(), DispatchError> {
        use crate::dispatch::TunSendOutcome;
        if !self
            .pending_tun_send
            .as_ref()
            .is_some_and(|pending| pending.completion.same(&completion))
        {
            return Err(DispatchError::NotAllowed);
        }
        let pending = self
            .pending_tun_send
            .take()
            .expect("verified TUN send identity");
        // The caller has already dropped IO; take the sole pin before awaits.
        let completed = matches!(&outcome, TunSendOutcome::Completed(_));
        match pending.route {
            PendingTunRoute::Managed { key, shared, size } => {
                let result = match self.managed_flows.get_mut(&key) {
                    Some(flow) => match &mut flow.transport {
                        ManagedTransport::Dedicated(transport) => {
                            transport.finish_tun_send(completion, outcome).await
                        }
                        ManagedTransport::Shared(id) => match self.managed_shared.get_mut(id) {
                            Some(owner) => {
                                owner.transport.finish_tun_send(completion, outcome).await
                            }
                            None => Err(DispatchError::NotAllowed),
                        },
                    },
                    None => Err(DispatchError::NotAllowed),
                };
                if !completed || pending.deferred_remove {
                    // External cancellation/timeout never impersonates IO failure.
                    let _ = self.remove_managed(&key).await;
                    return result;
                }
                if let Some(flow) = self.managed_flows.get(&key) {
                    match &result {
                        Ok(()) => flow.connection.upload(size),
                        Err(error) if shared.is_none() && !flow.connection.cancelled() => {
                            flow.connection.failed(error)
                        }
                        Err(_) => {}
                    }
                }
                if let Err(error) = &result {
                    let cancelled = self
                        .managed_flows
                        .get(&key)
                        .is_none_or(|flow| flow.connection.cancelled());
                    if let Some(id) = shared
                        && !cancelled
                    {
                        self.fail_managed_shared(id, error).await;
                    } else {
                        let _ = self.remove_managed(&key).await;
                    }
                }
                result
            }
            PendingTunRoute::Cached(key) => {
                let result = match self.route_transports.get_mut(&key) {
                    Some(cached) => cached.transport.finish_tun_send(completion, outcome).await,
                    None => Err(DispatchError::NotAllowed),
                };
                if pending.deferred_remove
                    && let Some(mut cached) = self.route_transports.remove(&key)
                {
                    let _ = cached.transport.close().await;
                }
                result
            }
        }
    }

    async fn send(&mut self, mut datagram: Datagram) -> Result<(), DispatchError> {
        if self.tracked() {
            return crate::dns::trace::capture(self.send_managed(datagram))
                .await
                .0;
        }
        self.expire_fake_flows().await;
        if matches!(self.session.inbound, InboundKind::Tun | InboundKind::Socks5)
            && let Destination::Ip(original) = datagram.remote
        {
            let is_fake_or_stale = match self
                .router
                .dns
                .as_ref()
                .map(|dns| dns.recover_fake_ip(original.ip()))
            {
                Some(Ok(Some(_))) | Some(Err(DispatchError::HostUnreachable)) => true,
                Some(Err(error)) => return Err(error),
                Some(Ok(None)) | None => false,
            };
            if self.fake_flows.contains_key(&original)
                || is_fake_or_stale
                || (datagram.sniffed_domain.is_some()
                    && self
                        .router
                        .sniffer
                        .as_ref()
                        .is_some_and(|policy| policy.config.quic_override))
            {
                return self.send_fake(original, datagram).await;
            }
        }
        let now = Instant::now();
        if self.session.inbound == InboundKind::Tun {
            self.flows.expire(now);
        }
        let flow = match (self.session.inbound, &datagram.remote) {
            (InboundKind::Tun, Destination::Ip(address)) => Some(*address),
            _ => None,
        };
        let action = flow.and_then(|destination| self.flows.action(destination, now));
        let decision = if let Some(action) = action {
            RouteDecision {
                original: None,
                process: Default::default(),
                rule_index: self.router.rules.len(),
                dns_mode: "normal",
                metadata: datagram.remote.clone(),
                action,
                destination: datagram.remote.clone(),
                resolved_addresses: None,
                selected: None,
            }
        } else {
            let decision = Box::pin(self.router.route(
                Network::Udp,
                (self.session.inbound, &self.session.metadata),
                self.session.source,
                &datagram.remote,
                datagram.sniffed_domain.as_deref(),
                Some(&mut self.route_transports),
            ))
            .await?;
            if let Some(destination) = flow {
                self.flows.entries.insert(
                    destination,
                    DatagramRoute {
                        action: decision.action,
                        last_used: Instant::now(),
                        flow_id: None,
                    },
                );
            }
            decision
        };
        if self.should_log_route_action(decision.action) {
            let resolved_target = decision.selected.as_ref().and_then(|res| res.as_ref().ok());
            self.router
                .log_route_decision(Network::Udp, &decision, resolved_target);
        }
        match decision.action {
            RuleAction::Route(id) => self.send_route(id, decision, datagram).await,
            RuleAction::Direct => {
                datagram.remote = decision.destination;
                datagram.sniffed_domain = None;
                self.send_direct(datagram).await
            }
            // UDP REJECT applies only to this datagram. The association stays
            // alive so a later destination can select another action.
            RuleAction::Reject | RuleAction::RejectDrop => Ok(()),
        }
    }

    async fn send_with_flow_id(
        &mut self,
        datagram: Datagram,
        flow_id: &[u8],
    ) -> Result<(), DispatchError> {
        if flow_id.is_empty() || flow_id.len() > 25 {
            return Err(DispatchError::NotAllowed);
        }
        if self.tracked() {
            let key = datagram.remote.clone();
            if self
                .managed_flows
                .get(&key)
                .is_some_and(|flow| flow.flow_id.as_deref() != Some(flow_id))
            {
                self.remove_managed(&key).await?;
            }
            self.send(datagram).await?;
            if let Some(flow) = self.managed_flows.get_mut(&key) {
                flow.flow_id = Some(flow_id.into());
            }
            return Ok(());
        }
        let flow = match (self.session.inbound, &datagram.remote) {
            (InboundKind::Tun, Destination::Ip(address)) => Some(*address),
            _ => None,
        };
        if let Some(destination) = flow {
            self.flows.expire(Instant::now());
            if self
                .flows
                .entries
                .get(&destination)
                .is_some_and(|route| route.flow_id.as_deref() != Some(flow_id))
            {
                self.flows.entries.remove(&destination);
                let keys = self
                    .route_transports
                    .keys()
                    .filter(|(_, target)| target.as_ref() == Some(&Destination::Ip(destination)))
                    .cloned()
                    .collect::<Vec<_>>();
                for key in keys {
                    if let Some(mut cached) = self.route_transports.remove(&key) {
                        cached.transport.close().await?;
                    }
                }
            }
        }
        if let Some(destination) = flow
            && self
                .fake_flows
                .get(&destination)
                .is_some_and(|flow| flow.flow_id.as_deref() != Some(flow_id))
            && let Some(mut old) = self.fake_flows.remove(&destination)
        {
            old.transport.close().await?;
        }
        self.send(datagram).await?;
        if let Some(destination) = flow
            && let Some(flow) = self.fake_flows.get_mut(&destination)
        {
            flow.flow_id = Some(flow_id.into());
        }
        if let Some(destination) = flow
            && let Some(route) = self.flows.entries.get_mut(&destination)
            && route.flow_id.as_deref() != Some(flow_id)
        {
            route.flow_id = Some(flow_id.into());
        }
        Ok(())
    }

    async fn receive(&mut self) -> Result<Datagram, DispatchError> {
        if self.tracked() {
            return self.receive_managed().await;
        }
        let datagram = loop {
            self.expire_fake_flows().await;
            tokio::select! {
                result = self.receive_inner() => break result?,
                () = tokio::time::sleep(UDP_FLOW_CLEANUP_INTERVAL) => {},
            }
        };
        if self.session.inbound == InboundKind::Tun {
            let now = Instant::now();
            self.flows.expire(now);
            if let Destination::Ip(destination) = datagram.remote {
                self.flows.observe_response(destination, now);
            }
        }
        Ok(datagram)
    }

    async fn close(&mut self) -> Result<(), DispatchError> {
        let mut first_error = None;
        for (_, mut flow) in self.managed_flows.drain() {
            if let ManagedTransport::Dedicated(transport) = &mut flow.transport
                && let Err(error) = transport.close().await
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
        for (_, mut shared) in self.managed_shared.drain() {
            if let Err(error) = shared.transport.close().await
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
        for flow in self.fake_flows.values_mut() {
            if let Err(error) = flow.transport.close().await
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
        self.fake_flows.clear();
        for route in self.route_transports.values_mut() {
            if let Err(error) = route.transport.close().await
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
        if let Some(direct) = &mut self.direct_transport
            && let Err(error) = direct.close().await
            && first_error.is_none()
        {
            first_error = Some(error);
        }
        self.route_transports.clear();
        self.direct_transport = None;
        self.flows.entries = HashMap::new();
        if let Some(error) = first_error {
            Err(error)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
#[path = "dispatcher_tests.rs"]
mod tests;

fn business(inbound: InboundKind) -> bool {
    matches!(
        inbound,
        InboundKind::Tun | InboundKind::Http | InboundKind::Https | InboundKind::Socks5
    )
}
