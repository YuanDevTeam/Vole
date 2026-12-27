#![cfg_attr(not(any(feature = "invoke", feature = "cli")), allow(dead_code))]

use crate::routing::diagnostics;

use tracing::instrument::WithSubscriber;

use std::{future::Future, io, net::SocketAddr, sync::Arc, time::Duration};

use futures_util::future::select_all;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

#[cfg(all(
    feature = "tun",
    any(
        unix,
        all(windows, any(feature = "windows-wintun", feature = "windows-uwp"))
    )
))]
use crate::{platform::TunIo, tun_runtime::TunRuntime};
#[cfg(not(all(
    feature = "tun",
    any(
        unix,
        all(windows, any(feature = "windows-wintun", feature = "windows-uwp"))
    )
)))]
type TunRuntime = ();

#[cfg(any(feature = "inbound-http", feature = "inbound-socks5"))]
use crate::controller::RuntimeController;
#[cfg(not(any(feature = "inbound-http", feature = "inbound-socks5")))]
type RuntimeController = ();

#[cfg(test)]
use crate::config::ProxyId;
#[cfg(all(feature = "inbound-http", feature = "inbound-socks5"))]
use crate::inbound::mixed::MixedServer;
use crate::{
    ResourceLimits,
    config::{
        Config, InboundConfig, ProxyConfig, ProxyGroupMemberTarget, ProxyProtocol, RouteTargetId,
        SelectProxyGroupConfig, proxy_graph_order,
    },
    dialer::{Dialer, ResolvedEndpoint},
    dispatch::{Dispatcher, observe_handshakes_with_stats, observe_sessions_with_stats},
    dns::{resolution::ResolutionContext, runtime::RuntimeDns},
    geodata::{
        GeoDataManager, GeoDataRegistration, GeoRequirements, service::GeoDataUpdateService,
    },
    outbound::{
        ConnectorDispatcher, DirectOutbound, OutboundConnector, SelectUpstream,
        SelectUpstreamMember, UpstreamPath,
    },
    resources::RuntimeResourceStats,
    routing::{GeoMatcher, ProxyGroups, RouteTargetDispatchers, RoutingDispatcher, RuleSet},
    traffic::TunTrafficStats,
};
#[cfg(feature = "invoke")]
use crate::{config::MeasureConfig, dialer::Resolver};

#[cfg(feature = "outbound-shadowsocks")]
use crate::outbound::ShadowsocksOutbound;
#[cfg(feature = "outbound-socks5")]
use crate::outbound::Socks5Outbound;
#[cfg(feature = "outbound-trojan")]
use crate::outbound::trojan::TrojanOutbound;
#[cfg(feature = "outbound-trusttunnel")]
use crate::outbound::trusttunnel::TrustTunnelOutbound;
#[cfg(feature = "outbound-anytls")]
use crate::outbound::{AnyTlsOutbound, server_destination};
#[cfg(feature = "outbound-vless")]
use crate::outbound::{VlessOutbound, VlessResourceLimits};
#[cfg(feature = "outbound-anytls")]
use crate::security::SecurityClient;
use crate::security::SecurityContext;
#[cfg(any(
    feature = "outbound-http",
    feature = "outbound-socks5",
    feature = "outbound-anytls",
    feature = "outbound-vless",
    feature = "outbound-trojan",
    feature = "outbound-trusttunnel",
    feature = "outbound-vmess",
    feature = "outbound-hysteria2",
    feature = "outbound-tuic",
    feature = "shadow-tls-v3",
    feature = "outbound-shadowsocks"
))]
use crate::security::TLS_RESUMPTION_SESSION_BUDGET;

mod health;
mod providers;
use providers::ProviderRuntime;

/// Validated configuration; physical server names resolve on first use.
#[derive(Debug)]
pub(crate) struct PreparedCore {
    config: Config,
    security: SecurityContext,
    provider_cache: std::sync::Mutex<Option<crate::resource::cache::ProviderCache>>,
    limits: ResourceLimits,
    #[cfg(windows)]
    tun_tcp_receive_buffer: Option<usize>,
    rules: RuleSet,
    restored_groups: Option<Vec<(usize, RestoredForced)>>,
    geodata_manager: Arc<GeoDataManager>,
    geodata_registration: GeoDataRegistration,
    // Shared TUN startup uses this in FFI, Windows CLI, and memory tests.
    // The Unix CLI has no host descriptor to attach.
    #[cfg_attr(
        all(feature = "cli", not(feature = "invoke"), unix, not(test)),
        allow(dead_code)
    )]
    traffic_stats: Option<Arc<TunTrafficStats>>,
}

/// Resolved provider content never needs to be read again during cutover.
pub(crate) struct ResolvedConfig {
    pub(crate) config: Config,
    pub(crate) resources: ResolvedResources,
}

pub(crate) struct ResolvedResources {
    provider_cache: Option<crate::resource::cache::ProviderCache>,
    recovery: Option<RecoveredRouting>,
}

#[derive(Debug)]
enum RestoredForced {
    Active(usize),
    Pending(String),
}

struct RecoveredRouting {
    rules: RuleSet,
    requirements: GeoRequirements,
    forced_groups: Vec<(usize, RestoredForced)>,
}

impl ResolvedResources {
    pub(crate) fn candidate(provider_cache: Option<crate::resource::cache::ProviderCache>) -> Self {
        Self {
            provider_cache,
            recovery: None,
        }
    }
}

/// A node-only outbound graph prepared for one built-in latency probe.
///
/// Unlike `PreparedCore`, this type never registers GeoData, compiles rules,
/// builds DNS, or starts an inbound. Each value owns independent connector and
/// security state and is dropped when its measurement item completes.
#[cfg(feature = "invoke")]
pub(crate) struct PreparedMeasurement {
    config: MeasureConfig,
    security: SecurityContext,
    endpoints: Option<PreparedProxyEndpoints>,
    limits: ResourceLimits,
}

/// Pre-resolved physical destinations used by standalone measurements.
/// A measurement has a single physical root. Other nodes use their upstream.
/// XHTTP measurements can retain a separate endpoint for the download leg.
struct PreparedProxyEndpoints {
    index: usize,
    upload: ResolvedEndpoint,
    download: Option<ResolvedEndpoint>,
}

#[cfg(feature = "invoke")]
pub(crate) struct MeasurementRuntime {
    security: SecurityContext,
    dispatcher: Arc<dyn Dispatcher>,
    proxy_graph: Arc<BuiltProxyGraph>,
    _ech_dns: Arc<RuntimeDns>,
}

#[cfg(feature = "invoke")]
impl MeasurementRuntime {
    pub(crate) fn security(&self) -> &SecurityContext {
        &self.security
    }
    #[must_use]
    pub(crate) fn dispatcher(&self) -> Arc<dyn Dispatcher> {
        self.dispatcher.clone()
    }

    pub(crate) async fn shutdown(self) {
        self._ech_dns.begin_shutdown();
        self.proxy_graph.begin_shutdown();
        self.proxy_graph.shutdown().await;
        self._ech_dns.shutdown().await;
    }
}

#[cfg(feature = "invoke")]
impl Drop for MeasurementRuntime {
    fn drop(&mut self) {
        self._ech_dns.begin_shutdown();
        self.proxy_graph.begin_shutdown();
    }
}

struct BuiltRuntimeParts {
    rules: RuleSet,
    connections: Arc<crate::connections::Registry>,
    diagnostics: Option<Arc<diagnostics::Diagnostics>>,
    dispatcher: Arc<dyn Dispatcher>,
    // Local dispatch owns its DNS reference; this copy feeds shared TUN startup.
    #[cfg_attr(
        all(feature = "cli", not(feature = "invoke"), unix, not(test)),
        allow(dead_code)
    )]
    dns: Option<Arc<RuntimeDns>>,
    geodata_updater: Option<GeoDataUpdateService>,
    proxy_groups: Arc<ProxyGroups>,
    proxy_graph: Arc<BuiltProxyGraph>,
    resources: Option<Arc<ProviderRuntime>>,
    health: Arc<health::HealthRuntime>,
    resource_targets: RouteTargetDispatchers,
    direct: Arc<dyn Dispatcher>,
}

struct BuiltProxyGraph {
    dialer: Dialer,
    resolution: ResolutionContext,
    nodes: Vec<Arc<dyn OutboundConnector>>,
    lifecycle_order: Vec<BuiltRouteTarget>,
    selections: Vec<Arc<crate::routing::GroupSelection>>,
    reject_drop: Arc<crate::outbound::RejectOutbound>,
}

enum BuiltRouteTarget {
    Proxy(Arc<dyn OutboundConnector>),
    Group(Arc<SelectUpstream>),
}

impl BuiltProxyGraph {
    #[cfg(feature = "invoke")]
    fn get(&self, index: usize) -> Option<&Arc<dyn OutboundConnector>> {
        self.nodes.get(index)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.nodes.len()
    }

    fn connectors(&self) -> &[Arc<dyn OutboundConnector>] {
        &self.nodes
    }

    fn begin_shutdown(&self) {
        self.dialer.begin_shutdown();
        self.resolution.close();
        self.reject_drop.begin_shutdown();
        for target in self.lifecycle_order.iter().rev() {
            if let BuiltRouteTarget::Proxy(connector) = target {
                connector.begin_shutdown();
            }
        }
    }

    async fn shutdown(&self) {
        self.resolution.shutdown().await;
        for target in self.lifecycle_order.iter().rev() {
            if let BuiltRouteTarget::Proxy(connector) = target {
                connector.shutdown().await;
            }
        }
        self.dialer.shutdown().await;
    }
}

impl Drop for BuiltProxyGraph {
    fn drop(&mut self) {
        self.begin_shutdown();
        self.nodes.clear();
        while let Some(target) = self.lifecycle_order.pop() {
            match target {
                BuiltRouteTarget::Proxy(connector) => drop(connector),
                BuiltRouteTarget::Group(group) => drop(group),
            }
        }
    }
}

impl PreparedCore {
    pub(crate) fn log_level(&self) -> crate::config::LogLevel {
        self.config.log_level
    }

    #[cfg(feature = "invoke")]
    pub(crate) fn mode(&self) -> crate::config::Mode {
        self.config.mode
    }

    #[cfg(feature = "invoke")]
    pub(crate) fn dns_enabled(&self) -> bool {
        self.config.dns.enable
    }

    #[cfg(feature = "invoke")]
    pub(crate) fn mixed_port(&self) -> Option<u16> {
        self.config.mixed_port
    }

    #[cfg(feature = "invoke")]
    pub(crate) fn proxy_count(&self) -> usize {
        self.config.proxies.len()
    }

    #[cfg(feature = "invoke")]
    pub(crate) fn rule_count(&self) -> usize {
        self.rules.len()
    }

    #[cfg(test)]
    async fn prepare(yaml: &[u8], limits: ResourceLimits) -> io::Result<Self> {
        let config = Config::parse_yaml(yaml)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let directory = tempfile::tempdir()?;
        let manager = GeoDataManager::open(
            &directory.path().join("geodata"),
            Duration::from_secs(24 * 60 * 60),
        )
        .map_err(io::Error::other)?;
        Self::prepare_config(config, manager, limits).await
    }

    pub(crate) fn load_security(config: &Config) -> JoinHandle<SecurityContext> {
        let trust = config.tls.clone();
        tokio::task::spawn_blocking(move || SecurityContext::load(&trust))
    }

    #[cfg(any(test, all(windows, feature = "windows-uwp")))]
    pub(crate) async fn prepare_config(
        config: Config,
        geodata_manager: Arc<GeoDataManager>,
        limits: ResourceLimits,
    ) -> io::Result<Self> {
        let security = Self::load_security(&config);
        Self::prepare_config_with_security(config, geodata_manager, limits, security).await
    }

    pub(crate) async fn prepare_config_with_security(
        config: Config,
        geodata_manager: Arc<GeoDataManager>,
        limits: ResourceLimits,
        security: JoinHandle<SecurityContext>,
    ) -> io::Result<Self> {
        let resolved = Self::resolve_config(config, &geodata_manager).await;
        match resolved {
            Ok((config, provider_cache)) => {
                Self::prepare_resolved_with_security(
                    config,
                    ResolvedResources::candidate(provider_cache),
                    geodata_manager,
                    limits,
                    security,
                )
                .await
            }
            Err(error) => {
                let _ = security.await;
                Err(error)
            }
        }
    }

    /// Resolve providers before stopping an existing session. Recovery uses
    /// the returned actual content instead of reopening mutable source files.
    pub(crate) async fn resolve_config(
        mut config: Config,
        geodata_manager: &GeoDataManager,
    ) -> io::Result<(Config, Option<crate::resource::cache::ProviderCache>)> {
        if config
            .http_policy()
            .is_some_and(|policy| !policy.is_prepared())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "HTTP resources or private context are not prepared",
            ));
        }
        let provider_cache = if let Some(template) = config.providers.clone() {
            let root = geodata_manager
                .store_dir()
                .parent()
                .ok_or_else(|| io::Error::other("dataDir is missing"))?
                .to_path_buf();
            let cache = tokio::task::spawn_blocking(move || {
                crate::resource::cache::ProviderCache::open(&root, template)
            })
            .await
            .map_err(io::Error::other)??;
            config = cache
                .template
                .materialize(&cache.contents)
                .map_err(io::Error::other)?;
            Some(cache)
        } else {
            None
        };
        Ok((config, provider_cache))
    }

    pub(crate) async fn prepare_resolved_with_security(
        mut config: Config,
        resources: ResolvedResources,
        geodata_manager: Arc<GeoDataManager>,
        limits: ResourceLimits,
        security: JoinHandle<SecurityContext>,
    ) -> io::Result<Self> {
        let routing = (|| {
            limits
                .validate()
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
            if let Some(recovery) = resources.recovery {
                let registration =
                    register_geodata(&config, &geodata_manager, recovery.requirements)?;
                return Ok((recovery.rules, registration, Some(recovery.forced_groups)));
            }
            crate::dns::hosts::materialize_lan(&mut config.dns.hosts)?;
            let (rules, registration) = prepare_routing(&mut config, &geodata_manager)?;
            Ok::<_, io::Error>((rules, registration, None))
        })();
        // Platform trust and routing are independent. Join the blocking load
        // even on a routing error so no work outlives this preparation.
        let security = security.await;
        let (rules, geodata_registration, restored_groups) = routing?;
        let security = security.map_err(io::Error::other)?;
        let traffic_stats = config
            .tun
            .enable
            .then(|| Arc::new(TunTrafficStats::default()));
        Ok(Self {
            config,
            security,
            provider_cache: std::sync::Mutex::new(resources.provider_cache),
            restored_groups,
            limits,
            #[cfg(windows)]
            tun_tcp_receive_buffer: None,
            rules,
            geodata_manager,
            geodata_registration,
            traffic_stats,
        })
    }

    /// Performs every configuration-owned validation step without resolving
    /// the proxy, opening GeoData files, or retaining a matcher.
    pub(crate) fn validate_config(mut config: Config) -> io::Result<()> {
        GeoRequirements::for_config(&config)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        RuleSet::compile_config(&mut config)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        Ok(())
    }

    #[must_use]
    pub(crate) fn has_tun(&self) -> bool {
        self.config
            .inbounds
            .iter()
            .any(|inbound| matches!(inbound, InboundConfig::Tun(_)))
    }

    #[must_use]
    // Retained for FFI, Windows CLI, and memory tests that attach TUN I/O.
    #[cfg_attr(
        all(feature = "cli", not(feature = "invoke"), unix, not(test)),
        allow(dead_code)
    )]
    pub(crate) fn traffic_stats(&self) -> Option<Arc<TunTrafficStats>> {
        self.traffic_stats.clone()
    }

    // Sniffing remains a shared TUN capability, including Windows CLI.
    #[cfg_attr(
        all(feature = "cli", not(feature = "invoke"), unix, not(test)),
        allow(dead_code)
    )]
    fn domain_sniffer_config(&self) -> Option<Arc<crate::config::SnifferConfig>> {
        (self.has_tun() && self.config.sniffer.enable)
            .then(|| Arc::new(self.config.sniffer.clone()))
    }

    #[cfg(test)]
    fn build_proxy_graph(&self, dialer: Dialer) -> io::Result<BuiltProxyGraph> {
        build_proxy_graph(
            &self.config.proxies,
            &self.config.proxy_groups,
            None,
            self.limits,
            dialer,
            ResolutionContext::runtime(self.config.ipv6),
            &self.security,
            None,
        )
    }

    fn build_dispatcher(&self, dialer: Dialer) -> io::Result<BuiltRuntimeParts> {
        let mut parts = GraphBuilder {
            security: self.security.clone(),
            connections: Arc::default(),
            config: self.config.clone(),
            limits: self.limits,
            rules: self.rules.clone(),
            geo_matcher: self.geodata_registration.matcher(),
            previous_dns: None,
            data_dir: self
                .geodata_manager
                .store_dir()
                .parent()
                .map(std::path::Path::to_path_buf),
        }
        .build(dialer.clone())?;
        if let Some(cache) = self.provider_cache.lock().unwrap().take() {
            let resources = ProviderRuntime::new(cache, self, &parts, dialer);
            parts.dispatcher = resources.clone();
            parts.resources = Some(resources);
        }
        let report = self.geodata_registration.initial_report();
        if let Some(update) = self.config.geodata_update.as_ref().filter(|_| {
            parts.resources.is_some()
                || report.geosite.required
                || report.geoip.required
                || report.asn.required
        }) {
            parts.geodata_updater = Some(GeoDataUpdateService::new(
                self.geodata_manager.clone(),
                parts.dispatcher.clone(),
                self.geodata_registration.updater_lease(),
                update.urls.clone(),
                update.geodata_mode,
                self.config.global_ua.clone(),
                self.config.etag_support,
                update.auto_update && update.interval_hours > 0,
                self.security.clone(),
            ));
        }
        Ok(parts)
    }

    async fn bind_controller(
        &self,
        traffic: Option<Arc<TunTrafficStats>>,
        proxy_groups: Arc<ProxyGroups>,
    ) -> io::Result<Option<RuntimeController>> {
        let Some(config) = &self.config.external_controller else {
            return Ok(None);
        };
        #[cfg(any(feature = "inbound-http", feature = "inbound-socks5"))]
        {
            RuntimeController::bind_at(
                config,
                traffic,
                proxy_groups,
                self.geodata_manager
                    .store_dir()
                    .parent()
                    .unwrap_or(self.geodata_manager.store_dir()),
            )
            .await
            .map(Some)
        }
        #[cfg(not(any(feature = "inbound-http", feature = "inbound-socks5")))]
        {
            let _ = (config, traffic, proxy_groups);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "external controller support is disabled at build time",
            ))
        }
    }

    /// Starts configured local proxy listeners. TUN is started separately once
    /// a platform descriptor and netstack are available.
    pub(crate) async fn start_local(self, dialer: Dialer) -> io::Result<RunningCore> {
        let dispatch = crate::logging::dispatch(self.config.log_level);
        self.start_local_inner(dialer)
            .with_subscriber(dispatch)
            .await
    }

    async fn start_local_inner(self, dialer: Dialer) -> io::Result<RunningCore> {
        let BuiltRuntimeParts {
            dispatcher,
            dns,
            geodata_updater,
            proxy_groups,
            proxy_graph,
            resources,
            ..
        } = self.build_dispatcher(dialer)?;
        let controller = self.bind_controller(None, proxy_groups).await?;
        let dns_server = self.bind_dns_server(dns.as_ref(), resources.as_ref())?;
        #[cfg(any(feature = "inbound-http", feature = "inbound-socks5"))]
        let controller = {
            let control = resources.as_ref().map(|resources| {
                resources.clone() as Arc<dyn crate::resource::control::RuntimeResources>
            });
            let connection_reset =
                ResetConnectionsHandle::new(&proxy_graph.dialer, resources.as_ref());
            let reset_fn: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
                connection_reset.reset(&[]);
            });
            controller.map(|controller| {
                let controller = controller
                    .with_resources(control)
                    .with_connection_reset(Some(reset_fn));
                #[cfg(target_os = "linux")]
                let controller = controller.with_dns_network(proxy_graph.dialer.dns_sources());
                controller
            })
        };
        RunningCore::start_components(
            &self.config.inbounds,
            dispatcher,
            dns_server,
            None,
            None,
            controller,
            geodata_updater,
            self.geodata_registration,
            proxy_graph,
            resources,
        )
        .await
    }

    fn bind_dns_server(
        &self,
        dns: Option<&Arc<RuntimeDns>>,
        resources: Option<&Arc<ProviderRuntime>>,
    ) -> io::Result<Option<crate::inbound::dns::DnsServer>> {
        let Some(address) = self
            .config
            .dns
            .enable
            .then_some(self.config.dns.listen)
            .flatten()
        else {
            return Ok(None);
        };
        let Some(dns) = dns else {
            return Ok(None);
        };
        let control = resources.map(|resources| {
            resources.clone() as Arc<dyn crate::resource::control::RuntimeResources>
        });
        Ok(Some(
            crate::inbound::dns::DnsServer::bind(address, dns.clone(), control)?
                .with_connections(self.config.connections),
        ))
    }

    #[must_use]
    pub(crate) fn tun_config(&self) -> Option<&crate::config::TunConfig> {
        self.config.tun.enable.then_some(&self.config.tun)
    }

    /// Ordinary Windows sessions own a Wintun adapter. Packaged VPN
    /// sessions supply their packet adapter explicitly through `start_tun`.
    #[cfg(all(windows, feature = "windows-wintun"))]
    pub(crate) async fn start_wintun(self, dialer: Dialer) -> io::Result<RunningCore> {
        // Creation stays in the startup future; callers must await it through
        // shutdown rather than detach native work onto a blocking task.
        let config = self.tun_config().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "TUN configuration is missing")
        })?;
        let (device, dialer) = crate::windows_network::open(
            config,
            &self.config.dns,
            self.config.ipv6,
            dialer,
            self.config.egress.interface.as_deref(),
        )?;
        self.start_tun(TunIo::from_wintun(device), dialer).await
    }

    /// Sets the WinRT Session Host's TUN receive budget without changing
    /// the shared limits used to build outbound nodes.
    #[cfg(windows)]
    #[cfg_attr(not(feature = "windows-uwp"), allow(dead_code))]
    pub(crate) fn with_tun_tcp_receive_buffer(mut self, buffer: usize) -> Self {
        self.tun_tcp_receive_buffer = Some(buffer);
        self
    }

    /// Starts the configured TUN listener and any loopback HTTP listener in the
    /// same cancellation domain.
    #[cfg(all(
        feature = "tun",
        any(
            unix,
            all(windows, any(feature = "windows-wintun", feature = "windows-uwp"))
        )
    ))]
    // Unix CLI supplies no descriptor; FFI, Windows CLI, and tests use this seam.
    #[cfg_attr(
        all(feature = "cli", not(feature = "invoke"), unix, not(test)),
        allow(dead_code)
    )]
    pub(crate) async fn start_tun(self, tun: TunIo, dialer: Dialer) -> io::Result<RunningCore> {
        let dispatch = crate::logging::dispatch(self.config.log_level);
        self.start_tun_inner(tun, dialer)
            .with_subscriber(dispatch)
            .await
    }

    #[cfg(all(feature = "tun", target_os = "linux"))]
    pub(crate) async fn start_native_tun(self, dialer: Dialer) -> io::Result<RunningCore> {
        let (tun, dialer, mut network) = crate::platform::linux_network::open(
            &self.config.tun,
            &self.config.dns,
            self.config.ipv6,
            dialer,
        )?;
        match self.start_tun(tun, dialer).await {
            Ok(mut running) => {
                running.system_network = network;
                Ok(running)
            }
            Err(error) => {
                if let Some(network) = &mut network {
                    network.restore()?;
                }
                Err(error)
            }
        }
    }

    #[cfg(all(
        feature = "tun",
        any(
            unix,
            all(windows, any(feature = "windows-wintun", feature = "windows-uwp"))
        )
    ))]
    async fn start_tun_inner(mut self, tun: TunIo, dialer: Dialer) -> io::Result<RunningCore> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let dialer = dialer.with_dns_tun_interface(tun.interface_name().ok().map(Into::into));
        self.limits.tun_max_datagram_size = usize::from(self.config.tun.mtu);
        let tun_count = self
            .config
            .inbounds
            .iter()
            .filter(|inbound| matches!(inbound, InboundConfig::Tun(_)))
            .count();
        if tun_count != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("start_tun requires exactly one TUN listener, found {tun_count}"),
            ));
        }
        if self.tun_config().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "start_tun requires an enabled TUN configuration",
            ));
        }
        #[cfg(target_os = "android")]
        let tun_uid_dialer = dialer.clone();
        let BuiltRuntimeParts {
            dispatcher,
            dns,
            geodata_updater,
            proxy_groups,
            proxy_graph,
            resources,
            ..
        } = self.build_dispatcher(dialer)?;
        let sniffer = self.domain_sniffer_config();
        let traffic_stats = self
            .traffic_stats()
            .unwrap_or_else(|| Arc::new(TunTrafficStats::default()));
        let control = resources.as_ref().map(|resources| {
            resources.clone() as Arc<dyn crate::resource::control::RuntimeResources>
        });
        let connection_reset = ResetConnectionsHandle::new(&proxy_graph.dialer, resources.as_ref());
        let reset_fn: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            connection_reset.reset(&[]);
        });
        let controller = self
            .bind_controller(Some(traffic_stats.clone()), proxy_groups)
            .await?
            .map(|controller| {
                let controller = controller
                    .with_resources(control.clone())
                    .with_connection_reset(Some(reset_fn));
                #[cfg(target_os = "linux")]
                let controller = controller.with_dns_network(proxy_graph.dialer.dns_sources());
                controller
            });
        let dns_server = self.bind_dns_server(dns.as_ref(), resources.as_ref())?;
        let tun_limits = self.limits;
        #[cfg(windows)]
        let tun_limits = ResourceLimits {
            tcp_buffer_per_direction: self
                .tun_tcp_receive_buffer
                .unwrap_or(tun_limits.tcp_buffer_per_direction),
            ..tun_limits
        };
        let tun_runtime = TunRuntime::new_with_stats(
            tun,
            tun_limits,
            self.tun_config().expect("validated TUN configuration"),
            dispatcher.clone(),
            dns,
            self.config.ipv6,
            true,
            sniffer,
            traffic_stats.clone(),
        )?
        .with_resources(control);
        #[cfg(target_os = "android")]
        let tun_runtime = tun_runtime.with_uid_filter(tun_uid_dialer);
        #[cfg(target_os = "linux")]
        let tun_runtime = tun_runtime
            .with_real_echo(
                proxy_graph.dialer.clone(),
                [
                    self.config.dns.fake_ip.range,
                    self.config.dns.fake_ip.range6,
                ]
                .map(|range| {
                    range
                        .filter(|_| self.config.dns.fake_ip.enabled)
                        .map(|range| range.cidr)
                }),
                self.config.tun.icmp_timeout,
                self.config.tun.disable_icmp_forwarding,
            )
            .await?;
        RunningCore::start_components(
            &self.config.inbounds,
            dispatcher,
            dns_server,
            Some(tun_runtime),
            Some(traffic_stats),
            controller,
            geodata_updater,
            self.geodata_registration,
            proxy_graph,
            resources,
        )
        .await
    }
}

struct GraphBuilder {
    security: SecurityContext,
    connections: Arc<crate::connections::Registry>,
    config: Config,
    limits: ResourceLimits,
    rules: RuleSet,
    geo_matcher: Arc<dyn GeoMatcher>,
    previous_dns: Option<Arc<RuntimeDns>>,
    data_dir: Option<std::path::PathBuf>,
}
impl GraphBuilder {
    fn build(&self, dialer: Dialer) -> io::Result<BuiltRuntimeParts> {
        let dialer = dialer
            .with_ipv6(self.config.ipv6)
            .with_connections(self.config.connections)
            .with_egress(&self.config.egress)
            .with_fresh_initialization();
        dialer.validate_egress()?;
        let handshake_stats = RuntimeResourceStats::new("runtime_handshake_observation");
        let diagnostics = (self.config.external_controller.is_some()
            || self
                .config
                .proxies
                .iter()
                .any(|p| p.smux.as_ref().is_some_and(|s| s.statistic)))
        .then(|| {
            Arc::new(diagnostics::Diagnostics::new(
                &self.config,
                &self.rules,
                self.connections.clone(),
            ))
        });
        let proxy_graph = self.build_proxy_graph(dialer.clone(), diagnostics.as_ref())?;
        let proxy_dispatchers = self.wrap_proxy_dispatchers(
            proxy_graph.connectors(),
            &handshake_stats,
            &proxy_graph.resolution,
            #[cfg(all(target_os = "android", feature = "inbound-http", feature = "tun"))]
            &proxy_graph.dialer,
        )?;
        let activities = proxy_dispatchers
            .iter()
            .map(|_| health::Activity::new())
            .collect::<Vec<_>>();
        let proxy_dispatchers = proxy_dispatchers
            .into_iter()
            .zip(&activities)
            .map(|(dispatcher, activity)| {
                Arc::new(health::ActiveDispatcher {
                    dispatcher,
                    activity: activity.clone(),
                }) as Arc<dyn Dispatcher>
            })
            .collect::<Vec<_>>();
        let direct_raw: Arc<dyn Dispatcher> = Arc::new(DirectOutbound::new(dialer.clone()));
        let direct = observe_handshakes_with_stats(direct_raw, handshake_stats.clone());
        let reject_drop: Arc<dyn Dispatcher> = Arc::new(
            ConnectorDispatcher::new(proxy_graph.reject_drop.clone())
                .with_resolution(proxy_graph.resolution.clone()),
        );
        let proxy_groups = ProxyGroups::with_selections_and_drop(
            &self.config.proxy_groups,
            proxy_dispatchers.clone(),
            direct.clone(),
            &proxy_graph.selections,
            reject_drop.clone(),
            crate::routing::RematchTargets::new(&self.config.proxies),
        )
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let proxy_names = self
            .config
            .proxies
            .iter()
            .map(|proxy| Arc::from(proxy.tag.as_str()))
            .collect();
        let route_targets = RouteTargetDispatchers::with_named_proxy_groups(
            proxy_dispatchers,
            proxy_names,
            &proxy_groups,
        )
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let rules = self.rules.clone();
        let redir_host_entries = if self.config.dns.enable
            && !(self.config.dns.fake_ip.enabled && self.config.dns.fake_ip.disable_mapping)
            && (self.rules.uses_domain_routing() || self.config.sniffer.enable)
        {
            self.limits.dns_redir_host_entries
        } else {
            0
        };
        let geo_matcher = self.geo_matcher.clone();
        let mut dns_config = self.config.dns.clone();
        if !dns_config.enable {
            dns_config.ipv6 = self.config.ipv6;
        }
        let dns = Some(Arc::new(
            RuntimeDns::new_routed_proxies_with_cache_limits_and_security(
                &dns_config,
                route_targets.clone(),
                direct.clone(),
                rules.clone(),
                geo_matcher.clone(),
                dns_config.cache_max_size,
                redir_host_entries,
                self.security.clone(),
            )
            .with_network_sources(
                dialer.clone(),
                crate::dns::source::SourceExclusions {
                    interface: dialer.dns_tun_interface().or_else(|| {
                        (self.config.tun.enable && !self.config.tun.device.is_empty())
                            .then(|| self.config.tun.device.as_str().into())
                    }),
                    addresses: tun_dns_excluded_addresses(&self.config),
                },
            )
            .with_mapping_from(self.previous_dns.as_deref())
            .with_fake_ip_store(if self.config.profile.store_fake_ip {
                self.data_dir.as_deref()
            } else {
                None
            })?,
        ));
        if let Some(dns) = &dns {
            dns.enable_refresh(self.previous_dns.as_deref());
            dns.network_sources().register(dns);
        }
        proxy_graph.resolution.bind_runtime(dns.as_ref())?;
        let health = health::HealthRuntime::new(
            &self.config,
            proxy_groups.clone(),
            route_targets.clone(),
            direct.clone(),
            activities,
            dns.clone(),
            self.security.clone(),
        );
        let mut router = RoutingDispatcher::new_with_ipv6(
            route_targets.clone(),
            direct.clone(),
            dns.clone(),
            self.config.ipv6,
            rules,
            geo_matcher,
        )
        .with_tun_config(&self.config.tun)
        .with_sniffer(&self.config.sniffer)
        .with_process_lookup(self.config.find_process_mode, proxy_graph.dialer.clone())
        .with_tcp_concurrent(self.config.connections.tcp_concurrent);
        router = router.with_reject_drop(reject_drop);
        if let Some(diagnostics) = &diagnostics {
            router = router.with_diagnostics(diagnostics.clone());
        }
        let router: Arc<dyn Dispatcher> = Arc::new(router);
        let session_stats = RuntimeResourceStats::new("runtime_session_observation");
        Ok(BuiltRuntimeParts {
            rules: self.rules.clone(),
            connections: self.connections.clone(),
            diagnostics,
            dispatcher: observe_sessions_with_stats(router, session_stats),
            dns,
            geodata_updater: None,
            proxy_groups,
            proxy_graph: Arc::new(proxy_graph),
            resources: None,
            health,
            resource_targets: route_targets,
            direct,
        })
    }

    fn build_proxy_graph(
        &self,
        dialer: Dialer,
        diagnostics: Option<&Arc<diagnostics::Diagnostics>>,
    ) -> io::Result<BuiltProxyGraph> {
        build_proxy_graph(
            &self.config.proxies,
            &self.config.proxy_groups,
            None,
            self.limits,
            dialer,
            ResolutionContext::runtime(self.config.ipv6),
            &self.security,
            diagnostics,
        )
    }

    fn wrap_proxy_dispatchers(
        &self,
        connectors: &[Arc<dyn OutboundConnector>],
        handshake_stats: &RuntimeResourceStats,
        resolution: &ResolutionContext,
        #[cfg(all(target_os = "android", feature = "inbound-http", feature = "tun"))]
        dialer: &Dialer,
    ) -> io::Result<Vec<Arc<dyn Dispatcher>>> {
        let mut dispatchers = Vec::with_capacity(connectors.len());
        for (proxy, connector) in self.config.proxies.iter().zip(connectors) {
            let dispatcher = ConnectorDispatcher::with_udp_capability(connector.clone(), proxy.udp)
                .with_resolution(resolution.clone());
            #[cfg(all(windows, feature = "outbound-vless"))]
            let dispatcher = dispatcher.with_windows_tun_upload_buffer(windows_tun_upload_buffer(
                proxy,
                self.limits.xhttp_upload_chunk_size,
            ));
            #[cfg(all(target_os = "android", feature = "inbound-http", feature = "tun"))]
            let dispatcher = dispatcher.with_http_network(dialer);
            dispatchers.push(observe_handshakes_with_stats(
                Arc::new(dispatcher),
                handshake_stats.clone(),
            ));
        }
        Ok(dispatchers)
    }
}

#[cfg(all(windows, feature = "outbound-vless"))]
fn windows_tun_upload_buffer(
    proxy: &crate::config::ProxyConfig,
    xhttp_limit: usize,
) -> Option<usize> {
    let ProxyProtocol::Vless(config) = &proxy.protocol else {
        return None;
    };
    let xhttp = config.xhttp()?;
    (proxy.smux.is_none()
        && proxy.dialer_proxy.is_none()
        && config.encryption == crate::config::VlessEncryption::None
        && xhttp.http_version == crate::config::XHttpVersion::Http2
        && xhttp.mode == crate::config::XHttpMode::StreamOne)
        .then_some((16 * 1024).min(xhttp_limit))
}

#[cfg(feature = "invoke")]
impl PreparedMeasurement {
    pub(crate) async fn prepare_config(
        config: MeasureConfig,
        resolver: &dyn Resolver,
        limits: ResourceLimits,
    ) -> io::Result<Self> {
        limits
            .validate()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let trust = config.tls.clone();
        let security = tokio::task::spawn_blocking(move || SecurityContext::load(&trust));
        let endpoints = prepare_measurement_endpoints(&config, resolver).await;
        let security = security.await;
        let endpoints = endpoints?;
        let security = security.map_err(io::Error::other)?;
        Ok(Self {
            config,
            security,
            endpoints,
            limits,
        })
    }

    pub(crate) fn into_runtime(self, dialer: Dialer) -> io::Result<MeasurementRuntime> {
        self.into_runtime_with_resolver(dialer, Arc::new(crate::dialer::SystemResolver))
    }

    pub(crate) fn into_runtime_with_resolver(
        self,
        dialer: Dialer,
        resolver: Arc<dyn Resolver>,
    ) -> io::Result<MeasurementRuntime> {
        let dialer = dialer.with_fresh_initialization();
        let ech_dns = Arc::new(RuntimeDns::measurement_ech(
            dialer.clone(),
            self.security.clone(),
        ));
        let resolution = ResolutionContext::measurement(resolver, true);
        resolution.bind_measurement_ech(&ech_dns)?;
        let proxy_graph = build_proxy_graph(
            &self.config.proxies,
            &[],
            self.endpoints.as_ref(),
            self.limits,
            dialer,
            resolution,
            &self.security,
            None,
        )?;
        let connector = proxy_graph
            .get(self.config.default_proxy.index())
            .cloned()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "default proxy is missing from the measurement graph",
                )
            })?;
        let dispatcher: Arc<dyn Dispatcher> = Arc::new(
            ConnectorDispatcher::new(connector).with_resolution(proxy_graph.resolution.clone()),
        );
        let handshake_stats = RuntimeResourceStats::new("measurement_handshake_observation");
        let dispatcher = observe_handshakes_with_stats(dispatcher, handshake_stats);
        let session_stats = RuntimeResourceStats::new("measurement_session_observation");
        Ok(MeasurementRuntime {
            security: self.security,
            dispatcher: observe_sessions_with_stats(dispatcher, session_stats),
            proxy_graph: Arc::new(proxy_graph),
            _ech_dns: ech_dns,
        })
    }
}

fn tun_dns_excluded_addresses(config: &Config) -> Vec<std::net::IpAddr> {
    if !config.tun.enable {
        return Vec::new();
    }
    let (ipv4, ipv4_peer) = config
        .dns
        .fake_ip
        .range
        .and_then(|range| range.tun_ipv4_pair())
        .unwrap_or((
            std::net::Ipv4Addr::new(198, 18, 0, 1),
            std::net::Ipv4Addr::new(198, 18, 0, 2),
        ));
    let mut addresses = Vec::with_capacity(2 + config.tun.network.inet6_address.len() * 2);
    addresses.push(std::net::IpAddr::V4(ipv4));
    addresses.push(std::net::IpAddr::V4(ipv4_peer));
    for address6 in &config.tun.network.inet6_address {
        let ip = address6.address;
        addresses.push(std::net::IpAddr::V6(ip));
        addresses.push(std::net::IpAddr::V6(std::net::Ipv6Addr::from(
            u128::from(ip).saturating_add(1),
        )));
    }
    addresses
}

#[allow(clippy::too_many_arguments)]
fn build_proxy_graph(
    proxies: &[ProxyConfig],
    groups: &[SelectProxyGroupConfig],
    endpoints: Option<&PreparedProxyEndpoints>,
    limits: ResourceLimits,
    dialer: Dialer,
    resolution: ResolutionContext,
    security: &SecurityContext,
    diagnostics: Option<&Arc<diagnostics::Diagnostics>>,
) -> io::Result<BuiltProxyGraph> {
    let order = proxy_graph_order(proxies, groups)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    #[cfg(any(
        feature = "outbound-http",
        feature = "outbound-socks5",
        feature = "outbound-anytls",
        feature = "outbound-vless",
        feature = "outbound-trojan",
        feature = "outbound-trusttunnel",
        feature = "outbound-vmess",
        feature = "outbound-hysteria2",
        feature = "outbound-tuic",
        feature = "shadow-tls-v3",
        feature = "outbound-shadowsocks"
    ))]
    let (_, standard_tls_count) = security_counts(proxies);
    #[cfg(any(
        feature = "outbound-http",
        feature = "outbound-socks5",
        feature = "outbound-anytls",
        feature = "outbound-vless",
        feature = "outbound-trojan",
        feature = "outbound-trusttunnel",
        feature = "outbound-vmess",
        feature = "outbound-hysteria2",
        feature = "outbound-tuic",
        feature = "shadow-tls-v3",
        feature = "outbound-shadowsocks"
    ))]
    let security_context = Some(security.clone());
    #[cfg(any(
        feature = "outbound-http",
        feature = "outbound-socks5",
        feature = "outbound-anytls",
        feature = "outbound-vless",
        feature = "outbound-trojan",
        feature = "outbound-trusttunnel",
        feature = "outbound-vmess",
        feature = "outbound-hysteria2",
        feature = "outbound-tuic",
        feature = "shadow-tls-v3",
        feature = "outbound-shadowsocks"
    ))]
    let resumption_sessions = standard_tls_resumption_sessions(standard_tls_count);

    // Declared before the temporary registries: even on partial construction
    // failure they drop first, then this guard releases the DAG in reverse
    // dependency order without recursive destruction of configuration-sized chains.
    let mut graph = BuiltProxyGraph {
        dialer: dialer.clone(),
        resolution,
        nodes: Vec::new(),
        lifecycle_order: Vec::with_capacity(order.len()),
        selections: groups
            .iter()
            .map(|group| {
                let selection = Arc::new(crate::routing::GroupSelection::new(group.initial_member));
                selection.configure_balance(group);
                selection
            })
            .collect(),
        reject_drop: Arc::new(crate::outbound::RejectOutbound::drop_connections()),
    };
    let mut nodes: Vec<Option<Arc<dyn OutboundConnector>>> = vec![None; proxies.len()];
    let mut group_nodes: Vec<Option<Arc<SelectUpstream>>> = vec![None; groups.len()];
    for target in order {
        let index = match target {
            RouteTargetId::Group(id) => {
                let config = &groups[id.index()];
                let members = config
                    .members
                    .iter()
                    .map(|member| match member.target {
                        ProxyGroupMemberTarget::Route(RouteTargetId::Proxy(id)) => {
                            SelectUpstreamMember::Proxy(
                                nodes[id.index()]
                                    .as_ref()
                                    .expect("dependency built")
                                    .clone(),
                            )
                        }
                        ProxyGroupMemberTarget::Route(RouteTargetId::Group(id)) => {
                            SelectUpstreamMember::Group(
                                group_nodes[id.index()]
                                    .as_ref()
                                    .expect("dependency built")
                                    .clone(),
                            )
                        }
                        ProxyGroupMemberTarget::Direct => SelectUpstreamMember::Direct,
                        ProxyGroupMemberTarget::Reject => SelectUpstreamMember::Reject,
                        ProxyGroupMemberTarget::RejectDrop => {
                            SelectUpstreamMember::Proxy(graph.reject_drop.clone())
                        }
                        ProxyGroupMemberTarget::Control(_) => SelectUpstreamMember::Control,
                    })
                    .collect();
                let group = Arc::new(
                    SelectUpstream::new(graph.selections[id.index()].clone(), members)
                        .with_udp_disabled(config.disable_udp),
                );
                group_nodes[id.index()] = Some(group.clone());
                graph.lifecycle_order.push(BuiltRouteTarget::Group(group));
                continue;
            }
            RouteTargetId::Proxy(id) => id.index(),
        };
        let proxy = &proxies[index];
        let node_dialer = dialer
            .clone()
            .with_ip_version(proxy.ip_version)
            .with_tfo(proxy.tfo)
            .with_mptcp(proxy.mptcp)
            .with_egress(&proxy.egress);
        node_dialer.validate_egress()?;
        let connector: Arc<dyn OutboundConnector> = match &proxy.protocol {
            ProxyProtocol::Direct => {
                Arc::new(crate::outbound::NamedDirectOutbound::new(node_dialer))
            }
            ProxyProtocol::Dns => Arc::new(crate::outbound::DnsOutbound::default()),
            ProxyProtocol::Reject => Arc::new(crate::outbound::RejectOutbound::default()),
            ProxyProtocol::Rematch(_) => Arc::new(crate::outbound::RuleControlConnector),
            _ => {
                let (address, port) = proxy
                    .server_endpoint()
                    .expect("remote protocol has an endpoint");
                let physical = endpoints.filter(|pair| pair.index == index);
                let upstream = build_upstream_path(
                    crate::outbound::server_destination(address, port)?,
                    proxy.dialer_proxy,
                    physical.map(|pair| pair.upload.clone()),
                    &nodes,
                    &group_nodes,
                    &node_dialer,
                )?;
                match &proxy.protocol {
                    ProxyProtocol::Direct
                    | ProxyProtocol::Dns
                    | ProxyProtocol::Reject
                    | ProxyProtocol::Rematch(_) => {
                        unreachable!("functional route was constructed without a server endpoint")
                    }
                    ProxyProtocol::Masque(config) => {
                        #[cfg(feature = "outbound-masque")]
                        {
                            Arc::new(
                                crate::outbound::masque::MasqueOutbound::with_shared_security(
                                    config, upstream, security,
                                )?,
                            )
                        }
                        #[cfg(not(feature = "outbound-masque"))]
                        {
                            let _ = (config, upstream);
                            return Err(io::Error::new(
                                io::ErrorKind::Unsupported,
                                "MASQUE outbound support is disabled at build time",
                            ));
                        }
                    }
                    ProxyProtocol::WireGuard(config) => {
                        #[cfg(feature = "outbound-wireguard")]
                        {
                            Arc::new(
                        crate::outbound::wireguard::WireGuardOutbound::with_shared_security(
                            config, upstream, security,
                        )?,
                    )
                        }
                        #[cfg(not(feature = "outbound-wireguard"))]
                        {
                            let _ = (config, upstream);
                            return Err(io::Error::new(
                                io::ErrorKind::Unsupported,
                                "WireGuard support is disabled",
                            ));
                        }
                    }
                    ProxyProtocol::Http(config) => {
                        #[cfg(feature = "outbound-http")]
                        {
                            Arc::new(crate::outbound::http::HttpOutbound::with_shared_security(
                                config,
                                upstream,
                                security_context.as_ref().expect("HTTP security context"),
                                resumption_sessions,
                                limits.tls_buffer_limit,
                            )?)
                        }
                        #[cfg(not(feature = "outbound-http"))]
                        {
                            let _ = (config, upstream);
                            return Err(io::Error::new(
                                io::ErrorKind::Unsupported,
                                "HTTP outbound support is disabled",
                            ));
                        }
                    }
                    ProxyProtocol::TrustTunnel(config) => {
                        #[cfg(feature = "outbound-trusttunnel")]
                        {
                            Arc::new(TrustTunnelOutbound::with_shared_security(
                                config,
                                upstream,
                                security_context
                                    .as_ref()
                                    .expect("TrustTunnel security context"),
                                resumption_sessions,
                                limits.tls_buffer_limit,
                            )?)
                        }
                        #[cfg(not(feature = "outbound-trusttunnel"))]
                        {
                            let _ = (config, upstream);
                            return Err(io::Error::new(
                                io::ErrorKind::Unsupported,
                                "TrustTunnel outbound support is disabled at build time",
                            ));
                        }
                    }
                    ProxyProtocol::Mieru(config) => {
                        #[cfg(feature = "outbound-mieru")]
                        {
                            Arc::new(crate::outbound::mieru::MieruOutbound::new(
                                config,
                                upstream,
                                limits.tcp_buffer_per_direction,
                            )?)
                        }
                        #[cfg(not(feature = "outbound-mieru"))]
                        {
                            let _ = (config, upstream);
                            return Err(io::Error::new(
                                io::ErrorKind::Unsupported,
                                "Mieru outbound support is disabled at build time",
                            ));
                        }
                    }
                    ProxyProtocol::Tuic(config) => {
                        #[cfg(feature = "outbound-tuic")]
                        {
                            Arc::new(crate::outbound::tuic::TuicOutbound::with_shared_security(
                                config,
                                upstream,
                                security_context.as_ref().expect("TLS context"),
                                limits.tls_buffer_limit,
                            )?)
                        }
                        #[cfg(not(feature = "outbound-tuic"))]
                        {
                            let _ = config;
                            return Err(io::Error::new(
                                io::ErrorKind::Unsupported,
                                "TUIC support is disabled in this build",
                            ));
                        }
                    }
                    ProxyProtocol::Hysteria2(config) => {
                        #[cfg(feature = "outbound-hysteria2")]
                        {
                            Arc::new(
                        crate::outbound::hysteria2::Hysteria2Outbound::with_shared_security(
                            config,
                            upstream,
                            security_context.as_ref().expect("TLS context"),
                            resumption_sessions,
                            limits.tls_buffer_limit,
                        )?,
                    )
                        }
                        #[cfg(not(feature = "outbound-hysteria2"))]
                        {
                            let _ = config;
                            return Err(io::Error::new(
                                io::ErrorKind::Unsupported,
                                "Hysteria2 support is disabled in this build",
                            ));
                        }
                    }
                    ProxyProtocol::Vmess(config) => {
                        #[cfg(feature = "outbound-vmess")]
                        {
                            Arc::new(crate::outbound::vmess::VmessOutbound::with_shared_security(
                                config,
                                upstream,
                                security_context.as_ref().expect("VMess security context"),
                                resumption_sessions,
                                limits.tls_buffer_limit,
                            )?)
                        }
                        #[cfg(not(feature = "outbound-vmess"))]
                        {
                            let _ = (config, upstream);
                            return Err(io::Error::new(
                                io::ErrorKind::Unsupported,
                                "VMess outbound support is disabled at build time",
                            ));
                        }
                    }
                    ProxyProtocol::Trojan(config) => {
                        #[cfg(feature = "outbound-trojan")]
                        {
                            Arc::new(TrojanOutbound::with_shared_security(
                                config,
                                upstream,
                                security_context
                                    .as_ref()
                                    .expect("Trojan graph has security material"),
                                resumption_sessions,
                                limits.tls_buffer_limit,
                            )?)
                        }
                        #[cfg(not(feature = "outbound-trojan"))]
                        {
                            let _ = (config, upstream);
                            return Err(io::Error::new(
                                io::ErrorKind::Unsupported,
                                "Trojan outbound support is disabled at build time",
                            ));
                        }
                    }
                    ProxyProtocol::Shadowsocks(config) => {
                        #[cfg(feature = "outbound-shadowsocks")]
                        {
                            Arc::new(ShadowsocksOutbound::with_security(
                                config,
                                upstream,
                                security_context.as_ref(),
                                resumption_sessions,
                                limits.tls_buffer_limit,
                            )?)
                        }
                        #[cfg(not(feature = "outbound-shadowsocks"))]
                        {
                            let _ = (config, upstream);
                            return Err(io::Error::new(
                                io::ErrorKind::Unsupported,
                                "Shadowsocks outbound support is disabled at build time",
                            ));
                        }
                    }
                    ProxyProtocol::Vless(config) => {
                        #[cfg(feature = "outbound-vless")]
                        {
                            let download_upstream = config
                                .download()
                                .map(|download| {
                                    build_upstream_path(
                                        crate::outbound::server_destination(
                                            &download.address,
                                            download.port,
                                        )?,
                                        proxy.dialer_proxy,
                                        physical.and_then(|pair| pair.download.clone()),
                                        &nodes,
                                        &group_nodes,
                                        &node_dialer,
                                    )
                                })
                                .transpose()?;
                            let mut outbound = VlessOutbound::new_with_shared_security(
                                config,
                                upstream,
                                download_upstream,
                                security_context
                                    .as_ref()
                                    .expect("VLESS graph has shared security material"),
                                resumption_sessions,
                                VlessResourceLimits::new(
                                    limits.tls_buffer_limit,
                                    limits.xhttp_send_buffer_size,
                                    limits.xhttp_upload_chunk_size,
                                ),
                            )?;
                            outbound.configure_shared_xhttp_transport(proxy.smux.as_ref());
                            Arc::new(outbound)
                        }
                        #[cfg(not(feature = "outbound-vless"))]
                        {
                            let _ = (config, upstream);
                            return Err(io::Error::new(
                                io::ErrorKind::Unsupported,
                                "VLESS outbound support is disabled at build time",
                            ));
                        }
                    }
                    ProxyProtocol::Socks5(config) => {
                        #[cfg(feature = "outbound-socks5")]
                        {
                            Arc::new(Socks5Outbound::with_shared_security(
                                config,
                                upstream,
                                security_context.as_ref(),
                                resumption_sessions,
                                limits.tls_buffer_limit,
                            )?)
                        }
                        #[cfg(not(feature = "outbound-socks5"))]
                        {
                            let _ = (config, upstream);
                            return Err(io::Error::new(
                                io::ErrorKind::Unsupported,
                                "SOCKS5 outbound support is disabled at build time",
                            ));
                        }
                    }
                    ProxyProtocol::AnyTls(config) => {
                        #[cfg(feature = "outbound-anytls")]
                        {
                            let tls = SecurityClient::from_security_with_context(
                                &config.security,
                                security_context
                                    .as_ref()
                                    .expect("AnyTLS graph has shared security material"),
                                resumption_sessions,
                                limits.tls_buffer_limit,
                            )?;
                            Arc::new(AnyTlsOutbound::with_session_options(
                                server_destination(&config.address, config.port)?,
                                upstream,
                                &config.password,
                                Arc::new(tls),
                                limits.tcp_buffer_per_direction,
                                config.session.clone(),
                            )?)
                        }
                        #[cfg(not(feature = "outbound-anytls"))]
                        {
                            let _ = (config, upstream);
                            return Err(io::Error::new(
                                io::ErrorKind::Unsupported,
                                "AnyTLS outbound support is disabled at build time",
                            ));
                        }
                    }
                }
            }
        };

        #[cfg(feature = "sing-mux")]
        let connector: Arc<dyn OutboundConnector> = if let Some(options) = &proxy.smux {
            let mut mux = crate::outbound::SingMuxConnector::new(connector, options.clone());
            #[cfg(all(windows, feature = "outbound-vless"))]
            {
                mux = mux.with_winrt_h2mux_tuning(proxy.permits_winrt_h2mux_tuning());
            }
            #[cfg(target_os = "linux")]
            {
                mux = mux.with_physical_tcp_control(proxy);
            }
            if options.statistic
                && let Some(diagnostics) = diagnostics
            {
                mux = mux.with_tracking(diagnostics, &proxy.tag);
            }
            Arc::new(mux)
        } else {
            connector
        };
        let connector: Arc<dyn OutboundConnector> = Arc::new(crate::outbound::IpVersionConnector {
            inner: connector,
            version: proxy.ip_version,
        });
        graph
            .lifecycle_order
            .push(BuiltRouteTarget::Proxy(connector.clone()));
        nodes[index] = Some(connector);
    }
    graph.nodes = nodes
        .into_iter()
        .map(|node| node.expect("every validated proxy graph node was built"))
        .collect();
    Ok(graph)
}

fn build_upstream_path(
    server: crate::session::Destination,
    parent: Option<RouteTargetId>,
    endpoint: Option<ResolvedEndpoint>,
    nodes: &[Option<Arc<dyn OutboundConnector>>],
    groups: &[Option<Arc<SelectUpstream>>],
    dialer: &Dialer,
) -> io::Result<UpstreamPath> {
    match parent {
        Some(RouteTargetId::Proxy(id)) => Ok(UpstreamPath::proxy(
            nodes[id.index()]
                .as_ref()
                .expect("dependency built")
                .clone(),
        )),
        Some(RouteTargetId::Group(id)) => Ok(UpstreamPath::Group {
            server,
            group: groups[id.index()]
                .as_ref()
                .expect("dependency built")
                .clone(),
            endpoint,
            dialer: dialer.clone(),
        }),
        None => {
            #[cfg(all(target_os = "android", feature = "inbound-http", feature = "tun"))]
            let dialer = match (&server, endpoint.as_ref().map(|e| e.addresses.as_slice())) {
                (crate::session::Destination::Ip(peer), _) => {
                    dialer.with_bound_proxy_sockets(*peer)
                }
                (_, Some([peer])) => dialer.with_bound_proxy_sockets(*peer),
                _ => dialer.clone(),
            };
            Ok(match endpoint {
                Some(endpoint) => UpstreamPath::direct(endpoint, dialer.clone()),
                None => UpstreamPath::LazyDirect {
                    dialer: dialer.clone(),
                },
            })
        }
    }
}

#[cfg(feature = "invoke")]
async fn prepare_measurement_endpoints(
    config: &MeasureConfig,
    resolver: &dyn Resolver,
) -> io::Result<Option<PreparedProxyEndpoints>> {
    // MeasureConfig validates a single chain. Resolve only its physical node,
    // leaving any logical child address to its upstream.
    let Some((index, proxy)) = config
        .proxies
        .iter()
        .enumerate()
        .find(|(_, p)| p.dialer_proxy.is_none())
    else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "missing physical proxy",
        ));
    };
    let Some((upload_address, upload_port)) = proxy.server_endpoint() else {
        return Ok(None);
    };
    let download = match &proxy.protocol {
        ProxyProtocol::Vless(config) => config.download(),
        _ => None,
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        let (upload, download) = match download {
            Some(download)
                if download.address != upload_address || download.port != upload_port =>
            {
                let (upload, download) = tokio::join!(
                    resolver.resolve(upload_address, upload_port),
                    resolver.resolve(&download.address, download.port),
                );
                (upload?, Some(download?))
            }
            Some(_) => {
                let upload = resolver.resolve(upload_address, upload_port).await?;
                (upload.clone(), Some(upload))
            }
            None => (resolver.resolve(upload_address, upload_port).await?, None),
        };
        Ok(Some(PreparedProxyEndpoints {
            index,
            upload,
            download,
        }))
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "bootstrap DNS timed out"))?
}

#[cfg(any(
    feature = "outbound-http",
    feature = "outbound-socks5",
    feature = "outbound-anytls",
    feature = "outbound-vless",
    feature = "outbound-trojan",
    feature = "outbound-trusttunnel",
    feature = "outbound-vmess",
    feature = "outbound-hysteria2",
    feature = "outbound-tuic",
    feature = "shadow-tls-v3",
    feature = "outbound-shadowsocks"
))]
fn security_counts(proxies: &[ProxyConfig]) -> (usize, usize) {
    proxies.iter().fold(
        (0, 0),
        |(client_count, standard_count), proxy| match &proxy.protocol {
            ProxyProtocol::Vless(config) => {
                let download = config.download();
                (
                    client_count + 1 + usize::from(download.is_some()),
                    standard_count
                        + usize::from(matches!(
                            &config.security,
                            crate::config::SecurityConfig::Tls(_)
                        ))
                        + download.map_or(0, |download| {
                            usize::from(matches!(
                                &download.security,
                                crate::config::SecurityConfig::Tls(_)
                            ))
                        }),
                )
            }
            ProxyProtocol::AnyTls(config) => (
                client_count + 1,
                standard_count
                    + usize::from(matches!(
                        config.security,
                        crate::config::SecurityConfig::Tls(_)
                    )),
            ),
            ProxyProtocol::Trojan(config) => (
                client_count + 1,
                standard_count
                    + usize::from(matches!(
                        config.security,
                        crate::config::SecurityConfig::Tls(_)
                    )),
            ),
            ProxyProtocol::TrustTunnel(_) | ProxyProtocol::Hysteria2(_) => {
                (client_count + 1, standard_count + 1)
            }
            ProxyProtocol::Vmess(config) => (
                client_count + 1,
                standard_count
                    + usize::from(matches!(
                        config.security,
                        crate::config::SecurityConfig::Tls(_)
                    )),
            ),
            ProxyProtocol::Shadowsocks(config) => (
                client_count + usize::from(config.plugin.is_some()),
                standard_count
                    + config
                        .plugin
                        .as_ref()
                        .map_or(0, crate::config::ShadowsocksPlugin::tls_sessions),
            ),
            ProxyProtocol::Http(config) => (
                client_count + 1,
                standard_count + usize::from(config.tls.is_some()),
            ),
            ProxyProtocol::Socks5(config) => (
                client_count + usize::from(config.tls.is_some()),
                standard_count + usize::from(config.tls.is_some()),
            ),
            ProxyProtocol::Tuic(_) | ProxyProtocol::Masque(_) => (client_count + 1, standard_count),
            ProxyProtocol::Direct
            | ProxyProtocol::Dns
            | ProxyProtocol::Reject
            | ProxyProtocol::Rematch(_)
            | ProxyProtocol::WireGuard(_)
            | ProxyProtocol::Mieru(_) => (client_count, standard_count),
        },
    )
}

#[cfg(any(
    feature = "outbound-http",
    feature = "outbound-socks5",
    feature = "outbound-anytls",
    feature = "outbound-vless",
    feature = "outbound-trojan",
    feature = "outbound-trusttunnel",
    feature = "outbound-vmess",
    feature = "outbound-hysteria2",
    feature = "outbound-tuic",
    feature = "shadow-tls-v3",
    feature = "outbound-shadowsocks"
))]
fn standard_tls_resumption_sessions(standard_tls_count: usize) -> usize {
    if standard_tls_count == 0 || standard_tls_count > TLS_RESUMPTION_SESSION_BUDGET {
        0
    } else {
        TLS_RESUMPTION_SESSION_BUDGET / standard_tls_count
    }
}

fn register_geodata(
    config: &Config,
    geodata_manager: &Arc<GeoDataManager>,
    requirements: GeoRequirements,
) -> io::Result<GeoDataRegistration> {
    geodata_manager
        .register_with_interval(
            requirements,
            Duration::from_secs(
                config
                    .geodata_update
                    .as_ref()
                    .map_or(crate::config::GEO_UPDATE_INTERVAL_HOURS, |update| {
                        update.interval_hours
                    })
                    * 3600,
            ),
        )
        .map_err(io::Error::other)
}

fn prepare_routing(
    config: &mut Config,
    geodata_manager: &Arc<GeoDataManager>,
) -> io::Result<(RuleSet, GeoDataRegistration)> {
    let requirements = GeoRequirements::for_config(config)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    let geodata_registration = register_geodata(config, geodata_manager, requirements)?;
    // GeoData must inspect the normalized rule specifications first. Once that
    // borrowing load is complete, move the rules directly into the compiled
    // set so PreparedCore does not retain a second owned rule graph.
    let rules = RuleSet::compile_config(config)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    Ok((rules, geodata_registration))
}

pub(crate) struct RunningCore {
    #[cfg(all(feature = "tun", target_os = "linux"))]
    system_network: Option<crate::platform::linux_network::NetworkLease>,
    cancellation: CancellationToken,
    tasks: Vec<JoinHandle<io::Result<()>>>,
    traffic_stats: Option<Arc<TunTrafficStats>>,
    controller_http: Option<SocketAddr>,
    #[cfg(test)]
    dns_listen_addr: Option<SocketAddr>,
    proxy_graph: Arc<BuiltProxyGraph>,
    resources: Option<Arc<ProviderRuntime>>,
    _geodata_registration: GeoDataRegistration,
}

impl std::fmt::Debug for RunningCore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RunningCore")
            .field("task_count", &self.tasks.len())
            .field("has_traffic_stats", &self.traffic_stats.is_some())
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub(crate) struct ResetConnectionsHandle {
    reset: Option<Arc<crate::egress::ConnectionReset>>,
    egress: Option<Arc<crate::egress::EgressManager>>,
    connections: Option<Arc<crate::connections::Registry>>,
}

impl ResetConnectionsHandle {
    fn new(dialer: &crate::dialer::Dialer, resources: Option<&Arc<ProviderRuntime>>) -> Self {
        use crate::resource::control::RuntimeResources;
        #[cfg(any(
            feature = "invoke",
            all(
                feature = "tun",
                any(target_os = "linux", target_vendor = "apple", windows, test)
            )
        ))]
        let reset = dialer.connection_reset().cloned();
        #[cfg(not(any(
            feature = "invoke",
            all(
                feature = "tun",
                any(target_os = "linux", target_vendor = "apple", windows, test)
            )
        )))]
        let reset = None;
        Self {
            reset,
            egress: dialer.egress_manager_arc(),
            connections: resources.map(|resources| resources.connections()),
        }
    }

    pub(crate) fn reset(&self, keep_local_addrs: &[std::net::IpAddr]) {
        if let Some(reset) = &self.reset {
            reset.reset(keep_local_addrs);
        }
        if let Some(egress) = &self.egress {
            egress.reset_active(keep_local_addrs);
        }
        if keep_local_addrs.is_empty()
            && let Some(connections) = &self.connections
        {
            connections.reset_outbound();
        }
    }
}

impl RunningCore {
    #[cfg(feature = "invoke")]
    pub(crate) fn reset_connections_handle(&self) -> ResetConnectionsHandle {
        ResetConnectionsHandle::new(&self.proxy_graph.dialer, self.resources.as_ref())
    }

    pub(crate) fn config_apply_handle(
        &self,
    ) -> Option<crate::resource::config_apply::ConfigApplyHandle> {
        self.resources
            .as_ref()
            .map(|resources| resources.config_apply_handle())
    }

    #[must_use]
    pub(crate) fn controller_http_addr(&self) -> Option<SocketAddr> {
        self.controller_http
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn dns_listen_addr(&self) -> Option<SocketAddr> {
        self.dns_listen_addr
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn proxy_graph_dns_for_test(&self) -> Option<Arc<RuntimeDns>> {
        self.proxy_graph.resolution.runtime_dns()
    }

    // Runtime construction keeps ownership transfers explicit; grouping these
    // independent components into another one-use container would only hide
    // the shutdown responsibilities enforced below.
    #[allow(clippy::too_many_arguments)]
    async fn start_components(
        inbounds: &[InboundConfig],
        dispatcher: Arc<dyn Dispatcher>,
        dns_server: Option<crate::inbound::dns::DnsServer>,
        tun_runtime: Option<TunRuntime>,
        traffic_stats: Option<Arc<TunTrafficStats>>,
        controller: Option<RuntimeController>,
        geodata_updater: Option<GeoDataUpdateService>,
        geodata_registration: GeoDataRegistration,
        proxy_graph: Arc<BuiltProxyGraph>,
        resources: Option<Arc<ProviderRuntime>>,
    ) -> io::Result<Self> {
        let cancellation = CancellationToken::new();
        let mut tasks = Vec::with_capacity(
            inbounds.len()
                + usize::from(dns_server.is_some())
                + usize::from(tun_runtime.is_some())
                + usize::from(controller.is_some())
                + usize::from(geodata_updater.is_some()),
        );
        #[cfg(not(all(feature = "inbound-http", feature = "inbound-socks5")))]
        let _ = &dispatcher;

        // Bind every listener before spawning anything. All acquired sockets,
        // the already-bound Controller and the untouched graph roll back by RAII.
        #[cfg(all(feature = "inbound-http", feature = "inbound-socks5"))]
        let mut mixed_servers = Vec::new();

        for inbound in inbounds {
            match inbound {
                InboundConfig::Mixed(config) => {
                    #[cfg(not(all(feature = "inbound-http", feature = "inbound-socks5")))]
                    {
                        let _ = config;
                        return Err(io::Error::new(
                            io::ErrorKind::Unsupported,
                            "mixed listener requires HTTP and SOCKS5 support at build time",
                        ));
                    }
                    #[cfg(all(feature = "inbound-http", feature = "inbound-socks5"))]
                    mixed_servers.push(
                        MixedServer::bind(config.clone(), dispatcher.clone())?
                            .with_connections(proxy_graph.dialer.connections()),
                    );
                }
                InboundConfig::Tun(_) => {
                    if tun_runtime.is_none() {
                        cancellation.cancel();
                        abort_and_join(&mut tasks).await;
                        return Err(io::Error::new(
                            io::ErrorKind::Unsupported,
                            "TUN listener requires start_tun with a platform descriptor",
                        ));
                    }
                }
            }
        }

        #[cfg(all(feature = "inbound-http", feature = "inbound-socks5"))]
        for server in mixed_servers {
            let child = cancellation.clone();
            tasks.push(crate::resources::observation::spawn(server.serve(child)));
        }

        #[cfg(test)]
        let dns_listen_addr = dns_server
            .as_ref()
            .map(crate::inbound::dns::DnsServer::local_addr);
        if let Some(dns_server) = dns_server {
            let child = cancellation.clone();
            tasks.push(crate::resources::observation::spawn(
                dns_server.serve(child),
            ));
        }

        #[cfg(all(
            feature = "tun",
            any(
                unix,
                all(windows, any(feature = "windows-wintun", feature = "windows-uwp"))
            )
        ))]
        if let Some(tun_runtime) = tun_runtime {
            let child = cancellation.clone();
            tasks.push(crate::resources::observation::spawn(tun_runtime.run(child)));
        }

        #[cfg(any(feature = "inbound-http", feature = "inbound-socks5"))]
        let controller_http = controller
            .as_ref()
            .and_then(|controller| controller.http_local_addr().ok().flatten());
        #[cfg(not(any(feature = "inbound-http", feature = "inbound-socks5")))]
        let controller_http = None;

        #[cfg(any(feature = "inbound-http", feature = "inbound-socks5"))]
        if let Some(controller) = controller {
            let child = cancellation.clone();
            tasks.push(crate::resources::observation::spawn(
                controller.serve(child),
            ));
        }

        #[cfg(not(any(feature = "inbound-http", feature = "inbound-socks5")))]
        debug_assert!(controller.is_none());

        if let Some(geodata_updater) = geodata_updater {
            let child = cancellation.clone();
            tasks.push(crate::resources::observation::spawn(geodata_updater.run(
                child,
                resources.as_ref().map(|runtime| runtime.geo_demand()),
            )));
        }

        if let Some(resources) = &resources {
            tasks.push(crate::resources::observation::spawn(
                resources.clone().run(cancellation.clone()),
            ));
        }
        Ok(Self {
            #[cfg(all(feature = "tun", target_os = "linux"))]
            system_network: None,
            resources,
            cancellation,
            tasks,
            traffic_stats,
            controller_http,
            #[cfg(test)]
            dns_listen_addr,
            proxy_graph,
            _geodata_registration: geodata_registration,
        })
    }

    pub(crate) async fn stop(self) -> io::Result<()> {
        self.run_until_shutdown(std::future::ready(Ok(()))).await
    }

    /// Runs until the host requests shutdown or any long-lived component
    /// exits. A component that ends before shutdown is always treated as a
    /// core failure, even when it returned `Ok(())`.
    pub(crate) async fn run_until_shutdown<F>(mut self, shutdown: F) -> io::Result<()>
    where
        F: Future<Output = io::Result<()>>,
    {
        tokio::pin!(shutdown);
        let (completed, shutdown_error) = tokio::select! {
            biased;
            result = &mut shutdown => (None, result.err()),
            completed = wait_first_task(&mut self.tasks), if !self.tasks.is_empty() => (completed, None),
        };
        // Keep weakly bound DNS alive through listener teardown and its driver
        // join barrier. Resource generations retain their own resolver owners.
        let dns = self.proxy_graph.resolution.runtime_dns();
        self.proxy_graph.begin_shutdown();
        if let Some(resources) = &self.resources {
            resources.begin_shutdown();
        }
        let result = stop_components(
            &self.cancellation,
            &mut self.tasks,
            shutdown_error.or_else(|| completed.map(component_completion_error)),
        )
        .await;
        self.proxy_graph.shutdown().await;
        if let Some(resources) = &self.resources {
            resources.shutdown().await;
        }
        if let Some(dns) = dns {
            dns.shutdown().await;
        }
        #[cfg(all(feature = "tun", target_os = "linux"))]
        let result = if let Some(mut network) = self.system_network.take() {
            result.and(network.restore())
        } else {
            result
        };
        result
    }
}

async fn stop_components(
    cancellation: &CancellationToken,
    tasks: &mut Vec<JoinHandle<io::Result<()>>>,
    mut first_error: Option<io::Error>,
) -> io::Result<()> {
    cancellation.cancel();
    for task in tasks.drain(..) {
        match task.await {
            Ok(Ok(())) => {}
            Ok(Err(error)) if first_error.is_none() => first_error = Some(error),
            Err(error) if first_error.is_none() => first_error = Some(io::Error::other(error)),
            _ => {}
        }
    }
    first_error.map_or(Ok(()), Err)
}

async fn wait_first_task(
    tasks: &mut Vec<JoinHandle<io::Result<()>>>,
) -> Option<Result<io::Result<()>, tokio::task::JoinError>> {
    if tasks.is_empty() {
        return None;
    }
    let (result, index, remaining) = select_all(tasks.iter_mut()).await;
    drop(remaining);
    drop(tasks.swap_remove(index));
    Some(result)
}

fn component_completion_error(result: Result<io::Result<()>, tokio::task::JoinError>) -> io::Error {
    match result {
        Ok(Ok(())) => io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "Vole runtime component stopped unexpectedly",
        ),
        Ok(Err(error)) => error,
        Err(error) => io::Error::other(error),
    }
}

impl Drop for RunningCore {
    fn drop(&mut self) {
        self.proxy_graph.begin_shutdown();
        if let Some(resources) = &self.resources {
            resources.begin_shutdown();
        }
        self.cancellation.cancel();
        for task in &self.tasks {
            task.abort();
        }
    }
}

async fn abort_and_join(tasks: &mut Vec<JoinHandle<io::Result<()>>>) {
    for task in tasks.iter() {
        task.abort();
    }
    for task in tasks.drain(..) {
        let _ = task.await;
    }
}

#[cfg(test)]
mod shutdown_tests {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    use tokio::sync::oneshot;

    use super::*;

    #[tokio::test]
    async fn stopping_waits_for_component_cleanup() {
        let cancellation = CancellationToken::new();
        let child = cancellation.clone();
        let released = Arc::new(AtomicBool::new(false));
        let observed = released.clone();
        let (cancelled, cancelled_rx) = oneshot::channel();
        let (finish, finish_rx) = oneshot::channel();
        let component = tokio::spawn(async move {
            child.cancelled().await;
            cancelled.send(()).unwrap();
            finish_rx.await.unwrap();
            released.store(true, Ordering::SeqCst);
            Ok(())
        });
        let barrier = tokio::spawn(async move {
            let mut tasks = vec![component];
            stop_components(&cancellation, &mut tasks, None)
                .await
                .unwrap();
            assert!(tasks.is_empty());
        });

        cancelled_rx.await.unwrap();
        assert!(!barrier.is_finished());
        assert!(!observed.load(Ordering::SeqCst));
        finish.send(()).unwrap();
        barrier.await.unwrap();
        assert!(observed.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn unexpected_component_exit_joins_siblings_before_reporting_failure() {
        let cancellation = CancellationToken::new();
        let child = cancellation.clone();
        let (started, started_rx) = oneshot::channel();
        let (cancelled, cancelled_rx) = oneshot::channel();
        let (finish, finish_rx) = oneshot::channel();
        let sibling = tokio::spawn(async move {
            started.send(()).unwrap();
            child.cancelled().await;
            cancelled.send(()).unwrap();
            finish_rx.await.unwrap();
            Err(io::Error::other("sibling cleanup failed"))
        });
        started_rx.await.unwrap();
        let completed = tokio::spawn(async { Ok(()) });
        let barrier = tokio::spawn(async move {
            let mut tasks = vec![completed, sibling];
            let failure = component_completion_error(wait_first_task(&mut tasks).await.unwrap());
            assert_eq!(failure.kind(), io::ErrorKind::UnexpectedEof);
            let result = stop_components(&cancellation, &mut tasks, Some(failure)).await;
            assert!(tasks.is_empty());
            result
        });

        cancelled_rx.await.unwrap();
        assert!(!barrier.is_finished());
        finish.send(()).unwrap();
        assert_eq!(
            barrier.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
}

#[cfg(test)]
#[path = "runtime_tests.rs"]
mod tests;
