use std::{io, net::SocketAddr, sync::Arc, time::Duration};

#[cfg(any(feature = "invoke", test))]
mod configs;
mod cors;
mod dns;
mod rules;
mod tls;
mod transport;
#[cfg(target_os = "linux")]
mod unix;
mod websocket;
use transport::{ControllerIo, H1Io};

#[cfg(test)]
#[path = "controller/tests_secure.rs"]
mod secure_tests;

use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::{io::AsyncReadExt, net::TcpListener, task::JoinSet, time::timeout};
use tokio_util::sync::CancellationToken;

#[cfg(test)]
use tokio::{io::AsyncWriteExt, net::TcpStream};

use crate::{
    config::{ExternalControllerConfig, validate_route_target_name},
    dns::source::{DnsNetworkUpdate, MAX_METADATA_BYTES, NetworkSources},
    inbound::listen::AcceptRetry,
    routing::{ProxyGroupError, ProxyGroupState, ProxyGroups},
    traffic::TunTrafficStats,
};

const CONTROLLER_HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const CONTROLLER_BODY_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONTROLLER_CONNECTIONS: usize = 8;
const MAX_CONTROLLER_BODY_BYTES: usize = 1024;
const DEFAULT_LOGS_LIMIT: usize = 256;
const MAX_LOGS_JSON_BYTES: usize = 256 * 1024;

#[derive(Clone)]
struct RequestContext {
    secret: Option<Arc<str>>,
    dns_network: Option<Arc<NetworkSources>>,
    traffic: Option<Arc<TunTrafficStats>>,
    proxy_groups: Arc<ProxyGroups>,
    resources: Option<Arc<dyn crate::resource::control::RuntimeResources>>,
    connection_reset: Option<Arc<dyn Fn() + Send + Sync>>,
    cors: Arc<cors::Policy>,
    requests: tokio_util::task::TaskTracker,
    subscriptions: Arc<tokio::sync::Semaphore>,
    logs: Option<Arc<crate::logging::RuntimeLog>>,
}

#[cfg(any(target_os = "linux", test))]
impl RequestContext {
    fn for_local_transport(&self, dns_network: Option<Arc<NetworkSources>>) -> Self {
        Self {
            secret: None,
            dns_network,
            ..self.clone()
        }
    }
}

enum AcceptedController {
    Http(tokio::net::TcpStream),
    Tls(tokio::net::TcpStream),
    #[cfg(target_os = "linux")]
    Unix(tokio::net::UnixStream),
}

pub(crate) struct RuntimeController {
    #[cfg(target_os = "linux")]
    unix_listener: Option<unix::Listener>,
    #[cfg(target_os = "linux")]
    dns_network: Option<Arc<NetworkSources>>,
    listener: Option<TcpListener>,
    tls_listener: Option<TcpListener>,
    tls: Option<Arc<tls::ServerTls>>,
    routing_mark: u32,
    context: RequestContext,
}

impl std::fmt::Debug for RuntimeController {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RuntimeController")
            .field("authenticated", &self.context.secret.is_some())
            .field("https", &self.tls.is_some())
            .finish_non_exhaustive()
    }
}

impl RuntimeController {
    #[cfg(test)]
    pub(crate) async fn bind(
        config: &ExternalControllerConfig,
        traffic: Option<Arc<TunTrafficStats>>,
        proxy_groups: Arc<ProxyGroups>,
    ) -> io::Result<Self> {
        Self::bind_at(config, traffic, proxy_groups, std::path::Path::new(".")).await
    }

    pub(crate) async fn bind_at(
        config: &ExternalControllerConfig,
        traffic: Option<Arc<TunTrafficStats>>,
        proxy_groups: Arc<ProxyGroups>,
        root: &std::path::Path,
    ) -> io::Result<Self> {
        #[cfg(not(target_os = "linux"))]
        if config.unix_path.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "external-controller-unix requires Linux",
            ));
        }
        #[cfg(target_os = "linux")]
        let unix_listener = config
            .unix_path
            .as_deref()
            .map(|path| unix::Listener::bind(path, root))
            .transpose()?;
        let listener = config
            .http_enabled
            .then(|| bind_controller(config))
            .transpose()?;
        let (tls_listener, tls) = if let Some(listen) = config.tls_listen {
            let tls_options = config.server_tls.clone();
            let root = root.to_owned();
            let tls =
                tokio::task::spawn_blocking(move || tls::ServerTls::load(&tls_options, &root))
                    .await
                    .map_err(io::Error::other)??;
            let listener = bind_controller(&ExternalControllerConfig {
                listen,
                routing_mark: config.routing_mark,
                ..ExternalControllerConfig::default()
            })?;
            (Some(listener), Some(Arc::new(tls)))
        } else {
            (None, None)
        };
        Ok(Self {
            #[cfg(target_os = "linux")]
            unix_listener,
            #[cfg(target_os = "linux")]
            dns_network: None,
            listener,
            tls_listener,
            tls,
            routing_mark: config.routing_mark,
            context: RequestContext {
                secret: config.secret.as_deref().map(Arc::from),
                dns_network: None,
                traffic,
                proxy_groups,
                resources: None,
                connection_reset: None,
                cors: Arc::new(cors::Policy::new(&config.cors)),
                requests: tokio_util::task::TaskTracker::new(),
                subscriptions: Arc::new(tokio::sync::Semaphore::new(websocket::MAX_SUBSCRIPTIONS)),
                logs: crate::logging::current(),
            },
        })
    }

    pub(crate) fn with_resources(
        mut self,
        resources: Option<Arc<dyn crate::resource::control::RuntimeResources>>,
    ) -> Self {
        self.context.resources = resources;
        self
    }

    #[cfg(any(feature = "inbound-http", feature = "inbound-socks5", feature = "tun"))]
    pub(crate) fn with_connection_reset(
        mut self,
        connection_reset: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Self {
        self.context.connection_reset = connection_reset;
        self
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn with_dns_network(mut self, sources: Arc<NetworkSources>) -> Self {
        self.dns_network = self.unix_listener.as_ref().map(|_| sources);
        self
    }

    pub(crate) fn http_local_addr(&self) -> io::Result<Option<SocketAddr>> {
        self.listener
            .as_ref()
            .map(TcpListener::local_addr)
            .transpose()
    }

    #[cfg(test)]
    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener
            .as_ref()
            .or(self.tls_listener.as_ref())
            .expect("controller listener")
            .local_addr()
    }

    pub(crate) async fn serve(self, cancellation: CancellationToken) -> io::Result<()> {
        let watcher = self
            .tls
            .as_ref()
            .filter(|tls| tls.watches_files())
            .map(|tls| {
                let tls = tls.clone();
                let child = cancellation.clone();
                tokio::spawn(crate::resources::observation::task(tls.watch(child)))
            });
        let mut http_retry = AcceptRetry::new("controller HTTP");
        let mut tls_retry = AcceptRetry::new("controller HTTPS");
        #[cfg(target_os = "linux")]
        let mut unix_retry = AcceptRetry::new("controller Unix");
        let mut tasks = JoinSet::new();
        let result = loop {
            let accept = async {
                let unix = async {
                    #[cfg(target_os = "linux")]
                    if let Some(listener) = &self.unix_listener {
                        return unix_retry
                            .accept(|| listener.accept())
                            .await
                            .map(AcceptedController::Unix);
                    }
                    std::future::pending().await
                };
                tokio::select! {
                    accepted = async { http_retry.accept(|| self.listener.as_ref().unwrap().accept()).await }, if self.listener.is_some() => {
                        accepted.and_then(|(stream, _)| mark_accepted_tcp(stream, self.routing_mark)).map(AcceptedController::Http)
                    }
                    accepted = async { tls_retry.accept(|| self.tls_listener.as_ref().unwrap().accept()).await }, if self.tls_listener.is_some() => {
                        accepted.and_then(|(stream, _)| mark_accepted_tcp(stream, self.routing_mark)).map(AcceptedController::Tls)
                    }
                    accepted = unix => accepted,
                }
            };
            tokio::select! { biased;
                () = cancellation.cancelled() => break Ok(()),
                joined = tasks.join_next(), if !tasks.is_empty() => {
                    if let Some(Err(error)) = joined { break Err(io::Error::other(error)); }
                }
                accepted = accept, if tasks.len() < MAX_CONTROLLER_CONNECTIONS => {
                    let accepted = match accepted { Ok(value) => value, Err(error) => break Err(error) };
                    let context = self.context.clone(); let child = cancellation.clone();
                    #[cfg(target_os = "linux")]
                    let context = if matches!(accepted, AcceptedController::Unix(_)) {
                        context.for_local_transport(self.dns_network.clone())
                    } else {
                        context
                    };
                    let tls = self.tls.clone();
                    tasks.spawn(crate::resources::observation::task(async move {
                        match accepted {
                            AcceptedController::Http(stream) => { let _ = handle_connection(H1Io(stream), context, child).await; }
                            AcceptedController::Tls(stream) => { let _ = transport::serve_tls(stream, tls.expect("TLS listener owns TLS config"), context, child).await; }
                            #[cfg(target_os = "linux")]
                            AcceptedController::Unix(stream) => { let _ = handle_connection(H1Io(stream), context, child).await; }
                        }
                    }));
                }
            }
        };
        cancellation.cancel();
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        self.context.requests.close();
        self.context.requests.wait().await;
        if let Some(watcher) = watcher {
            watcher.await.map_err(io::Error::other)?;
        }
        result
    }
}

fn bind_controller(config: &ExternalControllerConfig) -> io::Result<TcpListener> {
    let listen = if config.listen.ip().is_unspecified() {
        SocketAddr::from(([0u16; 8], config.listen.port()))
    } else {
        config.listen
    };
    match bind_controller_tcp(listen, config.routing_mark) {
        Err(error)
            if config.listen.ip().is_unspecified()
                && crate::inbound::listen::address_family_unavailable(&error) =>
        {
            bind_controller_tcp(
                SocketAddr::from(([0, 0, 0, 0], config.listen.port())),
                config.routing_mark,
            )
        }
        result => result,
    }
}

fn bind_controller_tcp(address: SocketAddr, routing_mark: u32) -> io::Result<TcpListener> {
    let socket = Socket::new(
        Domain::for_address(address),
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    if address.is_ipv6() {
        // Go's tcp listener allows IPv4-mapped peers on an IPv6 wildcard.
        socket.set_only_v6(false)?;
    }
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    set_controller_mark(&socket, routing_mark)?;
    socket.bind(&address.into())?;
    socket.listen(128)?;
    TcpListener::from_std(socket.into())
}

fn set_controller_mark(socket: &Socket, mark: u32) -> io::Result<()> {
    if mark == 0 {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        socket.set_mark(mark)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = socket;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "external-controller-routing-mark requires Linux",
        ))
    }
}
fn mark_accepted_tcp(
    stream: tokio::net::TcpStream,
    mark: u32,
) -> io::Result<tokio::net::TcpStream> {
    set_controller_mark(&socket2::SockRef::from(&stream), mark)?;
    Ok(stream)
}

async fn handle_connection<S: ControllerIo>(
    mut stream: S,
    context: RequestContext,
    cancellation: CancellationToken,
) -> io::Result<()> {
    let request = tokio::select! {
        biased;
        () = cancellation.cancelled() => return Ok(()),
        result = timeout(
            CONTROLLER_HEADER_TIMEOUT,
            crate::inbound::http::read_request_head(
                &mut stream,
                crate::inbound::DEFAULT_HEADER_LIMIT,
            ),
        ) => match result {
            Ok(Ok(request)) => request,
            Ok(Err(error)) => {
                write_error(&mut stream, 400, "Bad request", &[]).await?;
                return Err(error);
            }
            Err(_) => {
                write_error(&mut stream, 408, "Timeout", &[]).await?;
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "controller request head timed out",
                ));
            }
        },
    };

    handle_request(stream, request, context, cancellation).await
}

async fn handle_request<S: ControllerIo>(
    stream: S,
    request: crate::inbound::http::RequestHead,
    context: RequestContext,
    cancellation: CancellationToken,
) -> io::Result<()> {
    let subscription = websocket::requested(&request).then(|| context.clone());
    let RequestContext {
        secret,
        dns_network,
        requests,
        traffic,
        proxy_groups,
        resources,
        connection_reset,
        cors,
        logs,
        ..
    } = context;
    let outcome = cors.evaluate(&request.method, &request.headers);
    let mut stream = transport::CorsIo::new(stream, outcome.headers);
    if outcome.preflight {
        return write_response(&mut stream, 200, &[], &[]).await;
    }
    if let Some(context) = subscription {
        return websocket::handle(&mut stream, request, context, cancellation).await;
    }
    if !authorized(&request.headers, secret.as_deref()) {
        return write_error(
            &mut stream,
            401,
            "Unauthorized",
            &[("WWW-Authenticate", "Bearer")],
        )
        .await;
    }

    if request.target == "/dns/network"
        && let Some(network) = dns_network
    {
        return update_dns_network(&mut stream, request, network, requests, cancellation).await;
    }
    if request.target == "/version" {
        if request.method != "GET" {
            return write_error(&mut stream, 405, "Method not allowed", &[("Allow", "GET")]).await;
        }
        return write_json(
            &mut stream,
            200,
            &serde_json::json!({"meta":false,"version":env!("CARGO_PKG_VERSION")}),
            &[],
        )
        .await;
    }
    if request.target == "/memory" {
        if request.method != "GET" {
            return write_error(&mut stream, 405, "Method not allowed", &[("Allow", "GET")]).await;
        }
        let value = serde_json::json!({"inuse":crate::memory::current_bytes(),"oslimit":null});
        return write_json(&mut stream, 200, &value, &[]).await;
    }
    let route_path = request
        .target
        .split_once('?')
        .map_or(request.target.as_str(), |(path, _)| path);
    let probe_route = route_path.strip_suffix("/delay").and_then(|base| {
        base.strip_prefix("/proxies/")
            .map(|name| (false, name))
            .or_else(|| base.strip_prefix("/group/").map(|name| (true, name)))
    });
    if let Some((group, raw_name)) = probe_route {
        if request.method != "GET" {
            return write_error(&mut stream, 405, "Method not allowed", &[("Allow", "GET")]).await;
        }
        return delay_query(
            &mut stream,
            group,
            raw_name,
            &request.target,
            resources.as_deref(),
            &cancellation,
        )
        .await;
    }
    if let Some(raw_name) = route_path
        .strip_prefix("/providers/proxies/")
        .and_then(|tail| tail.strip_suffix("/healthcheck"))
    {
        if request.method != "GET" {
            return write_error(&mut stream, 405, "Method not allowed", &[("Allow", "GET")]).await;
        }
        let Ok(name) = decode_group_name(raw_name) else {
            return write_error(&mut stream, 400, "Bad request", &[]).await;
        };
        let Some(resources) = resources.as_deref() else {
            return write_error(&mut stream, 404, "Resource not found", &[]).await;
        };
        let result = tokio::select! { biased;
            () = cancellation.cancelled() => return Ok(()),
            result = resources.provider_healthcheck(&name, &cancellation) => result,
        };
        return match result {
            Ok(()) => write_response(&mut stream, 204, &[], &[]).await,
            Err(error) => probe_error(&mut stream, error).await,
        };
    }

    if request.target == "/dns/query" || request.target.starts_with("/dns/query?") {
        if request.method != "GET" {
            return write_error(&mut stream, 405, "Method not allowed", &[("Allow", "GET")]).await;
        }
        return dns::query(
            &mut stream,
            &request.target,
            resources.as_deref(),
            cancellation,
        )
        .await;
    }

    if request.target == "/logs" || request.target.starts_with("/logs?") {
        if request.method != "GET" {
            return write_error(&mut stream, 405, "Method not allowed", &[("Allow", "GET")]).await;
        }
        return handle_logs(&mut stream, &request.target, logs.as_deref()).await;
    }

    if request.target.contains(['?', '#']) {
        return write_error(&mut stream, 400, "Bad request", &[]).await;
    }

    if request.target == "/configs/geo" && request.method == "GET" {
        let Some(resources) = resources.as_ref().map(Arc::clone) else {
            return write_error(&mut stream, 404, "Resource not found", &[]).await;
        };
        if cancellation.is_cancelled() {
            return Ok(());
        }
        let geodata_cancel = cancellation.clone();
        let value = tokio::task::spawn_blocking(move || resources.geodata_state(&geodata_cancel))
            .await
            .ok()
            .flatten();
        if cancellation.is_cancelled() {
            return Ok(());
        }
        let Some(value) = value else {
            return write_error(&mut stream, 404, "Resource not found", &[]).await;
        };
        return write_json(&mut stream, 200, &value, &[]).await;
    }

    #[cfg(any(feature = "invoke", test))]
    if matches!(
        request.target.as_str(),
        "/cache/fakeip/flush" | "/configs/geo"
    ) {
        return configs::maintenance(&mut stream, request, resources.as_deref(), cancellation)
            .await;
    }

    if request.target == "/rules/disable" {
        return rules::disable(&mut stream, request, resources.as_deref(), cancellation).await;
    }

    if request.target == "/cache/dns/flush" {
        if request.method != "POST" {
            return write_error(&mut stream, 405, "Method not allowed", &[("Allow", "POST")]).await;
        }
        if let Some(snapshot) = resources.as_ref().and_then(|resources| resources.dns()) {
            tokio::select! {
                biased;
                () = cancellation.cancelled() => return Ok(()),
                () = snapshot.dns.flush_cache() => {}
            }
        }
        return write_response(&mut stream, 204, &[], &[]).await;
    }

    #[cfg(any(feature = "invoke", test))]
    if request.target == "/configs" && matches!(request.method.as_str(), "PATCH" | "PUT") {
        return configs::apply(&mut stream, request, resources.as_deref(), cancellation).await;
    }
    if matches!(request.target.as_str(), "/configs" | "/rules") {
        if request.method != "GET" {
            return write_error(&mut stream, 405, "Method not allowed", &[("Allow", "GET")]).await;
        }
        let Some(resources) = &resources else {
            return write_error(&mut stream, 404, "Resource not found", &[]).await;
        };
        let value = if request.target == "/configs" {
            resources.configs()
        } else {
            resources.rules()
        };
        return write_json(&mut stream, 200, &value, &[]).await;
    }
    if request.target == "/connections/reset" {
        if request.method != "POST" {
            return write_error(&mut stream, 405, "Method not allowed", &[("Allow", "POST")]).await;
        }
        if let Some(reset) = &connection_reset {
            reset();
            return write_response(&mut stream, 204, &[], &[]).await;
        }
        let Some(resources) = &resources else {
            return write_error(&mut stream, 404, "Resource not found", &[]).await;
        };
        resources.connections().reset_outbound();
        return write_response(&mut stream, 204, &[], &[]).await;
    }
    if request.target == "/connections" || request.target.starts_with("/connections/") {
        let Some(resources) = &resources else {
            return write_error(&mut stream, 404, "Resource not found", &[]).await;
        };
        let registry = resources.connections();
        if request.method == "GET" && request.target == "/connections" {
            let snapshot = registry.snapshot();
            return write_json(&mut stream, 200, &snapshot, &[]).await;
        }
        if request.method == "DELETE" {
            if let Some(raw_id) = request.target.strip_prefix("/connections/") {
                let Ok(id) = decode_group_name(raw_id) else {
                    return write_error(&mut stream, 400, "Bad request", &[]).await;
                };
                registry.close(&id);
            } else {
                registry.close_all();
            }
            return write_response(&mut stream, 204, &[], &[]).await;
        }
        return write_error(
            &mut stream,
            405,
            "Method not allowed",
            &[(
                "Allow",
                if request.target == "/connections" {
                    "GET, DELETE"
                } else {
                    "DELETE"
                },
            )],
        )
        .await;
    }

    if request.target == "/traffic" {
        if request.method != "GET" {
            return write_error(&mut stream, 405, "Method not allowed", &[("Allow", "GET")]).await;
        }
        return match traffic {
            Some(traffic) => write_json(&mut stream, 200, &traffic.snapshot(), &[]).await,
            None => write_error(&mut stream, 404, "Resource not found", &[]).await,
        };
    }

    if let Some(tail) = request.target.strip_prefix("/providers/") {
        let (kind, raw_name) = tail
            .split_once('/')
            .map_or((tail, None), |(kind, name)| (kind, Some(name)));
        let rules = match kind {
            "rules" => true,
            "proxies" => false,
            _ => return write_error(&mut stream, 404, "Resource not found", &[]).await,
        };
        let name = match raw_name {
            Some(raw) => match decode_group_name(raw) {
                Ok(name) => Some(name),
                Err(()) => return write_error(&mut stream, 400, "Bad request", &[]).await,
            },
            None => None,
        };
        let state = resources.as_ref().map_or_else(
            || serde_json::json!({"providers":{}}),
            |resources| resources.providers(rules),
        );
        if request.method == "GET" {
            if let Some(name) = name {
                return match state["providers"].get(&name) {
                    Some(value) => write_json(&mut stream, 200, value, &[]).await,
                    None => write_error(&mut stream, 404, "Resource not found", &[]).await,
                };
            }
            return write_json(&mut stream, 200, &state, &[]).await;
        }
        if request.method == "PUT"
            && let (Some(resources), Some(name)) = (&resources, name)
        {
            if state["providers"].get(&name).is_none() {
                return write_error(&mut stream, 404, "Resource not found", &[]).await;
            }
            let result = tokio::select! { biased; ()=cancellation.cancelled()=>return Ok(()), result=resources.refresh(rules,&name)=>result };
            return match result {
                Ok(()) => write_response(&mut stream, 204, &[], &[]).await,
                Err(_) => write_error(&mut stream, 503, "Provider update failed", &[]).await,
            };
        }
        return write_error(
            &mut stream,
            405,
            "Method not allowed",
            &[("Allow", "GET, PUT")],
        )
        .await;
    }
    let proxy_groups = resources
        .as_ref()
        .map_or(proxy_groups, |resources| resources.groups());

    if request.target == "/proxies" {
        if request.method != "GET" {
            return write_error(&mut stream, 405, "Method not allowed", &[("Allow", "GET")]).await;
        }
        let mut health = resources.as_ref().map_or_else(
            || serde_json::json!({"proxies":{}}),
            |resources| resources.health(),
        );
        for state in proxy_groups.list_states() {
            let name = state.name.clone();
            health["proxies"][name] =
                serde_json::to_value(GroupResponse::from(state)).expect("group status");
        }
        return write_json(&mut stream, 200, &health, &[]).await;
    }

    if request.target == "/group" {
        if request.method != "GET" {
            return write_error(&mut stream, 405, "Method not allowed", &[("Allow", "GET")]).await;
        }
        let proxies = proxy_groups
            .list_states()
            .into_iter()
            .map(GroupResponse::from)
            .collect();
        return write_json(&mut stream, 200, &GroupListResponse { proxies }, &[]).await;
    }

    if let Some(raw_name) = request.target.strip_prefix("/group/") {
        if request.method != "GET" {
            return write_error(&mut stream, 405, "Method not allowed", &[("Allow", "GET")]).await;
        }
        let name = match decode_group_name(raw_name) {
            Ok(name) => name,
            Err(()) => return write_error(&mut stream, 400, "Bad request", &[]).await,
        };
        return match proxy_groups.state(&name) {
            Ok(state) => write_json(&mut stream, 200, &GroupResponse::from(state), &[]).await,
            Err(ProxyGroupError::UnknownGroup) => {
                write_error(&mut stream, 404, "Resource not found", &[]).await
            }
            Err(ProxyGroupError::UnknownMember | ProxyGroupError::NotSelectable) => {
                unreachable!("state does not select a member")
            }
        };
    }

    if let Some(raw_name) = request.target.strip_prefix("/proxies/") {
        let name = match decode_group_name(raw_name) {
            Ok(name) => name,
            Err(()) => return write_error(&mut stream, 400, "Bad request", &[]).await,
        };
        return match request.method.as_str() {
            "GET" => match proxy_groups.state(&name) {
                Ok(state) => write_json(&mut stream, 200, &GroupResponse::from(state), &[]).await,
                Err(_) => {
                    let health = resources.as_ref().map(|resources| resources.health());
                    match health
                        .as_ref()
                        .and_then(|state| state["proxies"].get(&name))
                    {
                        Some(node) => write_json(&mut stream, 200, node, &[]).await,
                        None => write_error(&mut stream, 404, "Resource not found", &[]).await,
                    }
                }
            },
            "DELETE" => {
                let result = resources.as_ref().map_or_else(
                    || proxy_groups.clear_fixed(&name),
                    |resources| resources.clear_fixed(&name),
                );
                match result {
                    Ok(()) => write_response(&mut stream, 204, &[], &[]).await,
                    Err(ProxyGroupError::UnknownGroup) => {
                        if resources
                            .as_ref()
                            .is_some_and(|r| r.health()["proxies"].get(&name).is_some())
                        {
                            write_error(&mut stream, 400, "Proxy is not an automatic group", &[])
                                .await
                        } else {
                            write_error(&mut stream, 404, "Resource not found", &[]).await
                        }
                    }
                    Err(_) => {
                        write_error(&mut stream, 400, "Proxy is not an automatic group", &[]).await
                    }
                }
            }
            "PUT" => {
                handle_select(
                    &mut stream,
                    &request.headers,
                    request.buffered,
                    &name,
                    &proxy_groups,
                    resources.as_deref(),
                    cancellation,
                )
                .await
            }
            _ => {
                write_error(
                    &mut stream,
                    405,
                    "Method not allowed",
                    &[("Allow", "GET, PUT, DELETE")],
                )
                .await
            }
        };
    }

    write_error(&mut stream, 404, "Resource not found", &[]).await
}

fn parse_delay(target: &str, group: bool) -> Result<crate::resource::control::DelayRequest, ()> {
    if target.contains('#') {
        return Err(());
    }
    let (_, raw) = target.split_once('?').ok_or(())?;
    let mut values = std::collections::BTreeMap::new();
    for (key, value) in url::form_urlencoded::parse(raw.as_bytes()) {
        values.entry(key).or_insert(value);
    }
    let url = values.get("url").ok_or(())?.to_string();
    crate::resource::probe::Target::parse(&url).map_err(|_| ())?;
    let raw_timeout = values.get("timeout").ok_or(())?;
    let millis = if group {
        raw_timeout.parse::<i32>().map(i64::from)
    } else {
        raw_timeout.parse::<i16>().map(i64::from)
    }
    .map_err(|_| ())?;
    let expected =
        crate::config::status_ranges(values.get("expected").map_or("", |value| value.as_ref()))
            .map_err(|_| ())?;
    let unified = match values.get("warm").map(AsRef::as_ref) {
        None => None,
        Some("true" | "1") => Some(true),
        Some("false" | "0") => Some(false),
        Some(_) => return Err(()),
    };
    const MAX_DELAY_TIMEOUT_MS: i64 = 10_000;
    Ok(crate::resource::control::DelayRequest {
        url,
        timeout: Duration::from_millis(millis.clamp(0, MAX_DELAY_TIMEOUT_MS) as u64),
        expected,
        unified,
    })
}

async fn probe_error<S: ControllerIo>(
    stream: &mut S,
    error: crate::resource::control::ProbeError,
) -> io::Result<()> {
    use crate::resource::control::ProbeError;
    match error {
        ProbeError::NotFound => write_error(stream, 404, "Resource not found", &[]).await,
        ProbeError::Timeout => write_error(stream, 504, "Delay test timed out", &[]).await,
        ProbeError::Failed => write_error(stream, 503, "Delay test failed", &[]).await,
        ProbeError::Stopped => Ok(()),
    }
}

async fn delay_query<S: ControllerIo>(
    stream: &mut S,
    group: bool,
    raw_name: &str,
    target: &str,
    resources: Option<&dyn crate::resource::control::RuntimeResources>,
    cancellation: &CancellationToken,
) -> io::Result<()> {
    let (Ok(name), Ok(request)) = (decode_group_name(raw_name), parse_delay(target, group)) else {
        return write_error(stream, 400, "Bad request", &[]).await;
    };
    let Some(resources) = resources else {
        return write_error(stream, 404, "Resource not found", &[]).await;
    };
    let operation = async {
        if group {
            resources
                .group_delay(&name, &request, cancellation)
                .await
                .map(|value| serde_json::json!(value))
        } else {
            let delay = resources.node_delay(&name, &request, cancellation).await?;
            if delay == 0 {
                Err(crate::resource::control::ProbeError::Failed)
            } else {
                Ok(serde_json::json!({"delay":delay}))
            }
        }
    };
    let result = tokio::select! { biased;
        () = cancellation.cancelled() => return Ok(()),
        result = operation => result,
    };
    match result {
        Ok(value) => write_json(stream, 200, &value, &[]).await,
        Err(error) => probe_error(stream, error).await,
    }
}

/// None means a rejection response was written or the read was cancelled.
async fn read_bounded_json_body<S: ControllerIo>(
    stream: &mut S,
    headers: &[(String, String)],
    mut body: Vec<u8>,
    limit: usize,
    cancellation: CancellationToken,
) -> io::Result<Option<Vec<u8>>> {
    if header_values(headers, "transfer-encoding").next().is_some() {
        return write_error(stream, 400, "Body invalid", &[])
            .await
            .map(|()| None);
    }

    let mut content_types = header_values(headers, "content-type");
    let valid_content_type = content_types
        .next()
        .is_some_and(|value| value.eq_ignore_ascii_case("application/json"))
        && content_types.next().is_none();
    if !valid_content_type {
        return write_error(stream, 415, "Unsupported media type", &[])
            .await
            .map(|()| None);
    }

    let mut content_lengths = header_values(headers, "content-length");
    let Some(content_length) = content_lengths.next() else {
        return write_error(stream, 411, "Length required", &[])
            .await
            .map(|()| None);
    };
    if content_lengths.next().is_some()
        || content_length.is_empty()
        || !content_length.bytes().all(|byte| byte.is_ascii_digit())
    {
        return write_error(stream, 400, "Body invalid", &[])
            .await
            .map(|()| None);
    }
    let Ok(content_length) = content_length.parse::<usize>() else {
        return write_error(stream, 400, "Body invalid", &[])
            .await
            .map(|()| None);
    };
    if content_length > limit {
        return write_error(stream, 413, "Payload too large", &[])
            .await
            .map(|()| None);
    }
    if body.len() > content_length {
        return write_error(stream, 400, "Body invalid", &[])
            .await
            .map(|()| None);
    }

    let buffered = body.len();
    body.resize(content_length, 0);
    if buffered != content_length {
        let read = tokio::select! {
            biased;
            () = cancellation.cancelled() => return Ok(None),
            result = timeout(
                CONTROLLER_BODY_TIMEOUT,
                stream.read_exact(&mut body[buffered..]),
            ) => result,
        };
        match read {
            Ok(Ok(_)) => {}
            Ok(Err(error)) => {
                write_error(stream, 400, "Body invalid", &[]).await?;
                return Err(error);
            }
            Err(_) => {
                write_error(stream, 408, "Timeout", &[]).await?;
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "controller request body timed out",
                ));
            }
        }
    }

    Ok(Some(body))
}

async fn update_dns_network<S: ControllerIo>(
    stream: &mut S,
    request: crate::inbound::http::RequestHead,
    network: Arc<NetworkSources>,
    requests: tokio_util::task::TaskTracker,
    cancellation: CancellationToken,
) -> io::Result<()> {
    if request.method != "PUT" {
        return write_error(stream, 405, "Method not allowed", &[("Allow", "PUT")]).await;
    }
    let Some(body) = read_bounded_json_body(
        stream,
        &request.headers,
        request.buffered,
        MAX_METADATA_BYTES,
        cancellation.clone(),
    )
    .await?
    else {
        return Ok(());
    };
    let Ok(update) = serde_json::from_slice::<DnsNetworkUpdate>(&body) else {
        return write_error(stream, 400, "Invalid DNS network metadata", &[]).await;
    };
    if cancellation.is_cancelled() {
        return Ok(());
    }
    // Keep an admitted update alive until it has published the snapshot and
    // cleared every DNS cache. Stop waits for it through the request tracker.
    let replacement = requests
        .spawn(crate::resources::observation::task(async move {
            network.replace(update).await
        }))
        .await
        .map_err(io::Error::other)?;
    match replacement {
        Ok(()) => write_response(stream, 204, &[], &[]).await,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            write_error(stream, 409, "DNS network generation conflict", &[]).await
        }
        Err(_) => write_error(stream, 400, "Invalid DNS network metadata", &[]).await,
    }
}

async fn handle_select<S: ControllerIo>(
    stream: &mut S,
    headers: &[(String, String)],
    body: Vec<u8>,
    group: &str,
    proxy_groups: &ProxyGroups,
    resources: Option<&dyn crate::resource::control::RuntimeResources>,
    cancellation: CancellationToken,
) -> io::Result<()> {
    let Some(body) = read_bounded_json_body(
        stream,
        headers,
        body,
        MAX_CONTROLLER_BODY_BYTES,
        cancellation,
    )
    .await?
    else {
        return Ok(());
    };

    let request = match serde_json::from_slice::<SelectRequest>(&body) {
        Ok(request) => request,
        Err(_) => return write_error(stream, 400, "Body invalid", &[]).await,
    };
    match resources.map_or_else(
        || proxy_groups.select(group, &request.name),
        |resources| resources.select(group, &request.name),
    ) {
        Ok(()) => write_response(stream, 204, &[], b"").await,
        Err(ProxyGroupError::UnknownGroup) => {
            write_error(stream, 404, "Resource not found", &[]).await
        }
        Err(ProxyGroupError::UnknownMember | ProxyGroupError::NotSelectable) => {
            write_error(
                stream,
                400,
                "Selector update error: route target not found",
                &[],
            )
            .await
        }
    }
}

fn header_values<'a>(
    headers: &'a [(String, String)],
    expected: &'a str,
) -> impl Iterator<Item = &'a str> {
    headers
        .iter()
        .filter(move |(name, _)| name.eq_ignore_ascii_case(expected))
        .map(|(_, value)| value.as_str())
}

fn authorized(headers: &[(String, String)], secret: Option<&str>) -> bool {
    let Some(secret) = secret else {
        return true;
    };
    let mut authorization = header_values(headers, "authorization");
    let Some(value) = authorization.next() else {
        return false;
    };
    if authorization.next().is_some() {
        return false;
    }
    value
        .strip_prefix("Bearer ")
        .is_some_and(|token| controller_token_eq(token.as_bytes(), secret.as_bytes()))
}

fn controller_token_eq(candidate: &[u8], secret: &[u8]) -> bool {
    let limit = crate::inbound::DEFAULT_HEADER_LIMIT;
    if candidate.len() > limit || secret.len() > limit {
        return false;
    }
    let mut difference = candidate.len() ^ secret.len();
    for index in 0..limit {
        let candidate = candidate.get(index).copied().unwrap_or_default();
        let secret = secret.get(index).copied().unwrap_or_default();
        difference |= usize::from(candidate ^ secret);
    }
    difference == 0
}

fn decode_group_name(raw: &str) -> Result<String, ()> {
    if raw.is_empty() || raw.contains('/') {
        return Err(());
    }
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let high = bytes
                .get(index + 1)
                .copied()
                .and_then(hex_value)
                .ok_or(())?;
            let low = bytes
                .get(index + 2)
                .copied()
                .and_then(hex_value)
                .ok_or(())?;
            decoded.push((high << 4) | low);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    let name = String::from_utf8(decoded).map_err(|_| ())?;
    validate_route_target_name(&name, "controller group name").map_err(|_| ())?;
    Ok(name)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SelectRequest {
    name: String,
}

#[derive(Serialize)]
struct GroupListResponse {
    proxies: Vec<GroupResponse>,
}

#[derive(Serialize)]
struct GroupResponse {
    name: String,
    #[serde(rename = "type")]
    kind: &'static str,
    all: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    now: String,
    hidden: bool,
    icon: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    fixed: Option<String>,
}

impl From<ProxyGroupState> for GroupResponse {
    fn from(state: ProxyGroupState) -> Self {
        Self {
            name: state.name,
            kind: state.kind.controller_type(),
            all: state.all,
            now: state.now,
            hidden: state.hidden,
            icon: state.icon,
            fixed: state.fixed,
        }
    }
}

async fn write_json<T: Serialize, S: ControllerIo>(
    stream: &mut S,
    status: u16,
    value: &T,
    headers: &[(&str, &str)],
) -> io::Result<()> {
    let body = serde_json::to_vec(value).map_err(io::Error::other)?;
    let mut response_headers = Vec::with_capacity(headers.len() + 1);
    response_headers.push(("Content-Type", "application/json"));
    response_headers.extend_from_slice(headers);
    write_response(stream, status, &response_headers, &body).await
}

fn parse_log_level(value: &str) -> Option<crate::config::LogLevel> {
    use crate::config::LogLevel;
    Some(match value {
        "debug" => LogLevel::Debug,
        "info" => LogLevel::Info,
        "warning" | "warn" => LogLevel::Warning,
        "error" => LogLevel::Error,
        "silent" => LogLevel::Silent,
        _ => return None,
    })
}

fn log_level_name(level: crate::config::LogLevel) -> &'static str {
    use crate::config::LogLevel;
    match level {
        LogLevel::Silent => "silent",
        LogLevel::Error => "error",
        LogLevel::Warning => "warning",
        LogLevel::Info => "info",
        LogLevel::Debug => "debug",
    }
}

struct LogsQuery {
    level: crate::config::LogLevel,
    since: Option<u64>,
    limit: usize,
    structured: bool,
}

fn parse_logs_query(target: &str) -> Result<LogsQuery, ()> {
    if target.len() > 8192 || target.contains('#') {
        return Err(());
    }
    let query = target.split_once('?').map_or("", |(_, query)| query);
    let mut level = None;
    let mut since = None;
    let mut limit = None;
    let mut format = None;
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        match key.as_ref() {
            "level" if level.is_none() => level = Some(parse_log_level(&value).ok_or(())?),
            "since" if since.is_none() => since = Some(value.parse::<u64>().map_err(|_| ())?),
            "limit" if limit.is_none() => {
                let parsed = value.parse::<usize>().map_err(|_| ())?;
                limit = Some(parsed.min(crate::logging::LOG_HISTORY_CAPACITY));
            }
            "format" if format.is_none() => {
                format = Some(match value.as_ref() {
                    "structured" => true,
                    "plain" => false,
                    _ => return Err(()),
                });
            }
            _ => return Err(()),
        }
    }
    Ok(LogsQuery {
        level: level.unwrap_or(crate::config::LogLevel::Info),
        since,
        limit: limit.unwrap_or(DEFAULT_LOGS_LIMIT),
        structured: format.unwrap_or(true),
    })
}

pub(super) struct BoundedJson {
    bytes: Vec<u8>,
    limit: usize,
    min_growth: usize,
    budget_error: &'static str,
}

impl BoundedJson {
    pub(super) fn new(limit: usize, min_growth: usize, budget_error: &'static str) -> Self {
        Self {
            bytes: Vec::new(),
            limit,
            min_growth,
            budget_error,
        }
    }

    pub(super) fn into_inner(self) -> Vec<u8> {
        self.bytes
    }

    #[cfg(test)]
    pub(super) fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    #[cfg(test)]
    pub(super) fn capacity(&self) -> usize {
        self.bytes.capacity()
    }
}

impl io::Write for BoundedJson {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let needed = self
            .bytes
            .len()
            .checked_add(bytes.len())
            .filter(|size| *size <= self.limit)
            .ok_or_else(|| io::Error::other(self.budget_error))?;
        if needed > self.bytes.capacity() {
            let capacity = self
                .bytes
                .capacity()
                .saturating_mul(2)
                .max(self.min_growth)
                .max(needed)
                .min(self.limit);
            self.bytes
                .try_reserve_exact(capacity - self.bytes.len())
                .map_err(io::Error::other)?;
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn render_logs_json(
    snapshot: &crate::logging::LogHistorySnapshot,
    level: crate::config::LogLevel,
    structured: bool,
    forward: bool,
) -> Result<Vec<u8>, ()> {
    let prefix = format!(
        "{{\"latestSeq\":{},\"earliestSeq\":{},\"level\":\"{}\",\"records\":[",
        snapshot.latest_seq,
        snapshot.earliest_seq,
        log_level_name(level),
    );
    const SUFFIX: &[u8] = b"]}";
    let overhead = prefix.len() + SUFFIX.len();
    if overhead > MAX_LOGS_JSON_BYTES {
        return Err(());
    }
    let mut remaining = MAX_LOGS_JSON_BYTES - overhead;
    let mut encoded: Vec<Vec<u8>> = Vec::new();
    let count = snapshot.records.len();
    for step in 0..count {
        let event = if forward {
            &snapshot.records[step]
        } else {
            &snapshot.records[count - 1 - step]
        };
        let separator = usize::from(!encoded.is_empty());
        if remaining <= separator {
            break;
        }
        let mut writer = BoundedJson::new(
            remaining - separator,
            256,
            "Controller JSON output exceeded budget",
        );
        if serde_json::to_writer(&mut writer, &event.json(structured)).is_err() {
            if encoded.is_empty() {
                return Err(());
            }
            break;
        }
        let bytes = writer.into_inner();
        remaining -= separator + bytes.len();
        encoded.push(bytes);
    }
    if !forward {
        encoded.reverse();
    }
    let total =
        overhead + encoded.iter().map(Vec::len).sum::<usize>() + encoded.len().saturating_sub(1);
    let mut body = Vec::new();
    body.try_reserve_exact(total).map_err(|_| ())?;
    body.extend_from_slice(prefix.as_bytes());
    for (index, item) in encoded.iter().enumerate() {
        if index != 0 {
            body.push(b',');
        }
        body.extend_from_slice(item);
    }
    body.extend_from_slice(SUFFIX);
    Ok(body)
}

async fn handle_logs<S: ControllerIo>(
    stream: &mut S,
    target: &str,
    logs: Option<&crate::logging::RuntimeLog>,
) -> io::Result<()> {
    let Ok(query) = parse_logs_query(target) else {
        return write_error(stream, 400, "Bad request", &[]).await;
    };
    let Some(logs) = logs else {
        return write_error(stream, 404, "Resource not found", &[]).await;
    };
    let snapshot = logs.history(query.level, query.since, query.limit);
    let Ok(body) = render_logs_json(
        &snapshot,
        query.level,
        query.structured,
        query.since.is_some(),
    ) else {
        return write_error(stream, 500, "Log snapshot exceeds response budget", &[]).await;
    };
    write_response(stream, 200, &[("Content-Type", "application/json")], &body).await
}

async fn write_error<S: ControllerIo>(
    stream: &mut S,
    status: u16,
    message: &str,
    headers: &[(&str, &str)],
) -> io::Result<()> {
    #[derive(Serialize)]
    struct ErrorResponse<'a> {
        message: &'a str,
    }
    write_json(stream, status, &ErrorResponse { message }, headers).await
}

async fn write_response<S: ControllerIo>(
    stream: &mut S,
    status: u16,
    headers: &[(&str, &str)],
    body: &[u8],
) -> io::Result<()> {
    stream.respond(status, headers, body).await
}

#[cfg(test)]
mod tests {
    use async_trait::async_trait;
    use serde_json::Value;

    use super::*;
    use crate::{
        config::{
            ProxyGroupMemberConfig, ProxyGroupMemberTarget, ProxyId, RouteTargetId,
            SelectProxyGroupConfig,
        },
        dispatch::{BoxStream, DatagramTransport, DispatchError, Dispatcher},
        session::{DatagramSession, StreamSession},
    };

    struct UnusedDispatcher;

    #[async_trait]
    impl Dispatcher for UnusedDispatcher {
        async fn connect_tcp(&self, _session: StreamSession) -> Result<BoxStream, DispatchError> {
            Err(DispatchError::NotAllowed)
        }

        async fn open_datagram(
            &self,
            _session: DatagramSession,
        ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
            Err(DispatchError::NotAllowed)
        }
    }

    pub(super) fn test_groups() -> Arc<ProxyGroups> {
        let dispatcher: Arc<dyn Dispatcher> = Arc::new(UnusedDispatcher);
        ProxyGroups::new(
            &[SelectProxyGroupConfig {
                kind: crate::config::GroupKind::Select,
                strategy: crate::config::BalanceStrategy::default(),
                hash_key: crate::config::BalanceHashKey::default(),
                health: crate::config::HealthCheckConfig::default(),
                tolerance: 0,
                max_failed_times: 5,
                disable_udp: false,
                hidden: false,
                icon: String::new(),
                name: "主线路".to_owned(),
                members: vec![
                    ProxyGroupMemberConfig {
                        name: "node-a".to_owned(),
                        target: ProxyGroupMemberTarget::Route(RouteTargetId::Proxy(
                            ProxyId::new(0).unwrap(),
                        )),
                    },
                    ProxyGroupMemberConfig {
                        name: "node-b".to_owned(),
                        target: ProxyGroupMemberTarget::Route(RouteTargetId::Proxy(
                            ProxyId::new(1).unwrap(),
                        )),
                    },
                ],
                initial_member: 0,
                default_selected: None,
            }],
            vec![dispatcher.clone(), dispatcher.clone()],
            dispatcher,
        )
        .unwrap()
    }

    async fn request(address: SocketAddr, request: &str) -> String {
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        String::from_utf8(response).unwrap()
    }

    fn response_body(response: &str) -> &str {
        response.split_once("\r\n\r\n").unwrap().1
    }

    fn small_body_headers(length: usize) -> Vec<(String, String)> {
        vec![
            ("Content-Type".into(), "application/json".into()),
            ("Content-Length".into(), length.to_string()),
        ]
    }

    async fn small_select_memory(
        headers: Vec<(String, String)>,
        prefix: Vec<u8>,
        tail: &[u8],
        close_write: bool,
        cancellation: CancellationToken,
    ) -> (io::Result<()>, String, Arc<ProxyGroups>) {
        let groups = test_groups();
        let selected = groups.clone();
        let (mut client, server) = tokio::io::duplex(4096);
        let serve = tokio::spawn(async move {
            let mut stream = H1Io(server);
            handle_select(
                &mut stream,
                &headers,
                prefix,
                "主线路",
                &selected,
                None,
                cancellation,
            )
            .await
        });
        client.write_all(tail).await.unwrap();
        if close_write {
            client.shutdown().await.unwrap();
        }
        let result = serve.await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        (result, String::from_utf8(response).unwrap(), groups)
    }

    #[tokio::test]
    async fn small_json_body_keeps_group_selection_and_header_budget() {
        let mut body = br#"{"name":"node-b"}"#.to_vec();
        body.resize(MAX_CONTROLLER_BODY_BYTES, b' ');
        let (result, response, groups) = small_select_memory(
            small_body_headers(body.len()),
            body[..5].to_vec(),
            &body[5..],
            false,
            CancellationToken::new(),
        )
        .await;
        result.unwrap();
        assert!(response.starts_with("HTTP/1.1 204"));
        assert_eq!(groups.state("主线路").unwrap().now, "node-b");

        for (status, headers) in [
            (400, {
                let mut headers = small_body_headers(body.len());
                headers.push(("Transfer-Encoding".into(), "chunked".into()));
                headers
            }),
            (415, {
                let mut headers = small_body_headers(body.len());
                headers[0].1 = "application/json; charset=utf-8".into();
                headers
            }),
            (
                411,
                vec![("Content-Type".into(), "application/json".into())],
            ),
            (400, {
                let mut headers = small_body_headers(body.len());
                headers.push(("Content-Length".into(), body.len().to_string()));
                headers
            }),
            (413, small_body_headers(MAX_CONTROLLER_BODY_BYTES + 1)),
            (400, small_body_headers(body.len() - 1)),
        ] {
            let (result, response, groups) =
                small_select_memory(headers, body.to_vec(), &[], false, CancellationToken::new())
                    .await;
            result.unwrap();
            assert!(response.starts_with(&format!("HTTP/1.1 {status}")));
            assert_eq!(groups.state("主线路").unwrap().now, "node-a");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn small_json_body_keeps_group_eof_timeout_and_cancel_semantics() {
        for (close_write, kind, status) in [
            (true, io::ErrorKind::UnexpectedEof, 400),
            (false, io::ErrorKind::TimedOut, 408),
        ] {
            let (result, response, groups) = small_select_memory(
                small_body_headers(17),
                b"{".to_vec(),
                &[],
                close_write,
                CancellationToken::new(),
            )
            .await;
            assert_eq!(result.unwrap_err().kind(), kind);
            assert!(response.starts_with(&format!("HTTP/1.1 {status}")));
            assert_eq!(groups.state("主线路").unwrap().now, "node-a");
        }
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let (result, response, groups) = small_select_memory(
            small_body_headers(17),
            b"{".to_vec(),
            &[],
            false,
            cancellation,
        )
        .await;
        result.unwrap();
        assert!(response.is_empty());
        assert_eq!(groups.state("主线路").unwrap().now, "node-a");
    }

    #[tokio::test]
    async fn local_context_shares_limits_and_bypasses_only_local_rest_and_websocket_auth() {
        let network = RequestContext {
            secret: Some(Arc::from("network-token")),
            dns_network: None,
            traffic: None,
            proxy_groups: test_groups(),
            resources: None,
            connection_reset: None,
            cors: Arc::new(cors::Policy::new(&Default::default())),
            requests: tokio_util::task::TaskTracker::new(),
            subscriptions: Arc::new(tokio::sync::Semaphore::new(websocket::MAX_SUBSCRIPTIONS)),
            logs: None,
        };
        let local = network.for_local_transport(None);
        assert!(network.secret.is_some());
        assert!(local.secret.is_none());
        assert!(Arc::ptr_eq(&network.proxy_groups, &local.proxy_groups));
        assert!(Arc::ptr_eq(&network.subscriptions, &local.subscriptions));
        let websocket = "GET /memory?token=wrong HTTP/1.1\r\nHost: controller\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
        for (context, request, status) in [
            (network.clone(), "GET /version HTTP/1.1\r\n\r\n", 401),
            (local.clone(), "GET /version HTTP/1.1\r\n\r\n", 200),
            (network.clone(), websocket, 401),
            (local.clone(), websocket, 101),
        ] {
            let (mut client, stream) = tokio::io::duplex(4096);
            let cancel = CancellationToken::new();
            let child = cancel.clone();
            let task = tokio::spawn(handle_connection(H1Io(stream), context, child));
            client.write_all(request.as_bytes()).await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                assert!(head.len() < 2048);
                head.push(client.read_u8().await.unwrap());
            }
            assert!(
                head.starts_with(format!("HTTP/1.1 {status}").as_bytes()),
                "unexpected response status: {}",
                String::from_utf8_lossy(&head).lines().next().unwrap_or("")
            );
            cancel.cancel();
            task.await.unwrap().unwrap();
        }
        assert_eq!(
            network.subscriptions.available_permits(),
            websocket::MAX_SUBSCRIPTIONS
        );
    }

    #[test]
    fn delay_query_preserves_reference_timeout_width_and_expected_ranges() {
        let base = "/proxies/edge/delay?url=http%3A%2F%2Fexample.test%2F&timeout=10000&expected=200-204%2F302";
        let request = parse_delay(base, false).unwrap();
        assert_eq!(request.timeout, Duration::from_secs(10));
        assert_eq!(request.expected, [(200, 204), (302, 302)]);
        assert_eq!(request.unified, None);
        assert_eq!(
            parse_delay(&format!("{base}&warm=true"), false)
                .unwrap()
                .unified,
            Some(true)
        );
        assert_eq!(
            parse_delay(&format!("{base}&warm=1"), false)
                .unwrap()
                .unified,
            Some(true)
        );
        assert_eq!(
            parse_delay(&format!("{base}&warm=false"), false)
                .unwrap()
                .unified,
            Some(false)
        );
        assert_eq!(
            parse_delay(&format!("{base}&warm=0"), false)
                .unwrap()
                .unified,
            Some(false)
        );
        assert!(parse_delay(&format!("{base}&warm=invalid"), false).is_err());
        assert_eq!(
            parse_delay(&base.replace("10000", "30000"), false)
                .unwrap()
                .timeout,
            Duration::from_secs(10)
        );
        assert!(parse_delay(&base.replace("10000", "40000"), false).is_err());
        assert_eq!(
            parse_delay(&base.replace("10000", "40000"), true)
                .unwrap()
                .timeout,
            Duration::from_secs(10)
        );
        assert_eq!(
            parse_delay(&base.replace("10000", "-1"), false)
                .unwrap()
                .timeout,
            Duration::ZERO
        );
        assert!(parse_delay("/proxies/edge/delay?timeout=1", false).is_err());
    }

    #[test]
    fn bearer_auth_is_strict_and_duplicate_safe() {
        let valid = vec![("Authorization".to_owned(), "Bearer token".to_owned())];
        assert!(authorized(&valid, Some("token")));
        assert!(authorized(&[], None));
        assert!(!authorized(&[], Some("token")));
        assert!(!authorized(
            &[("Authorization".to_owned(), "bearer token".to_owned())],
            Some("token")
        ));
        assert!(!authorized(
            &[
                ("Authorization".to_owned(), "Bearer token".to_owned()),
                ("authorization".to_owned(), "Bearer token".to_owned()),
            ],
            Some("token")
        ));
        assert!(!controller_token_eq(b"toke", b"token"));
        assert!(!controller_token_eq(b"token-longer", b"token"));
        let long_secret = "x".repeat(512);
        assert!(authorized(
            &[("Authorization".to_owned(), format!("Bearer {long_secret}"))],
            Some(&long_secret),
        ));
        let mut different = long_secret.as_bytes().to_vec();
        *different.last_mut().unwrap() = b'y';
        assert!(!controller_token_eq(&different, long_secret.as_bytes()));
        let oversized = vec![b'x'; crate::inbound::DEFAULT_HEADER_LIMIT + 1];
        assert!(!controller_token_eq(&oversized, &oversized));
    }

    #[test]
    fn percent_decoding_is_single_pass_and_utf8_safe() {
        assert_eq!(
            decode_group_name("%E4%B8%BB%E7%BA%BF%E8%B7%AF").unwrap(),
            "主线路"
        );
        assert_eq!(decode_group_name("a+b").unwrap(), "a+b");
        assert_eq!(decode_group_name("%252F").unwrap(), "%2F");
        assert_eq!(decode_group_name("%2F").unwrap(), "/");
        assert!(decode_group_name("%GG").is_err());
        assert!(decode_group_name("%A").is_err());
        assert!(decode_group_name("%FF").is_err());
        assert_eq!(decode_group_name("..").unwrap(), "..");
    }

    #[tokio::test]
    async fn controller_lists_queries_and_switches_select_groups() {
        let groups = test_groups();
        let controller = RuntimeController::bind(
            &ExternalControllerConfig {
                listen: "127.0.0.1:0".parse().unwrap(),
                secret: Some("secret".to_owned()),
                ..ExternalControllerConfig::default()
            },
            None,
            groups.clone(),
        )
        .await
        .unwrap();
        let address = controller.local_addr().unwrap();
        let cancellation = CancellationToken::new();
        let task = tokio::spawn(controller.serve(cancellation.clone()));

        let unauthorized = request(address, "GET /group HTTP/1.1\r\n\r\n").await;
        assert!(unauthorized.starts_with("HTTP/1.1 401 Unauthorized\r\n"));

        let listed = request(
            address,
            "GET /group HTTP/1.1\r\nAuthorization: Bearer secret\r\n\r\n",
        )
        .await;
        assert!(listed.starts_with("HTTP/1.1 200 OK\r\n"));
        let listed: Value = serde_json::from_str(response_body(&listed)).unwrap();
        assert_eq!(listed["proxies"][0]["name"], "主线路");
        assert_eq!(listed["proxies"][0]["type"], "Selector");
        assert_eq!(
            listed["proxies"][0]["all"],
            serde_json::json!(["node-a", "node-b"])
        );
        assert_eq!(listed["proxies"][0]["now"], "node-a");

        let body = r#"{"name":"node-b"}"#;
        let switched = request(
            address,
            &format!(
                "PUT /proxies/%E4%B8%BB%E7%BA%BF%E8%B7%AF HTTP/1.1\r\nAuthorization: Bearer secret\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        assert!(switched.starts_with("HTTP/1.1 204 No Content\r\n"));
        assert_eq!(groups.state("主线路").unwrap().now, "node-b");

        let queried = request(
            address,
            "GET /proxies/%E4%B8%BB%E7%BA%BF%E8%B7%AF HTTP/1.1\r\nAuthorization: Bearer secret\r\n\r\n",
        )
        .await;
        let queried: Value = serde_json::from_str(response_body(&queried)).unwrap();
        assert_eq!(queried["now"], "node-b");

        cancellation.cancel();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn controller_rejects_invalid_selector_bodies_without_mutation() {
        let groups = test_groups();
        let controller = RuntimeController::bind(
            &ExternalControllerConfig {
                listen: "127.0.0.1:0".parse().unwrap(),
                secret: Some("secret".to_owned()),
                ..ExternalControllerConfig::default()
            },
            None,
            groups.clone(),
        )
        .await
        .unwrap();
        let address = controller.local_addr().unwrap();
        let cancellation = CancellationToken::new();
        let task = tokio::spawn(controller.serve(cancellation.clone()));

        let body = r#"{"name":"missing"}"#;
        let unknown = request(
            address,
            &format!(
                "PUT /proxies/%E4%B8%BB%E7%BA%BF%E8%B7%AF HTTP/1.1\r\nAuthorization: Bearer secret\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        assert!(unknown.starts_with("HTTP/1.1 400 Bad Request\r\n"));
        assert_eq!(groups.state("主线路").unwrap().now, "node-a");

        let smuggled = request(
            address,
            "PUT /proxies/%E4%B8%BB%E7%BA%BF%E8%B7%AF HTTP/1.1\r\nAuthorization: Bearer secret\r\nContent-Type: application/json\r\nContent-Length: 17\r\nTransfer-Encoding: chunked\r\n\r\n{\"name\":\"node-b\"}",
        )
        .await;
        assert!(smuggled.starts_with("HTTP/1.1 400 Bad Request\r\n"));
        assert_eq!(groups.state("主线路").unwrap().now, "node-a");

        let malformed = [
            (
                "PUT /proxies/%E4%B8%BB%E7%BA%BF%E8%B7%AF HTTP/1.1\r\nAuthorization: Bearer secret\r\nContent-Length: 17\r\n\r\n{\"name\":\"node-b\"}",
                415,
            ),
            (
                "PUT /proxies/%E4%B8%BB%E7%BA%BF%E8%B7%AF HTTP/1.1\r\nAuthorization: Bearer secret\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 17\r\n\r\n{\"name\":\"node-b\"}",
                415,
            ),
            (
                "PUT /proxies/%E4%B8%BB%E7%BA%BF%E8%B7%AF HTTP/1.1\r\nAuthorization: Bearer secret\r\nContent-Type: application/json\r\n\r\n{\"name\":\"node-b\"}",
                411,
            ),
            (
                "PUT /proxies/%E4%B8%BB%E7%BA%BF%E8%B7%AF HTTP/1.1\r\nAuthorization: Bearer secret\r\nContent-Type: application/json\r\nContent-Length: 17\r\nContent-Length: 17\r\n\r\n{\"name\":\"node-b\"}",
                400,
            ),
            (
                "PUT /proxies/%E4%B8%BB%E7%BA%BF%E8%B7%AF HTTP/1.1\r\nAuthorization: Bearer secret\r\nContent-Type: application/json\r\nContent-Length: 27\r\n\r\n{\"name\":\"node-b\",\"extra\":1}",
                400,
            ),
            (
                "PUT /proxies/%E4%B8%BB%E7%BA%BF%E8%B7%AF HTTP/1.1\r\nAuthorization: Bearer secret\r\nContent-Type: application/json\r\nContent-Length: 33\r\n\r\n{\"name\":\"node-a\",\"name\":\"node-b\"}",
                400,
            ),
            (
                "GET /proxies/node-a HTTP/1.1\r\nAuthorization: Bearer secret\r\n\r\n",
                404,
            ),
            (
                "GET /traffic HTTP/1.1\r\nAuthorization: Bearer secret\r\n\r\n",
                404,
            ),
            (
                "GET /group?name=x HTTP/1.1\r\nAuthorization: Bearer secret\r\n\r\n",
                400,
            ),
            (
                "GET /group/%2F HTTP/1.1\r\nAuthorization: Bearer secret\r\n\r\n",
                404,
            ),
            (
                "GET /group/a/b HTTP/1.1\r\nAuthorization: Bearer secret\r\n\r\n",
                400,
            ),
            (
                "GET /group/%ZZ HTTP/1.1\r\nAuthorization: Bearer secret\r\n\r\n",
                400,
            ),
            ("GET /group/missing HTTP/1.1\r\n\r\n", 401),
        ];
        for (raw, status) in malformed {
            let response = request(address, raw).await;
            assert!(
                response.starts_with(&format!("HTTP/1.1 {status} ")),
                "{response}"
            );
            assert!(response.contains("\r\nCache-Control: no-store\r\n"));
            assert_eq!(groups.state("主线路").unwrap().now, "node-a");
        }

        let oversized = request(
            address,
            "PUT /proxies/%E4%B8%BB%E7%BA%BF%E8%B7%AF HTTP/1.1\r\nAuthorization: Bearer secret\r\nContent-Type: application/json\r\nContent-Length: 1025\r\n\r\n",
        )
        .await;
        assert!(oversized.starts_with("HTTP/1.1 413 Payload Too Large\r\n"));

        let mut half_body = TcpStream::connect(address).await.unwrap();
        half_body
            .write_all(
                b"PUT /proxies/%E4%B8%BB%E7%BA%BF%E8%B7%AF HTTP/1.1\r\nAuthorization: Bearer secret\r\nContent-Type: application/json\r\nContent-Length: 17\r\n\r\n{",
            )
            .await
            .unwrap();
        cancellation.cancel();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("controller stop must cancel a partial body")
            .unwrap()
            .unwrap();
    }

    async fn dispatch_memory_request(context: RequestContext, raw: &str) -> String {
        let (mut client, server) = tokio::io::duplex(512 * 1024);
        let cancel = CancellationToken::new();
        let task = tokio::spawn(handle_connection(H1Io(server), context, cancel.clone()));
        client.write_all(raw.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        cancel.cancel();
        task.await.unwrap().unwrap();
        String::from_utf8(response).unwrap()
    }

    #[tokio::test]
    async fn controller_rest_logs_supports_filtering_pagination_formats_and_bounds() {
        let filtered = crate::logging::dispatch(crate::config::LogLevel::Debug);
        let logs = tracing::dispatcher::with_default(&filtered, crate::logging::current).unwrap();
        let context = RequestContext {
            secret: Some(Arc::from("secret")),
            dns_network: None,
            traffic: None,
            proxy_groups: test_groups(),
            resources: None,
            connection_reset: None,
            cors: Arc::new(cors::Policy::new(&Default::default())),
            requests: tokio_util::task::TaskTracker::new(),
            subscriptions: Arc::new(tokio::sync::Semaphore::new(websocket::MAX_SUBSCRIPTIONS)),
            logs: Some(logs.clone()),
        };

        tracing::dispatcher::with_default(&filtered, || {
            tracing::debug!(target: "vole::test", step = 1_u64, "dbg one");
            tracing::info!(target: "vole::test", step = 2_u64, "info two");
            tracing::warn!(target: "vole::test", step = 3_u64, "warn three");
            tracing::error!(target: "vole::test", step = 4_u64, "err four");
        });

        let unauthorized =
            dispatch_memory_request(context.clone(), "GET /logs HTTP/1.1\r\n\r\n").await;
        assert!(unauthorized.starts_with("HTTP/1.1 401"));

        let wrong_method = dispatch_memory_request(
            context.clone(),
            "POST /logs HTTP/1.1\r\nAuthorization: Bearer secret\r\n\r\n",
        )
        .await;
        assert!(wrong_method.starts_with("HTTP/1.1 405"));

        // Default level=info, format=structured.
        let default_res = dispatch_memory_request(
            context.clone(),
            "GET /logs HTTP/1.1\r\nAuthorization: Bearer secret\r\n\r\n",
        )
        .await;
        assert!(default_res.starts_with("HTTP/1.1 200 OK\r\n"));
        let body: Value = serde_json::from_str(response_body(&default_res)).unwrap();
        assert_eq!(body["earliestSeq"], 1);
        assert_eq!(body["latestSeq"], 4);
        assert_eq!(body["level"], "info");
        let records = body["records"].as_array().unwrap();
        assert_eq!(records.len(), 3);
        assert_eq!(records[0]["seq"], 2);
        assert_eq!(records[0]["level"], "info");
        assert_eq!(records[0]["target"], "vole::test");
        assert_eq!(records[0]["message"], "info two");
        assert_eq!(records[0]["fields"]["step"], 2);
        assert_eq!(records[1]["level"], "warn");
        assert_eq!(records[2]["level"], "error");

        // Incremental polling with since + limit + debug level + plain format.
        let paged = dispatch_memory_request(
            context.clone(),
            "GET /logs?level=debug&since=1&limit=2&format=plain HTTP/1.1\r\nAuthorization: Bearer secret\r\n\r\n",
        )
        .await;
        assert!(paged.starts_with("HTTP/1.1 200 OK\r\n"));
        let paged: Value = serde_json::from_str(response_body(&paged)).unwrap();
        assert_eq!(paged["level"], "debug");
        assert_eq!(paged["records"].as_array().unwrap().len(), 2);
        assert_eq!(paged["records"][0]["type"], "info");
        assert!(
            paged["records"][0]["payload"]
                .as_str()
                .unwrap()
                .contains("info two")
        );
        assert_eq!(paged["records"][1]["type"], "warning");

        // Limit above 512 clamps cleanly; invalid query params return 400.
        let clamped = dispatch_memory_request(
            context.clone(),
            "GET /logs?level=warn&limit=9999 HTTP/1.1\r\nAuthorization: Bearer secret\r\n\r\n",
        )
        .await;
        assert!(clamped.starts_with("HTTP/1.1 200 OK\r\n"));
        let clamped: Value = serde_json::from_str(response_body(&clamped)).unwrap();
        assert_eq!(clamped["level"], "warning");
        assert_eq!(clamped["records"].as_array().unwrap().len(), 2);

        for invalid in [
            "/logs?level=trace",
            "/logs?since=-1",
            "/logs?limit=abc",
            "/logs?format=xml",
            "/logs?unknown=1",
            "/logs?level=info&level=debug",
            "/logs#fragment",
        ] {
            let res = dispatch_memory_request(
                context.clone(),
                &format!("GET {invalid} HTTP/1.1\r\nAuthorization: Bearer secret\r\n\r\n"),
            )
            .await;
            assert!(res.starts_with("HTTP/1.1 400"), "{invalid}: {res}");
        }

        // Missing log bus returns 404.
        let mut no_logs = context.clone();
        no_logs.logs = None;
        let missing = dispatch_memory_request(
            no_logs,
            "GET /logs HTTP/1.1\r\nAuthorization: Bearer secret\r\n\r\n",
        )
        .await;
        assert!(missing.starts_with("HTTP/1.1 404"));

        // Bounded response drops older whole records rather than truncating individual events.
        let big = "a".repeat(8 * 1024);
        tracing::dispatcher::with_default(&filtered, || {
            for index in 0..40_u64 {
                tracing::info!(target: "vole::bulk", index, "{big}");
            }
        });
        let bounded = dispatch_memory_request(
            context,
            "GET /logs?level=info&limit=512 HTTP/1.1\r\nAuthorization: Bearer secret\r\n\r\n",
        )
        .await;
        assert!(bounded.starts_with("HTTP/1.1 200 OK\r\n"));
        let raw_body = response_body(&bounded);
        assert!(raw_body.len() <= MAX_LOGS_JSON_BYTES);
        let parsed: Value = serde_json::from_str(raw_body).unwrap();
        let records = parsed["records"].as_array().unwrap();
        assert!(!records.is_empty());
        assert!(records.len() < 40);
        // Newest complete record is preserved intact without truncation.
        let last = records.last().unwrap();
        assert_eq!(last["fields"]["index"], 39);
        assert_eq!(last["message"].as_str().unwrap().len(), big.len());
    }
}
