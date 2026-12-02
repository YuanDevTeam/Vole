use std::io;
#[cfg(all(target_vendor = "apple", feature = "inbound-http", feature = "tun"))]
use std::sync::Arc;

use crate::outbound::owned_stream::OwnedStream;
use async_trait::async_trait;
use tokio::io::AsyncWriteExt;
use tokio_util::sync::CancellationToken;

use crate::{
    config::{TrojanOutboundConfig, TrojanTransport},
    dispatch::{BoxStream, DatagramTransport, DispatchError},
    outbound::{
        ConnectedStream, DatagramRequest, EstablishContext, OutboundConnector, UpstreamPath,
        server_destination,
    },
    security::{SecurityClient, SecurityContext, TLS_RESUMPTION_SESSION_BUDGET},
    session::{Destination, StreamSession},
    transport::{GrpcPool, WebSocketOptions, connect_websocket},
};

#[cfg(all(target_vendor = "apple", feature = "inbound-http", feature = "tun"))]
use crate::{
    dispatch::{HttpTcpPlan, HttpTcpReuseKey},
    outbound::connector::BoundHttpTcpPlan,
    session::InboundKind,
};

use super::{TrojanAuth, TrojanCommand, TrojanDatagram};

pub struct TrojanOutbound {
    server: Destination,
    upstream: UpstreamPath,
    auth: TrojanAuth,
    security: SecurityClient,
    cancellation: CancellationToken,
    transport: Transport,
}

enum Transport {
    Tcp,
    WebSocket(Box<WebSocketOptions>),
    Grpc { uri: String, pool: GrpcPool },
}

impl std::fmt::Debug for TrojanOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrojanOutbound").finish_non_exhaustive()
    }
}

impl TrojanOutbound {
    pub fn new_with_path(
        config: &TrojanOutboundConfig,
        upstream: UpstreamPath,
    ) -> io::Result<Self> {
        Self::with_shared_security(
            config,
            upstream,
            &SecurityContext::new(),
            TLS_RESUMPTION_SESSION_BUDGET,
            64 * 1024,
        )
    }

    pub(crate) fn with_shared_security(
        config: &TrojanOutboundConfig,
        upstream: UpstreamPath,
        security: &SecurityContext,
        resumption_sessions: usize,
        buffer_limit: usize,
    ) -> io::Result<Self> {
        Ok(Self {
            transport: match &config.transport {
                TrojanTransport::Tcp => Transport::Tcp,
                TrojanTransport::WebSocket { .. } => Transport::WebSocket(Box::new(
                    config
                        .transport
                        .websocket_options()?
                        .expect("WebSocket config"),
                )),
                TrojanTransport::Grpc { uri, options } => Transport::Grpc {
                    uri: uri.clone(),
                    pool: GrpcPool::duplex_client_first(options.clone()),
                },
            },
            server: server_destination(&config.address, config.port)?,
            upstream,
            auth: TrojanAuth::new(&config.password)?,
            security: SecurityClient::from_security_with_context(
                &config.security,
                security,
                resumption_sessions,
                buffer_limit,
            )?,
            cancellation: CancellationToken::new(),
        })
    }

    async fn connect_tls(
        &self,
        upstream: &UpstreamPath,
        session: StreamSession,
        context: &EstablishContext,
    ) -> Result<BoxStream, DispatchError> {
        let raw = upstream
            .connect_server(session, &self.server, context)
            .await?;
        context
            .run_io(
                "Trojan TLS handshake",
                self.security.connect_with_context(raw.io, context),
            )
            .await
    }

    async fn connect_on(
        &self,
        upstream: &UpstreamPath,
        session: StreamSession,
        command: TrojanCommand,
        context: &EstablishContext,
    ) -> Result<BoxStream, DispatchError> {
        // timeout_at may poll an immediately-ready future before its timer.
        // A previously expired chain deadline must not even create a socket.
        if tokio::time::Instant::now() >= context.deadline() {
            return Err(DispatchError::TimedOut);
        }
        let request = self.auth.request(command, &session.destination)?;
        tokio::select! {
            biased;
            () = self.cancellation.cancelled() => Err(DispatchError::NotAllowed),
            connected = async {
                let token = self.cancellation.child_token();
                let setup_guard = token.clone().drop_guard();
                let stream = if let Transport::Grpc { uri, pool } = &self.transport {
                    pool.open(uri, context.deadline(), || async {
                        self.connect_tls(upstream, session, context).await.map_err(io::Error::other)
                    }).await?
                } else {
                    let stream = self.connect_tls(upstream, session, context).await?;
                    if let Transport::WebSocket(options) = &self.transport {
                        context.run_io("Trojan WebSocket upgrade",connect_websocket(stream,options,&request,context.deadline())).await?
                    } else { stream }
                };
                let mut stream = OwnedStream::new(stream, token);
                setup_guard.disarm();
                if !matches!(self.transport,Transport::WebSocket(_)) {
                    context.run_io("Trojan request header", async {
                    stream.write_all(&request).await?;
                    stream.flush().await
                    }).await?;
                }
                Ok(Box::new(stream) as BoxStream)
            } => connected,
        }
    }
}

#[async_trait]
impl OutboundConnector for TrojanOutbound {
    #[cfg(feature = "inbound-http")]
    fn permits_http_tcp_reuse(&self) -> bool {
        !self.cancellation.is_cancelled()
            && self.security.permits_static_http_reuse()
            && self.upstream.permits_static_http_reuse(&self.server)
    }

    #[cfg(all(target_vendor = "apple", feature = "inbound-http", feature = "tun"))]
    fn prepare_bound_http_tcp(
        self: Arc<Self>,
        session: StreamSession,
        context: EstablishContext,
    ) -> Option<Box<dyn HttpTcpPlan>> {
        if session.inbound != InboundKind::Tun
            || self.cancellation.is_cancelled()
            || !matches!(self.transport, Transport::Tcp | Transport::WebSocket(_))
            || !self.security.permits_static_tls_http_reuse()
        {
            return None;
        }
        let (upstream, binding) = self.upstream.bind_for_http_reuse(&self.server)?;
        Some(Box::new(BoundHttpTcpPlan::new(
            HttpTcpReuseKey::new(binding),
            move || async move {
                self.connect_on(&upstream, session, TrojanCommand::Tcp, &context)
                    .await
            },
        )))
    }

    async fn connect_stream(
        &self,
        session: StreamSession,
        context: &EstablishContext,
    ) -> Result<ConnectedStream, DispatchError> {
        let effective_peer = session.destination.clone();
        Ok(ConnectedStream {
            io: self
                .connect_on(&self.upstream, session, TrojanCommand::Tcp, context)
                .await?,
            effective_peer,
        })
    }

    async fn open_datagram(
        &self,
        request: DatagramRequest,
        context: &EstablishContext,
    ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
        // UDP destinations live in individual frames, not this request header.
        let session = StreamSession {
            metadata: request.session.metadata.clone(),
            inbound: request.session.inbound,
            source: request.session.source,
            destination: Destination::Ip(std::net::SocketAddr::from(([0, 0, 0, 0], 1))),
            sniffed_domain: None,
        };
        let stream = self
            .connect_on(&self.upstream, session, TrojanCommand::Udp, context)
            .await?;
        Ok(crate::dispatch::bound_datagram(
            Box::new(TrojanDatagram::new(stream, request.budget())),
            request.budget(),
        ))
    }

    fn begin_shutdown(&self) {
        self.cancellation.cancel();
        if let Transport::Grpc { pool, .. } = &self.transport {
            pool.begin_shutdown();
        }
    }
    async fn shutdown(&self) {
        self.begin_shutdown();
        if let Transport::Grpc { pool, .. } = &self.transport {
            pool.shutdown().await;
        }
    }
}

impl Drop for TrojanOutbound {
    fn drop(&mut self) {
        self.cancellation.cancel();
    }
}

#[cfg(all(
    test,
    target_vendor = "apple",
    feature = "inbound-http",
    feature = "tun"
))]
mod bound_http_tests {
    use super::*;
    use crate::{
        config::{Config, EgressOptions, ProxyProtocol, SecurityConfig},
        dialer::Dialer,
        session::InboundMetadata,
    };

    #[test]
    fn apple_bound_plan_requires_live_trojan_tcp_or_websocket_tls() {
        let dialer = Dialer::default().with_egress(&EgressOptions {
            interface: Some("lo0".into()),
            ..Default::default()
        });
        let outbound = |config| {
            Arc::new(
                TrojanOutbound::new_with_path(
                    &config,
                    UpstreamPath::LazyDirect {
                        dialer: dialer.clone(),
                    },
                )
                .unwrap(),
            )
        };
        let config = |network| {
            let yaml = format!(
                "proxies: [{{name: edge, type: trojan, server: 192.0.2.10, port: 443, \
                 password: synthetic, network: {network}}}]"
            );
            let ProxyProtocol::Trojan(config) = Config::parse_yaml(yaml.as_bytes())
                .unwrap()
                .proxies
                .remove(0)
                .protocol
            else {
                unreachable!()
            };
            config
        };
        let session = StreamSession {
            inbound: InboundKind::Tun,
            source: "198.18.0.2:31000".parse().unwrap(),
            destination: Destination::Ip("192.0.2.20:443".parse().unwrap()),
            metadata: InboundMetadata::new(443),
            sniffed_domain: None,
        };
        let plan = |node: &Arc<TrojanOutbound>| {
            node.clone()
                .prepare_bound_http_tcp(session.clone(), EstablishContext::default())
        };

        for network in [
            "tcp",
            "ws",
            "ws, ws-opts: {v2ray-http-upgrade: true}",
            "ws, ws-opts: {v2ray-http-upgrade: true, v2ray-http-upgrade-fast-open: true}",
        ] {
            let node = outbound(config(network));
            let first = plan(&node).unwrap();
            let second = plan(&node).unwrap();
            assert!(first.reuse_key().unwrap().same(second.reuse_key().unwrap()));
            node.begin_shutdown();
            assert!(plan(&node).is_none());
        }
        assert!(plan(&outbound(config("grpc"))).is_none());
        let mut plain = config("tcp");
        plain.security = SecurityConfig::None;
        assert!(plan(&outbound(plain)).is_none());
    }
}
