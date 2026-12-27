use std::{io, sync::Arc};

use async_trait::async_trait;
use bytes::Bytes;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use crate::{
    config::Socks5OutboundConfig,
    dialer::{Dialer, ResolvedEndpoint},
    dispatch::{BoxStream, DatagramTransport, DispatchError, Dispatcher},
    security::{
        SecurityContext, StandardTlsClient, TLS_RESUMPTION_SESSION_BUDGET, TlsClientOptions,
    },
    session::{Datagram, DatagramSession, Destination, StreamSession},
    socks5::{
        COMMAND_CONNECT, COMMAND_UDP_ASSOCIATE, MAX_UDP_HEADER_SIZE, VERSION, decode_udp_packet,
        encode_address, encode_udp_packet, read_destination,
    },
};

use super::{
    ConnectedStream, DatagramRequest, EstablishContext, OutboundConnector, UpstreamPath,
    server_destination,
};

const AUTH_NO_AUTH: u8 = 0x00;
const AUTH_USERNAME_PASSWORD: u8 = 0x02;
const AUTH_NO_ACCEPTABLE_METHODS: u8 = 0xff;
const USERNAME_PASSWORD_VERSION: u8 = 0x01;
const REPLY_SUCCEEDED: u8 = 0x00;
const REPLY_NOT_ALLOWED: u8 = 0x02;
const REPLY_NETWORK_UNREACHABLE: u8 = 0x03;
const REPLY_HOST_UNREACHABLE: u8 = 0x04;
const REPLY_CONNECTION_REFUSED: u8 = 0x05;
const REPLY_TTL_EXPIRED: u8 = 0x06;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socks5Auth {
    username: String,
    password: String,
}

impl Socks5Auth {
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> io::Result<Self> {
        let username = username.into();
        let password = password.into();
        if !(1..=usize::from(u8::MAX)).contains(&username.len()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SOCKS5 username must contain between 1 and 255 UTF-8 bytes",
            ));
        }
        if !(1..=usize::from(u8::MAX)).contains(&password.len()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SOCKS5 password must contain between 1 and 255 UTF-8 bytes",
            ));
        }
        Ok(Self { username, password })
    }
}

#[derive(Clone)]
pub struct Socks5Outbound {
    server: Destination,
    auth: Option<Socks5Auth>,
    upstream: UpstreamPath,
    tls: Option<StandardTlsClient>,
    #[cfg(feature = "inbound-http")]
    http_reuse_security_static: bool,
}

impl std::fmt::Debug for Socks5Outbound {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Socks5Outbound")
            .field("server", &self.server)
            .field("has_auth", &self.auth.is_some())
            .field("tls", &self.tls.is_some())
            .field("upstream", &self.upstream)
            .finish()
    }
}

impl Socks5Outbound {
    pub fn new(
        config: &Socks5OutboundConfig,
        endpoint: ResolvedEndpoint,
        dialer: Dialer,
    ) -> io::Result<Self> {
        validate_endpoint(config, &endpoint)?;
        Self::new_with_path(config, UpstreamPath::direct(endpoint, dialer))
    }

    pub fn new_with_upstream(
        config: &Socks5OutboundConfig,
        upstream: Arc<dyn OutboundConnector>,
    ) -> io::Result<Self> {
        Self::new_with_path(config, UpstreamPath::proxy(upstream))
    }

    pub fn new_with_path(
        config: &Socks5OutboundConfig,
        upstream: UpstreamPath,
    ) -> io::Result<Self> {
        let security = config.tls.as_ref().map(|_| SecurityContext::new());
        Self::with_shared_security(
            config,
            upstream,
            security.as_ref(),
            TLS_RESUMPTION_SESSION_BUDGET,
            64 * 1024,
        )
    }

    pub(crate) fn with_shared_security(
        config: &Socks5OutboundConfig,
        upstream: UpstreamPath,
        security: Option<&SecurityContext>,
        sessions: usize,
        buffer_limit: usize,
    ) -> io::Result<Self> {
        let auth = match (&config.username, &config.password) {
            (None, None) => None,
            (Some(username), Some(password)) => {
                Some(Socks5Auth::new(username.clone(), password.clone())?)
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "SOCKS5 username and password must be configured together",
                ));
            }
        };
        Ok(Self {
            server: server_destination(&config.address, config.port)?,
            auth,
            upstream,
            #[cfg(feature = "inbound-http")]
            http_reuse_security_static: config.tls.as_ref().is_none_or(|tls| {
                tls.identity
                    .as_ref()
                    .is_none_or(|identity| identity.origin.is_none())
                    && tls.ech.as_ref().is_none_or(|ech| !ech.is_dynamic())
            }),
            tls: config
                .tls
                .as_ref()
                .map(|policy| {
                    StandardTlsClient::with_options(
                        security.ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "SOCKS5 TLS requires security context",
                            )
                        })?,
                        &config.address,
                        TlsClientOptions::from_policy(
                            policy,
                            None,
                            security.ok_or_else(|| {
                                io::Error::new(
                                    io::ErrorKind::InvalidInput,
                                    "SOCKS5 TLS requires security context",
                                )
                            })?,
                        )?,
                        sessions,
                        buffer_limit,
                    )
                })
                .transpose()?,
        })
    }

    async fn connect_control(
        &self,
        upstream: &UpstreamPath,
        session: StreamSession,
        context: &EstablishContext,
    ) -> Result<ConnectedStream, DispatchError> {
        let mut control = upstream
            .connect_server(session, &self.server, context)
            .await?;
        if let Some(tls) = &self.tls {
            control.io = context
                .run_io("SOCKS5 TLS handshake", tls.connect(control.io))
                .await?;
        }
        Ok(control)
    }

    async fn establish_tcp(
        &self,
        upstream: &UpstreamPath,
        session: StreamSession,
        context: &EstablishContext,
    ) -> Result<ConnectedStream, DispatchError> {
        let effective_peer = session.destination.clone();
        let mut control = self
            .connect_control(upstream, session.clone(), context)
            .await?;
        context
            .run("SOCKS5 CONNECT handshake", async {
                negotiate_auth(&mut control.io, self.auth.as_ref()).await?;
                let _bound =
                    request(&mut control.io, COMMAND_CONNECT, &session.destination).await?;
                Ok(())
            })
            .await?;
        Ok(ConnectedStream {
            io: control.io,
            effective_peer,
        })
    }

    async fn establish_udp(
        &self,
        request_parameters: DatagramRequest,
        context: &EstablishContext,
    ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
        let control_session = StreamSession {
            metadata: request_parameters.session.metadata.clone(),
            inbound: request_parameters.session.inbound,
            source: request_parameters.session.source,
            destination: self.server.clone(),
            sniffed_domain: None,
        };
        let mut control = self
            .connect_control(&self.upstream, control_session, context)
            .await?;
        let wildcard = Destination::Ip("0.0.0.0:0".parse().expect("valid wildcard address"));
        let relay = context
            .run("SOCKS5 UDP ASSOCIATE handshake", async {
                negotiate_auth(&mut control.io, self.auth.as_ref()).await?;
                request(&mut control.io, COMMAND_UDP_ASSOCIATE, &wildcard).await
            })
            .await?;
        let relay = normalize_udp_relay(
            relay,
            &control.effective_peer,
            &self.server,
            self.upstream.is_direct(context)?,
        )?;

        let relay = self.upstream.ip4p_datagram_relay(relay, context)?;

        let upstream_limit = request_parameters
            .max_response_payload_size()
            .saturating_add(MAX_UDP_HEADER_SIZE);
        let upstream_request = request_parameters.with_envelope(
            usize::from(MAX_UDP_HEADER_SIZE),
            usize::from(MAX_UDP_HEADER_SIZE),
        );
        let inner = self
            .upstream
            .open_datagram(upstream_request, context)
            .await?;
        Ok(crate::dispatch::bound_datagram(
            Box::new(Socks5DatagramTransport {
                control: control.io,
                inner,
                relay,
                max_response_payload_size: usize::from(
                    request_parameters.max_response_payload_size(),
                ),
                max_wire_response_size: usize::from(upstream_limit),
            }),
            request_parameters.budget(),
        ))
    }
}

#[async_trait]
impl OutboundConnector for Socks5Outbound {
    #[cfg(feature = "inbound-http")]
    fn permits_http_tcp_reuse(&self) -> bool {
        self.http_reuse_security_static && self.upstream.permits_static_http_reuse(&self.server)
    }

    #[cfg(all(feature = "inbound-http", feature = "tun"))]
    fn supports_bound_http_tcp(&self) -> bool {
        self.http_reuse_security_static
    }

    #[cfg(all(feature = "inbound-http", feature = "tun"))]
    fn prepare_bound_http_tcp(
        self: std::sync::Arc<Self>,
        session: StreamSession,
        context: EstablishContext,
    ) -> Option<Box<dyn crate::dispatch::HttpTcpPlan>> {
        if session.inbound != crate::session::InboundKind::Tun || !self.supports_bound_http_tcp() {
            return None;
        }
        let node = self.clone();
        self.upstream
            .prepare_exclusive_http(&self.server, move |upstream| async move {
                node.establish_tcp(&upstream, session, &context)
                    .await
                    .map(|connected| connected.io)
            })
    }

    async fn connect_stream(
        &self,
        session: StreamSession,
        context: &EstablishContext,
    ) -> Result<ConnectedStream, DispatchError> {
        self.establish_tcp(&self.upstream, session, context).await
    }

    async fn open_datagram(
        &self,
        request: DatagramRequest,
        context: &EstablishContext,
    ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
        self.establish_udp(request, context).await
    }
}

#[async_trait]
impl Dispatcher for Socks5Outbound {
    #[cfg(feature = "inbound-http")]
    fn permits_http_tcp_reuse(&self) -> bool {
        OutboundConnector::permits_http_tcp_reuse(self)
    }

    async fn connect_tcp(&self, session: StreamSession) -> Result<BoxStream, DispatchError> {
        OutboundConnector::connect_stream(self, session, &EstablishContext::default())
            .await
            .map(|connected| connected.io)
    }

    async fn open_datagram(
        &self,
        session: DatagramSession,
    ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
        OutboundConnector::open_datagram(
            self,
            DatagramRequest::new(session),
            &EstablishContext::default(),
        )
        .await
    }
}

async fn negotiate_auth(
    stream: &mut BoxStream,
    auth: Option<&Socks5Auth>,
) -> Result<(), DispatchError> {
    let offered = if auth.is_some() {
        AUTH_USERNAME_PASSWORD
    } else {
        AUTH_NO_AUTH
    };
    stream.write_all(&[VERSION, 1, offered]).await?;
    stream.flush().await?;
    let mut selection = [0_u8; 2];
    stream.read_exact(&mut selection).await?;
    if selection[0] != VERSION {
        return Err(protocol_error("SOCKS5 server selected an invalid version"));
    }
    if selection[1] == AUTH_NO_ACCEPTABLE_METHODS {
        return Err(DispatchError::NotAllowed);
    }
    if selection[1] != offered {
        return Err(protocol_error(
            "SOCKS5 server selected an authentication method that was not offered",
        ));
    }

    if let Some(auth) = auth {
        let username_length =
            u8::try_from(auth.username.len()).expect("validated SOCKS5 username length fits u8");
        let password_length =
            u8::try_from(auth.password.len()).expect("validated SOCKS5 password length fits u8");
        let mut request = Vec::with_capacity(3 + auth.username.len() + auth.password.len());
        request.extend_from_slice(&[USERNAME_PASSWORD_VERSION, username_length]);
        request.extend_from_slice(auth.username.as_bytes());
        request.push(password_length);
        request.extend_from_slice(auth.password.as_bytes());
        stream.write_all(&request).await?;
        stream.flush().await?;
        let mut response = [0_u8; 2];
        stream.read_exact(&mut response).await?;
        if response[0] != USERNAME_PASSWORD_VERSION {
            return Err(protocol_error(
                "SOCKS5 username/password response has an invalid version",
            ));
        }
        if response[1] != 0 {
            return Err(DispatchError::NotAllowed);
        }
    }
    Ok(())
}

async fn request(
    stream: &mut BoxStream,
    command: u8,
    destination: &Destination,
) -> Result<Destination, DispatchError> {
    let mut request = Vec::with_capacity(3 + usize::from(MAX_UDP_HEADER_SIZE));
    request.extend_from_slice(&[VERSION, command, 0]);
    encode_address(destination, &mut request).map_err(DispatchError::from)?;
    stream.write_all(&request).await?;
    stream.flush().await?;

    let mut response = [0_u8; 3];
    stream.read_exact(&mut response).await?;
    if response[0] != VERSION || response[2] != 0 {
        return Err(protocol_error("invalid SOCKS5 response header"));
    }
    let bound = read_destination(stream, true).await?;
    match response[1] {
        REPLY_SUCCEEDED => Ok(bound),
        REPLY_NOT_ALLOWED => Err(DispatchError::NotAllowed),
        REPLY_NETWORK_UNREACHABLE => Err(DispatchError::NetworkUnreachable),
        REPLY_HOST_UNREACHABLE => Err(DispatchError::HostUnreachable),
        REPLY_CONNECTION_REFUSED => Err(DispatchError::ConnectionRefused),
        REPLY_TTL_EXPIRED => Err(DispatchError::TimedOut),
        reply => Err(DispatchError::Other(format!(
            "SOCKS5 server rejected the request with reply {reply:#04x}"
        ))),
    }
}

fn normalize_udp_relay(
    relay: Destination,
    control_peer: &Destination,
    server: &Destination,
    direct: bool,
) -> Result<Destination, DispatchError> {
    if relay.port() == 0 {
        return Err(protocol_error("SOCKS5 UDP relay port is zero"));
    }
    let port = relay.port();
    match relay {
        Destination::Ip(address) if address.ip().is_unspecified() => {
            replace_destination_port(control_peer, port)
        }
        Destination::Domain { host, .. } if direct => {
            let same_server = matches!(
                server,
                Destination::Domain { host: server_host, .. }
                    if server_host.eq_ignore_ascii_case(&host)
            );
            if !same_server {
                return Err(DispatchError::HostUnreachable);
            }
            match control_peer {
                Destination::Ip(_) => replace_destination_port(control_peer, port),
                Destination::Domain { .. } => Err(DispatchError::HostUnreachable),
            }
        }
        relay => Ok(relay),
    }
}

fn replace_destination_port(
    destination: &Destination,
    port: u16,
) -> Result<Destination, DispatchError> {
    match destination {
        Destination::Ip(address) => Ok(Destination::Ip(std::net::SocketAddr::new(
            address.ip(),
            port,
        ))),
        Destination::Domain { host, .. } => {
            Destination::domain(host.clone(), port).map_err(DispatchError::from)
        }
    }
}

fn validate_endpoint(config: &Socks5OutboundConfig, endpoint: &ResolvedEndpoint) -> io::Result<()> {
    if endpoint.logical_host != config.address
        || endpoint.port != config.port
        || endpoint.addresses.is_empty()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "resolved endpoint does not match the configured SOCKS5 server",
        ));
    }
    Ok(())
}

fn protocol_error(message: impl Into<String>) -> DispatchError {
    DispatchError::Other(message.into())
}

struct Socks5DatagramTransport {
    control: BoxStream,
    inner: Box<dyn DatagramTransport>,
    relay: Destination,
    max_response_payload_size: usize,
    max_wire_response_size: usize,
}

#[async_trait]
impl DatagramTransport for Socks5DatagramTransport {
    fn supports_shared_destinations(&self) -> bool {
        true
    }

    fn payload_budget(&self, peer: &Destination) -> crate::dispatch::DatagramBudget {
        let Ok(address) = crate::socks5::encoded_address_size(peer) else {
            return crate::dispatch::DatagramBudget::new(0, 0);
        };
        let transmit = address + 3;
        let receive = if matches!(peer, Destination::Domain { .. }) {
            usize::from(MAX_UDP_HEADER_SIZE)
        } else {
            transmit
        };
        self.inner
            .payload_budget(&self.relay)
            .subtract_overhead(transmit, receive)
            .intersect(crate::dispatch::DatagramBudget::new(
                u16::MAX,
                self.max_response_payload_size as u16,
            ))
    }

    async fn send(&mut self, datagram: Datagram) -> Result<(), DispatchError> {
        let packet = encode_udp_packet(&datagram.remote, &datagram.payload, usize::from(u16::MAX))
            .map_err(|error| protocol_error(format!("invalid SOCKS5 UDP request: {error}")))?;
        self.inner
            .send(Datagram {
                remote: self.relay.clone(),
                payload: Bytes::from(packet),
                sniffed_domain: None,
            })
            .await
    }

    async fn receive(&mut self) -> Result<Datagram, DispatchError> {
        loop {
            let mut unexpected_control_data = [0_u8; 1];
            tokio::select! {
                biased;
                control = self.control.read(&mut unexpected_control_data) => {
                    match control {
                        Ok(0) => return Err(protocol_error("SOCKS5 UDP control connection closed")),
                        Ok(_) => return Err(protocol_error("SOCKS5 UDP control connection produced unexpected data")),
                        Err(error) => return Err(DispatchError::from(error)),
                    }
                }
                received = self.inner.receive() => {
                    let received = received?;
                    if !relay_source_matches(&self.relay, &received.remote) {
                        continue;
                    }
                    let (remote, payload) = decode_udp_packet(
                        &received.payload,
                        self.max_wire_response_size,
                    )
                    .map_err(|error| protocol_error(format!("invalid SOCKS5 UDP response: {error}")))?;
                    if payload.len() > self.max_response_payload_size {
                        continue;
                    }
                    return Ok(Datagram {
                        remote,
                        payload: Bytes::copy_from_slice(payload),
                        sniffed_domain: None,
                    });
                }
            }
        }
    }

    async fn close(&mut self) -> Result<(), DispatchError> {
        let inner = self.inner.close().await;
        let control = self.control.shutdown().await.map_err(DispatchError::from);
        inner.and(control)
    }
}

fn relay_source_matches(expected: &Destination, actual: &Destination) -> bool {
    match (expected, actual) {
        (Destination::Ip(_), _) => expected == actual,
        (
            Destination::Domain {
                host: expected_host,
                port: expected_port,
            },
            Destination::Domain {
                host: actual_host,
                port: actual_port,
            },
        ) => expected_port == actual_port && expected_host.eq_ignore_ascii_case(actual_host),
        (Destination::Domain { port, .. }, Destination::Ip(address)) => *port == address.port(),
    }
}

#[cfg(test)]
#[path = "socks5_tests.rs"]
mod tests;
