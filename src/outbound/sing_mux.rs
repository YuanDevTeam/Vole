//! Node-owned sing-mux adapter over any normal protocol connector.
use super::{ConnectedStream, DatagramRequest, EstablishContext, OutboundConnector};
use crate::{
    config::SingMuxConfig,
    dispatch::{DatagramTransport, DispatchError},
    session::{Destination, InboundKind, StreamSession},
    transport::sing_mux::{Pool, SuppliedStream, datagram::DatagramIo},
};
use async_trait::async_trait;
use std::{io, sync::Arc};
use tokio_util::sync::CancellationToken;

#[cfg(all(
    any(target_vendor = "apple", target_os = "linux"),
    feature = "inbound-http",
    feature = "tun",
    feature = "outbound-vless"
))]
use crate::config::SingMuxProtocol;
#[cfg(all(
    any(
        all(
            any(target_vendor = "apple", target_os = "linux"),
            feature = "outbound-vless"
        ),
        all(windows, feature = "windows-uwp")
    ),
    feature = "inbound-http",
    feature = "tun"
))]
use crate::{
    dispatch::{HttpTcpPlan, HttpTcpReuseKey},
    transport::sing_mux::{BoundMuxPath, CarrierProof},
};

pub struct SingMuxConnector {
    inner: Arc<dyn OutboundConnector>,
    pool: Pool,
    cancellation: CancellationToken,
    tracking: Option<Tracking>,
    #[cfg(target_os = "linux")]
    capture_tcp: bool,
}
struct Tracking {
    registry: Arc<crate::connections::Registry>,
    chain: Arc<str>,
    providers: Vec<Arc<str>>,
}
impl std::fmt::Debug for SingMuxConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingMuxConnector").finish_non_exhaustive()
    }
}
impl SingMuxConnector {
    /// Wrap an inner node with normalized, enabled smux options.
    pub fn new(inner: Arc<dyn OutboundConnector>, options: SingMuxConfig) -> Self {
        let mut pool = Pool::new(options);
        pool.set_carrier_writes(inner.carrier_writes());
        Self {
            inner,
            pool,
            cancellation: CancellationToken::new(),
            tracking: None,
            #[cfg(target_os = "linux")]
            capture_tcp: false,
        }
    }
    // Memory transports stand in for the configured physical writer in codec tests.
    #[cfg(all(test, feature = "outbound-vless"))]
    pub(crate) fn with_test_carrier_writes(mut self, proxy: &crate::config::ProxyConfig) -> Self {
        if let crate::config::ProxyProtocol::Vless(config) = &proxy.protocol {
            self.pool
                .set_carrier_writes(crate::outbound::CarrierWrites::for_vless(config));
        }
        self
    }
    #[cfg(all(windows, feature = "outbound-vless"))]
    pub(crate) fn with_winrt_h2mux_tuning(mut self, enabled: bool) -> Self {
        self.pool.winrt_h2mux_tuning = enabled;
        self
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn with_physical_tcp_control(mut self, proxy: &crate::config::ProxyConfig) -> Self {
        self.capture_tcp = self.pool.brutal_enabled() && exclusive_tcp(proxy);
        self
    }
    pub(crate) fn with_tracking(
        mut self,
        diagnostics: &crate::routing::diagnostics::Diagnostics,
        name: &str,
    ) -> Self {
        let chain = diagnostics.text(name);
        self.tracking = Some(Tracking {
            registry: diagnostics.connections.clone(),
            providers: diagnostics.providers(std::slice::from_ref(&chain)),
            chain,
        });
        self
    }
    #[cfg(all(
        windows,
        feature = "windows-uwp",
        feature = "inbound-http",
        feature = "tun"
    ))]
    fn captures_winrt_mux_origin(&self, inbound: InboundKind) -> bool {
        #[cfg(feature = "outbound-vless")]
        {
            inbound == InboundKind::Tun && self.inner.can_capture_winrt_mux_origin()
        }
        #[cfg(not(feature = "outbound-vless"))]
        {
            let _ = inbound;
            false
        }
    }

    #[cfg(all(
        any(
            all(target_vendor = "apple", feature = "outbound-vless"),
            all(windows, feature = "windows-uwp")
        ),
        feature = "inbound-http",
        feature = "tun"
    ))]
    fn prepare_bound_carrier(
        &self,
        session: &StreamSession,
        context: &EstablishContext,
    ) -> Option<(BoundMuxPath, Box<dyn HttpTcpPlan>)> {
        if session.inbound != InboundKind::Tun {
            return None;
        }
        #[cfg(target_vendor = "apple")]
        {
            if self.pool.warm_http_protocol() != Some(SingMuxProtocol::H2Mux) {
                return None;
            }
            let peer = self
                .inner
                .bound_sing_mux_http_peer(SingMuxProtocol::H2Mux)?;
            let plan = self
                .inner
                .clone()
                .prepare_bound_http_tcp(session.clone(), context.clone())?;
            // Both lookups must name the same interface generation.
            plan.reuse_key()?
                .same(&HttpTcpReuseKey::new(peer))
                .then_some((BoundMuxPath::NativeH2Mux(peer), plan))
        }
        #[cfg(windows)]
        {
            if self.captures_winrt_mux_origin(session.inbound)
                || !self.inner.supports_bound_http_tcp()
            {
                return None;
            }
            let plan = self
                .inner
                .clone()
                .prepare_bound_http_tcp(session.clone(), context.clone())?;
            let key = plan.reuse_key()?.clone();
            Some((BoundMuxPath::Key(key), plan))
        }
    }
    async fn connect(
        &self,
        mut session: StreamSession,
        context: &EstablishContext,
    ) -> io::Result<SuppliedStream> {
        session.destination = Destination::domain("sp.mux.sing-box.arpa", 444)?;
        session.sniffed_domain = None;
        let source = session.source;
        #[cfg(feature = "outbound-vless")]
        let h3_capture = {
            #[cfg(all(
                windows,
                feature = "windows-uwp",
                feature = "inbound-http",
                feature = "tun"
            ))]
            let prove_winrt_origin = self.captures_winrt_mux_origin(session.inbound);
            #[cfg(not(all(
                windows,
                feature = "windows-uwp",
                feature = "inbound-http",
                feature = "tun"
            )))]
            let prove_winrt_origin = false;
            (self.pool.captures_h3_udp() || prove_winrt_origin).then(|| {
                let capture = crate::transport::xhttp::UdpAssociationCapture::default();
                #[cfg(windows)]
                let mut capture = capture;
                #[cfg(windows)]
                {
                    capture.winrt_h2mux_tuning = session.inbound == InboundKind::Tun
                        && self.pool.captures_h3_udp()
                        && self.pool.winrt_h2mux_tuning;
                }
                #[cfg(all(
                    windows,
                    feature = "windows-uwp",
                    feature = "inbound-http",
                    feature = "tun"
                ))]
                {
                    capture.prove_winrt_origin = prove_winrt_origin;
                }
                #[cfg(any(target_os = "linux", target_vendor = "apple"))]
                if session.inbound == InboundKind::Tun && !self.pool.brutal_enabled() {
                    return capture.with_short_tun_packet_up_delay();
                }
                capture
            })
        };
        #[cfg(all(
            any(target_vendor = "apple", target_os = "linux"),
            feature = "inbound-http",
            feature = "tun",
            feature = "outbound-vless"
        ))]
        let h3_capture = h3_capture.or_else(|| {
            if session.inbound != InboundKind::Tun
                || self.pool.warm_http_protocol() != Some(SingMuxProtocol::Smux)
            {
                return None;
            }
            self.inner
                .bound_sing_mux_http_peer(SingMuxProtocol::Smux)
                .map(crate::transport::xhttp::UdpAssociationCapture::for_bound_smux)
        });
        #[cfg(feature = "outbound-vless")]
        let h3_context = h3_capture
            .as_ref()
            .map(|capture| context.capture_h3_udp(capture.clone()));
        #[cfg(feature = "outbound-vless")]
        let context = h3_context.as_ref().unwrap_or(context);
        #[cfg(target_os = "linux")]
        let capture = self
            .capture_tcp
            .then(crate::dialer::tcp_control::Capture::default);
        #[cfg(target_os = "linux")]
        let captured_context = capture
            .as_ref()
            .map(|capture| context.capture_tcp_control(capture.clone()));
        #[cfg(target_os = "linux")]
        let context = captured_context.as_ref().unwrap_or(context);
        #[cfg(all(
            any(
                all(target_vendor = "apple", feature = "outbound-vless"),
                all(windows, feature = "windows-uwp")
            ),
            feature = "inbound-http",
            feature = "tun"
        ))]
        let bound_plan = self.prepare_bound_carrier(&session, context);
        // Keep the Linux TCP control capture (including Brutal) on the normal
        // connect path. Admission also checks the physical lease it recorded.
        #[cfg(all(
            target_os = "linux",
            feature = "inbound-http",
            feature = "tun",
            feature = "outbound-vless"
        ))]
        let bound_http = if session.inbound == InboundKind::Tun
            && self.pool.warm_http_protocol() == Some(SingMuxProtocol::H2Mux)
        {
            self.inner
                .bound_sing_mux_http_peer(SingMuxProtocol::H2Mux)
                .map(BoundMuxPath::NativeH2Mux)
        } else {
            None
        };
        let connect = || async move {
            self.inner
                .connect_stream(session, context)
                .await
                .map(|connected| connected.io)
                .map_err(io::Error::other)
        };
        #[cfg(all(
            any(
                all(target_vendor = "apple", feature = "outbound-vless"),
                all(windows, feature = "windows-uwp")
            ),
            feature = "inbound-http",
            feature = "tun"
        ))]
        let (raw, bound_http) = match bound_plan {
            Some((path, plan)) => (plan.connect().await.map_err(io::Error::other)?, Some(path)),
            None => (connect().await?, None),
        };
        #[cfg(not(all(
            any(
                all(target_vendor = "apple", feature = "outbound-vless"),
                all(windows, feature = "windows-uwp")
            ),
            feature = "inbound-http",
            feature = "tun"
        )))]
        let raw = connect().await?;
        let io = match &self.tracking {
            None => raw,
            Some(tracking) => tracking
                .registry
                .open_inner(crate::connections::ConnectionInfo {
                    direct: false,
                    metadata: crate::connections::ConnectionMetadata {
                        network: "tcp",
                        inbound_type: "Inner",
                        source,
                        destination_ip: None,
                        destination_port: 444,
                        host: Arc::from("sp.mux.sing-box.arpa"),
                        dns_mode: "normal",
                        sniff_host: Arc::from(""),
                        process: Default::default(),
                        original: None,
                    },
                    chains: vec![tracking.chain.clone()],
                    provider_chains: tracking.providers.clone(),
                    rule: "",
                    rule_payload: Arc::from(""),
                    dns_path: Vec::new(),
                })
                .stream(raw),
        };
        #[cfg(all(
            any(target_vendor = "apple", target_os = "linux"),
            feature = "inbound-http",
            feature = "tun",
            feature = "outbound-vless"
        ))]
        let bound_http = {
            let smux_path = h3_capture
                .as_ref()
                .and_then(|capture| capture.take_bound_smux())
                .map(BoundMuxPath::H3Smux);
            bound_http.or(smux_path)
        };
        Ok(SuppliedStream {
            io,
            #[cfg(target_os = "linux")]
            control: capture.and_then(|capture| capture.finish()),
            #[cfg(feature = "outbound-vless")]
            h3_udp: h3_capture.as_ref().and_then(|capture| capture.take()),
            #[cfg(all(
                any(
                    all(
                        any(target_vendor = "apple", target_os = "linux"),
                        feature = "outbound-vless"
                    ),
                    all(windows, feature = "windows-uwp")
                ),
                feature = "inbound-http",
                feature = "tun"
            ))]
            bound_http,
        })
    }
}
#[cfg(target_os = "linux")]
fn exclusive_tcp(proxy: &crate::config::ProxyConfig) -> bool {
    use crate::config::{
        ProxyProtocol, ShadowsocksPlugin, StreamTransport, TrojanTransport, VlessTransport,
    };
    if proxy.mptcp {
        return false;
    }
    match &proxy.protocol {
        ProxyProtocol::Http(_) | ProxyProtocol::Socks5(_) => true,
        ProxyProtocol::Vless(config) => matches!(
            &config.transport,
            VlessTransport::Stream(StreamTransport::Tcp | StreamTransport::WebSocket { .. })
        ),
        ProxyProtocol::Vmess(config) => matches!(
            &config.transport,
            StreamTransport::Tcp | StreamTransport::WebSocket { .. }
        ),
        ProxyProtocol::Trojan(config) => matches!(
            &config.transport,
            TrojanTransport::Tcp | TrojanTransport::WebSocket { .. }
        ),
        ProxyProtocol::Shadowsocks(config) => !matches!(
            &config.plugin,
            Some(ShadowsocksPlugin::WebSocket { mux: true, .. })
        ),
        _ => false,
    }
}
#[async_trait]
impl OutboundConnector for SingMuxConnector {
    #[cfg(feature = "inbound-http")]
    fn permits_http_tcp_reuse(&self) -> bool {
        !self.cancellation.is_cancelled() && self.inner.permits_http_tcp_reuse()
    }

    #[cfg(all(
        any(
            all(
                any(target_vendor = "apple", target_os = "linux"),
                feature = "outbound-vless"
            ),
            all(windows, feature = "windows-uwp")
        ),
        feature = "inbound-http",
        feature = "tun"
    ))]
    fn supports_bound_http_tcp(&self) -> bool {
        if self.cancellation.is_cancelled() {
            return false;
        }
        #[cfg(any(target_vendor = "apple", target_os = "linux"))]
        {
            self.pool.warm_http_protocol().is_some()
        }
        #[cfg(windows)]
        {
            self.captures_winrt_mux_origin(InboundKind::Tun) || self.inner.supports_bound_http_tcp()
        }
    }

    #[cfg(all(
        any(
            all(
                any(target_vendor = "apple", target_os = "linux"),
                feature = "outbound-vless"
            ),
            all(windows, feature = "windows-uwp")
        ),
        feature = "inbound-http",
        feature = "tun"
    ))]
    fn prepare_bound_http_tcp(
        self: Arc<Self>,
        session: StreamSession,
        context: EstablishContext,
    ) -> Option<Box<dyn HttpTcpPlan>> {
        if session.inbound != InboundKind::Tun || !self.supports_bound_http_tcp() {
            return None;
        }
        #[cfg(any(target_vendor = "apple", target_os = "linux"))]
        let (protocol, carrier) = {
            let protocol = self.pool.warm_http_protocol()?;
            let peer = self.inner.bound_sing_mux_http_peer(protocol)?;
            (protocol, self.pool.warm_http_carrier(peer)?)
        };
        #[cfg(windows)]
        let carrier = self.pool.winrt_http_carrier()?;
        match carrier.proof.clone() {
            #[cfg(any(target_vendor = "apple", target_os = "linux"))]
            CarrierProof::Interface(peer) => {
                let key = HttpTcpReuseKey::new(carrier.clone());
                Some(Box::new(super::connector::BoundHttpTcpPlan::new(
                    key,
                    move || async move {
                        if self.inner.bound_sing_mux_http_peer(protocol) != Some(peer) {
                            return Err(DispatchError::NotAllowed);
                        }
                        self.pool
                            .open_warm_http(&session.destination, context.deadline(), &carrier)
                            .await
                            .map_err(DispatchError::from)
                    },
                )))
            }
            #[cfg(all(windows, feature = "outbound-vless"))]
            CarrierProof::WinrtH3 { route, .. } => {
                let key = HttpTcpReuseKey::new(carrier.clone())
                    .with_winrt_revocation(route.cancellation());
                Some(Box::new(super::connector::BoundHttpTcpPlan::new(
                    key,
                    move || async move {
                        route
                            .connect_http(async {
                                self.pool
                                    .open_warm_http(
                                        &session.destination,
                                        context.deadline(),
                                        &carrier,
                                    )
                                    .await
                                    .map_err(DispatchError::from)
                            })
                            .await
                    },
                )))
            }
            #[cfg(windows)]
            CarrierProof::WinrtBound { key, cancel } => {
                let current = self
                    .inner
                    .clone()
                    .prepare_bound_http_tcp(session.clone(), context.clone())?;
                if !current.reuse_key()?.same(&key) {
                    return None;
                }
                let plan_key = key
                    .clone()
                    .with_winrt_carrier(carrier.generation.clone(), &cancel);
                Some(Box::new(super::connector::BoundHttpTcpPlan::new(
                    plan_key,
                    move || async move {
                        let verify = || -> Result<(), DispatchError> {
                            if cancel.is_cancelled() {
                                return Err(DispatchError::NotAllowed);
                            }
                            let current = self
                                .inner
                                .clone()
                                .prepare_bound_http_tcp(session.clone(), context.clone())
                                .ok_or(DispatchError::NotAllowed)?;
                            current
                                .reuse_key()
                                .is_some_and(|now| now.same(&key))
                                .then_some(())
                                .ok_or(DispatchError::NotAllowed)
                        };
                        verify()?;
                        let io = self
                            .pool
                            .open_warm_http(&session.destination, context.deadline(), &carrier)
                            .await
                            .map_err(DispatchError::from)?;
                        verify()?;
                        Ok(io)
                    },
                )))
            }
        }
    }

    async fn connect_stream(
        &self,
        session: StreamSession,
        context: &EstablishContext,
    ) -> Result<ConnectedStream, DispatchError> {
        if tokio::time::Instant::now() >= context.deadline() {
            return Err(DispatchError::TimedOut);
        }
        let effective_peer = session.destination.clone();
        let (io, _) = self
            .pool
            .open(&effective_peer, false, context.deadline(), || {
                self.connect(session, context)
            })
            .await?;
        Ok(ConnectedStream { io, effective_peer })
    }
    async fn open_datagram(
        &self,
        request: DatagramRequest,
        context: &EstablishContext,
    ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
        if tokio::time::Instant::now() >= context.deadline() {
            return Err(DispatchError::TimedOut);
        }
        tokio::select! { biased;
            ()=self.cancellation.cancelled()=>Err(DispatchError::NotAllowed),
            result=async {
                if self.pool.only_tcp() { return self.inner.open_datagram(request, context).await; }
                let target = Destination::domain("sp.mux.sing-box.arpa", 444)?;
                let session = StreamSession { metadata:request.session.metadata.clone(), inbound:request.session.inbound, source:request.session.source, destination:target.clone(), sniffed_domain:None };
                let (io, buffers) = self
                    .pool
                    .open(&target, true, context.deadline(), || self.connect(session, context))
                    .await?;
                #[cfg(all(target_os = "linux", feature = "outbound-vless"))]
                let (io, buffers) = if request.session.inbound == InboundKind::Tun && buffers.can_batch_h3_udp() {
                    self.pool.batch_udp_upload(io, buffers)?
                } else {
                    (io, buffers)
                };
                let transport = DatagramIo::new(io,request.budget(),context.resolution(),context.deadline(),self.cancellation.clone());
                let transport = if self.pool.autonomous_writes() { transport.with_autonomous_writes() } else { transport };
                let transport =
                    transport.with_buffers(buffers, request.session.inbound == InboundKind::Tun);
                Ok(crate::dispatch::bound_datagram(Box::new(transport),request.budget()))
            }=>result,
        }
    }
    fn begin_shutdown(&self) {
        self.cancellation.cancel();
        self.pool.begin_stop();
        self.inner.begin_shutdown();
    }
    async fn shutdown(&self) {
        self.begin_shutdown();
        self.pool.stop().await;
        self.inner.shutdown().await;
    }
}
impl Drop for SingMuxConnector {
    fn drop(&mut self) {
        self.begin_shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        dispatch::{DatagramBudget, DatagramTransport},
        resources::observation::{ResourceKind, ResourceProbe},
        session::{DatagramSession, InboundKind},
    };
    use std::sync::Mutex;
    use tokio::io::AsyncReadExt;
    use tokio::{sync::Notify, time::Instant};

    #[cfg(all(target_os = "linux", feature = "outbound-vless"))]
    #[test]
    fn brutal_physical_control_requires_exclusive_non_mptcp_transport() {
        for (network, extra, allowed) in [
            ("tcp", "", true),
            ("ws", "", true),
            ("grpc", "", false),
            ("xhttp", "", false),
            ("tcp", "mptcp: true", false),
        ] {
            let yaml = format!(
                "mixed-port: 1080\nproxies:\n- name: edge\n  type: vless\n  server: 192.0.2.1\n  port: 443\n  uuid: 07070707-0707-0707-0707-070707070707\n  network: {network}\n  {extra}\nrules: ['MATCH,edge']\n"
            );
            let config = crate::config::Config::parse_yaml(yaml.as_bytes()).unwrap();
            assert_eq!(
                exclusive_tcp(&config.proxies[0]),
                allowed,
                "{network}, {extra}"
            );
        }
    }

    #[cfg(feature = "outbound-vless")]
    #[test]
    fn autonomous_capability_keeps_smux_and_requires_packet_up_for_h2mux() {
        for (network, protocol, mode, padding, encryption, expected) in [
            ("xhttp", "smux", "packet-up", false, false, true),
            ("xhttp", "smux", "stream-one", false, false, true),
            ("xhttp", "smux", "stream-up", false, false, true),
            ("tcp", "smux", "packet-up", false, false, false),
            ("xhttp", "h2mux", "packet-up", false, false, true),
            ("xhttp", "h2mux", "stream-one", false, false, false),
            ("xhttp", "h2mux", "stream-up", false, false, false),
            ("xhttp", "yamux", "packet-up", false, false, false),
            ("xhttp", "smux", "packet-up", true, false, false),
            ("xhttp", "smux", "packet-up", false, true, false),
            ("xhttp", "h2mux", "packet-up", true, false, false),
            ("xhttp", "h2mux", "packet-up", false, true, false),
        ] {
            let yaml = format!(
                "mixed-port: 1080\nproxies:\n- name: edge\n  type: vless\n  server: 192.0.2.1\n  port: 443\n  uuid: 07070707-0707-4707-8707-070707070707\n  network: {network}\n  smux: {{enabled: true, protocol: {protocol}, padding: {padding}}}\nrules: ['MATCH,DIRECT']\n"
            );
            let yaml = if network == "xhttp" {
                yaml.replace(
                    "  smux:",
                    &format!("  xhttp-opts: {{mode: {mode}}}\n  smux:"),
                )
            } else {
                yaml
            };
            let mut config = crate::config::Config::parse_yaml(yaml.as_bytes()).unwrap();
            let proxy = &mut config.proxies[0];
            if encryption {
                let crate::config::ProxyProtocol::Vless(config) = &mut proxy.protocol else {
                    panic!("VLESS test node");
                };
                config.encryption =
                    crate::config::VlessEncryption::MlKem768X25519Plus(String::new());
            }
            let inner = Arc::new(MuxPeer {
                calls: Mutex::default(),
                tasks: Mutex::default(),
                probe: ResourceProbe::default(),
            });
            let node = SingMuxConnector::new(inner, proxy.smux.as_ref().unwrap().clone())
                .with_test_carrier_writes(proxy);
            if protocol == "yamux" {
                assert!(!node.pool.captures_h3_udp());
            }
            assert_eq!(
                node.pool.autonomous_writes(),
                expected,
                "{network}/{protocol}, padding={padding}, encryption={encryption}"
            );
        }
    }

    struct MuxPeer {
        calls: Mutex<Vec<(StreamSession, Instant)>>,
        tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
        probe: ResourceProbe,
    }
    #[async_trait]
    impl OutboundConnector for MuxPeer {
        async fn connect_stream(
            &self,
            session: StreamSession,
            context: &EstablishContext,
        ) -> Result<ConnectedStream, DispatchError> {
            self.calls
                .lock()
                .unwrap()
                .push((session.clone(), context.deadline()));
            let (raw, mut peer) = tokio::io::duplex(65536);
            self.tasks.lock().unwrap().push(tokio::spawn(async move {
                let mut handshake = [0; 2];
                peer.read_exact(&mut handshake).await.unwrap();
                assert_eq!(handshake, [0, 2]);
                let mut connection = h2::server::handshake(peer).await.unwrap();
                let mut streams = Vec::new();
                while let Some(Ok((request, mut reply))) = connection.accept().await {
                    assert_eq!(request.method(), "CONNECT");
                    let mut output = reply.send_response(http::Response::new(()), false).unwrap();
                    output
                        .send_data(bytes::Bytes::from_static(b"\x00x"), false)
                        .unwrap();
                    streams.push((request, output));
                }
            }));
            Ok(ConnectedStream {
                io: Box::new(raw),
                effective_peer: session.destination,
            })
        }
        async fn open_datagram(
            &self,
            _request: DatagramRequest,
            _context: &EstablishContext,
        ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
            panic!("mux UDP must use inner TCP rather than native UDP");
        }
        async fn shutdown(&self) {
            // The wrapper must join its driver before releasing the supplied IO owner.
            assert_eq!(self.probe.snapshot().current(ResourceKind::Task), 0);
            let tasks = std::mem::take(&mut *self.tasks.lock().unwrap());
            for task in tasks {
                task.await.unwrap();
            }
        }
    }

    #[tokio::test]
    async fn shared_wrapper_preserves_logical_peer_and_joins_mux_before_inner() {
        let probe = ResourceProbe::default();
        probe
            .scope(async {
                let inner = Arc::new(MuxPeer {
                    calls: Mutex::default(),
                    tasks: Mutex::default(),
                    probe: probe.clone(),
                });
                let registry = Arc::new(crate::connections::Registry::default());
                let config = crate::config::Config::parse_yaml(b"mixed-port: 1080\nproxies: [{name: edge, type: socks5, server: 192.0.2.1, port: 1080}]\nrules: ['MATCH,DIRECT']\n").unwrap();
                let rules = crate::routing::RuleSet::compile(config.rules.clone()).unwrap();
                let diagnostics = crate::routing::diagnostics::Diagnostics::new(&config, &rules, registry.clone());
                let node = SingMuxConnector::new(
                    inner.clone(),
                    SingMuxConfig {
                        enabled: true,
                        max_connections: 1,
                        statistic: true,
                        ..Default::default()
                    },
                ).with_tracking(&diagnostics, "edge");
                let session = StreamSession {
                    metadata: crate::session::InboundMetadata {
                        local_port: 1080,
                        user: Some(Arc::from("alice")),
                        ..Default::default()
                    },
                    inbound: InboundKind::Socks5,
                    source: "127.0.0.1:1080".parse().unwrap(),
                    destination: Destination::domain("business.invalid", 443).unwrap(),
                    sniffed_domain: Some("sniffed.invalid".to_owned()),
                };
                let context = EstablishContext::default();
                let mut first = node
                    .connect_stream(session.clone(), &context)
                    .await
                    .unwrap();
                let mut sibling = node
                    .connect_stream(session.clone(), &context)
                    .await
                    .unwrap();
                assert_eq!(first.effective_peer, session.destination);
                assert_eq!(first.io.read_u8().await.unwrap(), b'x');
                assert_eq!(sibling.io.read_u8().await.unwrap(), b'x');
                let calls = inner.calls.lock().unwrap().clone();
                assert_eq!(calls.len(), 1);
                let physical = &calls[0].0;
                assert_eq!(physical.destination.authority(), "sp.mux.sing-box.arpa:444");
                assert_eq!(physical.inbound, session.inbound);
                assert_eq!(physical.source, session.source);
                assert_eq!(physical.metadata, session.metadata);
                assert!(physical.sniffed_domain.is_none());
                assert_eq!(calls[0].1, context.deadline());
                assert_eq!(probe.snapshot().current(ResourceKind::Pool), 1);
                assert_eq!(probe.snapshot().current(ResourceKind::Task), 1);
                let snapshot = serde_json::to_value(registry.snapshot()).unwrap();
                assert_eq!(snapshot["connections"].as_array().unwrap().len(), 1);
                assert_eq!(snapshot["connections"][0]["metadata"]["type"], "Inner");
                assert_eq!(snapshot["connections"][0]["chains"], serde_json::json!(["edge"]));
                assert!(snapshot["connections"][0]["upload"].as_u64().unwrap() > 0);
                assert_eq!(snapshot["uploadTotal"], 0);
                assert_eq!(snapshot["downloadTotal"], 0);
                registry.close(snapshot["connections"][0]["id"].as_str().unwrap());
                for stream in [&mut first.io, &mut sibling.io] {
                    assert!(tokio::time::timeout(std::time::Duration::from_secs(1), stream.read_u8()).await.unwrap().is_err());
                }
                node.shutdown().await;
                drop((first, sibling, node));
                assert!(probe.snapshot().is_idle());
            })
            .await;
    }

    #[derive(Default)]
    struct PendingUdp {
        request: Mutex<Option<(DatagramRequest, Instant)>>,
        entered: Notify,
        stopped: Mutex<Vec<&'static str>>,
    }
    #[async_trait]
    impl OutboundConnector for PendingUdp {
        async fn connect_stream(
            &self,
            _session: StreamSession,
            _context: &EstablishContext,
        ) -> Result<ConnectedStream, DispatchError> {
            panic!("only-tcp must not establish a mux TCP stream for UDP");
        }
        async fn open_datagram(
            &self,
            request: DatagramRequest,
            context: &EstablishContext,
        ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
            *self.request.lock().unwrap() = Some((request, context.deadline()));
            self.entered.notify_one();
            std::future::pending().await
        }
        fn begin_shutdown(&self) {
            self.stopped.lock().unwrap().push("begin");
        }
        async fn shutdown(&self) {
            self.stopped.lock().unwrap().push("joined");
        }
    }

    #[tokio::test]
    async fn only_tcp_delegates_original_udp_metadata_budget_and_cancels_pending_setup() {
        let inner = Arc::new(PendingUdp::default());
        let node = SingMuxConnector::new(
            inner.clone(),
            SingMuxConfig {
                enabled: true,
                only_tcp: true,
                ..Default::default()
            },
        );
        let request = DatagramRequest::new(DatagramSession::new(
            InboundKind::Socks5,
            "127.0.0.1:10234".parse().unwrap(),
        ))
        .with_budget(DatagramBudget::new(913, 1714));
        let context = EstablishContext::default();
        let open = node.open_datagram(request.clone(), &context);
        tokio::pin!(open);
        tokio::select! {
            _ = inner.entered.notified() => {},
            _ = &mut open => panic!("inner setup should remain pending"),
        }
        let recorded = inner.request.lock().unwrap().clone().unwrap();
        assert_eq!(recorded.0.session, request.session);
        assert_eq!(recorded.0.budget(), request.budget());
        assert_eq!(recorded.1, context.deadline());
        node.begin_shutdown();
        assert!(matches!(open.await, Err(DispatchError::NotAllowed)));
        node.shutdown().await;
        assert_eq!(*inner.stopped.lock().unwrap(), ["begin", "begin", "joined"]);
        assert!(matches!(
            node.open_datagram(request, &context).await,
            Err(DispatchError::NotAllowed)
        ));
    }

    #[cfg(feature = "outbound-vless")]
    #[tokio::test]
    async fn private_packet_up_h2mux_hands_off_tail_and_keeps_strong_flush_fin_stop() {
        use crate::session::InboundMetadata;
        use futures_util::task::AtomicWaker;
        use std::{
            pin::Pin,
            sync::atomic::{AtomicBool, Ordering},
            task::{Context, Poll},
            time::Duration,
        };
        use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};

        #[derive(Default)]
        struct Gate {
            blocked: AtomicBool,
            wake: AtomicWaker,
        }
        impl Gate {
            fn set(&self, blocked: bool) {
                self.blocked.store(blocked, Ordering::SeqCst);
                self.wake.wake();
            }
        }
        struct GatedIo {
            raw: DuplexStream,
            gate: Arc<Gate>,
        }
        impl AsyncRead for GatedIo {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                out: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.raw).poll_read(cx, out)
            }
        }
        impl AsyncWrite for GatedIo {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                bytes: &[u8],
            ) -> Poll<io::Result<usize>> {
                Pin::new(&mut self.raw).poll_write(cx, bytes)
            }
            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                self.gate.wake.register(cx.waker());
                if self.gate.blocked.load(Ordering::SeqCst) {
                    return Poll::Pending;
                }
                Pin::new(&mut self.raw).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.raw).poll_shutdown(cx)
            }
        }
        struct Peer {
            gate: Arc<Gate>,
            tail: Mutex<Option<tokio::sync::oneshot::Sender<Vec<u8>>>>,
            tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
            observed: Arc<Mutex<Vec<u8>>>,
        }
        #[async_trait]
        impl OutboundConnector for Peer {
            async fn connect_stream(
                &self,
                session: StreamSession,
                _: &EstablishContext,
            ) -> Result<ConnectedStream, DispatchError> {
                let (raw, mut peer) = tokio::io::duplex(65536);
                let tail = self.tail.lock().unwrap().take().expect("one physical");
                let observed = self.observed.clone();
                self.tasks.lock().unwrap().push(tokio::spawn(async move {
                    let mut prefix = [0; 2];
                    peer.read_exact(&mut prefix).await.unwrap();
                    assert_eq!(prefix, [0, 2]);
                    let mut connection = h2::server::handshake(peer).await.unwrap();
                    let (request, mut reply) = connection.accept().await.unwrap().unwrap();
                    assert_eq!(request.method(), "CONNECT");
                    let mut output = reply.send_response(http::Response::new(()), false).unwrap();
                    let mut input = request.into_body();
                    let exchange = async move {
                        let mut ready = false;
                        let mut tail = Some(tail);
                        while let Some(data) = input.data().await {
                            let Ok(data) = data else { return; };
                            let count = data.len();
                            let bytes = {
                                let mut bytes = observed.lock().unwrap();
                                bytes.extend_from_slice(&data);
                                bytes.clone()
                            };
                            input.flow_control().release_capacity(count).unwrap();
                            if !ready && bytes.len() >= 9 {
                                assert_eq!(&bytes[..9], &[0, 0, 1, 192, 0, 2, 1, 1, 187]);
                                output.send_data(bytes::Bytes::from_static(b"\x00w"), false).unwrap();
                                ready = true;
                            }
                            if bytes.len() >= 14 && let Some(tail) = tail.take() {
                                tail.send(bytes[9..14].to_vec()).unwrap();
                                output.send_data(bytes::Bytes::from_static(b"echo"), false).unwrap();
                            }
                        }
                        output.send_data(bytes::Bytes::from_static(b"after-fin"), false).unwrap();
                        // Keep the response open so the same pending read must
                        // be woken by node Stop. Connection EOF drops this owner.
                        std::future::pending::<()>().await;
                    };
                    tokio::pin!(exchange);
                    loop {
                        tokio::select! {
                            () = &mut exchange => break,
                            next = connection.accept() => if !matches!(next, Some(Ok(_))) { break; },
                        }
                    }
                }));
                Ok(ConnectedStream {
                    io: Box::new(GatedIo {
                        raw,
                        gate: self.gate.clone(),
                    }),
                    effective_peer: session.destination,
                })
            }
            async fn open_datagram(
                &self,
                _: DatagramRequest,
                _: &EstablishContext,
            ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
                panic!("memory peer only supplies authenticated byte IO");
            }
            async fn shutdown(&self) {
                let tasks = std::mem::take(&mut *self.tasks.lock().unwrap());
                for task in tasks {
                    task.await.unwrap();
                }
            }
        }
        let gate = Arc::new(Gate::default());
        let (tail, mut tail_rx) = tokio::sync::oneshot::channel();
        let peer = Arc::new(Peer {
            gate: gate.clone(),
            tail: Mutex::new(Some(tail)),
            tasks: Mutex::default(),
            observed: Arc::default(),
        });
        let config = crate::config::Config::parse_yaml(b"mixed-port: 1080\nproxies: [{name: edge, type: vless, server: 192.0.2.1, port: 443, uuid: 07070707-0707-4707-8707-070707070707, network: xhttp, xhttp-opts: {mode: packet-up}, smux: {enabled: true, protocol: h2mux}}]\nrules: ['MATCH,DIRECT']\n").unwrap();
        let proxy = &config.proxies[0];
        let node = SingMuxConnector::new(peer.clone(), proxy.smux.as_ref().unwrap().clone())
            .with_test_carrier_writes(proxy);
        let session = StreamSession {
            metadata: InboundMetadata::default(),
            inbound: InboundKind::Tun,
            source: "192.0.2.2:12345".parse().unwrap(),
            destination: "192.0.2.1:443"
                .parse::<std::net::SocketAddr>()
                .unwrap()
                .into(),
            sniffed_domain: None,
        };
        let mut stream = node
            .connect_stream(session, &EstablishContext::default())
            .await
            .unwrap();
        assert_eq!(stream.io.read_u8().await.unwrap(), b'w');
        gate.set(true);
        stream.io.write_all(b"tail1").await.unwrap();
        // No following write/flush may rescue the last privately queued chunk.
        let before_flush = tokio::time::timeout(Duration::from_millis(250), &mut tail_rx)
            .await
            .ok()
            .map(Result::unwrap);
        let mut flushing = Box::pin(stream.io.flush());
        let strong_pending = futures_util::poll!(flushing.as_mut()).is_pending();
        gate.set(false);
        tokio::time::timeout(Duration::from_secs(1), flushing)
            .await
            .unwrap()
            .unwrap();
        let actual_tail = match &before_flush {
            Some(bytes) => bytes.clone(),
            None => tokio::time::timeout(Duration::from_secs(1), tail_rx)
                .await
                .unwrap()
                .unwrap(),
        };
        let mut echo = [0; 4];
        stream.io.read_exact(&mut echo).await.unwrap();
        gate.set(true);
        stream.io.write_all(b"close").await.unwrap();
        let mut closing = Box::pin(stream.io.shutdown());
        let fin_pending = futures_util::poll!(closing.as_mut()).is_pending();
        gate.set(false);
        tokio::time::timeout(Duration::from_secs(1), closing)
            .await
            .unwrap()
            .unwrap();
        let mut after_fin = [0; 9];
        stream.io.read_exact(&mut after_fin).await.unwrap();
        let mut reading = Box::pin(stream.io.read_u8());
        let read_pending = futures_util::poll!(reading.as_mut()).is_pending();
        tokio::time::timeout(Duration::from_secs(1), node.shutdown())
            .await
            .unwrap();
        let stopped = tokio::time::timeout(Duration::from_secs(1), reading)
            .await
            .unwrap()
            .is_err();
        drop(stream);
        // All physical/core/peer tasks are joined before intended RED assertion.
        assert!(
            strong_pending && fin_pending && read_pending && stopped,
            "strong flush/FIN/Stop fixture failed"
        );
        assert_eq!(actual_tail, b"tail1");
        assert_eq!(&echo, b"echo");
        assert_eq!(&after_fin, b"after-fin");
        assert_eq!(&peer.observed.lock().unwrap()[9..], b"tail1close");
        assert!(
            before_flush.is_some(),
            "private h2mux must hand the final DATA to its driver before a later flush"
        );
    }
}

#[cfg(all(test, feature = "outbound-vless"))]
mod h3_udp_lane_memory_tests {
    use super::*;
    use crate::{
        dispatch::{BoxStream, DatagramBudget},
        resources::observation::ResourceProbe,
        session::{Datagram, DatagramSession, InboundKind},
    };
    use bytes::Bytes;
    use futures_util::{FutureExt, task::AtomicWaker};
    use std::{
        collections::HashMap,
        panic::{AssertUnwindSafe, resume_unwind},
        pin::Pin,
        sync::{
            Mutex,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        task::{Context, Poll},
        time::Duration,
    };
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
    use tokio::sync::Notify;

    const TCP_PAYLOAD: &[u8] = b"tcp-owned-lane";
    const UDP_PAYLOAD: &[u8] = b"udp-first-strong-frame";

    #[derive(Default)]
    struct FlushGate {
        blocked: AtomicBool,
        reached: AtomicBool,
        writer: AtomicWaker,
        changed: Notify,
    }
    impl FlushGate {
        fn release(&self) {
            self.blocked.store(false, Ordering::Release);
            self.writer.wake();
        }
        async fn wait_reached(&self) {
            loop {
                let changed = self.changed.notified();
                if self.reached.load(Ordering::Acquire) {
                    return;
                }
                changed.await;
            }
        }
    }
    struct GatedIo {
        raw: DuplexStream,
        gate: Arc<FlushGate>,
    }
    impl AsyncRead for GatedIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            out: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.raw).poll_read(cx, out)
        }
    }
    impl AsyncWrite for GatedIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.raw).poll_write(cx, bytes)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.gate.writer.register(cx.waker());
            if self.gate.blocked.load(Ordering::Acquire) {
                self.gate.reached.store(true, Ordering::Release);
                self.gate.changed.notify_waiters();
                if self.gate.blocked.load(Ordering::Acquire) {
                    return Poll::Pending;
                }
            }
            Pin::new(&mut self.raw).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.raw).poll_shutdown(cx)
        }
    }
    #[derive(Default)]
    struct Carriers {
        opened: AtomicUsize,
        peers: Mutex<Vec<DuplexStream>>,
        tcp_gate: Arc<FlushGate>,
    }
    #[async_trait]
    impl OutboundConnector for Carriers {
        async fn connect_stream(
            &self,
            session: StreamSession,
            _: &EstablishContext,
        ) -> Result<ConnectedStream, DispatchError> {
            let index = self.opened.fetch_add(1, Ordering::AcqRel);
            let (raw, peer) = tokio::io::duplex(65536);
            self.peers.lock().unwrap().push(peer);
            let io: BoxStream = if index == 0 {
                Box::new(GatedIo {
                    raw,
                    gate: self.tcp_gate.clone(),
                })
            } else {
                Box::new(raw)
            };
            Ok(ConnectedStream {
                io,
                effective_peer: session.destination,
            })
        }
        async fn open_datagram(
            &self,
            _: DatagramRequest,
            _: &EstablishContext,
        ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
            panic!("Smux UDP must use the supplied stream carrier")
        }
        async fn shutdown(&self) {}
    }
    fn proxy(mode: &str) -> crate::config::ProxyConfig {
        let raw = serde_json::json!({
            "proxies":[{"name":"memory", "type":"vless", "server":"192.0.2.1", "port":443,
                "uuid":"00000000-0000-0000-0000-000000000001", "tls":true, "alpn":["h3"],
                "network":"xhttp", "xhttp-opts":{"path":"/x", "mode":mode},
                "smux":{"enabled":true,"protocol":"smux","max-connections":1,
                    "padding":false,"only-tcp":false}}],
            "rules":["MATCH,DIRECT"]
        });
        crate::config::Config::parse_yaml(raw.to_string().as_bytes())
            .unwrap()
            .proxies
            .remove(0)
    }
    // Decode actual Smux wire bytes after the gate opens. Reading to each FIN
    // also proves that logical closure can reach the peer before node Stop.
    async fn read_peer(mut peer: DuplexStream, expected_fins: usize) -> (usize, usize) {
        let mut preface = [0; 2];
        peer.read_exact(&mut preface).await.unwrap();
        assert_eq!(preface, [0, 0]);
        let mut streams = HashMap::new();
        let (mut fins, mut tcp, mut udp) = (0, 0, 0);
        while fins < expected_fins {
            let mut header = [0; 8];
            peer.read_exact(&mut header).await.unwrap();
            assert_eq!(header[0], 1);
            let command = header[1];
            let length = u16::from_le_bytes(header[2..4].try_into().unwrap()) as usize;
            let id = u32::from_le_bytes(header[4..8].try_into().unwrap());
            let mut body = vec![0; length];
            peer.read_exact(&mut body).await.unwrap();
            match command {
                0 => {
                    assert!(streams.insert(id, None::<u16>).is_none());
                }
                1 => {
                    assert!(streams.contains_key(&id));
                    fins += 1;
                }
                2 => {
                    let kind = streams.get_mut(&id).expect("SYN before DATA");
                    if let Some(kind) = *kind {
                        if kind == 0 {
                            assert_eq!(body, TCP_PAYLOAD);
                            tcp += 1;
                        } else {
                            assert_eq!(kind, 3);
                            let remote =
                                crate::session::Destination::Ip("192.0.2.9:25001".parse().unwrap());
                            let mut expected = Vec::new();
                            crate::socks5::encode_address(&remote, &mut expected).unwrap();
                            expected.extend_from_slice(&(UDP_PAYLOAD.len() as u16).to_be_bytes());
                            expected.extend_from_slice(UDP_PAYLOAD);
                            assert_eq!(body, expected);
                            udp += 1;
                        }
                    } else {
                        assert!(body.len() >= 3);
                        let flags = u16::from_be_bytes(body[..2].try_into().unwrap());
                        assert!(matches!(flags, 0 | 3));
                        *kind = Some(flags);
                    }
                }
                _ => panic!("unexpected Smux memory peer control frame"),
            }
        }
        (tcp, udp)
    }
    async fn observe(mode: &str) -> (bool, usize) {
        let probe = ResourceProbe::default();
        probe
            .scope(async {
                let carrier = Arc::new(Carriers::default());
                let proxy = proxy(mode);
                // Only old-source APIs are used: this test must compile before the fix.
                let node = SingMuxConnector::new(carrier.clone(), proxy.smux.clone().unwrap())
                    .with_test_carrier_writes(&proxy);
                let result =
                    AssertUnwindSafe(tokio::time::timeout(Duration::from_secs(3), async {
                        let context = EstablishContext::default();
                        let mut tcp = node
                            .connect_stream(
                                StreamSession {
                                    metadata: Default::default(),
                                    inbound: InboundKind::Tun,
                                    source: "192.0.2.3:40001".parse().unwrap(),
                                    destination: crate::session::Destination::Ip(
                                        "192.0.2.9:443".parse().unwrap(),
                                    ),
                                    sniffed_domain: None,
                                },
                                &context,
                            )
                            .await
                            .unwrap();
                        tcp.io.write_all(TCP_PAYLOAD).await.unwrap();
                        // Await the actual autonomous DATA receipt without a strong flush.
                        assert_eq!(tcp.io.write(&[]).await.unwrap(), 0);
                        carrier.tcp_gate.blocked.store(true, Ordering::Release);
                        let mut flushing = Box::pin(tcp.io.flush());
                        assert!(futures_util::poll!(flushing.as_mut()).is_pending());
                        carrier.tcp_gate.wait_reached().await;
                        let udp = async {
                            let request = DatagramRequest::new(DatagramSession::new(
                                InboundKind::Tun,
                                "192.0.2.3:40002".parse().unwrap(),
                            ))
                            .with_budget(DatagramBudget::new(1400, 1400));
                            let mut transport =
                                node.open_datagram(request, &context).await.unwrap();
                            transport
                                .send(Datagram {
                                    remote: crate::session::Destination::Ip(
                                        "192.0.2.9:25001".parse().unwrap(),
                                    ),
                                    payload: Bytes::from_static(UDP_PAYLOAD),
                                    sniffed_domain: None,
                                })
                                .await
                                .unwrap();
                            transport.close().await.unwrap();
                        };
                        let mut udp = Box::pin(udp);
                        // Retain the original future on timeout; do not cancel/retry Open.
                        let early = tokio::time::timeout(Duration::from_millis(40), udp.as_mut())
                            .await
                            .is_ok();
                        carrier.tcp_gate.release();
                        flushing.as_mut().await.unwrap();
                        drop(flushing);
                        if !early {
                            udp.as_mut().await;
                        }
                        drop(udp);
                        tcp.io.shutdown().await.unwrap();
                        drop(tcp);
                        let physical = carrier.opened.load(Ordering::Acquire);
                        assert!(matches!(physical, 1 | 2));
                        let peers = std::mem::take(&mut *carrier.peers.lock().unwrap());
                        assert_eq!(peers.len(), physical);
                        let (mut tcp_frames, mut udp_frames) = (0, 0);
                        for peer in peers {
                            let (a, b) = read_peer(peer, if physical == 1 { 2 } else { 1 }).await;
                            tcp_frames += a;
                            udp_frames += b;
                        }
                        assert_eq!((tcp_frames, udp_frames), (1, 1));
                        (early, physical)
                    }))
                    .catch_unwind()
                    .await;
                // Semantic RED is asserted by the caller only after all real Core
                // drivers Stop/join. A panic/timeout also releases the gate first.
                carrier.tcp_gate.release();
                node.shutdown().await;
                drop(node);
                carrier.peers.lock().unwrap().clear();
                assert!(probe.snapshot().is_idle());
                match result {
                    Ok(result) => result.expect("owned Smux memory fixture timed out"),
                    Err(panic) => resume_unwind(panic),
                }
            })
            .await
    }
    #[tokio::test]
    async fn qualified_h3_udp_first_frame_progresses_while_tcp_flush_is_pending() {
        let (early, physical) = observe("packet-up").await;
        assert!(early, "UDP waited for the unrelated TCP strong flush");
        assert_eq!(physical, 2, "qualified TCP and UDP shared a Smux writer");
    }
    #[tokio::test]
    async fn excluded_h3_stream_up_keeps_the_original_shared_smux_writer() {
        let (early, physical) = observe("stream-up").await;
        assert!(!early, "excluded factory acquired a private UDP writer");
        assert_eq!(physical, 1);
    }
    #[tokio::test]
    async fn active_tcp_flush_and_udp_receive_stop_before_gate_or_lease_release() {
        let probe = ResourceProbe::default();
        probe
            .scope(async {
                let carrier = Arc::new(Carriers::default());
                let proxy = proxy("packet-up");
                let node = SingMuxConnector::new(carrier.clone(), proxy.smux.clone().unwrap())
                    .with_test_carrier_writes(&proxy);
                let outcome =
                    AssertUnwindSafe(tokio::time::timeout(Duration::from_secs(3), async {
                        let context = EstablishContext::default();
                        let mut tcp = node
                            .connect_stream(
                                StreamSession {
                                    metadata: Default::default(),
                                    inbound: InboundKind::Tun,
                                    source: "192.0.2.3:40003".parse().unwrap(),
                                    destination: crate::session::Destination::Ip(
                                        "192.0.2.9:443".parse().unwrap(),
                                    ),
                                    sniffed_domain: None,
                                },
                                &context,
                            )
                            .await
                            .unwrap();
                        tcp.io.write_all(TCP_PAYLOAD).await.unwrap();
                        assert_eq!(tcp.io.write(&[]).await.unwrap(), 0);
                        let request = DatagramRequest::new(DatagramSession::new(
                            InboundKind::Tun,
                            "192.0.2.3:40004".parse().unwrap(),
                        ))
                        .with_budget(DatagramBudget::new(1400, 1400));
                        let mut udp = node.open_datagram(request, &context).await.unwrap();
                        // The actual first strong UDP flush succeeds before TCP is gated.
                        udp.send(Datagram {
                            remote: crate::session::Destination::Ip(
                                "192.0.2.9:25001".parse().unwrap(),
                            ),
                            payload: Bytes::from_static(UDP_PAYLOAD),
                            sniffed_domain: None,
                        })
                        .await
                        .unwrap();
                        let physical = carrier.opened.load(Ordering::Acquire);
                        assert!(matches!(physical, 1 | 2));
                        assert_eq!(carrier.peers.lock().unwrap().len(), physical);
                        carrier.tcp_gate.blocked.store(true, Ordering::Release);
                        let mut flushing = Box::pin(tcp.io.flush());
                        assert!(futures_util::poll!(flushing.as_mut()).is_pending());
                        carrier.tcp_gate.wait_reached().await;
                        // No peer response/status is supplied: this polls the real
                        // DatagramIo/ResponseStream/Smux read path to Pending.
                        let mut receiving = Box::pin(udp.receive());
                        assert!(futures_util::poll!(receiving.as_mut()).is_pending());
                        // Keep both client leases and every peer endpoint alive. Stop
                        // must cancel/join; EOF or an opened flush gate cannot rescue it.
                        let stopped = tokio::time::timeout(Duration::from_secs(1), node.shutdown())
                            .await
                            .is_ok();
                        let gate_was_blocked = carrier.tcp_gate.blocked.load(Ordering::Acquire);
                        let peers_held = carrier.peers.lock().unwrap().len() == physical;
                        if !stopped {
                            carrier.tcp_gate.release();
                            node.shutdown().await;
                        }
                        let task_count = probe
                            .snapshot()
                            .current(crate::resources::observation::ResourceKind::Task);
                        let tcp_failed = flushing.as_mut().await.is_err();
                        let udp_failed = receiving.as_mut().await.is_err();
                        drop(flushing);
                        drop(receiving);
                        // Actual application handles release only after Stop and both
                        // pending waiters have observed their cancellation/failure.
                        drop((tcp, udp));
                        (
                            stopped,
                            gate_was_blocked,
                            peers_held,
                            task_count,
                            tcp_failed,
                            udp_failed,
                        )
                    }))
                    .catch_unwind()
                    .await;
                // Failure cleanup is exact and occurs before any semantic assertion.
                carrier.tcp_gate.release();
                node.shutdown().await;
                drop(node);
                carrier.peers.lock().unwrap().clear();
                assert!(probe.snapshot().is_idle());
                let observed = match outcome {
                    Ok(result) => result.expect("active Smux Stop fixture timed out"),
                    Err(panic) => resume_unwind(panic),
                };
                assert!(
                    observed.0,
                    "Stop waited for a gated TCP flush or a held lease"
                );
                assert!(
                    observed.1,
                    "the raw flush gate was released before Stop completed"
                );
                assert!(
                    observed.2,
                    "a peer endpoint was dropped before Stop completed"
                );
                assert_eq!(observed.3, 0, "Stop returned before its owned tasks joined");
                assert!(
                    observed.4 && observed.5,
                    "a pending waiter survived or succeeded after Stop"
                );
            })
            .await;
    }

    #[cfg(all(
        windows,
        feature = "windows-uwp",
        feature = "inbound-http",
        feature = "tun",
        feature = "outbound-vless"
    ))]
    #[tokio::test]
    async fn winrt_bound_tcp_mux_reuses_carrier_and_revokes_on_route_or_carrier_close() {
        use crate::{
            config::SingMuxProtocol,
            dispatch::{HttpTcpPlan, HttpTcpReuseKey},
            outbound::connector::BoundHttpTcpPlan,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct BoundInner {
            protocol: SingMuxProtocol,
            route: CancellationToken,
            dials: AtomicUsize,
            tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
            probe: ResourceProbe,
        }
        impl BoundInner {
            fn open_carrier(&self) -> BoxStream {
                let (raw, mut peer) = tokio::io::duplex(65536);
                let protocol = self.protocol;
                self.tasks.lock().unwrap().push(tokio::spawn(async move {
                    let mut handshake = [0; 2];
                    if peer.read_exact(&mut handshake).await.is_err() {
                        return;
                    }
                    let code = match protocol {
                        SingMuxProtocol::Smux => 0_u8,
                        SingMuxProtocol::Yamux => 1_u8,
                        SingMuxProtocol::H2Mux => 2_u8,
                    };
                    assert_eq!(handshake, [0, code]);
                    match protocol {
                        SingMuxProtocol::H2Mux => {
                            let Ok(mut conn) = h2::server::handshake(peer).await else {
                                return;
                            };
                            let mut held = Vec::new();
                            while let Some(Ok((req, mut reply))) = conn.accept().await {
                                assert_eq!(req.method(), "CONNECT");
                                if let Ok(mut out) =
                                    reply.send_response(http::Response::new(()), false)
                                {
                                    let _ =
                                        out.send_data(bytes::Bytes::from_static(b"\x00k"), false);
                                    held.push((req, out));
                                }
                            }
                        }
                        SingMuxProtocol::Smux => {
                            let mut hdr = [0; 8];
                            while peer.read_exact(&mut hdr).await.is_ok() {
                                let len = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
                                if len > 0 {
                                    let mut payload = vec![0; len];
                                    if peer.read_exact(&mut payload).await.is_err() {
                                        break;
                                    }
                                    if hdr[1] == 2 {
                                        let mut reply =
                                            [1, 2, 2, 0, hdr[4], hdr[5], hdr[6], hdr[7], 0, b'k'];
                                        reply[2..4].copy_from_slice(&2_u16.to_le_bytes());
                                        if peer.write_all(&reply).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                        SingMuxProtocol::Yamux => {
                            use tokio_util::compat::{
                                FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt,
                            };
                            let mut conn = yamux::Connection::new(
                                peer.compat(),
                                yamux::Config::default(),
                                yamux::Mode::Server,
                            );
                            let mut held = Vec::new();
                            while let Some(Ok(s)) =
                                std::future::poll_fn(|cx| conn.poll_next_inbound(cx)).await
                            {
                                let mut io = s.compat();
                                let _ = io.write_all(b"\x00k").await;
                                held.push(io);
                            }
                        }
                    }
                }));
                Box::new(raw)
            }
        }
        #[async_trait]
        impl OutboundConnector for BoundInner {
            fn supports_bound_http_tcp(&self) -> bool {
                !self.route.is_cancelled()
            }
            fn prepare_bound_http_tcp(
                self: Arc<Self>,
                _: StreamSession,
                _: EstablishContext,
            ) -> Option<Box<dyn HttpTcpPlan>> {
                (!self.route.is_cancelled()).then(|| {
                    let key = HttpTcpReuseKey::new(42_u32).with_winrt_revocation(&self.route);
                    Box::new(BoundHttpTcpPlan::new(key, move || async move {
                        if self.route.is_cancelled() {
                            return Err(DispatchError::NotAllowed);
                        }
                        self.dials.fetch_add(1, Ordering::AcqRel);
                        Ok(self.open_carrier())
                    })) as Box<dyn HttpTcpPlan>
                })
            }
            async fn connect_stream(
                &self,
                _: StreamSession,
                _: &EstablishContext,
            ) -> Result<ConnectedStream, DispatchError> {
                panic!("bound mux carrier must dial via prepared bound HTTP plan")
            }
            async fn open_datagram(
                &self,
                _: DatagramRequest,
                _: &EstablishContext,
            ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
                panic!("mux UDP must not open inner datagram")
            }
            async fn shutdown(&self) {
                assert_eq!(
                    self.probe
                        .snapshot()
                        .current(crate::resources::observation::ResourceKind::Task),
                    0
                );
                let tasks = std::mem::take(&mut *self.tasks.lock().unwrap());
                for task in tasks {
                    let _ = task.await;
                }
            }
        }

        for protocol in [
            SingMuxProtocol::H2Mux,
            SingMuxProtocol::Smux,
            SingMuxProtocol::Yamux,
        ] {
            let probe = ResourceProbe::default();
            probe
                .scope(async {
                    let route = CancellationToken::new();
                    let inner = Arc::new(BoundInner {
                        protocol,
                        route: route.clone(),
                        dials: AtomicUsize::new(0),
                        tasks: Mutex::default(),
                        probe: probe.clone(),
                    });
                    let node = Arc::new(SingMuxConnector::new(
                        inner.clone(),
                        SingMuxConfig {
                            enabled: true,
                            protocol,
                            max_connections: 1,
                            ..Default::default()
                        },
                    ));
                    assert!(node.supports_bound_http_tcp());
                    let session = StreamSession {
                        metadata: Default::default(),
                        inbound: InboundKind::Tun,
                        source: "192.0.2.3:41000".parse().unwrap(),
                        destination: Destination::Ip("192.0.2.9:443".parse().unwrap()),
                        sniffed_domain: None,
                    };
                    let context = EstablishContext::default();
                    assert!(
                        node.clone()
                            .prepare_bound_http_tcp(session.clone(), context.clone())
                            .is_none()
                    );
                    let mut first = node
                        .connect_stream(session.clone(), &context)
                        .await
                        .unwrap();
                    assert_eq!(first.io.read_u8().await.unwrap(), b'k');
                    assert_eq!(inner.dials.load(Ordering::Acquire), 1);

                    let plan_a = node
                        .clone()
                        .prepare_bound_http_tcp(session.clone(), context.clone())
                        .unwrap();
                    let plan_b = node
                        .clone()
                        .prepare_bound_http_tcp(session.clone(), context.clone())
                        .unwrap();
                    let (key_a, key_b) = (
                        plan_a.reuse_key().unwrap().clone(),
                        plan_b.reuse_key().unwrap().clone(),
                    );
                    assert!(key_a.same(&key_b));
                    let mut warm = plan_a.connect().await.unwrap();
                    assert_eq!(warm.read_u8().await.unwrap(), b'k');
                    assert_eq!(inner.dials.load(Ordering::Acquire), 1);

                    route.cancel();
                    assert!(!key_a.same(&key_b));
                    assert!(
                        node.clone()
                            .prepare_bound_http_tcp(session, context)
                            .is_none()
                    );
                    assert!(plan_b.connect().await.is_err());

                    drop((first, warm));
                    node.shutdown().await;
                    drop(node);
                    assert!(probe.snapshot().is_idle());
                })
                .await;
        }
    }

    #[cfg(all(windows, feature = "outbound-vless"))]
    #[test]
    fn winrt_h2mux_tuning_admits_single_connection_vless_tcp_and_rejects_others() {
        for (extra, expected) in [
            ("protocol: h2mux\n    max-connections: 1", true),
            ("protocol: smux\n    max-connections: 1", false),
            ("protocol: yamux\n    max-connections: 1", false),
            ("protocol: h2mux\n    max-connections: 2", false),
            (
                "protocol: h2mux\n    max-connections: 1\n    only-tcp: true",
                false,
            ),
            (
                "protocol: h2mux\n    max-connections: 1\n    padding: true",
                false,
            ),
        ] {
            let yaml = format!(
                "mixed-port: 1080\nproxies:\n- name: edge\n  type: vless\n  server: 192.0.2.1\n  port: 443\n  uuid: 07070707-0707-4707-8707-070707070707\n  network: tcp\n  tls: true\n  smux:\n    enabled: true\n    {extra}\nrules: ['MATCH,DIRECT']\n"
            );
            let config = crate::config::Config::parse_yaml(yaml.as_bytes()).unwrap();
            assert_eq!(
                config.proxies[0].permits_winrt_h2mux_tuning(),
                expected,
                "{extra}"
            );
        }
    }
}
