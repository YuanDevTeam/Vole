#[cfg(all(feature = "inbound-http", feature = "tun"))]
use super::BoundIpGeneration;
use super::{ConnectionFactory, datagram::Registry, packet, resolver};
use crate::{
    config::{MasqueNetwork, MasqueOutboundConfig},
    dispatch::DispatchError,
    dns::resolution::ResolutionContext,
    outbound::{ConnectedStream, EstablishContext, owned_stream::OwnedStream},
    resources::{CarrierPaths, observation},
    security::SecurityContext,
    session::{Destination, StreamSession},
    transport::{GrpcPool, h3_connect, masque_codec as codec},
};
use bytes::Bytes;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, OnceLock},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{Mutex as AsyncMutex, mpsc, watch},
    task::JoinHandle,
    time::Instant,
};
use tokio_util::{
    sync::CancellationToken,
    task::{TaskTracker, task_tracker::TaskTrackerToken},
};
use vole_netstack::{
    ClientConfig, ClientNetStackParts, ClientPrefix, MAX_RECEIVE_PACKET_SIZE, NetStack,
    NetStackConfig, NetStackControl, Packet, PacketSink, PacketStream, TcpConnector,
};

const CONTROL_ENTRIES: usize = 8192;
enum Ready {
    Pending,
    Open(CarrierPaths),
    Failed,
}

pub(super) struct Engine {
    pub config: Arc<MasqueOutboundConfig>,
    pub security: SecurityContext,
    pub resolution: ResolutionContext,
    pub remote: OnceLock<Arc<crate::dns::runtime::RuntimeDns>>,
    pub client: ClientConfig,
    pub mtu: usize,
    pub cancel: CancellationToken,
    pub tcp: TcpConnector,
    pub tx: mpsc::Sender<Packet>,
    pub registry: Arc<Registry>,
    ready: watch::Receiver<Ready>,
    users: TaskTracker,
    #[cfg(all(feature = "inbound-http", feature = "tun"))]
    bound_http: Option<Arc<BoundIpGeneration>>,
    control: NetStackControl,
    job: AsyncMutex<Option<JoinHandle<()>>>,
    stop: AsyncMutex<()>,
}
impl Engine {
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        config: Arc<MasqueOutboundConfig>,
        factory: Arc<ConnectionFactory>,
        pool: Arc<h3_connect::Pool>,
        h2_pool: Arc<GrpcPool>,
        security: SecurityContext,
        session: StreamSession,
        context: EstablishContext,
        cancel: CancellationToken,
    ) -> Result<Arc<Self>, DispatchError> {
        let mtu = usize::try_from(config.mtu).map_err(|_| DispatchError::HostUnreachable)?;
        let client = ClientConfig {
            prefixes: config.local_prefixes.map(|prefix| {
                prefix.map(|(address, prefix_len)| ClientPrefix {
                    address,
                    prefix_len,
                })
            }),
            receive_packet_limit: MAX_RECEIVE_PACKET_SIZE,
            path_mtu_discovery: true,
        }
        .validate(mtu)
        .map_err(|_| DispatchError::Other("invalid MASQUE IP stack".into()))?;
        let windows = cfg!(windows);
        let linux_quic = cfg!(target_os = "linux") && config.network == MasqueNetwork::Quic;
        let tuned = windows || linux_quic;
        let netstack_config = NetStackConfig {
            mtu,
            packet_queue: if tuned { 256 } else { 32 },
            tcp_recv_buffer: if tuned {
                512 * 1024
            } else if config.network == MasqueNetwork::H2 {
                96 * 1024
            } else {
                128 * 1024
            },
            map_tcp_recv_buffer: cfg!(target_vendor = "apple")
                && config.network == MasqueNetwork::Quic,
            tcp_send_buffer: if windows {
                if config.network == MasqueNetwork::H2 {
                    16 * 1024
                } else {
                    32 * 1024
                }
            } else if linux_quic {
                32 * 1024
            } else if config.network == MasqueNetwork::H2
                || (cfg!(target_os = "android") && config.network == MasqueNetwork::Quic)
            {
                64 * 1024
            } else {
                NetStackConfig::default().tcp_send_buffer
            },
            tcp_min_rto: (tuned && config.network == MasqueNetwork::Quic)
                .then_some(std::time::Duration::from_millis(15)),
            tcp_ack_delay: tuned.then_some(std::time::Duration::from_millis(2)),
            ..Default::default()
        };
        let ClientNetStackParts {
            packet_sink,
            packet_stream,
            tcp_connector,
            control,
            ..
        } = if tuned {
            NetStack::start_client_with_fair_egress(netstack_config, client)
        } else {
            NetStack::start_client(netstack_config, client)
        }
        .map_err(|_| DispatchError::Other("MASQUE IP stack initialization failed".into()))?;
        let (tx, output) = mpsc::channel(if tuned { 512 } else { 32 });
        let (ready_sender, ready) = watch::channel(Ready::Pending);
        let registry = Arc::new(Registry::default());
        let engine = Arc::new(Self {
            config: config.clone(),
            security,
            resolution: context.resolution(),
            remote: OnceLock::new(),
            client,
            mtu,
            cancel: cancel.clone(),
            tcp: tcp_connector,
            tx,
            registry: registry.clone(),
            ready,
            users: TaskTracker::new(),
            #[cfg(all(feature = "inbound-http", feature = "tun"))]
            bound_http: factory.bound_ip.clone(),
            control: control.clone(),
            job: AsyncMutex::new(None),
            stop: AsyncMutex::new(()),
        });
        let tcp = engine.tcp.clone();
        // The worker owns endpoint handles, never its Engine Arc. Publication
        // precedes authentication, so Stop owns setup as well as packet I/O.
        *engine.job.try_lock().unwrap() = Some(observation::spawn(async move {
            let result = run(
                config,
                factory,
                pool,
                h2_pool,
                session,
                context,
                client,
                tcp,
                packet_sink,
                packet_stream,
                output,
                registry,
                &ready_sender,
                &cancel,
            )
            .await;
            let _ = result;
            ready_sender.send_replace(Ready::Failed);
            cancel.cancel();
            control.stop().await;
        }));
        Ok(engine)
    }
    pub async fn wait_ready(&self, context: &EstablishContext) -> Result<(), DispatchError> {
        let mut ready = self.ready.clone();
        context.run("MASQUE IP handshake",async {
            loop {
                match &*ready.borrow_and_update() {
                    Ready::Open(_)=>return Ok(()),
                    Ready::Failed=>return Err(DispatchError::ConnectionRefused),
                    Ready::Pending=>{},
                }
                tokio::select! {biased;
                    ()=self.cancel.cancelled()=>return Err(DispatchError::ConnectionRefused),
                    result=ready.changed()=>if result.is_err(){return Err(DispatchError::ConnectionRefused);},
                }
            }
        }).await
    }
    pub(super) fn initializing(&self) -> bool {
        matches!(*self.ready.borrow(), Ready::Pending)
    }

    pub(super) fn accepting(&self) -> bool {
        !self.cancel.is_cancelled()
            && match &*self.ready.borrow() {
                Ready::Pending => true,
                Ready::Open(paths) => paths.current(),
                Ready::Failed => false,
            }
    }

    // Acquire the token first so a concurrent retirement either waits for
    // this user or makes the path check reject it before any packet is sent.
    pub(super) fn lease(&self) -> Result<TaskTrackerToken, DispatchError> {
        let user = self.users.token();
        if let Ready::Open(paths) = &*self.ready.borrow()
            && !self.cancel.is_cancelled()
            && !self.users.is_closed()
        {
            paths.admit()?;
            return Ok(user);
        }
        Err(DispatchError::ConnectionRefused)
    }

    pub(super) async fn retire(&self) {
        self.users.close();
        tokio::select! {
            () = self.cancel.cancelled() => {},
            () = self.users.wait() => {},
        }
        self.stop().await;
    }
    #[cfg(all(feature = "inbound-http", feature = "tun"))]
    pub(super) fn ready_bound_http(&self) -> Option<&Arc<BoundIpGeneration>> {
        if self.initializing() || !self.accepting() {
            return None;
        }
        self.bound_http.as_ref()
    }
    #[cfg(test)]
    pub(super) async fn job_is_joined(&self) -> bool {
        self.job.lock().await.is_none()
    }
    pub fn local(&self, destination: IpAddr) -> Result<IpAddr, DispatchError> {
        self.client
            .source_for(destination)
            .map_err(DispatchError::from)
    }
    pub async fn resolve(
        self: &Arc<Self>,
        target: &Destination,
        resolution: &ResolutionContext,
        deadline: Instant,
    ) -> Result<SocketAddr, DispatchError> {
        resolver::resolve_ip(self, target, resolution, deadline).await
    }

    pub(super) async fn connect_tcp(
        self: &Arc<Self>,
        target: &Destination,
        context: &EstablishContext,
    ) -> Result<ConnectedStream, DispatchError> {
        let lease = self.lease()?;
        let remote = self
            .resolve(target, &context.resolution(), context.deadline())
            .await?;
        let io = tokio::select! {biased;
            ()=self.cancel.cancelled()=>return Err(DispatchError::ConnectionRefused),
            result=context.run_io("MASQUE IP TCP",self.tcp.connect(remote,context.deadline()))=>result?,
        };
        Ok(ConnectedStream {
            io: Box::new(
                OwnedStream::new(Box::new(io), self.cancel.child_token()).with_lease(lease),
            ),
            effective_peer: Destination::Ip(remote),
        })
    }

    pub async fn stop(&self) {
        let _stop = self.stop.lock().await;
        self.cancel.cancel();
        if let Some(remote) = self.remote.get() {
            remote.begin_shutdown();
            remote.shutdown().await;
        }
        let mut job = self.job.lock().await;
        if let Some(job) = job.as_mut() {
            let _ = job.await;
        }
        job.take();
        self.control.stop().await;
    }
}
impl Drop for Engine {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.control.cancel();
        if let Some(remote) = self.remote.get() {
            remote.begin_shutdown();
        }
        if let Some(job) = self.job.get_mut().take() {
            job.abort();
        }
    }
}

fn h2_request(uri: &str) -> io::Result<http::Request<()>> {
    // Url normalizes explicit default ports away. Preserve the raw authority
    // so http://host:80 stays :80 while an omitted port always uses :443.
    let raw = uri
        .split_once("://")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid MASQUE URI"))?
        .1
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    let raw = raw.rsplit('@').next().unwrap_or_default();
    let authority: http::uri::Authority = raw
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid MASQUE authority"))?;
    let authority = if authority.port().is_some() {
        authority.to_string()
    } else {
        format!("{}:443", authority.host())
    };
    http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(
            http::Uri::builder()
                .authority(authority)
                .build()
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid MASQUE authority")
                })?,
        )
        .header("cf-connect-proto", "cf-connect-ip")
        .header("pq-enabled", "false")
        .header("user-agent", "")
        .body(())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid MASQUE request"))
}

fn request(uri: &str) -> io::Result<http::Request<()>> {
    let mut url = url::Url::parse(uri)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid MASQUE URI"))?;
    url.set_fragment(None);
    // URL userinfo is not an authority or an authentication header here.
    let _ = url.set_username("");
    let _ = url.set_password(None);
    let mut request = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(url.as_str())
        .header("capsule-protocol", "?1")
        .header("user-agent", "")
        .body(())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid MASQUE request"))?;
    request
        .extensions_mut()
        .insert(crate::transport::quiche_h3::Protocol::CF_CONNECT_IP);
    Ok(request)
}
fn routes() -> io::Result<Bytes> {
    let mut routes = Vec::with_capacity(44);
    routes.push(4);
    routes.extend_from_slice(&[0; 4]);
    routes.extend_from_slice(&[255; 4]);
    routes.push(0);
    routes.push(6);
    routes.extend_from_slice(&[0; 16]);
    routes.extend_from_slice(&[255; 16]);
    routes.push(0);
    codec::encode_capsule(codec::ROUTE_ADVERTISEMENT, &routes, MAX_RECEIVE_PACKET_SIZE)
}
#[allow(clippy::too_many_arguments)]
async fn run(
    config: Arc<MasqueOutboundConfig>,
    factory: Arc<ConnectionFactory>,
    pool: Arc<h3_connect::Pool>,
    h2_pool: Arc<GrpcPool>,
    session: StreamSession,
    context: EstablishContext,
    client: ClientConfig,
    tcp: TcpConnector,
    sink: PacketSink,
    packets: PacketStream,
    output: mpsc::Receiver<Packet>,
    registry: Arc<Registry>,
    ready: &watch::Sender<Ready>,
    cancel: &CancellationToken,
) -> io::Result<()> {
    enum Tunnel {
        #[cfg(windows)]
        H2Split(
            crate::transport::H2ConnectRead,
            crate::transport::H2ConnectWrite,
        ),
        #[cfg(not(windows))]
        H2(crate::dispatch::BoxStream),
        H3(h3_connect::IpConnect),
    }
    // The IP tunnel outlives individual inner flows. Both H2 and H3 may
    // satisfy CONNECT from a pool hit in this worker's own capture scope.
    let connect = async {
        let setup = context.clone();
        if config.network == MasqueNetwork::H2 {
            let request = h2_request(&config.uri)?;
            #[cfg(windows)]
            {
                let (read, write) = h2_pool
                    .open_connect_admitted_split(request, context.deadline(), move || async move {
                        factory.connect_h2(session, &setup).await
                    })
                    .await?;
                return Ok(Tunnel::H2Split(read, write));
            }
            #[cfg(not(windows))]
            {
                let io = h2_pool
                    .open_connect_admitted(request, context.deadline(), move || async move {
                        factory.connect_h2(session, &setup).await
                    })
                    .await?;
                return Ok(Tunnel::H2(io));
            }
        }
        let request = request(&config.uri)?;
        let mut tunnel = pool
            .open_ip_connect(request, context.deadline(), move || async move {
                factory.connect_ip(session, &setup).await
            })
            .await?;
        tunnel.capsules.write_all(&routes()?).await?;
        tunnel.capsules.flush().await?;
        if client.has_ipv6() {
            tunnel
                .datagrams
                .wait_packet_budget(1280, context.deadline())
                .await?;
        } else if let Ok(configured) = usize::try_from(config.mtu) {
            let pmtu_deadline =
                (Instant::now() + std::time::Duration::from_millis(200)).min(context.deadline());
            match tunnel
                .datagrams
                .wait_packet_budget(configured, pmtu_deadline)
                .await
            {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::TimedOut => {}
                Err(error) => return Err(error),
            }
        }
        Ok::<_, io::Error>(Tunnel::H3(tunnel))
    };
    let setup_fut = tokio::time::timeout_at(context.deadline(), CarrierPaths::capture(connect));
    let (tunnel, paths) = tokio::select! {biased;
        () = cancel.cancelled() => return Err(closed()),
        result = setup_fut => result.map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??,
    };
    if Instant::now() >= context.deadline() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    if let Tunnel::H3(tunnel) = &tunnel {
        let configured = usize::try_from(config.mtu)
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        // Only peer-negotiated transmit capacity seeds the TCP device MTU.
        // The independent full-IP receive allocation bound stays unchanged.
        // Ready cannot expose a connector until its first SYN will use the
        // actual budget rather than continually requiring software splitting.
        tokio::select! {biased;
            () = cancel.cancelled() => return Err(closed()),
            result = tcp.set_initial_mtu(
                configured.min(tunnel.datagrams.packet_budget()),
                context.deadline(),
            ) => result?,
        }
    }
    paths.admit()?;
    ready.send_replace(Ready::Open(paths.clone()));
    match tunnel {
        #[cfg(windows)]
        Tunnel::H2Split(read, write) => {
            run_full_duplex(
                cancel,
                &paths,
                move || pump_h2_output_pipelined(packets, output, write),
                pump_capsules(read, &sink, &registry, &client, true),
            )
            .await?;
        }
        #[cfg(not(windows))]
        Tunnel::H2(io) => {
            let (read, write) = tokio::io::split(io);
            tokio::select! {biased;
                () = cancel.cancelled() => return Err(closed()),
                () = paths.revoked() => return Err(closed()),
                result = async {
                    tokio::try_join!(
                        pump_h2_output(packets, output, write),
                        pump_capsules(read, &sink, &registry, &client, true)
                    )
                } => { result?; }
            }
        }
        Tunnel::H3(tunnel) => {
            #[cfg(any(windows, target_os = "linux"))]
            {
                let datagrams = Arc::new(tunnel.datagrams);
                let tx_datagrams = Arc::clone(&datagrams);
                let tx_sink = sink.clone();
                run_full_duplex(
                    cancel,
                    &paths,
                    move || async move {
                        pump_output(packets, output, tx_datagrams.as_ref(), &tx_sink).await
                    },
                    async {
                        tokio::try_join!(
                            pump_input(datagrams.as_ref(), &sink, &registry, &client),
                            pump_capsules(tunnel.capsules, &sink, &registry, &client, false),
                        )
                        .map(|((), ())| ())
                    },
                )
                .await?;
            }
            #[cfg(not(any(windows, target_os = "linux")))]
            {
                tokio::select! {biased;
                    () = cancel.cancelled() => return Err(closed()),
                    () = paths.revoked() => return Err(closed()),
                    result = async {
                        tokio::try_join!(
                            pump_output(packets, output, &tunnel.datagrams, &sink),
                            pump_input(&tunnel.datagrams, &sink, &registry, &client),
                            pump_capsules(tunnel.capsules, &sink, &registry, &client, false),
                        )
                    } => { result?; }
                }
            }
        }
    }
    Err(closed())
}

#[cfg(any(windows, target_os = "linux"))]
async fn run_full_duplex<Tx, TxFut, RxFut>(
    cancel: &CancellationToken,
    paths: &CarrierPaths,
    tx: Tx,
    rx: RxFut,
) -> io::Result<()>
where
    Tx: FnOnce() -> TxFut + Send + 'static,
    TxFut: std::future::Future<Output = io::Result<()>> + Send + 'static,
    RxFut: std::future::Future<Output = io::Result<()>>,
{
    let io_cancel = cancel.child_token();
    let tx_cancel = io_cancel.clone();
    let mut tx_task = observation::spawn(async move {
        tokio::select! {biased;
            () = tx_cancel.cancelled() => Err(closed()),
            result = tx() => result,
        }
    });
    let mut tx_done = false;
    let result = tokio::select! {biased;
        () = io_cancel.cancelled() => Err(closed()),
        () = paths.revoked() => Err(closed()),
        rx = rx => rx,
        tx = &mut tx_task => {
            tx_done = true;
            match tx {
                Ok(result) => result,
                Err(_) => Err(closed()),
            }
        },
    };
    io_cancel.cancel();
    if !tx_done {
        let _ = tx_task.await;
    }
    result
}
async fn next_ip_output(
    packets: &mut PacketStream,
    udp: &mut mpsc::Receiver<Packet>,
) -> Option<Packet> {
    next_ip_output_with(packets, udp, cfg!(windows)).await
}

async fn next_ip_output_with(
    packets: &mut PacketStream,
    udp: &mut mpsc::Receiver<Packet>,
    udp_first: bool,
) -> Option<Packet> {
    if udp_first {
        tokio::select! {
            biased;
            packet = udp.recv() => packet,
            packet = packets.recv() => packet,
        }
    } else {
        tokio::select! {
            packet = packets.recv() => packet,
            packet = udp.recv() => packet,
        }
    }
}

async fn next_h2_fair_output(
    packets: &mut PacketStream,
    udp: &mut mpsc::Receiver<Packet>,
) -> Option<Packet> {
    tokio::select! {
        packet = packets.recv() => packet,
        packet = udp.recv() => packet,
    }
}

#[cfg(windows)]
async fn pump_h2_output_pipelined<W: tokio::io::AsyncWrite + Unpin>(
    packets: PacketStream,
    udp: mpsc::Receiver<Packet>,
    writer: W,
) -> io::Result<()> {
    // Coalesced H2 writers submit DATA directly into h2's send buffer,
    // where the connection driver flushes continuously to TLS+TCP.
    pump_h2_output_with::<64, { 64 * 1024 }, false, true, _>(packets, udp, writer).await
}

#[cfg(any(test, not(windows)))]
async fn pump_h2_output<W: tokio::io::AsyncWrite + Unpin>(
    packets: PacketStream,
    udp: mpsc::Receiver<Packet>,
    writer: W,
) -> io::Result<()> {
    pump_h2_output_with::<16, { crate::transport::STREAM_CHUNK_BYTES }, true, false, _>(
        packets, udp, writer,
    )
    .await
}

async fn pump_h2_output_with<
    const PACKETS: usize,
    const BYTES: usize,
    const FLUSH_EACH: bool,
    const FAIR: bool,
    W: tokio::io::AsyncWrite + Unpin,
>(
    mut packets: PacketStream,
    mut udp: mpsc::Receiver<Packet>,
    mut writer: W,
) -> io::Result<()> {
    use futures_util::FutureExt;

    let mut batch = Vec::with_capacity(BYTES);
    let mut spill: Option<Bytes> = None;
    loop {
        batch.clear();
        let mut taken = 0;
        let mut terminal = None;
        if let Some(capsule) = spill.take() {
            if capsule.len() > BYTES {
                writer.write_all(&capsule).await?;
                if FLUSH_EACH {
                    writer.flush().await?;
                }
                continue;
            }
            batch.extend_from_slice(&capsule);
            taken = 1;
        }
        while taken < PACKETS {
            let next = if FAIR {
                let fut = next_h2_fair_output(&mut packets, &mut udp);
                if taken == 0 {
                    Some(fut.await)
                } else {
                    fut.now_or_never()
                }
            } else {
                let fut = next_ip_output(&mut packets, &mut udp);
                if taken == 0 {
                    Some(fut.await)
                } else {
                    fut.now_or_never()
                }
            };
            let Some(next) = next else { break };
            let Some(packet) = next else {
                terminal = Some(closed());
                break;
            };
            taken += 1;
            let Some(bytes) = packet::outgoing(packet.into_bytes()) else {
                continue;
            };
            match codec::try_append_capsule(
                codec::DATAGRAM,
                &bytes,
                MAX_RECEIVE_PACKET_SIZE,
                &mut batch,
                BYTES,
            ) {
                Ok(true) => {}
                Ok(false) => {
                    spill = Some(codec::encode_capsule(
                        codec::DATAGRAM,
                        &bytes,
                        MAX_RECEIVE_PACKET_SIZE,
                    )?);
                    break;
                }
                Err(error) => {
                    terminal = Some(error);
                    break;
                }
            }
        }
        if !batch.is_empty() {
            writer.write_all(&batch).await?;
            if FLUSH_EACH || terminal.is_some() {
                writer.flush().await?;
            }
        }
        if let Some(error) = terminal {
            return Err(error);
        }
    }
}
// Static dispatch keeps the actual IP sender unchanged and permits an
// in-memory test of a path-budget change without fake host sockets.
trait IpPacketSender: Sync {
    fn packet_budget(&self) -> usize;
    fn send_packet<'a>(
        &'a self,
        packet: &'a [u8],
    ) -> impl std::future::Future<Output = Result<(), h3_connect::IpDatagramSendError>> + Send + 'a;
    fn send_packets<'a>(
        &'a self,
        packets: &'a [Bytes],
        _frames: &'a mut Vec<Bytes>,
    ) -> impl std::future::Future<Output = Result<(), (usize, h3_connect::IpDatagramSendError)>>
    + Send
    + 'a {
        async move {
            for (index, packet) in packets.iter().enumerate() {
                self.send_packet(packet)
                    .await
                    .map_err(|error| (index, error))?;
            }
            Ok(())
        }
    }
}
impl IpPacketSender for h3_connect::IpDatagrams {
    fn packet_budget(&self) -> usize {
        self.packet_budget()
    }
    fn send_packet<'a>(
        &'a self,
        packet: &'a [u8],
    ) -> impl std::future::Future<Output = Result<(), h3_connect::IpDatagramSendError>> + Send + 'a
    {
        self.send(packet)
    }
    fn send_packets<'a>(
        &'a self,
        packets: &'a [Bytes],
        frames: &'a mut Vec<Bytes>,
    ) -> impl std::future::Future<Output = Result<(), (usize, h3_connect::IpDatagramSendError)>>
    + Send
    + 'a {
        self.send_batch(packets, frames)
    }
}
async fn pump_output<D: IpPacketSender>(
    mut packets: PacketStream,
    mut udp: mpsc::Receiver<Packet>,
    datagrams: &D,
    sink: &PacketSink,
) -> io::Result<()> {
    use futures_util::FutureExt;

    const BATCH: usize = if cfg!(any(windows, target_os = "linux")) {
        16
    } else {
        1
    };
    const UDP_FIRST: bool = cfg!(any(windows, target_os = "linux"));
    if cfg!(any(windows, target_os = "linux")) {
        packets.defer_receive_notifications();
    }
    let mut batch = Vec::with_capacity(BATCH);
    let mut frames = Vec::with_capacity(BATCH);
    loop {
        batch.clear();
        let mut taken = 0;
        let mut terminal = None;
        let maximum = datagrams.packet_budget();
        while taken < BATCH {
            let next = if taken == 0 {
                Some(next_ip_output_with(&mut packets, &mut udp, UDP_FIRST).await)
            } else {
                // Never wait for another packet just to fill a batch.
                next_ip_output_with(&mut packets, &mut udp, UDP_FIRST).now_or_never()
            };
            let Some(next) = next else { break };
            let Some(packet) = next else {
                terminal = Some(closed());
                break;
            };
            taken += 1;
            let bytes = packet.into_bytes();
            if bytes.len() > maximum {
                if let Some(feedback) = vole_netstack::build_packet_too_big(&bytes, maximum) {
                    sink.send(feedback).await.map_err(|_| closed())?;
                }
                continue;
            }
            if let Some(bytes) = packet::outgoing(bytes) {
                batch.push(bytes);
            }
        }
        packets.flush_receive_notification();
        let mut offset = 0;
        while offset < batch.len() {
            match datagrams.send_packets(&batch[offset..], &mut frames).await {
                Ok(()) => break,
                Err((index, h3_connect::IpDatagramSendError::TooLarge { packet_budget })) => {
                    // A post-ready path change affects this packet. Do not
                    // turn IPv6 rediscovery timeout into failure of every
                    // stream (including independent IPv4 siblings).
                    let failed = offset + index;
                    if let Some(feedback) =
                        vole_netstack::build_packet_too_big(&batch[failed], packet_budget)
                    {
                        sink.send(feedback).await.map_err(|_| closed())?;
                    }
                    offset = failed + 1;
                }
                Err((_, h3_connect::IpDatagramSendError::Closed)) => return Err(closed()),
            }
        }
        if let Some(error) = terminal {
            return Err(error);
        }
    }
}
async fn deliver(
    bytes: Bytes,
    sink: &PacketSink,
    registry: &Registry,
    client: &ClientConfig,
) -> io::Result<()> {
    if !packet::incoming(&bytes, client) {
        return Ok(());
    }
    if let Some(udp) = vole_netstack::parse_udp_packet_view(&bytes) {
        registry.deliver(udp.source, udp.destination, udp.payload);
    } else {
        sink.send(Packet::new(bytes)).await.map_err(|_| closed())?;
    }
    Ok(())
}
async fn pump_input(
    datagrams: &h3_connect::IpDatagrams,
    sink: &PacketSink,
    registry: &Registry,
    client: &ClientConfig,
) -> io::Result<()> {
    // Take only frames already available on this CONNECT-IP flow. Release the
    // connection lock before any delivery to a possibly backpressured sink.
    let high_throughput = cfg!(any(windows, target_os = "linux"));
    let batch = if high_throughput { 64 } else { 8 };
    let mut frames = vec![Bytes::new(); batch];
    let mut tcp_packets = Vec::with_capacity(if high_throughput { batch } else { 0 });
    loop {
        let count = datagrams.receive(&mut frames).await?;
        for frame in &mut frames[..count] {
            if datagrams.is_cancelled() {
                return Err(closed());
            }
            let bytes = std::mem::take(frame);
            if high_throughput {
                if !packet::incoming(&bytes, client) {
                    continue;
                }
                if let Some(udp) = vole_netstack::parse_udp_packet_view(&bytes) {
                    registry.deliver(udp.source, udp.destination, udp.payload);
                } else {
                    tcp_packets.push(Packet::new(bytes));
                }
            } else {
                deliver(bytes, sink, registry, client).await?;
            }
        }
        for packet in tcp_packets.drain(..) {
            sink.send(packet).await.map_err(|_| closed())?;
        }
    }
}
async fn pump_capsules<R: tokio::io::AsyncRead + Unpin>(
    mut stream: R,
    sink: &PacketSink,
    registry: &Registry,
    client: &ClientConfig,
    h2: bool,
) -> io::Result<()> {
    let mut decoder = codec::CapsuleDecoder::new(MAX_RECEIVE_PACKET_SIZE);
    #[cfg(windows)]
    if h2 {
        const CHUNK_SIZE: usize = 64 * 1024;
        let mut buf = bytes::BytesMut::with_capacity(CHUNK_SIZE);
        loop {
            buf.clear();
            if buf.capacity() < CHUNK_SIZE {
                buf.reserve(CHUNK_SIZE);
            }
            let len = stream.read_buf(&mut buf).await?;
            if len == 0 {
                decoder.finish()?;
                return Err(closed());
            }
            let chunk = buf.split().freeze();
            let mut offset = 0;
            while offset < chunk.len() {
                if let Some(capsule) = decoder.feed_bytes(&chunk, &mut offset)?
                    && capsule.kind == codec::DATAGRAM
                {
                    deliver(capsule.value, sink, registry, client).await?;
                }
            }
        }
    }
    let mut chunk = [0u8; crate::transport::STREAM_CHUNK_BYTES];
    loop {
        let len = stream.read(&mut chunk).await?;
        if len == 0 {
            decoder.finish()?;
            return Err(closed());
        }
        let mut input = &chunk[..len];
        while !input.is_empty() {
            let (consumed, capsule) = decoder.feed(input)?;
            if consumed == 0 {
                return Err(closed());
            }
            input = &input[consumed..];
            let Some(capsule) = capsule else { continue };
            match capsule.kind {
                codec::DATAGRAM if h2 => deliver(capsule.value, sink, registry, client).await?,
                codec::ADDRESS_ASSIGN | codec::ADDRESS_REQUEST if !h2 => {
                    codec::parse_addresses(capsule.kind, &capsule.value, CONTROL_ENTRIES)?;
                }
                codec::ROUTE_ADVERTISEMENT if !h2 => {
                    codec::parse_routes(&capsule.value, CONTROL_ENTRIES)?;
                }
                _ => {}
            }
        }
    }
}
fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "MASQUE IP tunnel stopped")
}

#[cfg(test)]
#[path = "h2_output_batch_memory_tests.rs"]
mod h2_output_batch_memory_tests;

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    pub(crate) fn test_config() -> Arc<MasqueOutboundConfig> {
        Arc::new(MasqueOutboundConfig {
            address: "example.invalid".into(),
            port: 443,
            private_key: String::new(),
            public_key: String::new(),
            server_name: "example.invalid".into(),
            network: MasqueNetwork::H2,
            ip: "192.0.2.2".into(),
            ipv6: String::new(),
            uri: "https://example.invalid".into(),
            mtu: 1280,
            udp: true,
            handshake_timeout: 0,
            skip_cert_verify: false,
            name_cert_verify: String::new(),
            congestion_controller: String::new(),
            ip_stack: crate::config::MasqueIpStackOptions {
                mode: "auto".into(),
                congestion_controller: String::new(),
            },
            remote_dns_resolve: false,
            dns: Vec::new(),
            local_prefixes: [Some((IpAddr::from([192, 0, 2, 2]), 32)), None],
        })
    }
    #[test]
    fn masque_ip_request_and_full_routes_use_cf_wire_contract() {
        let request = request("https://example.invalid:443/tunnel?x=1#ignored").unwrap();
        assert_eq!(request.method(), http::Method::CONNECT);
        assert_eq!(
            request.uri().path_and_query().unwrap().as_str(),
            "/tunnel?x=1"
        );
        assert_eq!(request.headers()["capsule-protocol"], "?1");
        assert_eq!(
            request
                .extensions()
                .get::<crate::transport::quiche_h3::Protocol>(),
            Some(&crate::transport::quiche_h3::Protocol::CF_CONNECT_IP)
        );
        let frame = routes().unwrap();
        let mut decoder = codec::CapsuleDecoder::new(256);
        let (_, capsule) = decoder.feed(&frame).unwrap();
        let routes = codec::parse_routes(&capsule.unwrap().value, 2).unwrap();
        assert_eq!(routes.len(), 2);
        assert!(routes.iter().all(|route| route.protocol == 0));
        assert_eq!(routes[0].start, IpAddr::from([0, 0, 0, 0]));
        assert_eq!(routes[0].end, IpAddr::from([255, 255, 255, 255]));
        assert!(routes[1].start.is_ipv6());
    }

    fn memory_engine(state: Ready, job: Option<JoinHandle<()>>) -> Engine {
        let client = ClientConfig {
            prefixes: [
                Some(ClientPrefix {
                    address: IpAddr::from([192, 0, 2, 2]),
                    prefix_len: 32,
                }),
                None,
            ],
            receive_packet_limit: MAX_RECEIVE_PACKET_SIZE,
            path_mtu_discovery: true,
        };
        let parts = NetStack::start_client(NetStackConfig::default(), client).unwrap();
        let (tx, _output) = mpsc::channel(1);
        let (_, ready) = watch::channel(state);
        Engine {
            config: test_config(),
            #[cfg(all(feature = "inbound-http", feature = "tun"))]
            bound_http: None,
            security: SecurityContext::default(),
            resolution: ResolutionContext::default(),
            remote: OnceLock::new(),
            client,
            mtu: 1500,
            cancel: CancellationToken::new(),
            tcp: parts.tcp_connector,
            tx,
            registry: Arc::new(Registry::default()),
            ready,
            users: TaskTracker::new(),
            control: parts.control,
            job: AsyncMutex::new(job),
            stop: AsyncMutex::new(()),
        }
    }
    #[tokio::test]
    async fn masque_ip_cancelled_stop_keeps_the_join_barrier() {
        let (release, work) = tokio::sync::oneshot::channel();
        let job = tokio::spawn(async move {
            let _ = work.await;
        });
        let engine = memory_engine(Ready::Pending, Some(job));
        let mut first = Box::pin(engine.stop());
        assert!(futures_util::poll!(first.as_mut()).is_pending());
        assert!(engine.cancel.is_cancelled());
        drop(first);
        assert!(engine.job.try_lock().unwrap().is_some());
        release.send(()).unwrap();
        engine.stop().await;
        assert!(engine.job.try_lock().unwrap().is_none());
    }

    #[cfg(feature = "tun")]
    #[tokio::test]
    async fn masque_ip_route_change_rejects_new_flows_and_drains_tcp_and_udp() {
        use crate::{
            dispatch::{DatagramBudget, DatagramTransport},
            egress::{EgressManager, Route},
        };
        let manager = EgressManager::default();
        let route = |index| Route {
            interface: format!("lan{index}"),
            index,
            address: [192, 0, 2, index as u8].into(),
            prefix: 0,
            gateway: None,
            metric: index.into(),
        };
        manager.publish(vec![route(2)]);
        let (_, paths) = CarrierPaths::capture(async {
            CarrierPaths::record(&manager.select([198, 51, 100, 1].into())?);
            Ok::<_, io::Error>(())
        })
        .await
        .unwrap();
        let engine = Arc::new(memory_engine(Ready::Open(paths), None));
        let (tcp, mut echo) = tokio::io::duplex(64);
        let mut stream = OwnedStream::new(Box::new(tcp), engine.cancel.child_token())
            .with_lease(engine.lease().unwrap());
        let open = || {
            super::super::datagram::Datagrams::new(
                engine.clone(),
                DatagramBudget::new(1200, 1200),
                ResolutionContext::default(),
            )
        };
        let (mut udp, outer) = CarrierPaths::capture(async { open() }).await.unwrap();
        manager.publish(vec![route(1), route(2)]);
        assert!(!outer.current());
        assert!(!engine.accepting() && open().is_err());
        let mut retired = Box::pin(engine.retire());
        assert!(futures_util::poll!(retired.as_mut()).is_pending());
        stream.write_all(b"a").await.unwrap();
        assert_eq!(echo.read_u8().await.unwrap(), b'a');
        drop(stream);
        assert!(futures_util::poll!(retired.as_mut()).is_pending());
        udp.close().await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(1), retired)
            .await
            .unwrap();
        assert!(engine.cancel.is_cancelled());
    }

    #[tokio::test]
    async fn masque_ip_memory_shared_udp_leases_cancel_and_close_independently() {
        use crate::{
            dispatch::{DatagramBudget, DatagramTransport},
            resources::observation::{ResourceKind, ResourceProbe},
            session::Datagram,
        };
        use vole_netstack::{UdpDatagram, encode_udp_packet_into, parse_udp_packet_view};

        fn reply(engine: &Engine, packet: Packet, remote: SocketAddr, payload: &[u8]) -> u16 {
            let sent = parse_udp_packet_view(packet.data()).unwrap();
            assert_eq!(sent.destination, remote);
            assert_eq!(sent.payload, payload);
            assert_eq!(sent.source.ip(), engine.local(remote.ip()).unwrap());
            let port = sent.source.port();
            let mut raw = Vec::new();
            encode_udp_packet_into(
                &UdpDatagram::new(remote, sent.source, Bytes::copy_from_slice(payload)),
                engine.mtu,
                &mut raw,
            )
            .unwrap();
            assert!(packet::incoming(&raw, &engine.client));
            let response = parse_udp_packet_view(&raw).unwrap();
            engine
                .registry
                .deliver(response.source, response.destination, response.payload);
            port
        }

        let probe = ResourceProbe::default();
        probe
            .scope(async {
                let client = ClientConfig {
                    prefixes: [
                        Some(ClientPrefix {
                            address: "192.0.2.2".parse().unwrap(),
                            prefix_len: 32,
                        }),
                        Some(ClientPrefix {
                            address: "fd00::2".parse().unwrap(),
                            prefix_len: 128,
                        }),
                    ],
                    receive_packet_limit: MAX_RECEIVE_PACKET_SIZE,
                    path_mtu_discovery: true,
                };
                let parts = NetStack::start_client(NetStackConfig::default(), client).unwrap();
                // One packet slot makes cancellation at the actual raw-IP handoff observable.
                let (tx, mut output) = mpsc::channel(1);
                let (_, ready) = watch::channel(Ready::Open(CarrierPaths::default()));
                let engine = Arc::new(Engine {
                    config: test_config(),
                    #[cfg(all(feature = "inbound-http", feature = "tun"))]
                    bound_http: None,
                    security: SecurityContext::default(),
                    resolution: ResolutionContext::default(),
                    remote: OnceLock::new(),
                    client,
                    mtu: 1500,
                    cancel: CancellationToken::new(),
                    tcp: parts.tcp_connector,
                    tx,
                    registry: Arc::new(Registry::default()),
                    ready,
                    users: TaskTracker::new(),
                    control: parts.control,
                    job: AsyncMutex::new(None),
                    stop: AsyncMutex::new(()),
                });
                let open = || {
                    super::super::datagram::Datagrams::new(
                        engine.clone(),
                        DatagramBudget::new(1200, 1200),
                        ResolutionContext::default(),
                    )
                    .unwrap()
                };
                let mut shared = open();
                let mut sibling = open();
                assert!(shared.supports_shared_destinations());
                assert_eq!(probe.snapshot().current(ResourceKind::Association), 2);
                let mut waiting = Box::pin(shared.receive());
                assert!(futures_util::poll!(waiting.as_mut()).is_pending());
                drop(waiting);
                let targets: [SocketAddr; 3] = [
                    "198.51.100.1:53".parse().unwrap(),
                    "198.51.100.2:443".parse().unwrap(),
                    "[2001:db8::1]:443".parse().unwrap(),
                ];
                let datagram = |remote, payload| Datagram {
                    remote: Destination::Ip(remote),
                    payload: Bytes::from_static(payload),
                    sniffed_domain: None,
                };
                shared.send(datagram(targets[0], b"first")).await.unwrap();
                let mut cancelled = Box::pin(shared.send(datagram(targets[1], b"cancelled")));
                assert!(futures_util::poll!(cancelled.as_mut()).is_pending());
                drop(cancelled);
                let port = reply(&engine, output.recv().await.unwrap(), targets[0], b"first");
                assert!(
                    output.try_recv().is_err(),
                    "cancelled handoff submitted an extra packet"
                );
                assert_eq!(shared.receive().await.unwrap().payload.as_ref(), b"first");
                for target in targets {
                    shared.send(datagram(target, b"shared")).await.unwrap();
                    assert_eq!(
                        reply(&engine, output.recv().await.unwrap(), target, b"shared"),
                        port
                    );
                    let response = shared.receive().await.unwrap();
                    assert_eq!(response.remote, Destination::Ip(target));
                    assert_eq!(response.payload.as_ref(), b"shared");
                }
                sibling
                    .send(datagram(targets[0], b"sibling"))
                    .await
                    .unwrap();
                let other_port = reply(
                    &engine,
                    output.recv().await.unwrap(),
                    targets[0],
                    b"sibling",
                );
                assert_ne!(port, other_port);
                assert_eq!(
                    sibling.receive().await.unwrap().payload.as_ref(),
                    b"sibling"
                );
                shared.close().await.unwrap();
                assert_eq!(probe.snapshot().current(ResourceKind::Association), 1);
                assert!(shared.send(datagram(targets[0], b"closed")).await.is_err());
                assert!(shared.receive().await.is_err());
                engine.registry.deliver(
                    targets[0],
                    SocketAddr::new(client.prefixes[0].unwrap().address, port),
                    b"late",
                );
                let mut rebuilt = open();
                let mut waiting = Box::pin(rebuilt.receive());
                assert!(futures_util::poll!(waiting.as_mut()).is_pending());
                drop(waiting);
                rebuilt
                    .send(datagram(targets[0], b"rebuilt"))
                    .await
                    .unwrap();
                let rebuilt_port = reply(
                    &engine,
                    output.recv().await.unwrap(),
                    targets[0],
                    b"rebuilt",
                );
                assert_ne!(port, rebuilt_port);
                assert_eq!(
                    rebuilt.receive().await.unwrap().payload.as_ref(),
                    b"rebuilt"
                );
                sibling
                    .send(datagram(targets[0], b"still-live"))
                    .await
                    .unwrap();
                assert_eq!(
                    reply(
                        &engine,
                        output.recv().await.unwrap(),
                        targets[0],
                        b"still-live"
                    ),
                    other_port
                );
                assert_eq!(
                    sibling.receive().await.unwrap().payload.as_ref(),
                    b"still-live"
                );
                engine.stop().await;
                assert!(sibling.receive().await.is_err());
                assert!(
                    rebuilt
                        .send(datagram(targets[0], b"stopped"))
                        .await
                        .is_err()
                );
                sibling.close().await.unwrap();
                rebuilt.close().await.unwrap();
                drop((shared, sibling, rebuilt, output, engine));
                assert!(probe.snapshot().is_idle());
            })
            .await;
    }

    #[test]
    fn masque_h2_authority_and_headers_preserve_mode_contract() {
        for (uri, authority) in [
            ("https://example.invalid/path?x=1", "example.invalid:443"),
            ("http://example.invalid:80/path", "example.invalid:80"),
            ("http://example.invalid/path", "example.invalid:443"),
            ("https://[2001:db8::1]/path", "[2001:db8::1]:443"),
        ] {
            let request = h2_request(uri).unwrap();
            assert_eq!(request.uri().authority().unwrap().as_str(), authority);
            assert!(request.uri().scheme().is_none());
            assert!(request.uri().path_and_query().is_none());
            assert_eq!(request.headers()["cf-connect-proto"], "cf-connect-ip");
            assert_eq!(request.headers()["pq-enabled"], "false");
            assert!(request.headers().get("capsule-protocol").is_none());
            assert!(
                request
                    .extensions()
                    .get::<crate::transport::quiche_h3::Protocol>()
                    .is_none()
            );
        }
    }
}

#[cfg(test)]
mod runtime_budget_tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    struct Sender {
        budget: AtomicUsize,
        shrink: AtomicBool,
        sent: AtomicUsize,
        changed: tokio::sync::Notify,
    }
    impl IpPacketSender for Sender {
        fn packet_budget(&self) -> usize {
            self.budget.load(Ordering::Acquire)
        }
        async fn send_packet<'a>(
            &'a self,
            packet: &'a [u8],
        ) -> Result<(), h3_connect::IpDatagramSendError> {
            if self.shrink.swap(false, Ordering::AcqRel) {
                self.budget.store(1200, Ordering::Release);
                return Err(h3_connect::IpDatagramSendError::TooLarge {
                    packet_budget: 1200,
                });
            }
            assert_eq!(packet[0] >> 4, 4);
            self.sent.fetch_add(1, Ordering::AcqRel);
            self.changed.notify_one();
            Ok(())
        }
    }
    #[tokio::test]
    async fn masque_runtime_ipv6_budget_shrink_does_not_stall_or_close_ipv4_sibling() {
        for shrink_on_send in [false, true] {
            let client = ClientConfig {
                prefixes: [
                    Some(ClientPrefix {
                        address: "192.0.2.2".parse().unwrap(),
                        prefix_len: 32,
                    }),
                    Some(ClientPrefix {
                        address: "fd00::2".parse().unwrap(),
                        prefix_len: 128,
                    }),
                ],
                receive_packet_limit: MAX_RECEIVE_PACKET_SIZE,
                path_mtu_discovery: true,
            };
            let parts = NetStack::start_client(
                NetStackConfig {
                    mtu: 1500,
                    ..Default::default()
                },
                client,
            )
            .unwrap();
            let (input, output) = mpsc::channel(2);
            let sender = Arc::new(Sender {
                budget: AtomicUsize::new(if shrink_on_send { 1400 } else { 1200 }),
                shrink: AtomicBool::new(shrink_on_send),
                sent: AtomicUsize::new(0),
                changed: tokio::sync::Notify::new(),
            });
            let active = sender.clone();
            let cancel = CancellationToken::new();
            let stop = cancel.clone();
            let sink = parts.packet_sink;
            let driver = tokio::spawn(async move {
                tokio::select! {()=stop.cancelled()=>{},_=pump_output(parts.packet_stream,output,&*active,&sink)=>{}}
            });
            for (source, destination, length) in [
                ("[fd00::2]:20000", "[2001:db8::1]:30000", 1300),
                ("192.0.2.2:20001", "198.51.100.1:30001", 10),
            ] {
                let mut bytes = Vec::new();
                vole_netstack::encode_udp_packet_into(
                    &vole_netstack::UdpDatagram::new(
                        source.parse().unwrap(),
                        destination.parse().unwrap(),
                        Bytes::from(vec![0u8; length]),
                    ),
                    1500,
                    &mut bytes,
                )
                .unwrap();
                input.send(Packet::new(bytes)).await.unwrap();
            }
            tokio::time::timeout(std::time::Duration::from_secs(1), async {
                while sender.sent.load(Ordering::Acquire) == 0 {
                    sender.changed.notified().await;
                }
            })
            .await
            .expect("IPv6 shrink blocked an unrelated IPv4 packet");
            assert!(!driver.is_finished());
            assert_eq!(sender.sent.load(Ordering::Acquire), 1);
            cancel.cancel();
            driver.await.unwrap();
            parts.control.stop().await;
        }
    }
}
