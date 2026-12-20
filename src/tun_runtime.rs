use std::{
    collections::{HashMap, VecDeque, hash_map::Entry},
    io,
    net::SocketAddr,
    ops::Deref,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt as _},
    sync::mpsc,
    task::JoinSet,
    time::{Instant as TokioInstant, MissedTickBehavior, interval_at, timeout},
};
use tokio_util::sync::CancellationToken;
use vole_netstack::{
    NetStack, NetStackConfig, NetStackError, NetStackStats, Packet, PacketSink, PacketStream,
    TcpListener, TcpStream, UdpDatagram, UdpPacketView, encode_udp_packet_into,
    parse_udp_packet_view,
};

use crate::{
    ResourceLimits, VoleError,
    config::{SnifferConfig, TunConfig},
    dispatch::{DatagramTransport, DispatchError, Dispatcher},
    dns::{
        ClassifiedDnsQuery, classify_query,
        runtime::{DnsQueryPermit, RuntimeDns},
    },
    http_processing::diagnostics::{Counter, increment, record_tun_ingress_header},
    platform::{TUN_PACKET_BATCH_SIZE, TunIo},
    quic_sniffer::QuicSniffer,
    resources::{
        ResourceActivity, ResourceActivityGuard, ResourceQueue, RuntimeResourceStats, observation,
    },
    session::{Datagram, DatagramSession, Destination, InboundKind, StreamSession},
    traffic::TunTrafficStats,
};

#[cfg(any(target_os = "android", all(unix, test)))]
#[path = "tun_dns_flights.rs"]
mod dns_flights;
#[cfg(any(target_os = "android", all(unix, test)))]
use dns_flights::{DnsFlight, DnsFlights};

#[cfg(any(target_os = "android", test))]
use crate::dialer::ConnectionOwnerUid;
#[cfg(any(target_os = "android", test))]
use std::sync::atomic::AtomicBool;

#[cfg(target_os = "linux")]
#[path = "tun_echo.rs"]
mod echo;
#[cfg(target_os = "linux")]
use echo::EchoIngress;
#[cfg(not(target_os = "linux"))]
struct EchoIngress;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EchoOffer {
    NotEcho,
    LocalSynthetic,
    Consumed,
}
#[cfg(not(target_os = "linux"))]
impl EchoIngress {
    fn offer(&self, _: &[u8]) -> EchoOffer {
        EchoOffer::NotEcho
    }
}
struct QueuedEchoResponse {
    packet: Packet,
    permit: tokio::sync::OwnedSemaphorePermit,
}
fn closed_echo_lane() -> mpsc::Receiver<QueuedEchoResponse> {
    let (sender, receiver) = mpsc::channel(1);
    drop(sender);
    receiver
}

#[cfg(all(test, unix))]
use crate::quic_sniffer::{QuicSniffOutcome, quic_connection_key, quic_has_unsupported_version};
#[cfg(test)]
use crate::tcp_sniffer::SniffProtocol;

#[cfg(test)]
const TUN_MTU: usize = 1_500;
const TCP_RELAY_BUFFER: usize = 4 * 1024;
const OUTBOUND_OPEN_TIMEOUT: Duration = Duration::from_secs(15);
const OUTBOUND_SEND_TIMEOUT: Duration = Duration::from_secs(15);
#[cfg(test)]
const UDP_IDLE_TIMEOUT_SECONDS: u64 = 30;
const UDP_CLEANUP_INTERVAL: Duration = Duration::from_secs(10);
const UDP_CLOSE_TIMEOUT: Duration = Duration::from_secs(1);
const TUN_NETSTACK_STATS_INTERVAL: Duration = Duration::from_secs(30);
const TUN_NETSTACK_STATS_PERIODIC_EVENT: &str = "tun_netstack_stats_periodic";
const TUN_NETSTACK_STATS_FINAL_EVENT: &str = "tun_netstack_stats_final";

static NEXT_DIAGNOSTIC_SESSION_ID: AtomicU64 = AtomicU64::new(1);

fn effective_tun_mtu(limits: ResourceLimits) -> usize {
    limits.tun_max_datagram_size
}

fn tun_netstack_config(limits: ResourceLimits, fake_icmp_echo: bool) -> NetStackConfig {
    NetStackConfig {
        mtu: effective_tun_mtu(limits),
        packet_queue: limits.packet_queue_capacity,
        tcp_accept_queue: limits.event_queue_capacity,
        tcp_recv_buffer: limits.tcp_buffer_per_direction,
        tcp_send_buffer: limits.tun_tcp_send_buffer,
        fake_icmp_echo,
        ..NetStackConfig::default()
    }
}

#[cfg(any(target_os = "android", test))]
const UDP_SAME_DEST_OWNER_RECHECK_INTERVAL: Duration = Duration::from_millis(500);

#[cfg(any(target_os = "android", test))]
#[derive(Clone)]
struct TunUidFilter {
    dialer: crate::dialer::Dialer,
    include_uid: Arc<[crate::config::UidRange]>,
    exclude_uid: Arc<[crate::config::UidRange]>,
    warned_unavailable: Arc<AtomicBool>,
}

#[cfg(any(target_os = "android", test))]
impl TunUidFilter {
    fn from_config(config: &TunConfig, dialer: crate::dialer::Dialer) -> Option<Self> {
        if config.network.include_uid.is_empty() && config.network.exclude_uid.is_empty() {
            return None;
        }
        let include_uid = crate::config::merge_uid_ranges(config.network.include_uid.clone());
        let exclude_uid = crate::config::merge_uid_ranges(config.network.exclude_uid.clone());
        Some(Self {
            // Own a TUN-lifetime initialization barrier so retiring a live
            // config generation never cancels owner-UID lookups.
            dialer: dialer.with_fresh_initialization(),
            include_uid: Arc::from(include_uid),
            exclude_uid: Arc::from(exclude_uid),
            warned_unavailable: Arc::new(AtomicBool::new(false)),
        })
    }

    fn begin_shutdown(&self) {
        self.dialer.begin_shutdown();
    }

    async fn shutdown(&self) {
        self.dialer.shutdown().await;
    }

    fn range_contains(ranges: &[crate::config::UidRange], uid: u32) -> bool {
        let index = ranges.partition_point(|range| range.start <= uid);
        index > 0 && uid <= ranges[index - 1].end
    }

    fn permits_uid(&self, uid: u32) -> bool {
        if Self::range_contains(&self.exclude_uid, uid) {
            return false;
        }
        if !self.include_uid.is_empty() && !Self::range_contains(&self.include_uid, uid) {
            return false;
        }
        true
    }

    async fn admits(
        &self,
        network: crate::config::Network,
        source: SocketAddr,
        destination: SocketAddr,
        cancellation: &CancellationToken,
    ) -> bool {
        let owner = self.owner(network, source, destination, cancellation).await;
        self.permits_owner(owner, network, destination)
    }

    async fn owner(
        &self,
        network: crate::config::Network,
        source: SocketAddr,
        destination: SocketAddr,
        cancellation: &CancellationToken,
    ) -> ConnectionOwnerUid {
        tokio::select! {
            biased;
            () = cancellation.cancelled() => ConnectionOwnerUid::Unknown,
            lookup = self.dialer.connection_owner_uid(network, source, destination) => lookup,
        }
    }

    fn permits_owner(
        &self,
        owner: ConnectionOwnerUid,
        network: crate::config::Network,
        destination: SocketAddr,
    ) -> bool {
        match owner {
            ConnectionOwnerUid::Unavailable => {
                if !self.warned_unavailable.swap(true, Ordering::AcqRel) {
                    tracing::warn!(
                        "TUN UID filter is configured, but Android owner-UID lookup is unavailable; flows will pass through"
                    );
                }
                true
            }
            ConnectionOwnerUid::Resolved(uid) => {
                let permitted = self.permits_uid(uid);
                if !permitted {
                    tracing::debug!(
                        uid,
                        ?network,
                        destination_port = destination.port(),
                        "dropping TUN flow rejected by configured UID policy"
                    );
                }
                permitted
            }
            ConnectionOwnerUid::Unknown => {
                tracing::debug!(
                    ?network,
                    destination_port = destination.port(),
                    "dropping TUN flow with unresolved owner UID under configured UID policy"
                );
                false
            }
        }
    }
}

pub(crate) struct TunRuntime {
    tun: Arc<TunIo>,
    limits: ResourceLimits,
    config: TunConfig,
    dispatcher: Arc<dyn Dispatcher>,
    dns: Option<Arc<RuntimeDns>>,
    resources: Option<Arc<dyn crate::resource::control::RuntimeResources>>,
    ipv6: bool,
    fake_icmp_echo: bool,
    sniffer: Option<Arc<SnifferConfig>>,
    traffic_stats: Arc<TunTrafficStats>,
    #[cfg(target_os = "linux")]
    echo_options: Option<echo::EchoOptions>,
    #[cfg(any(target_os = "android", test))]
    uid_filter: Option<TunUidFilter>,
}

impl TunRuntime {
    #[cfg(all(test, unix))]
    pub(crate) fn new(
        tun: TunIo,
        limits: ResourceLimits,
        dispatcher: Arc<dyn Dispatcher>,
        dns: Option<Arc<RuntimeDns>>,
        ipv6: bool,
        fake_icmp_echo: bool,
        sniffer: Option<Arc<SnifferConfig>>,
    ) -> io::Result<Self> {
        Self::new_with_stats(
            tun,
            limits,
            &TunConfig {
                mtu: u16::try_from(limits.tun_max_datagram_size)
                    .map_err(|_| io::ErrorKind::InvalidInput)?,
                udp_timeout: Duration::from_secs(UDP_IDLE_TIMEOUT_SECONDS),
                ..TunConfig::default()
            },
            dispatcher,
            dns,
            ipv6,
            fake_icmp_echo,
            sniffer,
            Arc::new(TunTrafficStats::default()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_with_stats(
        tun: TunIo,
        limits: ResourceLimits,
        config: &TunConfig,
        dispatcher: Arc<dyn Dispatcher>,
        dns: Option<Arc<RuntimeDns>>,
        ipv6: bool,
        fake_icmp_echo: bool,
        sniffer: Option<Arc<SnifferConfig>>,
        traffic_stats: Arc<TunTrafficStats>,
    ) -> io::Result<Self> {
        limits
            .validate()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        if limits.tun_max_datagram_size != usize::from(config.mtu) || config.mtu < 1_280 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN resource MTU must match tun.mtu",
            ));
        }
        Ok(Self {
            tun: Arc::new(tun),
            limits,
            config: config.clone(),
            dispatcher,
            dns: dns.filter(|dns| dns.is_enabled()),
            resources: None,
            ipv6,
            fake_icmp_echo,
            sniffer,
            traffic_stats,
            #[cfg(target_os = "linux")]
            echo_options: None,
            #[cfg(any(target_os = "android", test))]
            uid_filter: None,
        })
    }

    #[cfg(target_os = "android")]
    pub(crate) fn with_uid_filter(mut self, dialer: crate::dialer::Dialer) -> Self {
        self.uid_filter = TunUidFilter::from_config(&self.config, dialer);
        self
    }

    pub(crate) fn with_resources(
        mut self,
        resources: Option<Arc<dyn crate::resource::control::RuntimeResources>>,
    ) -> Self {
        // The provider graph owns the live policy, including a disabled one.
        // A startup fallback would otherwise revive sniffing after a reload.
        if resources.is_some() {
            self.sniffer = None;
        }
        self.resources = resources;
        self
    }

    #[cfg(target_os = "linux")]
    pub(crate) async fn with_real_echo(
        mut self,
        dialer: crate::dialer::Dialer,
        fake_ranges: [Option<crate::config::IpCidr>; 2],
        timeout: Duration,
        disabled: bool,
    ) -> io::Result<Self> {
        self.echo_options = Some(
            echo::EchoOptions::prepare(dialer, self.tun.clone(), fake_ranges, timeout, disabled)
                .await?,
        );
        Ok(self)
    }

    pub(crate) async fn run(self, cancellation: CancellationToken) -> io::Result<()> {
        let config = tun_netstack_config(self.limits, self.fake_icmp_echo);
        let resource_stats = RuntimeResourceStats::new("tun_runtime");
        tracing::info!(
            mtu = config.mtu,
            packet_queue = self.limits.packet_queue_capacity,
            event_queue = self.limits.event_queue_capacity,
            tun_udp_association_queue_capacity = self.limits.tun_udp_association_queue_capacity,
            tun_udp_response_queue_capacity = self.limits.tun_udp_response_queue_capacity,
            dns_hijack = self.dns.is_some(),
            ipv6 = self.ipv6,
            fake_icmp_echo = self.fake_icmp_echo,
            "TUN runtime starting"
        );
        let fair_egress = cfg!(windows);
        #[cfg(feature = "http-diagnostics")]
        let parts = if fair_egress {
            NetStack::start_tcp_observed_with_fair_egress(config, observe_tun_driver)
        } else {
            NetStack::start_tcp_observed(config, observe_tun_driver)
        };
        #[cfg(not(feature = "http-diagnostics"))]
        let parts = if fair_egress {
            NetStack::start_tcp_with_fair_egress(config)
        } else {
            NetStack::start_tcp(config)
        };
        let parts = parts.map_err(netstack_to_io)?;
        let control = parts.control.clone();
        let netstack_stats = parts.stats.clone();
        let mut tasks = JoinSet::new();
        #[cfg(target_os = "linux")]
        let (echo, echo_responses) = if let Some(options) = self.echo_options {
            let (ingress, responses, driver) =
                echo::channel(options, effective_tun_mtu(self.limits));
            tasks.spawn(observation::task(driver.run(cancellation.clone())));
            (Some(ingress), responses)
        } else {
            (None, closed_echo_lane())
        };
        #[cfg(not(target_os = "linux"))]
        let (echo, echo_responses): (Option<EchoIngress>, _) = (None, closed_echo_lane());
        let (udp, responses, dns_responses) = UdpIngress::new(
            UdpIngressContext {
                dispatcher: self.dispatcher.clone(),
                dns: self.dns,
                resources: self.resources,
                sniffer: self.sniffer.clone(),
                limits: self.limits,
                config: self.config.clone(),
                resource_stats: resource_stats.clone(),
                #[cfg(any(target_os = "android", test))]
                uid_filter: self.uid_filter.clone(),
            },
            cancellation.clone(),
        );

        tasks.spawn(observation::task(netstack_stats_loop(
            netstack_stats.clone(),
            cancellation.clone(),
        )));
        tasks.spawn(observation::task(
            self.traffic_stats
                .clone()
                .run_rate_clock(cancellation.clone()),
        ));
        #[cfg(not(target_os = "android"))]
        let read_stop = cancellation.clone();
        #[cfg(target_os = "android")]
        let read_stop = udp.cancellation.clone();
        #[cfg(target_os = "android")]
        let _cancel_reader_on_drop = read_stop.clone().drop_guard();
        let reader = observation::task(tun_read_loop_with_echo(
            self.tun.clone(),
            parts.packet_sink,
            self.ipv6,
            udp,
            echo,
            self.traffic_stats.clone(),
            read_stop,
        ));
        #[cfg(target_os = "android")]
        {
            // Keep the VpnService TX queue draining while HTTP and DNS tasks
            // occupy the async workers. The parent joins this reader on Stop.
            let runtime = tokio::runtime::Handle::current();
            tasks.spawn_blocking(move || runtime.block_on(reader));
        }
        #[cfg(not(target_os = "android"))]
        tasks.spawn(reader);
        tasks.spawn(observation::task(tun_write_loop_with_echo(
            self.tun,
            parts.packet_stream,
            responses,
            dns_responses,
            echo_responses,
            effective_tun_mtu(self.limits),
            self.traffic_stats,
            cancellation.clone(),
        )));
        let sniffer = self.sniffer;
        #[cfg(any(target_os = "android", test))]
        let uid_filter = self.uid_filter;
        #[cfg(any(target_os = "android", test))]
        struct UidFilterShutdownGuard(Option<TunUidFilter>);
        #[cfg(any(target_os = "android", test))]
        impl Drop for UidFilterShutdownGuard {
            fn drop(&mut self) {
                if let Some(filter) = &self.0 {
                    filter.begin_shutdown();
                }
            }
        }
        #[cfg(any(target_os = "android", test))]
        let uid_filter_guard = UidFilterShutdownGuard(uid_filter.clone());
        tasks.spawn(observation::task(tcp_loop(
            parts.tcp_listener,
            self.dispatcher.clone(),
            sniffer.clone(),
            resource_stats.clone(),
            #[cfg(any(target_os = "android", test))]
            uid_filter,
            cancellation.clone(),
        )));

        let mut first_error = tokio::select! {
            biased;
            () = cancellation.cancelled() => None,
            joined = tasks.join_next() => joined.and_then(join_result),
        };

        cancellation.cancel();
        #[cfg(any(target_os = "android", test))]
        if let Some(filter) = &uid_filter_guard.0 {
            filter.begin_shutdown();
        }
        control.stop().await;
        while let Some(joined) = tasks.join_next().await {
            if first_error.is_none() {
                first_error = join_result(joined);
            }
        }
        #[cfg(any(target_os = "android", test))]
        if let Some(filter) = &uid_filter_guard.0 {
            filter.shutdown().await;
        }
        log_netstack_stats(TUN_NETSTACK_STATS_FINAL_EVENT, &netstack_stats);
        resource_stats.log_final();
        first_error.map_or(Ok(()), Err)
    }
}

#[cfg(feature = "http-diagnostics")]
fn observe_tun_driver(event: vole_netstack::diagnostics::DriverObservation) {
    use crate::http_processing::diagnostics::add_counter;
    use vole_netstack::diagnostics::DriverObservation;
    match event {
        DriverObservation::DrivePass {
            tcp_entry_visits,
            app_rx_bytes,
            app_tx_bytes,
            no_data_progress,
        } => {
            increment(Counter::TunNetstackDriverDrivePasses);
            add_counter(Counter::TunNetstackDriverTcpEntryVisits, tcp_entry_visits);
            add_counter(Counter::TunNetstackDriverAppRxBytes, app_rx_bytes);
            add_counter(Counter::TunNetstackDriverAppTxBytes, app_tx_bytes);
            if no_data_progress {
                increment(Counter::TunNetstackDriverNoDataProgressPasses);
            }
        }
        DriverObservation::WaitIngress => increment(Counter::TunNetstackDriverWaitIngress),
        DriverObservation::WaitNotify => increment(Counter::TunNetstackDriverWaitNotify),
        DriverObservation::WaitTimer => increment(Counter::TunNetstackDriverWaitTimer),
    }
}

async fn netstack_stats_loop(
    stats: NetStackStats,
    cancellation: CancellationToken,
) -> io::Result<()> {
    let mut telemetry = interval_at(
        TokioInstant::now() + TUN_NETSTACK_STATS_INTERVAL,
        TUN_NETSTACK_STATS_INTERVAL,
    );
    telemetry.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            () = cancellation.cancelled() => return Ok(()),
            _ = telemetry.tick() => {
                log_netstack_stats(TUN_NETSTACK_STATS_PERIODIC_EVENT, &stats);
            }
        }
    }
}

fn log_netstack_stats(event: &'static str, stats: &NetStackStats) {
    let snapshot = stats.snapshot();
    tracing::info!(
        event,
        scope = "tun_netstack",
        active_tcp_current = snapshot.active_tcp,
        active_tcp_peak = snapshot.active_tcp_peak,
        half_open_tcp_current = snapshot.half_open_tcp,
        half_open_tcp_peak = snapshot.half_open_tcp_peak,
        rejected_tcp = snapshot.rejected_tcp,
        udp_drops = snapshot.dropped_udp,
        invalid_packets = snapshot.invalid_packets,
        icmp_replied = snapshot.icmp_replied,
        icmp_dropped = snapshot.icmp_dropped,
        "TUN netstack resource statistics"
    );
}

fn join_result(result: Result<io::Result<()>, tokio::task::JoinError>) -> Option<io::Error> {
    match result {
        Ok(Ok(())) => None,
        Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => None,
        Ok(Err(error)) => Some(error),
        Err(error) if error.is_cancelled() => None,
        Err(error) => Some(io::Error::other(error)),
    }
}

fn next_diagnostic_session_id() -> u64 {
    loop {
        let id = NEXT_DIAGNOSTIC_SESSION_ID.fetch_add(1, Ordering::Relaxed);
        if id != 0 {
            return id;
        }
    }
}

fn packet_ip_version(packet: &[u8]) -> u8 {
    packet.first().map_or(0, |byte| byte >> 4)
}

fn tun_ingress_allowed(ipv6: bool, packet: &[u8]) -> bool {
    ipv6 || packet_ip_version(packet) != 6
}

#[cfg(test)]
async fn tun_read_loop(
    tun: Arc<TunIo>,
    packet_sink: PacketSink,
    ipv6: bool,
    udp: UdpIngress,
    traffic_stats: Arc<TunTrafficStats>,
    cancellation: CancellationToken,
) -> io::Result<()> {
    tun_read_loop_with_echo(
        tun,
        packet_sink,
        ipv6,
        udp,
        None,
        traffic_stats,
        cancellation,
    )
    .await
}

async fn tun_read_loop_with_echo(
    tun: Arc<TunIo>,
    packet_sink: PacketSink,
    ipv6: bool,
    mut udp: UdpIngress,
    echo: Option<EchoIngress>,
    traffic_stats: Arc<TunTrafficStats>,
    cancellation: CancellationToken,
) -> io::Result<()> {
    let result = tun_read_inner(
        tun,
        packet_sink,
        ipv6,
        &mut udp,
        echo.as_ref(),
        traffic_stats,
        cancellation,
    )
    .await;
    // The reader owns all associations and DNS queries. EOF, error and
    // cancellation all join them without cancelling the caller's token.
    udp.stop().await;
    result
}

async fn tun_read_inner(
    tun: Arc<TunIo>,
    packet_sink: PacketSink,
    ipv6: bool,
    udp: &mut UdpIngress,
    echo: Option<&EchoIngress>,
    traffic_stats: Arc<TunTrafficStats>,
    cancellation: CancellationToken,
) -> io::Result<()> {
    let mtu = effective_tun_mtu(udp.context.limits);
    let mut packets: [Vec<u8>; TUN_PACKET_BATCH_SIZE] =
        std::array::from_fn(|_| Vec::with_capacity(mtu));
    let mut outcomes = Vec::with_capacity(TUN_PACKET_BATCH_SIZE);
    let cleanup_interval = UDP_CLEANUP_INTERVAL.min(udp.context.config.udp_timeout);
    let mut cleanup = interval_at(TokioInstant::now() + cleanup_interval, cleanup_interval);
    cleanup.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut first_read_logged = false;
    let mut first_ingress_logged = false;
    loop {
        let result = tokio::select! {
            biased;
            () = cancellation.cancelled() => None,
            _ = cleanup.tick() => {
                udp.cleanup();
                continue;
            }
            joined = udp.tasks.join_next(), if !udp.tasks.is_empty() => {
                udp.complete_association(joined);
                continue;
            }
            joined = udp.dns_tasks.join_next(), if !udp.dns_tasks.is_empty() => {
                if let Some(Err(error)) = joined {
                    tracing::warn!(
                        cancelled = error.is_cancelled(),
                        panicked = error.is_panic(),
                        "TUN DNS query task failed"
                    );
                }
                continue;
            }
            result = tun.read_packets(&mut packets, &mut outcomes) => Some(result),
        };
        // Progress is outside the cancellable future: account for every valid
        // consumed packet, even an EOF/cancelled batch's completed prefix.
        let up_bytes = packets
            .iter()
            .zip(&outcomes)
            .fold(0usize, |bytes, (packet, outcome)| match outcome {
                Ok(_) => {
                    increment(Counter::TunIngressReadOkPackets);
                    record_tun_ingress_header(packet);
                    bytes.saturating_add(packet.len())
                }
                Err(VoleError::InvalidPacket(_)) => {
                    increment(Counter::TunIngressReadInvalidPacketOutcomes);
                    bytes
                }
                Err(_) => bytes,
            });
        if up_bytes != 0 {
            traffic_stats.record_up(up_bytes);
        }
        let Some(result) = result else {
            return Ok(());
        };
        let processed = outcomes.len();
        for (packet, outcome) in packets.iter().zip(outcomes.drain(..)) {
            match outcome {
                Ok(_) => {}
                Err(VoleError::InvalidPacket(reason)) => {
                    tracing::debug!(%reason, "dropping invalid packet read from TUN");
                    continue;
                }
                Err(error) => return Err(vole_to_io(error)),
            }
            if cancellation.is_cancelled() {
                return Ok(());
            }
            if !first_read_logged {
                tracing::info!(
                    packet_bytes = packet.len(),
                    ip_version = packet_ip_version(packet),
                    "TUN received first packet"
                );
                first_read_logged = true;
            }
            if !tun_ingress_allowed(ipv6, packet) {
                continue;
            }
            // UDP bypasses PacketSink, so retain the same effective MTU check
            // before creating an association or admitting a DNS query.
            if packet.len() > mtu {
                increment(Counter::TunIngressMtuExceededDrops);
                tracing::debug!(
                    packet_bytes = packet.len(),
                    mtu,
                    "dropping TUN packet exceeding effective MTU"
                );
                continue;
            }
            if echo.is_some_and(|echo| echo.offer(packet) == EchoOffer::Consumed) {
                continue;
            }
            if let Some(datagram) = parse_udp_packet_view(packet) {
                udp.offer_packet(packet, datagram);
                continue;
            }
            // Give a transiently full handoff one scheduling turn to drain.
            // Persistent pressure still drops this packet, keeping unrelated
            // UDP and DNS ingress independent of TCP capacity.
            match offer_netstack_packet(
                &packet_sink,
                Packet::new(Bytes::copy_from_slice(packet)),
                &cancellation,
            )
            .await
            {
                Ok(()) => {
                    increment(Counter::TunIngressNetstackAcceptedPackets);
                    if !first_ingress_logged {
                        tracing::info!("netstack accepted first TUN packet");
                        first_ingress_logged = true;
                    }
                }
                Err(NetStackError::Stopped) => return Ok(()),
                Err(
                    error @ (NetStackError::EmptyPacket
                    | NetStackError::InvalidIpVersion
                    | NetStackError::MtuExceeded { .. }
                    | NetStackError::Backpressure),
                ) => {
                    if matches!(error, NetStackError::Backpressure) {
                        increment(Counter::TunIngressNetstackBackpressureDrops);
                        udp.context.resource_stats.queue_drop(
                            ResourceQueue::Packet,
                            udp.context.limits.packet_queue_capacity,
                        );
                    } else if matches!(error, NetStackError::MtuExceeded { .. }) {
                        increment(Counter::TunIngressMtuExceededDrops);
                    }
                    tracing::debug!(
                        error_code = ?error, "dropping packet rejected by netstack ingress"
                    );
                }
                Err(error) => return Err(netstack_to_io(error)),
            }
        }
        result.map_err(vole_to_io)?;
        // Fast-path packet and borrowed UDP offers have no channel await.
        // Charge every packet, including drops, after each bounded batch.
        for _ in 0..processed {
            tokio::task::consume_budget().await;
        }
    }
}

async fn offer_netstack_packet(
    sink: &PacketSink,
    packet: Packet,
    cancellation: &CancellationToken,
) -> Result<(), NetStackError> {
    if cancellation.is_cancelled() {
        return Err(NetStackError::Stopped);
    }
    let packet = match sink.try_send_recover(packet) {
        Ok(()) => return Ok(()),
        Err((NetStackError::Backpressure, packet)) => packet,
        Err((error, _)) => return Err(error),
    };
    // Reserve the next available slot without waiting indefinitely. Holding
    // this one packet across a yield does not create another ingress queue.
    let send = sink.send(packet);
    tokio::pin!(send);
    if let std::task::Poll::Ready(result) = futures_util::poll!(send.as_mut()) {
        return result;
    }
    tokio::task::yield_now().await;
    if cancellation.is_cancelled() {
        return Err(NetStackError::Stopped);
    }
    match futures_util::poll!(send.as_mut()) {
        std::task::Poll::Ready(result) => result,
        std::task::Poll::Pending => Err(NetStackError::Backpressure),
    }
}

enum TunOutput {
    Raw(Packet),
    Udp(QueuedUdpResponse),
    Echo(QueuedEchoResponse),
}

/// One bounded scheduling owner, not another packet queue. The cursor persists
/// across batches and closed lanes never prevent the remaining lanes draining.
struct TunOutputMux {
    raw: PacketStream,
    ordinary: mpsc::Receiver<QueuedUdpResponse>,
    dns: mpsc::Receiver<QueuedUdpResponse>,
    echo: mpsc::Receiver<QueuedEchoResponse>,
    open: [bool; 4],
    next_lane: usize,
}

impl TunOutputMux {
    fn new(
        raw: PacketStream,
        ordinary: mpsc::Receiver<QueuedUdpResponse>,
        dns: mpsc::Receiver<QueuedUdpResponse>,
        echo: mpsc::Receiver<QueuedEchoResponse>,
    ) -> Self {
        Self {
            raw,
            ordinary,
            dns,
            echo,
            open: [true; 4],
            next_lane: 0,
        }
    }

    fn try_next(&mut self) -> Option<TunOutput> {
        for offset in 0..4 {
            let lane = (self.next_lane + offset) % 4;
            if !self.open[lane] {
                continue;
            }
            let result = match lane {
                0 => self.raw.try_recv().map(TunOutput::Raw),
                1 => self.ordinary.try_recv().map(TunOutput::Udp),
                2 => self.dns.try_recv().map(TunOutput::Udp),
                _ => self.echo.try_recv().map(TunOutput::Echo),
            };
            match result {
                Ok(output) => {
                    self.next_lane = (lane + 1) % 4;
                    return Some(output);
                }
                Err(mpsc::error::TryRecvError::Disconnected) => self.open[lane] = false,
                Err(mpsc::error::TryRecvError::Empty) => {}
            }
        }
        None
    }

    async fn recv(&mut self) -> Option<TunOutput> {
        loop {
            if let Some(output) = self.try_next() {
                return Some(output);
            }
            if !self.open.iter().any(|open| *open) {
                return None;
            }
            let (lane, output) = tokio::select! {
                packet = self.raw.recv(), if self.open[0] => (0, packet.map(TunOutput::Raw)),
                response = self.ordinary.recv(), if self.open[1] => (1, response.map(TunOutput::Udp)),
                response = self.dns.recv(), if self.open[2] => (2, response.map(TunOutput::Udp)),
                response = self.echo.recv(), if self.open[3] => (3, response.map(TunOutput::Echo)),
            };
            if let Some(output) = output {
                self.next_lane = (lane + 1) % 4;
                return Some(output);
            }
            self.open[lane] = false;
        }
    }
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn tun_write_loop(
    tun: Arc<TunIo>,
    packet_stream: PacketStream,
    responses: mpsc::Receiver<QueuedUdpResponse>,
    dns_responses: mpsc::Receiver<QueuedUdpResponse>,
    mtu: usize,
    traffic_stats: Arc<TunTrafficStats>,
    cancellation: CancellationToken,
) -> io::Result<()> {
    tun_write_loop_with_echo(
        tun,
        packet_stream,
        responses,
        dns_responses,
        closed_echo_lane(),
        mtu,
        traffic_stats,
        cancellation,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn tun_write_loop_with_echo(
    tun: Arc<TunIo>,
    packet_stream: PacketStream,
    responses: mpsc::Receiver<QueuedUdpResponse>,
    dns_responses: mpsc::Receiver<QueuedUdpResponse>,
    echo_responses: mpsc::Receiver<QueuedEchoResponse>,
    mtu: usize,
    traffic_stats: Arc<TunTrafficStats>,
    cancellation: CancellationToken,
) -> io::Result<()> {
    let mut mux = TunOutputMux::new(packet_stream, responses, dns_responses, echo_responses);
    if cfg!(windows) {
        mux.raw.defer_receive_notifications();
    }
    let mut first_write_logged = false;
    let mut frames: [Vec<u8>; TUN_PACKET_BATCH_SIZE] =
        std::array::from_fn(|_| Vec::with_capacity(mtu));
    let mut raw: [Option<Packet>; TUN_PACKET_BATCH_SIZE] = std::array::from_fn(|_| None);
    let mut permits: [Option<TunDnsQueryPermit>; TUN_PACKET_BATCH_SIZE] =
        std::array::from_fn(|_| None);
    let mut echo_permits: [Option<tokio::sync::OwnedSemaphorePermit>; TUN_PACKET_BATCH_SIZE] =
        std::array::from_fn(|_| None);
    let mut outcomes = Vec::with_capacity(TUN_PACKET_BATCH_SIZE);
    loop {
        let first = tokio::select! {
            biased;
            () = cancellation.cancelled() => return Ok(()),
            output = mux.recv() => output,
        };
        let Some(first) = first else {
            return Ok(());
        };
        let mut first = Some(first);
        let mut count = 0;
        let mut processed = 0;
        // Invalid UDP output also consumes work budget. A malformed producer
        // cannot keep us in an unlimited ready-drain loop.
        for _ in 0..TUN_PACKET_BATCH_SIZE {
            if cancellation.is_cancelled() {
                mux.raw.flush_receive_notification();
                return Ok(());
            }
            let Some(output) = first.take().or_else(|| mux.try_next()) else {
                break;
            };
            processed += 1;
            match output {
                TunOutput::Raw(packet) => raw[count] = Some(packet),
                TunOutput::Echo(QueuedEchoResponse { packet, permit }) => {
                    raw[count] = Some(packet);
                    echo_permits[count] = Some(permit);
                }
                TunOutput::Udp(QueuedUdpResponse {
                    datagram,
                    dns_permit,
                }) => {
                    if let Err(error) = encode_udp_packet_into(&datagram, mtu, &mut frames[count]) {
                        tracing::debug!(
                            error_code = ?error, "dropping UDP response that cannot be emitted to TUN"
                        );
                        continue;
                    }
                    permits[count] = dns_permit;
                }
            }
            count += 1;
        }
        mux.raw.flush_receive_notification();
        if count != 0 {
            let slices: [&[u8]; TUN_PACKET_BATCH_SIZE] = std::array::from_fn(|index| {
                raw[index]
                    .as_ref()
                    .map_or(frames[index].as_slice(), Packet::data)
            });
            #[cfg(any(target_os = "android", all(unix, test)))]
            let write = tun.write_packets_with_completion(
                &slices[..count],
                &mut outcomes,
                |index, accepted| {
                    if let Some(mut permit) = permits[index].take()
                        && accepted
                        && let Some(flight) = permit.flight.take()
                    {
                        flight.delivered();
                    }
                },
            );
            #[cfg(not(any(target_os = "android", all(unix, test))))]
            let write = tun.write_packets(&slices[..count], &mut outcomes);
            let result = tokio::select! {
                biased;
                () = cancellation.cancelled() => None,
                result = write => Some(result),
            };
            // Platform completion is the ownership boundary for each DNS
            // permit. Unaccepted suffixes stay owned until error/cancel/drop.
            let mut down_bytes = 0usize;
            for (index, outcome) in outcomes.drain(..).enumerate() {
                permits[index].take();
                echo_permits[index].take();
                match outcome {
                    Ok(_) => {
                        down_bytes = down_bytes.saturating_add(slices[index].len());
                        if !first_write_logged {
                            tracing::info!(
                                packet_bytes = slices[index].len(),
                                ip_version = packet_ip_version(slices[index]),
                                "TUN emitted first packet"
                            );
                            first_write_logged = true;
                        }
                    }
                    Err(VoleError::InvalidPacket(reason)) => {
                        tracing::debug!(%reason, "dropping invalid packet emitted by netstack");
                    }
                    Err(error) => {
                        traffic_stats.record_down(down_bytes);
                        return Err(vole_to_io(error));
                    }
                }
            }
            if down_bytes != 0 {
                traffic_stats.record_down(down_bytes);
            }
            let Some(result) = result else {
                return Ok(());
            };
            result.map_err(vole_to_io)?;
        }
        for index in 0..count {
            raw[index] = None;
            permits[index] = None;
            echo_permits[index] = None;
        }
        for _ in 0..processed {
            tokio::task::consume_budget().await;
        }
    }
}

async fn tcp_loop(
    mut listener: TcpListener,
    dispatcher: Arc<dyn Dispatcher>,
    sniffer: Option<Arc<SnifferConfig>>,
    resource_stats: RuntimeResourceStats,
    #[cfg(any(target_os = "android", test))] uid_filter: Option<TunUidFilter>,
    cancellation: CancellationToken,
) -> io::Result<()> {
    let mut sessions = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            () = cancellation.cancelled() => break,
            joined = sessions.join_next(), if !sessions.is_empty() => {
                if let Some(Err(error)) = joined {
                    tracing::warn!(
                        cancelled = error.is_cancelled(),
                        panicked = error.is_panic(),
                        "TUN TCP relay task failed"
                    );
                }
            }
            stream = listener.accept() => {
                let Some(stream) = stream else { break; };
                let session_id = next_diagnostic_session_id();
                let destination = stream.destination_addr();
                tracing::debug!(
                    session_id,
                    ip_version = if destination.is_ipv4() { 4 } else { 6 },
                    destination_port = destination.port(),
                    "TUN TCP session accepted"
                );
                let activity = resource_stats.begin(ResourceActivity::TcpSession);
                sessions.spawn(observation::task(relay_tcp(
                    session_id,
                    stream,
                    dispatcher.clone(),
                    sniffer.clone(),
                    activity,
                    #[cfg(any(target_os = "android", test))]
                    uid_filter.clone(),
                    cancellation.clone(),
                )));
            }
        }
    }
    while sessions.join_next().await.is_some() {}
    Ok(())
}

async fn relay_tcp(
    session_id: u64,
    mut inbound: TcpStream,
    dispatcher: Arc<dyn Dispatcher>,
    sniffer: Option<Arc<SnifferConfig>>,
    _activity: ResourceActivityGuard,
    #[cfg(any(target_os = "android", test))] uid_filter: Option<TunUidFilter>,
    cancellation: CancellationToken,
) {
    let destination = inbound.destination_addr();
    #[cfg(any(target_os = "android", test))]
    if let Some(filter) = &uid_filter
        && !filter
            .admits(
                crate::config::Network::Tcp,
                inbound.source_addr(),
                destination,
                &cancellation,
            )
            .await
    {
        return;
    }
    let destination_port = destination.port();
    let ip_version = if destination.is_ipv4() { 4 } else { 6 };
    let mut session = StreamSession {
        metadata: crate::session::InboundMetadata::new(destination_port),
        inbound: InboundKind::Tun,
        source: inbound.source_addr(),
        destination: Destination::Ip(destination),
        sniffed_domain: None,
    };
    #[cfg(feature = "inbound-http")]
    let (mut inbound, dispatcher) = {
        let mut prefix = Vec::new();
        let mut selected = dispatcher;
        if let Some(http) = selected.http_context() {
            selected = http.dispatcher().clone();
            if http.candidate_port(destination_port) {
                match http
                    .try_intercept(&mut inbound, session.clone(), cancellation.clone())
                    .await
                {
                    Ok(crate::http_processing::Intercept::Handled) => return,
                    Ok(crate::http_processing::Intercept::Transparent { prefix: bytes }) => {
                        prefix = bytes;
                    }
                    Err(_) => return,
                }
            }
        }
        (
            crate::http_processing::io::Replay::new(prefix, inbound),
            selected,
        )
    };
    let plan = match dispatcher
        .sniff_plan(session.source, &session.destination)
        .await
    {
        Ok(plan) => plan,
        Err(_) => return,
    }
    .or_else(|| sniffer.map(|config| crate::sniffing::Plan::standalone(config, destination_port)));
    let prefetched = if let Some(plan) = plan {
        let plan = plan.with_cancellation(cancellation.clone());
        tokio::select! { biased; () = cancellation.cancelled() => return,
        bytes = plan.sniff(&mut inbound, &mut session) => match bytes { Ok(bytes) => bytes, Err(_) => return } }
    } else {
        Vec::new()
    };
    let connect = dispatcher.connect_tcp(session);
    #[cfg(all(windows, feature = "outbound-vless"))]
    let connect = crate::dispatch::windows_tun_upload::capture(connect);
    #[cfg(not(all(windows, feature = "outbound-vless")))]
    let connect = async { (connect.await, None) };
    let connected = tokio::select! {
        biased;
        () = cancellation.cancelled() => return,
        connected = timeout(OUTBOUND_OPEN_TIMEOUT, connect) => connected,
    };
    let (mut outbound, upload_buffer) = match connected {
        Ok((Ok(outbound), upload_buffer)) => {
            tracing::debug!(
                session_id,
                ip_version,
                destination_port,
                "TUN TCP outbound connected"
            );
            (outbound, upload_buffer)
        }
        Ok((Err(error), _)) => {
            tracing::warn!(
                session_id,
                ip_version,
                destination_port,
                error_code = error.diagnostic_code(),
                "TUN TCP outbound connect failed"
            );
            return;
        }
        Err(_) => {
            tracing::warn!(
                session_id,
                ip_version,
                destination_port,
                timeout_seconds = OUTBOUND_OPEN_TIMEOUT.as_secs(),
                "TUN TCP outbound connect timed out"
            );
            return;
        }
    };
    let prefetched_bytes = u64::try_from(prefetched.len()).unwrap_or(u64::MAX);
    if !prefetched.is_empty() {
        let replayed = tokio::select! {
            biased;
            () = cancellation.cancelled() => return,
            replayed = timeout(OUTBOUND_SEND_TIMEOUT, async {
                outbound.write_all(&prefetched).await?;
                // Buffered protocol writers may accept the whole sniffed
                // flight without sending it. The relay has no knowledge of
                // that earlier write, so finish it before waiting for a reply.
                outbound.flush().await
            }) => replayed,
        };
        match replayed {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                tracing::warn!(
                    session_id,
                    error_kind = ?error.kind(),
                    prefetched_bytes,
                    "TUN TCP sniffed prefix replay failed"
                );
                return;
            }
            Err(_) => {
                tracing::warn!(
                    session_id,
                    prefetched_bytes,
                    timeout_seconds = OUTBOUND_SEND_TIMEOUT.as_secs(),
                    "TUN TCP sniffed prefix replay timed out"
                );
                return;
            }
        }
    }
    drop(prefetched);
    let relayed = tokio::select! {
        biased;
        () = cancellation.cancelled() => Ok((0, 0)),
        copied = copy_tcp_relay(&mut inbound, &mut outbound, upload_buffer) => copied,
    };
    match relayed {
        Ok((uploaded_bytes, downloaded_bytes)) => tracing::debug!(
            session_id,
            uploaded_bytes = uploaded_bytes.saturating_add(prefetched_bytes),
            downloaded_bytes,
            "TUN TCP relay finished"
        ),
        Err(error) => tracing::warn!(
            session_id,
            error_kind = ?error.kind(),
            error = %error,
            "TUN TCP relay failed"
        ),
    }
}

async fn copy_tcp_relay(
    inbound: &mut (impl AsyncRead + AsyncWrite + Unpin),
    outbound: &mut (impl AsyncRead + AsyncWrite + Unpin),
    upload_buffer: Option<usize>,
) -> io::Result<(u64, u64)> {
    tokio::io::copy_bidirectional_with_sizes(
        inbound,
        outbound,
        upload_buffer
            .unwrap_or(TCP_RELAY_BUFFER)
            .max(TCP_RELAY_BUFFER),
        TCP_RELAY_BUFFER,
    )
    .await
}

#[cfg(test)]
fn configured_sniff_protocol(config: &SnifferConfig, port: u16) -> Option<SniffProtocol> {
    if config.matches_http_port(port) {
        Some(SniffProtocol::Http)
    } else if config.matches_tls_port(port) {
        Some(SniffProtocol::Tls)
    } else {
        None
    }
}

fn configured_quic_sniffing(config: Option<&SnifferConfig>, port: u16) -> bool {
    config.is_some_and(|config| config.matches_quic_port(port))
}

#[derive(Clone)]
struct AssociationClock {
    started: TokioInstant,
    #[cfg(test)]
    injected_tick: Option<Arc<AtomicU64>>,
}

impl AssociationClock {
    fn realtime() -> Self {
        Self {
            started: TokioInstant::now(),
            #[cfg(test)]
            injected_tick: None,
        }
    }

    #[cfg(test)]
    fn injected(tick: Arc<AtomicU64>) -> Self {
        Self {
            started: TokioInstant::now(),
            injected_tick: Some(tick),
        }
    }

    fn now(&self) -> u64 {
        #[cfg(test)]
        if let Some(tick) = &self.injected_tick {
            return tick.load(Ordering::Acquire);
        }
        self.started.elapsed().as_secs()
    }
}

struct UdpAssociation {
    generation: u64,
    sender: mpsc::Sender<UdpDatagram>,
    cancellation: CancellationToken,
    last_activity: Arc<AtomicU64>,
}

impl UdpAssociation {
    fn touch(&self, tick: u64) {
        self.last_activity.store(tick, Ordering::Release);
    }

    fn idle_seconds(&self, now: u64) -> u64 {
        now.saturating_sub(self.last_activity.load(Ordering::Acquire))
    }
}

fn remove_completed_association(
    associations: &mut HashMap<SocketAddr, UdpAssociation>,
    source: SocketAddr,
    generation: u64,
) -> Option<UdpAssociation> {
    if associations
        .get(&source)
        .is_some_and(|association| association.generation == generation)
    {
        associations.remove(&source)
    } else {
        None
    }
}

fn take_expired_or_closed_associations(
    associations: &mut HashMap<SocketAddr, UdpAssociation>,
    now: u64,
    idle_timeout: Duration,
) -> Vec<(SocketAddr, UdpAssociation)> {
    let sources = associations
        .iter()
        .filter_map(|(source, association)| {
            (association.sender.is_closed()
                || association.idle_seconds(now) >= idle_timeout.as_secs())
            .then_some(*source)
        })
        .collect::<Vec<_>>();
    sources
        .into_iter()
        .filter_map(|source| {
            associations
                .remove(&source)
                .map(|association| (source, association))
        })
        .collect()
}

fn cancel_removed_associations(removed: Vec<(SocketAddr, UdpAssociation)>) {
    for (_source, association) in removed {
        tracing::debug!(
            association_id = association.generation,
            "TUN UDP association cleaned up"
        );
        // The map entry has already been removed, so a stale completion can
        // never delete a replacement generation for the same source.
        association.cancellation.cancel();
    }
}

enum AssociationInputResult {
    Queued,
    Full,
    Closed,
}

fn try_queue_association_input(
    association: &UdpAssociation,
    datagram: UdpPacketView<'_>,
    now: u64,
    association_queue: usize,
    resource_stats: &RuntimeResourceStats,
) -> AssociationInputResult {
    match association.sender.try_reserve() {
        Ok(permit) => {
            permit.send(UdpDatagram::new(
                datagram.source,
                datagram.destination,
                Bytes::copy_from_slice(datagram.payload),
            ));
            association.touch(now);
            AssociationInputResult::Queued
        }
        Err(mpsc::error::TrySendError::Full(())) => {
            resource_stats.queue_drop(ResourceQueue::UdpAssociation, association_queue);
            AssociationInputResult::Full
        }
        Err(mpsc::error::TrySendError::Closed(())) => AssociationInputResult::Closed,
    }
}

struct UdpIngressContext {
    dispatcher: Arc<dyn Dispatcher>,
    dns: Option<Arc<RuntimeDns>>,
    resources: Option<Arc<dyn crate::resource::control::RuntimeResources>>,
    sniffer: Option<Arc<SnifferConfig>>,
    limits: ResourceLimits,
    config: TunConfig,
    resource_stats: RuntimeResourceStats,
    #[cfg(any(target_os = "android", test))]
    uid_filter: Option<TunUidFilter>,
}

type UdpAssociationCompletion = (SocketAddr, u64, io::Result<()>);

/// Owned by the TUN reader; there is no all-source UDP handoff.
struct UdpIngress {
    context: UdpIngressContext,
    associations: HashMap<SocketAddr, UdpAssociation>,
    tasks: JoinSet<UdpAssociationCompletion>,
    dns_tasks: JoinSet<()>,
    #[cfg(any(target_os = "android", all(unix, test)))]
    dns_flights: DnsFlights,
    responses: mpsc::Sender<QueuedUdpResponse>,
    dns_responses: mpsc::Sender<QueuedUdpResponse>,
    cancellation: CancellationToken,
    association_clock: AssociationClock,
}

impl UdpIngress {
    fn new(
        context: UdpIngressContext,
        cancellation: CancellationToken,
    ) -> (
        Self,
        mpsc::Receiver<QueuedUdpResponse>,
        mpsc::Receiver<QueuedUdpResponse>,
    ) {
        let (responses, response_rx) =
            mpsc::channel(context.limits.tun_udp_response_queue_capacity);
        let (dns_responses, dns_rx) = mpsc::channel(context.limits.tun_dns_response_queue_capacity);
        #[cfg(any(target_os = "android", all(unix, test)))]
        let dns_flights = DnsFlights::new(context.limits.tun_dns_response_queue_capacity);
        (
            Self {
                context,
                associations: HashMap::new(),
                tasks: JoinSet::new(),
                dns_tasks: JoinSet::new(),
                #[cfg(any(target_os = "android", all(unix, test)))]
                dns_flights,
                responses,
                dns_responses,
                cancellation: cancellation.child_token(),
                association_clock: AssociationClock::realtime(),
            },
            response_rx,
            dns_rx,
        )
    }

    #[cfg(all(unix, test))]
    fn offer(&mut self, datagram: UdpPacketView<'_>) {
        self.offer_packet(&[], datagram);
    }

    fn offer_packet(&mut self, _packet: &[u8], datagram: UdpPacketView<'_>) {
        if self.cancellation.is_cancelled() {
            return;
        }
        if self.context.config.hijacks_dns(datagram.destination)
            && let Some(snapshot) = self
                .context
                .resources
                .as_ref()
                .and_then(|resources| resources.dns())
                .or_else(|| {
                    self.context
                        .dns
                        .clone()
                        .map(|dns| crate::resource::control::DnsSnapshot {
                            dns,
                            _generation: None,
                        })
                })
            && snapshot.dns.is_enabled()
        {
            let classified = match classify_query(datagram.payload) {
                Ok(query) => query,
                Err(error) => {
                    tracing::debug!(%error, "dropping invalid TUN DNS datagram");
                    return;
                }
            };
            #[cfg(any(target_os = "android", all(unix, test)))]
            let (payload, flight) = {
                let epoch = snapshot.dns.try_tun_query_epoch();
                let Some(admitted) = self.dns_flights.admit(
                    datagram,
                    &snapshot.dns,
                    epoch.as_deref().copied(),
                    _packet,
                ) else {
                    return;
                };
                admitted
            };
            #[cfg(not(any(target_os = "android", all(unix, test))))]
            let payload = Bytes::copy_from_slice(datagram.payload);
            let permit = TunDnsQueryPermit {
                dns: snapshot
                    .dns
                    .begin_query()
                    .with_cancellation(self.cancellation.clone()),
                #[cfg(any(target_os = "android", all(unix, test)))]
                flight,
            };
            let request = TunDnsQuery {
                datagram: UdpDatagram::new(datagram.source, datagram.destination, payload),
                classified,
                permit,
            };
            self.dns_tasks.spawn(observation::task(run_tun_dns_query(
                snapshot,
                request,
                self.dns_responses.clone(),
                effective_tun_mtu(self.context.limits),
                self.context.resource_stats.clone(),
                #[cfg(any(target_os = "android", test))]
                self.context.uid_filter.clone(),
                self.cancellation.clone(),
            )));
            return;
        }
        let source = datagram.source;
        let entry = self.associations.entry(source);
        // A UID change closes input before the old transport finishes
        // draining. Its completion cannot remove the next generation.
        #[cfg(any(target_os = "android", test))]
        let entry = match entry {
            Entry::Occupied(previous)
                if self.context.uid_filter.is_some() && previous.get().sender.is_closed() =>
            {
                previous.remove().cancellation.cancel();
                self.associations.entry(source)
            }
            other => other,
        };
        if let Entry::Vacant(entry) = entry {
            let association_id = next_diagnostic_session_id();
            tracing::debug!(association_id, "TUN UDP association created");
            let (sender, receiver) =
                mpsc::channel(self.context.limits.tun_udp_association_queue_capacity);
            let child_cancellation = self.cancellation.child_token();
            let last_activity = Arc::new(AtomicU64::new(self.association_clock.now()));
            entry.insert(UdpAssociation {
                generation: association_id,
                sender,
                cancellation: child_cancellation.clone(),
                last_activity: last_activity.clone(),
            });
            let activity = self
                .context
                .resource_stats
                .begin(ResourceActivity::UdpAssociation);
            self.tasks.spawn(observation::task(run_udp_association(
                receiver,
                activity,
                UdpAssociationTaskContext {
                    association_id,
                    source,
                    responses: self.responses.clone(),
                    dispatcher: self.context.dispatcher.clone(),
                    resource_stats: self.context.resource_stats.clone(),
                    association_clock: self.association_clock.clone(),
                    last_activity,
                    tun_mtu: effective_tun_mtu(self.context.limits),
                    udp_timeout: self.context.config.udp_timeout,
                    sniffer: self.context.sniffer.clone(),
                    #[cfg(any(target_os = "android", test))]
                    uid_filter: self.context.uid_filter.clone(),
                    cancellation: child_cancellation,
                },
            )));
        }
        let Some(association) = self.associations.get(&source) else {
            return;
        };
        let generation = association.generation;
        match try_queue_association_input(
            association,
            datagram,
            self.association_clock.now(),
            self.context.limits.tun_udp_association_queue_capacity,
            &self.context.resource_stats,
        ) {
            AssociationInputResult::Queued | AssociationInputResult::Full => {}
            AssociationInputResult::Closed => {
                if let Some(association) =
                    remove_completed_association(&mut self.associations, source, generation)
                {
                    association.cancellation.cancel();
                }
                // Do not retry this packet against a replacement generation.
                tracing::debug!("dropping TUN UDP datagram for a closing association");
            }
        }
    }

    fn cleanup(&mut self) {
        cancel_removed_associations(take_expired_or_closed_associations(
            &mut self.associations,
            self.association_clock.now(),
            self.context.config.udp_timeout,
        ));
    }

    fn complete_association(
        &mut self,
        joined: Option<Result<UdpAssociationCompletion, tokio::task::JoinError>>,
    ) {
        match joined {
            Some(Ok((source, association_id, result))) => {
                remove_completed_association(&mut self.associations, source, association_id);
                match result {
                    Ok(()) => tracing::debug!(association_id, "TUN UDP association closed"),
                    Err(error) => tracing::warn!(
                        association_id, error_kind = ?error.kind(), "TUN UDP association failed"
                    ),
                }
            }
            Some(Err(error)) => tracing::warn!(
                cancelled = error.is_cancelled(),
                panicked = error.is_panic(),
                "TUN UDP association task failed"
            ),
            None => {}
        }
    }

    async fn stop(&mut self) {
        self.cancellation.cancel();
        self.dns_tasks.abort_all();
        while self.dns_tasks.join_next().await.is_some() {}
        for (_, association) in self.associations.drain() {
            association.cancellation.cancel();
        }
        while self.tasks.join_next().await.is_some() {}
    }
}

impl Drop for UdpIngress {
    fn drop(&mut self) {
        self.cancellation.cancel();
        // Only a cancellation fallback: normal stop explicitly joins children.
        self.tasks.abort_all();
        self.dns_tasks.abort_all();
    }
}

struct TunDnsQueryPermit {
    dns: DnsQueryPermit,
    #[cfg(any(target_os = "android", all(unix, test)))]
    flight: Option<DnsFlight>,
}

struct QueuedUdpResponse {
    datagram: UdpDatagram,
    dns_permit: Option<TunDnsQueryPermit>,
}

impl QueuedUdpResponse {
    fn ordinary(datagram: UdpDatagram) -> Self {
        Self {
            datagram,
            dns_permit: None,
        }
    }

    fn dns(datagram: UdpDatagram, permit: TunDnsQueryPermit) -> Self {
        Self {
            datagram,
            dns_permit: Some(permit),
        }
    }
}

impl Deref for QueuedUdpResponse {
    type Target = UdpDatagram;

    fn deref(&self) -> &Self::Target {
        &self.datagram
    }
}

// The classification belongs to these exact client bytes. Rewritten upstream
// packets keep their own IDs, parsing, and response validation.
struct TunDnsQuery {
    datagram: UdpDatagram,
    classified: ClassifiedDnsQuery,
    permit: TunDnsQueryPermit,
}

async fn run_tun_dns_query(
    snapshot: crate::resource::control::DnsSnapshot,
    request: TunDnsQuery,
    responses: mpsc::Sender<QueuedUdpResponse>,
    tun_mtu: usize,
    resource_stats: RuntimeResourceStats,
    #[cfg(any(target_os = "android", test))] uid_filter: Option<TunUidFilter>,
    cancellation: CancellationToken,
) {
    // Keep the resource generation alive through the response handoff.
    let crate::resource::control::DnsSnapshot { dns, _generation } = snapshot;
    let TunDnsQuery {
        datagram,
        classified,
        permit,
    } = request;
    #[cfg(any(target_os = "android", test))]
    if let Some(filter) = &uid_filter
        && !filter
            .admits(
                crate::config::Network::Udp,
                datagram.source,
                datagram.destination,
                &cancellation,
            )
            .await
    {
        return;
    }
    let response = tokio::select! {
        biased;
        () = cancellation.cancelled() => return,
        response = dns.exchange_admitted(&datagram.payload, &classified, &permit.dns) => match response {
            Ok(response) => response,
            Err(error) => {
                tracing::debug!(%error, "dropping invalid TUN DNS datagram");
                return;
            }
        },
    };
    let Some(response) = complete_tun_dns_response(&datagram, response, tun_mtu) else {
        return;
    };
    match responses.try_send(QueuedUdpResponse::dns(response, permit)) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(_)) => {
            resource_stats.queue_drop(ResourceQueue::Dns, responses.max_capacity());
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            tracing::debug!("dropping TUN DNS response because the response queue is closed");
        }
    }
}

enum ResponseQueueResult {
    Queued,
    Pending(UdpDatagram),
    Closed,
}

fn try_queue_tun_udp_response(
    responses: &mpsc::Sender<QueuedUdpResponse>,
    response: UdpDatagram,
    last_activity: &AtomicU64,
    now: u64,
) -> ResponseQueueResult {
    match responses.try_send(QueuedUdpResponse::ordinary(response)) {
        Ok(()) => {
            last_activity.store(now, Ordering::Release);
            ResponseQueueResult::Queued
        }
        Err(mpsc::error::TrySendError::Full(response)) => {
            ResponseQueueResult::Pending(response.datagram)
        }
        Err(mpsc::error::TrySendError::Closed(_)) => ResponseQueueResult::Closed,
    }
}

fn complete_tun_dns_response(
    request: &UdpDatagram,
    response: Vec<u8>,
    tun_mtu: usize,
) -> Option<UdpDatagram> {
    if response.len()
        > usize::from(DatagramSession::for_tun(request.source, tun_mtu).max_response_payload_size())
    {
        tracing::debug!(
            response_bytes = response.len(),
            "dropping oversized TUN DNS UDP response"
        );
        return None;
    }
    Some(UdpDatagram::new(
        request.destination,
        request.source,
        response,
    ))
}

enum AssociationEvent<'a> {
    Cancelled,
    SniffDeadline,
    ReadySend,
    #[cfg(target_vendor = "apple")]
    SendFinished(crate::dispatch::TunSendOutcome),
    Inbound(Option<UdpDatagram>),
    Outbound(Result<Datagram, DispatchError>),
    ResponseCapacity(Result<mpsc::Permit<'a, QueuedUdpResponse>, mpsc::error::SendError<()>>),
}

#[cfg(all(test, unix))]
use crate::udp_sniffing::{
    QUIC_SNIFF_FLOW_MAX, QUIC_SNIFF_PENDING_BYTES_MAX, QUIC_SNIFF_PENDING_DATAGRAM_MAX,
    QUIC_SNIFF_TIMEOUT,
};
use crate::udp_sniffing::{QUIC_SNIFF_READY_DATAGRAM_MAX, QuicSniffEngine};
type PreparedTunUdpDatagram = crate::udp_sniffing::PreparedDatagram<UdpDatagram>;
type QuicIngressResult = crate::udp_sniffing::IngressResult<UdpDatagram>;
type UdpQuicSniffState<S, F> = crate::udp_sniffing::SniffState<S, F, UdpDatagram>;

struct UdpAssociationTaskContext {
    association_id: u64,
    source: SocketAddr,
    responses: mpsc::Sender<QueuedUdpResponse>,
    dispatcher: Arc<dyn Dispatcher>,
    resource_stats: RuntimeResourceStats,
    association_clock: AssociationClock,
    last_activity: Arc<AtomicU64>,
    tun_mtu: usize,
    udp_timeout: Duration,
    sniffer: Option<Arc<SnifferConfig>>,
    #[cfg(any(target_os = "android", test))]
    uid_filter: Option<TunUidFilter>,
    cancellation: CancellationToken,
}

// One uncommitted response per source, with no additional queue or task.
// Cancellation discards it rather than waiting for a stopped TUN writer.
struct PendingUdpResponse<'a> {
    datagram: Option<UdpDatagram>,
    context: &'a UdpAssociationTaskContext,
}

impl Drop for PendingUdpResponse<'_> {
    fn drop(&mut self) {
        if self.datagram.is_some() {
            self.context.resource_stats.queue_drop(
                ResourceQueue::UdpResponse,
                self.context.responses.max_capacity(),
            );
        }
    }
}

async fn run_udp_association(
    mut inbound: mpsc::Receiver<UdpDatagram>,
    _activity: ResourceActivityGuard,
    context: UdpAssociationTaskContext,
) -> (SocketAddr, u64, io::Result<()>) {
    let result = run_udp_association_inner(&mut inbound, &context).await;
    (context.source, context.association_id, result)
}

async fn run_udp_association_inner(
    inbound: &mut mpsc::Receiver<UdpDatagram>,
    context: &UdpAssociationTaskContext,
) -> io::Result<()> {
    run_udp_association_inner_with_quic_factory(inbound, context, QuicSniffer::new).await
}

async fn wait_for_quic_sniff_deadline(deadline: Option<TokioInstant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

async fn prepare_tun_udp_datagram(
    prepared: PreparedTunUdpDatagram,
    context: &UdpAssociationTaskContext,
) -> io::Result<(Datagram, Option<crate::quic_sniffer::QuicConnectionKey>)> {
    let PreparedTunUdpDatagram {
        datagram,
        mut sniffed_domain,
        flow_id,
    } = prepared;
    if let Some(plan) = context
        .dispatcher
        .sniff_plan(context.source, &Destination::Ip(datagram.destination))
        .await
        .map_err(dispatch_to_io)?
        .or_else(|| {
            context.sniffer.clone().map(|config| {
                crate::sniffing::Plan::standalone(config, datagram.destination.port())
            })
        })
        && let Some(host) = sniffed_domain.as_ref()
        && !plan.accepts(host).map_err(io::Error::other)?
    {
        sniffed_domain = None;
    }
    let datagram = Datagram {
        remote: Destination::Ip(datagram.destination),
        payload: datagram.payload,
        sniffed_domain,
    };
    Ok((datagram, flow_id))
}

#[cfg(any(not(target_vendor = "apple"), test))]
async fn send_tun_udp_datagram(
    transport: &mut dyn DatagramTransport,
    prepared: PreparedTunUdpDatagram,
    context: &UdpAssociationTaskContext,
) -> io::Result<bool> {
    let (datagram, flow_id) = prepare_tun_udp_datagram(prepared, context).await?;
    send_prepared_tun_udp_datagram(transport, datagram, flow_id, context).await
}

async fn send_prepared_tun_udp_datagram(
    transport: &mut dyn DatagramTransport,
    datagram: Datagram,
    flow_id: Option<crate::quic_sniffer::QuicConnectionKey>,
    context: &UdpAssociationTaskContext,
) -> io::Result<bool> {
    let send_datagram = async {
        match flow_id {
            Some(flow_id) => {
                transport
                    .send_with_flow_id(datagram, &flow_id.routing_identity())
                    .await
            }
            None => transport.send(datagram).await,
        }
    };
    let send = tokio::select! {
        biased;
        () = context.cancellation.cancelled() => return Ok(false),
        result = timeout(OUTBOUND_SEND_TIMEOUT, send_datagram) => result,
    };
    match send {
        Ok(Ok(())) => Ok(true),
        Ok(Err(error)) => Err(dispatch_to_io(error)),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "TUN UDP outbound send timed out",
        )),
    }
}

#[cfg(target_vendor = "apple")]
struct PendingTunOperation {
    send: crate::dispatch::TunPendingSend,
    deadline: TokioInstant,
}

#[cfg(target_vendor = "apple")]
async fn wait_tun_send(
    pending: &mut Option<PendingTunOperation>,
) -> crate::dispatch::TunSendOutcome {
    use crate::dispatch::TunSendOutcome;
    match pending.as_mut() {
        Some(pending) => {
            match tokio::time::timeout_at(pending.deadline, pending.send.operation.as_mut()).await {
                Ok(result) => TunSendOutcome::Completed(result),
                Err(_) => TunSendOutcome::TimedOut,
            }
        }
        None => std::future::pending().await,
    }
}

#[cfg(target_vendor = "apple")]
async fn complete_tun_send(
    transport: &mut dyn DatagramTransport,
    pending: PendingTunOperation,
    outcome: crate::dispatch::TunSendOutcome,
) -> io::Result<()> {
    use crate::dispatch::{TunPendingSend, TunSendOutcome};
    let TunPendingSend {
        operation,
        completion,
    } = pending.send;
    // The pinned route may close only after IO, including UniSend, is gone.
    drop(operation);
    let externally_cancelled = matches!(&outcome, TunSendOutcome::Cancelled);
    let finish = transport.finish_tun_send(completion, outcome);
    tokio::pin!(finish);
    // First-poll completion releases each wrapper's single pin before its
    // first await, even if the original IO deadline has already elapsed.
    if let std::task::Poll::Ready(result) = futures_util::poll!(finish.as_mut()) {
        return if externally_cancelled {
            Ok(())
        } else {
            result.map_err(dispatch_to_io)
        };
    }
    let deadline = if externally_cancelled {
        TokioInstant::now() + UDP_CLOSE_TIMEOUT
    } else {
        pending.deadline
    };
    match tokio::time::timeout_at(deadline, finish).await {
        Ok(result) if !externally_cancelled => result.map_err(dispatch_to_io),
        Ok(_) => Ok(()),
        Err(_) if externally_cancelled => Ok(()),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "TUN UDP outbound send timed out",
        )),
    }
}

fn append_ready_datagrams(
    ready: &mut VecDeque<PreparedTunUdpDatagram>,
    mut datagrams: VecDeque<PreparedTunUdpDatagram>,
) -> io::Result<()> {
    if ready
        .len()
        .checked_add(datagrams.len())
        .is_none_or(|total| total > QUIC_SNIFF_READY_DATAGRAM_MAX)
    {
        return Err(io::Error::other(
            "TUN UDP QUIC replay queue exceeded its fixed capacity",
        ));
    }
    ready.append(&mut datagrams);
    Ok(())
}

async fn run_udp_association_inner_with_quic_factory<S, F>(
    inbound: &mut mpsc::Receiver<UdpDatagram>,
    context: &UdpAssociationTaskContext,
    new_sniffer: F,
) -> io::Result<()>
where
    S: QuicSniffEngine,
    F: FnMut() -> S,
{
    let association_id = context.association_id;
    let source = context.source;
    #[cfg(any(target_os = "android", test))]
    let (mut initial_datagram, owner) = if let Some(filter) = &context.uid_filter {
        let first = tokio::select! {
            biased;
            () = context.cancellation.cancelled() => return Ok(()),
            first = inbound.recv() => match first {
                Some(datagram) => datagram,
                None => return Ok(()),
            },
        };
        let owner = filter
            .owner(
                crate::config::Network::Udp,
                first.source,
                first.destination,
                &context.cancellation,
            )
            .await;
        if !filter.permits_owner(owner, crate::config::Network::Udp, first.destination) {
            return Ok(());
        }
        let verify = match owner {
            ConnectionOwnerUid::Resolved(_) => Some((
                filter,
                owner,
                first.destination,
                TokioInstant::now() + UDP_SAME_DEST_OWNER_RECHECK_INTERVAL,
            )),
            _ => None,
        };
        (Some(first), verify)
    } else {
        (None, None)
    };
    // Keep lookups across select iterations so replies and QUIC deadlines
    // never restart a query. Coalesce hot same-destination bursts within the
    // recheck interval, immediately recheck destination changes, overlap up to
    // two Android calls in FIFO order, and stop at the first owner change.
    #[cfg(any(target_os = "android", test))]
    let mut requests = {
        use futures_util::{StreamExt, future::Either, stream};
        let packets = stream::poll_fn(|cx| inbound.poll_recv(cx));
        match owner {
            None => Either::Left(packets.map(Some)),
            Some((filter, expected, initial_dest, initial_recheck)) => {
                let mut verified = (initial_dest, initial_recheck);
                let cancellation = context.cancellation.clone();
                let checks = packets.map(move |packet| {
                    let now = TokioInstant::now();
                    if packet.destination == verified.0 && now < verified.1 {
                        Either::Left(std::future::ready(Some(packet)))
                    } else {
                        verified = (
                            packet.destination,
                            now + UDP_SAME_DEST_OWNER_RECHECK_INTERVAL,
                        );
                        let filter = filter.clone();
                        let cancellation = cancellation.clone();
                        Either::Right(async move {
                            let current = filter
                                .owner(
                                    crate::config::Network::Udp,
                                    packet.source,
                                    packet.destination,
                                    &cancellation,
                                )
                                .await;
                            (current == expected).then_some(packet)
                        })
                    }
                });
                Either::Right(Box::pin(checks.buffered(2)))
            }
        }
    };
    let session = DatagramSession::for_tun(source, context.tun_mtu);
    let opened = tokio::select! {
        biased;
        () = context.cancellation.cancelled() => return Ok(()),
        opened = timeout(
            OUTBOUND_OPEN_TIMEOUT,
            context.dispatcher.open_datagram(session),
        ) => opened,
    };
    let mut transport = match opened {
        Ok(Ok(transport)) => {
            tracing::debug!(association_id, "TUN UDP outbound opened");
            transport
        }
        Ok(Err(error)) => return Err(dispatch_to_io(error)),
        Err(_) => {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "TUN UDP outbound open timed out",
            ));
        }
    };

    let mut quic_sniff = UdpQuicSniffState::with_idle_timeout(new_sniffer, context.udp_timeout);
    // Ordinary UDP needs only one pending send, not an allocated replay queue.
    // The deque grows only for actual QUIC replay and keeps its existing bound.
    let mut ready = VecDeque::new();
    let mut pending_send = None;
    let mut pending_response = PendingUdpResponse {
        datagram: None,
        context,
    };
    let mut first_response_logged = false;
    let mut received_in_burst = 0;
    #[cfg(target_vendor = "apple")]
    let mut owned_send: Option<PendingTunOperation> = None;
    // Preserve ordinary protocol early-error behavior. Only a leased operation
    // adds mandatory drop/completion cleanup before this result escapes.
    let result: io::Result<()> = async {
    loop {
        let sniff_deadline = quic_sniff.next_deadline();
        #[cfg(any(target_os = "android", test))]
        let initial_event = initial_datagram
            .take()
            .map(|datagram| AssociationEvent::Inbound(Some(datagram)));
        #[cfg(not(any(target_os = "android", test)))]
        let initial_event: Option<AssociationEvent> = None;
        let event = if let Some(event) = initial_event {
            event
        } else {
            #[cfg(any(target_os = "android", test))]
            let next_request = async { futures_util::StreamExt::next(&mut requests).await.flatten() };
            #[cfg(not(any(target_os = "android", test)))]
            let next_request = inbound.recv();
            #[cfg(target_vendor = "apple")]
            let event = tokio::select! {
                biased;
                () = context.cancellation.cancelled() => AssociationEvent::Cancelled,
                () = wait_for_quic_sniff_deadline(sniff_deadline), if sniff_deadline.is_some() => {
                    AssociationEvent::SniffDeadline
                }
                // Drain a ready response before accepting another datagram from
                // this same source. Fairness between the ordinary and DNS TUN
                // response queues is handled independently by the sole TUN writer.
                permit = context.responses.reserve(), if pending_response.datagram.is_some() => {
                    AssociationEvent::ResponseCapacity(permit)
                }
                outcome = wait_tun_send(&mut owned_send) => AssociationEvent::SendFinished(outcome),
                datagram = async { transport.receive().await }, if pending_response.datagram.is_none() => AssociationEvent::Outbound(datagram),
                () = std::future::ready(()), if (pending_send.is_some() || !ready.is_empty()) && owned_send.is_none() => AssociationEvent::ReadySend,
                datagram = next_request, if owned_send.is_none() => AssociationEvent::Inbound(datagram),
            };
            #[cfg(not(target_vendor = "apple"))]
            let event = tokio::select! {
                biased;
                () = context.cancellation.cancelled() => AssociationEvent::Cancelled,
                () = wait_for_quic_sniff_deadline(sniff_deadline), if sniff_deadline.is_some() => {
                    AssociationEvent::SniffDeadline
                }
                permit = context.responses.reserve(), if pending_response.datagram.is_some() => {
                    AssociationEvent::ResponseCapacity(permit)
                }
                datagram = async { transport.receive().await }, if pending_response.datagram.is_none() => AssociationEvent::Outbound(datagram),
                () = std::future::ready(()), if pending_send.is_some() || !ready.is_empty() => AssociationEvent::ReadySend,
                datagram = next_request => AssociationEvent::Inbound(datagram),
            };
            event
        };
        match event {
            AssociationEvent::Cancelled | AssociationEvent::Inbound(None) => break,
            AssociationEvent::ResponseCapacity(Ok(permit)) => {
                let response = pending_response
                    .datagram
                    .take()
                    .expect("pending UDP response");
                permit.send(QueuedUdpResponse::ordinary(response));
                context
                    .last_activity
                    .store(context.association_clock.now(), Ordering::Release);
            }
            AssociationEvent::ResponseCapacity(Err(_)) => break,
            AssociationEvent::SniffDeadline => {
                append_ready_datagrams(&mut ready, quic_sniff.expire(TokioInstant::now()))?;
            }
            AssociationEvent::ReadySend => {
                let prepared = pending_send
                    .take()
                    .or_else(|| ready.pop_front())
                    .expect("ready-send event requires a queued datagram");
                #[cfg(target_vendor = "apple")]
                {
                    let (datagram, flow_id) = prepare_tun_udp_datagram(prepared, context).await?;
                    // Original send selects parent cancellation before polling
                    // transport.send after this asynchronous preparation.
                    if context.cancellation.is_cancelled() { break; }
                    let identity = flow_id.as_ref().map(|id| id.routing_identity());
                    let deadline = TokioInstant::now() + OUTBOUND_SEND_TIMEOUT;
                    match transport.try_begin_tun_send(datagram, identity.as_ref().map(|id| id.as_slice())) {
                        Ok(send) => owned_send = Some(PendingTunOperation { send, deadline }),
                        Err(datagram) => {
                            if !send_prepared_tun_udp_datagram(transport.as_mut(), datagram, flow_id, context).await? {
                                break;
                            }
                        }
                    }
                }
                #[cfg(not(target_vendor = "apple"))]
                if !send_tun_udp_datagram(transport.as_mut(), prepared, context).await? { break; }
            }
            #[cfg(target_vendor = "apple")]
            AssociationEvent::SendFinished(outcome) => {
                let pending = owned_send.take().expect("one pending TUN send");
                complete_tun_send(transport.as_mut(), pending, outcome).await?;
            }
            AssociationEvent::Inbound(Some(datagram)) => {
                let port = datagram.destination.port();
                let sniff_for_routing = if let Some(plan) = context
                    .dispatcher
                    .sniff_plan(context.source, &Destination::Ip(datagram.destination))
                    .await
                    .map_err(dispatch_to_io)?
                {
                    plan.quic_enabled()
                } else {
                    configured_quic_sniffing(context.sniffer.as_deref(), port)
                };
                let fallback = crate::quic_sniffer::is_quic_fallback_candidate(&datagram.payload)
                    && context.dispatcher.http_h3_fallback(port, None);
                let result = if fallback {
                    quic_sniff.ingest_with_h3_fallback(
                        datagram,
                        TokioInstant::now(),
                        sniff_for_routing,
                        |host| context.dispatcher.http_h3_fallback(port, Some(host)),
                    )
                } else if sniff_for_routing {
                    quic_sniff.ingest_datagram(datagram, TokioInstant::now())
                } else {
                    QuicIngressResult::Forward(PreparedTunUdpDatagram::without_domain(datagram))
                };
                match result {
                    QuicIngressResult::Buffered | QuicIngressResult::Dropped => {}
                    QuicIngressResult::Forward(prepared) => {
                        debug_assert!(pending_send.is_none());
                        pending_send = Some(prepared);
                    }
                    QuicIngressResult::Replay(replay) => {
                        append_ready_datagrams(&mut ready, replay)?
                    }
                }
            }
            AssociationEvent::Outbound(Err(error)) => {
                return Err(dispatch_to_io(error));
            }
            AssociationEvent::Outbound(Ok(datagram)) => {
                if !first_response_logged {
                    tracing::debug!(association_id, "TUN UDP received first outbound response");
                    first_response_logged = true;
                }
                let Destination::Ip(remote) = datagram.remote else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "TUN XUDP response contained a domain source",
                    ));
                };
                let response = UdpDatagram::new(remote, source, datagram.payload);
                match try_queue_tun_udp_response(
                    &context.responses,
                    response,
                    &context.last_activity,
                    context.association_clock.now(),
                ) {
                    ResponseQueueResult::Queued => {}
                    ResponseQueueResult::Pending(response) => {
                        pending_response.datagram = Some(response);
                    }
                    ResponseQueueResult::Closed => {
                        tracing::debug!(association_id, "TUN UDP response channel closed");
                        break;
                    }
                }
                received_in_burst += 1;
                let capacity = context.responses.max_capacity();
                let writer_backlog =
                    context.responses.capacity() <= capacity - capacity.div_ceil(4);
                if writer_backlog || received_in_burst == crate::limits::IO_POLL_BUDGET {
                    received_in_burst = 0;
                    // Nonblocking response handoff must give the sole writer
                    // a turn before many ready sources fill its shared queue.
                    tokio::task::yield_now().await;
                }
            }
        }
    }
    Ok(())
    }.await;
    #[cfg(any(target_os = "android", test))]
    {
        drop(requests);
        inbound.close();
    }
    #[cfg(target_vendor = "apple")]
    if let Some(pending) = owned_send.take() {
        // Also covers receive errors, response closure, sniff errors and cancel.
        // No operation can outlive the transport or reach close while leased.
        let _ = complete_tun_send(
            transport.as_mut(),
            pending,
            crate::dispatch::TunSendOutcome::Cancelled,
        )
        .await;
    }
    // Unsupported early errors retain the original no-extra-close behavior.
    result?;
    match timeout(UDP_CLOSE_TIMEOUT, transport.close()).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            tracing::warn!(
                association_id,
                error_code = error.diagnostic_code(),
                "TUN UDP outbound close failed"
            );
        }
        Err(_) => {
            tracing::warn!(
                association_id,
                error_code = "timed_out",
                "TUN UDP outbound close failed"
            );
        }
    }
    Ok(())
}

fn vole_to_io(error: VoleError) -> io::Error {
    match error {
        VoleError::Io(error) => error,
        error => io::Error::other(error),
    }
}

fn netstack_to_io(error: NetStackError) -> io::Error {
    match error {
        NetStackError::Stopped => io::Error::new(io::ErrorKind::Interrupted, error),
        NetStackError::Backpressure => io::Error::new(io::ErrorKind::WouldBlock, error),
        error => io::Error::new(io::ErrorKind::InvalidData, error),
    }
}

fn dispatch_to_io(error: DispatchError) -> io::Error {
    match error {
        DispatchError::NotAllowed => io::Error::from(io::ErrorKind::PermissionDenied),
        DispatchError::NetworkUnreachable => io::Error::from(io::ErrorKind::NetworkUnreachable),
        DispatchError::HostUnreachable => io::Error::from(io::ErrorKind::HostUnreachable),
        DispatchError::ConnectionRefused => io::Error::from(io::ErrorKind::ConnectionRefused),
        DispatchError::TimedOut => io::Error::from(io::ErrorKind::TimedOut),
        DispatchError::Other(message) => io::Error::other(message),
        DispatchError::RuleEvaluation(failure) => io::Error::other(failure),
    }
}

#[cfg(all(feature = "interop-test", unix))]
pub(crate) mod interop;

#[cfg(all(test, target_vendor = "apple"))]
#[path = "tun_runtime/tun_send_completion_memory_tests.rs"]
mod tun_send_completion_memory_tests;

#[cfg(all(test, windows, feature = "outbound-vless"))]
mod windows_tun_upload_tests {
    use super::*;
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::io::ReadBuf;

    #[derive(Default)]
    struct RelayEnd<'a> {
        source: &'a [u8],
        received: Vec<u8>,
        write_sizes: Vec<usize>,
        needs_flush: bool,
        closed: bool,
    }

    impl AsyncRead for RelayEnd<'_> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            output: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let source = self.source;
            let amount = source.len().min(output.remaining());
            let (ready, rest) = source.split_at(amount);
            output.put_slice(ready);
            self.source = rest;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for RelayEnd<'_> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            input: &[u8],
        ) -> Poll<io::Result<usize>> {
            assert!(!self.closed);
            self.received.extend_from_slice(input);
            self.write_sizes.push(input.len());
            self.needs_flush = true;
            Poll::Ready(Ok(input.len()))
        }

        fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.needs_flush = false;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            assert!(
                !self.needs_flush,
                "shutdown must follow the accepted data flush"
            );
            self.closed = true;
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn windows_tun_upload_relay_enlarges_only_upload() {
        let upload = vec![0x12_u8; 32 * 1024];
        let download = vec![0x34_u8; 8 * 1024];
        for (hint, expected_write) in [(None, 4096), (Some(2048), 4096), (Some(16_384), 16_384)] {
            let mut inbound = RelayEnd {
                source: &upload,
                ..RelayEnd::default()
            };
            let mut outbound = RelayEnd {
                source: &download,
                ..RelayEnd::default()
            };
            assert_eq!(
                copy_tcp_relay(&mut inbound, &mut outbound, hint)
                    .await
                    .unwrap(),
                (32_768, 8192)
            );
            assert_eq!(outbound.received, upload);
            assert_eq!(inbound.received, download);
            assert_eq!(
                outbound.write_sizes,
                vec![expected_write; upload.len() / expected_write]
            );
            assert_eq!(inbound.write_sizes, [4096, 4096]);
            assert!(inbound.closed && outbound.closed);
        }
    }
}

#[cfg(all(test, unix))]
mod tests;
