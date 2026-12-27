use std::{
    io,
    net::SocketAddr,
    num::{NonZeroU16, NonZeroU32},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite},
    net::windows::named_pipe::{ClientOptions, NamedPipeClient},
    sync::{Notify, oneshot},
    task::JoinSet,
    time::{Instant, sleep, sleep_until, timeout, timeout_at},
};
use tokio_util::sync::CancellationToken;
use windows::{
    ApplicationModel::Package,
    Storage::ApplicationData,
    Win32::{
        Foundation::HANDLE,
        System::{
            RemoteDesktop::ProcessIdToSessionId,
            Threading::{
                OpenProcess, PROCESS_DUP_HANDLE, PROCESS_QUERY_LIMITED_INFORMATION,
                QueryFullProcessImageNameW,
            },
            WinRT::{RO_INIT_MULTITHREADED, RoInitialize, RoUninitialize},
        },
    },
    core::{Owned, PWSTR},
};

use super::{
    egress::{BusinessEgress, WAKE_CHALLENGE, WakeProof},
    log,
    managed_processes::ManagedProcessSet,
    packet_channel::{
        ControlMessage, MAX_PACKET_BATCH_PACKETS, PROTOCOL_VERSION, PacketCounters,
        PhysicalBinding, Rendezvous, TRANSPORT_ACTIVITY_MARKER, TransportCounters,
        read_control_async, read_rendezvous, write_control_async,
    },
    route_epoch::WindowsRouteMonitor,
    runtime_state::{self, PhysicalEgressSummary, RuntimeStateReceipt},
    shared_packet_queue::{self, Mapping, Progress, Side, WakeProgress},
    snapshot::{HttpSnapshotDocuments, SessionReference},
};
use crate::{
    ResourceLimits,
    config::{Config, live_update::RuntimeOverrides},
    data_dir::DataDirectory,
    dialer::{Dialer, PhysicalDatagram},
    geodata::GeoDataManager,
    http_processing::{Policy, config::Document},
    platform::{TunIo, WindowsPacketAdapter, validate_packet_channel_config},
    runtime::{PreparedCore, RunningCore},
};

const PACKET_QUEUE_CAPACITY: usize = 256;
const TUN_TCP_RECEIVE_BUFFER: usize = 64 * 1024;
const STARTUP_TIMEOUT: Duration = Duration::from_secs(15);
const PROCESS_STOP_TIMEOUT: Duration = Duration::from_secs(2);
const APPROVAL_RETRY: Duration = Duration::from_millis(500);
const PENDING_WAKE_GRACE: Duration = Duration::from_millis(40);
const WAKE_WRITE_TIMEOUT: Duration = Duration::from_secs(1);

struct SessionBinding<'a> {
    transport: PhysicalBinding,
    business: Option<&'a BusinessEgress>,
}

struct SessionRuntime {
    running: RunningCore,
    data_tasks: JoinSet<io::Result<()>>,
    packet_adapter: WindowsPacketAdapter,
    packet_progress: Arc<Progress>,
    wake_progress: WakeProgress,
    route_monitor: Option<WindowsRouteMonitor>,
    controller_http: Option<String>,
    config_digest: Option<String>,
    physical_egress: PhysicalEgressSummary,
}

#[derive(Default)]
struct WakeCounters {
    wake_sent: AtomicU64,
    wake_elapsed_us: AtomicU64,
    activity_received: AtomicU64,
    fallback_wakes: AtomicU64,
}

impl WakeCounters {
    fn snapshot(&self) -> TransportCounters {
        TransportCounters {
            wake_sent: self.wake_sent.load(Ordering::Relaxed),
            wake_elapsed_us: self.wake_elapsed_us.load(Ordering::Relaxed),
            activity_received: self.activity_received.load(Ordering::Relaxed),
        }
    }
}

pub(super) struct WinRtGuard;

impl WinRtGuard {
    pub(super) fn enter() -> io::Result<Self> {
        unsafe { RoInitialize(RO_INIT_MULTITHREADED) }
            .map(|()| Self)
            .map_err(io::Error::other)
    }
}

impl Drop for WinRtGuard {
    fn drop(&mut self) {
        unsafe { RoUninitialize() };
    }
}

#[doc(hidden)]
pub fn run() -> io::Result<()> {
    let _winrt = WinRtGuard::enter()?;
    let result = run_initialized();
    if result.is_err() {
        // Cached WinRT factories must not be queried after RoUninitialize.
        log_startup_failure();
    }
    result
}

fn run_initialized() -> io::Result<()> {
    let (local_folder, installed_folder) = package_folders()?;
    log::append(&local_folder, "session", "Session Host starting");
    let _runtime_thread = crate::invoke::RuntimeThreadGuard::enter();
    let runtime = crate::invoke::engine_runtime_builder()
        .enable_io()
        .enable_time()
        .build()?;
    let mut recover = None;
    let result = runtime.block_on(run_async(&local_folder, &installed_folder, &mut recover));
    drop(runtime);
    if result.is_ok()
        && let Some((intent, receipt)) = recover
    {
        // Drop the old runtime and both pipe handles before asking Windows
        // to activate a new Provider. No old Core state is passed forward.
        log::append(
            &local_folder,
            "session",
            "Windows network recovery requested after session cleanup",
        );
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()?
            .block_on(intent.request(receipt))?;
    }
    #[cfg(feature = "http-diagnostics")]
    log::append(
        &local_folder,
        "session",
        &format!(
            "HTTP diagnostics: {}",
            crate::http_processing::diagnostics::snapshot()
        ),
    );
    log::append(
        &local_folder,
        "session",
        if result.is_ok() {
            "Session Host stopped"
        } else {
            "Session Host failed"
        },
    );
    result
}

fn log_startup_failure() {
    if let Ok((local_folder, _)) = package_folders() {
        log::append(&local_folder, "session", "Session Host startup failed");
    }
}

async fn run_async(
    local_folder: &Path,
    installed_folder: &Path,
    recover: &mut Option<(
        super::host::recovery::Intent,
        shared_packet_queue::DisconnectReceipt,
    )>,
) -> io::Result<()> {
    let rendezvous = wait_for_rendezvous(local_folder).await?;
    let token = rendezvous.snapshot_token.clone();
    let session_id = current_session_id()?;
    let (control_name, data_name) = rendezvous.qualified_names(session_id)?;
    let deadline = Instant::now() + STARTUP_TIMEOUT;
    let control = open_pipe(&control_name, deadline).await?;
    let mut data = open_pipe(&data_name, deadline).await?;
    let provider_pid = shared_packet_queue::pipe_peer(&control, &data, false)?;
    // The Provider publishes and removes rendezvous; competing deletes can return ACCESS_DENIED.

    let (mut control_read, mut control_write) = tokio::io::split(control);
    // Authenticate the candidate token before reading Snapshot or starting processes.
    let (binding, front_port, dynamic_channel) = timeout_at(
        deadline,
        complete_session_handshake(&mut control_read, &mut control_write, &token),
    )
    .await??;

    let mut intent = None;
    let started = async {
        let mapping = async {
            let handle = timeout_at(deadline, data.read_u64_le()).await??;
            let provider = open_provider(provider_pid, session_id, installed_folder)?;
            if dynamic_channel.is_some() {
                intent = super::host::recovery::Intent::claim(local_folder, &token, provider_pid);
            }
            Mapping::duplicate(*provider, handle)
        }
        .await
        .inspect_err(|_| {
            log::append(
                local_folder,
                "session",
                "shared packet mapping setup failed",
            )
        })?;
        log::append(local_folder, "session", "shared packet mapping opened");
        let (back, back_port) = timeout_at(deadline, bind_wake(&binding, front_port)).await??;
        let business = if let Some(id) = dynamic_channel {
            let egress = BusinessEgress::start(id, &binding)?;
            timeout_at(deadline, async {
                loop {
                    // The first snapshot arrives synchronously when the monitor
                    // registers. The Provider must approve it before Core starts.
                    let proposal = egress
                        .propose()?
                        .filter(|p| !p.candidates.is_empty())
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::NetworkUnreachable,
                                "Windows VPN transport has no active physical interface",
                            )
                        })?;
                    write_control_async(
                        &mut control_write,
                        &ControlMessage::EgressProposal {
                            version: PROTOCOL_VERSION,
                            proposal,
                        },
                    )
                    .await?;
                    match read_control_async(&mut control_read).await? {
                        ControlMessage::EgressApproval { approval, .. } => {
                            if egress.confirm(approval)? {
                                sleep(Duration::from_millis(250)).await;
                            } else if egress.ready_manager().is_ok() {
                                break Ok::<(), io::Error>(());
                            }
                        }
                        _ => return Err(invalid_data("invalid initial Provider egress approval")),
                    }
                }
            })
            .await??;
            Some(egress)
        } else {
            None
        };
        let (session, managed_processes) = start_session(
            local_folder,
            installed_folder,
            &token,
            SessionBinding {
                transport: binding,
                business: business.as_ref(),
            },
            data,
            mapping,
        )
        .await?;
        Ok::<_, io::Error>((session, managed_processes, back, back_port, business))
    }
    .await;
    let (
        SessionRuntime {
            running,
            mut data_tasks,
            packet_adapter,
            packet_progress,
            wake_progress,
            route_monitor,
            controller_http,
            config_digest,
            physical_egress,
        },
        mut managed_processes,
        back,
        back_port,
        business,
    ) = match started {
        Ok(started) => started,
        Err(error) => {
            _ = runtime_state::publish(
                local_folder,
                &RuntimeStateReceipt::finished(token, false, true, None),
            );
            _ = write_control_async(
                &mut control_write,
                &ControlMessage::RuntimeFailed {
                    version: PROTOCOL_VERSION,
                    code: "runtime-start-failed".to_owned(),
                    redacted_message: "Vole runtime failed to start".to_owned(),
                },
            )
            .await;
            return Err(error);
        }
    };
    let (online, ready) = oneshot::channel();
    let receipt = wake_progress.disconnect_receipt();
    let wake_counters = Arc::new(WakeCounters::default());
    data_tasks.spawn(run_wake_transport(
        back,
        ready,
        wake_progress,
        Arc::clone(&wake_counters),
        business.as_ref().map(|b| b.wake.clone()),
    ));
    if let Err(error) = runtime_state::publish(
        local_folder,
        &RuntimeStateReceipt::running(
            token.clone(),
            controller_http,
            config_digest.clone(),
            physical_egress,
        ),
    ) {
        log::append(
            local_folder,
            "session",
            &format!("failed to publish Windows runtime state receipt: {error}"),
        );
    }
    write_control_async(
        &mut control_write,
        &ControlMessage::RuntimeReady {
            version: PROTOCOL_VERSION,
            back_port,
        },
    )
    .await?;

    let mut stopped_counters = None;
    let result = running
        .run_until_shutdown(async {
            tokio::select! {
                message = read_session_control(&mut control_read, &mut control_write, online, business.as_ref(),
                    intent.as_mut(),
                ) => {
                    stopped_counters = message?;
                    Ok(())
                },
                joined = data_tasks.join_next() => match joined {
                    Some(Ok(Ok(()))) => Err(io::Error::new(io::ErrorKind::UnexpectedEof, "packet task exited")),
                    Some(Ok(Err(error))) => Err(error),
                    Some(Err(error)) => Err(io::Error::other(error)),
                    None => Err(io::Error::new(io::ErrorKind::UnexpectedEof, "packet tasks exited")),
                },
                process = wait_for_managed_process_exit(managed_processes.as_ref()) => {
                    process.and_then(|()| Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "managed Windows session process exited",
                    )))
                }
            }
        })
        .await;
    drop(route_monitor);
    drop(business);
    data_tasks.abort_all();
    while data_tasks.join_next().await.is_some() {}
    let transport_counters = wake_counters.snapshot();
    log::append(
        local_folder,
        "session",
        &format!(
            "wake transport: fallback_wakes={} wake_sent={} activity_received={}",
            wake_counters.fallback_wakes.load(Ordering::Relaxed),
            transport_counters.wake_sent,
            transport_counters.activity_received,
        ),
    );
    log::append(
        local_folder,
        "session",
        &format!(
            "shared packet queue disconnect: full_waits={}",
            packet_progress.full_waits()
        ),
    );
    let counters = packet_adapter.stats();
    log::append(
        local_folder,
        "session",
        &format!(
            "disconnect: ingress_queue_dropped={} ingress_closed={} egress_queue_dropped={} egress_queue_waits={}",
            counters.ingress_queue_dropped,
            counters.ingress_closed,
            counters.egress_queue_dropped,
            counters.egress_queue_waits,
        ),
    );
    let backend_healthy = intent.is_some()
        && managed_processes
            .as_ref()
            .is_none_or(|process| process.ensure_running().is_ok());
    let process_stop = match managed_processes.as_mut() {
        Some(processes) => processes.terminate_and_wait(PROCESS_STOP_TIMEOUT).await,
        None => Ok(()),
    };
    let (result, final_receipt) =
        finish_session_outcome(token, result, process_stop, config_digest);
    if let Err(error) = runtime_state::publish(local_folder, &final_receipt) {
        log::append(
            local_folder,
            "session",
            &format!("failed to publish Windows stop state receipt: {error}"),
        );
    }

    match (result, stopped_counters) {
        (Ok(()), Some(stop)) => {
            let packet_counters = stop.packet_counters;
            let result = write_control_async(
                &mut control_write,
                &ControlMessage::Stopped {
                    version: PROTOCOL_VERSION,
                    packet_counters,
                    transport_counters,
                },
            )
            .await;
            #[cfg(all(feature = "interop-test", feature = "interop-test-hy2-hop"))]
            if result.is_ok() {
                super::hy2_hop_witness::emit(local_folder);
            }
            if result.is_ok() && stop.network_rebuild && backend_healthy {
                *recover = intent.map(|intent| (intent, receipt));
            }
            result
        }
        (Ok(()), None) => Ok(()),
        (Err(error), _) => {
            log::append(local_folder, "session", "shared packet channel failed");
            _ = write_control_async(
                &mut control_write,
                &ControlMessage::RuntimeFailed {
                    version: PROTOCOL_VERSION,
                    code: "runtime-failed".to_owned(),
                    redacted_message: "Vole runtime stopped unexpectedly".to_owned(),
                },
            )
            .await;
            Err(error)
        }
    }
}

async fn complete_session_handshake(
    control_read: &mut (impl AsyncRead + Unpin),
    control_write: &mut (impl AsyncWrite + Unpin),
    token: &str,
) -> io::Result<(PhysicalBinding, NonZeroU16, Option<[u8; 16]>)> {
    write_control_async(
        control_write,
        &ControlMessage::SessionHello {
            version: PROTOCOL_VERSION,
            snapshot_token: token.to_owned(),
        },
    )
    .await?;
    match read_control_async(control_read).await? {
        ControlMessage::ProviderHello {
            snapshot_token,
            physical_binding,
            front_port,
            dynamic_channel,
            ..
        } if snapshot_token == token => Ok((physical_binding, front_port, dynamic_channel)),
        _ => Err(invalid_data("invalid Provider handshake")),
    }
}

struct StopReceipt {
    packet_counters: PacketCounters,
    network_rebuild: bool,
}

async fn wait_for_approval_retry(changed: &Notify, deadline: Instant, next_event: &mut Instant) {
    // A new snapshot may resolve an empty grant immediately. Coalesce bursts
    // so they cannot spend all of Selection's retries in a single link change.
    if *next_event > Instant::now() {
        sleep_until((*next_event).min(deadline)).await;
    }
    if timeout_at(deadline, changed.notified()).await.is_ok() {
        *next_event = Instant::now() + APPROVAL_RETRY;
    }
}

async fn read_session_control(
    control: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    online: oneshot::Sender<Option<NonZeroU16>>,
    business: Option<&BusinessEgress>,
    mut intent: Option<&mut super::host::recovery::Intent>,
) -> io::Result<Option<StopReceipt>> {
    let mut recovery_armed = false;
    let mut online = Some(online);
    let mut awaiting = false;
    let mut retry = false;
    let mut deadline = Instant::now();
    let mut next_event = deadline;
    loop {
        // Reading a partial frame must survive a concurrent network event.
        let incoming = read_control_async(control);
        tokio::pin!(incoming);
        let result = loop {
            tokio::select! {
                biased;
                result = &mut incoming => break result,
                _ = sleep_until(deadline), if awaiting => {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "Provider egress approval timed out"));
                }
                _ = async {
                    let Some(egress) = business else { unreachable!() };
                    if retry {
                        wait_for_approval_retry(&egress.wake.changed, deadline, &mut next_event).await;
                    } else {
                        egress.wake.changed.notified().await;
                    }
                }, if business.is_some() && online.is_none() && !awaiting => {
                    let Some(egress) = business else { unreachable!() };
                    retry = false;
                    let Some(proposal) = egress.propose()? else { continue; };
                    awaiting = true;
                    deadline = Instant::now() + STARTUP_TIMEOUT;
                    timeout_at(deadline, write_control_async(writer, &ControlMessage::EgressProposal {
                        version: PROTOCOL_VERSION, proposal,
                    })).await??;
                }
            }
        };
        match result {
            Ok(ControlMessage::EgressApproval { approval, .. }) => {
                let egress =
                    business.ok_or_else(|| invalid_data("egress approval in a fixed session"))?;
                awaiting = false;
                retry = egress.confirm(approval)?;
                if retry {
                    deadline = Instant::now() + APPROVAL_RETRY;
                }
            }
            Ok(ControlMessage::ProviderOnline {
                #[cfg(feature = "interop-test")]
                replacement_port,
                ..
            }) => {
                #[cfg(not(feature = "interop-test"))]
                let replacement_port = None;
                let online = online
                    .take()
                    .ok_or_else(|| invalid_data("duplicate Provider online message"))?;
                online.send(replacement_port).map_err(|_| {
                    io::Error::other("Windows wake transport closed before startup")
                })?;
                if let Some(intent) = intent.take() {
                    recovery_armed = intent.active_profile_matches().await;
                }
            }
            Ok(ControlMessage::Stop {
                packet_counters,
                network_rebuild,
                ..
            }) => {
                return Ok(Some(StopReceipt {
                    packet_counters,
                    network_rebuild: network_rebuild && recovery_armed && business.is_some(),
                }));
            }
            Err(error) if is_pipe_closed(&error) => return Ok(None),
            Ok(_) => return Err(invalid_data("invalid control message during runtime")),
            Err(error) => return Err(error),
        }
    }
}

async fn bind_wake(
    binding: &PhysicalBinding,
    front_port: NonZeroU16,
) -> io::Result<(PhysicalDatagram, NonZeroU16)> {
    let address = binding.transport_address()?;
    let front = SocketAddr::new(address, front_port.get());
    let socket = physical_dialer(binding)?.bind_udp_for(front).await?;
    socket.connect(front).await?;
    let local = socket.local_addr()?;
    if local.ip() != address {
        return Err(invalid_data(
            "Windows wake transport changed its physical address",
        ));
    }
    let port = NonZeroU16::new(local.port())
        .filter(|port| *port != front_port)
        .ok_or_else(|| invalid_data("invalid Windows wake transport port"))?;
    Ok((socket, port))
}

#[derive(Debug, PartialEq, Eq)]
enum WakeAction {
    Ready,
    Fallback,
    Wait(Option<Instant>),
}

#[derive(Default)]
struct WakeSchedule {
    consumed: u32,
    ready_generation: u32,
    pending_at: Option<Instant>,
}

impl WakeSchedule {
    fn next(&mut self, now: Instant, consumed: u32, unread: bool, ready: u32) -> WakeAction {
        let provider_pending = ready & 1 != 0;
        let ready_changed = self.ready_generation != ready;
        let progressed = self.consumed != consumed || ready_changed;
        let overdue = self.pending_at.is_some_and(|deadline| deadline <= now);
        self.consumed = consumed;
        self.ready_generation = ready;

        let pending = unread || provider_pending;
        if !pending {
            self.pending_at = None;
        } else if self.pending_at.is_none() || progressed || overdue {
            self.pending_at = Some(now + PENDING_WAKE_GRACE);
        }

        if provider_pending && ready_changed {
            WakeAction::Ready
        } else if pending && overdue && !progressed {
            WakeAction::Fallback
        } else {
            WakeAction::Wait(self.pending_at)
        }
    }
}

async fn run_wake_transport(
    socket: PhysicalDatagram,
    online: oneshot::Receiver<Option<NonZeroU16>>,
    progress: WakeProgress,
    counters: Arc<WakeCounters>,
    proof: Option<Arc<WakeProof>>,
) -> io::Result<()> {
    let _replacement = online
        .await
        .map_err(|_| io::Error::other("Windows VPN did not become ready"))?;
    #[cfg(feature = "interop-test")]
    if let Some(port) = _replacement {
        if !super::probe::replace_enabled() {
            return Err(invalid_data(
                "unrequested Windows VPN replacement transport",
            ));
        }
        super::probe::verify_wake(&socket, port).await?;
    }
    let result = pump_wake(&socket, progress, &counters, proof.as_deref()).await;
    if let (Some(proof), Err(_)) = (&proof, &result) {
        // A bound UDP socket can fail before WinRT reports link loss. Keep
        // the control pipe alive so the Provider can independently confirm
        // the change and order a clean stop. A wake error alone never restarts.
        proof.failed();
        sleep(Duration::from_secs(8)).await;
    }
    result
}

async fn pump_wake(
    socket: &PhysicalDatagram,
    progress: WakeProgress,
    counters: &WakeCounters,
    proof: Option<&WakeProof>,
) -> io::Result<()> {
    let mut received = [0; 18];
    let mut challenge: Option<([u8; 17], u64, Instant, u8)> = None;
    let mut schedule = WakeSchedule::default();
    loop {
        let (consumed, unread, ready) = progress.state();
        let deadline = match schedule.next(Instant::now(), consumed, unread, ready) {
            action @ (WakeAction::Ready | WakeAction::Fallback) => {
                let started = Instant::now();
                let sent = timeout(WAKE_WRITE_TIMEOUT, socket.send(&[0]))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "Windows VPN wake send timed out")
                    })??;
                if sent != 1 {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "Windows VPN wake datagram was not written",
                    ));
                }
                if action == WakeAction::Fallback {
                    counters.fallback_wakes.fetch_add(1, Ordering::Relaxed);
                }
                counters.wake_sent.fetch_add(1, Ordering::Relaxed);
                counters
                    .wake_elapsed_us
                    .fetch_add(started.elapsed().as_micros() as u64, Ordering::Relaxed);
                continue;
            }
            WakeAction::Wait(deadline) => deadline,
        };
        tokio::select! {
            _ = async {
                if let Some((_, _, deadline, _)) = &challenge {
                    sleep_until(*deadline).await;
                } else if let Some(proof) = proof {
                    proof.probe.notified().await;
                }
            }, if proof.is_some() => {
                let Some(generation) = proof.and_then(WakeProof::pending) else {
                    challenge = None;
                    continue;
                };
                // A withdrawn grant needs a new request from the control loop.
                if challenge.as_ref().is_some_and(|(_, seq, _, _)| *seq != generation) {
                    challenge = None;
                    continue;
                }
                let attempts = challenge.as_ref().map_or(0, |(_, _, _, n)| *n);
                if attempts >= 3 {
                    // Without the extra proof only the original adapter is
                    // usable. A later proposal may request another round.
                    challenge = None;
                    continue;
                }
                let mut value = [WAKE_CHALLENGE; 17];
                value[1..].copy_from_slice(&windows::core::GUID::new().map_err(io::Error::other)?.to_u128().to_le_bytes());
                if timeout(WAKE_WRITE_TIMEOUT, socket.send(&value)).await?? != value.len() {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                challenge = Some((value, generation, Instant::now()+Duration::from_secs(1),attempts+1));
            }
            _ = progress.changed() => {}
            _ = async {
                if let Some(deadline) = deadline {
                    sleep_until(deadline).await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
            result = socket.recv(&mut received) => {
                let count = result?;
                if count == 1 && received[0] == TRANSPORT_ACTIVITY_MARKER {
                    counters.activity_received.fetch_add(1, Ordering::Relaxed);
                } else if let Some((expected, generation, _, _)) = challenge
                    && received[..count] == expected
                    && let Some(proof) = proof {
                    challenge = None;
                    proof.echoed(generation);
                }
            }
        }
    }
}

async fn start_session(
    local_folder: &Path,
    installed_folder: &Path,
    token: &str,
    binding: SessionBinding<'_>,
    data: NamedPipeClient,
    mapping: Mapping,
) -> io::Result<(SessionRuntime, Option<ManagedProcessSet>)> {
    let reference = SessionReference::parse(token).map_err(io::Error::other)?;
    let snapshot = reference
        .read(local_folder, installed_folder)
        .map_err(io::Error::other)?;
    let family = Package::Current()
        .and_then(|package| package.Id())
        .and_then(|id| id.FamilyName())
        .map_err(io::Error::other)?
        .to_string_lossy();
    let ca = reference
        .read_http_ca(local_folder, &family, &snapshot)
        .map_err(io::Error::other)?;
    let policy = snapshot
        .http_snapshot_inputs()
        .map(|(documents, settings)| -> io::Result<_> {
            let document = match documents {
                HttpSnapshotDocuments::Raw(documents) => Document::parse_documents(documents)?,
                HttpSnapshotDocuments::Managed(plugins) => Document::parse_managed(plugins)?,
            };
            let candidate = document.candidate();
            candidate.prepare_platform(settings, &CancellationToken::new())?;
            candidate.bind_settings(settings, ca.as_ref())
        })
        .transpose()?;
    // The runtime retains the parsed Authority, never the transport PEM input.
    drop(ca);
    let mut managed_processes = snapshot
        .session_backend()
        .map(|backend| ManagedProcessSet::start(installed_folder, backend))
        .transpose()?;
    let business = binding.business;
    let started = start_vole(
        local_folder,
        snapshot.config_yaml(),
        snapshot.runtime_overrides(),
        #[cfg(all(feature = "interop-test", feature = "interop-test-hy2-hop"))]
        snapshot.hy2_hop_witness(),
        policy,
        binding,
        data,
        mapping,
    )
    .await;
    let mut runtime = match started {
        Ok(started) => started,
        Err(error) => {
            if let Some(processes) = managed_processes.as_mut() {
                _ = processes.terminate_and_wait(PROCESS_STOP_TIMEOUT).await;
            }
            return Err(error);
        }
    };
    let startup_check = managed_processes
        .as_ref()
        .map_or(Ok(()), ManagedProcessSet::ensure_running)
        .and_then(|()| business.map_or(Ok(()), |selection| selection.ready_manager().map(drop)));
    if let Err(error) = startup_check {
        _ = runtime.running.stop().await;
        runtime.data_tasks.abort_all();
        while runtime.data_tasks.join_next().await.is_some() {}
        if let Some(processes) = managed_processes.as_mut() {
            _ = processes.terminate_and_wait(PROCESS_STOP_TIMEOUT).await;
        }
        return Err(error);
    }
    Ok((runtime, managed_processes))
}

#[allow(clippy::too_many_arguments)]
async fn start_vole(
    local_folder: &Path,
    config_yaml: &str,
    runtime_overrides: Option<&RuntimeOverrides>,
    #[cfg(all(feature = "interop-test", feature = "interop-test-hy2-hop"))] hy2_hop_witness: Option<
        &super::hy2_hop_witness::HopWitness,
    >,
    http_policy: Option<Arc<Policy>>,
    binding: SessionBinding<'_>,
    data: NamedPipeClient,
    mapping: Mapping,
) -> io::Result<SessionRuntime> {
    let data_dir = DataDirectory::initialize(&local_folder.join("vole"))?;
    let mut config = Config::parse_yaml_with_overrides(
        config_yaml.as_bytes(),
        Some(data_dir.root()),
        runtime_overrides,
    )
    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid session configuration"))?;
    let config_digest = config.config_digest().map(str::to_owned);
    let SessionBinding {
        transport: binding,
        business,
    } = binding;
    let auto_detect = config.tun.auto_detect_interface;
    #[cfg(feature = "interop-test")]
    let auto_detect = auto_detect && binding.test_ipv4_egress.is_none();
    if auto_detect != business.is_some() {
        return Err(invalid_data("inconsistent Windows VPN egress policy"));
    }
    let physical_egress = PhysicalEgressSummary::from_binding(&binding, auto_detect);
    log::append(
        local_folder,
        "session",
        &format!(
            "auto-route={} (routes and DNS managed by VpnChannel), auto-detect-interface={} (business egress {})",
            config.tun.auto_route,
            config.tun.auto_detect_interface,
            if auto_detect { "dynamic" } else { "fixed" },
        ),
    );
    #[cfg(all(feature = "interop-test", feature = "interop-test-hy2-hop"))]
    if let Some(witness) = hy2_hop_witness {
        let egress = binding
            .test_ipv4_egress
            .as_ref()
            .ok_or_else(|| invalid_data("Windows HY2 witness requires verified test egress"))?;
        let target = witness.validate_inputs(&config, &egress.destinations)?;
        crate::outbound::hysteria2::hop_observer::arm_windows(witness.clone(), target)?;
    }
    config.set_http_policy(http_policy).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid HTTP processing configuration",
        )
    })?;
    let mtu = validate_packet_channel_config(&config.tun)?;
    let geodata = GeoDataManager::open(data_dir.geodata(), Duration::from_secs(24 * 60 * 60))
        .map_err(io::Error::other)?;
    let limits = ResourceLimits {
        tun_max_datagram_size: usize::from(mtu),
        ..ResourceLimits::default()
    };
    let prepared = PreparedCore::prepare_config(config, geodata, limits).await?;

    let wake = Arc::new(Notify::new());
    let observed = Arc::clone(&wake);
    let (tun, packets) = TunIo::new(
        PACKET_QUEUE_CAPACITY,
        PACKET_QUEUE_CAPACITY,
        mtu,
        move || {
            observed.notify_one();
            Ok(())
        },
    )?;
    let (data_read, data_write) = tokio::io::split(data);
    let (mut reader, mut writer, packet_progress) = mapping.split(Side::Host);
    let wake_progress = writer.wake_progress();
    let mut tasks = JoinSet::new();
    let pipe_progress = Arc::clone(&packet_progress);
    tasks.spawn(async move { pipe_progress.exchange(data_read, data_write, None).await });
    let ingress = packets.clone();
    let packet_adapter = packets.clone();
    tasks.spawn(async move {
        loop {
            let mut batch = reader.read_batch().await?;
            for packet in batch.packets() {
                ingress.send_packet(std::mem::take(packet)).await?;
            }
        }
    });
    tasks.spawn(async move {
        let mut packet_batch = Vec::with_capacity(MAX_PACKET_BATCH_PACKETS);
        loop {
            wake.notified().await;
            loop {
                packet_batch.clear();
                packets.drain_egress(&mut packet_batch, MAX_PACKET_BATCH_PACKETS)?;
                if packet_batch.is_empty() {
                    break;
                }
                writer.write_batch(&packet_batch).await?;
            }
        }
    });

    let mut dialer = dialer_from_binding(&binding)?
        .with_physical_adapter(binding.adapter_id.as_str().into())
        .with_connection_reset(Arc::new(crate::egress::ConnectionReset::default()));
    let route_monitor = if let Some(selection) = business {
        dialer = dialer.with_windows_egress(selection.ready_manager()?);
        None
    } else {
        WindowsRouteMonitor::start(&binding)
    };
    if let Some(monitor) = &route_monitor {
        dialer = dialer.with_windows_route_epoch(monitor.epoch());
    }
    #[cfg(feature = "interop-test")]
    if crate::dialer::windows_binding_probe::enabled() {
        tasks.spawn(crate::dialer::windows_binding_probe::observe(
            dialer.clone(),
            local_folder.to_owned(),
        ));
    }
    let running = prepared
        .with_tun_tcp_receive_buffer(TUN_TCP_RECEIVE_BUFFER)
        .start_tun(tun, dialer)
        .await?;
    let controller_http = running.controller_http_addr().map(|addr| addr.to_string());
    Ok(SessionRuntime {
        running,
        data_tasks: tasks,
        packet_adapter,
        packet_progress,
        wake_progress,
        route_monitor,
        controller_http,
        config_digest,
        physical_egress,
    })
}

fn physical_dialer(binding: &PhysicalBinding) -> io::Result<Dialer> {
    let ipv4 = binding
        .ipv4
        .as_ref()
        .map(|binding| {
            NonZeroU32::new(binding.interface_index)
                .map(|index| (binding.source, index))
                .ok_or_else(|| invalid_data("invalid IPv4 interface index"))
        })
        .transpose()?;
    let ipv6 = binding
        .ipv6
        .as_ref()
        .map(|binding| {
            NonZeroU32::new(binding.interface_index)
                .map(|index| (binding.source, index))
                .ok_or_else(|| invalid_data("invalid IPv6 interface index"))
        })
        .transpose()?;
    Ok(Dialer::default().with_windows_interface(ipv4, ipv6))
}

fn dialer_from_binding(binding: &PhysicalBinding) -> io::Result<Dialer> {
    let dialer = physical_dialer(binding)?;
    #[cfg(feature = "interop-test")]
    let dialer = if let Some(egress) = &binding.test_ipv4_egress {
        let index = NonZeroU32::new(egress.binding.interface_index)
            .ok_or_else(|| invalid_data("invalid test IPv4 interface index"))?;
        dialer.with_test_ipv4_egress(egress.destinations.clone(), (egress.binding.source, index))
    } else {
        dialer
    };
    Ok(dialer)
}

async fn wait_for_rendezvous(local_folder: &Path) -> io::Result<Rendezvous> {
    let deadline = Instant::now() + STARTUP_TIMEOUT;
    loop {
        match read_rendezvous(local_folder) {
            Ok(rendezvous) => return Ok(rendezvous),
            Err(error) if error.kind() == io::ErrorKind::NotFound && Instant::now() < deadline => {
                sleep(Duration::from_millis(25)).await;
            }
            Err(error) => return Err(error),
        }
    }
}

async fn open_pipe(name: &str, deadline: Instant) -> io::Result<NamedPipeClient> {
    loop {
        match ClientOptions::new().open(name) {
            Ok(pipe) => return Ok(pipe),
            Err(error) if Instant::now() < deadline => {
                if error.kind() == io::ErrorKind::PermissionDenied {
                    return Err(error);
                }
                sleep(Duration::from_millis(25)).await;
            }
            Err(error) => return Err(error),
        }
    }
}

fn current_session_id() -> io::Result<u32> {
    let mut session_id = 0;
    unsafe { ProcessIdToSessionId(std::process::id(), &mut session_id) }
        .map_err(io::Error::other)?;
    Ok(session_id)
}

fn open_provider(pid: u32, session_id: u32, installed_folder: &Path) -> io::Result<Owned<HANDLE>> {
    let mut provider_session = 0;
    unsafe { ProcessIdToSessionId(pid, &mut provider_session) }.map_err(io::Error::other)?;
    if provider_session != session_id {
        return Err(invalid_data(
            "shared queue Provider belongs to another Windows session",
        ));
    }

    let query =
        unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.map_err(|error| {
            io::Error::other(format!("query shared queue Provider process: {error}"))
        })?;
    // SAFETY: OpenProcess returned a new, noninheritable handle.
    let query = unsafe { Owned::new(query) };
    let mut path = vec![0; 32_768];
    let mut len = path.len() as u32;
    unsafe {
        QueryFullProcessImageNameW(
            *query,
            Default::default(),
            PWSTR(path.as_mut_ptr()),
            &mut len,
        )
    }
    .map_err(io::Error::other)?;
    let path = String::from_utf16_lossy(&path[..len as usize]);
    let expected = installed_folder.join("vole-windows-vpn-host.exe");
    if !path.eq_ignore_ascii_case(&expected.to_string_lossy()) {
        return Err(invalid_data(
            "shared queue pipe peer is not the packaged Provider executable",
        ));
    }

    // The query handle keeps the verified process object alive through this open.
    let provider = unsafe { OpenProcess(PROCESS_DUP_HANDLE, false, pid) }
        .map_err(|error| io::Error::other(format!("open shared queue Provider handle: {error}")))?;
    // SAFETY: OpenProcess returned a new, noninheritable handle.
    Ok(unsafe { Owned::new(provider) })
}

fn package_folders() -> io::Result<(PathBuf, PathBuf)> {
    let local = ApplicationData::Current()
        .and_then(|data| data.LocalFolder())
        .and_then(|folder| folder.Path())
        .map_err(io::Error::other)?;
    let installed = Package::Current()
        .and_then(|package| package.InstalledLocation())
        .and_then(|folder| folder.Path())
        .map_err(io::Error::other)?;
    Ok((
        PathBuf::from(local.to_os_string()),
        PathBuf::from(installed.to_os_string()),
    ))
}

async fn wait_for_managed_process_exit(processes: Option<&ManagedProcessSet>) -> io::Result<()> {
    match processes {
        Some(processes) => processes.wait_for_any_exit().await,
        None => std::future::pending().await,
    }
}

fn finish_session_outcome(
    token: String,
    session_result: io::Result<()>,
    process_stop: io::Result<()>,
    config_digest: Option<String>,
) -> (io::Result<()>, RuntimeStateReceipt) {
    let cleaned_up = process_stop.is_ok();
    let result = match (session_result, process_stop) {
        (Err(error), _) => Err(error),
        (Ok(()), Err(error)) => Err(error),
        (Ok(()), Ok(())) => Ok(()),
    };
    let receipt = RuntimeStateReceipt::finished(token, result.is_ok(), cleaned_up, config_digest);
    (result, receipt)
}

fn is_pipe_closed(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::UnexpectedEof | io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
    )
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows::packet_channel::AddressBindingV4;

    #[tokio::test(start_paused = true)]
    async fn empty_grant_wakes_early_but_coalesces_a_burst_and_retries_without_events() {
        let changed = Notify::new();
        let start = Instant::now();
        let mut next_event = start;
        changed.notify_one();
        wait_for_approval_retry(&changed, start + APPROVAL_RETRY, &mut next_event).await;
        assert_eq!(Instant::now(), start);

        changed.notify_one();
        changed.notify_one();
        wait_for_approval_retry(&changed, start + APPROVAL_RETRY, &mut next_event).await;
        assert_eq!(Instant::now(), start + APPROVAL_RETRY);

        let fallback = Instant::now() + APPROVAL_RETRY;
        wait_for_approval_retry(&changed, fallback, &mut next_event).await;
        assert_eq!(Instant::now(), fallback);
    }

    #[tokio::test]
    async fn provider_cannot_bind_a_candidate_to_another_snapshot() {
        let candidate =
            "vole-session-v2:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let mut provider = Vec::new();
        write_control_async(
            &mut provider,
            &ControlMessage::ProviderHello {
                version: PROTOCOL_VERSION,
                snapshot_token: candidate.replace('0', "1"),
                physical_binding: PhysicalBinding {
                    adapter_id: "adapter".to_owned(),
                    profile_name: "Ethernet".to_owned(),
                    network_names: vec![],
                    ipv4: Some(AddressBindingV4 {
                        source: "192.0.2.10".parse().unwrap(),
                        interface_index: 10,
                    }),
                    ipv6: None,
                    #[cfg(feature = "interop-test")]
                    test_ipv4_egress: None,
                },
                front_port: NonZeroU16::new(42).unwrap(),
                dynamic_channel: None,
            },
        )
        .await
        .unwrap();

        let error =
            complete_session_handshake(&mut provider.as_slice(), &mut Vec::new(), candidate)
                .await
                .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn physical_binding_builds_the_existing_paired_windows_dialer() {
        let binding = PhysicalBinding {
            adapter_id: "adapter".to_owned(),
            profile_name: "Ethernet".to_owned(),
            network_names: vec![],
            ipv4: Some(AddressBindingV4 {
                source: "192.0.2.10".parse().unwrap(),
                interface_index: 10,
            }),
            ipv6: None,
            #[cfg(feature = "interop-test")]
            test_ipv4_egress: None,
        };
        let debug = format!("{:?}", dialer_from_binding(&binding).unwrap());
        assert!(debug.contains("192.0.2.10"));
        assert!(debug.contains("10"));
    }

    #[test]
    fn pending_egress_wake_is_bounded_and_stops_after_consumption() {
        let start = Instant::now();
        let retry = start + PENDING_WAKE_GRACE;
        let mut schedule = WakeSchedule::default();
        assert_eq!(schedule.next(start, 0, false, 0), WakeAction::Wait(None));
        assert_eq!(
            schedule.next(start, 0, true, 0),
            WakeAction::Wait(Some(retry))
        );
        assert_eq!(schedule.next(retry, 0, true, 0), WakeAction::Fallback);
        assert_eq!(
            schedule.next(retry, 0, true, 0),
            WakeAction::Wait(Some(retry + PENDING_WAKE_GRACE))
        );
        assert_eq!(
            schedule.next(retry + PENDING_WAKE_GRACE, 1, false, 0),
            WakeAction::Wait(None)
        );
    }

    #[test]
    fn consumed_ring_keeps_a_bounded_wake_while_provider_queue_is_ready() {
        let now = Instant::now();
        let retry = now + PENDING_WAKE_GRACE;
        let mut schedule = WakeSchedule::default();
        assert_eq!(schedule.next(now, 1, false, 1), WakeAction::Ready);
        assert_eq!(
            schedule.next(now, 1, false, 1),
            WakeAction::Wait(Some(retry))
        );
        assert_eq!(schedule.next(retry, 1, false, 1), WakeAction::Fallback);
        assert_eq!(
            schedule.next(retry + PENDING_WAKE_GRACE, 1, false, 2),
            WakeAction::Wait(None)
        );
    }

    #[test]
    fn finish_session_outcome_tracks_cleanup_independently_of_session_failure() {
        let token =
            "vole-session-v2:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        let (result, receipt) = finish_session_outcome(
            token.to_owned(),
            Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "managed Windows session process exited",
            )),
            Ok(()),
            None,
        );
        assert!(result.is_err());
        assert_eq!(receipt.phase, runtime_state::RuntimePhase::Failed);
        assert!(receipt.cleaned_up);

        let (result, receipt) = finish_session_outcome(
            token.to_owned(),
            Ok(()),
            Err(io::Error::new(io::ErrorKind::TimedOut, "stop timed out")),
            None,
        );
        assert!(result.is_err());
        assert_eq!(receipt.phase, runtime_state::RuntimePhase::Failed);
        assert!(!receipt.cleaned_up);

        let (result, receipt) = finish_session_outcome(token.to_owned(), Ok(()), Ok(()), None);
        assert!(result.is_ok());
        assert_eq!(receipt.phase, runtime_state::RuntimePhase::Stopped);
        assert!(receipt.cleaned_up);
    }
}
