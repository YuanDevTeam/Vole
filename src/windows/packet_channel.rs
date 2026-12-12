use std::{
    fs::{self, OpenOptions},
    future::Future,
    io::{self, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    num::NonZeroU16,
    os::windows::fs::MetadataExt as _,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
    net::windows::named_pipe::ServerOptions,
    sync::oneshot,
    task::JoinSet,
    time::timeout,
};
use windows::{
    Win32::{
        Foundation::HANDLE,
        Security::{Isolation::GetAppContainerNamedObjectPath, TOKEN_QUERY},
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    },
    core::Owned,
};

use super::{
    log,
    shared_packet_queue::{self, Mapping, ProviderWake, Side},
    snapshot::SessionReference,
};
use crate::platform::{TunIo, WindowsPacketAdapter};

pub(crate) const PROTOCOL_VERSION: u32 = 4;
pub(crate) const CONTROL_LEAF: &str = "Vole.Vpn.Control.v4";
pub(crate) const DATA_LEAF: &str = "Vole.Vpn.Data.v4";
pub(super) const TRANSPORT_ACTIVITY_MARKER: u8 = 0x56;
pub(crate) const RENDEZVOUS_FILE: &str = "vole/windows/rendezvous.json";
const MAX_CONTROL_BYTES: usize = 16 * 1024;
const MAX_RENDEZVOUS_BYTES: usize = 4 * 1024;
const MAX_ERROR_BYTES: usize = 4 * 1024;
pub(super) const MAX_PACKET_BYTES: usize = 1_500;
pub(crate) const MAX_PACKET_BATCH_PACKETS: usize = WindowsPacketAdapter::PACKET_BATCH_SIZE;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
const SESSION_START_TIMEOUT: Duration = Duration::from_secs(15);
const SESSION_STOP_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct AddressBindingV4 {
    pub(crate) source: Ipv4Addr,
    pub(crate) interface_index: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct AddressBindingV6 {
    pub(crate) source: Ipv6Addr,
    pub(crate) interface_index: u32,
}

#[cfg(feature = "interop-test")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct TestIpv4EgressBinding {
    pub(crate) binding: AddressBindingV4,
    pub(crate) destinations: Vec<Ipv4Addr>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct PhysicalBinding {
    pub(crate) adapter_id: String,
    pub(crate) profile_name: String,
    pub(crate) network_names: Vec<String>,
    pub(crate) ipv4: Option<AddressBindingV4>,
    pub(crate) ipv6: Option<AddressBindingV6>,
    #[cfg(feature = "interop-test")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) test_ipv4_egress: Option<TestIpv4EgressBinding>,
}

impl PhysicalBinding {
    pub(super) fn transport_address(&self) -> io::Result<IpAddr> {
        self.ipv4
            .as_ref()
            .map(|binding| IpAddr::V4(binding.source))
            .or_else(|| self.ipv6.as_ref().map(|binding| IpAddr::V6(binding.source)))
            .filter(|address| {
                !address.is_loopback() && !address.is_unspecified() && !address.is_multicast()
            })
            .ok_or_else(|| invalid_data("invalid physical wake transport address"))
    }

    fn validate(&self) -> io::Result<()> {
        if self.adapter_id.is_empty()
            || self.profile_name.is_empty()
            || self
                .ipv4
                .as_ref()
                .is_some_and(|binding| binding.interface_index == 0)
            || self
                .ipv6
                .as_ref()
                .is_some_and(|binding| binding.interface_index == 0)
            || self.ipv4.is_none() && self.ipv6.is_none()
        {
            return Err(invalid_data("invalid physical network binding"));
        }
        #[cfg(feature = "interop-test")]
        if let Some(test) = &self.test_ipv4_egress
            && (test.binding.interface_index == 0
                || !test.binding.source.is_private()
                || self
                    .ipv4
                    .as_ref()
                    .is_some_and(|ipv4| ipv4.interface_index == test.binding.interface_index)
                || test.destinations.contains(&test.binding.source)
                || !super::policy::valid_test_ipv4_destinations(&test.destinations))
        {
            return Err(invalid_data("invalid Windows test IPv4 egress binding"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct PacketCounters {
    pub(crate) encapsulated: u64,
    pub(crate) decapsulated: u64,
    pub(crate) ingress_queue_dropped: u64,
    pub(crate) ingress_closed: u64,
    pub(crate) egress_queue_dropped: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct TransportCounters {
    pub(crate) wake_sent: u64,
    pub(crate) wake_elapsed_us: u64,
    pub(crate) activity_received: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase", deny_unknown_fields)]
pub(crate) enum ControlMessage {
    SessionHello {
        version: u32,
        snapshot_token: String,
    },
    ProviderHello {
        version: u32,
        snapshot_token: String,
        physical_binding: PhysicalBinding,
        front_port: NonZeroU16,
    },
    RuntimeReady {
        version: u32,
        back_port: NonZeroU16,
    },
    ProviderOnline {
        version: u32,
    },
    RuntimeFailed {
        version: u32,
        code: String,
        redacted_message: String,
    },
    Stop {
        version: u32,
        packet_counters: PacketCounters,
    },
    Stopped {
        version: u32,
        packet_counters: PacketCounters,
        transport_counters: TransportCounters,
    },
}

impl ControlMessage {
    fn validate(&self) -> io::Result<()> {
        let version = match self {
            Self::SessionHello { version, .. }
            | Self::ProviderHello { version, .. }
            | Self::RuntimeReady { version, .. }
            | Self::ProviderOnline { version }
            | Self::RuntimeFailed { version, .. }
            | Self::Stop { version, .. }
            | Self::Stopped { version, .. } => *version,
        };
        if version != PROTOCOL_VERSION {
            return Err(invalid_data("unsupported Windows packet-channel version"));
        }
        match self {
            Self::SessionHello { snapshot_token, .. }
            | Self::ProviderHello { snapshot_token, .. } => {
                SessionReference::parse(snapshot_token).map_err(io::Error::other)?;
            }
            _ => {}
        }
        if let Self::ProviderHello {
            physical_binding, ..
        } = self
        {
            physical_binding.validate()?;
        }
        if let Self::RuntimeFailed {
            code,
            redacted_message,
            ..
        } = self
            && (code.is_empty() || code.len() > 128 || redacted_message.len() > MAX_ERROR_BYTES)
        {
            return Err(invalid_data("invalid Windows runtime failure"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Rendezvous {
    pub(crate) protocol_version: u32,
    pub(crate) snapshot_token: String,
    pub(crate) object_path: String,
    pub(crate) control_leaf: String,
    pub(crate) data_leaf: String,
}

impl Rendezvous {
    #[allow(dead_code)] // Provider publication lands in Phase 3.
    pub(crate) fn new(snapshot_token: String, object_path: String) -> io::Result<Self> {
        let rendezvous = Self {
            protocol_version: PROTOCOL_VERSION,
            snapshot_token,
            object_path,
            control_leaf: CONTROL_LEAF.to_owned(),
            data_leaf: DATA_LEAF.to_owned(),
        };
        rendezvous.validate()?;
        Ok(rendezvous)
    }

    pub(crate) fn from_json(bytes: &[u8]) -> io::Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_RENDEZVOUS_BYTES {
            return Err(invalid_data("invalid Windows rendezvous size"));
        }
        let rendezvous: Self = serde_json::from_slice(bytes)
            .map_err(|_| invalid_data("invalid Windows rendezvous JSON"))?;
        rendezvous.validate()?;
        Ok(rendezvous)
    }

    #[allow(dead_code)] // Provider publication lands in Phase 3.
    pub(crate) fn to_json(&self) -> io::Result<Vec<u8>> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(io::Error::other)?;
        if bytes.len() > MAX_RENDEZVOUS_BYTES {
            return Err(invalid_data("Windows rendezvous exceeds its size limit"));
        }
        Ok(bytes)
    }

    pub(crate) fn qualified_names(&self, session_id: u32) -> io::Result<(String, String)> {
        self.validate()?;
        let prefix = format!(r"\\.\pipe\Sessions\{session_id}\{}", self.object_path);
        Ok((
            format!(r"{prefix}\{}", self.control_leaf),
            format!(r"{prefix}\{}", self.data_leaf),
        ))
    }

    fn validate(&self) -> io::Result<()> {
        if self.protocol_version != PROTOCOL_VERSION
            || self.control_leaf != CONTROL_LEAF
            || self.data_leaf != DATA_LEAF
            || !valid_object_path(&self.object_path)
        {
            return Err(invalid_data("invalid Windows rendezvous"));
        }
        SessionReference::parse(&self.snapshot_token).map_err(io::Error::other)?;
        Ok(())
    }
}

pub(crate) struct ProviderPacketSession {
    online: Option<oneshot::Sender<()>>,
    stop: Option<oneshot::Sender<PacketCounters>>,
    stop_requested: Arc<AtomicBool>,
    thread: Option<JoinHandle<io::Result<TransportCounters>>>,
}

impl ProviderPacketSession {
    pub(super) fn start(
        local_folder: PathBuf,
        token: String,
        physical_binding: PhysicalBinding,
        front_port: NonZeroU16,
        tun: TunIo,
        wake: Arc<ProviderWake>,
        unexpected_exit: impl Fn() + Send + Sync + 'static,
    ) -> io::Result<(Self, NonZeroU16)> {
        let (online_tx, online_rx) = oneshot::channel();
        let (stop_tx, stop_rx) = oneshot::channel();
        let (startup_tx, startup_rx) = mpsc::sync_channel(1);
        let startup_fallback = startup_tx.clone();
        let startup_complete = Arc::new(AtomicBool::new(false));
        let thread_startup_complete = Arc::clone(&startup_complete);
        let stop_requested = Arc::new(AtomicBool::new(false));
        let thread_stop_requested = Arc::clone(&stop_requested);
        let unexpected_exit = Arc::new(unexpected_exit);
        let thread = thread::Builder::new()
            .name("vole-windows-packet-channel".to_owned())
            .stack_size(512 * 1024)
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_io()
                    .enable_time()
                    .build()?;
                let result = runtime.block_on(run_provider_session(
                    &local_folder,
                    &token,
                    physical_binding,
                    front_port,
                    tun,
                    wake,
                    online_rx,
                    stop_rx,
                    startup_tx,
                    &thread_startup_complete,
                ));
                if thread_startup_complete.load(Ordering::Acquire)
                    && !thread_stop_requested.load(Ordering::Acquire)
                {
                    unexpected_exit();
                }
                if let Err(error) = &result {
                    _ = startup_fallback.try_send(Err(error.to_string()));
                }
                result
            })?;
        let session = Self {
            online: Some(online_tx),
            stop: Some(stop_tx),
            stop_requested,
            thread: Some(thread),
        };
        match startup_rx.recv_timeout(SESSION_START_TIMEOUT) {
            Ok(Ok(back_port)) => Ok((session, back_port)),
            Ok(Err(message)) => {
                _ = session.stop(PacketCounters::default());
                Err(io::Error::other(message))
            }
            Err(error) => {
                _ = session.stop(PacketCounters::default());
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("Windows packet channel startup failed: {error}"),
                ))
            }
        }
    }

    pub(crate) fn mark_online(&mut self) -> io::Result<()> {
        self.online
            .take()
            .ok_or_else(|| invalid_data("Windows packet channel is already online"))?
            .send(())
            .map_err(|_| io::Error::other("Windows packet channel closed before startup"))
    }

    pub(crate) fn stop(mut self, counters: PacketCounters) -> io::Result<TransportCounters> {
        self.stop_requested.store(true, Ordering::Release);
        if let Some(stop) = self.stop.take() {
            _ = stop.send(counters);
        }
        self.thread
            .take()
            .ok_or_else(|| io::Error::other("Windows packet-channel thread is missing"))?
            .join()
            .map_err(|_| io::Error::other("Windows packet-channel thread panicked"))?
    }
}

impl Drop for ProviderPacketSession {
    fn drop(&mut self) {
        self.stop_requested.store(true, Ordering::Release);
        if let Some(stop) = self.stop.take() {
            _ = stop.send(PacketCounters::default());
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_provider_session(
    local_folder: &Path,
    token: &str,
    physical_binding: PhysicalBinding,
    front_port: NonZeroU16,
    tun: TunIo,
    wake: Arc<ProviderWake>,
    online: oneshot::Receiver<()>,
    stop: oneshot::Receiver<PacketCounters>,
    startup: mpsc::SyncSender<Result<NonZeroU16, String>>,
    startup_complete: &AtomicBool,
) -> io::Result<TransportCounters> {
    let control_name = format!(r"\\.\pipe\LOCAL\{CONTROL_LEAF}");
    let data_name = format!(r"\\.\pipe\LOCAL\{DATA_LEAF}");
    let control = ServerOptions::new()
        .first_pipe_instance(true)
        .reject_remote_clients(true)
        .create(&control_name)?;
    let mut data = ServerOptions::new()
        .first_pipe_instance(true)
        .reject_remote_clients(true)
        .create(&data_name)?;
    let rendezvous = Rendezvous::new(token.to_owned(), current_appcontainer_object_path()?)?;
    publish_rendezvous(local_folder, &rendezvous)?;
    let _cleanup = RendezvousCleanup(local_folder);

    let mut stop = stop;
    let startup_future = async move {
        tokio::try_join!(control.connect(), data.connect())?;
        shared_packet_queue::pipe_peer(&control, &data, true)?;
        remove_rendezvous(local_folder)?;

        let (mapping, handle) = Mapping::create()?;
        log::append(local_folder, "provider", "shared packet mapping prepared");
        let (mut control_read, mut control_write) = tokio::io::split(control);
        let back_port = complete_provider_handshake(
            &mut control_read,
            &mut control_write,
            token,
            physical_binding,
            front_port,
            async {
                let address = (*handle).0 as usize as u64;
                data.write_all(&address.to_le_bytes()).await
            },
        )
        .await?;
        log::append(
            local_folder,
            "provider",
            "shared packet mapping accepted by Session Host",
        );
        Ok((control_read, control_write, data, mapping, back_port))
    };
    let Some((mut control_read, mut control_write, data, mapping, back_port)) =
        wait_for_provider_startup(&mut stop, startup_future, SESSION_START_TIMEOUT).await?
    else {
        return Ok(TransportCounters::default());
    };

    let tun = Arc::new(tun);
    let (data_read, data_write) = tokio::io::split(data);
    let (mut reader, mut writer, progress) = mapping.split(Side::Provider);
    reader.attach_provider_wake(&wake);
    let mut data_tasks = JoinSet::new();
    let pipe_progress = Arc::clone(&progress);
    let wake_notification = Arc::clone(&wake.notification);
    data_tasks.spawn(async move {
        pipe_progress
            .exchange(data_read, data_write, Some(wake_notification))
            .await
    });
    let ingress = Arc::clone(&tun);
    data_tasks.spawn(async move {
        let mut packets = Vec::with_capacity(MAX_PACKET_BATCH_PACKETS);
        loop {
            ingress
                .read_packet_batch(&mut packets, MAX_PACKET_BATCH_PACKETS)
                .await
                .map_err(io::Error::other)?;
            if packets.is_empty() {
                continue;
            }
            writer.write_batch(&packets).await?;
        }
    });
    let egress = Arc::clone(&tun);
    data_tasks.spawn(async move {
        loop {
            let mut batch = reader.read_batch().await?;
            egress
                .write_ordered_packet_batch(batch.packets(), || wake.transition())
                .await
                .map_err(io::Error::other)?;
        }
    });
    startup_complete.store(true, Ordering::Release);
    if startup.send(Ok(back_port)).is_err() {
        return Ok(TransportCounters::default());
    }

    enum End {
        Stop(PacketCounters),
        Failed(io::Error),
    }
    let end = tokio::select! {
        counters = wait_for_stop(&mut control_write, stop, online) => match counters {
            Ok(counters) => End::Stop(counters),
            Err(error) => End::Failed(error),
        },
        message = read_control_async(&mut control_read) => End::Failed(match message {
            Ok(ControlMessage::RuntimeFailed { .. }) => io::Error::other("Session Host runtime failed"),
            Ok(_) => invalid_data("unexpected Session Host control message"),
            Err(error) => error,
        }),
        joined = data_tasks.join_next() => End::Failed(match joined {
            Some(Ok(Ok(()))) | None => io::Error::new(io::ErrorKind::UnexpectedEof, "packet task exited"),
            Some(Ok(Err(error))) => error,
            Some(Err(error)) => io::Error::other(error),
        }),
    };

    let result = match end {
        End::Stop(packet_counters) => {
            async {
                write_control_async(
                    &mut control_write,
                    &ControlMessage::Stop {
                        version: PROTOCOL_VERSION,
                        packet_counters,
                    },
                )
                .await?;
                match timeout(SESSION_STOP_TIMEOUT, read_control_async(&mut control_read)).await {
                    Ok(Ok(ControlMessage::Stopped {
                        packet_counters: returned,
                        transport_counters,
                        ..
                    })) if returned == packet_counters => Ok(transport_counters),
                    Ok(Ok(_)) => Err(invalid_data("invalid Session Host stop response")),
                    Ok(Err(error)) => Err(error),
                    Err(_) => Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "Session Host stop timed out",
                    )),
                }
            }
            .await
        }
        End::Failed(error) => Err(error),
    };
    data_tasks.abort_all();
    while data_tasks.join_next().await.is_some() {}
    log::append(
        local_folder,
        "provider",
        &format!(
            "shared packet queue disconnect: full_waits={}",
            progress.full_waits()
        ),
    );
    if result.is_err() {
        log::append(local_folder, "provider", "shared packet channel failed");
    }
    result
}

async fn wait_for_stop(
    control_write: &mut (impl AsyncWrite + Unpin),
    mut stop: oneshot::Receiver<PacketCounters>,
    online: oneshot::Receiver<()>,
) -> io::Result<PacketCounters> {
    tokio::select! {
        biased;
        counters = &mut stop => return Ok(counters.unwrap_or_default()),
        ready = online => ready.map_err(|_| io::Error::other("Windows VPN startup cancelled"))?,
    }
    write_control_async(
        control_write,
        &ControlMessage::ProviderOnline {
            version: PROTOCOL_VERSION,
        },
    )
    .await?;
    Ok(stop.await.unwrap_or_default())
}

async fn wait_for_provider_startup<T>(
    stop: &mut oneshot::Receiver<PacketCounters>,
    startup: impl Future<Output = io::Result<T>>,
    timeout_duration: Duration,
) -> io::Result<Option<T>> {
    tokio::select! {
        _ = stop => Ok(None),
        result = timeout(timeout_duration, startup) => result
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Session Host startup timed out"))?
            .map(Some),
    }
}

async fn complete_provider_handshake(
    control_read: &mut (impl AsyncRead + Unpin),
    control_write: &mut (impl AsyncWrite + Unpin),
    token: &str,
    physical_binding: PhysicalBinding,
    front_port: NonZeroU16,
    initialize_data: impl Future<Output = io::Result<()>>,
) -> io::Result<NonZeroU16> {
    match read_control_async(control_read).await? {
        ControlMessage::SessionHello { snapshot_token, .. } if snapshot_token == token => {}
        _ => return Err(invalid_data("invalid Session Host handshake")),
    }
    initialize_data.await?;
    write_control_async(
        control_write,
        &ControlMessage::ProviderHello {
            version: PROTOCOL_VERSION,
            snapshot_token: token.to_owned(),
            physical_binding,
            front_port,
        },
    )
    .await?;
    match read_control_async(control_read).await? {
        ControlMessage::RuntimeReady { back_port, .. } if back_port != front_port => Ok(back_port),
        ControlMessage::RuntimeFailed { .. } => {
            Err(io::Error::other("Session Host runtime failed to start"))
        }
        _ => Err(invalid_data("invalid Session Host startup response")),
    }
}

struct RendezvousCleanup<'a>(&'a Path);

impl Drop for RendezvousCleanup<'_> {
    fn drop(&mut self) {
        _ = remove_rendezvous(self.0);
    }
}

fn publish_rendezvous(local_folder: &Path, rendezvous: &Rendezvous) -> io::Result<()> {
    let target = local_folder.join(RENDEZVOUS_FILE);
    let directory = target
        .parent()
        .ok_or_else(|| invalid_data("Windows rendezvous directory is missing"))?;
    fs::create_dir_all(directory)?;
    for path in [local_folder.join("vole"), local_folder.join("vole/windows")] {
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(invalid_data("invalid Windows rendezvous directory"));
        }
    }
    let staging = directory.join(format!("rendezvous-{}.staging", std::process::id()));
    _ = fs::remove_file(&staging);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&staging)?;
    file.write_all(&rendezvous.to_json()?)?;
    file.sync_all()?;
    drop(file);
    _ = fs::remove_file(&target);
    let result = fs::rename(&staging, &target);
    if result.is_err() {
        _ = fs::remove_file(staging);
    }
    result
}

fn current_appcontainer_object_path() -> io::Result<String> {
    let mut token = HANDLE::default();
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
        .map_err(io::Error::other)?;
    let token = unsafe { Owned::new(token) };
    let mut required = 0;
    _ = unsafe { GetAppContainerNamedObjectPath(Some(*token), None, None, &mut required) };
    if required == 0 {
        return Err(io::Error::other("AppContainer object path length is zero"));
    }
    let mut buffer = vec![0_u16; required as usize];
    unsafe { GetAppContainerNamedObjectPath(Some(*token), None, Some(&mut buffer), &mut required) }
        .map_err(io::Error::other)?;
    let length = buffer
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(buffer.len());
    String::from_utf16(&buffer[..length]).map_err(io::Error::other)
}

pub(crate) async fn write_control_async(
    writer: &mut (impl AsyncWrite + Unpin),
    message: &ControlMessage,
) -> io::Result<()> {
    message.validate()?;
    let bytes = serde_json::to_vec(message).map_err(io::Error::other)?;
    if bytes.len() > MAX_CONTROL_BYTES {
        return Err(invalid_data(
            "Windows control message exceeds its size limit",
        ));
    }
    writer
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .await?;
    writer.write_all(&bytes).await?;
    writer.flush().await
}

pub(crate) async fn read_control_async(
    reader: &mut (impl AsyncRead + Unpin),
) -> io::Result<ControlMessage> {
    let length = reader.read_u32().await? as usize;
    if length == 0 || length > MAX_CONTROL_BYTES {
        return Err(invalid_data("invalid Windows control message size"));
    }
    let mut bytes = vec![0; length];
    reader.read_exact(&mut bytes).await?;
    let message: ControlMessage = serde_json::from_slice(&bytes)
        .map_err(|_| invalid_data("invalid Windows control message"))?;
    message.validate()?;
    Ok(message)
}

pub(crate) fn read_rendezvous(local_folder: &Path) -> io::Result<Rendezvous> {
    let path = local_folder.join(RENDEZVOUS_FILE);
    let metadata = fs::symlink_metadata(&path)?;
    if !metadata.is_file()
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || metadata.len() == 0
        || metadata.len() > MAX_RENDEZVOUS_BYTES as u64
    {
        return Err(invalid_data("invalid Windows rendezvous file"));
    }
    Rendezvous::from_json(&fs::read(path)?)
}

pub(crate) fn remove_rendezvous(local_folder: &Path) -> io::Result<()> {
    match fs::remove_file(local_folder.join(RENDEZVOUS_FILE)) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn valid_object_path(path: &str) -> bool {
    let Some(sid) = path.strip_prefix("AppContainerNamedObjects\\S-1-15-2-") else {
        return false;
    };
    let mut parts = sid.split('-');
    (0..7).all(|_| {
        parts
            .next()
            .is_some_and(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
    }) && parts.next().is_none()
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };

    use tokio::io::AsyncWrite;

    use super::*;

    const TOKEN: &str =
        "vole-session-v2:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const OBJECT_PATH: &str = "AppContainerNamedObjects\\S-1-15-2-3625493040-1926059196-1414268811-1331793124-1328616665-2242015017-1330142422";

    #[derive(Default)]
    struct CountingAsyncWriter {
        bytes: Vec<u8>,
        writes: usize,
    }

    impl AsyncWrite for CountingAsyncWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.writes += 1;
            self.bytes.extend_from_slice(bytes);
            Poll::Ready(Ok(bytes.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn binding() -> PhysicalBinding {
        PhysicalBinding {
            adapter_id: "C2AFE445-9ED9-423D-8C29-6B2CD49691D2".to_owned(),
            profile_name: "Ethernet".to_owned(),
            network_names: vec!["network".to_owned()],
            ipv4: Some(AddressBindingV4 {
                source: Ipv4Addr::new(172, 16, 29, 130),
                interface_index: 10,
            }),
            ipv6: None,
            #[cfg(feature = "interop-test")]
            test_ipv4_egress: None,
        }
    }

    #[tokio::test]
    async fn control_messages_round_trip_through_the_bounded_wire_format() {
        let expected = ControlMessage::ProviderHello {
            version: PROTOCOL_VERSION,
            snapshot_token: TOKEN.to_owned(),
            physical_binding: binding(),
            front_port: NonZeroU16::new(42).unwrap(),
        };
        let mut wire = CountingAsyncWriter::default();
        write_control_async(&mut wire, &expected).await.unwrap();
        assert_eq!(
            read_control_async(&mut wire.bytes.as_slice())
                .await
                .unwrap(),
            expected
        );
    }

    #[cfg(feature = "interop-test")]
    #[tokio::test]
    async fn provider_hello_carries_only_valid_test_ipv4_egress() {
        let mut physical = binding();
        assert!(serde_json::to_value(&physical).unwrap()["testIpv4Egress"].is_null());
        let test = TestIpv4EgressBinding {
            binding: AddressBindingV4 {
                source: Ipv4Addr::new(172, 30, 192, 1),
                interface_index: 11,
            },
            destinations: vec![
                Ipv4Addr::new(172, 30, 194, 2),
                Ipv4Addr::new(172, 30, 194, 3),
            ],
        };
        physical.test_ipv4_egress = Some(test.clone());
        let expected = ControlMessage::ProviderHello {
            version: PROTOCOL_VERSION,
            snapshot_token: TOKEN.to_owned(),
            physical_binding: physical.clone(),
            front_port: NonZeroU16::new(42).unwrap(),
        };
        let mut wire = CountingAsyncWriter::default();
        write_control_async(&mut wire, &expected).await.unwrap();
        assert_eq!(
            read_control_async(&mut wire.bytes.as_slice())
                .await
                .unwrap(),
            expected
        );

        let test_source = test.binding.source;
        let duplicate = test.destinations[0];
        for invalid in [
            TestIpv4EgressBinding {
                destinations: vec![test_source],
                ..test.clone()
            },
            TestIpv4EgressBinding {
                destinations: vec![duplicate, duplicate],
                ..test.clone()
            },
            TestIpv4EgressBinding {
                binding: AddressBindingV4 {
                    interface_index: 10,
                    ..test.binding.clone()
                },
                ..test
            },
        ] {
            physical.test_ipv4_egress = Some(invalid);
            assert!(physical.validate().is_err());
        }
    }

    #[tokio::test]
    async fn control_messages_reject_unknown_fields_and_versions() {
        for payload in [
            br#"{"type":"providerOnline","version":4,"extra":true}"#.as_slice(),
            br#"{"type":"providerOnline","version":2}"#.as_slice(),
            br#"{"type":"runtimeReady","version":4,"back_port":0}"#.as_slice(),
            br#"{"type":"runtimeReady","version":4}"#.as_slice(),
        ] {
            let mut wire = Vec::with_capacity(payload.len() + 4);
            wire.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            wire.extend_from_slice(payload);
            assert!(read_control_async(&mut wire.as_slice()).await.is_err());
        }
    }

    #[tokio::test]
    async fn provider_rejects_a_candidate_not_bound_to_the_profile() {
        let mut host = Vec::new();
        write_control_async(
            &mut host,
            &ControlMessage::SessionHello {
                version: PROTOCOL_VERSION,
                snapshot_token: TOKEN.replace('0', "1"),
            },
        )
        .await
        .unwrap();

        let error = complete_provider_handshake(
            &mut host.as_slice(),
            &mut Vec::new(),
            TOKEN,
            binding(),
            NonZeroU16::new(42).unwrap(),
            std::future::ready(Ok(())),
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn stop_interrupts_a_stalled_provider_handshake() {
        let (provider, mut host) = tokio::io::duplex(4096);
        let (mut control_read, mut control_write) = tokio::io::split(provider);
        let (stop_tx, mut stop_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let host = tokio::spawn(async move {
            write_control_async(
                &mut host,
                &ControlMessage::SessionHello {
                    version: PROTOCOL_VERSION,
                    snapshot_token: TOKEN.to_owned(),
                },
            )
            .await
            .unwrap();
            assert!(matches!(
                read_control_async(&mut host).await.unwrap(),
                ControlMessage::ProviderHello { .. }
            ));
            stop_tx.send(PacketCounters::default()).unwrap();
            _ = release_rx.await;
        });

        let outcome = timeout(
            Duration::from_secs(1),
            wait_for_provider_startup(
                &mut stop_rx,
                complete_provider_handshake(
                    &mut control_read,
                    &mut control_write,
                    TOKEN,
                    binding(),
                    NonZeroU16::new(42).unwrap(),
                    std::future::ready(Ok(())),
                ),
                Duration::from_secs(5),
            ),
        )
        .await
        .unwrap()
        .unwrap();

        assert!(outcome.is_none());
        release_tx.send(()).unwrap();
        host.await.unwrap();
    }

    #[tokio::test]
    async fn provider_rejects_its_own_port_as_the_host_wake_endpoint() {
        let front_port = NonZeroU16::new(42).unwrap();
        let mut host = Vec::new();
        write_control_async(
            &mut host,
            &ControlMessage::SessionHello {
                version: PROTOCOL_VERSION,
                snapshot_token: TOKEN.to_owned(),
            },
        )
        .await
        .unwrap();
        write_control_async(
            &mut host,
            &ControlMessage::RuntimeReady {
                version: PROTOCOL_VERSION,
                back_port: front_port,
            },
        )
        .await
        .unwrap();
        let error = complete_provider_handshake(
            &mut host.as_slice(),
            &mut Vec::new(),
            TOKEN,
            binding(),
            front_port,
            std::future::ready(Ok(())),
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn rendezvous_file_is_bounded_strict_and_removed_idempotently() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join(RENDEZVOUS_FILE);
        let rendezvous = Rendezvous::new(TOKEN.to_owned(), OBJECT_PATH.to_owned()).unwrap();
        publish_rendezvous(root.path(), &rendezvous).unwrap();
        assert_eq!(read_rendezvous(root.path()).unwrap(), rendezvous);
        remove_rendezvous(root.path()).unwrap();
        remove_rendezvous(root.path()).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn rendezvous_accepts_a_canonical_candidate_token_without_external_authority() {
        let rendezvous = Rendezvous::new(TOKEN.to_owned(), OBJECT_PATH.to_owned()).unwrap();
        let json = rendezvous.to_json().unwrap();
        assert_eq!(Rendezvous::from_json(&json).unwrap(), rendezvous);
        assert_eq!(
            rendezvous.qualified_names(1).unwrap(),
            (
                format!(r"\\.\pipe\Sessions\1\{OBJECT_PATH}\{CONTROL_LEAF}"),
                format!(r"\\.\pipe\Sessions\1\{OBJECT_PATH}\{DATA_LEAF}"),
            )
        );

        for path in [
            r"AppContainerNamedObjects\S-1-15-2-1-2-3-4-5-6",
            r"AppContainerNamedObjects\S-1-15-2-1-2-3-4-5-6-7\..",
            r"Sessions\1\AppContainerNamedObjects\S-1-15-2-1-2-3-4-5-6-7",
        ] {
            assert!(Rendezvous::new(TOKEN.to_owned(), path.to_owned()).is_err());
        }
        let invalid_token = String::from_utf8(json)
            .unwrap()
            .replace(TOKEN, "vole-session-v2:not-a-digest");
        assert!(Rendezvous::from_json(invalid_token.as_bytes()).is_err());
    }

    #[test]
    fn rendezvous_rejects_noncanonical_records() {
        let rendezvous = Rendezvous::new(TOKEN.to_owned(), OBJECT_PATH.to_owned()).unwrap();
        let json = String::from_utf8(rendezvous.to_json().unwrap()).unwrap();
        let invalid = [
            Vec::new(),
            vec![b' '; MAX_RENDEZVOUS_BYTES + 1],
            json.replace("\"protocolVersion\":4", "\"protocolVersion\":2")
                .into_bytes(),
            json.replace(CONTROL_LEAF, "Vole.Vpn.Control.v1")
                .into_bytes(),
            json.replace(DATA_LEAF, "Vole.Vpn.Data.v1").into_bytes(),
            json.replace(TOKEN, "vole-session-v2:not-a-digest")
                .into_bytes(),
            serde_json::to_vec(&Rendezvous {
                object_path: "AppContainerNamedObjects\\invalid".to_owned(),
                ..rendezvous
            })
            .unwrap(),
            json.replace('}', ",\"unknown\":true}").into_bytes(),
        ];
        for (index, bytes) in invalid.into_iter().enumerate() {
            assert!(
                Rendezvous::from_json(&bytes).is_err(),
                "invalid rendezvous case {index} was accepted"
            );
        }
    }

    #[test]
    fn read_rendezvous_rejects_reparse_points() {
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("target.json");
        fs::write(
            &target,
            Rendezvous::new(TOKEN.to_owned(), OBJECT_PATH.to_owned())
                .unwrap()
                .to_json()
                .unwrap(),
        )
        .unwrap();
        let link = root.path().join(RENDEZVOUS_FILE);
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::windows::fs::symlink_file(target, link).unwrap();

        assert_eq!(
            read_rendezvous(root.path()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
