//! Bounded, owner-only hop receipts for an isolated interoperability window.
#[cfg(windows)]
use crate::windows::hy2_hop_witness::{HopTarget, HopWitness};
use crate::{
    config::Hysteria2OutboundConfig,
    outbound::UpstreamPath,
    session::Destination,
    transport::quic::{DatagramDriver, DatagramSocket},
};
use serde::Serialize;
#[cfg(not(windows))]
use std::{
    ffi::CStr,
    fs::{self, File, OpenOptions},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
};
use std::{
    io::{self, Write},
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, OnceLock},
};

const MAX_EVENTS: usize = 4096;
const MAX_EVENT_BYTES: usize = 256;
#[cfg(not(windows))]
const RECEIPT_NAME: &CStr = c"hy2-hop-paths.jsonl";

static OUTPUT: OnceLock<Option<Mutex<Output>>> = OnceLock::new();

// Lets the isolated test harness attest the feature in its actual input archive.
#[cfg(any(target_vendor = "apple", target_os = "android"))]
#[used]
#[unsafe(no_mangle)]
pub static VOLE_INTEROP_HY2_HOP_WITNESS_V1: u8 = 1;

#[derive(Serialize)]
struct Row {
    generation: u64,
    #[serde(rename = "timeNS")]
    time_ns: u64,
    #[serde(flatten)]
    event: Event,
}

#[derive(Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum Event {
    GenerationStart { peer: IpAddr },
    Authenticated,
    GenerationEnd,
    PathStart { path: u64, destination: SocketAddr },
    PathEnd { path: u64 },
    UdpRegistered { source: SocketAddr },
    ObserverError { reason: &'static str },
}

struct Output {
    #[cfg(not(windows))]
    file: File,
    #[cfg(windows)]
    scope: HopWitness,
    #[cfg(windows)]
    target: HopTarget,
    #[cfg(windows)]
    rows: Vec<Row>,
    peer: Option<SocketAddr>,
    generation: u64,
    path: u64,
    events: usize,
    valid: bool,
}

impl Output {
    #[cfg(not(windows))]
    fn open() -> Option<Mutex<Self>> {
        let path = std::env::var_os("VOLE_HY2_HOP_OBSERVER")?;
        let file = open_owned_receipt(Path::new(&path)).ok()?;
        Some(Mutex::new(Self {
            file,
            peer: None,
            generation: 0,
            path: 0,
            events: 0,
            valid: true,
        }))
    }

    fn append(&mut self, generation: u64, event: Event) -> io::Result<()> {
        let row = Row {
            generation,
            time_ns: monotonic_ns()?,
            event,
        };
        #[cfg(not(windows))]
        write_row(&mut self.file, &row)?;
        #[cfg(windows)]
        self.rows.push(row);
        self.events += 1;
        Ok(())
    }

    fn record(&mut self, generation: u64, event: Event) -> bool {
        if !self.valid {
            return false;
        }
        if self.events >= MAX_EVENTS - 1 {
            self.invalidate(generation, "event_budget");
            return false;
        }
        if self.append(generation, event).is_err() {
            self.valid = false;
            // A partial file could otherwise describe an earlier closed window.
            self.discard();
            return false;
        }
        true
    }

    fn invalidate(&mut self, generation: u64, reason: &'static str) {
        if self.valid {
            self.valid = false;
            if self
                .append(generation, Event::ObserverError { reason })
                .is_err()
            {
                self.discard();
            }
        }
    }

    fn discard(&mut self) {
        #[cfg(not(windows))]
        let _ = self.file.set_len(0);
        #[cfg(windows)]
        self.rows.clear();
    }
}

fn write_row(output: &mut impl Write, row: &Row) -> io::Result<()> {
    let mut bytes = serde_json::to_vec(row)?;
    bytes.push(b'\n');
    if bytes.len() > MAX_EVENT_BYTES {
        return Err(io::ErrorKind::InvalidData.into());
    }
    output.write_all(&bytes)
}

#[cfg(windows)]
pub(crate) fn arm_windows(scope: HopWitness, target: HopTarget) -> io::Result<()> {
    OUTPUT
        .set(Some(Mutex::new(Output {
            scope,
            target,
            rows: Vec::new(),
            peer: None,
            generation: 0,
            path: 0,
            events: 0,
            valid: true,
        })))
        .map_err(|_| io::Error::other("Windows HY2 observer already armed"))
}

#[cfg(windows)]
pub(crate) fn seal_windows() -> Option<(HopWitness, HopTarget, usize, Vec<u8>)> {
    let mut state = OUTPUT.get()?.as_ref()?.lock().ok()?;
    if !state.valid || state.rows.is_empty() {
        return None;
    }
    state.valid = false;
    let rows = std::mem::take(&mut state.rows);
    let mut bytes = Vec::new();
    for row in &rows {
        write_row(&mut bytes, row).ok()?;
    }
    Some((state.scope.clone(), state.target.clone(), rows.len(), bytes))
}

#[cfg(not(windows))]
fn open_owned_receipt(path: &Path) -> io::Result<File> {
    let parent = path
        .parent()
        .filter(|parent| path.is_absolute() && *parent != Path::new("/"))
        .ok_or(io::ErrorKind::InvalidInput)?;
    if path.file_name().and_then(|name| name.to_str()) != RECEIPT_NAME.to_str().ok()
        || fs::canonicalize(parent)? != parent
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(parent)?;
    let metadata = directory.metadata()?;
    let owner = metadata.uid();
    // SAFETY: geteuid has no pointer arguments or preconditions.
    let effective = unsafe { libc::geteuid() };
    if metadata.mode() & 0o077 != 0 || (effective != owner && effective != 0) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }

    // SAFETY: the opened directory and constant C filename remain live.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            RECEIPT_NAME.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful exclusive open returned a new owned descriptor.
    let file = unsafe { File::from_raw_fd(fd) };
    // A privileged test NE must give its 0600 receipt to the staging owner.
    // SAFETY: file still owns the descriptor, and gid_t::MAX leaves the group unchanged.
    if effective != owner && unsafe { libc::fchown(file.as_raw_fd(), owner, libc::gid_t::MAX) } != 0
    {
        let error = io::Error::last_os_error();
        // SAFETY: remove only the receipt created above in the opened directory.
        unsafe { libc::unlinkat(directory.as_raw_fd(), RECEIPT_NAME.as_ptr(), 0) };
        return Err(error);
    }
    Ok(file)
}

#[cfg(not(windows))]
fn monotonic_ns() -> io::Result<u64> {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `now` is writable for the duration of the call.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) } != 0 {
        return Err(io::Error::last_os_error());
    }
    u64::try_from(now.tv_sec)
        .ok()
        .and_then(|seconds| seconds.checked_mul(1_000_000_000))
        .zip(u64::try_from(now.tv_nsec).ok())
        .and_then(|(seconds, nanoseconds)| seconds.checked_add(nanoseconds))
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}

#[cfg(windows)]
fn monotonic_ns() -> io::Result<u64> {
    crate::windows::hy2_hop_witness::monotonic_ns()
}

#[derive(Clone, Copy)]
pub(super) struct Generation {
    id: u64,
    peer: SocketAddr,
    output: &'static Mutex<Output>,
}

impl Generation {
    pub(super) fn begin(
        config: &Hysteria2OutboundConfig,
        upstream: &UpstreamPath,
        server: &Destination,
    ) -> Option<Self> {
        if config.hopping.is_none() || config.realm.is_some() {
            return None;
        }
        let Destination::Ip(peer) = server else {
            return None;
        };
        if !matches!(peer.ip(), IpAddr::V4(address) if address.is_private()) {
            return None;
        }
        match upstream {
            UpstreamPath::LazyDirect { .. } => {}
            UpstreamPath::Direct { endpoint, .. }
                if endpoint.port == peer.port()
                    && endpoint.logical_host.parse::<IpAddr>().ok() == Some(peer.ip())
                    && endpoint.addresses.as_slice() == std::slice::from_ref(peer) => {}
            _ => return None,
        }
        #[cfg(not(windows))]
        let output = OUTPUT.get_or_init(Output::open).as_ref()?;
        #[cfg(windows)]
        let output = OUTPUT.get()?.as_ref()?;
        let mut state = output.lock().unwrap();
        if !state.valid {
            return None;
        }
        #[cfg(windows)]
        if !state.target.matches_node(config) {
            let generation = state.generation;
            state.invalidate(generation, "unexpected_hy2_node");
            return None;
        }
        if state.peer.is_some_and(|known| known != *peer) {
            let generation = state.generation;
            state.invalidate(generation, "multiple_configured_peers");
            return None;
        }
        state.peer = Some(*peer);
        state.generation += 1;
        let id = state.generation;
        state
            .record(id, Event::GenerationStart { peer: peer.ip() })
            .then_some(Self {
                id,
                peer: *peer,
                output,
            })
    }

    pub(super) fn authenticated(self) {
        self.output
            .lock()
            .unwrap()
            .record(self.id, Event::Authenticated);
    }

    pub(super) fn udp_registered(self, source: SocketAddr) {
        self.output
            .lock()
            .unwrap()
            .record(self.id, Event::UdpRegistered { source });
    }

    pub(super) fn end(self) {
        self.output
            .lock()
            .unwrap()
            .record(self.id, Event::GenerationEnd);
    }

    pub(super) fn error(self, reason: &'static str) {
        self.output.lock().unwrap().invalidate(self.id, reason);
    }

    pub(super) fn path_start(
        self,
        logical_peer: SocketAddr,
        destination: SocketAddr,
    ) -> Option<ObservedPath> {
        if self.peer != logical_peer || destination.ip() != self.peer.ip() {
            self.error("peer_address_changed");
            return None;
        }
        let mut output = self.output.lock().unwrap();
        if !output.valid {
            return None;
        }
        #[cfg(windows)]
        if !output.target.candidate_ports.contains(&destination.port()) {
            output.invalidate(self.id, "unexpected_hy2_port");
            return None;
        }
        output.path += 1;
        let id = output.path;
        output
            .record(
                self.id,
                Event::PathStart {
                    path: id,
                    destination,
                },
            )
            .then(|| ObservedPath {
                generation: self,
                id,
                finished: false,
            })
    }
}

pub(super) struct ObservedPath {
    generation: Generation,
    id: u64,
    finished: bool,
}

impl ObservedPath {
    fn fail(mut self, reason: &'static str) {
        self.finished = true;
        self.generation.error(reason);
    }

    fn end(mut self) {
        self.finished = true;
        self.generation
            .output
            .lock()
            .unwrap()
            .record(self.generation.id, Event::PathEnd { path: self.id });
    }
}

impl Drop for ObservedPath {
    fn drop(&mut self) {
        if !self.finished {
            self.generation.error("path_dropped_before_join");
        }
    }
}

pub(super) struct PathDriver {
    driver: DatagramDriver,
    path: Option<ObservedPath>,
}

impl PathDriver {
    pub(super) fn attach(
        result: io::Result<(Arc<DatagramSocket>, DatagramDriver)>,
        path: Option<ObservedPath>,
    ) -> io::Result<(Arc<DatagramSocket>, Self)> {
        match result {
            Ok((socket, driver)) => Ok((socket, Self { driver, path })),
            Err(error) => {
                if let Some(path) = path {
                    path.fail("path_attach_failed");
                }
                Err(error)
            }
        }
    }

    pub(super) async fn join(&mut self) -> io::Result<()> {
        let result = self.driver.join().await;
        if let Some(path) = self.path.take() {
            if result.is_ok() {
                path.end();
            } else {
                path.fail("path_join_failed");
            }
        }
        result
    }
}
