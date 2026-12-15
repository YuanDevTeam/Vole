use std::{
    io,
    mem::size_of,
    os::windows::io::AsRawHandle,
    ptr::NonNull,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU16, AtomicU32, AtomicU64, Ordering},
    },
};

use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
    sync::Notify,
};
use windows::{
    Win32::{
        Foundation::{DuplicateHandle, HANDLE, INVALID_HANDLE_VALUE},
        System::{
            Memory::{
                CreateFileMappingFromApp, FILE_MAP_READ, FILE_MAP_WRITE,
                MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFileFromApp, PAGE_READWRITE, UnmapViewOfFile,
            },
            Pipes::{GetNamedPipeClientProcessId, GetNamedPipeServerProcessId},
            Threading::{GetCurrentProcess, GetCurrentProcessId},
        },
    },
    core::{Owned, PCWSTR},
};

use super::packet_channel::{MAX_PACKET_BATCH_PACKETS, MAX_PACKET_BYTES};

pub(super) const CAPACITY: u32 = 64;
const PROGRESS: u8 = 1;
const EGRESS_READY: u8 = 2;
const WORD_BYTES: usize = size_of::<u64>();
const SLOT_WORDS: usize = MAX_PACKET_BYTES.div_ceil(WORD_BYTES);

#[repr(C)]
struct Packet {
    len: AtomicU16,
    words: [AtomicU64; SLOT_WORDS],
}

impl Packet {
    fn store(&self, packet: &[u8]) {
        let (words, tail) = packet.as_chunks::<WORD_BYTES>();
        for (slot, word) in self.words.iter().zip(words) {
            slot.store(u64::from_ne_bytes(*word), Ordering::Relaxed);
        }
        if !tail.is_empty() {
            let mut last = [0; WORD_BYTES];
            last[..tail.len()].copy_from_slice(tail);
            self.words[words.len()].store(u64::from_ne_bytes(last), Ordering::Relaxed);
        }
        self.len.store(packet.len() as u16, Ordering::Relaxed);
    }

    fn load(&self, packet: &mut Vec<u8>) -> io::Result<()> {
        let len = usize::from(self.len.load(Ordering::Relaxed));
        if !(1..=MAX_PACKET_BYTES).contains(&len) {
            return Err(invalid_data("invalid shared packet length"));
        }
        packet.reserve(len.next_multiple_of(WORD_BYTES));
        for word in &self.words[..len.div_ceil(WORD_BYTES)] {
            packet.extend_from_slice(&word.load(Ordering::Relaxed).to_ne_bytes());
        }
        packet.truncate(len);
        Ok(())
    }
}

#[repr(C, align(64))]
struct Cursor(AtomicU32);

#[repr(C)]
struct Ring {
    written: Cursor,
    consumed: Cursor,
    slots: [Packet; CAPACITY as usize],
}

impl Ring {
    fn pending(written: u32, consumed: u32) -> io::Result<usize> {
        let count = written.wrapping_sub(consumed);
        if count > CAPACITY {
            return Err(invalid_data("shared packet queue cursor out of bounds"));
        }
        Ok(count as usize)
    }

    fn slot(&self, sequence: u32) -> &Packet {
        &self.slots[(sequence % CAPACITY) as usize]
    }
}

// Keep the existing cursor offset and use a previously reserved word in
// the same cache line. Each authenticated session has a fresh mapping.
#[repr(C, align(64))]
struct ProviderStatus {
    // The Provider queue serializes updates: odd is armed, even is drained.
    egress: AtomicU32,
    disconnected: AtomicU32,
}

#[repr(C)]
struct Layout {
    to_host: Ring,
    to_provider: Ring,
    provider: ProviderStatus,
}

pub(super) struct Mapping(NonNull<Layout>);

// SAFETY: The view remains mapped for the lifetime of both directional endpoints.
// Each ring has exactly one producer and one consumer, which synchronize slot
// access using its atomic cursors. The mapping itself has no mutable local state.
unsafe impl Send for Mapping {}
unsafe impl Sync for Mapping {}

#[derive(Clone, Copy)]
pub(super) enum Side {
    Provider,
    Host,
}

impl Mapping {
    pub(super) fn create() -> io::Result<(Self, Owned<HANDLE>)> {
        let handle = unsafe {
            CreateFileMappingFromApp(
                INVALID_HANDLE_VALUE,
                None,
                PAGE_READWRITE,
                size_of::<Layout>() as u64,
                PCWSTR::null(),
            )
        }
        .map_err(|error| io::Error::other(format!("create shared packet mapping: {error}")))?;
        // SAFETY: CreateFileMappingFromApp returned a new, noninheritable handle.
        let handle = unsafe { Owned::new(handle) };
        Ok((Self::map(*handle)?, handle))
    }

    pub(super) fn duplicate(provider: HANDLE, address: u64) -> io::Result<Self> {
        let address = usize::try_from(address)
            .ok()
            .filter(|address| *address != 0 && *address <= isize::MAX as usize)
            .ok_or_else(|| invalid_data("invalid shared packet mapping handle"))?;
        let mut handle = HANDLE::default();
        // SAFETY: The caller verified the process hosting both named pipes before
        // opening its handle. The peer retains the section handle until RuntimeReady.
        unsafe {
            DuplicateHandle(
                provider,
                HANDLE(address as *mut _),
                GetCurrentProcess(),
                &mut handle,
                FILE_MAP_READ.0 | FILE_MAP_WRITE.0,
                false,
                Default::default(),
            )
        }
        .map_err(|error| io::Error::other(format!("duplicate shared packet mapping: {error}")))?;
        // SAFETY: DuplicateHandle returned a new handle in this process.
        let handle = unsafe { Owned::new(handle) };
        Self::map(*handle)
    }

    fn map(handle: HANDLE) -> io::Result<Self> {
        // SAFETY: The section must be large enough for the requested view. A new
        // paging-file section starts zeroed, a valid representation of Layout.
        let view = unsafe { MapViewOfFileFromApp(handle, FILE_MAP_WRITE, 0, size_of::<Layout>()) };
        NonNull::new(view.Value.cast()).map(Self).ok_or_else(|| {
            io::Error::other(format!(
                "open shared packet mapping: {}",
                io::Error::last_os_error()
            ))
        })
    }

    pub(super) fn split(self, side: Side) -> (Reader, Writer, Arc<Progress>) {
        let mapping = Arc::new(self);
        let progress = Arc::new(Progress::default());
        (
            Reader {
                mapping: Arc::clone(&mapping),
                progress: Arc::clone(&progress),
                side,
            },
            Writer {
                mapping,
                progress: Arc::clone(&progress),
                side,
            },
            progress,
        )
    }

    fn ring(&self, side: &Side, sending: bool) -> &Ring {
        // SAFETY: The view covers Layout and all shared fields are atomic.
        let layout = unsafe { self.0.as_ref() };
        match (side, sending) {
            (Side::Provider, true) | (Side::Host, false) => &layout.to_host,
            (Side::Provider, false) | (Side::Host, true) => &layout.to_provider,
        }
    }

    fn provider(&self) -> &ProviderStatus {
        // SAFETY: The mapped Layout remains alive and the field is atomic.
        unsafe { &self.0.as_ref().provider }
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        let view = MEMORY_MAPPED_VIEW_ADDRESS {
            Value: self.0.as_ptr().cast(),
        };
        // SAFETY: The last mapped-view reference owns this address.
        _ = unsafe { UnmapViewOfFile(view) };
    }
}

pub(super) struct Reader {
    mapping: Arc<Mapping>,
    progress: Arc<Progress>,
    side: Side,
}

impl Reader {
    pub(super) fn attach_provider_wake(&self, wake: &ProviderWake) {
        debug_assert!(matches!(self.side, Side::Provider));
        assert!(wake.mapping.set(Arc::clone(&self.mapping)).is_ok());
    }

    pub(super) async fn read_batch(&mut self) -> io::Result<ReadBatch<'_>> {
        let ring = self.mapping.ring(&self.side, false);
        let consumed = ring.consumed.0.load(Ordering::Relaxed);
        let count = loop {
            let count = Ring::pending(ring.written.0.load(Ordering::Acquire), consumed)?;
            if count != 0 {
                break count.min(MAX_PACKET_BATCH_PACKETS);
            }
            self.progress.incoming.notified().await;
        };
        let mut packets = std::array::from_fn(|_| Vec::new());
        for (offset, packet) in packets[..count].iter_mut().enumerate() {
            let sequence = consumed.wrapping_add(offset as u32);
            // Keep only owned packet bytes at the process boundary. An invalid
            // peer can change the mapping, including while it is being read.
            ring.slot(sequence).load(packet)?;
        }
        Ok(ReadBatch {
            ring,
            progress: &self.progress,
            consumed,
            packets,
            count,
        })
    }
}

pub(super) struct ReadBatch<'a> {
    ring: &'a Ring,
    progress: &'a Progress,
    consumed: u32,
    packets: [Vec<u8>; MAX_PACKET_BATCH_PACKETS],
    count: usize,
}

impl ReadBatch<'_> {
    pub(super) fn packets(&mut self) -> &mut [Vec<u8>] {
        &mut self.packets[..self.count]
    }
}

impl Drop for ReadBatch<'_> {
    fn drop(&mut self) {
        self.ring.consumed.0.store(
            self.consumed.wrapping_add(self.count as u32),
            Ordering::Release,
        );
        self.progress.outgoing.notify_one();
    }
}

pub(super) struct Writer {
    mapping: Arc<Mapping>,
    progress: Arc<Progress>,
    side: Side,
}

impl Writer {
    pub(super) fn wake_progress(&self) -> WakeProgress {
        debug_assert!(matches!(self.side, Side::Host));
        WakeProgress {
            mapping: Arc::clone(&self.mapping),
            progress: Arc::clone(&self.progress),
        }
    }

    pub(super) async fn write_batch(&mut self, mut packets: &[Vec<u8>]) -> io::Result<()> {
        if packets.is_empty()
            || packets.len() > MAX_PACKET_BATCH_PACKETS
            || packets
                .iter()
                .any(|packet| packet.is_empty() || packet.len() > MAX_PACKET_BYTES)
        {
            return Err(invalid_data("invalid shared packet batch"));
        }
        let ring = self.mapping.ring(&self.side, true);
        let mut written = ring.written.0.load(Ordering::Relaxed);
        while !packets.is_empty() {
            let pending = Ring::pending(written, ring.consumed.0.load(Ordering::Acquire))?;
            let count = packets.len().min(CAPACITY as usize - pending);
            if count == 0 {
                self.progress.full_waits.fetch_add(1, Ordering::Relaxed);
                self.progress.incoming_space.notified().await;
                continue;
            }
            for bytes in &packets[..count] {
                ring.slot(written).store(bytes);
                written = written.wrapping_add(1);
            }
            ring.written.0.store(written, Ordering::Release);
            self.progress.outgoing.notify_one();
            if matches!(self.side, Side::Host) {
                self.progress.wake_changed.notify_one();
            }
            packets = &packets[count..];
        }
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct Progress {
    incoming: Notify,
    incoming_space: Notify,
    outgoing: Notify,
    full_waits: AtomicU64,
    wake_changed: Notify,
}

#[derive(Default)]
pub(super) struct ProviderWake {
    mapping: OnceLock<Arc<Mapping>>,
    pub(super) notification: Arc<Notify>,
}

impl ProviderWake {
    pub(super) fn confirm_disconnect(&self) {
        if let Some(mapping) = self.mapping.get() {
            mapping.provider().disconnected.store(1, Ordering::Release);
        }
    }

    /// Call under the Provider egress queue lock on each armed/drained transition.
    pub(super) fn transition(&self) {
        self.mapping
            .get()
            .expect("Provider wake mapping must be attached before packet I/O")
            .provider()
            .egress
            .fetch_add(1, Ordering::Release);
    }
}

pub(super) struct DisconnectReceipt(Arc<Mapping>);

impl DisconnectReceipt {
    pub(super) fn confirmed(&self) -> bool {
        self.0.provider().disconnected.load(Ordering::Acquire) == 1
    }
}

pub(super) struct WakeProgress {
    mapping: Arc<Mapping>,
    progress: Arc<Progress>,
}

impl WakeProgress {
    pub(super) fn disconnect_receipt(&self) -> DisconnectReceipt {
        DisconnectReceipt(Arc::clone(&self.mapping))
    }

    pub(super) fn state(&self) -> (u32, bool, u32) {
        let ring = self.mapping.ring(&Side::Host, true);
        let written = ring.written.0.load(Ordering::Acquire);
        let consumed = ring.consumed.0.load(Ordering::Acquire);
        // This observer can race either endpoint. The packet owner validates
        // cursors; a transient out-of-range gap is not a reason to wake.
        let unread = (1..=CAPACITY).contains(&written.wrapping_sub(consumed));
        // Read readiness after consumed. The Provider publishes the local
        // queue edge before releasing the shared slots.
        let ready = self.mapping.provider().egress.load(Ordering::Acquire);
        (consumed, unread, ready)
    }

    pub(super) async fn changed(&self) {
        self.progress.wake_changed.notified().await;
    }
}

impl Progress {
    pub(super) async fn exchange(
        &self,
        mut read: impl AsyncRead + Unpin,
        mut write: impl AsyncWrite + Unpin,
        provider_egress: Option<Arc<Notify>>,
    ) -> io::Result<()> {
        let receive = async {
            let mut buffer = [0; 64];
            loop {
                let count = read.read(&mut buffer).await?;
                if count == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "shared queue progress pipe closed",
                    ));
                }
                let host = provider_egress.is_none();
                if buffer[..count]
                    .iter()
                    .any(|&byte| !(byte == PROGRESS || host && byte == EGRESS_READY))
                {
                    return Err(invalid_data("invalid shared queue progress marker"));
                }
                self.incoming.notify_one();
                self.incoming_space.notify_one();
                if host {
                    self.wake_changed.notify_one();
                }
            }
        };
        let send = async {
            loop {
                let marker = match &provider_egress {
                    Some(ready) => tokio::select! {
                        _ = self.outgoing.notified() => PROGRESS,
                        _ = ready.notified() => EGRESS_READY,
                    },
                    None => {
                        self.outgoing.notified().await;
                        PROGRESS
                    }
                };
                write.write_all(&[marker]).await?;
            }
        };
        tokio::select! {
            result = receive => result,
            result = send => result,
        }
    }

    pub(super) fn full_waits(&self) -> u64 {
        self.full_waits.load(Ordering::Relaxed)
    }
}

pub(super) fn pipe_peer(
    control: &impl AsRawHandle,
    data: &impl AsRawHandle,
    server_side: bool,
) -> io::Result<u32> {
    let query = |pipe| {
        let mut pid = 0;
        // SAFETY: Both raw handles belong to live connected named pipes.
        unsafe {
            if server_side {
                GetNamedPipeClientProcessId(pipe, &mut pid)
            } else {
                GetNamedPipeServerProcessId(pipe, &mut pid)
            }
        }
        .map_err(|error| io::Error::other(format!("query shared queue pipe peer: {error}")))?;
        Ok::<_, io::Error>(pid)
    };
    let control = query(HANDLE(control.as_raw_handle()))?;
    let data = query(HANDLE(data.as_raw_handle()))?;
    if control == 0 || control != data || control == unsafe { GetCurrentProcessId() } {
        return Err(invalid_data(
            "shared queue pipe endpoints have different peers",
        ));
    }
    Ok(control)
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn disconnect_receipt_survives_queue_teardown_and_is_session_local() {
        assert_eq!(size_of::<ProviderStatus>(), size_of::<Cursor>());
        let (provider, handle) = Mapping::create().unwrap();
        let host = Mapping::duplicate(unsafe { GetCurrentProcess() }, (*handle).0 as usize as u64)
            .unwrap();
        let wake = ProviderWake::default();
        provider.split(Side::Provider).0.attach_provider_wake(&wake);
        let receipt = host
            .split(Side::Host)
            .1
            .wake_progress()
            .disconnect_receipt();
        wake.transition();
        assert!(!receipt.confirmed());
        wake.confirm_disconnect();
        drop(wake);
        drop(handle);
        assert!(receipt.confirmed());
        let (next, _) = Mapping::create().unwrap();
        assert!(
            !next
                .split(Side::Host)
                .1
                .wake_progress()
                .disconnect_receipt()
                .confirmed()
        );
    }

    #[tokio::test]
    async fn duplicated_mapping_preserves_order_across_full_queues() {
        let (provider, handle) = Mapping::create().unwrap();
        let host = Mapping::duplicate(unsafe { GetCurrentProcess() }, (*handle).0 as usize as u64)
            .unwrap();
        let (mut provider_reader, mut provider_writer, provider_progress) =
            provider.split(Side::Provider);
        let (mut host_reader, mut host_writer, host_progress) = host.split(Side::Host);
        let (provider_pipe, host_pipe) = tokio::io::duplex(32);
        let (provider_read, provider_write) = tokio::io::split(provider_pipe);
        let (host_read, host_write) = tokio::io::split(host_pipe);
        let exchange_provider = Arc::clone(&provider_progress);
        let provider_events = tokio::spawn(async move {
            exchange_provider
                .exchange(provider_read, provider_write, Some(Arc::new(Notify::new())))
                .await
        });
        let host_events =
            tokio::spawn(async move { host_progress.exchange(host_read, host_write, None).await });
        async fn write(writer: &mut Writer, seed: u8) {
            for batch in 0..4 {
                let packets = (0..MAX_PACKET_BATCH_PACKETS)
                    .map(|index| vec![seed, (batch * MAX_PACKET_BATCH_PACKETS + index) as u8])
                    .collect::<Vec<_>>();
                writer.write_batch(&packets).await.unwrap();
            }
        }
        async fn read(reader: &mut Reader, seed: u8) {
            let mut received = 0;
            while received < 4 * MAX_PACKET_BATCH_PACKETS {
                let mut batch = reader.read_batch().await.unwrap();
                for packet in batch.packets() {
                    assert_eq!(packet.as_slice(), [seed, received as u8]);
                    received += 1;
                }
            }
        }
        // Fill both directions without consumers first. The next packet must
        // wait for a consumed cursor signaled by the other end.
        let writes = async {
            tokio::join!(write(&mut provider_writer, 1), write(&mut host_writer, 2));
        };
        let reads = async {
            while provider_progress.full_waits() == 0 {
                tokio::task::yield_now().await;
            }
            tokio::join!(read(&mut host_reader, 1), read(&mut provider_reader, 2));
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(writes, reads)
        })
        .await
        .unwrap();
        provider_events.abort();
        host_events.abort();
    }

    #[tokio::test]
    async fn host_observes_ready_provider_queue_before_any_pipe_notification() {
        let (provider, handle) = Mapping::create().unwrap();
        let host = Mapping::duplicate(unsafe { GetCurrentProcess() }, (*handle).0 as usize as u64)
            .unwrap();
        let (mut reader, _, _) = provider.split(Side::Provider);
        let (_, mut writer, _) = host.split(Side::Host);
        let wake = writer.wake_progress();
        let provider_wake = ProviderWake::default();
        reader.attach_provider_wake(&provider_wake);
        let (tun, adapter) = crate::platform::TunIo::new(8, 8, 1400, || Ok(())).unwrap();
        let mut packet = vec![0; 20];
        packet[0] = 0x45;
        assert_eq!(wake.state(), (0, false, 0));
        writer.write_batch(&[packet.clone()]).await.unwrap();
        assert_eq!(wake.state(), (0, true, 0));
        let mut batch = reader.read_batch().await.unwrap();
        tun.write_ordered_packet_batch(batch.packets(), || provider_wake.transition())
            .await
            .unwrap();
        assert_eq!(wake.state(), (0, true, 1));
        drop(batch);
        assert_eq!(wake.state(), (1, false, 1));

        let mut injected = Vec::new();
        adapter
            .drain_egress_with(&mut injected, 1, || provider_wake.transition())
            .unwrap();
        assert_eq!(injected, [packet]);
        assert_eq!(wake.state(), (1, false, 1));
        adapter
            .drain_egress_with(&mut injected, 1, || provider_wake.transition())
            .unwrap();
        assert_eq!(wake.state(), (1, false, 2));
    }
}
