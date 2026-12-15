#[cfg(any(feature = "windows-uwp", test))]
use std::collections::VecDeque;
use std::{
    fmt,
    future::poll_fn,
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    task::Poll,
};

#[cfg(any(feature = "windows-uwp", test))]
use tokio::sync::Notify;
use tokio::sync::{Mutex as AsyncMutex, mpsc};

use crate::{IpVersion, Result, TunFraming, VoleError};

use super::TUN_PACKET_BATCH_SIZE;

#[cfg(any(feature = "windows-uwp", test))]
pub(super) const PACKET_CHANNEL_MAX_MTU: usize = 1_400;

#[cfg(any(feature = "windows-uwp", test))]
type Wake = Arc<dyn Fn() -> io::Result<()> + Send + Sync>;

#[cfg(any(feature = "windows-uwp", test))]
struct EgressQueue {
    packets: VecDeque<Vec<u8>>,
    // A scheduled or active consumer owns the burst until it sees an empty queue.
    wake_pending: bool,
}

#[cfg(any(feature = "windows-uwp", test))]
impl EgressQueue {
    fn arm_wake(&mut self) -> bool {
        !std::mem::replace(&mut self.wake_pending, true)
    }
}

struct Shared {
    mtu: usize,
    // UWP drains queued egress; Wintun writes to its native ring.
    #[cfg(any(feature = "windows-uwp", test))]
    egress: Mutex<EgressQueue>,
    #[cfg(any(feature = "windows-uwp", test))]
    capacity: usize,
    #[cfg(any(feature = "windows-uwp", test))]
    wake: Wake,
    ingress_dropped: AtomicU64,
    ingress_closed: AtomicU64,
    ingress_failure: Mutex<Option<io::Error>>,
    #[cfg(any(feature = "windows-uwp", test))]
    egress_space: Notify,
    #[cfg(any(feature = "windows-uwp", test))]
    egress_queue_waits: AtomicU64,
}

pub(crate) struct WindowsTunIo {
    ingress: AsyncMutex<mpsc::Receiver<Vec<u8>>>,
    shared: Arc<Shared>,
}

impl fmt::Debug for WindowsTunIo {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WindowsTunIo")
            .finish_non_exhaustive()
    }
}

impl WindowsTunIo {
    #[cfg(any(feature = "windows-wintun", test))]
    pub(crate) fn new(
        capacity: usize,
        mtu: u16,
        wake: impl Fn() -> io::Result<()> + Send + Sync + 'static,
    ) -> io::Result<(Self, WindowsPacketAdapter)> {
        Self::with_queue_capacities(capacity, capacity, mtu, wake)
    }

    pub(super) fn with_queue_capacities(
        ingress_capacity: usize,
        egress_capacity: usize,
        mtu: u16,
        wake: impl Fn() -> io::Result<()> + Send + Sync + 'static,
    ) -> io::Result<(Self, WindowsPacketAdapter)> {
        #[cfg(not(any(feature = "windows-uwp", test)))]
        let _ = wake;
        if ingress_capacity == 0 || egress_capacity == 0 || mtu == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Windows TUN queue capacity or MTU",
            ));
        }
        let (ingress, receiver) = mpsc::channel(ingress_capacity);
        let shared = Arc::new(Shared {
            mtu: usize::from(mtu),
            #[cfg(any(feature = "windows-uwp", test))]
            egress: Mutex::new(EgressQueue {
                packets: VecDeque::with_capacity(egress_capacity),
                wake_pending: false,
            }),
            #[cfg(any(feature = "windows-uwp", test))]
            capacity: egress_capacity,
            #[cfg(any(feature = "windows-uwp", test))]
            wake: Arc::new(wake),
            ingress_dropped: AtomicU64::new(0),
            ingress_closed: AtomicU64::new(0),
            ingress_failure: Mutex::new(None),
            #[cfg(any(feature = "windows-uwp", test))]
            egress_space: Notify::new(),
            #[cfg(any(feature = "windows-uwp", test))]
            egress_queue_waits: AtomicU64::new(0),
        });
        Ok((
            Self {
                ingress: AsyncMutex::new(receiver),
                shared: shared.clone(),
            },
            WindowsPacketAdapter { ingress, shared },
        ))
    }

    #[cfg(test)]
    pub(crate) async fn read_packet(&self, packet: &mut Vec<u8>) -> Result<IpVersion> {
        let received = self
            .ingress
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| self.closed())?;
        let version = packet_version(&received, self.shared.mtu)?;
        *packet = received;
        Ok(version)
    }

    pub(crate) async fn read_packets(
        &self,
        packets: &mut [Vec<u8>],
        outcomes: &mut Vec<Result<IpVersion>>,
    ) -> Result<()> {
        outcomes.clear();
        validate_batch_size(packets.len(), TUN_PACKET_BATCH_SIZE)?;
        let mut ingress = self.ingress.lock().await;
        packets[0] = ingress.recv().await.ok_or_else(|| self.closed())?;
        outcomes.push(packet_version(&packets[0], self.shared.mtu));
        for packet in &mut packets[1..] {
            // Return the prefix instead of parking a worker or waiting for a
            // producer when the next receive is not immediately ready.
            match poll_fn(|cx| Poll::Ready(ingress.poll_recv(cx))).await {
                Poll::Ready(Some(received)) => {
                    *packet = received;
                    outcomes.push(packet_version(packet, self.shared.mtu));
                }
                Poll::Ready(None) | Poll::Pending => break,
            }
        }
        Ok(())
    }

    #[cfg(any(feature = "windows-uwp", test))]
    pub(crate) async fn read_packet_batch(
        &self,
        packets: &mut Vec<Vec<u8>>,
        max_packets: usize,
    ) -> Result<()> {
        packets.clear();
        validate_packet_channel_batch_size(max_packets)?;
        let mut ingress = self.ingress.lock().await;
        let first = ingress.recv().await.ok_or_else(|| self.closed())?;
        push_valid_frame(packets, first, self.shared.mtu)?;
        for _ in 1..max_packets {
            match poll_fn(|cx| Poll::Ready(ingress.poll_recv(cx))).await {
                Poll::Ready(Some(packet)) => {
                    push_valid_frame(packets, packet, self.shared.mtu)?;
                }
                Poll::Ready(None) | Poll::Pending => break,
            }
        }
        Ok(())
    }

    #[cfg(any(feature = "windows-uwp", test))]
    pub(crate) async fn write_packets(
        &self,
        packets: &[&[u8]],
        outcomes: &mut Vec<Result<IpVersion>>,
    ) -> Result<()> {
        outcomes.clear();
        validate_batch_size(packets.len(), TUN_PACKET_BATCH_SIZE)?;
        while outcomes.len() < packets.len() {
            let wake = {
                let mut egress = self.shared.egress.lock().map_err(|_| {
                    VoleError::Platform("Windows packet queue lock poisoned".into())
                })?;
                let previously_queued = egress.packets.len();
                for packet in &packets[outcomes.len()..] {
                    let version = match packet_version(packet, self.shared.mtu) {
                        Ok(version) => version,
                        Err(error) => {
                            outcomes.push(Err(error));
                            continue;
                        }
                    };
                    if egress.packets.len() == self.shared.capacity {
                        break;
                    }
                    egress.packets.push_back(packet.to_vec());
                    outcomes.push(Ok(version));
                }
                egress.packets.len() != previously_queued && egress.arm_wake()
            };
            if wake {
                (self.shared.wake)()?;
            }
            if outcomes.len() < packets.len() {
                self.wait_for_egress_space().await;
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) async fn write_ordered_packet_batch(&self, packets: &mut [Vec<u8>]) -> Result<()> {
        self.write_ordered_packet_batch_with(packets, || {}).await
    }

    #[cfg(any(feature = "windows-uwp", test))]
    pub(crate) async fn write_ordered_packet_batch_with(
        &self,
        packets: &mut [Vec<u8>],
        on_armed: impl Fn(),
    ) -> Result<()> {
        validate_packet_channel_batch_size(packets.len())?;
        let invalid = packets.iter().enumerate().find_map(|(index, bytes)| {
            packet_version(bytes, self.shared.mtu)
                .err()
                .map(|error| (index, error))
        });
        let valid = invalid.as_ref().map_or(packets.len(), |(index, _)| *index);
        let mut pending = &mut packets[..valid];
        while !pending.is_empty() {
            let wake = {
                let mut egress = self.shared.egress.lock().map_err(|_| {
                    VoleError::Platform("Windows packet queue lock poisoned".into())
                })?;
                let accepted = pending
                    .len()
                    .min(self.shared.capacity - egress.packets.len());
                egress
                    .packets
                    .extend(pending[..accepted].iter_mut().map(std::mem::take));
                pending = &mut pending[accepted..];
                let armed = accepted != 0 && egress.arm_wake();
                if armed {
                    // Publish the edge before returning ownership to the ring
                    // writer. The consumer clears it under the same lock.
                    on_armed();
                }
                armed
            };
            if wake {
                (self.shared.wake)()?;
            }
            if !pending.is_empty() {
                self.wait_for_egress_space().await;
            }
        }
        invalid.map_or(Ok(()), |(_, error)| Err(error))
    }

    #[cfg(any(feature = "windows-uwp", test))]
    async fn wait_for_egress_space(&self) {
        // Each queue has one async writer. Its consumer saves a permit on
        // full-to-writable so a drain between checking and waiting is visible.
        saturating_increment(&self.shared.egress_queue_waits);
        self.shared.egress_space.notified().await;
    }

    fn closed(&self) -> VoleError {
        if let Some(error) = self
            .shared
            .ingress_failure
            .lock()
            .ok()
            .and_then(|mut failure| failure.take())
        {
            return VoleError::Io(error);
        }
        closed()
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[cfg(any(feature = "windows-uwp", test))]
pub(crate) struct WindowsPacketStats {
    pub(crate) ingress_queue_dropped: u64,
    pub(crate) ingress_closed: u64,
    pub(crate) egress_queue_dropped: u64,
    pub(crate) egress_queue_waits: u64,
}

#[derive(Clone)]
pub(crate) struct WindowsPacketAdapter {
    ingress: mpsc::Sender<Vec<u8>>,
    shared: Arc<Shared>,
}

impl WindowsPacketAdapter {
    /// Ready packets processed together by the Windows VPN data path.
    #[cfg(any(feature = "windows-uwp", test))]
    pub(crate) const PACKET_BATCH_SIZE: usize = 32;

    // The producer must then drop its last sender. Queued packets remain
    // readable before this terminal failure; no error occupies packet capacity.
    #[cfg(any(feature = "windows-wintun", test))]
    pub(super) fn fail_ingress(&self, error: io::Error) {
        if let Ok(mut failure) = self.shared.ingress_failure.lock()
            && failure.is_none()
        {
            *failure = Some(error);
        }
    }

    #[cfg(any(feature = "windows-wintun", test))]
    pub(crate) fn try_send(&self, packet: Vec<u8>) -> bool {
        match self.ingress.try_send(packet) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                saturating_increment(&self.shared.ingress_dropped);
                false
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                saturating_increment(&self.shared.ingress_closed);
                false
            }
        }
    }

    #[cfg(any(feature = "windows-uwp", test))]
    pub(crate) fn try_reserve_ingress(&self) -> Option<mpsc::Permit<'_, Vec<u8>>> {
        match self.ingress.try_reserve() {
            Ok(permit) => Some(permit),
            Err(mpsc::error::TrySendError::Full(())) => {
                saturating_increment(&self.shared.ingress_dropped);
                None
            }
            Err(mpsc::error::TrySendError::Closed(())) => {
                saturating_increment(&self.shared.ingress_closed);
                None
            }
        }
    }

    #[cfg(any(feature = "windows-uwp", test))]
    pub(crate) async fn send_packet(&self, packet: Vec<u8>) -> io::Result<()> {
        self.ingress.send(packet).await.map_err(|_| {
            saturating_increment(&self.shared.ingress_closed);
            io::Error::new(io::ErrorKind::BrokenPipe, "Windows packet ingress closed")
        })
    }

    // Match the bulk consumer: popping the last packet keeps the drain armed
    // until a later pop observes that the queue is empty.
    #[cfg(test)]
    pub(crate) fn pop_egress(&self) -> Option<Vec<u8>> {
        self.take_egress(VecDeque::pop_front, || {})?
    }

    #[cfg(any(feature = "windows-uwp", test))]
    /// Append up to `limit` packets. Continue draining until no packets are appended.
    pub(crate) fn drain_egress(&self, out: &mut Vec<Vec<u8>>, limit: usize) -> io::Result<()> {
        self.drain_egress_with(out, limit, || {})
    }

    #[cfg(any(feature = "windows-uwp", test))]
    pub(crate) fn drain_egress_with(
        &self,
        out: &mut Vec<Vec<u8>>,
        limit: usize,
        on_empty: impl FnOnce(),
    ) -> io::Result<()> {
        debug_assert!(limit > 0);
        self.take_egress(
            |queue| out.extend(queue.drain(..queue.len().min(limit))),
            on_empty,
        )
        .ok_or_else(|| io::Error::other("Windows packet queue lock poisoned"))
    }

    #[cfg(any(feature = "windows-uwp", test))]
    fn take_egress<T>(
        &self,
        take: impl FnOnce(&mut VecDeque<Vec<u8>>) -> T,
        on_empty: impl FnOnce(),
    ) -> Option<T> {
        let mut egress = self.shared.egress.lock().ok()?;
        if egress.packets.is_empty() && egress.wake_pending {
            egress.wake_pending = false;
            on_empty();
        }
        let was_full = egress.packets.len() == self.shared.capacity;
        let result = take(&mut egress.packets);
        drop(egress);
        if was_full {
            self.shared.egress_space.notify_one();
        }
        Some(result)
    }

    #[cfg(any(feature = "windows-uwp", test))]
    pub(crate) fn stats(&self) -> WindowsPacketStats {
        WindowsPacketStats {
            ingress_queue_dropped: self.shared.ingress_dropped.load(Ordering::Relaxed),
            ingress_closed: self.shared.ingress_closed.load(Ordering::Relaxed),
            egress_queue_dropped: 0,
            egress_queue_waits: self.shared.egress_queue_waits.load(Ordering::Relaxed),
        }
    }
}

pub(super) fn packet_version(packet: &[u8], mtu: usize) -> Result<IpVersion> {
    if packet.len() > mtu {
        return Err(VoleError::InvalidPacket(
            "TUN packet exceeds configured MTU",
        ));
    }
    TunFraming::RawIp.decode(packet).map(|(version, _)| version)
}

pub(super) fn validate_batch_size(size: usize, limit: usize) -> Result<()> {
    if !(1..=limit).contains(&size) {
        return Err(VoleError::Platform(
            "invalid Windows TUN packet batch size".into(),
        ));
    }
    Ok(())
}

#[cfg(any(feature = "windows-uwp", test))]
fn validate_packet_channel_batch_size(size: usize) -> Result<()> {
    if !(1..=WindowsPacketAdapter::PACKET_BATCH_SIZE).contains(&size) {
        return Err(VoleError::Platform(
            "invalid Windows packet channel batch size".into(),
        ));
    }
    Ok(())
}

#[cfg(any(feature = "windows-uwp", test))]
fn push_valid_frame(packets: &mut Vec<Vec<u8>>, packet: Vec<u8>, mtu: usize) -> Result<()> {
    if packet.is_empty() || packet.len() > mtu {
        return Err(VoleError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Windows packet frame size",
        )));
    }
    match packet_version(&packet, mtu) {
        Ok(_) => packets.push(packet),
        Err(VoleError::InvalidPacket(_)) => {}
        Err(error) => return Err(error),
    }
    Ok(())
}

#[cfg(any(feature = "windows-uwp", test))]
pub(crate) fn validate_packet_channel_config(config: &crate::config::TunConfig) -> io::Result<u16> {
    if config.file_descriptor != 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows VPN does not support nonzero tun.file-descriptor",
        ));
    }
    validate_packet_channel_mtu(config.mtu)?;
    Ok(config.mtu)
}

#[cfg(any(feature = "windows-uwp", test))]
pub(super) fn validate_packet_channel_mtu(mtu: u16) -> io::Result<()> {
    if mtu == 0 || usize::from(mtu) > PACKET_CHANNEL_MAX_MTU {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows VPN packet channel supports MTU values from 1 through 1400",
        ));
    }
    Ok(())
}

fn closed() -> VoleError {
    VoleError::Io(io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "Windows packet ingress closed",
    ))
}

fn saturating_increment(counter: &AtomicU64) {
    _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
        Some(value.saturating_add(1))
    });
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use super::*;

    const TEST_MTU: usize = 1_500;

    fn memory_io(
        capacity: usize,
        wake: impl Fn() -> io::Result<()> + Send + Sync + 'static,
    ) -> (WindowsTunIo, WindowsPacketAdapter) {
        WindowsTunIo::new(capacity, TEST_MTU as u16, wake).unwrap()
    }

    #[test]
    fn packet_channel_rejects_unsupported_mtu_instead_of_clamping() {
        assert!(validate_packet_channel_mtu(1400).is_ok());
        for mtu in [0, 1401, 9000] {
            assert_eq!(
                validate_packet_channel_mtu(mtu).unwrap_err().kind(),
                io::ErrorKind::Unsupported
            );
        }
    }

    #[test]
    fn packet_channel_rejects_unix_descriptors_accepted_by_shared_config() {
        for descriptor in [0, 1, i32::MAX] {
            let yaml = format!(
                "tun: {{enable: true, mtu: 1400, file-descriptor: {descriptor}}}\n\
                 proxies: [{{name: proxy, type: socks5, server: 192.0.2.1, port: 1080}}]\n\
                 rules: ['MATCH,proxy']\n"
            );
            let config = crate::config::Config::parse_yaml(yaml.as_bytes()).unwrap();
            let result = validate_packet_channel_config(&config.tun);
            if descriptor == 0 {
                assert_eq!(result.unwrap(), 1400);
            } else {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Unsupported);
            }
        }
    }

    #[tokio::test]
    async fn queue_read_and_write_enforce_the_supplied_mtu() {
        let (io, adapter) = WindowsTunIo::new(2, 40, || Ok(())).unwrap();
        assert!(adapter.try_send(IPV4.to_vec()));
        assert!(adapter.try_send(vec![0x45; 41]));
        let mut packets = vec![Vec::new(); 2];
        let mut outcomes = Vec::new();
        io.read_packets(&mut packets, &mut outcomes).await.unwrap();
        assert_eq!(outcomes.len(), 2);
        assert!(outcomes[0].is_ok());
        assert!(matches!(outcomes[1], Err(VoleError::InvalidPacket(_))));
        assert!(matches!(
            io.write_ordered_packet_batch(&mut [vec![0x45; 41]]).await,
            Err(VoleError::InvalidPacket(_))
        ));
        assert!(adapter.pop_egress().is_none());
    }

    const IPV4: &[u8] = &[
        0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 127, 0, 0, 1, 127, 0, 0, 1,
    ];
    const IPV6: &[u8] = &[
        0x60, 0, 0, 0, 0, 0, 59, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    ];

    #[tokio::test]
    async fn packet_channel_accepts_a_full_batch_and_preserves_the_ready_suffix() {
        let limit = WindowsPacketAdapter::PACKET_BATCH_SIZE;
        let (io, adapter) = memory_io(limit + 1, || Ok(()));
        let input = (0..=limit)
            .map(|index| if index % 2 == 0 { IPV4 } else { IPV6 })
            .collect::<Vec<_>>();
        for packet in &input {
            assert!(adapter.try_send(packet.to_vec()));
        }

        let mut packets = Vec::new();
        assert!(io.read_packet_batch(&mut packets, limit + 1).await.is_err());
        io.read_packet_batch(&mut packets, limit).await.unwrap();
        assert_eq!(packets, input[..limit]);
        io.read_packet_batch(&mut packets, limit).await.unwrap();
        assert_eq!(packets, input[limit..]);

        let mut outgoing = input
            .iter()
            .map(|packet| packet.to_vec())
            .collect::<Vec<_>>();
        assert!(io.write_ordered_packet_batch(&mut outgoing).await.is_err());
        assert!(adapter.pop_egress().is_none());
        io.write_ordered_packet_batch(&mut outgoing[..limit])
            .await
            .unwrap();
        io.write_ordered_packet_batch(&mut outgoing[limit..])
            .await
            .unwrap();
        packets.clear();
        adapter.drain_egress(&mut packets, limit).unwrap();
        assert_eq!(packets, input[..limit]);
        assert_eq!(adapter.pop_egress().as_deref(), Some(input[limit]));
        assert!(adapter.pop_egress().is_none());
    }

    #[tokio::test]
    async fn session_pipe_bulk_drain_releases_a_waiting_core_batch() {
        let limit = WindowsPacketAdapter::PACKET_BATCH_SIZE;
        let (io, adapter) = memory_io(limit, || Ok(()));
        let mut outcomes = Vec::new();
        for _ in 0..limit {
            io.write_packets(&[IPV4], &mut outcomes).await.unwrap();
        }

        let tail = [IPV6; TUN_PACKET_BATCH_SIZE];
        let write = io.write_packets(&tail, &mut outcomes);
        tokio::pin!(write);
        assert!(std::future::poll_fn(|cx| Poll::Ready(write.as_mut().poll(cx).is_pending())).await);
        let mut packets = Vec::new();
        adapter.drain_egress(&mut packets, limit).unwrap();
        assert_eq!(packets, [IPV4; WindowsPacketAdapter::PACKET_BATCH_SIZE]);
        write.await.unwrap();
        assert_eq!(adapter.stats().egress_queue_waits, 1);

        packets.clear();
        adapter.drain_egress(&mut packets, limit).unwrap();
        assert_eq!(packets, tail);
    }

    #[tokio::test]
    async fn ingress_batch_waits_for_one_then_drains_only_ready_packets() {
        let (io, adapter) = memory_io(3, || Ok(()));
        assert!(adapter.try_send(IPV4.to_vec()));
        assert!(adapter.try_send(IPV6.to_vec()));
        assert!(adapter.try_send(IPV4.to_vec()));

        let mut packets = Vec::new();
        io.read_packet_batch(&mut packets, 2).await.unwrap();
        assert_eq!(packets, [IPV4, IPV6]);
        io.read_packet_batch(&mut packets, 2).await.unwrap();
        assert_eq!(packets, [IPV4]);

        assert!(adapter.try_send(IPV6.to_vec()));
        tokio::time::timeout(
            std::time::Duration::from_millis(100),
            io.read_packet_batch(&mut packets, 2),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(packets, [IPV6]);
    }

    #[tokio::test]
    async fn common_ingress_batch_keeps_invalid_packets_isolated_and_bounds_ready_drain() {
        let (io, adapter) = memory_io(TUN_PACKET_BATCH_SIZE + 1, || Ok(()));
        for index in 0..=TUN_PACKET_BATCH_SIZE {
            let packet = match index {
                1 => vec![0xff],
                2 => IPV6.to_vec(),
                _ => IPV4.to_vec(),
            };
            assert!(adapter.try_send(packet));
        }
        let mut packets = vec![Vec::new(); TUN_PACKET_BATCH_SIZE];
        let mut outcomes = Vec::new();
        io.read_packets(&mut packets, &mut outcomes).await.unwrap();
        assert_eq!(outcomes.len(), TUN_PACKET_BATCH_SIZE);
        assert!(matches!(outcomes[0], Ok(IpVersion::V4)));
        assert!(matches!(outcomes[1], Err(VoleError::InvalidPacket(_))));
        assert!(matches!(outcomes[2], Ok(IpVersion::V6)));
        assert_eq!(packets[0], IPV4);
        assert_eq!(packets[1], [0xff]);
        assert_eq!(packets[2], IPV6);

        tokio::time::timeout(
            std::time::Duration::from_millis(100),
            io.read_packets(&mut packets, &mut outcomes),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(outcomes.len(), 1);
        assert!(matches!(outcomes[0], Ok(IpVersion::V4)));
        assert_eq!(packets[0], IPV4);
    }

    #[tokio::test]
    async fn common_ingress_batch_keeps_received_prefix_before_channel_close() {
        let (io, adapter) = memory_io(2, || Ok(()));
        assert!(adapter.try_send(IPV4.to_vec()));
        assert!(adapter.try_send(IPV6.to_vec()));
        drop(adapter);
        let mut packets = vec![Vec::new(); TUN_PACKET_BATCH_SIZE];
        let mut outcomes = Vec::new();
        io.read_packets(&mut packets, &mut outcomes).await.unwrap();
        assert_eq!(outcomes.len(), 2);
        assert!(matches!(outcomes[0], Ok(IpVersion::V4)));
        assert!(matches!(outcomes[1], Ok(IpVersion::V6)));
        assert!(matches!(
            io.read_packets(&mut packets, &mut outcomes).await,
            Err(VoleError::Io(error)) if error.kind() == io::ErrorKind::UnexpectedEof
        ));
        assert!(outcomes.is_empty());
    }

    #[tokio::test]
    async fn common_egress_batch_waits_for_space_and_preserves_outcomes() {
        let wakes = Arc::new(AtomicUsize::new(0));
        let observed = wakes.clone();
        let (io, adapter) = memory_io(2, move || {
            observed.fetch_add(1, Ordering::Relaxed);
            Ok(())
        });
        let mut outcomes = Vec::new();
        let batch: [&[u8]; 4] = [IPV4, &[0xff], IPV6, IPV4];
        {
            let write = io.write_packets(&batch, &mut outcomes);
            tokio::pin!(write);
            assert!(poll_fn(|cx| Poll::Ready(write.as_mut().poll(cx).is_pending())).await);
            assert_eq!(wakes.load(Ordering::Relaxed), 1);
            assert_eq!(adapter.pop_egress().as_deref(), Some(IPV4));
            write.await.unwrap();
        }
        assert_eq!(outcomes.len(), 4);
        assert!(matches!(outcomes[0], Ok(IpVersion::V4)));
        assert!(matches!(outcomes[1], Err(VoleError::InvalidPacket(_))));
        assert!(matches!(outcomes[2], Ok(IpVersion::V6)));
        assert!(matches!(outcomes[3], Ok(IpVersion::V4)));
        assert_eq!(wakes.load(Ordering::Relaxed), 1);
        assert_eq!(adapter.pop_egress().as_deref(), Some(IPV6));
        assert_eq!(adapter.pop_egress().as_deref(), Some(IPV4));
        assert!(adapter.pop_egress().is_none());
        assert_eq!(adapter.stats().egress_queue_waits, 1);

        io.write_packets(&[IPV6], &mut outcomes).await.unwrap();
        assert_eq!(outcomes.len(), 1);
        assert_eq!(wakes.load(Ordering::Relaxed), 2);
        io.write_packets(&[IPV4], &mut outcomes).await.unwrap();
        assert_eq!(wakes.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn common_egress_batch_reports_accepted_packets_before_wake_failure() {
        let (io, adapter) = memory_io(3, || {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "wake failed"))
        });
        let mut outcomes = Vec::new();
        assert!(matches!(
            io.write_packets(&[IPV4, &[0xff], IPV6], &mut outcomes).await,
            Err(VoleError::Io(error)) if error.kind() == io::ErrorKind::BrokenPipe
        ));
        assert_eq!(outcomes.len(), 3);
        assert!(matches!(outcomes[0], Ok(IpVersion::V4)));
        assert!(matches!(outcomes[1], Err(VoleError::InvalidPacket(_))));
        assert!(matches!(outcomes[2], Ok(IpVersion::V6)));
        assert_eq!(adapter.pop_egress().as_deref(), Some(IPV4));
        assert_eq!(adapter.pop_egress().as_deref(), Some(IPV6));
        assert!(adapter.pop_egress().is_none());
    }

    #[tokio::test]
    async fn packet_channel_ingress_skips_invalid_ip_with_a_bounded_attempt_count() {
        let (io, adapter) = memory_io(4, || Ok(()));
        assert!(adapter.try_send(IPV4.to_vec()));
        assert!(adapter.try_send(vec![0xff]));
        assert!(adapter.try_send(IPV6.to_vec()));
        let mut packets = Vec::new();
        io.read_packet_batch(&mut packets, 2).await.unwrap();
        assert_eq!(packets, [IPV4]);
        io.read_packet_batch(&mut packets, 2).await.unwrap();
        assert_eq!(packets, [IPV6]);

        assert!(adapter.try_send(vec![0xff]));
        assert!(adapter.try_send(vec![0xff]));
        assert!(adapter.try_send(IPV4.to_vec()));
        io.read_packet_batch(&mut packets, 2).await.unwrap();
        assert!(packets.is_empty());
        io.read_packet_batch(&mut packets, 2).await.unwrap();
        assert_eq!(packets, [IPV4]);
    }

    #[tokio::test]
    async fn packet_channel_ingress_rejects_invalid_frame_lengths() {
        for packet in [Vec::new(), vec![0x45; TEST_MTU + 1]] {
            let (io, adapter) = memory_io(1, || Ok(()));
            assert!(adapter.try_send(packet));
            assert!(matches!(
                io.read_packet_batch(&mut Vec::new(), 1).await,
                Err(VoleError::Io(error)) if error.kind() == io::ErrorKind::InvalidData
            ));
        }
    }

    #[tokio::test]
    async fn common_batches_reject_empty_and_oversized_slices_without_dequeuing() {
        let (io, adapter) = memory_io(1, || Ok(()));
        assert!(adapter.try_send(IPV4.to_vec()));
        let mut outcomes = vec![Ok(IpVersion::V4)];
        assert!(matches!(
            io.read_packets(&mut [], &mut outcomes).await,
            Err(VoleError::Platform(_))
        ));
        assert!(outcomes.is_empty());
        let mut packets = vec![Vec::new(); TUN_PACKET_BATCH_SIZE + 1];
        assert!(matches!(
            io.read_packets(&mut packets, &mut outcomes).await,
            Err(VoleError::Platform(_))
        ));
        assert!(outcomes.is_empty());
        assert!(matches!(
            io.write_packets(&[], &mut outcomes).await,
            Err(VoleError::Platform(_))
        ));
        assert!(matches!(
            io.write_packets(&[IPV4; TUN_PACKET_BATCH_SIZE + 1], &mut outcomes)
                .await,
            Err(VoleError::Platform(_))
        ));
        assert!(outcomes.is_empty());
        assert!(adapter.pop_egress().is_none());

        io.read_packets(&mut packets[..1], &mut outcomes)
            .await
            .unwrap();
        assert_eq!(packets[0], IPV4);
        assert_eq!(outcomes.len(), 1);
    }

    #[tokio::test]
    async fn packets_cross_the_windows_packet_adapter_and_wake_once() {
        let wakes = Arc::new(AtomicUsize::new(0));
        let observed = wakes.clone();
        let (io, adapter) = memory_io(2, move || {
            observed.fetch_add(1, Ordering::Relaxed);
            Ok(())
        });

        assert!(adapter.try_send(IPV4.to_vec()));
        assert!(adapter.try_send(IPV6.to_vec()));
        assert!(!adapter.try_send(IPV4.to_vec()));
        let mut packet = Vec::new();
        assert_eq!(
            io.read_packet(&mut packet).await.unwrap(),
            crate::IpVersion::V4
        );
        assert_eq!(packet, IPV4);
        assert_eq!(
            io.read_packet(&mut packet).await.unwrap(),
            crate::IpVersion::V6
        );
        assert_eq!(packet, IPV6);

        io.write_packets(&[IPV4, IPV6], &mut Vec::new())
            .await
            .unwrap();
        assert_eq!(wakes.load(Ordering::Relaxed), 1);
        assert_eq!(adapter.pop_egress().as_deref(), Some(IPV4));
        assert_eq!(adapter.pop_egress().as_deref(), Some(IPV6));
        assert!(adapter.pop_egress().is_none());
        let stats = adapter.stats();
        assert_eq!(stats.ingress_queue_dropped, 1);
        assert_eq!(stats.ingress_closed, 0);
        assert_eq!(stats.egress_queue_waits, 0);

        io.write_packets(&[IPV4], &mut Vec::new()).await.unwrap();
        assert_eq!(wakes.load(Ordering::Relaxed), 2);
        drop(io);
        assert!(!adapter.try_send(IPV4.to_vec()));
        assert_eq!(adapter.stats().ingress_closed, 1);
    }

    #[tokio::test]
    async fn provider_packet_batch_waits_for_callback_space_without_losing_prefix() {
        let wakes = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&wakes);
        let (io, adapter) = memory_io(2, move || {
            seen.fetch_add(1, Ordering::Relaxed);
            Ok(())
        });
        let mut read = Vec::new();
        let mut tail = IPV4.to_vec();
        tail[19] = 2;
        let mut batch = [IPV4.to_vec(), IPV6.to_vec(), tail.clone()];
        {
            let write = io.write_ordered_packet_batch(&mut batch);
            tokio::pin!(write);
            assert!(futures_util::poll!(write.as_mut()).is_pending());
            assert_eq!(wakes.load(Ordering::Relaxed), 1);
            adapter.drain_egress(&mut read, 8).unwrap();
            assert_eq!(read, [IPV4, IPV6]);
            write.await.unwrap();
        }
        assert!(batch.iter().all(Vec::is_empty));
        assert_eq!(wakes.load(Ordering::Relaxed), 1);
        read.clear();
        adapter.drain_egress(&mut read, 8).unwrap();
        assert_eq!(read, [tail]);
        read.clear();
        adapter.drain_egress(&mut read, 8).unwrap();
        assert!(read.is_empty());
        assert_eq!(adapter.stats().egress_queue_waits, 1);
    }

    #[tokio::test]
    async fn cancelling_a_blocked_provider_batch_leaves_only_the_unsent_suffix_with_the_caller() {
        let (io, adapter) = memory_io(1, || Ok(()));
        let mut batch = [IPV4.to_vec(), IPV6.to_vec()];
        {
            let write = io.write_ordered_packet_batch(&mut batch);
            tokio::pin!(write);
            assert!(futures_util::poll!(write.as_mut()).is_pending());
        }
        assert!(batch[0].is_empty());
        assert_eq!(batch[1], IPV6);
        assert_eq!(adapter.pop_egress().as_deref(), Some(IPV4));
        assert!(adapter.pop_egress().is_none());
    }

    #[tokio::test]
    async fn refill_uses_the_active_drain_until_it_observes_an_empty_queue() {
        let wakes = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&wakes);
        let (io, adapter) = memory_io(2, move || {
            seen.fetch_add(1, Ordering::Relaxed);
            Ok(())
        });
        let mut batch = Vec::new();
        let mut outcomes = Vec::new();

        io.write_ordered_packet_batch(&mut [IPV4.to_vec()])
            .await
            .unwrap();
        assert_eq!(wakes.load(Ordering::Relaxed), 1);
        adapter.drain_egress(&mut batch, 2).unwrap();
        assert_eq!(batch, [IPV4]);

        // Refill while the consumer delivers its batch outside the lock.
        io.write_packets(&[IPV6], &mut outcomes).await.unwrap();
        assert_eq!(wakes.load(Ordering::Relaxed), 1);
        batch.clear();
        adapter.drain_egress(&mut batch, 2).unwrap();
        assert_eq!(batch, [IPV6]);

        batch.clear();
        adapter.drain_egress(&mut batch, 2).unwrap();
        assert!(batch.is_empty());
        io.write_packets(&[IPV4], &mut outcomes).await.unwrap();
        assert_eq!(wakes.load(Ordering::Relaxed), 2);
        io.write_ordered_packet_batch(&mut [IPV6.to_vec()])
            .await
            .unwrap();
        assert_eq!(wakes.load(Ordering::Relaxed), 2);
        adapter.drain_egress(&mut batch, 2).unwrap();
        assert_eq!(batch, [IPV4, IPV6]);
    }

    #[tokio::test]
    async fn session_waits_for_ingress_and_callback_drops_without_copying() {
        let (io, adapter) = memory_io(1, || Ok(()));
        adapter.try_reserve_ingress().unwrap().send(IPV4.to_vec());
        assert!(adapter.try_reserve_ingress().is_none());
        let write = adapter.send_packet(IPV6.to_vec());
        tokio::pin!(write);
        assert!(std::future::poll_fn(|cx| Poll::Ready(write.as_mut().poll(cx).is_pending())).await);
        let mut received = Vec::new();
        io.read_packet(&mut received).await.unwrap();
        assert_eq!(received, IPV4);
        write.await.unwrap();
        io.read_packet(&mut received).await.unwrap();
        assert_eq!(received, IPV6);
        assert_eq!(adapter.stats().ingress_queue_dropped, 1);
    }
}
