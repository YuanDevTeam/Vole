//! Address-per-packet sing-mux UDP. Partial reads and one pending write survive
//! cancellation so literal destinations can share one source-owned wire.
use crate::{
    dispatch::{BoxStream, DatagramBudget, DatagramTransport, DispatchError},
    dns::resolution::ResolutionContext,
    session::{DEFAULT_TUN_MTU, Datagram, Destination},
};
use async_trait::async_trait;
use bytes::{BufMut, BytesMut};
use std::io;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::Instant,
};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum WriteMode {
    #[default]
    Default,
    ReuseTunFrame,
    #[cfg(all(
        feature = "outbound-vless",
        any(target_os = "android", target_os = "linux", test)
    ))]
    Batched,
}

#[derive(Clone, Copy, Default)]
pub(crate) struct DatagramBuffers {
    pub(super) write_mode: WriteMode,
    pub(super) read_h2_frame: bool,
}

pub(crate) struct DatagramIo {
    io: Option<BoxStream>,
    input: BytesMut,
    budget: DatagramBudget,
    resolution: ResolutionContext,
    deadline: Instant,
    first: bool,
    flush_each_frame: bool,
    buffers: DatagramBuffers,
    pending_write: Option<PendingWrite>,
    cancel: CancellationToken,
}
struct PendingWrite {
    wire: Vec<u8>,
    offset: usize,
}
impl DatagramBuffers {
    #[cfg(all(target_os = "linux", feature = "outbound-vless"))]
    pub(crate) fn can_batch_h3_udp(&self) -> bool {
        // Only the selected H2Mux H3 carrier grants this mode on Linux.
        self.write_mode == WriteMode::ReuseTunFrame
    }
}

impl DatagramIo {
    pub(crate) fn new(
        io: BoxStream,
        budget: DatagramBudget,
        resolution: ResolutionContext,
        deadline: Instant,
        cancel: CancellationToken,
    ) -> Self {
        Self {
            io: Some(io),
            input: BytesMut::new(),
            budget,
            resolution,
            deadline,
            first: true,
            flush_each_frame: true,
            buffers: DatagramBuffers::default(),
            pending_write: None,
            cancel,
        }
    }
    pub(crate) fn with_autonomous_writes(mut self) -> Self {
        self.flush_each_frame = false;
        self
    }

    pub(crate) fn with_buffers(mut self, buffers: DatagramBuffers, tun: bool) -> Self {
        self.buffers = if tun {
            buffers
        } else {
            DatagramBuffers {
                write_mode: if buffers.write_mode == WriteMode::ReuseTunFrame {
                    WriteMode::Default
                } else {
                    buffers.write_mode
                },
                read_h2_frame: false,
            }
        };
        self
    }

    #[cfg(test)]
    pub(crate) fn with_write_mode(mut self, mode: WriteMode, tun: bool) -> Self {
        self.buffers.write_mode = if mode == WriteMode::ReuseTunFrame && !tun {
            WriteMode::Default
        } else {
            mode
        };
        self
    }

    fn take_stream(&mut self) -> Option<BoxStream> {
        self.pending_write = None;
        self.input.clear();
        self.io.take()
    }

    // A cancelled logical target may already have submitted a frame prefix.
    // Finish exactly that retained frame before the next send or receive;
    // never duplicate bytes or add a per-target payload queue.
    async fn flush_pending(&mut self) -> io::Result<()> {
        if self
            .pending_write
            .as_ref()
            .is_none_or(|pending| pending.wire.is_empty())
        {
            return Ok(());
        }
        if self.first && Instant::now() >= self.deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let first = self.first;
        let flush = first || self.flush_each_frame;
        let deadline = self.deadline;
        let cancel = self.cancel.clone();
        let write = async {
            let pending = self.pending_write.as_mut().expect("pending sing-mux frame");
            let io = self.io.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
            while pending.offset < pending.wire.len() {
                let written = io.write(&pending.wire[pending.offset..]).await?;
                if written == 0 {
                    return Err(io::Error::from(io::ErrorKind::WriteZero));
                }
                pending.offset += written;
            }
            if flush {
                io.flush().await?;
            }
            Ok(())
        };
        tokio::select! { biased;
            ()=cancel.cancelled()=>return Err(io::ErrorKind::ConnectionAborted.into()),
            result=async {
                if first {
                    tokio::time::timeout_at(deadline, write)
                        .await.map_err(|_| io::ErrorKind::TimedOut)?
                } else {
                    write.await
                }
            }=>result?,
        }
        self.first = false;
        // An empty wire is idle. A nonempty frame at its final offset may
        // still own a setup flush and must only be cleared after it completes.
        let pending = self
            .pending_write
            .as_mut()
            .expect("completed sing-mux frame");
        let reuse = self.buffers.write_mode == WriteMode::ReuseTunFrame;
        #[cfg(all(target_os = "linux", feature = "outbound-vless"))]
        let reuse = reuse || self.buffers.write_mode == WriteMode::Batched;
        if reuse && pending.wire.capacity() <= DEFAULT_TUN_MTU {
            pending.wire.clear();
            pending.offset = 0;
        } else {
            self.pending_write = None;
        }
        Ok(())
    }
    async fn fill(&mut self, length: usize) -> io::Result<()> {
        const MAX_RECORD: usize = u16::MAX as usize + 261;
        const H2_FRAME: usize = 16 * 1024;
        if length > MAX_RECORD {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if self.buffers.read_h2_frame {
            while self.input.len() < length {
                let limit = H2_FRAME.min(MAX_RECORD - self.input.len());
                if self.input.capacity() == self.input.len() {
                    self.input.reserve(limit);
                }
                // Consume available H2 DATA directly into the partial record.
                // A short read completes immediately, including a single byte.
                let n = self
                    .io
                    .as_mut()
                    .ok_or(io::ErrorKind::BrokenPipe)?
                    .read_buf(&mut (&mut self.input).limit(limit))
                    .await?;
                if n == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
            }
            return Ok(());
        }
        let mut scratch = [0; 1024];
        // Bounded read-ahead amortizes short address and length reads.
        while self.input.len() < length {
            let n = self
                .io
                .as_mut()
                .ok_or(io::ErrorKind::BrokenPipe)?
                .read(&mut scratch)
                .await?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            self.input.extend_from_slice(&scratch[..n]);
        }
        Ok(())
    }
    async fn next(&mut self) -> io::Result<Datagram> {
        self.fill(2).await?;
        let address_len = match self.input[0] {
            1 => 7,
            4 => 19,
            3 => self.input[1] as usize + 4,
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        self.fill(address_len + 2).await?;
        let (remote, _) = crate::socks5::decode_address(&self.input[..address_len])
            .map_err(|_| io::ErrorKind::InvalidData)?;
        let length =
            u16::from_be_bytes(self.input[address_len..address_len + 2].try_into().unwrap())
                as usize;
        if length == 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let frame_len = address_len + 2 + length;
        self.fill(frame_len).await?;
        let payload = self
            .input
            .split_to(frame_len)
            .freeze()
            .slice(address_len + 2..);
        Ok(Datagram {
            remote,
            payload,
            sniffed_domain: None,
        })
    }
}
#[async_trait]
impl DatagramTransport for DatagramIo {
    fn supports_shared_destinations(&self) -> bool {
        true
    }
    fn payload_budget(&self, _: &Destination) -> DatagramBudget {
        self.budget
    }
    async fn send(&mut self, packet: Datagram) -> Result<(), DispatchError> {
        if packet.remote.port() == 0
            || packet.payload.is_empty()
            || packet.payload.len() > self.budget.transmit() as usize
        {
            return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
        }
        if self.io.is_none() {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe).into());
        }
        let result = async {
            self.flush_pending().await?;
            let deadline = if self.first {
                self.deadline
            } else {
                Instant::now() + crate::outbound::DEFAULT_ESTABLISH_TIMEOUT
            };
            let peer = tokio::select! { biased;
                ()=self.cancel.cancelled()=>return Err(DispatchError::NotAllowed),
                peer=self.resolution.resolve_ip(&packet.remote,deadline)=>peer?,
            };
            let capacity = packet.payload.len() + 21;
            let mut wire = if let Some(idle) = self.pending_write.take() {
                let mut wire = idle.wire;
                wire.reserve_exact(capacity);
                wire
            } else {
                Vec::with_capacity(capacity)
            };
            crate::socks5::encode_address(&peer.into(), &mut wire)?;
            wire.extend_from_slice(&(packet.payload.len() as u16).to_be_bytes());
            wire.extend_from_slice(&packet.payload);
            self.pending_write = Some(PendingWrite { wire, offset: 0 });
            self.flush_pending().await.map_err(DispatchError::from)
        }
        .await;
        if result.is_err() {
            self.take_stream();
        }
        result
    }
    async fn receive(&mut self) -> Result<Datagram, DispatchError> {
        let cancel = self.cancel.clone();
        for count in 0_usize.. {
            let result = tokio::select! {biased;
                ()=cancel.cancelled()=>Err(io::ErrorKind::ConnectionAborted.into()),
                result=async {self.flush_pending().await?;self.next().await}=>result,
            };
            match result {
                Ok(packet) if packet.payload.len() <= self.budget.receive() as usize => {
                    return Ok(packet);
                }
                Ok(_) => {}
                Err(error) => {
                    self.take_stream();
                    return Err(error.into());
                }
            }
            if count % crate::limits::IO_POLL_BUDGET == crate::limits::IO_POLL_BUDGET - 1 {
                tokio::task::yield_now().await;
            }
        }
        unreachable!()
    }
    async fn close(&mut self) -> Result<(), DispatchError> {
        let stream = self.take_stream();
        #[cfg(all(
            feature = "outbound-vless",
            any(target_os = "android", target_os = "linux", test)
        ))]
        if self.buffers.write_mode == WriteMode::Batched
            && let Some(mut io) = stream
        {
            tokio::select! { biased;
                () = self.cancel.cancelled() => return Err(io::Error::from(io::ErrorKind::ConnectionAborted).into()),
                result = tokio::time::timeout(crate::transport::quic::CLOSE_TIMEOUT, io.shutdown()) => {
                    result.map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
                }
            }
        }
        #[cfg(not(all(
            feature = "outbound-vless",
            any(target_os = "android", target_os = "linux", test)
        )))]
        drop(stream);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use std::{
        pin::Pin,
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        task::{Context, Poll},
        time::Duration,
    };
    use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};

    #[derive(Clone)]
    struct Gates {
        write_bytes: Arc<AtomicUsize>,
        flush_blocked: Arc<AtomicBool>,
        read_calls: Arc<AtomicUsize>,
    }
    impl Gates {
        fn release(&self) {
            self.write_bytes.store(usize::MAX, Ordering::SeqCst);
            self.flush_blocked.store(false, Ordering::SeqCst);
        }
    }
    struct GatedIo {
        raw: DuplexStream,
        gates: Gates,
    }
    impl AsyncRead for GatedIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            out: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.gates.read_calls.fetch_add(1, Ordering::SeqCst);
            Pin::new(&mut self.raw).poll_read(cx, out)
        }
    }
    impl AsyncWrite for GatedIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            input: &[u8],
        ) -> Poll<io::Result<usize>> {
            let count = self
                .gates
                .write_bytes
                .load(Ordering::SeqCst)
                .min(input.len());
            if count == 0 {
                return Poll::Pending;
            }
            let written =
                std::task::ready!(Pin::new(&mut self.raw).poll_write(cx, &input[..count]))?;
            self.gates.write_bytes.fetch_sub(written, Ordering::SeqCst);
            Poll::Ready(Ok(written))
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.gates.flush_blocked.load(Ordering::SeqCst) {
                Poll::Pending
            } else {
                Pin::new(&mut self.raw).poll_flush(cx)
            }
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.raw).poll_shutdown(cx)
        }
    }
    fn fixture(partial_write: bool) -> (DatagramIo, DuplexStream, Gates) {
        let (raw, peer) = tokio::io::duplex(4096);
        let gates = Gates {
            write_bytes: Arc::new(AtomicUsize::new(if partial_write { 3 } else { usize::MAX })),
            flush_blocked: Arc::new(AtomicBool::new(!partial_write)),
            read_calls: Arc::new(AtomicUsize::new(0)),
        };
        (
            DatagramIo::new(
                Box::new(GatedIo {
                    raw,
                    gates: gates.clone(),
                }),
                DatagramBudget::new(1452, 1452),
                ResolutionContext::default(),
                Instant::now() + Duration::from_secs(5),
                CancellationToken::new(),
            ),
            peer,
            gates,
        )
    }
    fn packet(remote: &str, payload: &'static [u8]) -> Datagram {
        Datagram {
            remote: remote.parse::<std::net::SocketAddr>().unwrap().into(),
            payload: Bytes::from_static(payload),
            sniffed_domain: None,
        }
    }
    fn wire(packet: &Datagram) -> Vec<u8> {
        let mut bytes = Vec::new();
        crate::socks5::encode_address(&packet.remote, &mut bytes).unwrap();
        bytes.extend_from_slice(&(packet.payload.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&packet.payload);
        bytes
    }

    #[tokio::test]
    async fn autonomous_udp_preserves_first_setup_flush_and_skips_only_later_barriers() {
        for autonomous in [false, true] {
            let (transport, mut peer, gates) = fixture(false);
            let mut transport = if autonomous {
                transport.with_autonomous_writes()
            } else {
                transport
            };
            let first = packet("192.0.2.1:53", b"first");
            let second = packet("198.51.100.1:54", b"second");
            assert!(futures_util::poll!(transport.send(first.clone())).is_pending());
            assert!(
                transport.first,
                "the first frame still owns its setup flush"
            );
            assert_eq!(
                transport.pending_write.as_ref().unwrap().offset,
                wire(&first).len()
            );
            gates.release();
            transport.flush_pending().await.unwrap();
            gates.flush_blocked.store(true, Ordering::SeqCst);
            let result = futures_util::poll!(transport.send(second.clone()));
            assert_eq!(result.is_ready(), autonomous);
            if autonomous {
                assert!(matches!(result, Poll::Ready(Ok(()))));
                assert!(transport.pending_write.is_none());
            } else {
                assert!(transport.pending_write.is_some());
            }
            gates.release();
            transport.flush_pending().await.unwrap();
            let mut expected = wire(&first);
            expected.extend(wire(&second));
            let mut actual = vec![0; expected.len()];
            peer.read_exact(&mut actual).await.unwrap();
            assert_eq!(actual, expected);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn autonomous_first_flush_keeps_original_deadline_after_cancellation() {
        let (transport, mut peer, gates) = fixture(false);
        let mut transport = transport
            .with_autonomous_writes()
            .with_write_mode(WriteMode::ReuseTunFrame, true);
        let first = packet("192.0.2.1:53", b"first");
        let second = packet("198.51.100.1:54", b"second");
        assert!(futures_util::poll!(transport.send(first.clone())).is_pending());
        tokio::time::advance(Duration::from_secs(6)).await;
        gates.release();
        assert!(matches!(
            transport.send(second).await,
            Err(DispatchError::TimedOut)
        ));
        assert!(transport.io.is_none() && transport.pending_write.is_none());
        let mut actual = Vec::new();
        peer.read_to_end(&mut actual).await.unwrap();
        assert_eq!(
            actual,
            wire(&first),
            "deadline must not admit another frame"
        );
    }

    #[tokio::test]
    async fn reusable_udp_frame_resumes_a_partial_write_and_releases_large_backing() {
        let (transport, mut peer, gates) = fixture(true);
        let mut transport = transport
            .with_autonomous_writes()
            .with_write_mode(WriteMode::ReuseTunFrame, true);
        let first = packet("192.0.2.1:53", &[b'a'; 1200]);
        let second = packet("198.51.100.1:54", &[b'b'; 1200]);
        assert!(futures_util::poll!(transport.send(first.clone())).is_pending());
        let pending = transport.pending_write.as_ref().unwrap();
        assert_eq!(pending.offset, 3);
        let backing = pending.wire.as_ptr();
        gates.release();

        transport.send(second.clone()).await.unwrap();
        let idle = transport.pending_write.as_ref().unwrap();
        assert_eq!(idle.wire.as_ptr(), backing);
        assert!(idle.wire.is_empty());
        assert_eq!(idle.offset, 0);
        assert!(idle.wire.capacity() <= DEFAULT_TUN_MTU);
        let mut expected = wire(&first);
        expected.extend(wire(&second));

        transport.budget = DatagramBudget::new(u16::MAX, 1452);
        let oversized = packet("192.0.2.1:55", &[b'c'; DEFAULT_TUN_MTU]);
        transport.send(oversized.clone()).await.unwrap();
        assert!(transport.pending_write.is_none());
        expected.extend(wire(&oversized));

        let mut actual = vec![0; expected.len()];
        peer.read_exact(&mut actual).await.unwrap();
        assert_eq!(actual, expected);
        transport.send(first).await.unwrap();
        assert!(transport.pending_write.is_some());
        transport.close().await.unwrap();
        assert!(transport.pending_write.is_none());
    }

    #[tokio::test]
    async fn cancelled_partial_write_and_flush_resume_before_send_or_receive() {
        for partial_write in [true, false] {
            for resume_receive in [true, false] {
                let (mut transport, mut peer, gates) = fixture(partial_write);
                assert!(transport.supports_shared_destinations());
                let first = packet("192.0.2.1:53", b"first");
                let second = packet("198.51.100.1:54", b"second");
                assert!(futures_util::poll!(transport.send(first.clone())).is_pending());
                let pending = transport.pending_write.as_ref().unwrap();
                assert_eq!(
                    pending.offset,
                    if partial_write { 3 } else { wire(&first).len() }
                );
                assert_eq!(pending.wire, wire(&first));
                assert!(
                    transport.io.is_some(),
                    "cancel must retain the physical IO owner"
                );
                gates.release();
                let mut expected = wire(&first);
                if resume_receive {
                    peer.write_all(&wire(&second)).await.unwrap();
                    let response = transport.receive().await.unwrap();
                    assert_eq!(response.remote, second.remote);
                    assert_eq!(response.payload, second.payload);
                } else {
                    transport.send(second.clone()).await.unwrap();
                    expected.extend_from_slice(&wire(&second));
                }
                assert!(transport.pending_write.is_none());
                let mut actual = vec![0; expected.len()];
                peer.read_exact(&mut actual).await.unwrap();
                assert_eq!(
                    actual, expected,
                    "cancelled prefixes must not be duplicated"
                );
                transport.close().await.unwrap();
                assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_first_frame_keeps_its_deadline_but_established_frames_do_not() {
        let first = packet("192.0.2.1:53", b"first");
        let second = packet("198.51.100.1:54", b"second");
        let (mut transport, mut peer, gates) = fixture(true);
        assert!(futures_util::poll!(transport.send(first.clone())).is_pending());
        tokio::time::advance(Duration::from_secs(6)).await;
        gates.release();
        assert!(matches!(
            transport.send(second.clone()).await,
            Err(DispatchError::TimedOut)
        ));
        assert!(transport.io.is_none());
        assert!(transport.pending_write.is_none());
        let mut actual = Vec::new();
        peer.read_to_end(&mut actual).await.unwrap();
        assert_eq!(actual, wire(&first)[..3]);

        let (mut established, mut peer, gates) = fixture(false);
        gates.release();
        established.send(first.clone()).await.unwrap();
        tokio::time::advance(Duration::from_secs(6)).await;
        established.send(second.clone()).await.unwrap();
        let mut expected = wire(&first);
        expected.extend_from_slice(&wire(&second));
        let mut actual = vec![0; expected.len()];
        peer.read_exact(&mut actual).await.unwrap();
        assert_eq!(actual, expected);
        established.close().await.unwrap();
    }

    #[tokio::test]
    async fn close_and_stop_discard_a_pending_frame_without_more_io() {
        for stop in [false, true] {
            let (mut transport, mut peer, _gates) = fixture(true);
            let first = packet("192.0.2.1:53", b"first");
            assert!(futures_util::poll!(transport.send(first.clone())).is_pending());
            if stop {
                transport.cancel.cancel();
                assert!(transport.receive().await.is_err());
            } else {
                transport.close().await.unwrap();
            }
            transport.close().await.unwrap();
            assert!(transport.io.is_none());
            assert!(transport.pending_write.is_none());
            let mut actual = Vec::new();
            peer.read_to_end(&mut actual).await.unwrap();
            assert_eq!(actual, wire(&first)[..3]);
            assert!(transport.send(first).await.is_err());
        }
    }

    #[tokio::test]
    async fn winrt_h2_read_ahead_keeps_cancelled_prefix_and_buffered_siblings() {
        let packets = [
            packet("192.0.2.1:53", &[0xa1; 1200]),
            packet("[2001:db8::1]:54", &[0xb2; 1200]),
            packet("198.51.100.2:55", &[0xc3; 1200]),
        ];
        let bytes: Vec<u8> = packets.iter().flat_map(wire).collect();
        for prefix in [0, 1, 1025] {
            let (transport, mut peer, gates) = fixture(false);
            let mut transport = transport.with_buffers(
                DatagramBuffers {
                    read_h2_frame: true,
                    ..Default::default()
                },
                true,
            );
            if prefix > 0 {
                peer.write_all(&bytes[..prefix]).await.unwrap();
                assert!(futures_util::poll!(transport.receive()).is_pending());
                assert_eq!(transport.input.as_ref(), &bytes[..prefix]);
            }
            peer.write_all(&bytes[prefix..]).await.unwrap();
            let before = gates.read_calls.load(Ordering::SeqCst);
            let mut received = Vec::new();
            for expected in &packets {
                let record = transport.receive().await.unwrap();
                assert_eq!(record.remote, expected.remote);
                received.push(record);
            }
            for (actual, expected) in received.iter().zip(&packets) {
                assert_eq!(actual.payload, expected.payload);
            }
            assert_eq!(gates.read_calls.load(Ordering::SeqCst) - before, 1);
            assert!(transport.input.is_empty());
            peer.write_all(&bytes[..3]).await.unwrap();
            peer.shutdown().await.unwrap();
            assert!(transport.receive().await.is_err());
            transport.close().await.unwrap();
        }
    }

    #[tokio::test]
    async fn scratch_read_ahead_amortizes_reads_and_keeps_cancelled_record_ownership() {
        // Independent literal wire: IPv4 address, port, u16 length, payload.
        let mut bytes = vec![1, 192, 0, 2, 1, 0, 53, 3, 232];
        bytes.extend_from_slice(&[0x51; 1000]);
        let first_length = bytes.len();
        bytes.extend_from_slice(&[1, 198, 51, 100, 2, 0, 54, 0, 3, b'e', b'n', b'd']);
        for cut in [0, 1, 8, 13, 1008] {
            let (mut transport, mut peer, gates) = fixture(false);
            if cut != 0 {
                peer.write_all(&bytes[..cut]).await.unwrap();
                {
                    let mut receiving = transport.receive();
                    assert!(futures_util::poll!(receiving.as_mut()).is_pending());
                }
                assert_eq!(transport.input.as_ref(), &bytes[..cut]);
            }
            peer.write_all(&bytes[cut..]).await.unwrap();
            let before = gates.read_calls.load(Ordering::SeqCst);
            let first = transport.receive().await.unwrap();
            assert_eq!(
                first.remote,
                Destination::Ip("192.0.2.1:53".parse().unwrap())
            );
            assert_eq!(first.payload.as_ref(), &[0x51; 1000]);
            assert_eq!(
                gates.read_calls.load(Ordering::SeqCst) - before,
                1,
                "one available scratch read must cover the remaining first record and sibling"
            );
            assert_eq!(transport.input.as_ref(), &bytes[first_length..]);
            let before_sibling = gates.read_calls.load(Ordering::SeqCst);
            let sibling = transport.receive().await.unwrap();
            assert_eq!(
                sibling.remote,
                Destination::Ip("198.51.100.2:54".parse().unwrap())
            );
            assert_eq!(sibling.payload.as_ref(), b"end");
            assert_eq!(gates.read_calls.load(Ordering::SeqCst), before_sibling);
            assert!(transport.input.is_empty());
            // Keep the first payload live while consuming its shared sibling tail.
            assert_eq!(first.payload.as_ref(), &[0x51; 1000]);
            transport.close().await.unwrap();
            assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
        }
    }
}
