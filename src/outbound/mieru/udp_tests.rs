use super::super::wire::Padding;
use super::*;
use crate::{
    dispatch::DispatchError,
    outbound::OutboundConnector,
    resources::observation::ResourceProbe,
    session::{DatagramSession, InboundKind},
};
use async_trait::async_trait;
use std::sync::atomic::AtomicBool;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    task::JoinHandle,
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

#[derive(Default)]
struct ReceiveCalls {
    polls: AtomicUsize,
    boxed: AtomicUsize,
}

struct Peer {
    polled_receive: bool,
    receive_calls: Arc<ReceiveCalls>,
    drop_open: bool,
    drop_response: bool,
    response_dropped: AtomicBool,
    response_transmissions: AtomicUsize,
    large_response: bool,
    close_after_response: bool,
    close_replied: tokio::sync::Notify,
    stall: bool,
    tasks: TaskTracker,
    cancel: CancellationToken,
    opens: AtomicUsize,
    nonces: Mutex<Vec<[u8; 24]>>,
    transmit_limit: u16,
    received: Mutex<Vec<(u8, usize, usize)>>,
}
struct Memory {
    polled_receive: bool,
    receive_calls: Arc<ReceiveCalls>,
    input: mpsc::Receiver<Datagram>,
    output: mpsc::Sender<Datagram>,
    cancel: CancellationToken,
    task: Option<JoinHandle<()>>,
    budget: DatagramBudget,
}
#[async_trait]
impl DatagramTransport for Memory {
    fn supports_shared_destinations(&self) -> bool {
        false
    }

    fn supports_poll_receive(&self) -> bool {
        self.polled_receive
    }

    fn poll_receive(
        &mut self,
        context: &mut std::task::Context<'_>,
        _: &mut Vec<u8>,
    ) -> std::task::Poll<Result<Datagram, DispatchError>> {
        self.receive_calls.polls.fetch_add(1, Ordering::Relaxed);
        self.input
            .poll_recv(context)
            .map(|packet| packet.ok_or(DispatchError::NotAllowed))
    }

    fn payload_budget(&self, _: &Destination) -> DatagramBudget {
        self.budget
    }
    async fn send(&mut self, packet: Datagram) -> Result<(), DispatchError> {
        self.output
            .send(packet)
            .await
            .map_err(|_| DispatchError::NotAllowed)
    }
    async fn receive(&mut self) -> Result<Datagram, DispatchError> {
        self.receive_calls.boxed.fetch_add(1, Ordering::Relaxed);
        self.input.recv().await.ok_or(DispatchError::NotAllowed)
    }
    async fn close(&mut self) -> Result<(), DispatchError> {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        Ok(())
    }
}
impl Drop for Memory {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}
impl Peer {
    fn new(drop_open: bool, stall: bool) -> Arc<Self> {
        Self::with_response_loss(drop_open, false, stall)
    }
    fn with_response_loss(drop_open: bool, drop_response: bool, stall: bool) -> Arc<Self> {
        Arc::new(Self {
            polled_receive: false,
            receive_calls: Arc::default(),
            drop_open,
            drop_response,
            response_dropped: AtomicBool::new(false),
            response_transmissions: AtomicUsize::new(0),
            large_response: false,
            close_after_response: false,
            close_replied: tokio::sync::Notify::new(),
            stall,
            tasks: TaskTracker::new(),
            cancel: CancellationToken::new(),
            opens: AtomicUsize::new(0),
            nonces: Mutex::new(Vec::new()),
            transmit_limit: MTU,
            received: Mutex::new(Vec::new()),
        })
    }
    async fn stop(&self) {
        self.cancel.cancel();
        self.tasks.close();
        self.tasks.wait().await;
    }
}
#[async_trait]
impl OutboundConnector for Arc<Peer> {
    async fn connect_stream(
        &self,
        _session: StreamSession,
        _context: &EstablishContext,
    ) -> Result<crate::outbound::ConnectedStream, DispatchError> {
        Err(DispatchError::NotAllowed)
    }
    async fn open_datagram(
        &self,
        _request: DatagramRequest,
        _context: &EstablishContext,
    ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
        let (output, incoming) = mpsc::channel(64);
        let (outgoing, input) = mpsc::channel(64);
        let cancel = self.cancel.child_token();
        let server_cancel = cancel.clone();
        let peer = self.clone();
        let task = self.tasks.spawn(observation::task(async move {
            tokio::select! {()=server_cancel.cancelled()=>{},_=serve(&peer,incoming,outgoing)=>{}}
        }));
        Ok(Box::new(Memory {
            polled_receive: self.polled_receive,
            receive_calls: self.receive_calls.clone(),
            input,
            output,
            cancel,
            task: Some(task),
            budget: DatagramBudget::new(self.transmit_limit, MTU),
        }))
    }
}
struct ServerSession {
    next: u32,
    client_next: u32,
    request: Vec<u8>,
    ready: bool,
    pending: BTreeMap<u32, Frame>,
    peer: Destination,
    outstanding: BTreeMap<u32, ServerSegment>,
    rtt: Rtt,
    ack_due: Option<Instant>,
}
struct ServerSegment {
    metadata: Metadata,
    payload: Bytes,
    sent: Instant,
    transmissions: u32,
}
impl ServerSession {
    fn acknowledge(&mut self, next_missing: u32, now: Instant) {
        while self
            .outstanding
            .first_key_value()
            .is_some_and(|(sequence, _)| *sequence < next_missing)
        {
            let (_, sent) = self.outstanding.pop_first().unwrap();
            self.rtt.update(now.saturating_duration_since(sent.sent));
        }
    }
    fn deadline(&self) -> Instant {
        self.outstanding
            .values()
            .map(|segment| segment.sent + self.rtt.retransmit_delay(segment.transmissions))
            .chain(self.ack_due)
            .min()
            .unwrap_or_else(|| Instant::now() + Duration::from_secs(10))
    }
}
async fn emit(
    send: &mpsc::Sender<Datagram>,
    encoder: &mut PacketEncoder,
    peer: &Destination,
    metadata: Metadata,
    payload: &[u8],
    duplicate: bool,
) -> io::Result<()> {
    let mut packet = Vec::new();
    encoder.encode_frame(
        metadata,
        payload,
        Padding {
            prefix: &[],
            suffix: &[],
        },
        rand::random(),
        super::super::tcp::now()?,
        &mut packet,
    )?;
    let datagram = Datagram {
        remote: peer.clone(),
        payload: packet.into(),
        sniffed_domain: None,
    };
    if duplicate {
        let mut wrong = Vec::new();
        encoder.encode_frame(
            metadata,
            b"wrong source",
            Padding {
                prefix: &[],
                suffix: &[],
            },
            rand::random(),
            super::super::tcp::now()?,
            &mut wrong,
        )?;
        send.send(Datagram {
            remote: Destination::Ip("192.0.2.99:2000".parse().unwrap()),
            payload: wrong.into(),
            sniffed_domain: None,
        })
        .await
        .map_err(|_| closed())?;
        send.send(datagram.clone()).await.map_err(|_| closed())?;
    }
    send.send(datagram).await.map_err(|_| closed())
}
async fn emit_server(
    peer: &Peer,
    send: &mpsc::Sender<Datagram>,
    encoder: &mut PacketEncoder,
    remote: &Destination,
    metadata: Metadata,
    payload: &[u8],
    duplicate: bool,
) -> io::Result<()> {
    if matches!(metadata, Metadata::Session(m) if m.kind == SessionKind::OpenResponse) {
        peer.response_transmissions.fetch_add(1, Ordering::Relaxed);
    }
    if peer.drop_response && !peer.response_dropped.swap(true, Ordering::AcqRel) {
        return Ok(());
    }
    emit(send, encoder, remote, metadata, payload, duplicate).await
}
async fn emit_reliable(
    peer: &Peer,
    send: &mpsc::Sender<Datagram>,
    encoder: &mut PacketEncoder,
    state: &mut ServerSession,
    metadata: Metadata,
    payload: &[u8],
    duplicate: bool,
) -> io::Result<()> {
    state.outstanding.insert(
        sequence(metadata),
        ServerSegment {
            metadata,
            payload: Bytes::copy_from_slice(payload),
            sent: Instant::now(),
            transmissions: 1,
        },
    );
    emit_server(
        peer,
        send,
        encoder,
        &state.peer,
        metadata,
        payload,
        duplicate,
    )
    .await
}
async fn serve(
    peer: &Peer,
    mut receive: mpsc::Receiver<Datagram>,
    send: mpsc::Sender<Datagram>,
) -> io::Result<()> {
    let key = crypto::derive_packet_key("vole", "fixture-password", super::super::tcp::now()?);
    let mut decoder = PacketDecoder::new(&key, false)?;
    let mut header_cipher = crypto::PacketCipher::new(&key, false)?;
    let mut encoder = PacketEncoder::new(&key, false)?;
    let mut sessions = BTreeMap::<u32, ServerSession>::new();
    let mut dropped = false;
    loop {
        let deadline = sessions
            .values()
            .map(ServerSession::deadline)
            .min()
            .unwrap_or_else(|| Instant::now() + Duration::from_secs(10));
        let packet = tokio::select! {
            packet = receive.recv() => {
                let Some(packet) = packet else { return Ok(()); };
                packet
            },
            () = tokio::time::sleep_until(deadline) => {
                let now = Instant::now();
                for (&id, state) in &mut sessions {
                    // Reference output ordering: due retransmissions, then
                    // independent cumulative ACKs. Re-encode every retry.
                    for segment in state.outstanding.values_mut() {
                        if now < segment.sent + state.rtt.retransmit_delay(segment.transmissions) {
                            continue;
                        }
                        assert!(segment.transmissions < 20);
                        if let Metadata::Data(ref mut metadata) = segment.metadata {
                            metadata.unack_sequence = state.client_next;
                        }
                        emit_server(peer, &send, &mut encoder, &state.peer, segment.metadata, &segment.payload, false).await?;
                        segment.sent = Instant::now();
                        segment.transmissions += 1;
                    }
                    if state.ack_due.is_some_and(|due| now >= due) {
                        emit_server(peer, &send, &mut encoder, &state.peer, Metadata::Data(DataMetadata {
                            kind: DataKind::ServerAck,
                            session_id: id,
                            sequence: state.next.saturating_sub(1),
                            unack_sequence: state.client_next,
                            window: 64,
                            fragment: 0,
                        }), &[], false).await?;
                        state.ack_due = None;
                    }
                }
                continue;
            }
        };
        let mut nonce = [0; 24];
        nonce.copy_from_slice(&packet.payload[..24]);
        peer.nonces.lock().unwrap().push(nonce);
        let wire_len = packet.payload.len();
        let mut header = packet.payload[24..56].to_vec();
        let mut tag = [0; 16];
        tag.copy_from_slice(&packet.payload[56..72]);
        header_cipher.open(nonce, &mut header, tag)?;
        let frame = decoder.decode_frame(packet.payload, super::super::tcp::now()?)?;
        peer.received
            .lock()
            .unwrap()
            .push((header[0], wire_len, frame.payload.len()));
        let id = session_id(frame.metadata);
        if matches!(frame.metadata,Metadata::Session(m) if m.kind==SessionKind::CloseResponse) {
            peer.close_replied.notify_one();
            sessions.remove(&id);
            continue;
        }
        if matches!(frame.metadata,Metadata::Session(m) if m.kind==SessionKind::OpenRequest) {
            peer.opens.fetch_add(1, Ordering::Relaxed);
            if peer.stall {
                continue;
            }
            if peer.drop_open && !dropped {
                dropped = true;
                continue;
            }
            if !sessions.contains_key(&id) {
                sessions.insert(
                    id,
                    ServerSession {
                        next: 1,
                        client_next: 0,
                        request: Vec::new(),
                        ready: false,
                        pending: BTreeMap::new(),
                        peer: packet.remote.clone(),
                        outstanding: BTreeMap::new(),
                        rtt: Rtt::new(),
                        ack_due: None,
                    },
                );
                emit_reliable(
                    peer,
                    &send,
                    &mut encoder,
                    sessions.get_mut(&id).unwrap(),
                    Metadata::Session(SessionMetadata {
                        kind: SessionKind::OpenResponse,
                        session_id: id,
                        sequence: 0,
                        status: 0,
                    }),
                    &[],
                    false,
                )
                .await?;
            }
        }
        let Some(state) = sessions.get_mut(&id) else {
            continue;
        };
        if let Metadata::Data(metadata) = frame.metadata {
            state.acknowledge(metadata.unack_sequence, Instant::now());
        }
        if let Metadata::Session(m) = frame.metadata {
            if m.kind == SessionKind::CloseRequest {
                emit(
                    &send,
                    &mut encoder,
                    &packet.remote,
                    Metadata::Session(SessionMetadata {
                        kind: SessionKind::CloseResponse,
                        session_id: id,
                        sequence: state.next,
                        status: 0,
                    }),
                    &[],
                    false,
                )
                .await?;
                sessions.remove(&id);
                continue;
            }
        }
        if matches!(frame.metadata,Metadata::Data(m) if m.kind==DataKind::ClientAck) {
            continue;
        }
        let seq = sequence(frame.metadata);
        if seq >= state.client_next {
            state.pending.entry(seq).or_insert(frame);
        }
        let mut body = Vec::new();
        while let Some(frame) = state.pending.remove(&state.client_next) {
            state.client_next += 1;
            body.extend_from_slice(&frame.payload);
        }
        let due = Instant::now() + Duration::from_millis(1);
        state.ack_due = Some(state.ack_due.map_or(due, |previous| previous.min(due)));
        if body.is_empty() {
            continue;
        }
        if !state.ready {
            state.request.extend_from_slice(&body);
            if state.request.len() < 10 {
                continue;
            }
            let command = state.request[1];
            assert!(command == 1 || command == 3);
            let mut address = &state.request[3..];
            crate::socks5::read_destination(&mut address, true).await?;
            let header = state.request.len() - address.len();
            body = state.request.split_off(header);
            state.ready = true;
            let mut reply = vec![5, 0, 0, 1, 0, 0, 0, 0, 0, 0];
            let metadata = Metadata::Data(DataMetadata {
                kind: DataKind::ServerData,
                session_id: id,
                sequence: state.next,
                unack_sequence: state.client_next,
                window: 64,
                fragment: 0,
            });
            state.next += 1;
            if peer.large_response {
                reply.extend_from_slice(&[0x91; 128]);
                if !peer.close_after_response {
                    let future = Metadata::Data(DataMetadata {
                        kind: DataKind::ServerData,
                        session_id: id,
                        sequence: state.next,
                        unack_sequence: state.client_next,
                        window: 64,
                        fragment: 0,
                    });
                    state.next += 1;
                    // A future small frame must not steal all credit from the
                    // preceding frame, which is larger than the app queue.
                    emit_reliable(peer, &send, &mut encoder, state, future, &[0x92; 4], false)
                        .await?;
                }
            }
            emit_reliable(
                peer,
                &send,
                &mut encoder,
                state,
                metadata,
                &reply,
                peer.large_response && !peer.close_after_response,
            )
            .await?;
            if peer.close_after_response {
                emit(
                    &send,
                    &mut encoder,
                    &packet.remote,
                    Metadata::Session(SessionMetadata {
                        kind: SessionKind::CloseRequest,
                        session_id: id,
                        sequence: state.next,
                        status: 0,
                    }),
                    &[],
                    false,
                )
                .await?;
                sessions.remove(&id);
                continue;
            }
        }
        if !body.is_empty() {
            let parts: Vec<_> = body.chunks(1000).collect();
            let mut frames = Vec::new();
            for part in parts {
                let meta = Metadata::Data(DataMetadata {
                    kind: DataKind::ServerData,
                    session_id: id,
                    sequence: state.next,
                    unack_sequence: state.client_next,
                    window: 64,
                    fragment: 0,
                });
                state.next += 1;
                frames.push((meta, part));
            }
            for (meta, part) in frames.into_iter().rev() {
                emit_reliable(peer, &send, &mut encoder, state, meta, part, true).await?;
            }
        }
    }
}
fn config() -> MieruOutboundConfig {
    let mut c = super::super::tests::config(crate::config::MieruHandshake::NoWait);
    c.address = "127.0.0.1".into();
    c.transport = crate::config::MieruTransport::Udp;
    c
}
#[tokio::test]
async fn mieru_udp_physical_poll_and_fallback_keep_reliability_and_stop() {
    const PAYLOAD: &[u8] = b"physical carrier roundtrip";
    for polled in [false, true] {
        let probe = ResourceProbe::default();
        let (result, calls, loss) = probe
            .scope(async {
                let mut peer = Peer::with_response_loss(true, true, false);
                Arc::get_mut(&mut peer).unwrap().polled_receive = polled;
                let calls = peer.receive_calls.clone();
                let mut configuration = config();
                configuration.handshake_mode = crate::config::MieruHandshake::Standard;
                let node = super::super::MieruOutbound::new(
                    &configuration,
                    UpstreamPath::proxy(Arc::new(peer.clone())),
                    32768,
                )
                .unwrap();
                let result = tokio::time::timeout(Duration::from_secs(10), async {
                    let context = EstablishContext::with_timeout(Duration::from_secs(10));
                    let mut stream = node
                        .connect_stream(super::super::tests::session(), &context)
                        .await
                        .map_err(|_| closed())?
                        .io;
                    stream.write_all(PAYLOAD).await?;
                    let mut echoed = [0; PAYLOAD.len()];
                    stream.read_exact(&mut echoed).await?;
                    Ok::<_, io::Error>(echoed)
                })
                .await;
                node.shutdown().await;
                drop(node);
                peer.stop().await;
                let loss = (
                    peer.opens.load(Ordering::Acquire),
                    peer.response_dropped.load(Ordering::Acquire),
                    peer.response_transmissions.load(Ordering::Acquire),
                );
                (result, calls, loss)
            })
            .await;
        // Validate business progress and joined ownership before path selection.
        assert!(probe.snapshot().is_idle());
        assert_eq!(
            result
                .expect("memory physical carrier timed out")
                .expect("memory physical carrier failed"),
            PAYLOAD
        );
        assert!(loss.0 >= 2, "first OPEN was not retried");
        assert!(loss.1, "first response was not dropped");
        assert!(loss.2 >= 2, "first response was not retried");
        let polls = calls.polls.load(Ordering::Relaxed);
        let boxed = calls.boxed.load(Ordering::Relaxed);
        if polled {
            assert!(polls > 0, "polled physical carrier was never polled");
            assert_eq!(boxed, 0, "polled carrier used boxed async receive");
        } else {
            assert_eq!(polls, 0, "fallback unexpectedly used optional poll");
            assert!(boxed > 0, "fallback never used its async receive");
        }
    }
}

#[tokio::test]
async fn mieru_udp_pattern_consumes_nonce_low_entropy_and_actual_path_budget() {
    // Independently encoded MODE32 pattern with no padding/control
    // fragmentation; fixed nonce prefix applies to every UDP attempt.
    const PATTERN: &str = "CAAaBAgAEAAiEAgDEAEYACAAKgZhYWJiY2MqBAgAEAAyBAgBEAA=";
    let probe = ResourceProbe::default();
    probe
        .scope(async {
            let mut peer = Peer::new(true, false);
            Arc::get_mut(&mut peer).unwrap().transmit_limit = 128;
            let mut configuration = config();
            configuration.traffic_pattern = Some(PATTERN.into());
            let node = super::super::MieruOutbound::new(
                &configuration,
                UpstreamPath::proxy(Arc::new(peer.clone())),
                4096,
            )
            .unwrap();
            let context = EstablishContext::with_timeout(Duration::from_secs(5));
            let mut stream = node
                .connect_stream(super::super::tests::session(), &context)
                .await
                .unwrap()
                .io;
            super::super::tests::echo(&mut stream, &vec![0x69; 400]).await;
            assert!(
                peer.opens.load(Ordering::Acquire) >= 2,
                "OPEN loss was not retried"
            );
            {
                let received = peer.received.lock().unwrap();
                assert!(received.iter().all(|(_, wire_len, _)| *wire_len <= 128));
                let data: Vec<_> = received
                    .iter()
                    .filter(|(protocol, _, _)| *protocol == 10)
                    .collect();
                assert!(!data.is_empty(), "production DATA did not use low entropy");
                assert!(data.iter().all(|(_, _, payload_len)| *payload_len <= 20));
                assert!(
                    received
                        .iter()
                        .filter(|(protocol, _, _)| *protocol == 2)
                        .all(|(_, _, size)| *size == 0)
                );
                let nonces = peer.nonces.lock().unwrap();
                assert!(nonces.iter().all(|nonce| nonce[..3] == [0xaa, 0xbb, 0xcc]));
                assert!(nonces.iter().all(|nonce| {
                    nonce[20..] == crypto::make_client_nonce("vole", *nonce)[20..]
                }));
                assert!(nonces.windows(2).all(|pair| pair[0] != pair[1]));
            }
            drop(stream);
            node.shutdown().await;
            drop(node);
            peer.stop().await;
        })
        .await;
    assert!(probe.snapshot().is_idle());
}
#[tokio::test]
async fn mieru_udp_remote_close_preserves_small_budget_partial_frame() {
    let probe = ResourceProbe::default();
    probe
        .scope(async {
            let mut peer = Peer::new(false, false);
            let fixture = Arc::get_mut(&mut peer).unwrap();
            fixture.large_response = true;
            fixture.close_after_response = true;
            let mut configuration = config();
            configuration.handshake_mode = crate::config::MieruHandshake::Standard;
            configuration.multiplexing = crate::config::MieruMultiplexing::Off;
            let node = super::super::MieruOutbound::new(
                &configuration,
                UpstreamPath::proxy(Arc::new(peer.clone())),
                8,
            )
            .unwrap();
            let result: io::Result<crate::dispatch::BoxStream> = async {
                let context = EstablishContext::with_timeout(Duration::from_secs(5));
                let mut stream = node
                    .connect_stream(super::super::tests::session(), &context)
                    .await
                    .map_err(io::Error::other)?
                    .io;
                // This response witnesses that remote Close was consumed
                // before the app releases credit for the remaining DATA.
                tokio::time::timeout(Duration::from_secs(1), peer.close_replied.notified())
                    .await
                    .map_err(|_| io::ErrorKind::TimedOut)?;
                let mut got = [0; 128];
                tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut got))
                    .await
                    .map_err(|_| io::ErrorKind::TimedOut)??;
                assert_eq!(got, [0x91; 128]);
                let mut last = [0];
                let count = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut last))
                    .await
                    .map_err(|_| io::ErrorKind::TimedOut)??;
                assert_eq!(count, 0, "remote close did not finish after DATA");
                drop(stream);
                let context = EstablishContext::with_timeout(Duration::from_secs(5));
                let stream = node
                    .connect_stream(super::super::tests::session(), &context)
                    .await
                    .map_err(io::Error::other)?
                    .io;
                tokio::time::timeout(Duration::from_secs(1), peer.close_replied.notified())
                    .await
                    .map_err(|_| io::ErrorKind::TimedOut)?;
                // Keep a remotely closed partial frame unread. Node Stop
                // must still cancel and join without waiting for byte credit.
                Ok(stream)
            }
            .await;
            let failure = result.as_ref().err().map(ToString::to_string);
            tokio::time::timeout(Duration::from_secs(2), node.shutdown())
                .await
                .unwrap();
            drop(result);
            drop(node);
            peer.stop().await;
            assert!(
                failure.is_none(),
                "remote Close lost DATA tail: {failure:?}"
            );
        })
        .await;
    assert!(probe.snapshot().is_idle());
}
#[tokio::test]
async fn mieru_udp_small_byte_budget_delivers_large_reordered_frames_and_stops() {
    let probe = ResourceProbe::default();
    probe
        .scope(async {
            let mut peer = Peer::new(false, false);
            Arc::get_mut(&mut peer).unwrap().large_response = true;
            let mut configuration = config();
            configuration.handshake_mode = crate::config::MieruHandshake::Standard;
            configuration.multiplexing = crate::config::MieruMultiplexing::Off;
            let node = super::super::MieruOutbound::new(
                &configuration,
                UpstreamPath::proxy(Arc::new(peer.clone())),
                8,
            )
            .unwrap();
            let result: io::Result<crate::dispatch::BoxStream> = async {
                let context = EstablishContext::with_timeout(Duration::from_secs(5));
                let mut stream = node
                    .connect_stream(super::super::tests::session(), &context)
                    .await
                    .map_err(io::Error::other)?
                    .io;
                let mut expected = vec![0x91; 128];
                expected.extend_from_slice(&[0x92; 4]);
                let mut got = vec![0; expected.len()];
                tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut got))
                    .await
                    .map_err(|_| io::ErrorKind::TimedOut)??;
                if got != expected {
                    return Err(io::Error::other(
                        "small-budget frame was reordered or duplicated",
                    ));
                }
                let data = b"small-budget roundtrip";
                stream.write_all(data).await?;
                let mut echo = vec![0; data.len()];
                tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut echo))
                    .await
                    .map_err(|_| io::ErrorKind::TimedOut)??;
                if echo != data {
                    return Err(io::Error::other("small-budget business bytes changed"));
                }
                drop(stream);
                let context = EstablishContext::with_timeout(Duration::from_secs(5));
                // Leave the server-first frame partially unread so Stop must
                // release both queued byte permits and the physical frame slot.
                Ok(node
                    .connect_stream(super::super::tests::session(), &context)
                    .await
                    .map_err(io::Error::other)?
                    .io)
            }
            .await;
            let failure = result.as_ref().err().map(ToString::to_string);
            tokio::time::timeout(Duration::from_secs(2), node.shutdown())
                .await
                .unwrap();
            drop(result);
            drop(node);
            peer.stop().await;
            assert!(
                failure.is_none(),
                "capacity 8 UDP stream failed: {failure:?}"
            );
        })
        .await;
    assert!(probe.snapshot().is_idle());
}
#[test]
fn mieru_udp_reorder_gap_keeps_receive_credit() {
    const CHUNK: usize = 32;
    const CAPACITY: usize = 3 * CHUNK;
    let cancellation = CancellationToken::new();
    let state = State::new(
        1,
        CAPACITY,
        &cancellation,
        Arc::new(tokio::sync::Notify::new()),
    );
    let mut reliable = Reliable::new(state.clone(), CHUNK);
    let mut partial = None;
    reliable.input(
        Frame {
            metadata: Metadata::Session(SessionMetadata {
                kind: SessionKind::OpenResponse,
                session_id: 1,
                sequence: 0,
                status: 0,
            }),
            payload: Bytes::new(),
        },
        Instant::now(),
        &mut partial,
    );
    let frame = |sequence: u32| Frame {
        metadata: Metadata::Data(DataMetadata {
            kind: DataKind::ServerData,
            session_id: 1,
            sequence,
            unack_sequence: 0,
            window: 16,
            fragment: 0,
        }),
        payload: Bytes::from(vec![sequence as u8; CHUNK]),
    };
    assert!(!reliable.small_budget());
    assert_eq!(reliable.window(true), 3);
    // A missing seq1 followed by a burst of future DATA must not consume
    // the credit seq1 needs to unblock the actual receive queue.
    for sequence in 2..=4 {
        reliable.input(frame(sequence), Instant::now(), &mut partial);
    }
    assert_eq!(state.next_receive.load(Ordering::Acquire), 1);
    assert_eq!(reliable.reorder_bytes.available_permits(), CHUNK);
    assert_eq!(reliable.window(true), 0);
    reliable.input(frame(1), Instant::now(), &mut partial);
    assert_eq!(
        state.next_receive.load(Ordering::Acquire),
        4,
        "future DATA exhausted the missing segment's receive credit"
    );
    assert_eq!(reliable.window(true), 3);
    let waker = futures_util::task::noop_waker();
    let mut context = std::task::Context::from_waker(&waker);
    for sequence in 1..=3 {
        let mut bytes = [0; CHUNK];
        let mut read = tokio::io::ReadBuf::new(&mut bytes);
        assert!(matches!(
            state.poll_read(&mut context, &mut read),
            std::task::Poll::Ready(Ok(()))
        ));
        assert_eq!(read.filled(), &[sequence; CHUNK]);
    }
    assert_eq!(state.receive_bytes.available_permits(), CAPACITY);
    // The future seq4 may be dropped to keep the missing-segment credit.
    // Its real retransmission succeeds once application reads free bytes.
    reliable.input(frame(4), Instant::now(), &mut partial);
    let mut bytes = [0; CHUNK];
    let mut read = tokio::io::ReadBuf::new(&mut bytes);
    assert!(matches!(
        state.poll_read(&mut context, &mut read),
        std::task::Poll::Ready(Ok(()))
    ));
    assert_eq!(read.filled(), &[4; CHUNK]);
    assert_eq!(state.next_receive.load(Ordering::Acquire), 5);
    assert!(reliable.reorder.is_empty());
    assert!(partial.is_none());
    assert_eq!(state.receive_bytes.available_permits(), CAPACITY);
    state.close();
}

#[test]
fn mieru_udp_hidden_reorder_slack_preserves_original_credit_and_all_data() {
    const CAPACITY: usize = 32768;
    const CHUNK: usize = 1312;
    let cancellation = CancellationToken::new();
    let state = State::new(
        1,
        CAPACITY,
        &cancellation,
        Arc::new(tokio::sync::Notify::new()),
    );
    let mut reliable = Reliable::new(state.clone(), CHUNK);
    let mut partial = None;
    reliable.input(
        Frame {
            metadata: Metadata::Session(SessionMetadata {
                kind: SessionKind::OpenResponse,
                session_id: 1,
                sequence: 0,
                status: 0,
            }),
            payload: Bytes::new(),
        },
        Instant::now(),
        &mut partial,
    );
    let frame = |sequence: u32| Frame {
        metadata: Metadata::Data(DataMetadata {
            kind: DataKind::ServerData,
            session_id: 1,
            sequence,
            unack_sequence: 0,
            window: 16,
            fragment: 0,
        }),
        payload: Bytes::from(vec![sequence as u8; CHUNK]),
    };
    assert_eq!(reliable.window(true), 24);
    // 40 future frames retain 52,480 payload bytes: beyond original
    // credit, but below the bounded original + 32KiB reorder capacity.
    for sequence in 2..=41 {
        reliable.input(frame(sequence), Instant::now(), &mut partial);
    }
    assert_eq!(state.next_receive.load(Ordering::Acquire), 1);
    assert_eq!(state.unread_bytes(), 0);
    assert_eq!(state.receive_bytes.available_permits(), CAPACITY);
    assert_eq!(
        reliable.window(true),
        0,
        "hidden slack enlarged wire credit"
    );
    reliable.input(frame(1), Instant::now(), &mut partial);

    let waker = futures_util::task::noop_waker();
    let mut context = std::task::Context::from_waker(&waker);
    for sequence in 1..=41 {
        let mut bytes = [0; CHUNK];
        let mut read = tokio::io::ReadBuf::new(&mut bytes);
        assert!(
            matches!(
                state.poll_read(&mut context, &mut read),
                std::task::Poll::Ready(Ok(()))
            ),
            "future frame {sequence} was not retained through the hole"
        );
        assert_eq!(read.filled(), &[sequence as u8; CHUNK]);
        // This is the driver's original app-read recovery seam, not a
        // second implementation of queue transfer or window arithmetic.
        reliable.deliver_contiguous();
        assert!(
            reliable.window(true) <= 24,
            "hidden slack enlarged wire credit"
        );
    }
    assert_eq!(state.next_receive.load(Ordering::Acquire), 42);
    assert!(reliable.reorder.is_empty());
    assert!(partial.is_none());
    assert_eq!(state.unread_bytes(), 0);
    assert_eq!(state.receive_bytes.available_permits(), CAPACITY);
    assert_eq!(reliable.reorder_bytes.available_permits(), CAPACITY + 32768);
    assert_eq!(reliable.window(true), 24);
    let mut bytes = [0; 1];
    let mut read = tokio::io::ReadBuf::new(&mut bytes);
    assert!(matches!(
        state.poll_read(&mut context, &mut read),
        std::task::Poll::Pending
    ));
    state.close();
}

#[test]
fn mieru_udp_associate_keeps_original_receive_budget() {
    const CAPACITY: usize = 32768;
    const CHUNK: usize = 1312;
    let cancel = CancellationToken::new();
    let state = State::new_for_business(
        1,
        CAPACITY,
        super::super::tcp::Business::UdpAssociate,
        &cancel,
        Arc::new(tokio::sync::Notify::new()),
    );
    let mut reliable = Reliable::new(state.clone(), CHUNK);
    assert_eq!(
        state.business.command(),
        crate::socks5::COMMAND_UDP_ASSOCIATE
    );
    assert_eq!(state.receive_bytes.available_permits(), CAPACITY);
    assert_eq!(reliable.reorder_bytes.available_permits(), CAPACITY);
    let mut partial = None;
    reliable.input(
        Frame {
            metadata: Metadata::Session(SessionMetadata {
                kind: SessionKind::OpenResponse,
                session_id: 1,
                sequence: 0,
                status: 0,
            }),
            payload: Bytes::new(),
        },
        Instant::now(),
        &mut partial,
    );
    let frame = |sequence: u32| Frame {
        metadata: Metadata::Data(DataMetadata {
            kind: DataKind::ServerData,
            session_id: 1,
            sequence,
            unack_sequence: 0,
            window: 16,
            fragment: 0,
        }),
        payload: Bytes::from(vec![sequence as u8; CHUNK]),
    };
    assert_eq!(reliable.window(true), 24);
    for sequence in 2..=41 {
        reliable.input(frame(sequence), Instant::now(), &mut partial);
    }
    assert_eq!(state.unread_bytes(), 0);
    assert_eq!(reliable.window(true), 0);
    reliable.input(frame(1), Instant::now(), &mut partial);
    let waker = futures_util::task::noop_waker();
    let mut cx = std::task::Context::from_waker(&waker);
    for sequence in 1..=41 {
        // Beyond the original retention budget, peer DATA is retried.
        if sequence >= 25 {
            reliable.input(frame(sequence), Instant::now(), &mut partial);
        }
        let mut bytes = [0; CHUNK];
        let mut read = tokio::io::ReadBuf::new(&mut bytes);
        assert!(matches!(
            state.poll_read(&mut cx, &mut read),
            std::task::Poll::Ready(Ok(()))
        ));
        assert_eq!(read.filled(), &[sequence as u8; CHUNK]);
        reliable.deliver_contiguous();
        assert!(reliable.window(true) <= 24);
    }
    assert_eq!(state.next_receive.load(Ordering::Acquire), 42);
    assert!(reliable.reorder.is_empty());
    assert_eq!(state.unread_bytes(), 0);
    assert_eq!(state.receive_bytes.available_permits(), CAPACITY);
    assert_eq!(reliable.reorder_bytes.available_permits(), CAPACITY);
    state.close();

    let connect = State::new_for_business(
        2,
        CAPACITY,
        super::super::tcp::Business::TcpConnect,
        &cancel,
        Arc::new(tokio::sync::Notify::new()),
    );
    let reliable = Reliable::new(connect.clone(), CHUNK);
    assert_eq!(reliable.reorder_bytes.available_permits(), 2 * CAPACITY);
    assert_eq!(connect.receive_bytes.available_permits(), CAPACITY);
    assert_eq!(reliable.window(true), 24);
    connect.close();
}

#[test]
fn mieru_udp_partial_slot_keeps_byte_credit_and_control_live() {
    let cancellation = CancellationToken::new();
    let state = State::new(1, 8, &cancellation, Arc::new(tokio::sync::Notify::new()));
    let mut sessions = BTreeMap::from([(1, Reliable::new(state.clone(), 1312))]);
    let mut partial = None;
    let data = |sequence, payload: Bytes| Frame {
        metadata: Metadata::Data(DataMetadata {
            kind: DataKind::ServerData,
            session_id: 1,
            sequence,
            unack_sequence: 0,
            window: 64,
            fragment: 0,
        }),
        payload,
    };
    assert_eq!(sessions[&1].window(true), 1);
    sessions.get_mut(&1).unwrap().input(
        data(1, Bytes::from_static(b"late")),
        Instant::now(),
        &mut partial,
    );
    assert_eq!(state.receive_bytes.available_permits(), 8);
    assert!(sessions[&1].reorder.is_empty());
    let expected = b"abcdefghijklmnopqrstuvwxyz12";
    let mut allocation = vec![0; 8192];
    allocation[1024..1024 + expected.len()].copy_from_slice(expected);
    let large = Bytes::from(allocation).slice(1024..1024 + expected.len());
    let original = large.as_ptr();
    sessions
        .get_mut(&1)
        .unwrap()
        .input(data(0, large), Instant::now(), &mut partial);
    assert_ne!(partial.as_ref().unwrap().payload.as_ptr(), original);
    let _ = advance_partial(&mut partial, &mut sessions);
    assert_eq!(state.receive_bytes.available_permits(), 0);
    assert_eq!(state.next_receive.load(Ordering::Acquire), 0);
    assert_eq!(sessions[&1].window(false), 0);
    sessions.get_mut(&1).unwrap().input(
        data(0, Bytes::copy_from_slice(expected)),
        Instant::now(),
        &mut partial,
    );
    assert_eq!(partial.as_ref().unwrap().offset, 8);
    sessions.get_mut(&1).unwrap().input(
        Frame {
            metadata: Metadata::Session(SessionMetadata {
                kind: SessionKind::OpenResponse,
                session_id: 1,
                sequence: 1,
                status: 0,
            }),
            payload: Bytes::new(),
        },
        Instant::now(),
        &mut partial,
    );
    sessions.get_mut(&1).unwrap().input(
        Frame {
            metadata: Metadata::Data(DataMetadata {
                kind: DataKind::ServerAck,
                session_id: 1,
                sequence: 1,
                unack_sequence: 0,
                window: 77,
                fragment: 0,
            }),
            payload: Bytes::new(),
        },
        Instant::now(),
        &mut partial,
    );
    assert!(sessions[&1].established);
    assert_eq!(sessions[&1].remote_window, 77);
    let waker = futures_util::task::noop_waker();
    let mut context = std::task::Context::from_waker(&waker);
    let mut got = Vec::new();
    loop {
        let mut bytes = [0; 8];
        let mut buffer = tokio::io::ReadBuf::new(&mut bytes);
        assert!(matches!(
            state.poll_read(&mut context, &mut buffer),
            std::task::Poll::Ready(Ok(()))
        ));
        got.extend_from_slice(buffer.filled());
        assert_eq!(state.receive_bytes.available_permits(), 8);
        if partial.is_none() {
            break;
        }
        let _ = advance_partial(&mut partial, &mut sessions);
    }
    assert_eq!(got, expected);
    assert_eq!(state.next_receive.load(Ordering::Acquire), 2);
    sessions.get_mut(&1).unwrap().input(
        data(2, Bytes::copy_from_slice(expected)),
        Instant::now(),
        &mut partial,
    );
    let _ = advance_partial(&mut partial, &mut sessions);
    state.close();
    let _ = advance_partial(&mut partial, &mut sessions);
    assert!(partial.is_none());
    assert_eq!(state.receive_bytes.available_permits(), 8);
}
#[tokio::test]
async fn mieru_udp_standard_recovers_first_packet_loss_in_both_directions() {
    let probe = ResourceProbe::default();
    probe
        .scope(async {
            let peer = Peer::with_response_loss(true, true, false);
            let mut configuration = config();
            configuration.handshake_mode = crate::config::MieruHandshake::Standard;
            let node = super::super::MieruOutbound::new(
                &configuration,
                UpstreamPath::proxy(Arc::new(peer.clone())),
                32768,
            )
            .unwrap();
            let context = EstablishContext::with_timeout(Duration::from_secs(10));
            let result = node
                .connect_stream(super::super::tests::session(), &context)
                .await;
            assert!(
                peer.opens.load(Ordering::Relaxed) >= 2,
                "client first OPEN was not retried"
            );
            assert!(
                peer.response_dropped.load(Ordering::Acquire),
                "server first response was not dropped"
            );
            assert!(
                peer.response_transmissions.load(Ordering::Relaxed) >= 2,
                "server OPEN response was not retried"
            );
            let mut stream = result
                .expect("STANDARD SOCKS handshake failed under one loss per direction")
                .io;
            super::super::tests::echo(&mut stream, b"standard double-loss echo").await;
            drop(stream);
            node.shutdown().await;
            drop(node);
            peer.stop().await;
        })
        .await;
    assert!(probe.snapshot().is_idle());
}
#[tokio::test]
async fn mieru_udp_lost_open_reorders_duplicate_data_and_business_packets() {
    let probe = ResourceProbe::default();
    probe
        .scope(async {
            let peer = Peer::new(true, false);
            let node = super::super::MieruOutbound::new(
                &config(),
                UpstreamPath::proxy(Arc::new(peer.clone())),
                32768,
            )
            .unwrap();
            let context = EstablishContext::with_timeout(Duration::from_secs(5));
            let mut stream = node
                .connect_stream(super::super::tests::session(), &context)
                .await
                .unwrap()
                .io;
            let data: Vec<_> = (0..5000).map(|i| (i % 251) as u8).collect();
            tokio::time::timeout(Duration::from_secs(8), async {
                stream.write_all(&data).await.unwrap();
                let mut got = vec![0; data.len()];
                stream.read_exact(&mut got).await.unwrap();
                assert_eq!(got, data);
            })
            .await
            .unwrap();
            assert!(peer.opens.load(Ordering::Relaxed) >= 2);
            let nonces = peer.nonces.lock().unwrap().clone();
            assert_eq!(
                nonces.len(),
                nonces
                    .iter()
                    .collect::<std::collections::HashSet<_>>()
                    .len()
            );
            let request = DatagramRequest::new(DatagramSession::new(
                InboundKind::Socks5,
                "192.0.2.10:1000".parse().unwrap(),
            ));
            let mut packet = node.open_datagram(request, &context).await.unwrap();
            let payload = Bytes::from(vec![9; 1200]);
            let remote = Destination::Ip("198.51.100.1:53".parse().unwrap());
            packet
                .send(Datagram {
                    remote: remote.clone(),
                    payload: payload.clone(),
                    sniffed_domain: None,
                })
                .await
                .unwrap();
            let echoed = tokio::time::timeout(Duration::from_secs(3), packet.receive())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(echoed.payload, payload);
            assert_eq!(echoed.remote, remote);
            packet.close().await.unwrap();
            drop(packet);
            drop(stream);
            node.shutdown().await;
            drop(node);
            peer.stop().await;
        })
        .await;
    assert!(probe.snapshot().is_idle());
}
#[tokio::test]
async fn mieru_udp_stop_releases_unacked_bytes_and_open_deadline() {
    let probe = ResourceProbe::default();
    probe.scope(async{
        let peer=Peer::new(false,true);let node=super::super::MieruOutbound::new(&config(),UpstreamPath::proxy(Arc::new(peer.clone())),32768).unwrap();let context=EstablishContext::with_timeout(Duration::from_secs(5));let mut stream=node.connect_stream(super::super::tests::session(),&context).await.unwrap().io;let data=vec![1;32768];{let writing=stream.write_all(&data);tokio::pin!(writing);tokio::select!{result=&mut writing=>panic!("unacknowledged opening unexpectedly wrote: {result:?}"),()=tokio::time::sleep(Duration::from_millis(20))=>{}}
        tokio::time::timeout(Duration::from_secs(2),node.shutdown()).await.unwrap();assert!(writing.await.is_err());}drop(stream);drop(node);peer.stop().await;
    }).await;
    assert!(probe.snapshot().is_idle());
}
#[tokio::test]
async fn mieru_udp_reorder_unread_and_unacknowledged_credit_are_independent() {
    let cancellation = CancellationToken::new();
    let state = State::new(1, 8, &cancellation, Arc::new(tokio::sync::Notify::new()));
    let mut reliable = Reliable::new(state.clone(), 2);
    let mut partial = None;
    let frame = |sequence, bytes: &'static [u8]| Frame {
        metadata: Metadata::Data(DataMetadata {
            kind: DataKind::ServerData,
            session_id: 1,
            sequence,
            unack_sequence: 0,
            window: 16,
            fragment: 0,
        }),
        payload: Bytes::from_static(bytes),
    };
    reliable.input(frame(1, b"AAAA"), Instant::now(), &mut partial);
    assert_eq!(state.receive_bytes.available_permits(), 8);
    assert_eq!(reliable.reorder_bytes.available_permits(), 4);
    reliable.input(frame(0, b"BBBB"), Instant::now(), &mut partial);
    assert!(reliable.reorder.is_empty());
    assert_eq!(state.receive_bytes.available_permits(), 0);
    assert_eq!(reliable.reorder_bytes.available_permits(), 8);
    assert_eq!(reliable.window(true), 4);
    reliable.input(frame(1, b"wrong"), Instant::now(), &mut partial);
    let mut buffer = [0; 4];
    let mut read = tokio::io::ReadBuf::new(&mut buffer);
    futures_util::future::poll_fn(|cx| state.poll_read(cx, &mut read))
        .await
        .unwrap();
    assert_eq!(buffer, *b"BBBB");
    assert_eq!(state.receive_bytes.available_permits(), 4);
    let mut read = tokio::io::ReadBuf::new(&mut buffer);
    futures_util::future::poll_fn(|cx| state.poll_read(cx, &mut read))
        .await
        .unwrap();
    assert_eq!(buffer, *b"AAAA");
    assert_eq!(state.receive_bytes.available_permits(), 8);
    let permits = Arc::new(tokio::sync::Semaphore::new(8));
    let permit = permits.clone().acquire_many_owned(8).await.unwrap();
    let (done, result) = oneshot::channel();
    reliable.enqueue(
        WriterCommand {
            state: state.clone(),
            data: Bytes::from_static(b"12345678"),
            piggyback: true,
            done,
            _bytes: permit,
        },
        2,
        true,
    );
    while let Some(mut segment) = reliable.pending.pop_front() {
        segment.sent = Some(Instant::now());
        segment.tx_count = 1;
        if let Some(lease) = &segment.lease {
            lease.sent();
        }
        reliable
            .outstanding
            .insert(sequence(segment.metadata), segment);
    }
    result.await.unwrap().unwrap();
    assert_eq!(permits.available_permits(), 0);
    reliable.acknowledge(3, 16, true, Instant::now());
    assert_eq!(permits.available_permits(), 0);
    reliable.acknowledge(3, 16, true, Instant::now());
    reliable.acknowledge(3, 16, true, Instant::now());
    assert_eq!(reliable.outstanding.get(&3).unwrap().ack_count, 3);
    reliable.acknowledge(5, 16, true, Instant::now());
    assert_eq!(permits.available_permits(), 8);
    state.close();
    drop(reliable);
    drop(state);
}
// These tests use the actual reliable writer/output and Close rejection paths.
// Replaced completion receivers own no payload credit and are not cancellation.
struct LookaheadPackets {
    decoder: PacketDecoder,
    frames: Vec<Frame>,
    latest: Option<oneshot::Receiver<io::Result<()>>>,
}
#[async_trait]
impl DatagramTransport for LookaheadPackets {
    fn supports_shared_destinations(&self) -> bool {
        false
    }
    async fn send(&mut self, packet: Datagram) -> Result<(), DispatchError> {
        if let Some(latest) = self.latest.as_mut() {
            assert!(
                matches!(latest.try_recv(), Err(oneshot::error::TryRecvError::Empty)),
                "latest cannot complete before its final physical fragment is sent"
            );
        }
        self.frames.push(
            self.decoder
                .decode_frame(packet.payload, super::super::tcp::now().unwrap())
                .map_err(|_| DispatchError::NotAllowed)?,
        );
        Ok(())
    }
    async fn receive(&mut self) -> Result<Datagram, DispatchError> {
        std::future::pending().await
    }
    async fn close(&mut self) -> Result<(), DispatchError> {
        Ok(())
    }
}
fn lookahead_command(
    state: &Arc<State>,
    credit: &Arc<Semaphore>,
    data: &'static [u8],
) -> (WriterCommand, oneshot::Receiver<io::Result<()>>) {
    let (done, response) = oneshot::channel();
    (
        WriterCommand {
            state: state.clone(),
            data: Bytes::from_static(data),
            piggyback: false,
            done,
            _bytes: credit
                .clone()
                .try_acquire_many_owned(data.len() as u32)
                .unwrap(),
        },
        response,
    )
}

#[tokio::test(start_paused = true)]
async fn mieru_udp_admission_depth4_latest_first_send_covers_older_actual_fifo_fragments() {
    let shared = Shared::output_test_shared(CancellationToken::new());
    let state = State::new_for_business(
        7,
        32768,
        super::super::tcp::Business::UdpAssociate,
        &shared.cancel,
        shared.activity.clone(),
    );
    state.opened.store(true, Ordering::Release);
    shared.sessions.lock().unwrap().insert(7, state.clone());
    let credit = Arc::new(Semaphore::new(32768));
    let (writer, mut commands) = mpsc::channel(2);
    assert_eq!(writer.max_capacity(), 2);
    assert_eq!(OUTPUT_QUANTUM, 8);
    const DATA: [&[u8]; 4] = [&[b'A'; 1214], &[b'B'; 1214], &[b'C'; 1214], &[b'D'; 1214]];
    let mut sessions = BTreeMap::new();
    let mut latest = None;
    for data in DATA {
        let (command, completion) = lookahead_command(&state, &credit, data);
        writer.try_send(command).unwrap();
        latest = Some(completion); // Drop old witnesses, never their byte permits.
        if writer.capacity() == 0 {
            for _ in 0..2 {
                input_command(
                    commands.try_recv().unwrap(),
                    &mut sessions,
                    656,
                    1312,
                    false,
                );
            }
        }
    }
    assert!(commands.try_recv().is_err());
    let reliable = sessions.get_mut(&7).unwrap();
    reliable.established = true;
    let key = crypto::derive_packet_key(
        "vole",
        "fixture-password",
        super::super::tcp::now().unwrap(),
    );
    let mut encoder = PacketEncoder::new(&key, false).unwrap();
    let mut packets = LookaheadPackets {
        decoder: PacketDecoder::new(&key, false).unwrap(),
        frames: Vec::new(),
        latest,
    };
    let pattern =
        EffectivePattern::compile(None, super::super::pattern::HostProfile::capture(), "vole")
            .unwrap();
    let peer = Destination::Ip("192.0.2.1:2000".parse().unwrap());
    let mut patterned = PacketPattern {
        pattern: &pattern,
        nonce: NonceState::new(),
        wire_budget: usize::from(MTU),
        remaining: OUTPUT_QUANTUM,
        truncated: false,
    };
    assert!(
        output(
            &mut packets,
            &peer,
            &mut encoder,
            "vole",
            &shared,
            &mut patterned,
            reliable,
            true,
            &mut Vec::new()
        )
        .await
        .unwrap()
    );
    assert_eq!(packets.frames.len(), OUTPUT_QUANTUM);
    assert_eq!(patterned.remaining, 0);
    packets
        .latest
        .as_mut()
        .unwrap()
        .try_recv()
        .unwrap()
        .unwrap();
    let mut payload = Vec::new();
    for (sequence, frame) in packets.frames.iter().enumerate() {
        assert!(matches!(frame.metadata, Metadata::Data(meta)
            if meta.session_id == 7 && meta.sequence == sequence as u32 && meta.fragment == (1 - sequence % 2) as u8));
        payload.extend_from_slice(&frame.payload);
    }
    assert_eq!(payload, DATA.concat());
    assert_eq!(
        credit.available_permits(),
        32768 - 4 * 1214,
        "first-send does not release ACK-owned credit"
    );
    reliable.acknowledge(8, 16, false, Instant::now());
    assert_eq!(credit.available_permits(), 32768);
    state.close();
}
#[tokio::test(start_paused = true)]
async fn mieru_udp_admission_depth4_deferred_close_rejects_latest_without_immediate_state_cancel() {
    let shared = Shared::output_test_shared(CancellationToken::new());
    let state = State::new_for_business(
        7,
        8,
        super::super::tcp::Business::UdpAssociate,
        &shared.cancel,
        shared.activity.clone(),
    );
    state.opened.store(true, Ordering::Release);
    shared.sessions.lock().unwrap().insert(7, state.clone());
    let credit = Arc::new(Semaphore::new(32));
    let (first, older) = lookahead_command(&state, &credit, b"AAAA");
    let (second, second_done) = lookahead_command(&state, &credit, b"BBBB");
    let (third, third_done) = lookahead_command(&state, &credit, b"CCCC");
    let (fourth, mut latest) = lookahead_command(&state, &credit, b"DDDD");
    drop((older, second_done, third_done));
    let mut sessions = BTreeMap::new();
    input_command(first, &mut sessions, 2, 4, false);
    let mut partial = None;
    state
        .deliver(Bytes::from_static(b"12345678"))
        .await
        .unwrap();
    let reliable = sessions.get_mut(&7).unwrap();
    reliable.established = true;
    reliable.input(
        Frame {
            metadata: Metadata::Data(DataMetadata {
                kind: DataKind::ServerData,
                session_id: 7,
                sequence: 0,
                unack_sequence: 0,
                window: 16,
                fragment: 0,
            }),
            payload: Bytes::from_static(b"tail"),
        },
        Instant::now(),
        &mut partial,
    );
    assert_eq!(
        reliable.reorder.len(),
        1,
        "application credit forces the accepted tail to remain"
    );
    let key = crypto::derive_packet_key(
        "vole",
        "fixture-password",
        super::super::tcp::now().unwrap(),
    );
    let mut encoder = PacketEncoder::new(&key, false).unwrap();
    let mut decoder = PacketDecoder::new(&key, false).unwrap();
    let mut packets = LookaheadPackets {
        decoder: PacketDecoder::new(&key, false).unwrap(),
        frames: Vec::new(),
        latest: None,
    };
    let pattern =
        EffectivePattern::compile(None, super::super::pattern::HostProfile::capture(), "vole")
            .unwrap();
    let peer = Destination::Ip("192.0.2.1:2000".parse().unwrap());
    let mut patterned = PacketPattern {
        pattern: &pattern,
        nonce: NonceState::new(),
        wire_budget: usize::from(MTU),
        remaining: OUTPUT_QUANTUM,
        truncated: false,
    };
    let mut wire = Vec::new();
    PacketEncoder::new(&key, false)
        .unwrap()
        .encode_frame(
            Metadata::Session(SessionMetadata {
                kind: SessionKind::CloseRequest,
                session_id: 7,
                sequence: 1,
                status: 0,
            }),
            &[],
            Padding {
                prefix: &[],
                suffix: &[],
            },
            rand::random(),
            super::super::tcp::now().unwrap(),
            &mut wire,
        )
        .unwrap();
    assert!(
        input_packet(
            Datagram {
                remote: peer.clone(),
                payload: Bytes::from(wire),
                sniffed_domain: None
            },
            &mut packets,
            &peer,
            DatagramBudget::new(MTU, MTU),
            &mut encoder,
            &mut decoder,
            "vole",
            &shared,
            &mut patterned,
            &mut sessions,
            &mut partial,
            &mut Vec::new(),
            &mut CloseRetries::default(),
            super::super::tcp::now().unwrap(),
        )
        .await
        .unwrap()
    );
    assert_eq!(sessions[&7].remote_close, Some(false));
    assert_eq!(sessions[&7].reorder.len(), 1);
    assert!(
        !state.cancel.is_cancelled(),
        "Close defers State.finish until the accepted tail is delivered"
    );
    assert!(sessions[&7].pending.is_empty());
    assert!(matches!(
        latest.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    input_command(second, &mut sessions, 2, 4, false);
    input_command(third, &mut sessions, 2, 4, false);
    assert!(matches!(
        latest.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    input_command(fourth, &mut sessions, 2, 4, false);
    assert!(
        matches!(latest.try_recv().unwrap(), Err(error) if error.kind() == io::ErrorKind::BrokenPipe)
    );
    assert!(
        !state.cancel.is_cancelled(),
        "the retained latest itself propagates this rejection"
    );
    assert_eq!(credit.available_permits(), 32);
    state.close();
}

// Two business SIDs deliberately use the same output owner, wire codec and
// byte credit. Eligibility must come from each State, not Shared's creator.
struct QualifiedRtoPackets {
    inner: LookaheadPackets,
    delay: Duration,
    fail: bool,
}
#[async_trait]
impl DatagramTransport for QualifiedRtoPackets {
    fn supports_shared_destinations(&self) -> bool {
        false
    }
    async fn send(&mut self, packet: Datagram) -> Result<(), DispatchError> {
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        if self.fail {
            return Err(DispatchError::ConnectionRefused);
        }
        self.inner.send(packet).await
    }
    async fn receive(&mut self) -> Result<Datagram, DispatchError> {
        std::future::pending().await
    }
    async fn close(&mut self) -> Result<(), DispatchError> {
        Ok(())
    }
}
struct QualifiedRtoFixture {
    shared: Arc<Shared>,
    credit: Arc<Semaphore>,
    encoder: PacketEncoder,
    ack_encoder: PacketEncoder,
    ack_decoder: PacketDecoder,
    packets: QualifiedRtoPackets,
    pattern: EffectivePattern,
    wire: Vec<u8>,
}
impl QualifiedRtoFixture {
    fn new() -> Self {
        let key = crypto::derive_packet_key(
            "vole",
            "fixture-password",
            super::super::tcp::now().unwrap(),
        );
        Self {
            shared: Shared::output_test_shared(CancellationToken::new()),
            credit: Arc::new(Semaphore::new(64)),
            encoder: PacketEncoder::new(&key, false).unwrap(),
            ack_encoder: PacketEncoder::new(&key, false).unwrap(),
            ack_decoder: PacketDecoder::new(&key, false).unwrap(),
            packets: QualifiedRtoPackets {
                inner: LookaheadPackets {
                    decoder: PacketDecoder::new(&key, false).unwrap(),
                    frames: Vec::new(),
                    latest: None,
                },
                delay: Duration::ZERO,
                fail: false,
            },
            pattern: EffectivePattern::compile(
                None,
                super::super::pattern::HostProfile::capture(),
                "vole",
            )
            .unwrap(),
            wire: Vec::new(),
        }
    }
    fn session(&self, id: u32, business: super::super::tcp::Business, rtt: Duration) -> Reliable {
        let state = State::new_for_business(
            id,
            64,
            business,
            &self.shared.cancel,
            self.shared.activity.clone(),
        );
        state.opened.store(true, Ordering::Release);
        self.shared
            .sessions
            .lock()
            .unwrap()
            .insert(id, state.clone());
        let mut reliable = Reliable::new(state, 1312);
        reliable.established = true;
        reliable.heartbeat_interval = Duration::from_secs(30);
        reliable.heartbeat = Instant::now() + reliable.heartbeat_interval;
        reliable.rtt.update(rtt);
        reliable
    }
    fn enqueue(
        &self,
        reliable: &mut Reliable,
        data: &'static [u8],
        chunk: usize,
    ) -> oneshot::Receiver<io::Result<()>> {
        let (command, done) = lookahead_command(&reliable.state, &self.credit, data);
        reliable.enqueue(command, chunk, false);
        done
    }
    fn ack(&mut self, reliable: &mut Reliable, unack: u32, nonce: u8) {
        timeout_epoch_codec_ack(
            reliable,
            &mut self.ack_encoder,
            &mut self.ack_decoder,
            unack,
            nonce,
        );
    }
    async fn output(&mut self, reliable: &mut Reliable) -> io::Result<bool> {
        let mut pattern = PacketPattern {
            pattern: &self.pattern,
            nonce: NonceState::new(),
            wire_budget: MTU.into(),
            remaining: OUTPUT_QUANTUM,
            truncated: false,
        };
        output(
            &mut self.packets,
            &Destination::Ip("192.0.2.1:2000".parse().unwrap()),
            &mut self.encoder,
            "vole",
            &self.shared,
            &mut pattern,
            reliable,
            true,
            &mut self.wire,
        )
        .await
    }
}

#[tokio::test(start_paused = true)]
async fn mieru_udp_saved_rto_qualifies_each_business_with_live_tcp_control() {
    let probe = ResourceProbe::default();
    probe
        .scope(async {
            for (initial, sample, rises) in [(100, 1000, true), (1000, 800, false)] {
                let mut fixture = QualifiedRtoFixture::new();
                let mut udp = fixture.session(
                    7,
                    super::super::tcp::Business::UdpAssociate,
                    Duration::from_millis(initial),
                );
                let mut tcp = fixture.session(
                    9,
                    super::super::tcp::Business::TcpConnect,
                    Duration::from_millis(initial),
                );
                let mut completions = [
                    fixture.enqueue(&mut udp, b"A", 1312),
                    fixture.enqueue(&mut udp, b"B", 1312),
                    fixture.enqueue(&mut tcp, b"A", 1312),
                    fixture.enqueue(&mut tcp, b"B", 1312),
                ];
                assert!(fixture.output(&mut udp).await.unwrap());
                assert!(fixture.output(&mut tcp).await.unwrap());
                for done in &mut completions {
                    done.try_recv().unwrap().unwrap();
                }
                let sent = udp.outstanding[&1].sent.unwrap();
                assert_eq!(tcp.outstanding[&1].sent, Some(sent));
                let frozen = udp.outstanding[&1].timeout_nanos;
                assert!(frozen > 0);
                assert!(
                    tcp.outstanding
                        .values()
                        .all(|segment| segment.timeout_nanos == 0)
                );
                tokio::time::advance(FIRST_CHECK).await;
                assert!(fixture.output(&mut udp).await.unwrap());
                assert!(fixture.output(&mut tcp).await.unwrap());
                assert!(udp.first_check.is_none() && tcp.first_check.is_none());
                assert_eq!(fixture.packets.inner.frames.len(), 4);
                tokio::time::advance(sent + Duration::from_millis(sample) - Instant::now()).await;
                fixture.ack(&mut udp, 1, 1);
                fixture.ack(&mut tcp, 1, 2);
                assert_eq!(fixture.credit.available_permits(), 62);
                assert_eq!(udp.outstanding.len(), 1);
                assert_eq!(tcp.outstanding.len(), 1);
                assert_eq!(udp.rtt.rto(), tcp.rtt.rto());
                let frozen_due = sent + Duration::from_nanos(frozen);
                let live_due = sent + tcp.rtt.retransmit_delay(1);
                assert_eq!(live_due > frozen_due, rises);
                assert_eq!(udp.outstanding[&1].timeout_nanos, frozen);
                assert_eq!(udp.next_deadline(Instant::now()), frozen_due);
                assert_eq!(tcp.next_deadline(Instant::now()), live_due);
                let earlier = frozen_due.min(live_due).max(Instant::now());
                assert!(earlier < frozen_due.max(live_due));
                tokio::time::advance(earlier - Instant::now()).await;
                assert!(fixture.output(&mut udp).await.unwrap());
                assert!(fixture.output(&mut tcp).await.unwrap());
                assert_eq!(udp.outstanding[&1].tx_count, if rises { 2 } else { 1 });
                assert_eq!(tcp.outstanding[&1].tx_count, if rises { 1 } else { 2 });
                assert_eq!(fixture.packets.inner.frames.len(), 5);
                tokio::time::advance(frozen_due.max(live_due) - Instant::now()).await;
                assert!(fixture.output(&mut udp).await.unwrap());
                assert!(fixture.output(&mut tcp).await.unwrap());
                assert_eq!(udp.outstanding[&1].tx_count, 2);
                assert_eq!(tcp.outstanding[&1].tx_count, 2);
                assert_eq!(fixture.packets.inner.frames.len(), 6);
                let mut retry_ids: Vec<_> = fixture.packets.inner.frames[4..]
                    .iter()
                    .map(|frame| {
                        assert!(matches!(frame.metadata, Metadata::Data(meta)
                    if meta.kind == DataKind::ClientData && meta.sequence == 1));
                        assert_eq!(frame.payload.as_ref(), b"B");
                        session_id(frame.metadata)
                    })
                    .collect();
                retry_ids.sort_unstable();
                assert_eq!(retry_ids, [7, 9]);
                fixture.ack(&mut udp, 2, 3);
                fixture.ack(&mut tcp, 2, 4);
                assert_eq!(fixture.credit.available_permits(), 64);
                fixture.shared.cancel.cancel();
                udp.state.close();
                tcp.state.close();
                fixture.shared.sessions.lock().unwrap().clear();
                drop((udp, tcp));
            }
        })
        .await;
    assert!(probe.snapshot().is_idle());
}

#[tokio::test(start_paused = true)]
async fn mieru_udp_saved_rto_publishes_only_success_and_keeps_fast_retry_leases() {
    let probe = ResourceProbe::default();
    probe.scope(async {
        let mut fixture = QualifiedRtoFixture::new();
        let mut failed = fixture.session(11, super::super::tcp::Business::UdpAssociate, Duration::from_secs(1));
        let mut failed_done = fixture.enqueue(&mut failed, b"X", 1);
        let heartbeat = failed.heartbeat;
        fixture.packets.fail = true;
        fixture.packets.delay = Duration::from_millis(13);
        assert!(fixture.output(&mut failed).await.is_err());
        assert!(failed.outstanding.is_empty());
        assert!(fixture.packets.inner.frames.is_empty());
        assert_eq!(failed.heartbeat, heartbeat);
        assert!(failed_done.try_recv().unwrap().is_err());
        assert_eq!(fixture.credit.available_permits(), 64);
        failed.state.close();
        fixture.shared.sessions.lock().unwrap().remove(&11);
        drop(failed);

        fixture.packets.fail = false;
        fixture.packets.delay = Duration::ZERO;
        let mut reliable = fixture.session(7, super::super::tcp::Business::UdpAssociate, Duration::from_secs(1));
        let mut done = fixture.enqueue(&mut reliable, b"AB", 1);
        assert!(fixture.output(&mut reliable).await.unwrap());
        done.try_recv().unwrap().unwrap();
        assert_eq!(fixture.packets.inner.frames.len(), 2);
        let sent = reliable.outstanding[&1].sent.unwrap();
        let first_timeout = reliable.outstanding[&1].timeout_nanos;
        tokio::time::advance(FIRST_CHECK).await;
        assert!(fixture.output(&mut reliable).await.unwrap());
        assert!(reliable.first_check.is_none());
        tokio::time::advance(sent + Duration::from_millis(800) - Instant::now()).await;
        fixture.ack(&mut reliable, 1, 1);
        let rto = reliable.rtt.rto();
        assert_eq!(fixture.credit.available_permits(), 62, "the retained tail owns the whole fragmented write");
        assert_eq!(reliable.outstanding[&1].timeout_nanos, first_timeout);
        fixture.ack(&mut reliable, 1, 2);
        fixture.ack(&mut reliable, 1, 3);
        assert_eq!(reliable.rtt.rto(), rto);
        assert_eq!(reliable.outstanding[&1].ack_count, 3);
        assert!(Instant::now() < sent + Duration::from_nanos(first_timeout));
        assert_eq!(reliable.next_deadline(Instant::now()), Instant::now());
        let old = &reliable.outstanding[&1];
        let previous = (old.sent, old.timeout_nanos, old.tx_count, old.ack_count);
        let heartbeat = reliable.heartbeat;
        fixture.packets.delay = Duration::from_millis(13);
        fixture.packets.fail = true;
        assert!(fixture.output(&mut reliable).await.is_err());
        let old = &reliable.outstanding[&1];
        assert_eq!((old.sent, old.timeout_nanos, old.tx_count, old.ack_count), previous);
        assert_eq!(reliable.heartbeat, heartbeat);
        assert_eq!(fixture.packets.inner.frames.len(), 2);
        assert_eq!(fixture.credit.available_permits(), 62);
        fixture.packets.fail = false;
        let before_send = Instant::now();
        let refreshed = reliable.rtt.retransmit_delay(2);
        assert_ne!(refreshed, Duration::from_nanos(first_timeout));
        assert!(fixture.output(&mut reliable).await.unwrap());
        let retried = &reliable.outstanding[&1];
        assert_eq!(retried.sent, Some(Instant::now()));
        assert!(retried.sent.unwrap() >= before_send + Duration::from_millis(13));
        assert_eq!(Duration::from_nanos(retried.timeout_nanos), refreshed);
        assert_eq!((retried.tx_count, retried.ack_count), (2, 0));
        assert!(reliable.timeout_epoch.is_none(), "fast-only must remain loss, not timeout");
        assert_eq!(fixture.packets.inner.frames.len(), 3);
        let frame = fixture.packets.inner.frames.last().unwrap();
        assert!(matches!(frame.metadata, Metadata::Data(meta)
            if meta.kind == DataKind::ClientData && meta.session_id == 7 && meta.sequence == 1 && meta.fragment == 0));
        assert_eq!(frame.payload.as_ref(), b"B");
        assert_eq!(fixture.credit.available_permits(), 62);
        fixture.ack(&mut reliable, 2, 4);
        assert!(reliable.outstanding.is_empty());
        assert_eq!(fixture.credit.available_permits(), 64);
        fixture.shared.cancel.cancel(); reliable.state.close();
        fixture.shared.sessions.lock().unwrap().clear();
        drop(reliable);
    }).await;
    assert!(probe.snapshot().is_idle());
}

fn timeout_epoch_codec_ack(
    reliable: &mut Reliable,
    encoder: &mut PacketEncoder,
    decoder: &mut PacketDecoder,
    unack: u32,
    nonce: u8,
) {
    let mut wire = Vec::new();
    encoder
        .encode_frame(
            Metadata::Data(DataMetadata {
                kind: DataKind::ServerAck,
                session_id: reliable.state.id,
                sequence: 0,
                unack_sequence: unack,
                window: 4096,
                fragment: 0,
            }),
            &[],
            Padding {
                prefix: &[],
                suffix: &[],
            },
            [nonce; 24],
            super::super::tcp::now().unwrap(),
            &mut wire,
        )
        .unwrap();
    let frame = decoder
        .decode_frame(Bytes::from(wire), super::super::tcp::now().unwrap())
        .unwrap();
    reliable.input(frame, Instant::now(), &mut None);
}

#[tokio::test(start_paused = true)]
async fn mieru_udp_timeout_epoch_preserves_cross_slice_ack_growth_and_repeated_loss() {
    let probe = ResourceProbe::default();
    probe
        .scope(async {
            let shared = Shared::output_test_shared(CancellationToken::new());
            let state = State::new_for_business(
                7,
                64,
                super::super::tcp::Business::UdpAssociate,
                &shared.cancel,
                shared.activity.clone(),
            );
            state.opened.store(true, Ordering::Release);
            shared.sessions.lock().unwrap().insert(7, state.clone());
            let credit = Arc::new(Semaphore::new(64));
            let mut reliable = Reliable::new(state.clone(), 1312);
            reliable.established = true;
            reliable.rtt.update(Duration::from_nanos(100_000_015));
            let delay = Duration::from_nanos(451_500_064);
            assert_eq!(reliable.rtt.retransmit_delay(1), delay);
            let (command, mut completion) = lookahead_command(&state, &credit, b"ABCDEFGHIJKLMNOP");
            reliable.enqueue(command, 1, false);
            let pattern = EffectivePattern::compile(
                None,
                super::super::pattern::HostProfile::capture(),
                "vole",
            )
            .unwrap();
            let mut patterned = PacketPattern {
                pattern: &pattern,
                nonce: NonceState::new(),
                wire_budget: MTU.into(),
                remaining: OUTPUT_QUANTUM,
                truncated: false,
            };
            let key = crypto::derive_packet_key(
                "vole",
                "fixture-password",
                super::super::tcp::now().unwrap(),
            );
            let mut encoder = PacketEncoder::new(&key, false).unwrap();
            let mut packets = LookaheadPackets {
                decoder: PacketDecoder::new(&key, false).unwrap(),
                frames: Vec::new(),
                latest: None,
            };
            let mut ack_encoder = PacketEncoder::new(&key, false).unwrap();
            let mut ack_decoder = PacketDecoder::new(&key, false).unwrap();
            let peer = Destination::Ip("192.0.2.1:2000".parse().unwrap());
            let mut wire = Vec::new();
            for expected in [8, 16] {
                patterned.remaining = OUTPUT_QUANTUM;
                patterned.truncated = false;
                assert!(
                    output(
                        &mut packets,
                        &peer,
                        &mut encoder,
                        "vole",
                        &shared,
                        &mut patterned,
                        &mut reliable,
                        true,
                        &mut wire
                    )
                    .await
                    .unwrap()
                );
                assert_eq!(packets.frames.len(), expected);
            }
            completion.try_recv().unwrap().unwrap();
            assert_eq!(reliable.outstanding.len(), 16);
            assert_eq!(credit.available_permits(), 48);
            let first_sent = reliable.outstanding[&0].sent.unwrap();
            let sent_delay = Duration::from_nanos(reliable.outstanding[&0].timeout_nanos);
            assert_eq!(sent_delay, delay);
            tokio::time::advance(first_sent + sent_delay - Instant::now()).await;
            patterned.remaining = OUTPUT_QUANTUM;
            patterned.truncated = false;
            assert!(
                output(
                    &mut packets,
                    &peer,
                    &mut encoder,
                    "vole",
                    &shared,
                    &mut patterned,
                    &mut reliable,
                    true,
                    &mut wire
                )
                .await
                .unwrap()
            );
            assert_eq!(packets.frames.len(), 24);
            assert_eq!(patterned.remaining, 0);
            assert!(patterned.truncated);
            assert_eq!(reliable.cubic.window(), 16);
            let epoch_send = Instant::now();
            timeout_epoch_codec_ack(&mut reliable, &mut ack_encoder, &mut ack_decoder, 8, 1);
            assert_eq!(reliable.outstanding.len(), 8);
            assert_eq!(reliable.cubic.window(), 24);
            assert_eq!(
                credit.available_permits(),
                48,
                "the unacked tail still owns the whole write"
            );
            patterned.remaining = OUTPUT_QUANTUM;
            patterned.truncated = false;
            assert!(
                output(
                    &mut packets,
                    &peer,
                    &mut encoder,
                    "vole",
                    &shared,
                    &mut patterned,
                    &mut reliable,
                    true,
                    &mut wire
                )
                .await
                .unwrap()
            );
            assert_eq!(packets.frames.len(), 32);
            // Declared oracle: DD resets again to 16; the old-flight continuation
            // must retain the eight real ACK increments, not emulate CUBIC math.
            assert_eq!(reliable.cubic.window(), 24);
            assert!(
                reliable
                    .outstanding
                    .values()
                    .all(|s| s.tx_count == 2 && s.sent == Some(epoch_send))
            );
            let retried = &reliable.outstanding[&8];
            let repeated_due = retried.sent.unwrap() + Duration::from_nanos(retried.timeout_nanos);
            assert!(
                reliable
                    .outstanding
                    .values()
                    .all(|segment| segment.timeout_nanos > 0
                        && segment.sent.unwrap() + Duration::from_nanos(segment.timeout_nanos)
                            == repeated_due)
            );
            tokio::time::advance(repeated_due - Instant::now()).await;
            patterned.remaining = OUTPUT_QUANTUM;
            patterned.truncated = false;
            assert!(
                output(
                    &mut packets,
                    &peer,
                    &mut encoder,
                    "vole",
                    &shared,
                    &mut patterned,
                    &mut reliable,
                    true,
                    &mut wire
                )
                .await
                .unwrap()
            );
            assert_eq!(packets.frames.len(), 40);
            assert_eq!(
                reliable.cubic.window(),
                16,
                "a genuinely repeated timeout still resets"
            );
            assert!(
                reliable
                    .outstanding
                    .values()
                    .all(|s| s.tx_count == 3 && s.sent == Some(repeated_due))
            );
            for (index, frame) in packets.frames.iter().enumerate() {
                let expected_sequence = match index {
                    0..=15 => index,
                    16..=23 => index - 16,
                    24..=31 => index - 16,
                    _ => index - 24,
                };
                assert!(matches!(frame.metadata, Metadata::Data(meta)
                if meta.kind == DataKind::ClientData && meta.session_id == 7
                && meta.sequence == expected_sequence as u32
                && meta.fragment == 15 - expected_sequence as u8));
                assert_eq!(
                    frame.payload.as_ref(),
                    &b"ABCDEFGHIJKLMNOP"[expected_sequence..expected_sequence + 1]
                );
            }
            timeout_epoch_codec_ack(&mut reliable, &mut ack_encoder, &mut ack_decoder, 16, 2);
            assert!(reliable.outstanding.is_empty());
            assert_eq!(credit.available_permits(), 64);
            shared.cancel.cancel();
            state.close();
            shared.sessions.lock().unwrap().clear();
            drop((reliable, state));
        })
        .await;
    assert!(probe.snapshot().is_idle());
}

#[tokio::test(start_paused = true)]
async fn mieru_udp_timeout_epoch_keeps_timeout_priority_fast_loss_and_stop_ownership() {
    let probe = ResourceProbe::default();
    probe
        .scope(async {
            let shared = Shared::output_test_shared(CancellationToken::new());
            let state = State::new_for_business(
                7,
                64,
                super::super::tcp::Business::UdpAssociate,
                &shared.cancel,
                shared.activity.clone(),
            );
            state.opened.store(true, Ordering::Release);
            shared.sessions.lock().unwrap().insert(7, state.clone());
            let credit = Arc::new(Semaphore::new(64));
            let mut reliable = Reliable::new(state.clone(), 1312);
            reliable.established = true;
            reliable.rtt.update(Duration::from_nanos(100_000_015));
            let delay = Duration::from_nanos(451_500_064);
            assert_eq!(reliable.rtt.retransmit_delay(1), delay);
            let (command, mut completion) = lookahead_command(&state, &credit, b"ABC");
            reliable.enqueue(command, 1, false);
            let pattern = EffectivePattern::compile(
                None,
                super::super::pattern::HostProfile::capture(),
                "vole",
            )
            .unwrap();
            let mut patterned = PacketPattern {
                pattern: &pattern,
                nonce: NonceState::new(),
                wire_budget: MTU.into(),
                remaining: OUTPUT_QUANTUM,
                truncated: false,
            };
            let key = crypto::derive_packet_key(
                "vole",
                "fixture-password",
                super::super::tcp::now().unwrap(),
            );
            let mut encoder = PacketEncoder::new(&key, false).unwrap();
            let mut packets = LookaheadPackets {
                decoder: PacketDecoder::new(&key, false).unwrap(),
                frames: Vec::new(),
                latest: None,
            };
            let mut ack_encoder = PacketEncoder::new(&key, false).unwrap();
            let mut ack_decoder = PacketDecoder::new(&key, false).unwrap();
            let peer = Destination::Ip("192.0.2.1:2000".parse().unwrap());
            let mut wire = Vec::new();
            assert!(
                output(
                    &mut packets,
                    &peer,
                    &mut encoder,
                    "vole",
                    &shared,
                    &mut patterned,
                    &mut reliable,
                    true,
                    &mut wire
                )
                .await
                .unwrap()
            );
            completion.try_recv().unwrap().unwrap();
            assert_eq!(packets.frames.len(), 3);
            let first_sent = reliable.outstanding[&0].sent.unwrap();
            let sent_delay = Duration::from_nanos(reliable.outstanding[&0].timeout_nanos);
            assert_eq!(sent_delay, delay);
            tokio::time::advance(first_sent + sent_delay - Instant::now()).await;
            // Seven earlier sends of the shared TX8 can leave this SID one slot.
            patterned.remaining = 1;
            patterned.truncated = false;
            assert!(
                output(
                    &mut packets,
                    &peer,
                    &mut encoder,
                    "vole",
                    &shared,
                    &mut patterned,
                    &mut reliable,
                    true,
                    &mut wire
                )
                .await
                .unwrap()
            );
            assert_eq!(packets.frames.len(), 4);
            assert!(patterned.truncated);
            for nonce in 1..=3 {
                timeout_epoch_codec_ack(
                    &mut reliable,
                    &mut ack_encoder,
                    &mut ack_decoder,
                    1,
                    nonce,
                );
            }
            assert_eq!(reliable.cubic.window(), 17);
            assert_eq!(reliable.outstanding[&1].ack_count, 3);
            patterned.remaining = OUTPUT_QUANTUM;
            patterned.truncated = false;
            assert!(
                output(
                    &mut packets,
                    &peer,
                    &mut encoder,
                    "vole",
                    &shared,
                    &mut patterned,
                    &mut reliable,
                    true,
                    &mut wire
                )
                .await
                .unwrap()
            );
            assert_eq!(packets.frames.len(), 6);
            assert_eq!(patterned.remaining, 6);
            // The old timeout on seq2 keeps priority over fast seq1 even when
            // its repeated timeout response is coalesced; do not call OnLoss.
            assert_eq!(reliable.cubic.window(), 17);
            for (frame, sequence) in packets.frames[4..].iter().zip([1, 2]) {
                assert!(matches!(frame.metadata, Metadata::Data(meta)
                if meta.kind == DataKind::ClientData && meta.sequence == sequence));
                assert_eq!(reliable.outstanding[&sequence].tx_count, 2);
            }
            assert_eq!(credit.available_permits(), 61);
            timeout_epoch_codec_ack(&mut reliable, &mut ack_encoder, &mut ack_decoder, 3, 4);
            assert_eq!(reliable.cubic.window(), 19);
            assert_eq!(credit.available_permits(), 64);
            let (command, mut done) = lookahead_command(&state, &credit, b"D");
            reliable.enqueue(command, 1, false);
            patterned.remaining = OUTPUT_QUANTUM;
            patterned.truncated = false;
            assert!(
                output(
                    &mut packets,
                    &peer,
                    &mut encoder,
                    "vole",
                    &shared,
                    &mut patterned,
                    &mut reliable,
                    true,
                    &mut wire
                )
                .await
                .unwrap()
            );
            done.try_recv().unwrap().unwrap();
            for nonce in 5..=7 {
                timeout_epoch_codec_ack(
                    &mut reliable,
                    &mut ack_encoder,
                    &mut ack_decoder,
                    3,
                    nonce,
                );
            }
            tokio::time::advance(Duration::from_millis(1)).await;
            assert!(
                Instant::now()
                    < reliable.outstanding[&3].sent.unwrap() + reliable.rtt.retransmit_delay(1)
            );
            patterned.remaining = OUTPUT_QUANTUM;
            patterned.truncated = false;
            assert!(
                output(
                    &mut packets,
                    &peer,
                    &mut encoder,
                    "vole",
                    &shared,
                    &mut patterned,
                    &mut reliable,
                    true,
                    &mut wire
                )
                .await
                .unwrap()
            );
            assert_eq!(packets.frames.len(), 8);
            assert_eq!(reliable.outstanding[&3].tx_count, 2);
            assert_eq!(reliable.cubic.window(), 16);
            timeout_epoch_codec_ack(&mut reliable, &mut ack_encoder, &mut ack_decoder, 4, 8);
            assert_eq!(
                reliable.cubic.window(),
                16,
                "fast-only retains loss recovery; a timeout reset would ACK-grow to 17"
            );
            let (command, mut done) = lookahead_command(&state, &credit, b"E");
            reliable.enqueue(command, 1, false);
            patterned.remaining = OUTPUT_QUANTUM;
            patterned.truncated = false;
            assert!(
                output(
                    &mut packets,
                    &peer,
                    &mut encoder,
                    "vole",
                    &shared,
                    &mut patterned,
                    &mut reliable,
                    true,
                    &mut wire
                )
                .await
                .unwrap()
            );
            done.try_recv().unwrap().unwrap();
            assert_eq!(credit.available_permits(), 63);
            assert_eq!(reliable.outstanding.len(), 1);
            shared.cancel.cancel();
            state.close();
            drop(reliable);
            shared.sessions.lock().unwrap().clear();
            assert_eq!(credit.available_permits(), 64);
            drop(state);
        })
        .await;
    assert!(probe.snapshot().is_idle());
}

#[tokio::test(start_paused = true)]
async fn mieru_udp_send_credit96_two_sids_keep_fragment_leases_until_their_acks() {
    let probe = ResourceProbe::default();
    probe.scope(async {
        let shared = Shared::output_test_shared(CancellationToken::new());
        let credit = Arc::new(Semaphore::new(98304));
        let (writer, mut commands) = mpsc::channel(2);
        let mut states = Vec::new();
        let mut completions = Vec::new();
        for (id, data) in [(7, &[b'A'; 32768][..]), (8, &[b'B'; 32768][..])] {
            let state = State::new_for_business(
                id, 32768, super::super::tcp::Business::UdpAssociate,
                &shared.cancel, shared.activity.clone(),
            );
            state.opened.store(true, Ordering::Release);
            shared.sessions.lock().unwrap().insert(id, state.clone());
            let (command, done) = lookahead_command(&state, &credit, data);
            writer.try_send(command).unwrap();
            states.push(state);
            completions.push(done);
        }
        assert_eq!(credit.available_permits(), 32768);
        assert_eq!(writer.max_capacity(), 2);
        let pattern = EffectivePattern::compile(
            None, super::super::pattern::HostProfile::capture(), "vole",
        ).unwrap();
        let chunk = pattern.plaintext_fragment_limit(MieruTransport::Udp, MTU.into()).unwrap();
        let fragments = 32768_usize.div_ceil(chunk);
        assert!(fragments > 16 && fragments <= 32);
        let mut sessions = BTreeMap::new();
        for _ in 0..2 {
            input_command(commands.try_recv().unwrap(), &mut sessions, chunk, 1312, false);
        }
        for reliable in sessions.values_mut() {
            reliable.established = true;
        }
        let key = crypto::derive_packet_key("vole", "fixture-password", super::super::tcp::now().unwrap());
        let mut encoder = PacketEncoder::new(&key, false).unwrap();
        let mut packets = LookaheadPackets {
            decoder: PacketDecoder::new(&key, false).unwrap(),
            frames: Vec::new(), latest: None,
        };
        let peer = Destination::Ip("192.0.2.1:2000".parse().unwrap());
        let mut patterned = PacketPattern {
            pattern: &pattern, nonce: NonceState::new(), wire_budget: MTU.into(),
            remaining: OUTPUT_QUANTUM, truncated: false,
        };
        let mut buffer = Vec::new();
        for _ in 0..2 {
            for id in [7, 8] {
                patterned.remaining = OUTPUT_QUANTUM;
                patterned.truncated = false;
                let before = packets.frames.len();
                assert!(output(&mut packets, &peer, &mut encoder, "vole", &shared,
                    &mut patterned, sessions.get_mut(&id).unwrap(), true, &mut buffer)
                    .await.unwrap());
                assert!(packets.frames.len() - before <= 8);
            }
        }
        for done in &mut completions {
            assert!(matches!(done.try_recv(), Err(oneshot::error::TryRecvError::Empty)));
        }
        for reliable in sessions.values_mut() {
            assert_eq!(reliable.outstanding.len(), 16);
            reliable.acknowledge(16, 16, true, Instant::now());
            reliable.acknowledge(16, 16, true, Instant::now());
        }
        assert_eq!(credit.available_permits(), 32768,
            "partial and duplicate ACKs retain the shared whole-write leases");
        for _ in 0..2 {
            for id in [7, 8] {
                patterned.remaining = OUTPUT_QUANTUM;
                patterned.truncated = false;
                let before = packets.frames.len();
                assert!(output(&mut packets, &peer, &mut encoder, "vole", &shared,
                    &mut patterned, sessions.get_mut(&id).unwrap(), true, &mut buffer)
                    .await.unwrap());
                assert!(packets.frames.len() - before <= 8);
            }
        }
        for done in &mut completions { done.try_recv().unwrap().unwrap(); }
        assert_eq!(credit.available_permits(), 32768, "first-send success is not an ACK");
        for (id, expected) in [(7, b'A'), (8, b'B')] {
            let mut payload = Vec::new();
            let mut next = 0;
            for frame in &packets.frames {
                if matches!(frame.metadata, Metadata::Data(meta) if meta.session_id == id) {
                    assert!(matches!(frame.metadata, Metadata::Data(meta)
                        if meta.sequence == next && meta.fragment as usize == fragments - 1 - next as usize));
                    payload.extend_from_slice(&frame.payload);
                    next += 1;
                }
            }
            assert_eq!(next as usize, fragments);
            assert_eq!(payload, vec![expected; 32768]);
        }
        sessions.get_mut(&7).unwrap().acknowledge(fragments as u32, 16, true, Instant::now());
        assert_eq!(credit.available_permits(), 65536,
            "ACK for one SID retires only that SID's shared-carrier lease");
        shared.cancel.cancel();
        sessions.clear(); // Terminal clearing releases the unacked sibling, not a false ACK.
        shared.sessions.lock().unwrap().clear();
        for state in &states { state.close(); }
        drop(states);
        assert_eq!(credit.available_permits(), 98304);
    }).await;
    assert!(probe.snapshot().is_idle());
}

#[cfg(windows)]
#[test]
fn mieru_udp_low_entropy_coalesces_pending_segments_and_preserves_leases() {
    let cancel = CancellationToken::new();
    let activity = Arc::new(tokio::sync::Notify::new());
    let state = State::new(7, 32 * 1024, &cancel, activity);
    let mut reliable = Reliable::new(state.clone(), 1324);
    reliable.low_entropy = true;
    let credit = Arc::new(Semaphore::new(4096));
    let chunk = 656;
    // First write opens the session (1 segment) + 1214 bytes -> 656 + 558.
    let p1 = credit.clone().try_acquire_many_owned(1214).unwrap();
    let (tx1, mut rx1) = oneshot::channel();
    reliable.enqueue(
        WriterCommand {
            state: state.clone(),
            data: Bytes::from(vec![b'A'; 1214]),
            piggyback: false,
            done: tx1,
            _bytes: p1,
        },
        chunk,
        false,
    );
    assert_eq!(reliable.pending.len(), 3); // Open + 656 + 558
    // Second 1214-byte write packs 98 bytes into the 558-byte tail -> 656 + 656 + 460.
    let p2 = credit.clone().try_acquire_many_owned(1214).unwrap();
    let (tx2, mut rx2) = oneshot::channel();
    reliable.enqueue(
        WriterCommand {
            state: state.clone(),
            data: Bytes::from(vec![b'B'; 1214]),
            piggyback: false,
            done: tx2,
            _bytes: p2,
        },
        chunk,
        false,
    );
    assert_eq!(reliable.pending.len(), 5); // Open + 656 + 656 + 656 + 460 (saved 1 segment)
    let _open = reliable.pending.pop_front().unwrap();
    let mut combined = Vec::new();
    let mut lengths = Vec::new();
    while let Some(seg) = reliable.pending.pop_front() {
        lengths.push(seg.payload.len());
        combined.extend_from_slice(&seg.payload);
        seg.mark_sent();
    }
    assert_eq!(lengths, vec![656, 656, 656, 460]);
    assert_eq!(&combined[..1214], vec![b'A'; 1214].as_slice());
    assert_eq!(&combined[1214..], vec![b'B'; 1214].as_slice());
    rx1.try_recv().unwrap().unwrap();
    rx2.try_recv().unwrap().unwrap();
    assert_eq!(credit.available_permits(), 4096);
}
