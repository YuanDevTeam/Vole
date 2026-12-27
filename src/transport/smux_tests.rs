use super::*;
use std::time::Duration;

#[cfg(all(
    windows,
    feature = "windows-uwp",
    feature = "outbound-vless",
    feature = "inbound-http",
    feature = "tun",
    feature = "sing-mux"
))]
#[tokio::test]
async fn winrt_smux_origin_survives_open_backpressure() {
    let (raw, mut peer) = tokio::io::duplex(64);
    let (client, driver) = new(Box::new(raw));
    let permits: Vec<_> = (0..client.write.max_capacity())
        .map(|_| client.write.clone().try_reserve_owned().unwrap())
        .collect();
    let opening = client.open();
    tokio::pin!(opening);
    assert!(futures_util::poll!(&mut opening).is_pending());
    assert!(client.can_open(), "a live carrier can await a SYN slot");
    drop(permits);
    let task = tokio::spawn(driver);
    let stream = tokio::time::timeout(Duration::from_secs(2), &mut opening)
        .await
        .unwrap()
        .unwrap();
    let mut header = [0; 8];
    peer.read_exact(&mut header).await.unwrap();
    assert_eq!(&header[..2], &[1, 0]);
    drop(peer);
    drop(stream);
    task.await.unwrap();
    assert!(!client.can_open());
}

fn metered_peer(
    options: Options,
) -> (
    Client,
    impl Future<Output = ()> + Send,
    tokio::io::DuplexStream,
    Arc<FlushGateState>,
) {
    let (raw, peer) = tokio::io::duplex(4096);
    let meter = Arc::new(FlushGateState::default());
    meter.mode.store(1, Ordering::Release);
    let (client, driver) = with_options(
        Box::new(FlushGate {
            raw,
            state: meter.clone(),
        }),
        options,
    )
    .expect("valid memory receive fixture options");
    (client, driver, peer, meter)
}

async fn drive_ready_once<F: Future<Output = ()>>(mut driver: Pin<&mut F>) -> io::Result<()> {
    let result = std::future::poll_fn(|cx| {
        let mut ready = std::pin::pin!(tokio::task::unconstrained(driver.as_mut()));
        Poll::Ready(ready.as_mut().poll(cx))
    })
    .await;
    if result.is_pending() {
        Ok(())
    } else {
        Err(io::Error::other("memory smux driver ended unexpectedly"))
    }
}

async fn open_memory_stream<F: Future<Output = ()>>(
    client: &Client,
    driver: Pin<&mut F>,
    peer: &mut tokio::io::DuplexStream,
) -> io::Result<(BoxStream, u32)> {
    let mut opening = Box::pin(client.open());
    if !futures_util::poll!(opening.as_mut()).is_pending() {
        return Err(io::Error::other("stream opened before its SYN was driven"));
    }
    drive_ready_once(driver).await?;
    let stream = opening.await?;
    let mut syn = [0; 8];
    peer.read_exact(&mut syn).await?;
    let id = u32::from_le_bytes(syn[4..].try_into().unwrap());
    if syn[..4] != [1, 0, 0, 0] || id % 2 != 1 {
        return Err(io::Error::other(
            "memory receive fixture saw an invalid SYN",
        ));
    }
    Ok((stream, id))
}

fn memory_frame(wire: &mut Vec<u8>, cmd: u8, id: u32, data: &[u8]) {
    wire.extend_from_slice(&[1, cmd]);
    wire.extend_from_slice(&(data.len() as u16).to_le_bytes());
    wire.extend_from_slice(&id.to_le_bytes());
    wire.extend_from_slice(data);
}

async fn read_memory<F: Future<Output = ()>>(
    stream: &mut BoxStream,
    mut driver: Pin<&mut F>,
    data: &mut [u8],
) -> io::Result<()> {
    let mut reading = Box::pin(stream.read_exact(data));
    std::future::poll_fn(|cx| {
        if let Poll::Ready(result) = reading.as_mut().poll(cx) {
            return Poll::Ready(result.map(|_| ()));
        }
        let mut ready = std::pin::pin!(tokio::task::unconstrained(driver.as_mut()));
        if ready.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::other(
                "memory smux driver ended while reading",
            )));
        }
        reading.as_mut().poll(cx).map(|result| result.map(|_| ()))
    })
    .await
}

async fn read_once(stream: &mut BoxStream, data: &mut [u8]) -> Poll<io::Result<usize>> {
    let mut reading = Box::pin(stream.read(data));
    futures_util::poll!(reading.as_mut())
}

async fn memory_peer_eof(peer: &mut tokio::io::DuplexStream) -> bool {
    // Drain only a bounded amount of existing SYN/FIN control output.
    let mut tail = Vec::new();
    let mut bounded = peer.take(4097);
    let ended = tokio::time::timeout(Duration::from_secs(2), bounded.read_to_end(&mut tail)).await;
    matches!(ended, Ok(Ok(_))) && tail.len() < 4097
}

#[tokio::test]
async fn ready_data_reader_yields_within_one_io_poll_budget() {
    let (client, driver, mut peer, meter) = metered_peer(Options {
        frame_size: 16 * 1024,
        // Keep the legacy fixture wide enough not to mask missing fairness.
        stream_buffer: 2 * 1024 * 1024,
        ..Options::default()
    });
    let mut driver = Box::pin(driver);
    let observed = tokio::time::timeout(Duration::from_secs(2), async {
        let (stream, id) = open_memory_stream(&client, driver.as_mut(), &mut peer).await?;
        let mut wire = Vec::new();
        for value in 0..128_u8 {
            memory_frame(&mut wire, 2, id, &[value]);
        }
        peer.write_all(&wire).await?;
        let before = meter.read_bytes.load(Ordering::Acquire);
        drive_ready_once(driver.as_mut()).await?;
        let read_bytes = meter.read_bytes.load(Ordering::Acquire) - before;
        drop(stream);
        Ok::<_, io::Error>(read_bytes)
    })
    .await;
    drop(driver);
    let closed = client.shared.state.lock().unwrap().closed;
    let eof = memory_peer_eof(&mut peer).await;
    assert!(
        closed && eof,
        "reader fairness fixture did not close driver/peer"
    );
    let read_bytes = observed
        .expect("reader fairness fixture watchdog expired")
        .expect("reader fairness fixture failed before DATA observation");
    assert!(
        read_bytes >= 9,
        "reader fairness fixture did not advance DATA"
    );
    let frames_read = read_bytes / 9;
    assert!(
        frames_read <= crate::limits::IO_POLL_BUDGET,
        "ready smux DATA reader exceeded one IO poll budget: read {frames_read} complete frames"
    );
}

#[tokio::test]
async fn unread_stream_does_not_block_sibling_data_and_fin() {
    let (client, driver, mut peer, _meter) = metered_peer(Options::default());
    let mut driver = Box::pin(driver);
    let observed = tokio::time::timeout(Duration::from_secs(2), async {
        let (unread, first) = open_memory_stream(&client, driver.as_mut(), &mut peer).await?;
        let (mut sibling, second) = open_memory_stream(&client, driver.as_mut(), &mut peer).await?;
        let mut wire = Vec::new();
        for value in b"abcde" {
            memory_frame(&mut wire, 2, first, &[*value]);
        }
        memory_frame(&mut wire, 2, second, b"z");
        memory_frame(&mut wire, 1, second, &[]);
        peer.write_all(&wire).await?;
        drive_ready_once(driver.as_mut()).await?;
        let mut byte = [0];
        let progressed = match read_once(&mut sibling, &mut byte).await {
            Poll::Pending => false,
            Poll::Ready(Ok(1)) => true,
            _ => return Err(io::Error::other("sibling ended before its queued DATA")),
        };
        let eof = if progressed {
            matches!(read_once(&mut sibling, &mut [0]).await, Poll::Ready(Ok(0)))
        } else {
            false
        };
        drop((unread, sibling));
        Ok::<_, io::Error>((progressed, byte, eof))
    })
    .await;
    drop(driver);
    let closed = client.shared.state.lock().unwrap().closed;
    let eof = memory_peer_eof(&mut peer).await;
    assert!(closed && eof, "sibling fixture did not close driver/peer");
    let (progressed, byte, sibling_eof) = observed
        .expect("sibling fixture watchdog expired")
        .expect("sibling fixture failed before receive observation");
    assert!(!progressed || byte == *b"z", "sibling DATA content changed");
    assert!(
        progressed && sibling_eof,
        "unread smux stream blocked sibling DATA/FIN despite spare connection budget"
    );
}

#[tokio::test]
async fn receive_storage_budget_bounds_tiny_frames_and_waits_for_full_consumption() {
    let quota = 512;
    let (client, driver, mut peer, meter) = metered_peer(Options {
        frame_size: 128,
        receive_buffer: quota,
        stream_buffer: quota,
        ..Options::default()
    });
    let mut driver = Box::pin(driver);
    let observed = tokio::time::timeout(Duration::from_secs(2), async {
        let (mut stream, id) = open_memory_stream(&client, driver.as_mut(), &mut peer).await?;
        let mut wire = Vec::new();
        for value in 0..256_usize {
            memory_frame(&mut wire, 2, id, &[value as u8]);
        }
        peer.write_all(&wire).await?;
        for _ in 0..16 {
            drive_ready_once(driver.as_mut()).await?;
        }
        let before = meter.read_bytes.load(Ordering::Acquire);
        drive_ready_once(driver.as_mut()).await?;
        let idle = meter.read_bytes.load(Ordering::Acquire);
        let mut byte = [0];
        read_memory(&mut stream, driver.as_mut(), &mut byte).await?;
        let mut valid = byte == [0];
        drive_ready_once(driver.as_mut()).await?;
        let after_one = meter.read_bytes.load(Ordering::Acquire);
        for expected in 1..256_usize {
            read_memory(&mut stream, driver.as_mut(), &mut byte).await?;
            valid &= byte == [expected as u8];
        }
        let mut next = Vec::new();
        memory_frame(&mut next, 2, id, &vec![b'p'; quota]);
        memory_frame(&mut next, 2, id, b"q");
        peer.write_all(&next).await?;
        for _ in 0..4 {
            drive_ready_once(driver.as_mut()).await?;
        }
        let before_partial = meter.read_bytes.load(Ordering::Acquire);
        read_memory(&mut stream, driver.as_mut(), &mut byte).await?;
        valid &= byte == *b"p";
        for _ in 0..4 {
            drive_ready_once(driver.as_mut()).await?;
        }
        let after_partial = meter.read_bytes.load(Ordering::Acquire);
        let mut rest = vec![0; quota - 1];
        read_memory(&mut stream, driver.as_mut(), &mut rest).await?;
        valid &= rest.iter().all(|value| *value == b'p');
        for _ in 0..4 {
            drive_ready_once(driver.as_mut()).await?;
        }
        let after_full = meter.read_bytes.load(Ordering::Acquire);
        read_memory(&mut stream, driver.as_mut(), &mut byte).await?;
        valid &= byte == *b"q";
        drop(stream);
        Ok::<_, io::Error>((
            valid,
            before,
            idle,
            after_one,
            wire.len(),
            before_partial,
            after_partial,
            after_full,
        ))
    })
    .await;
    drop(driver);
    let closed = client.shared.state.lock().unwrap().closed;
    let eof = memory_peer_eof(&mut peer).await;
    assert!(
        closed && eof,
        "receive budget fixture did not close driver/peer"
    );
    let (valid, before, idle, after_one, input, before_partial, after_partial, after_full) =
        observed
            .expect("receive budget fixture watchdog expired")
            .expect("receive budget fixture failed before observations");
    assert!(
        valid && before >= 9,
        "receive budget fixture changed or did not receive DATA"
    );
    let storage_floor = std::mem::size_of::<Packet>() + 1;
    let retained_before = before / 9;
    let retained_after = (after_one / 9).saturating_sub(1);
    assert!(
        before < input
            && idle == before
            && retained_before * storage_floor <= quota
            && retained_after * storage_floor <= quota,
        "small smux frames bypassed the connection receive storage budget"
    );
    assert!(
        after_one > before,
        "consuming a frame did not restore receive progress"
    );
    assert_eq!(
        after_partial, before_partial,
        "partially read smux frame returned its backing budget early"
    );
    assert!(
        after_full > after_partial,
        "draining a frame did not release its receive budget"
    );
}

#[tokio::test]
async fn local_shutdown_releases_queued_budget_while_remote_fin_preserves_data() {
    let quota = 512;
    let (client, driver, mut peer, meter) = metered_peer(Options {
        frame_size: 128,
        receive_buffer: quota,
        stream_buffer: quota,
        ..Options::default()
    });
    let mut driver = Box::pin(driver);
    let observed = tokio::time::timeout(Duration::from_secs(2), async {
        let (mut stopped, first) = open_memory_stream(&client, driver.as_mut(), &mut peer).await?;
        let (mut remote, second) = open_memory_stream(&client, driver.as_mut(), &mut peer).await?;
        let (mut next, third) = open_memory_stream(&client, driver.as_mut(), &mut peer).await?;
        let mut wire = Vec::new();
        memory_frame(&mut wire, 2, first, &vec![b'a'; quota]);
        memory_frame(&mut wire, 2, second, &vec![b'b'; quota]);
        memory_frame(&mut wire, 1, second, &[]);
        memory_frame(&mut wire, 2, third, b"z");
        peer.write_all(&wire).await?;
        for _ in 0..4 {
            drive_ready_once(driver.as_mut()).await?;
        }
        let before = meter.read_bytes.load(Ordering::Acquire);
        stopped.shutdown().await?;
        for _ in 0..4 {
            drive_ready_once(driver.as_mut()).await?;
        }
        let after = meter.read_bytes.load(Ordering::Acquire);
        let fin_seen = !client
            .shared
            .state
            .lock()
            .unwrap()
            .streams
            .contains_key(&second);
        let mut byte = [0];
        let next_blocked = matches!(read_once(&mut next, &mut byte).await, Poll::Pending);
        let mut data_valid = false;
        let mut remote_eof = false;
        let mut next_ready = false;
        if fin_seen {
            let mut data = vec![0; quota];
            read_memory(&mut remote, driver.as_mut(), &mut data).await?;
            data_valid = data.iter().all(|value| *value == b'b');
            remote_eof = matches!(read_once(&mut remote, &mut [0]).await, Poll::Ready(Ok(0)));
            for _ in 0..4 {
                drive_ready_once(driver.as_mut()).await?;
            }
            next_ready = matches!(read_once(&mut next, &mut byte).await, Poll::Ready(Ok(1)))
                && byte == *b"z";
        }
        // Retain the shutdown stream throughout the release observation.
        drop((stopped, remote, next));
        Ok::<_, io::Error>((
            after > before && fin_seen,
            next_blocked,
            data_valid,
            remote_eof,
            next_ready,
        ))
    })
    .await;
    drop(driver);
    let closed = client.shared.state.lock().unwrap().closed;
    let eof = memory_peer_eof(&mut peer).await;
    assert!(
        closed && eof,
        "shutdown budget fixture did not close driver/peer"
    );
    let (released, blocked, valid, remote_eof, resumed) = observed
        .expect("shutdown budget fixture watchdog expired")
        .expect("shutdown budget fixture failed before observations");
    assert!(
        blocked,
        "remote FIN returned queued DATA budget before consumption"
    );
    assert!(
        released,
        "local smux shutdown retained queued budget while its stream was held"
    );
    assert!(
        valid && remote_eof,
        "remote FIN discarded queued DATA or failed to end after draining"
    );
    assert!(
        resumed,
        "draining the remote FIN stream did not restore sibling progress"
    );
}

#[tokio::test]
async fn shutdown_after_driver_exit_releases_a_retained_stream_receiver() {
    let (client, driver, mut peer, _meter) = metered_peer(Options::default());
    let mut driver = Box::pin(driver);
    let setup = tokio::time::timeout(Duration::from_secs(2), async {
        let (stream, id) = open_memory_stream(&client, driver.as_mut(), &mut peer).await?;
        let sender = client.shared.state.lock().unwrap().streams[&id]
            .receive
            .clone();
        let mut wire = Vec::new();
        memory_frame(&mut wire, 2, id, b"queued");
        peer.write_all(&wire).await?;
        drive_ready_once(driver.as_mut()).await?;
        Ok::<_, io::Error>((stream, sender))
    })
    .await;
    drop(driver);
    let closed = client.shared.state.lock().unwrap().closed;
    let eof = memory_peer_eof(&mut peer).await;
    let (mut stream, sender) = setup
        .expect("driver-exit fixture watchdog expired")
        .expect("driver-exit fixture failed before receive observation");
    let shutdown = tokio::time::timeout(Duration::from_secs(2), stream.shutdown()).await;
    let released = sender.is_closed();
    drop((stream, sender));
    assert!(
        closed && eof,
        "driver-exit fixture did not close driver/peer"
    );
    assert!(
        matches!(shutdown, Ok(Ok(()))),
        "cancelled stream shutdown did not complete"
    );
    assert!(
        released,
        "shutdown after driver exit retained its receive queue"
    );
}

#[tokio::test]
async fn small_legal_receive_quotas_allow_a_whole_frame_and_continue() {
    for quota in [1, 63, 512] {
        let (client, driver, mut peer, meter) = metered_peer(Options {
            frame_size: quota,
            receive_buffer: quota,
            stream_buffer: quota,
            ..Options::default()
        });
        let mut driver = Box::pin(driver);
        let observed = tokio::time::timeout(Duration::from_secs(2), async {
            let (mut stream, id) = open_memory_stream(&client, driver.as_mut(), &mut peer).await?;
            let mut wire = Vec::new();
            memory_frame(&mut wire, 2, id, &vec![b'a'; quota]);
            memory_frame(&mut wire, 2, id, &vec![b'b'; quota]);
            peer.write_all(&wire).await?;
            for _ in 0..4 {
                drive_ready_once(driver.as_mut()).await?;
            }
            let before = meter.read_bytes.load(Ordering::Acquire);
            let mut first = vec![0; quota];
            read_memory(&mut stream, driver.as_mut(), &mut first).await?;
            for _ in 0..4 {
                drive_ready_once(driver.as_mut()).await?;
            }
            let after = meter.read_bytes.load(Ordering::Acquire);
            let mut second = vec![0; quota];
            read_memory(&mut stream, driver.as_mut(), &mut second).await?;
            let valid = first.iter().all(|value| *value == b'a')
                && second.iter().all(|value| *value == b'b');
            drop(stream);
            Ok::<_, io::Error>((before >= quota + 8, after > before, valid))
        })
        .await;
        drop(driver);
        let closed = client.shared.state.lock().unwrap().closed;
        let eof = memory_peer_eof(&mut peer).await;
        assert!(
            closed && eof,
            "small quota fixture did not close driver/peer"
        );
        let (received, resumed, valid) = observed
            .expect("small quota fixture watchdog expired")
            .expect("small quota fixture rejected or stalled a legal whole frame");
        assert!(
            received && resumed && valid,
            "legal smux receive quota {quota} did not progress"
        );
    }
}

#[derive(Default)]
struct FlushGateState {
    // 0: blocked; 1: successful physical flush; 2: physical error.
    mode: std::sync::atomic::AtomicU8,
    writes: std::sync::atomic::AtomicUsize,
    flushes: std::sync::atomic::AtomicUsize,
    read_bytes: std::sync::atomic::AtomicUsize,
    changed: AtomicWaker,
}
struct FlushGate {
    raw: tokio::io::DuplexStream,
    state: Arc<FlushGateState>,
}
impl AsyncRead for FlushGate {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = out.filled().len();
        let result = Pin::new(&mut self.raw).poll_read(cx, out);
        let count = out.filled().len() - before;
        if count != 0 {
            self.state.read_bytes.fetch_add(count, Ordering::AcqRel);
        }
        result
    }
}
impl AsyncWrite for FlushGate {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.state.writes.fetch_add(1, Ordering::AcqRel);
        Pin::new(&mut self.raw).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.state.changed.register(cx.waker());
        match self.state.mode.load(Ordering::Acquire) {
            0 => Poll::Pending,
            2 => Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())),
            _ => {
                ready!(Pin::new(&mut self.raw).poll_flush(cx))?;
                self.state.flushes.fetch_add(1, Ordering::AcqRel);
                Poll::Ready(Ok(()))
            }
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.raw).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn autonomous_data_keeps_explicit_flush_strong_and_cancelled_barrier_unique() {
    tokio::time::timeout(Duration::from_secs(2), async {
        let (raw, mut peer) = tokio::io::duplex(1024);
        let gate = Arc::new(FlushGateState::default());
        gate.mode.store(1, Ordering::Release);
        let (client, driver) = new_with_autonomous_writes(
            Box::new(FlushGate {
                raw,
                state: gate.clone(),
            }),
            true,
        );
        let mut driver = Box::pin(driver);
        let mut opening = Box::pin(client.open());
        assert!(futures_util::poll!(opening.as_mut()).is_pending());
        assert!(futures_util::poll!(driver.as_mut()).is_pending());
        let mut stream = opening.await.unwrap();
        let mut syn = [0; 8];
        peer.read_exact(&mut syn).await.unwrap();
        assert_eq!(gate.flushes.load(Ordering::Acquire), 1);

        gate.mode.store(0, Ordering::Release);
        for payload in [b"one", b"two"] {
            stream.write_all(payload).await.unwrap();
            assert!(futures_util::poll!(driver.as_mut()).is_pending());
        }
        let mut wire = [0; 22];
        peer.read_exact(&mut wire).await.unwrap();
        assert_eq!(&wire[..4], &[1, 2, 3, 0]);
        assert_eq!(&wire[8..11], b"one");
        assert_eq!(&wire[11..15], &[1, 2, 3, 0]);
        assert_eq!(&wire[19..], b"two");
        assert_eq!(
            gate.flushes.load(Ordering::Acquire),
            1,
            "accepted DATA must not require a successful physical flush"
        );

        let mut first_flush = Box::pin(stream.flush());
        assert!(futures_util::poll!(first_flush.as_mut()).is_pending());
        assert!(futures_util::poll!(driver.as_mut()).is_pending());
        drop(first_flush);
        let mut resumed_flush = Box::pin(stream.flush());
        assert!(futures_util::poll!(resumed_flush.as_mut()).is_pending());
        assert_eq!(
            client.write.capacity(),
            crate::limits::SING_MUX_COMMAND_QUEUE,
            "retrying must retain the in-flight barrier, not queue another"
        );
        gate.mode.store(1, Ordering::Release);
        gate.changed.wake();
        assert!(futures_util::poll!(driver.as_mut()).is_pending());
        resumed_flush.await.unwrap();
        assert_eq!(gate.flushes.load(Ordering::Acquire), 2);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn autonomous_shutdown_orders_flush_before_fin_and_stop_releases_waiters() {
    tokio::time::timeout(Duration::from_secs(2), async {
        for outcome in [1, 2, 3] {
            let (raw, mut peer) = tokio::io::duplex(1024);
            let gate = Arc::new(FlushGateState::default());
            gate.mode.store(1, Ordering::Release);
            let (client, driver) = new_with_autonomous_writes(
                Box::new(FlushGate {
                    raw,
                    state: gate.clone(),
                }),
                true,
            );
            let mut driver = Some(Box::pin(driver));
            let mut opening = Box::pin(client.open());
            assert!(futures_util::poll!(opening.as_mut()).is_pending());
            assert!(futures_util::poll!(driver.as_mut().unwrap().as_mut()).is_pending());
            let mut stream = opening.await.unwrap();
            let mut syn = [0; 8];
            peer.read_exact(&mut syn).await.unwrap();
            gate.mode.store(0, Ordering::Release);
            stream.write_all(b"one").await.unwrap();
            assert!(futures_util::poll!(driver.as_mut().unwrap().as_mut()).is_pending());
            let mut shutdown = Box::pin(stream.shutdown());
            assert!(futures_util::poll!(shutdown.as_mut()).is_pending());
            assert!(futures_util::poll!(driver.as_mut().unwrap().as_mut()).is_pending());
            let mut frame = [0; 11];
            peer.read_exact(&mut frame).await.unwrap();
            assert_eq!(&frame[..4], &[1, 2, 3, 0]);
            assert_eq!(&frame[8..], b"one");
            {
                let mut next = [0];
                let reading = peer.read(&mut next);
                tokio::pin!(reading);
                assert!(
                    futures_util::poll!(reading.as_mut()).is_pending(),
                    "FIN must not overtake a pending explicit payload flush"
                );
            }
            if outcome == 3 {
                // This is the node owner's cancellation boundary: dropping
                // its one driver closes both halves and all logical waiters.
                drop(driver.take());
            } else {
                gate.mode.store(outcome, Ordering::Release);
                gate.changed.wake();
                assert_eq!(
                    futures_util::poll!(driver.as_mut().unwrap().as_mut()).is_ready(),
                    outcome == 2
                );
            }
            let shutdown_result = shutdown.await;
            if outcome == 1 {
                assert!(shutdown_result.is_ok());
                assert!(futures_util::poll!(driver.as_mut().unwrap().as_mut()).is_pending());
                let mut fin = [0; 8];
                peer.read_exact(&mut fin).await.unwrap();
                assert_eq!(&fin[..4], &[1, 1, 0, 0]);
                assert_eq!(&fin[4..], &syn[4..]);
                assert_eq!(gate.flushes.load(Ordering::Acquire), 3);
            } else {
                // Driver exit already cancels the stream, so shutdown
                // may be idempotent while explicit flush still fails.
                assert!(stream.flush().await.is_err());
                assert!(client.shared.state.lock().unwrap().closed);
                assert!(client.open().await.is_err());
            }
            drop(stream);
            drop(driver);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn concurrent_frames_share_one_real_flush_and_never_ack_early() {
    tokio::time::timeout(Duration::from_secs(2), async {
        // Exercise physical success, physical flush error and owner Stop
        // after all queued payloads have been written but not flushed.
        for outcome in [1, 2, 3] {
            let (raw, mut peer) = tokio::io::duplex(1024);
            let gate = Arc::new(FlushGateState::default());
            gate.mode.store(1, Ordering::Release);
            let (client, driver) = new(Box::new(FlushGate {
                raw,
                state: gate.clone(),
            }));
            let mut driver = Some(Box::pin(driver));
            let mut openings = (0..3).map(|_| Box::pin(client.open())).collect::<Vec<_>>();
            for opening in &mut openings {
                assert!(futures_util::poll!(opening.as_mut()).is_pending());
            }
            assert!(futures_util::poll!(driver.as_mut().unwrap().as_mut()).is_pending());
            let mut streams = Vec::new();
            for opening in openings {
                streams.push(opening.await.unwrap());
            }
            assert_eq!(gate.flushes.load(Ordering::Acquire), 1);
            let mut syn = [0; 24];
            peer.read_exact(&mut syn).await.unwrap();
            for (index, header) in syn.chunks_exact(8).enumerate() {
                assert_eq!(&header[..4], &[1, 0, 0, 0]);
                assert_eq!(
                    u32::from_le_bytes(header[4..].try_into().unwrap()),
                    3 + index as u32 * 2
                );
            }
            gate.mode.store(0, Ordering::Release);
            // The physical driver is not spawned: all three logical
            // writes are deterministically ready before it is polled.
            for stream in &mut streams {
                stream.write_all(b"one").await.unwrap();
            }
            assert!(futures_util::poll!(driver.as_mut().unwrap().as_mut()).is_pending());
            for stream in &mut streams {
                let flush = stream.flush();
                tokio::pin!(flush);
                assert!(futures_util::poll!(flush.as_mut()).is_pending());
            }
            assert_eq!(gate.flushes.load(Ordering::Acquire), 1);
            let writes_before = gate.writes.load(Ordering::Acquire);
            let mut wire = [0; 33];
            peer.read_exact(&mut wire).await.unwrap();
            assert_eq!(
                writes_before, 2,
                "batched SYN and batched DATA must each coalesce into one physical write"
            );
            for (index, frame) in wire.chunks_exact(11).enumerate() {
                assert_eq!(&frame[..4], &[1, 2, 3, 0]);
                assert_eq!(
                    u32::from_le_bytes(frame[4..8].try_into().unwrap()),
                    3 + index as u32 * 2
                );
                assert_eq!(&frame[8..], b"one");
            }
            if outcome == 3 {
                drop(driver.take());
            } else {
                gate.mode.store(outcome, Ordering::Release);
                gate.changed.wake();
                assert_eq!(
                    futures_util::poll!(driver.as_mut().unwrap().as_mut()).is_ready(),
                    outcome == 2
                );
            }
            for stream in &mut streams {
                assert_eq!(stream.flush().await.is_ok(), outcome == 1);
            }
            assert_eq!(
                gate.flushes.load(Ordering::Acquire),
                if outcome == 1 { 2 } else { 1 }
            );
            if outcome != 1 {
                assert!(client.open().await.is_err());
            }
            drop(streams);
            drop(driver);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn shutdown_flushes_the_pending_frame_before_fin() {
    tokio::time::timeout(Duration::from_secs(2), async {
        let (raw, mut peer) = tokio::io::duplex(16);
        let (client, driver) = new(Box::new(raw));
        let task = tokio::spawn(driver);
        let mut stream = client.open().await.unwrap();
        let mut syn = [0; 8];
        peer.read_exact(&mut syn).await.unwrap();
        let receive = tokio::spawn(async move {
            let mut received = Vec::new();
            loop {
                let mut header = [0; 8];
                peer.read_exact(&mut header).await.unwrap();
                assert_eq!(&header[4..], &syn[4..]);
                if header[1] == 1 {
                    break;
                }
                assert_eq!(header[1], 2);
                let size = u16::from_le_bytes([header[2], header[3]]) as usize;
                let mut data = vec![0; size];
                peer.read_exact(&mut data).await.unwrap();
                received.extend(data);
            }
            received
        });
        let payload = vec![b'x'; 1024];
        stream.write_all(&payload).await.unwrap();
        stream.shutdown().await.unwrap();
        let received = receive.await.unwrap();
        task.await.unwrap();
        assert_eq!(received.len(), payload.len());
        assert_eq!(received, payload);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn malformed_smux_headers_close_the_owned_driver_before_reading_a_body() {
    for (version, command, length) in [(2, 2, 0), (1, 0, 0), (1, 4, 0), (1, 1, 1), (1, 3, 1)] {
        tokio::time::timeout(Duration::from_secs(1), async {
            let (raw, mut peer) = tokio::io::duplex(64);
            let (client, driver) = new(Box::new(raw));
            let task = tokio::spawn(driver);
            let mut logical = client.open().await.unwrap();
            let mut syn = [0; 8];
            peer.read_exact(&mut syn).await.unwrap();
            assert_eq!(syn, [1, 0, 0, 0, 3, 0, 0, 0]);
            // No body is supplied: malformed control framing must terminate
            // immediately rather than waiting for attacker-controlled data.
            peer.write_all(&[version, command, length, 0, 3, 0, 0, 0])
                .await
                .unwrap();
            task.await.unwrap();
            assert_eq!(logical.read(&mut [0]).await.unwrap(), 0);
            assert!(logical.write_all(b"closed").await.is_err());
            assert!(client.open().await.is_err());
        })
        .await
        .unwrap();
    }
}
#[cfg(all(feature = "sing-mux", feature = "outbound-vless"))]
mod h3_queued_flush_memory_tests {
    use super::*;
    use crate::{
        dispatch::{DatagramTransport, DispatchError},
        outbound::{
            ConnectedStream, DatagramRequest, EstablishContext, OutboundConnector, SingMuxConnector,
        },
        session::{Destination, InboundKind, StreamSession},
    };
    use futures_util::FutureExt;
    use std::panic::{AssertUnwindSafe, resume_unwind};

    struct MemoryCarrier(Mutex<Option<BoxStream>>);
    #[async_trait::async_trait]
    impl OutboundConnector for MemoryCarrier {
        async fn connect_stream(
            &self,
            session: StreamSession,
            _: &EstablishContext,
        ) -> Result<ConnectedStream, DispatchError> {
            let io = self
                .0
                .lock()
                .unwrap()
                .take()
                .ok_or_else(|| io::Error::other("second physical carrier"))?;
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
            panic!("memory Smux fixture must use its supplied TCP carrier")
        }
        async fn shutdown(&self) {}
    }

    fn proxy(
        alpn: &str,
        mode: &str,
        placement: &str,
        split: bool,
        only_tcp: bool,
    ) -> crate::config::ProxyConfig {
        let mut xhttp = serde_json::json!({"path":"/x", "mode":mode});
        if placement != "body" {
            xhttp["uplink-data-placement"] = placement.into();
            if placement != "auto" {
                xhttp["uplink-data-key"] = "payload".into();
            }
        }
        if split {
            xhttp["download-settings"] = serde_json::json!({});
        }
        let raw = serde_json::json!({
            "proxies":[{"name":"memory", "type":"vless", "server":"192.0.2.1", "port":443,
                "uuid":"00000000-0000-0000-0000-000000000001", "tls":true, "alpn":[alpn],
                "network":"xhttp", "xhttp-opts":xhttp,
                "smux":{"enabled":true,"protocol":"smux","max-connections":1,
                    "padding":false,"only-tcp":only_tcp}}],
            "rules":["MATCH,DIRECT"]
        });
        crate::config::Config::parse_yaml(raw.to_string().as_bytes())
            .unwrap()
            .proxies
            .remove(0)
    }

    async fn observe(proxy: crate::config::ProxyConfig, outcome: u8) -> usize {
        let (raw, peer) = tokio::io::duplex(65536);
        let gate = Arc::new(FlushGateState::default());
        gate.mode.store(1, Ordering::Release);
        let carrier = Arc::new(MemoryCarrier(Mutex::new(Some(Box::new(FlushGate {
            raw,
            state: gate.clone(),
        })))));
        let node = SingMuxConnector::new(carrier, proxy.smux.as_ref().unwrap().clone())
            .with_test_carrier_writes(&proxy);
        let observed = AssertUnwindSafe(tokio::time::timeout(Duration::from_secs(2), async {
            let session = StreamSession {
                metadata: Default::default(),
                inbound: InboundKind::Socks5,
                source: "192.0.2.3:40001".parse().unwrap(),
                destination: Destination::domain("memory.invalid", 443).unwrap(),
                sniffed_domain: None,
            };
            let context = EstablishContext::default();
            let mut first = node
                .connect_stream(session.clone(), &context)
                .await
                .unwrap();
            let mut second = node.connect_stream(session, &context).await.unwrap();
            first.io.write_all(b"first").await.unwrap();
            second.io.write_all(b"second").await.unwrap();
            // Empty writes observe both actual autonomous DATA receipts;
            // no extra DATA or strong flush is introduced by this setup.
            assert_eq!(first.io.write(b"").await.unwrap(), 0);
            assert_eq!(second.io.write(b"").await.unwrap(), 0);
            let before = gate.flushes.load(Ordering::Acquire);
            gate.mode.store(0, Ordering::Release);
            let mut a = Box::pin(first.io.flush());
            let mut b = Box::pin(second.io.flush());
            // On the current-thread runtime both tickets are queued before
            // the owned real Smux driver can run.
            assert!(futures_util::poll!(a.as_mut()).is_pending());
            assert!(futures_util::poll!(b.as_mut()).is_pending());
            tokio::task::yield_now().await;
            assert!(futures_util::poll!(a.as_mut()).is_pending());
            assert!(futures_util::poll!(b.as_mut()).is_pending());
            assert_eq!(gate.flushes.load(Ordering::Acquire), before);
            // Cancellation retains the real Stream's pending receiver;
            // the retry must not enqueue another strong ticket.
            drop(a);
            let mut a = Box::pin(first.io.flush());
            assert!(futures_util::poll!(a.as_mut()).is_pending());
            if outcome == 3 {
                node.begin_shutdown();
            } else {
                gate.mode.store(outcome, Ordering::Release);
                gate.changed.wake();
            }
            let (a_result, b_result) = tokio::join!(a, b);
            if outcome == 1 {
                assert!(a_result.is_ok() && b_result.is_ok());
            } else {
                assert!(
                    a_result.is_err() && b_result.is_err(),
                    "failed/Stopped flush acknowledged bytes"
                );
            }
            gate.flushes.load(Ordering::Acquire) - before
        }))
        .catch_unwind()
        .await;
        // Every assertion/error/timeout is reported only after Stop joins
        // the actual factory-owned driver and the memory peer is dropped.
        node.shutdown().await;
        drop(node);
        drop(peer);
        match observed {
            Ok(result) => result.expect("bounded factory Smux fixture timed out"),
            Err(panic) => resume_unwind(panic),
        }
    }

    #[tokio::test]
    async fn qualified_factory_coalesces_queued_flushes_without_early_success() {
        for placement in ["body", "auto"] {
            let successful = observe(proxy("h3", "packet-up", placement, false, false), 1).await;
            assert_eq!(
                successful, 1,
                "two already queued tickets used separate real flushes"
            );
        }
        assert_eq!(
            observe(proxy("h3", "packet-up", "body", false, false), 2).await,
            0
        );
        assert_eq!(
            observe(proxy("h3", "packet-up", "body", false, false), 3).await,
            0
        );
    }

    #[tokio::test]
    async fn excluded_factories_keep_separate_queued_flush_boundaries() {
        for (alpn, mode, placement, split, only_tcp) in [
            ("http/1.1", "packet-up", "body", false, false),
            ("h2", "packet-up", "body", false, false),
            ("h3", "stream-up", "body", false, false),
            ("h3", "stream-one", "body", false, false),
            ("h3", "packet-up", "header", false, false),
            ("h3", "packet-up", "cookie", false, false),
            ("h3", "packet-up", "body", true, false),
            ("h3", "packet-up", "body", false, true),
        ] {
            assert_eq!(
                observe(proxy(alpn, mode, placement, split, only_tcp), 1).await,
                2,
                "excluded {alpn}/{mode}/{placement}/{split}/{only_tcp} coalesced"
            );
        }
    }
}
