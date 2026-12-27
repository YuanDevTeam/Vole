//! Independent smux v1 client framing. One owned reader/writer pair, bounded
//! physical write queue and connection-budgeted receive queues; no detached workers.
use crate::dispatch::BoxStream;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use futures_util::task::AtomicWaker;
use std::collections::HashMap;
use std::sync::atomic::AtomicBool;
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, AtomicU64, Ordering},
    },
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{Notify, mpsc, oneshot},
};
use tokio_util::sync::CancellationToken;
use tokio_util::sync::PollSender;

#[derive(Clone, Copy)]
pub(crate) struct Options {
    pub version: u8,
    pub frame_size: usize,
    pub receive_buffer: usize,
    pub stream_buffer: usize,
    pub keepalive: Option<std::time::Duration>,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            version: 1,
            frame_size: crate::limits::SING_MUX_CHUNK,
            receive_buffer: 4 * 1024 * 1024,
            stream_buffer: crate::limits::SMUX_RECEIVE_QUEUE * crate::limits::SING_MUX_CHUNK,
            keepalive: None,
        }
    }
}
struct Packet {
    data: Bytes,
    _permit: tokio::sync::OwnedSemaphorePermit,
}
// Charge each queued frame for its payload and a conservative bookkeeping fee.
// This is a connection admission budget, not a process RSS bound. A legal
// quota-sized frame must still make progress when the configured quota is small.
fn receive_charge(length: usize, budget: usize) -> usize {
    (length + 128).min(budget)
}
struct Flow {
    written: AtomicU32,
    consumed: AtomicU32,
    peer_consumed: AtomicU32,
    peer_window: AtomicU32,
    update: AtomicBool,
    changed: AtomicWaker,
}
impl Flow {
    fn new() -> Self {
        Self {
            written: AtomicU32::new(0),
            consumed: AtomicU32::new(0),
            peer_consumed: AtomicU32::new(0),
            peer_window: AtomicU32::new(262144),
            update: AtomicBool::new(false),
            changed: AtomicWaker::new(),
        }
    }
    fn credit(&self) -> u32 {
        self.peer_window.load(Ordering::Acquire).saturating_sub(
            self.written
                .load(Ordering::Acquire)
                .wrapping_sub(self.peer_consumed.load(Ordering::Acquire)),
        )
    }
}
enum Command {
    Frame(Frame),
    Flush(oneshot::Sender<io::Result<()>>),
}
struct Frame {
    cmd: u8,
    id: u32,
    data: Bytes,
    close: CancellationToken,
    remote_fin: Arc<AtomicBool>,
    done: oneshot::Sender<io::Result<()>>,
}
struct Entry {
    receive: mpsc::Sender<Packet>,
    flow: Arc<Flow>,
    close: CancellationToken,
    remote_fin: Arc<AtomicBool>,
}
struct State {
    closed: bool,
    next: u32,
    streams: HashMap<u32, Entry>,
}
struct Shared {
    state: Mutex<State>,
    changed: Notify,
    control_pending: AtomicBool,
    options: Options,
    autonomous_writes: bool,
}
#[derive(Clone)]
pub(crate) struct Client {
    shared: Arc<Shared>,
    write: mpsc::Sender<Command>,
}
impl Client {
    #[cfg(all(
        windows,
        feature = "windows-uwp",
        feature = "inbound-http",
        feature = "tun",
        feature = "sing-mux"
    ))]
    pub(crate) fn can_open(&self) -> bool {
        let state = self.shared.state.lock().unwrap();
        // open() waits for a command slot under the caller's establishment deadline.
        !state.closed && state.next.checked_add(2).is_some() && !self.write.is_closed()
    }

    pub(crate) async fn open(&self) -> io::Result<BoxStream> {
        let permit = self
            .write
            .clone()
            .reserve_owned()
            .await
            .map_err(|_| io::ErrorKind::ConnectionAborted)?;
        let budget = self.shared.options.receive_buffer;
        // Allocation permits bound live frames, so no individual stream queue
        // fills before the connection-wide byte budget is exhausted.
        let capacity = budget / receive_charge(1, budget);
        let (tx, receive) = mpsc::channel(capacity);
        let flow = Arc::new(Flow::new());
        let close = CancellationToken::new();
        let remote_fin = Arc::new(AtomicBool::new(false));
        let (id, done) = {
            let mut state = self.shared.state.lock().unwrap();
            if state.closed {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            state.next = state
                .next
                .checked_add(2)
                .ok_or(io::ErrorKind::ConnectionAborted)?;
            let id = state.next;
            state.streams.insert(
                id,
                Entry {
                    receive: tx,
                    flow: flow.clone(),
                    close: close.clone(),
                    remote_fin: remote_fin.clone(),
                },
            );
            let (tx, rx) = oneshot::channel();
            permit.send(Command::Frame(Frame {
                cmd: 0,
                id,
                data: Bytes::new(),
                close: close.clone(),
                remote_fin: remote_fin.clone(),
                done: tx,
            }));
            (id, rx)
        };
        let stream = Stream {
            id,
            shared: self.shared.clone(),
            write: PollSender::new(self.write.clone()),
            receive: Some(receive),
            close: close.clone(),
            cancelled: Box::pin(close.cancelled_owned()),
            remote_fin,
            pending: None,
            pending_is_flush: false,
            dirty: false,
            data: Bytes::new(),
            receive_permit: None,
            flow,
            since_update: 0,
        };
        // Cancellation drops the newly registered logical stream and queues FIN.
        done.await.map_err(|_| io::ErrorKind::ConnectionAborted)??;
        Ok(Box::new(stream))
    }
}
struct Lifetime(Arc<Shared>);
impl Drop for Lifetime {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().unwrap();
        state.closed = true;
        for (_, entry) in state.streams.drain() {
            entry.close.cancel();
            entry.flow.changed.wake();
        }
    }
}
pub(crate) fn new(raw: BoxStream) -> (Client, impl Future<Output = ()> + Send) {
    with_options(raw, Options::default()).expect("valid default smux options")
}
#[cfg(test)]
pub(crate) fn new_with_autonomous_writes(
    raw: BoxStream,
    autonomous_writes: bool,
) -> (Client, impl Future<Output = ()> + Send) {
    configure(raw, Options::default(), autonomous_writes, false)
        .expect("valid default smux options")
}
#[cfg(any(feature = "sing-mux", test))]
pub(crate) fn new_with_queued_flush_coalescing(
    raw: BoxStream,
    autonomous_writes: bool,
    coalesce_queued_flush: bool,
) -> (Client, impl Future<Output = ()> + Send) {
    configure(
        raw,
        Options::default(),
        autonomous_writes,
        coalesce_queued_flush,
    )
    .expect("valid default smux options")
}
pub(crate) fn with_options(
    raw: BoxStream,
    options: Options,
) -> io::Result<(Client, impl Future<Output = ()> + Send)> {
    configure(raw, options, false, false)
}
fn configure(
    raw: BoxStream,
    options: Options,
    autonomous_writes: bool,
    coalesce_queued_flush: bool,
) -> io::Result<(Client, impl Future<Output = ()> + Send)> {
    if !(1..=2).contains(&options.version)
        || !(1..=65535).contains(&options.frame_size)
        || options.receive_buffer == 0
        || options.receive_buffer > 8 * 1024 * 1024
        || options.stream_buffer == 0
        || options.stream_buffer > options.receive_buffer
        || options.keepalive.is_some_and(|d| d.is_zero())
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // The typed VLESS factory grants this only before the pool is used.
    let coalesce_queued_flush = coalesce_queued_flush && autonomous_writes;
    let receive_budget = Arc::new(tokio::sync::Semaphore::new(options.receive_buffer));
    let epoch = tokio::time::Instant::now();
    let last_read = Arc::new(AtomicU64::new(0));
    let shared = Arc::new(Shared {
        state: Mutex::new(State {
            closed: false,
            next: 1,
            streams: HashMap::new(),
        }),
        changed: Notify::new(),
        control_pending: AtomicBool::new(false),
        options,
        autonomous_writes,
    });
    let lifetime = Lifetime(shared.clone());
    let (write, mut frames) = mpsc::channel::<Command>(crate::limits::SING_MUX_COMMAND_QUEUE);
    let client = Client {
        shared: shared.clone(),
        write,
    };
    let (mut reader, mut writer) = tokio::io::split(raw);
    let read_shared = shared.clone();
    let read_last = last_read.clone();
    let read = async move {
        let mut processed = 0;
        loop {
            if processed == crate::limits::IO_POLL_BUDGET {
                processed = 0;
                tokio::task::yield_now().await;
            }
            processed += 1;
            let mut header = [0; 8];
            reader.read_exact(&mut header).await?;
            let cmd = header[1];
            let length = u16::from_le_bytes(header[2..4].try_into().unwrap()) as usize;
            let id = u32::from_le_bytes(header[4..8].try_into().unwrap());
            if header[0] != options.version
                || !matches!(cmd, 1..=4)
                || (cmd == 4 && (options.version != 2 || length != 8))
                || (matches!(cmd, 1 | 3) && length != 0)
            {
                return Err::<(), _>(io::Error::from(io::ErrorKind::InvalidData));
            }
            read_last.store(epoch.elapsed().as_millis() as u64, Ordering::Release);
            if cmd == 4 {
                let mut update = [0; 8];
                reader.read_exact(&mut update).await?;
                if let Some(entry) = read_shared.state.lock().unwrap().streams.get(&id) {
                    let consumed = u32::from_le_bytes(update[..4].try_into().unwrap());
                    let window = u32::from_le_bytes(update[4..].try_into().unwrap());
                    if window > i32::MAX as u32
                        || entry
                            .flow
                            .written
                            .load(Ordering::Acquire)
                            .wrapping_sub(consumed)
                            > i32::MAX as u32
                    {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    entry.flow.peer_consumed.store(consumed, Ordering::Release);
                    entry.flow.peer_window.store(window, Ordering::Release);
                    entry.flow.changed.wake();
                }
                continue;
            }
            if cmd == 1 {
                if let Some(entry) = read_shared.state.lock().unwrap().streams.remove(&id) {
                    entry.remote_fin.store(true, Ordering::Release);
                    entry.flow.changed.wake();
                }
                continue;
            }
            if cmd == 3 || length == 0 {
                tokio::task::yield_now().await;
                continue;
            }
            if length > options.stream_buffer || length > options.receive_buffer {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let permit = receive_budget
                .clone()
                .acquire_many_owned(receive_charge(length, options.receive_buffer) as u32)
                .await
                .map_err(|_| io::ErrorKind::ConnectionAborted)?;
            let mut data = BytesMut::with_capacity(length);
            while data.len() < length {
                let remaining = length - data.len();
                let n = reader.read_buf(&mut (&mut data).limit(remaining)).await?;
                if n == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
            }
            let target = read_shared
                .state
                .lock()
                .unwrap()
                .streams
                .get(&id)
                .map(|e| (e.receive.clone(), e.close.clone()));
            if let Some((receive, close)) = target
                && !close.is_cancelled()
            {
                let packet = Packet {
                    data: data.freeze(),
                    _permit: permit,
                };
                if let Err(mpsc::error::TrySendError::Full(packet)) = receive.try_send(packet) {
                    tokio::select! {biased;()=close.cancelled()=>{},_=receive.send(packet)=>{}}
                }
            }
        }
    };
    let write = async move {
        let mut processed = 0;
        // Keep only completion senders and one bounded batch scratch buffer
        // flushed before every recv/flush wait; never a second payload queue.
        let mut completions = Vec::with_capacity(crate::limits::SING_MUX_COMMAND_QUEUE);
        let mut autonomous_completions = Vec::with_capacity(crate::limits::SING_MUX_COMMAND_QUEUE);
        let mut wire = Vec::new();
        let duration = options
            .keepalive
            .unwrap_or(std::time::Duration::from_secs(24 * 3600));
        let mut keepalive =
            tokio::time::interval_at(tokio::time::Instant::now() + duration, duration);
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            // A canceled stream always has a FIN path even if the data queue is
            // full. No unbounded "control queue" and no try_send/drop fallback.
            let mut handled_control = false;
            if shared.control_pending.swap(false, Ordering::AcqRel) {
                let closing = {
                    let mut state = shared.state.lock().unwrap();
                    let id = state
                        .streams
                        .iter()
                        .find(|(_, e)| e.close.is_cancelled())
                        .map(|(id, _)| *id);
                    id.and_then(|id| state.streams.remove(&id).map(|_| id))
                };
                if let Some(id) = closing {
                    shared.control_pending.store(true, Ordering::Release);
                    send(&mut writer, options.version, 1, id, &[]).await?;
                    handled_control = true;
                } else if options.version == 2 {
                    let update = {
                        let state = shared.state.lock().unwrap();
                        state.streams.iter().find_map(|(id, e)| {
                            e.flow
                                .update
                                .swap(false, Ordering::AcqRel)
                                .then(|| (*id, e.flow.consumed.load(Ordering::Acquire)))
                        })
                    };
                    if let Some((id, consumed)) = update {
                        shared.control_pending.store(true, Ordering::Release);
                        let mut data = [0; 8];
                        data[..4].copy_from_slice(&consumed.to_le_bytes());
                        data[4..].copy_from_slice(&(options.stream_buffer as u32).to_le_bytes());
                        send(&mut writer, options.version, 4, id, &data).await?;
                        handled_control = true;
                    }
                }
            }
            if !handled_control {
                let frame = tokio::select! {
                    ()=shared.changed.notified()=>continue,
                    _=keepalive.tick(),if options.keepalive.is_some()=>{
                        if epoch.elapsed().as_millis() as u64-last_read.load(Ordering::Acquire)>3*duration.as_millis() as u64 {return Err(io::ErrorKind::TimedOut.into());}
                        send(&mut writer,options.version,3,0,&[]).await?;continue;
                    },
                    frame=frames.recv()=>{let Some(frame)=frame else {return Ok::<(),io::Error>(());};frame}
                };
                let mut command = frame;
                let mut count = 0;
                wire.clear();
                loop {
                    let mut flush_barrier = false;
                    match command {
                        Command::Flush(done) => {
                            // FIFO after all earlier DATA writes. Its receiver
                            // remains in Stream even if a flush future is dropped.
                            completions.push(done);
                            flush_barrier = true;
                        }
                        Command::Frame(Frame {
                            cmd,
                            id,
                            data,
                            close,
                            remote_fin,
                            done,
                        }) => {
                            let alive =
                                !close.is_cancelled() && !remote_fin.load(Ordering::Acquire);
                            if alive {
                                push_frame(&mut wire, options.version, cmd, id, &data);
                                if autonomous_writes && cmd == 2 {
                                    // This capability is restricted to owned
                                    // XHTTP drivers that advance accepted bodies
                                    // independently. It never weakens explicit flush.
                                    autonomous_completions.push(done);
                                } else {
                                    completions.push(done);
                                }
                            } else {
                                let _ = done.send(Err(io::ErrorKind::BrokenPipe.into()));
                            }
                            // No second payload queue: drop the owned Bytes
                            // immediately after encoding into the batch slice.
                            drop(data);
                        }
                    }
                    count += 1;
                    let control_pending = shared.control_pending.load(Ordering::Acquire);
                    // A queued strong ticket may share one later real flush
                    // with already queued commands. No write crosses a Pending
                    // flush and no receipt is completed before that real flush.
                    if (flush_barrier && !coalesce_queued_flush)
                        || count == crate::limits::SING_MUX_COMMAND_QUEUE
                        || processed + count >= crate::limits::IO_POLL_BUDGET
                        || wire.len() + 8 + options.frame_size > 64 * 1024
                        || control_pending
                    {
                        break;
                    }
                    match frames.try_recv() {
                        Ok(next) => command = next,
                        Err(_) => break,
                    }
                }
                let mut result = if wire.is_empty() {
                    Ok(())
                } else {
                    writer.write_all(&wire).await
                };
                wire.clear();
                if wire.capacity() > 64 * 1024 {
                    wire.shrink_to(64 * 1024);
                }
                if !autonomous_completions.is_empty() {
                    let write_error = result.as_ref().err().map(|error| error.kind());
                    for done in autonomous_completions.drain(..) {
                        let _ = done.send(match write_error {
                            Some(kind) => Err(kind.into()),
                            None => Ok(()),
                        });
                    }
                }
                if result.is_ok() && !completions.is_empty() {
                    result = writer.flush().await;
                }
                let error = result.err().map(|error| error.kind());
                for done in completions.drain(..) {
                    let _ = done.send(match error {
                        Some(kind) => Err(kind.into()),
                        None => Ok(()),
                    });
                }
                if error.is_some() {
                    return Err(io::ErrorKind::ConnectionAborted.into());
                }
                processed += count;
                if processed >= crate::limits::IO_POLL_BUDGET {
                    processed = 0;
                    tokio::task::yield_now().await;
                }
                continue;
            }
            processed += 1;
            if processed >= crate::limits::IO_POLL_BUDGET {
                processed = 0;
                tokio::task::yield_now().await;
            }
        }
    };
    let driver = async move {
        let _lifetime = lifetime;
        tokio::select! {
            _=read=>{},
            _=write=>{}
        }
    };
    Ok((client, driver))
}
async fn send<W: AsyncWrite + Unpin>(
    writer: &mut W,
    version: u8,
    cmd: u8,
    id: u32,
    data: &[u8],
) -> io::Result<()> {
    debug_assert!(data.len() <= 8);
    let mut frame = [0; 16];
    frame[0] = version;
    frame[1] = cmd;
    frame[2..4].copy_from_slice(&(data.len() as u16).to_le_bytes());
    frame[4..8].copy_from_slice(&id.to_le_bytes());
    frame[8..8 + data.len()].copy_from_slice(data);
    writer.write_all(&frame[..8 + data.len()]).await?;
    writer.flush().await
}
fn push_frame(wire: &mut Vec<u8>, version: u8, cmd: u8, id: u32, data: &[u8]) {
    let mut header = [0; 8];
    header[0] = version;
    header[1] = cmd;
    header[2..4].copy_from_slice(&(data.len() as u16).to_le_bytes());
    header[4..8].copy_from_slice(&id.to_le_bytes());
    wire.extend_from_slice(&header);
    wire.extend_from_slice(data);
}
struct Stream {
    id: u32,
    shared: Arc<Shared>,
    write: PollSender<Command>,
    receive: Option<mpsc::Receiver<Packet>>,
    receive_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    flow: Arc<Flow>,
    since_update: u32,
    close: CancellationToken,
    cancelled: Pin<Box<dyn Future<Output = ()> + Send>>,
    remote_fin: Arc<AtomicBool>,
    pending: Option<oneshot::Receiver<io::Result<()>>>,
    pending_is_flush: bool,
    dirty: bool,
    data: Bytes,
}
impl Stream {
    fn stop(&mut self) {
        self.close.cancel();
        self.shared.control_pending.store(true, Ordering::Release);
        self.shared.changed.notify_one();
        self.pending.take();
        self.write.abort_send();
        self.receive.take();
        self.data = Bytes::new();
        self.receive_permit.take();
    }
    fn flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.cancelled.as_mut().poll(cx).is_ready() {
            self.stop();
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if let Some(pending) = &mut self.pending {
            ready!(Pin::new(pending).poll(cx)).map_err(|_| io::ErrorKind::BrokenPipe)??;
            self.pending = None;
            if self.pending_is_flush {
                self.pending_is_flush = false;
                self.dirty = false;
            }
        }
        Poll::Ready(Ok(()))
    }
    fn poll_flush_barrier(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.flush_pending(cx))?;
        if !self.shared.autonomous_writes || !self.dirty {
            return Poll::Ready(Ok(()));
        }
        ready!(self.write.poll_reserve(cx)).map_err(|_| io::ErrorKind::BrokenPipe)?;
        let (done, completed) = oneshot::channel();
        self.write
            .send_item(Command::Flush(done))
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        self.pending = Some(completed);
        self.pending_is_flush = true;
        self.flush_pending(cx)
    }
}
impl Drop for Stream {
    fn drop(&mut self) {
        self.stop();
    }
}
impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.cancelled.as_mut().poll(cx).is_ready() {
            self.stop();
            return Poll::Ready(Ok(()));
        }
        if self.data.is_empty() {
            let Some(receive) = self.receive.as_mut() else {
                return Poll::Ready(Ok(()));
            };
            match ready!(receive.poll_recv(cx)) {
                Some(packet) => {
                    self.data = packet.data;
                    self.receive_permit = Some(packet._permit);
                }
                None => return Poll::Ready(Ok(())),
            }
        }
        let n = out.remaining().min(self.data.len());
        out.put_slice(&self.data[..n]);
        self.data.advance(n);
        if self.data.is_empty() {
            // Advancing Bytes does not release its backing allocation. Retain
            // the whole admission permit until that allocation is dropped.
            self.data = Bytes::new();
            self.receive_permit.take();
        }
        if self.shared.options.version == 2 {
            let before = self.flow.consumed.fetch_add(n as u32, Ordering::AcqRel);
            self.since_update = self.since_update.wrapping_add(n as u32);
            if before == 0 || self.since_update as usize >= self.shared.options.stream_buffer / 2 {
                self.since_update = 0;
                self.flow.update.store(true, Ordering::Release);
                self.shared.control_pending.store(true, Ordering::Release);
                self.shared.changed.notify_one();
            }
        }
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.flush_pending(cx))?;
        self.flow.changed.register(cx.waker());
        if self.remote_fin.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let credit = if self.shared.options.version == 2 {
            self.flow.credit() as usize
        } else {
            usize::MAX
        };
        if credit == 0 {
            // A window-blocked flow must leave queue capacity for other streams.
            self.write.abort_send();
            return Poll::Pending;
        }
        ready!(self.write.poll_reserve(cx)).map_err(|_| io::ErrorKind::BrokenPipe)?;
        let size = buf.len().min(self.shared.options.frame_size).min(credit);
        let (tx, rx) = oneshot::channel();
        let id = self.id;
        let close = self.close.clone();
        let remote_fin = self.remote_fin.clone();
        self.flow.written.fetch_add(size as u32, Ordering::AcqRel);
        self.write
            .send_item(Command::Frame(Frame {
                cmd: 2,
                id,
                data: Bytes::copy_from_slice(&buf[..size]),
                close,
                remote_fin,
                done: tx,
            }))
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        self.pending = Some(rx);
        self.dirty = true;
        Poll::Ready(Ok(size))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush_barrier(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.close.is_cancelled() {
            self.stop();
            return Poll::Ready(Ok(()));
        }
        ready!(self.poll_flush_barrier(cx))?;
        self.stop();
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
#[path = "smux_tests.rs"]
mod tests;

#[cfg(test)]
mod version_two_tests {
    use super::*;
    #[tokio::test]
    async fn v2_zero_credit_streams_leave_shared_send_capacity_available() {
        use std::{future::poll_fn, time::Duration};
        fn frame(command: u8, id: u32, data: &[u8]) -> Vec<u8> {
            let mut wire = vec![2, command];
            wire.extend_from_slice(&(data.len() as u16).to_le_bytes());
            wire.extend_from_slice(&id.to_le_bytes());
            wire.extend_from_slice(data);
            wire
        }
        let (raw, mut peer) = tokio::io::duplex(64 * 1024);
        let (client, driver) = with_options(
            Box::new(raw),
            Options {
                version: 2,
                ..Default::default()
            },
        )
        .unwrap();
        let mut driver = tokio::spawn(driver);
        let result = tokio::time::timeout(Duration::from_secs(2), async {
            let mut streams = Vec::new();
            let mut ids = Vec::new();
            for _ in 0..=crate::limits::SING_MUX_COMMAND_QUEUE {
                streams.push(client.open().await?);
                let mut syn = [0; 8];
                peer.read_exact(&mut syn).await?;
                ids.push(u32::from_le_bytes(syn[4..].try_into().unwrap()));
            }
            let mut healthy = streams.pop().unwrap();
            let normal_id = *ids.last().unwrap();
            for &id in &ids[..streams.len()] {
                peer.write_all(&frame(4, id, &[0; 8])).await?;
            }
            // Reading a later PSH proves all preceding zero-window UPDs parsed.
            peer.write_all(&frame(2, normal_id, b"r")).await?;
            let mut marker = [0];
            healthy.read_exact(&mut marker).await?;
            let mut update = [0; 16];
            peer.read_exact(&mut update).await?; // Drain the marker's own UPD.
            let mut held: Vec<_> = streams
                .iter_mut()
                .map(|stream| Box::pin(stream.write_all(b"x")))
                .collect();
            let all_pending = poll_fn(|cx| {
                Poll::Ready(
                    held.iter_mut()
                        .map(|write| write.as_mut().poll(cx).is_pending())
                        .all(|p| p),
                )
            })
            .await;
            let normal = tokio::time::timeout(Duration::from_millis(150), async {
                healthy.write_all(b"h").await?;
                healthy.flush().await?;
                let mut wire = [0; 9];
                peer.read_exact(&mut wire).await?;
                Ok::<_, io::Error>(wire)
            })
            .await;
            // A real UPD must still wake and permit a previously blocked writer.
            peer.write_all(&frame(4, ids[0], &[0, 0, 0, 0, 1, 0, 0, 0]))
                .await?;
            let restored = tokio::time::timeout(Duration::from_millis(150), async {
                held[0].as_mut().await?;
                let mut wire = [0; 9];
                peer.read_exact(&mut wire).await?;
                Ok::<_, io::Error>(wire)
            })
            .await;
            // Invalid peer framing ends the actual driver and wakes zero-credit writers.
            peer.write_all(&[9, 0, 0, 0, 0, 0, 0, 0]).await?;
            let stopped = tokio::time::timeout(Duration::from_millis(150), held[1].as_mut()).await;
            drop(held);
            drop(streams);
            drop(healthy);
            Ok::<_, io::Error>((
                all_pending,
                marker,
                update,
                normal,
                restored,
                stopped,
                frame(2, normal_id, b"h"),
                frame(2, ids[0], b"x"),
            ))
        })
        .await;
        // Both timeout/error paths drop held writes and streams before joining.
        drop(client);
        drop(peer);
        let joined = tokio::time::timeout(Duration::from_secs(1), &mut driver).await;
        if joined.is_err() {
            driver.abort();
            let _ = driver.await;
        }
        assert!(
            joined.is_ok_and(|result| result.is_ok()),
            "smux driver did not join"
        );
        let (pending, marker, update, normal, restored, stopped, expected, resumed) = result
            .expect("memory fixture timed out")
            .expect("memory fixture IO failed");
        assert!(pending, "zero-window writes were unexpectedly accepted");
        assert_eq!(&marker, b"r");
        assert_eq!(&update[..2], &[2, 4]);
        assert_eq!(
            normal
                .expect("healthy stream blocked by zero-credit streams")
                .unwrap()
                .as_slice(),
            expected
        );
        assert_eq!(
            restored
                .expect("UPD did not wake the blocked writer")
                .unwrap()
                .as_slice(),
            resumed
        );
        assert!(
            matches!(stopped, Ok(Err(error)) if error.kind() == io::ErrorKind::BrokenPipe),
            "driver close did not reject a zero-credit write"
        );
    }
    #[tokio::test]
    async fn v2_updates_open_credit_and_acknowledge_consumed_bytes() {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let (raw, mut peer) = tokio::io::duplex(31);
            let (client, driver) = with_options(
                Box::new(raw),
                Options {
                    version: 2,
                    ..Default::default()
                },
            )
            .unwrap();
            let driver = tokio::spawn(driver);
            let mut stream = client.open().await.unwrap();
            let mut syn = [0; 8];
            peer.read_exact(&mut syn).await.unwrap();
            assert_eq!(syn, [2, 0, 0, 0, 3, 0, 0, 0]);
            peer.write_all(&[2, 4, 8, 0, 3, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0])
                .await
                .unwrap();
            tokio::task::yield_now().await;
            assert_eq!(stream.write(b"payload").await.unwrap(), 4);
            let mut sent = [0; 12];
            peer.read_exact(&mut sent).await.unwrap();
            assert_eq!(&sent[8..], b"payl");
            stream.flush().await.unwrap();
            peer.write_all(&[2, 2, 3, 0, 3, 0, 0, 0, b'a', b'c', b'k'])
                .await
                .unwrap();
            let mut read = [0; 3];
            stream.read_exact(&mut read).await.unwrap();
            assert_eq!(&read, b"ack");
            let mut update = [0; 16];
            peer.read_exact(&mut update).await.unwrap();
            assert_eq!(&update[..8], &[2, 4, 8, 0, 3, 0, 0, 0]);
            assert_eq!(&update[8..12], &3u32.to_le_bytes());
            drop(stream);
            drop(client);
            drop(peer);
            driver.await.unwrap();
        })
        .await
        .unwrap();
    }
}
