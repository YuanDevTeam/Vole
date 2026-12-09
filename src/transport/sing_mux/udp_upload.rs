//! Gather ready writes from one addressed UDP stream before handing them to H2.
use super::*;
use futures_util::task::AtomicWaker;
use tokio::io::{AsyncReadExt, ReadHalf, SimplexStream, WriteHalf};
use tokio::sync::Notify;

const BATCH: usize = crate::limits::SING_MUX_CHUNK;

#[derive(Default)]
struct Progress {
    requested: u64,
    flushed: u64,
    finished: bool,
    error: Option<io::ErrorKind>,
}

#[derive(Default)]
struct Shared {
    progress: Mutex<Progress>,
    changed: Notify,
    writer: AtomicWaker,
    reader: AtomicWaker,
}

struct Stream {
    reader: ReadHalf<BoxStream>,
    queue: WriteHalf<SimplexStream>,
    accepted: u64,
    shared: Arc<Shared>,
    cancel: CancellationToken,
}

impl Stream {
    fn check_open(&self) -> io::Result<()> {
        if self.cancel.is_cancelled() {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        if let Some(error) = self.shared.progress.lock().unwrap().error {
            return Err(error.into());
        }
        Ok(())
    }
}

pub(super) fn wrap(raw: BoxStream, parent: &CancellationToken, tasks: &TaskTracker) -> BoxStream {
    let (reader, writer) = tokio::io::split(raw);
    let (input, queue) = tokio::io::simplex(BATCH);
    let shared = Arc::<Shared>::default();
    let cancel = parent.child_token();
    let owner = cancel.clone();
    let progress = shared.clone();
    tasks.spawn(observation::task(async move {
        let result = tokio::select! { biased;
            () = owner.cancelled() => Err(io::ErrorKind::ConnectionAborted.into()),
            result = drain(input, writer, &progress) => result,
        };
        {
            let mut state = progress.progress.lock().unwrap();
            state.error = result.err().map(|error| error.kind());
            state.finished = true;
        }
        progress.writer.wake();
        progress.reader.wake();
    }));
    Box::new(Stream {
        reader,
        queue,
        accepted: 0,
        shared,
        cancel,
    })
}

async fn drain(
    mut input: ReadHalf<SimplexStream>,
    mut writer: WriteHalf<BoxStream>,
    shared: &Shared,
) -> io::Result<()> {
    let mut data = vec![0; BATCH];
    let mut delivered = 0u64;
    loop {
        let changed = shared.changed.notified();
        let flushing = {
            let state = shared.progress.lock().unwrap();
            state.requested > state.flushed && state.requested <= delivered
        };
        if flushing {
            writer.flush().await?;
            shared.progress.lock().unwrap().flushed = delivered;
            shared.writer.wake();
            continue;
        }
        let count = tokio::select! { biased;
            () = changed => continue,
            count = input.read(&mut data) => count?,
        };
        if count == 0 {
            writer.flush().await?;
            writer.shutdown().await?;
            shared.progress.lock().unwrap().flushed = delivered;
            return Ok(());
        }
        writer.write_all(&data[..count]).await?;
        delivered = delivered
            .checked_add(count as u64)
            .ok_or(io::ErrorKind::InvalidData)?;
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.shared.reader.register(cx.waker());
        self.check_open()?;
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.shared.writer.register(cx.waker());
        self.check_open()?;
        self.accepted
            .checked_add(data.len() as u64)
            .ok_or(io::ErrorKind::InvalidData)?;
        let count = ready!(Pin::new(&mut self.queue).poll_write(cx, data))?;
        self.accepted += count as u64;
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.shared.writer.register(cx.waker());
        if self.cancel.is_cancelled() {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        let mut state = self.shared.progress.lock().unwrap();
        if let Some(error) = state.error {
            return Poll::Ready(Err(error.into()));
        }
        if state.flushed == self.accepted {
            return Poll::Ready(Ok(()));
        }
        if self.accepted > state.requested {
            state.requested = self.accepted;
            drop(state);
            self.shared.changed.notify_one();
        }
        Poll::Pending
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.shared.writer.register(cx.waker());
        self.check_open()?;
        ready!(Pin::new(&mut self.queue).poll_shutdown(cx))?;
        let state = self.shared.progress.lock().unwrap();
        if let Some(error) = state.error {
            return Poll::Ready(Err(error.into()));
        }
        if state.finished {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::atomic::AtomicBool, time::Duration};
    use tokio::io::DuplexStream;

    #[derive(Default)]
    struct Gate {
        hold_flush: AtomicBool,
        flush_waker: AtomicWaker,
        largest_write: AtomicUsize,
    }

    struct Wire(DuplexStream, Arc<Gate>);
    impl AsyncRead for Wire {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            out: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, out)
        }
    }
    impl AsyncWrite for Wire {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            input: &[u8],
        ) -> Poll<io::Result<usize>> {
            let n = ready!(Pin::new(&mut self.0).poll_write(cx, input))?;
            self.1.largest_write.fetch_max(n, Ordering::AcqRel);
            Poll::Ready(Ok(n))
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.1.flush_waker.register(cx.waker());
            if self.1.hold_flush.load(Ordering::Acquire) {
                return Poll::Pending;
            }
            Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            ready!(self.as_mut().poll_flush(cx))?;
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn batches_ready_bytes_preserves_sparse_progress_flush_and_response_tail() {
        tokio::time::timeout(Duration::from_secs(2), async {
            let (raw, mut peer) = tokio::io::duplex(4 * BATCH);
            let gate = Arc::<Gate>::default();
            let parent = CancellationToken::new();
            let tasks = TaskTracker::new();
            let mut io = wrap(Box::new(Wire(raw, gate.clone())), &parent, &tasks);
            io.write_all(b"first").await.unwrap();
            let mut first = [0; 5];
            peer.read_exact(&mut first).await.unwrap();
            assert_eq!(&first, b"first");
            gate.hold_flush.store(true, Ordering::Release);
            let mut expected = Vec::new();
            for i in 1u8..=8 {
                let data = [i; 1209];
                io.write_all(&data).await.unwrap();
                expected.extend_from_slice(&data);
            }
            assert!(futures_util::poll!(std::pin::pin!(io.flush())).is_pending());
            let mut received = vec![0; expected.len()];
            peer.read_exact(&mut received).await.unwrap();
            assert_eq!(received, expected);
            assert!(gate.largest_write.load(Ordering::Acquire) > 1209);
            assert!(futures_util::poll!(std::pin::pin!(io.flush())).is_pending());
            gate.hold_flush.store(false, Ordering::Release);
            gate.flush_waker.wake();
            io.flush().await.unwrap();
            io.shutdown().await.unwrap();
            assert_eq!(peer.read(&mut first).await.unwrap(), 0);
            peer.write_all(b"reply").await.unwrap();
            io.read_exact(&mut first).await.unwrap();
            assert_eq!(&first, b"reply");
            drop(io);
            tasks.close();
            tasks.wait().await;
            assert!(!parent.is_cancelled());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn bounded_upload_stops_with_the_node_while_the_peer_cannot_read() {
        tokio::time::timeout(Duration::from_secs(2), async {
            let (raw, _peer) = tokio::io::duplex(1);
            let parent = CancellationToken::new();
            let tasks = TaskTracker::new();
            let mut io = wrap(Box::new(raw), &parent, &tasks);
            let block = vec![1; BATCH];
            io.write_all(&block).await.unwrap();
            io.write_all(&block).await.unwrap();
            assert!(futures_util::poll!(std::pin::pin!(io.write(&[3]))).is_pending());
            assert!(futures_util::poll!(std::pin::pin!(io.flush())).is_pending());
            parent.cancel();
            assert!(io.write(&[4]).await.is_err());
            assert!(io.flush().await.is_err());
            tasks.close();
            tasks.wait().await;
        })
        .await
        .unwrap();
    }
}
