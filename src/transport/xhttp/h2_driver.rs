//! HTTP/2 idle PING ownership over an already protected byte stream.
use super::{BoxStream, ConnectionGuard, DriverOwner, SendRequest, io_other};
use crate::transport::h2_write::{Sender, Writes};
use std::{
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::Instant,
};
use tokio_util::sync::CancellationToken;

pub(super) async fn connect(
    raw: BoxStream,
    send_buffer: usize,
    period: i32,
    owner: &DriverOwner,
    private_active_h2: bool,
    route_child: Option<CancellationToken>,
    data_frame_budget: Option<usize>,
) -> io::Result<(SendRequest, Arc<ConnectionGuard>)> {
    let last_read = Arc::new(Mutex::new(Instant::now()));
    let (raw, writes) = Writes::wrap(raw);
    let mut builder = h2::client::Builder::new();
    builder
        .max_header_list_size(super::MAX_H2_HEADER_LIST_SIZE)
        .max_send_buffer_size(send_buffer)
        .enable_push(false);
    if let Some(overhead) = data_frame_budget {
        // One association and its download stream share the same byte allowance.
        let window = crate::limits::XHTTP_H2_DATAGRAM_RECEIVE_WINDOW as u32;
        builder
            .data_frame_budget(overhead)
            .initial_connection_window_size(window)
            .initial_window_size(window);
    }
    if private_active_h2 {
        // Reserve only one logical stream until the peer advertises its limit.
        builder.initial_max_send_streams(1);
    }
    let (sender, mut connection) = builder
        .handshake(ActivityIo {
            raw: Box::new(raw),
            last_read: last_read.clone(),
        })
        .await
        .map_err(io_other)?;
    let mut ping = connection.ping_pong().expect("single XHTTP PING owner");
    let drive = async move {
        if period < 0 {
            let _ = connection.await;
            return;
        }
        let interval = Duration::from_secs(if period == 0 { 45 } else { period as u64 });
        loop {
            let idle_at = *last_read.lock().unwrap() + interval;
            tokio::select! {
                _ = &mut connection => break,
                () = tokio::time::sleep_until(idle_at) => {
                    if Instant::now() < *last_read.lock().unwrap() + interval {continue;}
                    tokio::select! {
                        _ = &mut connection => break,
                        result = tokio::time::timeout(Duration::from_secs(15), ping.ping(h2::Ping::opaque())) => {
                            if !matches!(result, Ok(Ok(_))) {break;}
                        }
                    }
                }
            }
        }
    };
    let driver = if let Some(route_child) = route_child {
        // Closing one carrier cancels only its child, while the route and node
        // owners can independently stop all their live carriers.
        let cancel = route_child.clone();
        let node_stop = owner.cancellation.clone();
        owner.spawn_managed(
            async move {
                tokio::select! { biased;
                    () = cancel.cancelled() => {},
                    () = node_stop.cancelled() => {},
                    () = drive => {},
                }
            },
            route_child,
        )?
    } else {
        owner.spawn(drive)?
    };
    Ok((
        SendRequest::H2(Sender {
            request: sender,
            writes,
        }),
        Arc::new(driver),
    ))
}

struct ActivityIo {
    raw: BoxStream,
    last_read: Arc<Mutex<Instant>>,
}
impl AsyncRead for ActivityIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.raw).poll_read(cx, buf);
        if buf.filled().len() > before {
            *self.last_read.lock().unwrap() = Instant::now();
        }
        result
    }
}
impl AsyncWrite for ActivityIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.raw).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.raw).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.raw).poll_shutdown(cx)
    }
}
