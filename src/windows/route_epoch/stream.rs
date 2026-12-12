use crate::dispatch::BoxStream;
use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

/// Retained HTTP transports can be polled by independent reader and writer tasks.
pub(super) struct RouteStream {
    inner: Option<BoxStream>,
    reader: Pin<Box<WaitForCancellationFutureOwned>>,
    writer: Pin<Box<WaitForCancellationFutureOwned>>,
}

impl RouteStream {
    pub(super) fn new(inner: BoxStream, route: &CancellationToken) -> Self {
        Self {
            inner: Some(inner),
            reader: Box::pin(route.clone().cancelled_owned()),
            writer: Box::pin(route.clone().cancelled_owned()),
        }
    }

    fn open(&mut self, cx: &mut Context<'_>, writing: bool) -> io::Result<&mut BoxStream> {
        let waiter = if writing {
            &mut self.writer
        } else {
            &mut self.reader
        };
        if self.inner.is_some() && waiter.as_mut().poll(cx).is_ready() {
            self.inner.take();
        }
        self.inner
            .as_mut()
            .ok_or_else(|| io::ErrorKind::ConnectionAborted.into())
    }
}

impl AsyncRead for RouteStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(self.open(cx, false)?).poll_read(cx, buf)
    }
}

impl AsyncWrite for RouteStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.open(cx, true)?).poll_write(cx, buf)
    }
    fn is_write_vectored(&self) -> bool {
        self.inner
            .as_ref()
            .is_some_and(|stream| stream.is_write_vectored())
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.open(cx, true)?).poll_write_vectored(cx, bufs)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.open(cx, true)?).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.open(cx, true)?).poll_shutdown(cx)
    }
}
