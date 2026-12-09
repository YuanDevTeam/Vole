//! Bound proxy carriers belong to one Android Network registration. Revocation
//! wakes pending datagram IO as well as the logical streams retained by HTTP.
use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

use async_trait::async_trait;
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

use crate::{
    dispatch::{BoxStream, DatagramBudget, DatagramTransport, DispatchError, OwnedDatagramSend},
    outbound::owned_stream::OwnedStream,
    session::{Datagram, Destination},
};

pub(super) fn stream(io: BoxStream, revoked: &CancellationToken) -> BoxStream {
    Box::new(OwnedStream::new(io, revoked.child_token()))
}

pub(super) async fn while_registered<T>(
    revoked: &CancellationToken,
    operation: impl Future<Output = Result<T, DispatchError>>,
) -> Result<T, DispatchError> {
    tokio::select! {
        biased;
        () = revoked.cancelled() => Err(DispatchError::NetworkUnreachable),
        result = operation => result,
    }
}

pub(super) fn datagram(
    inner: Box<dyn DatagramTransport>,
    revoked: &CancellationToken,
) -> Result<Box<dyn DatagramTransport>, DispatchError> {
    if revoked.is_cancelled() {
        return Err(DispatchError::NetworkUnreachable);
    }
    Ok(Box::new(BoundDatagram {
        inner,
        revoked: revoked.clone(),
        wait: Box::pin(revoked.clone().cancelled_owned()),
    }))
}

struct BoundDatagram {
    inner: Box<dyn DatagramTransport>,
    revoked: CancellationToken,
    wait: Pin<Box<WaitForCancellationFutureOwned>>,
}

#[async_trait]
impl DatagramTransport for BoundDatagram {
    fn android_network_revoked(&self) -> Option<WaitForCancellationFutureOwned> {
        Some(self.revoked.clone().cancelled_owned())
    }

    fn supports_shared_destinations(&self) -> bool {
        self.inner.supports_shared_destinations()
    }
    fn payload_budget(&self, peer: &Destination) -> DatagramBudget {
        self.inner.payload_budget(peer)
    }
    fn send_owned(&mut self, packet: Datagram) -> Result<OwnedDatagramSend, Datagram> {
        if self.revoked.is_cancelled() {
            return Ok(Box::pin(async { Err(DispatchError::NetworkUnreachable) }));
        }
        let send = self.inner.send_owned(packet)?;
        let revoked = self.revoked.clone();
        Ok(Box::pin(
            async move { while_registered(&revoked, send).await },
        ))
    }
    async fn send(&mut self, packet: Datagram) -> Result<(), DispatchError> {
        while_registered(&self.revoked, self.inner.send(packet)).await
    }
    fn supports_poll_receive(&self) -> bool {
        self.inner.supports_poll_receive()
    }
    fn poll_receive(
        &mut self,
        cx: &mut Context<'_>,
        scratch: &mut Vec<u8>,
    ) -> Poll<Result<Datagram, DispatchError>> {
        if self.wait.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(DispatchError::NetworkUnreachable));
        }
        self.inner.poll_receive(cx, scratch)
    }
    async fn receive(&mut self) -> Result<Datagram, DispatchError> {
        while_registered(&self.revoked, self.inner.receive()).await
    }
    async fn close(&mut self) -> Result<(), DispatchError> {
        self.inner.close().await
    }
}
