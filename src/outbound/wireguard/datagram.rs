use super::engine::Engine;
use crate::{
    dispatch::{DatagramBudget, DatagramTransport, DispatchError},
    dns::resolution::ResolutionContext,
    outbound::DEFAULT_ESTABLISH_TIMEOUT,
    session::{Datagram, DatagramSession, Destination},
};
use async_trait::async_trait;
use bytes::Bytes;
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};
use tokio::{sync::mpsc, time::Instant};
use vole_netstack::{Packet, UdpDatagram, encode_udp_packet_into};

pub(super) use crate::outbound::udp_lease::{Registry, Slot};

pub(super) struct Datagrams {
    engine: Arc<Engine>,
    slot: Option<Arc<Slot>>,
    receiver: mpsc::Receiver<Datagram>,
    resolution: ResolutionContext,
    session: DatagramSession,
    budget: DatagramBudget,
    frame: Vec<u8>,
}
impl Datagrams {
    pub fn new(
        engine: Arc<Engine>,
        request: DatagramBudget,
        resolution: ResolutionContext,
        session: DatagramSession,
    ) -> Result<Self, DispatchError> {
        let overhead = if engine.ipv6.is_some() { 48 } else { 28 };
        let maximum = (engine.mtu - overhead) as u16;
        let budget = DatagramBudget::new(
            maximum.min(request.transmit()),
            maximum.min(request.receive()),
        );
        let (slot, receiver) = engine.registry.open("WireGuard", budget.receive())?;
        let mtu = engine.mtu;
        Ok(Self {
            engine,
            slot: Some(slot),
            receiver,
            resolution,
            session,
            budget,
            frame: Vec::with_capacity(mtu),
        })
    }
    fn port(&self) -> Result<u16, DispatchError> {
        self.slot
            .as_ref()
            .map(|slot| slot.port)
            .ok_or(DispatchError::ConnectionRefused)
    }
}
#[async_trait]
impl DatagramTransport for Datagrams {
    fn supports_shared_destinations(&self) -> bool {
        // The lease owns an inner source port; each packet selects its own
        // destination/peer and replies retain their actual source address.
        true
    }
    fn payload_budget(&self, _: &Destination) -> DatagramBudget {
        self.budget
    }
    async fn send(&mut self, datagram: Datagram) -> Result<(), DispatchError> {
        let port = self.port()?;
        if datagram.payload.len() > usize::from(self.budget.transmit()) {
            return Err(DispatchError::Other(
                "WireGuard datagram exceeds transmit budget".into(),
            ));
        }
        let deadline = Instant::now() + DEFAULT_ESTABLISH_TIMEOUT;
        let destination =
            super::resolver::resolve(&self.engine, &datagram.remote, &self.resolution, deadline)
                .await?;
        let context = crate::outbound::EstablishContext::with_resolution(
            DEFAULT_ESTABLISH_TIMEOUT,
            self.resolution.clone(),
        )
        .with_metadata(&self.session.metadata)
        .capped_by(deadline);
        let channel = self
            .engine
            .peer(destination.ip(), self.session.clone(), &context)
            .await?;
        let source = SocketAddr::new(self.engine.local(destination.ip())?, port);
        encode_udp_packet_into(
            &UdpDatagram::new(source, destination, datagram.payload),
            self.engine.mtu,
            &mut self.frame,
        )
        .map_err(|_| DispatchError::Other("invalid WireGuard datagram".into()))?;
        let packet = Packet::new(Bytes::copy_from_slice(&self.frame));
        tokio::select! {biased;
            ()=self.engine.cancel.cancelled()=>Err(DispatchError::ConnectionRefused),
            result=tokio::time::timeout_at(deadline,channel.tx.send(packet))=>result.map_err(|_|DispatchError::TimedOut)?.map_err(|_|DispatchError::ConnectionRefused),
        }
    }
    async fn receive(&mut self) -> Result<Datagram, DispatchError> {
        self.port()?;
        tokio::select! {biased;()=self.engine.cancel.cancelled()=>Err(DispatchError::ConnectionRefused),datagram=self.receiver.recv()=>datagram.ok_or(DispatchError::ConnectionRefused)}
    }
    async fn close(&mut self) -> Result<(), DispatchError> {
        self.slot.take();
        self.receiver.close();
        while self.receiver.try_recv().is_ok() {}
        self.frame = Vec::new();
        Ok(())
    }
}

pub(super) fn local_destination(
    config: &crate::config::WireGuardOutboundConfig,
    destination: IpAddr,
) -> bool {
    match destination {
        IpAddr::V4(ip) => config.ipv4 == Some(ip),
        IpAddr::V6(ip) => config.ipv6 == Some(ip),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::OutboundConnector;
    use crate::outbound::udp_lease::RESPONSE_QUEUE;
    use crate::{
        outbound::EstablishContext, resources::observation::ResourceProbe, session::InboundKind,
    };

    #[tokio::test]
    async fn wireguard_memory_closed_udp_releases_queued_replies_and_frame() {
        let probe = ResourceProbe::default();
        probe
            .scope(async {
                let (outbound, _, _) = super::super::tests::outbound(false);
                let engine = outbound.engine(&EstablishContext::default()).await.unwrap();
                let open = || {
                    Datagrams::new(
                        engine.clone(),
                        DatagramBudget::new(1200, 1200),
                        ResolutionContext::default(),
                        DatagramSession::new(InboundKind::Tun, "192.0.2.1:23000".parse().unwrap()),
                    )
                    .unwrap()
                };
                let mut closed = open();
                let mut sibling = open();
                let remote = "10.0.0.1:53".parse().unwrap();
                let destination =
                    SocketAddr::new("10.0.0.2".parse().unwrap(), closed.port().unwrap());
                for _ in 0..RESPONSE_QUEUE {
                    engine.registry.deliver(remote, destination, b"queued");
                }
                assert_eq!(closed.receiver.len(), RESPONSE_QUEUE);
                assert!(closed.frame.capacity() >= engine.mtu);
                closed.close().await.unwrap();
                closed.close().await.unwrap();
                assert!(closed.slot.is_none());
                assert_eq!(closed.receiver.len(), 0);
                assert_eq!(closed.frame.capacity(), 0);
                engine.registry.deliver(remote, destination, b"late");
                assert_eq!(closed.receiver.len(), 0);
                assert!(closed.receive().await.is_err());
                engine.registry.deliver(
                    remote,
                    SocketAddr::new(destination.ip(), sibling.port().unwrap()),
                    b"sibling",
                );
                let response = sibling.receive().await.unwrap();
                assert_eq!(response.remote, Destination::Ip(remote));
                assert_eq!(response.payload.as_ref(), b"sibling");
                assert_eq!(
                    probe
                        .snapshot()
                        .current(crate::resources::observation::ResourceKind::Association),
                    1
                );
                sibling.close().await.unwrap();
                assert_eq!(
                    probe
                        .snapshot()
                        .current(crate::resources::observation::ResourceKind::Association),
                    0
                );
                drop((closed, sibling, engine));
                outbound.shutdown().await;
                assert!(probe.snapshot().is_idle());
            })
            .await;
    }
}
