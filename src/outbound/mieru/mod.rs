//! Native Mieru client. Carriers use only the shared configured upstream path.
mod crypto;
mod low_entropy;
mod packet;
pub(crate) mod pattern;
mod reliability;
mod stream;
mod tcp;
mod udp;
mod wire;
use crate::{
    config::{MieruHandshake, MieruOutboundConfig},
    dispatch::{BoxStream, DatagramTransport, DispatchError},
    outbound::{
        ConnectedStream, DatagramRequest, EstablishContext, OutboundConnector, UpstreamPath,
    },
    session::{Destination, StreamSession},
};
use async_trait::async_trait;
use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
};

pub struct MieruOutbound {
    client: tcp::Client,
    udp: bool,
    handshake: MieruHandshake,
}
impl std::fmt::Debug for MieruOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MieruOutbound")
            .field("udp", &self.udp)
            .finish_non_exhaustive()
    }
}
impl MieruOutbound {
    pub fn new(
        config: &MieruOutboundConfig,
        upstream: UpstreamPath,
        stream_buffer_capacity: usize,
    ) -> io::Result<Self> {
        Ok(Self {
            client: tcp::Client::new(config, upstream, stream_buffer_capacity)?,
            udp: config.udp,
            handshake: config.handshake_mode,
        })
    }
    async fn connect(
        &self,
        session: StreamSession,
        business: tcp::Business,
        datagram_receive_budget: Option<u16>,
        context: &EstablishContext,
    ) -> io::Result<BoxStream> {
        let target = session.destination.clone();
        let raw = self
            .client
            .open(session, business, datagram_receive_budget, context)
            .await?;
        self.start_business(raw, &target, business, context).await
    }

    async fn start_business(
        &self,
        raw: stream::RawStream,
        target: &Destination,
        business: tcp::Business,
        context: &EstablishContext,
    ) -> io::Result<BoxStream> {
        let command = business.command();
        let stream: BoxStream = match self.handshake {
            MieruHandshake::Standard => {
                Box::new(stream::Stream::standard(raw, target, command, context.deadline()).await?)
            }
            MieruHandshake::NoWait => Box::new(stream::Stream::no_wait(raw, target, command)?),
        };
        Ok(stream)
    }
}
#[async_trait]
impl OutboundConnector for MieruOutbound {
    #[cfg(feature = "inbound-http")]
    fn permits_http_tcp_reuse(&self) -> bool {
        self.client.permits_http_tcp_reuse()
    }

    #[cfg(all(feature = "inbound-http", feature = "tun"))]
    fn supports_bound_http_tcp(&self) -> bool {
        self.client.supports_bound_http()
    }

    #[cfg(all(feature = "inbound-http", feature = "tun"))]
    fn prepare_bound_http_tcp(
        self: std::sync::Arc<Self>,
        session: StreamSession,
        context: EstablishContext,
    ) -> Option<Box<dyn crate::dispatch::HttpTcpPlan>> {
        use crate::outbound::connector::BoundHttpTcpPlan;

        let (path, route, key) = self.client.prepare_bound_http(&session)?;
        Some(Box::new(BoundHttpTcpPlan::new(key, move || async move {
            let target = session.destination.clone();
            let business = tcp::Business::TcpConnect;
            route
                .connect_http(
                    context.run_io("Mieru bound HTTP business connection", async {
                        let raw = self
                            .client
                            .open_on(session, business, None, &context, path)
                            .await?;
                        self.start_business(raw, &target, business, &context).await
                    }),
                )
                .await
        })))
    }

    async fn connect_stream(
        &self,
        session: StreamSession,
        context: &EstablishContext,
    ) -> Result<ConnectedStream, DispatchError> {
        let target = session.destination.clone();
        let io = context
            .run_io(
                "Mieru business connection",
                self.connect(session, tcp::Business::TcpConnect, None, context),
            )
            .await?;
        Ok(ConnectedStream {
            io,
            effective_peer: target,
        })
    }
    async fn open_datagram(
        &self,
        request: DatagramRequest,
        context: &EstablishContext,
    ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
        if !self.udp {
            return Err(DispatchError::NotAllowed);
        }
        // The official UDP associate server ignores this target. Each packet
        // supplies its own destination inside the shared SOCKS UDP envelope.
        let session = StreamSession {
            metadata: request.session.metadata.clone(),
            inbound: request.session.inbound,
            source: request.session.source,
            destination: Destination::Ip(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))),
            sniffed_domain: None,
        };
        let io = context
            .run_io(
                "Mieru UDP associate",
                self.connect(
                    session,
                    tcp::Business::UdpAssociate,
                    Some(request.budget().receive()),
                    context,
                ),
            )
            .await?;
        let transport = packet::PacketTransport::new(
            io,
            &request,
            context,
            self.client.cancellation(),
            |reader| self.client.spawn(reader),
        )?
        .with_queued_sends(self.client.queues_datagrams());
        Ok(crate::dispatch::bound_datagram(
            Box::new(transport),
            request.budget(),
        ))
    }
    fn begin_shutdown(&self) {
        self.client.begin_shutdown();
    }
    async fn shutdown(&self) {
        self.client.shutdown().await;
    }
}
#[cfg(all(test, feature = "inbound-http"))]
mod http_reuse_memory_tests;
#[cfg(test)]
mod packet_routing_tests;
#[cfg(test)]
mod tests;
