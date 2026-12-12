//! Standard WireGuard over shared controlled UDP and the active raw-IP stack.
mod channel;
mod datagram;
mod engine;
#[cfg(all(test, feature = "inbound-http"))]
mod http_reuse_memory_tests;
mod peer;
mod resolver;
mod routes;
#[cfg(test)]
mod tests;

use crate::{
    config::WireGuardOutboundConfig,
    dispatch::{DatagramTransport, DispatchError},
    outbound::{
        ConnectedStream, DatagramRequest, EstablishContext, OutboundConnector, UpstreamPath,
        owned_stream::OwnedStream,
    },
    resources::observation,
    session::{DatagramSession, Destination, StreamSession},
};
#[cfg(all(feature = "inbound-http", feature = "tun"))]
use crate::{dispatch::HttpTcpPlan, outbound::connector::BoundHttpTcpPlan, session::InboundKind};
use async_trait::async_trait;
use engine::Engine;
use std::{
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
};
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::{sync::CancellationToken, task::TaskTracker};

pub struct WireGuardOutbound {
    security: crate::security::SecurityContext,
    config: Arc<WireGuardOutboundConfig>,
    upstream: UpstreamPath,
    current: AsyncMutex<Option<Arc<Engine>>>,
    cancel: CancellationToken,
    admission: Mutex<()>,
    retired: TaskTracker,
}
impl std::fmt::Debug for WireGuardOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireGuardOutbound").finish_non_exhaustive()
    }
}
impl WireGuardOutbound {
    pub fn new_with_path(
        config: &WireGuardOutboundConfig,
        upstream: UpstreamPath,
    ) -> io::Result<Self> {
        Self::with_shared_security(config, upstream, &crate::security::SecurityContext::new())
    }
    pub(crate) fn with_shared_security(
        config: &WireGuardOutboundConfig,
        upstream: UpstreamPath,
        security: &crate::security::SecurityContext,
    ) -> io::Result<Self> {
        config.validate().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid WireGuard configuration",
            )
        })?;
        Ok(Self {
            security: security.clone(),
            config: Arc::new(config.clone()),
            upstream,
            current: AsyncMutex::new(None),
            cancel: CancellationToken::new(),
            admission: Mutex::new(()),
            retired: TaskTracker::new(),
        })
    }
    async fn engine(&self, context: &EstablishContext) -> Result<Arc<Engine>, DispatchError> {
        let engine = tokio::select! { biased;
            ()=self.cancel.cancelled()=>return Err(DispatchError::NotAllowed),
            result=context.run("WireGuard initialize",async {
                let mut current=self.current.lock().await;
                if let Some(engine)=current.as_ref().filter(|engine|!engine.cancel.is_cancelled()) { return Ok(engine.clone()); }
                let _admission=self.admission.lock().unwrap();
                if self.cancel.is_cancelled() {return Err(DispatchError::NotAllowed);}
                if let Some(old)=current.take() {self.retired.spawn(observation::task(async move {old.stop().await;}));}
                let engine=Engine::start(self.config.clone(),self.upstream.clone(),context.clone(),self.cancel.child_token(),self.security.clone())?;
                // Publish ownership before waiting for network setup or authentication.
                *current=Some(engine.clone());
                Ok(engine)
            })=>result?,
        };
        Ok(engine)
    }
}

async fn connect_tcp(
    engine: &Engine,
    channel: &channel::Channel,
    remote: SocketAddr,
    context: &EstablishContext,
) -> Result<ConnectedStream, DispatchError> {
    let stream = tokio::select! {biased;
        ()=channel.cancel.cancelled()=>return Err(DispatchError::ConnectionRefused),
        result=context.run_io("WireGuard TCP",engine.tcp.connect(remote,context.deadline()))=>result?,
    };
    Ok(ConnectedStream {
        io: Box::new(OwnedStream::new(
            Box::new(stream),
            channel.cancel.child_token(),
        )),
        effective_peer: Destination::Ip(remote),
    })
}

#[async_trait]
impl OutboundConnector for WireGuardOutbound {
    #[cfg(feature = "inbound-http")]
    fn permits_http_tcp_reuse(&self) -> bool {
        if self.cancel.is_cancelled() || self.config.peers.is_empty() {
            return false;
        }
        // The validated private config fixes all keys, routes and actual peers.
        // Follow Driver::endpoint for each peer, not the representative address.
        let fixed = self.config.peers.iter().all(|peer| {
            let Ok(server) = super::server_destination(&peer.address, peer.port) else {
                return false;
            };
            if !matches!(server, Destination::Ip(_)) {
                return false;
            }
            if !self
                .upstream
                .for_server(&server, false)
                .permits_static_direct_http_reuse(&server)
            {
                return false;
            }
            // Literal refresh uses the same immutable physical Dialer/IP4P
            // policy; equal endpoints retain their existing carrier and Noise.
            self.config.refresh_server_ip_interval == 0
                || self
                    .upstream
                    .for_server(&server, true)
                    .permits_static_direct_http_reuse(&server)
        });
        fixed && !self.cancel.is_cancelled()
    }

    #[cfg(all(feature = "inbound-http", feature = "tun"))]
    fn supports_bound_http_tcp(&self) -> bool {
        if self.cancel.is_cancelled()
            || !self.config.dns.is_empty()
            || self.config.refresh_server_ip_interval != 0
        {
            return false;
        }
        let [peer] = self.config.peers.as_slice() else {
            return false;
        };
        let Ok(server @ Destination::Ip(address @ SocketAddr::V4(_))) =
            super::server_destination(&peer.address, peer.port)
        else {
            return false;
        };
        self.upstream
            .for_server(&server, false)
            .literal_direct_dialer(&address)
            .is_some()
    }

    #[cfg(all(feature = "inbound-http", feature = "tun"))]
    fn prepare_bound_http_tcp(
        self: Arc<Self>,
        session: StreamSession,
        context: EstablishContext,
    ) -> Option<Box<dyn HttpTcpPlan>> {
        let Destination::Ip(target) = &session.destination else {
            return None;
        };
        if session.inbound != InboundKind::Tun || !target.is_ipv4() {
            return None;
        }
        let engine = self.current.try_lock().ok()?.as_ref()?.clone();
        let (channel, route) = engine.ready_bound_http(target.ip())?;
        let key = route.carrier_reuse_key(Arc::clone(&route), &channel.cancel);
        Some(Box::new(BoundHttpTcpPlan::new(key, move || async move {
            let remote = resolver::resolve(
                &engine,
                &session.destination,
                &context.resolution(),
                context.deadline(),
            )
            .await?;
            let (channel, current) = engine
                .ready_bound_http(remote.ip())
                .ok_or(DispatchError::NotAllowed)?;
            if !Arc::ptr_eq(&current, &route) {
                return Err(DispatchError::NotAllowed);
            }
            route
                .connect_http(async {
                    connect_tcp(&engine, &channel, remote, &context)
                        .await
                        .map(|connected| connected.io)
                })
                .await
        })))
    }

    async fn connect_stream(
        &self,
        session: StreamSession,
        context: &EstablishContext,
    ) -> Result<ConnectedStream, DispatchError> {
        let datagram =
            DatagramSession::new(session.inbound, session.source).with_metadata(session.metadata);
        let engine = self.engine(context).await?;
        let remote = resolver::resolve(
            &engine,
            &session.destination,
            &context.resolution(),
            context.deadline(),
        )
        .await?;
        let channel = engine.peer(remote.ip(), datagram, context).await?;
        engine.local(remote.ip())?;
        connect_tcp(&engine, &channel, remote, context).await
    }
    async fn open_datagram(
        &self,
        request: DatagramRequest,
        context: &EstablishContext,
    ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
        let engine = self.engine(context).await?;
        Ok(Box::new(datagram::Datagrams::new(
            engine,
            request.budget(),
            context.resolution(),
            request.session,
        )?))
    }
    fn begin_shutdown(&self) {
        let _admission = self.admission.lock().unwrap();
        self.cancel.cancel();
        self.retired.close();
    }
    async fn shutdown(&self) {
        self.begin_shutdown();
        self.retired.wait().await;
        let engine = self.current.lock().await.take();
        if let Some(engine) = engine {
            engine.stop().await;
        }
    }
}
impl Drop for WireGuardOutbound {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}
