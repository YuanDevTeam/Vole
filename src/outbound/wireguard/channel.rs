use super::{datagram::Registry, peer, routes::Routes};
use crate::{
    config::WireGuardOutboundConfig,
    dispatch::DispatchError,
    outbound::{EstablishContext, UpstreamPath},
    resources::{CarrierPaths, observation},
    session::DatagramSession,
};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    sync::{Mutex as AsyncMutex, mpsc, oneshot, watch},
    task::JoinHandle,
    time::Instant,
};
use tokio_util::sync::CancellationToken;
use vole_netstack::{Packet, PacketSink};

#[cfg(all(feature = "inbound-http", feature = "tun"))]
pub(super) type BoundHttpRoute = Arc<crate::outbound::bound_route::BoundRouteLease>;

#[derive(Clone, Default)]
pub(super) struct Generation {
    pub paths: CarrierPaths,
    #[cfg(all(feature = "inbound-http", feature = "tun"))]
    pub bound_http: Option<BoundHttpRoute>,
}

#[cfg(all(feature = "inbound-http", feature = "tun"))]
pub(super) fn bound_http_path(
    config: &WireGuardOutboundConfig,
    upstream: &UpstreamPath,
    inbound: crate::session::InboundKind,
) -> Option<(UpstreamPath, crate::outbound::bound_route::BoundRouteLease)> {
    if inbound != crate::session::InboundKind::Tun
        || !config.dns.is_empty()
        || config.refresh_server_ip_interval != 0
    {
        return None;
    }
    let [peer] = config.peers.as_slice() else {
        return None;
    };
    let server = crate::outbound::server_destination(&peer.address, peer.port).ok()?;
    upstream
        .for_server(&server, false)
        .acquire_bound_http_route(&server)
}

pub(super) enum Ready {
    Waiting,
    Established(Generation),
    Failed,
}
pub(super) struct Refresh {
    pub context: EstablishContext,
    pub reply: oneshot::Sender<()>,
}
pub(super) struct Channel {
    pub tx: mpsc::Sender<Packet>,
    pub cancel: CancellationToken,
    ready: watch::Receiver<Ready>,
    commands: mpsc::Sender<Refresh>,
    initial: EstablishContext,
    updated: Arc<Mutex<Instant>>,
    refresh: AsyncMutex<()>,
    task: Mutex<Option<JoinHandle<()>>>,
    stop: AsyncMutex<()>,
}
impl Channel {
    #[cfg(test)]
    pub(super) fn memory_ready(cancel: CancellationToken) -> (Arc<Self>, mpsc::Receiver<Packet>) {
        let (tx, rx) = mpsc::channel(32);
        let (_, ready) = watch::channel(Ready::Established(Generation::default()));
        let (commands, _) = mpsc::channel(1);
        let channel = Arc::new(Self {
            tx,
            cancel,
            ready,
            commands,
            initial: EstablishContext::default(),
            updated: Arc::new(Mutex::new(Instant::now())),
            refresh: AsyncMutex::new(()),
            task: Mutex::new(None),
            stop: AsyncMutex::new(()),
        });
        (channel, rx)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        config: Arc<WireGuardOutboundConfig>,
        index: usize,
        upstream: UpstreamPath,
        session: DatagramSession,
        context: EstablishContext,
        cancel: CancellationToken,
        sink: PacketSink,
        registry: Arc<Registry>,
        routes: Arc<Routes>,
    ) -> Arc<Self> {
        let (tx, rx) = mpsc::channel(if cfg!(any(windows, target_os = "linux")) {
            256
        } else {
            32
        });
        let (ready, state) = watch::channel(Ready::Waiting);
        let (commands, requests) = mpsc::channel(1);
        let updated = Arc::new(Mutex::new(Instant::now()));
        let channel = Arc::new(Self {
            tx,
            cancel: cancel.clone(),
            ready: state,
            commands,
            initial: context.clone(),
            updated: updated.clone(),
            refresh: AsyncMutex::new(()),
            task: Mutex::new(None),
            stop: AsyncMutex::new(()),
        });
        let task = observation::spawn(peer::drive(
            config, index, upstream, session, context, cancel, rx, requests, ready, sink, registry,
            routes, updated,
        ));
        *channel.task.lock().unwrap() = Some(task);
        channel
    }
    pub fn is_ready(&self) -> bool {
        !self.cancel.is_cancelled() && matches!(*self.ready.borrow(), Ready::Established(_))
    }
    #[cfg(all(feature = "inbound-http", feature = "tun"))]
    pub fn ready_bound_http(&self) -> Option<BoundHttpRoute> {
        let ready = self.ready.borrow();
        let Ready::Established(generation) = &*ready else {
            return None;
        };
        if self.cancel.is_cancelled() || !generation.paths.current() {
            return None;
        }
        generation.bound_http.clone()
    }
    #[cfg(all(
        test,
        target_vendor = "apple",
        feature = "inbound-http",
        feature = "tun"
    ))]
    pub fn set_memory_route(&mut self, route: BoundHttpRoute) {
        self.ready = watch::channel(Ready::Established(Generation {
            bound_http: Some(route),
            ..Default::default()
        }))
        .1;
    }
    pub async fn wait_ready(
        &self,
        context: &EstablishContext,
    ) -> Result<CarrierPaths, DispatchError> {
        let mut ready = self.ready.clone();
        context.run("WireGuard handshake",async{
            loop {
                match &*ready.borrow_and_update(){
                    Ready::Established(generation) if !self.cancel.is_cancelled()=>return Ok(generation.paths.clone()),
                    Ready::Established(_) | Ready::Failed=>return Err(DispatchError::ConnectionRefused),
                    Ready::Waiting=>{}
                }
                tokio::select!{biased;()=self.cancel.cancelled()=>return Err(DispatchError::ConnectionRefused),result=ready.changed()=>if result.is_err(){return Err(DispatchError::ConnectionRefused);}}
            }
        }).await
    }
    pub async fn rebind(&self, caller: &EstablishContext) -> Result<(), DispatchError> {
        // One refresh owns a replacement and its Noise handshake. A concurrent
        // caller waits for that result instead of racing another rebind.
        tokio::select! {biased;
            () = self.cancel.cancelled() => Err(DispatchError::ConnectionRefused),
            result = caller.run("WireGuard route change", async {
                let _guard = self.refresh.lock().await;
                if !self.wait_ready(caller).await?.current() {
                    self.refresh(caller).await;
                }
                self.wait_ready(caller).await?.admit()?;
                Ok(())
            }) => result,
        }
    }
    pub async fn refresh_if_due(&self, interval: i64, caller: &EstablishContext) {
        if interval == 0 || !self.is_ready() {
            return;
        }
        let Ok(_guard) = self.refresh.try_lock() else {
            return;
        };
        if self.updated.lock().unwrap().elapsed() < Duration::from_secs(interval.max(0) as u64) {
            return;
        }
        self.refresh(caller).await;
    }
    async fn refresh(&self, caller: &EstablishContext) {
        let context = self
            .initial
            .authenticated_continuation()
            .capped_by(caller.deadline());
        let (reply, done) = oneshot::channel();
        let _ = tokio::select! {biased;()=self.cancel.cancelled()=>Err(DispatchError::ConnectionRefused),result=caller.run("WireGuard endpoint refresh",async{
            self.commands.send(Refresh{context,reply}).await.map_err(|_|DispatchError::ConnectionRefused)?;
            done.await.map_err(|_|DispatchError::ConnectionRefused)
        })=>result};
    }
    pub async fn stop(&self) {
        let _guard = self.stop.lock().await;
        self.cancel.cancel();
        let task = self.task.lock().unwrap().take();
        if let Some(task) = task {
            let _ = task.await;
        }
    }
}
impl Drop for Channel {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.get_mut().unwrap().take() {
            task.abort();
        }
    }
}
