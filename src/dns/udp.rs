//! Shared UDP egress for an explicitly trusted, fixed DIRECT nameserver.

use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::sync::{Mutex as AsyncMutex, oneshot};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use super::{AttemptError, DNS_FLAG_RESPONSE, UDP_RETRY_DELAY};
use crate::{
    dialer::{Dialer, PhysicalDatagram},
    dns::{MAX_MESSAGE_SIZE, WireQuestion, parse_wire_question_header, source::NetworkSources},
    resources::observation::{self, ResourceKind},
};

const ID_COUNT: usize = u16::MAX as usize + 1;
#[cfg(target_os = "linux")]
const RETRY_INTERVALS: &[Duration] = &[UDP_RETRY_DELAY];
// The Android pool is restricted to a protected, explicitly trusted LAN
// resolver. Space two retries apart to recover from short runs of lost replies.
#[cfg(target_os = "android")]
const RETRY_INTERVALS: &[Duration] = &[Duration::from_millis(500), UDP_RETRY_DELAY];

#[derive(Default)]
pub(super) struct Pool {
    sockets: AsyncMutex<HashMap<SocketAddr, Arc<Socket>>>,
    stop: CancellationToken,
    readers: TaskTracker,
}

impl Pool {
    #[cfg(test)]
    pub(super) fn new(stop: CancellationToken) -> Self {
        Self {
            sockets: AsyncMutex::default(),
            stop,
            readers: TaskTracker::new(),
        }
    }

    pub(super) async fn exchange(
        &self,
        dialer: &Dialer,
        sources: &NetworkSources,
        peer: SocketAddr,
        query: &[u8],
    ) -> Result<Vec<u8>, AttemptError> {
        let header = parse_wire_question_header(query)?;
        let (socket, lease, reply) = {
            let mut sockets = self.sockets.lock().await;
            if self.stop.is_cancelled() {
                return Err(closed().into());
            }
            let generation = sources.generation();
            let leased = sockets
                .get(&peer)
                .filter(|socket| socket.generation == generation && socket.current())
                .and_then(|socket| {
                    socket
                        .lease(&header.question)
                        .map(|(lease, reply)| (socket.clone(), lease, reply))
                });
            match leased {
                Some(leased) => leased,
                None => {
                    self.open(&mut sockets, dialer, peer, generation, &header.question)
                        .await?
                }
            }
        };

        let mut wire = query.to_vec();
        wire[..2].copy_from_slice(&lease.id.to_be_bytes());
        socket.send(&wire, peer).await?;
        let mut wire = socket.receive_reply(&wire, peer, reply).await?;
        if !socket.current() || socket.generation != sources.generation() {
            return Err(closed().into());
        }
        wire[..2].copy_from_slice(&header.id.to_be_bytes());
        Ok(wire)
    }

    // Called while the map is locked so first use and rotation publish a
    // single socket. Existing leases keep a full generation alive to drain.
    async fn open(
        &self,
        sockets: &mut HashMap<SocketAddr, Arc<Socket>>,
        dialer: &Dialer,
        peer: SocketAddr,
        generation: u64,
        question: &WireQuestion,
    ) -> io::Result<(Arc<Socket>, Lease, oneshot::Receiver<Vec<u8>>)> {
        #[cfg(target_os = "android")]
        let network_stop = {
            let revoked = dialer.dns_udp_network_revocation().ok_or_else(closed)?;
            if revoked.is_cancelled() {
                return Err(closed());
            }
            revoked.child_token()
        };
        #[cfg(target_os = "linux")]
        let bind = dialer.bind_udp_for(peer);
        #[cfg(target_os = "android")]
        let bind = dialer.bind_dns_udp_for(peer);
        #[cfg(target_os = "android")]
        let io = tokio::select! {
            biased;
            () = self.stop.cancelled() => return Err(closed()),
            () = network_stop.cancelled() => return Err(closed()),
            io = bind => Arc::new(io?),
        };
        #[cfg(not(target_os = "android"))]
        let io = tokio::select! {
            biased;
            () = self.stop.cancelled() => return Err(closed()),
            io = bind => Arc::new(io?),
        };
        let state = Arc::new(Mutex::new(State::new()));
        let socket = Arc::new(Socket {
            io: io.clone(),
            state: state.clone(),
            stop: self.stop.child_token(),
            #[cfg(target_os = "android")]
            network_stop: network_stop.clone(),
            generation,
        });
        let (lease, reply) = socket.lease(question).ok_or_else(closed)?;
        let stop = socket.stop.clone();
        let task = observation::track(ResourceKind::Task);
        self.readers.spawn(observation::bind(async move {
            let _task = task;
            Socket::read(
                io,
                peer,
                stop,
                #[cfg(target_os = "android")]
                network_stop,
                state,
            )
            .await;
        }));
        sockets.insert(peer, socket.clone());
        tracing::debug!(
            event = "runtime_dns_udp_socket_open",
            "opened a shared DNS UDP socket"
        );
        Ok((socket, lease, reply))
    }

    pub(super) fn close(&self) {
        self.stop.cancel();
    }

    #[cfg(any(
        feature = "invoke",
        all(feature = "tun", any(target_os = "linux", test))
    ))]
    pub(super) async fn retire_changed(&self) {
        self.sockets.lock().await.retain(|_, socket| {
            if socket.current() {
                return true;
            }
            socket.stop.cancel();
            false
        });
    }

    #[cfg(test)]
    pub(super) fn is_closed(&self) -> bool {
        self.stop.is_cancelled()
    }

    pub(super) async fn shutdown(&self) {
        self.close();
        // Join any admission in progress before waiting for the readers.
        self.sockets.lock().await.clear();
        self.readers.close();
        self.readers.wait().await;
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        self.close();
    }
}

struct Socket {
    io: Arc<PhysicalDatagram>,
    state: Arc<Mutex<State>>,
    stop: CancellationToken,
    #[cfg(target_os = "android")]
    network_stop: CancellationToken,
    generation: u64,
}

impl Socket {
    fn current(&self) -> bool {
        // Binding may attach a reset lease even without an egress manager.
        #[cfg(any(
            feature = "invoke",
            all(feature = "tun", any(target_os = "linux", test))
        ))]
        if self.io.path().is_some_and(|path| !path.is_current()) {
            return false;
        }
        #[cfg(target_os = "android")]
        if self.network_stop.is_cancelled() {
            return false;
        }
        !self.stop.is_cancelled()
    }

    async fn receive_reply(
        &self,
        query: &[u8],
        peer: SocketAddr,
        mut reply: oneshot::Receiver<Vec<u8>>,
    ) -> io::Result<Vec<u8>> {
        for &delay in RETRY_INTERVALS {
            tokio::select! {
                biased;
                result = &mut reply => return result.map_err(|_| closed()),
                () = tokio::time::sleep(delay) => {}
            }
            tracing::debug!(
                event = "runtime_dns_udp_resend",
                "runtime DNS is resending on the current UDP transport"
            );
            self.send(query, peer).await?;
        }
        reply.await.map_err(|_| closed())
    }

    fn lease(&self, question: &WireQuestion) -> Option<(Lease, oneshot::Receiver<Vec<u8>>)> {
        if !self.current() {
            return None;
        }
        let (id, response) = self.state.lock().unwrap().register(question)?;
        Some((
            Lease {
                state: self.state.clone(),
                id,
            },
            response,
        ))
    }

    async fn send(&self, query: &[u8], peer: SocketAddr) -> io::Result<()> {
        if !self.current() {
            return Err(closed());
        }
        #[cfg(target_os = "android")]
        let written = tokio::select! {
            biased;
            () = self.stop.cancelled() => return Err(closed()),
            () = self.network_stop.cancelled() => return Err(closed()),
            result = self.io.send_to(query, peer) => result?,
        };
        #[cfg(not(target_os = "android"))]
        let written = tokio::select! {
            biased;
            () = self.stop.cancelled() => return Err(closed()),
            result = self.io.send_to(query, peer) => result?,
        };
        if written != query.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }

    async fn read(
        io: Arc<PhysicalDatagram>,
        peer: SocketAddr,
        stop: CancellationToken,
        #[cfg(target_os = "android")] network_stop: CancellationToken,
        state: Arc<Mutex<State>>,
    ) {
        #[cfg(any(
            feature = "invoke",
            all(feature = "tun", any(target_os = "linux", test))
        ))]
        let revoked = io.path().map(|path| path.revoked().clone());
        // Read one extra byte to distinguish an oversized datagram from an
        // exactly full DNS message even if recv_from truncates the datagram.
        let mut buffer = vec![0; MAX_MESSAGE_SIZE + 1];
        loop {
            let path_revoked = async {
                #[cfg(any(
                    feature = "invoke",
                    all(feature = "tun", any(target_os = "linux", test))
                ))]
                if let Some(token) = &revoked {
                    token.cancelled().await;
                    return;
                }
                std::future::pending::<()>().await;
            };
            #[cfg(target_os = "android")]
            let datagram = tokio::select! {
                biased;
                () = stop.cancelled() => break,
                () = network_stop.cancelled() => break,
                () = path_revoked => break,
                packet = io.recv_from(&mut buffer) => packet,
            };
            #[cfg(not(target_os = "android"))]
            let datagram = tokio::select! {
                biased;
                () = stop.cancelled() => break,
                () = path_revoked => break,
                packet = io.recv_from(&mut buffer) => packet,
            };
            let Ok((len, source)) = datagram else { break };
            if stop.is_cancelled() {
                break;
            }
            #[cfg(any(
                feature = "invoke",
                all(feature = "tun", any(target_os = "linux", test))
            ))]
            if revoked
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
            {
                break;
            }
            #[cfg(target_os = "android")]
            if network_stop.is_cancelled() {
                break;
            }
            if source == peer {
                let wire = &buffer[..len];
                let reply = state.lock().unwrap().accept(wire);
                if let Some(reply) = reply {
                    let _ = reply.send(wire.to_vec());
                }
            }
        }
        let mut state = state.lock().unwrap();
        state.closed = true;
        state.pending.clear();
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

struct State {
    closed: bool,
    used: Box<[u64]>,
    lease_count: usize,
    pending: HashMap<u16, Pending>,
}

struct Pending {
    question: WireQuestion,
    reply: oneshot::Sender<Vec<u8>>,
}

impl State {
    fn new() -> Self {
        Self {
            closed: false,
            used: vec![0; ID_COUNT / 64].into_boxed_slice(),
            lease_count: 0,
            pending: HashMap::new(),
        }
    }

    fn register(&mut self, question: &WireQuestion) -> Option<(u16, oneshot::Receiver<Vec<u8>>)> {
        if self.closed || self.lease_count == ID_COUNT {
            return None;
        }
        let mut id = rand::random::<u16>();
        // A canceled or completed query's ID stays retired for this socket.
        // Its delayed response can never go to a later identical question.
        loop {
            let base = id & !63;
            let word = &mut self.used[usize::from(base / 64)];
            let free = (!*word) & (u64::MAX << (id % 64));
            if free != 0 {
                let bit = free.trailing_zeros();
                *word |= 1_u64 << bit;
                id = base + bit as u16;
                break;
            }
            id = base.wrapping_add(64);
        }
        self.lease_count += 1;
        let (reply, response) = oneshot::channel();
        self.pending.insert(
            id,
            Pending {
                question: question.clone(),
                reply,
            },
        );
        Some((id, response))
    }

    fn accept(&mut self, wire: &[u8]) -> Option<oneshot::Sender<Vec<u8>>> {
        let id = u16::from_be_bytes(wire.get(..2)?.try_into().ok()?);
        let pending = self.pending.get(&id)?;
        let header = parse_wire_question_header(wire).ok()?;
        if header.flags & DNS_FLAG_RESPONSE == 0 || header.question != pending.question {
            return None;
        }
        self.pending.remove(&id).map(|pending| pending.reply)
    }
}

struct Lease {
    state: Arc<Mutex<State>>,
    id: u16,
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.state.lock().unwrap().pending.remove(&self.id);
    }
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "shared DNS UDP socket is closed")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::build_wire_query;

    #[tokio::test]
    async fn shared_udp_revocation_stops_only_pools_owned_by_that_network() {
        let network = CancellationToken::new();
        let first_pool = Pool::new(network.child_token());
        let second_pool = Pool::new(network.child_token());
        let unrelated = Pool::default();

        first_pool.shutdown().await;
        assert!(first_pool.stop.is_cancelled());
        assert!(!network.is_cancelled());
        assert!(!second_pool.stop.is_cancelled());

        network.cancel();
        assert!(second_pool.stop.is_cancelled());
        assert!(!unrelated.stop.is_cancelled());
        let wire = build_wire_query(0, "shared.example", 1).unwrap();
        let result = second_pool
            .exchange(
                &Dialer::default(),
                &NetworkSources::default(),
                "127.0.0.1:0".parse().unwrap(),
                &wire,
            )
            .await;
        assert!(result.is_err());
        assert!(second_pool.sockets.lock().await.is_empty());
        second_pool.shutdown().await;
    }

    #[test]
    fn shared_udp_demultiplexes_questions_and_retires_canceled_ids() {
        let mut wire = build_wire_query(0, "shared.example", 1).unwrap();
        let other = build_wire_query(0, "shared.example", 28).unwrap();
        let question = parse_wire_question_header(&wire).unwrap().question;
        let other_question = parse_wire_question_header(&other).unwrap().question;
        let state = Arc::new(Mutex::new(State::new()));
        let (first, _) = state.lock().unwrap().register(&question).unwrap();
        let (second, _) = state.lock().unwrap().register(&other_question).unwrap();
        let canceled = Lease {
            state: state.clone(),
            id: first,
        };
        assert_ne!(first, second);
        drop(canceled);

        let mut state = state.lock().unwrap();
        let (third, _) = state.register(&question).unwrap();
        assert_ne!(first, third);
        assert!(state.accept(&wire).is_none());
        wire[2] |= 0x82; // QR and TC remain valid for the matching question.
        wire[..2].copy_from_slice(&first.to_be_bytes());
        assert!(state.accept(&wire).is_none());
        wire[..2].copy_from_slice(&second.to_be_bytes());
        assert!(state.accept(&wire).is_none());
        wire[..2].copy_from_slice(&third.to_be_bytes());
        assert!(state.accept(&wire).is_some());
        assert!(state.accept(&wire).is_none());
        assert_eq!(state.pending.len(), 1);
    }

    #[test]
    fn shared_udp_exhausts_each_id_once_per_socket() {
        let wire = build_wire_query(0, "shared.example", 1).unwrap();
        let question = parse_wire_question_header(&wire).unwrap().question;
        let mut state = State::new();
        for _ in 0..ID_COUNT {
            let (id, _) = state.register(&question).unwrap();
            assert!(state.pending.remove(&id).is_some());
        }
        assert!(state.register(&question).is_none());
        assert!(state.used.iter().all(|&word| word == u64::MAX));
    }
}
