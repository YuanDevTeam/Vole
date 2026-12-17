//! Local UDP/TCP DNS listener backed by the active runtime DNS resolver.
use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::Semaphore,
    task::JoinSet,
    time::timeout,
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use crate::{
    config::ConnectionSettings,
    dns::{
        ClassifiedDnsQuery, MAX_MESSAGE_SIZE, classify_query,
        runtime::{DnsWireResponse, RuntimeDns},
        synthesize_truncated_response,
    },
    resource::control::{DnsSnapshot, RuntimeResources},
};

use super::listen::{AcceptRetry, bind_tcp};

const MIN_UNPRIVILEGED_PORT: u16 = 1024;
const EPHEMERAL_BIND_ATTEMPTS: usize = 16;
const MAX_UDP_CONCURRENT_QUERIES: usize = 128;
const MAX_TCP_CONNECTIONS: usize = 64;
const MAX_TCP_QUERIES_PER_CONNECTION: usize = 64;
const TCP_IO_TIMEOUT: Duration = Duration::from_secs(10);
const DNS_UDP_BUFFER_SIZE: usize = 64 * 1024;

#[derive(Clone)]
struct DnsResolverHandle {
    initial: Arc<RuntimeDns>,
    resources: Option<Arc<dyn RuntimeResources>>,
}

impl DnsResolverHandle {
    fn snapshot(&self) -> Option<DnsSnapshot> {
        if let Some(resources) = &self.resources {
            return resources.dns();
        }
        Some(DnsSnapshot {
            dns: self.initial.clone(),
            _generation: None,
        })
    }
}

pub(crate) struct DnsServer {
    connections: ConnectionSettings,
    local_addr: SocketAddr,
    tcp: TcpListener,
    udp: Arc<UdpSocket>,
    resolver: DnsResolverHandle,
}

impl DnsServer {
    pub(crate) fn bind(
        configured: SocketAddr,
        initial: Arc<RuntimeDns>,
        resources: Option<Arc<dyn RuntimeResources>>,
    ) -> io::Result<Self> {
        let (tcp, udp, local_addr) = bind_dns_sockets(configured)?;
        Ok(Self {
            connections: ConnectionSettings::default(),
            local_addr,
            tcp,
            udp: Arc::new(udp),
            resolver: DnsResolverHandle { initial, resources },
        })
    }

    pub(crate) fn with_connections(mut self, settings: ConnectionSettings) -> Self {
        self.connections = settings;
        self
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub(crate) async fn serve(self, cancellation: CancellationToken) -> io::Result<()> {
        tracing::info!(listen = %self.local_addr, "DNS UDP/TCP listener started");
        let udp_socket = self.udp.clone();
        let udp_resolver = self.resolver.clone();
        let udp_cancel = cancellation.clone();
        let mut udp_receiver = Some(crate::resources::observation::spawn(serve_udp(
            udp_socket,
            udp_resolver,
            udp_cancel,
        )));

        let mut tcp_connections = JoinSet::new();
        let mut retry = AcceptRetry::new("DNS TCP listener");
        let result = loop {
            tokio::select! {
                biased;
                () = cancellation.cancelled() => break Ok(()),
                ended = async { udp_receiver.as_mut().expect("active UDP receiver").await }, if udp_receiver.is_some() => {
                    udp_receiver = None;
                    break match ended {
                        Ok(Err(error)) => Err(error),
                        Ok(Ok(())) => Err(io::Error::other("DNS UDP listener stopped")),
                        Err(error) => Err(io::Error::other(error)),
                    };
                }
                joined = tcp_connections.join_next(), if !tcp_connections.is_empty() => {
                    let _ = joined;
                }
                accepted = retry.accept(|| self.tcp.accept()), if tcp_connections.len() < MAX_TCP_CONNECTIONS => {
                    let (stream, _peer) = match accepted {
                        Ok(value) => value,
                        Err(error) => break Err(error),
                    };
                    if self.connections.apply(&socket2::SockRef::from(&stream)).is_err() {
                        continue;
                    }
                    let resolver = self.resolver.clone();
                    let child = cancellation.clone();
                    tcp_connections.spawn(crate::resources::observation::task(async move {
                        serve_tcp_connection(stream, resolver, child).await;
                    }));
                }
            }
        };

        cancellation.cancel();
        while tcp_connections.join_next().await.is_some() {}
        if let Some(udp_receiver) = udp_receiver.take() {
            if result.is_ok() {
                match udp_receiver.await {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => return Err(error),
                    Err(error) => return Err(io::Error::other(error)),
                }
            } else {
                let _ = udp_receiver.await;
            }
        }
        result
    }
}

fn bind_dns_sockets(configured: SocketAddr) -> io::Result<(TcpListener, UdpSocket, SocketAddr)> {
    if configured.port() < MIN_UNPRIVILEGED_PORT {
        for _ in 0..EPHEMERAL_BIND_ATTEMPTS {
            let tcp = bind_tcp(SocketAddr::new(configured.ip(), 0))?;
            let actual = tcp.local_addr()?;
            if actual.port() <= MIN_UNPRIVILEGED_PORT {
                continue;
            }
            match bind_dns_udp(actual) {
                Ok(udp) => {
                    tracing::info!(
                        configured = %configured,
                        actual = %actual,
                        "dns.listen port < 1024; bound unprivileged port > 1024"
                    );
                    return Ok((tcp, udp, actual));
                }
                Err(error) if error.kind() == io::ErrorKind::AddrInUse => continue,
                Err(error) => return Err(error),
            }
        }
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "unable to allocate an unprivileged TCP/UDP port > 1024 for dns.listen",
        ));
    }

    let tcp = bind_tcp(configured)?;
    let actual = tcp.local_addr()?;
    let udp = bind_dns_udp(actual)?;
    Ok((tcp, udp, actual))
}

fn bind_dns_udp(address: SocketAddr) -> io::Result<UdpSocket> {
    let socket = Socket::new(
        Domain::for_address(address),
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    if address.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    let _ = socket.set_send_buffer_size(DNS_UDP_BUFFER_SIZE);
    let _ = socket.set_recv_buffer_size(DNS_UDP_BUFFER_SIZE);
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    UdpSocket::from_std(socket.into())
}

async fn serve_udp(
    socket: Arc<UdpSocket>,
    resolver: DnsResolverHandle,
    cancellation: CancellationToken,
) -> io::Result<()> {
    let semaphore = Arc::new(Semaphore::new(MAX_UDP_CONCURRENT_QUERIES));
    let tasks = TaskTracker::new();
    let mut buffer = [0_u8; MAX_MESSAGE_SIZE + 1];
    let result = loop {
        let received = tokio::select! {
            biased;
            () = cancellation.cancelled() => break Ok(()),
            received = socket.recv_from(&mut buffer) => received,
        };
        let (length, peer) = match received {
            Ok(value) => value,
            Err(error) if is_transient_udp_error(&error) => continue,
            Err(error) => break Err(error),
        };
        if length == 0 || length > MAX_MESSAGE_SIZE {
            continue;
        }
        let Ok(classified) = classify_query(&buffer[..length]) else {
            continue;
        };
        let Ok(permit) = semaphore.clone().try_acquire_owned() else {
            continue;
        };
        let query = buffer[..length].to_vec();
        let socket = socket.clone();
        let resolver = resolver.clone();
        let child = cancellation.clone();
        tasks.spawn(crate::resources::observation::task(async move {
            let _permit = permit;
            let Some(snapshot) = resolver.snapshot() else {
                return;
            };
            let DnsSnapshot { dns, _generation } = snapshot;
            let response = tokio::select! {
                biased;
                () = child.cancelled() => return,
                result = dns.exchange_retained(&query) => result,
            };
            let Ok(response) = response else {
                return;
            };
            let wire = fit_udp_response(&classified, response);
            if !wire.is_empty() {
                let _ = socket.send_to(&wire, peer).await;
            }
        }));
    };
    cancellation.cancel();
    tasks.close();
    tasks.wait().await;
    result
}

async fn serve_tcp_connection(
    mut stream: TcpStream,
    resolver: DnsResolverHandle,
    cancellation: CancellationToken,
) {
    let mut query = vec![0_u8; MAX_MESSAGE_SIZE];
    let mut length_buf = [0_u8; 2];
    for _ in 0..MAX_TCP_QUERIES_PER_CONNECTION {
        let read = tokio::select! {
            biased;
            () = cancellation.cancelled() => break,
            read = timeout(TCP_IO_TIMEOUT, stream.read_exact(&mut length_buf)) => read,
        };
        let Ok(Ok(_)) = read else {
            break;
        };
        let length = usize::from(u16::from_be_bytes(length_buf));
        if !(1..=MAX_MESSAGE_SIZE).contains(&length) {
            break;
        }
        let read = tokio::select! {
            biased;
            () = cancellation.cancelled() => break,
            read = timeout(TCP_IO_TIMEOUT, stream.read_exact(&mut query[..length])) => read,
        };
        let Ok(Ok(_)) = read else {
            break;
        };
        if classify_query(&query[..length]).is_err() {
            break;
        }
        let Some(snapshot) = resolver.snapshot() else {
            break;
        };
        let DnsSnapshot { dns, _generation } = snapshot;
        let response = tokio::select! {
            biased;
            () = cancellation.cancelled() => break,
            result = dns.exchange_retained(&query[..length]) => result,
        };
        let Ok(response) = response else {
            break;
        };
        let wire = response.wire();
        if wire.is_empty() || wire.len() > MAX_MESSAGE_SIZE {
            break;
        }
        let written = tokio::select! {
            biased;
            () = cancellation.cancelled() => break,
            written = timeout(TCP_IO_TIMEOUT, async {
                stream.write_all(&(wire.len() as u16).to_be_bytes()).await?;
                stream.write_all(wire).await
            }) => written,
        };
        if !matches!(written, Ok(Ok(()))) {
            break;
        }
    }
    let _ = stream.shutdown().await;
}

fn fit_udp_response(classified: &ClassifiedDnsQuery, response: DnsWireResponse) -> Vec<u8> {
    if response.wire().is_empty() {
        return Vec::new();
    }
    let limit = usize::from(classified.udp_payload_size());
    if response.wire().len() <= limit {
        return response.into_wire();
    }
    let rcode = response.wire().get(3).map_or(0, |byte| byte & 0x0f);
    synthesize_truncated_response(classified, rcode).unwrap_or_default()
}

fn is_transient_udp_error(error: &io::Error) -> bool {
    if matches!(
        error.kind(),
        io::ErrorKind::WouldBlock
            | io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
    ) {
        return true;
    }
    #[cfg(windows)]
    {
        // Winsock reports datagrams exceeding the receive buffer as WSAEMSGSIZE
        // while discarding the oversized packet; drop it without stopping DNS.
        const WSAEMSGSIZE: i32 = 10040;
        if error.raw_os_error() == Some(WSAEMSGSIZE) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ResourceLimits,
        config::Config,
        dns::{QueryType, build_query, build_wire_query, parse_response},
        geodata::GeoDataManager,
        runtime::PreparedCore,
    };
    use std::net::{IpAddr, Ipv4Addr};

    async fn udp_exchange(server: SocketAddr, query: &[u8]) -> Vec<u8> {
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(query, server).await.unwrap();
        let mut buf = vec![0_u8; MAX_MESSAGE_SIZE];
        let (len, _) = timeout(Duration::from_secs(3), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        buf.truncate(len);
        buf
    }

    async fn tcp_exchange(server: SocketAddr, queries: &[&[u8]]) -> Vec<Vec<u8>> {
        let mut stream = TcpStream::connect(server).await.unwrap();
        let mut responses = Vec::with_capacity(queries.len());
        for query in queries {
            stream
                .write_all(&(query.len() as u16).to_be_bytes())
                .await
                .unwrap();
            stream.write_all(query).await.unwrap();
            let mut len_buf = [0_u8; 2];
            timeout(Duration::from_secs(3), stream.read_exact(&mut len_buf))
                .await
                .unwrap()
                .unwrap();
            let len = usize::from(u16::from_be_bytes(len_buf));
            let mut resp = vec![0_u8; len];
            timeout(Duration::from_secs(3), stream.read_exact(&mut resp))
                .await
                .unwrap()
                .unwrap();
            responses.push(resp);
        }
        responses
    }

    async fn spawn_mock_udp_dns(
        reply_builder: impl Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static,
    ) -> (SocketAddr, CancellationToken, tokio::task::JoinHandle<()>) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let child = cancel.clone();
        let handle = tokio::spawn(async move {
            let mut buf = [0_u8; MAX_MESSAGE_SIZE];
            loop {
                let recv = tokio::select! {
                    biased;
                    () = child.cancelled() => break,
                    recv = socket.recv_from(&mut buf) => recv,
                };
                let Ok((len, peer)) = recv else { break };
                let reply = reply_builder(&buf[..len]);
                let _ = socket.send_to(&reply, peer).await;
            }
        });
        (addr, cancel, handle)
    }

    fn build_a_reply(query: &[u8], ip: Ipv4Addr) -> Vec<u8> {
        let parsed = crate::dns::parse_query(query).unwrap();
        let mut reply = Vec::with_capacity(64);
        reply.extend_from_slice(&parsed.id.to_be_bytes());
        reply.extend_from_slice(&0x8180_u16.to_be_bytes());
        reply.extend_from_slice(&1_u16.to_be_bytes());
        reply.extend_from_slice(&1_u16.to_be_bytes());
        reply.extend_from_slice(&0_u16.to_be_bytes());
        reply.extend_from_slice(&0_u16.to_be_bytes());
        let question_end = query[12..]
            .iter()
            .position(|&b| b == 0)
            .map(|zero| 12 + zero + 5)
            .unwrap();
        reply.extend_from_slice(&query[12..question_end]);
        reply.extend_from_slice(&[0xc0, 0x0c]);
        reply.extend_from_slice(&1_u16.to_be_bytes());
        reply.extend_from_slice(&1_u16.to_be_bytes());
        reply.extend_from_slice(&60_u32.to_be_bytes());
        reply.extend_from_slice(&4_u16.to_be_bytes());
        reply.extend_from_slice(&ip.octets());
        reply
    }

    fn build_large_txt_reply(query: &[u8], count: usize) -> Vec<u8> {
        let id = u16::from_be_bytes([query[0], query[1]]);
        let question_end = query[12..]
            .iter()
            .position(|&b| b == 0)
            .map(|zero| 12 + zero + 5)
            .unwrap();
        let mut reply = Vec::with_capacity(1024);
        reply.extend_from_slice(&id.to_be_bytes());
        reply.extend_from_slice(&0x8180_u16.to_be_bytes());
        reply.extend_from_slice(&1_u16.to_be_bytes());
        reply.extend_from_slice(&(count as u16).to_be_bytes());
        reply.extend_from_slice(&0_u16.to_be_bytes());
        reply.extend_from_slice(&0_u16.to_be_bytes());
        reply.extend_from_slice(&query[12..question_end]);
        let chunk = [b'a'; 100];
        for _ in 0..count {
            reply.extend_from_slice(&[0xc0, 0x0c]);
            reply.extend_from_slice(&16_u16.to_be_bytes());
            reply.extend_from_slice(&1_u16.to_be_bytes());
            reply.extend_from_slice(&60_u32.to_be_bytes());
            reply.extend_from_slice(&101_u16.to_be_bytes());
            reply.push(100);
            reply.extend_from_slice(&chunk);
        }
        reply
    }

    #[tokio::test]
    async fn dns_server_remaps_privileged_port_below_1024_and_serves_udp_and_tcp() {
        let (upstream, up_cancel, up_task) =
            spawn_mock_udp_dns(|query| build_a_reply(query, Ipv4Addr::new(203, 0, 113, 9))).await;
        let yaml = format!(
            r#"
allow-lan: false
hosts:
  alias.example: target.example
  static.example: 192.0.2.44
dns:
  enable: true
  listen: 0.0.0.0:53
  use-hosts: true
  use-system-hosts: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter:
    - target.example
  nameserver:
    - udp://{upstream}
  proxy-server-nameserver:
    - udp://127.0.0.1:53
rules:
  - MATCH,DIRECT
"#
        );
        let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
        assert_eq!(config.dns.listen, Some("127.0.0.1:53".parse().unwrap()));
        assert!(config.dns.proxy_nameservers.is_empty());

        let dir = tempfile::tempdir().unwrap();
        let manager =
            GeoDataManager::open(&dir.path().join("geodata"), Duration::from_secs(3600)).unwrap();
        let prepared = PreparedCore::prepare_config(config, manager, ResourceLimits::default())
            .await
            .unwrap();
        let running = prepared
            .start_local(crate::dialer::Dialer::default())
            .await
            .unwrap();
        let bound = running.dns_listen_addr().expect("dns.listen active");
        assert_eq!(bound.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert!(bound.port() > MIN_UNPRIVILEGED_PORT);

        let answer_ips = |wire: &[u8]| -> Vec<IpAddr> {
            parse_response(wire)
                .unwrap()
                .answers
                .into_iter()
                .filter_map(|record| match record.data {
                    crate::dns::RecordData::A(ip) => Some(IpAddr::V4(ip)),
                    crate::dns::RecordData::Aaaa(ip) => Some(IpAddr::V6(ip)),
                    crate::dns::RecordData::Cname(_) => None,
                })
                .collect()
        };

        // External UDP query hits hosts static IP, hosts alias -> real IP, and fake-IP.
        let q_static = build_query(1, "static.example", QueryType::A).unwrap();
        assert_eq!(
            answer_ips(&udp_exchange(bound, &q_static).await),
            vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 44))]
        );

        let q_alias = build_query(2, "alias.example", QueryType::A).unwrap();
        assert_eq!(
            answer_ips(&udp_exchange(bound, &q_alias).await),
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))]
        );

        let q_fake = build_query(3, "web.example", QueryType::A).unwrap();
        let fake_ips = answer_ips(&udp_exchange(bound, &q_fake).await);
        assert_eq!(fake_ips.len(), 1);
        assert!(
            matches!(fake_ips[0], IpAddr::V4(ip) if ip.octets()[0] == 198 && ip.octets()[1] == 18)
        );

        // External TCP query supports multiple requests on one connection.
        let tcp_replies = tcp_exchange(bound, &[&q_static, &q_alias]).await;
        assert_eq!(
            answer_ips(&tcp_replies[0]),
            vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 44))]
        );
        assert_eq!(
            answer_ips(&tcp_replies[1]),
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))]
        );

        // Internal proxy resolver short-circuits self-reference and resolves hosts alias without fake-IP.
        let resolved_proxy = running
            .proxy_graph_dns_for_test()
            .expect("runtime DNS")
            .resolve_proxy("alias.example")
            .await
            .unwrap();
        assert_eq!(
            resolved_proxy,
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))]
        );

        running.stop().await.unwrap();
        up_cancel.cancel();
        let _ = up_task.await;
    }

    #[tokio::test]
    async fn dns_server_truncates_oversized_udp_and_serves_full_response_over_tcp() {
        let (upstream, up_cancel, up_task) =
            spawn_mock_udp_dns(|query| build_large_txt_reply(query, 6)).await;
        let yaml = format!(
            r#"
dns:
  enable: true
  listen: 127.0.0.1:0
  use-system-hosts: false
  nameserver:
    - udp://{upstream}
rules:
  - MATCH,DIRECT
"#
        );
        let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let manager =
            GeoDataManager::open(&dir.path().join("geodata"), Duration::from_secs(3600)).unwrap();
        let prepared = PreparedCore::prepare_config(config, manager, ResourceLimits::default())
            .await
            .unwrap();
        let running = prepared
            .start_local(crate::dialer::Dialer::default())
            .await
            .unwrap();
        let bound = running.dns_listen_addr().expect("dns.listen active");
        assert!(bound.port() > MIN_UNPRIVILEGED_PORT);

        // Plain UDP query (512B budget) receives TC=1 truncated response.
        let plain_txt = build_wire_query(7, "big.example", 16).unwrap();
        let udp_resp = udp_exchange(bound, &plain_txt).await;
        assert!(udp_resp.len() <= 512);
        let flags = u16::from_be_bytes([udp_resp[2], udp_resp[3]]);
        assert_ne!(
            flags & 0x0200,
            0,
            "expected TC bit on oversized UDP response"
        );

        // EDNS query with 1232B payload size fits untruncated over UDP.
        let mut edns_txt = build_wire_query(8, "big.example", 16).unwrap();
        edns_txt[10..12].copy_from_slice(&1_u16.to_be_bytes());
        edns_txt.push(0);
        edns_txt.extend_from_slice(&41_u16.to_be_bytes());
        edns_txt.extend_from_slice(&1232_u16.to_be_bytes());
        edns_txt.extend_from_slice(&0_u32.to_be_bytes());
        edns_txt.extend_from_slice(&0_u16.to_be_bytes());
        let edns_resp = udp_exchange(bound, &edns_txt).await;
        assert!(edns_resp.len() > 512);
        let edns_flags = u16::from_be_bytes([edns_resp[2], edns_resp[3]]);
        assert_eq!(edns_flags & 0x0200, 0);

        // TCP query receives full untruncated response.
        let tcp_resp = &tcp_exchange(bound, &[&plain_txt]).await[0];
        assert!(tcp_resp.len() > 512);
        let tcp_flags = u16::from_be_bytes([tcp_resp[2], tcp_resp[3]]);
        assert_eq!(tcp_flags & 0x0200, 0);

        running.stop().await.unwrap();
        up_cancel.cancel();
        let _ = up_task.await;
    }

    #[test]
    fn transient_udp_errors_ignore_recoverable_and_windows_oversized_datagrams() {
        assert!(is_transient_udp_error(&io::Error::from(
            io::ErrorKind::WouldBlock
        )));
        assert!(is_transient_udp_error(&io::Error::from(
            io::ErrorKind::ConnectionReset
        )));
        assert!(!is_transient_udp_error(&io::Error::from(
            io::ErrorKind::PermissionDenied
        )));
        #[cfg(windows)]
        {
            const WSAEMSGSIZE: i32 = 10040;
            assert!(is_transient_udp_error(&io::Error::from_raw_os_error(
                WSAEMSGSIZE
            )));
        }
    }
}
