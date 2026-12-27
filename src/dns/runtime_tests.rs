use std::{
    collections::VecDeque,
    sync::{
        Mutex as StdMutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use async_trait::async_trait;
use tokio::sync::{Notify, Semaphore};

use super::*;
use crate::{
    config::{DnsNameserverPolicy, DnsRoute, IpCidr, RuleAction, RuleKind, RuleSpec},
    dispatch::{BoxStream, DatagramTransport},
    dns::{DnsQuestion, DnsRecord, MAX_CACHE_ENTRIES},
    geodata::{DynamicGeoData, GEOSITE_FILE_NAME, GeoData},
    routing::{EmptyGeoMatcher, RuleSet},
};

#[derive(Debug)]
struct PolicyGeoMatcher;

impl GeoMatcher for PolicyGeoMatcher {
    fn matches_geosite(&self, code: &str, domain: &str) -> bool {
        match code {
            "private" => domain == "internal.test" || domain.ends_with(".internal.test"),
            "cn" => domain == "cn" || domain.ends_with(".cn"),
            "apple" => domain == "apple.com" || domain.ends_with(".apple.com"),
            "first" | "second" => domain == "overlap.test",
            _ => false,
        }
    }

    fn matches_geoip(&self, _code: &str, _address: IpAddr) -> bool {
        false
    }
}

// Publish a replacement after the first real GeoSite lookup, including
// when that lookup uses the immutable view captured by the resolver.
struct SwapAfterFirstGeoSiteMatch {
    inner: Arc<dyn GeoMatcher>,
    dynamic: Arc<DynamicGeoData>,
    replacement: Arc<StdMutex<Option<Arc<GeoData>>>>,
}

impl GeoMatcher for SwapAfterFirstGeoSiteMatch {
    fn routing_snapshot(&self) -> Option<Arc<dyn GeoMatcher>> {
        self.inner.routing_snapshot().map(|snapshot| {
            Arc::new(Self {
                inner: snapshot,
                dynamic: self.dynamic.clone(),
                replacement: self.replacement.clone(),
            }) as Arc<dyn GeoMatcher>
        })
    }

    fn matches_geosite(&self, code: &str, domain: &str) -> bool {
        let matches = self.inner.matches_geosite(code, domain);
        if let Some(replacement) = self.replacement.lock().unwrap().take() {
            self.dynamic.activate(replacement);
        }
        matches
    }

    fn matches_geoip(&self, code: &str, address: IpAddr) -> bool {
        self.inner.matches_geoip(code, address)
    }
}

#[derive(Debug)]
struct ResponseSpec {
    rcode: u8,
    truncated: bool,
    answers: Vec<IpAddr>,
}

impl ResponseSpec {
    fn answer(address: IpAddr) -> Self {
        Self {
            rcode: RCODE_NOERROR,
            truncated: false,
            answers: vec![address],
        }
    }

    fn rcode(rcode: u8) -> Self {
        Self {
            rcode,
            truncated: false,
            answers: Vec::new(),
        }
    }

    fn truncated() -> Self {
        Self {
            rcode: RCODE_NOERROR,
            truncated: true,
            answers: Vec::new(),
        }
    }
}

#[derive(Debug)]
enum MockReply {
    Response(ResponseSpec),
    AfterRetry(ResponseSpec),
    MismatchesThenResponse {
        remaining: usize,
        response: ResponseSpec,
    },
    Gated {
        response: ResponseSpec,
        release: Arc<Notify>,
    },
    GatedTransportError {
        release: Arc<Notify>,
    },
    TransportError,
    Pending,
}

#[derive(Default)]
struct MockDispatcher {
    udp_replies: StdMutex<VecDeque<MockReply>>,
    tcp_replies: StdMutex<VecDeque<MockReply>>,
    udp_calls: AtomicUsize,
    tcp_calls: AtomicUsize,
    udp_queries: Arc<StdMutex<Vec<u16>>>,
    tcp_queries: Arc<StdMutex<Vec<u16>>>,
    udp_ids: Arc<StdMutex<Vec<u16>>>,
    udp_payloads: Arc<StdMutex<Vec<Vec<u8>>>>,
    tcp_ids: Arc<StdMutex<Vec<u16>>>,
    udp_destinations: Arc<StdMutex<Vec<Destination>>>,
    tcp_destinations: Arc<StdMutex<Vec<Destination>>>,
    inbounds: Arc<StdMutex<Vec<InboundKind>>>,
}

impl MockDispatcher {
    fn with_replies(udp: Vec<MockReply>, tcp: Vec<MockReply>) -> Self {
        Self {
            udp_replies: StdMutex::new(udp.into()),
            tcp_replies: StdMutex::new(tcp.into()),
            ..Self::default()
        }
    }
}

enum TcpScriptReply {
    Response(ResponseSpec),
    WrongId(ResponseSpec),
    Gated {
        response: ResponseSpec,
        release: Arc<Semaphore>,
    },
}

#[derive(Default)]
struct ScriptedTcpDispatcher {
    scripts: StdMutex<VecDeque<Vec<TcpScriptReply>>>,
    tcp_calls: AtomicUsize,
    tcp_queries: Arc<AtomicUsize>,
}

impl ScriptedTcpDispatcher {
    fn new(scripts: Vec<Vec<TcpScriptReply>>) -> Self {
        Self {
            scripts: StdMutex::new(scripts.into()),
            ..Self::default()
        }
    }
}

#[async_trait]
impl Dispatcher for ScriptedTcpDispatcher {
    async fn connect_tcp(&self, _session: StreamSession) -> Result<BoxStream, DispatchError> {
        self.tcp_calls.fetch_add(1, Ordering::AcqRel);
        let script =
            self.scripts.lock().unwrap().pop_front().ok_or_else(|| {
                DispatchError::Other("unexpected scripted TCP connection".to_owned())
            })?;
        let queries = Arc::clone(&self.tcp_queries);
        let (client, mut server) = tokio::io::duplex(MAX_MESSAGE_SIZE * 2);
        tokio::spawn(async move {
            for reply in script {
                let Ok(length) = server.read_u16().await else {
                    return;
                };
                let mut query = vec![0_u8; usize::from(length)];
                if server.read_exact(&mut query).await.is_err() {
                    return;
                }
                queries.fetch_add(1, Ordering::AcqRel);
                let (spec, wrong_id) = match reply {
                    TcpScriptReply::Response(spec) => (spec, false),
                    TcpScriptReply::WrongId(spec) => (spec, true),
                    TcpScriptReply::Gated { response, release } => {
                        if release.acquire().await.is_err() {
                            return;
                        }
                        (response, false)
                    }
                };
                let mut response = response_for_query(&query, &spec);
                if wrong_id {
                    let id = u16::from_be_bytes([response[0], response[1]]).wrapping_add(1);
                    response[..2].copy_from_slice(&id.to_be_bytes());
                }
                if server.write_u16(response.len() as u16).await.is_err()
                    || server.write_all(&response).await.is_err()
                {
                    return;
                }
            }
        });
        Ok(Box::new(client))
    }

    async fn open_datagram(
        &self,
        _session: DatagramSession,
    ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
        Err(DispatchError::Other(
            "scripted TCP dispatcher does not support UDP".to_owned(),
        ))
    }
}

#[async_trait]
impl Dispatcher for MockDispatcher {
    async fn connect_tcp(&self, session: StreamSession) -> Result<BoxStream, DispatchError> {
        self.tcp_calls.fetch_add(1, Ordering::AcqRel);
        self.inbounds.lock().unwrap().push(session.inbound);
        self.tcp_destinations
            .lock()
            .unwrap()
            .push(session.destination);
        let reply = self
            .tcp_replies
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| DispatchError::Other("unexpected mock TCP call".to_owned()))?;
        let MockReply::Response(reply) = reply else {
            return match reply {
                MockReply::TransportError => Err(DispatchError::HostUnreachable),
                MockReply::Pending => std::future::pending().await,
                MockReply::Response(_) => unreachable!(),
                MockReply::AfterRetry(_)
                | MockReply::MismatchesThenResponse { .. }
                | MockReply::Gated { .. }
                | MockReply::GatedTransportError { .. } => Err(DispatchError::Other(
                    "UDP-only mock reply used for TCP".to_owned(),
                )),
            };
        };

        let queries = self.tcp_queries.clone();
        let ids = self.tcp_ids.clone();
        let (client, mut server) = tokio::io::duplex(MAX_MESSAGE_SIZE * 2);
        tokio::spawn(async move {
            let length = server.read_u16().await.unwrap() as usize;
            let mut query = vec![0_u8; length];
            server.read_exact(&mut query).await.unwrap();
            let classified = classify_query(&query).unwrap();
            queries.lock().unwrap().push(classified.question.query_type);
            ids.lock().unwrap().push(classified.id);
            let response = response_for_query(&query, &reply);
            server.write_u16(response.len() as u16).await.unwrap();
            server.write_all(&response).await.unwrap();
        });
        Ok(Box::new(client))
    }

    async fn open_datagram(
        &self,
        session: DatagramSession,
    ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
        self.udp_calls.fetch_add(1, Ordering::AcqRel);
        self.inbounds.lock().unwrap().push(session.inbound);
        let reply = self
            .udp_replies
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| DispatchError::Other("unexpected mock UDP call".to_owned()))?;
        Ok(Box::new(MockDatagrams {
            reply: Some(reply),
            query: None,
            remote: None,
            queries: self.udp_queries.clone(),
            ids: self.udp_ids.clone(),
            payloads: self.udp_payloads.clone(),
            destinations: self.udp_destinations.clone(),
            send_count: 0,
        }))
    }
}

struct MockDatagrams {
    reply: Option<MockReply>,
    query: Option<Vec<u8>>,
    remote: Option<Destination>,
    queries: Arc<StdMutex<Vec<u16>>>,
    ids: Arc<StdMutex<Vec<u16>>>,
    payloads: Arc<StdMutex<Vec<Vec<u8>>>>,
    destinations: Arc<StdMutex<Vec<Destination>>>,
    send_count: usize,
}

#[async_trait]
impl DatagramTransport for MockDatagrams {
    fn supports_shared_destinations(&self) -> bool {
        false
    }

    async fn send(&mut self, datagram: Datagram) -> Result<(), DispatchError> {
        self.send_count += 1;
        self.payloads
            .lock()
            .unwrap()
            .push(datagram.payload.to_vec());
        let parsed = classify_query(&datagram.payload)
            .map_err(|error| DispatchError::Other(error.to_string()))?;
        self.queries
            .lock()
            .unwrap()
            .push(parsed.question.query_type);
        self.ids.lock().unwrap().push(parsed.id);
        self.destinations
            .lock()
            .unwrap()
            .push(datagram.remote.clone());
        self.remote = Some(datagram.remote);
        self.query = Some(datagram.payload.to_vec());
        Ok(())
    }

    async fn receive(&mut self) -> Result<Datagram, DispatchError> {
        if matches!(self.reply.as_ref(), Some(MockReply::Pending)) {
            return std::future::pending().await;
        }
        if let Some(release) = self.reply.as_ref().and_then(|reply| match reply {
            MockReply::Gated { release, .. } | MockReply::GatedTransportError { release } => {
                Some(Arc::clone(release))
            }
            _ => None,
        }) {
            release.notified().await;
        }
        if matches!(self.reply.as_ref(), Some(MockReply::AfterRetry(_))) && self.send_count < 2 {
            return std::future::pending().await;
        }
        if let Some(MockReply::MismatchesThenResponse {
            remaining,
            response,
        }) = self.reply.as_mut()
            && *remaining != 0
        {
            *remaining -= 1;
            let query = self.query.as_ref().expect("mock receive before send");
            let mut response = response_for_query(query, response);
            let wrong_id = u16::from_be_bytes([response[0], response[1]]).wrapping_add(1);
            response[..2].copy_from_slice(&wrong_id.to_be_bytes());
            return Ok(Datagram {
                remote: self.remote.clone().unwrap(),
                payload: Bytes::from(response),
                sniffed_domain: None,
            });
        }
        let reply = self.reply.take().expect("mock reply already consumed");
        let reply = match reply {
            MockReply::Response(reply)
            | MockReply::AfterRetry(reply)
            | MockReply::Gated {
                response: reply, ..
            }
            | MockReply::MismatchesThenResponse {
                remaining: 0,
                response: reply,
            } => reply,
            other => {
                return match other {
                    MockReply::TransportError => Err(DispatchError::NetworkUnreachable),
                    MockReply::GatedTransportError { .. } => Err(DispatchError::NetworkUnreachable),
                    MockReply::Pending => std::future::pending().await,
                    MockReply::Response(_)
                    | MockReply::AfterRetry(_)
                    | MockReply::Gated { .. }
                    | MockReply::MismatchesThenResponse { .. } => unreachable!(),
                };
            }
        };
        let query = self.query.take().expect("mock receive before send");
        Ok(Datagram {
            remote: self.remote.take().unwrap(),
            payload: Bytes::from(response_for_query(&query, &reply)),
            sniffed_domain: None,
        })
    }
}

fn nameserver(index: u8, transport: DnsTransport) -> DnsNameserver {
    DnsNameserver {
        path: None,
        http_auth: None,
        options: Default::default(),
        transport,
        address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, index)).into(),
        port: 53,
        route: crate::config::DnsRoute::Route(crate::config::RouteTargetId::Proxy(
            crate::config::ProxyId::new(0).unwrap(),
        )),
    }
}

fn dns_policy(codes: &[&str], nameservers: Vec<DnsNameserver>) -> DnsNameserverPolicy {
    DnsNameserverPolicy {
        selector: crate::config::DnsPolicySelector::GeoSite(
            codes
                .iter()
                .map(|code| (*code).to_owned())
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        ),
        nameservers: nameservers.into_boxed_slice(),
    }
}

fn opaque_query(id: u16, name: &str, query_type: u16) -> Vec<u8> {
    let mut query = build_query(id, name, QueryType::A).unwrap();
    let type_offset = query.len() - 4;
    query[type_offset..type_offset + 2].copy_from_slice(&query_type.to_be_bytes());
    query
}

fn rule(kind: RuleKind, action: RuleAction) -> RuleSpec {
    RuleSpec {
        kind,
        action,
        no_resolve: false,
    }
}

fn config(ipv6: bool, nameservers: Vec<DnsNameserver>) -> DnsConfig {
    DnsConfig {
        enable: true,
        ipv6,
        nameservers,
        nameserver_policies: Vec::new(),
        ..DnsConfig::default()
    }
}

async fn stale_seed(resolver: &RuntimeDns, name: &str, address: IpAddr) {
    resolver
        .cache
        .lock()
        .await
        .insert_positive(
            name,
            QueryType::A,
            &[address],
            30,
            Instant::now() - Duration::from_secs(31),
        )
        .unwrap();
}

async fn stale_wait(mut ready: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(1), async {
        while !ready() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn stale_refresh_roles_bind_one_owner_and_new_trees_only_share_budget() {
    let mut configuration = config(false, vec![nameserver(1, DnsTransport::Udp)]);
    configuration.proxy_nameservers = configuration.nameservers.clone();
    configuration.direct_nameservers = configuration.nameservers.clone();
    let egress = Arc::new(MockDispatcher::default());
    let old = Arc::new(RuntimeDns::new(&configuration, egress.clone()));
    old.enable_refresh(None);
    let current = Arc::new(RuntimeDns::new(&configuration, egress).with_mapping_from(Some(&old)));
    current.enable_refresh(Some(&old));
    for root in [&old, &current] {
        for role in [
            root.bootstrap.as_ref().unwrap(),
            root.proxy_resolver.as_ref().unwrap(),
            root.direct_resolver.as_ref().unwrap(),
        ] {
            assert!(Arc::ptr_eq(
                &root.refresh.get().unwrap().owner,
                &role.refresh.get().unwrap().owner
            ));
        }
    }
    old.retire_configuration_hints();
    for role in [
        &current,
        current.bootstrap.as_ref().unwrap(),
        current.proxy_resolver.as_ref().unwrap(),
        current.direct_resolver.as_ref().unwrap(),
    ] {
        assert!(!role.refresh.get().unwrap().owner.is_closed());
    }
    old.shutdown().await;
    current.shutdown().await;
}

#[cfg(any(feature = "outbound-wireguard", feature = "outbound-masque"))]
#[tokio::test]
async fn stale_refresh_private_nodes_share_budget_without_stopping_parent() {
    let configuration = config(false, vec![nameserver(1, DnsTransport::Udp)]);
    let egress = Arc::new(MockDispatcher::default());
    let root = Arc::new(RuntimeDns::new(&configuration, egress.clone()));
    root.enable_refresh(None);
    let resolution = super::super::resolution::ResolutionContext::runtime(false);
    resolution.bind_runtime(Some(&root)).unwrap();
    let private = Arc::new(RuntimeDns::new_for_node(
        &configuration,
        egress.clone(),
        resolution.clone(),
        crate::security::SecurityContext::new(),
    ));
    private.enable_refresh(None);
    assert!(Arc::ptr_eq(
        &root.refresh.get().unwrap().owner.budget,
        &private.refresh.get().unwrap().owner.budget
    ));
    assert!(!Arc::ptr_eq(
        &root.refresh.get().unwrap().owner,
        &private.refresh.get().unwrap().owner
    ));
    private.shutdown().await;
    assert!(!root.refresh.get().unwrap().owner.is_closed());
    #[cfg(feature = "outbound-masque")]
    {
        let masque = RuntimeDns::new_for_masque_node(
            &configuration,
            egress,
            resolution,
            crate::security::SecurityContext::new(),
        );
        assert!(Arc::ptr_eq(
            &root.refresh.get().unwrap().owner.budget,
            &masque.refresh.get().unwrap().owner.budget
        ));
        masque.shutdown().await;
        assert!(!root.refresh.get().unwrap().owner.is_closed());
    }
    root.shutdown().await;
}

#[tokio::test]
async fn stale_refresh_typed_answers_do_not_replay_upstream_authenticated_flags() {
    let configuration = config(false, vec![nameserver(1, DnsTransport::Udp)]);
    let dns = Arc::new(RuntimeDns::new(
        &configuration,
        Arc::new(MockDispatcher::default()),
    ));
    dns.enable_refresh(None);
    let query = build_query(1, "ordinary.example", QueryType::A).unwrap();
    let parsed = parse_query(&query).unwrap();
    let classified = classify_query(&query).unwrap();
    let mut upstream =
        response_for_query(&query, &ResponseSpec::answer("192.0.2.50".parse().unwrap()));
    upstream[3] |= 0x20;
    let response = parse_response(&upstream).unwrap();
    dns.cache_response(&response, &classified, &upstream, 0)
        .await
        .unwrap();
    let super::super::CacheLookup::Stale((cached, ttl)) = dns.cache.lock().await.lookup_with_ttl(
        "ordinary.example",
        QueryType::A,
        Instant::now() + Duration::from_secs(61),
        true,
    ) else {
        panic!("ordinary typed result retains only IP semantics");
    };
    let wire = synthesize_response(&parsed, &cached, ttl).unwrap();
    assert_eq!(u16::from_be_bytes([wire[2], wire[3]]) & 0x0030, 0);
    assert_eq!(&wire[8..12], &[0, 0, 0, 0]);
    dns.shutdown().await;
}

#[tokio::test]
async fn stale_refresh_returns_immediately_deduplicates_and_restores_hints() {
    let old = "192.0.2.10".parse().unwrap();
    let new = "192.0.2.11".parse().unwrap();
    let release = Arc::new(Notify::new());
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![MockReply::Gated {
            response: ResponseSpec::answer(new),
            release: release.clone(),
        }],
        vec![],
    ));
    let dns = Arc::new(RuntimeDns::new(
        &config(false, vec![nameserver(1, DnsTransport::Udp)]),
        dispatcher.clone(),
    ));
    dns.enable_refresh(None);
    stale_seed(&dns, "stale.example", old).await;
    for id in 1..=32 {
        let wire = dns
            .exchange(&build_query(id, "stale.example", QueryType::A).unwrap())
            .await
            .unwrap();
        let parsed = parse_response(&wire).unwrap();
        assert_eq!(parsed.id, id);
        assert_eq!(parsed.answers[0].ttl, 1);
        assert_eq!(matching_answer_set(&parsed).unwrap().addresses, [old]);
    }
    stale_wait(|| dispatcher.udp_calls.load(Ordering::Acquire) == 1).await;
    assert_eq!(dns.singleflight.len(), 1);
    assert_eq!(dns.domain_hint(old).await.as_deref(), Some("stale.example"));
    release.notify_waiters();
    stale_wait(|| dns.singleflight.len() == 0).await;
    let wire = dns
        .exchange(&build_query(33, "stale.example", QueryType::A).unwrap())
        .await
        .unwrap();
    assert_eq!(
        matching_answer_set(&parse_response(&wire).unwrap())
            .unwrap()
            .addresses,
        [new]
    );
    assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 1);
    dns.shutdown().await;
}

#[tokio::test]
async fn stale_refresh_failure_backs_off_without_losing_the_resident() {
    let old = "192.0.2.20".parse().unwrap();
    let new = "192.0.2.21".parse().unwrap();
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![
            MockReply::TransportError,
            MockReply::Response(ResponseSpec::answer(new)),
        ],
        vec![],
    ));
    let dns = Arc::new(RuntimeDns::new(
        &config(false, vec![nameserver(1, DnsTransport::Udp)]),
        dispatcher.clone(),
    ));
    dns.enable_refresh(None);
    stale_seed(&dns, "retry.example", old).await;
    let query = build_query(1, "retry.example", QueryType::A).unwrap();
    dns.exchange(&query).await.unwrap();
    stale_wait(|| dispatcher.udp_calls.load(Ordering::Acquire) == 1 && dns.singleflight.len() == 0)
        .await;
    for _ in 0..16 {
        dns.exchange(&query).await.unwrap();
    }
    assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 1);
    let classified = classify_query(&query).unwrap();
    dns.cache
        .lock()
        .await
        .finish_refresh(&classified, Instant::now(), Duration::ZERO);
    dns.exchange(&query).await.unwrap();
    stale_wait(|| dispatcher.udp_calls.load(Ordering::Acquire) == 2 && dns.singleflight.len() == 0)
        .await;
    let wire = dns.exchange(&query).await.unwrap();
    assert_eq!(
        matching_answer_set(&parse_response(&wire).unwrap())
            .unwrap()
            .addresses,
        [new]
    );
    dns.shutdown().await;
}

#[tokio::test]
async fn stale_refresh_shared_budget_keeps_generation_stop_owners_separate() {
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        (0..5).map(|_| MockReply::Pending).collect(),
        vec![],
    ));
    let configuration = config(false, vec![nameserver(1, DnsTransport::Udp)]);
    let old = Arc::new(RuntimeDns::new(&configuration, dispatcher.clone()));
    old.enable_refresh(None);
    let current =
        Arc::new(RuntimeDns::new(&configuration, dispatcher.clone()).with_mapping_from(Some(&old)));
    current.enable_refresh(Some(&old));
    assert!(Arc::ptr_eq(
        &old.refresh.get().unwrap().owner.budget,
        &current.refresh.get().unwrap().owner.budget
    ));
    assert!(!Arc::ptr_eq(
        &old.refresh.get().unwrap().owner,
        &current.refresh.get().unwrap().owner
    ));
    for index in 0..5 {
        let name = format!("budget{index}.example");
        stale_seed(&old, &name, "192.0.2.30".parse().unwrap()).await;
        old.exchange(&build_query(index, &name, QueryType::A).unwrap())
            .await
            .unwrap();
    }
    stale_wait(|| dispatcher.udp_calls.load(Ordering::Acquire) == 4).await;
    assert_eq!(old.singleflight.len(), 4);
    stale_seed(&current, "current.example", "192.0.2.31".parse().unwrap()).await;
    let query = build_query(7, "current.example", QueryType::A).unwrap();
    current.exchange(&query).await.unwrap();
    assert_eq!(current.singleflight.len(), 0);
    old.shutdown().await;
    assert_eq!(old.singleflight.len(), 0);
    assert!(!current.refresh.get().unwrap().owner.is_closed());
    current.exchange(&query).await.unwrap();
    stale_wait(|| dispatcher.udp_calls.load(Ordering::Acquire) == 5).await;
    current.shutdown().await;
    assert_eq!(current.singleflight.len(), 0);
    assert_eq!(
        current
            .refresh
            .get()
            .unwrap()
            .owner
            .budget
            .available_permits(),
        4
    );
}

#[tokio::test]
async fn stale_refresh_flush_and_retirement_cannot_refill_current_state() {
    let release = Arc::new(Notify::new());
    let old = "192.0.2.40".parse().unwrap();
    let late = "192.0.2.41".parse().unwrap();
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![
            MockReply::Gated {
                response: ResponseSpec::answer(late),
                release: release.clone(),
            },
            MockReply::Pending,
        ],
        vec![],
    ));
    let configuration = config(false, vec![nameserver(1, DnsTransport::Udp)]);
    let dns = Arc::new(RuntimeDns::new(&configuration, dispatcher.clone()));
    dns.enable_refresh(None);
    stale_seed(&dns, "epoch.example", old).await;
    let query = build_query(1, "epoch.example", QueryType::A).unwrap();
    dns.exchange(&query).await.unwrap();
    stale_wait(|| dispatcher.udp_calls.load(Ordering::Acquire) == 1).await;
    dns.flush_cache().await;
    release.notify_waiters();
    stale_wait(|| dns.singleflight.len() == 0).await;
    assert!(dns.cache.lock().await.is_empty());
    assert!(dns.domain_hint(late).await.is_none());
    stale_seed(&dns, "epoch.example", old).await;
    dns.exchange(&query).await.unwrap();
    stale_wait(|| dispatcher.udp_calls.load(Ordering::Acquire) == 2).await;
    let current =
        Arc::new(RuntimeDns::new(&configuration, dispatcher).with_mapping_from(Some(&dns)));
    current.enable_refresh(Some(&dns));
    {
        let _publication = current.configuration_publication().await;
        dns.retire_configuration_hints();
    }
    dns.refresh.get().unwrap().owner.shutdown().await;
    assert_eq!(dns.singleflight.len(), 0);
    assert!(current.cache.lock().await.is_empty());
    assert!(current.domain_hint(old).await.is_none());
    assert!(!current.refresh.get().unwrap().owner.is_closed());
    dns.shutdown().await;
    current.shutdown().await;
}

#[tokio::test]
async fn stale_refresh_opaque_uses_wire_cache_and_stop_joins_its_flight() {
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![MockReply::Pending],
        vec![],
    ));
    let dns = Arc::new(RuntimeDns::new(
        &config(false, vec![nameserver(1, DnsTransport::Udp)]),
        dispatcher.clone(),
    ));
    dns.enable_refresh(None);
    let query = opaque_query(1, "txt-stale.example", 16);
    let classified = classify_query(&query).unwrap();
    let mut wire = super::super::synthesize_empty_response(&classified, 0).unwrap();
    wire[6..8].copy_from_slice(&1_u16.to_be_bytes());
    wire.extend_from_slice(&[
        0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 30, 0, 4, 3, b'o', b'l', b'd',
    ]);
    let validated = validate_opaque_response(&classified, &wire).unwrap();
    dns.cache
        .lock()
        .await
        .insert_opaque(&validated, Instant::now() - Duration::from_secs(31));
    for _ in 0..16 {
        let response = dns.exchange(&query).await.unwrap();
        assert_eq!(&response[response.len() - 4..], &[3, b'o', b'l', b'd']);
    }
    stale_wait(|| dispatcher.udp_calls.load(Ordering::Acquire) == 1).await;
    assert_eq!(dns.singleflight.len(), 1);
    assert!(
        dns.domain_hint("192.0.2.1".parse().unwrap())
            .await
            .is_none()
    );
    tokio::time::timeout(Duration::from_secs(1), dns.shutdown())
        .await
        .unwrap();
    assert_eq!(dns.singleflight.len(), 0);
    assert_eq!(dns.resource_stats.snapshot().dns_current, 0);
    assert_eq!(
        dns.refresh.get().unwrap().owner.budget.available_permits(),
        4
    );
}

#[test]
fn address_query_does_not_reserve_unused_fallback_state() {
    let upstream = nameserver(1, DnsTransport::Udp);
    let resolver = RuntimeDns::new(
        &config(false, vec![upstream]),
        Arc::new(MockDispatcher::default()),
    );
    let query = build_query(7, "memory.example", QueryType::A).unwrap();
    let classified = classify_query(&query).unwrap();
    let permit = resolver.begin_query();
    let address = resolver.exchange_address(
        &query,
        &classified,
        permit.deadline,
        FailureMode::WireServfail,
    );
    let leader = resolver.exchange_address_leader(&query, &classified, permit.deadline, 0);
    // These are the production futures; constructing them opens no I/O.
    let bytes = std::mem::size_of_val(&leader);
    assert!(
        bytes <= 1024,
        "single-upstream DNS leader reserves {bytes} bytes including inactive fallback state"
    );
    let bytes = std::mem::size_of_val(&address);
    assert!(
        bytes <= 2048,
        "ordinary address query retains {bytes} bytes"
    );
}

#[test]
fn udp_attempt_does_not_retain_unused_stream_handshake_state() {
    let upstream = nameserver(1, DnsTransport::Udp);
    let resolver = RuntimeDns::new(
        &config(false, vec![upstream.clone()]),
        Arc::new(MockDispatcher::default()),
    );
    let query = build_query(7, "memory.example", QueryType::A).unwrap();
    let parsed = parse_query(&query).unwrap();
    let permits = Semaphore::new(4);
    // Construct the real racing attempt without polling or opening I/O.
    let attempt = resolver.exchange_nameserver_limited(upstream, &query, &parsed, &permits);
    let bytes = std::mem::size_of_val(&attempt);
    assert!(
        bytes <= 4096,
        "UDP DNS attempt retains {bytes} bytes before selecting a transport"
    );
}

#[tokio::test]
async fn classical_logical_selectors_drive_dns_policy_and_sniffing_without_egress() {
    let configuration = crate::config::Config::parse_yaml(
        br#"
rule-providers:
  domains:
    type: inline
    behavior: classical
    payload: ['AND,((DOMAIN-SUFFIX,example),(DOMAIN-KEYWORD,api))']
  blocked:
    type: inline
    behavior: classical
    payload: ['OR,((DOMAIN,skip.example),(DOMAIN,other.example))']
  addresses:
    type: inline
    behavior: classical
    payload: ['AND,((IP-CIDR,192.0.2.0/24),(NOT,((IP-CIDR,192.0.2.7/32))))']
dns:
  enable: true
  use-system-hosts: false
  nameserver: ['rcode://success']
  nameserver-policy:
    'rule-set:domains': ['rcode://refused']
sniffer:
  enable: true
  parse-pure-ip: false
  force-dns-mapping: false
  force-domain: ['rule-set:domains']
  skip-domain: ['rule-set:blocked']
  skip-src-address: ['rule-set:addresses']
  skip-dst-address: ['rule-set:addresses']
  sniff: {TLS: {ports: [443]}}
"#,
    )
    .unwrap();
    let dispatcher = Arc::new(MockDispatcher::with_replies(vec![], vec![]));
    let resolver = RuntimeDns::new(&configuration.dns, dispatcher.clone());
    for (name, expected) in [
        ("api.example", RCODE_REFUSED),
        ("www.example", RCODE_NOERROR),
    ] {
        let response = resolver
            .exchange(&build_query(9, name, QueryType::A).unwrap())
            .await
            .unwrap();
        assert_eq!(parse_response(&response).unwrap().rcode, expected);
    }
    assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 0);
    assert_eq!(dispatcher.tcp_calls.load(Ordering::Acquire), 0);
    let policy =
        crate::sniffing::Policy::new(Arc::new(configuration.sniffer), Arc::new(EmptyGeoMatcher));
    let destination = Destination::Ip("203.0.113.1:443".parse().unwrap());
    let plan = policy
        .plan(
            "198.51.100.1:9000".parse().unwrap(),
            &destination,
            Some("api.example"),
            false,
        )
        .unwrap();
    assert!(plan.tcp_enabled());
    assert_eq!(plan.accepts("skip.example"), Ok(false));
    assert_eq!(plan.accepts("api.example"), Ok(true));
    for (source, destination, expected) in [
        ("192.0.2.1:9000", "203.0.113.1:443", false),
        ("192.0.2.7:9000", "203.0.113.1:443", true),
        ("198.51.100.1:9000", "192.0.2.1:443", false),
    ] {
        let plan = policy
            .plan(
                source.parse().unwrap(),
                &Destination::Ip(destination.parse().unwrap()),
                Some("api.example"),
                false,
            )
            .unwrap();
        assert_eq!(plan.tcp_enabled(), expected);
    }
}

#[tokio::test]
async fn rule_budget_propagates_through_fake_ip_policy_and_sniffer_without_egress() {
    let payload = serde_json::to_string(&vec![
        "AND,((DOMAIN-REGEX,(?=never)never),(DOMAIN-SUFFIX,example))";
        16
    ])
    .unwrap();
    let configuration = crate::config::Config::parse_yaml(
        format!(
            r#"
mixed-port: 1080
rule-providers:
  left: {{type: inline, behavior: classical, payload: {payload}}}
  right: {{type: inline, behavior: classical, payload: {payload}}}
dns:
  enable: true
  use-system-hosts: false
  enhanced-mode: fake-ip
  fake-ip-filter-mode: whitelist
  fake-ip-filter: ['rule-set:left']
  nameserver: [192.0.2.1]
  nameserver-policy:
    'rule-set:left': [192.0.2.2]
    'rule-set:right': [192.0.2.3]
sniffer:
  enable: true
  force-domain: ['+.example']
  skip-domain: ['rule-set:left,right']
  sniff: {{TLS: {{ports: [443]}}}}
"#
        )
        .as_bytes(),
    )
    .unwrap();
    let dispatcher = Arc::new(MockDispatcher::with_replies(vec![], vec![]));
    let resolver = RuntimeDns::new(&configuration.dns, dispatcher.clone());
    let query = build_query(9, "api.example", QueryType::A).unwrap();
    let response = resolver.exchange(&query).await.unwrap();
    assert_eq!(parse_response(&response).unwrap().rcode, RCODE_SERVFAIL);
    assert!(matches!(
        resolver.resolve("api.example").await,
        Err(RuntimeDnsError::RuleEvaluation(
            crate::config::MatchFailure::Budget
        ))
    ));
    assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 0);
    assert_eq!(dispatcher.tcp_calls.load(Ordering::Acquire), 0);
    assert_eq!(
        resolver
            .recover_fake_ip("198.18.0.2".parse().unwrap())
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotFound
    );
    let policy =
        crate::sniffing::Policy::new(Arc::new(configuration.sniffer), Arc::new(EmptyGeoMatcher));
    let plan = policy
        .plan(
            "198.51.100.1:9000".parse().unwrap(),
            &Destination::Ip("203.0.113.1:443".parse().unwrap()),
            Some("api.example"),
            false,
        )
        .unwrap();
    assert_eq!(
        plan.accepts("api.example"),
        Err(crate::config::MatchFailure::Budget)
    );
    assert_eq!(
        plan.clone().accepts("api.example"),
        Err(crate::config::MatchFailure::Budget)
    );
}

#[tokio::test]
async fn upstream_wrappers_cover_system_dhcp_and_rcode_before_source_io() {
    for endpoint in ["system", "dhcp://physical1", "rcode://refused"] {
        let configuration = crate::config::Config::parse_yaml(format!("mixed-port: 1080\ndns:\n  enable: true\n  ipv6: true\n  use-system-hosts: false\n  nameserver: ['{endpoint}#ecs=192.0.2.255/25&disable-ipv6=true']\n").as_bytes()).unwrap();
        let dispatcher = Arc::new(MockDispatcher::with_replies(
            vec![MockReply::Response(ResponseSpec::answer(
                "203.0.113.10".parse().unwrap(),
            ))],
            vec![],
        ));
        let resolver = Arc::new(RuntimeDns::new(&configuration.dns, dispatcher.clone()));
        resolver.sources.register(&resolver);
        resolver
            .sources
            .replace(dns_source_snapshot(1, "203.0.113.53"))
            .await
            .unwrap();
        let blocked = build_query(79, "blocked.example", QueryType::Aaaa).unwrap();
        let response = resolver.exchange(&blocked).await.unwrap();
        assert_eq!(response[3] & 0x0f, RCODE_NOERROR);
        assert_eq!(response[2] & 0x04, 0x04);
        assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 0);
        let query = build_query(80, "allowed.example", QueryType::A).unwrap();
        let response = resolver.exchange(&query).await.unwrap();
        if endpoint.starts_with("rcode") {
            assert_eq!(response[3] & 0x0f, RCODE_REFUSED);
            assert_eq!(response[10..12], [0, 1]);
            assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 0);
        } else {
            assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 1);
            let payloads = dispatcher.udp_payloads.lock().unwrap();
            assert_eq!(
                &payloads[0][payloads[0].len() - 12..],
                &[0, 8, 0, 8, 0, 1, 25, 0, 192, 0, 2, 128]
            );
            let expected = if endpoint == "system" {
                "203.0.113.53:53"
            } else {
                "192.0.2.53:53"
            };
            assert_eq!(
                *dispatcher.udp_destinations.lock().unwrap(),
                vec![Destination::Ip(expected.parse().unwrap())]
            );
        }
    }
}

#[tokio::test]
async fn upstream_typed_cache_separates_client_ecs_and_preserves_edns_wire() {
    let first: IpAddr = "203.0.113.1".parse().unwrap();
    let second: IpAddr = "203.0.113.2".parse().unwrap();
    let plain: IpAddr = "203.0.113.3".parse().unwrap();
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        [first, second, plain]
            .into_iter()
            .map(|address| MockReply::Response(ResponseSpec::answer(address)))
            .collect(),
        vec![],
    ));
    let resolver = RuntimeDns::new(
        &config(false, vec![nameserver(1, DnsTransport::Udp)]),
        dispatcher.clone(),
    );
    let plain_query = build_query(91, "cache.example", QueryType::A).unwrap();
    for (index, (address, expected)) in [
        ("192.0.2.1", first),
        ("192.0.2.2", second),
        ("192.0.2.1", first),
    ]
    .into_iter()
    .enumerate()
    {
        let options = crate::config::DnsNameserverOptions {
            ecs: Some(crate::config::DnsEcs {
                address: address.parse().unwrap(),
                prefix_len: 32,
            }),
            ..Default::default()
        };
        let mut query = super::super::options::with_ecs(&plain_query, &options)
            .unwrap()
            .into_owned();
        let id = 92 + index as u16;
        query[..2].copy_from_slice(&id.to_be_bytes());
        let response = resolver.exchange(&query).await.unwrap();
        assert_eq!(parse_response(&response).unwrap().id, id);
        assert_eq!(
            matching_answer_set(&parse_response(&response).unwrap())
                .unwrap()
                .addresses,
            vec![expected]
        );
        assert_eq!(response[10..12], [0, 1]);
        assert_eq!(&response[response.len() - 12..], &query[query.len() - 12..]);
    }
    for _ in 0..2 {
        let response = resolver.exchange(&plain_query).await.unwrap();
        assert_eq!(
            matching_answer_set(&parse_response(&response).unwrap())
                .unwrap()
                .addresses,
            vec![plain]
        );
    }
    assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 3);
    assert_eq!(resolver.cache.lock().await.len(), 3);
}

#[test]
fn all_dns_roles_share_the_session_trust_store() {
    let mut config = config(false, vec![nameserver(1, DnsTransport::Tls)]);
    config.default_nameservers = vec![nameserver(2, DnsTransport::Tls)];
    config.proxy_nameservers = vec![nameserver(3, DnsTransport::Https)];
    config.direct_nameservers = vec![nameserver(4, DnsTransport::Https)];
    let security = crate::security::SecurityContext::new();
    let resolver = RuntimeDns::assemble(
        &config,
        DnsEgress::Single(Arc::new(MockDispatcher::default())),
        Arc::new(EmptyGeoMatcher),
        config.cache_max_size,
        0,
        security.clone(),
    );
    for role in [
        &resolver,
        resolver.bootstrap.as_deref().unwrap(),
        resolver.proxy_resolver.as_deref().unwrap(),
        resolver.direct_resolver.as_deref().unwrap(),
    ] {
        assert!(security.shares_roots_with(&role.tcp_pool.security));
    }
}

fn response_for_query(query: &[u8], spec: &ResponseSpec) -> Vec<u8> {
    classify_query(query).unwrap();
    let header = super::super::parse_wire_question_header(query).unwrap();
    let mut response = query[..header.records_offset].to_vec();
    let mut flags = DNS_FLAG_RESPONSE
        | DNS_FLAG_RECURSION_DESIRED
        | DNS_FLAG_RECURSION_AVAILABLE
        | u16::from(spec.rcode);
    if spec.truncated {
        flags |= 0x0200;
    }
    response[2..4].copy_from_slice(&flags.to_be_bytes());
    let answer_count = spec.answers.len() as u16;
    response[6..8].copy_from_slice(&answer_count.to_be_bytes());
    for address in &spec.answers {
        response.extend_from_slice(&[0xc0, 0x0c]);
        match address {
            IpAddr::V4(address) => {
                response.extend_from_slice(&(QueryType::A as u16).to_be_bytes());
                response.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
                response.extend_from_slice(&60_u32.to_be_bytes());
                response.extend_from_slice(&4_u16.to_be_bytes());
                response.extend_from_slice(&address.octets());
            }
            IpAddr::V6(address) => {
                response.extend_from_slice(&(QueryType::Aaaa as u16).to_be_bytes());
                response.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
                response.extend_from_slice(&60_u32.to_be_bytes());
                response.extend_from_slice(&16_u16.to_be_bytes());
                response.extend_from_slice(&address.octets());
            }
        }
    }
    response.extend_from_slice(&query[header.records_offset..]);
    response
}

fn parsed_response_with_answers(
    name: &str,
    query_type: QueryType,
    answers: Vec<DnsRecord>,
) -> DnsMessage {
    let answer_count = u16::try_from(answers.len()).unwrap();
    DnsMessage {
        id: 1,
        is_response: true,
        authoritative: false,
        recursion_desired: true,
        recursion_available: true,
        rcode: RCODE_NOERROR,
        question: DnsQuestion {
            name: name.to_owned(),
            query_type,
        },
        answers,
        answer_count,
    }
}

#[tokio::test]
async fn runtime_dns_separates_bootstrap_proxy_direct_and_hosts() {
    let config = crate::config::Config::parse_yaml(
        br#"
mixed-port: 1080
hosts:
  '+.local.example': [192.0.2.99]
  alias.example: target.local.example
dns:
  enable: true
  use-system-hosts: false
  default-nameserver: [192.0.2.10]
  nameserver: [udp://dns.example]
  proxy-server-nameserver: [192.0.2.20]
  direct-nameserver: [192.0.2.30]
"#,
    )
    .unwrap();
    let answers: Vec<IpAddr> = ["192.0.2.1", "203.0.113.1", "203.0.113.2", "203.0.113.3"]
        .map(|ip| ip.parse().unwrap())
        .to_vec();
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        answers
            .iter()
            .copied()
            .map(|ip| MockReply::Response(ResponseSpec::answer(ip)))
            .collect(),
        vec![],
    ));
    let dns = Arc::new(RuntimeDns::new(&config.dns, dispatcher.clone()));
    assert_eq!(dns.resolve("business.example").await.unwrap(), [answers[1]]);
    let resolution = crate::dns::resolution::ResolutionContext::runtime(false);
    resolution.bind_runtime(Some(&dns)).unwrap();
    let node = Destination::domain("proxy.example", 443).unwrap();
    assert_eq!(
        resolution
            .resolve_proxy(&node, TokioInstant::now() + QUERY_TIMEOUT)
            .await
            .unwrap()
            .addresses[0]
            .ip(),
        answers[2]
    );
    assert_eq!(
        resolution
            .resolve_direct(
                &Destination::domain("direct.example", 443).unwrap(),
                TokioInstant::now() + QUERY_TIMEOUT,
            )
            .await
            .unwrap()
            .addresses,
        [SocketAddr::new(answers[3], 443)]
    );
    assert_eq!(
        dns.resolve("alias.example").await.unwrap(),
        ["192.0.2.99".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(
        *dispatcher.udp_destinations.lock().unwrap(),
        [
            "192.0.2.10:53",
            "192.0.2.1:53",
            "192.0.2.20:53",
            "192.0.2.30:53"
        ]
        .map(|address| Destination::Ip(address.parse().unwrap()))
    );
    resolution.close();
    assert!(
        resolution
            .resolve_proxy(&node, TokioInstant::now() + QUERY_TIMEOUT)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn concurrent_upstreams_drop_the_losing_attempt() {
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![
            MockReply::Pending,
            MockReply::Response(ResponseSpec::rcode(RCODE_NOERROR)),
        ],
        vec![],
    ));
    let dns = RuntimeDns::new(
        &config(
            false,
            vec![
                nameserver(1, DnsTransport::Udp),
                nameserver(2, DnsTransport::Udp),
            ],
        ),
        dispatcher.clone(),
    );
    tokio::time::timeout(Duration::from_millis(100), dns.resolve("race.example"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 2);
    assert_eq!(dns.singleflight.len(), 0);
}

#[tokio::test]
async fn udp_exchange_uses_internal_context_and_fixed_ip_endpoint() {
    let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![MockReply::Response(ResponseSpec::answer(address))],
        vec![],
    ));
    let resolver = RuntimeDns::new(
        &config(false, vec![nameserver(1, DnsTransport::Udp)]),
        dispatcher.clone(),
    );
    let query = build_query(42, "example.com", QueryType::A).unwrap();
    let response = resolver.exchange(&query).await.unwrap();

    assert_eq!(
        matching_answer_set(&parse_response(&response).unwrap())
            .unwrap()
            .addresses,
        [address]
    );
    assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 1);
    assert_eq!(dispatcher.tcp_calls.load(Ordering::Acquire), 0);
    assert_eq!(
        *dispatcher.udp_destinations.lock().unwrap(),
        vec![Destination::Ip("192.0.2.1:53".parse().unwrap())]
    );
    assert_eq!(
        *dispatcher.inbounds.lock().unwrap(),
        vec![InboundKind::InternalDns]
    );
}

#[tokio::test]
async fn wire_queries_use_distinct_nonzero_upstream_ids_and_restore_the_client_id() {
    let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 12));
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![
            MockReply::Response(ResponseSpec::answer(address)),
            MockReply::Response(ResponseSpec::answer(address)),
        ],
        vec![],
    ));
    let resolver = RuntimeDns::new(
        &config(false, vec![nameserver(1, DnsTransport::Udp)]),
        dispatcher.clone(),
    );

    for name in ["first.example", "second.example"] {
        let query = build_query(77, name, QueryType::A).unwrap();
        let response = resolver.exchange(&query).await.unwrap();
        assert_eq!(parse_response(&response).unwrap().id, 77);
    }

    let ids = dispatcher.udp_ids.lock().unwrap();
    assert_eq!(ids.len(), 2);
    assert!(ids.iter().all(|id| *id != 0));
    assert_ne!(ids[0], ids[1]);
}

#[tokio::test]
async fn udp_retry_reuses_one_transport_and_one_rewritten_id() {
    let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 13));
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![MockReply::AfterRetry(ResponseSpec::answer(address))],
        vec![],
    ));
    let resolver = RuntimeDns::new(
        &config(false, vec![nameserver(1, DnsTransport::Udp)]),
        dispatcher.clone(),
    );
    let query = build_query(0, "retry.example", QueryType::A).unwrap();
    let response = resolver.exchange(&query).await.unwrap();

    assert_eq!(parse_response(&response).unwrap().id, 0);
    assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 1);
    let ids = dispatcher.udp_ids.lock().unwrap();
    assert_eq!(ids.len(), 2);
    assert_ne!(ids[0], 0);
    assert_eq!(ids[0], ids[1]);
}

#[tokio::test]
async fn udp_ignores_two_mismatches_but_the_third_fails_over() {
    let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 14));
    let first_dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![MockReply::MismatchesThenResponse {
            remaining: 2,
            response: ResponseSpec::answer(address),
        }],
        vec![],
    ));
    let first_resolver = RuntimeDns::new(
        &config(false, vec![nameserver(1, DnsTransport::Udp)]),
        first_dispatcher.clone(),
    );
    let query = build_query(88, "mismatch.example", QueryType::A).unwrap();
    let response = first_resolver.exchange(&query).await.unwrap();
    assert_eq!(parse_response(&response).unwrap().id, 88);
    assert_eq!(first_dispatcher.udp_calls.load(Ordering::Acquire), 1);

    let fallback_dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![
            MockReply::MismatchesThenResponse {
                remaining: 3,
                response: ResponseSpec::answer(address),
            },
            MockReply::Response(ResponseSpec::answer(address)),
        ],
        vec![],
    ));
    let fallback_resolver = RuntimeDns::new(
        &config(
            false,
            vec![
                nameserver(1, DnsTransport::Udp),
                nameserver(2, DnsTransport::Udp),
            ],
        ),
        fallback_dispatcher.clone(),
    );
    let response = fallback_resolver.exchange(&query).await.unwrap();
    assert_eq!(parse_response(&response).unwrap().id, 88);
    assert_eq!(fallback_dispatcher.udp_calls.load(Ordering::Acquire), 2);
}

#[test]
fn typed_udp_ignores_a_mismatched_tc_response_before_retrying_matching_tc() {
    let query = build_query(88, "mismatch.example", QueryType::A).unwrap();
    let parsed_query = parse_query(&query).unwrap();
    let mut response = response_for_query(&query, &ResponseSpec::truncated());
    response[..2].copy_from_slice(&89_u16.to_be_bytes());
    assert!(!udp_response_matches_query(&parsed_query, &response).unwrap());

    response[..2].copy_from_slice(&88_u16.to_be_bytes());
    assert!(udp_response_matches_query(&parsed_query, &response).unwrap());
}

#[tokio::test]
async fn configured_tcp_nameserver_uses_dns_framing() {
    let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 11));
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![],
        vec![MockReply::Response(ResponseSpec::answer(address))],
    ));
    let resolver = RuntimeDns::new(
        &config(false, vec![nameserver(1, DnsTransport::Tcp)]),
        dispatcher.clone(),
    );

    assert_eq!(resolver.resolve("example.com").await.unwrap(), [address]);
    assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 0);
    assert_eq!(dispatcher.tcp_calls.load(Ordering::Acquire), 1);
    assert_eq!(
        *dispatcher.tcp_destinations.lock().unwrap(),
        vec![Destination::Ip("192.0.2.1:53".parse().unwrap())]
    );
    assert_eq!(
        *dispatcher.tcp_queries.lock().unwrap(),
        vec![QueryType::A as u16]
    );
}

#[tokio::test]
async fn exchange_tcp_framed_coalesces_length_prefix_and_payload_into_one_write() {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    struct SingleWriteRecordingStream {
        writes: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
        response: Vec<u8>,
        read_offset: usize,
    }

    impl tokio::io::AsyncRead for SingleWriteRecordingStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let remaining = &self.response[self.read_offset..];
            let count = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..count]);
            self.read_offset += count;
            Poll::Ready(Ok(()))
        }
    }

    impl tokio::io::AsyncWrite for SingleWriteRecordingStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.writes.lock().unwrap().push(buf.to_vec());
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    let query = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01];
    let payload = vec![0x12, 0x34, 0x81, 0x80];
    let mut framed_response = (payload.len() as u16).to_be_bytes().to_vec();
    framed_response.extend_from_slice(&payload);

    let writes = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut stream: BoxStream = Box::new(SingleWriteRecordingStream {
        writes: Arc::clone(&writes),
        response: framed_response,
        read_offset: 0,
    });

    let response = exchange_tcp_framed(&mut stream, &query).await.unwrap();
    assert_eq!(response, payload);
    let recorded = writes.lock().unwrap();
    assert_eq!(recorded.len(), 1);
    assert_eq!(&recorded[0][..2], &(query.len() as u16).to_be_bytes());
    assert_eq!(&recorded[0][2..], query.as_slice());
}

#[test]
fn tcp_pool_resource_contract_is_stable() {
    assert_eq!(TCP_POOL_MAX_IDLE, 4);
    assert_eq!(TCP_POOL_MAX_IDLE_PER_KEY, 2);
    assert_eq!(TCP_POOL_IDLE_TIMEOUT, Duration::from_secs(30));
    assert_eq!(TCP_POOL_FINAL_EVENT, "runtime_dns_tcp_pool_final");
}

#[tokio::test]
async fn tcp_pool_reuses_one_validated_connection_across_queries() {
    let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 61));
    let dispatcher = Arc::new(ScriptedTcpDispatcher::new(vec![vec![
        TcpScriptReply::Response(ResponseSpec::answer(address)),
        TcpScriptReply::Response(ResponseSpec::answer(address)),
    ]]));
    let resolver = RuntimeDns::new(
        &config(false, vec![nameserver(1, DnsTransport::Tcp)]),
        dispatcher.clone(),
    );

    assert_eq!(resolver.resolve("first.example").await.unwrap(), [address]);
    assert_eq!(resolver.resolve("second.example").await.unwrap(), [address]);

    let snapshot = resolver.tcp_pool.snapshot();
    assert_eq!(dispatcher.tcp_calls.load(Ordering::Acquire), 1);
    assert_eq!(dispatcher.tcp_queries.load(Ordering::Acquire), 2);
    assert_eq!(snapshot.physical_opens, 1);
    assert_eq!(snapshot.reuse_hits, 1);
    assert_eq!(snapshot.current_idle, 1);
    assert_eq!(snapshot.current_busy, 0);
}

#[tokio::test]
async fn stale_reused_tcp_connection_rebuilds_only_once() {
    let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 62));
    let dispatcher = Arc::new(ScriptedTcpDispatcher::new(vec![
        vec![TcpScriptReply::Response(ResponseSpec::answer(address))],
        vec![TcpScriptReply::Response(ResponseSpec::answer(address))],
    ]));
    let resolver = RuntimeDns::new(
        &config(false, vec![nameserver(1, DnsTransport::Tcp)]),
        dispatcher.clone(),
    );

    assert_eq!(resolver.resolve("warm.example").await.unwrap(), [address]);
    tokio::task::yield_now().await;
    assert_eq!(resolver.resolve("retry.example").await.unwrap(), [address]);

    let snapshot = resolver.tcp_pool.snapshot();
    assert_eq!(dispatcher.tcp_calls.load(Ordering::Acquire), 2);
    assert_eq!(snapshot.stale_retries, 1);
    assert_eq!(snapshot.discards, 1);
    assert_eq!(snapshot.current_idle, 1);
}

#[cfg(feature = "tun")]
#[tokio::test]
async fn dns_egress_change_rechecks_cached_answers_and_retires_old_dispatcher_tcp() {
    let old: IpAddr = "203.0.113.52".parse().unwrap();
    let new: IpAddr = "203.0.113.53".parse().unwrap();
    let dispatcher = Arc::new(ScriptedTcpDispatcher::new(vec![
        vec![
            TcpScriptReply::Response(ResponseSpec::answer(old)),
            TcpScriptReply::Response(ResponseSpec::answer(old)),
        ],
        vec![TcpScriptReply::Response(ResponseSpec::answer(new))],
    ]));
    let reset = Arc::new(crate::egress::ConnectionReset::default());
    let dialer = crate::dialer::Dialer::default().with_connection_reset(reset.clone());
    let resolver = Arc::new(
        RuntimeDns::new(
            &config(false, vec![nameserver(1, DnsTransport::Tcp)]),
            dispatcher.clone(),
        )
        .with_network_sources(dialer, Default::default()),
    );
    resolver.sources.register(&resolver);
    assert_eq!(resolver.resolve("swap.example").await.unwrap(), [old]);
    // No watcher task is scheduled. The next query must still see the
    // change before reading the cache or checking out the old connection.
    reset.reset(&[]);
    assert_eq!(resolver.resolve("swap.example").await.unwrap(), [new]);
    assert_eq!(dispatcher.tcp_calls.load(Ordering::Acquire), 2);
    assert!(resolver.domain_hint(old).await.is_none());
}

#[cfg(all(feature = "tun", target_os = "linux"))]
#[tokio::test]
async fn dns_egress_change_preserves_hints_only_while_all_resolver_paths_survive() {
    use crate::{
        egress::{EgressManager, Route},
        platform::linux_network::SocketPolicy,
    };
    let manager = Arc::new(EgressManager::default());
    let route = |index, ip: &str, prefix| Route {
        interface: format!("wan{index}"),
        index,
        address: ip.parse().unwrap(),
        prefix,
        gateway: None,
        metric: 0,
    };
    let wan = route(1, "192.0.2.2", 0);
    manager.publish(vec![wan.clone()]);
    let mut server = nameserver(1, DnsTransport::Tcp);
    server.route = DnsRoute::Direct;
    let mut cfg = config(false, vec![server.clone()]);
    server.address = DnsAddress::Ip("198.51.100.53".parse().unwrap());
    cfg.nameserver_policies = vec![dns_policy(&["cn"], vec![server])];
    let ip = "203.0.113.55".parse().unwrap();
    let dispatcher = Arc::new(ScriptedTcpDispatcher::new(vec![vec![
        TcpScriptReply::Response(ResponseSpec::answer(ip)),
    ]]));
    let dialer = crate::dialer::Dialer::default()
        .with_linux_policy(Arc::new(SocketPolicy::for_routes(manager.clone())));
    let resolver = Arc::new(
        RuntimeDns::new_routed(
            &cfg,
            dispatcher.clone(),
            dispatcher.clone(),
            RuleSet::compile(vec![rule(RuleKind::Match, RuleAction::Direct)]).unwrap(),
            Arc::new(EmptyGeoMatcher),
        )
        .with_network_sources(dialer, Default::default()),
    );
    resolver.sources.register(&resolver);
    resolver.resolve("origin.example").await.unwrap();
    manager.publish(vec![wan.clone(), route(2, "fe80::1", 64)]);
    assert_eq!(
        resolver.domain_hint(ip).await.as_deref(),
        Some("origin.example")
    );
    assert_eq!(resolver.resolve("origin.example").await.unwrap(), [ip]);
    assert_eq!(dispatcher.tcp_calls.load(Ordering::Acquire), 1);
    // Only the policy server moved. It can supply answers to this tree.
    manager.publish(vec![wan, route(3, "198.51.100.1", 24)]);
    assert!(resolver.domain_hint(ip).await.is_none());
}

#[tokio::test]
async fn reused_tcp_id_mismatch_rebuilds_once_but_truncation_only_fails_over() {
    let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 63));
    let mismatch_dispatcher = Arc::new(ScriptedTcpDispatcher::new(vec![
        vec![
            TcpScriptReply::Response(ResponseSpec::answer(address)),
            TcpScriptReply::WrongId(ResponseSpec::answer(address)),
        ],
        vec![TcpScriptReply::Response(ResponseSpec::answer(address))],
    ]));
    let mismatch_resolver = RuntimeDns::new(
        &config(false, vec![nameserver(1, DnsTransport::Tcp)]),
        mismatch_dispatcher.clone(),
    );
    mismatch_resolver.resolve("warm.example").await.unwrap();
    assert_eq!(
        mismatch_resolver.resolve("mismatch.example").await.unwrap(),
        [address]
    );
    assert_eq!(mismatch_dispatcher.tcp_calls.load(Ordering::Acquire), 2);
    assert_eq!(mismatch_resolver.tcp_pool.snapshot().stale_retries, 1);

    let truncated_dispatcher = Arc::new(ScriptedTcpDispatcher::new(vec![
        vec![
            TcpScriptReply::Response(ResponseSpec::answer(address)),
            TcpScriptReply::Response(ResponseSpec::truncated()),
        ],
        vec![TcpScriptReply::Response(ResponseSpec::answer(address))],
    ]));
    let truncated_resolver = RuntimeDns::new(
        &config(false, vec![nameserver(1, DnsTransport::Tcp)]),
        truncated_dispatcher.clone(),
    );
    truncated_resolver.resolve("warm.example").await.unwrap();
    assert!(
        truncated_resolver
            .resolve("truncated.example")
            .await
            .is_err()
    );
    assert_eq!(
        truncated_resolver.resolve("fresh.example").await.unwrap(),
        [address]
    );
    let snapshot = truncated_resolver.tcp_pool.snapshot();
    assert_eq!(truncated_dispatcher.tcp_calls.load(Ordering::Acquire), 2);
    assert_eq!(snapshot.stale_retries, 0);
    assert_eq!(snapshot.discards, 1);
}

#[tokio::test]
async fn tcp_pool_key_includes_final_egress_route() {
    let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 64));
    let direct = Arc::new(ScriptedTcpDispatcher::new(vec![vec![
        TcpScriptReply::Response(ResponseSpec::answer(address)),
    ]]));
    let proxy = Arc::new(ScriptedTcpDispatcher::new(vec![vec![
        TcpScriptReply::Response(ResponseSpec::answer(address)),
    ]]));
    let mut direct_nameserver = nameserver(1, DnsTransport::Tcp);
    direct_nameserver.route = DnsRoute::Direct;
    let mut proxy_nameserver = direct_nameserver.clone();
    proxy_nameserver.route = DnsRoute::Route(crate::config::RouteTargetId::Proxy(
        crate::config::ProxyId::new(0).expect("proxy zero is valid"),
    ));
    let resolver = RuntimeDns::new_routed(
        &config(false, vec![direct_nameserver.clone()]),
        proxy.clone(),
        direct.clone(),
        RuleSet::compile(vec![rule(RuleKind::Match, RuleAction::Direct)]).unwrap(),
        Arc::new(EmptyGeoMatcher),
    );

    for (id, name, nameserver) in [
        (1, "direct.example", direct_nameserver),
        (2, "proxy.example", proxy_nameserver),
    ] {
        let query = build_query(id, name, QueryType::A).unwrap();
        let parsed = parse_query(&query).unwrap();
        resolver
            .exchange_nameserver(nameserver, &query, &parsed)
            .await
            .unwrap();
    }

    assert_eq!(direct.tcp_calls.load(Ordering::Acquire), 1);
    assert_eq!(proxy.tcp_calls.load(Ordering::Acquire), 1);
    assert_eq!(resolver.tcp_pool.snapshot().current_idle, 2);
}

#[tokio::test]
async fn rematch_dns_rules_consume_controls_but_explicit_routes_refuse_them() {
    use crate::{
        config::Config,
        routing::{ProxyGroups, RematchTargets, RouteTargetDispatchers},
    };
    let mut configured = Config::parse_yaml(
        br#"
mixed-port: 1080
proxies: [{name: mark, type: rematch, target-rematch-name: phase}]
proxy-groups: [{name: gate, type: select, proxies: [mark], disable-udp: true}]
rules: ['REMATCH-NAME,phase,DIRECT', 'MATCH,gate', 'MATCH,REJECT']
"#,
    )
    .unwrap();
    let direct: Arc<dyn Dispatcher> = Arc::new(MockDispatcher::default());
    let control = Arc::new(MockDispatcher::default());
    let nodes: Vec<Arc<dyn Dispatcher>> = vec![control.clone()];
    let selections = configured
        .proxy_groups
        .iter()
        .map(|group| Arc::new(crate::routing::GroupSelection::new(group.initial_member)))
        .collect::<Vec<_>>();
    let groups = ProxyGroups::with_selections_and_drop(
        &configured.proxy_groups,
        nodes.clone(),
        direct.clone(),
        &selections,
        direct.clone(),
        RematchTargets::new(&configured.proxies),
    )
    .unwrap();
    let targets = RouteTargetDispatchers::with_proxy_groups(nodes, &groups).unwrap();
    let mut upstream = nameserver(1, DnsTransport::Udp);
    upstream.route = DnsRoute::Rules;
    let resolver = RuntimeDns::new_routed_proxies(
        &config(false, vec![upstream.clone()]),
        targets,
        direct.clone(),
        RuleSet::compile_config(&mut configured).unwrap(),
        Arc::new(EmptyGeoMatcher),
    );
    let server = resolver.resolve_nameserver(&upstream).await.unwrap();
    for network in [Network::Tcp, Network::Udp] {
        let (key, dispatcher) = resolver.egress_for(&server, network, |_| false).unwrap();
        assert!(matches!(key, DnsEgressKey::Direct));
        assert!(Arc::ptr_eq(&dispatcher, &direct));
    }
    upstream.route = DnsRoute::Route(crate::config::RouteTargetId::Group(
        crate::config::ProxyGroupId::new(0).unwrap(),
    ));
    let server = resolver.resolve_nameserver(&upstream).await.unwrap();
    assert!(matches!(
        resolver.egress_for(&server, Network::Udp, |_| false),
        Err(AttemptError::Dispatch(DispatchError::NotAllowed))
    ));
    assert_eq!(control.tcp_calls.load(Ordering::Acquire), 0);
    assert_eq!(control.udp_calls.load(Ordering::Acquire), 0);
}

#[tokio::test]
async fn subrule_dns_rules_keep_round_robin_for_new_physical_connections() {
    use crate::{
        config::Config,
        routing::{ProxyGroups, RouteTargetDispatchers},
    };
    let mut configured = Config::parse_yaml(br#"
mixed-port: 1080
proxies:
  - {name: a, type: socks5, server: 192.0.2.10, port: 1080}
  - {name: b, type: socks5, server: 192.0.2.11, port: 1080}
proxy-groups:
  - {name: gate, type: load-balance, proxies: [PASS-RULE,a], strategy: round-robin, disable-udp: true}
  - {name: pool, type: load-balance, proxies: [a,b], strategy: round-robin}
rules: ['SUB-RULE,(DST-PORT,53),child', 'MATCH,REJECT']
sub-rules: {child: ['MATCH,gate', 'MATCH,pool']}
"#).unwrap();
    let address = "203.0.113.65".parse().unwrap();
    let a = Arc::new(ScriptedTcpDispatcher::new(vec![vec![
        TcpScriptReply::Response(ResponseSpec::answer(address)),
        TcpScriptReply::Response(ResponseSpec::answer(address)),
    ]]));
    let b = Arc::new(ScriptedTcpDispatcher::new(vec![vec![
        TcpScriptReply::Response(ResponseSpec::answer(address)),
    ]]));
    let direct: Arc<dyn Dispatcher> = Arc::new(MockDispatcher::default());
    let nodes: Vec<Arc<dyn Dispatcher>> = vec![a.clone(), b.clone()];
    let groups = ProxyGroups::new(&configured.proxy_groups, nodes.clone(), direct.clone()).unwrap();
    let targets = RouteTargetDispatchers::with_proxy_groups(nodes, &groups).unwrap();
    let mut upstream = nameserver(1, DnsTransport::Tcp);
    upstream.route = DnsRoute::Rules;
    let resolver = RuntimeDns::new_routed_proxies(
        &config(false, vec![upstream.clone()]),
        targets,
        direct,
        RuleSet::compile_config(&mut configured).unwrap(),
        Arc::new(EmptyGeoMatcher),
    );
    assert_eq!(resolver.resolve("first.example").await.unwrap(), [address]);
    assert_eq!(resolver.resolve("pooled.example").await.unwrap(), [address]);
    assert_eq!(a.tcp_calls.load(Ordering::Acquire), 1);
    assert_eq!(b.tcp_calls.load(Ordering::Acquire), 0);
    tokio::task::yield_now().await;
    assert_eq!(
        resolver.resolve("rebuilt.example").await.unwrap(),
        [address]
    );
    assert_eq!(b.tcp_calls.load(Ordering::Acquire), 1);
    upstream.route = DnsRoute::Route(crate::config::RouteTargetId::Group(
        crate::config::ProxyGroupId::new(0).unwrap(),
    ));
    let server = resolver.resolve_nameserver(&upstream).await.unwrap();
    assert!(matches!(
        resolver.egress_for(&server, Network::Tcp, |_| false),
        Err(AttemptError::Dispatch(DispatchError::NotAllowed))
    ));
    assert_eq!(groups.selection(0).choose(None, None), 0);
}

#[tokio::test]
async fn group_switch_keeps_dns_cache_and_tcp_pool_until_a_new_connection() {
    use crate::config::{
        ProxyGroupId, ProxyGroupMemberConfig, ProxyGroupMemberTarget, ProxyId, RouteTargetId,
        SelectProxyGroupConfig,
    };
    use crate::routing::{ProxyGroups, RouteTargetDispatchers};

    let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 65));
    let old = Arc::new(ScriptedTcpDispatcher::new(vec![vec![
        TcpScriptReply::Response(ResponseSpec::answer(address)),
        TcpScriptReply::Response(ResponseSpec::answer(address)),
    ]]));
    let new = Arc::new(ScriptedTcpDispatcher::new(vec![vec![
        TcpScriptReply::Response(ResponseSpec::answer(address)),
    ]]));
    let direct: Arc<dyn Dispatcher> = Arc::new(MockDispatcher::default());
    let proxy_dispatchers: Vec<Arc<dyn Dispatcher>> = vec![old.clone(), new.clone()];
    let groups = ProxyGroups::new(
        &[SelectProxyGroupConfig {
            kind: crate::config::GroupKind::Select,
            strategy: crate::config::BalanceStrategy::default(),
            hash_key: crate::config::BalanceHashKey::default(),
            health: crate::config::HealthCheckConfig::default(),
            tolerance: 0,
            max_failed_times: 5,
            disable_udp: false,
            hidden: false,
            icon: String::new(),
            name: "group".to_owned(),
            members: vec![
                ProxyGroupMemberConfig {
                    name: "old".to_owned(),
                    target: ProxyGroupMemberTarget::Route(RouteTargetId::Proxy(
                        ProxyId::new(0).unwrap(),
                    )),
                },
                ProxyGroupMemberConfig {
                    name: "new".to_owned(),
                    target: ProxyGroupMemberTarget::Route(RouteTargetId::Proxy(
                        ProxyId::new(1).unwrap(),
                    )),
                },
            ],
            initial_member: 0,
            default_selected: None,
        }],
        proxy_dispatchers.clone(),
        direct.clone(),
    )
    .unwrap();
    let route_targets =
        RouteTargetDispatchers::with_proxy_groups(proxy_dispatchers, &groups).unwrap();
    let group = RouteTargetId::Group(ProxyGroupId::new(0).unwrap());
    let mut upstream = nameserver(1, DnsTransport::Tcp);
    upstream.route = DnsRoute::Route(group);
    let resolver = RuntimeDns::new_routed_proxies(
        &config(false, vec![upstream]),
        route_targets,
        direct,
        RuleSet::compile(vec![rule(RuleKind::Match, RuleAction::Route(group))]).unwrap(),
        Arc::new(EmptyGeoMatcher),
    );

    assert_eq!(resolver.resolve("cached.example").await.unwrap(), [address]);
    groups.select("group", "new").unwrap();
    assert_eq!(resolver.resolve("cached.example").await.unwrap(), [address]);
    assert_eq!(new.tcp_calls.load(Ordering::Acquire), 0);

    assert_eq!(resolver.resolve("pooled.example").await.unwrap(), [address]);
    assert_eq!(old.tcp_calls.load(Ordering::Acquire), 1);
    assert_eq!(old.tcp_queries.load(Ordering::Acquire), 2);
    assert_eq!(new.tcp_calls.load(Ordering::Acquire), 0);

    tokio::task::yield_now().await;
    assert_eq!(
        resolver.resolve("rebuilt.example").await.unwrap(),
        [address]
    );
    assert_eq!(new.tcp_calls.load(Ordering::Acquire), 1);
    assert_eq!(new.tcp_queries.load(Ordering::Acquire), 1);
    assert_eq!(resolver.tcp_pool.snapshot().stale_retries, 1);
}

#[tokio::test]
async fn tcp_pool_allows_active_connections_above_old_ceiling_but_retains_only_two_idle() {
    const ACTIVE: usize = 12;
    let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 65));
    let release = Arc::new(Semaphore::new(0));
    let scripts = (0..ACTIVE)
        .map(|_| {
            vec![TcpScriptReply::Gated {
                response: ResponseSpec::answer(address),
                release: Arc::clone(&release),
            }]
        })
        .collect();
    let dispatcher = Arc::new(ScriptedTcpDispatcher::new(scripts));
    let resolver = Arc::new(RuntimeDns::new(
        &config(false, vec![nameserver(1, DnsTransport::Tcp)]),
        dispatcher.clone(),
    ));
    let nameserver = nameserver(1, DnsTransport::Tcp);
    let mut tasks = Vec::new();
    for index in 0..ACTIVE {
        let resolver = Arc::clone(&resolver);
        let nameserver = nameserver.clone();
        tasks.push(tokio::spawn(async move {
            let query = build_query(
                u16::try_from(index + 1).unwrap(),
                &format!("busy-{index}.example"),
                QueryType::A,
            )
            .unwrap();
            let parsed = parse_query(&query).unwrap();
            resolver
                .exchange_nameserver(nameserver, &query, &parsed)
                .await
        }));
    }

    timeout_at(TokioInstant::now() + Duration::from_secs(1), async {
        while dispatcher.tcp_calls.load(Ordering::Acquire) != ACTIVE {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(dispatcher.tcp_calls.load(Ordering::Acquire), ACTIVE);

    release.add_permits(ACTIVE);
    for task in tasks {
        task.await.unwrap().unwrap();
    }

    let snapshot = resolver.tcp_pool.snapshot();
    assert_eq!(snapshot.peak_physical, ACTIVE);
    assert_eq!(snapshot.peak_busy, ACTIVE);
    assert_eq!(snapshot.current_physical, 2);
    assert_eq!(snapshot.current_idle, 2);
    assert_eq!(snapshot.idle_evictions, (ACTIVE - 2) as u64);
}

#[tokio::test]
async fn tcp_pool_expires_idle_and_lru_bounds_global_idle() {
    let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 66));
    let dispatcher = Arc::new(ScriptedTcpDispatcher::new(
        (0..7)
            .map(|_| vec![TcpScriptReply::Response(ResponseSpec::answer(address))])
            .collect(),
    ));
    let resolver = RuntimeDns::new(
        &config(false, vec![nameserver(1, DnsTransport::Tcp)]),
        dispatcher.clone(),
    );

    for index in 1..=5 {
        let mut upstream = nameserver(index, DnsTransport::Tcp);
        upstream.route = DnsRoute::Route(crate::config::RouteTargetId::Proxy(
            crate::config::ProxyId::new(0).expect("proxy zero is valid"),
        ));
        let query = build_query(
            u16::from(index),
            &format!("idle-{index}.example"),
            QueryType::A,
        )
        .unwrap();
        let parsed = parse_query(&query).unwrap();
        resolver
            .exchange_nameserver(upstream, &query, &parsed)
            .await
            .unwrap();
    }
    let snapshot = resolver.tcp_pool.snapshot();
    assert_eq!(snapshot.current_idle, TCP_POOL_MAX_IDLE);
    assert_eq!(snapshot.current_physical, TCP_POOL_MAX_IDLE);
    assert_eq!(snapshot.idle_evictions, 1);

    {
        let mut state = resolver.tcp_pool.state.lock().await;
        let oldest = oldest_idle_index(&state.idle).unwrap();
        state.idle[oldest].idle_since =
            TokioInstant::now() - TCP_POOL_IDLE_TIMEOUT - Duration::from_secs(1);
    }
    let upstream = nameserver(1, DnsTransport::Tcp);
    let query = build_query(99, "expired.example", QueryType::A).unwrap();
    let parsed = parse_query(&query).unwrap();
    resolver
        .exchange_nameserver(upstream, &query, &parsed)
        .await
        .unwrap();
    let snapshot = resolver.tcp_pool.snapshot();
    assert_eq!(snapshot.idle_expirations, 1);
    assert_eq!(snapshot.current_idle, TCP_POOL_MAX_IDLE);
    assert_eq!(dispatcher.tcp_calls.load(Ordering::Acquire), 6);
}

#[tokio::test]
async fn dropping_runtime_dns_releases_every_idle_tcp_pool_slot() {
    let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 68));
    let dispatcher = Arc::new(ScriptedTcpDispatcher::new(vec![vec![
        TcpScriptReply::Response(ResponseSpec::answer(address)),
    ]]));
    let resolver = RuntimeDns::new(
        &config(false, vec![nameserver(1, DnsTransport::Tcp)]),
        dispatcher,
    );
    resolver.resolve("drop-pool.example").await.unwrap();
    let stats = Arc::clone(&resolver.tcp_pool.stats);
    let reaper_cancel = resolver.tcp_pool.reaper_cancel.clone();
    assert_eq!(stats.current_physical.load(Ordering::Acquire), 1);
    assert_eq!(stats.current_idle.load(Ordering::Acquire), 1);
    assert!(!reaper_cancel.is_cancelled());

    drop(resolver);

    assert!(reaper_cancel.is_cancelled());
    assert_eq!(stats.current_physical.load(Ordering::Acquire), 0);
    assert_eq!(stats.current_busy.load(Ordering::Acquire), 0);
    assert_eq!(stats.current_connecting.load(Ordering::Acquire), 0);
    assert_eq!(stats.current_idle.load(Ordering::Acquire), 0);
}

#[tokio::test]
async fn nameserver_route_selects_direct_proxy_and_endpoint_rules() {
    let answer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 40));
    let ipv6_answer = IpAddr::V6("2001:db8::40".parse().unwrap());

    let direct = Arc::new(MockDispatcher::with_replies(
        vec![MockReply::Response(ResponseSpec::answer(ipv6_answer))],
        vec![],
    ));
    let proxy = Arc::new(MockDispatcher::default());
    let mut direct_nameserver = nameserver(1, DnsTransport::Udp);
    direct_nameserver.route = DnsRoute::Direct;
    let resolver = RuntimeDns::new_routed(
        &config(true, vec![direct_nameserver.clone()]),
        proxy.clone(),
        direct.clone(),
        RuleSet::compile(vec![rule(
            RuleKind::Match,
            RuleAction::Route(crate::config::RouteTargetId::Proxy(
                crate::config::ProxyId::new(0).unwrap(),
            )),
        )])
        .unwrap(),
        Arc::new(EmptyGeoMatcher),
    );
    let query = build_query(1, "example.com", QueryType::Aaaa).unwrap();
    resolver.exchange(&query).await.unwrap();
    assert_eq!(direct.udp_calls.load(Ordering::Acquire), 1);
    assert_eq!(proxy.udp_calls.load(Ordering::Acquire), 0);

    let direct = Arc::new(MockDispatcher::default());
    let proxy = Arc::new(MockDispatcher::with_replies(
        vec![MockReply::Response(ResponseSpec::answer(answer))],
        vec![],
    ));
    let mut rules_nameserver = nameserver(2, DnsTransport::Udp);
    rules_nameserver.route = DnsRoute::Rules;
    let resolver = RuntimeDns::new_routed(
        &config(false, vec![rules_nameserver.clone()]),
        proxy.clone(),
        direct.clone(),
        RuleSet::compile(vec![
            rule(
                RuleKind::Domain("example.com".to_owned()),
                RuleAction::Direct,
            ),
            rule(
                RuleKind::Match,
                RuleAction::Route(crate::config::RouteTargetId::Proxy(
                    crate::config::ProxyId::new(0).unwrap(),
                )),
            ),
        ])
        .unwrap(),
        Arc::new(EmptyGeoMatcher),
    );
    let query = build_query(2, "example.com", QueryType::A).unwrap();
    resolver.exchange(&query).await.unwrap();
    assert_eq!(proxy.udp_calls.load(Ordering::Acquire), 1);
    assert_eq!(direct.udp_calls.load(Ordering::Acquire), 0);

    let direct = Arc::new(MockDispatcher::with_replies(
        vec![MockReply::Response(ResponseSpec::answer(answer))],
        vec![],
    ));
    let proxy = Arc::new(MockDispatcher::default());
    let resolver = RuntimeDns::new_routed(
        &config(false, vec![rules_nameserver.clone()]),
        proxy.clone(),
        direct.clone(),
        RuleSet::compile(vec![
            rule(
                RuleKind::IpCidr(IpCidr {
                    network: "192.0.2.0".parse().unwrap(),
                    prefix_len: 24,
                }),
                RuleAction::Direct,
            ),
            rule(
                RuleKind::Match,
                RuleAction::Route(crate::config::RouteTargetId::Proxy(
                    crate::config::ProxyId::new(0).unwrap(),
                )),
            ),
        ])
        .unwrap(),
        Arc::new(EmptyGeoMatcher),
    );
    let query = build_query(3, "not-the-routing-domain.example", QueryType::A).unwrap();
    resolver.exchange(&query).await.unwrap();
    assert_eq!(direct.udp_calls.load(Ordering::Acquire), 1);
    assert_eq!(proxy.udp_calls.load(Ordering::Acquire), 0);
}

#[tokio::test]
async fn domain_policies_use_specificity_and_preserve_geosite_order() {
    let parsed = crate::config::Config::parse_yaml(
        br#"
mixed-port: 1080
rules: ['MATCH,DIRECT']
dns:
  enable: true
  ipv6: true
  nameserver: [192.0.2.1]
  nameserver-policy:
    '+.example.test': 192.0.2.2
    '*.example.test': [192.0.2.3]
    'pin.example.test': 192.0.2.4
    'api.*.example.test': 192.0.2.5
    '.only.test': 192.0.2.6
    '*.TLD': 192.0.2.7
    'same.test': 192.0.2.8
    'SAME.TEST': 192.0.2.9
    'one.test,two.test': 192.0.2.10
    '+.override.cn': 192.0.2.11
    'GEOSITE:cn': 192.0.2.12
    'blocked.cn': 192.0.2.13
    'late.test': [192.0.2.14]
"#,
    )
    .unwrap();
    for query_type in [1, 28, 65] {
        for (domain, upstream) in [
            ("example.test", 2),
            ("one.example.test", 3),
            ("pin.example.test", 4),
            ("deep.pin.example.test", 2),
            ("api.region.example.test", 5),
            ("only.test", 1),
            ("deep.child.only.test", 6),
            ("host.tld", 7),
            ("deep.host.tld", 1),
            ("same.test", 9),
            ("one.test", 10),
            ("two.test", 10),
            ("override.cn", 11),
            ("blocked.cn", 12),
            ("late.test", 14),
            ("other.test", 1),
        ] {
            let dispatcher = Arc::new(MockDispatcher::with_replies(
                vec![MockReply::Response(ResponseSpec::rcode(RCODE_NXDOMAIN))],
                vec![],
            ));
            let resolver = RuntimeDns::new_with_geo_matcher(
                &parsed.dns,
                dispatcher.clone(),
                Arc::new(PolicyGeoMatcher),
            );
            resolver
                .exchange(&opaque_query(1, domain, query_type))
                .await
                .unwrap();
            assert_eq!(
                *dispatcher.udp_destinations.lock().unwrap(),
                [Destination::Ip(SocketAddr::from((
                    [192, 0, 2, upstream],
                    53
                )))],
                "{domain} type {query_type}",
            );
        }
    }
}

#[tokio::test]
async fn dns_policy_selection_is_consistent_across_snapshot_swaps() {
    for starts_empty in [false, true] {
        for separate_policies in [false, true] {
            for query_type in [1, 65] {
                let main = nameserver(1, DnsTransport::Udp);
                let policy = nameserver(2, DnsTransport::Udp);
                let mut dns_config = config(false, vec![main.clone()]);
                dns_config.nameserver_policies = if separate_policies {
                    vec![
                        dns_policy(&["cn@ads"], vec![nameserver(3, DnsTransport::Udp)]),
                        dns_policy(&["cn"], vec![policy.clone()]),
                    ]
                } else {
                    vec![dns_policy(&["cn@ads", "cn"], vec![policy.clone()])]
                };
                let root = tempfile::tempdir().unwrap();
                // One CN Domain record: example.cn, with no attributes.
                std::fs::write(
                    root.path().join(GEOSITE_FILE_NAME),
                    b"\x0a\x14\x0a\x02cn\x12\x0e\x08\x02\x12\x0aexample.cn",
                )
                .unwrap();
                let loaded = Arc::new(
                    GeoData::load_with_dns_policies(
                        root.path(),
                        &[],
                        &dns_config.nameserver_policies,
                    )
                    .unwrap(),
                );
                let empty = Arc::new(GeoData::EMPTY);
                let (initial, replacement) = if starts_empty {
                    (empty, loaded)
                } else {
                    (loaded, empty)
                };
                let retired = Arc::downgrade(&initial);
                let dynamic = Arc::new(DynamicGeoData::new(initial));
                let matcher = Arc::new(SwapAfterFirstGeoSiteMatch {
                    inner: dynamic.clone(),
                    dynamic,
                    replacement: Arc::new(StdMutex::new(Some(replacement))),
                });
                let release = Arc::new(Notify::new());
                let dispatcher = Arc::new(MockDispatcher::with_replies(
                    vec![
                        MockReply::Gated {
                            response: ResponseSpec::rcode(RCODE_NOERROR),
                            release: release.clone(),
                        },
                        MockReply::Response(ResponseSpec::rcode(RCODE_NOERROR)),
                    ],
                    vec![],
                ));
                let resolver =
                    RuntimeDns::new_with_geo_matcher(&dns_config, dispatcher.clone(), matcher);
                let query = opaque_query(60, "www.example.cn", query_type);
                let mut exchange = std::pin::pin!(resolver.exchange(&query));
                tokio::select! {
                    result = &mut exchange => panic!("upstream must wait for release: {result:?}"),
                    () = async {
                        while dispatcher.udp_destinations.lock().unwrap().is_empty() {
                            tokio::task::yield_now().await;
                        }
                    } => {}
                }
                let released_before_upstream_reply = retired.upgrade().is_none();
                release.notify_one();
                let response = exchange.await.unwrap();
                assert_eq!(u16::from_be_bytes([response[0], response[1]]), 60);
                assert_eq!(response[3] & 0x0f, RCODE_NOERROR);
                assert!(released_before_upstream_reply);

                let expected = if starts_empty { &main } else { &policy };
                assert_eq!(
                    *dispatcher.udp_destinations.lock().unwrap(),
                    vec![Destination::Ip(expected.endpoint())],
                    "starts_empty={starts_empty}, separate_policies={separate_policies}, query_type={query_type}",
                );

                // A fresh query sees the published replacement, not the
                // snapshot retired by the preceding policy evaluation.
                resolver
                    .exchange(&opaque_query(61, "next.example.cn", query_type))
                    .await
                    .unwrap();
                let next_expected = if starts_empty { &policy } else { &main };
                assert_eq!(
                    *dispatcher.udp_destinations.lock().unwrap(),
                    vec![
                        Destination::Ip(expected.endpoint()),
                        Destination::Ip(next_expected.endpoint()),
                    ],
                );
            }
        }
    }
}

#[tokio::test]
async fn geosite_policy_selects_direct_for_address_and_opaque_queries() {
    let v4_answer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 70));
    let v6_answer = IpAddr::V6("2001:db8::70".parse().unwrap());
    let direct = Arc::new(MockDispatcher::with_replies(
        vec![],
        vec![
            MockReply::Response(ResponseSpec::answer(v4_answer)),
            MockReply::Response(ResponseSpec::answer(v4_answer)),
            MockReply::Response(ResponseSpec::answer(v4_answer)),
            MockReply::Response(ResponseSpec::answer(v6_answer)),
            MockReply::Response(ResponseSpec::rcode(RCODE_NOERROR)),
        ],
    ));
    let proxy = Arc::new(MockDispatcher::with_replies(
        vec![],
        vec![MockReply::Response(ResponseSpec::answer(v4_answer))],
    ));
    let main = DnsNameserver {
        path: None,
        http_auth: None,
        options: Default::default(),
        transport: DnsTransport::Tcp,
        address: "1.1.1.1".parse().unwrap(),
        port: 53,
        route: DnsRoute::Route(crate::config::RouteTargetId::Proxy(
            crate::config::ProxyId::new(0).unwrap(),
        )),
    };
    let policy_nameserver = DnsNameserver {
        path: None,
        http_auth: None,
        options: Default::default(),
        transport: DnsTransport::Tcp,
        address: "223.5.5.5".parse().unwrap(),
        port: 53,
        route: DnsRoute::Direct,
    };
    let mut dns_config = config(true, vec![main.clone()]);
    dns_config.nameserver_policies = vec![dns_policy(
        &["private", "cn", "apple"],
        vec![policy_nameserver],
    )];
    let resolver = RuntimeDns::new_routed(
        &dns_config,
        proxy.clone(),
        direct.clone(),
        RuleSet::compile(vec![rule(
            RuleKind::Match,
            RuleAction::Route(crate::config::RouteTargetId::Proxy(
                crate::config::ProxyId::new(0).unwrap(),
            )),
        )])
        .unwrap(),
        Arc::new(PolicyGeoMatcher),
    );

    for (id, domain) in [
        (60, "host.internal.test"),
        (61, "www.apple.com"),
        (62, "www.example.cn"),
    ] {
        resolver
            .exchange(&build_query(id, domain, QueryType::A).unwrap())
            .await
            .unwrap();
    }
    resolver
        .exchange(&build_query(63, "v6.example.cn", QueryType::Aaaa).unwrap())
        .await
        .unwrap();
    resolver
        .exchange(&opaque_query(64, "svc.example.cn", 65))
        .await
        .unwrap();
    resolver
        .exchange(&build_query(65, "unmatched.test", QueryType::A).unwrap())
        .await
        .unwrap();

    assert_eq!(direct.tcp_calls.load(Ordering::Acquire), 5);
    assert_eq!(proxy.tcp_calls.load(Ordering::Acquire), 1);
    assert_eq!(
        *direct.tcp_destinations.lock().unwrap(),
        vec![Destination::Ip("223.5.5.5:53".parse().unwrap()); 5]
    );
    assert_eq!(
        *proxy.tcp_destinations.lock().unwrap(),
        vec![Destination::Ip("1.1.1.1:53".parse().unwrap())]
    );
}

#[tokio::test]
async fn policy_order_and_failover_are_scoped_to_the_first_match() {
    let answer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 71));
    let direct = Arc::new(MockDispatcher::with_replies(
        vec![
            MockReply::TransportError,
            MockReply::Response(ResponseSpec::answer(answer)),
        ],
        vec![],
    ));
    let proxy = Arc::new(MockDispatcher::with_replies(
        vec![MockReply::Response(ResponseSpec::answer(answer))],
        vec![],
    ));
    let mut first = nameserver(10, DnsTransport::Udp);
    first.route = DnsRoute::Direct;
    let mut first_fallback = nameserver(11, DnsTransport::Udp);
    first_fallback.route = DnsRoute::Direct;
    let second = nameserver(12, DnsTransport::Udp);
    let mut dns_config = config(false, vec![nameserver(1, DnsTransport::Udp)]);
    dns_config.nameserver_policies = vec![
        dns_policy(&["first"], vec![first, first_fallback]),
        dns_policy(&["second"], vec![second]),
    ];
    let resolver = RuntimeDns::new_routed(
        &dns_config,
        proxy.clone(),
        direct.clone(),
        RuleSet::compile(vec![rule(
            RuleKind::Match,
            RuleAction::Route(crate::config::RouteTargetId::Proxy(
                crate::config::ProxyId::new(0).unwrap(),
            )),
        )])
        .unwrap(),
        Arc::new(PolicyGeoMatcher),
    );

    let response = resolver
        .exchange(&build_query(66, "overlap.test", QueryType::A).unwrap())
        .await
        .unwrap();
    assert_eq!(parse_response(&response).unwrap().rcode, RCODE_NOERROR);
    assert_eq!(direct.udp_calls.load(Ordering::Acquire), 2);
    assert_eq!(proxy.udp_calls.load(Ordering::Acquire), 0);
    assert_eq!(
        *direct.udp_destinations.lock().unwrap(),
        [
            Destination::Ip("192.0.2.10:53".parse().unwrap()),
            Destination::Ip("192.0.2.11:53".parse().unwrap()),
        ]
    );
}

#[tokio::test]
async fn policy_exhaustion_never_falls_back_to_main_for_typed_or_opaque_queries() {
    let answer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 72));
    for opaque in [false, true] {
        let direct = Arc::new(MockDispatcher::with_replies(
            vec![MockReply::TransportError],
            vec![],
        ));
        let proxy = Arc::new(MockDispatcher::with_replies(
            vec![MockReply::Response(ResponseSpec::answer(answer))],
            vec![],
        ));
        let mut policy_nameserver = nameserver(20, DnsTransport::Udp);
        policy_nameserver.route = DnsRoute::Direct;
        let mut dns_config = config(false, vec![nameserver(1, DnsTransport::Udp)]);
        dns_config.nameserver_policies = vec![dns_policy(&["cn"], vec![policy_nameserver])];
        let resolver = RuntimeDns::new_routed(
            &dns_config,
            proxy.clone(),
            direct.clone(),
            RuleSet::compile(vec![rule(
                RuleKind::Match,
                RuleAction::Route(crate::config::RouteTargetId::Proxy(
                    crate::config::ProxyId::new(0).unwrap(),
                )),
            )])
            .unwrap(),
            Arc::new(PolicyGeoMatcher),
        );

        let query = if opaque {
            opaque_query(67, "failed.example.cn", 16)
        } else {
            build_query(68, "failed.example.cn", QueryType::A).unwrap()
        };
        let response = resolver.exchange(&query).await.unwrap();
        if opaque {
            assert_eq!(
                validate_opaque_response(&classify_query(&query).unwrap(), &response)
                    .unwrap()
                    .rcode(),
                u16::from(RCODE_SERVFAIL)
            );
        } else {
            assert_eq!(parse_response(&response).unwrap().rcode, RCODE_SERVFAIL);
        }
        assert_eq!(direct.udp_calls.load(Ordering::Acquire), 1);
        assert_eq!(proxy.udp_calls.load(Ordering::Acquire), 0);
    }
}

#[tokio::test]
async fn policy_nxdomain_is_terminal_and_ipv6_disabled_aaaa_stays_local() {
    let direct = Arc::new(MockDispatcher::with_replies(
        vec![
            MockReply::Response(ResponseSpec::rcode(RCODE_NXDOMAIN)),
            MockReply::Response(ResponseSpec::rcode(RCODE_NOERROR)),
        ],
        vec![],
    ));
    let proxy = Arc::new(MockDispatcher::default());
    let mut first = nameserver(30, DnsTransport::Udp);
    first.route = DnsRoute::Direct;
    let mut fallback = nameserver(31, DnsTransport::Udp);
    fallback.route = DnsRoute::Direct;
    let mut dns_config = config(false, vec![nameserver(1, DnsTransport::Udp)]);
    dns_config.nameserver_policies = vec![dns_policy(&["cn"], vec![first, fallback])];
    let resolver = RuntimeDns::new_routed(
        &dns_config,
        proxy.clone(),
        direct.clone(),
        RuleSet::compile(vec![rule(
            RuleKind::Match,
            RuleAction::Route(crate::config::RouteTargetId::Proxy(
                crate::config::ProxyId::new(0).unwrap(),
            )),
        )])
        .unwrap(),
        Arc::new(PolicyGeoMatcher),
    );

    let response = resolver
        .exchange(&build_query(69, "missing.example.cn", QueryType::A).unwrap())
        .await
        .unwrap();
    assert_eq!(parse_response(&response).unwrap().rcode, RCODE_NXDOMAIN);
    let response = resolver
        .exchange(&build_query(70, "v6.example.cn", QueryType::Aaaa).unwrap())
        .await
        .unwrap();
    assert_eq!(parse_response(&response).unwrap().rcode, RCODE_NOERROR);
    assert_eq!(parse_response(&response).unwrap().answer_count, 0);
    assert_eq!(direct.udp_calls.load(Ordering::Acquire), 1);
    assert_eq!(proxy.udp_calls.load(Ordering::Acquire), 0);
}

#[tokio::test]
async fn opaque_queries_share_proxy_tag_and_endpoint_rules_egress() {
    let proxy = Arc::new(MockDispatcher::with_replies(
        vec![MockReply::Response(ResponseSpec::rcode(RCODE_NOERROR))],
        vec![],
    ));
    let direct = Arc::new(MockDispatcher::default());
    let resolver = RuntimeDns::new_routed(
        &config(false, vec![nameserver(1, DnsTransport::Udp)]),
        proxy.clone(),
        direct.clone(),
        RuleSet::compile(vec![rule(RuleKind::Match, RuleAction::Direct)]).unwrap(),
        Arc::new(EmptyGeoMatcher),
    );
    resolver
        .exchange(&opaque_query(4, "txt.example", 16))
        .await
        .unwrap();
    assert_eq!(proxy.udp_calls.load(Ordering::Acquire), 1);
    assert_eq!(direct.udp_calls.load(Ordering::Acquire), 0);

    let proxy = Arc::new(MockDispatcher::default());
    let direct = Arc::new(MockDispatcher::with_replies(
        vec![MockReply::Response(ResponseSpec::rcode(RCODE_NOERROR))],
        vec![],
    ));
    let mut rules_nameserver = nameserver(2, DnsTransport::Udp);
    rules_nameserver.route = DnsRoute::Rules;
    let resolver = RuntimeDns::new_routed(
        &config(false, vec![rules_nameserver.clone()]),
        proxy.clone(),
        direct.clone(),
        RuleSet::compile(vec![
            rule(
                RuleKind::IpCidr(IpCidr {
                    network: "192.0.2.0".parse().unwrap(),
                    prefix_len: 24,
                }),
                RuleAction::Direct,
            ),
            rule(
                RuleKind::Match,
                RuleAction::Route(crate::config::RouteTargetId::Proxy(
                    crate::config::ProxyId::new(0).unwrap(),
                )),
            ),
        ])
        .unwrap(),
        Arc::new(EmptyGeoMatcher),
    );
    resolver
        .exchange(&opaque_query(5, "https.example", 65))
        .await
        .unwrap();
    assert_eq!(direct.udp_calls.load(Ordering::Acquire), 1);
    assert_eq!(proxy.udp_calls.load(Ordering::Acquire), 0);
}

#[tokio::test]
async fn rules_reject_fails_over_to_the_next_nameserver() {
    let answer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 41));
    let proxy = Arc::new(MockDispatcher::with_replies(
        vec![MockReply::Response(ResponseSpec::answer(answer))],
        vec![],
    ));
    let direct = Arc::new(MockDispatcher::default());
    let mut rejected = nameserver(1, DnsTransport::Udp);
    rejected.route = DnsRoute::Rules;
    let allowed = nameserver(2, DnsTransport::Udp);
    let resolver = RuntimeDns::new_routed(
        &config(false, vec![rejected, allowed]),
        proxy.clone(),
        direct.clone(),
        RuleSet::compile(vec![
            rule(RuleKind::Network(Network::Udp), RuleAction::Reject),
            rule(
                RuleKind::Match,
                RuleAction::Route(crate::config::RouteTargetId::Proxy(
                    crate::config::ProxyId::new(0).unwrap(),
                )),
            ),
        ])
        .unwrap(),
        Arc::new(EmptyGeoMatcher),
    );
    let query = build_query(4, "example.com", QueryType::A).unwrap();
    let response = resolver.exchange(&query).await.unwrap();
    assert_eq!(parse_response(&response).unwrap().rcode, RCODE_NOERROR);
    assert_eq!(proxy.udp_calls.load(Ordering::Acquire), 1);
    assert_eq!(direct.udp_calls.load(Ordering::Acquire), 0);
}

#[tokio::test]
async fn opaque_qtypes_relay_cache_and_never_create_redir_host_hints() {
    let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![
            MockReply::Response(ResponseSpec::answer(address)),
            MockReply::Response(ResponseSpec::rcode(RCODE_NOERROR)),
            MockReply::Response(ResponseSpec::rcode(RCODE_NOERROR)),
        ],
        vec![],
    ));
    let resolver = RuntimeDns::new(
        &config(false, vec![nameserver(1, DnsTransport::Udp)]),
        dispatcher.clone(),
    );

    for (id, name, query_type) in [
        (10, "txt.example", 16),
        (11, "https.example", 65),
        (12, "unknown.example", 65_400),
    ] {
        let query = opaque_query(id, name, query_type);
        let classified = classify_query(&query).unwrap();
        let response = resolver.exchange(&query).await.unwrap();
        let validated = validate_opaque_response(&classified, &response).unwrap();
        assert_eq!(validated.rcode(), u16::from(RCODE_NOERROR));
    }
    assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 3);

    let cached_query = opaque_query(99, "txt.example", 16);
    // Controller diagnostics share the existing opaque cache, without
    // passing through address-only middleware or adding a second cache.
    let cached = resolver.query_upstream(&cached_query).await.unwrap();
    assert_eq!(u16::from_be_bytes([cached[0], cached[1]]), 99);
    assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 3);
    assert_eq!(resolver.domain_hint(address).await, None);
}

#[tokio::test]
async fn udp_truncation_retries_the_same_upstream_over_tcp() {
    for query_type in [1, 16] {
        let dispatcher = Arc::new(MockDispatcher::with_replies(
            vec![MockReply::Response(ResponseSpec::truncated())],
            vec![MockReply::Response(ResponseSpec::rcode(RCODE_NOERROR))],
        ));
        let resolver = RuntimeDns::new(
            &config(false, vec![nameserver(7, DnsTransport::Udp)]),
            dispatcher.clone(),
        );
        let query = opaque_query(20, "answer.example", query_type);
        let response = resolver.exchange(&query).await.unwrap();
        assert_eq!(response[3] & 0xf, 0);
        assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 1);
        assert_eq!(dispatcher.tcp_calls.load(Ordering::Acquire), 1);
        assert_eq!(
            *dispatcher.udp_destinations.lock().unwrap(),
            *dispatcher.tcp_destinations.lock().unwrap()
        );
    }
}

#[tokio::test]
async fn transport_error_and_servfail_fail_over_in_order() {
    let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 12));
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![
            MockReply::TransportError,
            MockReply::Response(ResponseSpec::rcode(RCODE_SERVFAIL)),
            MockReply::Response(ResponseSpec::answer(address)),
        ],
        vec![],
    ));
    let resolver = RuntimeDns::new(
        &config(
            false,
            vec![
                nameserver(1, DnsTransport::Udp),
                nameserver(2, DnsTransport::Udp),
                nameserver(3, DnsTransport::Udp),
            ],
        ),
        dispatcher.clone(),
    );

    assert_eq!(resolver.resolve("example.com").await.unwrap(), [address]);
    assert_eq!(
        *dispatcher.udp_destinations.lock().unwrap(),
        vec![
            Destination::Ip("192.0.2.1:53".parse().unwrap()),
            Destination::Ip("192.0.2.2:53".parse().unwrap()),
            Destination::Ip("192.0.2.3:53".parse().unwrap()),
        ]
    );
}

#[tokio::test]
async fn exhausted_upstreams_return_servfail_for_address_and_opaque_queries() {
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![MockReply::TransportError, MockReply::TransportError],
        vec![],
    ));
    let resolver = RuntimeDns::new(
        &config(
            false,
            vec![
                nameserver(1, DnsTransport::Udp),
                nameserver(2, DnsTransport::Udp),
            ],
        ),
        dispatcher,
    );
    let query = build_query(30, "address.example", QueryType::A).unwrap();
    let response = resolver.exchange(&query).await.unwrap();
    assert_eq!(parse_response(&response).unwrap().rcode, RCODE_SERVFAIL);

    let dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![MockReply::TransportError, MockReply::TransportError],
        vec![],
    ));
    let resolver = RuntimeDns::new(
        &config(
            false,
            vec![
                nameserver(1, DnsTransport::Udp),
                nameserver(2, DnsTransport::Udp),
            ],
        ),
        dispatcher,
    );
    let query = opaque_query(31, "txt.example", 16);
    let classified = classify_query(&query).unwrap();
    let response = resolver.exchange(&query).await.unwrap();
    assert_eq!(
        validate_opaque_response(&classified, &response)
            .unwrap()
            .rcode(),
        u16::from(RCODE_SERVFAIL)
    );
}

#[test]
fn nameserver_failure_summary_does_not_expose_error_details() {
    let error = AttemptError::Dispatch(DispatchError::Other(
        "sentinel-token at 198.51.100.77:53".to_owned(),
    ));
    assert_eq!(error.summary(3).as_ref(), "nameserver 3 failed: dispatcher");
}

#[tokio::test]
async fn positive_cache_and_redir_host_hint_avoid_a_second_exchange() {
    let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 13));
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![MockReply::Response(ResponseSpec::answer(address))],
        vec![],
    ));
    let resolver = RuntimeDns::new(
        &config(false, vec![nameserver(1, DnsTransport::Udp)]),
        dispatcher.clone(),
    );

    assert_eq!(resolver.resolve("Example.COM.").await.unwrap(), [address]);
    assert_eq!(resolver.resolve("example.com").await.unwrap(), [address]);
    assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 1);
    assert_eq!(
        resolver.domain_hint(address).await,
        Some("example.com".to_owned())
    );
}

#[test]
fn concurrent_redir_host_hint_reads_and_dns_updates_complete() {
    fn require_send<T: Send>(value: T) -> T {
        value
    }

    let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 13));
    let domains = Arc::new(
        (0..64)
            .map(|index| format!("concurrent-{index}.example"))
            .collect::<Vec<_>>(),
    );
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        (0..domains.len())
            .map(|_| MockReply::Response(ResponseSpec::answer(address)))
            .collect(),
        vec![],
    ));
    let resolver = Arc::new(RuntimeDns::new(
        &config(false, vec![nameserver(1, DnsTransport::Udp)]),
        dispatcher.clone(),
    ));
    let seeded = Arc::new(Notify::new());
    let reader_started = Arc::new(Notify::new());
    let writer_done = Arc::new(AtomicBool::new(false));
    let (completed, completion) = std::sync::mpsc::channel();
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut workers = Vec::new();
    for writer in [true, false] {
        let resolver = resolver.clone();
        let domains = domains.clone();
        let seeded = seeded.clone();
        let reader_started = reader_started.clone();
        let writer_done = writer_done.clone();
        let completed = completed.clone();
        workers.push(std::thread::spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                runtime.block_on(require_send(async {
                    tokio::time::timeout(Duration::from_secs(1), async {
                        if writer {
                            assert_eq!(resolver.resolve(&domains[0]).await.unwrap(), [address]);
                            seeded.notify_one();
                            reader_started.notified().await;
                            for domain in domains.iter().skip(1) {
                                assert_eq!(resolver.resolve(domain).await.unwrap(), [address]);
                                assert_eq!(
                                    resolver.domain_hint(address).await,
                                    Some(domain.clone())
                                );
                                std::thread::yield_now();
                            }
                            writer_done.store(true, Ordering::Release);
                        } else {
                            seeded.notified().await;
                            assert_eq!(
                                resolver.domain_hint(address).await,
                                Some(domains[0].clone())
                            );
                            reader_started.notify_one();
                            while !writer_done.load(Ordering::Acquire) {
                                let hint = resolver.domain_hint(address).await.unwrap();
                                assert!(domains.contains(&hint));
                                tokio::task::yield_now().await;
                            }
                        }
                    })
                    .await
                    .expect("concurrent DNS hint operations did not complete");
                }));
            }));
            let _ = completed.send(result);
        }));
    }
    drop(completed);
    for _ in 0..workers.len() {
        let result = completion
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .expect("concurrent DNS hint workers exceeded the test deadline");
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }
    for worker in workers {
        worker.join().unwrap();
    }
    assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), domains.len());
    assert_eq!(dispatcher.tcp_calls.load(Ordering::Acquire), 0);
}

#[tokio::test]
async fn configuration_replacement_retains_new_hint_map_and_existing_mappings() {
    let old_address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 140));
    let new_address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 141));
    for (old_capacity, new_capacity) in [(0, 4), (4, 4), (0, 0), (4, 0)] {
        let dispatcher = Arc::new(MockDispatcher::with_replies(
            vec![
                MockReply::Response(ResponseSpec::answer(old_address)),
                MockReply::Response(ResponseSpec::answer(new_address)),
            ],
            vec![],
        ));
        let configuration = config(false, vec![nameserver(1, DnsTransport::Udp)]);
        let assemble = |capacity| {
            RuntimeDns::assemble(
                &configuration,
                DnsEgress::Single(dispatcher.clone()),
                Arc::new(EmptyGeoMatcher),
                MAX_CACHE_ENTRIES,
                capacity,
                crate::security::SecurityContext::new(),
            )
        };
        let previous = assemble(old_capacity);
        previous
            .exchange(&build_query(891, "before.example", QueryType::A).unwrap())
            .await
            .unwrap();
        let replacement = assemble(new_capacity);
        let newly_allocated = replacement.hints.clone();
        let current = replacement.with_mapping_from(Some(&previous));

        current
            .exchange(&build_query(892, "after.example", QueryType::A).unwrap())
            .await
            .unwrap();
        assert_eq!(
            current.domain_hint(new_address).await.as_deref(),
            (old_capacity != 0 || new_capacity != 0).then_some("after.example")
        );
        assert_eq!(
            current.domain_hint(old_address).await.as_deref(),
            (old_capacity != 0).then_some("before.example")
        );
        if let Some(expected) = previous.hints.as_ref().or(newly_allocated.as_ref()) {
            assert!(
                current
                    .hints
                    .as_ref()
                    .is_some_and(|hints| Arc::ptr_eq(hints, expected))
            );
        } else {
            assert!(current.hints.is_none());
        }
        assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 2);
    }
}

#[tokio::test]
async fn zero_redir_host_capacity_disables_only_hints_not_typed_cache() {
    let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 14));
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![MockReply::Response(ResponseSpec::answer(address))],
        vec![],
    ));
    let resolver = RuntimeDns::assemble(
        &config(false, vec![nameserver(1, DnsTransport::Udp)]),
        DnsEgress::Single(dispatcher.clone()),
        Arc::new(EmptyGeoMatcher),
        MAX_CACHE_ENTRIES,
        0,
        crate::security::SecurityContext::new(),
    );

    assert!(resolver.hints.is_none());
    assert_eq!(resolver.resolve("example.com").await.unwrap(), [address]);
    assert_eq!(resolver.resolve("example.com").await.unwrap(), [address]);
    assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 1);
    assert_eq!(resolver.domain_hint(address).await, None);
}

#[tokio::test]
async fn nodata_and_nxdomain_are_negative_cached_without_failover() {
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![
            MockReply::Response(ResponseSpec::rcode(RCODE_NOERROR)),
            MockReply::Response(ResponseSpec::rcode(RCODE_NXDOMAIN)),
        ],
        vec![],
    ));
    let resolver = RuntimeDns::new(
        &config(
            false,
            vec![
                nameserver(1, DnsTransport::Udp),
                nameserver(2, DnsTransport::Udp),
            ],
        ),
        dispatcher.clone(),
    );

    for id in [1, 2] {
        let query = build_query(id, "nodata.example", QueryType::A).unwrap();
        let response = parse_response(&resolver.exchange(&query).await.unwrap()).unwrap();
        assert_eq!(response.id, id);
        assert_eq!(response.rcode, RCODE_NOERROR);
        assert_eq!(response.answer_count, 0);
    }
    for id in [3, 4] {
        let query = build_query(id, "missing.example", QueryType::A).unwrap();
        let response = parse_response(&resolver.exchange(&query).await.unwrap()).unwrap();
        assert_eq!(response.id, id);
        assert_eq!(response.rcode, RCODE_NXDOMAIN);
        assert_eq!(response.answer_count, 0);
    }
    assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 2);
    assert_eq!(
        *dispatcher.udp_destinations.lock().unwrap(),
        vec![
            Destination::Ip("192.0.2.1:53".parse().unwrap()),
            Destination::Ip("192.0.2.1:53".parse().unwrap()),
        ]
    );
}

#[tokio::test]
async fn resolve_ipv6_disabled_returns_local_nodata_and_skips_aaaa() {
    let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 14));
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![MockReply::Response(ResponseSpec::answer(address))],
        vec![],
    ));
    let resolver = RuntimeDns::new(
        &config(false, vec![nameserver(1, DnsTransport::Udp)]),
        dispatcher.clone(),
    );
    let query = build_query(0xbeef, "example.com", QueryType::Aaaa).unwrap();
    let response = resolver.exchange(&query).await.unwrap();
    let parsed = parse_response(&response).unwrap();
    assert_eq!(parsed.id, 0xbeef);
    assert_eq!(parsed.question.name, "example.com");
    assert_eq!(parsed.question.query_type, QueryType::Aaaa);
    assert_eq!(parsed.rcode, RCODE_NOERROR);
    assert_eq!(parsed.answer_count, 0);
    assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 0);

    assert_eq!(resolver.resolve("example.com").await.unwrap(), [address]);
    assert_eq!(
        *dispatcher.udp_queries.lock().unwrap(),
        vec![QueryType::A as u16]
    );
}

#[tokio::test]
async fn resolve_ipv6_merges_answers_with_ipv4_first() {
    let ipv4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 15));
    let ipv6 = IpAddr::V6("2001:db8::15".parse().unwrap());
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![
            MockReply::Response(ResponseSpec::answer(ipv4)),
            MockReply::Response(ResponseSpec::answer(ipv6)),
        ],
        vec![],
    ));
    let resolver = RuntimeDns::new(
        &config(true, vec![nameserver(1, DnsTransport::Udp)]),
        dispatcher.clone(),
    );

    assert_eq!(resolver.resolve("example.com").await.unwrap(), [ipv4, ipv6]);
    assert_eq!(
        *dispatcher.udp_queries.lock().unwrap(),
        vec![QueryType::A as u16, QueryType::Aaaa as u16]
    );
}

#[tokio::test]
async fn resolve_ipv6_keeps_successful_answers_when_the_other_stack_fails() {
    let ipv4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 15));
    let ipv6 = IpAddr::V6("2001:db8::15".parse().unwrap());
    for (replies, expected) in [
        (
            vec![
                MockReply::Response(ResponseSpec::answer(ipv4)),
                MockReply::TransportError,
            ],
            Some(ipv4),
        ),
        (
            vec![
                MockReply::TransportError,
                MockReply::Response(ResponseSpec::answer(ipv6)),
            ],
            Some(ipv6),
        ),
        (
            vec![MockReply::TransportError, MockReply::TransportError],
            None,
        ),
    ] {
        let dispatcher = Arc::new(MockDispatcher::with_replies(replies, vec![]));
        let resolver = RuntimeDns::new(
            &config(true, vec![nameserver(1, DnsTransport::Udp)]),
            dispatcher,
        );
        let result = resolver.resolve("example.com").await;
        if let Some(address) = expected {
            assert_eq!(result.unwrap(), [address]);
        } else {
            assert!(result.is_err());
        }
        assert_eq!(resolver.resource_stats.snapshot().dns_current, 0);
        assert_eq!(resolver.resource_stats.snapshot().singleflight_current, 0);
    }
}

#[tokio::test(start_paused = true)]
async fn resolve_ipv6_queries_concurrently_and_waits_from_ipv4_completion() {
    let ipv4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 15));
    let ipv6 = IpAddr::V6("2001:db8::15".parse().unwrap());
    let release_a = Arc::new(Notify::new());
    let release_aaaa = Arc::new(Notify::new());
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![
            MockReply::Gated {
                response: ResponseSpec::answer(ipv4),
                release: release_a.clone(),
            },
            MockReply::Gated {
                response: ResponseSpec::answer(ipv6),
                release: release_aaaa.clone(),
            },
        ],
        vec![],
    ));
    let mut dns_config = config(true, vec![nameserver(1, DnsTransport::Udp)]);
    dns_config.ipv6_timeout = Duration::from_millis(50);
    let resolver = Arc::new(RuntimeDns::new(&dns_config, dispatcher.clone()));
    let lookup = tokio::spawn({
        let resolver = resolver.clone();
        async move { resolver.resolve("example.com").await }
    });
    for _ in 0..10 {
        if dispatcher.udp_queries.lock().unwrap().len() == 2 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(
        *dispatcher.udp_queries.lock().unwrap(),
        [QueryType::A as u16, QueryType::Aaaa as u16]
    );
    tokio::time::advance(Duration::from_millis(500)).await;
    assert!(!lookup.is_finished());
    release_a.notify_one();
    for _ in 0..10 {
        if resolver.resource_stats.snapshot().dns_current == 1 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(resolver.resource_stats.snapshot().dns_current, 1);
    tokio::time::advance(Duration::from_millis(49)).await;
    assert!(!lookup.is_finished());
    release_aaaa.notify_one();
    assert_eq!(lookup.await.unwrap().unwrap(), [ipv4, ipv6]);
}

#[tokio::test(start_paused = true)]
async fn resolve_ipv6_timeout_releases_the_pending_query() {
    let ipv4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 15));
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![
            MockReply::Response(ResponseSpec::answer(ipv4)),
            MockReply::Pending,
        ],
        vec![],
    ));
    let resolver = RuntimeDns::new(
        &config(true, vec![nameserver(1, DnsTransport::Udp)]),
        dispatcher.clone(),
    );
    let started = TokioInstant::now();
    assert_eq!(resolver.resolve("example.com").await.unwrap(), [ipv4]);
    assert_eq!(TokioInstant::now() - started, Duration::from_millis(100));
    assert_eq!(
        *dispatcher.udp_queries.lock().unwrap(),
        [QueryType::A as u16, QueryType::Aaaa as u16]
    );
    assert_eq!(resolver.resource_stats.snapshot().dns_current, 0);
    assert_eq!(resolver.resource_stats.snapshot().singleflight_current, 0);
}

#[tokio::test]
async fn resolve_ipv6_cancellation_releases_both_queries() {
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![MockReply::Pending, MockReply::Pending],
        vec![],
    ));
    let resolver = Arc::new(RuntimeDns::new(
        &config(true, vec![nameserver(1, DnsTransport::Udp)]),
        dispatcher.clone(),
    ));
    let lookup = tokio::spawn({
        let resolver = resolver.clone();
        async move { resolver.resolve("example.com").await }
    });
    for _ in 0..10 {
        if dispatcher.udp_queries.lock().unwrap().len() == 2 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(resolver.resource_stats.snapshot().dns_current, 2);
    lookup.abort();
    assert!(lookup.await.unwrap_err().is_cancelled());
    assert_eq!(resolver.resource_stats.snapshot().dns_current, 0);
    assert_eq!(resolver.resource_stats.snapshot().singleflight_current, 0);
}

#[tokio::test]
async fn configured_tcp_tc_response_fails_over() {
    let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 18));
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![],
        vec![
            MockReply::Response(ResponseSpec::truncated()),
            MockReply::Response(ResponseSpec::answer(address)),
        ],
    ));
    let resolver = RuntimeDns::new(
        &config(
            false,
            vec![
                nameserver(7, DnsTransport::Tcp),
                nameserver(8, DnsTransport::Tcp),
            ],
        ),
        dispatcher.clone(),
    );

    assert_eq!(resolver.resolve("example.com").await.unwrap(), [address]);
    assert_eq!(dispatcher.tcp_calls.load(Ordering::Acquire), 2);
}

#[test]
fn address_selection_follows_only_the_reachable_cname_chain_and_its_ttl() {
    let selected = Ipv4Addr::new(203, 0, 113, 19);
    let response = parsed_response_with_answers(
        "alias.example",
        QueryType::A,
        vec![
            DnsRecord {
                name: "alias.example".to_owned(),
                ttl: 60,
                data: RecordData::Cname("middle.example".to_owned()),
            },
            DnsRecord {
                name: "middle.example".to_owned(),
                ttl: 45,
                data: RecordData::Cname("target.example".to_owned()),
            },
            DnsRecord {
                name: "unrelated.example".to_owned(),
                ttl: 1,
                data: RecordData::A(Ipv4Addr::new(192, 0, 2, 200)),
            },
            DnsRecord {
                name: "target.example".to_owned(),
                ttl: 90,
                data: RecordData::A(selected),
            },
        ],
    );

    let matching = matching_answer_set(&response).unwrap();
    assert_eq!(matching.addresses, [IpAddr::V4(selected)]);
    assert_eq!(matching.ttl, Some(45));
}

#[test]
fn unrelated_address_owner_is_not_cached_under_the_question_name() {
    let response = parsed_response_with_answers(
        "victim.example",
        QueryType::A,
        vec![DnsRecord {
            name: "unrelated.example".to_owned(),
            ttl: 60,
            data: RecordData::A(Ipv4Addr::new(192, 0, 2, 201)),
        }],
    );

    let matching = matching_answer_set(&response).unwrap();
    assert!(matching.addresses.is_empty());
    assert_eq!(matching.ttl, None);
}

#[test]
fn cname_loops_and_conflicting_targets_are_rejected() {
    let looped = parsed_response_with_answers(
        "one.example",
        QueryType::A,
        vec![
            DnsRecord {
                name: "one.example".to_owned(),
                ttl: 60,
                data: RecordData::Cname("two.example".to_owned()),
            },
            DnsRecord {
                name: "two.example".to_owned(),
                ttl: 60,
                data: RecordData::Cname("one.example".to_owned()),
            },
        ],
    );
    assert!(matches!(
        matching_answer_set(&looped),
        Err(DnsError::InvalidCnameChain)
    ));

    let conflicting = parsed_response_with_answers(
        "one.example",
        QueryType::A,
        vec![
            DnsRecord {
                name: "one.example".to_owned(),
                ttl: 60,
                data: RecordData::Cname("two.example".to_owned()),
            },
            DnsRecord {
                name: "one.example".to_owned(),
                ttl: 30,
                data: RecordData::Cname("three.example".to_owned()),
            },
        ],
    );
    assert!(matches!(
        matching_answer_set(&conflicting),
        Err(DnsError::InvalidCnameChain)
    ));
}

#[test]
fn cname_selection_retains_only_sixteen_unique_addresses() {
    let answers = (0..=MAX_ANSWERS)
        .map(|index| DnsRecord {
            name: "example.com".to_owned(),
            ttl: 60,
            data: RecordData::A(Ipv4Addr::new(192, 0, 2, u8::try_from(index).unwrap())),
        })
        .collect();
    let response = parsed_response_with_answers("example.com", QueryType::A, answers);

    assert!(matches!(
        matching_answer_set(&response),
        Ok(MatchingAnswerSet { addresses, .. }) if addresses.len() == MAX_ANSWERS
    ));
}

#[tokio::test]
async fn first_typed_response_keeps_all_records_while_cache_retains_sixteen_addresses() {
    let addresses = (1..=20)
        .map(|index| IpAddr::V4(Ipv4Addr::new(203, 0, 113, index)))
        .collect::<Vec<_>>();
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![MockReply::Response(ResponseSpec {
            rcode: RCODE_NOERROR,
            truncated: false,
            answers: addresses,
        })],
        vec![],
    ));
    let resolver = RuntimeDns::new(
        &config(false, vec![nameserver(1, DnsTransport::Udp)]),
        dispatcher.clone(),
    );

    let first = build_query(500, "many.example", QueryType::A).unwrap();
    let first = resolver.exchange(&first).await.unwrap();
    let first = parse_response(&first).unwrap();
    assert_eq!(first.id, 500);
    assert_eq!(first.answer_count, 20);
    assert_eq!(first.answers.len(), 20);

    let cached = build_query(501, "many.example", QueryType::A).unwrap();
    let cached = resolver.exchange(&cached).await.unwrap();
    let cached = parse_response(&cached).unwrap();
    assert_eq!(cached.id, 501);
    assert_eq!(usize::from(cached.answer_count), MAX_ANSWERS);
    assert_eq!(cached.answers.len(), MAX_ANSWERS);
    assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 1);
}

#[tokio::test]
async fn eighty_identical_queries_share_one_upstream_and_restore_every_client_id() {
    const CLIENTS: usize = 80;
    let release = Arc::new(Notify::new());
    let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 100));
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![MockReply::Gated {
            response: ResponseSpec::answer(address),
            release: release.clone(),
        }],
        vec![],
    ));
    let resolver = Arc::new(RuntimeDns::assemble(
        &config(false, vec![nameserver(1, DnsTransport::Udp)]),
        DnsEgress::Single(dispatcher.clone()),
        Arc::new(EmptyGeoMatcher),
        MAX_CACHE_ENTRIES,
        MAX_REDIR_HOST_ENTRIES,
        crate::security::SecurityContext::new(),
    ));

    let mut tasks = Vec::with_capacity(CLIENTS);
    for index in 0..CLIENTS {
        let resolver = resolver.clone();
        tasks.push(tokio::spawn(async move {
            let id = 1_000 + index as u16;
            let query = build_query(id, "burst.example", QueryType::A).unwrap();
            (id, resolver.exchange(&query).await)
        }));
    }
    while resolver.resource_stats.snapshot().dns_current != CLIENTS
        || resolver.singleflight.follower_count() != CLIENTS - 1
    {
        tokio::task::yield_now().await;
    }
    assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 1);
    release.notify_waiters();

    for task in tasks {
        let (id, result) = task.await.unwrap();
        let response = parse_response(&result.unwrap()).unwrap();
        assert_eq!(response.id, id);
        assert_eq!(matching_answer_set(&response).unwrap().addresses, [address]);
    }
    assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 1);
    assert_eq!(resolver.singleflight.len(), 0);
    let stats = resolver.resource_stats.snapshot();
    assert_eq!(stats.dns_current, 0);
    assert_eq!(stats.singleflight_current, 0);
    assert_eq!(stats.singleflight_peak, 1);
    assert_eq!(stats.singleflight_joins, CLIENTS as u64 - 1);
}

#[tokio::test]
async fn opaque_queries_with_equal_semantics_share_one_upstream() {
    let release = Arc::new(Notify::new());
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![MockReply::Gated {
            response: ResponseSpec::rcode(RCODE_NOERROR),
            release: release.clone(),
        }],
        vec![],
    ));
    let resolver = Arc::new(RuntimeDns::new(
        &config(false, vec![nameserver(1, DnsTransport::Udp)]),
        dispatcher.clone(),
    ));

    let first = {
        let resolver = resolver.clone();
        tokio::spawn(async move {
            let query = opaque_query(601, "opaque-flight.example", 16);
            resolver.exchange(&query).await
        })
    };
    while dispatcher.udp_calls.load(Ordering::Acquire) != 1 {
        tokio::task::yield_now().await;
    }
    let second = {
        let resolver = resolver.clone();
        tokio::spawn(async move {
            let query = opaque_query(602, "opaque-flight.example", 16);
            resolver.exchange(&query).await
        })
    };
    while resolver.singleflight.follower_count() != 1 {
        tokio::task::yield_now().await;
    }
    release.notify_waiters();

    for (id, task) in [(601, first), (602, second)] {
        let response = task.await.unwrap().unwrap();
        assert_eq!(u16::from_be_bytes([response[0], response[1]]), id);
    }
    assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 1);
    assert_eq!(resolver.singleflight.len(), 0);
}

#[tokio::test]
async fn singleflight_key_keeps_distinct_wire_semantics_separate() {
    let release = Arc::new(Notify::new());
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![
            MockReply::Gated {
                response: ResponseSpec::rcode(RCODE_NOERROR),
                release: release.clone(),
            },
            MockReply::Gated {
                response: ResponseSpec::rcode(RCODE_NOERROR),
                release: release.clone(),
            },
        ],
        vec![],
    ));
    let resolver = Arc::new(RuntimeDns::new(
        &config(false, vec![nameserver(1, DnsTransport::Udp)]),
        dispatcher.clone(),
    ));

    let first = {
        let resolver = resolver.clone();
        tokio::spawn(async move {
            let query = opaque_query(610, "semantic.example", 16);
            resolver.exchange(&query).await
        })
    };
    let second = {
        let resolver = resolver.clone();
        tokio::spawn(async move {
            let mut query = opaque_query(611, "semantic.example", 16);
            query[2..4].copy_from_slice(&0_u16.to_be_bytes());
            resolver.exchange(&query).await
        })
    };
    while dispatcher.udp_calls.load(Ordering::Acquire) != 2 {
        tokio::task::yield_now().await;
    }
    assert_eq!(resolver.singleflight.len(), 2);
    release.notify_waiters();

    assert_eq!(
        u16::from_be_bytes(first.await.unwrap().unwrap()[..2].try_into().unwrap()),
        610
    );
    assert_eq!(
        u16::from_be_bytes(second.await.unwrap().unwrap()[..2].try_into().unwrap()),
        611
    );
    assert_eq!(resolver.singleflight.len(), 0);
    assert_eq!(resolver.resource_stats.snapshot().singleflight_peak, 2);
}

#[tokio::test]
async fn cancelled_leader_wakes_follower_to_reselect_without_leaking_registry_entry() {
    let release = Arc::new(Notify::new());
    let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 101));
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![
            MockReply::Gated {
                response: ResponseSpec::answer(address),
                release,
            },
            MockReply::Response(ResponseSpec::answer(address)),
        ],
        vec![],
    ));
    let resolver = Arc::new(RuntimeDns::new(
        &config(false, vec![nameserver(1, DnsTransport::Udp)]),
        dispatcher.clone(),
    ));

    let leader = {
        let resolver = resolver.clone();
        tokio::spawn(async move {
            let query = build_query(620, "cancel.example", QueryType::A).unwrap();
            resolver.exchange(&query).await
        })
    };
    while dispatcher.udp_calls.load(Ordering::Acquire) != 1 {
        tokio::task::yield_now().await;
    }
    let follower = {
        let resolver = resolver.clone();
        tokio::spawn(async move {
            let query = build_query(621, "cancel.example", QueryType::A).unwrap();
            resolver.exchange(&query).await
        })
    };
    while resolver.singleflight.follower_count() != 1 {
        tokio::task::yield_now().await;
    }

    leader.abort();
    let _ = leader.await;
    let response = tokio::time::timeout(Duration::from_secs(1), follower)
        .await
        .expect("follower must re-elect before its query deadline")
        .unwrap()
        .unwrap();
    assert_eq!(parse_response(&response).unwrap().id, 621);
    assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 2);
    assert_eq!(resolver.singleflight.len(), 0);
    assert_eq!(resolver.resource_stats.snapshot().singleflight_current, 0);
}

#[tokio::test]
async fn shared_upstream_failure_is_mapped_by_each_callers_failure_mode() {
    let release = Arc::new(Notify::new());
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![MockReply::GatedTransportError {
            release: release.clone(),
        }],
        vec![],
    ));
    let resolver = Arc::new(RuntimeDns::new(
        &config(false, vec![nameserver(1, DnsTransport::Udp)]),
        dispatcher.clone(),
    ));

    let wire_caller = {
        let resolver = resolver.clone();
        tokio::spawn(async move {
            let query = build_query(630, "failure.example", QueryType::A).unwrap();
            resolver.exchange(&query).await
        })
    };
    while dispatcher.udp_calls.load(Ordering::Acquire) != 1 {
        tokio::task::yield_now().await;
    }
    let bounded_caller = {
        let resolver = resolver.clone();
        tokio::spawn(async move { resolver.resolve("failure.example").await })
    };
    while resolver.singleflight.follower_count() != 1 {
        tokio::task::yield_now().await;
    }
    release.notify_waiters();

    let wire = wire_caller.await.unwrap().unwrap();
    assert_eq!(parse_response(&wire).unwrap().rcode, RCODE_SERVFAIL);
    assert!(matches!(
        bounded_caller.await.unwrap(),
        Err(RuntimeDnsError::UpstreamsExhausted { .. })
    ));
    assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 1);
    assert_eq!(resolver.singleflight.len(), 0);
}

#[tokio::test]
async fn cache_hit_does_not_create_another_singleflight_entry() {
    let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 102));
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![MockReply::Response(ResponseSpec::answer(address))],
        vec![],
    ));
    let resolver = RuntimeDns::new(
        &config(false, vec![nameserver(1, DnsTransport::Udp)]),
        dispatcher.clone(),
    );
    for id in [640, 641] {
        let query = build_query(id, "cache-flight.example", QueryType::A).unwrap();
        assert_eq!(
            parse_response(&resolver.exchange(&query).await.unwrap())
                .unwrap()
                .id,
            id
        );
    }
    assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 1);
    assert_eq!(resolver.singleflight.len(), 0);
    let stats = resolver.resource_stats.snapshot();
    assert_eq!(stats.singleflight_peak, 1);
    assert_eq!(stats.singleflight_current, 0);
    assert_eq!(stats.dns_cache_hits, 1);
}

#[tokio::test]
async fn dns_cache_configured_capacity_is_shared_by_address_and_opaque_questions() {
    let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 103));
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        (0..5)
            .map(|_| MockReply::Response(ResponseSpec::answer(address)))
            .collect(),
        vec![],
    ));
    let mut configuration = config(false, vec![nameserver(1, DnsTransport::Udp)]);
    configuration.cache_max_size = 2;
    let resolver = RuntimeDns::new(&configuration, dispatcher.clone());
    for (index, name, qtype) in [
        (0, "first.example", 1),
        (1, "opaque.example", 16),
        (2, "first.example", 1),
        (3, "second.example", 1),
        (4, "opaque.example", 16),
        (5, "first.example", 1),
    ] {
        let query = opaque_query(index, name, qtype);
        resolver.exchange(&query).await.unwrap();
    }
    assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 5);
    assert_eq!(resolver.cache.lock().await.len(), 2);
    assert_eq!(resolver.singleflight.len(), 0);
}

#[tokio::test]
async fn dns_cache_roles_keep_independent_results_and_eviction() {
    let addresses = (1..=5)
        .map(|last| IpAddr::V4(Ipv4Addr::new(203, 0, 113, last)))
        .collect::<Vec<_>>();
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        addresses
            .iter()
            .map(|address| MockReply::Response(ResponseSpec::answer(*address)))
            .collect(),
        vec![],
    ));
    let mut configuration = config(false, vec![nameserver(1, DnsTransport::Udp)]);
    configuration.cache_max_size = 1;
    configuration.default_nameservers = configuration.nameservers.clone();
    configuration.proxy_nameservers = configuration.nameservers.clone();
    configuration.direct_nameservers = configuration.nameservers.clone();
    let resolver = RuntimeDns::new(&configuration, dispatcher.clone());
    let roles = [
        &resolver,
        resolver.bootstrap.as_deref().unwrap(),
        resolver.proxy_resolver.as_deref().unwrap(),
        resolver.direct_resolver.as_deref().unwrap(),
    ];
    for _ in 0..2 {
        for (role, address) in roles.iter().zip(&addresses) {
            assert_eq!(role.resolve("same.example").await.unwrap(), vec![*address]);
        }
    }
    assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 4);
    assert_eq!(
        resolver.resolve("new.example").await.unwrap(),
        vec![addresses[4]]
    );
    for (role, address) in roles.iter().zip(&addresses).skip(1) {
        assert_eq!(role.resolve("same.example").await.unwrap(), vec![*address]);
    }
    assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 5);
}

fn dns_source_snapshot(generation: u64, server: &str) -> super::super::source::DnsNetworkUpdate {
    use super::super::source::*;
    DnsNetworkUpdate {
        generation,
        system: vec![SystemDnsServer {
            address: server.parse().unwrap(),
            interface: "physical0".into(),
            scope_id: 0,
            requires_encryption: false,
        }],
        dhcp: vec![DhcpDnsInterface {
            interface: "physical1".into(),
            servers: vec![DnsServerAddress {
                address: "192.0.2.53".parse().unwrap(),
                scope_id: 0,
            }],
            requires_encryption: false,
        }],
    }
}

#[cfg(feature = "outbound-masque")]
#[tokio::test]
async fn masque_node_dns_sources_share_exclusions_and_invalidate_private_cache() {
    use super::super::source::SourceExclusions;
    use crate::config::DnsSource;
    let dispatcher = Arc::new(MockDispatcher::default());
    let mut configuration = config(false, vec![nameserver(1, DnsTransport::Udp)]);
    configuration.use_system_hosts = false;
    let physical = Arc::new(
        RuntimeDns::new(&configuration, dispatcher.clone()).with_network_sources(
            crate::dialer::Dialer::default(),
            SourceExclusions {
                interface: Some("physical1".into()),
                addresses: vec!["203.0.113.53".parse().unwrap()],
            },
        ),
    );
    let sources = physical.network_sources();
    sources.register(&physical);
    sources
        .replace(dns_source_snapshot(1, "203.0.113.53"))
        .await
        .unwrap();
    let bootstrap = super::super::resolution::ResolutionContext::runtime(false);
    bootstrap.bind_runtime(Some(&physical)).unwrap();
    configuration.nameservers = vec![DnsNameserver {
        address: DnsAddress::Source(DnsSource::System),
        ..nameserver(1, DnsTransport::Udp)
    }];
    let private = RuntimeDns::new_for_masque_node(
        &configuration,
        dispatcher.clone(),
        bootstrap,
        crate::security::SecurityContext::new(),
    );
    assert!(Arc::ptr_eq(&sources, &private.sources));
    assert!(Arc::ptr_eq(&physical.cache_epoch, &private.cache_epoch));
    assert!(private.source_dialer.is_some());
    assert!(
        private
            .sources
            .select(&DnsSource::System, None, &private.source_exclusions)
            .await
            .is_err()
    );
    assert!(
        private
            .sources
            .select(
                &DnsSource::Dhcp("physical1".into()),
                None,
                &private.source_exclusions
            )
            .await
            .is_err()
    );
    assert_eq!(private.tcp_pool.max_idle, 0);
    assert_eq!(private.tcp_pool.max_idle_per_key, 0);

    let now = Instant::now();
    for resolver in [physical.as_ref(), private.as_ref()] {
        resolver
            .cache
            .lock()
            .await
            .insert(
                "cached.example",
                QueryType::A,
                CacheValue::Positive(vec!["192.0.2.10".parse().unwrap()]),
                60,
                now,
            )
            .unwrap();
    }
    let epoch = *private.cache_epoch.read().await;
    sources
        .replace(dns_source_snapshot(2, "203.0.113.54"))
        .await
        .unwrap();
    assert_eq!(*private.cache_epoch.read().await, epoch.wrapping_add(1));
    assert!(physical.cache.lock().await.is_empty());
    assert!(private.cache.lock().await.is_empty());
    let selected = private
        .sources
        .select(&DnsSource::System, None, &private.source_exclusions)
        .await
        .unwrap();
    assert_eq!(
        selected.endpoints[0].endpoint.ip(),
        "203.0.113.54".parse::<IpAddr>().unwrap()
    );
    let weak = Arc::downgrade(&private);
    drop(private);
    assert!(weak.upgrade().is_none());
    assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 0);
    assert_eq!(dispatcher.tcp_calls.load(Ordering::Acquire), 0);
}

#[cfg(feature = "outbound-masque")]
#[tokio::test]
async fn masque_node_dns_requires_a_physical_owner_to_inherit_sources() {
    let dispatcher = Arc::new(MockDispatcher::default());
    let mut configuration = config(false, vec![nameserver(1, DnsTransport::Udp)]);
    configuration.use_system_hosts = false;
    let unbound = Arc::new(RuntimeDns::new(&configuration, dispatcher.clone()));
    unbound
        .sources
        .replace(dns_source_snapshot(1, "203.0.113.53"))
        .await
        .unwrap();
    let bootstrap = super::super::resolution::ResolutionContext::runtime(false);
    bootstrap.bind_runtime(Some(&unbound)).unwrap();
    configuration.nameservers[0].address = DnsAddress::Source(crate::config::DnsSource::System);
    let private = RuntimeDns::new_for_masque_node(
        &configuration,
        dispatcher,
        bootstrap,
        crate::security::SecurityContext::new(),
    );
    assert!(!Arc::ptr_eq(&unbound.sources, &private.sources));
    assert!(private.source_dialer.is_none());
    assert!(
        private
            .sources
            .select(
                &crate::config::DnsSource::System,
                None,
                &private.source_exclusions
            )
            .await
            .is_err()
    );
    let owner = Arc::downgrade(&unbound);
    drop(unbound);
    assert!(owner.upgrade().is_none());
    assert!(
        private
            .node_bootstrap
            .as_ref()
            .unwrap()
            .runtime_dns()
            .is_none()
    );
}

#[tokio::test]
async fn dns_source_routes_policy_bootstrap_and_every_role_to_physical_metadata() {
    let configuration = crate::config::Config::parse_yaml(b"mixed-port: 1080\ndns:\n  enable: true\n  use-system-hosts: false\n  default-nameserver: [system]\n  nameserver: [udp://dns.example]\n  proxy-server-nameserver: [system]\n  direct-nameserver: [system]\n  nameserver-policy: {policy.example: 'dhcp://physical1'}\n").unwrap();
    let answer: IpAddr = "203.0.113.10".parse().unwrap();
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        (0..5)
            .map(|_| MockReply::Response(ResponseSpec::answer(answer)))
            .collect(),
        vec![],
    ));
    let resolver = Arc::new(RuntimeDns::new(&configuration.dns, dispatcher.clone()));
    resolver.sources.register(&resolver);
    resolver
        .sources
        .replace(dns_source_snapshot(1, "203.0.113.53"))
        .await
        .unwrap();
    resolver.resolve("main.example").await.unwrap();
    resolver
        .proxy_resolver
        .as_ref()
        .unwrap()
        .resolve("proxy.example")
        .await
        .unwrap();
    resolver
        .direct_resolver
        .as_ref()
        .unwrap()
        .resolve("direct.example")
        .await
        .unwrap();
    resolver.resolve("policy.example").await.unwrap();
    let expected: Vec<Destination> = [
        "203.0.113.53",
        "203.0.113.10",
        "203.0.113.53",
        "203.0.113.53",
        "192.0.2.53",
    ]
    .into_iter()
    .map(|ip| Destination::Ip(SocketAddr::new(ip.parse().unwrap(), 53)))
    .collect();
    assert_eq!(*dispatcher.udp_destinations.lock().unwrap(), expected);
}

#[tokio::test]
async fn dns_source_replacement_separates_old_flights_and_clears_every_role() {
    let old: IpAddr = "203.0.113.10".parse().unwrap();
    let new: IpAddr = "203.0.113.11".parse().unwrap();
    let release = Arc::new(Notify::new());
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![
            MockReply::Gated {
                response: ResponseSpec::answer(old),
                release: release.clone(),
            },
            MockReply::Response(ResponseSpec::answer(new)),
        ],
        vec![],
    ));
    let configuration = crate::config::Config::parse_yaml(b"mixed-port: 1080\ndns:\n  enable: true\n  default-nameserver: [system]\n  nameserver: [system]\n  proxy-server-nameserver: [system]\n  direct-nameserver: [system]\n").unwrap();
    let resolver = Arc::new(RuntimeDns::new(&configuration.dns, dispatcher.clone()));
    resolver.sources.register(&resolver);
    resolver
        .sources
        .replace(dns_source_snapshot(1, "203.0.113.53"))
        .await
        .unwrap();
    let query = build_query(851, "replace.example", QueryType::A).unwrap();
    let pending_query = query.clone();
    let pending_resolver = resolver.clone();
    let pending =
        tokio::spawn(async move { pending_resolver.exchange(&pending_query).await.unwrap() });
    tokio::time::timeout(Duration::from_secs(1), async {
        while dispatcher.udp_calls.load(Ordering::Acquire) != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    resolver
        .sources
        .replace(dns_source_snapshot(2, "203.0.113.54"))
        .await
        .unwrap();
    assert_eq!(
        resolver.resolve("replace.example").await.unwrap(),
        vec![new]
    );
    release.notify_one();
    assert_eq!(
        pending.await.unwrap(),
        response_for_query(&query, &ResponseSpec::answer(old))
    );
    assert_eq!(
        resolver.resolve("replace.example").await.unwrap(),
        vec![new]
    );
    assert!(resolver.domain_hint(old).await.is_none());
    assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 2);
    assert_eq!(
        *dispatcher.udp_destinations.lock().unwrap(),
        vec![
            Destination::Ip("203.0.113.53:53".parse().unwrap()),
            Destination::Ip("203.0.113.54:53".parse().unwrap())
        ]
    );
    resolver
        .sources
        .replace(dns_source_snapshot(3, "203.0.113.54"))
        .await
        .unwrap();
    for role in [
        &resolver,
        resolver.bootstrap.as_ref().unwrap(),
        resolver.proxy_resolver.as_ref().unwrap(),
        resolver.direct_resolver.as_ref().unwrap(),
    ] {
        assert!(role.cache.lock().await.is_empty());
    }
    assert!(resolver.domain_hint(new).await.is_none());
}

#[tokio::test]
async fn dns_source_tcp_pool_separates_generation_and_binding_with_live_old_connections() {
    struct Combined {
        udp: Arc<MockDispatcher>,
        tcp: Arc<ScriptedTcpDispatcher>,
    }
    #[async_trait]
    impl Dispatcher for Combined {
        async fn connect_tcp(&self, session: StreamSession) -> Result<BoxStream, DispatchError> {
            self.tcp.connect_tcp(session).await
        }
        async fn open_datagram(
            &self,
            session: DatagramSession,
        ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
            self.udp.open_datagram(session).await
        }
    }
    let old: IpAddr = "203.0.113.10".parse().unwrap();
    let new: IpAddr = "203.0.113.11".parse().unwrap();
    let tcp = Arc::new(ScriptedTcpDispatcher::new(vec![
        vec![
            TcpScriptReply::Response(ResponseSpec::answer(old)),
            TcpScriptReply::Response(ResponseSpec::answer(old)),
        ],
        vec![
            TcpScriptReply::Response(ResponseSpec::answer(new)),
            TcpScriptReply::Response(ResponseSpec::answer(new)),
        ],
        vec![TcpScriptReply::Response(ResponseSpec::answer(new))],
    ]));
    let udp = Arc::new(MockDispatcher::with_replies(
        (0..3)
            .map(|_| MockReply::Response(ResponseSpec::truncated()))
            .collect(),
        vec![],
    ));
    let configuration = crate::config::Config::parse_yaml(
        b"mixed-port: 1080\ndns: {enable: true, nameserver: [system]}\n",
    )
    .unwrap();
    let resolver = Arc::new(RuntimeDns::new(
        &configuration.dns,
        Arc::new(Combined {
            udp,
            tcp: tcp.clone(),
        }),
    ));
    resolver.sources.register(&resolver);
    for (generation, expected) in [(1, old), (2, new), (3, new)] {
        let mut snapshot = dns_source_snapshot(generation, "203.0.113.53");
        if generation == 3 {
            snapshot.system[0].interface = "physical1".into();
        }
        resolver.sources.replace(snapshot).await.unwrap();
        assert_eq!(
            resolver
                .resolve(&format!("pool{generation}.example"))
                .await
                .unwrap(),
            vec![expected]
        );
        assert_eq!(tcp.tcp_calls.load(Ordering::Acquire), generation as usize);
    }
    assert_eq!(resolver.tcp_pool.state.lock().await.idle.len(), 3);
}

#[tokio::test]
async fn dns_source_and_literal_share_four_endpoint_attempts() {
    let release = Arc::new(Notify::new());
    let address: IpAddr = "203.0.113.10".parse().unwrap();
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        (0..4)
            .map(|_| MockReply::Gated {
                response: ResponseSpec::answer(address),
                release: release.clone(),
            })
            .collect(),
        vec![],
    ));
    let configuration = crate::config::Config::parse_yaml(
        b"mixed-port: 1080\ndns: {enable: true, nameserver: [1.1.1.1, system, system, system]}\n",
    )
    .unwrap();
    let resolver = Arc::new(RuntimeDns::new(&configuration.dns, dispatcher.clone()));
    let mut snapshot = dns_source_snapshot(1, "203.0.113.53");
    for server in ["203.0.113.54", "203.0.113.55"] {
        let mut entry = snapshot.system[0].clone();
        entry.address = server.parse().unwrap();
        snapshot.system.push(entry);
    }
    resolver.sources.replace(snapshot).await.unwrap();
    let querying = resolver.clone();
    let task = tokio::spawn(async move { querying.resolve("limited.example").await.unwrap() });
    tokio::time::timeout(Duration::from_secs(1), async {
        while dispatcher.udp_calls.load(Ordering::Acquire) < 4 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 4);
    release.notify_waiters();
    assert_eq!(task.await.unwrap(), vec![address]);
}

#[tokio::test]
async fn dns_source_unavailable_does_not_use_a_public_fallback() {
    let configuration = crate::config::Config::parse_yaml(
        b"mixed-port: 1080\ndns: {enable: true, nameserver: [system]}\n",
    )
    .unwrap();
    let dispatcher = Arc::new(MockDispatcher::default());
    let resolver = RuntimeDns::new(&configuration.dns, dispatcher.clone());
    resolver
        .sources
        .replace(super::super::source::DnsNetworkUpdate {
            generation: 1,
            system: vec![],
            dhcp: vec![],
        })
        .await
        .unwrap();
    assert!(resolver.resolve("unavailable.example").await.is_err());
    assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 0);
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn dns_source_udp_pool_revocation_propagates_to_every_role() {
    let enabled_config = crate::config::Config::parse_yaml(
            b"mixed-port: 1080\ndns:\n  enable: true\n  default-nameserver: ['udp://192.168.1.53:53#DIRECT&udp-reuse=true']\n  nameserver: ['udp://192.168.1.53:53#DIRECT&udp-reuse=true']\n  proxy-server-nameserver: ['udp://192.168.1.53:53#DIRECT&udp-reuse=true']\n  direct-nameserver: ['udp://192.168.1.53:53#DIRECT&udp-reuse=true']\n",
        )
        .unwrap();
    let disabled_config = crate::config::Config::parse_yaml(
            b"mixed-port: 1080\ndns:\n  enable: false\n  default-nameserver: ['udp://192.168.1.53:53#DIRECT&udp-reuse=true']\n",
        )
        .unwrap();
    let dispatcher = Arc::new(MockDispatcher::default());
    let revoked = CancellationToken::new();

    #[cfg(target_os = "android")]
    let bind_revocation = |resolver: RuntimeDns| {
        struct BoundProtector(CancellationToken);
        impl crate::dialer::SocketProtector for BoundProtector {
            fn protect(&self, _: i32) -> io::Result<()> {
                unreachable!("memory-only test");
            }
            fn bound_android_network(&self) -> Option<(i64, u64, CancellationToken)> {
                Some((1, 7, self.0.clone()))
            }
        }
        let dialer = crate::dialer::Dialer::default()
            .with_protector(Arc::new(BoundProtector(revoked.clone())));
        resolver.with_network_sources(dialer, Default::default())
    };
    #[cfg(target_os = "linux")]
    let bind_revocation = |mut resolver: RuntimeDns| {
        let epoch = resolver.sources.epoch();
        resolver.share_cache_epoch_with_udp_revocation(epoch, Some(&revoked));
        resolver
    };

    let previous = RuntimeDns::new(&enabled_config.dns, dispatcher.clone());
    let enabled = bind_revocation(RuntimeDns::new(&enabled_config.dns, dispatcher.clone()))
        .with_mapping_from(Some(&previous));
    let disabled = bind_revocation(RuntimeDns::new(&disabled_config.dns, dispatcher));

    let bootstrap = enabled.bootstrap.as_deref().unwrap();
    let proxy = enabled.proxy_resolver.as_deref().unwrap();
    let direct = enabled.direct_resolver.as_deref().unwrap();
    let ech_system = disabled.ech_system_resolver.as_deref().unwrap();

    for role in [&enabled, bootstrap, proxy, direct, &disabled, ech_system] {
        assert!(!role.udp_pool.is_closed());
    }

    // Closing one role's pool must not cancel the network token or sibling pools.
    proxy.udp_pool.shutdown().await;
    assert!(proxy.udp_pool.is_closed());
    assert!(!revoked.is_cancelled());
    for role in [&enabled, bootstrap, direct, &disabled, ech_system] {
        assert!(!role.udp_pool.is_closed());
    }

    // Revoking the network makes every role's UDP pool fail closed.
    revoked.cancel();
    let peer: SocketAddr = "192.168.1.53:53".parse().unwrap();
    let wire = crate::dns::build_wire_query(0, "shared.example", 1).unwrap();
    #[cfg(target_os = "linux")]
    let dialer = crate::dialer::Dialer::default();
    for role in [&enabled, bootstrap, proxy, direct, &disabled, ech_system] {
        #[cfg(target_os = "linux")]
        assert!(role.udp_pool.is_closed());
        #[cfg(target_os = "android")]
        let dialer = role.source_dialer.as_ref().unwrap();
        #[cfg(target_os = "android")]
        assert!(dialer.dns_udp_network_revocation().unwrap().is_cancelled());
        let err = role
            .udp_pool
            .exchange(&dialer, &role.sources, peer, &wire)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            AttemptError::Io(ref io_err) if io_err.kind() == io::ErrorKind::BrokenPipe
        ));
    }

    enabled.shutdown().await;
    disabled.shutdown().await;
}

#[tokio::test]
async fn dns_rcode_preserves_query_flags_and_wire_without_network_or_result_caching() {
    for rcode in 0..=5 {
        let dispatcher = Arc::new(MockDispatcher::default());
        let resolver = RuntimeDns::new(
            &config(
                false,
                vec![
                    nameserver(1, DnsTransport::Udp),
                    nameserver(2, DnsTransport::Rcode(rcode)),
                ],
            ),
            dispatcher.clone(),
        );
        for query_type in [1, 16] {
            for flags in [0x0100_u16, 0x0180, 0x0010] {
                for id in [800, 801] {
                    let mut query = opaque_query(id, "local.example", query_type);
                    query[2..4].copy_from_slice(&flags.to_be_bytes());
                    // Preserve a legal empty EDNS OPT record as well.
                    query[10..12].copy_from_slice(&1_u16.to_be_bytes());
                    query.extend_from_slice(&[0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 0]);
                    let mut expected = query.clone();
                    expected[2..4].copy_from_slice(
                        &(flags | DNS_FLAG_RESPONSE | u16::from(rcode)).to_be_bytes(),
                    );
                    assert_eq!(resolver.exchange(&query).await.unwrap(), expected);
                }
            }
        }
        assert!(resolver.cache.lock().await.is_empty());
        assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 0);
        assert_eq!(dispatcher.tcp_calls.load(Ordering::Acquire), 0);
    }
}

#[tokio::test]
async fn dns_rcode_policy_runs_after_fake_ip_allocation_and_flush_preserves_mapping() {
    let config = crate::config::Config::parse_yaml(b"mixed-port: 1080\ndns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-filter: [real.example]\n  nameserver: [rcode://success]\n  nameserver-policy:\n    '+.example': rcode://refused\n").unwrap();
    let dispatcher = Arc::new(MockDispatcher::default());
    let resolver = RuntimeDns::new(&config.dns, dispatcher.clone());
    let fake_query = build_query(810, "fake.example", QueryType::A).unwrap();
    let fake = parse_response(&resolver.exchange(&fake_query).await.unwrap()).unwrap();
    let RecordData::A(address) = fake.answers[0].data else {
        panic!("fake A answer")
    };
    assert_eq!(fake.rcode, 0);
    let real_query = build_query(811, "real.example", QueryType::A).unwrap();
    let real = parse_response(&resolver.exchange(&real_query).await.unwrap()).unwrap();
    assert_eq!(real.rcode, RCODE_REFUSED);
    assert!(!real.recursion_available);
    resolver.flush_cache().await;
    assert_eq!(
        resolver.recover_fake_ip(address.into()).unwrap().as_deref(),
        Some("fake.example")
    );
    let after = parse_response(&resolver.exchange(&fake_query).await.unwrap()).unwrap();
    assert_eq!(after.answers[0].data, RecordData::A(address));
    assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 0);
}

#[tokio::test]
async fn dns_flush_clears_typed_wire_and_hints_in_every_role() {
    let old = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 110));
    let new = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 111));
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        [old, new]
            .into_iter()
            .flat_map(|address| {
                (0..8).map(move |_| MockReply::Response(ResponseSpec::answer(address)))
            })
            .collect(),
        vec![],
    ));
    let mut configuration = config(false, vec![nameserver(1, DnsTransport::Udp)]);
    configuration.default_nameservers = configuration.nameservers.clone();
    configuration.proxy_nameservers = configuration.nameservers.clone();
    configuration.direct_nameservers = configuration.nameservers.clone();
    let resolver = RuntimeDns::new(&configuration, dispatcher.clone());
    let roles = [
        &resolver,
        resolver.bootstrap.as_deref().unwrap(),
        resolver.proxy_resolver.as_deref().unwrap(),
        resolver.direct_resolver.as_deref().unwrap(),
    ];
    for (round, address) in [old, new].into_iter().enumerate() {
        for role in roles {
            for query_type in [1, 16] {
                let query = opaque_query(820, "clear.example", query_type);
                assert_eq!(
                    role.exchange(&query).await.unwrap(),
                    response_for_query(&query, &ResponseSpec::answer(address))
                );
                // Both result classes are retained without another query.
                role.exchange(&query).await.unwrap();
            }
        }
        assert_eq!(
            dispatcher.udp_calls.load(Ordering::Acquire),
            (round + 1) * 8
        );
        assert_eq!(
            resolver.domain_hint(address).await.as_deref(),
            Some("clear.example")
        );
        resolver.flush_cache().await;
        for role in roles {
            assert!(role.cache.lock().await.is_empty());
        }
        assert!(resolver.domain_hint(address).await.is_none());
    }
}

#[tokio::test]
async fn dns_flush_separates_old_flights_and_blocks_typed_wire_and_hint_refill() {
    for role_index in 0..4 {
        for query_type in [1, 16] {
            let release = Arc::new(Notify::new());
            let old = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 112));
            let new = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 113));
            let dispatcher = Arc::new(MockDispatcher::with_replies(
                vec![
                    MockReply::Gated {
                        response: ResponseSpec::answer(old),
                        release: release.clone(),
                    },
                    MockReply::Response(ResponseSpec::answer(new)),
                ],
                vec![],
            ));
            let mut configuration = config(false, vec![nameserver(1, DnsTransport::Udp)]);
            configuration.default_nameservers = configuration.nameservers.clone();
            configuration.proxy_nameservers = configuration.nameservers.clone();
            configuration.direct_nameservers = configuration.nameservers.clone();
            let root = Arc::new(RuntimeDns::new(&configuration, dispatcher.clone()));
            let role = match role_index {
                0 => root.clone(),
                1 => root.bootstrap.as_ref().unwrap().clone(),
                2 => root.proxy_resolver.as_ref().unwrap().clone(),
                _ => root.direct_resolver.as_ref().unwrap().clone(),
            };
            let query = opaque_query(830, "pending.example", query_type);
            let old_query = query.clone();
            let old_role = role.clone();
            let leader = tokio::spawn(async move { old_role.exchange(&old_query).await.unwrap() });
            tokio::time::timeout(Duration::from_secs(1), async {
                while dispatcher.udp_calls.load(Ordering::Acquire) != 1 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            let mut follower_query = query.clone();
            restore_response_id(&mut follower_query, 831);
            let old_follower_query = follower_query.clone();
            let old_role = role.clone();
            let follower =
                tokio::spawn(async move { old_role.exchange(&old_follower_query).await.unwrap() });
            tokio::time::timeout(Duration::from_secs(1), async {
                while role.singleflight.follower_count() != 1 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            root.flush_cache().await;
            let fresh = role.exchange(&query).await.unwrap();
            assert_eq!(
                fresh,
                response_for_query(&query, &ResponseSpec::answer(new))
            );
            assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 2);
            release.notify_one();
            assert_eq!(
                leader.await.unwrap(),
                response_for_query(&query, &ResponseSpec::answer(old))
            );
            assert_eq!(
                follower.await.unwrap(),
                response_for_query(&follower_query, &ResponseSpec::answer(old))
            );
            let mut cached = role.exchange(&query).await.unwrap();
            let ttl_offset = cached.len() - 10;
            let ttl = u32::from_be_bytes(cached[ttl_offset..ttl_offset + 4].try_into().unwrap());
            assert!((1..=60).contains(&ttl));
            // Cache replay decrements TTL while retaining the fresh result.
            cached[ttl_offset..ttl_offset + 4].copy_from_slice(&60_u32.to_be_bytes());
            assert_eq!(cached, fresh);
            assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 2);
            assert!(root.domain_hint(old).await.is_none());
            assert_eq!(role.singleflight.len(), 0);
        }
    }
}

#[tokio::test]
async fn dns_flush_holds_one_admission_boundary_until_every_role_is_cleared() {
    let old = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 116));
    let new = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 117));
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![
            MockReply::Response(ResponseSpec::answer(old)),
            MockReply::Response(ResponseSpec::answer(new)),
        ],
        vec![],
    ));
    let resolver = Arc::new(RuntimeDns::new(
        &config(false, vec![nameserver(1, DnsTransport::Udp)]),
        dispatcher.clone(),
    ));
    assert_eq!(
        resolver.resolve("barrier.example").await.unwrap(),
        vec![old]
    );
    let bootstrap_cache = resolver.bootstrap.as_ref().unwrap().cache.lock().await;
    let flushing = resolver.clone();
    let flush = tokio::spawn(async move { flushing.flush_cache().await });
    tokio::time::timeout(Duration::from_secs(1), async {
        while resolver.cache_epoch.try_read().is_ok() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let querying = resolver.clone();
    let query = tokio::spawn(async move { querying.resolve("barrier.example").await.unwrap() });
    tokio::time::timeout(Duration::from_secs(1), async {
        while resolver.resource_stats.snapshot().dns_current == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(!query.is_finished());
    assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 1);
    drop(bootstrap_cache);
    flush.await.unwrap();
    assert_eq!(query.await.unwrap(), vec![new]);
}

#[tokio::test]
async fn dns_flush_blocks_old_resource_generation_from_refilling_shared_hints() {
    let release = Arc::new(Notify::new());
    let old = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 114));
    let new = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 115));
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![
            MockReply::Gated {
                response: ResponseSpec::answer(old),
                release: release.clone(),
            },
            MockReply::Response(ResponseSpec::answer(new)),
        ],
        vec![],
    ));
    let mut configuration = config(false, vec![nameserver(1, DnsTransport::Udp)]);
    configuration.proxy_nameservers = configuration.nameservers.clone();
    configuration.direct_nameservers = configuration.nameservers.clone();
    let previous = Arc::new(RuntimeDns::new(&configuration, dispatcher.clone()));
    let query = build_query(840, "generation.example", QueryType::A).unwrap();
    let old_query = query.clone();
    let old_role = previous.clone();
    let leader = tokio::spawn(async move { old_role.exchange(&old_query).await.unwrap() });
    tokio::time::timeout(Duration::from_secs(1), async {
        while dispatcher.udp_calls.load(Ordering::Acquire) != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let current =
        RuntimeDns::new(&configuration, dispatcher.clone()).with_mapping_from(Some(&previous));
    for role in [
        current.bootstrap.as_deref().unwrap(),
        current.proxy_resolver.as_deref().unwrap(),
        current.direct_resolver.as_deref().unwrap(),
    ] {
        assert!(Arc::ptr_eq(&current.cache_epoch, &role.cache_epoch));
    }
    current.flush_cache().await;
    release.notify_one();
    leader.await.unwrap();
    assert!(current.domain_hint(old).await.is_none());
    assert!(previous.cache.lock().await.is_empty());
    assert_eq!(
        current.resolve("generation.example").await.unwrap(),
        vec![new]
    );
    assert_eq!(
        current.domain_hint(new).await.as_deref(),
        Some("generation.example")
    );
}

#[tokio::test]
async fn configuration_publication_stops_late_old_tree_hint_refill() {
    let old = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 120));
    let late = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 121));
    let new = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 122));
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![
            MockReply::Response(ResponseSpec::answer(old)),
            MockReply::Response(ResponseSpec::answer(late)),
            MockReply::Response(ResponseSpec::answer(new)),
        ],
        vec![],
    ));
    let configuration = config(false, vec![nameserver(1, DnsTransport::Udp)]);
    let previous = RuntimeDns::new(&configuration, dispatcher.clone());
    previous.resolve("old.example").await.unwrap();
    let current = RuntimeDns::new(&configuration, dispatcher).with_mapping_from(Some(&previous));
    {
        let _publication = current.configuration_publication().await;
        previous.retire_configuration_hints();
    }
    assert!(current.domain_hint(old).await.is_none());
    // This query starts after the boundary and therefore sees the new
    // epoch. The retired policy still must not write the active hint map.
    assert_eq!(previous.resolve("late.example").await.unwrap(), vec![late]);
    assert!(current.domain_hint(late).await.is_none());
    assert_eq!(current.resolve("new.example").await.unwrap(), vec![new]);
    assert_eq!(
        current.domain_hint(new).await.as_deref(),
        Some("new.example")
    );
}

#[tokio::test]
async fn dns_cache_arc_configuration_changes_actual_upstream_reuse() {
    for (algorithm, expected_calls) in [
        (crate::config::DnsCacheAlgorithm::Lru, 4),
        (crate::config::DnsCacheAlgorithm::Arc, 3),
    ] {
        let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 104));
        let dispatcher = Arc::new(MockDispatcher::with_replies(
            (0..expected_calls)
                .map(|_| MockReply::Response(ResponseSpec::answer(address)))
                .collect(),
            vec![],
        ));
        let mut configuration = config(false, vec![nameserver(1, DnsTransport::Udp)]);
        configuration.cache_max_size = 2;
        configuration.cache_algorithm = algorithm;
        let resolver = RuntimeDns::new(&configuration, dispatcher.clone());
        for name in [
            "a.example",
            "a.example",
            "b.example",
            "c.example",
            "a.example",
        ] {
            assert_eq!(resolver.resolve(name).await.unwrap(), vec![address]);
        }
        assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), expected_calls);
    }
}

#[tokio::test]
async fn concurrent_queries_above_old_threshold_reach_upstream_without_local_rejection() {
    const REQUESTS: usize = 160;
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        (0..REQUESTS).map(|_| MockReply::Pending).collect(),
        vec![],
    ));
    let resolver = Arc::new(RuntimeDns::new(
        &config(false, vec![nameserver(1, DnsTransport::Udp)]),
        dispatcher.clone(),
    ));
    let mut tasks = Vec::with_capacity(REQUESTS);
    for id in 0..REQUESTS {
        let resolver = resolver.clone();
        tasks.push(tokio::spawn(async move {
            let query = build_query(
                u16::try_from(id).unwrap(),
                &format!("pending{id}.example"),
                QueryType::A,
            )
            .unwrap();
            resolver.exchange(&query).await
        }));
    }

    tokio::time::timeout(Duration::from_secs(2), async {
        while dispatcher.udp_calls.load(Ordering::Acquire) != REQUESTS {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("every concurrent DNS query must reach its request-scoped UDP transport");
    assert_eq!(resolver.singleflight.len(), REQUESTS);
    let active = resolver.resource_stats.snapshot();
    assert_eq!(active.dns_current, REQUESTS);
    assert_eq!(active.dns_peak, REQUESTS);
    assert_eq!(active.singleflight_current, REQUESTS);
    assert_eq!(active.singleflight_peak, REQUESTS);

    for task in tasks {
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }
    while resolver.resource_stats.snapshot().dns_current != 0 || resolver.singleflight.len() != 0 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn pre_observed_exchange_uses_one_raii_query_guard_and_five_second_deadline() {
    let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 90));
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![MockReply::Response(ResponseSpec::answer(address))],
        vec![],
    ));
    let resolver = Arc::new(RuntimeDns::assemble(
        &config(false, vec![nameserver(1, DnsTransport::Udp)]),
        DnsEgress::Single(dispatcher),
        Arc::new(EmptyGeoMatcher),
        MAX_CACHE_ENTRIES,
        MAX_REDIR_HOST_ENTRIES,
        crate::security::SecurityContext::new(),
    ));
    let observed_at = TokioInstant::now();
    let permit = resolver.begin_query();
    assert!(permit.deadline >= observed_at + QUERY_TIMEOUT);
    assert!(permit.deadline <= TokioInstant::now() + QUERY_TIMEOUT);
    let active = resolver.resource_stats.snapshot();
    assert_eq!(active.dns_current, 1);
    assert_eq!(active.dns_peak, 1);

    let query = build_query(91, "admitted.example", QueryType::A).unwrap();
    let classified = classify_query(&query).unwrap();
    let response = resolver
        .exchange_admitted(&query, &classified, &permit)
        .await
        .unwrap();
    assert_eq!(parse_response(&response).unwrap().id, 91);
    drop(permit);
    assert_eq!(resolver.resource_stats.snapshot().dns_current, 0);
}

#[tokio::test]
async fn retained_wire_response_holds_query_observation_until_the_caller_drops_it() {
    let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 91));
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![MockReply::Response(ResponseSpec::answer(address))],
        vec![],
    ));
    let resolver = Arc::new(RuntimeDns::assemble(
        &config(false, vec![nameserver(1, DnsTransport::Udp)]),
        DnsEgress::Single(dispatcher),
        Arc::new(EmptyGeoMatcher),
        MAX_CACHE_ENTRIES,
        MAX_REDIR_HOST_ENTRIES,
        crate::security::SecurityContext::new(),
    ));
    let query = build_query(92, "retained.example", QueryType::A).unwrap();

    let response = resolver.exchange_retained(&query).await.unwrap();
    assert_eq!(parse_response(response.wire()).unwrap().id, 92);
    assert_eq!(resolver.resource_stats.snapshot().dns_current, 1);

    drop(response);
    assert_eq!(resolver.resource_stats.snapshot().dns_current, 0);
}
fn fake_ip_replacement_yaml(enabled: bool) -> String {
    format!(
        "ipv6: true\nprofile: {{store-fake-ip: false}}\ndns:\n  enable: {enabled}\n  ipv6: true\n  enhanced-mode: fake-ip\n  fake-ip-range: 198.18.0.1/24\n  fake-ip-range6: fd00:1::1/120\n  use-hosts: false\n  use-system-hosts: false\n  nameserver: [192.0.2.1]\n"
    )
}

async fn fake_ip_replacement_answers(
    resolver: &RuntimeDns,
    host: &str,
    query_type: QueryType,
) -> Vec<IpAddr> {
    let response = resolver
        .exchange(&build_query(904, host, query_type).unwrap())
        .await
        .unwrap();
    let response = parse_response(&response).unwrap();
    assert_eq!(response.id, 904);
    matching_answer_set(&response).unwrap().addresses
}

#[tokio::test]
async fn configuration_replacement_retains_new_fake_ip_pool_and_existing_mappings() {
    let before = [
        (QueryType::A, "198.18.0.4".parse::<IpAddr>().unwrap()),
        (QueryType::Aaaa, "fd00:1::4".parse().unwrap()),
    ];
    for (old_enabled, new_enabled) in [(false, true), (true, true), (false, false), (true, false)] {
        let old_config =
            crate::config::Config::parse_yaml(fake_ip_replacement_yaml(old_enabled).as_bytes())
                .unwrap();
        let new_config =
            crate::config::Config::parse_yaml(fake_ip_replacement_yaml(new_enabled).as_bytes())
                .unwrap();
        assert!(crate::config::live_update::startup_compatible(
            &old_config,
            &new_config
        ));
        // Real upstream replies make the old None-overwrite fail on the
        // actual wire answer rather than an exhausted mock response list.
        let dispatcher = Arc::new(MockDispatcher::with_replies(
            vec![
                MockReply::Response(ResponseSpec::answer("203.0.113.7".parse().unwrap())),
                MockReply::Response(ResponseSpec::answer("2001:db8::7".parse().unwrap())),
            ],
            vec![],
        ));
        let previous = RuntimeDns::new(&old_config.dns, dispatcher.clone());
        if old_enabled {
            for (query_type, address) in before {
                assert_eq!(
                    fake_ip_replacement_answers(&previous, "before.example", query_type).await,
                    [address]
                );
            }
        }
        let replacement = RuntimeDns::new(&new_config.dns, dispatcher.clone());
        let newly_allocated = replacement.fake_pools.clone();
        let current = replacement.with_mapping_from(Some(&previous));
        if new_enabled {
            let after = if old_enabled {
                ["198.18.0.5", "fd00:1::5"]
            } else {
                ["198.18.0.4", "fd00:1::4"]
            };
            for ((query_type, _), address) in before.into_iter().zip(after) {
                assert_eq!(
                    fake_ip_replacement_answers(&current, "after.example", query_type).await,
                    [address.parse::<IpAddr>().unwrap()],
                    "DNS enable transition {old_enabled} -> {new_enabled}"
                );
            }
        } else {
            let query = build_query(905, "after.example", QueryType::A).unwrap();
            assert!(matches!(
                current.exchange(&query).await,
                Err(RuntimeDnsError::Disabled)
            ));
        }
        if let Some(expected) = previous.fake_pools.as_ref().or(newly_allocated.as_ref()) {
            assert!(
                current
                    .fake_pools
                    .as_ref()
                    .is_some_and(|pool| Arc::ptr_eq(pool, expected))
            );
        } else {
            assert!(current.fake_pools.is_none());
        }
        if old_enabled {
            for (_, address) in before {
                assert_eq!(
                    current.recover_fake_ip(address).unwrap().as_deref(),
                    Some("before.example")
                );
            }
        }
        assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 0);
    }
}

#[tokio::test]
async fn configuration_replacement_keeps_incompatible_fake_ip_pools_separate() {
    let yaml = fake_ip_replacement_yaml(true);
    let old_config = crate::config::Config::parse_yaml(yaml.as_bytes()).unwrap();
    let before = [
        (QueryType::A, "198.18.0.4".parse::<IpAddr>().unwrap()),
        (QueryType::Aaaa, "fd00:1::4".parse().unwrap()),
    ];
    for (old, new, expected_v4, expected_v6) in [
        (
            "enhanced-mode: fake-ip",
            "enhanced-mode: redir-host",
            "203.0.113.7",
            Some("2001:db8::7"),
        ),
        (
            "fake-ip-range: 198.18.0.1/24",
            "fake-ip-range: 198.19.0.1/24",
            "198.19.0.4",
            Some("fd00:1::4"),
        ),
        (
            "fake-ip-range6: fd00:1::1/120",
            "fake-ip-range6: fd00:2::1/120",
            "198.18.0.4",
            Some("fd00:2::4"),
        ),
        ("  ipv6: true", "  ipv6: false", "198.18.0.4", None),
    ] {
        let configuration =
            crate::config::Config::parse_yaml(yaml.replace(old, new).as_bytes()).unwrap();
        assert!(!crate::config::live_update::startup_compatible(
            &old_config,
            &configuration
        ));
        let dispatcher = Arc::new(MockDispatcher::with_replies(
            vec![
                MockReply::Response(ResponseSpec::answer("203.0.113.7".parse().unwrap())),
                MockReply::Response(ResponseSpec::answer("2001:db8::7".parse().unwrap())),
            ],
            vec![],
        ));
        let previous = RuntimeDns::new(&old_config.dns, dispatcher.clone());
        for (query_type, address) in before {
            assert_eq!(
                fake_ip_replacement_answers(&previous, "before.example", query_type).await,
                [address]
            );
        }
        let replacement = RuntimeDns::new(&configuration.dns, dispatcher.clone());
        let newly_allocated = replacement.fake_pools.clone();
        let current = replacement.with_mapping_from(Some(&previous));
        assert_eq!(
            fake_ip_replacement_answers(&current, "after.example", QueryType::A).await,
            [expected_v4.parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            fake_ip_replacement_answers(&current, "after.example", QueryType::Aaaa).await,
            expected_v6
                .map(|ip| ip.parse::<IpAddr>().unwrap())
                .into_iter()
                .collect::<Vec<_>>()
        );
        if let Some(expected) = newly_allocated {
            let current_pool = current.fake_pools.as_ref().unwrap();
            assert!(Arc::ptr_eq(current_pool, &expected));
            assert!(!Arc::ptr_eq(
                current_pool,
                previous.fake_pools.as_ref().unwrap()
            ));
        } else {
            assert!(current.fake_pools.is_none());
        }
        for (_, address) in before {
            assert_eq!(
                previous.recover_fake_ip(address).unwrap().as_deref(),
                Some("before.example")
            );
        }
        assert_eq!(
            dispatcher.udp_calls.load(Ordering::Acquire),
            if configuration.dns.fake_ip.enabled {
                0
            } else {
                2
            }
        );
    }
}

#[tokio::test]
async fn fake_ip_answers_recover_names_and_keep_internal_resolution_real() {
    let config = crate::config::Config::parse_yaml(
        br#"
mixed-port: 1080
hosts:
  alias.example: synthetic.example
  fixed.example: 192.0.2.9
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-filter: [real.example]
  fake-ip-ttl: 0
  nameserver: [192.0.2.1]
  use-system-hosts: false
"#,
    )
    .unwrap();
    let real: IpAddr = "203.0.113.7".parse().unwrap();
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![
            MockReply::Response(ResponseSpec::answer(real)),
            MockReply::Response(ResponseSpec::answer(real)),
            MockReply::Response(ResponseSpec::answer(real)),
        ],
        vec![],
    ));
    let resolver = RuntimeDns::new(&config.dns, dispatcher.clone());
    for name in ["synthetic.example", "alias.example"] {
        let wire = resolver
            .exchange(&build_query(10, name, QueryType::A).unwrap())
            .await
            .unwrap();
        let answer = parse_response(&wire).unwrap();
        assert!(answer.authoritative);
        assert!(answer.answers.iter().all(|record| record.ttl == 1));
        let address = matching_answer_set(&answer).unwrap().addresses[0];
        assert_eq!(address, "198.18.0.4".parse::<IpAddr>().unwrap());
        assert_eq!(
            resolver.recover_fake_ip(address).unwrap().as_deref(),
            Some("synthetic.example")
        );
    }
    assert_eq!(dispatcher.udp_calls.load(Ordering::Acquire), 0);
    assert_eq!(resolver.resolve("synthetic.example").await.unwrap(), [real]);
    for name in ["synthetic.example", "fixed.example"] {
        let wire = resolver
            .query_upstream(&build_query(10, name, QueryType::A).unwrap())
            .await
            .unwrap();
        assert_eq!(
            matching_answer_set(&parse_response(&wire).unwrap())
                .unwrap()
                .addresses,
            [real]
        );
    }
    let wire = resolver
        .exchange(&build_query(11, "real.example", QueryType::A).unwrap())
        .await
        .unwrap();
    assert_eq!(
        matching_answer_set(&parse_response(&wire).unwrap())
            .unwrap()
            .addresses,
        [real]
    );
    let updated = RuntimeDns::new(&config.dns, dispatcher).with_mapping_from(Some(&resolver));
    assert_eq!(
        updated
            .recover_fake_ip("198.18.0.4".parse().unwrap())
            .unwrap()
            .as_deref(),
        Some("synthetic.example")
    );
    assert!(
        updated
            .recover_fake_ip("198.18.0.9".parse().unwrap())
            .is_err()
    );
}
#[tokio::test]
async fn dns_fallback_obeys_policy_domains_and_answer_filters() {
    let config = crate::config::Config::parse_yaml(
        br#"
mixed-port: 1080
dns:
  enable: true
  use-system-hosts: false
  nameserver: [192.0.2.1]
  fallback: [192.0.2.2]
  fallback-lazy-query: true
  fallback-filter:
    geoip: false
    ipcidr: [203.0.113.0/24]
    domain: ['+.fallback.example']
  nameserver-policy:
    policy.fallback.example: 192.0.2.3
"#,
    )
    .unwrap();
    let filtered: IpAddr = "203.0.113.10".parse().unwrap();
    let accepted: IpAddr = "192.0.2.30".parse().unwrap();
    for (host, answers, endpoints, expected) in [
        (
            "ordinary.example",
            vec![filtered, accepted],
            vec![1, 2],
            accepted,
        ),
        ("only.fallback.example", vec![accepted], vec![2], accepted),
        ("policy.fallback.example", vec![filtered], vec![3], filtered),
        ("accepted.example", vec![accepted], vec![1], accepted),
    ] {
        let dispatcher = Arc::new(MockDispatcher::with_replies(
            answers
                .into_iter()
                .map(|ip| MockReply::Response(ResponseSpec::answer(ip)))
                .collect(),
            vec![],
        ));
        let resolver = RuntimeDns::new(&config.dns, dispatcher.clone());
        assert_eq!(resolver.resolve(host).await.unwrap(), [expected]);
        assert_eq!(
            *dispatcher.udp_destinations.lock().unwrap(),
            endpoints
                .into_iter()
                .map(|last| Destination::Ip(SocketAddr::from(([192, 0, 2, last], 53))))
                .collect::<Vec<_>>()
        );
    }
    // Empty successful answers also trigger fallback.
    let dispatcher = Arc::new(MockDispatcher::with_replies(
        vec![
            MockReply::Response(ResponseSpec::rcode(RCODE_NXDOMAIN)),
            MockReply::Response(ResponseSpec::answer(accepted)),
        ],
        vec![],
    ));
    let resolver = RuntimeDns::new(&config.dns, dispatcher);
    assert_eq!(resolver.resolve("empty.example").await.unwrap(), [accepted]);
}

#[tokio::test]
async fn opaque_queries_respect_policy_fallback_domain_and_primary_failure_fallback() {
    let config = crate::config::Config::parse_yaml(
        br#"
mixed-port: 1080
dns:
  enable: true
  use-system-hosts: false
  nameserver: [192.0.2.1]
  fallback: [192.0.2.2]
  fallback-filter:
    geoip: false
    domain: ['+.fallback.example']
  nameserver-policy:
    policy.fallback.example: 192.0.2.3
"#,
    )
    .unwrap();
    let endpoint = |last| Destination::Ip(SocketAddr::from(([192, 0, 2, last], 53)));
    for qtype in [16_u16, 33, 64, 65] {
        for (host, expected_endpoint) in [
            ("only.fallback.example", 2),
            ("policy.fallback.example", 3),
            ("ordinary.example", 1),
        ] {
            let query = opaque_query(100 + qtype, host, qtype);
            let dispatcher = Arc::new(MockDispatcher::with_replies(
                vec![MockReply::Response(ResponseSpec::rcode(RCODE_NOERROR))],
                vec![],
            ));
            let resolver = RuntimeDns::new(&config.dns, dispatcher.clone());
            let response = resolver.exchange(&query).await.unwrap();
            let classified = classify_query(&query).unwrap();
            assert!(validate_opaque_response(&classified, &response).is_ok());
            assert_eq!(
                *dispatcher.udp_destinations.lock().unwrap(),
                vec![endpoint(expected_endpoint)],
                "qtype={qtype} host={host}"
            );
        }

        // Primary failure on a non-policy ordinary domain falls back to fallback nameservers.
        let query = opaque_query(200 + qtype, "failing.example", qtype);
        let dispatcher = Arc::new(MockDispatcher::with_replies(
            vec![
                MockReply::TransportError,
                MockReply::Response(ResponseSpec::rcode(RCODE_NOERROR)),
            ],
            vec![],
        ));
        let resolver = RuntimeDns::new(&config.dns, dispatcher.clone());
        let response = resolver.exchange(&query).await.unwrap();
        let classified = classify_query(&query).unwrap();
        assert!(validate_opaque_response(&classified, &response).is_ok());
        assert_eq!(
            *dispatcher.udp_destinations.lock().unwrap(),
            vec![endpoint(1), endpoint(2)],
            "qtype={qtype} primary failure should fall back"
        );
    }
}

#[tokio::test]
async fn fake_ip_disable_mapping_suppresses_redir_host_hints_and_reload_inheritance() {
    let real: IpAddr = "203.0.113.77".parse().unwrap();
    let parse_dns = |mode: &str, disable_mapping: bool| {
        crate::config::Config::parse_yaml(
                format!(
                    "mixed-port: 1080\ndns:\n  enable: true\n  use-system-hosts: false\n  enhanced-mode: {mode}\n  fake-ip-disable-mapping: {disable_mapping}\n  fake-ip-filter: [real.example]\n  nameserver: [192.0.2.1]\n"
                )
                .as_bytes(),
            )
            .unwrap()
            .dns
    };

    // Invalid types are rejected.
    for bad in ["null", "\"true\"", "1"] {
        assert!(
                crate::config::Config::parse_yaml(
                    format!(
                        "mixed-port: 1080\ndns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-disable-mapping: {bad}\n  nameserver: [192.0.2.1]\n"
                    )
                    .as_bytes(),
                )
                .is_err(),
                "expected invalid fake-ip-disable-mapping={bad}"
            );
    }

    // Default fake-ip (disable_mapping: false) records redir-host hints for bypassed real IPs.
    let dispatcher_enabled = Arc::new(MockDispatcher::with_replies(
        vec![MockReply::Response(ResponseSpec::answer(real))],
        vec![],
    ));
    let with_mapping = RuntimeDns::new(&parse_dns("fake-ip", false), dispatcher_enabled);
    assert!(with_mapping.hints.is_some());
    with_mapping
        .exchange(&build_query(21, "real.example", QueryType::A).unwrap())
        .await
        .unwrap();
    assert_eq!(
        with_mapping.domain_hint(real).await.as_deref(),
        Some("real.example")
    );

    // fake-ip + fake-ip-disable-mapping: true disables hints AND does not inherit previous hints.
    let dispatcher_disabled = Arc::new(MockDispatcher::with_replies(
        vec![MockReply::Response(ResponseSpec::answer(real))],
        vec![],
    ));
    let without_mapping = RuntimeDns::new(&parse_dns("fake-ip", true), dispatcher_disabled)
        .with_mapping_from(Some(&with_mapping));
    assert!(without_mapping.hints.is_none());
    assert_eq!(without_mapping.domain_hint(real).await, None);
    let wire = without_mapping
        .exchange(&build_query(22, "real.example", QueryType::A).unwrap())
        .await
        .unwrap();
    assert_eq!(
        matching_answer_set(&parse_response(&wire).unwrap())
            .unwrap()
            .addresses,
        [real]
    );
    assert_eq!(without_mapping.domain_hint(real).await, None);

    // redir-host mode ignores fake-ip-disable-mapping and keeps hints enabled.
    let dispatcher_redir = Arc::new(MockDispatcher::with_replies(
        vec![MockReply::Response(ResponseSpec::answer(real))],
        vec![],
    ));
    let redir_host = RuntimeDns::new(&parse_dns("redir-host", true), dispatcher_redir);
    assert!(redir_host.hints.is_some());
    redir_host
        .exchange(&build_query(23, "real.example", QueryType::A).unwrap())
        .await
        .unwrap();
    assert_eq!(
        redir_host.domain_hint(real).await.as_deref(),
        Some("real.example")
    );
}
