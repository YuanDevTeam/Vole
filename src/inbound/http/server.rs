use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::{Instant, timeout, timeout_at},
};
use tokio_util::sync::CancellationToken;

pub use crate::config::ProxyCredentials as HttpBasicAuth;
use crate::{
    config::ProxyAccess,
    dispatch::{BoxStream, DispatchError, Dispatcher},
    outbound::{
        MAX_OUTBOUND_DIAGNOSTIC_MESSAGE_BYTES, OutboundDiagnostic, capture_outbound_diagnostic,
    },
    session::{InboundKind, InboundMetadata, StreamSession},
};

use super::super::{
    DEFAULT_HEADER_LIMIT,
    listen::{bind_proxy_tcp, bind_tcp},
};
use super::{
    framing::{self, Body, RequestPlan, ResponseHead, read_head, timeout_io, write_timed},
    parser::{RequestHead, parse_request_head},
};

pub(crate) const MEASURE_DIAGNOSTIC_HEADER: &str = "X-Vole-Measure-Diagnostic";
pub(crate) const MEASURE_DIAGNOSTIC_REQUEST: &str = "v1";
const MAX_MEASURE_DIAGNOSTIC_HEADER_BYTES: usize = 512;
const MAX_INFORMATIONAL_RESPONSES: usize = 16;

#[derive(Debug, Clone)]
pub struct HttpServerConfig {
    pub listen: SocketAddr,
    pub auth: Option<HttpBasicAuth>,
    pub ipv6: bool,
    pub header_limit: usize,
    pub header_timeout: Duration,
    pub connect_timeout: Duration,
    pub body_idle_timeout: Duration,
}

impl HttpServerConfig {
    pub(crate) fn processing() -> Self {
        Self {
            listen: ([127, 0, 0, 1], 0).into(),
            auth: None,
            ipv6: false,
            header_limit: DEFAULT_HEADER_LIMIT,
            header_timeout: Duration::from_secs(10),
            connect_timeout: Duration::from_secs(10),
            body_idle_timeout: Duration::from_secs(30),
        }
    }

    pub fn loopback(listen: SocketAddr, auth: HttpBasicAuth) -> io::Result<Self> {
        if !listen.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "HTTP listener must bind loopback",
            ));
        }
        let mut config = Self::proxy(
            listen.port(),
            ProxyAccess {
                bind_address: None,
                allow_lan: false,
                ipv6: false,
            },
            Some(auth),
        )?;
        config.listen = listen;
        Ok(config)
    }

    pub fn proxy(port: u16, access: ProxyAccess, auth: Option<HttpBasicAuth>) -> io::Result<Self> {
        Ok(Self {
            listen: SocketAddr::from((
                if access.allow_lan {
                    Ipv4Addr::UNSPECIFIED
                } else {
                    Ipv4Addr::LOCALHOST
                },
                port,
            )),
            auth,
            ipv6: access.ipv6,
            header_limit: DEFAULT_HEADER_LIMIT,
            header_timeout: Duration::from_secs(10),
            connect_timeout: Duration::from_secs(10),
            body_idle_timeout: Duration::from_secs(30),
        })
    }
}

pub struct HttpServer {
    listeners: Vec<TcpListener>,
    config: HttpServerConfig,
    dispatcher: Arc<dyn Dispatcher>,
}

impl HttpServer {
    pub async fn bind(
        config: HttpServerConfig,
        dispatcher: Arc<dyn Dispatcher>,
    ) -> io::Result<Self> {
        if (!config.listen.ip().is_loopback() && !config.listen.ip().is_unspecified())
            || !(1024..=DEFAULT_HEADER_LIMIT).contains(&config.header_limit)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid HTTP listener configuration",
            ));
        }
        let listeners = if config.ipv6 && config.listen.is_ipv4() {
            bind_proxy_tcp(
                config.listen.port(),
                ProxyAccess {
                    bind_address: None,
                    allow_lan: config.listen.ip().is_unspecified(),
                    ipv6: true,
                },
            )?
        } else {
            vec![bind_tcp(config.listen)?]
        };
        Ok(Self {
            listeners,
            config,
            dispatcher,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listeners[0].local_addr()
    }

    pub fn local_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        self.listeners.iter().map(TcpListener::local_addr).collect()
    }

    async fn accept(&self) -> io::Result<(TcpStream, SocketAddr)> {
        match self.listeners.as_slice() {
            [one] => one.accept().await,
            [ipv4, ipv6] => {
                tokio::select! { result = ipv4.accept() => result, result = ipv6.accept() => result }
            }
            _ => unreachable!("client listener policy binds one or two sockets"),
        }
    }

    pub async fn serve(self, cancellation: CancellationToken) -> io::Result<()> {
        let mut tasks = JoinSet::new();
        let result = loop {
            tokio::select! {
                biased;
                () = cancellation.cancelled() => break Ok(()),
                joined = tasks.join_next(), if !tasks.is_empty() => { let _ = joined; }
                accepted = self.accept() => {
                    let (stream, peer) = match accepted { Ok(value) => value, Err(error) => break Err(error) };
                    let dispatcher = self.dispatcher.clone();
                    let config = self.config.clone();
                    let child = cancellation.clone();
                    tasks.spawn(crate::resources::observation::task(async move {
                        let _ = handle_connection(stream, peer, dispatcher, config, child).await;
                    }));
                }
            }
        };
        cancellation.cancel();
        while tasks.join_next().await.is_some() {}
        result
    }
}

pub(crate) async fn handle_connection(
    inbound: TcpStream,
    peer: SocketAddr,
    dispatcher: Arc<dyn Dispatcher>,
    config: HttpServerConfig,
    cancellation: CancellationToken,
) -> io::Result<()> {
    let deadline = Instant::now() + config.header_timeout;
    let local_address = inbound.local_addr()?;
    handle_connection_with_deadline(
        inbound,
        peer,
        local_address,
        dispatcher,
        config,
        cancellation,
        deadline,
    )
    .await
}

pub(crate) async fn handle_connection_with_deadline<S>(
    inbound: S,
    peer: SocketAddr,
    local_address: SocketAddr,
    dispatcher: Arc<dyn Dispatcher>,
    config: HttpServerConfig,
    cancellation: CancellationToken,
    deadline: Instant,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    // This cancellation boundary covers every read, write, handshake and tunnel,
    // including error responses to a client that has stopped reading.
    tokio::select! {
        biased;
        () = cancellation.cancelled() => Ok(()),
        result = async {
            let (read, mut write) = tokio::io::split(inbound);
            let mut reader = BufReader::with_capacity(framing::COPY_BUFFER, read);
            serve_requests(&mut reader, &mut write, peer, local_address, &dispatcher, &config, (deadline,&cancellation)).await
        } => result,
    }
}

async fn serve_requests<R, W>(
    reader: &mut R,
    writer: &mut W,
    peer: SocketAddr,
    local_address: SocketAddr,
    dispatcher: &Arc<dyn Dispatcher>,
    config: &HttpServerConfig,
    scope: (Instant, &CancellationToken),
) -> io::Result<()>
where
    R: AsyncBufRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let (mut deadline, cancellation) = scope;
    let http = dispatcher.http_context();
    // HTTP processing and transparent fallback retain the same routing/DNS
    // generation, including requests outside the configured processing ports.
    let dispatcher = http.as_ref().map_or(dispatcher, |http| http.dispatcher());
    let mut upstream = None;
    loop {
        let request = timeout_at(deadline, async {
            if reader.fill_buf().await?.is_empty() {
                return Ok(None);
            }
            let bytes = read_head(reader, config.header_limit).await?;
            parse_request_head(&bytes, Vec::new()).map(Some)
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP operation timed out"))
        .and_then(|request| request);
        let request = match request {
            Ok(Some(request)) => request,
            Ok(None) => return Ok(()),
            Err(error) => {
                let status = match error.kind() {
                    io::ErrorKind::TimedOut => 408,
                    io::ErrorKind::FileTooLarge => 431,
                    _ => 400,
                };
                write_error(writer, status).await?;
                return Err(error);
            }
        };
        let user = match &config.auth {
            Some(auth) => match auth.authenticate_headers(&request.headers) {
                Some(user) => Some(user),
                None => {
                    write_auth_required(writer).await?;
                    return Ok(());
                }
            },
            None => None,
        };
        let diagnostic = request.is_connect()
            && config.auth.is_some()
            && config.listen.ip().is_loopback()
            && peer.ip().is_loopback()
            && requests_measure_diagnostic(&request.headers);
        let forward = if request.is_connect() {
            framing::validate_connect(&request)
                .and_then(|()| request.connect_destination().map(|target| (target, None)))
        } else if let Some(http) = &http {
            request.forward_target().and_then(|(destination, origin)| {
                if http.plain_port(destination.port()) {
                    Ok((destination, None))
                } else {
                    RequestPlan::for_target(&request, destination, origin, false)
                        .map(|plan| (plan.destination.clone(), Some(plan)))
                }
            })
        } else {
            RequestPlan::new(&request).map(|plan| (plan.destination.clone(), Some(plan)))
        };
        let (destination, plan) = match forward {
            Ok(value) => value,
            Err(error) => {
                write_error(writer, 400).await?;
                return Err(error);
            }
        };
        let mut session = StreamSession {
            metadata: InboundMetadata {
                local_port: local_address.port(),
                local_address: Some(local_address),
                user,
                ..Default::default()
            },
            inbound: if request.is_connect() {
                InboundKind::Https
            } else {
                InboundKind::Http
            },
            source: peer,
            destination,
            sniffed_domain: None,
        };
        // CONNECT takes ownership of this downstream for its whole tunnel
        // lifetime. Its previous ordinary HTTP slot must not live alongside it.
        if request.is_connect() {
            drop(upstream.take());
        }
        if let Some(http) = &http {
            if !request.is_connect() && http.plain_port(session.destination.port()) {
                if !http
                    .forward_h1(
                        reader,
                        writer,
                        &request,
                        session,
                        crate::http_processing::Scheme::Http,
                        (config, cancellation),
                        &mut upstream,
                    )
                    .await?
                {
                    return Ok(());
                }
                deadline = Instant::now() + config.header_timeout;
                continue;
            }
            if request.is_connect() && http.candidate_port(session.destination.port()) {
                write_timed(
                    writer,
                    b"HTTP/1.1 200 Connection Established\r\n\r\n",
                    config.header_timeout,
                )
                .await?;
                let mut io = crate::http_processing::io::Joined {
                    reader: &mut *reader,
                    writer: &mut *writer,
                };
                let outcome = http
                    .try_intercept(&mut io, session.clone(), cancellation.clone())
                    .await?;
                return match outcome {
                    crate::http_processing::Intercept::Handled => Ok(()),
                    crate::http_processing::Intercept::Transparent { prefix } => {
                        forward_tunnel(
                            reader,
                            writer,
                            prefix,
                            session,
                            http.dispatcher(),
                            config,
                            true,
                            diagnostic,
                        )
                        .await
                    }
                };
            }
        }
        // A request that leaves the processing path must retire its previous
        // processed upstream before connecting through ordinary forwarding.
        drop(upstream.take());
        if request.is_connect() {
            return forward_tunnel(
                reader,
                writer,
                Vec::new(),
                session,
                dispatcher,
                config,
                false,
                diagnostic,
            )
            .await;
        }
        let sniff = dispatcher
            .sniff_plan(peer, &session.destination)
            .await
            .map_err(|_| io::Error::other("sniffer rule evaluation failed"))?
            .filter(|plan| plan.tcp_enabled());
        if let (Some(forward), Some(sniff)) = (&plan, &sniff) {
            let _prefix = sniff
                .sniff(&mut forward.head.as_slice(), &mut session)
                .await
                .map_err(|_| io::Error::other("sniffer rule evaluation failed"))?;
        }
        let outbound = connect(dispatcher, session, config, writer, diagnostic).await?;
        let plan = plan.expect("non-CONNECT forwarding has a message plan");
        if !forward_request(reader, writer, outbound, &request, plan, config).await? {
            return Ok(());
        }
        deadline = Instant::now() + config.header_timeout;
    }
}

#[allow(clippy::too_many_arguments)]
async fn forward_tunnel<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    writer: &mut W,
    prefix: Vec<u8>,
    mut session: StreamSession,
    dispatcher: &Arc<dyn Dispatcher>,
    config: &HttpServerConfig,
    mut acknowledged: bool,
    diagnostic: bool,
) -> io::Result<()> {
    let mut reader = crate::http_processing::io::Replay::new(prefix, reader);
    let sniff = dispatcher
        .sniff_plan(session.source, &session.destination)
        .await
        .map_err(|_| io::Error::other("sniffer rule evaluation failed"))?
        .filter(|plan| plan.tcp_enabled());
    let prefetched = if let Some(sniff) = sniff {
        if !acknowledged {
            write_timed(
                writer,
                b"HTTP/1.1 200 Connection Established\r\n\r\n",
                config.header_timeout,
            )
            .await?;
            acknowledged = true;
        }
        sniff
            .sniff(&mut reader, &mut session)
            .await
            .map_err(|_| io::Error::other("sniffer rule evaluation failed"))?
    } else {
        Vec::new()
    };
    let mut outbound = if acknowledged {
        timeout(config.connect_timeout, dispatcher.connect_tcp(session))
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "HTTP outbound connect timed out")
            })?
            .map_err(dispatch_to_io)?
    } else {
        connect(dispatcher, session, config, writer, diagnostic).await?
    };
    if !acknowledged {
        write_timed(
            writer,
            b"HTTP/1.1 200 Connection Established\r\n\r\n",
            config.header_timeout,
        )
        .await?;
    }
    if !prefetched.is_empty() {
        write_timed(&mut outbound, &prefetched, config.connect_timeout).await?;
    }
    let (mut remote_read, mut remote_write) = tokio::io::split(outbound);
    relay(&mut reader, writer, &mut remote_read, &mut remote_write).await
}

pub(crate) async fn forward_request<R, W>(
    reader: &mut R,
    writer: &mut W,
    outbound: BoxStream,
    request: &RequestHead,
    plan: RequestPlan,
    config: &HttpServerConfig,
) -> io::Result<bool>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    forward_request_inner(reader, writer, outbound, request, plan, config, None).await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn forward_processed<R: AsyncBufRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    writer: &mut W,
    outbound: BoxStream,
    request: &RequestHead,
    plan: RequestPlan,
    config: &HttpServerConfig,
    processing: &crate::http_processing::h1_body::Message<'_>,
) -> io::Result<bool> {
    forward_request_inner(
        reader,
        writer,
        outbound,
        request,
        plan,
        config,
        Some(processing),
    )
    .await
}

pub(crate) struct UpstreamIo {
    read: BufReader<tokio::io::ReadHalf<BoxStream>>,
    write: tokio::io::WriteHalf<BoxStream>,
}
impl UpstreamIo {
    pub(crate) fn new(stream: BoxStream) -> Self {
        let (read, write) = tokio::io::split(stream);
        Self {
            read: BufReader::with_capacity(framing::COPY_BUFFER, read),
            write,
        }
    }
    // The previous request must be fully flushed and the read side idle before
    // another request can use the stream. Neither probe waits or replays bytes.
    pub(crate) async fn idle_healthy(&mut self, upload: OriginUpload) -> bool {
        std::future::poll_fn(|cx| {
            use std::{pin::Pin, task::Poll};
            if matches!(upload, OriginUpload::NeedsFinalFlush)
                && !matches!(
                    Pin::new(&mut self.write).poll_flush(cx),
                    Poll::Ready(Ok(()))
                )
            {
                return Poll::Ready(false);
            }
            Poll::Ready(Pin::new(&mut self.read).poll_fill_buf(cx).is_pending())
        })
        .await
    }
}
#[derive(Clone, Copy)]
pub(crate) enum OriginUpload {
    Flushed,
    NeedsFinalFlush,
}

pub(crate) struct UpstreamSlot {
    pub(crate) authority: String,
    pub(crate) key: crate::dispatch::HttpTcpReuseKey,
    pub(crate) io: UpstreamIo,
    pub(crate) upload: OriginUpload,
}
pub(crate) struct ForwardOutcome {
    pub(crate) downstream_keep_alive: bool,
    pub(crate) origin_upload: Option<OriginUpload>,
}

#[allow(clippy::too_many_arguments)]
async fn forward_request_inner<R: AsyncBufRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    writer: &mut W,
    outbound: BoxStream,
    request: &RequestHead,
    plan: RequestPlan,
    config: &HttpServerConfig,
    processing: Option<&crate::http_processing::h1_body::Message<'_>>,
) -> io::Result<bool> {
    let mut upstream = UpstreamIo::new(outbound);
    forward_on_stream(
        reader,
        writer,
        &mut upstream,
        request,
        plan,
        config,
        processing,
        false,
    )
    .await
    .map(|outcome| outcome.downstream_keep_alive)
}
#[allow(clippy::too_many_arguments)]
pub(crate) async fn forward_processed_reusable<R: AsyncBufRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    writer: &mut W,
    upstream: &mut UpstreamIo,
    request: &RequestHead,
    plan: RequestPlan,
    config: &HttpServerConfig,
    processing: &crate::http_processing::h1_body::Message<'_>,
) -> io::Result<ForwardOutcome> {
    forward_on_stream(
        reader,
        writer,
        upstream,
        request,
        plan,
        config,
        Some(processing),
        true,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn forward_on_stream<R: AsyncBufRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    writer: &mut W,
    upstream: &mut UpstreamIo,
    request: &RequestHead,
    mut plan: RequestPlan,
    config: &HttpServerConfig,
    processing: Option<&crate::http_processing::h1_body::Message<'_>>,
    enable_reuse: bool,
) -> io::Result<ForwardOutcome> {
    let upload = match processing {
        Some(processing) => {
            processing
                .request(reader, writer, &mut plan, config)
                .await?
        }
        None => crate::http_processing::h1_body::PreparedBody::original(plan.body),
    };
    // Processing may rebuild request framing. Persistence is enabled only now.
    let origin_requested = enable_reuse
        && !matches!(request.method.as_str(), "HEAD" | "CONNECT")
        && plan.keep_alive
        && plan.upgrade.is_empty()
        && matches!(plan.body, Body::Empty | Body::Length(_))
        && !request
            .headers
            .iter()
            .any(|(n, _)| n.eq_ignore_ascii_case("expect"));
    if origin_requested {
        plan.enable_origin_persistence()?;
    }
    let mut remote_read = &mut upstream.read;
    let mut remote_write = &mut upstream.write;
    write_timed(&mut remote_write, &plan.head, config.connect_timeout).await?;
    // A fully collected fixed upload can follow the head into a buffered
    // transport. The body transfer still flushes and owns completion.
    let buffered_origin_upload = origin_requested && upload.has_buffered_fixed_upload();
    if !buffered_origin_upload {
        // Empty requests and clients that can wait for a reply need the head now.
        timeout_io(config.connect_timeout, remote_write.flush()).await?;
    }
    let final_flush_only = std::sync::atomic::AtomicBool::new(false);
    let mut uploading = Box::pin(upload.transfer_observing_final_flush(
        reader,
        &mut remote_write,
        config.body_idle_timeout,
        &plan.trailer_blocklist,
        false,
        &final_flush_only,
    ));
    // Empty bodies are already complete. Reading a ready 101 first must not
    // turn an otherwise valid Upgrade into an apparent early response.
    let mut uploaded = matches!(plan.body, Body::Empty | Body::Length(0));
    let mut informational = 0;
    let mut response = loop {
        let mut reading = Box::pin(async {
            // Waiting for the first response byte may overlap a large upload.
            // Once headers begin, their total read deadline is absolute.
            if remote_read.fill_buf().await?.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "missing HTTP response",
                ));
            }
            let bytes = timeout_io(
                config.header_timeout,
                read_head(&mut remote_read, config.header_limit),
            )
            .await?;
            ResponseHead::parse(&bytes)
        });
        let response = loop {
            if uploaded {
                // A completed local write does not mean the origin has consumed
                // the body. Keep its response wait within the body idle budget.
                break timeout_io(config.body_idle_timeout, &mut reading).await;
            }
            tokio::select! {
                biased;
                // Preserve an already available upstream response even when
                // its request side closed at the same time as our upload.
                response = &mut reading => break response,
                result = &mut uploading => {
                    if let Err(error) = result {
                        write_error(writer, if error.kind() == io::ErrorKind::TimedOut { 408 } else { 400 }).await?;
                        return Err(error);
                    }
                    uploaded = true;
                }
            }
        };
        let mut response = match response {
            Ok(value) => value,
            Err(error) => {
                write_error(
                    writer,
                    if error.kind() == io::ErrorKind::TimedOut {
                        504
                    } else {
                        502
                    },
                )
                .await?;
                return Err(error);
            }
        };
        if response.status < 200 && response.status != 101 {
            informational += 1;
            if informational > MAX_INFORMATIONAL_RESPONSES {
                write_error(writer, 502).await?;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "too many informational responses",
                ));
            }
            if request.version == "HTTP/1.1"
                && !(processing.is_some_and(|processing| processing.suppress_continue())
                    && response.status == 100)
            {
                if let Some(processing) = processing {
                    processing.response_headers(&mut response)?;
                }
                write_timed(
                    writer,
                    &response.encode(false, false, false),
                    config.header_timeout,
                )
                .await?;
                // A client waiting for 100 cannot produce its body until this
                // handshake response leaves any downstream transport buffer.
                timeout_io(config.header_timeout, writer.flush()).await?;
            }
            continue;
        }
        break response;
    };
    let origin_reusable = origin_requested && response.origin_reusable(&request.method);
    let mut keep_consumed_client = false;
    if !uploaded
        && origin_requested
        && response.status >= 200
        && final_flush_only.load(std::sync::atomic::Ordering::Acquire)
    {
        // The real body transfer has reached its final flush. Recheck that same
        // future once in case response-first selection hid an already-ready
        // completion. Never await Pending or read/write another body byte.
        let result = std::future::poll_fn(|cx| {
            std::task::Poll::Ready(std::future::Future::poll(uploading.as_mut(), cx))
        })
        .await;
        match result {
            std::task::Poll::Ready(Ok(())) => uploaded = true,
            std::task::Poll::Pending => {
                // The complete fixed client request was already consumed. A framed
                // success can delimit its reply before the transport acknowledges it.
                keep_consumed_client = buffered_origin_upload
                    && origin_reusable
                    && (200..300).contains(&response.status);
            }
            std::task::Poll::Ready(Err(_)) => {}
        }
    }
    drop(uploading);
    if response.status == 101 {
        if !uploaded || !response.valid_upgrade(&plan.upgrade).unwrap_or(false) {
            write_error(writer, 502).await?;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid HTTP protocol switch",
            ));
        }
        if let Some(processing) = processing {
            processing.response_headers(&mut response)?;
        }
        write_timed(
            writer,
            &response.encode(false, true, false),
            config.header_timeout,
        )
        .await?;
        timeout_io(config.header_timeout, writer.flush()).await?;
        relay(reader, writer, &mut remote_read, &mut remote_write).await?;
        return Ok(ForwardOutcome {
            downstream_keep_alive: false,
            origin_upload: None,
        });
    }
    let body = response.body(&request.method);
    let download = match processing {
        Some(processing) => {
            processing
                .response(&mut remote_read, &mut response, config)
                .await?
        }
        None => crate::http_processing::h1_body::PreparedBody::original(body),
    };
    let legacy = request.version == "HTTP/1.0";
    let dechunk = legacy && body == Body::Chunked;
    let keep_alive =
        plan.keep_alive && (uploaded || keep_consumed_client) && body != Body::UntilEof && !dechunk;
    write_timed(
        writer,
        &response.encode(keep_alive, false, legacy),
        config.header_timeout,
    )
    .await?;
    let consumed = download
        .transfer_with_origin(
            &mut remote_read,
            writer,
            config.body_idle_timeout,
            response.trailer_blocklist(),
            dechunk,
        )
        .await?;
    Ok(ForwardOutcome {
        downstream_keep_alive: keep_alive,
        origin_upload: (keep_alive
            && origin_reusable
            && consumed
            && remote_read.buffer().is_empty())
        .then_some(if uploaded {
            OriginUpload::Flushed
        } else {
            OriginUpload::NeedsFinalFlush
        }),
    })
}

async fn relay<R, W, RR, RW>(
    reader: &mut R,
    writer: &mut W,
    remote_read: &mut RR,
    remote_write: &mut RW,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    RR: AsyncRead + Unpin,
    RW: AsyncWrite + Unpin,
{
    let upload = async {
        tokio::io::copy(reader, remote_write).await?;
        remote_write.shutdown().await
    };
    let download = async {
        tokio::io::copy(remote_read, writer).await?;
        writer.shutdown().await
    };
    tokio::try_join!(upload, download)?;
    Ok(())
}

async fn connect<W: AsyncWrite + Unpin>(
    dispatcher: &Arc<dyn Dispatcher>,
    session: StreamSession,
    config: &HttpServerConfig,
    inbound: &mut W,
    diagnostic_requested: bool,
) -> io::Result<BoxStream> {
    let connecting = timeout(config.connect_timeout, dispatcher.connect_tcp(session));
    let (connected, diagnostic) = if diagnostic_requested {
        capture_outbound_diagnostic(connecting).await
    } else {
        (connecting.await, None)
    };
    match connected {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(error)) => {
            write_error_with_diagnostic(inbound, error.http_status(), diagnostic.as_ref()).await?;
            Err(dispatch_to_io(error))
        }
        Err(_) => {
            write_error_with_diagnostic(inbound, 504, diagnostic.as_ref()).await?;
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "HTTP outbound connect timed out",
            ))
        }
    }
}

fn requests_measure_diagnostic(headers: &[(String, String)]) -> bool {
    let mut values = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case(MEASURE_DIAGNOSTIC_HEADER))
        .map(|(_, value)| value.as_str());
    matches!(
        (values.next(), values.next()),
        (Some(MEASURE_DIAGNOSTIC_REQUEST), None)
    )
}

async fn write_error<W: AsyncWrite + Unpin>(stream: &mut W, status: u16) -> io::Result<()> {
    write_error_with_diagnostic(stream, status, None).await
}

async fn write_auth_required<W: AsyncWrite + Unpin>(stream: &mut W) -> io::Result<()> {
    write_timed(stream, b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Vole\"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", Duration::from_secs(10)).await
}

async fn write_error_with_diagnostic<W: AsyncWrite + Unpin>(
    stream: &mut W,
    status: u16,
    diagnostic: Option<&OutboundDiagnostic>,
) -> io::Result<()> {
    let reason = match status {
        400 => "Bad Request",
        408 => "Request Timeout",
        431 => "Request Header Fields Too Large",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        504 => "Gateway Timeout",
        _ => "Proxy Error",
    };
    let diagnostic = diagnostic.map(format_measure_diagnostic_header);
    let diagnostic = diagnostic.as_deref().map_or_else(String::new, |value| {
        format!("{MEASURE_DIAGNOSTIC_HEADER}: {value}\r\n")
    });
    write_timed(stream, format!("HTTP/1.1 {status} {reason}\r\n{diagnostic}Connection: close\r\nContent-Length: 0\r\n\r\n").as_bytes(), Duration::from_secs(10)).await
}

fn format_measure_diagnostic_header(diagnostic: &OutboundDiagnostic) -> String {
    debug_assert!(diagnostic.message().len() <= MAX_OUTBOUND_DIAGNOSTIC_MESSAGE_BYTES);
    let error = URL_SAFE_NO_PAD.encode(diagnostic.message().as_bytes());
    let value = format!(
        "v1;stage={};kind={};error={error}",
        diagnostic.stage(),
        diagnostic.kind()
    );
    debug_assert!(value.len() <= MAX_MEASURE_DIAGNOSTIC_HEADER_BYTES);
    value
}

fn dispatch_to_io(error: DispatchError) -> io::Error {
    let kind = match error {
        DispatchError::NotAllowed => io::ErrorKind::PermissionDenied,
        DispatchError::NetworkUnreachable => io::ErrorKind::NetworkUnreachable,
        DispatchError::HostUnreachable => io::ErrorKind::HostUnreachable,
        DispatchError::ConnectionRefused => io::ErrorKind::ConnectionRefused,
        DispatchError::TimedOut => io::ErrorKind::TimedOut,
        DispatchError::Other(_) | DispatchError::RuleEvaluation(_) => io::ErrorKind::Other,
    };
    io::Error::new(kind, error)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use async_trait::async_trait;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::{
        dispatch::{BoxStream, DatagramTransport},
        outbound::EstablishContext,
        session::{DatagramSession, Destination},
    };

    const TEST_USERNAME: &str = "measure";
    const TEST_PASSWORD: &str = "secret";

    fn test_auth() -> HttpBasicAuth {
        HttpBasicAuth::new(TEST_USERNAME, TEST_PASSWORD).unwrap()
    }

    fn test_authorization() -> String {
        test_auth().authorization_header_value()
    }

    struct HttpTestDispatcher {
        request: Arc<Mutex<Vec<u8>>>,
    }

    struct FailingDispatcher {
        message: String,
    }

    #[async_trait]
    impl Dispatcher for HttpTestDispatcher {
        async fn connect_tcp(&self, session: StreamSession) -> Result<BoxStream, DispatchError> {
            let (client, mut remote) = tokio::io::duplex(8 * 1024);
            let recorded = self.request.clone();
            if session.destination == Destination::domain("example.com", 80).unwrap() {
                tokio::spawn(async move {
                    let mut input = Vec::new();
                    let mut byte = [0_u8; 1];
                    while remote.read_exact(&mut byte).await.is_ok() {
                        input.push(byte[0]);
                        if input.ends_with(b"\r\n\r\n") {
                            break;
                        }
                    }
                    *recorded.lock().unwrap() = input;
                    let _ = remote
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                });
            } else {
                tokio::spawn(async move {
                    let (mut read, mut write) = tokio::io::split(remote);
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                });
            }
            Ok(Box::new(client))
        }

        async fn open_datagram(
            &self,
            _session: DatagramSession,
        ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
            Err(DispatchError::Other("unused".to_owned()))
        }
    }

    #[async_trait]
    impl Dispatcher for FailingDispatcher {
        async fn connect_tcp(&self, _session: StreamSession) -> Result<BoxStream, DispatchError> {
            let message = self.message.clone();
            EstablishContext::default()
                .run_io("VLESS TLS/REALITY handshake", async move {
                    Err::<(), _>(io::Error::new(io::ErrorKind::InvalidData, message))
                })
                .await?;
            unreachable!("the failing dispatcher never returns a stream")
        }

        async fn open_datagram(
            &self,
            _session: DatagramSession,
        ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
            Err(DispatchError::Other("unused".to_owned()))
        }
    }

    async fn start_server() -> (
        SocketAddr,
        CancellationToken,
        tokio::task::JoinHandle<io::Result<()>>,
        Arc<Mutex<Vec<u8>>>,
    ) {
        let request = Arc::new(Mutex::new(Vec::new()));
        let dispatcher = Arc::new(HttpTestDispatcher {
            request: request.clone(),
        });
        let config =
            HttpServerConfig::loopback("127.0.0.1:0".parse().unwrap(), test_auth()).unwrap();
        let server = HttpServer::bind(config, dispatcher).await.unwrap();
        let address = server.local_addr().unwrap();
        let cancellation = CancellationToken::new();
        let child = cancellation.clone();
        let task = tokio::spawn(server.serve(child));
        (address, cancellation, task, request)
    }

    async fn start_failing_server(
        message: String,
    ) -> (
        SocketAddr,
        CancellationToken,
        tokio::task::JoinHandle<io::Result<()>>,
    ) {
        let config =
            HttpServerConfig::loopback("127.0.0.1:0".parse().unwrap(), test_auth()).unwrap();
        let server = HttpServer::bind(config, Arc::new(FailingDispatcher { message }))
            .await
            .unwrap();
        let address = server.local_addr().unwrap();
        let cancellation = CancellationToken::new();
        let child = cancellation.clone();
        let task = tokio::spawn(server.serve(child));
        (address, cancellation, task)
    }

    #[test]
    fn basic_auth_validates_and_keeps_credentials_out_of_debug_output() {
        let auth = HttpBasicAuth::new("用户", "p:a:ss").unwrap();
        let value = auth.authorization_header_value();
        assert!(auth.verifies(&[(
            "Proxy-Authorization".to_owned(),
            value.replacen("Basic", "bAsIc", 1),
        )]));
        assert!(!auth.verifies(&[("Proxy-Authorization".to_owned(), "Basic !!!".to_owned(),)]));
        assert_eq!(format!("{auth:?}"), "ProxyCredentials { .. }");

        assert!(HttpBasicAuth::new("", "password").is_ok());
        assert!(HttpBasicAuth::new("user", "").is_ok());
        assert!(HttpBasicAuth::new("user:name", "password").is_err());
        assert!(HttpBasicAuth::new("u".repeat(255), "p".repeat(255)).is_ok());
        assert!(HttpBasicAuth::new("u".repeat(256), "password").is_ok());
        assert!(HttpBasicAuth::new("user", "p".repeat(256)).is_ok());
    }

    #[tokio::test]
    async fn missing_malformed_wrong_and_duplicate_auth_are_rejected_before_dispatch() {
        let (address, cancellation, task, _) = start_server().await;
        let valid = test_authorization();
        let wrong = HttpBasicAuth::new(TEST_USERNAME, "wrong")
            .unwrap()
            .authorization_header_value();
        for headers in [
            String::new(),
            "Proxy-Authorization: Bearer token\r\n".to_owned(),
            "Proxy-Authorization: Basic !!!\r\n".to_owned(),
            format!(
                "Proxy-Authorization: {wrong}\r\n{MEASURE_DIAGNOSTIC_HEADER}: {MEASURE_DIAGNOSTIC_REQUEST}\r\n"
            ),
            format!("Proxy-Authorization: {valid}\r\nProxy-Authorization: {valid}\r\n"),
        ] {
            let mut client = TcpStream::connect(address).await.unwrap();
            client
                .write_all(
                    format!(
                        "CONNECT echo.test:443 HTTP/1.1\r\nHost: echo.test:443\r\n{headers}\r\n"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            assert_eq!(
                response,
                b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Vole\"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
            );
        }

        cancellation.cancel();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn listener_keeps_accepting_beyond_the_former_connection_limit() {
        const HELD_CONNECTIONS: usize = 140;

        let (address, cancellation, task, _) = start_server().await;
        let mut held = Vec::with_capacity(HELD_CONNECTIONS);
        for _ in 0..HELD_CONNECTIONS {
            let mut client =
                tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(address))
                    .await
                    .expect("HTTP listener stopped accepting connections")
                    .unwrap();
            client.write_all(b"G").await.unwrap();
            held.push(client);
        }

        let mut probe = TcpStream::connect(address).await.unwrap();
        probe
            .write_all(b"CONNECT echo.test:443 HTTP/1.1\r\nHost: echo.test:443\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), probe.read_to_end(&mut response))
            .await
            .expect("a connection beyond the former limit was not handled")
            .unwrap();
        assert!(response.starts_with(b"HTTP/1.1 407 Proxy Authentication Required\r\n"));

        cancellation.cancel();
        drop((held, probe));
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn connect_tunnels_early_and_late_data() {
        let (address, cancellation, task, _) = start_server().await;
        let mut client = TcpStream::connect(address).await.unwrap();
        client
            .write_all(
                format!(
                    "CONNECT echo.test:443 HTTP/1.1\r\nHost: echo.test:443\r\nProxy-Authorization: {}\r\n\r\nearly",
                    test_authorization()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut response = vec![0_u8; 39];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"HTTP/1.1 200 Connection Established\r\n\r\n");
        let mut echoed = [0_u8; 5];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"early");
        client.write_all(b"later").await.unwrap();
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"later");
        cancellation.cancel();
        drop(client);
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn absolute_form_is_rewritten_and_proxy_headers_are_removed() {
        let (address, cancellation, task, request) = start_server().await;
        let mut client = TcpStream::connect(address).await.unwrap();
        client
            .write_all(
                format!(
                    "GET http://example.com/path?q=1 HTTP/1.1\r\nHost: stale\r\nProxy-Authorization: {}\r\nConnection: X-Drop\r\nX-Drop: yes\r\n\r\n",
                    test_authorization()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        client.shutdown().await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert!(response.starts_with(b"HTTP/1.1 200 OK"));
        let forwarded = String::from_utf8(request.lock().unwrap().clone()).unwrap();
        assert!(forwarded.starts_with("GET /path?q=1 HTTP/1.1\r\n"));
        assert!(forwarded.contains("Host: example.com:80\r\n"));
        assert!(!forwarded.contains("Proxy-Authorization"));
        assert!(!forwarded.contains("X-Drop"));
        cancellation.cancel();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn origin_form_and_upgrade_without_host_are_rejected() {
        let (address, cancellation, task, _) = start_server().await;
        for request in [
            format!(
                "GET / HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: {}\r\n\r\n",
                test_authorization()
            ),
            format!(
                "GET http://example.com/ HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nProxy-Authorization: {}\r\n\r\n",
                test_authorization()
            ),
        ] {
            let mut client = TcpStream::connect(address).await.unwrap();
            client.write_all(request.as_bytes()).await.unwrap();
            let mut response = [0_u8; 64];
            let length = client.read(&mut response).await.unwrap();
            assert!(
                response[..length].starts_with(b"HTTP/1.1 4")
                    || response[..length].starts_with(b"HTTP/1.1 501")
            );
        }
        cancellation.cancel();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn ordinary_connect_failure_keeps_the_compatible_plain_502_response() {
        let (address, cancellation, task) =
            start_failing_server("certificate rejected".to_owned()).await;
        let mut client = TcpStream::connect(address).await.unwrap();
        client
            .write_all(
                format!(
                    "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\nProxy-Authorization: {}\r\n\r\n",
                    test_authorization()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(
            response,
            b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
        );

        cancellation.cancel();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn diagnostic_is_disabled_for_shared_or_unauthenticated_listeners() {
        for shared in [false, true] {
            let config = HttpServerConfig::proxy(
                0,
                ProxyAccess {
                    bind_address: None,
                    allow_lan: shared,
                    ipv6: false,
                },
                shared.then(test_auth),
            )
            .unwrap();
            let server = HttpServer::bind(
                config,
                Arc::new(FailingDispatcher {
                    message: "fixture private diagnostic".to_owned(),
                }),
            )
            .await
            .unwrap();
            let port = server.local_addr().unwrap().port();
            let cancellation = CancellationToken::new();
            let task = tokio::spawn(server.serve(cancellation.clone()));
            let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
                .await
                .unwrap();
            client.write_all(format!("CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\nProxy-Authorization: {}\r\n{MEASURE_DIAGNOSTIC_HEADER}: v1\r\n\r\n", test_authorization()).as_bytes()).await.unwrap();
            let mut response = String::new();
            timeout(Duration::from_secs(2), client.read_to_string(&mut response))
                .await
                .unwrap()
                .unwrap();
            assert!(response.starts_with("HTTP/1.1 502"));
            assert!(!response.contains(MEASURE_DIAGNOSTIC_HEADER));
            assert!(!response.contains("fixture private"));
            cancellation.cancel();
            task.await.unwrap().unwrap();
        }
    }

    #[tokio::test]
    async fn opted_in_connect_failure_encodes_bounded_crlf_and_utf8_diagnostic() {
        let message = format!("证书失败\r\nInjected: yes {}", "界".repeat(100));
        let (address, cancellation, task) = start_failing_server(message).await;
        let mut client = TcpStream::connect(address).await.unwrap();
        client
            .write_all(
                format!(
                    "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\nProxy-Authorization: {}\r\n{MEASURE_DIAGNOSTIC_HEADER}: {MEASURE_DIAGNOSTIC_REQUEST}\r\n\r\n",
                    test_authorization()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        let response = String::from_utf8(response).unwrap();
        assert!(response.starts_with("HTTP/1.1 502 Bad Gateway\r\n"));
        assert!(!response.contains("\r\nInjected: yes"));

        let header = response
            .split("\r\n")
            .find_map(|line| line.strip_prefix(&format!("{MEASURE_DIAGNOSTIC_HEADER}: ")))
            .unwrap();
        assert!(header.len() <= MAX_MEASURE_DIAGNOSTIC_HEADER_BYTES);
        assert!(header.starts_with("v1;stage=vless-security;kind=invalid_data;error="));
        let encoded = header.split_once(";error=").unwrap().1;
        let decoded = URL_SAFE_NO_PAD.decode(encoded).unwrap();
        let decoded = String::from_utf8(decoded).unwrap();
        assert!(decoded.starts_with("证书失败\r\nInjected: yes "));
        assert!(decoded.ends_with("..."));
        assert!(decoded.len() <= MAX_OUTBOUND_DIAGNOSTIC_MESSAGE_BYTES);

        cancellation.cancel();
        task.await.unwrap().unwrap();
    }
}

#[cfg(test)]
mod early_final_memory_tests {
    use super::*;
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::io::{DuplexStream, ReadBuf};

    // A real duplex peer has a complete early response ready while rejecting
    // subsequent request-body writes. No socket or detached peer is needed.
    struct ClosedRequestHalf {
        io: DuplexStream,
        head_written: bool,
    }
    impl AsyncRead for ClosedRequestHalf {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.io).poll_read(cx, buf)
        }
    }
    impl AsyncWrite for ClosedRequestHalf {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.head_written {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            let result = Pin::new(&mut self.io).poll_write(cx, buf);
            if matches!(result, Poll::Ready(Ok(_))) {
                self.head_written = true;
            }
            result
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.io).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.io).poll_shutdown(cx)
        }
    }
    #[tokio::test]
    async fn ready_final_response_wins_over_simultaneous_upload_failure() {
        let (outbound, mut peer) = tokio::io::duplex(4096);
        peer.write_all(b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 3\r\n\r\nbad")
            .await
            .unwrap();
        let request = parse_request_head(
            b"POST http://origin.test/ HTTP/1.1\r\nHost: origin.test\r\nContent-Length: 6",
            Vec::new(),
        )
        .unwrap();
        let plan = RequestPlan::new(&request).unwrap();
        let config = HttpServerConfig::proxy(
            0,
            ProxyAccess {
                bind_address: None,
                allow_lan: false,
                ipv6: false,
            },
            None,
        )
        .unwrap();
        let mut reader = BufReader::new(b"upload".as_slice());
        let mut response = Vec::new();
        let keep_alive = timeout(
            Duration::from_secs(1),
            forward_request(
                &mut reader,
                &mut response,
                Box::new(ClosedRequestHalf {
                    io: outbound,
                    head_written: false,
                }),
                &request,
                plan,
                &config,
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(!keep_alive);
        assert!(response.starts_with(b"HTTP/1.1 413 Content Too Large\r\n"));
        assert!(response.ends_with(b"\r\n\r\nbad"));
    }
    #[tokio::test]
    async fn ready_upgrade_without_request_body_preserves_the_tunnel() {
        let (outbound, mut peer) = tokio::io::duplex(4096);
        peer.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\necho").await.unwrap();
        peer.shutdown().await.unwrap();
        let request=parse_request_head(b"GET http://origin.test/ HTTP/1.1\r\nHost: origin.test\r\nConnection: Upgrade\r\nUpgrade: websocket",Vec::new()).unwrap();
        let plan = RequestPlan::new(&request).unwrap();
        let config = HttpServerConfig::proxy(
            0,
            ProxyAccess {
                bind_address: None,
                allow_lan: false,
                ipv6: false,
            },
            None,
        )
        .unwrap();
        let mut reader = BufReader::new(b"".as_slice());
        let mut response = Vec::new();
        let keep_alive = timeout(
            Duration::from_secs(1),
            forward_request(
                &mut reader,
                &mut response,
                Box::new(ClosedRequestHalf {
                    io: outbound,
                    head_written: false,
                }),
                &request,
                plan,
                &config,
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(!keep_alive);
        assert!(response.starts_with(b"HTTP/1.1 101 Switching Protocols\r\n"));
        assert!(response.ends_with(b"\r\n\r\necho"));
    }
}

#[cfg(test)]
mod response_deadline_memory_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test(start_paused = true)]
    async fn uploaded_body_allows_first_response_after_header_timeout() {
        let request = parse_request_head(
            b"POST http://origin.test/ HTTP/1.1\r\nHost: origin.test\r\nContent-Length: 6\r\nConnection: close",
            Vec::new(),
        )
        .unwrap();
        let plan = RequestPlan::new(&request).unwrap();
        let (outbound, peer) = tokio::io::duplex(1024);
        let forward = tokio::spawn(async move {
            let mut reader = BufReader::new(b"upload".as_slice());
            let mut response = Vec::new();
            let start = Instant::now();
            let result = forward_request(
                &mut reader,
                &mut response,
                Box::new(outbound),
                &request,
                plan,
                &HttpServerConfig::processing(),
            )
            .await;
            (result, response, start.elapsed())
        });
        let peer = tokio::spawn(async move {
            let mut peer = BufReader::new(peer);
            read_head(&mut peer, DEFAULT_HEADER_LIMIT).await?;
            let mut body = [0_u8; 6];
            peer.read_exact(&mut body).await?;
            // The entire real upload has reached the peer before this delay.
            tokio::time::sleep(Duration::from_secs(11)).await;
            peer.get_mut()
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await?;
            peer.get_mut().shutdown().await?;
            Ok::<_, io::Error>(body)
        });

        // Join both owners even on the expected RED timeout/BrokenPipe path.
        let (forward, peer) = tokio::join!(forward, peer);
        let (result, response, elapsed) = forward.unwrap();
        assert!(result.is_ok(), "late first response failed: {result:?}");
        assert!(!result.unwrap());
        assert_eq!(peer.unwrap().unwrap(), *b"upload");
        assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
        assert!(response.ends_with(b"\r\n\r\nok"));
        assert!(elapsed >= Duration::from_secs(11) && elapsed < Duration::from_secs(12));
    }

    #[tokio::test(start_paused = true)]
    async fn started_response_head_retains_its_absolute_header_deadline() {
        let request = parse_request_head(
            b"POST http://origin.test/ HTTP/1.1\r\nHost: origin.test\r\nContent-Length: 6\r\nConnection: close",
            Vec::new(),
        )
        .unwrap();
        let plan = RequestPlan::new(&request).unwrap();
        let (outbound, peer) = tokio::io::duplex(1024);
        let forward = tokio::spawn(async move {
            let mut reader = BufReader::new(b"upload".as_slice());
            let mut response = Vec::new();
            let start = Instant::now();
            let result = forward_request(
                &mut reader,
                &mut response,
                Box::new(outbound),
                &request,
                plan,
                &HttpServerConfig::processing(),
            )
            .await;
            (result, response, start.elapsed())
        });
        let peer = tokio::spawn(async move {
            let mut peer = BufReader::new(peer);
            read_head(&mut peer, DEFAULT_HEADER_LIMIT).await?;
            let mut body = [0_u8; 6];
            peer.read_exact(&mut body).await?;
            tokio::time::sleep(Duration::from_secs(5)).await;
            peer.get_mut().write_all(b"HTTP/1.1 200").await?;
            // Keep the real response half open beyond its ten-second header
            // deadline, without EOF or a failed write causing the outcome.
            tokio::time::sleep(Duration::from_secs(11)).await;
            Ok::<_, io::Error>(body)
        });

        let (forward, peer) = tokio::join!(forward, peer);
        let (result, response, elapsed) = forward.unwrap();
        assert_eq!(peer.unwrap().unwrap(), *b"upload");
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(response.starts_with(b"HTTP/1.1 504 Gateway Timeout\r\n"));
        // First byte at t=5; the unchanged absolute read_head deadline is t=15.
        assert!(elapsed >= Duration::from_secs(15) && elapsed < Duration::from_secs(16));
    }

    #[tokio::test(start_paused = true)]
    async fn no_first_response_is_bounded_by_postupload_deadline() {
        for starts_partial_head in [false, true] {
            let request = parse_request_head(
                b"POST http://origin.test/ HTTP/1.1\r\nHost: origin.test\r\nContent-Length: 6\r\nConnection: close",
                Vec::new(),
            )
            .unwrap();
            let plan = RequestPlan::new(&request).unwrap();
            let (outbound, peer) = tokio::io::duplex(1024);
            let forward = tokio::spawn(async move {
                let mut reader = BufReader::new(b"upload".as_slice());
                let mut response = Vec::new();
                let start = Instant::now();
                let result = forward_request(
                    &mut reader,
                    &mut response,
                    Box::new(outbound),
                    &request,
                    plan,
                    &HttpServerConfig::processing(),
                )
                .await;
                (result, response, start.elapsed())
            });
            let peer = tokio::spawn(async move {
                let mut peer = BufReader::new(peer);
                read_head(&mut peer, DEFAULT_HEADER_LIMIT).await?;
                let mut body = [0_u8; 6];
                peer.read_exact(&mut body).await?;
                if starts_partial_head {
                    tokio::time::sleep(Duration::from_secs(29)).await;
                    peer.get_mut().write_all(b"HTTP/1.1 200").await?;
                    tokio::time::sleep(Duration::from_secs(2)).await;
                } else {
                    tokio::time::sleep(Duration::from_secs(31)).await;
                }
                // Keep the response half alive to t=31, beyond the outer deadline.
                Ok::<_, io::Error>(body)
            });

            let (forward, peer) = tokio::join!(forward, peer);
            let (result, response, elapsed) = forward.unwrap();
            assert_eq!(peer.unwrap().unwrap(), *b"upload");
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
            assert!(response.starts_with(b"HTTP/1.1 504 Gateway Timeout\r\n"));
            assert!(
                elapsed >= Duration::from_secs(30) && elapsed < Duration::from_secs(31),
                "post-upload deadline differs: partial_head={starts_partial_head}, elapsed={elapsed:?}"
            );
        }
    }
}

#[cfg(test)]
mod upstream_memory_tests {
    include!("upstream_memory_tests.rs");
}

#[cfg(test)]
mod final_flush_repoll_memory_tests {
    include!("final_flush_repoll_memory_tests.rs");
}
