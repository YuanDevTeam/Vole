use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::{
    dispatch::{DatagramTransport, DispatchError},
    session::{DatagramSession, Destination},
};

#[test]
fn subscription_header_uses_first_value_including_an_empty_one() {
    let head = parse_response_head(
        b"HTTP/1.1 200 OK\r\nSubscription-Userinfo: upload=7\r\nsubscription-userinfo: upload=99",
    )
    .unwrap();
    assert_eq!(head.subscription_info.unwrap().upload, 7);
    let head = parse_response_head(
        b"HTTP/1.1 304 Not Modified\r\nSubscription-Userinfo: \r\nsubscription-userinfo: upload=99",
    )
    .unwrap();
    assert_eq!(head.subscription_info, None);
}

struct PlainHttpsConnector;

#[async_trait]
impl HttpsConnector for PlainHttpsConnector {
    async fn connect(
        &self,
        _server_name: &str,
        stream: BoxStream,
    ) -> Result<BoxStream, DownloadError> {
        Ok(stream)
    }
}

struct ScriptedDispatcher {
    responses: Mutex<VecDeque<Vec<u8>>>,
    sessions: Mutex<Vec<StreamSession>>,
    requests: Arc<Mutex<Vec<Vec<u8>>>>,
}

struct HangingDispatcher;

#[async_trait]
impl Dispatcher for HangingDispatcher {
    async fn connect_tcp(&self, _session: StreamSession) -> Result<BoxStream, DispatchError> {
        std::future::pending().await
    }

    async fn open_datagram(
        &self,
        _session: DatagramSession,
    ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
        Err(DispatchError::NotAllowed)
    }
}

impl ScriptedDispatcher {
    fn new(responses: impl IntoIterator<Item = Vec<u8>>) -> Self {
        Self {
            responses: Mutex::new(responses.into_iter().collect()),
            sessions: Mutex::new(Vec::new()),
            requests: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn sessions(&self) -> Vec<StreamSession> {
        self.sessions.lock().expect("sessions lock").clone()
    }

    fn requests(&self) -> Vec<Vec<u8>> {
        self.requests.lock().expect("requests lock").clone()
    }
}

#[async_trait]
impl Dispatcher for ScriptedDispatcher {
    async fn connect_tcp(&self, session: StreamSession) -> Result<BoxStream, DispatchError> {
        self.sessions.lock().expect("sessions lock").push(session);
        let response = self
            .responses
            .lock()
            .expect("responses lock")
            .pop_front()
            .ok_or_else(|| DispatchError::Other("no scripted response".to_owned()))?;
        let requests = Arc::clone(&self.requests);
        let (client, mut server) = tokio::io::duplex(128 * 1024);
        tokio::spawn(async move {
            let mut request = Vec::new();
            let mut scratch = [0_u8; 1024];
            loop {
                let read = server.read(&mut scratch).await.expect("read request");
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&scratch[..read]);
                if find_bytes(&request, b"\r\n\r\n").is_some() {
                    break;
                }
            }
            requests.lock().expect("requests lock").push(request);
            server.write_all(&response).await.expect("write response");
            server.shutdown().await.expect("shutdown response");
        });
        Ok(Box::new(client))
    }

    async fn open_datagram(
        &self,
        _session: DatagramSession,
    ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
        Err(DispatchError::NotAllowed)
    }
}

fn request(dispatcher: Arc<dyn Dispatcher>, url: &str, temporary_path: PathBuf) -> DownloadRequest {
    DownloadRequest {
        security: crate::security::SecurityContext::new(),
        dispatcher,
        url: url.to_owned(),
        etag: Some("\"old\"".to_owned()),
        temporary_path,
        timeout: Duration::from_secs(2),
        cancellation: CancellationToken::new(),
        options: HttpOptions::default(),
        progress: None,
    }
}

#[tokio::test]
async fn plaintext_geodata_is_rejected_before_dispatch() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("http.new");
    let dispatcher = Arc::new(ScriptedDispatcher::new([]));
    let error = download(request(
        dispatcher.clone(),
        "http://rules.example.test/geoip.dat",
        path.clone(),
    ))
    .await
    .unwrap_err();
    assert!(matches!(error, DownloadError::HttpsRequired));
    assert!(dispatcher.sessions().is_empty());
    assert!(!path.exists());
}

#[tokio::test]
async fn follows_https_redirect_and_streams_chunked_body_through_raw_proxy() {
    let directory = tempdir().expect("tempdir");
    let temporary_path = directory.path().join("geosite.dat.new");
    let dispatcher = Arc::new(ScriptedDispatcher::new([
            b"HTTP/1.1 302 Found\r\nLocation: https://cdn.example.test/final.dat?version=2\r\nContent-Length: 0\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: identity\r\nETag: \"new\"\r\n\r\n4\r\ngeo-\r\n4\r\ndata\r\n0\r\nX-Checksum: present\r\n\r\n".to_vec(),
        ]));
    let outcome = download_with_connector(
        request(
            dispatcher.clone(),
            "https://rules.example.test/geosite.dat",
            temporary_path.clone(),
        ),
        &PlainHttpsConnector,
    )
    .await
    .expect("download succeeds");

    let expected_sha256: [u8; 32] = Sha256::digest(b"geo-data").into();
    assert_eq!(
        outcome,
        DownloadOutcome::Downloaded {
            etag: Some("\"new\"".to_owned()),
            sha256: expected_sha256,
            size: 8,
            final_url: "https://cdn.example.test/final.dat?version=2".to_owned(),
            subscription_info: None,
        }
    );
    assert_eq!(
        fs::read(&temporary_path).expect("temporary data"),
        b"geo-data"
    );

    let sessions = dispatcher.sessions();
    assert_eq!(sessions.len(), 2);
    assert!(sessions.iter().all(|session| {
        session.inbound == InboundKind::InternalGeoData
            && session.source == SocketAddr::from(([0, 0, 0, 0], 0))
            && session.sniffed_domain.is_none()
    }));
    assert_eq!(
        sessions[0].destination,
        Destination::Domain {
            host: "rules.example.test".to_owned(),
            port: 443,
        }
    );
    assert_eq!(
        sessions[1].destination,
        Destination::Domain {
            host: "cdn.example.test".to_owned(),
            port: 443,
        }
    );

    let requests = dispatcher.requests();
    assert_eq!(requests.len(), 2);
    let first = std::str::from_utf8(&requests[0]).expect("request is ASCII");
    assert!(first.starts_with("GET /geosite.dat HTTP/1.1\r\n"));
    assert!(first.contains("\r\nHost: rules.example.test\r\n"));
    assert!(first.contains("\r\nAccept-Encoding: gzip\r\n"));
    assert!(first.contains("\r\nIf-None-Match: \"old\"\r\n"));
}

#[tokio::test]
async fn not_modified_removes_the_unused_temporary_file() {
    let directory = tempdir().expect("tempdir");
    for version in ["HTTP/1.0", "HTTP/1.1"] {
        let temporary_path = directory.path().join("geoip.dat.new");
        let dispatcher = Arc::new(ScriptedDispatcher::new([format!(
            "{version} 304 Not Modified\r\nETag: \"old\"\r\nSubscription-Userinfo: upload=7\r\n\r\n"
        )
        .into_bytes()]));
        let outcome = download_with_connector(
            request(
                dispatcher,
                "https://rules.example.test/geoip.dat",
                temporary_path.clone(),
            ),
            &PlainHttpsConnector,
        )
        .await
        .expect("conditional request succeeds");
        assert_eq!(
            outcome,
            DownloadOutcome::NotModified {
                subscription_info: Some(SubscriptionInfo {
                    upload: 7,
                    ..Default::default()
                })
            }
        );
        assert!(!temporary_path.exists());
    }
}

#[tokio::test]
async fn supports_content_length_and_eof_delimited_bodies() {
    let directory = tempdir().expect("tempdir");
    for (version, suffix) in [("HTTP/1.0", "1.0"), ("HTTP/1.1", "1.1")] {
        for (name, headers, body, expected) in [
            (
                "length",
                "Content-Length: 5\r\n",
                "12345ignored",
                b"12345".as_slice(),
            ),
            (
                "eof",
                "Connection: close\r\n",
                "eof-body",
                b"eof-body".as_slice(),
            ),
        ] {
            let path = directory.path().join(format!("{name}-{suffix}.new"));
            let dispatcher = Arc::new(ScriptedDispatcher::new([
                    format!("{version} 200 OK\r\n{headers}ETag: \"new\"\r\nSubscription-Userinfo: download=19\r\n\r\n{body}").into_bytes(),
                ]));
            let outcome = download_with_connector(
                request(dispatcher, "https://rules.example.test/file", path.clone()),
                &PlainHttpsConnector,
            )
            .await
            .expect("download body");
            let DownloadOutcome::Downloaded {
                size,
                sha256,
                etag,
                subscription_info,
                ..
            } = outcome
            else {
                panic!("download outcome")
            };
            assert_eq!(size, expected.len() as u64);
            assert_eq!(sha256.as_slice(), Sha256::digest(expected).as_slice());
            assert_eq!(etag.as_deref(), Some("\"new\""));
            assert_eq!(subscription_info.unwrap().download, 19);
            assert_eq!(fs::read(path).expect("downloaded file"), expected);
        }
    }
}

#[tokio::test]
async fn streams_body_beyond_former_file_size_limits() {
    let directory = tempdir().unwrap();
    let temporary_path = directory.path().join("large.new");
    let length = 32 * 1024 * 1024 + 1;
    let mut response = format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n").into_bytes();
    response.resize(response.len() + length, b'x');
    let dispatcher = Arc::new(ScriptedDispatcher::new([response]));
    let mut request = request(
        dispatcher,
        "https://rules.example.test/geoip.dat",
        temporary_path.clone(),
    );
    request.timeout = Duration::from_secs(15);
    let outcome = download_with_connector(request, &PlainHttpsConnector)
        .await
        .unwrap();
    assert!(matches!(outcome, DownloadOutcome::Downloaded { size, .. } if size == length as u64));
    assert_eq!(fs::metadata(temporary_path).unwrap().len(), length as u64);
}

#[tokio::test]
async fn truncated_body_still_removes_partial_file() {
    let directory = tempdir().unwrap();
    let temporary_path = directory.path().join("truncated.new");
    let dispatcher = Arc::new(ScriptedDispatcher::new([
        b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nshort".to_vec(),
    ]));
    let error = download_with_connector(
        request(
            dispatcher,
            "https://rules.example.test/geoip.dat",
            temporary_path.clone(),
        ),
        &PlainHttpsConnector,
    )
    .await
    .unwrap_err();
    assert!(matches!(error, DownloadError::Protocol(_)));
    assert!(!temporary_path.exists());
}

#[tokio::test]
async fn rejects_redirect_to_http_without_dispatching_the_second_hop() {
    let directory = tempdir().expect("tempdir");
    let temporary_path = directory.path().join("redirect.new");
    let dispatcher = Arc::new(ScriptedDispatcher::new([
            b"HTTP/1.1 302 Found\r\nLocation: http://unsafe.example.test/file\r\nContent-Length: 0\r\n\r\n".to_vec(),
        ]));
    let error = download_with_connector(
        request(
            dispatcher.clone(),
            "https://rules.example.test/geoip.dat",
            temporary_path.clone(),
        ),
        &PlainHttpsConnector,
    )
    .await
    .expect_err("HTTP redirect must be rejected");

    assert!(matches!(error, DownloadError::HttpsRequired));
    assert_eq!(dispatcher.sessions().len(), 1);
    assert!(!temporary_path.exists());
}

#[tokio::test]
async fn cancellation_wins_before_proxy_dispatch() {
    let directory = tempdir().expect("tempdir");
    let temporary_path = directory.path().join("cancelled.new");
    let dispatcher = Arc::new(ScriptedDispatcher::new([
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec(),
    ]));
    let request = request(
        dispatcher.clone(),
        "https://rules.example.test/geoip.dat",
        temporary_path.clone(),
    );
    request.cancellation.cancel();
    let error = download_with_connector(request, &PlainHttpsConnector)
        .await
        .expect_err("cancelled request");

    assert!(matches!(error, DownloadError::Cancelled));
    assert!(dispatcher.sessions().is_empty());
    assert!(!temporary_path.exists());
}

#[tokio::test]
async fn timeout_covers_proxy_connection_and_removes_temporary_file() {
    let directory = tempdir().expect("tempdir");
    let temporary_path = directory.path().join("timeout.new");
    let mut request = request(
        Arc::new(HangingDispatcher),
        "https://rules.example.test/geoip.dat",
        temporary_path.clone(),
    );
    request.timeout = Duration::from_millis(10);
    let error = download_with_connector(request, &PlainHttpsConnector)
        .await
        .expect_err("request must time out");

    assert!(matches!(
        error,
        DownloadError::TimedOut(duration)
            if duration == Duration::from_millis(10)
    ));
    assert!(!temporary_path.exists());
}

#[tokio::test]
async fn shared_transport_applies_headers_size_limit_and_drop_cleanup() {
    let root = tempdir().unwrap();
    let dispatcher = Arc::new(ScriptedDispatcher::new([
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndata".to_vec(),
    ]));
    let path = root.path().join("candidate");
    let mut input = request(
        dispatcher.clone(),
        "http://192.0.2.1/provider",
        path.clone(),
    );
    input.etag = None;
    input.options = HttpOptions {
        user_agent: "shared-fixture".into(),
        headers: vec![("X-Fixture".into(), "enabled".into())],
        size_limit: Some(3),
        allow_http: true,
        allow_ip: true,
    };
    assert!(
        download_with_connector(input, &PlainHttpsConnector)
            .await
            .is_err()
    );
    assert!(!path.exists());
    let requests = dispatcher.requests.lock().unwrap();
    let headers = String::from_utf8_lossy(&requests[0]);
    assert!(headers.contains("User-Agent: shared-fixture\r\n"));
    assert!(headers.contains("X-Fixture: enabled\r\n"));
    assert!(!headers.contains("If-None-Match"));
    drop(requests);
    let mut future = Box::pin(download_with_connector(
        request(
            Arc::new(HangingDispatcher),
            "https://rules.example.test/resource",
            path.clone(),
        ),
        &PlainHttpsConnector,
    ));
    assert!(futures_util::poll!(&mut future).is_pending());
    assert!(path.exists());
    drop(future);
    assert!(!path.exists());
}

#[test]
fn parser_rejects_ambiguous_or_unbounded_framing() {
    let both =
        parse_response_head(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked")
            .expect("head parses");
    assert!(matches!(
        body_framing(&both),
        Err(DownloadError::Protocol(_))
    ));

    let length =
        parse_response_head(b"HTTP/1.1 200 OK\r\nContent-Length: 33554433").expect("head parses");
    assert_eq!(
        body_framing(&length).unwrap(),
        BodyFraming::ContentLength(33_554_433)
    );
    assert!(
        parse_response_head(b"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551616").is_err()
    );
}

#[test]
fn url_and_etag_validation_preserve_the_geodata_contract() {
    assert!(matches!(
        parse_resource_url("http://example.test/file"),
        Err(DownloadError::HttpsRequired)
    ));
    assert!(matches!(
        parse_resource_url("https://127.0.0.1/file"),
        Err(DownloadError::DomainRequired)
    ));
    assert!(parse_resource_url("https://user@example.test/file").is_ok());
    assert_eq!(
        parse_resource_url("https://example.test/file#fragment")
            .unwrap()
            .as_str(),
        "https://example.test/file"
    );
    assert!(parse_resource_url("ftp://example.test/file").is_err());
    assert!(matches!(
        validate_etag(Some("\"ok\"\r\nX-Evil: yes")),
        Err(DownloadError::InvalidEtag)
    ));
}

#[test]
fn download_endpoints_use_scheme_specific_ports_and_authorities() {
    for (raw, port, authority) in [
        ("https://example.test/file", 443, "example.test"),
        ("https://example.test:80/file", 80, "example.test:80"),
        ("https://example.test:8443/file", 8443, "example.test:8443"),
    ] {
        let endpoint = DownloadEndpoint::from_url(&parse_resource_url(raw).unwrap()).unwrap();
        assert_eq!(endpoint.port, port);
        assert_eq!(endpoint.authority, authority);
    }
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut writer = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    writer.write_all(bytes).unwrap();
    writer.finish().unwrap()
}

#[tokio::test]
async fn gzip_streams_all_framing_modes_and_limits_the_decoded_content() {
    let directory = tempdir().unwrap();
    let mut compressed = gzip(b"one");
    compressed.extend_from_slice(&gzip(b"two"));
    for framing in ["length", "chunked", "eof"] {
        let body = if framing == "chunked" {
            let mut body = Vec::new();
            for part in compressed.chunks(3) {
                body.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
                body.extend_from_slice(part);
                body.extend_from_slice(b"\r\n");
            }
            body.extend_from_slice(b"0\r\n\r\n");
            body
        } else {
            compressed.clone()
        };
        let head = match framing {
            "length" => format!("Content-Length: {}\r\n", body.len()),
            "chunked" => "Transfer-Encoding: chunked\r\n".into(),
            _ => String::new(),
        };
        let mut response =
            format!("HTTP/1.1 200 OK\r\n{head}Content-Encoding: gzip\r\nETag: \"gzip\"\r\n\r\n")
                .into_bytes();
        response.extend_from_slice(&body);
        let path = directory.path().join(framing);
        let mut input = request(
            Arc::new(ScriptedDispatcher::new([response])),
            "https://subscription.example/file",
            path.clone(),
        );
        input.options.size_limit = Some(6);
        let outcome = download_with_connector(input, &PlainHttpsConnector)
            .await
            .unwrap();
        assert!(
            matches!(outcome,DownloadOutcome::Downloaded{size:6,sha256,..} if sha256.as_slice()==Sha256::digest(b"onetwo").as_slice())
        );
        assert_eq!(fs::read(path).unwrap(), b"onetwo");
    }
}

#[tokio::test]
async fn gzip_corruption_truncation_expansion_and_cancelled_writes_discard_candidates() {
    let directory = tempdir().unwrap();
    let encoded = gzip(&vec![b'x'; 64 * 1024]);
    let mut corrupted = encoded.clone();
    let end = corrupted.len();
    corrupted[end - 8] ^= 1;
    for (index, body, limit) in [
        (0, encoded.clone(), Some(16)),
        (1, corrupted, None),
        (2, encoded[..encoded.len() - 1].to_vec(), None),
        (3, [encoded.as_slice(), b"junk"].concat(), None),
    ] {
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        response.extend_from_slice(&body);
        let path = directory.path().join(index.to_string());
        let mut input = request(
            Arc::new(ScriptedDispatcher::new([response])),
            "https://subscription.example/file",
            path.clone(),
        );
        input.options.size_limit = limit;
        assert!(
            download_with_connector(input, &PlainHttpsConnector)
                .await
                .is_err()
        );
        assert!(!path.exists());
    }
    let path = directory.path().join("cancelled-decoder");
    let cancellation = CancellationToken::new();
    let sink = BodySink::new(
        File::create(path).unwrap(),
        None,
        cancellation.clone(),
        Instant::now() + Duration::from_secs(1),
    );
    let mut decoder = DecodedBody::new(sink, true);
    cancellation.cancel();
    assert!(decoder.write(&encoded).is_err());
}

#[tokio::test]
async fn url_basic_auth_is_percent_decoded_overrides_headers_and_never_crosses_origins() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("basic");
    let dispatcher = Arc::new(ScriptedDispatcher::new([
        b"HTTP/1.1 302 Found\r\nLocation: /same\r\nContent-Length: 0\r\n\r\n".to_vec(),
        b"HTTP/1.1 302 Found\r\nLocation: https://other.example/final\r\nContent-Length: 0\r\n\r\n"
            .to_vec(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec(),
    ]));
    let mut input = request(
        dispatcher.clone(),
        "https://us%40er:pa%3Ass@subscription.example/start",
        path,
    );
    input.options.headers = vec![
        ("Authorization".into(), "Bearer must-be-replaced".into()),
        ("Cookie".into(), "private=fixture".into()),
    ];
    let result = download_with_connector(input, &PlainHttpsConnector)
        .await
        .unwrap();
    assert!(
        matches!(result,DownloadOutcome::Downloaded{final_url,..} if final_url=="https://other.example/final")
    );
    let requests = dispatcher.requests();
    for request in &requests[..2] {
        let text = std::str::from_utf8(request).unwrap();
        assert!(text.contains("Authorization: Basic dXNAZXI6cGE6c3M=\r\n"));
        assert!(!text.contains("must-be-replaced"));
        assert!(!text.contains("%40"));
    }
    let last = std::str::from_utf8(&requests[2]).unwrap();
    assert!(!last.contains("Authorization:"));
    assert!(!last.contains("Cookie:"));
    assert!(parse_resource_url("https://user%GG:secret@subscription.example/file").is_err());
}

#[test]
fn exact_source_identity_preserves_credential_isolation_without_cleartext() {
    let a = "https://user:one@subscription.example/file?token=private";
    let b = "https://user:two@subscription.example/file?token=private";
    let identity = source_identity(a);
    assert_eq!(identity, source_identity(a));
    assert_ne!(identity, source_identity(b));
    assert_eq!(
        source_origin(a).as_deref(),
        Some("https://subscription.example")
    );
    assert_eq!(
        without_credentials(&Url::parse(a).unwrap()),
        "https://subscription.example/file?token=private"
    );
    assert!(!identity.contains("user"));
    assert!(!identity.contains("private"));
    let outcome = DownloadOutcome::Downloaded {
        etag: Some("private-etag".into()),
        sha256: [0; 32],
        size: 1,
        final_url: a.into(),
        subscription_info: None,
    };
    let options = HttpOptions {
        headers: vec![("Authorization".into(), "private-bearer".into())],
        ..Default::default()
    };
    for debug in [format!("{outcome:?}"), format!("{options:?}")] {
        assert!(!debug.contains("private"));
        assert!(!debug.contains("user"));
        assert!(!debug.contains("subscription.example"));
    }
}

#[test]
fn request_identity_binds_effective_headers_and_ua_without_concat_ambiguity() {
    let url = "https://subscription.example/file";
    let options = HttpOptions {
        headers: vec![
            ("Cookie".into(), "a=1".into()),
            ("Authorization".into(), "Bearer first".into()),
        ],
        user_agent: "fixture-first".into(),
        ..Default::default()
    };
    let first = request_identity(url, &options).unwrap();
    let mut reordered = options.clone();
    reordered.headers.reverse();
    reordered.headers[0].0.make_ascii_lowercase();
    assert_eq!(first, request_identity(url, &reordered).unwrap());
    for (headers, user_agent) in [
        (
            vec![
                ("Cookie".into(), "a=2".into()),
                ("Authorization".into(), "Bearer first".into()),
            ],
            options.user_agent.clone(),
        ),
        (options.headers.clone(), "fixture-second".into()),
        (
            vec![
                ("Cookie".into(), "a=1".into()),
                ("Authorization".into(), "Bearer second".into()),
            ],
            options.user_agent.clone(),
        ),
    ] {
        let changed = HttpOptions {
            headers,
            user_agent,
            ..Default::default()
        };
        assert_ne!(first, request_identity(url, &changed).unwrap());
    }
    let explicit = HttpOptions {
        headers: vec![
            ("User-Agent".into(), "explicit".into()),
            ("Authorization".into(), "unused".into()),
        ],
        ..Default::default()
    };
    let mut changed = explicit.clone();
    changed.user_agent = "unused-global-ua".into();
    changed.headers[1].1 = "also-unused".into();
    assert_eq!(
        request_identity("https://user:pass@subscription.example/file", &explicit).unwrap(),
        request_identity("https://user:pass@subscription.example/file", &changed).unwrap()
    );
    assert_ne!(first, source_identity(url));
    assert!(!first.contains("Bearer"));
    assert!(!first.contains("first"));
}

#[tokio::test]
async fn default_user_agent_matches_global_ua_and_allows_header_override() {
    let expected_default = concat!(
        "clash.meta/",
        env!("CARGO_PKG_VERSION"),
        " mihomo/",
        env!("CARGO_PKG_VERSION"),
        " vole/",
        env!("CARGO_PKG_VERSION"),
    );
    assert_eq!(crate::config::default_global_ua(), expected_default);
    assert_eq!(HttpOptions::default().user_agent, expected_default);

    let root = tempdir().unwrap();

    let default_dispatcher = Arc::new(ScriptedDispatcher::new([
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
    ]));
    let default_path = root.path().join("default-ua.new");
    let default_outcome = download_with_connector(
        request(
            default_dispatcher.clone(),
            "https://rules.example.test/geosite.dat",
            default_path,
        ),
        &PlainHttpsConnector,
    )
    .await
    .expect("default UA download succeeds");
    assert!(matches!(
        default_outcome,
        DownloadOutcome::Downloaded { .. }
    ));
    let default_requests = default_dispatcher.requests();
    let default_req = std::str::from_utf8(&default_requests[0]).unwrap();
    assert!(default_req.contains(&format!("\r\nUser-Agent: {expected_default}\r\n")));

    let override_dispatcher = Arc::new(ScriptedDispatcher::new([
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
    ]));
    let override_path = root.path().join("override-ua.new");
    let mut override_input = request(
        override_dispatcher.clone(),
        "https://sub.example.test/provider.yaml",
        override_path,
    );
    override_input.options = HttpOptions {
        user_agent: "custom-global-ua/2.0".into(),
        headers: vec![("User-Agent".into(), "provider-explicit-ua/3.0".into())],
        ..HttpOptions::default()
    };
    let override_outcome = download_with_connector(override_input, &PlainHttpsConnector)
        .await
        .expect("override UA download succeeds");
    assert!(matches!(
        override_outcome,
        DownloadOutcome::Downloaded { .. }
    ));
    let override_requests = override_dispatcher.requests();
    let override_req = std::str::from_utf8(&override_requests[0]).unwrap();
    assert!(override_req.contains("\r\nUser-Agent: provider-explicit-ua/3.0\r\n"));
    assert!(!override_req.contains("custom-global-ua/2.0"));
    assert!(!override_req.contains(&expected_default));
}
