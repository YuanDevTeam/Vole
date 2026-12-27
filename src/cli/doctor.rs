//! Live Controller diagnostics (`vole doctor`) over HTTP/1.1 (TCP or Unix socket).

use std::{
    ffi::OsString,
    future::Future,
    io::{self, Write},
    net::SocketAddr,
    path::PathBuf,
    time::Duration,
};

use serde_json::{Map, Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use url::Url;
use zeroize::Zeroizing;

use super::{
    ErrorFormat, ParsedSubcommand, detect_error_format, flag_parts, next_utf8_flag_value,
    parse_error_format, parse_help_flag, write_cli_error, write_usage_error_formatted,
};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RESPONSE_HEADER_BYTES: usize = 32 * 1024;
const MAX_RESPONSE_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_CONNECTIONS_SAMPLE: usize = 32;
const MAX_TOP_RULE_HITS: usize = 20;
const DEFAULT_LOG_LIMIT: usize = 256;
const MAX_LOG_LIMIT: usize = 512;

pub(super) const DOCTOR_USAGE: &str = concat!(
    "Usage: vole doctor --controller <url-or-unix-path> [options]\n",
    "\n",
    "Options:\n",
    "  --controller <target>         Controller address (http://host:port, host:port, or unix:///path)\n",
    "  --secret <token>              Optional Controller Bearer authentication token\n",
    "  --log-level <level>           Log query level: debug|info|warning|error (default: info)\n",
    "  --log-limit <n>               Maximum log records to fetch (0-512, default: 256)\n",
    "  --error-format <text|json>    Error output format on stderr (default: text)\n",
    "  -h, --help                    Print this help\n",
);

#[derive(Debug, Clone, PartialEq, Eq)]
enum DoctorTarget {
    Http {
        display: String,
        host_header: String,
        addr: String,
    },
    #[cfg(unix)]
    Unix { display: String, path: PathBuf },
}

impl DoctorTarget {
    fn parse(raw: &str) -> Result<Self, &'static str> {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed
                .bytes()
                .any(|b| b == 0 || b == b'\r' || b == b'\n' || b.is_ascii_control())
        {
            return Err("invalid --controller value");
        }

        if let Some(rest) = trimmed.strip_prefix("unix://") {
            return Self::parse_unix(rest);
        }
        if trimmed.starts_with('/') {
            return Self::parse_unix(trimmed);
        }

        if let Some(scheme_end) = trimmed.find("://") {
            let scheme = &trimmed[..scheme_end];
            if !scheme.eq_ignore_ascii_case("http") {
                return Err("--controller only supports http://, host:port, or Unix socket paths");
            }
        }

        let url_str = if trimmed.contains("://") {
            trimmed.to_owned()
        } else {
            format!("http://{trimmed}")
        };
        let parsed = Url::parse(&url_str).map_err(|_| "invalid --controller URL")?;
        if parsed.scheme() != "http"
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
            || !matches!(parsed.path(), "" | "/")
        {
            return Err("invalid --controller HTTP address");
        }
        let host = parsed.host_str().ok_or("missing host in --controller")?;
        let port = parsed
            .port()
            .filter(|port| *port > 0)
            .ok_or("missing or invalid port in --controller")?;
        let host_port = format!("{host}:{port}");
        let addr = if let Ok(sock) = host_port.parse::<SocketAddr>() {
            sock.to_string()
        } else {
            host_port.clone()
        };
        Ok(Self::Http {
            display: format!("http://{host_port}"),
            host_header: host_port,
            addr,
        })
    }

    #[cfg(unix)]
    fn parse_unix(path: &str) -> Result<Self, &'static str> {
        if path.is_empty() || path.as_bytes().contains(&0) {
            return Err("invalid Unix socket path for --controller");
        }
        Ok(Self::Unix {
            display: format!("unix://{path}"),
            path: PathBuf::from(path),
        })
    }

    #[cfg(not(unix))]
    fn parse_unix(_path: &str) -> Result<Self, &'static str> {
        Err("Unix socket --controller requires a Unix platform")
    }

    fn display(&self) -> &str {
        match self {
            Self::Http { display, .. } => display,
            #[cfg(unix)]
            Self::Unix { display, .. } => display,
        }
    }

    fn host_header(&self) -> &str {
        match self {
            Self::Http { host_header, .. } => host_header,
            #[cfg(unix)]
            Self::Unix { .. } => "localhost",
        }
    }
}

struct DoctorFlags {
    target: DoctorTarget,
    secret: Option<Zeroizing<String>>,
    log_level: &'static str,
    log_limit: usize,
    error_format: ErrorFormat,
}

fn parse_doctor_flags(args: Vec<OsString>) -> Result<ParsedSubcommand<DoctorFlags>, &'static str> {
    let mut iter = args.into_iter();
    let mut target = None;
    let mut secret = None;
    let mut log_level: &'static str = "info";
    let mut log_limit = DEFAULT_LOG_LIMIT;
    let mut error_format = ErrorFormat::Text;

    while let Some(arg) = iter.next() {
        let Some((flag, inline)) = flag_parts(&arg).map_err(|e| e.0)? else {
            return Err("unexpected positional argument");
        };
        match flag {
            b"h" | b"help" => {
                if parse_help_flag(inline)? {
                    return Ok(ParsedSubcommand::Help);
                }
                return Err("invalid --help value");
            }
            b"controller" => {
                let value = next_utf8_flag_value(
                    inline,
                    &mut iter,
                    "missing value for --controller",
                    "--controller requires UTF-8",
                )?;
                target = Some(DoctorTarget::parse(&value)?);
            }
            b"secret" => {
                let value = next_utf8_flag_value(
                    inline,
                    &mut iter,
                    "missing value for --secret",
                    "--secret requires UTF-8",
                )?;
                secret = Some(Zeroizing::new(value));
                drop(Zeroizing::new(arg.into_encoded_bytes()));
            }
            b"log-level" => {
                let value = next_utf8_flag_value(
                    inline,
                    &mut iter,
                    "missing value for --log-level",
                    "--log-level requires UTF-8",
                )?
                .to_ascii_lowercase();
                log_level = match value.as_str() {
                    "debug" => "debug",
                    "info" => "info",
                    "warning" | "warn" => "warning",
                    "error" => "error",
                    _ => return Err("--log-level must be debug, info, warning, or error"),
                };
            }
            b"log-limit" => {
                let value = next_utf8_flag_value(
                    inline,
                    &mut iter,
                    "missing value for --log-limit",
                    "--log-limit requires UTF-8",
                )?;
                log_limit = value
                    .parse::<usize>()
                    .ok()
                    .filter(|n| *n <= MAX_LOG_LIMIT)
                    .ok_or("--log-limit must be an integer between 0 and 512")?;
            }
            b"error-format" => {
                let value = next_utf8_flag_value(
                    inline,
                    &mut iter,
                    "missing value for --error-format",
                    "--error-format requires UTF-8",
                )?;
                error_format = parse_error_format(&value)?;
            }
            _ => return Err("unknown option"),
        }
    }

    let target = target.ok_or("missing required --controller")?;
    Ok(ParsedSubcommand::Flags(DoctorFlags {
        target,
        secret,
        log_level,
        log_limit,
        error_format,
    }))
}

#[derive(Debug)]
struct DoctorError {
    code: &'static str,
    message: String,
    body_limit_exceeded: bool,
}

impl DoctorError {
    fn unreachable(message: impl Into<String>) -> Self {
        Self {
            code: "controller_unreachable",
            message: message.into(),
            body_limit_exceeded: false,
        }
    }

    fn auth(message: impl Into<String>) -> Self {
        Self {
            code: "controller_auth_error",
            message: message.into(),
            body_limit_exceeded: false,
        }
    }

    fn protocol(message: impl Into<String>) -> Self {
        Self {
            code: "controller_error",
            message: message.into(),
            body_limit_exceeded: false,
        }
    }

    fn body_limit(message: impl Into<String>) -> Self {
        Self {
            code: "controller_error",
            message: message.into(),
            body_limit_exceeded: true,
        }
    }
}

enum EndpointResult {
    Json(Value),
    Unavailable,
    Omitted(&'static str),
}

impl EndpointResult {
    fn into_value(self) -> Value {
        self.map_into_value(|value| value)
    }

    fn map_into_value(self, transform: impl FnOnce(Value) -> Value) -> Value {
        match self {
            Self::Json(value) => transform(value),
            Self::Unavailable => Value::Null,
            Self::Omitted(reason) => json!({
                "omitted": true,
                "reason": reason,
            }),
        }
    }
}

struct HttpResponse {
    status: u16,
    body: Vec<u8>,
}

async fn send_http_get<S>(
    mut stream: S,
    host_header: &str,
    path: &str,
    secret: Option<&str>,
) -> Result<HttpResponse, DoctorError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut request = Zeroizing::new(Vec::with_capacity(
        128 + path.len() + host_header.len() + secret.map_or(0, str::len),
    ));
    let _ = write!(
        &mut *request,
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\nAccept: application/json\r\n"
    );
    if let Some(token) = secret.filter(|s| !s.is_empty()) {
        let _ = write!(&mut *request, "Authorization: Bearer {token}\r\n");
    }
    request.extend_from_slice(b"\r\n");

    stream.write_all(&request).await.map_err(|err| {
        DoctorError::unreachable(format!("controller write failed ({:?})", err.kind()))
    })?;
    stream.flush().await.map_err(|err| {
        DoctorError::unreachable(format!("controller flush failed ({:?})", err.kind()))
    })?;
    drop(request);

    let mut buffer = Vec::with_capacity(4096);
    let mut temp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buffer) {
            break pos;
        }
        if buffer.len() >= MAX_RESPONSE_HEADER_BYTES {
            return Err(DoctorError::protocol(format!(
                "controller response headers exceeded limit for {path}"
            )));
        }
        let read = stream.read(&mut temp).await.map_err(|err| {
            DoctorError::unreachable(format!("controller read failed ({:?})", err.kind()))
        })?;
        if read == 0 {
            return Err(DoctorError::protocol(format!(
                "controller closed connection before response headers for {path}"
            )));
        }
        buffer.extend_from_slice(&temp[..read]);
    };

    let header_bytes = &buffer[..header_end];
    let remainder = &buffer[header_end + 4..];
    let (status, content_length, chunked) = parse_response_head(header_bytes, path)?;

    let body = if matches!(status, 204 | 304) {
        Vec::new()
    } else if chunked {
        read_chunked_body(&mut stream, remainder, path).await?
    } else if let Some(expected_len) = content_length {
        if expected_len > MAX_RESPONSE_BODY_BYTES {
            return Err(DoctorError::body_limit(format!(
                "controller response body exceeded limit for {path}"
            )));
        }
        let mut body = Vec::with_capacity(expected_len);
        let take = remainder.len().min(expected_len);
        body.extend_from_slice(&remainder[..take]);
        while body.len() < expected_len {
            let remaining = expected_len - body.len();
            let chunk_cap = temp.len().min(remaining);
            let read = stream.read(&mut temp[..chunk_cap]).await.map_err(|err| {
                DoctorError::unreachable(format!("controller body read failed ({:?})", err.kind()))
            })?;
            if read == 0 {
                return Err(DoctorError::protocol(format!(
                    "truncated controller response body for {path}"
                )));
            }
            body.extend_from_slice(&temp[..read]);
        }
        body
    } else {
        if remainder.len() > MAX_RESPONSE_BODY_BYTES {
            return Err(DoctorError::body_limit(format!(
                "controller response body exceeded limit for {path}"
            )));
        }
        let mut body = remainder.to_vec();
        loop {
            let read = stream.read(&mut temp).await.map_err(|err| {
                DoctorError::unreachable(format!("controller body read failed ({:?})", err.kind()))
            })?;
            if read == 0 {
                break;
            }
            if body.len().saturating_add(read) > MAX_RESPONSE_BODY_BYTES {
                return Err(DoctorError::body_limit(format!(
                    "controller response body exceeded limit for {path}"
                )));
            }
            body.extend_from_slice(&temp[..read]);
        }
        body
    };

    Ok(HttpResponse { status, body })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|window| window == b"\r\n\r\n")
}

fn parse_response_head(
    header_bytes: &[u8],
    path: &str,
) -> Result<(u16, Option<usize>, bool), DoctorError> {
    let head = std::str::from_utf8(header_bytes).map_err(|_| {
        DoctorError::protocol(format!("non-UTF-8 controller response headers for {path}"))
    })?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or_else(|| {
        DoctorError::protocol(format!("empty controller response status line for {path}"))
    })?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return Err(DoctorError::protocol(format!(
            "unsupported HTTP response version from controller for {path}"
        )));
    }
    let status = parts
        .next()
        .and_then(|code| code.parse::<u16>().ok())
        .filter(|code| (100..=599).contains(code))
        .ok_or_else(|| {
            DoctorError::protocol(format!(
                "invalid HTTP status code from controller for {path}"
            ))
        })?;

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            if let Ok(len) = value.parse::<usize>() {
                content_length = Some(len);
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
        {
            chunked = true;
        }
    }
    Ok((status, content_length, chunked))
}

async fn read_chunked_body<S>(
    stream: &mut S,
    initial: &[u8],
    path: &str,
) -> Result<Vec<u8>, DoctorError>
where
    S: AsyncRead + Unpin,
{
    let mut raw = initial.to_vec();
    let mut cursor = 0usize;
    let mut out = Vec::new();
    let mut temp = [0u8; 4096];

    loop {
        let line_end = loop {
            if let Some(rel) = raw[cursor..].windows(2).position(|w| w == b"\r\n") {
                break cursor + rel;
            }
            let read = stream.read(&mut temp).await.map_err(|err| {
                DoctorError::unreachable(format!("controller chunk read failed ({:?})", err.kind()))
            })?;
            if read == 0 {
                return Err(DoctorError::protocol(format!(
                    "truncated chunked response from controller for {path}"
                )));
            }
            if raw.len().saturating_add(read) > MAX_RESPONSE_BODY_BYTES + MAX_RESPONSE_HEADER_BYTES
            {
                return Err(DoctorError::body_limit(format!(
                    "controller chunked response exceeded limit for {path}"
                )));
            }
            raw.extend_from_slice(&temp[..read]);
        };

        let size_line = std::str::from_utf8(&raw[cursor..line_end]).map_err(|_| {
            DoctorError::protocol(format!("invalid chunk header from controller for {path}"))
        })?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(size_hex, 16).map_err(|_| {
            DoctorError::protocol(format!("invalid chunk size from controller for {path}"))
        })?;
        cursor = line_end + 2;

        if chunk_size == 0 {
            break;
        }
        if out.len().saturating_add(chunk_size) > MAX_RESPONSE_BODY_BYTES {
            return Err(DoctorError::body_limit(format!(
                "controller response body exceeded limit for {path}"
            )));
        }

        let needed = cursor
            .checked_add(chunk_size)
            .and_then(|v| v.checked_add(2))
            .ok_or_else(|| DoctorError::protocol(format!("chunk size overflow for {path}")))?;
        while raw.len() < needed {
            let read = stream.read(&mut temp).await.map_err(|err| {
                DoctorError::unreachable(format!(
                    "controller chunk body read failed ({:?})",
                    err.kind()
                ))
            })?;
            if read == 0 {
                return Err(DoctorError::protocol(format!(
                    "truncated chunk payload from controller for {path}"
                )));
            }
            if raw.len().saturating_add(read) > MAX_RESPONSE_BODY_BYTES + MAX_RESPONSE_HEADER_BYTES
            {
                return Err(DoctorError::body_limit(format!(
                    "controller chunked response exceeded limit for {path}"
                )));
            }
            raw.extend_from_slice(&temp[..read]);
        }

        out.extend_from_slice(&raw[cursor..cursor + chunk_size]);
        if &raw[cursor + chunk_size..cursor + chunk_size + 2] != b"\r\n" {
            return Err(DoctorError::protocol(format!(
                "malformed chunk terminator from controller for {path}"
            )));
        }
        cursor = needed;
    }

    Ok(out)
}

async fn query_endpoint<S, F, Fut>(
    connect: &F,
    host_header: &str,
    path: &str,
    secret: Option<&str>,
    required: bool,
    request_timeout: Duration,
) -> Result<EndpointResult, DoctorError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Fn() -> Fut,
    Fut: Future<Output = io::Result<S>>,
{
    let response = match tokio::time::timeout(request_timeout, async {
        let stream = connect().await.map_err(|err| {
            DoctorError::unreachable(format!(
                "failed to connect to controller ({:?})",
                err.kind()
            ))
        })?;
        send_http_get(stream, host_header, path, secret).await
    })
    .await
    {
        Ok(Ok(response)) => response,
        Ok(Err(error)) if !required && error.body_limit_exceeded => {
            return Ok(EndpointResult::Omitted("response_body_limit_exceeded"));
        }
        Ok(Err(error)) => return Err(error),
        Err(_) => {
            return Err(DoctorError::unreachable(format!(
                "controller request timed out for {path}"
            )));
        }
    };

    match response.status {
        200 => {
            let parsed: Value = serde_json::from_slice(&response.body).map_err(|_| {
                DoctorError::protocol(format!("controller returned invalid JSON for {path}"))
            })?;
            Ok(EndpointResult::Json(parsed))
        }
        401 | 403 => Err(DoctorError::auth(format!(
            "controller rejected authentication for {path} (HTTP {})",
            response.status
        ))),
        404 if !required => Ok(EndpointResult::Unavailable),
        500..=599 if !required => Ok(EndpointResult::Unavailable),
        status => Err(DoctorError::protocol(format!(
            "controller returned HTTP {status} for {path}"
        ))),
    }
}

fn summarize_connections(raw: Value) -> Value {
    let upload_total = raw.get("uploadTotal").cloned().unwrap_or(json!(0));
    let download_total = raw.get("downloadTotal").cloned().unwrap_or(json!(0));
    let memory = raw.get("memory").cloned().unwrap_or(Value::Null);
    let errors = raw
        .get("errors")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let all_connections = raw
        .get("connections")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let active_count = all_connections.len();
    let sample: Vec<Value> = all_connections
        .iter()
        .take(MAX_CONNECTIONS_SAMPLE)
        .cloned()
        .collect();
    json!({
        "uploadTotal": upload_total,
        "downloadTotal": download_total,
        "memory": memory,
        "activeCount": active_count,
        "errors": errors,
        "connections": sample,
    })
}

fn summarize_rules(raw: Value) -> Value {
    let rules = raw
        .get("rules")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let total_count = rules.len();
    let mut hits: Vec<(u64, usize, Value)> = rules
        .iter()
        .enumerate()
        .filter_map(|(pos, rule)| {
            let extra = rule.get("extra");
            let hit_count = extra
                .and_then(|e| e.get("hitCount"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if hit_count == 0 {
                return None;
            }
            let index = rule
                .get("index")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(pos);
            let mut item = Map::new();
            item.insert("index".into(), json!(index));
            item.insert(
                "type".into(),
                rule.get("type").cloned().unwrap_or(Value::Null),
            );
            item.insert(
                "payload".into(),
                rule.get("payload").cloned().unwrap_or(Value::Null),
            );
            item.insert(
                "proxy".into(),
                rule.get("proxy").cloned().unwrap_or(Value::Null),
            );
            item.insert("hitCount".into(), json!(hit_count));
            if let Some(hit_at) = extra.and_then(|e| e.get("hitAt")) {
                item.insert("hitAt".into(), hit_at.clone());
            }
            if let Some(disabled) = extra.and_then(|e| e.get("disabled")) {
                item.insert("disabled".into(), disabled.clone());
            }
            Some((hit_count, index, Value::Object(item)))
        })
        .collect();
    hits.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let top_hits: Vec<Value> = hits
        .into_iter()
        .take(MAX_TOP_RULE_HITS)
        .map(|(_, _, item)| item)
        .collect();
    json!({
        "totalCount": total_count,
        "topHits": top_hits,
    })
}

fn summarize_proxy_groups(raw: Value) -> Value {
    let Some(proxies) = raw.get("proxies").and_then(Value::as_object) else {
        return Value::Array(Vec::new());
    };
    let mut groups: Vec<(String, Value)> = Vec::new();
    for (key, entry) in proxies {
        let Some(all) = entry.get("all").and_then(Value::as_array) else {
            continue;
        };
        let name = entry
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or(key.as_str())
            .to_owned();
        let kind = entry.get("type").cloned().unwrap_or(Value::Null);
        let now = entry.get("now").cloned().unwrap_or(Value::Null);
        let fixed = entry.get("fixed").cloned().unwrap_or(Value::Null);
        let item = json!({
            "name": name,
            "type": kind,
            "now": now,
            "fixed": fixed,
            "memberCount": all.len(),
        });
        groups.push((name, item));
    }
    groups.sort_by(|a, b| a.0.cmp(&b.0));
    Value::Array(groups.into_iter().map(|(_, item)| item).collect())
}

fn unwrap_providers_map(raw: Value) -> Value {
    raw.get("providers").cloned().unwrap_or(raw)
}

fn format_utc_millis_now() -> String {
    let now = time::OffsetDateTime::now_utc();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
        now.millisecond(),
    )
}

async fn collect_report_with_connector<S, F, Fut>(
    controller_display: &str,
    host_header: &str,
    secret: Option<&str>,
    log_level: &str,
    log_limit: usize,
    request_timeout: Duration,
    connect: F,
) -> Result<Value, DoctorError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Fn() -> Fut,
    Fut: Future<Output = io::Result<S>>,
{
    let version = query_endpoint(
        &connect,
        host_header,
        "/version",
        secret,
        true,
        request_timeout,
    )
    .await?
    .into_value();
    let configs = query_endpoint(
        &connect,
        host_header,
        "/configs",
        secret,
        true,
        request_timeout,
    )
    .await?
    .into_value();
    let memory = query_endpoint(
        &connect,
        host_header,
        "/memory",
        secret,
        false,
        request_timeout,
    )
    .await?
    .into_value();
    let connections = query_endpoint(
        &connect,
        host_header,
        "/connections",
        secret,
        false,
        request_timeout,
    )
    .await?
    .map_into_value(summarize_connections);
    let rules = query_endpoint(
        &connect,
        host_header,
        "/rules",
        secret,
        false,
        request_timeout,
    )
    .await?
    .map_into_value(summarize_rules);
    let proxy_groups = query_endpoint(
        &connect,
        host_header,
        "/proxies",
        secret,
        false,
        request_timeout,
    )
    .await?
    .map_into_value(summarize_proxy_groups);
    let proxy_providers = query_endpoint(
        &connect,
        host_header,
        "/providers/proxies",
        secret,
        false,
        request_timeout,
    )
    .await?
    .map_into_value(unwrap_providers_map);
    let rule_providers = query_endpoint(
        &connect,
        host_header,
        "/providers/rules",
        secret,
        false,
        request_timeout,
    )
    .await?
    .map_into_value(unwrap_providers_map);
    let geo = query_endpoint(
        &connect,
        host_header,
        "/configs/geo",
        secret,
        false,
        request_timeout,
    )
    .await?
    .into_value();
    let logs_path = format!("/logs?level={log_level}&limit={log_limit}&format=structured");
    let logs = query_endpoint(
        &connect,
        host_header,
        &logs_path,
        secret,
        false,
        request_timeout,
    )
    .await?
    .into_value();

    Ok(json!({
        "schema": "vole-doctor-v1",
        "collectedAt": format_utc_millis_now(),
        "controller": controller_display,
        "version": version,
        "configs": configs,
        "memory": memory,
        "connections": connections,
        "rules": rules,
        "proxyGroups": proxy_groups,
        "providers": {
            "proxies": proxy_providers,
            "rules": rule_providers,
        },
        "geo": geo,
        "logs": logs,
    }))
}

async fn collect_report(flags: &DoctorFlags) -> Result<Value, DoctorError> {
    let display = flags.target.display();
    let host_header = flags.target.host_header();
    let secret = flags.secret.as_deref().map(String::as_str);
    match &flags.target {
        DoctorTarget::Http { addr, .. } => {
            let addr = addr.clone();
            collect_report_with_connector(
                display,
                host_header,
                secret,
                flags.log_level,
                flags.log_limit,
                REQUEST_TIMEOUT,
                || {
                    let addr = addr.clone();
                    async move { tokio::net::TcpStream::connect(&addr).await }
                },
            )
            .await
        }
        #[cfg(unix)]
        DoctorTarget::Unix { path, .. } => {
            let path = path.clone();
            collect_report_with_connector(
                display,
                host_header,
                secret,
                flags.log_level,
                flags.log_limit,
                REQUEST_TIMEOUT,
                || {
                    let path = path.clone();
                    async move { tokio::net::UnixStream::connect(&path).await }
                },
            )
            .await
        }
    }
}

pub(super) fn run_doctor_subcommand(
    args: Vec<OsString>,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> io::Result<u8> {
    let hinted_format = detect_error_format(&args);
    let opts = match parse_doctor_flags(args) {
        Ok(ParsedSubcommand::Help) => {
            output.write_all(DOCTOR_USAGE.as_bytes())?;
            return Ok(0);
        }
        Ok(ParsedSubcommand::Flags(opts)) => opts,
        Err(message) => {
            return write_usage_error_formatted(
                hinted_format,
                diagnostics,
                Some(message),
                DOCTOR_USAGE,
            );
        }
    };

    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            write_cli_error(
                opts.error_format,
                diagnostics,
                "internal_error",
                &format!("failed to initialize async runtime ({:?})", error.kind()),
            )?;
            return Ok(1);
        }
    };

    match runtime.block_on(collect_report(&opts)) {
        Ok(report) => {
            serde_json::to_writer(&mut *output, &report).map_err(io::Error::other)?;
            writeln!(output)?;
            Ok(0)
        }
        Err(error) => {
            write_cli_error(opts.error_format, diagnostics, error.code, &error.message)?;
            Ok(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::DuplexStream;

    async fn mock_controller_handle(
        mut stream: DuplexStream,
        expected_secret: Option<&str>,
        routes: Arc<dyn Fn(&str) -> (u16, String, bool) + Send + Sync>,
    ) {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            if find_header_end(&buf).is_some() {
                break;
            }
            let n = match stream.read(&mut tmp).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            buf.extend_from_slice(&tmp[..n]);
        }
        let text = String::from_utf8_lossy(&buf);
        let mut lines = text.split("\r\n");
        let req_line = lines.next().unwrap_or("");
        let path = req_line.split_whitespace().nth(1).unwrap_or("/");
        if let Some(secret) = expected_secret {
            let expected_header = format!("authorization: bearer {secret}");
            let authed = lines.any(|line| line.to_ascii_lowercase() == expected_header);
            if !authed {
                let body = r#"{"message":"Unauthorized"}"#;
                let resp = format!(
                    "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
                return;
            }
        }
        let (status, body, chunked) = routes(path);
        let reason = match status {
            200 => "OK",
            401 => "Unauthorized",
            404 => "Not Found",
            500 => "Internal Server Error",
            _ => "Status",
        };
        let response = if chunked {
            format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
                body.len()
            )
        } else {
            format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        };
        let _ = stream.write_all(response.as_bytes()).await;
        let _ = stream.shutdown().await;
    }

    #[test]
    fn parses_http_bare_host_and_unix_targets() {
        assert_eq!(
            DoctorTarget::parse("http://127.0.0.1:9090").unwrap(),
            DoctorTarget::Http {
                display: "http://127.0.0.1:9090".into(),
                host_header: "127.0.0.1:9090".into(),
                addr: "127.0.0.1:9090".into(),
            }
        );
        assert_eq!(
            DoctorTarget::parse("127.0.0.1:9090").unwrap(),
            DoctorTarget::Http {
                display: "http://127.0.0.1:9090".into(),
                host_header: "127.0.0.1:9090".into(),
                addr: "127.0.0.1:9090".into(),
            }
        );
        assert_eq!(
            DoctorTarget::parse("[::1]:9090").unwrap().display(),
            "http://[::1]:9090"
        );
        assert_eq!(
            DoctorTarget::parse("http://localhost:9090/")
                .unwrap()
                .display(),
            "http://localhost:9090"
        );
        #[cfg(unix)]
        {
            assert_eq!(
                DoctorTarget::parse("unix:///run/vole.sock").unwrap(),
                DoctorTarget::Unix {
                    display: "unix:///run/vole.sock".into(),
                    path: PathBuf::from("/run/vole.sock"),
                }
            );
            assert_eq!(
                DoctorTarget::parse("/tmp/vole.sock").unwrap(),
                DoctorTarget::Unix {
                    display: "unix:///tmp/vole.sock".into(),
                    path: PathBuf::from("/tmp/vole.sock"),
                }
            );
        }
        for invalid in [
            "",
            "https://127.0.0.1:9443",
            "http://127.0.0.1",
            "http://127.0.0.1:0",
            "http://user:pass@127.0.0.1:9090",
            "http://127.0.0.1:9090/extra",
            "unix://",
        ] {
            assert!(
                DoctorTarget::parse(invalid).is_err(),
                "expected invalid target: {invalid}"
            );
        }
    }

    #[tokio::test]
    async fn duplex_mock_controller_collects_summarized_vole_doctor_v1_report() {
        let seen_paths = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_for_route = seen_paths.clone();
        let routes: Arc<dyn Fn(&str) -> (u16, String, bool) + Send + Sync> = Arc::new(
            move |path: &str| {
                seen_for_route.lock().unwrap().push(path.to_owned());
                match path {
                    "/version" => (
                        200,
                        json!({"meta": false, "version": "1.19.36"}).to_string(),
                        false,
                    ),
                    "/configs" => (
                        200,
                        json!({"mode": "rule", "log-level": "info", "mixed-port": 7890}).to_string(),
                        true, // verify chunked transfer encoding too
                    ),
                    "/memory" => (200, json!({"inuse": 65536, "oslimit": null}).to_string(), false),
                    "/connections" => {
                        let conns: Vec<Value> = (0..40)
                            .map(|i| json!({"id": format!("conn-{i}"), "upload": i, "download": i * 2}))
                            .collect();
                        (
                            200,
                            json!({
                                "uploadTotal": 1024,
                                "downloadTotal": 4096,
                                "memory": 65536,
                                "connections": conns,
                                "errors": [{"id": "err-1", "error": "dial_timeout"}],
                            })
                            .to_string(),
                            false,
                        )
                    }
                    "/rules" => {
                        let rules: Vec<Value> = (0..30)
                            .map(|i| {
                                json!({
                                    "index": i,
                                    "type": "DomainSuffix",
                                    "payload": format!("r{i}.example"),
                                    "proxy": "PROXY",
                                    "size": -1,
                                    "extra": {
                                        "disabled": i == 0,
                                        "hitCount": if i < 5 { 0 } else { (i as u64) * 10 },
                                        "hitAt": if i < 5 { Value::Null } else { json!("2026-12-26T04:00:00Z") },
                                    }
                                })
                            })
                            .collect();
                        (200, json!({"rules": rules}).to_string(), false)
                    }
                    "/proxies" => (
                        200,
                        json!({
                            "proxies": {
                                "Edge-A": {"name": "Edge-A", "type": "Shadowsocks", "alive": true, "history": []},
                                "PROXY": {"name": "PROXY", "type": "Selector", "all": ["AUTO", "Edge-A", "DIRECT"], "now": "AUTO", "hidden": false, "icon": ""},
                                "AUTO": {"name": "AUTO", "type": "URLTest", "all": ["Edge-A"], "now": "Edge-A", "fixed": "Edge-A", "hidden": false, "icon": ""},
                                "LB": {"name": "LB", "type": "LoadBalance", "all": ["Edge-A", "DIRECT"], "hidden": false, "icon": ""}
                            }
                        })
                        .to_string(),
                        false,
                    ),
                    "/providers/proxies" => (
                        200,
                        json!({"providers": {"sub": {"name": "sub", "available": true, "count": 3}}})
                            .to_string(),
                        false,
                    ),
                    "/providers/rules" => (404, r#"{"message":"Resource not found"}"#.into(), false),
                    "/configs/geo" => (
                        200,
                        json!({"geosite": {"required": true, "available": true}}).to_string(),
                        false,
                    ),
                    "/logs?level=warning&limit=100&format=structured" => (
                        200,
                        json!({
                            "latestSeq": 9,
                            "earliestSeq": 1,
                            "level": "warning",
                            "records": [{"seq": 9, "level": "warn", "target": "vole::dns", "message": "timeout", "fields": {}}]
                        })
                        .to_string(),
                        false,
                    ),
                    _ => (404, r#"{"message":"Resource not found"}"#.into(), false),
                }
            },
        );

        let report = collect_report_with_connector(
            "http://127.0.0.1:9090",
            "127.0.0.1:9090",
            Some("top-secret-token"),
            "warning",
            100,
            Duration::from_secs(2),
            || {
                let routes = routes.clone();
                async move {
                    let (client, server) = tokio::io::duplex(64 * 1024);
                    tokio::spawn(mock_controller_handle(
                        server,
                        Some("top-secret-token"),
                        routes,
                    ));
                    Ok(client)
                }
            },
        )
        .await
        .unwrap();

        assert_eq!(report["schema"], "vole-doctor-v1");
        let ts = report["collectedAt"].as_str().unwrap();
        assert_eq!(ts.len(), 24, "{ts}");
        assert!(ts.ends_with('Z'));
        assert_eq!(report["controller"], "http://127.0.0.1:9090");
        assert_eq!(report["version"]["version"], "1.19.36");
        assert_eq!(report["configs"]["mode"], "rule");
        assert_eq!(report["memory"]["inuse"], 65536);

        // Connections: capped to 32 sample while preserving activeCount=40
        assert_eq!(report["connections"]["uploadTotal"], 1024);
        assert_eq!(report["connections"]["downloadTotal"], 4096);
        assert_eq!(report["connections"]["activeCount"], 40);
        assert_eq!(
            report["connections"]["connections"]
                .as_array()
                .unwrap()
                .len(),
            32
        );
        assert_eq!(report["connections"]["errors"][0]["error"], "dial_timeout");

        // Rules: totalCount=30, topHits sorted descending and capped at 20
        assert_eq!(report["rules"]["totalCount"], 30);
        let top_hits = report["rules"]["topHits"].as_array().unwrap();
        assert_eq!(top_hits.len(), 20);
        assert_eq!(top_hits[0]["index"], 29);
        assert_eq!(top_hits[0]["hitCount"], 290);
        assert_eq!(top_hits[19]["index"], 10);
        assert_eq!(top_hits[19]["hitCount"], 100);

        // ProxyGroups: excludes leaf node Edge-A, sorted by name
        let groups = report["proxyGroups"].as_array().unwrap();
        assert_eq!(groups.len(), 3);
        assert_eq!(
            groups[0],
            json!({"name": "AUTO", "type": "URLTest", "now": "Edge-A", "fixed": "Edge-A", "memberCount": 1})
        );
        assert_eq!(
            groups[1],
            json!({"name": "LB", "type": "LoadBalance", "now": null, "fixed": null, "memberCount": 2})
        );
        assert_eq!(
            groups[2],
            json!({"name": "PROXY", "type": "Selector", "now": "AUTO", "fixed": null, "memberCount": 3})
        );

        // Optional providers/rules returned 404 -> cleanly null
        assert_eq!(report["providers"]["proxies"]["sub"]["count"], 3);
        assert!(report["providers"]["rules"].is_null());
        assert_eq!(report["geo"]["geosite"]["available"], true);
        assert_eq!(report["logs"]["latestSeq"], 9);

        // Secret never appears in serialized output
        assert!(!report.to_string().contains("top-secret-token"));
        assert!(
            seen_paths
                .lock()
                .unwrap()
                .contains(&"/logs?level=warning&limit=100&format=structured".to_owned())
        );
    }

    #[tokio::test]
    async fn duplex_mock_controller_handles_auth_5xx_404_and_timeout() {
        // 401 auth failure -> controller_auth_error
        let routes: Arc<dyn Fn(&str) -> (u16, String, bool) + Send + Sync> =
            Arc::new(|_| (200, "{}".into(), false));
        let auth_err = collect_report_with_connector(
            "http://127.0.0.1:9090",
            "127.0.0.1:9090",
            Some("wrong-token"),
            "info",
            256,
            Duration::from_secs(2),
            || {
                let routes = routes.clone();
                async move {
                    let (client, server) = tokio::io::duplex(8 * 1024);
                    tokio::spawn(mock_controller_handle(server, Some("real-token"), routes));
                    Ok(client)
                }
            },
        )
        .await
        .unwrap_err();
        assert_eq!(auth_err.code, "controller_auth_error");

        // 500 on core /configs -> controller_error
        let failing_configs: Arc<dyn Fn(&str) -> (u16, String, bool) + Send + Sync> =
            Arc::new(|path| match path {
                "/version" => (
                    200,
                    json!({"meta": false, "version": "1.19.36"}).to_string(),
                    false,
                ),
                "/configs" => (500, r#"{"message":"boom"}"#.into(), false),
                _ => (404, r#"{"message":"missing"}"#.into(), false),
            });
        let core_err = collect_report_with_connector(
            "http://127.0.0.1:9090",
            "127.0.0.1:9090",
            None,
            "info",
            256,
            Duration::from_secs(2),
            || {
                let routes = failing_configs.clone();
                async move {
                    let (client, server) = tokio::io::duplex(8 * 1024);
                    tokio::spawn(mock_controller_handle(server, None, routes));
                    Ok(client)
                }
            },
        )
        .await
        .unwrap_err();
        assert_eq!(core_err.code, "controller_error");

        // All optional endpoints 404 -> still succeeds with nulls
        let minimal: Arc<dyn Fn(&str) -> (u16, String, bool) + Send + Sync> =
            Arc::new(|path| match path {
                "/version" => (
                    200,
                    json!({"meta": false, "version": "1.19.36"}).to_string(),
                    false,
                ),
                "/configs" => (200, json!({"mode": "direct"}).to_string(), false),
                _ => (404, r#"{"message":"Resource not found"}"#.into(), false),
            });
        let report = collect_report_with_connector(
            "http://127.0.0.1:9090",
            "127.0.0.1:9090",
            None,
            "info",
            256,
            Duration::from_secs(2),
            || {
                let routes = minimal.clone();
                async move {
                    let (client, server) = tokio::io::duplex(8 * 1024);
                    tokio::spawn(mock_controller_handle(server, None, routes));
                    Ok(client)
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(report["schema"], "vole-doctor-v1");
        assert!(report["memory"].is_null());
        assert!(report["connections"].is_null());
        assert!(report["rules"].is_null());
        assert!(report["proxyGroups"].is_null());
        assert!(report["providers"]["proxies"].is_null());
        assert!(report["providers"]["rules"].is_null());
        assert!(report["geo"].is_null());
        assert!(report["logs"].is_null());

        // Timeout when controller stalls
        let timeout_err = collect_report_with_connector(
            "http://127.0.0.1:9090",
            "127.0.0.1:9090",
            None,
            "info",
            256,
            Duration::from_millis(50),
            || async {
                let (client, server) = tokio::io::duplex(1024);
                tokio::spawn(async move {
                    let _hold = server;
                    tokio::time::sleep(Duration::from_secs(5)).await;
                });
                Ok(client)
            },
        )
        .await
        .unwrap_err();
        assert_eq!(timeout_err.code, "controller_unreachable");
        assert!(timeout_err.message.contains("timed out"));
    }

    #[tokio::test]
    async fn oversized_optional_connections_snapshot_degrades_section_without_aborting_doctor() {
        let report = collect_report_with_connector(
            "http://127.0.0.1:9090",
            "127.0.0.1:9090",
            None,
            "info",
            256,
            Duration::from_secs(2),
            || async {
                let (client, mut server) = tokio::io::duplex(8 * 1024);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 1024];
                    loop {
                        if find_header_end(&buf).is_some() {
                            break;
                        }
                        let n = match server.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let text = String::from_utf8_lossy(&buf);
                    let path = text
                        .split("\r\n")
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let response = match path {
                        "/version" => {
                            let body = r#"{"meta":false,"version":"1.19.36"}"#;
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                        }
                        "/configs" => {
                            let body = r#"{"mode":"rule"}"#;
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                        }
                        "/connections" => format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            MAX_RESPONSE_BODY_BYTES + 1
                        ),
                        "/memory" => {
                            let body = r#"{"inuse":12345,"oslimit":null}"#;
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                        }
                        _ => {
                            let body = r#"{"message":"not found"}"#;
                            format!(
                                "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                        }
                    };
                    let _ = server.write_all(response.as_bytes()).await;
                    let _ = server.shutdown().await;
                });
                Ok(client)
            },
        )
        .await
        .unwrap();

        assert_eq!(report["schema"], "vole-doctor-v1");
        assert_eq!(report["version"]["version"], "1.19.36");
        assert_eq!(report["configs"]["mode"], "rule");
        assert_eq!(report["memory"]["inuse"], 12345);
        assert_eq!(
            report["connections"],
            json!({
                "omitted": true,
                "reason": "response_body_limit_exceeded",
            })
        );
    }

    #[test]
    fn cli_subcommand_works_over_ephemeral_tcp_and_emits_json_errors() {
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = std_listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                std_listener.set_nonblocking(true).unwrap();
                let listener = tokio::net::TcpListener::from_std(std_listener).unwrap();
                for _ in 0..10 {
                    let Ok((mut stream, _)) =
                        tokio::time::timeout(Duration::from_secs(3), listener.accept())
                            .await
                            .unwrap()
                    else {
                        break;
                    };
                    let mut buf = [0u8; 2048];
                    let n = stream.read(&mut buf).await.unwrap();
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let (status, body) = match path {
                        "/version" => (200, r#"{"meta":false,"version":"1.19.36"}"#),
                        "/configs" => (200, r#"{"mode":"rule"}"#),
                        "/memory" => (200, r#"{"inuse":4096,"oslimit":null}"#),
                        _ => (404, r#"{"message":"not found"}"#),
                    };
                    let resp = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                }
            });
        });

        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_doctor_subcommand(
            vec![
                OsString::from("--controller"),
                OsString::from(addr.to_string()),
            ],
            &mut out,
            &mut err,
        )
        .unwrap();
        handle.join().unwrap();
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        assert!(err.is_empty());
        let parsed: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(parsed["schema"], "vole-doctor-v1");
        assert_eq!(parsed["controller"], format!("http://{addr}"));
        assert_eq!(parsed["version"]["version"], "1.19.36");
        assert_eq!(parsed["memory"]["inuse"], 4096);

        // Missing --controller with --error-format json exits 2 with JSON error on stderr
        out.clear();
        err.clear();
        let code = run_doctor_subcommand(
            vec![OsString::from("--error-format"), OsString::from("json")],
            &mut out,
            &mut err,
        )
        .unwrap();
        assert_eq!(code, 2);
        assert!(out.is_empty());
        let err_json: Value = serde_json::from_slice(&err).unwrap();
        assert_eq!(err_json["ok"], Value::Bool(false));
        assert_eq!(err_json["code"], "usage_error");
        assert!(err_json["error"].as_str().unwrap().contains("--controller"));

        // Unreachable controller with --error-format json exits 1 with structured error
        out.clear();
        err.clear();
        let dead_port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap()
        };
        let code = run_doctor_subcommand(
            vec![
                OsString::from("--controller"),
                OsString::from(format!("http://{dead_port}")),
                OsString::from("--error-format=json"),
            ],
            &mut out,
            &mut err,
        )
        .unwrap();
        assert_eq!(code, 1);
        assert!(out.is_empty());
        let err_json: Value = serde_json::from_slice(&err).unwrap();
        assert_eq!(err_json["ok"], Value::Bool(false));
        assert_eq!(err_json["code"], "controller_unreachable");
    }

    #[cfg(unix)]
    #[test]
    fn cli_subcommand_works_over_unix_domain_socket() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("controller.sock");
        let std_listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
        let handle = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                std_listener.set_nonblocking(true).unwrap();
                let listener = tokio::net::UnixListener::from_std(std_listener).unwrap();
                for _ in 0..10 {
                    let Ok((mut stream, _)) =
                        tokio::time::timeout(Duration::from_secs(3), listener.accept())
                            .await
                            .unwrap()
                    else {
                        break;
                    };
                    let mut buf = [0u8; 2048];
                    let n = stream.read(&mut buf).await.unwrap();
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let (status, body) = match path {
                        "/version" => (200, r#"{"meta":false,"version":"1.19.36"}"#),
                        "/configs" => (200, r#"{"mode":"global"}"#),
                        _ => (404, r#"{"message":"not found"}"#),
                    };
                    let resp = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                }
            });
        });

        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_doctor_subcommand(
            vec![
                OsString::from("--controller"),
                OsString::from(format!("unix://{}", sock_path.display())),
            ],
            &mut out,
            &mut err,
        )
        .unwrap();
        handle.join().unwrap();
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        let parsed: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(parsed["schema"], "vole-doctor-v1");
        assert_eq!(
            parsed["controller"],
            format!("unix://{}", sock_path.display())
        );
        assert_eq!(parsed["configs"]["mode"], "global");
    }
}
