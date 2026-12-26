//! Shared Surge/Loon/Stash-style script message transactions for H1, H2, and testHttp.
use super::{
    Policy,
    body::{self, Budget, Entity},
    body_budget::Reservation,
    diagnostics::{self, Counter},
    headers::{self, Fields},
    rules::{Phase, StaticResponse, checked_url},
    script_config::{BodyMode, CompiledScript},
    scripts::{
        self,
        quickjs_engine::{EngineAction, EngineBody},
    },
};
use bytes::Bytes;
use serde_json::{Map, Value, json};
use std::{
    collections::BTreeSet,
    io,
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;
use url::Url;

const PHASE_BUDGET: Duration = Duration::from_secs(1);

#[derive(Clone)]
pub(crate) struct OriginalSnapshot {
    #[allow(dead_code)]
    pub(crate) url: Url,
    pub(crate) method: String,
    pub(crate) identity_allowed: bool,
    pub(crate) asterisk: bool,
}

impl OriginalSnapshot {
    fn is_head(&self) -> bool {
        self.method == "HEAD"
    }
}

#[derive(Clone)]
pub(crate) struct RequestSnapshot {
    pub(crate) url: Url,
    pub(crate) method: String,
    pub(crate) headers: Fields,
}

#[derive(Clone)]
pub(crate) struct ResponseSnapshot {
    pub(crate) status: u16,
    pub(crate) headers: Fields,
}

pub(crate) struct Message {
    pub(crate) original: OriginalSnapshot,
    pub(crate) request: RequestSnapshot,
    pub(crate) response: Option<ResponseSnapshot>,
    pub(crate) body: Option<Entity>,
    /// Sticky: original trailers must not restore credentials after A→B→A.
    pub(crate) crossed_origin: bool,
    protected: BTreeSet<String>,
    partial_response: bool,
}

pub(crate) struct LocalResponse {
    pub(crate) status: u16,
    pub(crate) headers: Fields,
    pub(crate) body: Bytes,
}

struct StaticBodyOwner {
    body: Bytes,
    _reservation: Reservation,
}

impl AsRef<[u8]> for StaticBodyOwner {
    fn as_ref(&self) -> &[u8] {
        &self.body
    }
}

impl LocalResponse {
    pub(crate) fn from_static(
        response: &StaticResponse,
        head: bool,
        identity_allowed: bool,
        budget: &Budget,
    ) -> Self {
        let empty = |status| Self {
            status,
            headers: (!head)
                .then(|| ("content-length".into(), "0".into()))
                .into_iter()
                .collect(),
            body: Bytes::new(),
        };
        let mut headers = response.headers.clone();
        let mut body = Bytes::new();
        if !head && !matches!(response.status, 204 | 205 | 304) {
            let length = response.body.len();
            if length > 0 {
                if !identity_allowed {
                    return empty(406);
                }
                let Some(reservation) = budget.reserve(length) else {
                    return empty(503);
                };
                body = Bytes::from_owner(StaticBodyOwner {
                    body: response.body.clone(),
                    _reservation: reservation,
                });
            }
            headers.push(("content-length".into(), length.to_string()));
        }
        if headers::check(&headers).is_err() {
            return empty(503);
        }
        Self {
            status: response.status,
            headers,
            body,
        }
    }
}

pub(crate) enum Outcome {
    Forward,
    Respond(LocalResponse),
    Abort,
}

#[derive(Clone, Debug)]
pub(crate) struct ScriptTrace {
    pub(crate) plugin_index: usize,
    pub(crate) script_index: usize,
    pub(crate) name: String,
    pub(crate) body: BodyMode,
    pub(crate) outcome: &'static str,
    pub(crate) reason: Option<&'static str>,
    pub(crate) logs: Vec<String>,
}

pub(crate) fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
}

impl Message {
    pub(crate) fn request(
        original: OriginalSnapshot,
        mut request: RequestSnapshot,
        body: Option<Entity>,
        wire_headers: &Fields,
        crossed_origin: bool,
    ) -> Self {
        update_host(&mut request.headers, &request.url);
        Self {
            original,
            request,
            response: None,
            body,
            crossed_origin,
            protected: nominated(wire_headers),
            partial_response: false,
        }
    }

    pub(crate) fn response(
        original: OriginalSnapshot,
        mut request: RequestSnapshot,
        response: ResponseSnapshot,
        body: Option<Entity>,
        wire_headers: &Fields,
    ) -> Self {
        let partial_response = response.status == 206
            || wire_headers
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("content-range"));
        update_host(&mut request.headers, &request.url);
        Self {
            original,
            request,
            response: Some(response),
            body,
            crossed_origin: false,
            protected: nominated(wire_headers),
            partial_response,
        }
    }

    pub(crate) fn phase(&self) -> Phase {
        if self.response.is_some() {
            Phase::Response
        } else {
            Phase::Request
        }
    }
}

pub(crate) async fn run(
    policy: &Policy,
    original_url: &Url,
    message: &mut Message,
    cancellation: &CancellationToken,
) -> io::Result<Outcome> {
    let (outcome, _) = run_traced(policy, original_url, message, cancellation, false).await?;
    Ok(outcome)
}

pub(crate) async fn run_traced(
    policy: &Policy,
    original_url: &Url,
    message: &mut Message,
    cancellation: &CancellationToken,
    capture_trace: bool,
) -> io::Result<(Outcome, Vec<ScriptTrace>)> {
    let phase = message.phase();
    let phase_deadline = Instant::now() + PHASE_BUDGET;
    let mut traces = Vec::new();
    let exclusions = policy.exclusions();
    let mitm_enabled = policy.settings().mitm_enabled;

    for script in policy.scripts() {
        if script.phase != phase || !script.matches(original_url, exclusions, mitm_enabled) {
            continue;
        }
        diagnostics::increment(Counter::ScriptMatched);
        if cancellation.is_cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if Instant::now() >= phase_deadline {
            record_trace(
                &mut traces,
                capture_trace,
                script,
                "skipped",
                Some("phase-timeout"),
                Vec::new(),
            );
            continue;
        }

        if message.original.asterisk && script.body != BodyMode::None {
            diagnostics::increment(Counter::SkipAsteriskBody);
            record_trace(
                &mut traces,
                capture_trace,
                script,
                "skipped",
                Some("asterisk-body"),
                Vec::new(),
            );
            continue;
        }

        let body_bytes = match script.body {
            BodyMode::None => None,
            BodyMode::Text => {
                let Some(entity) = message.body.as_ref() else {
                    diagnostics::increment(Counter::SkipBodyUnavailable);
                    record_trace(
                        &mut traces,
                        capture_trace,
                        script,
                        "skipped",
                        Some("body-unavailable"),
                        Vec::new(),
                    );
                    continue;
                };
                if !entity.original_text_allowed() {
                    diagnostics::increment(Counter::SkipTextUnavailable);
                    record_trace(
                        &mut traces,
                        capture_trace,
                        script,
                        "skipped",
                        Some("charset-unsupported"),
                        Vec::new(),
                    );
                    continue;
                }
                let Some(bytes) = entity.logical_bytes() else {
                    diagnostics::increment(Counter::SkipBodyUnavailable);
                    record_trace(
                        &mut traces,
                        capture_trace,
                        script,
                        "skipped",
                        Some("body-unavailable"),
                        Vec::new(),
                    );
                    continue;
                };
                if std::str::from_utf8(&bytes).is_err() {
                    diagnostics::increment(Counter::SkipTextUnavailable);
                    record_trace(
                        &mut traces,
                        capture_trace,
                        script,
                        "skipped",
                        Some("invalid-utf8"),
                        Vec::new(),
                    );
                    continue;
                }
                Some(bytes)
            }
            BodyMode::Bytes => {
                let Some(bytes) = message.body.as_ref().and_then(Entity::logical_bytes) else {
                    diagnostics::increment(Counter::SkipBodyUnavailable);
                    record_trace(
                        &mut traces,
                        capture_trace,
                        script,
                        "skipped",
                        Some("body-unavailable"),
                        Vec::new(),
                    );
                    continue;
                };
                Some(bytes)
            }
        };

        let request_json = build_request_json(&message.request);
        let response_json = message.response.as_ref().map(build_response_json);
        let deadline = phase_deadline.min(Instant::now() + script.timeout);
        let eval = scripts::evaluate(
            script.source.clone(),
            phase == Phase::Response,
            request_json,
            response_json,
            script.argument.clone(),
            script.body,
            body_bytes,
            policy.body_budget().clone(),
            deadline,
            cancellation.clone(),
        )
        .await;

        let output = match eval {
            Ok(output) => output,
            Err(err) if cancellation.is_cancelled() || err.kind() == io::ErrorKind::Interrupted => {
                return Err(err);
            }
            Err(err) => {
                let reason = if err.kind() == io::ErrorKind::TimedOut {
                    "timeout"
                } else {
                    "error"
                };
                let detail = crate::outbound::bounded_diagnostic_message(&err);
                tracing::warn!(
                    target: "vole::http_processing::script",
                    script = %script.name,
                    phase = ?phase,
                    reason,
                    error = %detail,
                    "HTTP script failed; retaining input"
                );
                record_trace(
                    &mut traces,
                    capture_trace,
                    script,
                    "failed",
                    Some(reason),
                    Vec::new(),
                );
                continue;
            }
        };

        let logs = output.logs;
        match output.action {
            EngineAction::Pass => {
                diagnostics::increment(Counter::OutputAccepted);
                record_trace(&mut traces, capture_trace, script, "pass", None, logs);
            }
            EngineAction::Abort => {
                diagnostics::increment(Counter::OutputTerminal);
                record_trace(&mut traces, capture_trace, script, "abort", None, logs);
                return Ok((Outcome::Abort, traces));
            }
            EngineAction::Respond {
                status,
                headers,
                body,
            } => match build_local_response(status, headers, body, &message.original) {
                Ok(local) => {
                    diagnostics::increment(Counter::OutputTerminal);
                    record_trace(&mut traces, capture_trace, script, "respond", None, logs);
                    return Ok((Outcome::Respond(local), traces));
                }
                Err(reason) => {
                    diagnostics::increment(Counter::OutputRejected);
                    record_trace(
                        &mut traces,
                        capture_trace,
                        script,
                        "rejected",
                        Some(reason),
                        logs,
                    );
                }
            },
            EngineAction::Modify {
                url,
                method,
                status,
                headers,
                body,
            } => match apply_modify(message, phase, url, method, status, headers, body) {
                Ok(()) => {
                    diagnostics::increment(Counter::OutputAccepted);
                    record_trace(&mut traces, capture_trace, script, "modify", None, logs);
                }
                Err(reason) => {
                    diagnostics::increment(Counter::OutputRejected);
                    record_trace(
                        &mut traces,
                        capture_trace,
                        script,
                        "rejected",
                        Some(reason),
                        logs,
                    );
                }
            },
        }
    }

    Ok((Outcome::Forward, traces))
}

fn record_trace(
    traces: &mut Vec<ScriptTrace>,
    capture: bool,
    script: &CompiledScript,
    outcome: &'static str,
    reason: Option<&'static str>,
    logs: Vec<String>,
) {
    if capture {
        traces.push(ScriptTrace {
            plugin_index: script.plugin_index,
            script_index: script.script_index,
            name: script.name.clone(),
            body: script.body,
            outcome,
            reason,
            logs,
        });
    }
}

fn headers_to_json_object(fields: &Fields) -> Value {
    let mut map = Map::new();
    for (name, value) in fields {
        match map.get_mut(name) {
            None => {
                map.insert(name.clone(), Value::String(value.clone()));
            }
            Some(Value::String(existing)) => {
                let first = std::mem::take(existing);
                *map.get_mut(name).unwrap() =
                    Value::Array(vec![Value::String(first), Value::String(value.clone())]);
            }
            Some(Value::Array(arr)) => {
                arr.push(Value::String(value.clone()));
            }
            _ => {}
        }
    }
    Value::Object(map)
}

fn build_request_json(req: &RequestSnapshot) -> String {
    json!({
        "url": req.url.as_str(),
        "method": req.method,
        "headers": headers_to_json_object(&req.headers),
    })
    .to_string()
}

fn build_response_json(resp: &ResponseSnapshot) -> String {
    json!({
        "status": resp.status,
        "statusCode": resp.status,
        "headers": headers_to_json_object(&resp.headers),
    })
    .to_string()
}

fn is_forbidden_header(name: &str, protected: &BTreeSet<String>) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "host"
            | "connection"
            | "keep-alive"
            | "proxy-connection"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
            | "content-encoding"
    ) || lower.starts_with(':')
        || protected.contains(&lower)
}

fn merge_headers(
    current: &Fields,
    updated: Fields,
    protected: &BTreeSet<String>,
) -> Result<Fields, &'static str> {
    let mut result = Fields::new();
    // Preserve protocol-managed & connection-nominated headers from current snapshot.
    for (name, value) in current {
        if is_forbidden_header(name, protected) {
            result.push((name.clone(), value.clone()));
        }
    }
    for (name, value) in updated {
        if is_forbidden_header(&name, protected) {
            continue;
        }
        result.push((name, value));
    }
    headers::check(&result).map_err(|_| "invalid-headers")?;
    Ok(result)
}

fn build_local_response(
    status: u16,
    raw_headers: Fields,
    body: EngineBody,
    original: &OriginalSnapshot,
) -> Result<LocalResponse, &'static str> {
    if !(200..=599).contains(&status) || status == 206 {
        return Err("invalid-status");
    }
    let no_body_status = matches!(status, 204 | 205 | 304);
    let mut headers = Fields::new();
    let empty_protected = BTreeSet::new();
    for (name, value) in raw_headers {
        if is_forbidden_header(&name, &empty_protected)
            || name.eq_ignore_ascii_case("content-range")
        {
            continue;
        }
        headers.push((name, value));
    }
    let bytes = match body {
        EngineBody::None => Bytes::new(),
        EngineBody::Text(b) | EngineBody::Bytes(b) => b.into_bytes(),
    };
    if (no_body_status || original.is_head()) && !bytes.is_empty() && no_body_status {
        return Err("body-forbidden-for-status");
    }
    let body_bytes = if original.is_head() || no_body_status {
        Bytes::new()
    } else {
        if !bytes.is_empty() && !original.identity_allowed {
            return Err("identity-not-allowed");
        }
        bytes
    };
    if !original.is_head() && !no_body_status {
        headers.push(("Content-Length".into(), body_bytes.len().to_string()));
    }
    headers::check(&headers).map_err(|_| "invalid-headers")?;
    Ok(LocalResponse {
        status,
        headers,
        body: body_bytes,
    })
}

fn apply_modify(
    message: &mut Message,
    phase: Phase,
    url: Option<String>,
    method: Option<String>,
    status: Option<u16>,
    updated_headers: Option<Fields>,
    body: EngineBody,
) -> Result<(), &'static str> {
    match phase {
        Phase::Request => {
            if status.is_some() {
                return Err("status-in-request");
            }
            if message.original.asterisk
                && (url.is_some() || method.is_some() || !matches!(body, EngineBody::None))
            {
                return Err("asterisk-modification-forbidden");
            }
            let next_url = match url {
                Some(raw) => checked_url(&raw).map_err(|_| "invalid-url")?,
                None => message.request.url.clone(),
            };
            let next_method = match method {
                Some(raw) => {
                    let parsed =
                        http::Method::from_bytes(raw.as_bytes()).map_err(|_| "invalid-method")?;
                    if (matches!(parsed.as_str(), "HEAD" | "CONNECT")
                        || matches!(message.request.method.as_str(), "HEAD" | "CONNECT"))
                        && parsed.as_str() != message.request.method
                    {
                        return Err("method-change-forbidden");
                    }
                    parsed.as_str().to_owned()
                }
                None => message.request.method.clone(),
            };
            let crossed = !same_origin(&message.request.url, &next_url);
            let mut next_headers = match updated_headers {
                Some(h) => merge_headers(&message.request.headers, h, &message.protected)?,
                None => message.request.headers.clone(),
            };
            if crossed {
                headers::strip_origin_credentials(&mut next_headers);
            }
            update_host(&mut next_headers, &next_url);

            match body {
                EngineBody::None => {}
                EngineBody::Text(bytes) => {
                    body::repair_metadata_kind(&mut next_headers, bytes.as_ref().len(), true);
                    headers::check(&next_headers).map_err(|_| "invalid-headers")?;
                    install_entity(&mut message.body, bytes)?;
                }
                EngineBody::Bytes(bytes) => {
                    body::repair_metadata_kind(&mut next_headers, bytes.as_ref().len(), false);
                    headers::check(&next_headers).map_err(|_| "invalid-headers")?;
                    install_entity(&mut message.body, bytes)?;
                }
            }

            if crossed {
                message.crossed_origin = true;
            }
            message.request.url = next_url;
            message.request.method = next_method;
            message.request.headers = next_headers;
            Ok(())
        }
        Phase::Response => {
            if url.is_some() || method.is_some() {
                return Err("url-or-method-in-response");
            }
            let resp = message.response.as_mut().ok_or("missing-response")?;
            let next_status = match status {
                Some(code) => {
                    if message.partial_response
                        || matches!(resp.status, 204 | 205 | 304 | 206)
                        || !(200..=599).contains(&code)
                        || matches!(code, 204 | 205 | 304 | 206)
                    {
                        return Err("invalid-status");
                    }
                    code
                }
                None => resp.status,
            };
            let mut next_headers = match updated_headers {
                Some(h) => merge_headers(&resp.headers, h, &message.protected)?,
                None => resp.headers.clone(),
            };

            match body {
                EngineBody::None => {}
                EngineBody::Text(bytes) => {
                    if message.original.is_head() || matches!(next_status, 204 | 205 | 304) {
                        return Err("body-forbidden");
                    }
                    body::repair_metadata_kind(&mut next_headers, bytes.as_ref().len(), true);
                    headers::check(&next_headers).map_err(|_| "invalid-headers")?;
                    install_entity(&mut message.body, bytes)?;
                }
                EngineBody::Bytes(bytes) => {
                    if message.original.is_head() || matches!(next_status, 204 | 205 | 304) {
                        return Err("body-forbidden");
                    }
                    body::repair_metadata_kind(&mut next_headers, bytes.as_ref().len(), false);
                    headers::check(&next_headers).map_err(|_| "invalid-headers")?;
                    install_entity(&mut message.body, bytes)?;
                }
            }

            resp.status = next_status;
            resp.headers = next_headers;
            Ok(())
        }
    }
}

fn install_entity(
    slot: &mut Option<Entity>,
    bytes: super::body_budget::BudgetedBytes,
) -> Result<(), &'static str> {
    if let Some(entity) = slot.as_mut() {
        entity.replace(bytes).map_err(|_| "body-ledger-mismatch")?;
    } else {
        *slot = Some(Entity::from_budgeted(bytes));
    }
    Ok(())
}

fn update_host(headers: &mut Fields, url: &Url) {
    let Some(host) = url.host_str() else {
        return;
    };
    let authority = match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    };
    let mut updated = false;
    for (name, value) in headers.iter_mut() {
        if name.eq_ignore_ascii_case("host") {
            *value = authority.clone();
            updated = true;
        }
    }
    if !updated {
        headers.insert(0, ("Host".into(), authority));
    }
}

fn nominated(headers: &Fields) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("connection") {
            for token in value.split(',') {
                let token = token.trim();
                if !token.is_empty() {
                    names.insert(token.to_ascii_lowercase());
                }
            }
        }
    }
    names
}
