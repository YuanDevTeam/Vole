//! Offline HTTP rewrite evaluation (`testHttp`) using explicit samples.
use super::*;
use crate::http_processing::{
    body::{Budget, OriginalRequestMeta, Transaction, WireBodyMeta},
    body_budget::Reservation,
    headers::{self, Fields},
    rules::{Phase, UrlAction},
    script_config::{BodyMode, CompiledScript},
    script_message::{
        self, LocalResponse, Message, OriginalSnapshot, Outcome, RequestSnapshot, ResponseSnapshot,
    },
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use tokio::sync::{Semaphore, SemaphorePermit};
use tokio_util::sync::CancellationToken;
use url::Url;

static TEST_HTTP_SLOTS: Semaphore = Semaphore::const_new(2);

pub(in crate::invoke) struct TestResources {
    _permit: SemaphorePermit<'static>,
    encoded: Vec<Reservation>,
}

impl std::fmt::Debug for TestResources {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestResources").finish_non_exhaustive()
    }
}

impl TestResources {
    pub(super) fn try_acquire() -> Result<Self, InvokeFailure> {
        let permit = TEST_HTTP_SLOTS
            .try_acquire()
            .map_err(|_| InvokeFailure::invalid_state("testHttp is busy"))?;
        Ok(Self {
            _permit: permit,
            encoded: Vec::new(),
        })
    }

    fn encode_body(&mut self, budget: &Budget, body: &[u8]) -> Result<String, InvokeFailure> {
        let encoded = body.len().div_ceil(3) * 4;
        let reservation = budget.reserve(encoded * 2).ok_or_else(body_budget_error)?;
        let result = STANDARD.encode(body);
        self.encoded.push(reservation);
        Ok(result)
    }
}

fn body_budget_error() -> InvokeFailure {
    InvokeFailure::new("testHttp body workspace exceeded")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct TestPayload {
    #[serde(default, deserialize_with = "present")]
    http_config_yaml: Option<String>,
    #[serde(default, deserialize_with = "present")]
    http_config_yamls: Option<Vec<String>>,
    #[serde(default, deserialize_with = "present")]
    http_plugins: Option<Vec<PluginInput>>,
    http_context: Option<HttpContextInput>,
    url: String,
    #[serde(default)]
    execute_scripts: bool,
    request: Option<RequestSample>,
    response: Option<ResponseSample>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RequestSample {
    #[serde(default = "get")]
    method: String,
    #[serde(default)]
    headers: Vec<[String; 2]>,
    body_base64: Option<String>,
}

fn get() -> String {
    "GET".into()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ResponseSample {
    status: u16,
    #[serde(default)]
    headers: Vec<[String; 2]>,
    body_base64: Option<String>,
}

pub(in crate::invoke) fn evaluate(
    payload: TestPayload,
    mut resources: TestResources,
) -> Result<(Value, TestResources), InvokeFailure> {
    let dispatch = tracing::dispatcher::get_default(Clone::clone);
    std::thread::scope(|scope| {
        let worker = std::thread::Builder::new()
            .name("vole-http-sample".into())
            .spawn_scoped(scope, move || {
                tracing::dispatcher::with_default(&dispatch, || {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_time()
                        .build()
                        .map_err(InvokeFailure::from)?;
                    let data = runtime.block_on(evaluate_samples(payload, &mut resources))?;
                    Ok((data, resources))
                })
            })
            .map_err(InvokeFailure::from)?;
        worker
            .join()
            .map_err(|_| InvokeFailure::internal("HTTP sample worker failed"))?
    })
}

async fn evaluate_samples(
    payload: TestPayload,
    resources: &mut TestResources,
) -> Result<Value, InvokeFailure> {
    let inputs = HttpInputs::new(
        payload.http_config_yaml,
        payload.http_config_yamls,
        payload.http_plugins,
    )?;
    let policy = static_policy(inputs, payload.http_context, false)?.ok_or_else(|| {
        InvokeFailure::invalid_request("testHttp requires at least one HTTP plugin")
    })?;
    let original = crate::http_processing::rules::offline_url(&payload.url)
        .map_err(|_| InvokeFailure::new("invalid HTTP test URL"))?;
    let eligible = policy.allows_target(&original);
    let method = payload
        .request
        .as_ref()
        .map_or_else(|| "GET".to_owned(), |sample| sample.method.clone());
    http::Method::from_bytes(method.as_bytes())
        .map_err(|_| InvokeFailure::new("invalid HTTP sample method"))?;
    let request_headers = payload
        .request
        .as_ref()
        .map(|sample| fields(&sample.headers))
        .unwrap_or_default();
    headers::check(&request_headers)
        .map_err(|_| InvokeFailure::new("invalid HTTP request sample headers"))?;
    let request_meta = OriginalRequestMeta::new(&method, &request_headers);
    let allow_respond = method != "CONNECT"
        && !request_headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("connection")
                && value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
        });

    let mut target = original.clone();
    let mut local = false;
    let mut url_stage = json!({"outcome": "unchanged"});
    let exclusions = policy.exclusions();
    let mitm_enabled = policy.settings().mitm_enabled;

    if eligible {
        for rule in policy.rules() {
            match rule.evaluate(&original, exclusions, mitm_enabled) {
                Ok(Some(action)) => {
                    url_stage = match action {
                        UrlAction::Redirect { status, url } => {
                            target = url;
                            local = true;
                            json!({"outcome": "redirect", "status": status})
                        }
                        UrlAction::Reject => {
                            local = true;
                            json!({"outcome": "reject", "status": 403})
                        }
                        UrlAction::Respond(reply) if allow_respond => {
                            local = true;
                            let mut reply = LocalResponse::from_static(
                                &reply,
                                method == "HEAD",
                                request_meta.identity_allowed,
                                policy.body_budget(),
                            );
                            if policy.h3_fallback_for_url(&original) {
                                headers::alt_svc::filter_fields(&mut reply.headers);
                            }
                            json!({
                                "outcome": "respond",
                                "status": reply.status,
                                "headers": reply.headers,
                                "bodyBase64": resources.encode_body(policy.body_budget(), &reply.body)?
                            })
                        }
                        UrlAction::Respond(_) => continue,
                    };
                    url_stage["source"] = json!({
                        "plugin": rule.plugin_index,
                        "index": rule.rule_index
                    });
                    break;
                }
                Err(_) => {
                    local = true;
                    url_stage = json!({"outcome": "failed", "status": 502});
                    break;
                }
                Ok(None) => {}
            }
        }
    }

    let mut stages = Vec::new();
    let mut terminal = None;
    let mut final_method = method.clone();

    if !local {
        let original_snapshot = OriginalSnapshot {
            url: original.clone(),
            method: method.clone(),
            identity_allowed: request_meta.identity_allowed,
            asterisk: false,
        };
        let mut request = RequestSnapshot {
            url: target.clone(),
            method: method.clone(),
            headers: request_headers.clone(),
        };
        if let Some(sample) = payload.request {
            let result = evaluate_stage(
                &policy,
                Phase::Request,
                &original,
                &original_snapshot,
                request,
                None,
                request_headers,
                sample.body_base64,
                &request_meta,
                payload.execute_scripts,
                resources,
            )
            .await?;
            request = result.request;
            terminal = result.terminal;
            stages.push(result.data);
        } else {
            stages.push(preview_stage(&policy, Phase::Request, &original, "request"));
        }
        target = request.url.clone();
        final_method = request.method.clone();

        if terminal.is_none() {
            if let Some(sample) = payload.response {
                if !(100..600).contains(&sample.status) {
                    return Err(InvokeFailure::invalid_request("invalid HTTP sample status"));
                }
                let resp_headers = fields(&sample.headers);
                headers::check(&resp_headers)
                    .map_err(|_| InvokeFailure::invalid_request("invalid HTTP sample headers"))?;
                let result = evaluate_stage(
                    &policy,
                    Phase::Response,
                    &original,
                    &original_snapshot,
                    request,
                    Some(ResponseSnapshot {
                        status: sample.status,
                        headers: resp_headers.clone(),
                    }),
                    resp_headers,
                    sample.body_base64,
                    &request_meta,
                    payload.execute_scripts,
                    resources,
                )
                .await?;
                terminal = result.terminal;
                stages.push(result.data);
            } else {
                stages.push(preview_stage(
                    &policy,
                    Phase::Response,
                    &original,
                    "response",
                ));
            }
        }
    }

    Ok(json!({
        "resourcesReady": true,
        "httpsReady": false,
        "targetEligible": eligible,
        "rewriteEnabled": policy.settings().rewrite_enabled,
        "mitmEnabled": policy.settings().mitm_enabled,
        "originalUrl": original.as_str(),
        "targetUrl": target.as_str(),
        "targetMethod": final_method,
        "url": url_stage,
        "executeScripts": payload.execute_scripts,
        "terminal": terminal,
        "stages": stages,
    }))
}

fn fields(input: &[[String; 2]]) -> Fields {
    input
        .iter()
        .map(|pair| (pair[0].clone(), pair[1].clone()))
        .collect()
}

fn matching_scripts<'a>(
    policy: &'a Policy,
    phase: Phase,
    original: &'a Url,
) -> Vec<&'a CompiledScript> {
    if !policy.allows_target(original) {
        return Vec::new();
    }
    let exclusions = policy.exclusions();
    let mitm_enabled = policy.settings().mitm_enabled;
    policy
        .scripts()
        .iter()
        .filter(|script| {
            script.phase == phase && script.matches(original, exclusions, mitm_enabled)
        })
        .collect()
}

fn preview_stage(policy: &Policy, phase: Phase, original: &Url, sample: &str) -> Value {
    let matched = matching_scripts(policy, phase, original);
    let scripts: Vec<Value> = matched
        .iter()
        .map(|s| {
            json!({
                "source": { "plugin": s.plugin_index, "index": s.script_index },
                "name": s.name,
                "body": s.body,
                "outcome": "not-run"
            })
        })
        .collect();
    json!({
        "phase": sample,
        "scripts": scripts,
        "sampleRequired": (!matched.is_empty()).then_some(sample),
    })
}

struct StageResult {
    data: Value,
    request: RequestSnapshot,
    terminal: Option<Value>,
}

#[allow(clippy::too_many_arguments)]
async fn evaluate_stage(
    policy: &Policy,
    phase: Phase,
    original: &Url,
    original_snapshot: &OriginalSnapshot,
    request: RequestSnapshot,
    response: Option<ResponseSnapshot>,
    wire_headers: Fields,
    body_base64: Option<String>,
    request_meta: &OriginalRequestMeta,
    execute_scripts: bool,
    resources: &mut TestResources,
) -> Result<StageResult, InvokeFailure> {
    let matched = matching_scripts(policy, phase, original);
    if !execute_scripts || matched.is_empty() {
        let scripts: Vec<Value> = matched
            .iter()
            .map(|s| {
                json!({
                    "source": { "plugin": s.plugin_index, "index": s.script_index },
                    "name": s.name,
                    "body": s.body,
                    "outcome": "not-run"
                })
            })
            .collect();
        return Ok(StageResult {
            data: json!({
                "phase": if phase == Phase::Request { "request" } else { "response" },
                "scripts": scripts,
            }),
            request,
            terminal: None,
        });
    }

    let wants_body = matched.iter().any(|s| s.body != BodyMode::None);
    let entity = if wants_body {
        if let Some(b64) = body_base64 {
            let decoded_bytes = STANDARD
                .decode(b64)
                .map_err(|_| InvokeFailure::invalid_request("invalid sample bodyBase64"))?;
            let wire = WireBodyMeta::new(
                &wire_headers,
                request_meta,
                phase,
                response.as_ref().map(|r| r.status),
                Some(decoded_bytes.len() as u64),
                false,
            );
            if let Ok(mut tx) = Transaction::begin_shared(policy.body_budget(), &wire, true) {
                if tx.push(&decoded_bytes).is_ok() {
                    Some(tx.finish_shared(false))
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    let mut message = match response {
        Some(resp) => Message::response(
            original_snapshot.clone(),
            request,
            resp,
            entity,
            &wire_headers,
        ),
        None => Message::request(
            original_snapshot.clone(),
            request,
            entity,
            &wire_headers,
            false,
        ),
    };

    let cancel = CancellationToken::new();
    let (outcome, traces) =
        script_message::run_traced(policy, original, &mut message, &cancel, true)
            .await
            .map_err(|_| InvokeFailure::new("HTTP script execution failed"))?;

    let scripts: Vec<Value> = traces
        .into_iter()
        .map(|t| {
            let mut item = json!({
                "source": { "plugin": t.plugin_index, "index": t.script_index },
                "name": t.name,
                "body": t.body,
                "outcome": t.outcome,
                "logs": t.logs,
            });
            if let Some(reason) = t.reason {
                item["reason"] = json!(reason);
            }
            item
        })
        .collect();

    let (terminal, body_b64) = match outcome {
        Outcome::Forward => {
            let encoded = match message.body.as_ref() {
                Some(entity) => Some(resources.encode_body(policy.body_budget(), entity.wire())?),
                None => None,
            };
            (None, encoded)
        }
        Outcome::Abort => (Some(json!({"outcome": "abort"})), None),
        Outcome::Respond(mut local) => {
            if policy.h3_fallback_for_url(original) {
                headers::alt_svc::filter_fields(&mut local.headers);
            }
            let b64 = resources.encode_body(policy.body_budget(), &local.body)?;
            (
                Some(json!({
                    "outcome": "respond",
                    "status": local.status,
                    "headers": local.headers,
                    "bodyBase64": b64,
                })),
                None,
            )
        }
    };

    let mut data = json!({
        "phase": if phase == Phase::Request { "request" } else { "response" },
        "scripts": scripts,
    });
    if phase == Phase::Request {
        data["headers"] = json!(message.request.headers);
    } else if let Some(resp) = &message.response {
        data["status"] = json!(resp.status);
        data["headers"] = json!(resp.headers);
    }
    if let Some(b64) = body_b64 {
        data["bodyBase64"] = json!(b64);
    }

    Ok(StageResult {
        data,
        request: message.request,
        terminal,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_processing::Policy;

    fn run(payload: Value) -> Value {
        static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let parsed: TestPayload = serde_json::from_value(payload).unwrap();
        evaluate(parsed, TestResources::try_acquire().unwrap())
            .unwrap()
            .0
    }

    #[test]
    fn platform_fixture_rewrites_each_origin_through_test_http() {
        let yaml = include_str!("../../../tests/fixtures/http-js-platform.yaml");
        let policy = Policy::for_evaluation(
            Document::parse(yaml).unwrap().candidate(),
            &HttpSettings {
                mitm_enabled: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(policy.plain_port(18080));

        for origin in [
            "http://js-rewrite.test:18080",
            "https://js-rewrite.test:18443",
            "https://js-rewrite.test:18444",
        ] {
            let result = run(json!({
                "httpConfigYaml": yaml,
                "httpContext": {"mitmEnabled": true},
                "executeScripts": true,
                "url": format!("{origin}/rewrite"),
                "request": {
                    "method": "POST",
                    "headers": [["content-type", "application/octet-stream"]],
                    "bodyBase64": STANDARD.encode("probe")
                },
                "response": {
                    "status": 200,
                    "headers": [["content-type", "text/plain; charset=utf-8"]],
                    "bodyBase64": STANDARD.encode("origin:probe:js")
                }
            }));
            assert!(result["terminal"].is_null(), "{result:#}");
            let stages = &result["stages"];
            assert_eq!(stages[0]["scripts"][0]["outcome"], "modify", "{result:#}");
            assert_eq!(stages[0]["scripts"][1]["outcome"], "modify", "{result:#}");
            assert_eq!(stages[0]["bodyBase64"], STANDARD.encode("probe:js"));
            assert_eq!(stages[1]["scripts"][0]["outcome"], "modify", "{result:#}");
            assert_eq!(stages[1]["scripts"][1]["outcome"], "rejected", "{result:#}");
            assert_eq!(
                stages[1]["bodyBase64"],
                STANDARD.encode("origin:probe:js:改写")
            );
        }
        let local = run(json!({
            "httpConfigYaml": yaml,
            "executeScripts": true,
            "url": "http://js-rewrite.test:18080/local",
            "request": {}
        }));
        assert_eq!(local["terminal"]["status"], 202, "{local:#}");
        assert_eq!(local["terminal"]["bodyBase64"], STANDARD.encode("local-js"));
    }

    #[test]
    fn terminal_script_skips_response_sample_validation_and_later_scripts() {
        let yaml = r#"
scripts:
  - name: respond
    match: '^http://old\.example/'
    type: request
    source: '$done({ response: { status: 201, body: "local" } });'
  - name: later
    match: '^http://old\.example/'
    type: request
    source: '$done({ abort: true });'
"#;
        let result = run(json!({
            "httpConfigYaml": yaml,
            "executeScripts": true,
            "url": "http://old.example/a",
            "request": {},
            "response": {"status": 200, "headers": [], "bodyBase64": STANDARD.encode("unused")}
        }));
        assert_eq!(result["terminal"]["status"], 201, "{result:#}");
        assert_eq!(result["terminal"]["bodyBase64"], STANDARD.encode("local"));
        assert_eq!(result["stages"].as_array().unwrap().len(), 1);
        assert_eq!(result["stages"][0]["scripts"].as_array().unwrap().len(), 1);
        assert_eq!(result["stages"][0]["scripts"][0]["outcome"], "respond");
    }

    #[test]
    fn non_candidate_plain_http_port_is_ineligible_for_rewrites_and_scripts() {
        let yaml = r#"
rewrites:
  - match: '^http://old\.example(?::\d+)?/ad'
    action: reject
scripts:
  - name: broad
    match: '^http://old\.example(?::\d+)?/'
    type: request
    source: '$done({ response: { status: 201, body: "local" } });'
"#;
        let bypassed = run(json!({
            "httpConfigYaml": yaml,
            "executeScripts": true,
            "url": "http://old.example:8081/ad",
            "request": {}
        }));
        assert_eq!(
            bypassed["targetEligible"],
            Value::Bool(false),
            "{bypassed:#}"
        );
        assert_eq!(bypassed["url"]["outcome"], "unchanged", "{bypassed:#}");
        assert!(bypassed["terminal"].is_null(), "{bypassed:#}");
        assert!(
            bypassed["stages"][0]["scripts"]
                .as_array()
                .unwrap()
                .is_empty(),
            "{bypassed:#}"
        );

        let matched = run(json!({
            "httpConfigYaml": yaml,
            "executeScripts": true,
            "url": "http://old.example/ad",
            "request": {}
        }));
        assert_eq!(matched["targetEligible"], Value::Bool(true), "{matched:#}");
        assert_eq!(matched["url"]["outcome"], "reject", "{matched:#}");
    }

    #[test]
    fn omitted_body_base64_is_unknown_while_empty_string_provides_zero_byte_entity() {
        let yaml = r#"
scripts:
  - name: body-reader
    match: '^http://old\.example/body'
    type: request
    require-body: true
    source: '$done({ body: ($request.body || "") + "seen" });'
"#;
        let omitted = run(json!({
            "httpConfigYaml": yaml,
            "executeScripts": true,
            "url": "http://old.example/body",
            "request": {"method": "POST"}
        }));
        assert_eq!(
            omitted["stages"][0]["scripts"][0]["outcome"], "skipped",
            "{omitted:#}"
        );
        assert_eq!(
            omitted["stages"][0]["scripts"][0]["reason"], "body-unavailable",
            "{omitted:#}"
        );

        let empty = run(json!({
            "httpConfigYaml": yaml,
            "executeScripts": true,
            "url": "http://old.example/body",
            "request": {"method": "POST", "bodyBase64": ""}
        }));
        assert_eq!(
            empty["stages"][0]["scripts"][0]["outcome"], "modify",
            "{empty:#}"
        );
        assert_eq!(
            empty["stages"][0]["bodyBase64"],
            STANDARD.encode("seen"),
            "{empty:#}"
        );
    }
}
