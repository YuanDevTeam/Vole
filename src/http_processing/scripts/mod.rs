//! Unified QuickJS-NG HTTP script validation and bounded invocation lane.
use std::io;

#[cfg(feature = "inbound-http")]
pub(crate) mod quickjs_engine;

#[cfg(feature = "inbound-http")]
static EXECUTION_LANE: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

#[allow(dead_code)]
fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "HTTP JavaScript execution backend is unavailable",
    )
}

pub(crate) fn ensure_available() -> io::Result<()> {
    if cfg!(feature = "inbound-http") {
        Ok(())
    } else {
        Err(unsupported())
    }
}

pub(crate) fn validate_source(source: &str) -> io::Result<()> {
    #[cfg(feature = "inbound-http")]
    {
        quickjs_engine::validate_syntax(source)
    }
    #[cfg(not(feature = "inbound-http"))]
    {
        let _ = source;
        Err(unsupported())
    }
}

#[cfg(feature = "inbound-http")]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn evaluate(
    source: std::sync::Arc<str>,
    is_response_phase: bool,
    request_json: String,
    response_json: Option<String>,
    argument: std::sync::Arc<str>,
    body_mode: super::script_config::BodyMode,
    body_bytes: Option<bytes::Bytes>,
    budget: super::body_budget::Budget,
    deadline: std::time::Instant,
    cancellation: tokio_util::sync::CancellationToken,
) -> io::Result<quickjs_engine::EngineOutput> {
    use super::diagnostics::{Counter, increment};

    increment(Counter::QueueRequested);
    let wait = deadline.saturating_duration_since(std::time::Instant::now());
    let permit = tokio::select! {
        biased;
        () = cancellation.cancelled() => {
            increment(Counter::QueueCancelled);
            return Err(io::ErrorKind::Interrupted.into());
        }
        result = tokio::time::timeout(wait, EXECUTION_LANE.acquire()) => match result {
            Ok(Ok(permit)) => {
                increment(Counter::QueueAcquired);
                permit
            }
            Ok(Err(_)) => {
                increment(Counter::QueueFailed);
                return Err(io::Error::other("HTTP script execution lane closed"));
            }
            Err(_) => {
                increment(Counter::QueueTimeout);
                return Err(io::ErrorKind::TimedOut.into());
            }
        }
    };
    increment(Counter::EvaluationEntered);
    increment(Counter::QuickjsEngineEntered);
    let cancel_worker = cancellation.clone();
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let input = quickjs_engine::EngineInput {
            source: &source,
            is_response_phase,
            request_json: &request_json,
            response_json: response_json.as_deref(),
            argument: &argument,
            body_mode,
            body_bytes: body_bytes.as_deref(),
        };
        quickjs_engine::evaluate(input, &budget, deadline, &cancel_worker)
    })
    .await
    .map_err(|_| io::Error::other("HTTP script worker panicked"))?;

    match &result {
        Ok(_) => increment(Counter::EvaluationSucceeded),
        Err(err) if err.kind() == io::ErrorKind::TimedOut => increment(Counter::EvaluationTimedOut),
        Err(err) if err.kind() == io::ErrorKind::Interrupted => {
            increment(Counter::EvaluationCancelled)
        }
        Err(_) => increment(Counter::EvaluationFailed),
    }
    result
}
