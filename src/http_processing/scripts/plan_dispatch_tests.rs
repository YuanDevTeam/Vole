use super::*;
use crate::http_processing::{
    body::Entity,
    body_budget::{Budget, BudgetedBytes},
};
use std::{
    sync::Mutex,
    task::{Context, Waker},
    time::{Duration, Instant},
};
use tokio::task::coop;
use tokio_util::sync::CancellationToken;

#[derive(Default)]
struct BackendEvent {
    worker_budget_available: Mutex<Option<bool>>,
}
impl tracing::Subscriber for BackendEvent {
    fn enabled(&self, meta: &tracing::Metadata<'_>) -> bool {
        meta.target() == "vole::http_processing::script"
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        if event.metadata().fields().field("backend").is_some() {
            *self.worker_budget_available.lock().unwrap() = Some(coop::has_budget_remaining());
        }
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

fn observe(
    workers: usize,
    source: &'static str,
    metadata: serde_json::Value,
    body: Vec<u8>,
) -> (bool, bool, serde_json::Value, Vec<u8>) {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()
        .unwrap();
    // block_on runs on the test thread. Spawn onto an actual runtime worker.
    runtime
        .block_on(runtime.spawn(async move {
            let budget = Budget::default();
            let input = Entity::identity(BudgetedBytes::copy(&budget, &body).unwrap());
            let program = validate_source(source).unwrap();
            let backend = program.backend(&metadata, input.borrowed_body());
            let mut output = BudgetedBytes::new_fixed_output(&budget, body.len()).unwrap();
            let token = CancellationToken::new();
            let lane = InvocationLane::acquire(&token, Instant::now() + Duration::from_secs(1))
                .await
                .unwrap();
            let probe = Arc::new(BackendEvent::default());
            let dispatch = tracing::Dispatch::new(probe.clone());
            // A blocking section suspends the worker's cooperative budget. Mark
            // this poll exhausted and read the marker inside the real backend.
            let mut cx = Context::from_waker(Waker::noop());
            for _ in 0..1024 {
                let std::task::Poll::Ready(permit) = coop::poll_proceed(&mut cx) else {
                    break;
                };
                permit.made_progress();
            }
            assert!(
                !coop::has_budget_remaining(),
                "probe must start inside a budgeted worker"
            );
            let result = tracing::dispatcher::with_default(&dispatch, || {
                evaluate_backend_in_lane(
                    backend,
                    &metadata,
                    input.borrowed_body(),
                    &mut output,
                    None,
                    &token,
                    &lane,
                )
            })
            .unwrap();
            let original_budget = !probe
                .worker_budget_available
                .lock()
                .unwrap()
                .expect("backend completion event");
            let bytes = output.as_ref().to_vec();
            drop((output, input, lane));
            assert_eq!(budget.used(), 0);
            (backend.is_plan(), original_budget, result, bytes)
        }))
        .unwrap()
}

#[test]
fn only_bounded_plans_keep_multi_worker_dispatch() {
    let plan = "function rewrite(input){return {type:'modify',body:{kind:'text',data:input.body.data.replaceAll('a','b')}};}";
    let engine = "function rewrite(input){let status=input.response.status;return {type:status===200?'pass':'abort'};}";
    let metadata = serde_json::json!({"phase":"response","response":{"status":200,"headers":[]},"body":{"kind":"text"}});
    for workers in [1, 2] {
        let (planned, on_worker, result, out) =
            observe(workers, plan, metadata.clone(), b"aa".to_vec());
        assert!(planned);
        assert_eq!(result["type"], "modify");
        assert_eq!(out, b"bb");
        assert_eq!(
            on_worker,
            workers > 1,
            "bounded plan dispatch on {workers} worker(s)"
        );
        let (planned, on_worker, result, out) =
            observe(workers, engine, metadata.clone(), b"aa".to_vec());
        assert!(!planned && !on_worker);
        assert_eq!(result["type"], "pass");
        assert!(out.is_empty());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inline_plan_observes_cancellation_and_original_deadline() {
    tokio::spawn(async {
        use std::io::ErrorKind;
        let src = validate_source("function rewrite(input){return {type:'modify',body:{kind:'text',data:input.body.data.replaceAll('x','y')}};}").unwrap();
        let meta = serde_json::json!({"body":{"kind":"text"}});
        for cancelled in [true, false] {
            let budget = Budget::default();
            let input = Entity::identity(BudgetedBytes::copy(&budget,b"xx").unwrap());
            let mut out = BudgetedBytes::new_fixed_output(&budget, 2).unwrap();
            let backend = src.backend(&meta, input.borrowed_body());
            assert!(backend.is_plan());
            let token = CancellationToken::new();
            let lane = InvocationLane::acquire(&token, Instant::now()+Duration::from_secs(1)).await.unwrap();
            if cancelled { token.cancel(); } else { tokio::time::sleep_until(lane.deadline.into()).await; }
            let error = evaluate_backend_in_lane(backend,&meta,input.borrowed_body(),&mut out,None,&token,&lane).unwrap_err();
            assert_eq!(error.kind(), if cancelled { ErrorKind::Interrupted } else { ErrorKind::TimedOut });
            assert!(out.as_ref().is_empty());
            drop((input,out,lane));
            assert_eq!(budget.used(),0);
        }
    }).await.unwrap();
}
