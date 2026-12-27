//! Unified synchronous QuickJS-NG runtime for Surge/Loon/Stash-style HTTP scripts.
use super::super::body_budget::{Budget, BudgetedBytes, MAX_BODY};
use super::super::diagnostics;
use super::super::headers::Fields;
use super::super::script_config::BodyMode;
use libquickjs_ng_sys as qjs;
use serde::Deserialize;
use std::{
    ffi::{CString, c_void},
    io, ptr, slice,
    time::Instant,
};
use tokio_util::sync::CancellationToken;

const PRELUDE: &str = include_str!("runtime.js");
const HEAP_LIMIT: usize = 8 * 1024 * 1024;
const STACK_LIMIT: usize = 256 * 1024;
const MAX_SCRIPT_SOURCE: usize = 256 * 1024;

struct InterruptState<'a> {
    deadline: Instant,
    cancellation: &'a CancellationToken,
}

impl InterruptState<'_> {
    fn stopped(&self) -> Option<io::ErrorKind> {
        if self.cancellation.is_cancelled() {
            Some(io::ErrorKind::Interrupted)
        } else if Instant::now() >= self.deadline {
            Some(io::ErrorKind::TimedOut)
        } else {
            None
        }
    }
}

unsafe extern "C" fn interrupt(_: *mut qjs::JSContext, opaque: *mut c_void) -> i32 {
    let state = unsafe { &*opaque.cast::<InterruptState<'_>>() };
    i32::from(state.stopped().is_some())
}

struct Runtime(*mut qjs::JSRuntime);
impl Drop for Runtime {
    fn drop(&mut self) {
        unsafe { qjs::JS_FreeRuntime(self.0) };
    }
}

struct Context(*mut qjs::JSContext);
impl Context {
    fn new(runtime: &Runtime) -> io::Result<Self> {
        let raw_ctx = unsafe { qjs::JS_NewContext(runtime.0) };
        if raw_ctx.is_null() {
            return Err(io::ErrorKind::OutOfMemory.into());
        }
        diagnostics::context_created();
        Ok(Self(raw_ctx))
    }
}
impl Drop for Context {
    fn drop(&mut self) {
        unsafe { qjs::JS_FreeContext(self.0) };
        diagnostics::context_released();
    }
}

struct Value<'a> {
    context: &'a Context,
    raw: JsVal,
}
type JsVal = qjs::JSValue;

impl Drop for Value<'_> {
    fn drop(&mut self) {
        unsafe { qjs::JS_FreeValue(self.context.0, self.raw) };
    }
}

impl Context {
    fn check(&self, raw: JsVal) -> io::Result<Value<'_>> {
        if unsafe { qjs::JS_Ext_IsException(raw) } {
            let _exc = Value {
                context: self,
                raw: unsafe { qjs::JS_GetException(self.0) },
            };
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP script threw an exception",
            ));
        }
        Ok(Value { context: self, raw })
    }

    fn eval(&self, source: &str, filename: &std::ffi::CStr, flags: i32) -> io::Result<Value<'_>> {
        let csrc = CString::new(source).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "script contains interior NUL")
        })?;
        self.check(unsafe {
            qjs::JS_Eval(
                self.0,
                csrc.as_ptr(),
                csrc.as_bytes().len(),
                filename.as_ptr(),
                flags,
            )
        })
    }

    fn parse_json(&self, json: &str) -> io::Result<Value<'_>> {
        let cjson = CString::new(json).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid JSON bridge payload")
        })?;
        self.check(unsafe {
            qjs::JS_ParseJSON(
                self.0,
                cjson.as_ptr(),
                cjson.as_bytes().len(),
                c"input.json".as_ptr(),
            )
        })
    }

    fn new_string(&self, text: &str) -> io::Result<Value<'_>> {
        self.check(unsafe { qjs::JS_NewStringLen(self.0, text.as_ptr().cast(), text.len()) })
    }

    fn new_uint8_array(&self, bytes: &[u8]) -> io::Result<Value<'_>> {
        self.check(unsafe { qjs::JS_NewUint8ArrayCopy(self.0, bytes.as_ptr(), bytes.len()) })
    }

    fn set_prop(&self, target: JsVal, name: &std::ffi::CStr, value: Value<'_>) -> io::Result<()> {
        // JS_SetPropertyStr consumes ownership of `value.raw`.
        let raw = value.raw;
        std::mem::forget(value);
        let rc = unsafe { qjs::JS_SetPropertyStr(self.0, target, name.as_ptr(), raw) };
        if rc < 0 {
            let _exc = Value {
                context: self,
                raw: unsafe { qjs::JS_GetException(self.0) },
            };
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "failed to bind script property",
            ));
        }
        Ok(())
    }
}

fn wrap_script(source: &str) -> String {
    let mut wrapped = String::with_capacity(source.len() + 24);
    wrapped.push_str("(function(){\n");
    wrapped.push_str(source);
    wrapped.push_str("\n})();");
    wrapped
}

/// Compile-only JavaScript syntax check via QuickJS-NG without executing user code.
pub(crate) fn validate_syntax(source: &str) -> io::Result<()> {
    if source.trim().is_empty()
        || source.len() > MAX_SCRIPT_SOURCE
        || source.as_bytes().contains(&0)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid HTTP script source",
        ));
    }
    let raw_rt = unsafe { qjs::JS_NewRuntime() };
    if raw_rt.is_null() {
        return Err(io::ErrorKind::OutOfMemory.into());
    }
    let runtime = Runtime(raw_rt);
    unsafe {
        qjs::JS_SetMemoryLimit(raw_rt, HEAP_LIMIT);
        qjs::JS_SetMaxStackSize(raw_rt, STACK_LIMIT);
        qjs::JS_SetCanBlock(raw_rt, false);
    }
    let context = Context::new(&runtime)?;
    let wrapped = wrap_script(source);
    let flags = (qjs::JS_EVAL_TYPE_GLOBAL | qjs::JS_EVAL_FLAG_COMPILE_ONLY) as i32;
    context
        .eval(&wrapped, c"script.js", flags)
        .map(|_| ())
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid HTTP JavaScript syntax",
            )
        })
}

pub(crate) struct EngineInput<'a> {
    pub(crate) source: &'a str,
    pub(crate) is_response_phase: bool,
    pub(crate) request_json: &'a str,
    pub(crate) response_json: Option<&'a str>,
    pub(crate) argument: &'a str,
    pub(crate) body_mode: BodyMode,
    pub(crate) body_bytes: Option<&'a [u8]>,
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "lowercase")]
enum RawOutcome {
    Pass {
        #[serde(default)]
        logs: Vec<String>,
    },
    Abort {
        #[serde(default)]
        logs: Vec<String>,
    },
    Respond {
        status: u16,
        #[serde(default)]
        headers: Vec<[String; 2]>,
        #[serde(rename = "bodyKind")]
        body_kind: String,
        #[serde(default)]
        logs: Vec<String>,
    },
    Modify {
        url: Option<String>,
        method: Option<String>,
        status: Option<u16>,
        headers: Option<Vec<[String; 2]>>,
        #[serde(rename = "bodyKind")]
        body_kind: String,
        #[serde(default)]
        logs: Vec<String>,
    },
}

pub(crate) enum EngineBody {
    None,
    Text(BudgetedBytes),
    Bytes(BudgetedBytes),
}

pub(crate) enum EngineAction {
    Pass,
    Abort,
    Respond {
        status: u16,
        headers: Fields,
        body: EngineBody,
    },
    Modify {
        url: Option<String>,
        method: Option<String>,
        status: Option<u16>,
        headers: Option<Fields>,
        body: EngineBody,
    },
}

pub(crate) struct EngineOutput {
    pub(crate) action: EngineAction,
    pub(crate) logs: Vec<String>,
}

fn copy_to_budgeted(budget: &Budget, bytes: &[u8]) -> io::Result<BudgetedBytes> {
    if bytes.len() > MAX_BODY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "script body exceeds maximum size",
        ));
    }
    let mut out = BudgetedBytes::new(budget, bytes.len())
        .ok_or_else(|| io::Error::new(io::ErrorKind::OutOfMemory, "body workspace exceeded"))?;
    out.extend(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::OutOfMemory, "body workspace exceeded"))?;
    Ok(out)
}

fn extract_result_body(
    context: &Context,
    global: JsVal,
    body_kind: &str,
    budget: &Budget,
) -> io::Result<EngineBody> {
    match body_kind {
        "none" => Ok(EngineBody::None),
        "text" => {
            let val = context.check(unsafe {
                qjs::JS_GetPropertyStr(context.0, global, c"__voleResultBody".as_ptr())
            })?;
            let mut len = 0usize;
            let ptr = unsafe { qjs::JS_ToCStringLen2(context.0, &mut len, val.raw, false) };
            if ptr.is_null() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "failed to extract script text body",
                ));
            }
            let bytes = unsafe { slice::from_raw_parts(ptr.cast::<u8>(), len) };
            let copied = copy_to_budgeted(budget, bytes);
            unsafe { qjs::JS_FreeCString(context.0, ptr) };
            Ok(EngineBody::Text(copied?))
        }
        "bytes" => {
            let val = context.check(unsafe {
                qjs::JS_GetPropertyStr(context.0, global, c"__voleResultBody".as_ptr())
            })?;
            let mut offset = 0usize;
            let mut byte_len = 0usize;
            let mut bytes_per_elem = 0usize;
            let ab = context.check(unsafe {
                qjs::JS_GetTypedArrayBuffer(
                    context.0,
                    val.raw,
                    &mut offset,
                    &mut byte_len,
                    &mut bytes_per_elem,
                )
            })?;
            let mut total_len = 0usize;
            let ptr = unsafe { qjs::JS_GetArrayBuffer(context.0, &mut total_len, ab.raw) };
            if ptr.is_null()
                || offset
                    .checked_add(byte_len)
                    .is_none_or(|end| end > total_len)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "failed to extract script binary body",
                ));
            }
            let bytes = unsafe { slice::from_raw_parts(ptr.add(offset), byte_len) };
            Ok(EngineBody::Bytes(copy_to_budgeted(budget, bytes)?))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unknown script body kind",
        )),
    }
}

pub(crate) fn evaluate(
    input: EngineInput<'_>,
    budget: &Budget,
    deadline: Instant,
    cancellation: &CancellationToken,
) -> io::Result<EngineOutput> {
    let state = InterruptState {
        deadline,
        cancellation,
    };
    if let Some(kind) = state.stopped() {
        return Err(kind.into());
    }
    let raw_rt = unsafe { qjs::JS_NewRuntime() };
    if raw_rt.is_null() {
        return Err(io::ErrorKind::OutOfMemory.into());
    }
    let runtime = Runtime(raw_rt);
    unsafe {
        qjs::JS_SetMemoryLimit(raw_rt, HEAP_LIMIT);
        qjs::JS_SetMaxStackSize(raw_rt, STACK_LIMIT);
        qjs::JS_SetCanBlock(raw_rt, false);
        qjs::JS_SetInterruptHandler(
            raw_rt,
            Some(interrupt),
            ptr::from_ref(&state).cast_mut().cast(),
        );
    }
    let context = Context::new(&runtime)?;
    let result = (|| -> io::Result<EngineOutput> {
        context.eval(PRELUDE, c"runtime.js", qjs::JS_EVAL_TYPE_GLOBAL as i32)?;

        let global = context.check(unsafe { qjs::JS_GetGlobalObject(context.0) })?;
        let req_obj = context.parse_json(input.request_json)?;
        if !input.is_response_phase
            && let Some(bytes) = input.body_bytes
        {
            match input.body_mode {
                BodyMode::Text => {
                    let text = std::str::from_utf8(bytes).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 request body")
                    })?;
                    let body_val = context.new_string(text)?;
                    context.set_prop(req_obj.raw, c"body", body_val)?;
                }
                BodyMode::Bytes => {
                    let body_val = context.new_uint8_array(bytes)?;
                    context.set_prop(req_obj.raw, c"body", body_val)?;
                }
                BodyMode::None => {}
            }
        }
        context.set_prop(global.raw, c"$request", req_obj)?;

        if let Some(resp_json) = input.response_json {
            let resp_obj = context.parse_json(resp_json)?;
            if input.is_response_phase
                && let Some(bytes) = input.body_bytes
            {
                match input.body_mode {
                    BodyMode::Text => {
                        let text = std::str::from_utf8(bytes).map_err(|_| {
                            io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 response body")
                        })?;
                        let body_val = context.new_string(text)?;
                        context.set_prop(resp_obj.raw, c"body", body_val)?;
                    }
                    BodyMode::Bytes => {
                        let body_val = context.new_uint8_array(bytes)?;
                        context.set_prop(resp_obj.raw, c"body", body_val)?;
                    }
                    BodyMode::None => {}
                }
            }
            context.set_prop(global.raw, c"$response", resp_obj)?;
        }

        let arg_val = context.new_string(input.argument)?;
        context.set_prop(global.raw, c"$argument", arg_val)?;

        let wrapped = wrap_script(input.source);
        context.eval(&wrapped, c"script.js", qjs::JS_EVAL_TYPE_GLOBAL as i32)?;
        if let Some(kind) = state.stopped() {
            return Err(kind.into());
        }

        let finalize = context.check(unsafe {
            qjs::JS_GetPropertyStr(context.0, global.raw, c"__voleFinalize".as_ptr())
        })?;
        let mut phase_arg = unsafe {
            qjs::JS_Ext_NewSpecialValue(qjs::JS_TAG_BOOL, u32::from(input.is_response_phase))
        };
        let summary_val = context.check(unsafe {
            qjs::JS_Call(context.0, finalize.raw, global.raw, 1, &mut phase_arg)
        })?;
        let mut len = 0usize;
        let ptr = unsafe { qjs::JS_ToCStringLen2(context.0, &mut len, summary_val.raw, false) };
        if ptr.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "failed to read script summary",
            ));
        }
        let summary_str = unsafe {
            std::str::from_utf8(slice::from_raw_parts(ptr.cast::<u8>(), len))
                .map(str::to_owned)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 summary"))
        };
        unsafe { qjs::JS_FreeCString(context.0, ptr) };
        let raw: RawOutcome = serde_json::from_str(&summary_str?).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid script summary JSON")
        })?;

        let to_fields = |pairs: Vec<[String; 2]>| -> Fields {
            pairs.into_iter().map(|[k, v]| (k, v)).collect()
        };

        match raw {
            RawOutcome::Pass { logs } => Ok(EngineOutput {
                action: EngineAction::Pass,
                logs,
            }),
            RawOutcome::Abort { logs } => Ok(EngineOutput {
                action: EngineAction::Abort,
                logs,
            }),
            RawOutcome::Respond {
                status,
                headers,
                body_kind,
                logs,
            } => {
                let body = extract_result_body(&context, global.raw, &body_kind, budget)?;
                Ok(EngineOutput {
                    action: EngineAction::Respond {
                        status,
                        headers: to_fields(headers),
                        body,
                    },
                    logs,
                })
            }
            RawOutcome::Modify {
                url,
                method,
                status,
                headers,
                body_kind,
                logs,
            } => {
                let body = extract_result_body(&context, global.raw, &body_kind, budget)?;
                Ok(EngineOutput {
                    action: EngineAction::Modify {
                        url,
                        method,
                        status,
                        headers: headers.map(to_fields),
                        body,
                    },
                    logs,
                })
            }
        }
    })();

    match result {
        Ok(output) => Ok(output),
        Err(err) => {
            if let Some(kind) = state.stopped() {
                Err(kind.into())
            } else {
                Err(err)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_processing::body_budget::WORKSPACE;
    use std::time::Duration;

    fn req_json() -> &'static str {
        r#"{"url":"https://api.example.test/v1","method":"POST","headers":{}}"#
    }

    #[test]
    fn uint8array_view_offset_and_unicode_text_output() {
        let budget = Budget::default();
        let cancel = CancellationToken::new();

        // Subarray view with non-zero byteOffset must copy only the sliced bytes.
        let out = evaluate(
            EngineInput {
                source: r#"
                    const full = new Uint8Array([10, 20, 30, 40, 50, 60]);
                    const view = full.subarray(2, 5);
                    $done({ body: view });
                "#,
                is_response_phase: false,
                request_json: req_json(),
                response_json: None,
                argument: "",
                body_mode: BodyMode::Bytes,
                body_bytes: Some(&[1, 2]),
            },
            &budget,
            Instant::now() + Duration::from_secs(2),
            &cancel,
        )
        .unwrap();
        match out.action {
            EngineAction::Modify {
                body: EngineBody::Bytes(bytes),
                ..
            } => {
                assert_eq!(bytes.as_ref(), &[30, 40, 50]);
                drop(bytes);
            }
            _ => panic!("expected Modify with Bytes body"),
        }
        assert_eq!(budget.used(), 0);

        // Multi-byte UTF-8 text output round-trips cleanly.
        let text_out = evaluate(
            EngineInput {
                source: r#"$done({ body: $request.body + ":改写😀" });"#,
                is_response_phase: false,
                request_json: req_json(),
                response_json: None,
                argument: "",
                body_mode: BodyMode::Text,
                body_bytes: Some("你好".as_bytes()),
            },
            &budget,
            Instant::now() + Duration::from_secs(2),
            &cancel,
        )
        .unwrap();
        match text_out.action {
            EngineAction::Modify {
                body: EngineBody::Text(bytes),
                ..
            } => {
                assert_eq!(bytes.as_ref(), "你好:改写😀".as_bytes());
                drop(bytes);
            }
            _ => panic!("expected Modify with Text body"),
        }
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn body_budget_rejects_oversized_allocation_without_leaking() {
        let budget = Budget::default();
        let blocker = budget.reserve(WORKSPACE - 32).unwrap();
        let err = evaluate(
            EngineInput {
                source: r#"$done({ body: "x".repeat(128) });"#,
                is_response_phase: false,
                request_json: req_json(),
                response_json: None,
                argument: "",
                body_mode: BodyMode::None,
                body_bytes: None,
            },
            &budget,
            Instant::now() + Duration::from_secs(2),
            &CancellationToken::new(),
        )
        .err()
        .expect("output exceeding remaining budget must fail");
        assert_eq!(err.kind(), io::ErrorKind::OutOfMemory);
        drop(blocker);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn timeout_and_cancellation_unwind_and_subsequent_call_recovers() {
        let budget = Budget::default();

        // Infinite loop unwinds via interrupt handler before timeout.
        let timeout_err = evaluate(
            EngineInput {
                source: "while (true) {}",
                is_response_phase: false,
                request_json: req_json(),
                response_json: None,
                argument: "",
                body_mode: BodyMode::None,
                body_bytes: None,
            },
            &budget,
            Instant::now() + Duration::from_millis(25),
            &CancellationToken::new(),
        )
        .err()
        .expect("infinite loop must time out");
        assert_eq!(timeout_err.kind(), io::ErrorKind::TimedOut);

        // Tight deadline expiring during runtime prelude/setup must still report TimedOut.
        let prelude_timeout = evaluate(
            EngineInput {
                source: "while (true) {}",
                is_response_phase: false,
                request_json: req_json(),
                response_json: None,
                argument: "",
                body_mode: BodyMode::None,
                body_bytes: None,
            },
            &budget,
            Instant::now() + Duration::from_micros(1),
            &CancellationToken::new(),
        )
        .err()
        .expect("tiny deadline must time out");
        assert_eq!(prelude_timeout.kind(), io::ErrorKind::TimedOut);

        // Pre-cancelled token fails immediately with Interrupted.
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let cancel_err = evaluate(
            EngineInput {
                source: "$done({});",
                is_response_phase: false,
                request_json: req_json(),
                response_json: None,
                argument: "",
                body_mode: BodyMode::None,
                body_bytes: None,
            },
            &budget,
            Instant::now() + Duration::from_secs(2),
            &cancelled,
        )
        .err()
        .expect("cancelled call must return Interrupted");
        assert_eq!(cancel_err.kind(), io::ErrorKind::Interrupted);

        // Subsequent call recovers cleanly.
        let ok = evaluate(
            EngineInput {
                source: r#"console.log("ok"); $done({ body: "recovered" });"#,
                is_response_phase: false,
                request_json: req_json(),
                response_json: None,
                argument: "",
                body_mode: BodyMode::None,
                body_bytes: None,
            },
            &budget,
            Instant::now() + Duration::from_secs(2),
            &CancellationToken::new(),
        )
        .unwrap();
        assert_eq!(ok.logs, vec!["ok"]);
        match ok.action {
            EngineAction::Modify {
                body: EngineBody::Text(bytes),
                ..
            } => {
                assert_eq!(bytes.as_ref(), b"recovered");
                drop(bytes);
            }
            _ => panic!("expected recovered Modify"),
        }
        assert_eq!(budget.used(), 0);
    }
}
