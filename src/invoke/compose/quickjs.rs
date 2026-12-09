//! Each call owns a QuickJS-NG runtime. The VM interrupt unwinds JS_Eval/JS_Call on this thread.
use libquickjs_ng_sys as js;
use std::{
    ffi::{CString, c_void},
    io, ptr, slice,
    time::Instant,
};

const HEAP_BYTES: usize = 48 * 1024 * 1024;

unsafe extern "C" fn interrupt(_: *mut js::JSContext, opaque: *mut c_void) -> i32 {
    // The deadline is on the caller's stack and outlives the runtime.
    i32::from(Instant::now() >= unsafe { *opaque.cast::<Instant>() })
}

struct Runtime(*mut js::JSRuntime);
impl Drop for Runtime {
    fn drop(&mut self) {
        unsafe { js::JS_FreeRuntime(self.0) };
    }
}
struct Context(*mut js::JSContext);
impl Drop for Context {
    fn drop(&mut self) {
        unsafe { js::JS_FreeContext(self.0) };
    }
}

struct Value<'a> {
    context: &'a Context,
    raw: js::JSValue,
}
impl Drop for Value<'_> {
    fn drop(&mut self) {
        unsafe { js::JS_FreeValue(self.context.0, self.raw) };
    }
}
impl Context {
    fn value(&self, raw: js::JSValue) -> io::Result<Value<'_>> {
        if unsafe { js::JS_Ext_IsException(raw) } {
            let _error = Value {
                context: self,
                raw: unsafe { js::JS_GetException(self.0) },
            };
            return Err(io::Error::other("script evaluation failed"));
        }
        Ok(Value { context: self, raw })
    }
    fn eval(&self, source: &str) -> io::Result<()> {
        let text = CString::new(source)?;
        self.value(unsafe {
            js::JS_Eval(
                self.0,
                text.as_ptr(),
                text.as_bytes().len(),
                c"compose.js".as_ptr(),
                js::JS_EVAL_TYPE_GLOBAL as i32,
            )
        })?;
        Ok(())
    }
}

pub(super) fn run(program: &str, input: &str, deadline: Instant) -> io::Result<String> {
    let raw = unsafe { js::JS_NewRuntime() };
    if raw.is_null() {
        return Err(io::ErrorKind::OutOfMemory.into());
    }
    let runtime = Runtime(raw);
    unsafe {
        js::JS_SetMaxStackSize(raw, 512 * 1024);
        js::JS_SetMemoryLimit(raw, HEAP_BYTES);
        js::JS_SetCanBlock(raw, false);
        js::JS_SetInterruptHandler(
            raw,
            Some(interrupt),
            ptr::from_ref(&deadline).cast_mut().cast(),
        );
    }
    let raw_ctx = unsafe { js::JS_NewContext(runtime.0) };
    if raw_ctx.is_null() {
        return Err(io::ErrorKind::OutOfMemory.into());
    }
    let context = Context(raw_ctx);
    context.eval("function __voleTick() {}")?;
    context.eval(super::PRELUDE)?;
    context.eval(super::CONFIG_PRELUDE)?;
    context.eval(program)?;
    let input = CString::new(input)?;
    let arg = context.value(unsafe {
        js::JS_ParseJSON(
            raw_ctx,
            input.as_ptr(),
            input.as_bytes().len(),
            c"config.json".as_ptr(),
        )
    })?;
    let global = context.value(unsafe { js::JS_GetGlobalObject(raw_ctx) })?;
    let function = context
        .value(unsafe { js::JS_GetPropertyStr(raw_ctx, global.raw, c"__voleCompose".as_ptr()) })?;
    let mut argument = arg.raw;
    let value = context
        .value(unsafe { js::JS_Call(raw_ctx, function.raw, global.raw, 1, &mut argument) })?;
    if !unsafe { js::JS_Ext_IsString(value.raw) } {
        return Err(io::Error::other("configuration result required"));
    }
    let mut len = 0;
    let text = unsafe { js::JS_ToCStringLen2(raw_ctx, &mut len, value.raw, false) };
    if text.is_null() {
        return Err(io::ErrorKind::OutOfMemory.into());
    }
    let result = if len <= crate::config::MAX_CONFIG_BYTES {
        str::from_utf8(unsafe { slice::from_raw_parts(text.cast::<u8>(), len) })
            .map(str::to_owned)
            .map_err(io::Error::other)
    } else {
        Err(io::Error::other("result byte limit"))
    };
    unsafe { js::JS_FreeCString(raw_ctx, text) };
    result
}
