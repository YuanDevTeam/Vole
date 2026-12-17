//! Bounded Android Logcat sink for Vole tracing events.
//!
//! Vole is embedded in both the foreground Compose App process and the `:vpn`
//! VpnService process, so it must not claim tracing's process-global slot.
//! Each public Invoke call and each Vole runtime thread enters this dispatcher
//! as a thread-local default instead.

use std::{
    ffi::{c_char, c_int},
    fmt::{self, Write as _},
    sync::{
        Mutex, Once, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use tracing::{
    Dispatch, Event, Level, Metadata, Subscriber,
    field::{Field, Visit},
    level_filters::LevelFilter,
    span::{Attributes, Id, Record},
    subscriber::Interest,
};

const TAG: &std::ffi::CStr = c"Vole";
// Reserve 1 byte for the trailing NUL terminator required by `__android_log_write`.
const MAX_EVENT_BYTES: usize = 2 * 1024;
const TRUNCATION_MARKER: &str = "...";
const DEBUG_EVENT_WINDOW: Duration = Duration::from_secs(1);
const DEBUG_EVENT_BUDGET: u32 = 64;

const ANDROID_LOG_VERBOSE: c_int = 2;
const ANDROID_LOG_DEBUG: c_int = 3;
const ANDROID_LOG_INFO: c_int = 4;
const ANDROID_LOG_WARN: c_int = 5;
const ANDROID_LOG_ERROR: c_int = 6;

#[link(name = "log")]
unsafe extern "C" {
    fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;
}

static DISPATCH: OnceLock<Dispatch> = OnceLock::new();
static ANNOUNCED: Once = Once::new();

/// Routes tracing events on the current thread to Android Logcat until the
/// returned guard is dropped, preserving any host subscriber afterward.
pub(crate) fn enter() -> tracing::dispatcher::DefaultGuard {
    let dispatch = DISPATCH.get_or_init(|| Dispatch::new(AndroidLogSubscriber::new()));
    let guard = tracing::dispatcher::set_default(dispatch);
    ANNOUNCED.call_once(|| {
        tracing::info!(target: "vole", "Android Logcat logging enabled");
    });
    guard
}

struct AndroidLogSubscriber {
    debug_events: DebugRateLimiter,
    next_span_id: AtomicU64,
}

impl AndroidLogSubscriber {
    fn new() -> Self {
        Self {
            debug_events: DebugRateLimiter::new(),
            next_span_id: AtomicU64::new(1),
        }
    }

    fn accepts(metadata: &Metadata<'_>) -> bool {
        metadata.is_event() && is_vole_target(metadata.target())
    }
}

impl Subscriber for AndroidLogSubscriber {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        Self::accepts(metadata)
    }

    fn register_callsite(&self, metadata: &'static Metadata<'static>) -> Interest {
        if Self::accepts(metadata) {
            Interest::always()
        } else {
            Interest::never()
        }
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::TRACE)
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        loop {
            let id = self.next_span_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return Id::from_u64(id);
            }
        }
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let metadata = event.metadata();
        if !self.enabled(metadata) {
            return;
        }
        if matches!(*metadata.level(), Level::TRACE | Level::DEBUG) {
            match self.debug_events.admit() {
                DebugAdmission::Allow { suppressed } => {
                    if suppressed != 0 {
                        let mut summary = FixedBuffer::new();
                        let _ = write!(
                            summary,
                            "[DEBUG] vole: suppressed_debug_events={suppressed}"
                        );
                        write_logcat(ANDROID_LOG_DEBUG, summary.as_c_ptr());
                    }
                }
                DebugAdmission::Deny => return,
            }
        }

        let mut output = FixedBuffer::new();
        let _ = write!(output, "{}: ", metadata.target());
        event.record(&mut EventVisitor::new(&mut output));
        write_logcat(android_priority(metadata.level()), output.as_c_ptr());
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

fn android_priority(level: &Level) -> c_int {
    match *level {
        Level::ERROR => ANDROID_LOG_ERROR,
        Level::WARN => ANDROID_LOG_WARN,
        Level::INFO => ANDROID_LOG_INFO,
        Level::DEBUG => ANDROID_LOG_DEBUG,
        Level::TRACE => ANDROID_LOG_VERBOSE,
    }
}

fn write_logcat(priority: c_int, message: *const c_char) {
    // SAFETY: `TAG` is a static NUL-terminated C string and `message` points to
    // a NUL-terminated buffer owned by the caller for the duration of the call.
    let _ = unsafe { __android_log_write(priority, TAG.as_ptr(), message) };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DebugAdmission {
    Allow { suppressed: u64 },
    Deny,
}

struct DebugRateLimiter {
    state: Mutex<DebugWindow>,
}

struct DebugWindow {
    started: Instant,
    emitted: u32,
    suppressed: u64,
}

impl DebugRateLimiter {
    fn new() -> Self {
        Self {
            state: Mutex::new(DebugWindow {
                started: Instant::now(),
                emitted: 0,
                suppressed: 0,
            }),
        }
    }

    fn admit(&self) -> DebugAdmission {
        let mut state = match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        let now = Instant::now();
        if now.duration_since(state.started) >= DEBUG_EVENT_WINDOW {
            let suppressed = state.suppressed;
            state.started = now;
            state.emitted = 1;
            state.suppressed = 0;
            return DebugAdmission::Allow { suppressed };
        }
        if state.emitted < DEBUG_EVENT_BUDGET {
            state.emitted += 1;
            DebugAdmission::Allow { suppressed: 0 }
        } else {
            state.suppressed = state.suppressed.saturating_add(1);
            DebugAdmission::Deny
        }
    }
}

fn is_vole_target(target: &str) -> bool {
    target == "vole"
        || target.starts_with("vole::")
        || target == "vole_netstack"
        || target.starts_with("vole_netstack::")
}

struct EventVisitor<'a> {
    output: &'a mut FixedBuffer,
    has_field: bool,
}

impl<'a> EventVisitor<'a> {
    fn new(output: &'a mut FixedBuffer) -> Self {
        Self {
            output,
            has_field: false,
        }
    }

    fn separator(&mut self) {
        if self.has_field {
            let _ = self.output.write_char(' ');
        }
        self.has_field = true;
    }
}

impl Visit for EventVisitor<'_> {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.separator();
        if field.name() == "message" {
            let _ = self.output.write_str(value);
        } else {
            let _ = write!(self.output, "{}={value}", field.name());
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.separator();
        if field.name() == "message" {
            let _ = write!(self.output, "{value:?}");
        } else {
            let _ = write!(self.output, "{}={value:?}", field.name());
        }
    }
}

struct FixedBuffer {
    bytes: [u8; MAX_EVENT_BYTES + 1],
    len: usize,
    truncated: bool,
}

impl FixedBuffer {
    const fn new() -> Self {
        Self {
            bytes: [0; MAX_EVENT_BYTES + 1],
            len: 0,
            truncated: false,
        }
    }

    fn as_c_ptr(&mut self) -> *const c_char {
        self.bytes[self.len] = 0;
        self.bytes.as_ptr().cast()
    }

    fn finish_truncation(&mut self) {
        if self.truncated {
            return;
        }
        self.truncated = true;
        let limit = MAX_EVENT_BYTES - TRUNCATION_MARKER.len();
        let mut keep = self.len.min(limit);
        while keep > 0 && !is_utf8_boundary(&self.bytes[..self.len], keep) {
            keep -= 1;
        }
        self.bytes[keep..keep + TRUNCATION_MARKER.len()]
            .copy_from_slice(TRUNCATION_MARKER.as_bytes());
        self.len = keep + TRUNCATION_MARKER.len();
    }
}

fn is_utf8_boundary(bytes: &[u8], index: usize) -> bool {
    index == 0 || index == bytes.len() || (bytes[index] & 0b1100_0000) != 0b1000_0000
}

impl fmt::Write for FixedBuffer {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        if self.truncated {
            return Ok(());
        }
        let max = MAX_EVENT_BYTES;
        for ch in value.chars() {
            let ch = if ch == '\0' { '?' } else { ch };
            let mut encoded = [0u8; 4];
            let slice = ch.encode_utf8(&mut encoded).as_bytes();
            if self.len + slice.len() > max {
                self.finish_truncation();
                return Ok(());
            }
            self.bytes[self.len..self.len + slice.len()].copy_from_slice(slice);
            self.len += slice.len();
        }
        Ok(())
    }
}
