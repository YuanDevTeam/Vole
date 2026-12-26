//! Session-local levels, bounded history, structured fields, and panic capture.

use crate::config::LogLevel;
use std::{
    any::Any,
    cell::{Cell, RefCell},
    collections::VecDeque,
    fmt::Write as _,
    sync::{
        Arc, Mutex, Once, OnceLock,
        atomic::{AtomicU8, AtomicU64, Ordering},
    },
};
use tokio::sync::broadcast;
use tracing::{
    Dispatch, Event, Metadata, Subscriber,
    field::{Field, Visit},
    level_filters::LevelFilter,
    span::{Attributes, Id, Record},
    subscriber::Interest,
};
use tracing_core::span::Current;

pub(crate) const LOG_CAPACITY: usize = 128;
pub(crate) const LOG_HISTORY_CAPACITY: usize = 512;
const MAX_PANIC_MESSAGE_CHARS: usize = 512;
const MAX_PANIC_LOCATION_CHARS: usize = 256;

static PANIC_HOOK_INSTALLED: Once = Once::new();
// Keep a live NoSubscriber Dispatch registered so tracing-core leaves its
// single-dispatcher fast path when a scoped Filtered dispatcher coexists with
// threads that have no thread-local subscriber.
static SCOPED_CALLSITE_GUARD: OnceLock<Dispatch> = OnceLock::new();

thread_local! {
    static IN_PANIC_HOOK: Cell<bool> = const { Cell::new(false) };
    static LAST_PANIC: RefCell<Option<(String, Option<String>)>> = const { RefCell::new(None) };
}

struct PanicHookGuard;

impl Drop for PanicHookGuard {
    fn drop(&mut self) {
        IN_PANIC_HOOK.with(|active| active.set(false));
    }
}

pub(crate) fn install_panic_hook() {
    PANIC_HOOK_INSTALLED.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let entered = IN_PANIC_HOOK.with(|active| {
                if active.get() {
                    false
                } else {
                    active.set(true);
                    true
                }
            });
            if entered {
                let _guard = PanicHookGuard;
                let message = format_panic_payload(info.payload());
                let location = info.location().map(|loc| {
                    truncate_chars(
                        &format!("{}:{}:{}", loc.file(), loc.line(), loc.column()),
                        MAX_PANIC_LOCATION_CHARS,
                    )
                });
                LAST_PANIC.with(|slot| {
                    *slot.borrow_mut() = Some((message.clone(), location.clone()));
                });
                tracing::error!(
                    target: "vole::panic",
                    location = location.as_deref().unwrap_or("unknown"),
                    detail = %message,
                    "panic caught"
                );
            }
            previous(info);
        }));
    });
}

pub(crate) fn format_panic_payload(payload: &(dyn Any + Send)) -> String {
    let raw = if let Some(text) = payload.downcast_ref::<&str>() {
        *text
    } else if let Some(text) = payload.downcast_ref::<String>() {
        text.as_str()
    } else {
        "non-string panic payload"
    };
    truncate_chars(raw, MAX_PANIC_MESSAGE_CHARS)
}

#[cfg_attr(not(any(feature = "invoke", feature = "ffi", test)), allow(dead_code))]
pub(crate) fn describe_panic(payload: &(dyn Any + Send)) -> String {
    let message = format_panic_payload(payload);
    let location = LAST_PANIC.with(|slot| {
        let mut slot = slot.borrow_mut();
        match slot.take() {
            Some((recorded, location)) if recorded == message => location,
            _ => None,
        }
    });
    match location {
        Some(location) => format!("{message} at {location}"),
        None => message,
    }
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    const MARKER: &str = "...";
    let mut chars = text.chars();
    let mut count = 0usize;
    let mut cut_index = None;
    let keep = max_chars.saturating_sub(MARKER.len());
    while let Some(ch) = chars.next() {
        if count == keep {
            cut_index = Some(text.len() - chars.as_str().len() - ch.len_utf8());
        }
        count += 1;
        if count > max_chars {
            let mut out = String::with_capacity(cut_index.unwrap_or(0) + MARKER.len());
            if let Some(end) = cut_index {
                out.push_str(&text[..end]);
            }
            out.push_str(MARKER);
            return out;
        }
    }
    text.to_owned()
}

pub(crate) fn dispatch(level: LogLevel) -> Dispatch {
    SCOPED_CALLSITE_GUARD
        .get_or_init(|| Dispatch::new(tracing_core::subscriber::NoSubscriber::default()));
    let (inner, logs) = tracing::dispatcher::get_default(|current| {
        if let Some(filtered) = current.downcast_ref::<Filtered>() {
            (filtered.inner.clone(), filtered.logs.clone())
        } else {
            (current.clone(), Arc::new(RuntimeLog::new(level)))
        }
    });
    Dispatch::new(Filtered { inner, logs })
}

pub(crate) fn current() -> Option<Arc<RuntimeLog>> {
    tracing::dispatcher::get_default(|current| {
        current.downcast_ref::<Filtered>().map(|f| f.logs.clone())
    })
}

fn number(level: LogLevel) -> u8 {
    match level {
        LogLevel::Silent => 0,
        LogLevel::Error => 1,
        LogLevel::Warning => 2,
        LogLevel::Info => 3,
        LogLevel::Debug => 4,
    }
}

fn event_number(level: &tracing::Level) -> u8 {
    match *level {
        tracing::Level::ERROR => 1,
        tracing::Level::WARN => 2,
        tracing::Level::INFO => 3,
        _ => 4,
    }
}

pub(crate) fn format_utc_millis(time: time::OffsetDateTime) -> String {
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        time.year(),
        u8::from(time.month()),
        time.day(),
        time.hour(),
        time.minute(),
        time.second(),
        time.millisecond(),
    )
}

pub(crate) struct LogHistorySnapshot {
    pub(crate) records: Vec<Arc<LogEvent>>,
    pub(crate) latest_seq: u64,
    pub(crate) earliest_seq: u64,
}

struct LogState {
    history: VecDeque<Arc<LogEvent>>,
    channel: Option<broadcast::Sender<Arc<LogEvent>>>,
}

pub(crate) struct RuntimeLog {
    level: AtomicU8,
    seq: AtomicU64,
    state: Mutex<LogState>,
}

impl RuntimeLog {
    pub(crate) fn new(level: LogLevel) -> Self {
        let logs = Self {
            level: AtomicU8::new(0),
            seq: AtomicU64::new(1),
            state: Mutex::new(LogState {
                history: VecDeque::new(),
                channel: None,
            }),
        };
        logs.set_level(level);
        logs
    }

    pub(crate) fn set_level(&self, level: LogLevel) {
        self.level.store(number(level), Ordering::Relaxed);
    }

    pub(crate) fn level(&self) -> LogLevel {
        match self.level.load(Ordering::Relaxed) {
            0 => LogLevel::Silent,
            1 => LogLevel::Error,
            2 => LogLevel::Warning,
            3 => LogLevel::Info,
            _ => LogLevel::Debug,
        }
    }

    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        event_number(metadata.level()) <= number(self.level())
    }

    #[cfg(test)]
    fn has_subscribers(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .channel
            .as_ref()
            .is_some_and(|sender| sender.receiver_count() != 0)
    }

    #[cfg(test)]
    pub(crate) fn subscribe(self: &Arc<Self>) -> LogSubscription {
        self.subscribe_with_replay(false, None).1
    }

    pub(crate) fn subscribe_with_replay(
        self: &Arc<Self>,
        replay: bool,
        since_seq: Option<u64>,
    ) -> (Vec<Arc<LogEvent>>, LogSubscription) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let replayed = if replay || since_seq.is_some() {
            state
                .history
                .iter()
                .filter(|event| since_seq.is_none_or(|since| event.seq > since))
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        let receiver = state
            .channel
            .get_or_insert_with(|| broadcast::channel(LOG_CAPACITY).0)
            .subscribe();
        (
            replayed,
            LogSubscription {
                logs: self.clone(),
                receiver: Some(receiver),
            },
        )
    }

    pub(crate) fn history(
        &self,
        level: LogLevel,
        since_seq: Option<u64>,
        limit: usize,
    ) -> LogHistorySnapshot {
        let limit = limit.min(LOG_HISTORY_CAPACITY);
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let earliest_seq = state.history.front().map_or(0, |event| event.seq);
        let latest_seq = state.history.back().map_or(0, |event| event.seq);
        if limit == 0 {
            return LogHistorySnapshot {
                records: Vec::new(),
                latest_seq,
                earliest_seq,
            };
        }
        let records = if let Some(since) = since_seq {
            state
                .history
                .iter()
                .filter(|event| event.seq > since && event.matches(level))
                .take(limit)
                .cloned()
                .collect()
        } else {
            let mut matching: Vec<Arc<LogEvent>> = state
                .history
                .iter()
                .rev()
                .filter(|event| event.matches(level))
                .take(limit)
                .cloned()
                .collect();
            matching.reverse();
            matching
        };
        LogHistorySnapshot {
            records,
            latest_seq,
            earliest_seq,
        }
    }

    fn event(&self, event: &Event<'_>) {
        if !self.enabled(event.metadata()) {
            return;
        }
        let target = event.metadata().target().to_owned();
        let mut captured = EventFields {
            payload: target.clone(),
            target,
            message: None,
            fields: Vec::new(),
        };
        event.record(&mut captured);
        let message = captured.message.unwrap_or_else(|| captured.target.clone());
        let level = event_number(event.metadata().level());
        let time = time::OffsetDateTime::now_utc();

        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let value = Arc::new(LogEvent {
            seq,
            level,
            target: captured.target,
            message,
            fields: captured.fields,
            payload: captured.payload,
            time,
        });
        if state.history.len() == LOG_HISTORY_CAPACITY {
            state.history.pop_front();
        }
        state.history.push_back(Arc::clone(&value));
        if let Some(sender) = state.channel.as_ref() {
            let _ = sender.send(value);
        }
    }
}

pub(crate) struct LogSubscription {
    logs: Arc<RuntimeLog>,
    receiver: Option<broadcast::Receiver<Arc<LogEvent>>>,
}

impl LogSubscription {
    pub(crate) async fn recv(&mut self) -> Option<Arc<LogEvent>> {
        match self.receiver.as_mut()?.recv().await {
            Ok(event) => Some(event),
            Err(broadcast::error::RecvError::Lagged(dropped)) => {
                Some(Arc::new(LogEvent::lagged(dropped)))
            }
            Err(broadcast::error::RecvError::Closed) => None,
        }
    }
}

impl Drop for LogSubscription {
    fn drop(&mut self) {
        self.receiver.take();
        let mut state = self
            .logs
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state
            .channel
            .as_ref()
            .is_some_and(|sender| sender.receiver_count() == 0)
        {
            state.channel = None;
        }
    }
}

pub(crate) struct LogEvent {
    seq: u64,
    level: u8,
    target: String,
    message: String,
    fields: Vec<(String, serde_json::Value)>,
    payload: String,
    time: time::OffsetDateTime,
}

impl LogEvent {
    fn lagged(dropped: u64) -> Self {
        Self {
            seq: 0,
            level: number(LogLevel::Warning),
            target: "vole::logging".to_owned(),
            message: "controller log subscriber lagged".to_owned(),
            fields: vec![("dropped".to_owned(), serde_json::Value::from(dropped))],
            payload: format!(
                "vole::logging dropped={dropped} message=controller log subscriber lagged"
            ),
            time: time::OffsetDateTime::now_utc(),
        }
    }

    pub(crate) fn seq(&self) -> u64 {
        self.seq
    }

    pub(crate) fn matches(&self, level: LogLevel) -> bool {
        self.level <= number(level)
    }

    pub(crate) fn json(&self, structured: bool) -> serde_json::Value {
        let level = match self.level {
            1 => "error",
            2 => "warning",
            3 => "info",
            _ => "debug",
        };
        if structured {
            let mut fields = serde_json::Map::with_capacity(self.fields.len());
            for (key, value) in &self.fields {
                fields.insert(key.clone(), value.clone());
            }
            serde_json::json!({
                "seq": self.seq,
                "ts": format_utc_millis(self.time),
                "time": format!(
                    "{:02}:{:02}:{:02}",
                    self.time.hour(),
                    self.time.minute(),
                    self.time.second()
                ),
                "level": if level == "warning" { "warn" } else { level },
                "target": self.target,
                "message": self.message,
                "payload": self.payload,
                "fields": serde_json::Value::Object(fields),
            })
        } else {
            serde_json::json!({"type": level, "payload": self.payload})
        }
    }
}

#[cfg(feature = "invoke")]
pub(crate) fn format_event(event: &Event<'_>) -> String {
    let mut fields = PayloadFields {
        payload: event.metadata().target().to_owned(),
    };
    event.record(&mut fields);
    fields.payload
}

#[cfg(feature = "invoke")]
pub(crate) fn format_event_json(event: &Event<'_>, seq: u64) -> serde_json::Value {
    let target = event.metadata().target().to_owned();
    let mut captured = EventFields {
        payload: target.clone(),
        target,
        message: None,
        fields: Vec::new(),
    };
    event.record(&mut captured);
    let message = captured.message.unwrap_or_else(|| captured.target.clone());
    let level = match *event.metadata().level() {
        tracing::Level::ERROR => "error",
        tracing::Level::WARN => "warn",
        tracing::Level::INFO => "info",
        tracing::Level::DEBUG => "debug",
        tracing::Level::TRACE => "trace",
    };
    let mut fields = serde_json::Map::with_capacity(captured.fields.len());
    for (key, value) in captured.fields {
        fields.insert(key, value);
    }
    serde_json::json!({
        "ts": format_utc_millis(time::OffsetDateTime::now_utc()),
        "seq": seq,
        "level": level,
        "target": captured.target,
        "message": message,
        "fields": serde_json::Value::Object(fields),
    })
}

#[cfg(feature = "invoke")]
struct PayloadFields {
    payload: String,
}

#[cfg(feature = "invoke")]
impl Visit for PayloadFields {
    fn record_str(&mut self, field: &Field, value: &str) {
        let _ = write!(self.payload, " {}={value}", field.name());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        let _ = write!(self.payload, " {}={value:?}", field.name());
    }
}

struct EventFields {
    target: String,
    message: Option<String>,
    fields: Vec<(String, serde_json::Value)>,
    payload: String,
}

impl EventFields {
    fn push_value(
        &mut self,
        field: &Field,
        value: serde_json::Value,
        display: impl FnOnce() -> String,
    ) {
        if field.name() == "message" {
            self.message = Some(display());
        } else {
            self.fields.push((field.name().to_owned(), value));
        }
    }
}

impl Visit for EventFields {
    fn record_f64(&mut self, field: &Field, value: f64) {
        let _ = write!(self.payload, " {}={value}", field.name());
        let json = serde_json::Number::from_f64(value)
            .map(serde_json::Value::Number)
            .unwrap_or_else(|| serde_json::Value::String(value.to_string()));
        self.push_value(field, json, || value.to_string());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        let _ = write!(self.payload, " {}={value}", field.name());
        self.push_value(field, serde_json::Value::from(value), || value.to_string());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        let _ = write!(self.payload, " {}={value}", field.name());
        self.push_value(field, serde_json::Value::from(value), || value.to_string());
    }

    fn record_i128(&mut self, field: &Field, value: i128) {
        let _ = write!(self.payload, " {}={value}", field.name());
        let json = i64::try_from(value)
            .map(serde_json::Value::from)
            .unwrap_or_else(|_| serde_json::Value::String(value.to_string()));
        self.push_value(field, json, || value.to_string());
    }

    fn record_u128(&mut self, field: &Field, value: u128) {
        let _ = write!(self.payload, " {}={value}", field.name());
        let json = u64::try_from(value)
            .map(serde_json::Value::from)
            .unwrap_or_else(|_| serde_json::Value::String(value.to_string()));
        self.push_value(field, json, || value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        let _ = write!(self.payload, " {}={value}", field.name());
        self.push_value(field, serde_json::Value::Bool(value), || value.to_string());
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        let _ = write!(self.payload, " {}={value}", field.name());
        if field.name() == "message" {
            self.message = Some(value.to_owned());
        } else {
            self.fields.push((
                field.name().to_owned(),
                serde_json::Value::String(value.to_owned()),
            ));
        }
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        let formatted = value.to_string();
        let _ = write!(self.payload, " {}={formatted}", field.name());
        if field.name() == "message" {
            self.message = Some(formatted);
        } else {
            self.fields.push((
                field.name().to_owned(),
                serde_json::Value::String(formatted),
            ));
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        let formatted = format!("{value:?}");
        let _ = write!(self.payload, " {}={formatted}", field.name());
        if field.name() == "message" {
            self.message = Some(formatted);
        } else {
            self.fields.push((
                field.name().to_owned(),
                serde_json::Value::String(formatted),
            ));
        }
    }
}

struct Filtered {
    inner: Dispatch,
    logs: Arc<RuntimeLog>,
}

impl Subscriber for Filtered {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        self.logs.enabled(metadata)
    }

    fn register_callsite(&self, metadata: &'static Metadata<'static>) -> Interest {
        let _ = self.inner.register_callsite(metadata);
        Interest::sometimes()
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::TRACE)
    }

    fn new_span(&self, attrs: &Attributes<'_>) -> Id {
        self.inner.new_span(attrs)
    }

    fn record(&self, span: &Id, values: &Record<'_>) {
        self.inner.record(span, values);
    }

    fn record_follows_from(&self, span: &Id, follows: &Id) {
        self.inner.record_follows_from(span, follows);
    }

    fn event(&self, event: &Event<'_>) {
        if self.logs.enabled(event.metadata()) {
            if self.inner.enabled(event.metadata()) {
                self.inner.event(event);
            }
            self.logs.event(event);
        }
    }

    fn enter(&self, span: &Id) {
        self.inner.enter(span);
    }

    fn exit(&self, span: &Id) {
        self.inner.exit(span);
    }

    fn clone_span(&self, span: &Id) -> Id {
        self.inner.clone_span(span)
    }

    fn try_close(&self, span: Id) -> bool {
        self.inner.try_close(span)
    }

    fn current_span(&self) -> Current {
        self.inner.current_span()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tracing::instrument::WithSubscriber;

    struct Counter(Arc<AtomicUsize>);
    impl Subscriber for Counter {
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }
        fn record(&self, _: &Id, _: &Record<'_>) {}
        fn record_follows_from(&self, _: &Id, _: &Id) {}
        fn event(&self, _: &Event<'_>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
        fn enter(&self, _: &Id) {}
        fn exit(&self, _: &Id) {}
    }

    #[tokio::test]
    async fn runtime_level_follows_spawned_work_without_changing_host_logging() {
        for (level, expected) in [
            (LogLevel::Info, 3),
            (LogLevel::Warning, 2),
            (LogLevel::Error, 1),
            (LogLevel::Silent, 0),
            (LogLevel::Debug, 5),
        ] {
            let count = Arc::new(AtomicUsize::new(0));
            let host = Dispatch::new(Counter(count.clone()));
            let filtered = tracing::dispatcher::with_default(&host, || dispatch(level));
            async {
                crate::resources::observation::spawn(async {
                    tracing::trace!(target:"external", "trace");
                    tracing::debug!("debug");
                    tracing::info!("info");
                    tracing::warn!("warning");
                    tracing::error!("error");
                })
                .await
                .unwrap();
            }
            .with_subscriber(filtered)
            .await;
            assert_eq!(count.load(Ordering::Relaxed), expected);
            tracing::dispatcher::with_default(&host, || {
                tracing::debug!("host logging remains active")
            });
            assert_eq!(count.load(Ordering::Relaxed), expected + 1);
        }
    }

    #[test]
    fn disabled_events_do_not_format_fields_while_enabled_events_populate_ring_buffer() {
        struct FormattingProbe(Arc<AtomicUsize>);
        impl std::fmt::Debug for FormattingProbe {
            fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                self.0.fetch_add(1, Ordering::Relaxed);
                output.write_str("synthetic field")
            }
        }
        let formats = Arc::new(AtomicUsize::new(0));
        let host_events = Arc::new(AtomicUsize::new(0));
        let logs = Arc::new(RuntimeLog::new(LogLevel::Info));
        let filtered = Dispatch::new(Filtered {
            inner: Dispatch::new(Counter(host_events.clone())),
            logs: logs.clone(),
        });
        tracing::dispatcher::with_default(&filtered, || {
            tracing::debug!(target: "external", data = ?FormattingProbe(formats.clone()));
        });
        assert_eq!(host_events.load(Ordering::Relaxed), 0);
        assert_eq!(formats.load(Ordering::Relaxed), 0);
        assert!(logs.state.lock().unwrap().channel.is_none());
        assert_eq!(logs.history(LogLevel::Debug, None, 10).records.len(), 0);

        tracing::dispatcher::with_default(&filtered, || {
            tracing::info!(target: "external", data = ?FormattingProbe(formats.clone()), "enabled");
        });
        assert_eq!(host_events.load(Ordering::Relaxed), 1);
        assert_eq!(formats.load(Ordering::Relaxed), 1);
        assert!(logs.state.lock().unwrap().channel.is_none());
        let snapshot = logs.history(LogLevel::Info, None, 10);
        assert_eq!(snapshot.records.len(), 1);
        assert_eq!(snapshot.earliest_seq, 1);
        assert_eq!(snapshot.latest_seq, 1);
        assert_eq!(snapshot.records[0].message, "enabled");

        logs.set_level(LogLevel::Silent);
        tracing::dispatcher::with_default(&filtered, || {
            tracing::error!(target: "external", data = ?FormattingProbe(formats.clone()), "silent");
        });
        assert_eq!(formats.load(Ordering::Relaxed), 1);
        assert_eq!(logs.history(LogLevel::Debug, None, 10).records.len(), 1);
    }

    #[tokio::test]
    async fn controller_logs_preserve_complete_events_structured_fields_and_lag_notice() {
        let logs = Arc::new(RuntimeLog::new(LogLevel::Info));
        let filtered = Dispatch::new(Filtered {
            inner: Dispatch::none(),
            logs: logs.clone(),
        });
        assert!(!logs.has_subscribers());
        tracing::dispatcher::with_default(&filtered, || {
            tracing::info!(target:"vole::controller", bytes=1, secret="never-publish", "private target");
        });
        assert!(logs.state.lock().unwrap().channel.is_none());
        assert_eq!(logs.history(LogLevel::Info, None, 10).records.len(), 1);

        let mut subscription = logs.subscribe();
        const TARGET: &str = concat!(
            "external::",
            "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz",
            "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz",
        );
        let message = "完整信息😀\n\t".repeat(200);
        let error = std::io::Error::other("synthetic error details");
        tracing::dispatcher::with_default(&filtered, || {
            tracing::info!(target: TARGET,
                bytes = 17_u64,
                unknown_count = -9_i64,
                ratio = 1.25_f64,
                active = true,
                destination = "synthetic.invalid",
                token = "synthetic-token",
                details = ?vec![1, 2, 3],
                error = &error as &(dyn std::error::Error + 'static),
                "{message}"
            );
        });
        let event = subscription.recv().await.unwrap();
        let plain = event.json(false);
        let payload = plain["payload"].as_str().unwrap();
        assert!(payload.starts_with(TARGET));
        for content in [
            "bytes=17",
            "unknown_count=-9",
            "ratio=1.25",
            "active=true",
            "synthetic.invalid",
            "synthetic-token",
            "[1, 2, 3]",
            "synthetic error details",
            "destination",
            "error",
        ] {
            assert!(payload.contains(content), "missing {content}");
        }
        assert!(payload.contains(&message));

        let structured = event.json(true);
        assert_eq!(structured["seq"], 2);
        let ts = structured["ts"].as_str().unwrap();
        assert!(ts.ends_with('Z') && ts.len() == 24 && ts.as_bytes()[10] == b'T');
        assert_eq!(structured["time"].as_str().unwrap().len(), 8);
        assert_eq!(structured["level"], "info");
        assert_eq!(structured["target"], TARGET);
        assert_eq!(structured["message"], message);
        assert_eq!(structured["payload"], payload);
        assert_eq!(structured["fields"]["bytes"], 17);
        assert_eq!(structured["fields"]["unknown_count"], -9);
        assert_eq!(structured["fields"]["ratio"], 1.25);
        assert_eq!(structured["fields"]["active"], true);
        assert_eq!(structured["fields"]["destination"], "synthetic.invalid");
        assert_eq!(structured["fields"]["token"], "synthetic-token");
        assert_eq!(structured["fields"]["details"], "[1, 2, 3]");
        assert_eq!(structured["fields"]["error"], "synthetic error details");

        // Event without explicit message falls back to target.
        tracing::dispatcher::with_default(&filtered, || {
            tracing::warn!(target: "vole::fallback", count = 5_u64);
        });
        let fallback = subscription.recv().await.unwrap().json(true);
        assert_eq!(fallback["level"], "warn");
        assert_eq!(fallback["target"], "vole::fallback");
        assert_eq!(fallback["message"], "vole::fallback");
        assert_eq!(fallback["fields"]["count"], 5);

        logs.set_level(LogLevel::Error);
        tracing::dispatcher::with_default(
            &filtered,
            || tracing::info!(target:"vole::controller", bytes=3),
        );
        assert!(subscription.receiver.as_mut().unwrap().try_recv().is_err());

        logs.set_level(LogLevel::Debug);
        tracing::dispatcher::with_default(
            &filtered,
            || tracing::debug!(target:"vole::controller", bytes=4),
        );
        assert!(
            subscription
                .recv()
                .await
                .unwrap()
                .payload
                .contains("bytes=4")
        );

        for _ in 0..LOG_CAPACITY {
            tracing::dispatcher::with_default(
                &filtered,
                || tracing::info!(target:"external", bytes=1),
            );
            assert!(subscription.recv().await.is_some());
        }
        for _ in 0..(LOG_CAPACITY * 2) {
            tracing::dispatcher::with_default(
                &filtered,
                || tracing::info!(target:"external", bytes=1),
            );
        }
        assert_eq!(
            logs.state.lock().unwrap().channel.as_ref().unwrap().len(),
            LOG_CAPACITY
        );
        let lagged = subscription.recv().await.unwrap().json(true);
        assert_eq!(lagged["seq"], 0);
        assert_eq!(lagged["level"], "warn");
        assert_eq!(lagged["target"], "vole::logging");
        assert_eq!(lagged["message"], "controller log subscriber lagged");
        assert_eq!(lagged["fields"]["dropped"], LOG_CAPACITY as u64);

        drop(subscription);
        assert!(logs.state.lock().unwrap().channel.is_none());
    }

    #[tokio::test]
    async fn ring_buffer_bounds_history_and_atomic_replay_loses_no_events() {
        let logs = Arc::new(RuntimeLog::new(LogLevel::Info));
        let filtered = Dispatch::new(Filtered {
            inner: Dispatch::none(),
            logs: logs.clone(),
        });
        tracing::dispatcher::with_default(&filtered, || {
            for index in 1..=(LOG_HISTORY_CAPACITY + 25) {
                tracing::info!(target: "vole::ring", index = index as u64, "entry {index}");
            }
        });
        let snapshot = logs.history(LogLevel::Info, None, LOG_HISTORY_CAPACITY);
        assert_eq!(snapshot.records.len(), LOG_HISTORY_CAPACITY);
        assert_eq!(snapshot.earliest_seq, 26);
        assert_eq!(snapshot.latest_seq, (LOG_HISTORY_CAPACITY + 25) as u64);
        assert_eq!(snapshot.records.first().unwrap().seq(), 26);
        assert_eq!(
            snapshot.records.last().unwrap().seq(),
            (LOG_HISTORY_CAPACITY + 25) as u64
        );

        // Tail slice when since_seq is None returns the newest records in order.
        let tail = logs.history(LogLevel::Info, None, 3);
        assert_eq!(
            tail.records.iter().map(|e| e.seq()).collect::<Vec<_>>(),
            vec![535, 536, 537]
        );

        // Cursor pagination when since_seq is Some returns earliest matching after cursor.
        let page = logs.history(LogLevel::Info, Some(530), 3);
        assert_eq!(
            page.records.iter().map(|e| e.seq()).collect::<Vec<_>>(),
            vec![531, 532, 533]
        );

        // Atomic replay + live subscription keeps sequence contiguous.
        let (replayed, mut subscription) = logs.subscribe_with_replay(true, Some(535));
        assert_eq!(
            replayed.iter().map(|e| e.seq()).collect::<Vec<_>>(),
            vec![536, 537]
        );
        tracing::dispatcher::with_default(&filtered, || {
            tracing::info!(target: "vole::ring", "live 538");
        });
        let next = subscription.recv().await.unwrap();
        assert_eq!(next.seq(), 538);
    }

    #[test]
    fn panic_helpers_bound_payload_and_capture_location_and_log_event() {
        install_panic_hook();
        let logs = Arc::new(RuntimeLog::new(LogLevel::Error));
        let filtered = Dispatch::new(Filtered {
            inner: Dispatch::none(),
            logs: logs.clone(),
        });
        let long = "界".repeat(600);
        let caught = tracing::dispatcher::with_default(&filtered, || {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                panic!("{long}");
            }))
        });
        let payload = caught.unwrap_err();
        let formatted = format_panic_payload(payload.as_ref());
        assert!(formatted.chars().count() <= MAX_PANIC_MESSAGE_CHARS);
        assert!(formatted.ends_with("..."));
        let described = describe_panic(payload.as_ref());
        assert!(described.contains(" at "));
        assert!(described.contains("logging.rs"));
        let snapshot = logs.history(LogLevel::Error, None, 10);
        assert_eq!(snapshot.records.len(), 1);
        let record = snapshot.records[0].json(true);
        assert_eq!(record["target"], "vole::panic");
        assert_eq!(record["level"], "error");
        assert_eq!(record["message"], "panic caught");
        assert_eq!(record["fields"]["detail"], formatted);
        assert!(
            record["fields"]["location"]
                .as_str()
                .unwrap()
                .contains("logging.rs")
        );
    }

    #[test]
    fn nested_runtime_dispatch_reuses_one_log_bus_and_mutable_filter() {
        let filtered = dispatch(LogLevel::Warning);
        let first = tracing::dispatcher::with_default(&filtered, || current().unwrap());
        let nested = tracing::dispatcher::with_default(&filtered, || dispatch(LogLevel::Debug));
        let next = tracing::dispatcher::with_default(&nested, || current().unwrap());
        assert!(Arc::ptr_eq(&first, &next));
        assert_eq!(next.level(), LogLevel::Warning);
        next.set_level(LogLevel::Debug);
        assert_eq!(first.level(), LogLevel::Debug);
    }
}
