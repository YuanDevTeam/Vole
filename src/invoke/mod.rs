//! Shared JSON Invoke dispatcher for CLI, C ABI, JNI and platform hosts.
//! One runtime-local registry owns lifecycle and configuration operations.

#![cfg_attr(target_os = "android", allow(clippy::missing_const_for_thread_local))]

use std::{
    cell::Cell,
    io,
    panic::{AssertUnwindSafe, catch_unwind},
    path::Path,
    str,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, TryLockError,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::SyncSender,
    },
    thread,
    time::Duration,
};

use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::oneshot;

use crate::{
    BUILD_IDENTITY, ENGINE, Lifecycle, LifecycleState, ResourceLimits, VoleError,
    config::Config,
    data_dir::DataDirectory,
    dialer::{Dialer, SocketProtector},
    geodata::{GeoDataManager, GeoDataStatus},
    resource::config_apply::{ConfigApplyHandle, ConfigUpdate},
    runtime::PreparedCore,
};

#[cfg(any(target_os = "android", target_vendor = "apple", target_os = "linux"))]
use crate::{
    TunFraming,
    platform::{TunFd, TunIo},
};

#[cfg(any(target_os = "android", target_vendor = "apple", target_os = "linux"))]
type InvokeTun = (TunFd, TunFraming, u16);
#[cfg(not(any(target_os = "android", target_vendor = "apple", target_os = "linux")))]
type InvokeTun = ();

mod age;
mod ca;
mod compose;
/// Maximum JSON transport size of a composition payload, including escaped inline strings.
pub const MAX_COMPOSE_PAYLOAD_BYTES: usize = compose::MAX_PAYLOAD;
mod explain_route;
/// Maximum JSON transport size of an explainRoute payload, including escaped inline strings.
pub const MAX_EXPLAIN_ROUTE_PAYLOAD_BYTES: usize = explain_route::MAX_PAYLOAD;
mod foreground;
pub(crate) mod http;
mod measure_delay;
const MEASURE_DELAY_ENVELOPE_OVERHEAD: usize = br#"{"method":"measureDelay","payload":}"#.len();
/// Maximum JSON transport size of a measureDelay payload, including escaped inline strings.
pub const MAX_MEASURE_DELAY_PAYLOAD_BYTES: usize =
    6 * measure_delay::MAX_MEASURE_CONFIGS * crate::config::MAX_CONFIG_BYTES + 64 * 1024
        - MEASURE_DELAY_ENVELOPE_OVERHEAD;
/// Maximum JSON transport size of a validateConfig payload, including escaped inline strings.
pub const MAX_VALIDATE_CONFIG_PAYLOAD_BYTES: usize =
    6 * crate::config::MAX_CONFIG_BYTES + http::MAX_MANAGED_INPUT_BYTES + 512 * 1024;
/// Maximum JSON transport size of a testHttp payload, including escaped inline strings.
pub const MAX_TEST_HTTP_PAYLOAD_BYTES: usize = http::MAX_MANAGED_INPUT_BYTES + 4 * 1024 * 1024;
/// Maximum JSON transport size of a generateCertificateAuthority payload.
pub const MAX_GENERATE_CA_PAYLOAD_BYTES: usize = 64 * 1024;
pub use foreground::InvokePath;

// Five YAML documents, worst-case JSON escaping, and a bounded envelope.
pub(crate) const MAX_INVOKE_BYTES: usize = 30 * crate::config::MAX_CONFIG_BYTES + 64 * 1024;
const MAX_ERROR_BYTES: usize = 4096;
static REGISTRY: OnceLock<RuntimeRegistry> = OnceLock::new();

thread_local! {
    static IS_RUNTIME_THREAD: Cell<bool> = const { Cell::new(false) };
}

#[derive(Default)]
struct RegistryInner {
    instance: Option<Arc<CoreController>>,
    #[cfg(all(
        feature = "http-diagnostics",
        feature = "inbound-http",
        target_vendor = "apple"
    ))]
    script_plan_validation_process: bool,
}

#[derive(Default)]
struct PlatformState {
    tun_owner: Option<u64>,
    // The host registration can be reused by subsequent TUN leases.
    #[cfg(target_os = "android")]
    android_protector: Option<Arc<dyn SocketProtector>>,
}

struct RuntimeRegistry {
    inner: Mutex<RegistryInner>,
    platform: Mutex<PlatformState>,
    runtime_data: Mutex<Option<RuntimeData>>,
    next_id: AtomicU64,
}

struct RuntimeData {
    directory: Arc<DataDirectory>,
    geodata: Arc<GeoDataManager>,
    dns_sources: Arc<crate::dns::source::NetworkSources>,
    provider_paths: Arc<crate::resource::paths::ProviderPaths>,
}

impl Default for RuntimeRegistry {
    fn default() -> Self {
        Self {
            inner: Mutex::new(RegistryInner::default()),
            platform: Mutex::new(PlatformState::default()),
            runtime_data: Mutex::new(None),
            next_id: AtomicU64::new(1),
        }
    }
}

struct CoreController {
    id: u64,
    tombstoned: AtomicBool,
    /// Held for the complete duration of every instance method. Contending
    /// calls fail fast rather than waiting behind a lifecycle operation.
    command: Mutex<()>,
    inner: Mutex<CoreInner>,
}

impl CoreController {
    fn new(id: u64) -> Self {
        Self {
            id,
            tombstoned: AtomicBool::new(false),
            command: Mutex::new(()),
            inner: Mutex::new(CoreInner::default()),
        }
    }
}

enum StartupConfig {
    #[cfg(test)]
    Yaml(String),
    Input(Box<http::StartPayload>),
    Resolved(Box<crate::runtime::ResolvedConfig>),
}

#[derive(Default)]
struct CoreInner {
    lifecycle: Lifecycle,
    prepared: Option<PreparedState>,
    engine: Option<Engine>,
    last_error: String,
    tun_lease: Option<TunLease>,
    tun_allocator_relief: Option<TunAllocatorRelief>,
}

struct PreparedState {
    core: PreparedCore,
    protector: Option<Arc<dyn SocketProtector>>,
}

struct Engine {
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<io::Result<()>>>,
    completion: tokio::sync::watch::Receiver<bool>,
    config_apply: Option<ConfigApplyHandle>,
    controller_http: Option<String>,
    reset_connections: Option<crate::runtime::ResetConnectionsHandle>,
}

struct StartedEngine {
    config_apply: Option<ConfigApplyHandle>,
    controller_http: Option<String>,
    reset_connections: crate::runtime::ResetConnectionsHandle,
}

struct EngineCompletion(tokio::sync::watch::Sender<bool>);
impl Drop for EngineCompletion {
    fn drop(&mut self) {
        let _ = self.0.send(true);
    }
}

struct PlatformAcquisition {
    tun_lease: Option<TunLease>,
    protector: Option<Arc<dyn SocketProtector>>,
}

struct TunLease {
    owner: u64,
}

impl Drop for TunLease {
    fn drop(&mut self) {
        registry().release_tun(self.owner);
    }
}

#[derive(Clone)]
struct TunAllocatorRelief {
    state: Arc<TunAllocatorReliefState>,
}

struct TunAllocatorReliefState {
    relieved: AtomicBool,
}

impl TunAllocatorRelief {
    fn new(has_tun: bool) -> Option<Self> {
        if has_tun {
            Some(Self {
                state: Arc::new(TunAllocatorReliefState {
                    relieved: AtomicBool::new(false),
                }),
            })
        } else {
            None
        }
    }

    fn relieve(&self) {
        self.state.relieve_with(relieve_tun_allocator);
    }
}

impl TunAllocatorReliefState {
    fn relieve_with(&self, relief: impl FnOnce()) {
        if !self.relieved.swap(true, Ordering::AcqRel) {
            relief();
        }
    }
}

impl Drop for TunAllocatorReliefState {
    fn drop(&mut self) {
        self.relieve_with(relieve_tun_allocator);
    }
}

/// Makes an admitted destroy request a terminal registry barrier even when
/// synchronous stop reports an error or unwinds. Per-instance busy rejection
/// happens before this guard is created and therefore keeps the instance live.
struct InstanceRemovalGuard<'a> {
    controller: &'a Arc<CoreController>,
}

impl Drop for InstanceRemovalGuard<'_> {
    fn drop(&mut self) {
        self.controller.tombstoned.store(true, Ordering::Release);
        registry().remove_instance(self.controller);
    }
}

pub(crate) struct RuntimeThreadGuard;

impl RuntimeThreadGuard {
    pub(crate) fn enter() -> Self {
        IS_RUNTIME_THREAD.with(|marker| {
            // Admission state must also be set when debug assertions are disabled.
            let was_runtime_thread = marker.replace(true);
            debug_assert!(!was_runtime_thread);
        });
        Self
    }
}

impl Drop for RuntimeThreadGuard {
    fn drop(&mut self) {
        IS_RUNTIME_THREAD.with(|marker| marker.set(false));
    }
}

// Logging is restored before Invoke admission is released on worker exit.
struct RuntimeWorkerScope {
    _logging: tracing::dispatcher::DefaultGuard,
    _admission: RuntimeThreadGuard,
}

impl RuntimeWorkerScope {
    fn enter(dispatch: &tracing::Dispatch) -> Self {
        let admission = RuntimeThreadGuard::enter();
        Self {
            _logging: tracing::dispatcher::set_default(dispatch),
            _admission: admission,
        }
    }
}

thread_local! {
    static RUNTIME_WORKER_SCOPE: std::cell::RefCell<Option<RuntimeWorkerScope>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(any(test, target_os = "android"))]
const ANDROID_MAX_WORKER_THREADS: usize = 4;

#[cfg(any(test, target_os = "android"))]
fn android_worker_threads(parallelism: usize) -> usize {
    parallelism.clamp(1, ANDROID_MAX_WORKER_THREADS)
}

pub(crate) fn engine_runtime_builder() -> tokio::runtime::Builder {
    let dispatch = tracing::dispatcher::get_default(Clone::clone);
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    #[cfg(any(target_vendor = "apple", target_os = "android"))]
    builder.event_interval(16);
    #[cfg(target_os = "android")]
    {
        if std::env::var_os("TOKIO_WORKER_THREADS").is_none() {
            let parallelism = std::thread::available_parallelism()
                .map(std::num::NonZeroUsize::get)
                .unwrap_or(1);
            builder.worker_threads(android_worker_threads(parallelism));
        }
        builder.global_queue_interval(8);
    }
    builder
        .on_thread_start(move || {
            RUNTIME_WORKER_SCOPE.with(|scope| {
                *scope.borrow_mut() = Some(RuntimeWorkerScope::enter(&dispatch));
            });
            #[cfg(all(target_os = "android", feature = "ffi"))]
            crate::ffi::android::enter_runtime_worker();
            #[cfg(target_vendor = "apple")]
            crate::platform::apple_runtime_qos::request(
                crate::platform::apple_runtime_qos::Role::Tokio,
            );
        })
        .on_thread_stop(|| {
            #[cfg(all(target_os = "android", feature = "ffi"))]
            crate::ffi::android::exit_runtime_worker();
            let scope = RUNTIME_WORKER_SCOPE.with(|scope| scope.borrow_mut().take());
            drop(scope);
        });
    builder
}

impl Engine {
    fn stop(&mut self) -> Result<(), InvokeFailure> {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let Some(thread) = self.thread.take() else {
            return Ok(());
        };
        match thread.join() {
            Ok(result) => result.map_err(InvokeFailure::from),
            Err(payload) => {
                let detail = crate::logging::describe_panic(payload.as_ref());
                tracing::error!(
                    target: "vole::panic",
                    boundary = "runtime_thread",
                    detail = %detail,
                    "Vole runtime thread panicked"
                );
                Err(InvokeFailure::internal(format!(
                    "Vole runtime thread panicked: {detail}"
                )))
            }
        }
    }

    fn is_finished(&self) -> bool {
        self.thread
            .as_ref()
            .is_some_and(thread::JoinHandle::is_finished)
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        // This is also the unwind safety net for a panic after the runtime was
        // spawned but before it was committed into its instance.
        let _ = self.stop();
    }
}

#[derive(Debug)]
pub(crate) struct InvokeFailure {
    pub(crate) message: String,
}

impl InvokeFailure {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: bounded_error(message.into()),
        }
    }

    pub(crate) fn invalid_request(message: impl std::fmt::Display) -> Self {
        Self::new(format!("invalid request: {message}"))
    }

    fn invalid_state(message: impl std::fmt::Display) -> Self {
        Self::new(format!("invalid state: {message}"))
    }

    fn internal(message: impl std::fmt::Display) -> Self {
        Self::new(format!("internal error: {message}"))
    }
}

impl From<VoleError> for InvokeFailure {
    fn from(value: VoleError) -> Self {
        Self::new(value.to_string())
    }
}

impl From<io::Error> for InvokeFailure {
    fn from(value: io::Error) -> Self {
        Self::new(value.to_string())
    }
}

struct RequestEnvelope {
    method: String,
    payload: Value,
    instance_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ConfigYamlPayload {
    config_yaml: String,
    #[serde(default, deserialize_with = "http::present")]
    http_config_yaml: Option<String>,
    #[serde(default, deserialize_with = "http::present")]
    http_config_yamls: Option<Vec<String>>,
    #[serde(default, deserialize_with = "http::present")]
    http_plugins: Option<Vec<crate::http_processing::config::PluginInput>>,
    #[serde(default)]
    http_context: Option<http::HttpContextInput>,
    #[serde(default)]
    allow_missing_scripts: bool,
}
impl std::fmt::Debug for ConfigYamlPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigYamlPayload")
            .field("config_bytes", &self.config_yaml.len())
            .field(
                "http_config_bytes",
                &self.http_config_yaml.as_ref().map(String::len),
            )
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct InitializePayload {
    data_dir: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyPayload {}

const MAX_KEEP_LOCAL_ADDRS: usize = 64;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ResetConnectionsPayload {
    #[serde(default)]
    keep_local_addrs: Vec<std::net::IpAddr>,
}

#[derive(serde::Serialize)]
pub(crate) struct InvokeResponse {
    success: bool,
    data: ResponseData,
    error: String,
    #[serde(skip)]
    _http_test: Option<http::TestResources>,
}

#[derive(serde::Serialize)]
#[serde(untagged)]
enum SensitiveData {
    Age(age::SensitiveResponse),
    Ca(ca::SensitiveResponse),
}

impl SensitiveData {
    fn text_bytes(&self) -> usize {
        match self {
            Self::Age(data) => data.text_bytes(),
            Self::Ca(data) => data.text_bytes(),
        }
    }
}

#[derive(serde::Serialize)]
#[serde(untagged)]
enum ResponseData {
    Public(Value),
    Sensitive(SensitiveData),
}

impl InvokeResponse {
    fn success(data: Value) -> Self {
        Self {
            success: true,
            data: ResponseData::Public(data),
            error: String::new(),
            _http_test: None,
        }
    }

    fn sensitive(data: age::SensitiveResponse) -> Self {
        Self {
            success: true,
            data: ResponseData::Sensitive(SensitiveData::Age(data)),
            error: String::new(),
            _http_test: None,
        }
    }

    fn sensitive_ca(data: ca::SensitiveResponse) -> Self {
        Self {
            success: true,
            data: ResponseData::Sensitive(SensitiveData::Ca(data)),
            error: String::new(),
            _http_test: None,
        }
    }

    pub(crate) fn failure(error: impl Into<String>) -> Self {
        Self {
            success: false,
            data: ResponseData::Public(Value::Null),
            error: bounded_error(error.into()),
            _http_test: None,
        }
    }
}

fn registry() -> &'static RuntimeRegistry {
    REGISTRY.get_or_init(RuntimeRegistry::default)
}

impl RuntimeRegistry {
    fn initialize_data_directory(
        &self,
        raw_path: &str,
    ) -> Result<Arc<DataDirectory>, InvokeFailure> {
        if raw_path.is_empty() {
            return Err(InvokeFailure::invalid_request("dataDir is empty"));
        }
        self.initialize_path(Path::new(raw_path))
    }

    fn initialize_path(&self, path: &Path) -> Result<Arc<DataDirectory>, InvokeFailure> {
        self.initialize_path_with_provider_paths(path, None)
    }
    fn initialize_path_with_provider_paths(
        &self,
        path: &Path,
        provider_paths: Option<Arc<crate::resource::paths::ProviderPaths>>,
    ) -> Result<Arc<DataDirectory>, InvokeFailure> {
        let initialized = Arc::new(DataDirectory::initialize(path).map_err(|error| {
            InvokeFailure::new(format!("failed to initialize dataDir: {error}"))
        })?);
        let geodata =
            GeoDataManager::open(initialized.geodata(), Duration::from_secs(24 * 60 * 60))
                .map_err(|error| {
                    InvokeFailure::new(format!("failed to initialize GeoData storage: {error}"))
                })?;
        let mut current = lock(&self.runtime_data);
        if let Some(current) = current.as_ref() {
            if current.directory.root() == initialized.root() {
                if provider_paths
                    .as_ref()
                    .is_some_and(|next| next.as_ref() != current.provider_paths.as_ref())
                {
                    return Err(InvokeFailure::invalid_state(
                        "provider path authorization is already initialized differently",
                    ));
                }
                return Ok(current.directory.clone());
            }
            return Err(InvokeFailure::invalid_state(
                "Vole dataDir is already initialized to a different path",
            ));
        }
        *current = Some(RuntimeData {
            directory: initialized.clone(),
            provider_paths: provider_paths.unwrap_or_default(),
            geodata,
            dns_sources: Arc::new(crate::dns::source::NetworkSources::default()),
        });
        Ok(initialized)
    }

    fn provider_paths(&self) -> Option<Arc<crate::resource::paths::ProviderPaths>> {
        lock(&self.runtime_data)
            .as_ref()
            .map(|data| data.provider_paths.clone())
    }
    fn data_directory(&self) -> Result<Arc<DataDirectory>, InvokeFailure> {
        lock(&self.runtime_data)
            .as_ref()
            .map(|data| data.directory.clone())
            .ok_or_else(|| {
                InvokeFailure::invalid_state(
                    "Vole dataDir is not initialized; call initialize before configuration methods",
                )
            })
    }

    fn geodata_manager(&self) -> Result<Arc<GeoDataManager>, InvokeFailure> {
        lock(&self.runtime_data)
            .as_ref()
            .map(|data| data.geodata.clone())
            .ok_or_else(|| {
                InvokeFailure::invalid_state(
                    "Vole dataDir is not initialized; call initialize before configuration methods",
                )
            })
    }

    fn dns_sources(&self) -> Result<Arc<crate::dns::source::NetworkSources>, InvokeFailure> {
        lock(&self.runtime_data)
            .as_ref()
            .map(|data| data.dns_sources.clone())
            .ok_or_else(|| InvokeFailure::invalid_state("Vole dataDir is not initialized"))
    }
    fn create_instance(&self) -> Result<Arc<CoreController>, InvokeFailure> {
        let mut inner = lock(&self.inner);
        #[cfg(all(
            feature = "http-diagnostics",
            feature = "inbound-http",
            target_vendor = "apple"
        ))]
        if inner.script_plan_validation_process {
            return Err(InvokeFailure::invalid_state(
                "JS plan validation requires this process to exit before any business instance",
            ));
        }
        if inner.instance.is_some() {
            return Err(InvokeFailure::invalid_state(
                "a public lifecycle instance already exists; destroy it before creating another",
            ));
        }
        let id = self
            .next_id
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                current.checked_add(1)
            })
            .map_err(|_| InvokeFailure::internal("instance ID space is exhausted"))?;
        debug_assert_ne!(id, 0);
        let controller = Arc::new(CoreController::new(id));
        inner.instance = Some(controller.clone());
        Ok(controller)
    }

    fn instance(&self, raw_id: &str) -> Result<Arc<CoreController>, InvokeFailure> {
        let id = parse_instance_id(raw_id)?;
        let inner = lock(&self.inner);
        let controller = inner
            .instance
            .as_ref()
            .filter(|controller| controller.id == id)
            .ok_or_else(|| InvokeFailure::invalid_request("unknown instanceId"))?;
        if controller.tombstoned.load(Ordering::Acquire) {
            return Err(InvokeFailure::invalid_request("unknown instanceId"));
        }
        Ok(controller.clone())
    }

    fn remove_instance(&self, controller: &Arc<CoreController>) {
        let mut inner = lock(&self.inner);
        if inner
            .instance
            .as_ref()
            .is_some_and(|registered| Arc::ptr_eq(registered, controller))
        {
            inner.instance = None;
        }
    }

    fn acquire_platform_resources(
        &self,
        owner: u64,
        has_tun: bool,
    ) -> Result<PlatformAcquisition, InvokeFailure> {
        let mut platform = lock(&self.platform);
        if has_tun && platform.tun_owner.is_some() {
            return Err(InvokeFailure::invalid_state(
                "the public TUN lifecycle is already prepared or running",
            ));
        }
        #[cfg(target_os = "android")]
        let protector = select_android_protector(has_tun, platform.android_protector.as_ref())?;
        #[cfg(not(target_os = "android"))]
        let protector = None;
        let tun_lease = has_tun.then(|| {
            platform.tun_owner = Some(owner);
            TunLease { owner }
        });
        Ok(PlatformAcquisition {
            tun_lease,
            protector,
        })
    }

    fn release_tun(&self, owner: u64) {
        let mut platform = lock(&self.platform);
        if platform.tun_owner == Some(owner) {
            platform.tun_owner = None;
        }
    }

    #[cfg(target_os = "android")]
    fn replace_android_socket_protector(
        &self,
        protector: Option<Arc<dyn SocketProtector>>,
    ) -> Result<(), String> {
        let mut platform = lock(&self.platform);
        ensure_android_protector_replaceable(platform.tun_owner)?;
        if let Some((_, _, revoked)) = platform
            .android_protector
            .as_ref()
            .and_then(|protector| protector.bound_android_network())
        {
            revoked.cancel();
        }
        platform.android_protector = protector;
        Ok(())
    }

    #[cfg(target_os = "android")]
    fn invalidate_bound_android_socket_protector(&self, registration_id: i64) -> bool {
        let platform = lock(&self.platform);
        platform
            .android_protector
            .as_ref()
            .is_some_and(|protector| protector.invalidate_bound_android_network(registration_id))
    }

    #[cfg(target_os = "android")]
    fn update_bound_android_socket_protector(
        &self,
        registration_id: i64,
        new_network_handle: u64,
    ) -> Option<i64> {
        let platform = lock(&self.platform);
        platform.android_protector.as_ref().and_then(|protector| {
            protector.update_bound_android_network(registration_id, new_network_handle)
        })
    }
}

#[cfg(any(target_os = "android", test))]
fn ensure_android_protector_replaceable(tun_owner: Option<u64>) -> Result<(), String> {
    if tun_owner.is_some() {
        return Err(
            "Android protector can only be replaced while the public TUN lifecycle is inactive"
                .to_owned(),
        );
    }
    Ok(())
}

#[cfg(any(target_os = "android", test))]
fn select_android_protector(
    has_tun: bool,
    registered: Option<&Arc<dyn SocketProtector>>,
) -> Result<Option<Arc<dyn SocketProtector>>, InvokeFailure> {
    if !has_tun {
        return Ok(None);
    }
    #[cfg(target_os = "android")]
    if registered
        .and_then(|protector| protector.bound_android_network())
        .is_some_and(|(_, _, revoked)| revoked.is_cancelled())
    {
        return Err(InvokeFailure::new(
            "platform operation failed: Android network binding is revoked",
        ));
    }
    registered.cloned().map(Some).ok_or_else(|| {
        InvokeFailure::new(
            "platform operation failed: Android protector is required for a TUN configuration",
        )
    })
}

fn parse_instance_id(raw_id: &str) -> Result<u64, InvokeFailure> {
    let id = raw_id
        .parse::<u64>()
        .map_err(|_| InvokeFailure::invalid_request("instanceId must be a decimal u64 string"))?;
    if id == 0 || id.to_string() != raw_id {
        return Err(InvokeFailure::invalid_request(
            "instanceId must be a canonical non-zero decimal u64 string",
        ));
    }
    Ok(id)
}

/// Executes a bounded JSON request through the shared runtime controller.
pub fn invoke_bytes(request: &[u8]) -> Vec<u8> {
    if is_runtime_thread() {
        return runtime_thread_response();
    }
    invoke_bytes_admitted(request)
}

/// Executes an owned JSON request through the same dispatcher. The CLI uses
/// this to clear and release serialized configuration/key text before a long
/// foreground session; borrowed FFI callers retain ownership of their input.
pub fn invoke_owned_bytes(request: Vec<u8>) -> Vec<u8> {
    crate::logging::install_panic_hook();
    let request = zeroize::Zeroizing::new(request);
    if is_runtime_thread() {
        return runtime_thread_response();
    }
    #[cfg(target_vendor = "apple")]
    let _logging = crate::platform::apple_logging::enter();
    #[cfg(target_os = "android")]
    let _logging = crate::platform::android_logging::enter();
    invoke_guarded(move || {
        let decoded = decode_request(&request)?;
        drop(request);
        dispatch_request(decoded)
    })
}

/// Shared byte-oriented dispatcher used by C and Android JNI.
/// It intentionally returns bytes so JNI never routes arbitrary JSON through
/// Modified UTF-8 strings.
pub(crate) fn invoke_bytes_admitted(request: &[u8]) -> Vec<u8> {
    crate::logging::install_panic_hook();
    #[cfg(target_vendor = "apple")]
    let _logging = crate::platform::apple_logging::enter();
    #[cfg(target_os = "android")]
    let _logging = crate::platform::android_logging::enter();
    invoke_guarded(|| dispatch_bytes(request))
}

pub(crate) fn is_runtime_thread() -> bool {
    IS_RUNTIME_THREAD.with(Cell::get)
}

pub(crate) fn runtime_thread_response() -> Vec<u8> {
    br#"{"success":false,"data":null,"error":"Invoke cannot be called from the Vole runtime thread"}"#
        .to_vec()
}

fn invoke_guarded(operation: impl FnOnce() -> Result<InvokeResponse, InvokeFailure>) -> Vec<u8> {
    crate::logging::install_panic_hook();
    let response = match catch_unwind(AssertUnwindSafe(operation)) {
        Ok(Ok(response)) => response,
        Ok(Err(error)) => InvokeResponse::failure(error.message),
        Err(payload) => {
            let detail = crate::logging::describe_panic(payload.as_ref());
            tracing::error!(
                target: "vole::panic",
                boundary = "invoke",
                detail = %detail,
                "panic caught at the Vole Invoke boundary"
            );
            InvokeResponse::failure(format!(
                "internal error: panic caught at the Vole Invoke boundary: {detail}"
            ))
        }
    };
    serialize_response(response)
}

fn invoke_instance_guarded<T>(
    controller: &Arc<CoreController>,
    operation: impl FnOnce() -> Result<T, InvokeFailure>,
) -> Result<T, InvokeFailure> {
    crate::logging::install_panic_hook();
    match catch_unwind(AssertUnwindSafe(operation)) {
        Ok(result) => result,
        Err(payload) => {
            let detail = crate::logging::describe_panic(payload.as_ref());
            tracing::error!(
                target: "vole::panic",
                boundary = "invoke_instance",
                detail = %detail,
                "panic caught at the Vole Invoke boundary"
            );
            controller.recover_after_panic(&detail)?;
            if controller.tombstoned.load(Ordering::Acquire) {
                registry().remove_instance(controller);
            }
            Err(InvokeFailure::internal(format!(
                "panic caught at the Vole Invoke boundary: {detail}"
            )))
        }
    }
}

// Borrow the envelope to enforce the small network-metadata admission bound
// before materializing its JSON Value. Other methods retain their own schema.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRequestEnvelope<'a> {
    #[serde(deserialize_with = "deserialize_method")]
    method: String,
    #[serde(borrow)]
    payload: &'a serde_json::value::RawValue,
    #[serde(
        rename = "instanceId",
        default,
        borrow,
        deserialize_with = "deserialize_present_raw_instance_id"
    )]
    instance_id: Option<&'a serde_json::value::RawValue>,
}

// Keep the original encoded bound even for escaped methods. The method
// selects the preflight before allocating a payload or decoding secrets.
fn deserialize_method<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<String, D::Error> {
    let raw = <&serde_json::value::RawValue>::deserialize(deserializer)?.get();
    if raw.len() > 256 {
        return Err(serde::de::Error::custom("invalid method"));
    }
    serde_json::from_str(raw).map_err(serde::de::Error::custom)
}

fn deserialize_present_raw_instance_id<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<&'de serde_json::value::RawValue>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    <&serde_json::value::RawValue>::deserialize(deserializer).map(Some)
}

fn check_dns_network_envelope(
    raw: &RawRequestEnvelope<'_>,
    envelope_len: usize,
) -> Result<(), InvokeFailure> {
    if raw.method != "updateDnsNetwork" {
        return Ok(());
    }
    let bytes = raw.payload.get().len();
    if bytes > crate::dns::source::MAX_METADATA_BYTES {
        return Err(InvokeFailure::invalid_request(
            "DNS network metadata exceeds 64 KiB",
        ));
    }
    const MAX_DNS_ENVELOPE_OVERHEAD: usize = 64 * 1024;
    if envelope_len - bytes > MAX_DNS_ENVELOPE_OVERHEAD {
        return Err(InvokeFailure::invalid_request(
            "DNS network envelope overhead exceeds 64 KiB",
        ));
    }
    Ok(())
}

// Admit configuration work before allocating a JSON Value or decoded YAML.
// Both Controller and Invoke use the one runtime candidate worker.
fn dispatch_config(
    raw: &RawRequestEnvelope<'_>,
    len: usize,
) -> Result<InvokeResponse, InvokeFailure> {
    if raw.method == "updateConfig" && len - raw.payload.get().len() > 64 * 1024 {
        return Err(InvokeFailure::invalid_request(
            "configuration envelope overhead exceeds 64 KiB",
        ));
    }
    let id = raw
        .instance_id
        .filter(|id| id.get() != "null")
        .ok_or_else(|| {
            InvokeFailure::invalid_request(format!(
                "instanceId is required for method `{}`",
                raw.method
            ))
        })?;
    if id.get().len() > 128 {
        return Err(InvokeFailure::invalid_request("invalid instanceId"));
    }
    let id: String = serde_json::from_str(id.get())
        .map_err(|_| InvokeFailure::invalid_request("invalid instanceId"))?;
    let controller = registry().instance(&id)?;
    invoke_instance_guarded(&controller, || {
        let _command = controller.try_command()?;
        if raw.method != "updateConfig" {
            // Keep configuration and CA bytes borrowed until admission.
            if !raw.payload.get().starts_with('{') {
                return Err(InvokeFailure::invalid_request("payload must be an object"));
            }
            http::check_envelope(raw, len)?;
            let payload: http::StartPayload = serde_json::from_str(raw.payload.get())
                .map_err(|_| InvokeFailure::invalid_request("invalid startup payload"))?;
            if raw.method == "reconnect" {
                controller.reconnect_locked(payload)?;
            } else {
                controller.start_locked(StartupConfig::Input(Box::new(payload)))?;
            }
            return Ok(InvokeResponse::success(controller.started_data()));
        }
        let apply = {
            let mut inner = lock(&controller.inner);
            refresh_runtime_status(&mut inner);
            if inner.lifecycle.state() != LifecycleState::Running {
                return Err(InvokeFailure::invalid_state(
                    "instance must be running before updateConfig",
                ));
            }
            inner
                .engine
                .as_ref()
                .and_then(|engine| engine.config_apply.clone())
                .ok_or_else(|| {
                    InvokeFailure::invalid_state(
                        "runtime does not support configuration application",
                    )
                })?
        };
        let admission = apply
            .try_admit()
            .map_err(|e| InvokeFailure::new(e.message()))?;
        let input = decode_update_input(raw.payload.get())?;
        let documents = http::document_inputs(input.http_config_yaml, input.http_config_yamls)?;
        let settings = input
            .http_context
            .map(|context| {
                let (settings, ca) = context.into_settings();
                if ca.is_some() {
                    return Err(InvokeFailure::invalid_request(
                        "updateConfig does not accept CA material",
                    ));
                }
                Ok(settings)
            })
            .transpose()?;
        let update = match documents {
            Some(documents) => ConfigUpdate::ReplaceWithHttp {
                yaml: input.config_yaml,
                documents,
                settings,
            },
            None if settings.is_none() => ConfigUpdate::Replace(input.config_yaml),
            None => {
                return Err(InvokeFailure::invalid_request(
                    "httpContext requires at least one HTTP plugin",
                ));
            }
        };
        admission
            .submit(update)
            .map_err(|e| InvokeFailure::new(e.message()))?
            .wait_blocking()
            .map_err(|e| InvokeFailure::new(e.message()))?;
        Ok(InvokeResponse::success(json!({})))
    })
}

fn decode_update_input(payload: &str) -> Result<ConfigYamlPayload, InvokeFailure> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RawConfig<'a> {
        #[serde(rename = "configYaml", borrow)]
        yaml: &'a serde_json::value::RawValue,
        #[serde(
            rename = "httpConfigYaml",
            default,
            borrow,
            deserialize_with = "http::present"
        )]
        http: Option<&'a serde_json::value::RawValue>,
        #[serde(
            rename = "httpConfigYamls",
            default,
            borrow,
            deserialize_with = "http::present"
        )]
        http_documents: Option<&'a serde_json::value::RawValue>,
        #[serde(rename = "httpContext", default, borrow)]
        context: Option<&'a serde_json::value::RawValue>,
    }
    let raw: RawConfig<'_> = serde_json::from_str(payload)
        .map_err(|_| InvokeFailure::invalid_request("invalid configuration update payload"))?;
    check_json_string_limit(raw.yaml.get(), crate::config::MAX_CONFIG_BYTES)?;
    http::check_document_values(raw.http, raw.http_documents)?;
    if let Some(context) = raw.context {
        http::check_context(context, false)?;
    }
    Ok(ConfigYamlPayload {
        config_yaml: serde_json::from_str(raw.yaml.get())
            .map_err(|_| InvokeFailure::invalid_request("invalid configYaml string"))?,
        http_config_yaml: raw
            .http
            .map(|http| serde_json::from_str(http.get()))
            .transpose()
            .map_err(|_| InvokeFailure::invalid_request("invalid httpConfigYaml string"))?,
        http_config_yamls: raw
            .http_documents
            .map(|documents| serde_json::from_str(documents.get()))
            .transpose()
            .map_err(|_| InvokeFailure::invalid_request("invalid httpConfigYamls array"))?,
        http_plugins: None,
        allow_missing_scripts: false,
        http_context: raw
            .context
            .map(|raw| serde_json::from_str(raw.get()))
            .transpose()
            .map_err(|_| InvokeFailure::invalid_request("invalid HTTP context"))?,
    })
}
#[cfg(test)]
fn decode_update_yaml(payload: &str) -> Result<String, InvokeFailure> {
    decode_update_input(payload).map(|input| input.config_yaml)
}

// RawValue validates JSON syntax without decoding strings. Count decoded UTF-8
// first, including surrogate pairs, so escaped input cannot allocate >8 MiB.
fn check_json_string_limit(raw: &str, limit: usize) -> Result<(), InvokeFailure> {
    bounded_json_string_len(raw, limit).map(|_| ())
}

fn bounded_json_string_len(raw: &str, limit: usize) -> Result<usize, InvokeFailure> {
    let bad = || InvokeFailure::invalid_request("configYaml must be a valid string");
    let bytes = raw.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'"' || *bytes.last().unwrap() != b'"' {
        return Err(bad());
    }
    let hex = |slice: &[u8]| -> Option<u16> {
        slice.iter().try_fold(0_u16, |n, c| {
            let digit = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => return None,
            };
            Some((n << 4) | u16::from(digit))
        })
    };
    let mut i = 1;
    let mut decoded = 0;
    while i < bytes.len() - 1 {
        let width = if bytes[i] != b'\\' {
            i += 1;
            1
        } else {
            i += 1;
            match bytes.get(i).copied().ok_or_else(bad)? {
                b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {
                    i += 1;
                    1
                }
                b'u' => {
                    let code = hex(bytes.get(i + 1..i + 5).ok_or_else(bad)?).ok_or_else(bad)?;
                    i += 5;
                    match code {
                        0..=0x7f => 1,
                        0x80..=0x7ff => 2,
                        0xd800..=0xdbff => {
                            if bytes.get(i..i + 2) != Some(b"\\u") {
                                return Err(bad());
                            }
                            let low =
                                hex(bytes.get(i + 2..i + 6).ok_or_else(bad)?).ok_or_else(bad)?;
                            if !(0xdc00..=0xdfff).contains(&low) {
                                return Err(bad());
                            }
                            i += 6;
                            4
                        }
                        0xdc00..=0xdfff => return Err(bad()),
                        _ => 3,
                    }
                }
                _ => return Err(bad()),
            }
        };
        decoded += width;
        if decoded > limit {
            return Err(InvokeFailure::invalid_request(
                "configuration string exceeds its input limit",
            ));
        }
    }
    if i != bytes.len() - 1 {
        return Err(bad());
    }
    Ok(decoded)
}

enum DecodedRequest {
    Age(age::Request),
    Ca(ca::Request),
    Complete(InvokeResponse),
    Envelope(RequestEnvelope, Option<http::TestResources>),
}

fn dispatch_bytes(request: &[u8]) -> Result<InvokeResponse, InvokeFailure> {
    dispatch_request(decode_request(request)?)
}

fn decode_request(request: &[u8]) -> Result<DecodedRequest, InvokeFailure> {
    if request.len() > MAX_INVOKE_BYTES {
        return Err(InvokeFailure::invalid_request(format!(
            "Invoke envelope exceeds the {MAX_INVOKE_BYTES}-byte limit"
        )));
    }
    let request = str::from_utf8(request)
        .map_err(|_| InvokeFailure::invalid_request("request is not valid UTF-8"))?;
    // Malformed envelopes may contain secrets even in unknown field names.
    let raw: RawRequestEnvelope<'_> = serde_json::from_str(request)
        .map_err(|_| InvokeFailure::invalid_request("invalid Invoke envelope"))?;
    if let Some(response) = compose::dispatch(&raw, request.len())? {
        return Ok(DecodedRequest::Complete(response));
    }
    if let Some(request) = age::decode_request(&raw, request.len())? {
        return Ok(DecodedRequest::Age(request));
    }
    if let Some(request) = ca::decode_request(&raw, request.len())? {
        return Ok(DecodedRequest::Ca(request));
    }
    check_dns_network_envelope(&raw, request.len())?;
    if matches!(raw.method.as_str(), "updateConfig" | "start" | "reconnect") {
        return dispatch_config(&raw, request.len()).map(DecodedRequest::Complete);
    }
    let http_test = http::check_envelope(&raw, request.len())?;
    if raw.method == "foreground" {
        foreground::check_envelope(raw.payload.get())?;
    }
    let instance_id = raw
        .instance_id
        .map(|value| serde_json::from_str(value.get()))
        .transpose()
        .map_err(|_| InvokeFailure::invalid_request("invalid instanceId"))?;
    let payload = serde_json::from_str(raw.payload.get())
        .map_err(|_| InvokeFailure::invalid_request("invalid payload"))?;
    let envelope = RequestEnvelope {
        method: raw.method,
        instance_id,
        payload,
    };
    if !envelope.payload.is_object() {
        return Err(InvokeFailure::invalid_request("payload must be an object"));
    }

    Ok(DecodedRequest::Envelope(envelope, http_test))
}

fn dispatch_request(request: DecodedRequest) -> Result<InvokeResponse, InvokeFailure> {
    let (envelope, http_test) = match request {
        DecodedRequest::Age(request) => return request.execute(),
        DecodedRequest::Ca(request) => return request.execute(),
        DecodedRequest::Complete(response) => return Ok(response),
        DecodedRequest::Envelope(envelope, http_test) => (envelope, http_test),
    };
    let data = match envelope.method.as_str() {
        "initialize" => {
            require_instance_omitted(&envelope)?;
            let payload: InitializePayload = decode_payload(envelope.payload)?;
            let directory = registry().initialize_data_directory(&payload.data_dir)?;
            json!({"dataDir": directory.root().to_string_lossy()})
        }
        "updateDnsNetwork" => {
            require_instance_omitted(&envelope)?;
            crate::dns::source::check_metadata_size(&envelope.payload)
                .map_err(InvokeFailure::from)?;
            let update: crate::dns::source::DnsNetworkUpdate = decode_payload(envelope.payload)?;
            let sources = registry().dns_sources()?;
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .map_err(InvokeFailure::from)?;
            runtime
                .block_on(sources.replace(update))
                .map_err(InvokeFailure::from)?;
            json!({})
        }
        "createInstance" => {
            require_instance_omitted(&envelope)?;
            let _: EmptyPayload = decode_payload(envelope.payload)?;
            let controller = registry().create_instance()?;
            json!({"instanceId": controller.id.to_string()})
        }
        "getGeoDataState" => {
            require_instance_omitted(&envelope)?;
            let _: EmptyPayload = decode_payload(envelope.payload)?;
            geodata_status_data(registry().geodata_manager()?.status().map_err(|error| {
                InvokeFailure::new(format!("failed to read GeoData state: {error}"))
            })?)
        }
        "validateConfig" => {
            require_instance_omitted(&envelope)?;
            let payload: ConfigYamlPayload = decode_payload(envelope.payload)?;
            let inputs = http::HttpInputs::new(
                payload.http_config_yaml,
                payload.http_config_yamls,
                payload.http_plugins,
            )?;
            let mut config = parse_config_yaml(&payload.config_yaml)?;
            let policy =
                http::static_policy(inputs, payload.http_context, payload.allow_missing_scripts)?;
            let plugins = policy
                .as_ref()
                .map_or_else(Vec::new, |policy| policy.document().plugin_summary());
            let summary_error = |_| InvokeFailure::new("HTTP plugin summary encoding failed");
            let plugins = serde_json::to_value(plugins).map_err(summary_error)?;
            let summary = json!({
                "ipv6": config.ipv6,
                "tunMtu": config.raw_tun_mtu(),
                "dnsEnabled": config.dns.enable,
                "configDigest": config.config_digest(),
            });
            config
                .set_http_policy(policy)
                .map_err(InvokeFailure::from)?;
            PreparedCore::validate_config(config).map_err(InvokeFailure::from)?;
            json!({
                "httpResourcesValidated": true,
                "httpsReady": false,
                "httpPlugins": plugins,
                "summary": summary
            })
        }
        "measureDelay" => {
            require_instance_omitted(&envelope)?;
            let payload: measure_delay::MeasureDelayPayload = decode_payload(envelope.payload)?;
            let results = measure_delay::measure_delay(payload)?;
            json!({"results": results})
        }
        "explainRoute" => {
            require_instance_omitted(&envelope)?;
            let payload: explain_route::ExplainRoutePayload = decode_payload(envelope.payload)?;
            let result = explain_route::explain_route(payload)?;
            serde_json::to_value(result)
                .map_err(|_| InvokeFailure::new("route explanation encoding failed"))?
        }
        "testHttp" => {
            require_instance_omitted(&envelope)?;
            let payload = decode_payload::<http::TestPayload>(envelope.payload)?;
            let (data, resources) =
                http::evaluate(payload, http_test.expect("testHttp admission"))?;
            let mut response = InvokeResponse::success(data);
            response._http_test = Some(resources);
            return Ok(response);
        }
        "foreground" => {
            require_instance_omitted(&envelope)?;
            let payload: foreground::ForegroundPayload = decode_payload(envelope.payload)?;
            foreground::execute(payload)?
        }
        "stop" => {
            let controller = require_instance(&envelope)?;
            let _: EmptyPayload = decode_payload(envelope.payload)?;
            invoke_instance_guarded(&controller, || {
                controller.stop()?;
                Ok(json!({}))
            })?
        }
        "getState" => {
            let controller = require_instance(&envelope)?;
            let _: EmptyPayload = decode_payload(envelope.payload)?;
            invoke_instance_guarded(&controller, || controller.state_data())?
        }
        "resetConnections" => {
            let controller = require_instance(&envelope)?;
            let payload: ResetConnectionsPayload = decode_payload(envelope.payload)?;
            if payload.keep_local_addrs.len() > MAX_KEEP_LOCAL_ADDRS {
                return Err(InvokeFailure::invalid_request(
                    "keepLocalAddrs exceeds limit",
                ));
            }
            invoke_instance_guarded(&controller, || {
                controller.reset_connections(&payload.keep_local_addrs)?;
                Ok(json!({}))
            })?
        }
        "destroyInstance" => {
            let controller = require_instance(&envelope)?;
            let _: EmptyPayload = decode_payload(envelope.payload)?;
            invoke_instance_guarded(&controller, || {
                controller.destroy()?;
                Ok(json!({}))
            })?
        }
        #[cfg(feature = "http-diagnostics")]
        "getHttpDiagnostics" => {
            require_instance_omitted(&envelope)?;
            let _: EmptyPayload = decode_payload(envelope.payload)?;
            #[cfg(target_vendor = "apple")]
            {
                let mut snapshot = crate::http_processing::diagnostics::snapshot();
                snapshot["runtimeThreadQoS"] = crate::platform::apple_runtime_qos::snapshot();
                snapshot
            }
            #[cfg(not(target_vendor = "apple"))]
            crate::http_processing::diagnostics::snapshot()
        }
        "version" => {
            require_instance_omitted(&envelope)?;
            let _: EmptyPayload = decode_payload(envelope.payload)?;
            json!({
                "buildIdentity": BUILD_IDENTITY,
                "defaultUserAgent": crate::config::default_global_ua(),
                "engine": ENGINE,
                "version": env!("CARGO_PKG_VERSION"),
            })
        }
        method => {
            return Err(InvokeFailure::invalid_request(format!(
                "unknown method `{method}`"
            )));
        }
    };
    Ok(InvokeResponse::success(data))
}

fn require_instance(envelope: &RequestEnvelope) -> Result<Arc<CoreController>, InvokeFailure> {
    let raw_id = envelope.instance_id.as_deref().ok_or_else(|| {
        InvokeFailure::invalid_request(format!(
            "instanceId is required for method `{}`",
            envelope.method
        ))
    })?;
    registry().instance(raw_id)
}

fn require_instance_omitted(envelope: &RequestEnvelope) -> Result<(), InvokeFailure> {
    if envelope.instance_id.is_some() {
        return Err(InvokeFailure::invalid_request(format!(
            "instanceId must be omitted for method `{}`",
            envelope.method
        )));
    }
    Ok(())
}

fn decode_payload<T: for<'de> Deserialize<'de>>(payload: Value) -> Result<T, InvokeFailure> {
    serde_json::from_value(payload).map_err(InvokeFailure::invalid_request)
}

impl CoreController {
    fn try_command(&self) -> Result<MutexGuard<'_, ()>, InvokeFailure> {
        let guard = match self.command.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::Poisoned(error)) => error.into_inner(),
            Err(TryLockError::WouldBlock) => {
                return Err(InvokeFailure::invalid_state(format!(
                    "instance {} is busy",
                    self.id
                )));
            }
        };
        self.ensure_live()?;
        Ok(guard)
    }

    fn ensure_live(&self) -> Result<(), InvokeFailure> {
        if self.tombstoned.load(Ordering::Acquire) {
            return Err(InvokeFailure::invalid_request("unknown instanceId"));
        }
        Ok(())
    }

    fn prepare_locked(&self, input: StartupConfig) -> Result<(), InvokeFailure> {
        {
            let mut inner = lock(&self.inner);
            refresh_runtime_status(&mut inner);
            if inner.lifecycle.state() != LifecycleState::Stopped {
                return Err(InvokeFailure::invalid_state(
                    "instance must be stopped before start",
                ));
            }
        }

        // Parse before claiming runtime-local resources. Android only needs a
        // protect controller for a configuration that actually contains TUN;
        // non-TUN configurations do not depend on controller registration.
        let _data_directory = registry().data_directory()?;
        let (mut config, http_input, resolved_resources) = match input {
            #[cfg(test)]
            StartupConfig::Yaml(yaml) => (parse_config_yaml(&yaml)?, None, None),
            StartupConfig::Input(mut payload) => {
                let mut config = parse_config_yaml_with_overrides(
                    &payload.config_yaml,
                    payload.runtime_overrides.as_ref(),
                )?;
                if let (Some(template), Some(paths)) =
                    (&mut config.providers, payload.provider_paths.clone())
                {
                    Arc::make_mut(template).resource_paths = paths;
                }
                std::mem::take(&mut payload.foreground_overrides).apply(&mut config);
                (config, Some(payload), None)
            }
            StartupConfig::Resolved(snapshot) => (snapshot.config, None, Some(snapshot.resources)),
        };
        let dispatch = crate::logging::dispatch(config.log_level);
        let _logging = tracing::dispatcher::set_default(&dispatch);
        let has_tun = config
            .inbounds
            .iter()
            .any(|inbound| matches!(inbound, crate::config::InboundConfig::Tun(_)));
        // The unique TUN lease and, on Android, the registered protector are
        // captured in one critical section so the protector cannot be replaced
        // during the prepared/running TUN lifecycle.
        let acquisition = registry().acquire_platform_resources(self.id, has_tun)?;
        let PlatformAcquisition {
            tun_lease,
            protector,
        } = acquisition;
        if has_tun {
            crate::platform::process_memory::configure_allocator();
        }
        let allocator_relief = TunAllocatorRelief::new(has_tun);
        {
            let mut inner = lock(&self.inner);
            inner.last_error.clear();
            inner
                .lifecycle
                .transition(LifecycleState::Preparing)
                .map_err(InvokeFailure::from)?;
            inner.tun_lease = tun_lease;
            inner.tun_allocator_relief = allocator_relief;
        }

        let prepared = (|| {
            let limits = ResourceLimits::default();
            let geodata_manager = registry().geodata_manager()?;
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
                .map_err(InvokeFailure::from)?;
            let prepared = runtime.block_on(async {
                let cancellation = http_input
                    .as_ref()
                    .and_then(|input| input.cancellation.clone());
                let prepared_http = match http_input {
                    Some(input) => Some((
                        http::parse_inputs(
                            http::HttpInputs::new(
                                input.http_config_yaml,
                                input.http_config_yamls,
                                input.http_plugins,
                            )?,
                            false,
                        )?,
                        input.http_context,
                        input.cancellation,
                    )),
                    None => None,
                };
                // Reject malformed plugins before starting blocking OS trust
                // I/O. Overlap the load with platform binding and routing.
                let security = PreparedCore::load_security(&config);
                if let Some((candidate, http_context, http_cancellation)) = prepared_http
                    && let Err(error) = http::attach(
                        &mut config,
                        candidate,
                        http_context,
                        http_cancellation.as_ref(),
                    )
                {
                    let _ = security.await;
                    return Err(error);
                }
                let prepared = match resolved_resources {
                    Some(resources) => {
                        PreparedCore::prepare_resolved_with_security(
                            config,
                            resources,
                            geodata_manager,
                            limits,
                            security,
                        )
                        .await
                    }
                    None => {
                        PreparedCore::prepare_config_with_security(
                            config,
                            geodata_manager,
                            limits,
                            security,
                        )
                        .await
                    }
                }
                .map_err(InvokeFailure::from)?;
                if cancellation.is_some_and(|token| token.is_cancelled()) {
                    return Err(InvokeFailure::new("core preparation was cancelled"));
                }
                Ok(prepared)
            });
            // Bootstrap DNS runs on the runtime-shared bounded worker. Keep a
            // finite shutdown boundary so future prepare-only tasks cannot
            // turn Runtime::drop into an unbounded synchronous wait.
            runtime.shutdown_timeout(Duration::from_millis(100));
            prepared
        })();

        let mut inner = lock(&self.inner);
        match prepared {
            Ok(prepared) => {
                inner.prepared = Some(PreparedState {
                    core: prepared,
                    protector,
                });
                match inner
                    .lifecycle
                    .transition(LifecycleState::Prepared)
                    .map_err(InvokeFailure::from)
                {
                    Ok(()) => {
                        observe_tun_memory(has_tun, "prepare-complete");
                        Ok(())
                    }
                    Err(error) => reset_failed_operation(&mut inner, "prepare-transition-failed")
                        .and(Err(error)),
                }
            }
            Err(error) => reset_failed_operation(&mut inner, "prepare-failed").and(Err(error)),
        }
    }

    fn start_config(&self, config: StartupConfig) -> Result<(), InvokeFailure> {
        let _command = self.try_command()?;
        self.start_locked(config)
    }

    fn start_locked(&self, config: StartupConfig) -> Result<(), InvokeFailure> {
        self.prepare_locked(config)?;
        let result = self.start_prepared_locked();
        if result.is_err() {
            reset_failed_operation(&mut lock(&self.inner), "start-failed")?;
        }
        result
    }

    fn reconnect_locked(&self, input: http::StartPayload) -> Result<(), InvokeFailure> {
        let apply = {
            let mut inner = lock(&self.inner);
            refresh_runtime_status(&mut inner);
            if inner.lifecycle.state() != LifecycleState::Running {
                return Err(InvokeFailure::invalid_state(
                    "instance must be running before reconnect",
                ));
            }
            inner
                .engine
                .as_ref()
                .and_then(|engine| engine.config_apply.clone())
                .ok_or_else(|| {
                    InvokeFailure::invalid_state("runtime cannot capture a recovery snapshot")
                })?
        };
        let running = apply
            .snapshot(ConfigUpdate::ReconnectInputs)
            .map_err(|error| InvokeFailure::new(error.message()))?;
        let mut config =
            parse_config_yaml_with_overrides(&input.config_yaml, input.runtime_overrides.as_ref())?;
        if let (Some(template), Some(paths)) = (&mut config.providers, input.provider_paths) {
            Arc::make_mut(template).resource_paths = paths;
        } else if let (Some(template), Some(active)) = (&mut config.providers, &running.paths) {
            Arc::make_mut(template).resource_paths = active.clone();
        }
        let inputs = http::HttpInputs::new(
            input.http_config_yaml,
            input.http_config_yamls,
            input.http_plugins,
        )?;
        if inputs.is_none() && input.http_context.is_none() {
            config
                .set_http_policy(running.policy.clone())
                .map_err(InvokeFailure::from)?;
        } else {
            http::attach(
                &mut config,
                http::parse_inputs(inputs, false)?,
                input.http_context,
                input.cancellation.as_ref(),
            )?;
        }
        drop(running);
        // Resolve routing resources while the old engine and its platform
        // lease are still usable.
        let manager = registry().geodata_manager()?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(InvokeFailure::from)?;
        let next = runtime.block_on(PreparedCore::resolve_config(config, &manager));
        runtime.shutdown_timeout(Duration::from_millis(100));
        let (config, provider_cache) = next.map_err(InvokeFailure::from)?;
        let next = Box::new(crate::runtime::ResolvedConfig {
            config,
            resources: crate::runtime::ResolvedResources::candidate(provider_cache),
        });
        let previous = apply
            .snapshot(ConfigUpdate::RecoverySnapshot)
            .map_err(|error| InvokeFailure::new(error.message()))?;
        self.stop_locked()?;
        let result = self
            .prepare_locked(StartupConfig::Resolved(next))
            .and_then(|()| self.start_prepared_locked());
        if let Err(error) = result {
            reset_failed_operation(&mut lock(&self.inner), "reconnect-failed")?;
            if self
                .prepare_locked(StartupConfig::Resolved(previous))
                .and_then(|()| self.start_prepared_locked())
                .is_err()
            {
                reset_failed_operation(&mut lock(&self.inner), "reconnect-recovery-failed")?;
                return Err(InvokeFailure::new(
                    "reconnect failed and previous session could not be restored",
                ));
            }
            return Err(error);
        }
        Ok(())
    }

    fn start_prepared_locked(&self) -> Result<(), InvokeFailure> {
        let (prepared, tun, has_tun, allocator_relief) = {
            let mut inner = lock(&self.inner);
            refresh_runtime_status(&mut inner);
            if inner.lifecycle.state() != LifecycleState::Prepared {
                return Err(InvokeFailure::invalid_state(
                    "instance must be prepared before start",
                ));
            }
            let has_tun = inner
                .prepared
                .as_ref()
                .ok_or_else(|| InvokeFailure::internal("prepared core is missing"))?
                .core
                .has_tun();
            let tun = acquire_start_tun(inner.prepared.as_ref().unwrap().core.tun_config())?;
            let prepared = inner
                .prepared
                .take()
                .ok_or_else(|| InvokeFailure::internal("prepared core is missing"))?;
            inner.last_error.clear();
            inner
                .lifecycle
                .transition(LifecycleState::Starting)
                .map_err(InvokeFailure::from)?;
            let allocator_relief = inner.tun_allocator_relief.clone();
            (prepared, tun, has_tun, allocator_relief)
        };

        let dialer = prepared
            .protector
            .clone()
            .map_or_else(Dialer::default, |protector| {
                Dialer::default().with_protector(protector)
            })
            .with_dns_sources(registry().dns_sources()?)
            .with_connection_reset(Arc::new(crate::egress::ConnectionReset::default()));
        let (stop_tx, stop_rx) = oneshot::channel();
        let (startup_tx, startup_rx) = std::sync::mpsc::sync_channel(1);
        let (completed_tx, completed_rx) = tokio::sync::watch::channel(false);
        let instance_id = self.id;
        let context = EngineContext {
            instance_id,
            has_tun,
            allocator_relief,
        };
        let dispatch = crate::logging::dispatch(prepared.core.log_level());
        let spawned = thread::Builder::new()
            .name(format!("vole-runtime-{instance_id}"))
            .spawn(crate::resources::observation::inherit_thread(move || {
                let _logging = tracing::dispatcher::set_default(&dispatch);
                let _completion = EngineCompletion(completed_tx);
                let _runtime_thread = RuntimeThreadGuard::enter();
                #[cfg(target_vendor = "apple")]
                crate::platform::apple_runtime_qos::request(
                    crate::platform::apple_runtime_qos::Role::EngineOwner,
                );
                run_engine(context, prepared.core, tun, dialer, stop_rx, startup_tx)
            }));
        let runtime_thread = match spawned {
            Ok(thread) => thread,
            Err(error) => {
                let mut inner = lock(&self.inner);
                return reset_failed_operation(&mut inner, "start-spawn-failed")
                    .and(Err(InvokeFailure::from(error)));
            }
        };
        let mut engine = Engine {
            stop: Some(stop_tx),
            thread: Some(runtime_thread),
            completion: completed_rx,
            config_apply: None,
            controller_http: None,
            reset_connections: None,
        };

        match startup_rx.recv_timeout(Duration::from_secs(10)) {
            Ok(Ok(started)) => {
                engine.config_apply = started.config_apply;
                engine.controller_http = started.controller_http;
                engine.reset_connections = Some(started.reset_connections);
                let mut inner = lock(&self.inner);
                if let Err(error) = inner
                    .lifecycle
                    .transition(LifecycleState::Running)
                    .map_err(InvokeFailure::from)
                {
                    drop(inner);
                    let _ = engine.stop();
                    let mut inner = lock(&self.inner);
                    return reset_failed_operation(&mut inner, "start-transition-failed")
                        .and(Err(error));
                }
                inner.engine = Some(engine);
                observe_tun_memory(has_tun, "start-complete");
                Ok(())
            }
            Ok(Err(error)) => {
                let _ = engine.stop();
                let mut inner = lock(&self.inner);
                reset_failed_operation(&mut inner, "start-runtime-failed").and(Err(error))
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                let stopped = engine.stop();
                let mut inner = lock(&self.inner);
                let outcome = stopped.and_then(|()| {
                    Err(InvokeFailure::internal(
                        "Vole runtime exited before reporting startup",
                    ))
                });
                reset_failed_operation(&mut inner, "start-disconnected").and(outcome)
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                let _ = engine.stop();
                let mut inner = lock(&self.inner);
                reset_failed_operation(&mut inner, "start-timeout")
                    .and(Err(InvokeFailure::new("Vole runtime startup timed out")))
            }
        }
    }

    fn stop(&self) -> Result<(), InvokeFailure> {
        let _command = self.try_command()?;
        self.stop_locked()
    }

    fn stop_locked(&self) -> Result<(), InvokeFailure> {
        let (mut engine, had_tun) = {
            let mut inner = lock(&self.inner);
            refresh_runtime_status(&mut inner);
            match inner.lifecycle.state() {
                LifecycleState::Stopped => {
                    let had_tun = inner.tun_lease.is_some();
                    inner.last_error.clear();
                    observe_tun_memory(had_tun, "stop-complete");
                    clear_instance_leases(&mut inner);
                    return Ok(());
                }
                LifecycleState::Prepared => {
                    let had_tun = inner.tun_lease.is_some();
                    inner.prepared = None;
                    inner.last_error.clear();
                    let transitioned = inner
                        .lifecycle
                        .transition(LifecycleState::Stopped)
                        .map_err(InvokeFailure::from);
                    observe_tun_memory(had_tun, "stop-complete");
                    clear_instance_leases(&mut inner);
                    return transitioned;
                }
                LifecycleState::Running | LifecycleState::Failed => {
                    let had_tun = inner.tun_lease.is_some();
                    inner
                        .lifecycle
                        .transition(LifecycleState::Stopping)
                        .map_err(InvokeFailure::from)?;
                    (inner.engine.take(), had_tun)
                }
                LifecycleState::Preparing | LifecycleState::Starting | LifecycleState::Stopping => {
                    return Err(InvokeFailure::invalid_state(
                        "core cannot stop during a lifecycle transition",
                    ));
                }
            }
        };

        let stopped = engine.as_mut().map_or(Ok(()), Engine::stop);
        drop(engine);
        let mut inner = lock(&self.inner);
        inner.prepared = None;
        inner.engine = None;
        let transitioned = inner
            .lifecycle
            .transition(LifecycleState::Stopped)
            .map_err(InvokeFailure::from);
        match &stopped {
            Ok(()) => inner.last_error.clear(),
            Err(error) => inner.last_error = error.message.clone(),
        }
        clear_instance_leases(&mut inner);
        let _ = had_tun;
        transitioned.and(stopped)
    }

    fn started_data(&self) -> Value {
        let inner = lock(&self.inner);
        let mut data = serde_json::Map::new();
        if let Some(controller_http) = inner
            .engine
            .as_ref()
            .and_then(|engine| engine.controller_http.as_deref())
        {
            data.insert(
                "controllerHttp".to_owned(),
                Value::String(controller_http.to_owned()),
            );
        }
        Value::Object(data)
    }

    fn state_data(&self) -> Result<Value, InvokeFailure> {
        // Reads participate in the same per-instance admission as lifecycle
        // mutations. Besides making the public fail-fast contract uniform,
        // this prevents a state read that already resolved the controller from
        // completing after destroyInstance's synchronous removal barrier.
        let _command = self.try_command()?;
        let mut inner = lock(&self.inner);
        refresh_runtime_status(&mut inner);
        let mut data = serde_json::Map::new();
        data.insert(
            "state".to_owned(),
            Value::String(inner.lifecycle.state().as_str().to_owned()),
        );
        data.insert(
            "lastError".to_owned(),
            Value::String(inner.last_error.clone()),
        );
        if inner.lifecycle.state() == LifecycleState::Running
            && let Some(controller_http) = inner
                .engine
                .as_ref()
                .and_then(|engine| engine.controller_http.as_deref())
        {
            data.insert(
                "controllerHttp".to_owned(),
                Value::String(controller_http.to_owned()),
            );
        }
        Ok(Value::Object(data))
    }

    fn reset_connections(
        &self,
        keep_local_addrs: &[std::net::IpAddr],
    ) -> Result<(), InvokeFailure> {
        let _command = self.try_command()?;
        let handle = {
            let mut inner = lock(&self.inner);
            refresh_runtime_status(&mut inner);
            if inner.lifecycle.state() != LifecycleState::Running {
                return Err(InvokeFailure::invalid_state(
                    "core must be running to reset connections",
                ));
            }
            inner
                .engine
                .as_ref()
                .and_then(|engine| engine.reset_connections.clone())
                .ok_or_else(|| {
                    InvokeFailure::invalid_state("core must be running to reset connections")
                })?
        };
        handle.reset(keep_local_addrs);
        Ok(())
    }

    // Foreground owns this lifecycle and must wait for an already admitted
    // command rather than leave a live engine behind on public busy rejection.
    fn destroy_foreground(self: &Arc<Self>) -> Result<(), InvokeFailure> {
        let _command = lock(&self.command);
        if self.tombstoned.load(Ordering::Acquire) {
            return Ok(());
        }
        let _removal = InstanceRemovalGuard { controller: self };
        self.stop_locked()
    }

    fn destroy(self: &Arc<Self>) -> Result<(), InvokeFailure> {
        self.destroy_with(|| self.stop_locked())
    }

    fn destroy_with(
        self: &Arc<Self>,
        operation: impl FnOnce() -> Result<(), InvokeFailure>,
    ) -> Result<(), InvokeFailure> {
        let _command = self.try_command()?;
        let _removal = InstanceRemovalGuard { controller: self };
        operation()
    }

    fn recover_after_panic(&self, detail: &str) -> Result<(), InvokeFailure> {
        let _command = lock(&self.command);
        let (mut engine, had_tun) = {
            let mut inner = lock(&self.inner);
            let had_tun = inner.tun_lease.is_some();
            inner.prepared = None;
            inner.last_error = bounded_error(format!(
                "internal error: panic caught at the Vole Invoke boundary: {detail}"
            ));
            match inner.lifecycle.state() {
                LifecycleState::Running | LifecycleState::Failed => {
                    let _ = inner.lifecycle.transition(LifecycleState::Stopping);
                }
                LifecycleState::Preparing | LifecycleState::Starting => {
                    let _ = inner.lifecycle.transition(LifecycleState::Failed);
                }
                LifecycleState::Prepared => {
                    let _ = inner.lifecycle.transition(LifecycleState::Stopped);
                }
                LifecycleState::Stopped | LifecycleState::Stopping => {}
            }
            (inner.engine.take(), had_tun)
        };
        if let Some(engine) = engine.as_mut() {
            let _ = engine.stop();
        }
        drop(engine);
        let mut inner = lock(&self.inner);
        inner.lifecycle = Lifecycle::default();
        inner.engine = None;
        observe_tun_memory(had_tun, "panic-recovery");
        clear_instance_leases(&mut inner);
        Ok(())
    }
}

fn clear_instance_leases(inner: &mut CoreInner) {
    // Prepared-only paths own the final allocator-relief handle here. Running
    // paths share it with the engine, whose completion performs relief first.
    inner.tun_allocator_relief = None;
    inner.tun_lease = None;
}

fn observe_tun_memory(has_tun: bool, stage: &'static str) {
    if has_tun {
        crate::platform::process_memory::observe(stage);
    }
}

fn relieve_tun_allocator() {
    crate::platform::process_memory::relieve_allocator_pressure();
}

#[cfg(target_os = "android")]
pub(crate) fn replace_android_socket_protector(
    protector: Option<Arc<dyn SocketProtector>>,
) -> Result<(), String> {
    registry().replace_android_socket_protector(protector)
}

#[cfg(target_os = "android")]
pub(crate) fn invalidate_bound_android_socket_protector(registration_id: i64) -> bool {
    registry().invalidate_bound_android_socket_protector(registration_id)
}

#[cfg(target_os = "android")]
pub(crate) fn update_bound_android_socket_protector(
    registration_id: i64,
    new_network_handle: u64,
) -> Option<i64> {
    registry().update_bound_android_socket_protector(registration_id, new_network_handle)
}

fn parse_config_yaml(config_yaml: &str) -> Result<Config, InvokeFailure> {
    parse_config_yaml_with_overrides(config_yaml, None)
}

fn parse_config_yaml_with_overrides(
    config_yaml: &str,
    overrides: Option<&crate::config::live_update::RuntimeOverrides>,
) -> Result<Config, InvokeFailure> {
    let directory = registry().data_directory().ok();
    let mut config = parse_config_yaml_with_directory_and_overrides(
        config_yaml,
        directory.as_ref().map(|dir| dir.root()),
        overrides,
    )?;
    if let (Some(template), Some(paths)) = (&mut config.providers, registry().provider_paths()) {
        Arc::make_mut(template).resource_paths = paths;
    }
    Ok(config)
}

fn parse_config_yaml_with_directory(
    config_yaml: &str,
    directory: Option<&Path>,
) -> Result<Config, InvokeFailure> {
    parse_config_yaml_with_directory_and_overrides(config_yaml, directory, None)
}

fn parse_config_yaml_with_directory_and_overrides(
    config_yaml: &str,
    directory: Option<&Path>,
    overrides: Option<&crate::config::live_update::RuntimeOverrides>,
) -> Result<Config, InvokeFailure> {
    if config_yaml.is_empty() {
        return Err(InvokeFailure::invalid_request("configYaml is empty"));
    }
    Config::parse_yaml_with_overrides(config_yaml.as_bytes(), directory, overrides)
        .map_err(InvokeFailure::from)
}

fn geodata_status_data(status: GeoDataStatus) -> Value {
    status.to_json()
}

#[cfg(unix)]
fn acquire_start_tun(
    config: Option<&crate::config::TunConfig>,
) -> Result<Option<InvokeTun>, InvokeFailure> {
    let Some(config) = config else {
        return Ok(None);
    };
    let framing = if cfg!(target_vendor = "apple") {
        TunFraming::Utun
    } else {
        TunFraming::RawIp
    };
    if config.file_descriptor > 0 {
        let fd = TunFd::duplicate_with_mtu(config.file_descriptor, config.mtu)?;
        Ok(Some((fd, framing, config.mtu)))
    } else {
        Ok(None)
    }
}

#[cfg(not(unix))]
fn acquire_start_tun(
    config: Option<&crate::config::TunConfig>,
) -> Result<Option<InvokeTun>, InvokeFailure> {
    if let Some(config) = config {
        if config.file_descriptor != 0 {
            return Err(InvokeFailure::invalid_request(
                "tun.file-descriptor is unsupported on this target",
            ));
        }
        #[cfg(not(all(windows, feature = "windows-wintun")))]
        return Err(InvokeFailure::new(
            "native TUN resource is unavailable on this target",
        ));
    }
    Ok(None)
}

struct EngineContext {
    instance_id: u64,
    has_tun: bool,
    allocator_relief: Option<TunAllocatorRelief>,
}

fn run_engine(
    context: EngineContext,
    prepared: PreparedCore,
    tun: Option<InvokeTun>,
    dialer: Dialer,
    stop: oneshot::Receiver<()>,
    startup: SyncSender<Result<StartedEngine, InvokeFailure>>,
) -> io::Result<()> {
    let EngineContext {
        instance_id,
        has_tun,
        allocator_relief,
    } = context;
    let mode = match prepared.mode() {
        crate::config::Mode::Rule => "rule",
        crate::config::Mode::Direct => "direct",
        crate::config::Mode::Global => "global",
    };
    let log_level = match prepared.log_level() {
        crate::config::LogLevel::Silent => "silent",
        crate::config::LogLevel::Error => "error",
        crate::config::LogLevel::Warning => "warning",
        crate::config::LogLevel::Info => "info",
        crate::config::LogLevel::Debug => "debug",
    };
    tracing::info!(
        instance_id,
        mode,
        log_level,
        dns_enabled = prepared.dns_enabled(),
        has_tun,
        mixed_port = prepared.mixed_port().unwrap_or(0),
        proxies = prepared.proxy_count(),
        rules = prepared.rule_count(),
        "Vole runtime engine starting"
    );
    let result = run_engine_inner(instance_id, has_tun, prepared, tun, dialer, stop, startup);
    observe_tun_memory(has_tun, "stop-complete");
    if let Some(relief) = allocator_relief {
        relief.relieve();
    }
    match &result {
        Ok(()) => tracing::info!(instance_id, "Vole runtime engine stopped"),
        Err(error) => {
            tracing::error!(
                instance_id,
                error_kind = ?error.kind(),
                os_error = ?error.raw_os_error(),
                error = %error,
                "Vole runtime engine failed"
            );
        }
    }
    result
}

fn run_engine_inner(
    instance_id: u64,
    has_tun: bool,
    prepared: PreparedCore,
    tun: Option<InvokeTun>,
    dialer: Dialer,
    stop: oneshot::Receiver<()>,
    startup: SyncSender<Result<StartedEngine, InvokeFailure>>,
) -> io::Result<()> {
    let runtime = match engine_runtime_builder().enable_io().enable_time().build() {
        Ok(runtime) => runtime,
        Err(error) => {
            let message = error.to_string();
            let _ = startup.send(Err(InvokeFailure::internal(&message)));
            return Err(io::Error::new(error.kind(), message));
        }
    };
    runtime.block_on(async move {
        #[cfg(any(target_os = "android", target_vendor = "apple", target_os = "linux"))]
        let started = match tun {
            Some((fd, framing, mtu)) => match TunIo::new_with_mtu(fd, framing, mtu) {
                Ok(tun) => prepared.start_tun(tun, dialer).await,
                Err(error) => Err(io::Error::other(error)),
            },
            None if has_tun => {
                #[cfg(target_os = "linux")]
                {
                    prepared.start_native_tun(dialer).await
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let config = prepared.tun_config().expect("validated TUN configuration");
                    if config.auto_route || config.auto_detect_interface {
                        Err(io::Error::new(
                            io::ErrorKind::Unsupported,
                            "automatic TUN networking is only available on Linux",
                        ))
                    } else {
                        match TunIo::open(&config.device, config.mtu) {
                            Ok(tun) => prepared.start_tun(tun, dialer).await,
                            Err(error) => Err(io::Error::other(error)),
                        }
                    }
                }
            }
            None => prepared.start_local(dialer).await,
        };
        #[cfg(all(windows, feature = "windows-wintun"))]
        let started = {
            debug_assert!(tun.is_none());
            if has_tun {
                prepared.start_wintun(dialer).await
            } else {
                prepared.start_local(dialer).await
            }
        };
        #[cfg(not(any(
            all(windows, feature = "windows-wintun"),
            target_os = "android",
            target_vendor = "apple",
            target_os = "linux"
        )))]
        let started = {
            debug_assert!(tun.is_none());
            prepared.start_local(dialer).await
        };
        let running = match started {
            Ok(running) => running,
            Err(error) => {
                let kind = error.kind();
                let message = error.to_string();
                let _ = startup.send(Err(InvokeFailure::from(error)));
                return Err(io::Error::new(kind, message));
            }
        };
        tracing::info!(instance_id, has_tun, "Vole runtime engine started");
        let started_engine = StartedEngine {
            config_apply: running.config_apply_handle(),
            controller_http: running.controller_http_addr().map(|addr| addr.to_string()),
            reset_connections: running.reset_connections_handle(),
        };
        if startup.send(Ok(started_engine)).is_err() {
            return running.stop().await;
        }
        running
            .run_until_shutdown(wait_for_engine_shutdown(stop, has_tun))
            .await
    })
}

async fn wait_for_engine_shutdown(
    mut stop: oneshot::Receiver<()>,
    has_tun: bool,
) -> io::Result<()> {
    if has_tun {
        let interval = crate::platform::process_memory::TELEMETRY_INTERVAL;
        let first_tick = tokio::time::Instant::now() + interval;
        let mut telemetry = tokio::time::interval_at(first_tick, interval);
        telemetry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = &mut stop => return Ok(()),
                _ = telemetry.tick() => observe_tun_memory(true, "running"),
            }
        }
    }
    let _ = stop.await;
    Ok(())
}

fn refresh_runtime_status(inner: &mut CoreInner) {
    if inner.lifecycle.state() != LifecycleState::Running
        || !inner.engine.as_ref().is_some_and(Engine::is_finished)
    {
        return;
    }
    let result = inner.engine.as_mut().map_or_else(
        || {
            Err(InvokeFailure::internal(
                "Vole runtime disappeared unexpectedly",
            ))
        },
        Engine::stop,
    );
    inner.engine = None;
    inner.last_error = match result {
        Ok(()) => "Vole runtime stopped unexpectedly".to_owned(),
        Err(error) => error.message,
    };
    let _ = inner.lifecycle.transition(LifecycleState::Failed);
}

fn reset_failed_operation(
    inner: &mut CoreInner,
    telemetry_stage: &'static str,
) -> Result<(), InvokeFailure> {
    let had_tun = inner.tun_lease.is_some();
    inner.prepared = None;
    inner.engine = None;
    match inner.lifecycle.state() {
        LifecycleState::Preparing | LifecycleState::Starting => {
            let _ = inner.lifecycle.transition(LifecycleState::Failed);
            let _ = inner.lifecycle.transition(LifecycleState::Stopped);
        }
        LifecycleState::Prepared => {
            let _ = inner.lifecycle.transition(LifecycleState::Stopped);
        }
        LifecycleState::Failed | LifecycleState::Stopping => {
            let _ = inner.lifecycle.transition(LifecycleState::Stopped);
        }
        LifecycleState::Running => {
            let _ = inner.lifecycle.transition(LifecycleState::Stopping);
            let _ = inner.lifecycle.transition(LifecycleState::Stopped);
        }
        LifecycleState::Stopped => {}
    }
    observe_tun_memory(had_tun, telemetry_stage);
    clear_instance_leases(inner);
    Ok(())
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(crate) fn serialize_response(response: InvokeResponse) -> Vec<u8> {
    fn serialization_failure() -> Vec<u8> {
        b"{\"success\":false,\"data\":null,\"error\":\"internal error: response serialization failed\"}"
            .to_vec()
    }

    if let ResponseData::Sensitive(data) = &response.data {
        // AGE result strings consist of unescaped ASCII. Allocate once so no
        // intermediate serialized response buffers are abandoned during growth.
        let mut buffer = Vec::with_capacity(data.text_bytes() + 128);
        return match serde_json::to_writer(&mut buffer, &response) {
            Ok(()) => buffer,
            Err(_) => {
                drop(zeroize::Zeroizing::new(buffer));
                serialization_failure()
            }
        };
    }
    serde_json::to_vec(&response).unwrap_or_else(|_| serialization_failure())
}

fn bounded_error(mut message: String) -> String {
    if message.len() <= MAX_ERROR_BYTES {
        return message;
    }
    let mut end = MAX_ERROR_BYTES.saturating_sub(3);
    while !message.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    message.truncate(end);
    message.push_str("...");
    message
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
