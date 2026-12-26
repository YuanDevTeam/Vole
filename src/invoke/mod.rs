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
        let parallelism = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(1);
        builder
            .worker_threads(android_worker_threads(parallelism))
            .global_queue_interval(8);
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
mod tests {
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        sync::{Arc, Barrier, Mutex},
    };

    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    use std::os::{fd::AsRawFd, unix::net::UnixDatagram};

    use super::*;
    #[cfg(feature = "ffi")]
    use crate::ffi::{VoleFree, VoleInvoke};
    #[cfg(feature = "ffi")]
    use std::{ffi::CStr, ptr};

    static TEST_LOCK: Mutex<()> = Mutex::new(());

    include!("http_diagnostics_tests.rs");

    #[test]
    fn allocator_relief_requires_tun() {
        assert!(TunAllocatorRelief::new(false).is_none());
        let relief = TunAllocatorRelief::new(true).expect("TUN owns allocator relief");
        // Claim with a pure hook so this regression never trims the test
        // process's allocator as a side effect of dropping the handle.
        relief.state.relieve_with(|| {});
    }

    #[test]
    fn shared_allocator_relief_is_claimed_exactly_once() {
        let state = Arc::new(TunAllocatorReliefState {
            relieved: AtomicBool::new(false),
        });
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let attempts: Vec<_> = (0..8)
            .map(|_| {
                let state = state.clone();
                let calls = calls.clone();
                thread::spawn(move || {
                    state.relieve_with(|| {
                        calls.fetch_add(1, Ordering::Relaxed);
                    });
                })
            })
            .collect();
        for attempt in attempts {
            attempt.join().unwrap();
        }
        state.relieve_with(|| {
            calls.fetch_add(1, Ordering::Relaxed);
        });
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    struct TestDataDirectory {
        _temporary: tempfile::TempDir,
    }

    struct AcceptingProtector;

    impl SocketProtector for AcceptingProtector {
        fn protect(&self, _socket: i32) -> io::Result<()> {
            Ok(())
        }
    }

    fn invoke(request: &str) -> Value {
        serde_json::from_slice(&super::invoke_bytes(request.as_bytes())).unwrap()
    }

    fn invoke_owned(request: &str) -> Value {
        serde_json::from_slice(&super::invoke_owned_bytes(request.as_bytes().to_vec())).unwrap()
    }

    fn assert_failure(response: &Value) {
        assert_eq!(response["success"], false);
        assert!(response["data"].is_null());
        assert!(
            response["error"]
                .as_str()
                .is_some_and(|text| !text.is_empty())
        );
        assert_eq!(response.as_object().unwrap().len(), 3);
    }

    fn request(method: &str, instance_id: Option<&str>, payload: Value) -> Value {
        let mut envelope = json!({
            "method": method,
            "payload": payload,
        });
        if let Some(instance_id) = instance_id {
            envelope["instanceId"] = Value::String(instance_id.to_owned());
        }
        invoke(&envelope.to_string())
    }

    fn create_instance() -> String {
        let response = request("createInstance", None, json!({}));
        assert_eq!(response["success"], true, "{response}");
        response["data"]["instanceId"].as_str().unwrap().to_owned()
    }

    fn prepare_private(instance_id: &str, payload: Value) -> Value {
        let controller = registry().instance(instance_id).unwrap();
        let payload: ConfigYamlPayload = decode_payload(payload).unwrap();
        let _command = controller.try_command().unwrap();
        let result = controller.prepare_locked(StartupConfig::Yaml(payload.config_yaml));
        json!({"success": result.is_ok()})
    }

    fn destroy_instance(instance_id: &str) {
        let response = request("destroyInstance", Some(instance_id), json!({}));
        assert_eq!(response["success"], true, "{response}");
    }

    fn state(instance_id: &str) -> Value {
        request("getState", Some(instance_id), json!({}))
    }

    fn reset_registry() {
        let controller = lock(&registry().inner).instance.clone();
        if let Some(controller) = controller {
            let _ = controller.destroy();
        }
        let inner = lock(&registry().inner);
        assert!(inner.instance.is_none());
        drop(inner);
        let platform = lock(&registry().platform);
        assert_eq!(platform.tun_owner, None);
        drop(platform);
        *lock(&registry().runtime_data) = None;
    }

    fn initialize_test_data_directory() -> TestDataDirectory {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("vole");
        let response = request(
            "initialize",
            None,
            json!({"dataDir": root.to_str().unwrap()}),
        );
        assert_eq!(response["success"], true, "{response}");
        TestDataDirectory {
            _temporary: temporary,
        }
    }

    fn config_with_outbound(mixed_port: Option<u16>, tun: bool, outbound_port: u16) -> String {
        let listener = match (mixed_port, tun) {
            (Some(port), false) => format!(
                "mixed-port: {port}
authentication:
  - measure:secret\n"
            ),
            (None, true) => "tun:\n  enable: true\n  mtu: 1500\n".to_owned(),
            _ => panic!("test configuration must select exactly one listener"),
        };
        format!(
            r#"{listener}proxies:
  - name: proxy
    type: vless
    server: 127.0.0.1
    port: {outbound_port}
    uuid: 00000000-0000-4000-8000-000000000001
    udp: true
    tls: true
    network: xhttp
    encryption: none
    servername: example.com
    alpn: [h2]
    xhttp-opts:
      host: example.com
      path: /vole
      mode: packet-up
rules:
  - MATCH,proxy
"#
        )
    }

    fn tun_config() -> String {
        config_with_outbound(None, true, 443)
    }

    fn mixed_config(port: u16) -> String {
        config_with_outbound(Some(port), false, 443)
    }

    fn current_config(mixed_port: u16, rules: &str) -> String {
        format!(
            r#"mixed-port: {mixed_port}
authentication:
  - measure:secret
proxies:
  - name: proxy
    type: vless
    server: 127.0.0.1
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    udp: true
    tls: true
    network: xhttp
    encryption: none
    servername: example.com
    alpn: [h2]
    xhttp-opts:
      host: example.com
      path: /vole
      mode: packet-up
rules:
{rules}
"#
        )
    }

    fn free_ports(count: usize) -> Vec<u16> {
        let listeners: Vec<_> = (0..count)
            .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
            .collect();
        listeners
            .iter()
            .map(|listener| listener.local_addr().unwrap().port())
            .collect()
    }

    fn probe_http_listener(port: u16) {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream
            .write_all(
                b"GET / HTTP/1.1\r\n\
                  Host: example.com\r\n\
                  Proxy-Authorization: Basic bWVhc3VyZTpzZWNyZXQ=\r\n\r\n",
            )
            .unwrap();
        let mut response = [0_u8; 128];
        let length = stream.read(&mut response).unwrap();
        assert!(
            response[..length].starts_with(b"HTTP/1.1 400")
                || response[..length].starts_with(b"HTTP/1.1 501"),
            "unexpected response: {}",
            String::from_utf8_lossy(&response[..length])
        );
    }

    #[test]
    fn version_and_state_use_the_fixed_response_envelope() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_registry();
        let version = env!("CARGO_PKG_VERSION");
        let expected = json!({
            "success": true,
            "data": {
                "buildIdentity": format!("Vole;engine=rust;coreVersion={version}"),
                "defaultUserAgent": crate::config::default_global_ua(),
                "engine": "rust",
                "version": version,
            },
            "error": "",
        });
        for dispatch in [invoke as fn(&str) -> Value, invoke_owned] {
            assert_eq!(dispatch(r#"{"method":"version","payload":{}}"#), expected);
        }

        let instance_id = create_instance();
        let instance_state = state(&instance_id);
        assert_eq!(instance_state["data"]["state"], "stopped");
        assert_eq!(instance_state["data"]["lastError"], "");
        destroy_instance(&instance_id);
    }

    #[test]
    fn initialize_is_idempotent_only_for_the_same_data_directory() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_registry();
        assert_failure(&request("initialize", None, json!({"dataDir": "relative"})));
        assert_failure(&request("getGeoDataState", None, json!({})));

        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("vole");
        let first = request(
            "initialize",
            None,
            json!({"dataDir": root.to_str().unwrap()}),
        );
        assert_eq!(first["success"], true, "{first}");
        assert!(root.join(crate::data_dir::CONFIGS_DIR_NAME).is_dir());
        assert!(root.join(crate::data_dir::GEODATA_DIR_NAME).is_dir());

        let same = request(
            "initialize",
            None,
            json!({"dataDir": root.to_str().unwrap()}),
        );
        assert_eq!(same["success"], true, "{same}");

        let geodata = request("getGeoDataState", None, json!({}));
        assert_eq!(geodata["success"], true, "{geodata}");
        for kind in ["geosite", "geoip"] {
            assert_eq!(geodata["data"][kind]["required"], false);
            assert_eq!(geodata["data"][kind]["available"], false);
            assert_eq!(geodata["data"][kind]["updating"], false);
            assert!(geodata["data"][kind]["lastSuccess"].is_null());
            assert!(geodata["data"][kind]["nextCheck"].is_null());
            assert!(geodata["data"][kind]["lastError"].is_null());
            assert!(geodata["data"][kind]["etag"].is_null());
            assert!(geodata["data"][kind]["hash"].is_null());
        }

        let different = temporary.path().join("other");
        let rejected = request(
            "initialize",
            None,
            json!({"dataDir": different.to_str().unwrap()}),
        );
        assert_failure(&rejected);
        assert!(
            rejected["error"]
                .as_str()
                .unwrap()
                .contains("already initialized")
        );
        reset_registry();
    }

    #[test]
    fn envelope_and_payload_are_strict() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_registry();
        let oversized_key = json!({
            "method": "foreground",
            "payload": {"action": "help", "ageSecretKey": "x".repeat(16 * 1024 + 1)},
        })
        .to_string();
        for dispatch in [invoke as fn(&str) -> Value, invoke_owned] {
            for (request, reason) in [
                (
                    r#"{"method":"version","payload":{},"extra":true}"#,
                    "invalid Invoke envelope",
                ),
                (
                    r#"{"method":"version","payload":{"extra":true}}"#,
                    "unknown field `extra`",
                ),
                (
                    r#"{"method":"foreground","payload":{"action":"help","extra":true}}"#,
                    "unknown field `extra`",
                ),
                (&oversized_key, "foreground text input exceeds limit"),
            ] {
                let response = dispatch(request);
                assert_failure(&response);
                assert!(response["error"].as_str().unwrap().contains(reason));
            }
        }
        for request in [
            r#"{"method":"version"}"#,
            r#"{"payload":{}}"#,
            r#"{"method":"version","payload":null}"#,
            r#"{"method":"version","payload":{},"instanceId":"1"}"#,
            r#"{"method":"createInstance","payload":{},"instanceId":"1"}"#,
            r#"{"method":"getGeoDataState","payload":{},"instanceId":"1"}"#,
            r#"{"method":"validateConfig","payload":{"configYaml":"x"},"instanceId":"1"}"#,
            r#"{"method":"measureDelay","payload":{"configYamls":["x"],"timeout":5,"url":"https://example.com/"},"instanceId":"1"}"#,
            r#"{"method":"measureDelay","payload":{"configYamls":["x"],"timeout":5,"url":"https://example.com/","extra":true}}"#,
            r#"{"method":"measureDelay","payload":{"configYamls":[],"timeout":5,"url":"https://example.com/"}}"#,
            r#"{"method":"measureDelay","payload":{"configYamls":[""],"timeout":5,"url":"https://example.com/"}}"#,
            r#"{"method":"measureDelay","payload":{"configYamls":["x"],"timeout":0,"url":"https://example.com/"}}"#,
            r#"{"method":"measureDelay","payload":{"configYamls":["x"],"timeout":11,"url":"https://example.com/"}}"#,
            r#"{"method":"measureDelay","payload":{"configYamls":["x"],"timeout":5,"url":"ftp://example.com/"}}"#,
            r#"{"method":"measureDelay","payload":{"configYaml":"x","timeout":5,"url":"https://example.com/","proxy":"http://127.0.0.1:18080"}}"#,
            r#"{"method":"getState","payload":{},"instanceId":null}"#,
            r#"{"method":"getState","payload":{},"instanceId":1}"#,
            r#"{"method":"getState","payload":{},"instanceId":"0"}"#,
            r#"{"method":"getState","payload":{},"instanceId":"01"}"#,
            r#"{"method":"getState","payload":{},"instanceId":"999999"}"#,
            r#"{"method":"missing","payload":{}}"#,
        ] {
            assert_failure(&invoke(request));
        }
        let legacy_concurrency = invoke(
            r#"{"method":"measureDelay","payload":{"configYamls":["x"],"timeout":5,"url":"https://example.com/","concurrency":1}}"#,
        );
        assert_failure(&legacy_concurrency);
        assert!(
            legacy_concurrency["error"]
                .as_str()
                .unwrap()
                .contains("concurrency")
        );
        let oversized_measure = request(
            "measureDelay",
            None,
            json!({
                "configYamls": vec!["x"; 6],
                "timeout": 5,
                "url": "https://example.com/",
            }),
        );
        assert_failure(&oversized_measure);
        assert!(
            oversized_measure["error"]
                .as_str()
                .unwrap()
                .contains("configYamls")
        );
        for method in ["start", "stop", "getState", "destroyInstance"] {
            let response = request(method, None, json!({}));
            assert_failure(&response);
            assert!(
                response["error"]
                    .as_str()
                    .unwrap()
                    .contains("instanceId is required")
            );
        }
    }

    #[test]
    fn runtime_thread_cannot_reenter_invoke() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_registry();
        let responses = thread::Builder::new()
            .name("arbitrary-runtime-name".to_owned())
            .spawn(|| {
                let _runtime_thread = RuntimeThreadGuard::enter();
                let request = r#"{"method":"version","payload":{}}"#;
                [invoke(request), invoke_owned(request)]
            })
            .unwrap()
            .join()
            .unwrap();
        for response in responses {
            assert_failure(&response);
            assert!(
                response["error"]
                    .as_str()
                    .unwrap()
                    .contains("runtime thread")
            );
        }
    }

    #[test]
    fn android_worker_threads_caps_high_core_devices_at_four() {
        assert_eq!(android_worker_threads(0), 1);
        assert_eq!(android_worker_threads(1), 1);
        assert_eq!(android_worker_threads(2), 2);
        assert_eq!(android_worker_threads(4), 4);
        assert_eq!(android_worker_threads(8), 4);
        assert_eq!(android_worker_threads(16), 4);
    }

    #[test]
    fn engine_workers_preserve_invoke_admission_and_shutdown() {
        use crate::resources::observation::{self, ResourceKind, ResourceProbe};

        let (sent, received) = std::sync::mpsc::channel();
        let thread = thread::spawn(move || {
            let result = catch_unwind(AssertUnwindSafe(|| {
                let defaults = tokio::runtime::Builder::new_multi_thread().build().unwrap();
                let default_workers = defaults.metrics().num_workers();
                drop(defaults);

                let _engine_admission = RuntimeThreadGuard::enter();
                let runtime = engine_runtime_builder()
                    .enable_io()
                    .enable_time()
                    .build()
                    .unwrap();
                assert_eq!(
                    runtime.handle().runtime_flavor(),
                    tokio::runtime::RuntimeFlavor::MultiThread,
                );
                let expected_workers = if cfg!(target_os = "android") {
                    android_worker_threads(default_workers)
                } else {
                    default_workers
                };
                assert_eq!(runtime.metrics().num_workers(), expected_workers);
                let rejected = || {
                    let response: Value = serde_json::from_slice(&invoke_bytes(
                        br#"{"method":"version","payload":{}}"#,
                    ))
                    .unwrap();
                    assert_failure(&response);
                    assert!(
                        response["error"]
                            .as_str()
                            .unwrap()
                            .contains("runtime thread")
                    );
                };
                let probe = ResourceProbe::default();
                // Keep the handle outside block_on so Runtime::drop, rather
                // than awaiting the deliberately pending task, proves shutdown.
                #[allow(clippy::async_yields_async)]
                let pending = probe.scope_sync(|| {
                    runtime.block_on(async {
                        rejected();
                        let asynchronous = tokio::spawn(async move { rejected() });
                        let blocking = tokio::task::spawn_blocking(rejected);
                        tokio::time::timeout(Duration::from_secs(1), async {
                            asynchronous.await.unwrap();
                            blocking.await.unwrap();
                        })
                        .await
                        .unwrap();
                        let (started, ready) = oneshot::channel();
                        let pending = observation::spawn(async move {
                            let _session = observation::track(ResourceKind::Session);
                            let _ = started.send(());
                            std::future::pending::<()>().await;
                        });
                        tokio::time::timeout(Duration::from_secs(1), ready)
                            .await
                            .unwrap()
                            .unwrap();
                        pending
                    })
                });
                assert_eq!(probe.snapshot().current(ResourceKind::Task), 1);
                assert_eq!(probe.snapshot().current(ResourceKind::Session), 1);
                drop(runtime);
                assert!(pending.is_finished());
                drop(pending);
                assert!(probe.snapshot().is_idle());
                rejected();
            }));
            let _ = sent.send(result);
        });
        let result = received
            .recv_timeout(Duration::from_secs(3))
            .expect("runtime admission/shutdown regression exceeded three seconds");
        thread.join().unwrap();
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }

    #[cfg(feature = "ffi")]
    #[test]
    fn null_invalid_utf8_and_oversized_input_return_json_failures() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_registry();
        // SAFETY: null is explicitly accepted as an error case.
        let null_response = unsafe { VoleInvoke(ptr::null()) };
        assert!(!null_response.is_null());
        // SAFETY: response is a live Vole allocation.
        let null_json: Value =
            serde_json::from_str(unsafe { CStr::from_ptr(null_response) }.to_str().unwrap())
                .unwrap();
        unsafe { VoleFree(null_response) };
        assert_failure(&null_json);

        let invalid = [0xff_u8, 0];
        // SAFETY: invalid has a NUL terminator and readable bounded storage.
        let invalid_response = unsafe { VoleInvoke(invalid.as_ptr().cast()) };
        let invalid_json: Value = serde_json::from_str(
            unsafe { CStr::from_ptr(invalid_response) }
                .to_str()
                .unwrap(),
        )
        .unwrap();
        unsafe { VoleFree(invalid_response) };
        assert_failure(&invalid_json);

        let mut oversized = vec![b' '; MAX_INVOKE_BYTES + 2];
        *oversized.last_mut().unwrap() = 0;
        // SAFETY: oversized is NUL-terminated and readable for the bounded scan.
        let oversized_response = unsafe { VoleInvoke(oversized.as_ptr().cast()) };
        let oversized_json: Value = serde_json::from_str(
            unsafe { CStr::from_ptr(oversized_response) }
                .to_str()
                .unwrap(),
        )
        .unwrap();
        unsafe { VoleFree(oversized_response) };
        assert_failure(&oversized_json);
    }

    #[test]
    fn update_config_invoke_shares_admission_and_keeps_lifecycle_command_serial() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_registry();
        let id = create_instance();
        let controller = registry().instance(&id).unwrap();
        assert_failure(&request(
            "updateConfig",
            Some(&id),
            json!({"configYaml":"rules: [MATCH,DIRECT]"}),
        ));
        let (handle, mut receiver) =
            ConfigApplyHandle::channel(tokio_util::sync::CancellationToken::new());
        let (_sent, completion) = tokio::sync::watch::channel(false);
        {
            let mut inner = lock(&controller.inner);
            for state in [
                LifecycleState::Preparing,
                LifecycleState::Prepared,
                LifecycleState::Starting,
                LifecycleState::Running,
            ] {
                inner.lifecycle.transition(state).unwrap();
            }
            inner.engine = Some(Engine {
                stop: None,
                thread: None,
                completion,
                config_apply: Some(handle.clone()),
                controller_http: None,
                reset_connections: None,
            });
        }
        let occupied = handle.try_admit().unwrap();
        let busy = request(
            "updateConfig",
            Some(&id),
            json!({"extra":"invalid schema must not be decoded"}),
        );
        assert_eq!(busy["error"], "configuration application is busy");
        drop(occupied);
        let id2 = id.clone();
        let caller = thread::spawn(move || {
            request(
                "updateConfig",
                Some(&id2),
                json!({"configYaml":"rules: [MATCH,DIRECT]"}),
            )
        });
        let mut candidate = receiver.blocking_recv().unwrap();
        assert!(
            matches!(candidate.take_update(), ConfigUpdate::Replace(yaml) if yaml == "rules: [MATCH,DIRECT]")
        );
        let stopped = request("stop", Some(&id), json!({}));
        assert_failure(&stopped);
        assert!(stopped["error"].as_str().unwrap().contains("busy"));
        candidate.complete(Ok(()));
        assert_eq!(caller.join().unwrap()["success"], true);
        destroy_instance(&id);
        assert_registry_is_idle();
    }

    #[test]
    fn update_config_raw_string_budget_and_strict_shape_precede_decoding() {
        for value in ["", "plain", "界", "\\", "\n", "😀"] {
            let encoded = serde_json::to_string(value).unwrap();
            assert!(check_json_string_limit(&encoded, value.len()).is_ok());
            if !value.is_empty() {
                assert!(check_json_string_limit(&encoded, value.len() - 1).is_err());
            }
            assert_eq!(
                decode_update_yaml(&format!(r#"{{"configYaml":{encoded}}}"#)).unwrap(),
                value
            );
        }
        assert!(check_json_string_limit(r#""\u754c""#, 3).is_ok());
        assert!(check_json_string_limit(r#""\uD83D\uDE00""#, 4).is_ok());
        assert!(check_json_string_limit(r#""\uD83D\uDE00""#, 3).is_err());
        for invalid in [r#""\uD800""#, r#""\uDC00""#, "null", "1"] {
            assert!(check_json_string_limit(invalid, 32).is_err());
        }
        for payload in [
            r#"{"configYaml":"a","extra":1}"#,
            r#"{"configYaml":"{}","profileOverrides":{"local":[]}}"#,
            r#"{"configYaml":"a","configYaml":"b"}"#,
            r#"{"configYaml":null}"#,
            "{}",
        ] {
            assert!(decode_update_yaml(payload).is_err());
        }
        let max = crate::config::MAX_CONFIG_BYTES;
        let escaped = format!(r#"{{"configYaml":"{}"}}"#, r"\u0061".repeat(max + 1));
        assert!(decode_update_yaml(&escaped).is_err());
        assert_eq!(
            invoke(r#"{"method":"version","payload":{}}"#)["success"],
            true
        );
        assert_failure(&invoke(r#"{"method":"\u0075pdateConfig","payload":{}}"#));
    }

    #[test]
    fn update_dns_network_raw_admission_is_bounded_before_value_or_registry_work() {
        let padded = format!(
            "{{{}\"generation\":1,\"system\":[],\"dhcp\":[]}}",
            " ".repeat(crate::dns::source::MAX_METADATA_BYTES)
        );
        for method in ["updateDnsNetwork", r"\u0075pdateDnsNetwork"] {
            let envelope = format!(r#"{{"payload":{padded},"method":"{method}"}}"#);
            let response = invoke(&envelope);
            assert_failure(&response);
            assert_eq!(
                response["error"],
                "invalid request: DNS network metadata exceeds 64 KiB"
            );
        }
        let overhead = format!(
            r#"{{"method":"updateDnsNetwork","payload":{{}},"instanceId":"{}"}}"#,
            "x".repeat(64 * 1024)
        );
        let raw = serde_json::from_str(&overhead).unwrap();
        assert!(check_dns_network_envelope(&raw, overhead.len()).is_err());
        let unrelated = json!({"method":"validateConfig","payload":{"configYaml":"updateDnsNetwork".repeat(8192)}}).to_string();
        let raw = serde_json::from_str(&unrelated).unwrap();
        assert!(check_dns_network_envelope(&raw, unrelated.len()).is_ok());
    }

    #[test]
    fn update_dns_network_is_runtime_local_strict_and_monotonic() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_registry();
        let payload = json!({"generation":1,"system":[{"address":"203.0.113.53","interface":"physical0"}],"dhcp":[]});
        assert_failure(&request("updateDnsNetwork", None, payload.clone()));
        let _data = initialize_test_data_directory();
        assert_eq!(
            request("updateDnsNetwork", None, payload.clone())["success"],
            true
        );
        assert_eq!(
            request("updateDnsNetwork", None, payload.clone())["success"],
            true
        );
        assert_failure(&request("updateDnsNetwork", Some("1"), payload));
        assert_failure(&request(
            "updateDnsNetwork",
            None,
            json!({"generation":1,"system":[],"dhcp":[]}),
        ));
        assert_eq!(
            request(
                "updateDnsNetwork",
                None,
                json!({"generation":2,"system":[],"dhcp":[]})
            )["success"],
            true
        );
        assert_failure(&request(
            "updateDnsNetwork",
            None,
            json!({"generation":1,"system":[],"dhcp":[]}),
        ));
        assert_failure(&request(
            "updateDnsNetwork",
            None,
            json!({"generation":3,"system":[],"dhcp":[],"extra":true}),
        ));
        reset_registry();
    }

    #[test]
    fn start_accepts_only_config_yaml_and_removed_prepare_is_unknown() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_registry();
        let id = create_instance();
        for payload in [
            json!({}),
            json!({"sourceYaml":"{}", "profileName":"Home", "globalOverrides":{}}),
            json!({"configYaml":"{}", "profileOverrides":{"local":[]}}),
            json!({"configYaml":"proxies: []", "tunFd":7}),
            json!({"configYaml":"proxies: []", "tunFraming":"utun"}),
        ] {
            assert_failure(&request("start", Some(&id), payload));
        }
        assert_failure(&request(
            "prepare",
            Some(&id),
            json!({"configYaml":"proxies: []"}),
        ));
        assert_eq!(state(&id)["data"]["state"], "stopped");
        destroy_instance(&id);
    }

    #[test]
    fn config_yaml_input_is_strict_bounded_and_never_loaded_as_a_path() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_registry();

        let uninitialized_measure = request(
            "measureDelay",
            None,
            json!({
                "configYamls": ["proxies: []"],
                "timeout": 5,
                "url": "https://example.com/",
            }),
        );
        assert_failure(&uninitialized_measure);
        assert!(
            uninitialized_measure["error"]
                .as_str()
                .unwrap()
                .contains("not initialized")
        );

        let _directory = initialize_test_data_directory();
        let legacy_path = request(
            "validateConfig",
            None,
            json!({"configPath": "/tmp/config-that-must-not-be-read.yaml"}),
        );
        assert_failure(&legacy_path);
        assert!(
            legacy_path["error"]
                .as_str()
                .unwrap()
                .contains("configPath")
        );

        let empty = request("validateConfig", None, json!({"configYaml": ""}));
        assert_failure(&empty);
        assert!(
            empty["error"]
                .as_str()
                .unwrap()
                .contains("configYaml is empty")
        );

        let path_like_yaml = request(
            "validateConfig",
            None,
            json!({"configYaml": "/tmp/config-that-must-not-be-read.yaml"}),
        );
        assert_failure(&path_like_yaml);
        assert!(!path_like_yaml["error"].as_str().unwrap().contains("open"));

        let mut yaml_at_limit = "{} #".to_owned();
        let padding = 8 * 1024 * 1024 - yaml_at_limit.len();
        yaml_at_limit.extend(std::iter::repeat_n('x', padding));
        let accepted = request(
            "validateConfig",
            None,
            json!({"configYaml": &yaml_at_limit}),
        );
        assert_eq!(accepted["success"], true, "{accepted}");
        yaml_at_limit.push('x');
        assert_failure(&request(
            "validateConfig",
            None,
            json!({"configYaml": yaml_at_limit}),
        ));
        reset_registry();
    }

    #[test]
    fn invoke_accepts_five_max_sized_inline_yaml_documents() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_registry();
        let _directory = initialize_test_data_directory();
        let config_yaml = "\\".repeat(crate::config::MAX_CONFIG_BYTES);
        let payload = serde_json::to_vec(&json!({
            "configYamls": vec![config_yaml; measure_delay::MAX_MEASURE_CONFIGS],
            "timeout": 5,
            "url": "https://example.com/",
        }))
        .unwrap();
        assert!(
            payload.len()
                > measure_delay::MAX_MEASURE_CONFIGS * crate::config::MAX_CONFIG_BYTES + 64 * 1024
        );
        assert!(payload.len() <= MAX_MEASURE_DELAY_PAYLOAD_BYTES);
        const {
            assert!(
                MAX_MEASURE_DELAY_PAYLOAD_BYTES + MEASURE_DELAY_ENVELOPE_OVERHEAD
                    <= MAX_INVOKE_BYTES
            );
            assert!(
                MAX_EXPLAIN_ROUTE_PAYLOAD_BYTES + br#"{"method":"explainRoute","payload":}"#.len()
                    <= MAX_INVOKE_BYTES
            );
        }

        let mut request = Vec::with_capacity(payload.len() + MEASURE_DELAY_ENVELOPE_OVERHEAD);
        request.extend_from_slice(br#"{"method":"measureDelay","payload":"#);
        request.extend_from_slice(&payload);
        request.push(b'}');
        assert!(request.len() <= MAX_INVOKE_BYTES);

        let response: Value = serde_json::from_slice(&invoke_bytes(&request)).unwrap();
        assert_eq!(response["success"], true, "{response}");
        let results = response["data"]["results"].as_array().unwrap();
        assert_eq!(results.len(), measure_delay::MAX_MEASURE_CONFIGS);
        assert!(results.iter().all(|result| result["success"] == false));
        reset_registry();
    }

    #[test]
    fn validate_config_does_not_change_instance_state() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_registry();
        let instance_id = create_instance();
        let _directory = initialize_test_data_directory();
        let request = json!({
            "method": "validateConfig",
            "payload": {"configYaml": "not: [valid"},
        });
        assert_failure(&invoke(&request.to_string()));
        assert_eq!(state(&instance_id)["data"]["state"], "stopped");
        destroy_instance(&instance_id);
    }

    #[test]
    fn validate_and_start_accept_the_same_compatible_clash_yaml() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_registry();
        let payload = json!({"configYaml": "
port: 7890
dns: {enable: false, listen: '127.0.0.1:1053'}
proxies: [{name: unsupported, type: future-protocol}]
proxy-groups: [{name: selected, type: select, proxies: [unsupported, missing]}]
rules: ['MATCH,selected']
"});
        let validated = request("validateConfig", None, payload.clone());
        assert_eq!(validated["success"], true, "{validated}");

        let _directory = initialize_test_data_directory();
        let instance_id = create_instance();
        let started = request("start", Some(&instance_id), payload);
        assert_eq!(started["success"], true, "{started}");
        assert_eq!(state(&instance_id)["data"]["state"], "running");
        destroy_instance(&instance_id);
        assert_registry_is_idle();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn start_accepts_final_yaml_after_host_replaces_composed_tun() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_registry();
        let composed = request(
            "composeConfig",
            None,
            json!({
                "sourceYaml": "rules: ['MATCH,DIRECT']",
                "profileName": "Home",
                "globalOverrides": {"subscriptions": [
                    {"id":"network","script":"function main(c){c.tun={enable:true,mtu:1300};return c;}"}
                ]},
                "profileOverrides": {"local": [
                    {"id":"edit","script":"function main(c){c.tun.mtu=1;c.ipv6=false;return c;}"}
                ]}
            }),
        );
        let mut candidate: crate::config::yaml::Value = crate::config::yaml::from_str(
            composed["data"]["configYaml"]
                .as_str()
                .expect("composed YAML"),
        )
        .unwrap();
        assert_eq!(candidate["tun"]["mtu"], 1);
        candidate["tun"] =
            crate::config::yaml::to_value(json!({"enable": false, "mtu": 1500})).unwrap();
        let final_input =
            json!({"configYaml": crate::config::yaml::to_string(&candidate).unwrap()});
        let validated = request("validateConfig", None, final_input.clone());
        assert_eq!(validated["success"], true, "{validated}");
        let _directory = initialize_test_data_directory();
        let id = create_instance();
        let wrong = request(
            "start",
            Some(&id),
            json!({
                "configYaml": final_input["configYaml"],
                "globalOverrides": {"local": [{"id": "extra", "script": "function main(c){return c;}"}]}
            }),
        );
        assert_failure(&wrong);
        assert_eq!(state(&id)["data"]["state"], "stopped");
        let started = request("start", Some(&id), final_input);
        assert_eq!(started["success"], true, "{started}");
        assert_eq!(state(&id)["data"]["state"], "running");
        let changed = request(
            "composeConfig",
            None,
            json!({
                "sourceYaml": crate::config::yaml::to_string(&candidate).unwrap(),
                "profileName":"Home", "profileOverrides":{"local":[
                    {"id":"routes","script":"function main(c){c.rules.unshift('DOMAIN,work.example,DIRECT');return c;}"}
                ]}
            }),
        );
        assert_eq!(changed["success"], true, "{changed}");
        let applied = request("updateConfig", Some(&id), changed["data"].clone());
        assert_eq!(applied["success"], true, "{applied}");
        let stopped = request("stop", Some(&id), json!({}));
        assert_eq!(stopped["success"], true, "{stopped}");
        destroy_instance(&id);
        assert_registry_is_idle();
    }

    #[test]
    fn validate_config_allows_referenced_geodata_assets_to_be_missing() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_registry();
        let _directory = initialize_test_data_directory();
        let config_yaml = current_config(10080, "  - GEOSITE,cn,DIRECT\n  - MATCH,proxy");

        let response = request("validateConfig", None, json!({"configYaml": config_yaml}));
        assert_eq!(response["success"], true, "{response}");
        assert_registry_is_idle();
    }

    #[test]
    fn concurrent_validate_config_calls_return_the_same_result() {
        const CONCURRENT: usize = 12;

        let _guard = TEST_LOCK.lock().unwrap();
        reset_registry();
        let _directory = initialize_test_data_directory();
        let config_yaml = mixed_config(10080);
        let request = Arc::new(
            json!({
                "method": "validateConfig",
                "payload": {"configYaml": config_yaml},
            })
            .to_string(),
        );
        let barrier = Arc::new(Barrier::new(CONCURRENT + 1));
        let threads: Vec<_> = (0..CONCURRENT)
            .map(|_| {
                let request = request.clone();
                let barrier = barrier.clone();
                thread::spawn(move || {
                    barrier.wait();
                    invoke(&request)
                })
            })
            .collect();
        barrier.wait();
        for thread in threads {
            let response = thread.join().unwrap();
            assert_eq!(response["success"], true, "{response}");
        }
        assert_registry_is_idle();
    }

    #[test]
    fn start_keeps_missing_geodata_rules_dormant_and_reports_state() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_registry();
        let _directory = initialize_test_data_directory();
        let instance_id = create_instance();
        for (mode, ip_file) in [("", "geoip.metadb"), ("geodata-mode: true", "geoip.dat")] {
            let config_yaml = format!(
                "{mode}
geo-auto-update: false
rules:
  - GEOSITE,cn,DIRECT
  - GEOIP,private,DIRECT,no-resolve
  - MATCH,DIRECT"
            );
            let started = request(
                "start",
                Some(&instance_id),
                json!({"configYaml": config_yaml}),
            );
            assert_eq!(started["success"], true, "{started}");
            assert_eq!(state(&instance_id)["data"]["state"], "running");
            let geodata = request("getGeoDataState", None, json!({}));
            for (kind, file) in [("geosite", "geosite.dat"), ("geoip", ip_file)] {
                let status = &geodata["data"][kind];
                assert_eq!(status["required"], true);
                assert_eq!(status["available"], false);
                assert!(
                    status["lastError"]
                        .as_str()
                        .is_some_and(|error| error.contains(file)),
                    "{geodata}"
                );
            }

            assert_eq!(
                request("stop", Some(&instance_id), json!({}))["success"],
                true
            );
            let stopped = request("getGeoDataState", None, json!({}));
            assert_eq!(stopped["data"]["geosite"]["required"], false);
            assert_eq!(stopped["data"]["geoip"]["required"], false);
        }
        destroy_instance(&instance_id);
        assert_registry_is_idle();
    }

    #[test]
    fn reconnect_stops_at_a_failed_shutdown_barrier() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_registry();
        let _directory = initialize_test_data_directory();
        let id = create_instance();
        let config = json!({"configYaml": "rules: ['MATCH,REJECT']"});
        assert_eq!(request("start", Some(&id), config.clone())["success"], true);
        // Join the real engine before simulating a failed shutdown result.
        let instance = registry().instance(&id).unwrap();
        {
            let mut inner = lock(&instance.inner);
            let engine = inner.engine.as_mut().unwrap();
            let previous = engine.thread.take().unwrap();
            engine.thread = Some(thread::spawn(move || {
                previous.join().unwrap()?;
                Err(io::Error::other("shutdown barrier failed"))
            }));
        }
        let result = request("reconnect", Some(&id), config.clone());
        assert_failure(&result);
        assert!(
            result["error"]
                .as_str()
                .unwrap()
                .contains("shutdown barrier failed")
        );
        assert_eq!(state(&id)["data"]["state"], "stopped");
        assert_eq!(request("start", Some(&id), config)["success"], true);
        destroy_instance(&id);
        assert_registry_is_idle();
    }

    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    #[test]
    fn reconnect_restores_updated_rules_after_tun_startup_failure() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_registry();
        let _directory = initialize_test_data_directory();
        let id = create_instance();
        let invoke = |method, payload| request(method, Some(&id), payload);
        let initial = json!({"configYaml":"geo-auto-update: false\nrules: ['MATCH,DIRECT']"});
        assert_eq!(invoke("start", initial.clone())["success"], true);
        let updated = json!({"configYaml":"geo-auto-update: false\nrules: ['GEOSITE,cn,REJECT','GEOIP,cn,REJECT,no-resolve','MATCH,REJECT']"});
        assert_eq!(invoke("updateConfig", updated)["success"], true);
        let verify = || {
            assert_eq!(state(&id)["data"]["state"], "running");
            let geo = request("getGeoDataState", None, json!({}));
            for kind in ["geoip", "geosite"] {
                assert_eq!(geo["data"][kind]["required"], true, "{geo}");
            }
            assert!(lock(&registry().platform).tun_owner.is_none());
        };
        verify();
        assert_failure(&invoke("reconnect", json!({"configYaml":"broken: ["})));
        verify();
        // The candidate resolves successfully. Its blocking socket is rejected
        // only when the new engine tries to acquire the packet device.
        let (invalid, _peer) = UnixDatagram::pair().unwrap();
        let mut candidate = initial.clone();
        candidate["runtimeOverrides"] = json!({"tun":{
            "enable":true, "autoRoute":false, "fileDescriptor":invalid.as_raw_fd()
        }});
        for _ in 0..2 {
            assert_failure(&invoke("reconnect", candidate.clone()));
            verify();
        }
        assert_eq!(invoke("reconnect", initial)["success"], true);
        let geo = request("getGeoDataState", None, json!({}));
        assert_eq!(geo["data"]["geosite"]["required"], false);
        destroy_instance(&id);
        assert_registry_is_idle();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn config_driven_tun_failure_returns_stopped_and_keeps_host_fd() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_registry();
        let _directory = initialize_test_data_directory();
        let id = create_instance();
        let (original, peer) = UnixDatagram::pair().unwrap();
        original.set_nonblocking(true).unwrap();
        let before = unsafe { libc::fcntl(original.as_raw_fd(), libc::F_GETFL) };
        let yaml = format!(
            "tun:\n  enable: true\n  file-descriptor: {}\n  mtu: 1500\nproxies: [{{name: unused, type: socks5, server: 127.0.0.1, port: 1081}}]\nrules: ['MATCH,unused']",
            original.as_raw_fd()
        );
        for _ in 0..3 {
            assert_failure(&request("start", Some(&id), json!({"configYaml":yaml})));
            assert_eq!(state(&id)["data"]["state"], "stopped");
            assert!(lock(&registry().platform).tun_owner.is_none());
        }
        destroy_instance(&id);
        assert_eq!(
            unsafe { libc::fcntl(original.as_raw_fd(), libc::F_GETFL) },
            before
        );
        original.send(b"ok").unwrap();
        let mut bytes = [0; 2];
        assert_eq!(peer.recv(&mut bytes).unwrap(), 2);
        assert_eq!(&bytes, b"ok");
    }

    #[cfg(target_vendor = "apple")]
    #[test]
    fn start_prefers_host_tun_fd_and_preserves_ownership() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_registry();
        let _directory = initialize_test_data_directory();
        let id = create_instance();
        let (host, peer) = UnixDatagram::pair().unwrap();
        // The name cannot open a native utun on macOS.
        let config = json!({"configYaml": format!(
            "tun:\n  enable: true\n  device: invalid-tun\n  file-descriptor: {}\n  mtu: 1500\nrules: ['MATCH,DIRECT']",
            host.as_raw_fd()
        )});

        let rejected = request("start", Some(&id), config.clone());
        assert_failure(&rejected);
        assert!(
            rejected["error"]
                .as_str()
                .unwrap()
                .contains("host TUN descriptor must already be nonblocking"),
            "{rejected}"
        );
        assert_eq!(state(&id)["data"]["state"], "stopped");

        host.set_nonblocking(true).unwrap();
        let started = request("start", Some(&id), config);
        assert_eq!(started["success"], true, "{started}");
        assert_eq!(state(&id)["data"]["state"], "running");
        let stopped = request("stop", Some(&id), json!({}));
        assert_eq!(stopped["success"], true, "{stopped}");
        destroy_instance(&id);
        assert_registry_is_idle();

        host.send(b"ok").unwrap();
        let mut bytes = [0; 2];
        peer.set_nonblocking(true).unwrap();
        assert_eq!(peer.recv(&mut bytes).unwrap(), 2);
        assert_eq!(&bytes, b"ok");
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn repeated_create_run_stop_destroy_leaves_registry_idle() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_registry();
        let _directory = initialize_test_data_directory();
        let config_yaml = mixed_config(free_ports(1)[0]);

        for cycle in 0..20 {
            let instance_id = create_instance();
            let prepared = request(
                "start",
                Some(&instance_id),
                json!({"configYaml": &config_yaml}),
            );
            assert_eq!(prepared["success"], true, "cycle {cycle}: {prepared}");
            let stopped = request("stop", Some(&instance_id), json!({}));
            assert_eq!(stopped["success"], true, "cycle {cycle}: {stopped}");
            destroy_instance(&instance_id);
            assert_failure(&state(&instance_id));
            assert!(lock(&registry().inner).instance.is_none());
            let platform = lock(&registry().platform);
            assert_eq!(platform.tun_owner, None);
        }
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn public_lifecycle_is_singleton_until_destroyed() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_registry();
        let _directory = initialize_test_data_directory();
        let port = free_ports(1)[0];
        let config_yaml = mixed_config(port);
        let first = create_instance();

        let rejected = request("createInstance", None, json!({}));
        assert_failure(&rejected);
        assert!(
            rejected["error"]
                .as_str()
                .unwrap()
                .contains("public lifecycle instance already exists")
        );

        let prepared = request("start", Some(&first), json!({"configYaml": config_yaml}));
        assert_eq!(prepared["success"], true, "{prepared}");
        probe_http_listener(port);
        assert_eq!(request("stop", Some(&first), json!({}))["success"], true);

        assert_failure(&request("createInstance", None, json!({})));
        destroy_instance(&first);
        let replacement = create_instance();
        assert!(parse_instance_id(&replacement).unwrap() > parse_instance_id(&first).unwrap());
        destroy_instance(&replacement);
    }

    #[test]
    fn same_instance_command_is_fail_fast() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_registry();
        let instance_id = create_instance();
        let controller = registry().instance(&instance_id).unwrap();
        let command = lock(&controller.command);
        let response = request("stop", Some(&instance_id), json!({}));
        assert_failure(&response);
        assert!(response["error"].as_str().unwrap().contains("is busy"));
        for method in ["start", "reconnect", "updateConfig"] {
            let raw = format!(
                r#"{{"method":"{method}","instanceId":"{instance_id}","payload":{{"configYaml":"secret","private":"{}"}}}}"#,
                "x".repeat(256 * 1024)
            );
            let response = invoke(&raw);
            assert!(response["error"].as_str().unwrap().contains("is busy"));
        }
        drop(command);
        let response = request(
            "start",
            Some(&instance_id),
            json!({"configYaml":"", "sensitive-test-key": true}),
        );
        assert_failure(&response);
        assert!(
            !response["error"]
                .as_str()
                .unwrap()
                .contains("sensitive-test-key")
        );
        destroy_instance(&instance_id);
    }

    #[test]
    fn android_protector_is_required_only_for_tun() {
        assert!(select_android_protector(false, None).unwrap().is_none());

        let missing = match select_android_protector(true, None) {
            Ok(_) => panic!("TUN must reject a missing Android protector"),
            Err(error) => error,
        };
        assert!(missing.message.contains("required for a TUN configuration"));

        let registered: Arc<dyn SocketProtector> = Arc::new(AcceptingProtector);
        let selected = select_android_protector(true, Some(&registered)).unwrap();
        assert!(selected.is_some());
        assert!(Arc::ptr_eq(&selected.unwrap(), &registered));

        assert!(ensure_android_protector_replaceable(None).is_ok());
        assert!(ensure_android_protector_replaceable(Some(7)).is_err());
    }

    #[cfg(target_os = "android")]
    #[test]
    fn android_bound_registration_survives_tun_lease_turnover() {
        use std::sync::RwLock;
        use tokio_util::sync::CancellationToken;

        struct BoundProtector(RwLock<(i64, u64, CancellationToken)>);
        impl SocketProtector for BoundProtector {
            fn protect(&self, _: i32) -> io::Result<()> {
                unreachable!("memory-only test");
            }

            fn bound_android_network(&self) -> Option<(i64, u64, CancellationToken)> {
                let guard = self.0.read().unwrap();
                Some((guard.0, guard.1, guard.2.clone()))
            }

            fn invalidate_bound_android_network(&self, registration_id: i64) -> bool {
                let guard = self.0.read().unwrap();
                if guard.0 != registration_id {
                    return false;
                }
                guard.2.cancel();
                true
            }

            fn update_bound_android_network(
                &self,
                registration_id: i64,
                new_network_handle: u64,
            ) -> Option<i64> {
                if new_network_handle == 0 {
                    return None;
                }
                let mut guard = self.0.write().unwrap();
                if guard.0 != registration_id {
                    return None;
                }
                let next_id = guard.0 + 1;
                let previous = std::mem::replace(
                    &mut *guard,
                    (next_id, new_network_handle, CancellationToken::new()),
                );
                previous.2.cancel();
                Some(next_id)
            }
        }

        let _guard = TEST_LOCK.lock().unwrap();
        reset_registry();
        let registry = registry();
        let registration = Arc::new(BoundProtector(RwLock::new((
            1,
            7,
            CancellationToken::new(),
        ))));
        registry
            .replace_android_socket_protector(Some(registration.clone()))
            .unwrap();
        let first = registry.acquire_platform_resources(1, true).unwrap();
        let base = Dialer::default()
            .with_protector(first.protector.unwrap())
            .with_bound_direct_tcp();
        let graph = base.clone().with_fresh_initialization();
        let generation = base.with_fresh_initialization();
        #[cfg(all(feature = "inbound-http", feature = "tun"))]
        let bound_proxy = {
            use crate::outbound::UpstreamPath;
            use crate::session::Destination;
            let peer = "192.0.2.1:443".parse().unwrap();
            let server = Destination::Ip(peer);
            let path = UpstreamPath::LazyDirect {
                dialer: graph.with_bound_proxy_sockets(peer),
            };
            assert!(path.permits_static_http_reuse(&server));
            let fallback = UpstreamPath::LazyDirect {
                dialer: graph
                    .clone()
                    .with_mptcp(true)
                    .with_bound_proxy_sockets(peer),
            };
            assert!(fallback.permits_static_http_reuse(&server));
            let bare = UpstreamPath::LazyDirect {
                dialer: graph.clone(),
            };
            assert!(!bare.permits_static_http_reuse(&server));
            let unresolved = Destination::domain("node.example", 443).unwrap();
            assert!(!path.permits_static_http_reuse(&unresolved));
            let loopback = Destination::Ip("127.0.0.1:443".parse().unwrap());
            assert!(!path.permits_static_http_reuse(&loopback));
            let (first, _) = graph.http_network_registration().unwrap();
            let (next, _) = generation.http_network_registration().unwrap();
            assert!(!first.same(&next));
            (path, fallback, server)
        };
        let first_flow = graph.bound_android_network().unwrap().1.child_token();
        let other_flow = generation.bound_android_network().unwrap().1.child_token();
        graph.begin_shutdown();
        assert!(first_flow.is_cancelled());
        #[cfg(all(feature = "inbound-http", feature = "tun"))]
        {
            assert!(!bound_proxy.0.permits_static_http_reuse(&bound_proxy.2));
            assert!(!bound_proxy.1.permits_static_http_reuse(&bound_proxy.2));
        }
        assert!(!other_flow.is_cancelled());
        generation.begin_shutdown();
        drop(first.tun_lease);
        assert!(other_flow.is_cancelled());
        assert!(!registration.0.read().unwrap().2.is_cancelled());

        let next = registry.acquire_platform_resources(1, true).unwrap();
        let dialer = Dialer::default()
            .with_protector(next.protector.unwrap())
            .with_fresh_initialization()
            .with_bound_direct_tcp();
        let (handle, revoked) = dialer.bound_android_network().unwrap();
        assert_eq!(handle, 7);
        assert!(!revoked.is_cancelled());
        assert!(dialer.permits_dns_udp_reuse());
        let dns_pool_stop = dialer.dns_udp_network_revocation().unwrap().child_token();
        assert!(!dns_pool_stop.is_cancelled());
        assert!(!Dialer::default().permits_dns_udp_reuse());
        #[cfg(all(feature = "inbound-http", feature = "tun"))]
        let key_before_rotation = dialer.http_network_registration().unwrap().0;

        // Dynamic rotation succeeds while the TUN lease is active, cancels old
        // flow/DNS tokens, and switches new lookups to the replacement handle.
        assert_eq!(registry.update_bound_android_socket_protector(2, 99), None);
        assert_eq!(registry.update_bound_android_socket_protector(1, 0), None);
        let rotated_id = registry
            .update_bound_android_socket_protector(1, 42)
            .unwrap();
        assert_eq!(rotated_id, 2);
        assert!(revoked.is_cancelled());
        assert!(dns_pool_stop.is_cancelled());
        let (new_handle, new_revoked) = dialer.bound_android_network().unwrap();
        assert_eq!(new_handle, 42);
        assert!(!new_revoked.is_cancelled());
        assert!(!dialer.dns_udp_network_revocation().unwrap().is_cancelled());
        #[cfg(all(feature = "inbound-http", feature = "tun"))]
        {
            let key_after_rotation = dialer.http_network_registration().unwrap().0;
            assert!(!key_before_rotation.same(&key_after_rotation));
        }

        // Invalidation revokes the active registration, and a subsequent
        // rotation can recover after a temporary offline gap.
        assert!(!registry.invalidate_bound_android_socket_protector(1));
        assert!(!new_revoked.is_cancelled());
        assert!(registry.invalidate_bound_android_socket_protector(rotated_id));
        assert!(new_revoked.is_cancelled());
        assert!(dialer.permits_dns_udp_reuse());
        let recovered_id = registry
            .update_bound_android_socket_protector(rotated_id, 84)
            .unwrap();
        assert_eq!(recovered_id, 3);
        let (recovered_handle, recovered_revoked) = dialer.bound_android_network().unwrap();
        assert_eq!(recovered_handle, 84);
        assert!(!recovered_revoked.is_cancelled());

        assert!(registry.invalidate_bound_android_socket_protector(recovered_id));
        assert!(recovered_revoked.is_cancelled());
        drop(next.tun_lease);
        assert!(registry.acquire_platform_resources(1, true).is_err());
        registry.replace_android_socket_protector(None).unwrap();
    }

    #[test]
    fn start_and_get_state_report_ephemeral_controller_http_address() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_registry();
        let _directory = initialize_test_data_directory();
        let instance_id = create_instance();

        let started = request(
            "start",
            Some(&instance_id),
            json!({
                "configYaml": "external-controller: 127.0.0.1:0\nrules:\n  - MATCH,DIRECT\n"
            }),
        );
        assert_eq!(started["success"], true, "start failed: {started}");
        let addr_str = started["data"]["controllerHttp"]
            .as_str()
            .expect("start should report bound controllerHttp");
        let addr: std::net::SocketAddr = addr_str.parse().expect("valid SocketAddr");
        assert!(addr.ip().is_loopback());
        assert_ne!(addr.port(), 0);

        let current_state = state(&instance_id);
        assert_eq!(current_state["success"], true);
        assert_eq!(current_state["data"]["state"], "running");
        assert_eq!(current_state["data"]["controllerHttp"], addr_str);

        assert_eq!(
            request("stop", Some(&instance_id), json!({}))["success"],
            true
        );
        let stopped = state(&instance_id);
        assert_eq!(stopped["data"]["state"], "stopped");
        assert!(stopped["data"].get("controllerHttp").is_none());

        assert_eq!(
            request("destroyInstance", Some(&instance_id), json!({}))["success"],
            true
        );
    }

    #[test]
    fn tun_lease_is_held_during_internal_preparation_until_stop_or_destroy() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_registry();
        let _directory = initialize_test_data_directory();
        let instance_id = create_instance();
        let payload = json!({"configYaml": tun_config()});

        assert_eq!(
            prepare_private(&instance_id, payload.clone())["success"],
            true
        );
        assert_eq!(
            lock(&registry().platform).tun_owner,
            Some(parse_instance_id(&instance_id).unwrap())
        );

        assert_eq!(
            request("stop", Some(&instance_id), json!({}))["success"],
            true
        );
        assert_eq!(lock(&registry().platform).tun_owner, None);
        assert_eq!(prepare_private(&instance_id, payload)["success"], true);
        destroy_instance(&instance_id);
        assert_eq!(lock(&registry().platform).tun_owner, None);
    }

    #[test]
    fn panic_recovery_releases_the_public_tun_lease() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_registry();
        let _directory = initialize_test_data_directory();
        let instance_id = create_instance();
        let payload = json!({"configYaml": tun_config()});

        assert_eq!(
            prepare_private(&instance_id, payload.clone())["success"],
            true
        );
        let controller = registry().instance(&instance_id).unwrap();
        let result = invoke_instance_guarded(&controller, || -> Result<(), InvokeFailure> {
            panic!("test panic while holding a TUN lease")
        });
        let err_message = result.unwrap_err().message;
        assert!(err_message.contains("panic caught"));
        assert!(err_message.contains("test panic while holding a TUN lease"));
        assert!(err_message.contains("invoke/mod.rs"));
        assert_eq!(state(&instance_id)["data"]["state"], "stopped");
        assert_eq!(lock(&registry().platform).tun_owner, None);
        assert_eq!(prepare_private(&instance_id, payload)["success"], true);
        assert_eq!(
            request("stop", Some(&instance_id), json!({}))["success"],
            true
        );
        destroy_instance(&instance_id);
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn panic_recovery_preserves_the_public_generation_until_destroy() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_registry();
        let _directory = initialize_test_data_directory();
        let config_yaml = mixed_config(free_ports(1)[0]);
        let first = create_instance();
        assert_eq!(
            request("start", Some(&first), json!({"configYaml": config_yaml}),)["success"],
            true
        );
        assert_eq!(state(&first)["data"]["state"], "running");

        let first_controller = registry().instance(&first).unwrap();
        let result = invoke_instance_guarded(&first_controller, || -> Result<(), InvokeFailure> {
            panic!("test panic")
        });
        assert!(result.unwrap_err().message.contains("panic caught"));
        let first_state = state(&first);
        assert_eq!(first_state["data"]["state"], "stopped");
        assert!(
            first_state["data"]["lastError"]
                .as_str()
                .unwrap()
                .contains("panic caught")
        );
        let first_inner = lock(&first_controller.inner);
        assert!(first_inner.engine.is_none());
        drop(first_inner);
        assert_failure(&request("createInstance", None, json!({})));

        destroy_instance(&first);
        assert!(first_controller.tombstoned.load(Ordering::Acquire));
        assert!(first_controller.stop().is_err());
        assert!(registry().instance(&first).is_err());
        let replacement = create_instance();
        assert!(parse_instance_id(&replacement).unwrap() > parse_instance_id(&first).unwrap());
        destroy_instance(&replacement);
    }

    #[test]
    fn admitted_destroy_panic_is_still_a_terminal_registry_barrier() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_registry();
        let instance_id = create_instance();
        let controller = registry().instance(&instance_id).unwrap();

        let result = invoke_instance_guarded(&controller, || {
            controller.destroy_with(|| -> Result<(), InvokeFailure> {
                panic!("test panic during destroy cleanup")
            })
        });

        assert!(result.unwrap_err().message.contains("panic caught"));
        assert!(controller.tombstoned.load(Ordering::Acquire));
        assert!(registry().instance(&instance_id).is_err());
        reset_registry();
    }

    #[test]
    fn concurrent_create_allows_exactly_one_public_instance() {
        const CONCURRENT: usize = 12;

        let _guard = TEST_LOCK.lock().unwrap();
        reset_registry();
        let barrier = Arc::new(Barrier::new(CONCURRENT + 1));
        let threads: Vec<_> = (0..CONCURRENT)
            .map(|_| {
                let barrier = barrier.clone();
                thread::spawn(move || {
                    barrier.wait();
                    request("createInstance", None, json!({}))
                })
            })
            .collect();
        barrier.wait();
        let responses: Vec<_> = threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect();
        let successes: Vec<_> = responses
            .iter()
            .filter(|response| response["success"] == true)
            .collect();
        assert_eq!(successes.len(), 1, "{responses:?}");
        for response in responses
            .iter()
            .filter(|response| response["success"] == false)
        {
            assert!(
                response["error"]
                    .as_str()
                    .unwrap()
                    .contains("public lifecycle instance already exists"),
                "{response}"
            );
        }
        let first = successes[0]["data"]["instanceId"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_ne!(parse_instance_id(&first).unwrap(), 0);
        destroy_instance(&first);

        let replacement = create_instance();
        assert!(parse_instance_id(&replacement).unwrap() > parse_instance_id(&first).unwrap());
        destroy_instance(&replacement);
    }

    #[test]
    fn admitted_destroy_panic_joins_engine_before_returning_failure() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_registry();
        let id = create_instance();
        let controller = registry().instance(&id).unwrap();
        let (stop, receive) = oneshot::channel();
        let (sent, completion) = tokio::sync::watch::channel(false);
        let exited = Arc::new(AtomicBool::new(false));
        let observed = exited.clone();
        let worker = thread::spawn(move || {
            let _completion = EngineCompletion(sent);
            let _ = receive.blocking_recv();
            observed.store(true, Ordering::Release);
            Ok(())
        });
        {
            let mut inner = lock(&controller.inner);
            for state in [
                LifecycleState::Preparing,
                LifecycleState::Prepared,
                LifecycleState::Starting,
                LifecycleState::Running,
            ] {
                inner.lifecycle.transition(state).unwrap();
            }
            inner.engine = Some(Engine {
                stop: Some(stop),
                thread: Some(worker),
                completion,
                config_apply: None,
                controller_http: None,
                reset_connections: None,
            });
        }
        let result = invoke_instance_guarded(&controller, || {
            controller.destroy_with(|| panic!("memory destroy fixture"))
        });
        assert!(result.is_err());
        assert!(exited.load(Ordering::Acquire));
        assert!(lock(&controller.inner).engine.is_none());
        assert_failure(&state(&id));
        assert_registry_is_idle();
    }

    #[test]
    fn foreground_destroy_waits_for_admitted_command_and_removes_instance() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_registry();
        let id = create_instance();
        let controller = registry().instance(&id).unwrap();
        let command = lock(&controller.command);
        let owner = controller.clone();
        let (sent, received) = std::sync::mpsc::channel();
        let worker = thread::spawn(move || {
            let _ = sent.send(owner.destroy_foreground());
        });
        assert!(received.recv_timeout(Duration::from_millis(10)).is_err());
        drop(command);
        received
            .recv_timeout(Duration::from_secs(1))
            .unwrap()
            .unwrap();
        worker.join().unwrap();
        assert!(controller.tombstoned.load(Ordering::Acquire));
        assert_failure(&state(&id));
        assert_registry_is_idle();
    }

    #[test]
    fn engine_completion_notifies_after_panic_and_join_reports_failure() {
        let (sent, mut received) = tokio::sync::watch::channel(false);
        let worker = thread::spawn(move || -> io::Result<()> {
            let _completion = EngineCompletion(sent);
            panic!("memory failure fixture");
        });
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            if !*received.borrow() {
                received.changed().await.unwrap();
            }
        });
        assert!(*received.borrow());
        let mut engine = Engine {
            stop: None,
            thread: Some(worker),
            completion: received,
            config_apply: None,
            controller_http: None,
            reset_connections: None,
        };
        assert!(engine.stop().is_err());
    }

    #[test]
    fn error_text_is_bounded_without_breaking_utf8() {
        let error = bounded_error("界".repeat(MAX_ERROR_BYTES));
        assert!(error.len() <= MAX_ERROR_BYTES);
        assert!(error.ends_with("..."));
    }

    fn assert_registry_is_idle() {
        assert!(lock(&registry().inner).instance.is_none());
        let platform = lock(&registry().platform);
        assert_eq!(platform.tun_owner, None);
    }

    #[test]
    fn reconnect_retains_frozen_http_on_omission_and_replaces_only_valid_input() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_registry();
        let _directory = initialize_test_data_directory();
        let id = create_instance();
        let routing = "rules: ['MATCH,DIRECT']";
        let plugin = "rewrites: [{match: '^http://example\\.com/', action: reject}]";
        let context = json!({"excludeDomains": ["internal.example"]});
        let configured =
            json!({"configYaml":routing,"httpConfigYaml":plugin,"httpContext":context});
        assert_eq!(
            request("start", Some(&id), configured.clone())["success"],
            true
        );
        let active = || {
            let controller = registry().instance(&id).unwrap();
            let apply = lock(&controller.inner)
                .engine
                .as_ref()
                .unwrap()
                .config_apply
                .clone()
                .unwrap();
            apply
                .snapshot(ConfigUpdate::RecoverySnapshot)
                .unwrap()
                .config
                .http_policy()
        };
        let assert_frozen_http = || {
            let current = active().expect("the original HTTP plugin remains active");
            let summary = current.document().plugin_summary();
            assert_eq!(summary.len(), 1);
            assert_eq!(summary[0].rewrite_count, 1);
            assert_eq!(current.settings().exclude_domains, ["internal.example"]);
        };
        assert_frozen_http();
        assert_eq!(
            request("updateConfig", Some(&id), configured)["success"],
            true
        );

        let invalid = json!({"configYaml":routing,"httpConfigYamls":["rewrites: []"]});
        assert_failure(&request("reconnect", Some(&id), invalid));
        assert_frozen_http();
        let omitted = json!({"configYaml":routing});
        assert_eq!(request("reconnect", Some(&id), omitted)["success"], true);
        assert_frozen_http();

        let cleared = json!({"configYaml":routing,"httpConfigYamls":[]});
        assert_failure(&request("updateConfig", Some(&id), cleared.clone()));
        assert_eq!(request("reconnect", Some(&id), cleared)["success"], true);
        assert!(active().is_none());
        destroy_instance(&id);
    }

    #[test]
    fn validation_reports_plugins_from_ordered_raw_documents() {
        let result = request(
            "validateConfig",
            None,
            json!({
                "configYaml": "rules: ['MATCH,DIRECT']",
                "httpConfigYamls": [
                    "name: 测试插件😀\nmitm: ['example.com:8443']\nrewrites: [{match: '^https://example\\.com:8443/ad', action: reject-dict}]",
                    "rewrites: [{match: '^http://other\\.example/', action: reject}]"
                ],
                "httpContext": {"mitmEnabled":true}
            }),
        );
        assert_eq!(result["success"], true, "{result}");
        assert_eq!(result["data"]["httpsReady"], false);
        let plugins = result["data"]["httpPlugins"].as_array().unwrap();
        assert_eq!(plugins.len(), 2);
        assert_eq!(plugins[0]["name"], "测试插件😀");
        assert_eq!(plugins[0]["mitmHosts"], json!(["example.com:8443"]));
        assert_eq!(plugins[0]["rewriteCount"], 1);
        assert_eq!(plugins[0]["hasScripts"], false);
        assert_eq!(plugins[1]["mitmHosts"], json!([]));
        assert_eq!(plugins[1]["rewriteCount"], 1);
    }

    #[test]
    fn managed_plugin_validation_checks_digest_scripts_and_allow_missing_scripts() {
        use sha2::{Digest, Sha256};
        let script_url = "https://scripts.example.test/sample.js";
        let yaml = format!(
            "# preserve this original document\nname: Test plugin\nmitm: ['.cdn.example.com:8443']\nscripts: [{{name: sample, match: '^https://.+\\.cdn\\.example\\.com:8443/', type: request, script-url: '{script_url}'}}]\n"
        );
        let digest: String = Sha256::digest(yaml.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();

        // Missing cached script fails by default, succeeds with allowMissingScripts: true.
        let missing_payload = json!({
            "configYaml": "rules: ['MATCH,DIRECT']",
            "httpPlugins":[{"id":"managed-example","yaml":yaml,"digest":digest}]
        });
        assert_failure(&request("validateConfig", None, missing_payload.clone()));

        let mut preview_payload = missing_payload.clone();
        preview_payload["allowMissingScripts"] = true.into();
        let preview = request("validateConfig", None, preview_payload);
        assert_eq!(preview["success"], true, "{preview}");
        assert_eq!(
            preview["data"]["httpPlugins"][0]["mitmHosts"],
            json!([".cdn.example.com:8443"])
        );
        assert_eq!(
            preview["data"]["httpPlugins"][0]["scriptUrls"],
            json!([script_url])
        );
        assert_eq!(
            preview["data"]["httpPlugins"][0]["missingScriptUrls"],
            json!([script_url])
        );
        assert_eq!(preview["data"]["httpPlugins"][0]["hasScripts"], true);

        // Cached script succeeds without allowMissingScripts.
        let mut payload = missing_payload;
        payload["httpPlugins"][0]["scripts"] = json!({ (script_url): "$done({});" });
        let result = request("validateConfig", None, payload.clone());
        assert_eq!(result["success"], true, "{result}");
        assert_eq!(
            result["data"]["httpPlugins"][0]["missingScriptUrls"],
            json!([])
        );

        let mut obsolete = payload.clone();
        obsolete["httpContext"] = json!({"jsEnabled":false});
        assert_failure(&request("validateConfig", None, obsolete));
        let mut obsolete = payload.clone();
        obsolete["httpPlugins"][0]["permissions"] = json!({});
        assert_failure(&request("validateConfig", None, obsolete));
        let mut obsolete = payload.clone();
        obsolete["httpPlugins"][0]["enabled"] = false.into();
        assert_failure(&request("validateConfig", None, obsolete));
        payload["httpPlugins"][0]["yaml"] = json!(format!("{yaml}# changed\n"));
        assert_failure(&request("validateConfig", None, payload));
    }

    #[test]
    fn update_http_input_distinguishes_omission_and_empty_array() {
        let input = decode_update_input(r#"{"configYaml":"x"}"#).unwrap();
        assert_eq!(
            http::document_inputs(input.http_config_yaml, input.http_config_yamls).unwrap(),
            None
        );
        let input = decode_update_input(r#"{"configYaml":"x","httpConfigYamls":[]}"#).unwrap();
        assert_eq!(
            http::document_inputs(input.http_config_yaml, input.http_config_yamls).unwrap(),
            Some(Vec::new())
        );
        let input =
            decode_update_input(r#"{"configYaml":"x","httpConfigYamls":["first","second"]}"#)
                .unwrap();
        assert_eq!(input.http_config_yamls.unwrap(), ["first", "second"]);
        for invalid in [
            r#"{"configYaml":"x","httpConfigYaml":1}"#,
            r#"{"configYaml":"x","httpConfigYamls":[["invalid"]]}"#,
            r#"{"configYaml":"x","httpConfigYaml":"first","httpConfigYamls":["second"]}"#,
        ] {
            assert!(decode_update_input(invalid).is_err());
        }
        let input = serde_json::json!({
            "configYaml": "x",
            "httpConfigYamls": ["x".repeat(crate::http_processing::MAX_ADDENDUM), "y"],
        });
        assert!(decode_update_input(&input.to_string()).is_err());
    }

    #[test]
    fn validate_config_returns_summary_and_rejects_runtime_overrides() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let yaml = "ipv6: false\ntun: {mtu: 1420}\ndns: {enable: true, nameserver: [1.1.1.1]}\nrules: ['MATCH,DIRECT']\n";
        let result = request("validateConfig", None, json!({"configYaml": yaml}));
        assert_eq!(result["success"], true, "{result}");
        assert_eq!(result["data"]["summary"]["ipv6"], false);
        assert_eq!(result["data"]["summary"]["tunMtu"], 1420);
        assert_eq!(result["data"]["summary"]["dnsEnabled"], true);
        assert_eq!(
            result["data"]["summary"]["configDigest"],
            crate::config::live_update::config_digest(yaml.as_bytes())
        );
        let rejected = request(
            "validateConfig",
            None,
            json!({"configYaml": yaml, "runtimeOverrides": {"ipv6": false}}),
        );
        assert_failure(&rejected);
    }

    #[test]
    fn reset_connections_validates_state_and_payload_and_runs_on_active_instance() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_registry();
        let _directory = initialize_test_data_directory();

        // Missing instanceId is rejected.
        assert_failure(&request("resetConnections", None, json!({})));

        let created = request("createInstance", None, json!({}));
        assert_eq!(created["success"], true, "{created}");
        let instance_id = created["data"]["instanceId"].as_str().unwrap().to_owned();

        // Stopped instance cannot reset connections.
        assert_failure(&request("resetConnections", Some(&instance_id), json!({})));

        // Start a minimal local instance.
        let yaml = "mixed-port: 0\nrules:\n  - MATCH,DIRECT\n";
        let started = request("start", Some(&instance_id), json!({"configYaml": yaml}));
        assert_eq!(started["success"], true, "{started}");

        // Reject unknown fields, invalid IPs, and oversized lists.
        assert_failure(&request(
            "resetConnections",
            Some(&instance_id),
            json!({"unexpected": true}),
        ));
        assert_failure(&request(
            "resetConnections",
            Some(&instance_id),
            json!({"keepLocalAddrs": ["not-an-ip"]}),
        ));
        let too_many: Vec<String> = (0..65).map(|i| format!("192.0.2.{i}")).collect();
        assert_failure(&request(
            "resetConnections",
            Some(&instance_id),
            json!({"keepLocalAddrs": too_many}),
        ));

        // Succeeds with empty payload, empty keepLocalAddrs, and valid IPv4/IPv6 addresses.
        assert_eq!(
            request("resetConnections", Some(&instance_id), json!({}))["success"],
            true
        );
        assert_eq!(
            request(
                "resetConnections",
                Some(&instance_id),
                json!({"keepLocalAddrs": ["192.0.2.10", "2001:db8::1"]})
            )["success"],
            true
        );

        assert_eq!(
            request("stop", Some(&instance_id), json!({}))["success"],
            true
        );
        assert_eq!(
            request("destroyInstance", Some(&instance_id), json!({}))["success"],
            true
        );
    }

    #[tokio::test]
    async fn dialer_connection_reset_aborts_stale_stream_and_preserves_kept_local_addr() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s1, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4];
            let _ = s1.read_exact(&mut buf).await;
            let _ = s1.write_all(&buf).await;
            // Hold open until client aborts.
            let mut hold = [0u8; 1];
            let _ = s1.read(&mut hold).await;
        });

        let tracker = Arc::new(crate::egress::ConnectionReset::default());
        tracker.set_track_loopback(true);
        let dialer = Dialer::default().with_connection_reset(tracker.clone());

        let mut stream = dialer.connect_address(addr).await.unwrap();
        let local_ip = stream.local_addr().unwrap().ip();
        stream.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping");

        // Keeping this stream's local IP leaves it alive.
        tracker.reset(&[local_ip]);
        assert!(stream.path().unwrap().is_current());

        // Resetting without keeping this IP immediately wakes blocked read with ConnectionAborted.
        let read_task = tokio::spawn(async move {
            let mut byte = [0u8; 1];
            stream.read(&mut byte).await
        });
        tokio::task::yield_now().await;
        tracker.reset(&[]);
        let result = tokio::time::timeout(Duration::from_secs(1), read_task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);

        server.abort();
    }
}
