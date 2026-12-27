//! Foreground lifecycle is an Invoke operation; CLI transports only options.
use super::{
    CoreController, InvokeFailure, StartupConfig, invoke_instance_guarded, lock, registry,
};
mod input;
mod overrides;
mod reload;
use super::http::HttpInputs;
use crate::{dns::source::DnsNetworkUpdate, http_processing::config::HttpSettings};
pub(super) use overrides::ControllerOverrides;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};
use tracing::{
    Event, Metadata, Subscriber,
    level_filters::LevelFilter,
    span::{Attributes, Id, Record},
    subscriber::Interest,
};
use zeroize::Zeroizing;

const HELP: &str = "Vole standalone proxy core\n\
Usage: vole version [-h]  (print version, build identity, and default user-agent JSON)\n\
       vole compose [flags | < payload.json]  (compose YAML with JS overrides; see `vole compose -h`)\n\
       vole explain-route [flags | < payload.json]  (explain offline route selection; see `vole explain-route -h`)\n\
       vole measure-delay -d <data-dir> < payload.json  (measure proxy latency; see `vole measure-delay -h`)\n\
       vole validate-config [flags | < payload.json]  (validate config and HTTP plugins; see `vole validate-config -h`)\n\
       vole test-http [flags | < payload.json]  (evaluate HTTP plugins offline; see `vole test-http -h`)\n\
       vole doctor --controller <url-or-unix-path> [options]  (collect live controller diagnostics; see `vole doctor -h`)\n\
       vole generate-ca [flags | < payload.json]  (generate local root CA JSON; see `vole generate-ca -h`)\n\
       vole generate-age [-h]  (generate an AGE X25519 identity JSON)\n\
       vole derive-age [--key-file <file> | < payload.json]  (derive an AGE recipient; see `vole derive-age -h`)\n\
       vole decrypt-age [flags | < payload.json]  (decrypt an AGE payload; see `vole decrypt-age -h`)\n\
       vole [-d <data-dir>] [-f <config-file>] [-config <base64>] [-age-secret-key <key>] [-ext-ctl <address>] [-ext-ctl-tls <address>] [-ext-ctl-unix <path>] [-ext-ctl-routing-mark <mark>] [-secret <token>] [-dns-network <file>] [-http-config <file>] [-http-ca <file>] [-log-format <text|json>] [-t] [-v] [-h]\n\
  -d <data-dir>     Data directory (default: home/.config/vole)\n\
  -f <config-file>  Configuration file; - reads stdin (default: <data-dir>/config.yaml)\n\
  -config <base64>  Base64-encoded configuration; nonempty text takes priority\n\
  -age-secret-key <key>  AGE identity for an encrypted configuration and proxy providers\n\
  -ext-ctl <address>  Override the HTTP Controller address when nonempty\n\
  -ext-ctl-tls <address>  Override the TLS Controller address when nonempty\n\
  -ext-ctl-unix <path>  Override the Linux Unix Controller path when nonempty\n\
  -ext-ctl-routing-mark <mark>  Override the Linux management socket mark when nonzero\n\
  -secret <token>   Override Controller authentication when nonempty\n\
  -dns-network <file>  Initial Linux physical DNS snapshot (private JSON file)\n\
  -http-config <file>  HTTP rewrite plugin YAML (repeatable)\n\
  -http-plugins-file <file>  Private managed HTTP plugin and settings JSON\n\
  -http-mitm       Enable interception for eligible HTTPS targets\n\
  -http-mitm-exclude <host>  Exclude a Clash explicit domain pattern from MITM (repeatable)\n\
  -http-rewrite=false  Disable HTTP rewrites and scripts\n\
  -http-ca <file>   Private CA JSON file for selected HTTPS processing\n\
  -log-format <text|json>  Foreground stderr log format (default: text)\n\
  -t               Validate configuration and exit\n\
  -v               Print software version and build identity\n\
  -h               Print this help\n";

/// Lossless native paths in Invoke metadata. Ordinary hosts may use a string.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum InvokePath {
    Text(String),
    #[cfg(unix)]
    Unix(UnixPath),
    #[cfg(windows)]
    Windows(WindowsPath),
}
#[cfg(unix)]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct UnixPath {
    unix_bytes: Vec<u8>,
}
#[cfg(windows)]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct WindowsPath {
    windows_wide: Vec<u16>,
}
impl From<PathBuf> for InvokePath {
    fn from(path: PathBuf) -> Self {
        if let Some(text) = path.to_str() {
            return Self::Text(text.to_owned());
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            Self::Unix(UnixPath {
                unix_bytes: path.as_os_str().as_bytes().to_vec(),
            })
        }
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            Self::Windows(WindowsPath {
                windows_wide: path.as_os_str().encode_wide().collect(),
            })
        }
        #[cfg(not(any(unix, windows)))]
        {
            unreachable!("native path encoding is unsupported")
        }
    }
}
impl InvokePath {
    pub(crate) fn into_path(self) -> PathBuf {
        match self {
            Self::Text(value) => PathBuf::from(value),
            #[cfg(unix)]
            Self::Unix(value) => {
                use std::os::unix::ffi::OsStringExt;
                OsString::from_vec(value.unix_bytes).into()
            }
            #[cfg(windows)]
            Self::Windows(value) => {
                use std::os::windows::ffi::OsStringExt;
                OsString::from_wide(&value.windows_wide).into()
            }
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct ForegroundPayload {
    action: ForegroundAction,
    #[serde(default)]
    data_dir: Option<InvokePath>,
    #[serde(default)]
    config_path: Option<InvokePath>,
    #[serde(default, deserialize_with = "input::private_text")]
    config_string: Option<Zeroizing<String>>,
    #[serde(default, deserialize_with = "input::private_text")]
    age_secret_key: Option<Zeroizing<String>>,
    #[serde(default, deserialize_with = "input::private_text")]
    external_controller: Option<Zeroizing<String>>,
    #[serde(default, deserialize_with = "input::private_text")]
    external_controller_tls: Option<Zeroizing<String>>,
    #[serde(default, deserialize_with = "input::private_text")]
    external_controller_unix: Option<Zeroizing<String>>,
    #[serde(default)]
    external_controller_routing_mark: Option<i64>,
    #[serde(default, deserialize_with = "input::private_text")]
    secret: Option<Zeroizing<String>>,
    #[serde(default)]
    http_config_paths: Vec<InvokePath>,
    #[serde(default)]
    http_plugins_path: Option<InvokePath>,
    #[serde(default)]
    http_context: Option<HttpSettings>,
    #[serde(default)]
    http_ca_path: Option<InvokePath>,
    #[serde(default)]
    dns_network_path: Option<InvokePath>,
    #[serde(default)]
    log_format: LogFormat,
}
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum LogFormat {
    #[default]
    Text,
    Json,
}
#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum ForegroundAction {
    Run,
    Validate,
    Help,
}
struct PathOptions {
    data_dir: Option<PathBuf>,
    config_file: Option<PathBuf>,
}
fn nonempty_path(value: Option<OsString>) -> Option<PathBuf> {
    value.filter(|value| !value.is_empty()).map(PathBuf::from)
}
fn option_path(value: Option<InvokePath>, environment: &str) -> Option<PathBuf> {
    match value {
        Some(value) => {
            let path = value.into_path();
            (!path.as_os_str().is_empty()).then_some(path)
        }
        None => nonempty_path(std::env::var_os(environment)),
    }
}
fn failure(stage: &str) -> InvokeFailure {
    InvokeFailure::new(stage)
}
fn io_failure(stage: &str, error: io::Error) -> InvokeFailure {
    InvokeFailure::new(format!("{stage} failed ({:?})", error.kind()))
}
static FOREGROUND: Mutex<()> = Mutex::new(());

pub(super) fn check_envelope(payload: &str) -> Result<(), InvokeFailure> {
    input::check_envelope(payload)
}

pub(super) fn execute(payload: ForegroundPayload) -> Result<Value, InvokeFailure> {
    if matches!(payload.action, ForegroundAction::Help) {
        return Ok(json!({"output":"","diagnostics":HELP}));
    }
    if payload.http_config_paths.is_empty()
        && payload.http_plugins_path.is_none()
        && (payload.http_ca_path.is_some() || payload.http_context.is_some())
    {
        return Err(failure("local HTTP settings and CA require HTTP plugins"));
    }
    if payload.http_plugins_path.is_some()
        && (!payload.http_config_paths.is_empty() || payload.http_context.is_some())
    {
        return Err(failure(
            "managed HTTP plugins conflict with raw plugin inputs or settings",
        ));
    }
    let _lease = if matches!(payload.action, ForegroundAction::Run) {
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(failure(
                "foreground run requires a synchronous caller outside Tokio",
            ));
        }
        let lease = match FOREGROUND.try_lock() {
            Ok(lease) => lease,
            Err(std::sync::TryLockError::Poisoned(error)) => error.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => {
                return Err(failure("foreground is already running"));
            }
        };
        Some(lease)
    } else {
        None
    };
    let source = input::options(payload.config_string, payload.age_secret_key)?;
    let options = PathOptions {
        data_dir: option_path(payload.data_dir, "VOLE_HOME_DIR"),
        config_file: option_path(payload.config_path, "VOLE_CONFIG_FILE"),
    };
    let cwd = std::env::current_dir().map_err(|e| io_failure("resolve working directory", e))?;
    let paths = Paths::resolve(&options, &cwd, &PathDefaults::environment())
        .map_err(|e| io_failure("resolve paths", e))?;
    let dns_network_path = payload
        .dns_network_path
        .map(|path| {
            let path = path.into_path();
            if path.as_os_str().is_empty() || path == Path::new("-") {
                return Err(failure(
                    "DNS network snapshot requires an explicit file path",
                ));
            }
            Ok(cwd.join(path))
        })
        .transpose()?;
    let dns_network = dns_network_path
        .as_deref()
        .map(read_dns_network)
        .transpose()?;
    let http_plugins_path = payload
        .http_plugins_path
        .map(|path| {
            let path = path.into_path();
            if path.as_os_str().is_empty() || path == Path::new("-") {
                return Err(failure(
                    "managed HTTP plugins require an explicit file path",
                ));
            }
            Ok(cwd.join(path))
        })
        .transpose()?;
    let (managed, settings) = match &http_plugins_path {
        Some(path) => {
            let (plugins, settings) = read_http_plugins(path)?;
            (Some(plugins), settings)
        }
        None => (None, payload.http_context.unwrap_or_default()),
    };
    if payload.http_config_paths.len() > crate::http_processing::config::MAX_DOCUMENTS {
        return Err(failure("too many HTTP plugin files"));
    }
    let mut http_paths = Vec::with_capacity(payload.http_config_paths.len());
    let mut documents = Vec::with_capacity(payload.http_config_paths.len());
    let mut remaining = crate::http_processing::MAX_ADDENDUM;
    for path in payload.http_config_paths {
        let path = path.into_path();
        if path.as_os_str().is_empty() || path == Path::new("-") {
            return Err(failure("HTTP configuration requires an explicit file path"));
        }
        let path = if path.is_absolute() {
            path
        } else {
            cwd.join(path)
        };
        let bytes = read_config_limit(&path, remaining)
            .map_err(|error| io_failure("read HTTP configuration", error))?;
        remaining -= bytes.len();
        documents.push(
            String::from_utf8(bytes).map_err(|_| failure("HTTP configuration is not UTF-8"))?,
        );
        http_paths.push(path);
    }
    let http = HttpInputs::new(None, (!documents.is_empty()).then_some(documents), managed)?;
    // Stdin belongs to the foreground request. Default OS Ctrl+C handling is
    // preserved while it is still supplying its bounded configuration input.
    let input = input::MainInput::read(source.config, source.key, &paths, || {
        read_bounded(io::stdin().lock())
    })?;
    if matches!(payload.action, ForegroundAction::Validate) {
        let config = Zeroizing::new(input.into_yaml(None)?);
        validate_yaml(&config, &paths.data_dir, http, settings)?;
        return Ok(json!({"output":"configuration valid\n","diagnostics":""}));
    }
    // Like Mihomo, -t validates the source and returns before run-only overrides.
    let overrides = ControllerOverrides::read(
        payload.external_controller,
        payload.external_controller_tls,
        payload.external_controller_unix,
        payload.external_controller_routing_mark,
        payload.secret,
    )?
    .with_age_identities(input.age_identities());
    let mut provider_paths = crate::resource::paths::ProviderPaths::from_os_value(
        std::env::var_os("VOLE_SAFE_PATHS"),
        &cwd,
    )
    .map_err(|error| io_failure("provider path authorization", error))?;
    let mut reserved = Vec::with_capacity(3);
    if let Some(path) = input.source_file() {
        reserved.push((path.to_owned(), false));
    }
    if let Some(path) = dns_network_path {
        reserved.push((path, true));
    }
    if let Some(path) = http_plugins_path {
        reserved.push((path, true));
    }
    reserved.extend(http_paths.into_iter().map(|path| (path, false)));
    if let Some(path) = &payload.http_ca_path {
        let path = path.clone().into_path();
        reserved.push((
            if path.is_absolute() {
                path
            } else {
                cwd.join(path)
            },
            true,
        ));
    }
    provider_paths.reserve_inputs(reserved);
    let provider_paths = Arc::new(provider_paths);
    let log_format = payload.log_format;
    let dispatch = tracing::Dispatch::new(StderrSubscriber::with_format(log_format));
    let _logging = tracing::dispatcher::set_default(&dispatch);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| io_failure("create foreground runtime", e))?;
    let ca = read_http_ca(payload.http_ca_path, http.as_ref(), &settings, &cwd)?;
    runtime.block_on(async {
        let mut signals =
            ShutdownSignals::register().map_err(|e| io_failure("register shutdown signals", e))?;
        let cancellation = tokio_util::sync::CancellationToken::new();
        let decoding_cancellation = cancellation.clone();
        let mut decoding = tokio::task::spawn_blocking(move || input.into_loaded(&decoding_cancellation));
        let loaded = {
            let shutdown = signals.wait_shutdown();
            tokio::pin!(shutdown);
            tokio::select! {
                biased;
                signal = &mut shutdown => {
                    cancellation.cancel();
                    let _ = decoding.await.map_err(|_| failure("configuration decoder failed"))?;
                    signal.map_err(|e| io_failure("shutdown signal", e))?;
                    return Ok(());
                }
                result = &mut decoding => result.map_err(|_| failure("configuration decoder failed"))??,
            }
        };
        let mut yaml = loaded.yaml;
        let reload = loaded.reload.map(|input| reload::ReloadContext {
            input, directory: paths.data_dir.clone(), overrides: Arc::new(overrides.clone()),
        });
        registry()
            .initialize_path_with_provider_paths(&paths.data_dir, Some(Arc::new(provider_paths.authorization_only())))
            .map_err(|_| failure("data directory initialization failed"))?;
        let controller = registry().create_instance()?;
        let mut cleanup = ForegroundInstance(Some(controller.clone()));
        if let Some(update) = dns_network {
            registry().dns_sources()?.replace(update).await.map_err(InvokeFailure::from)?;
        }
        let context = http.as_ref().map(|_| super::http::HttpContextInput::from_settings(settings, ca));
        let (http_config_yamls, http_plugins) = match http {
            Some(HttpInputs::Raw(documents)) => (Some(documents), None),
            Some(HttpInputs::Managed(plugins)) => (None, Some(plugins)),
            None => (None, None),
        };
        let startup = StartupConfig::Input(Box::new(super::http::StartPayload {
            config_yaml: std::mem::take(&mut *yaml),
            http_config_yaml: None,
            http_config_yamls,
            http_plugins,
            http_context: context,
            runtime_overrides: None,
            cancellation: Some(cancellation.clone()),
            foreground_overrides: overrides,
            provider_paths: Some(provider_paths.clone()),
        }));
        let result = run_controller(
            controller,
            startup,
            signals,
            cancellation,
            reload,
            log_format,
        )
        .await;
        let stopped = cleanup.destroy();
        result.and(stopped)
    })?;
    Ok(json!({"output":"","diagnostics":""}))
}

fn read_http_plugins(
    path: &Path,
) -> Result<
    (
        Vec<crate::http_processing::config::PluginInput>,
        HttpSettings,
    ),
    InvokeFailure,
> {
    use super::http::{MAX_HTTP_SETTINGS_BYTES, MAX_MANAGED_INPUT_BYTES, check_managed_values};
    use crate::http_processing::private_context::read_private_file;

    use serde_json::value::RawValue;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    struct Input<'a> {
        #[serde(borrow)]
        http_plugins: &'a RawValue,
        #[serde(borrow)]
        http_context: Option<&'a RawValue>,
    }

    let bytes = read_private_file(
        path,
        MAX_MANAGED_INPUT_BYTES + MAX_HTTP_SETTINGS_BYTES + 256,
    )
    .map_err(|error| io_failure("read private HTTP plugins", error))?;
    let invalid = |_| failure("invalid private HTTP plugin JSON");
    let input: Input<'_> = serde_json::from_slice(&bytes).map_err(invalid)?;
    check_managed_values(input.http_plugins)?;
    let inputs: Vec<_> = serde_json::from_str(input.http_plugins.get()).map_err(invalid)?;
    if inputs.is_empty() {
        return Err(failure(
            "a private HTTP plugin file must contain at least one plugin",
        ));
    }
    let settings = match input.http_context {
        Some(context) if context.get().len() > MAX_HTTP_SETTINGS_BYTES => {
            return Err(failure("private HTTP settings exceed 160 KiB"));
        }
        Some(context) => serde_json::from_str(context.get()).map_err(invalid)?,
        None => HttpSettings::default(),
    };
    Ok((inputs, settings))
}

#[cfg(target_os = "linux")]
fn read_dns_network(path: &Path) -> Result<DnsNetworkUpdate, InvokeFailure> {
    use crate::dns::source::MAX_METADATA_BYTES;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| io_failure("open DNS network snapshot", error))?;
    let metadata = file
        .metadata()
        .map_err(|error| io_failure("inspect DNS network snapshot", error))?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        return Err(failure(
            "DNS network snapshot must be an owner-only regular file",
        ));
    }
    if metadata.len() > MAX_METADATA_BYTES as u64 {
        return Err(failure("DNS network snapshot exceeds 64 KiB"));
    }
    let bytes = read_bounded_limit(file, MAX_METADATA_BYTES)
        .map_err(|error| io_failure("read DNS network snapshot", error))?;
    let update: DnsNetworkUpdate =
        serde_json::from_slice(&bytes).map_err(|_| failure("invalid DNS network snapshot JSON"))?;
    update.validate().map_err(InvokeFailure::from)?;
    Ok(update)
}

#[cfg(not(target_os = "linux"))]
fn read_dns_network(_: &Path) -> Result<DnsNetworkUpdate, InvokeFailure> {
    Err(failure("DNS network snapshot input requires Linux"))
}

fn read_http_ca(
    path: Option<InvokePath>,
    http: Option<&HttpInputs>,
    settings: &HttpSettings,
    cwd: &Path,
) -> Result<Option<crate::http_processing::private_context::CaMaterial>, InvokeFailure> {
    let Some(path) = path.filter(|_| settings.mitm_enabled) else {
        return Ok(None);
    };
    let requires_ca = http
        .map(|inputs| inputs.candidate(false))
        .transpose()?
        .flatten()
        .map(|candidate| candidate.requires_ca(settings))
        .transpose()
        .map_err(|_| failure("invalid HTTP settings"))?
        .unwrap_or(false);
    if !requires_ca {
        return Ok(None);
    }
    let path = path.into_path();
    let path = if path.is_absolute() {
        path
    } else {
        cwd.join(path)
    };
    crate::http_processing::private_context::CaMaterial::read_file(&path)
        .map(Some)
        .map_err(|_| failure("private HTTP CA input failed"))
}

fn strip_quoted_literal(input: &str, quote: char) -> Option<&str> {
    let mut chars = input.char_indices();
    if chars.next()?.1 != quote {
        return None;
    }
    let mut escaped = false;
    for (idx, ch) in chars {
        if escaped {
            escaped = false;
        } else if ch == '\\' && quote != '`' {
            escaped = true;
        } else if ch == quote {
            return Some(&input[idx + ch.len_utf8()..]);
        }
    }
    None
}

fn strip_serde_literals(input: &str) -> String {
    const PATTERNS: [(&str, char); 4] = [
        ("string \"", '"'),
        ("char '", '\''),
        ("unknown variant `", '`'),
        ("unknown field `", '`'),
    ];
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while !rest.is_empty() {
        let mut matched = false;
        for (prefix, quote) in PATTERNS {
            if let Some(after_prefix) = rest.strip_prefix(prefix) {
                let quote_start = &rest[prefix.len() - quote.len_utf8()..];
                if let Some(tail) = strip_quoted_literal(quote_start, quote) {
                    out.push_str(prefix[..prefix.len() - quote.len_utf8()].trim_end());
                    rest = tail;
                    matched = true;
                    break;
                }
                let _ = after_prefix;
            }
        }
        if !matched {
            let ch = rest.chars().next().expect("non-empty");
            out.push(ch);
            rest = &rest[ch.len_utf8()..];
        }
    }
    out
}

fn format_validation_error(raw: &str) -> InvokeFailure {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("invalid configuration:")
        .map_or(trimmed, str::trim);
    let sanitized = strip_serde_literals(stripped);
    let compact: String = sanitized.split_whitespace().collect::<Vec<_>>().join(" ");
    if compact.is_empty() {
        failure("invalid configuration")
    } else {
        InvokeFailure::new(format!("invalid configuration: {compact}"))
    }
}

fn validate_yaml(
    yaml: &str,
    directory: &Path,
    http: Option<HttpInputs>,
    settings: HttpSettings,
) -> Result<(), InvokeFailure> {
    let mut config = super::parse_config_yaml_with_directory(yaml, Some(directory))
        .map_err(|error| format_validation_error(&error.message))?;
    let context = http
        .as_ref()
        .map(|_| super::http::HttpContextInput::from_settings(settings, None));
    let policy = super::http::static_policy(http, context, false)?;
    config
        .set_http_policy(policy)
        .map_err(|error| format_validation_error(&error.to_string()))?;
    crate::runtime::PreparedCore::validate_config(config)
        .map_err(|error| format_validation_error(&error.to_string()))
}
struct ForegroundInstance(Option<Arc<CoreController>>);
impl ForegroundInstance {
    fn destroy(&mut self) -> Result<(), InvokeFailure> {
        self.0
            .take()
            .map_or(Ok(()), |controller| {
                invoke_instance_guarded(&controller, || controller.destroy_foreground())
            })
            .map_err(|_| failure("foreground cleanup failed"))
    }
}
impl Drop for ForegroundInstance {
    fn drop(&mut self) {
        let _ = self.destroy();
    }
}

async fn run_controller(
    controller: Arc<CoreController>,
    config: StartupConfig,
    mut signals: ShutdownSignals,
    cancellation: tokio_util::sync::CancellationToken,
    reload: Option<reload::ReloadContext>,
    log_format: LogFormat,
) -> Result<(), InvokeFailure> {
    let starting = controller.clone();
    let dispatch = tracing::dispatcher::get_default(Clone::clone);
    let mut startup = tokio::task::spawn_blocking(move || {
        tracing::dispatcher::with_default(&dispatch, || {
            invoke_instance_guarded(&starting, || starting.start_config(config))
        })
    });
    {
        let shutdown = signals.wait_shutdown();
        tokio::pin!(shutdown);
        if !await_startup(&mut startup, shutdown.as_mut(), Some(&cancellation)).await? {
            return Ok(());
        }
    }
    // Copy a completion subscription without holding command admission while
    // waiting. The owner may still getState/stop/destroy through ordinary Invoke.
    let mut completion = {
        let _command = lock(&controller.command);
        if controller.tombstoned.load(Ordering::Acquire) {
            return Ok(());
        }
        let inner = lock(&controller.inner);
        if inner.lifecycle.state() == crate::LifecycleState::Stopped {
            return Ok(());
        }
        inner
            .engine
            .as_ref()
            .ok_or_else(|| failure("core runtime is missing"))?
            .completion
            .clone()
    };
    while !*completion.borrow() {
        tokio::select! {
            biased;
            changed = completion.changed() => { let _ = changed; break; },
            signal = signals.next() => match signal.map_err(|error| io_failure("foreground signal", error))? {
                SignalEvent::Shutdown => return Ok(()),
                SignalEvent::Reload => if let Some(reload) = &reload {
                    let reload_cancel = cancellation.child_token();
                    let applying = reload.apply(&controller, &reload_cancel);
                    tokio::pin!(applying);
                    let result = tokio::select! {
                        biased;
                        signal = signals.wait_shutdown() => {
                            reload_cancel.cancel();
                            let _ = applying.await;
                            return signal.map_err(|error| io_failure("shutdown signal", error));
                        },
                        changed = completion.changed() => {
                            let _ = changed;
                            reload_cancel.cancel();
                            let _ = applying.await;
                            break;
                        },
                        result = &mut applying => result,
                    };
                    if let Err(error) = result {
                        // The summary is selected locally; never include request/file contents.
                        match log_format {
                            LogFormat::Text => {
                                let _ = writeln!(io::stderr().lock(), "vole: {}", error.message);
                            }
                            LogFormat::Json => {
                                let line = json!({
                                    "ts": crate::logging::format_utc_millis(time::OffsetDateTime::now_utc()),
                                    "seq": 0,
                                    "level": "error",
                                    "target": "vole::foreground",
                                    "message": error.message,
                                    "fields": {},
                                });
                                if let Ok(mut bytes) = serde_json::to_vec(&line) {
                                    bytes.push(b'\n');
                                    let _ = io::stderr().lock().write_all(&bytes);
                                }
                            }
                        }
                    }
                },
            },
        }
    }
    // Joining is authoritative, including panics. Preserve its failure before
    // destroy clears lifecycle state or removes the registry slot.
    let _command = lock(&controller.command);
    if controller.tombstoned.load(Ordering::Acquire) {
        return Ok(());
    }
    let mut inner = lock(&controller.inner);
    super::refresh_runtime_status(&mut inner);
    if inner.lifecycle.state() == crate::LifecycleState::Stopped {
        Ok(())
    } else {
        Err(failure("core runtime exited unexpectedly"))
    }
}

async fn await_startup(
    startup: &mut tokio::task::JoinHandle<Result<(), InvokeFailure>>,
    shutdown: std::pin::Pin<&mut impl std::future::Future<Output = io::Result<()>>>,
    cancellation: Option<&tokio_util::sync::CancellationToken>,
) -> Result<bool, InvokeFailure> {
    tokio::select! {
        biased;
        signal=shutdown=> {
            // Startup is joined even when shutdown arrives first.
            let cancelled_startup = cancellation.is_some() && !startup.is_finished();
            if let Some(cancellation) = cancellation { cancellation.cancel(); }
            let result = startup.await.map_err(|_|failure("core startup worker failed"))?;
            if !cancelled_startup {
                result.map_err(|_|failure("core startup failed"))?;
            }
            signal.map_err(|e|io_failure("shutdown signal",e))?;
            Ok(false)
        }
        result=&mut *startup=> {
            result.map_err(|_|failure("core startup worker failed"))?
                .map_err(|_|failure("core startup failed"))?;
            Ok(true)
        }
    }
}

#[derive(Default)]
struct PathDefaults {
    home: Option<PathBuf>,
    xdg: Option<PathBuf>,
}

impl PathDefaults {
    fn environment() -> Self {
        #[cfg(windows)]
        let home = std::env::var_os("USERPROFILE");
        #[cfg(not(windows))]
        let home = std::env::var_os("HOME");
        Self {
            home: nonempty_path(home),
            xdg: std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Paths {
    data_dir: PathBuf,
    config_file: PathBuf,
    stdin: bool,
}

impl Paths {
    fn resolve(
        options: &PathOptions,
        launch_dir: &Path,
        defaults: &PathDefaults,
    ) -> io::Result<Self> {
        if !launch_dir.is_absolute() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let absolute = |path: &Path| {
            if path.is_absolute() {
                path.to_path_buf()
            } else {
                clean_path(&launch_dir.join(path))
            }
        };
        let data_dir = match options.data_dir.as_deref() {
            Some(path) => absolute(path),
            None => {
                let home = absolute(defaults.home.as_deref().unwrap_or(launch_dir));
                let default = home.join(".config/vole");
                if fs::metadata(&default).is_err() {
                    defaults
                        .xdg
                        .as_deref()
                        .map_or(default, |xdg| absolute(xdg).join("vole"))
                } else {
                    default
                }
            }
        };
        let stdin = options.config_file.as_deref() == Some(Path::new("-"));
        let config_file = if stdin {
            data_dir.join("config.yaml")
        } else {
            options
                .config_file
                .as_deref()
                .map_or_else(|| data_dir.join("config.yaml"), absolute)
        };
        if !data_dir.is_absolute() || !config_file.is_absolute() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(Self {
            data_dir,
            config_file,
            stdin,
        })
    }
}

fn clean_path(path: &Path) -> PathBuf {
    let mut clean = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                clean.pop();
            }
            component => clean.push(component.as_os_str()),
        }
    }
    clean
}
fn read_config(path: &Path) -> io::Result<Vec<u8>> {
    read_config_limit(path, crate::config::MAX_CONFIG_BYTES)
}
fn read_config_limit(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let metadata = fs::metadata(path)?;
    require_regular(&metadata)?;
    if metadata.len() > limit as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "configuration exceeds byte limit",
        ));
    }
    let file = open_regular(path)?;
    read_bounded_limit(file, limit)
}

fn open_regular(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        // A replacement FIFO between metadata and open must not block while
        // waiting for a writer. Regular files ignore this nonblocking flag.
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    require_regular(&file.metadata()?)?;
    Ok(file)
}

fn require_regular(metadata: &fs::Metadata) -> io::Result<()> {
    if metadata.is_file() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "configuration must be a regular file",
        ))
    }
}

fn read_bounded(reader: impl Read) -> io::Result<Vec<u8>> {
    read_bounded_limit(reader, crate::config::MAX_CONFIG_BYTES)
}
fn read_bounded_limit(reader: impl Read, limit: usize) -> io::Result<Vec<u8>> {
    let mut config = Vec::new();
    reader.take((limit + 1) as u64).read_to_end(&mut config)?;
    if config.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "configuration exceeds byte limit",
        ));
    }
    Ok(config)
}

enum SignalEvent {
    Shutdown,
    #[cfg_attr(not(unix), allow(dead_code))]
    Reload,
}

#[cfg(unix)]
struct ShutdownSignals {
    interrupt: tokio::signal::unix::Signal,
    terminate: tokio::signal::unix::Signal,
    hangup: tokio::signal::unix::Signal,
}

#[cfg(unix)]
impl ShutdownSignals {
    fn register() -> io::Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};

        Ok(Self {
            interrupt: signal(SignalKind::interrupt())?,
            terminate: signal(SignalKind::terminate())?,
            hangup: signal(SignalKind::hangup())?,
        })
    }

    async fn wait_shutdown(&mut self) -> io::Result<()> {
        let received = tokio::select! {
            received = self.interrupt.recv() => received,
            received = self.terminate.recv() => received,
        };
        received.ok_or_else(|| io::Error::other("shutdown signal stream closed"))
    }
    async fn next(&mut self) -> io::Result<SignalEvent> {
        let (received, event) = tokio::select! {
            biased;
            received = self.interrupt.recv() => (received, SignalEvent::Shutdown),
            received = self.terminate.recv() => (received, SignalEvent::Shutdown),
            received = self.hangup.recv() => (received, SignalEvent::Reload),
        };
        received
            .ok_or_else(|| io::Error::other("foreground signal stream closed"))
            .map(|()| event)
    }
}

#[cfg(windows)]
struct ShutdownSignals {
    interrupt: tokio::signal::windows::CtrlC,
    break_signal: tokio::signal::windows::CtrlBreak,
}

#[cfg(windows)]
impl ShutdownSignals {
    fn register() -> io::Result<Self> {
        Ok(Self {
            interrupt: tokio::signal::windows::ctrl_c()?,
            break_signal: tokio::signal::windows::ctrl_break()?,
        })
    }

    async fn wait_shutdown(&mut self) -> io::Result<()> {
        let received = tokio::select! {
            received = self.interrupt.recv() => received,
            received = self.break_signal.recv() => received,
        };
        received.ok_or_else(|| io::Error::other("shutdown signal stream closed"))
    }
    async fn next(&mut self) -> io::Result<SignalEvent> {
        self.wait_shutdown().await.map(|()| SignalEvent::Shutdown)
    }
}

#[cfg(not(any(unix, windows)))]
struct ShutdownSignals;

#[cfg(not(any(unix, windows)))]
impl ShutdownSignals {
    fn register() -> io::Result<Self> {
        Err(io::ErrorKind::Unsupported.into())
    }

    async fn wait_shutdown(&mut self) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
    async fn next(&mut self) -> io::Result<SignalEvent> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

struct StderrSubscriber {
    next_span: AtomicU64,
    next_seq: AtomicU64,
    format: LogFormat,
}

impl StderrSubscriber {
    #[cfg(test)]
    fn new() -> Self {
        Self::with_format(LogFormat::Text)
    }

    fn with_format(format: LogFormat) -> Self {
        Self {
            next_span: AtomicU64::new(1),
            next_seq: AtomicU64::new(1),
            format,
        }
    }

    fn accepts(metadata: &Metadata<'_>) -> bool {
        metadata.is_event()
    }

    fn write_event(event: &Event<'_>, output: &mut impl Write) -> io::Result<()> {
        if Self::accepts(event.metadata()) {
            writeln!(
                output,
                "vole: [{}] {}",
                event.metadata().level(),
                crate::logging::format_event(event)
            )?;
        }
        Ok(())
    }

    fn write_json_event(event: &Event<'_>, seq: u64, output: &mut impl Write) -> io::Result<()> {
        if Self::accepts(event.metadata()) {
            let value = crate::logging::format_event_json(event, seq);
            let mut line = serde_json::to_vec(&value).map_err(io::Error::other)?;
            line.push(b'\n');
            output.write_all(&line)?;
        }
        Ok(())
    }
}

impl Subscriber for StderrSubscriber {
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

    fn new_span(&self, _attributes: &Attributes<'_>) -> Id {
        loop {
            let id = self.next_span.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return Id::from_u64(id);
            }
        }
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}
    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}
    fn enter(&self, _span: &Id) {}
    fn exit(&self, _span: &Id) {}

    fn event(&self, event: &Event<'_>) {
        match self.format {
            LogFormat::Text => _ = Self::write_event(event, &mut io::stderr().lock()),
            LogFormat::Json => {
                let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
                _ = Self::write_json_event(event, seq, &mut io::stderr().lock());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Cursor, time::Duration};
    fn options(data: Option<PathBuf>, config: Option<PathBuf>) -> PathOptions {
        PathOptions {
            data_dir: data,
            config_file: config,
        }
    }
    #[test]
    fn paths_resolve_independently_from_launch_directory() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::resolve(
            &options(
                Some("data/../state".into()),
                Some("configs/file.yaml".into()),
            ),
            dir.path(),
            &PathDefaults::default(),
        )
        .unwrap();
        assert_eq!(paths.data_dir, dir.path().join("state"));
        assert_eq!(paths.config_file, dir.path().join("configs/file.yaml"));
        let defaults = Paths::resolve(
            &options(Some("state".into()), None),
            dir.path(),
            &PathDefaults::default(),
        )
        .unwrap();
        assert_eq!(defaults.config_file, dir.path().join("state/config.yaml"));
    }
    #[cfg(all(unix, feature = "inbound-http"))]
    #[test]
    fn managed_http_input_file_is_private_and_validates_without_reading_ca() {
        use sha2::{Digest, Sha256};
        use std::os::unix::fs::{PermissionsExt, symlink};

        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("config.yaml");
        let plugins = directory.path().join("managed.json");
        let data = directory.path().join("unused-data");
        let inaccessible_ca = directory.path().join("nonexistent-ca.json");
        fs::write(&root, "rules: ['MATCH,DIRECT']").unwrap();
        let script_url = "https://scripts.example.test/tag.js";
        let plugin = format!(
            r#"
mitm:
  - example.com
scripts:
  - name: tag
    match: '^https://example\.com/'
    type: request
    script-url: '{script_url}'
"#
        );
        let mut bundle = json!({"httpPlugins":[{
            "id":"managed-fixture",
            "yaml":plugin,
            "digest":Sha256::digest(plugin.as_bytes()).iter().map(|byte| format!("{byte:02x}")).collect::<String>(),
            "scripts":{ (script_url): "$done({headers: Object.assign({}, $request.headers, {'x-vole': 'active'})});" }
        }],"httpContext":{"mitmEnabled":true}});
        let write = |bundle: &Value| {
            fs::write(&plugins, serde_json::to_vec(bundle).unwrap()).unwrap();
            fs::set_permissions(&plugins, fs::Permissions::from_mode(0o600)).unwrap();
        };
        let validate = |path: &Path| {
            execute(
                serde_json::from_value(json!({
                    "action":"validate", "dataDir":data, "configPath":root,
                    "httpPluginsPath":path, "httpCaPath":inaccessible_ca,
                }))
                .unwrap(),
            )
        };
        write(&bundle);
        assert_eq!(
            validate(&plugins).unwrap()["output"],
            "configuration valid\n"
        );
        assert!(!data.exists());

        let mut obsolete = bundle.clone();
        obsolete["httpContext"]["jsEnabled"] = false.into();
        write(&obsolete);
        assert!(validate(&plugins).is_err());
        write(&bundle);

        let link = directory.path().join("link.json");
        symlink(&plugins, &link).unwrap();
        assert!(validate(&link).is_err());
        fs::set_permissions(&plugins, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(validate(&plugins).is_err());
        bundle["httpPlugins"][0]["yaml"] = format!("{plugin}# changed\n").into();
        write(&bundle);
        assert!(validate(&plugins).is_err());
        bundle["httpContext"]["ca"] = json!({"privateKey":"unexpected"});
        write(&bundle);
        assert!(read_http_plugins(&plugins).is_err());
    }
    #[cfg(unix)]
    #[test]
    fn absolute_paths_preserve_symlink_parent_resolution() {
        let dir = tempfile::tempdir().unwrap();
        let launch = dir.path().join("launch");
        let target = dir.path().join("target");
        fs::create_dir(&launch).unwrap();
        fs::create_dir_all(target.join("child")).unwrap();
        std::os::unix::fs::symlink(target.join("child"), launch.join("link")).unwrap();
        fs::write(launch.join("config.yaml"), b"launch").unwrap();
        fs::write(target.join("config.yaml"), b"target").unwrap();

        let data = launch.join("link/..");
        let config = data.join("config.yaml");
        let absolute = Paths::resolve(
            &options(Some(data.clone()), Some(config.clone())),
            &launch,
            &PathDefaults::default(),
        )
        .unwrap();
        assert_eq!(absolute.data_dir, data);
        assert_eq!(absolute.config_file, config);
        assert_eq!(read_config(&absolute.config_file).unwrap(), b"target");
        assert_eq!(
            read_config(&absolute.data_dir.join("config.yaml")).unwrap(),
            b"target"
        );

        let relative = Paths::resolve(
            &options(Some("link/..".into()), Some("link/../config.yaml".into())),
            &launch,
            &PathDefaults::default(),
        )
        .unwrap();
        assert_eq!(relative.data_dir, launch);
        assert_eq!(read_config(&relative.config_file).unwrap(), b"launch");
    }
    #[test]
    fn home_and_xdg_defaults_do_not_create_directories() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let xdg = dir.path().join("xdg");
        let defaults = PathDefaults {
            home: Some(home.clone()),
            xdg: Some(xdg.clone()),
        };
        let paths = Paths::resolve(&options(None, None), dir.path(), &defaults).unwrap();
        assert_eq!(paths.data_dir, xdg.join("vole"));
        fs::create_dir_all(home.join(".config/vole")).unwrap();
        assert_eq!(
            Paths::resolve(&options(None, None), dir.path(), &defaults)
                .unwrap()
                .data_dir,
            home.join(".config/vole")
        );
        assert!(!xdg.exists());
    }
    #[test]
    fn stdin_is_a_request_option_and_reads_are_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::resolve(
            &options(None, Some("-".into())),
            dir.path(),
            &PathDefaults::default(),
        )
        .unwrap();
        assert!(paths.stdin);
        let limit = crate::config::MAX_CONFIG_BYTES;
        assert_eq!(
            read_bounded(Cursor::new(vec![b'x'; limit])).unwrap().len(),
            limit
        );
        assert_eq!(
            read_bounded(Cursor::new(vec![b'x'; limit + 1]))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }
    #[test]
    fn validation_is_pure_even_for_unavailable_tun_and_geodata() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("absent");
        let config = dir.path().join("input.yaml");
        fs::write(&config,"tun: {enable: true, file-descriptor: 2147483647, mtu: 1500}\nproxies: [{name: unused, type: socks5, server: 127.0.0.1, port: 1081}]\nrules: ['GEOSITE,cn,DIRECT','MATCH,unused']").unwrap();
        let payload = ForegroundPayload {
            action: ForegroundAction::Validate,
            config_string: None,
            age_secret_key: None,
            external_controller: None,
            external_controller_tls: None,
            external_controller_unix: None,
            external_controller_routing_mark: None,
            secret: None,
            data_dir: Some(data.clone().into()),
            config_path: Some(config.into()),
            http_config_paths: Vec::new(),
            http_plugins_path: None,
            http_context: None,
            http_ca_path: None,
            dns_network_path: None,
            log_format: LogFormat::Text,
        };
        assert_eq!(execute(payload).unwrap()["output"], "configuration valid\n");
        assert!(!data.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn dns_network_snapshot_validation_does_not_initialize_data() {
        use std::os::unix::fs::OpenOptionsExt;

        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("absent");
        let config = root.path().join("config.yaml");
        let snapshot = root.path().join("dns.json");
        fs::write(&config, "rules: ['MATCH,DIRECT']").unwrap();
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&snapshot)
            .unwrap();
        file.write_all(br#"{"generation":1,"system":[],"dhcp":[]}"#)
            .unwrap();
        let validate = || {
            execute(
                serde_json::from_value(json!({
                    "action":"validate",
                    "dataDir":data,
                    "configPath":config,
                    "dnsNetworkPath":snapshot
                }))
                .unwrap(),
            )
        };
        assert_eq!(validate().unwrap()["output"], "configuration valid\n");
        fs::write(&snapshot, br#"{"generation":0,"system":[],"dhcp":[]}"#).unwrap();
        assert!(
            validate()
                .unwrap_err()
                .message
                .contains("DNS network generation must be positive")
        );
        assert!(!data.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn dns_network_snapshot_rejects_untrusted_files_and_excess_bytes() {
        use std::os::unix::{ffi::OsStrExt, fs::PermissionsExt};

        let root = tempfile::tempdir().unwrap();
        let snapshot = root.path().join("dns.json");
        let symlink = root.path().join("linked.json");
        let fifo = root.path().join("fifo");
        fs::write(&snapshot, br#"{"generation":1,"system":[],"dhcp":[]}"#).unwrap();
        fs::set_permissions(&snapshot, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_dns_network(&snapshot).is_err());
        fs::set_permissions(&snapshot, fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&snapshot, &symlink).unwrap();
        assert!(read_dns_network(&symlink).is_err());
        let fifo_c = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
        assert!(read_dns_network(&fifo).is_err());
        fs::write(
            &snapshot,
            vec![b' '; crate::dns::source::MAX_METADATA_BYTES + 1],
        )
        .unwrap();
        assert!(read_dns_network(&snapshot).is_err());
    }
    #[test]
    #[cfg(feature = "outbound-http")]
    fn validation_resolves_identity_files_from_data_dir_without_initializing_it() {
        use base64::Engine as _;
        let pem = |kind: &str, der: &[u8]| {
            format!(
                "-----BEGIN {kind}-----\n{}\n-----END {kind}-----\n",
                base64::engine::general_purpose::STANDARD.encode(der)
            )
        };
        let directory = tempfile::tempdir().unwrap();
        let data = directory.path().join("state");
        fs::create_dir(&data).unwrap();
        let identity = rcgen::generate_simple_self_signed(vec!["client.invalid".into()]).unwrap();
        fs::write(
            data.join("client.crt"),
            pem("CERTIFICATE", identity.cert.der()),
        )
        .unwrap();
        fs::write(
            data.join("client.key"),
            pem("PRIVATE KEY", &identity.signing_key.serialize_der()),
        )
        .unwrap();
        let config = directory.path().join("config.yaml");
        fs::write(&config, "proxies:\n  - name: edge\n    type: http\n    server: proxy.invalid\n    port: 443\n    tls: true\n    certificate: client.crt\n    private-key: client.key\n").unwrap();
        let result = execute(ForegroundPayload {
            action: ForegroundAction::Validate,
            config_string: None,
            age_secret_key: None,
            external_controller: None,
            external_controller_tls: None,
            external_controller_unix: None,
            external_controller_routing_mark: None,
            secret: None,
            data_dir: Some(data.clone().into()),
            config_path: Some(config.into()),
            http_config_paths: Vec::new(),
            http_plugins_path: None,
            http_context: None,
            http_ca_path: None,
            dns_network_path: None,
            log_format: LogFormat::Text,
        })
        .unwrap();
        assert_eq!(result["output"], "configuration valid\n");
        assert!(!data.join("geodata").exists() && !data.join("configs").exists());
    }

    #[test]
    fn validation_failures_do_not_echo_config_or_initialize_data() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("absent");
        let config = dir.path().join("input.yaml");
        let private_value = "synthetic-private-port-value";
        fs::write(&config, format!("mixed-port: {private_value}\n")).unwrap();
        let error = execute(ForegroundPayload {
            action: ForegroundAction::Validate,
            config_string: None,
            age_secret_key: None,
            external_controller: None,
            external_controller_tls: None,
            external_controller_unix: None,
            external_controller_routing_mark: None,
            secret: None,
            data_dir: Some(data.clone().into()),
            config_path: Some(config.into()),
            http_config_paths: Vec::new(),
            http_plugins_path: None,
            http_context: None,
            http_ca_path: None,
            dns_network_path: None,
            log_format: LogFormat::Text,
        })
        .unwrap_err();
        assert!(!error.message.contains(private_value));
        assert!(!data.exists());
    }
    #[test]
    fn unused_ca_is_not_read_and_ca_without_http_is_rejected_before_input() {
        let invalid_path = || Some(InvokePath::Text("\0".to_owned()));
        assert!(
            read_http_ca(
                invalid_path(),
                None,
                &HttpSettings::default(),
                Path::new("/")
            )
            .unwrap()
            .is_none()
        );
        let excluded = HttpSettings {
            mitm_enabled: true,
            exclude_domains: vec!["*.example.com".into()],
            ..Default::default()
        };
        let documents = vec![
            "mitm: ['api.example.com']\nrewrites: [{match: '^https://api\\.example\\.com/ad', action: reject}]".into(),
        ];
        let http = HttpInputs::Raw(documents);
        assert!(
            read_http_ca(invalid_path(), Some(&http), &excluded, Path::new("/"))
                .unwrap()
                .is_none()
        );
        let error = execute(ForegroundPayload {
            action: ForegroundAction::Validate,
            config_string: None,
            age_secret_key: None,
            external_controller: None,
            external_controller_tls: None,
            external_controller_unix: None,
            external_controller_routing_mark: None,
            secret: None,
            data_dir: invalid_path(),
            config_path: invalid_path(),
            http_config_paths: Vec::new(),
            http_plugins_path: None,
            http_context: None,
            http_ca_path: invalid_path(),
            dns_network_path: None,
            log_format: LogFormat::Text,
        })
        .unwrap_err();
        assert_eq!(
            error.message,
            "local HTTP settings and CA require HTTP plugins"
        );
    }
    #[test]
    fn run_admission_rejects_busy_before_reading_input() {
        let _lease = lock(&FOREGROUND);
        let error = execute(ForegroundPayload {
            action: ForegroundAction::Run,
            config_string: None,
            age_secret_key: None,
            external_controller: None,
            external_controller_tls: None,
            external_controller_unix: None,
            external_controller_routing_mark: None,
            secret: None,
            data_dir: Some(InvokePath::Text("\0".to_owned())),
            config_path: Some(InvokePath::Text("-".to_owned())),
            http_config_paths: Vec::new(),
            http_plugins_path: None,
            http_context: None,
            http_ca_path: None,
            dns_network_path: None,
            log_format: LogFormat::Text,
        })
        .unwrap_err();
        assert_eq!(error.message, "foreground is already running");
    }
    #[tokio::test]
    async fn run_rejects_external_tokio_context_before_input() {
        let error = execute(ForegroundPayload {
            action: ForegroundAction::Run,
            config_string: None,
            age_secret_key: None,
            external_controller: None,
            external_controller_tls: None,
            external_controller_unix: None,
            external_controller_routing_mark: None,
            secret: None,
            data_dir: None,
            config_path: Some(InvokePath::Text("-".to_owned())),
            http_config_paths: Vec::new(),
            http_plugins_path: None,
            http_context: None,
            http_ca_path: None,
            dns_network_path: None,
            log_format: LogFormat::Text,
        })
        .unwrap_err();
        assert!(error.message.contains("synchronous caller"));
    }

    #[test]
    fn help_does_not_read_or_initialize_paths() {
        let result = execute(ForegroundPayload {
            action: ForegroundAction::Help,
            config_string: None,
            age_secret_key: None,
            external_controller: None,
            external_controller_tls: None,
            external_controller_unix: None,
            external_controller_routing_mark: None,
            secret: None,
            data_dir: Some(InvokePath::Text("\0".to_owned())),
            config_path: Some(InvokePath::Text("\0".to_owned())),
            http_config_paths: Vec::new(),
            http_plugins_path: None,
            http_context: None,
            http_ca_path: None,
            dns_network_path: None,
            log_format: LogFormat::Text,
        })
        .unwrap();
        assert_eq!(result["diagnostics"], HELP);
    }
    #[test]
    fn config_requires_regular_file_and_checks_opened_handle() {
        let dir = tempfile::tempdir().unwrap();
        assert!(read_config(dir.path()).is_err());
        let path = dir.path().join("config");
        fs::write(&path, b"hello").unwrap();
        assert_eq!(read_config(&path).unwrap(), b"hello");
        fs::write(&path, vec![0; crate::config::MAX_CONFIG_BYTES + 1]).unwrap();
        assert!(read_config(&path).is_err());
    }
    #[cfg(unix)]
    #[test]
    fn fifo_is_rejected_without_waiting_for_writer() {
        use std::os::unix::ffi::OsStrExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fifo");
        let raw = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(raw.as_ptr(), 0o600) }, 0);
        assert!(read_config(&path).is_err());
        assert!(open_regular(&path).is_err());
    }
    #[cfg(unix)]
    #[test]
    fn native_path_json_roundtrip_opens_exact_filename() {
        use std::os::unix::ffi::OsStringExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(OsString::from_vec(vec![255]));
        #[cfg(target_os = "linux")]
        fs::write(&path, b"bytes").unwrap();
        let value = serde_json::to_vec(&InvokePath::from(path.clone())).unwrap();
        let decoded: InvokePath = serde_json::from_slice(&value).unwrap();
        assert_eq!(decoded.into_path(), path);
        #[cfg(target_os = "linux")]
        assert_eq!(read_config(&path).unwrap(), b"bytes");
    }
    #[tokio::test]
    async fn signal_during_startup_awaits_worker_before_cleanup() {
        let (sent, received) = tokio::sync::oneshot::channel();
        let mut startup = tokio::spawn(async move {
            received.await.unwrap();
            Ok(())
        });
        let signal = async { Ok(()) };
        tokio::pin!(signal);
        let wait = await_startup(&mut startup, signal.as_mut(), None);
        tokio::pin!(wait);
        assert!(
            tokio::time::timeout(Duration::from_millis(10), wait.as_mut())
                .await
                .is_err()
        );
        sent.send(()).unwrap();
        assert!(!wait.await.unwrap());
    }
    #[tokio::test]
    async fn signal_cancels_startup_and_joins_its_cleanup_before_success() {
        let cancellation = tokio_util::sync::CancellationToken::new();
        let worker_cancellation = cancellation.clone();
        let (sent, received) = tokio::sync::oneshot::channel();
        let mut startup = tokio::spawn(async move {
            worker_cancellation.cancelled().await;
            received.await.unwrap();
            Err(failure("startup cancelled"))
        });
        let signal = async { Ok(()) };
        tokio::pin!(signal);
        let wait = await_startup(&mut startup, signal.as_mut(), Some(&cancellation));
        tokio::pin!(wait);
        assert!(
            tokio::time::timeout(Duration::from_millis(10), wait.as_mut())
                .await
                .is_err()
        );
        assert!(cancellation.is_cancelled());
        sent.send(()).unwrap();
        assert!(!wait.await.unwrap());
    }
    #[tokio::test]
    async fn startup_failure_is_preserved_when_signal_is_ready() {
        let mut startup = tokio::spawn(async { Err(failure("private secret")) });
        let signal = async { Ok(()) };
        tokio::pin!(signal);
        assert_eq!(
            await_startup(&mut startup, signal.as_mut(), None)
                .await
                .unwrap_err()
                .message,
            "core startup failed"
        );
    }
    #[test]
    fn scoped_logging_is_inherited_by_runtime_workers() {
        let dispatch = tracing::Dispatch::new(StderrSubscriber::new());
        tracing::dispatcher::with_default(&dispatch, || {
            let runtime = super::super::engine_runtime_builder().build().unwrap();
            runtime.block_on(async {
                tokio::spawn(async {
                    assert!(tracing::dispatcher::get_default(|dispatch| dispatch
                        .downcast_ref::<StderrSubscriber>()
                        .is_some()));
                })
                .await
                .unwrap();
            });
        });
        assert!(!tracing::dispatcher::get_default(|dispatch| dispatch
            .downcast_ref::<StderrSubscriber>()
            .is_some()));
    }

    fn capture_stderr_logs(emit: impl FnOnce()) -> String {
        struct Capture(Arc<Mutex<Vec<u8>>>);
        impl Subscriber for Capture {
            fn enabled(&self, metadata: &Metadata<'_>) -> bool {
                StderrSubscriber::accepts(metadata)
            }
            fn new_span(&self, _: &Attributes<'_>) -> Id {
                Id::from_u64(1)
            }
            fn record(&self, _: &Id, _: &Record<'_>) {}
            fn record_follows_from(&self, _: &Id, _: &Id) {}
            fn enter(&self, _: &Id) {}
            fn exit(&self, _: &Id) {}
            fn event(&self, event: &Event<'_>) {
                StderrSubscriber::write_event(event, &mut *self.0.lock().unwrap()).unwrap();
            }
        }
        let output = Arc::new(Mutex::new(Vec::new()));
        tracing::subscriber::with_default(Capture(output.clone()), emit);
        let output = output.lock().unwrap().clone();
        String::from_utf8(output).unwrap()
    }

    #[test]
    fn stderr_messages_preserve_long_unicode_and_control_characters() {
        let message = "😀\n\t".repeat(200);
        let output = capture_stderr_logs(|| {
            tracing::info!(target: "external::library", message = message.as_str());
        });
        assert!(output.starts_with("vole: [INFO] external::library"));
        assert!(output.contains(&message));
    }

    #[test]
    fn stderr_events_preserve_all_generated_fields() {
        let output = capture_stderr_logs(|| {
            tracing::info!(
                packet_queue_drops = 1_u64,
                udp_queue_drops = 2_u64,
                udp_association_queue_drops = 3_u64,
                udp_response_queue_drops = 4_u64,
                dns_queue_drops = 5_u64,
                udp_drops = 6_u64,
                mtu = 1500_u64,
                destination = "synthetic destination",
                uuid = 123_u64,
                password_bytes = "synthetic credential",
                "synthetic message"
            );
        });
        for (field, count) in [
            ("packet_queue_drops", 1),
            ("udp_queue_drops", 2),
            ("udp_association_queue_drops", 3),
            ("udp_response_queue_drops", 4),
            ("dns_queue_drops", 5),
            ("udp_drops", 6),
        ] {
            assert!(output.contains(&format!(" {field}={count}")));
        }
        for content in [
            "mtu=1500",
            "synthetic destination",
            "uuid=123",
            "synthetic credential",
            "synthetic message",
        ] {
            assert!(output.contains(content));
        }
    }

    #[test]
    fn stderr_events_are_not_rate_limited() {
        let output = capture_stderr_logs(|| {
            for sequence in 0..128 {
                tracing::info!(target: "external", sequence, "complete event");
            }
        });
        assert_eq!(output.lines().count(), 128);
        assert_eq!(output.matches("complete event").count(), 128);
    }

    #[test]
    #[cfg(feature = "inbound-http")]
    fn explicit_http_file_is_validated_without_initializing_data_or_autoloading() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("absent");
        let main = root.path().join("main.yaml");
        let http = root.path().join("extra.yaml");
        fs::write(&main, "rules: ['MATCH,DIRECT']").unwrap();
        fs::write(
            &http,
            "rewrites: [{match: '^http://example\\.com/', action: reject}]",
        )
        .unwrap();
        let result = execute(ForegroundPayload {
            action: ForegroundAction::Validate,
            config_string: None,
            age_secret_key: None,
            external_controller: None,
            external_controller_tls: None,
            external_controller_unix: None,
            external_controller_routing_mark: None,
            secret: None,
            data_dir: Some(data.clone().into()),
            config_path: Some(main.clone().into()),
            http_config_paths: vec![http.clone().into()],
            http_plugins_path: None,
            http_context: None,
            http_ca_path: Some(root.path().join("missing-private-ca.json").into()),
            dns_network_path: None,
            log_format: LogFormat::Text,
        })
        .unwrap();
        assert_eq!(result["output"], "configuration valid\n");
        assert!(!data.exists());
        fs::write(http, "private-secret: private-data").unwrap();
        let result = execute(ForegroundPayload {
            action: ForegroundAction::Validate,
            config_string: None,
            age_secret_key: None,
            external_controller: None,
            external_controller_tls: None,
            external_controller_unix: None,
            external_controller_routing_mark: None,
            secret: None,
            data_dir: Some(data.clone().into()),
            config_path: Some(main.clone().into()),
            http_config_paths: Vec::new(),
            http_plugins_path: None,
            http_context: None,
            http_ca_path: None,
            dns_network_path: None,
            log_format: LogFormat::Text,
        })
        .unwrap();
        assert_eq!(result["output"], "configuration valid\n");
        assert!(!data.exists());
    }

    #[test]
    fn validation_failures_report_specific_diagnostics_without_echoing_private_values() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("absent");
        let run_validate = |filename: &str, content: &str| {
            let path = dir.path().join(filename);
            fs::write(&path, content).unwrap();
            execute(ForegroundPayload {
                action: ForegroundAction::Validate,
                config_string: None,
                age_secret_key: None,
                external_controller: None,
                external_controller_tls: None,
                external_controller_unix: None,
                external_controller_routing_mark: None,
                secret: None,
                data_dir: Some(data.clone().into()),
                config_path: Some(path.into()),
                http_config_paths: Vec::new(),
                http_plugins_path: None,
                http_context: None,
                http_ca_path: None,
                dns_network_path: None,
                log_format: LogFormat::Text,
            })
            .unwrap_err()
            .message
        };

        let type_err = run_validate("bad-port.yaml", "mixed-port: secret-string-value\n");
        assert!(
            type_err.starts_with("invalid configuration: "),
            "{type_err}"
        );
        assert!(type_err.contains("expected u16"), "{type_err}");
        assert!(!type_err.contains("secret-string-value"), "{type_err}");

        let target_err = run_validate("bad-target.yaml", "rules: ['MATCH,MissingGroup']\n");
        assert!(
            target_err.starts_with("invalid configuration: "),
            "{target_err}"
        );
        assert!(target_err.contains("MissingGroup"), "{target_err}");

        let mode_err = run_validate("bad-mode.yaml", "mode: bogus-mode\n");
        assert!(
            mode_err.starts_with("invalid configuration: "),
            "{mode_err}"
        );
        assert!(mode_err.contains("mode must be"), "{mode_err}");

        let geo_err = run_validate("bad-geo.yaml", "rules: ['GEOSITE,bad code,DIRECT']\n");
        assert!(geo_err.starts_with("invalid configuration: "), "{geo_err}");
        assert!(geo_err.len() > "invalid configuration: ".len(), "{geo_err}");
        assert!(!data.exists());
    }

    fn capture_stderr_json_logs(emit: impl FnOnce()) -> String {
        struct Capture {
            buf: Arc<Mutex<Vec<u8>>>,
            seq: AtomicU64,
        }
        impl Subscriber for Capture {
            fn enabled(&self, metadata: &Metadata<'_>) -> bool {
                StderrSubscriber::accepts(metadata)
            }
            fn new_span(&self, _: &Attributes<'_>) -> Id {
                Id::from_u64(1)
            }
            fn record(&self, _: &Id, _: &Record<'_>) {}
            fn record_follows_from(&self, _: &Id, _: &Id) {}
            fn enter(&self, _: &Id) {}
            fn exit(&self, _: &Id) {}
            fn event(&self, event: &Event<'_>) {
                let seq = self.seq.fetch_add(1, Ordering::Relaxed);
                StderrSubscriber::write_json_event(event, seq, &mut *self.buf.lock().unwrap())
                    .unwrap();
            }
        }
        let output = Arc::new(Mutex::new(Vec::new()));
        tracing::subscriber::with_default(
            Capture {
                buf: output.clone(),
                seq: AtomicU64::new(1),
            },
            emit,
        );
        let output = output.lock().unwrap().clone();
        String::from_utf8(output).unwrap()
    }

    #[test]
    fn stderr_json_format_emits_structured_jsonl_with_monotonic_seq_and_complete_fields() {
        let error = std::io::Error::other("synthetic io detail");
        let output = capture_stderr_json_logs(|| {
            tracing::info!(
                target: "vole::runtime",
                mtu = 1500_u64,
                enabled = true,
                delta = -4_i64,
                ratio = 1.5_f64,
                host = "example.test",
                err = &error as &(dyn std::error::Error + 'static),
                "session ready"
            );
            tracing::warn!(target: "vole::dns", attempts = 3_u64, "fallback triggered");
        });
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 2, "{output}");

        let first: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(first["seq"], 1);
        assert_eq!(first["level"], "info");
        assert_eq!(first["target"], "vole::runtime");
        assert_eq!(first["message"], "session ready");
        let ts = first["ts"].as_str().unwrap();
        assert_eq!(ts.len(), 24, "{ts}");
        assert!(ts.ends_with('Z') && ts.as_bytes()[10] == b'T', "{ts}");
        assert_eq!(first["fields"]["mtu"], 1500);
        assert_eq!(first["fields"]["enabled"], true);
        assert_eq!(first["fields"]["delta"], -4);
        assert_eq!(first["fields"]["ratio"], 1.5);
        assert_eq!(first["fields"]["host"], "example.test");
        assert_eq!(first["fields"]["err"], "synthetic io detail");

        let second: Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(second["seq"], 2);
        assert_eq!(second["level"], "warn");
        assert_eq!(second["target"], "vole::dns");
        assert_eq!(second["message"], "fallback triggered");
        assert_eq!(second["fields"]["attempts"], 3);
    }
}
