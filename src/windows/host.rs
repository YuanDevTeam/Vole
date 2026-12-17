use std::{
    ffi::{CString, c_char},
    marker::PhantomData,
    panic::{AssertUnwindSafe, catch_unwind},
    path::{Path, PathBuf},
    ptr,
    sync::{Mutex, TryLockError},
    thread,
    time::{Duration, Instant},
};

use serde::{Deserialize, Deserializer};
use serde_json::{Value, json, value::RawValue};
use windows::{
    ApplicationModel::{Package, StartupTask, StartupTaskState},
    Foundation::Uri,
    Networking::Vpn::{
        IVpnProfile, VpnManagementAgent, VpnManagementConnectionStatus, VpnManagementErrorStatus,
        VpnPlugInProfile,
    },
    Storage::ApplicationData,
    Win32::{
        Foundation::E_NOINTERFACE,
        System::{
            Com::CoIncrementMTAUsage,
            WinRT::{RO_INIT_MULTITHREADED, RoInitialize, RoUninitialize},
        },
    },
    core::{Interface as _, Result as WindowsResult},
};

use super::{
    managed_processes::SessionBackend,
    policy::WindowsVpnPolicy,
    profile::{WindowsNetworkSettings, WindowsProfileConfiguration},
    runtime_state::{self, RuntimePhase},
    snapshot::{
        HttpSessionDocuments, HttpSessionInput, SessionReference,
        validate_windows_runtime_overrides,
    },
};
use crate::{
    config::{Config, MAX_CONFIG_BYTES, live_update::RuntimeOverrides},
    http_processing::config::PluginInput,
    invoke::http::{
        HttpContextInput, MAX_MANAGED_INPUT_BYTES, candidate, candidate_managed,
        check_document_values, check_managed_values, document_inputs, plugin_conflict,
    },
    platform::validate_packet_channel_config,
};

pub(super) mod recovery;

const BRIDGE_VERSION: u32 = 3;
const MAX_CONTROL_REQUEST_BYTES: usize = 64 * 1024;
const MAX_START_REQUEST_BYTES: usize =
    MAX_CONFIG_BYTES * 6 + MAX_MANAGED_INPUT_BYTES + 2 * 1024 * 1024;
const MAX_RUNTIME_OVERRIDES_RAW_BYTES: usize = 16 * 1024;
const MAX_SESSION_BACKEND_RAW_BYTES: usize = 1024 * 1024;
const MAX_ERROR_BYTES: usize = 4096;
const STOP_CLEANUP_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
const STOP_CLEANUP_POLL_INTERVAL: Duration = Duration::from_millis(50);
const DEFAULT_PROFILE_NAME: &str = "Vole";
const MAX_PROFILE_NAME_BYTES: usize = 256;
const STARTUP_TASK_ID: &str = "VoleStartup";
static COMMAND: Mutex<()> = Mutex::new(());
// windows-rs caches agile WinRT factories for process lifetime. Keep one opaque
// MTA usage cookie for the same lifetime, including gaps between caller threads.
// Never decrement it per request or during DLL/process teardown: cached factories
// could still be used, and COM shutdown under the loader lock is unsupported.
static MTA_USAGE: Mutex<Option<usize>> = Mutex::new(None);

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawBridgeRequest<'a> {
    bridge_version: u32,
    method: String,
    #[serde(borrow)]
    payload: &'a RawValue,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyPayload {}

/// A host-selected Windows profile name, never a filesystem path or session ID.
struct ProfileName(String);

impl Default for ProfileName {
    fn default() -> Self {
        Self(DEFAULT_PROFILE_NAME.to_owned())
    }
}

impl<'de> Deserialize<'de> for ProfileName {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let name = String::deserialize(deserializer)?;
        if name.is_empty()
            || name.len() > MAX_PROFILE_NAME_BYTES
            || name.trim() != name
            || name.chars().any(char::is_control)
        {
            return Err(serde::de::Error::custom("invalid Windows VPN profile name"));
        }
        Ok(Self(name))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProfilePayload {
    #[serde(default)]
    profile_name: ProfileName,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StartPayload {
    #[serde(default)]
    profile_name: ProfileName,
    config_yaml: String,
    #[serde(default, deserialize_with = "crate::invoke::http::present")]
    http_config_yaml: Option<String>,
    #[serde(default, deserialize_with = "crate::invoke::http::present")]
    http_config_yamls: Option<Vec<String>>,
    #[serde(default, deserialize_with = "crate::invoke::http::present")]
    http_plugins: Option<Vec<PluginInput>>,
    #[serde(default)]
    http_context: Option<HttpContextInput>,
    #[serde(default, deserialize_with = "crate::invoke::http::present")]
    runtime_overrides: Option<RuntimeOverrides>,
    network_settings: WindowsNetworkSettings,
    policy: WindowsVpnPolicy,
    #[serde(default, deserialize_with = "deserialize_session_backend")]
    session_backend: Option<SessionBackend>,
    #[cfg(all(feature = "interop-test", feature = "interop-test-hy2-hop"))]
    #[serde(default, deserialize_with = "crate::invoke::http::present")]
    hy2_hop_witness: Option<super::hy2_hop_witness::HopWitness>,
}

fn deserialize_session_backend<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<SessionBackend>, D::Error>
where
    D: Deserializer<'de>,
{
    SessionBackend::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetStartupTaskPayload {
    enabled: bool,
}

struct PackageEnvironment {
    family_name: String,
    local_folder: PathBuf,
    installed_folder: PathBuf,
}

struct ProfileMatch {
    profile: VpnPlugInProfile,
    status: VpnManagementConnectionStatus,
}

// The per-call initialization must be released on its original thread.
struct WinRtGuard(PhantomData<*mut ()>);

impl WinRtGuard {
    fn enter() -> Result<Self, String> {
        // Reject STA/ASTA before acquiring the process-wide MTA reference.
        unsafe { RoInitialize(RO_INIT_MULTITHREADED) }.map_err(display_error)?;
        let guard = Self(PhantomData);
        let mut cookie = MTA_USAGE
            .lock()
            .map_err(|_| "Windows host MTA lifetime lock is poisoned".to_owned())?;
        if cookie.is_none() {
            // This reference outlives all per-call guards. On failure the guard
            // still balances RoInitialize, and a later call can retry retention.
            *cookie = Some(unsafe { CoIncrementMTAUsage() }.map_err(display_error)?.0 as usize);
        }
        Ok(guard)
    }
}

impl Drop for WinRtGuard {
    fn drop(&mut self) {
        unsafe { RoUninitialize() };
    }
}

// Libtest workers can exit between WinRT calls. Use the same process MTA
// lifetime as the host so cached factories stay valid across test threads.
#[cfg(test)]
pub(super) fn enter_test_winrt() -> impl Drop {
    WinRtGuard::enter().expect("initialize WinRT for Windows VPN test")
}

/// Executes a packaged Windows host request. The returned string must be
/// released with `VoleFree` from the same DLL.
///
/// # Safety
/// `request_json` must be null or point to readable storage containing a NUL
/// terminator within `MAX_START_REQUEST_BYTES + 1` bytes.
#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub unsafe extern "C" fn VoleWindowsVpnInvoke(request_json: *const c_char) -> *mut c_char {
    let response = match catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: the caller contract is documented above and the scan is bounded.
        unsafe { read_request(request_json) }.and_then(invoke_bytes)
    })) {
        Ok(Ok(data)) => success(data),
        Ok(Err(error)) => failure(&error),
        Err(_) => failure("panic contained at Windows host boundary"),
    };
    CString::new(response).map_or(ptr::null_mut(), CString::into_raw)
}

fn check_start_envelope(payload: &RawValue) -> Result<(), String> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct StartEnvelope<'a> {
        #[serde(borrow)]
        config_yaml: Option<&'a RawValue>,
        #[serde(default, borrow, deserialize_with = "crate::invoke::http::present")]
        http_config_yaml: Option<&'a RawValue>,
        #[serde(default, borrow, deserialize_with = "crate::invoke::http::present")]
        http_config_yamls: Option<&'a RawValue>,
        #[serde(default, borrow, deserialize_with = "crate::invoke::http::present")]
        http_plugins: Option<&'a RawValue>,
        #[serde(borrow)]
        http_context: Option<&'a RawValue>,
        #[serde(borrow)]
        runtime_overrides: Option<&'a RawValue>,
        #[serde(borrow)]
        session_backend: Option<&'a RawValue>,
    }

    let input: StartEnvelope<'_> = serde_json::from_str(payload.get())
        .map_err(|_| "invalid Windows host payload".to_owned())?;
    if let Some(raw) = input.config_yaml
        && raw.get().len() > MAX_CONFIG_BYTES * 6 + 2
    {
        return Err("Windows host configYaml exceeds limit".to_owned());
    }
    check_document_values(input.http_config_yaml, input.http_config_yamls)
        .map_err(|error| error.message)?;
    if let Some(plugins) = input.http_plugins {
        if input.http_config_yaml.is_some() || input.http_config_yamls.is_some() {
            return Err(plugin_conflict().message);
        }
        check_managed_values(plugins).map_err(|error| error.message)?;
    }
    if let Some(raw) = input.http_context
        && raw.get().len()
            > MAX_ERROR_BYTES * 2 + crate::http_processing::private_context::MAX_CA_INPUT
    {
        return Err("HTTP context exceeds input limit".to_owned());
    }
    if let Some(raw) = input.runtime_overrides
        && raw.get().len() > MAX_RUNTIME_OVERRIDES_RAW_BYTES
    {
        return Err("runtimeOverrides exceeds size limit".to_owned());
    }
    if let Some(raw) = input.session_backend
        && raw.get().len() > MAX_SESSION_BACKEND_RAW_BYTES
    {
        return Err("sessionBackend exceeds size limit".to_owned());
    }
    Ok(())
}

fn invoke_bytes(request: &[u8]) -> Result<Value, String> {
    let envelope: RawBridgeRequest<'_> =
        serde_json::from_slice(request).map_err(|_| "invalid Windows host request".to_owned())?;
    if envelope.bridge_version != BRIDGE_VERSION {
        return Err("unsupported Windows bridge version".to_owned());
    }
    if envelope.method != "startVpn" && request.len() > MAX_CONTROL_REQUEST_BYTES {
        return Err("Windows host control request exceeds 64 KiB".to_owned());
    }
    if envelope.method == "startVpn" {
        check_start_envelope(envelope.payload)?;
    }
    let _command = match COMMAND.try_lock() {
        Ok(command) => command,
        Err(TryLockError::WouldBlock) => return Err("Windows host operation is busy".to_owned()),
        Err(TryLockError::Poisoned(_)) => {
            return Err("Windows host operation lock is poisoned".to_owned());
        }
    };
    let _winrt = WinRtGuard::enter()?;
    match envelope.method.as_str() {
        "getEnvironment" => {
            decode_raw_payload::<EmptyPayload>(envelope.payload)?;
            get_environment()
        }
        "getVpnStatus" => get_vpn_status(decode_raw_payload(envelope.payload)?),
        "startVpn" => start_vpn(decode_raw_start_payload(envelope.payload)?),
        "stopVpn" => stop_vpn(decode_raw_payload(envelope.payload)?),
        "getStartupTaskStatus" => {
            decode_raw_payload::<EmptyPayload>(envelope.payload)?;
            get_startup_task_status()
        }
        "setStartupTaskEnabled" => set_startup_task_enabled(decode_raw_payload(envelope.payload)?),
        _ => Err("unknown Windows bridge method".to_owned()),
    }
}

fn get_environment() -> Result<Value, String> {
    let environment = package_environment()?;
    Ok(json!({
        "packageFamilyName": environment.family_name,
        "packageLocalDataDir": environment.local_folder.to_string_lossy(),
    }))
}

fn get_vpn_status(payload: ProfilePayload) -> Result<Value, String> {
    let environment = package_environment()?;
    let agent = VpnManagementAgent::new().map_err(display_error)?;
    let profile = find_profile(&agent, &environment.family_name, &payload.profile_name.0)?;
    profile_status_data(Some(&environment.local_folder), profile.as_ref())
}

fn start_vpn(payload: StartPayload) -> Result<Value, String> {
    let StartPayload {
        profile_name,
        config_yaml,
        http_config_yaml,
        http_config_yamls,
        http_plugins,
        http_context,
        runtime_overrides,
        network_settings,
        policy,
        session_backend,
        #[cfg(all(feature = "interop-test", feature = "interop-test-hy2-hop"))]
        hy2_hop_witness,
    } = payload;
    let runtime_overrides = runtime_overrides.filter(|overrides| !overrides.is_empty());
    validate_windows_runtime_overrides(runtime_overrides.as_ref()).map_err(display_error)?;
    let config =
        Config::parse_yaml_with_overrides(config_yaml.as_bytes(), None, runtime_overrides.as_ref())
            .map_err(|_| "invalid Vole configuration".to_owned())?;
    if !config.tun.enable {
        return Err("Windows VPN configuration must enable TUN".to_owned());
    }
    validate_packet_channel_config(&config.tun).map_err(display_error)?;
    policy
        .validate_for(
            config.ipv6,
            network_settings.ipv4_address(),
            network_settings.dns_ipv4_address(),
            network_settings.dns_ipv6_address(),
        )
        .map_err(str::to_owned)?;
    super::vpn::validate_route_policy(&config.tun, config.ipv6, &network_settings, &policy)
        .map_err(display_error)?;
    #[cfg(all(feature = "interop-test", feature = "interop-test-hy2-hop"))]
    if let Some(witness) = &hy2_hop_witness {
        let egress = policy
            .test_ipv4_egress()
            .filter(|egress| egress.capture_only_destinations && session_backend.is_none())
            .ok_or_else(|| "Windows HY2 witness requires an isolated VPN session".to_owned())?;
        witness
            .validate_inputs(&config, &egress.destinations)
            .map_err(|error| error.to_string())?;
    }

    let environment = package_environment()?;
    let agent = VpnManagementAgent::new().map_err(display_error)?;
    let existing = find_profile(&agent, &environment.family_name, &profile_name.0)?;
    if let Some(existing) = &existing {
        match existing.status {
            VpnManagementConnectionStatus::Connected
            | VpnManagementConnectionStatus::Disconnected => {}
            VpnManagementConnectionStatus::Connecting
            | VpnManagementConnectionStatus::Disconnecting => {
                return Err("Windows VPN profile is busy".to_owned());
            }
            _ => return Err("unknown Windows VPN profile status".to_owned()),
        }
    }
    let raw_documents =
        document_inputs(http_config_yaml, http_config_yamls).map_err(|error| error.message)?;
    let http_documents = match (raw_documents, http_plugins) {
        (Some(_), Some(_)) => return Err(plugin_conflict().message),
        (None, Some(plugins)) if !plugins.is_empty() => {
            Some(HttpSessionDocuments::Managed(plugins))
        }
        (Some(documents), None) if !documents.is_empty() => {
            Some(HttpSessionDocuments::Raw(documents))
        }
        _ => None,
    };
    let (settings, mut ca) = match (&http_documents, http_context) {
        (Some(_), context) => context.unwrap_or_default().into_settings(),
        (None, Some(_)) => return Err("httpContext requires at least one HTTP plugin".to_owned()),
        (None, None) => Default::default(),
    };
    let candidate = match &http_documents {
        Some(HttpSessionDocuments::Raw(documents)) => {
            candidate(documents).map_err(|error| error.message)?
        }
        Some(HttpSessionDocuments::Managed(plugins)) => {
            candidate_managed(plugins).map_err(|error| error.message)?
        }
        None => None,
    };
    if let Some(candidate) = &candidate {
        if !candidate
            .requires_ca(&settings)
            .map_err(|_| "invalid HTTP settings".to_owned())?
        {
            ca = None;
        }
        candidate
            .bind_settings(&settings, ca.as_ref())
            .map_err(|_| "invalid HTTP settings or private CA".to_owned())?;
    }
    let http = match (candidate, http_documents) {
        (Some(_), Some(documents)) => Some(HttpSessionInput {
            documents,
            settings,
            ca: ca.as_ref(),
            package_family: &environment.family_name,
        }),
        _ => None,
    };
    let snapshot = SessionReference::publish(
        &environment.local_folder,
        &environment.installed_folder,
        config_yaml,
        runtime_overrides,
        session_backend,
        http,
        #[cfg(all(feature = "interop-test", feature = "interop-test-hy2-hop"))]
        hy2_hop_witness,
    )
    .map_err(display_error)?;
    let profile_configuration =
        WindowsProfileConfiguration::new(&snapshot, config.ipv6, network_settings, policy);
    let profile_configuration_json = profile_configuration.to_json().map_err(display_error)?;
    let always_on = profile_configuration.policy().always_on();
    let token = snapshot.token();

    if let Some(existing) = &existing {
        match existing.status {
            VpnManagementConnectionStatus::Connected => {
                let current = existing
                    .profile
                    .CustomConfiguration()
                    .map_err(display_error)?
                    .to_string();
                if current == profile_configuration_json
                    && existing.profile.AlwaysOn().map_err(display_error)? == always_on
                {
                    return profile_status_data(Some(&environment.local_folder), Some(existing));
                }
                return Err("Windows VPN is connected with different session settings".to_owned());
            }
            VpnManagementConnectionStatus::Connecting
            | VpnManagementConnectionStatus::Disconnecting => {
                return Err("Windows VPN profile is busy".to_owned());
            }
            VpnManagementConnectionStatus::Disconnected => {}
            _ => return Err("unknown Windows VPN profile status".to_owned()),
        }
    }

    let previous = existing
        .as_ref()
        .and_then(|existing| existing.profile.CustomConfiguration().ok())
        .and_then(|value| WindowsProfileConfiguration::parse(&value.to_string()).ok())
        .and_then(|configuration| configuration.session_reference().ok());
    let profile = existing
        .as_ref()
        .map_or_else(VpnPlugInProfile::new, |existing| {
            Ok(existing.profile.clone())
        })
        .map_err(display_error)?;
    configure_profile(
        &profile,
        &environment.family_name,
        &profile_name.0,
        &profile_configuration_json,
        always_on,
    )?;
    let status = if existing.is_some() {
        agent
            .UpdateProfileFromObjectAsync(&profile)
            .and_then(|operation| operation.join())
            .map_err(display_error)?
    } else {
        agent
            .AddProfileFromObjectAsync(&profile)
            .and_then(|operation| operation.join())
            .map_err(display_error)?
    };
    require_management_ok(status, "save Windows VPN profile")?;
    _ = snapshot.prune(&environment.local_folder, previous.as_ref());

    recovery::prepare(
        &environment.local_folder,
        &profile_name.0,
        &profile_configuration,
        config.tun.auto_detect_interface,
    )?;

    let status = agent
        .ConnectProfileAsync(&profile)
        .and_then(|operation| operation.join())
        .map_err(display_error)?;
    if status != VpnManagementErrorStatus::Ok
        && status != VpnManagementErrorStatus::AlreadyConnected
    {
        return Err(format!("connect Windows VPN returned status {}", status.0));
    }
    let receipt = runtime_state::read(&environment.local_folder)
        .ok()
        .flatten()
        .filter(|receipt| {
            receipt.snapshot_token == token && receipt.phase == RuntimePhase::Running
        });
    Ok(json!({
        "status": "connected",
        "snapshotToken": token,
        "controllerHttp": receipt.as_ref().and_then(|item| item.controller_http.as_deref()),
        "configDigest": receipt.as_ref().and_then(|item| item.config_digest.as_deref()),
        "physicalEgress": receipt.as_ref().and_then(|item| item.physical_egress.as_ref()),
        "cleanedUp": false,
    }))
}

fn stop_vpn(payload: ProfilePayload) -> Result<Value, String> {
    let environment = package_environment()?;
    // Always submit the system disconnect, even if a package-storage error
    // prevented us from recording cancellation of an outstanding activation.
    let cancellation = recovery::cancel(&environment.local_folder, &payload.profile_name.0);
    let agent = VpnManagementAgent::new().map_err(display_error)?;
    let Some(profile) = find_profile(&agent, &environment.family_name, &payload.profile_name.0)?
    else {
        cancellation?;
        return Ok(json!({
            "status": "disconnected",
            "snapshotToken": null,
            "controllerHttp": null,
            "configDigest": null,
            "physicalEgress": null,
            "cleanedUp": true,
        }));
    };
    let previous_token = profile
        .profile
        .CustomConfiguration()
        .ok()
        .and_then(|value| WindowsProfileConfiguration::parse(&value.to_string()).ok())
        .map(|configuration| configuration.snapshot_token().to_owned());
    if profile.status == VpnManagementConnectionStatus::Disconnected {
        cancellation?;
        let cleaned_up = wait_for_cleanup_receipt(
            &environment.local_folder,
            previous_token.as_deref(),
            Instant::now() + STOP_CLEANUP_WAIT_TIMEOUT,
        );
        return Ok(json!({
            "status": "disconnected",
            "snapshotToken": previous_token,
            "controllerHttp": null,
            "configDigest": null,
            "physicalEgress": null,
            "cleanedUp": cleaned_up,
        }));
    }
    let status = agent
        .DisconnectProfileAsync(&profile.profile)
        .and_then(|operation| operation.join())
        .map_err(display_error)?;
    if !matches!(
        status,
        VpnManagementErrorStatus::Ok
            | VpnManagementErrorStatus::AlreadyDisconnecting
            | VpnManagementErrorStatus::CannotFindProfile
            | VpnManagementErrorStatus::NoConnection
    ) {
        return Err(format!(
            "disconnect Windows VPN returned status {}",
            status.0
        ));
    }
    cancellation?;
    let (final_status, cleaned_up) = wait_for_stop_cleanup(
        &agent,
        &environment.family_name,
        &payload.profile_name.0,
        &environment.local_folder,
        previous_token.as_deref(),
        status == VpnManagementErrorStatus::AlreadyDisconnecting,
    );
    Ok(json!({
        "status": final_status,
        "snapshotToken": previous_token,
        "controllerHttp": null,
        "configDigest": null,
        "physicalEgress": null,
        "cleanedUp": cleaned_up,
    }))
}

fn wait_for_stop_cleanup(
    agent: &VpnManagementAgent,
    family_name: &str,
    profile_name: &str,
    local_folder: &Path,
    token: Option<&str>,
    already_disconnecting: bool,
) -> (&'static str, bool) {
    let deadline = Instant::now() + STOP_CLEANUP_WAIT_TIMEOUT;
    let mut last_status = if already_disconnecting {
        "disconnecting"
    } else {
        "disconnected"
    };
    loop {
        if let Ok(found) = find_profile(agent, family_name, profile_name) {
            last_status = match found.as_ref().map(|item| item.status) {
                None | Some(VpnManagementConnectionStatus::Disconnected) => "disconnected",
                Some(VpnManagementConnectionStatus::Disconnecting) => "disconnecting",
                Some(VpnManagementConnectionStatus::Connected) => "connected",
                Some(VpnManagementConnectionStatus::Connecting) => "connecting",
                Some(_) => "disconnecting",
            };
        }
        if last_status == "disconnected" {
            let cleaned = match runtime_state::read(local_folder) {
                Ok(Some(receipt)) if token == Some(receipt.snapshot_token.as_str()) => {
                    receipt.cleaned_up
                }
                Ok(_) => true,
                Err(_) => false,
            };
            if cleaned {
                return ("disconnected", true);
            }
        }
        if Instant::now() >= deadline {
            return (last_status, false);
        }
        thread::sleep(STOP_CLEANUP_POLL_INTERVAL);
    }
}

fn wait_for_cleanup_receipt(local_folder: &Path, token: Option<&str>, deadline: Instant) -> bool {
    loop {
        let cleaned = match runtime_state::read(local_folder) {
            Ok(Some(receipt)) if token == Some(receipt.snapshot_token.as_str()) => {
                receipt.cleaned_up
            }
            Ok(_) => true,
            Err(_) => false,
        };
        if cleaned {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(STOP_CLEANUP_POLL_INTERVAL);
    }
}

fn get_startup_task_status() -> Result<Value, String> {
    let task = startup_task()?;
    Ok(startup_task_data(task.State().map_err(display_error)?))
}

fn set_startup_task_enabled(payload: SetStartupTaskPayload) -> Result<Value, String> {
    let task = startup_task()?;
    let state = if payload.enabled {
        match task.State().map_err(display_error)? {
            StartupTaskState::Disabled => task
                .RequestEnableAsync()
                .and_then(|operation| operation.join())
                .map_err(display_error)?,
            state => state,
        }
    } else {
        let state = task.State().map_err(display_error)?;
        if state != StartupTaskState::DisabledByPolicy {
            task.Disable().map_err(display_error)?;
            task.State().map_err(display_error)?
        } else {
            state
        }
    };
    Ok(startup_task_data(state))
}

fn package_environment() -> Result<PackageEnvironment, String> {
    let package =
        Package::Current().map_err(|_| "Windows package identity is required".to_owned())?;
    let installed_folder = package
        .InstalledLocation()
        .and_then(|folder| folder.Path())
        .map_err(display_error)?;
    let family_name = package
        .Id()
        .and_then(|id| id.FamilyName())
        .map_err(display_error)?
        .to_string();
    let local_folder = ApplicationData::Current()
        .and_then(|data| data.LocalFolder())
        .and_then(|folder| folder.Path())
        .map_err(display_error)?;
    Ok(PackageEnvironment {
        family_name,
        local_folder: PathBuf::from(local_folder.to_string()),
        installed_folder: PathBuf::from(installed_folder.to_string()),
    })
}

fn find_profile(
    agent: &VpnManagementAgent,
    family_name: &str,
    profile_name: &str,
) -> Result<Option<ProfileMatch>, String> {
    let profiles = agent
        .GetProfilesAsync()
        .and_then(|operation| operation.join())
        .map_err(display_error)?;
    select_profile(&profiles, family_name, profile_name)
}

fn select_profile(
    profiles: &windows_collections::IVectorView<IVpnProfile>,
    family_name: &str,
    profile_name: &str,
) -> Result<Option<ProfileMatch>, String> {
    let mut found = None;
    for index in 0..profiles.Size().map_err(display_error)? {
        let profile: IVpnProfile = profiles.GetAt(index).map_err(display_error)?;
        let Some(plugin) = plugin_profile(profile.cast())? else {
            continue;
        };
        if plugin.VpnPluginPackageFamilyName().map_err(display_error)? != family_name {
            continue;
        }
        let status = plugin.ConnectionStatus().map_err(display_error)?;
        if !matches_profile_name(
            profile_name,
            &plugin.ProfileName().map_err(display_error)?.to_string(),
            status,
        )? {
            continue;
        }
        if found.is_some() {
            return Err(
                "multiple package-owned Windows VPN profiles match the requested name".to_owned(),
            );
        }
        found = Some(ProfileMatch {
            profile: plugin,
            status,
        });
    }
    Ok(found)
}

/// Only called for profiles whose package family has already been verified.
fn matches_profile_name(
    requested: &str,
    actual: &str,
    status: VpnManagementConnectionStatus,
) -> Result<bool, String> {
    if actual == requested {
        return Ok(true);
    }
    if status != VpnManagementConnectionStatus::Disconnected {
        return Err("another package-owned Windows VPN profile is active".to_owned());
    }
    Ok(false)
}

fn plugin_profile(
    cast: WindowsResult<VpnPlugInProfile>,
) -> Result<Option<VpnPlugInProfile>, String> {
    match cast {
        Ok(plugin) => Ok(Some(plugin)),
        Err(error) if error.code() == E_NOINTERFACE => Ok(None),
        Err(error) => Err(display_error(error)),
    }
}

fn configure_profile(
    profile: &VpnPlugInProfile,
    family_name: &str,
    profile_name: &str,
    profile_configuration: &str,
    always_on: bool,
) -> Result<(), String> {
    profile
        .SetProfileName(&profile_name.into())
        .and_then(|()| profile.SetVpnPluginPackageFamilyName(&family_name.into()))
        .and_then(|()| profile.SetCustomConfiguration(&profile_configuration.into()))
        .and_then(|()| profile.SetAlwaysOn(always_on))
        .map_err(display_error)?;
    let servers = profile.ServerUris().map_err(display_error)?;
    servers.Clear().map_err(display_error)?;
    servers
        .Append(&Uri::CreateUri(&"https://192.0.2.1".into()).map_err(display_error)?)
        .map_err(display_error)
}

fn profile_status_data(
    local_folder: Option<&Path>,
    profile: Option<&ProfileMatch>,
) -> Result<Value, String> {
    let Some(profile) = profile else {
        return Ok(json!({
            "status": "disconnected",
            "snapshotToken": null,
            "controllerHttp": null,
            "configDigest": null,
            "physicalEgress": null,
            "cleanedUp": true,
        }));
    };
    let status = match profile.status {
        VpnManagementConnectionStatus::Disconnected => "disconnected",
        VpnManagementConnectionStatus::Disconnecting => "disconnecting",
        VpnManagementConnectionStatus::Connected => "connected",
        VpnManagementConnectionStatus::Connecting => "connecting",
        _ => return Err("unknown Windows VPN profile status".to_owned()),
    };
    let profile_configuration = profile
        .profile
        .CustomConfiguration()
        .map_err(display_error)?
        .to_string();
    let token = WindowsProfileConfiguration::parse(&profile_configuration)
        .ok()
        .map(|configuration| configuration.snapshot_token().to_owned());
    if status != "disconnected" && token.is_none() {
        return Err("active Windows VPN profile has invalid configuration".to_owned());
    }
    let receipt = local_folder
        .and_then(|folder| runtime_state::read(folder).ok().flatten())
        .filter(|receipt| token.as_deref() == Some(receipt.snapshot_token.as_str()));
    let active_receipt = (status == "connected")
        .then_some(receipt.as_ref())
        .flatten()
        .filter(|receipt| receipt.phase == RuntimePhase::Running);
    let cleaned_up = match status {
        "disconnected" => receipt.as_ref().is_none_or(|receipt| receipt.cleaned_up),
        _ => false,
    };
    Ok(json!({
        "status": status,
        "snapshotToken": token,
        "controllerHttp": active_receipt.and_then(|item| item.controller_http.as_deref()),
        "configDigest": active_receipt.and_then(|item| item.config_digest.as_deref()),
        "physicalEgress": active_receipt.and_then(|item| item.physical_egress.as_ref()),
        "cleanedUp": cleaned_up,
    }))
}

fn startup_task() -> Result<StartupTask, String> {
    StartupTask::GetAsync(&STARTUP_TASK_ID.into())
        .and_then(|operation| operation.join())
        .map_err(display_error)
}

fn startup_task_data(state: StartupTaskState) -> Value {
    let state = match state {
        StartupTaskState::Enabled | StartupTaskState::EnabledByPolicy => "enabled",
        StartupTaskState::Disabled => "disabled",
        StartupTaskState::DisabledByUser => "requiresApproval",
        StartupTaskState::DisabledByPolicy => "unavailable",
        _ => "unavailable",
    };
    json!({"state": state})
}

fn require_management_ok(status: VpnManagementErrorStatus, operation: &str) -> Result<(), String> {
    if status == VpnManagementErrorStatus::Ok {
        Ok(())
    } else {
        Err(format!("{operation} returned status {}", status.0))
    }
}

fn decode_raw_payload<T: for<'de> Deserialize<'de>>(payload: &RawValue) -> Result<T, String> {
    serde_json::from_str(payload.get()).map_err(|_| "invalid Windows host payload".to_owned())
}

fn validate_start_payload(payload: StartPayload) -> Result<StartPayload, String> {
    #[cfg(all(feature = "interop-test", feature = "interop-test-hy2-hop"))]
    if payload.hy2_hop_witness.is_some()
        && payload
            .policy
            .test_ipv4_egress()
            .is_some_and(|test| test.tun_capture_aliases().is_some())
    {
        return Err("Windows HY2 witness cannot use test TUN capture aliases".to_owned());
    }
    Ok(payload)
}

fn decode_raw_start_payload(payload: &RawValue) -> Result<StartPayload, String> {
    validate_start_payload(decode_raw_payload(payload)?)
}

#[cfg(test)]
fn decode_payload<T: for<'de> Deserialize<'de>>(payload: Value) -> Result<T, String> {
    serde_json::from_value(payload).map_err(|_| "invalid Windows host payload".to_owned())
}

#[cfg(test)]
#[cfg(all(feature = "interop-test", feature = "interop-test-hy2-hop"))]
fn decode_start_payload(payload: Value) -> Result<StartPayload, String> {
    validate_start_payload(decode_payload(payload)?)
}

unsafe fn read_request<'a>(request: *const c_char) -> Result<&'a [u8], String> {
    if request.is_null() {
        return Err("Windows host request is null".to_owned());
    }
    // SAFETY: the caller guarantees readable storage; strnlen bounds the scan.
    let length = unsafe { libc::strnlen(request, MAX_START_REQUEST_BYTES + 1) };
    if length > MAX_START_REQUEST_BYTES {
        return Err("Windows host request exceeds size limit or is not NUL-terminated".to_owned());
    }
    // SAFETY: strnlen found a terminator within the caller-provided storage.
    Ok(unsafe { std::slice::from_raw_parts(request.cast::<u8>(), length) })
}

fn success(data: Value) -> String {
    json!({"success": true, "data": data, "error": ""}).to_string()
}

fn failure(message: &str) -> String {
    let mut message = message.to_owned();
    if message.len() > MAX_ERROR_BYTES {
        let mut end = MAX_ERROR_BYTES;
        while !message.is_char_boundary(end) {
            end -= 1;
        }
        message.truncate(end);
    }
    json!({"success": false, "data": null, "error": message}).to_string()
}

fn display_error(error: impl std::fmt::Display) -> String {
    error.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn invoke(request: &str) -> Value {
        match invoke_bytes(request.as_bytes()) {
            Ok(data) => serde_json::from_str(&success(data)).unwrap(),
            Err(error) => serde_json::from_str(&failure(&error)).unwrap(),
        }
    }

    fn default_policy() -> Value {
        json!({
            "alwaysOn": false,
            "allowLocalNetwork": true,
            "excludedCidrs": []
        })
    }

    #[test]
    fn rejects_obsolete_bridge_versions_before_touching_winrt() {
        assert_eq!(
            invoke(r#"{"bridgeVersion":2,"method":"getEnvironment","payload":{}}"#),
            json!({
                "success": false,
                "data": null,
                "error": "unsupported Windows bridge version"
            })
        );
    }

    fn start_payload() -> Value {
        json!({
            "configYaml": "tun:\n  enable: true\n",
            "networkSettings": {
                "ipv4Address": "192.168.8.1",
                "ipv6Address": "fd00:8::2",
                "dnsIpv4Address": "223.5.5.5",
                "dnsIpv6Address": "2400:3200::1"
            },
            "policy": default_policy()
        })
    }

    #[cfg(all(feature = "interop-test", feature = "interop-test-hy2-hop"))]
    #[test]
    fn start_payload_keeps_hy2_witness_and_capture_aliases_separate() {
        let mut input = start_payload();
        input["networkSettings"]["dnsIpv4Address"] = json!("198.19.254.2");
        input["policy"]["allowLocalNetwork"] = json!(false);
        input["policy"]["testIpv4Egress"] = json!({
            "adapterId": "c2afe445-9ed9-423d-8c29-6b2cd49691d2",
            "destinations": ["10.200.0.10", "10.200.0.11", "10.200.0.12"],
            "captureOnlyDestinations": true,
            "tunCaptureAliases": ["198.19.254.4", "198.19.254.5"]
        });
        assert!(decode_start_payload(input.clone()).is_ok());

        input["hy2HopWitness"] = json!({
            "runID": "0123456789abcdef0123456789abcdef",
            "windowID": "w0123456789abcdef0123456789abcdef",
            "acceptanceWindowID": "hy2-hop-fixture::mode-a",
            "profileID": "hy2-hop-fixture",
            "processingMode": "mode-a"
        });
        assert_eq!(
            decode_start_payload(input.clone()).err().as_deref(),
            Some("Windows HY2 witness cannot use test TUN capture aliases")
        );

        assert!(
            input["policy"]["testIpv4Egress"]
                .as_object_mut()
                .unwrap()
                .remove("tunCaptureAliases")
                .is_some()
        );
        assert!(decode_start_payload(input).is_ok());
    }

    #[test]
    fn profile_payload_defaults_and_custom_names_are_shared_by_lifecycle_commands() {
        let status_or_stop: ProfilePayload = decode_payload(json!({})).unwrap();
        let start: StartPayload = decode_payload(start_payload()).unwrap();
        assert_eq!(status_or_stop.profile_name.0, "Vole");
        assert_eq!(start.profile_name.0, "Vole");

        for name in [
            "Example VPN".to_owned(),
            "示例 VPN".to_owned(),
            "v".repeat(256),
            "名".repeat(85),
        ] {
            let status_or_stop: ProfilePayload =
                decode_payload(json!({"profileName": name})).unwrap();
            let mut input = start_payload();
            input["profileName"] = json!(name);
            let start: StartPayload = decode_payload(input).unwrap();
            assert_eq!(status_or_stop.profile_name.0, name);
            assert_eq!(start.profile_name.0, name);
        }
    }

    #[test]
    fn profile_payload_rejects_invalid_names_without_echoing_input() {
        for name in [
            Value::Null,
            json!(false),
            json!(123),
            json!([]),
            json!({}),
            json!(""),
            json!(" "),
            json!(" Example VPN"),
            json!("Example VPN\u{3000}"),
            json!("Example\nVPN"),
            json!("Example\0VPN"),
            json!("Example\u{007f}VPN"),
            json!("v".repeat(257)),
            json!("名".repeat(86)),
        ] {
            let status_or_stop = decode_payload::<ProfilePayload>(json!({"profileName": name}));
            let mut input = start_payload();
            input["profileName"] = name;
            let start = decode_payload::<StartPayload>(input);
            assert_eq!(
                status_or_stop.err().as_deref(),
                Some("invalid Windows host payload")
            );
            assert_eq!(start.err().as_deref(), Some("invalid Windows host payload"));
        }
    }

    #[test]
    fn profile_payload_keeps_unknown_fields_and_unrelated_methods_strict() {
        assert!(
            decode_payload::<ProfilePayload>(json!({
                "profileName": "Example VPN", "unknown": true
            }))
            .is_err()
        );
        let mut input = start_payload();
        input["profileName"] = json!("Example VPN");
        input["unknown"] = json!(true);
        assert!(decode_payload::<StartPayload>(input).is_err());
        assert!(decode_payload::<EmptyPayload>(json!({"profileName": "Example VPN"})).is_err());
        assert!(
            decode_payload::<SetStartupTaskPayload>(json!({
                "enabled": true, "profileName": "Example VPN"
            }))
            .is_err()
        );
    }

    #[test]
    fn profile_lookup_matches_names_exactly_and_preserves_the_single_session_guard() {
        for status in [
            VpnManagementConnectionStatus::Disconnected,
            VpnManagementConnectionStatus::Connecting,
            VpnManagementConnectionStatus::Connected,
            VpnManagementConnectionStatus::Disconnecting,
        ] {
            assert!(matches_profile_name("Example VPN", "Example VPN", status).unwrap());
            for other in ["Vole", "example vpn", "Other VPN"] {
                let result = matches_profile_name("Example VPN", other, status);
                if status == VpnManagementConnectionStatus::Disconnected {
                    assert!(!result.unwrap());
                } else {
                    assert_eq!(
                        result.unwrap_err(),
                        "another package-owned Windows VPN profile is active"
                    );
                }
            }
        }
        assert!(
            !matches_profile_name(
                "Café",
                "Cafe\u{0301}",
                VpnManagementConnectionStatus::Disconnected
            )
            .unwrap()
        );
    }

    #[test]
    fn start_payload_accepts_only_strict_external_network_settings() {
        let payload: StartPayload = decode_payload(json!({
            "configYaml": "tun:\n  enable: true\n",
            "networkSettings": {
                "ipv4Address": "192.168.8.1",
                "ipv6Address": "fd00:8::2",
                "dnsIpv4Address": "223.5.5.5",
                "dnsIpv6Address": "2400:3200::1"
            },
            "policy": default_policy()
        }))
        .unwrap();
        assert_eq!(
            payload.network_settings.ipv4_address().to_string(),
            "192.168.8.1"
        );
        assert_eq!(
            payload.network_settings.dns_ipv4_address().to_string(),
            "223.5.5.5"
        );

        assert!(
            decode_payload::<StartPayload>(json!({
                "configYaml": "tun:\n  enable: true\n",
                "policy": default_policy()
            }))
            .is_err()
        );
        assert!(
            decode_payload::<StartPayload>(json!({
                "configYaml": "tun:\n  enable: true\n",
                "networkSettings": {
                    "ipv4Address": "192.168.8.1",
                    "ipv6Address": "fd00:8::2",
                    "dnsIpv4Address": "192.168.8.1",
                    "dnsIpv6Address": "2400:3200::1"
                },
                "policy": default_policy()
            }))
            .is_err()
        );
    }

    #[test]
    fn start_payload_requires_global_vpn_policy() {
        let network_settings = json!({
            "ipv4Address": "192.168.8.1",
            "ipv6Address": "fd00:8::2",
            "dnsIpv4Address": "223.5.5.5",
            "dnsIpv6Address": "2400:3200::1"
        });
        assert!(
            decode_payload::<StartPayload>(json!({
                "configYaml": "tun:\n  enable: true\n",
                "networkSettings": network_settings.clone(),
                "policy": {
                    "alwaysOn": false,
                    "allowLocalNetwork": true,
                    "excludedCidrs": []
                }
            }))
            .is_ok()
        );
        assert!(
            decode_payload::<StartPayload>(json!({
                "configYaml": "tun:\n  enable: true\n",
                "networkSettings": network_settings
            }))
            .is_err()
        );
    }

    #[test]
    fn start_payload_accepts_only_process_fields_in_session_backend() {
        let network_settings = json!({
            "ipv4Address": "192.168.8.1",
            "ipv6Address": "fd00:8::2",
            "dnsIpv4Address": "223.5.5.5",
            "dnsIpv6Address": "2400:3200::1"
        });
        let payload: StartPayload = decode_payload(json!({
            "configYaml": "tun:\n  enable: true\n",
            "networkSettings": network_settings.clone(),
            "policy": default_policy(),
            "sessionBackend": {
                "processes": [{
                    "executableRelativePath": "bin\\proxy.exe",
                    "arguments": ["run", "--mode", "vpn"]
                }]
            }
        }))
        .unwrap();
        assert!(payload.session_backend.is_some());
        assert!(
            decode_payload::<StartPayload>(json!({
                "configYaml": "tun:\n  enable: true\n",
                "networkSettings": network_settings.clone(),
                "policy": default_policy(),
                "sessionBackend": null
            }))
            .is_err()
        );

        for field in ["port", "udp", "readiness", "restart"] {
            assert!(
                decode_payload::<StartPayload>(json!({
                    "configYaml": "tun:\n  enable: true\n",
                    "networkSettings": network_settings.clone(),
                    "policy": default_policy(),
                    "sessionBackend": {
                        "processes": [{
                            "executableRelativePath": "bin\\proxy.exe",
                            "arguments": []
                        }],
                        (field): true
                    }
                }))
                .is_err(),
                "accepted {field}"
            );
        }
    }

    #[test]
    fn rejects_unknown_methods_without_exposing_profile_crud() {
        assert_eq!(
            invoke(r#"{"bridgeVersion":3,"method":"deleteProfile","payload":{}}"#),
            json!({
                "success": false,
                "data": null,
                "error": "unknown Windows bridge method"
            })
        );
    }

    #[test]
    fn profile_configuration_applies_always_on_capability() {
        let _winrt = WinRtGuard::enter().unwrap();
        let profile = VpnPlugInProfile::new().unwrap();

        configure_profile(&profile, "example.family", "示例 VPN", "{}", true).unwrap();

        assert_eq!(profile.ProfileName().unwrap(), "示例 VPN");
        assert_eq!(
            profile.VpnPluginPackageFamilyName().unwrap(),
            "example.family"
        );
        assert_eq!(profile.CustomConfiguration().unwrap(), "{}");
        assert!(profile.AlwaysOn().unwrap());
    }

    #[test]
    fn plugin_profile_skips_only_no_interface() {
        use windows::core::Error as WindowsError;

        assert!(
            plugin_profile(Err(WindowsError::from_hresult(E_NOINTERFACE)))
                .unwrap()
                .is_none()
        );
        assert!(
            plugin_profile(Err(WindowsError::from_hresult(
                windows::Win32::Foundation::E_FAIL,
            )))
            .is_err()
        );
    }

    #[test]
    fn bridge_bounds_allow_large_start_configs_and_keep_control_methods_small() {
        let large_control = json!({
            "bridgeVersion": 3,
            "method": "getVpnStatus",
            "payload": {"profileName": "v".repeat(MAX_CONTROL_REQUEST_BYTES + 100)}
        })
        .to_string();
        assert_eq!(
            invoke(&large_control),
            json!({
                "success": false,
                "data": null,
                "error": "Windows host control request exceeds 64 KiB"
            })
        );

        let large_yaml = format!(
            "rules: ['MATCH,DIRECT']\n# {}\n",
            "a".repeat(2 * 1024 * 1024)
        );
        let start_payload_json = json!({
            "configYaml": large_yaml,
            "runtimeOverrides": {
                "mode": "rule",
                "tun": {"enable": true, "mtu": 1400},
                "controller": {"http": "127.0.0.1:0", "secret": "token"}
            },
            "networkSettings": {
                "ipv4Address": "192.168.8.1",
                "ipv6Address": "fd00:8::2",
                "dnsIpv4Address": "223.5.5.5",
                "dnsIpv6Address": "2400:3200::1"
            },
            "policy": default_policy()
        })
        .to_string();
        let raw = serde_json::from_str::<Box<RawValue>>(&start_payload_json).unwrap();
        check_start_envelope(&raw).unwrap();
        let decoded = decode_raw_start_payload(&raw).unwrap();
        assert!(decoded.runtime_overrides.is_some());
    }

    #[test]
    fn start_envelope_rejects_mixed_raw_and_managed_http_plugins() {
        let mixed = json!({
            "configYaml": "tun:\n  enable: true\n",
            "httpConfigYamls": ["targets: []"],
            "httpPlugins": [{
                "id": "p1",
                "yaml": "targets: []",
                "digest": "0".repeat(64)
            }],
            "networkSettings": {
                "ipv4Address": "192.168.8.1",
                "ipv6Address": "fd00:8::2",
                "dnsIpv4Address": "223.5.5.5",
                "dnsIpv6Address": "2400:3200::1"
            },
            "policy": default_policy()
        })
        .to_string();
        let raw = serde_json::from_str::<Box<RawValue>>(&mixed).unwrap();
        assert_eq!(
            check_start_envelope(&raw).unwrap_err(),
            plugin_conflict().message
        );
    }
}
