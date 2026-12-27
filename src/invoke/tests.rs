use std::sync::{Arc, Barrier, Mutex};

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
                let response: Value =
                    serde_json::from_slice(&invoke_bytes(br#"{"method":"version","payload":{}}"#))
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
        serde_json::from_str(unsafe { CStr::from_ptr(null_response) }.to_str().unwrap()).unwrap();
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
    let unrelated =
        json!({"method":"validateConfig","payload":{"configYaml":"updateDnsNetwork".repeat(8192)}})
            .to_string();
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
            MAX_MEASURE_DELAY_PAYLOAD_BYTES + MEASURE_DELAY_ENVELOPE_OVERHEAD <= MAX_INVOKE_BYTES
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
    let final_input = json!({"configYaml": crate::config::yaml::to_string(&candidate).unwrap()});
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
    assert!(err_message.contains(file!()));
    assert_eq!(state(&instance_id)["data"]["state"], "stopped");
    assert_eq!(lock(&registry().platform).tun_owner, None);
    assert_eq!(prepare_private(&instance_id, payload)["success"], true);
    assert_eq!(
        request("stop", Some(&instance_id), json!({}))["success"],
        true
    );
    destroy_instance(&instance_id);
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
    let configured = json!({"configYaml":routing,"httpConfigYaml":plugin,"httpContext":context});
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
        decode_update_input(r#"{"configYaml":"x","httpConfigYamls":["first","second"]}"#).unwrap();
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
