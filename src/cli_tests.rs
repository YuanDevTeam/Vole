use super::*;
fn parse(args: &[&str]) -> Result<Options, CliError> {
    Options::parse(args.iter().map(OsString::from), None, None)
}
#[test]
fn managed_http_file_is_passed_as_path_and_conflicts_with_raw_flags() {
    let options = parse(&[
        "-t",
        "-http-plugins-file",
        "private.json",
        "-http-ca",
        "ca.json",
    ])
    .unwrap();
    let request = request(options);
    assert_eq!(request["payload"]["httpPluginsPath"], "private.json");
    assert_eq!(request["payload"]["httpCaPath"], "ca.json");
    for extra in ["-http-config=raw.yaml", "-http-rewrite=false", "-http-mitm"] {
        assert!(parse(&["-http-plugins-file=private.json", extra]).is_err());
    }
    assert!(parse(&["-http-plugins-file=one", "-http-plugins-file=two"]).is_err());
}
#[test]
fn controller_mark_flag_uses_go_integer_syntax_and_numeric_invoke_metadata() {
    for (input, expected) in [
        ("42", 42),
        ("0x2a", 42),
        ("0o52", 42),
        ("0b10_1010", 42),
        ("052", 42),
        ("0x_2a", 42),
        ("-1", -1),
        ("+0", 0),
    ] {
        let options = Options::parse(
            ["-t".into(), format!("-ext-ctl-routing-mark={input}").into()],
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            request(options)["payload"]["externalControllerRoutingMark"],
            expected
        );
    }
    for invalid in ["08", "1__2", "0x", "9223372036854775808"] {
        assert!(
            Options::parse(
                [
                    "-t".into(),
                    format!("-ext-ctl-routing-mark={invalid}").into()
                ],
                None,
                None
            )
            .is_err()
        );
    }
}
#[test]
fn unix_controller_flag_only_transports_the_explicit_text_value() {
    let options = Options::parse(["-ext-ctl-unix=/run/vole.sock".into()], None, None).unwrap();
    let value = request(options);
    assert_eq!(value["payload"]["externalControllerUnix"], "/run/vole.sock");
    assert!(Options::parse(["-ext-ctl-unix".into()], None, None).is_err());
}

#[test]
fn dns_network_flag_transports_the_file_path_only_for_run_and_validate() {
    for arguments in [
        vec!["-dns-network", "state/dns.json"],
        vec!["-t", "--dns-network=state/dns.json"],
    ] {
        let value = request(parse(&arguments).unwrap());
        assert_eq!(value["payload"]["dnsNetworkPath"], "state/dns.json");
    }
    for action in ["-h", "-v"] {
        assert!(
            request(parse(&["-dns-network=missing", action]).unwrap())["payload"]
                .get("dnsNetworkPath")
                .is_none()
        );
    }
    assert!(parse(&["-dns-network"]).is_err());
}

#[test]
fn supported_go_flag_spellings_and_priority() {
    for value in ["true", "T", "TRUE", "1", "t", "True"] {
        assert_eq!(
            parse(&[&format!("--t={value}")]).unwrap().mode,
            Mode::Validate
        );
    }
    for value in ["false", "F", "FALSE", "0", "f", "False"] {
        assert_eq!(parse(&[&format!("-t={value}")]).unwrap().mode, Mode::Run);
    }
    assert_eq!(parse(&["-t", "-v"]).unwrap().mode, Mode::Version);
    assert_eq!(
        parse(&["-v", "--v=false", "-t"]).unwrap().mode,
        Mode::Validate
    );
    assert_eq!(parse(&["-h", "-unknown"]).unwrap().mode, Mode::Help);
    assert!(parse(&["-unknown", "-h"]).is_err());
    assert_eq!(parse(&["positional", "-v"]).unwrap().mode, Mode::Run);
    assert_eq!(parse(&["--", "-v"]).unwrap().mode, Mode::Run);
}
#[test]
fn requests_preserve_raw_options_and_empty_reset() {
    let req = request(parse(&["--d=relative-data", "-f", "-", "-t"]).unwrap());
    assert_eq!(
        req,
        json!({"method":"foreground","payload":{"action":"validate","dataDir":"relative-data","configPath":"-"}})
    );
    assert_eq!(
        request(parse(&["-d=", "-f="]).unwrap())["payload"]["dataDir"],
        ""
    );
    assert_eq!(
        request(parse(&["-v", "-f", "missing"]).unwrap()),
        json!({"method":"version","payload":{}})
    );
    assert!(
        request(parse(&[]).unwrap())["payload"]
            .get("dataDir")
            .is_none()
    );
}
#[test]
fn invalid_flags_are_redacted() {
    for args in [
        vec!["-password=secret"],
        vec!["-t=secret"],
        vec!["-f"],
        vec!["---f"],
    ] {
        let error = parse(&args).unwrap_err();
        assert!(!error.0.contains("secret"));
    }
}
#[cfg(unix)]
#[test]
fn native_paths_are_transmitted_losslessly() {
    use std::os::unix::ffi::OsStringExt;
    let mut raw = b"-f=".to_vec();
    raw.push(255);
    let options = Options::parse([OsString::from_vec(raw)], None, None).unwrap();
    assert_eq!(
        request(options)["payload"]["configPath"],
        json!({"unixBytes":[255]})
    );
}
#[test]
fn encoded_configuration_and_age_options_only_transport_text() {
    let options = parse(&[
        "-config",
        "c2VjcmV0",
        "--age-secret-key=private-fixture",
        "-t",
    ])
    .unwrap();
    assert!(!format!("{options:?}").contains("private-fixture"));
    assert!(!format!("{options:?}").contains("c2VjcmV0"));
    let value = request(options);
    assert_eq!(value["payload"]["configString"], "c2VjcmV0");
    assert_eq!(value["payload"]["ageSecretKey"], "private-fixture");
    assert_eq!(
        request(parse(&["-config=", "-t"]).unwrap())["payload"]["configString"],
        ""
    );
    assert_eq!(
        request(parse(&["-config=invalid", "-v"]).unwrap()),
        json!({"method":"version","payload":{}})
    );
}
#[test]
fn controller_override_options_only_transport_specific_values() {
    let options = parse(&[
        "-ext-ctl=:9900",
        "--ext-ctl-tls",
        "localhost:9943",
        "-secret",
        "private-token",
        "-t",
    ])
    .unwrap();
    assert!(!format!("{options:?}").contains("private-token"));
    let value = request(options);
    assert_eq!(value["payload"]["externalController"], ":9900");
    assert_eq!(value["payload"]["externalControllerTls"], "localhost:9943");
    assert_eq!(value["payload"]["secret"], "private-token");
    assert_eq!(
        request(parse(&["-secret=", "-t"]).unwrap())["payload"]["secret"],
        ""
    );
}
#[test]
fn result_streams_and_failure_status() {
    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(
        render(
            &json!({"success":true,"data":{"output":"ok","diagnostics":"help"}}),
            &mut out,
            &mut err
        )
        .unwrap(),
        0
    );
    assert_eq!(out, b"ok");
    assert_eq!(err, b"help");
    assert_eq!(
        render(
            &json!({"success":false,"error":"failed"}),
            &mut out,
            &mut err
        )
        .unwrap(),
        1
    );
}

#[test]
fn http_options_transport_ordered_native_paths_and_local_settings() {
    for option in ["-http-config=extra.yaml", "--http-config=extra.yaml"] {
        let value = request(parse(&[option, "-t"]).unwrap());
        assert_eq!(value["payload"]["httpConfigPaths"], json!(["extra.yaml"]));
    }
    let value = request(
        parse(&[
            "-http-config",
            "extra.yaml",
            "-http-config=other.yaml",
            "-http-mitm",
            "-http-mitm-exclude",
            "*.private.example",
            "-http-rewrite=false",
            "-http-ca",
            "private.json",
            "-t",
        ])
        .unwrap(),
    );
    assert_eq!(value["payload"]["httpCaPath"], "private.json");
    assert_eq!(
        value["payload"]["httpConfigPaths"],
        json!(["extra.yaml", "other.yaml"])
    );
    assert_eq!(
        value["payload"]["httpContext"],
        json!({
            "mitmEnabled": true, "excludeDomains": ["*.private.example"],
            "rewriteEnabled": false
        })
    );
    assert!(parse(&["-http-js=false", "-t"]).is_err());
    assert!(parse(&["-http-intercept-only", "-t"]).is_err());
    assert!(parse(&["-http-param=1:tag=1", "-t"]).is_err());
    assert_eq!(
        request(parse(&["-http-config", "extra.yaml", "-v"]).unwrap()),
        json!({"method":"version","payload":{}})
    );
}

#[test]
fn explain_route_cli_evaluates_json_payload_and_rejects_invalid_host() {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = explain_route_cli(
            br#"{"host":"sub.example.com","configYaml":"rules: ['DOMAIN-SUFFIX,example.com,DIRECT','MATCH,REJECT']"}"#.as_slice(),
            &mut out,
            &mut err,
        )
        .unwrap();
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    let parsed: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(parsed["host"], "sub.example.com");
    assert_eq!(parsed["ruleIndex"], 0);
    assert_eq!(parsed["path"], json!(["DIRECT"]));

    out.clear();
    err.clear();
    let bad = explain_route_cli(
        br#"{"host":"127.1","configYaml":"rules: ['MATCH,DIRECT']"}"#.as_slice(),
        &mut out,
        &mut err,
    )
    .unwrap();
    assert_eq!(bad, 1);
    assert!(String::from_utf8_lossy(&err).contains("invalid route lookup host"));
    const {
        assert!(
            vole::invoke::MAX_EXPLAIN_ROUTE_PAYLOAD_BYTES
                >= 6 * 2 * vole::config::MAX_CONFIG_BYTES + 256 * 1024
        );
    }
}

#[test]
fn measure_delay_cli_parses_data_dir_and_rejects_invalid_payloads() {
    assert_eq!(
        parse_measure_delay_data_dir(["-d", "/etc/vole/core"].map(OsString::from).into_iter())
            .unwrap(),
        "/etc/vole/core"
    );
    assert_eq!(
        parse_measure_delay_data_dir(["-d=/etc/vole/core"].map(OsString::from).into_iter())
            .unwrap(),
        "/etc/vole/core"
    );
    assert!(parse_measure_delay_data_dir(std::iter::empty()).is_err());
    assert!(
        parse_measure_delay_data_dir(["-d", "/a", "extra"].map(OsString::from).into_iter())
            .is_err()
    );

    let dir = tempfile::tempdir().unwrap();
    let dir_str = dir.path().to_str().unwrap();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = measure_delay_cli(
        dir_str,
        br#"{"configYamls":[],"timeout":5,"url":"https://www.gstatic.com/generate_204"}"#
            .as_slice(),
        &mut out,
        &mut err,
    )
    .unwrap();
    assert_eq!(code, 1);
    assert!(String::from_utf8_lossy(&err).contains("configYamls"));

    out.clear();
    err.clear();
    let code = measure_delay_cli(
            dir_str,
            br#"{"configYamls":["proxies:\n  - name: bad\n    type: http\n    server: 127.0.0.1\n    port: 1\n"],"timeout":1,"url":"http://127.0.0.1:1/generate_204"}"#
                .as_slice(),
            &mut out,
            &mut err,
        )
        .unwrap();
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    let parsed: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(parsed["results"].as_array().map(Vec::len), Some(1));
    assert_eq!(parsed["results"][0]["success"], Value::Bool(false));
    const {
        assert!(
            vole::invoke::MAX_MEASURE_DELAY_PAYLOAD_BYTES
                >= 6 * 5 * vole::config::MAX_CONFIG_BYTES + 32 * 1024
        );
    }
}

#[test]
fn validate_config_and_test_http_and_generate_ca_cli_subcommands() {
    let _http_lock = TEST_HTTP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let plugin = r#"
name: Example API
mitm:
  - api.example.com:8443
scripts:
  - name: add-header
    match: '^https://api\.example\.com:8443/v1/'
    type: request
    argument: 'tag=stable'
    source: |
      const params = new URLSearchParams($argument);
      const headers = Object.assign({}, $request.headers, {
        "x-tag": params.get("tag") || "",
        "x-js": "ok"
      });
      $done({ headers });
"#;
    let validate_payload = serde_json::to_vec(&json!({
        "configYaml": "rules:\n  - 'MATCH,DIRECT'\n",
        "httpConfigYaml": plugin,
        "httpContext": {"mitmEnabled": true, "rewriteEnabled": true}
    }))
    .unwrap();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = validate_config_cli(validate_payload.as_slice(), &mut out, &mut err).unwrap();
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    let validated: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(validated["httpResourcesValidated"], Value::Bool(true));
    assert_eq!(validated["httpPlugins"][0]["name"], "Example API");
    assert_eq!(
        validated["httpPlugins"][0]["mitmHosts"],
        json!(["api.example.com:8443"])
    );
    assert_eq!(validated["httpPlugins"][0]["scriptCount"], 1);

    out.clear();
    err.clear();
    let test_payload = serde_json::to_vec(&json!({
        "httpConfigYaml": plugin,
        "httpContext": {"mitmEnabled": true, "rewriteEnabled": true},
        "url": "https://api.example.com:8443/v1/items",
        "executeScripts": true,
        "request": {"method": "GET", "headers": []}
    }))
    .unwrap();
    let code = test_http_cli(test_payload.as_slice(), &mut out, &mut err).unwrap();
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    let tested: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(tested["targetEligible"], Value::Bool(true));
    let headers = tested["stages"][0]["headers"].as_array().unwrap();
    assert!(headers.iter().any(|h| h == &json!(["x-tag", "stable"])));
    assert!(headers.iter().any(|h| h == &json!(["x-js", "ok"])));

    out.clear();
    err.clear();
    let ca_payload = br#"{"commonName":"Vole Test CA","validityDays":3650}"#;
    let code = generate_ca_cli(ca_payload.as_slice(), &mut out, &mut err).unwrap();
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    let ca: Value = serde_json::from_slice(&out).unwrap();
    assert!(
        ca["certificatePem"]
            .as_str()
            .unwrap()
            .contains("BEGIN CERTIFICATE")
    );
    assert!(
        ca["privateKeyPem"]
            .as_str()
            .unwrap()
            .contains("BEGIN PRIVATE KEY")
    );
    assert!(!ca["certificateDerBase64"].as_str().unwrap().is_empty());

    out.clear();
    err.clear();
    let bad_ca = br#"{"validityDays":0}"#;
    assert_eq!(
        generate_ca_cli(bad_ca.as_slice(), &mut out, &mut err).unwrap(),
        1
    );
    assert!(String::from_utf8_lossy(&err).contains("validityDays"));
}

#[test]
fn version_cli_outputs_version_and_default_user_agent_json() {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = version_cli(&mut out, &mut err).unwrap();
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    assert!(err.is_empty());
    let parsed: Value = serde_json::from_slice(&out).unwrap();
    let version = env!("CARGO_PKG_VERSION");
    assert_eq!(parsed["version"], version);
    assert_eq!(
        parsed["buildIdentity"],
        format!("Vole;engine=rust;coreVersion={version}")
    );
    assert_eq!(parsed["engine"], "rust");
    assert_eq!(
        parsed["defaultUserAgent"],
        format!("clash.meta/{version} mihomo/{version} vole/{version}")
    );

    let mut flag_out = Vec::new();
    let mut flag_err = Vec::new();
    assert_eq!(
        render(
            &json!({"success": true, "data": parsed}),
            &mut flag_out,
            &mut flag_err
        )
        .unwrap(),
        0
    );
    assert_eq!(
        String::from_utf8(flag_out).unwrap(),
        format!("Vole {version}\nVole;engine=rust;coreVersion={version}\n")
    );
    assert!(flag_err.is_empty());
}

fn run_sub(subcommand: &str, args: &[&str], stdin: &[u8]) -> (u8, Vec<u8>, Vec<u8>) {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = dispatch_subcommand(
        OsStr::new(subcommand),
        args.iter().map(OsString::from).collect(),
        stdin,
        &mut out,
        &mut err,
    )
    .expect("known subcommand")
    .unwrap();
    (code, out, err)
}

#[test]
fn all_subcommands_support_help_flag_and_exit_zero() {
    struct PanicReader;
    impl Read for PanicReader {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            panic!("help must not read stdin");
        }
    }

    let subcommands = [
        "version",
        "validate-config",
        "compose",
        "explain-route",
        "test-http",
        "doctor",
        "generate-ca",
        "generate-age",
        "derive-age",
        "decrypt-age",
        "measure-delay",
    ];
    for subcommand in subcommands {
        for flag in ["-h", "--help"] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = dispatch_subcommand(
                OsStr::new(subcommand),
                vec![OsString::from(flag)],
                PanicReader,
                &mut out,
                &mut err,
            )
            .expect("known subcommand")
            .unwrap();
            assert_eq!(
                code,
                0,
                "{subcommand} {flag} failed: {}",
                String::from_utf8_lossy(&err)
            );
            assert!(err.is_empty(), "{subcommand} {flag} wrote to stderr");
            let text = String::from_utf8(out).unwrap();
            assert!(
                text.contains(&format!("vole {subcommand}")),
                "{subcommand} {flag} usage missing subcommand name: {text}"
            );
        }
    }
}

#[test]
fn validate_config_flag_mode_supports_files_standalone_plugins_scripts_and_context() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("config.yaml");
    fs::write(&config_path, "proxies: []\nrules:\n  - MATCH,DIRECT\n").unwrap();

    let script_url = "https://scripts.example.test/hook.js";
    let plugin_path = dir.path().join("plugin.yaml");
    fs::write(
        &plugin_path,
        format!(
            r#"
name: Remote Hook
mitm:
  - api.example.com
scripts:
  - name: inject-header
    match: '^https://api\.example\.com/v1/'
    type: request
    script-url: '{script_url}'
"#
        ),
    )
    .unwrap();
    let script_path = dir.path().join("hook.js");
    fs::write(
        &script_path,
        "$done({ headers: Object.assign({}, $request.headers, {'x-hook': 'yes'}) });\n",
    )
    .unwrap();

    let cfg = config_path.to_str().unwrap();
    let plugin = plugin_path.to_str().unwrap();
    let binding = format!("{script_url}={}", script_path.to_str().unwrap());

    // -f file validation
    let (code, out, err) = run_sub("validate-config", &["-f", cfg], b"");
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    let parsed: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(parsed["httpResourcesValidated"], Value::Bool(true));
    assert_eq!(parsed["httpPlugins"], json!([]));

    // -f - reads stdin
    let (code, out, err) = run_sub(
        "validate-config",
        &["--config=-"],
        b"proxies: []\nrules:\n  - MATCH,DIRECT\n",
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    assert_eq!(
        serde_json::from_slice::<Value>(&out).unwrap()["httpResourcesValidated"],
        Value::Bool(true)
    );

    // Standalone plugin without -f using --allow-missing-scripts
    let (code, out, err) = run_sub(
        "validate-config",
        &["--http-config", plugin, "--allow-missing-scripts"],
        b"",
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    let parsed: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(parsed["httpPlugins"][0]["name"], "Remote Hook");
    assert_eq!(
        parsed["httpPlugins"][0]["missingScriptUrls"],
        json!([script_url])
    );

    // Without --allow-missing-scripts and without --script, remote script-url fails
    let (code, _out, err) = run_sub("validate-config", &["--plugin", plugin], b"");
    assert_eq!(code, 1);
    assert!(!err.is_empty());

    // Standalone plugin + --script + --http-mitm + --http-mitm-exclude
    let (code, out, err) = run_sub(
        "validate-config",
        &[
            "--plugin",
            plugin,
            "--script",
            &binding,
            "--http-mitm",
            "--http-mitm-exclude",
            "*.excluded.example",
            "--http-rewrite=true",
        ],
        b"",
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    let parsed: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(parsed["httpPlugins"][0]["id"], "plugin-1");
    assert_eq!(parsed["httpPlugins"][0]["missingScriptUrls"], json!([]));
    assert_eq!(parsed["httpPlugins"][0]["scriptUrls"], json!([script_url]));

    // Missing both -f and --http-config/--plugin exits 2
    let (code, out, err) = run_sub("validate-config", &["--http-mitm"], b"");
    assert_eq!(code, 2);
    assert!(out.is_empty());
    assert!(String::from_utf8_lossy(&err).contains("Usage: vole validate-config"));

    // Duplicate stdin exits 2
    let (code, _out, err) = run_sub("validate-config", &["-f", "-", "--plugin", "-"], b"");
    assert_eq!(code, 2);
    assert!(String::from_utf8_lossy(&err).contains("stdin"));

    // NUL byte or non-UTF-8 rejected with clean exit 1
    let bad_file = dir.path().join("nul.yaml");
    fs::write(&bad_file, b"rules:\n  - MATCH,DIRECT\0\n").unwrap();
    let (code, _out, err) = run_sub("validate-config", &["-f", bad_file.to_str().unwrap()], b"");
    assert_eq!(code, 1);
    assert!(String::from_utf8_lossy(&err).contains("NUL"));

    let bad_utf8 = dir.path().join("bad-utf8.yaml");
    fs::write(&bad_utf8, [0xff, 0xfe]).unwrap();
    let (code, _out, err) = run_sub("validate-config", &["-f", bad_utf8.to_str().unwrap()], b"");
    assert_eq!(code, 1);
    assert!(String::from_utf8_lossy(&err).contains("UTF-8"));
}

#[test]
fn compose_flag_mode_supports_standalone_overrides_order_check_and_legacy_stdin() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("my-profile.yaml");
    fs::write(
        &config_path,
        "proxies:\n  - name: Edge\n    type: direct\nrules:\n  - MATCH,Edge\n",
    )
    .unwrap();

    let g1 = dir.path().join("g1.js");
    let g2 = dir.path().join("g2.js");
    let p1 = dir.path().join("p1.js");
    let p2 = dir.path().join("p2.js");
    let throwing = dir.path().join("boom.js");

    fs::write(
            &g1,
            "function main(config, name) { config.rules.unshift('DOMAIN,g1-' + name + '.example,DIRECT'); return config; }\n",
        )
        .unwrap();
    fs::write(
            &g2,
            "function main(config) { config.rules.unshift('DOMAIN,g2.example,DIRECT'); return config; }\n",
        )
        .unwrap();
    fs::write(
            &p1,
            "function main(config) { config.rules.unshift('DOMAIN,p1.example,DIRECT'); return config; }\n",
        )
        .unwrap();
    fs::write(
            &p2,
            "function main(config) { config.rules.unshift('DOMAIN,p2.example,DIRECT'); return config; }\n",
        )
        .unwrap();
    fs::write(
        &throwing,
        "function main(config) { throw new Error('TOP_SECRET_EXCEPTION_TEXT'); }\n",
    )
    .unwrap();

    // Legacy JSON stdin mode (no args) still works unchanged
    let legacy_payload = serde_json::to_vec(&json!({
        "sourceYaml": "proxies:\n  - name: Edge\n    type: direct\nrules:\n  - MATCH,Edge\n",
        "profileName": "Legacy"
    }))
    .unwrap();
    let (code, out, err) = run_sub("compose", &[], &legacy_payload);
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    assert!(String::from_utf8(out).unwrap().contains("MATCH,Edge"));

    // Standalone --override without -f injects built-in sample config & profileName "default"
    let (code, out, err) = run_sub("compose", &["--override", g1.to_str().unwrap()], b"");
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    let yaml = String::from_utf8(out).unwrap();
    assert!(yaml.contains("DOMAIN,g1-default.example,DIRECT"), "{yaml}");
    assert!(yaml.contains("MATCH,PROXY"), "{yaml}");

    // Multi-override left-to-right order: g1 -> g2 -> p1 -> p2
    // Each script calls unshift(), so final rules order must be [p2, p1, g2, g1-my-profile, MATCH,Edge]
    let (code, out, err) = run_sub(
        "compose",
        &[
            "-f",
            config_path.to_str().unwrap(),
            "--global-override",
            g1.to_str().unwrap(),
            "--global-override",
            g2.to_str().unwrap(),
            "--override",
            p1.to_str().unwrap(),
            "--override",
            p2.to_str().unwrap(),
        ],
        b"",
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    let composed_bytes = out.len();
    let parsed: vole::config::yaml::Value = vole::config::yaml::from_slice(&out).unwrap();
    let rules: Vec<&str> = parsed["rules"]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|item| item.as_str().unwrap())
        .collect();
    assert_eq!(
        rules,
        vec![
            "DOMAIN,p2.example,DIRECT",
            "DOMAIN,p1.example,DIRECT",
            "DOMAIN,g2.example,DIRECT",
            "DOMAIN,g1-my-profile.example,DIRECT",
            "MATCH,Edge",
        ]
    );

    // --check outputs compact JSON with exact byte length and trailing newline
    let (code, out, err) = run_sub(
        "compose",
        &[
            "-f",
            config_path.to_str().unwrap(),
            "--global-override",
            g1.to_str().unwrap(),
            "--global-override",
            g2.to_str().unwrap(),
            "--override",
            p1.to_str().unwrap(),
            "--override",
            p2.to_str().unwrap(),
            "--check",
        ],
        b"",
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    assert_eq!(
        String::from_utf8(out).unwrap(),
        format!("{{\"ok\":true,\"bytes\":{composed_bytes}}}\n")
    );

    // Explicit --profile-name overrides file stem
    let (code, out, err) = run_sub(
        "compose",
        &[
            "-f",
            config_path.to_str().unwrap(),
            "--profile-name",
            "CustomName",
            "--override",
            g1.to_str().unwrap(),
        ],
        b"",
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    assert!(
        String::from_utf8(out)
            .unwrap()
            .contains("DOMAIN,g1-CustomName.example,DIRECT")
    );

    // Security contract: composeConfig must NEVER leak JS exception message text
    let (code, out, err) = run_sub("compose", &["--override", throwing.to_str().unwrap()], b"");
    assert_eq!(code, 1);
    assert!(out.is_empty());
    let stderr = String::from_utf8_lossy(&err);
    assert!(stderr.contains("override-1-boom"), "{stderr}");
    assert!(!stderr.contains("TOP_SECRET_EXCEPTION_TEXT"), "{stderr}");

    // Neither -f nor override exits 2
    let (code, _out, err) = run_sub("compose", &["--check"], b"");
    assert_eq!(code, 2);
    assert!(String::from_utf8_lossy(&err).contains("Usage: vole compose"));
}

#[test]
fn explain_route_flag_mode_evaluates_file_stdin_and_mode() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("route.yaml");
    fs::write(
        &config_path,
        "rules:\n  - DOMAIN-SUFFIX,example.com,REJECT\n  - MATCH,DIRECT\n",
    )
    .unwrap();

    let (code, out, err) = run_sub(
        "explain-route",
        &[
            "-f",
            config_path.to_str().unwrap(),
            "--host",
            "api.example.com",
        ],
        b"",
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    let parsed: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(parsed["host"], "api.example.com");
    assert_eq!(parsed["mode"], "rule");
    assert_eq!(parsed["ruleIndex"], 0);
    assert_eq!(parsed["path"], json!(["REJECT"]));

    // --mode direct overrides rule mode
    let (code, out, err) = run_sub(
        "explain-route",
        &[
            "--config",
            config_path.to_str().unwrap(),
            "--host",
            "api.example.com",
            "--mode",
            "direct",
        ],
        b"",
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    let parsed: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(parsed["mode"], "direct");
    assert_eq!(parsed["path"], json!(["DIRECT"]));

    // -f - reads stdin
    let (code, out, err) = run_sub(
        "explain-route",
        &["-f", "-", "--host", "api.example.com"],
        b"rules:\n  - DOMAIN,api.example.com,DIRECT\n",
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    assert_eq!(
        serde_json::from_slice::<Value>(&out).unwrap()["path"],
        json!(["DIRECT"])
    );

    // Missing required flags / invalid mode exit 2
    assert_eq!(
        run_sub("explain-route", &["--host", "example.com"], b"").0,
        2
    );
    assert_eq!(
        run_sub("explain-route", &["-f", config_path.to_str().unwrap()], b"").0,
        2
    );
    assert_eq!(
        run_sub(
            "explain-route",
            &[
                "-f",
                config_path.to_str().unwrap(),
                "--host",
                "example.com",
                "--mode",
                "bogus",
            ],
            b"",
        )
        .0,
        2
    );
}

static TEST_HTTP_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn test_http_flag_mode_supports_plugins_scripts_headers_bodies_and_context() {
    let _http_lock = TEST_HTTP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();
    let req_script_url = "https://scripts.example.test/req.js";
    let resp_script_url = "https://scripts.example.test/resp.js";

    let plugin_path = dir.path().join("http.yaml");
    fs::write(
        &plugin_path,
        format!(
            r#"
name: CLI HTTP Test
mitm:
  - api.example.com:8443
scripts:
  - name: req-tag
    match: '^https://api\.example\.com:8443/v1/'
    type: request
    require-body: true
    script-url: '{req_script_url}'
  - name: resp-tag
    match: '^https://api\.example\.com:8443/v1/'
    type: response
    require-body: true
    script-url: '{resp_script_url}'
"#
        ),
    )
    .unwrap();

    let req_js = dir.path().join("req.js");
    fs::write(
            &req_js,
            r#"
const headers = Object.assign({}, $request.headers, { "x-from-req": $request.headers["X-In"] || "none" });
$done({ headers, body: ($request.body || "") + ":req" });
"#,
        )
        .unwrap();
    let resp_js = dir.path().join("resp.js");
    fs::write(
        &resp_js,
        r#"
const headers = Object.assign({}, $response.headers, { "x-from-resp": "ok" });
$done({ headers, body: ($response.body || "") + ":resp" });
"#,
    )
    .unwrap();
    let req_body = dir.path().join("req.txt");
    fs::write(&req_body, b"hello").unwrap();
    let resp_body = dir.path().join("resp.txt");
    fs::write(&resp_body, b"world").unwrap();

    let req_binding = format!("{req_script_url}={}", req_js.to_str().unwrap());
    let resp_binding = format!("{resp_script_url}={}", resp_js.to_str().unwrap());

    // Auto-injects default GET request when --execute-scripts is set with no request flags
    let (code, out, err) = run_sub(
        "test-http",
        &[
            "--http-config",
            plugin_path.to_str().unwrap(),
            "--script",
            &req_binding,
            "--script",
            &resp_binding,
            "--url",
            "https://api.example.com:8443/v1/items",
            "--http-mitm",
            "--execute-scripts",
        ],
        b"",
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    let parsed: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(parsed["targetEligible"], Value::Bool(true));
    assert_eq!(parsed["stages"][0]["scripts"][0]["outcome"], "skipped");
    assert_eq!(
        parsed["stages"][0]["scripts"][0]["reason"],
        "body-unavailable"
    );

    // Full request + response sample evaluation with headers & bodies
    let (code, out, err) = run_sub(
        "test-http",
        &[
            "--plugin",
            plugin_path.to_str().unwrap(),
            "--script",
            &req_binding,
            "--script",
            &resp_binding,
            "--url",
            "https://api.example.com:8443/v1/items",
            "--method",
            "POST",
            "--header",
            "Content-Type: text/plain",
            "--header",
            "  X-In :  a:b  ",
            "--request-body",
            req_body.to_str().unwrap(),
            "--response-status",
            "200",
            "--response-header",
            "Content-Type: text/plain",
            "--response-body",
            resp_body.to_str().unwrap(),
            "--http-mitm",
            "--http-mitm-exclude",
            "other.example.com",
            "--http-rewrite=true",
            "--execute-scripts",
        ],
        b"",
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    let parsed: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(parsed["targetMethod"], "POST");
    assert_eq!(
        parsed["stages"][0]["bodyBase64"],
        STANDARD.encode("hello:req")
    );
    let req_headers = parsed["stages"][0]["headers"].as_array().unwrap();
    assert!(
        req_headers
            .iter()
            .any(|h| h == &json!(["x-from-req", "a:b"]))
    );
    assert_eq!(parsed["stages"][1]["status"], 200);
    assert_eq!(
        parsed["stages"][1]["bodyBase64"],
        STANDARD.encode("world:resp")
    );
    let resp_headers = parsed["stages"][1]["headers"].as_array().unwrap();
    assert!(
        resp_headers
            .iter()
            .any(|h| h == &json!(["x-from-resp", "ok"]))
    );

    // Validation errors exit 2
    assert_eq!(
        run_sub(
            "test-http",
            &[
                "--plugin",
                plugin_path.to_str().unwrap(),
                "--url",
                "https://api.example.com:8443/v1/items",
                "--response-body",
                resp_body.to_str().unwrap(),
            ],
            b"",
        )
        .0,
        2
    );
    assert_eq!(
        run_sub(
            "test-http",
            &[
                "--plugin",
                plugin_path.to_str().unwrap(),
                "--url",
                "https://api.example.com:8443/v1/items",
                "--response-status",
                "99",
            ],
            b"",
        )
        .0,
        2
    );
    assert_eq!(
        run_sub(
            "test-http",
            &[
                "--plugin",
                plugin_path.to_str().unwrap(),
                "--url",
                "https://api.example.com:8443/v1/items",
                "--header",
                ": missing-name",
            ],
            b"",
        )
        .0,
        2
    );

    // Multi-plugin CLI inputs scope --script entries per plugin instead of cloning all URLs.
    let plugin_a = dir.path().join("plugin-a.yaml");
    let plugin_b = dir.path().join("plugin-b.yaml");
    let mut yaml_a = String::from("scripts:\n");
    let mut yaml_b = String::from("scripts:\n");
    let mut args = vec![
        "--plugin".to_owned(),
        plugin_a.to_str().unwrap().to_owned(),
        "--plugin".to_owned(),
        plugin_b.to_str().unwrap().to_owned(),
    ];
    let js_stub = dir.path().join("stub.js");
    fs::write(&js_stub, "$done({});").unwrap();
    for i in 0..10 {
        let url_a = format!("https://scripts.example.com/a-{i}.js");
        let url_b = format!("https://scripts.example.com/b-{i}.js");
        yaml_a.push_str(&format!(
            "  - {{name: a-{i}, match: '^http://a\\.example/', type: request, script-url: '{url_a}'}}\n"
        ));
        yaml_b.push_str(&format!(
            "  - {{name: b-{i}, match: '^http://b\\.example/', type: request, script-url: '{url_b}'}}\n"
        ));
        args.push("--script".to_owned());
        args.push(format!("{url_a}={}", js_stub.display()));
        args.push("--script".to_owned());
        args.push(format!("{url_b}={}", js_stub.display()));
    }
    fs::write(&plugin_a, &yaml_a).unwrap();
    fs::write(&plugin_b, &yaml_b).unwrap();
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let (code, _out, err) = run_sub("validate-config", &arg_refs, b"");
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
}

#[test]
fn generate_ca_flag_mode_avoids_stdin_and_supports_options() {
    struct PanicReader;
    impl Read for PanicReader {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            panic!("generate-ca flag mode must not read stdin");
        }
    }

    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = dispatch_subcommand(
        OsStr::new("generate-ca"),
        ["--common-name", "Vole CLI CA", "--validity-days", "365"]
            .map(OsString::from)
            .to_vec(),
        PanicReader,
        &mut out,
        &mut err,
    )
    .unwrap()
    .unwrap();
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    let ca: Value = serde_json::from_slice(&out).unwrap();
    assert!(
        ca["certificatePem"]
            .as_str()
            .unwrap()
            .contains("BEGIN CERTIFICATE")
    );
    assert!(
        ca["privateKeyPem"]
            .as_str()
            .unwrap()
            .contains("BEGIN PRIVATE KEY")
    );
    assert_eq!(
        ca["expiresAt"].as_i64().unwrap() - ca["createdAt"].as_i64().unwrap(),
        365 * 86_400
    );

    let (code, _out, err) = run_sub("generate-ca", &["--validity-days", "0"], b"");
    assert_eq!(code, 1);
    assert!(String::from_utf8_lossy(&err).contains("validityDays"));

    let (code, _out, _err) = run_sub("generate-ca", &["--validity-days", "not-a-number"], b"");
    assert_eq!(code, 2);
}

#[test]
fn age_subcommands_round_trip_in_json_and_flag_modes() {
    struct PanicReader;
    impl Read for PanicReader {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            panic!("generate-age must not read stdin");
        }
    }

    // 1. generate-age without reading stdin
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = dispatch_subcommand(
        OsStr::new("generate-age"),
        Vec::new(),
        PanicReader,
        &mut out,
        &mut err,
    )
    .unwrap()
    .unwrap();
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    let generated: Value = serde_json::from_slice(&out).unwrap();
    let private_key = generated["privateKey"].as_str().unwrap().to_owned();
    let recipient = generated["recipient"].as_str().unwrap().to_owned();
    assert!(private_key.starts_with("AGE-SECRET-KEY-1"));
    assert!(recipient.starts_with("age1"));

    // Reject extra arguments on generate-age
    assert_eq!(run_sub("generate-age", &["--unknown"], b"").0, 2);

    // 2. derive-age JSON stdin mode
    let derive_payload = serde_json::to_vec(&json!({ "privateKey": private_key })).unwrap();
    let (code, out, err) = run_sub("derive-age", &[], &derive_payload);
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    assert_eq!(
        serde_json::from_slice::<Value>(&out).unwrap(),
        json!({ "recipient": recipient })
    );

    // 3. derive-age --key-file (file & stdin)
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("identity.key");
    fs::write(&key_path, format!("{private_key}\n")).unwrap();
    let (code, out, err) = run_sub(
        "derive-age",
        &["--key-file", key_path.to_str().unwrap()],
        b"",
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    assert_eq!(
        serde_json::from_slice::<Value>(&out).unwrap(),
        json!({ "recipient": recipient })
    );

    let (code, out, err) = run_sub("derive-age", &["--key-file", "-"], private_key.as_bytes());
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    assert_eq!(
        serde_json::from_slice::<Value>(&out).unwrap(),
        json!({ "recipient": recipient })
    );

    // Never accept raw private key on argv
    assert_eq!(
        run_sub("derive-age", &["--private-key", &private_key], b"").0,
        2
    );

    // 4. Encrypt real payload with age crate
    #[allow(deprecated)]
    let parsed_recipient: age::x25519::Recipient = recipient.parse().unwrap();
    let plaintext = b"# Vole AGE CLI test\nproxies: []\nrules:\n  - MATCH,DIRECT\n\x00\x01\x02";
    let mut ciphertext = Vec::new();
    let encryptor =
        age::Encryptor::with_recipients(std::iter::once(&parsed_recipient as _)).unwrap();
    let mut writer = encryptor.wrap_output(&mut ciphertext).unwrap();
    writer.write_all(plaintext).unwrap();
    writer.finish().unwrap();

    let cipher_path = dir.path().join("secret.age");
    fs::write(&cipher_path, &ciphertext).unwrap();

    // 5. decrypt-age JSON stdin mode
    let decrypt_payload = serde_json::to_vec(&json!({
        "privateKey": private_key,
        "ciphertextBase64": STANDARD.encode(&ciphertext),
        "maximumPlaintextBytes": plaintext.len(),
    }))
    .unwrap();
    let (code, out, err) = run_sub("decrypt-age", &[], &decrypt_payload);
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    assert_eq!(
        serde_json::from_slice::<Value>(&out).unwrap(),
        json!({ "plaintextBase64": STANDARD.encode(plaintext) })
    );

    // 6. decrypt-age flag mode outputs raw plaintext bytes
    let (code, out, err) = run_sub(
        "decrypt-age",
        &[
            "--key-file",
            key_path.to_str().unwrap(),
            "-f",
            cipher_path.to_str().unwrap(),
        ],
        b"",
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    assert_eq!(out, plaintext);

    // decrypt-age reading ciphertext from stdin (-f -)
    let (code, out, err) = run_sub(
        "decrypt-age",
        &["--key-file", key_path.to_str().unwrap(), "--input", "-"],
        &ciphertext,
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    assert_eq!(out, plaintext);

    // decrypt-age reading key from stdin (--key-file -) and ciphertext from file
    let (code, out, err) = run_sub(
        "decrypt-age",
        &["--key-file", "-", "-f", cipher_path.to_str().unwrap()],
        private_key.as_bytes(),
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    assert_eq!(out, plaintext);

    // Reject both --key-file - and -f -
    assert_eq!(
        run_sub("decrypt-age", &["--key-file", "-", "-f", "-"], b"").0,
        2
    );

    // --max-bytes enforcement (runtime limit -> exit 1; invalid range -> exit 2)
    let small = (plaintext.len() - 1).to_string();
    let (code, out, err) = run_sub(
        "decrypt-age",
        &[
            "--key-file",
            key_path.to_str().unwrap(),
            "-f",
            cipher_path.to_str().unwrap(),
            "--max-bytes",
            &small,
        ],
        b"",
    );
    assert_eq!(code, 1);
    assert!(out.is_empty());
    assert!(!err.is_empty());

    for bad_max in ["0", "8388609", "abc"] {
        assert_eq!(
            run_sub(
                "decrypt-age",
                &[
                    "--key-file",
                    key_path.to_str().unwrap(),
                    "-f",
                    cipher_path.to_str().unwrap(),
                    "--max-bytes",
                    bad_max,
                ],
                b"",
            )
            .0,
            2
        );
    }
}

#[test]
fn log_format_flag_transports_normalized_value_and_rejects_invalid() {
    for (arg, expected) in [
        ("-log-format=json", "json"),
        ("--log-format=JSON", "json"),
        ("-log-format=text", "text"),
    ] {
        let value = request(parse(&[arg, "-t"]).unwrap());
        assert_eq!(value["payload"]["logFormat"], expected);
    }
    let value = request(parse(&["--log-format", "json"]).unwrap());
    assert_eq!(value["payload"]["logFormat"], "json");
    assert!(
        request(parse(&[]).unwrap())["payload"]
            .get("logFormat")
            .is_none()
    );
    assert!(parse(&["--log-format"]).is_err());
    assert!(parse(&["--log-format=yaml"]).is_err());
    assert_eq!(
        request(parse(&["--log-format=json", "-v"]).unwrap()),
        json!({"method": "version", "payload": {}})
    );
}

#[test]
fn error_format_json_emits_structured_stderr_envelope_across_subcommands() {
    let _http_lock = TEST_HTTP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();
    let bad_cfg = dir.path().join("bad.yaml");
    fs::write(&bad_cfg, "rules: ['MATCH,NoSuchTarget']\n").unwrap();
    let bad_js = dir.path().join("bad.js");
    fs::write(&bad_js, "function main() { throw new Error('secret'); }\n").unwrap();
    let bad_plugin = dir.path().join("bad-plugin.yaml");
    fs::write(
        &bad_plugin,
        "rewrites: [{match: '[unterminated', action: reject}]\n",
    )
    .unwrap();

    // 1. validate-config validation error -> exit 1 JSON on stderr, empty stdout
    let (code, out, err) = run_sub(
        "validate-config",
        &["-f", bad_cfg.to_str().unwrap(), "--error-format", "json"],
        b"",
    );
    assert_eq!(code, 1);
    assert!(out.is_empty());
    let parsed: Value = serde_json::from_slice(&err).unwrap();
    assert_eq!(parsed["ok"], Value::Bool(false));
    assert_eq!(parsed["code"], "validation_error");
    assert!(!parsed["error"].as_str().unwrap().is_empty());

    // 2. validate-config usage error -> exit 2 JSON on stderr
    let (code, out, err) = run_sub(
        "validate-config",
        &["--http-mitm", "--error-format=json"],
        b"",
    );
    assert_eq!(code, 2);
    assert!(out.is_empty());
    let parsed: Value = serde_json::from_slice(&err).unwrap();
    assert_eq!(parsed["ok"], Value::Bool(false));
    assert_eq!(parsed["code"], "usage_error");

    // 3. compose execution error -> exit 1 JSON on stderr, still redacts JS exception
    let (code, out, err) = run_sub(
        "compose",
        &[
            "--override",
            bad_js.to_str().unwrap(),
            "--error-format=json",
        ],
        b"",
    );
    assert_eq!(code, 1);
    assert!(out.is_empty());
    let parsed: Value = serde_json::from_slice(&err).unwrap();
    assert_eq!(parsed["ok"], Value::Bool(false));
    assert_eq!(parsed["code"], "compose_error");
    assert!(!parsed["error"].as_str().unwrap().contains("secret"));

    // 4. explain-route execution error (invalid host) -> exit 1 JSON on stderr
    let (code, out, err) = run_sub(
        "explain-route",
        &[
            "-f",
            bad_cfg.to_str().unwrap(),
            "--host",
            "127.1",
            "--error-format",
            "json",
        ],
        b"",
    );
    assert_eq!(code, 1);
    assert!(out.is_empty());
    let parsed: Value = serde_json::from_slice(&err).unwrap();
    assert_eq!(parsed["ok"], Value::Bool(false));
    assert_eq!(parsed["code"], "explain_error");

    // 5. test-http execution error -> exit 1 JSON on stderr
    let (code, out, err) = run_sub(
        "test-http",
        &[
            "--plugin",
            bad_plugin.to_str().unwrap(),
            "--url",
            "https://example.com/",
            "--error-format",
            "json",
        ],
        b"",
    );
    assert_eq!(code, 1);
    assert!(out.is_empty());
    let parsed: Value = serde_json::from_slice(&err).unwrap();
    assert_eq!(parsed["ok"], Value::Bool(false));
    assert_eq!(parsed["code"], "http_test_error");

    // Invalid --error-format value exits 2
    assert_eq!(
        run_sub("validate-config", &["--error-format", "xml"], b"").0,
        2
    );
}

#[test]
fn explain_route_flag_mode_supports_data_dir_and_disabled_indices() {
    let dir = tempfile::tempdir().unwrap();
    let geodata_dir = dir.path().join("geodata");
    fs::create_dir_all(&geodata_dir).unwrap();

    // Minimal protobuf GeoSite DAT: code="cn", Domain suffix "cn.example"
    fn varint(mut v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                return out;
            }
        }
    }
    fn field_bytes(field: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = varint((u64::from(field) << 3) | 2);
        out.extend(varint(payload.len() as u64));
        out.extend_from_slice(payload);
        out
    }
    let mut dom = varint(1 << 3);
    dom.extend(varint(2)); // Domain suffix
    dom.extend(field_bytes(2, b"cn.example"));
    let mut site = field_bytes(1, b"cn");
    site.extend(field_bytes(2, &dom));
    let geosite_dat = field_bytes(1, &site);
    fs::write(geodata_dir.join("geosite.dat"), geosite_dat).unwrap();

    let config_path = dir.path().join("rules.yaml");
    fs::write(
        &config_path,
        "rules:\n  - DOMAIN,skip.cn.example,REJECT\n  - GEOSITE,cn,DIRECT\n  - MATCH,REJECT\n",
    )
    .unwrap();

    // Without -d, GEOSITE stops at external
    let (code, out, err) = run_sub(
        "explain-route",
        &[
            "-f",
            config_path.to_str().unwrap(),
            "--host",
            "sub.cn.example",
        ],
        b"",
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    assert_eq!(
        serde_json::from_slice::<Value>(&out).unwrap()["reason"],
        "external"
    );

    // With -d, GEOSITE resolves locally from cached geosite.dat
    let (code, out, err) = run_sub(
        "explain-route",
        &[
            "-f",
            config_path.to_str().unwrap(),
            "-d",
            dir.path().to_str().unwrap(),
            "--host",
            "sub.cn.example",
        ],
        b"",
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    let parsed: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(parsed["ruleIndex"], 1);
    assert_eq!(parsed["path"], json!(["DIRECT"]));
    assert!(parsed.get("reason").is_none());

    // --disabled 0 skips rule 0 so skip.cn.example falls through to GEOSITE,cn -> DIRECT
    let (code, out, err) = run_sub(
        "explain-route",
        &[
            "-f",
            config_path.to_str().unwrap(),
            "-d",
            dir.path().to_str().unwrap(),
            "--host",
            "skip.cn.example",
            "--disabled",
            "0",
        ],
        b"",
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    let parsed: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(parsed["ruleIndex"], 1);
    assert_eq!(parsed["path"], json!(["DIRECT"]));

    // --disabled 0,1 skips both rule 0 and rule 1 -> MATCH,REJECT
    let (code, out, err) = run_sub(
        "explain-route",
        &[
            "-f",
            config_path.to_str().unwrap(),
            "--host",
            "skip.cn.example",
            "--disabled",
            "0,1",
        ],
        b"",
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    let parsed: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(parsed["ruleIndex"], 2);
    assert_eq!(parsed["path"], json!(["REJECT"]));

    // Invalid --disabled or -d - exits 2
    for bad in ["", "0,,1", "-1", "abc", "0,"] {
        assert_eq!(
            run_sub(
                "explain-route",
                &[
                    "-f",
                    config_path.to_str().unwrap(),
                    "--host",
                    "example.com",
                    "--disabled",
                    bad,
                ],
                b"",
            )
            .0,
            2
        );
    }
    assert_eq!(
        run_sub(
            "explain-route",
            &[
                "-f",
                config_path.to_str().unwrap(),
                "-d",
                "-",
                "--host",
                "example.com",
            ],
            b"",
        )
        .0,
        2
    );
}
