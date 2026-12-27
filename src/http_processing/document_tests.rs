use super::*;

fn sha256_hex(input: &str) -> String {
    use sha2::Digest as _;
    let digest = sha2::Sha256::digest(input.as_bytes());
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

#[cfg(feature = "inbound-http")]
const REWRITES_PLUGIN: &str = r#"name: API Rewrites
description: Minimal declarative URL rewrite actions
mitm:
  - api.example.test:8443
rewrites:
  - match: '^http://api\.example\.test:8080/reject$'
    action: reject
  - match: '^https://api\.example\.test:8443/reject$'
    action: reject
  - match: '^https?://api\.example\.test:(?:8080|8443)/empty$'
    action: reject-200
  - match: '^https?://api\.example\.test:(?:8080|8443)/dict$'
    action: reject-dict
  - match: '^https?://api\.example\.test:(?:8080|8443)/array$'
    action: reject-array
  - match: '^https?://api\.example\.test:(?:8080|8443)/go/(?P<slug>[^/]+)/(.*)$'
    action: '302'
    target: 'https://cdn.example.test/${slug}/$2/$$literal'
  - match: '^https?://api\.example\.test:(?:8080|8443)/temp/(.*)$'
    action: '307'
    target: 'https://cdn.example.test/${1}'
"#;

#[cfg(feature = "inbound-http")]
#[test]
fn rewrites_parse_all_six_actions_capture_expansion_and_ports() {
    let mitm_settings = HttpSettings {
        mitm_enabled: true,
        rewrite_enabled: true,
        ..Default::default()
    };
    let policy = Policy::for_evaluation(
        Document::parse(REWRITES_PLUGIN).unwrap().candidate(),
        &mitm_settings,
    )
    .unwrap();
    assert!(policy.plain_port(8080));
    assert!(policy.plain_port(80));
    assert!(!policy.plain_port(8443));

    for base in [
        "http://api.example.test:8080",
        "https://api.example.test:8443",
    ] {
        assert!(matches!(
            policy.evaluate_url(Url::parse(&format!("{base}/reject")).unwrap(), true),
            Ok(Action::Reject)
        ));
        match policy
            .evaluate_url(Url::parse(&format!("{base}/empty")).unwrap(), true)
            .unwrap()
        {
            Action::Respond(r) => {
                assert_eq!(r.status, 200);
                assert!(r.body.is_empty());
                assert!(r.headers.is_empty());
            }
            _ => panic!("expected reject-200"),
        }
        match policy
            .evaluate_url(Url::parse(&format!("{base}/dict")).unwrap(), true)
            .unwrap()
        {
            Action::Respond(r) => {
                assert_eq!(r.status, 200);
                assert_eq!(r.body.as_ref(), b"{}");
                assert_eq!(
                    r.headers,
                    vec![("content-type".into(), "application/json".into())]
                );
            }
            _ => panic!("expected reject-dict"),
        }
        match policy
            .evaluate_url(Url::parse(&format!("{base}/array")).unwrap(), true)
            .unwrap()
        {
            Action::Respond(r) => {
                assert_eq!(r.status, 200);
                assert_eq!(r.body.as_ref(), b"[]");
            }
            _ => panic!("expected reject-array"),
        }
        match policy
            .evaluate_url(Url::parse(&format!("{base}/go/item/sub")).unwrap(), true)
            .unwrap()
        {
            Action::Redirect { status, url } => {
                assert_eq!(status, 302);
                assert_eq!(url.as_str(), "https://cdn.example.test/item/sub/$literal");
            }
            _ => panic!("expected 302"),
        }
        match policy
            .evaluate_url(Url::parse(&format!("{base}/temp/xyz")).unwrap(), true)
            .unwrap()
        {
            Action::Redirect { status, url } => {
                assert_eq!(status, 307);
                assert_eq!(url.as_str(), "https://cdn.example.test/xyz");
            }
            _ => panic!("expected 307"),
        }
        assert!(matches!(
            policy.evaluate_url(Url::parse(&format!("{base}/unmatched")).unwrap(), true),
            Ok(Action::Forward(_))
        ));
    }

    // Wrong HTTPS port (443 instead of 8443) is outside MITM scope.
    assert!(matches!(
        policy.evaluate_url(Url::parse("https://api.example.test/reject").unwrap(), true),
        Ok(Action::Forward(_))
    ));

    // When mitm_enabled is false, HTTPS rules do not fire, but plain HTTP still fires.
    let no_mitm = Policy::compile(REWRITES_PLUGIN).unwrap();
    assert!(matches!(
        no_mitm.evaluate_url(
            Url::parse("https://api.example.test:8443/reject").unwrap(),
            true
        ),
        Ok(Action::Forward(_))
    ));
    assert!(matches!(
        no_mitm.evaluate_url(
            Url::parse("http://api.example.test:8080/reject").unwrap(),
            true
        ),
        Ok(Action::Reject)
    ));

    // When rewrite_enabled is false, neither plain ports nor rules are active.
    let disabled = Document::parse(REWRITES_PLUGIN)
        .unwrap()
        .candidate()
        .bind_settings(
            &HttpSettings {
                mitm_enabled: true,
                rewrite_enabled: false,
                ..Default::default()
            },
            None,
        )
        .unwrap();
    assert!(!disabled.plain_port(8080));
    assert!(disabled.mitm().is_none());
    assert!(matches!(
        disabled.evaluate_url(
            Url::parse("http://api.example.test:8080/reject").unwrap(),
            true
        ),
        Ok(Action::Forward(_))
    ));

    // HTTPS-only anchored pattern does not claim plain HTTP port 80.
    let https_only = Policy::compile(
        "mitm: ['api.example.test']\nrewrites:\n  - {match: '^https://api\\.example\\.test/ad', action: reject}\n",
    )
    .unwrap();
    assert!(!https_only.plain_port(80));

    // Only explicit plaintext ^http:// patterns claim literal port 443.
    let explicit_http_443 = Policy::compile(
        "rewrites:\n  - {match: '^http://api\\.example\\.test:443/ad', action: reject}\n",
    )
    .unwrap();
    assert!(explicit_http_443.plain_port(443));

    let dual_scheme_443 = Policy::compile(
        "rewrites:\n  - {match: '^https?://api\\.example\\.test:443/ad', action: reject}\n",
    )
    .unwrap();
    assert!(!dual_scheme_443.plain_port(443));
    assert!(dual_scheme_443.plain_port(80));
}

#[cfg(feature = "inbound-http")]
#[test]
fn per_plugin_mitm_isolation_prevents_cross_plugin_https_leakage() {
    let plugin_a = r#"
name: Plugin A
mitm:
  - alpha.example.test
rewrites:
  - match: '^https://alpha\.example\.test/block$'
    action: reject
"#;
    let plugin_b = r#"
name: Plugin B
mitm:
  - beta.example.test
rewrites:
  - match: '^https://alpha\.example\.test/block$'
    action: reject-dict
  - match: '^https://beta\.example\.test/block$'
    action: reject-array
scripts:
  - name: cross-attempt
    match: '^https://alpha\.example\.test/script$'
    type: request
    source: '$done({abort: true});'
"#;
    let doc = Document::parse_documents(&[plugin_b, plugin_a]).unwrap();
    let policy = Policy::for_evaluation(
        doc.candidate(),
        &HttpSettings {
            mitm_enabled: true,
            ..Default::default()
        },
    )
    .unwrap();

    // Plugin B comes first, but alpha.example.test is NOT in Plugin B's mitm list,
    // so Plugin B's reject-dict does NOT fire; Plugin A's reject DOES fire.
    assert!(matches!(
        policy.evaluate_url(
            Url::parse("https://alpha.example.test/block").unwrap(),
            true
        ),
        Ok(Action::Reject)
    ));
    // Plugin B's own mitm host works normally.
    assert!(matches!(
        policy.evaluate_url(
            Url::parse("https://beta.example.test/block").unwrap(),
            true
        ),
        Ok(Action::Respond(r)) if r.body.as_ref() == b"[]"
    ));
    // Plugin B's script cannot match alpha.example.test either.
    let alpha_script_url = Url::parse("https://alpha.example.test/script").unwrap();
    assert!(!policy.scripts()[0].matches(&alpha_script_url, policy.exclusions(), true));
}

#[cfg(feature = "inbound-http")]
#[test]
fn local_exclusions_cover_every_https_port_but_leave_http_active() {
    let doc = Document::parse(
        r#"
mitm:
  - child.example.test:8443
  - child.example.test
  - example.test:8443
  - deep.child.example.test:8443
rewrites:
  - match: '^https?://.*example\.test(?::8080|:8443)?/ad$'
    action: reject
"#,
    )
    .unwrap();
    let candidate = doc.candidate();
    assert!(!candidate.requires_ca(&Default::default()).unwrap());

    let material = crate::http_processing::private_context::test_material();
    let allowed = HttpSettings {
        mitm_enabled: true,
        ..Default::default()
    };
    let policy = candidate.bind_settings(&allowed, Some(&material)).unwrap();
    let mitm = policy.mitm().unwrap();
    assert!(mitm.permits("child.example.test", 8443));
    assert!(mitm.permits("child.example.test", 443));
    assert!(mitm.permits("deep.child.example.test", 8443));
    assert!(!mitm.permits("child.example.test", 8080));
    assert!(!mitm.permits("another.example.test", 443));

    // Single-level '*' matches only one label above the suffix.
    let single = HttpSettings {
        exclude_domains: vec!["*.example.test".into()],
        ..allowed.clone()
    };
    let policy = candidate.bind_settings(&single, Some(&material)).unwrap();
    let mitm = policy.mitm().unwrap();
    assert!(!mitm.permits("child.example.test", 8443));
    assert!(!mitm.permits("child.example.test", 443));
    assert!(mitm.permits("deep.child.example.test", 8443));
    assert!(mitm.permits("example.test", 8443));

    // Leading '.' matches all subdomain depths while keeping the root active.
    let subdomains = HttpSettings {
        exclude_domains: vec![".example.test".into()],
        ..allowed.clone()
    };
    let policy = candidate
        .bind_settings(&subdomains, Some(&material))
        .unwrap();
    let mitm = policy.mitm().unwrap();
    assert!(!mitm.permits("child.example.test", 8443));
    assert!(!mitm.permits("deep.child.example.test", 8443));
    assert!(mitm.permits("example.test", 8443));

    // Leading '+.' matches root and all subdomain depths, while plain HTTP stays active.
    let root_and_sub = HttpSettings {
        exclude_domains: vec!["+.example.test".into()],
        ..allowed
    };
    assert!(!candidate.requires_ca(&root_and_sub).unwrap());
    let policy = candidate.bind_settings(&root_and_sub, None).unwrap();
    assert!(policy.mitm().is_none());
    assert!(matches!(
        policy.evaluate_url(
            Url::parse("http://child.example.test:8080/ad").unwrap(),
            true
        ),
        Ok(Action::Reject)
    ));
}

#[cfg(feature = "inbound-http")]
#[test]
fn rejects_invalid_plugin_schema_rewrites_scripts_and_i18n_while_ignoring_unknown_top_fields() {
    for invalid in [
        "null",
        "{}",
        "mitm: ['api.example.test']",
        "mitm: ['https://api.example.test']\nrewrites: [{match: '.', action: reject}]",
        "mitm: ['*.com']\nrewrites: [{match: '.', action: reject}]",
        "mitm: ['api.example.test:0']\nrewrites: [{match: '.', action: reject}]",
        "rewrites: []",
        "rewrites: [{match: '[unclosed', action: reject}]",
        "rewrites: [{match: '.', action: unknown}]",
        "rewrites: [{match: '.', action: reject, target: 'https://x.test/'}]",
        "rewrites: [{match: '.', action: '302'}]",
        "rewrites: [{match: '(a)', action: '302', target: 'https://x.test/$2'}]",
        "rewrites: [{match: '(a)', action: '302', target: 'https://x.test/${missing}'}]",
        "rewrites: [{match: '.', action: reject, extra: true}]",
        "scripts: [{match: '.', type: invalid, source: '$done({});'}]",
        "scripts: [{match: '.', type: request}]",
        "scripts: [{match: '.', type: request, source: '$done({});', script-url: 'https://x.test/a.js'}]",
        "scripts: [{match: '.', type: request, script-url: 'http://x.test/a.js'}]",
        "scripts: [{match: '.', type: request, binary-mode: true, source: '$done({});'}]",
        "scripts: [{match: '.', type: request, timeout: 5, source: '$done({});'}]",
        "scripts: [{match: '.', type: request, timeout: 1001, source: '$done({});'}]",
        "scripts: [{match: '.', type: request, source: 'function broken('}]",
        "scripts: [{match: '.', type: request, source: '   '}]",
        "scripts: [{match: '.', type: request, source: '$done({});', unknown: 1}]",
        "i18n: null\nrewrites: [{match: '.', action: reject}]",
        "i18n: {en: null}\nrewrites: [{match: '.', action: reject}]",
        "i18n: {en: {name: null}}\nrewrites: [{match: '.', action: reject}]",
        "i18n: {en-x: {name: Invalid}}\nrewrites: [{match: '.', action: reject}]",
        "i18n: {zh-CN: {name: A}, zh-cn: {name: B}}\nrewrites: [{match: '.', action: reject}]",
        "i18n: {en: {name: \"Bad\\u0085Control\"}}\nrewrites: [{match: '.', action: reject}]",
    ] {
        assert!(Document::parse(invalid).is_err(), "accepted {invalid}");
    }

    // Unknown top-level and i18n metadata fields are ignored.
    let extended = r#"name: Example Rewrite
description: English fallback purpose
future-top-key: ignored
i18n:
  zh-CN:
    name: 示例重写
    description: 中文用途说明
    extra-locale-field: ignored
  x-product:
    name: Custom
  zh-Hant-TW:
    name: 範例
mitm:
  - "+.CDN.example.test.:8443"
rewrites:
  - match: '^https://.+\.cdn\.example\.test:8443/ads'
    action: reject-dict
"#;
    let doc = Document::parse(extended).expect("extended metadata should be accepted");
    let summary = serde_json::to_value(doc.plugin_summary()).unwrap();
    assert_eq!(summary[0]["name"], "Example Rewrite");
    assert_eq!(summary[0]["description"], "English fallback purpose");
    assert_eq!(summary[0]["i18n"]["zh-CN"]["name"], "示例重写");
    assert_eq!(summary[0]["i18n"]["zh-CN"]["description"], "中文用途说明");
    assert_eq!(summary[0]["i18n"]["x-product"]["name"], "Custom");
    assert_eq!(summary[0]["i18n"]["zh-Hant-TW"]["name"], "範例");
    assert_eq!(
        summary[0]["mitmHosts"],
        serde_json::json!(["+.cdn.example.test:8443"])
    );
    assert_eq!(summary[0]["rewriteCount"], 1);
    assert_eq!(summary[0]["scriptCount"], 0);
    assert_eq!(summary[0]["hasScripts"], false);
}

#[cfg(feature = "inbound-http")]
#[test]
fn managed_plugin_verifies_digest_script_url_cache_allow_missing_and_bounds() {
    let url = "https://scripts.example.test/adblock.js";
    let yaml = format!(
        r#"name: Cached Script Plugin
mitm:
  - api.example.test
scripts:
  - name: remote-filter
    match: '^https://api\.example\.test/feed'
    type: response
    require-body: true
    argument: 'mode=strict'
    timeout: 250
    script-url: '{url}'
"#
    );

    // Without cached scripts: fails when allow_missing_scripts is false.
    let missing_input = PluginInput {
        id: "plugin-1".into(),
        yaml: yaml.clone(),
        digest: sha256_hex(&yaml),
        scripts: BTreeMap::new(),
    };
    assert!(Document::parse_managed(&[missing_input.clone()]).is_err());

    // With allow_missing_scripts = true: succeeds and reports missingScriptUrls.
    let preview = Document::parse_managed_with_options(&[missing_input.clone()], true).unwrap();
    let summary = preview.plugin_summary();
    assert_eq!(summary[0].id.as_deref(), Some("plugin-1"));
    assert_eq!(summary[0].script_count, 1);
    assert_eq!(summary[0].script_urls, vec![url.to_owned()]);
    assert_eq!(summary[0].missing_script_urls, vec![url.to_owned()]);
    assert!(summary[0].has_scripts);

    // With cached valid JS source: compiles cleanly and changes identity when script changes.
    let mut cached_v1 = missing_input.clone();
    cached_v1
        .scripts
        .insert(url.into(), "$done({body: $response.body});".into());
    let doc_v1 = Document::parse_managed(&[cached_v1.clone()]).unwrap();
    assert!(doc_v1.plugin_summary()[0].missing_script_urls.is_empty());

    let mut cached_v2 = missing_input.clone();
    cached_v2
        .scripts
        .insert(url.into(), "$done({body: 'v2'});".into());
    let doc_v2 = Document::parse_managed(&[cached_v2.clone()]).unwrap();
    assert_ne!(doc_v1.identity(), doc_v2.identity());

    // Syntax error in cached script is rejected.
    let mut bad_js = missing_input.clone();
    bad_js.scripts.insert(url.into(), "const = ;".into());
    assert!(Document::parse_managed(&[bad_js]).is_err());

    // Duplicate IDs, tampered digest, non-HTTPS cache URL, NUL in script, and oversized script fail.
    assert!(Document::parse_managed(&[cached_v1.clone(), cached_v1.clone()]).is_err());

    let mut tampered = cached_v1.clone();
    tampered.yaml.push('\n');
    assert!(Document::parse_managed(&[tampered]).is_err());

    let mut bad_url = cached_v1.clone();
    bad_url
        .scripts
        .insert("http://insecure.example/a.js".into(), "$done({});".into());
    assert!(Document::parse_managed(&[bad_url]).is_err());

    let mut nul_script = cached_v1.clone();
    nul_script.scripts.insert(url.into(), "$done({});\0".into());
    assert!(Document::parse_managed(&[nul_script]).is_err());

    let mut huge_script = cached_v1.clone();
    huge_script.scripts.insert(
        url.into(),
        format!("// {}\n$done({{}});", "a".repeat(MAX_SCRIPT_SOURCE_BYTES)),
    );
    assert!(Document::parse_managed(&[huge_script]).is_err());

    // UTF-8 BOM and CRLF are preserved in digest verification and distinct identity.
    let bom_yaml = format!("\u{feff}{}", yaml.replace('\n', "\r\n"));
    let mut bom_input = PluginInput {
        id: "bom".into(),
        yaml: bom_yaml.clone(),
        digest: sha256_hex(&bom_yaml),
        scripts: cached_v1.scripts.clone(),
    };
    let bom_doc = Document::parse_managed(&[bom_input.clone()]).unwrap();
    assert_ne!(bom_doc.identity(), doc_v1.identity());
    bom_input.digest = sha256_hex(&yaml);
    assert!(Document::parse_managed(&[bom_input]).is_err());
}

#[cfg(feature = "inbound-http")]
#[tokio::test]
async fn surge_scripts_execute_builtins_binary_mock_abort_timeout_and_error_fail_open() {
    use crate::http_processing::{
        body::{BudgetedBytes, Entity},
        script_message::{
            Message, OriginalSnapshot, Outcome, RequestSnapshot, ResponseSnapshot, run_traced,
        },
    };

    // 1. Request script using $request, $argument, URL, URLSearchParams, btoa/atob, TextEncoder/TextDecoder, console.log
    let req_yaml = r#"
scripts:
  - name: builtins-request
    match: '^http://api\.example\.test/v1/'
    type: request
    require-body: true
    argument: 'env=prod&ver=2'
    source: |
      console.log("arg:", $argument);
      const u = new URL($request.url);
      u.searchParams.set("from", "vole");
      const params = new URLSearchParams($argument);
      const enc = new TextEncoder().encode("你好:" + params.get("env"));
      const dec = new TextDecoder().decode(enc);
      if (dec !== "你好:prod") throw new Error("utf8 roundtrip mismatch");
      const b64 = btoa("ok:" + params.get("ver"));
      if (atob(b64) !== "ok:2") throw new Error("base64 mismatch");
      const headers = Object.assign({}, $request.headers, {
        "x-decoded": "utf8-ok",
        "x-b64": b64,
      });
      $done({ url: u.toString(), headers, body: $request.body + ":" + dec });
"#;
    let policy = Policy::compile(req_yaml).unwrap();
    let url = Url::parse("http://api.example.test/v1/items?a=1").unwrap();
    let entity =
        Entity::from_budgeted(BudgetedBytes::copy(policy.body_budget(), b"hello").unwrap());
    let no_headers: Vec<(String, String)> = Vec::new();
    let mut msg = Message::request(
        OriginalSnapshot {
            url: url.clone(),
            method: "POST".into(),
            identity_allowed: true,
            asterisk: false,
        },
        RequestSnapshot {
            url: url.clone(),
            method: "POST".into(),
            headers: vec![("Content-Type".into(), "text/plain".into())],
        },
        Some(entity),
        &no_headers,
        false,
    );
    let (outcome, traces) = run_traced(&policy, &url, &mut msg, &CancellationToken::new(), true)
        .await
        .unwrap();
    assert!(matches!(outcome, Outcome::Forward));
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].outcome, "modify");
    assert_eq!(traces[0].logs, vec!["arg: env=prod&ver=2"]);
    assert_eq!(
        msg.request.url.as_str(),
        "http://api.example.test/v1/items?a=1&from=vole"
    );
    assert!(
        msg.request
            .headers
            .iter()
            .any(|(k, v)| k == "x-decoded" && v == "utf8-ok")
    );
    assert!(
        msg.request
            .headers
            .iter()
            .any(|(k, v)| k == "x-b64" && v == "b2s6Mg==")
    );
    assert_eq!(
        msg.body.as_ref().unwrap().wire().as_ref(),
        "hello:你好:prod".as_bytes()
    );

    // 2. Binary Uint8Array response script
    let bin_yaml = r#"
scripts:
  - name: binary-edit
    match: '^http://api\.example\.test/bin$'
    type: response
    require-body: true
    binary-mode: true
    source: |
      const src = $response.body;
      if (!(src instanceof Uint8Array) || src.length !== 3) throw new Error("expected Uint8Array");
      const out = new Uint8Array([src[0] ^ 0xff, src[1], src[2] + 1]);
      $done({ status: 201, headers: { "x-bin": "yes" }, body: out });
"#;
    let bin_policy = Policy::compile(bin_yaml).unwrap();
    let bin_url = Url::parse("http://api.example.test/bin").unwrap();
    let bin_entity = Entity::from_budgeted(
        BudgetedBytes::copy(bin_policy.body_budget(), &[0x01, 0x02, 0x03]).unwrap(),
    );
    let mut bin_msg = Message::response(
        OriginalSnapshot {
            url: bin_url.clone(),
            method: "GET".into(),
            identity_allowed: true,
            asterisk: false,
        },
        RequestSnapshot {
            url: bin_url.clone(),
            method: "GET".into(),
            headers: vec![],
        },
        ResponseSnapshot {
            status: 200,
            headers: vec![("Content-Type".into(), "application/octet-stream".into())],
        },
        Some(bin_entity),
        &no_headers,
    );
    let (outcome, traces) = run_traced(
        &bin_policy,
        &bin_url,
        &mut bin_msg,
        &CancellationToken::new(),
        true,
    )
    .await
    .unwrap();
    assert!(matches!(outcome, Outcome::Forward));
    assert_eq!(traces[0].outcome, "modify");
    assert_eq!(bin_msg.response.as_ref().unwrap().status, 201);
    assert_eq!(
        bin_msg.body.as_ref().unwrap().wire().as_ref(),
        &[0xfe, 0x02, 0x04]
    );

    // 3. Local mock response
    let mock_yaml = r#"
scripts:
  - name: mock
    match: '^http://api\.example\.test/mock$'
    type: request
    source: |
      $done({
        response: {
          status: 202,
          headers: { "Content-Type": "application/json", "Set-Cookie": ["a=1", "b=2"] },
          body: '{"mock":true}'
        }
      });
  - name: unreachable
    match: '^http://api\.example\.test/mock$'
    type: request
    source: '$done({abort: true});'
"#;
    let mock_policy = Policy::compile(mock_yaml).unwrap();
    let mock_url = Url::parse("http://api.example.test/mock").unwrap();
    let mut mock_msg = Message::request(
        OriginalSnapshot {
            url: mock_url.clone(),
            method: "GET".into(),
            identity_allowed: true,
            asterisk: false,
        },
        RequestSnapshot {
            url: mock_url.clone(),
            method: "GET".into(),
            headers: vec![],
        },
        None,
        &no_headers,
        false,
    );
    let (outcome, traces) = run_traced(
        &mock_policy,
        &mock_url,
        &mut mock_msg,
        &CancellationToken::new(),
        true,
    )
    .await
    .unwrap();
    match outcome {
        Outcome::Respond(local) => {
            assert_eq!(local.status, 202);
            assert_eq!(local.body.as_ref(), br#"{"mock":true}"#);
            assert_eq!(
                local
                    .headers
                    .iter()
                    .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
                    .count(),
                2
            );
        }
        _ => panic!("expected Outcome::Respond"),
    }
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].outcome, "respond");

    // 4. Abort
    let abort_policy = Policy::compile(
        "scripts:\n  - {name: stopper, match: '^http://api\\.example\\.test/stop$', type: request, source: '$done({abort: true});'}\n",
    )
    .unwrap();
    let stop_url = Url::parse("http://api.example.test/stop").unwrap();
    let mut stop_msg = Message::request(
        OriginalSnapshot {
            url: stop_url.clone(),
            method: "GET".into(),
            identity_allowed: true,
            asterisk: false,
        },
        RequestSnapshot {
            url: stop_url.clone(),
            method: "GET".into(),
            headers: vec![],
        },
        None,
        &no_headers,
        false,
    );
    let (outcome, traces) = run_traced(
        &abort_policy,
        &stop_url,
        &mut stop_msg,
        &CancellationToken::new(),
        true,
    )
    .await
    .unwrap();
    assert!(matches!(outcome, Outcome::Abort));
    assert_eq!(traces[0].outcome, "abort");

    // 5. Timeout and runtime error fail-open; subsequent valid script still applies.
    let fail_open_yaml = r#"
scripts:
  - name: first-ok
    match: '^http://api\.example\.test/failopen$'
    type: request
    source: '$done({headers: Object.assign({}, $request.headers, {"x-first": "kept"})});'
  - name: boom
    match: '^http://api\.example\.test/failopen$'
    type: request
    source: 'throw new Error("boom");'
  - name: hang
    match: '^http://api\.example\.test/failopen$'
    type: request
    timeout: 20
    source: 'while (true) {}'
  - name: invalid-output
    match: '^http://api\.example\.test/failopen$'
    type: request
    source: '$done({url: "https://invalid host/", headers: {"x-first": "wiped"}});'
  - name: last-ok
    match: '^http://api\.example\.test/failopen$'
    type: request
    source: '$done({headers: Object.assign({}, $request.headers, {"x-last": "done"})});'
"#;
    let fo_policy = Policy::compile(fail_open_yaml).unwrap();
    let fo_url = Url::parse("http://api.example.test/failopen").unwrap();
    let mut fo_msg = Message::request(
        OriginalSnapshot {
            url: fo_url.clone(),
            method: "GET".into(),
            identity_allowed: true,
            asterisk: false,
        },
        RequestSnapshot {
            url: fo_url.clone(),
            method: "GET".into(),
            headers: vec![],
        },
        None,
        &no_headers,
        false,
    );
    let (outcome, traces) = run_traced(
        &fo_policy,
        &fo_url,
        &mut fo_msg,
        &CancellationToken::new(),
        true,
    )
    .await
    .unwrap();
    assert!(matches!(outcome, Outcome::Forward));
    assert_eq!(traces.len(), 5);
    assert_eq!(traces[0].outcome, "modify");
    assert_eq!(
        (traces[1].outcome, traces[1].reason),
        ("failed", Some("error"))
    );
    assert_eq!(
        (traces[2].outcome, traces[2].reason),
        ("failed", Some("timeout"))
    );
    assert_eq!(
        (traces[3].outcome, traces[3].reason),
        ("rejected", Some("invalid-url"))
    );
    assert_eq!(traces[4].outcome, "modify");
    assert!(
        fo_msg
            .request
            .headers
            .iter()
            .any(|(k, v)| k == "x-first" && v == "kept")
    );
    assert!(
        fo_msg
            .request
            .headers
            .iter()
            .any(|(k, v)| k == "x-last" && v == "done")
    );
}

#[test]
fn plugin_scripts_enforce_per_plugin_and_total_byte_budgets() {
    // 4 managed plugins x (4 x 240 KiB = 960 KiB each) exceeds the 3 MiB total cap.
    let big_script = format!("// {}", "a".repeat(240 * 1024));
    let plugins: Vec<PluginInput> = (0..4)
        .map(|plugin_idx| {
            let mut scripts = BTreeMap::new();
            let mut entries = String::from("scripts:\n");
            for script_idx in 0..4 {
                let url = format!("https://scripts.example.test/p{plugin_idx}/s{script_idx}.js");
                use std::fmt::Write as _;
                let _ = writeln!(
                    &mut entries,
                    "  - {{name: s{script_idx}, match: '^http://example\\.test/', type: request, script-url: '{url}'}}"
                );
                scripts.insert(url, big_script.clone());
            }
            PluginInput {
                id: format!("plugin-{plugin_idx}"),
                digest: sha256_hex(&entries),
                yaml: entries,
                scripts,
            }
        })
        .collect();
    assert!(Document::parse_managed(&plugins).is_err());

    // 3 plugins (2.88 MiB total) remain within the 3 MiB total cap.
    assert!(Document::parse_managed(&plugins[..3]).is_ok());

    // Inline scripts expanded via YAML aliases still obey the 1 MiB per-plugin cap.
    let inline_200k = format!("// {}", "b".repeat(200 * 1024));
    let mut inline_yaml = format!(
        "scripts:\n  - {{name: s0, match: '^http://example\\.test/', type: request, source: &src '{inline_200k}'}}\n"
    );
    for idx in 1..6 {
        use std::fmt::Write as _;
        let _ = writeln!(
            &mut inline_yaml,
            "  - {{name: s{idx}, match: '^http://example\\.test/', type: request, source: *src}}"
        );
    }
    assert!(Document::parse(&inline_yaml).is_err());
}

#[cfg(not(feature = "inbound-http"))]
#[test]
fn http_binding_without_adapter_is_reported_as_unsupported() {
    let input = "rewrites: [{match: '^http://api\\.example\\.test/', action: reject}]";
    let candidate = Document::parse(input).unwrap().candidate();
    assert_eq!(
        candidate
            .bind_settings(&HttpSettings::default(), None)
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::Unsupported
    );
}
