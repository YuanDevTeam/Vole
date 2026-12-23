//! Real H1 framing + QuickJS-NG Surge script runtime, with only in-memory peer I/O.
use super::*;

async fn exchange(yaml: &str, request: &[u8]) -> (String, Arc<Origin>) {
    exchange_policy(Policy::compile(yaml).unwrap(), request).await
}

async fn exchange_policy(policy: Arc<Policy>, request: &[u8]) -> (String, Arc<Origin>) {
    let origin = Arc::new(Origin::default());
    let context = HttpContext::new(policy, origin.clone(), SecurityContext::new());
    let (mut client, mut server) = tokio::io::duplex(16 * 1024);
    let task = tokio::spawn(async move {
        context
            .serve_h1(
                &mut server,
                session(),
                Scheme::Http,
                CancellationToken::new(),
            )
            .await
            .unwrap();
    });
    client.write_all(request).await.unwrap();
    let mut response = String::new();
    timeout(Duration::from_secs(5), client.read_to_string(&mut response))
        .await
        .unwrap()
        .unwrap();
    task.await.unwrap();
    origin.join().await;
    (response, origin)
}

#[tokio::test]
async fn request_script_sees_prior_headers_and_responds_without_upstream() {
    let (response, origin) = exchange(
        r#"
scripts:
  - name: prepare
    match: '^http://old\.invalid/'
    type: request
    source: |
      const headers = Object.assign({}, $request.headers, { "X-First": "ready" });
      $done({ headers });
  - name: local
    match: '^http://old\.invalid/'
    type: request
    source: |
      const found = Object.keys($request.headers).some(
        (k) => k.toLowerCase() === "x-first" && $request.headers[k] === "ready"
      );
      if (!found) {
        $done({ abort: true });
      } else {
        $done({ response: { status: 200, body: "local-quickjs" } });
      }
"#,
        b"GET /a HTTP/1.1\r\nHost: old.invalid\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.ends_with("\r\n\r\nlocal-quickjs"), "{response}");
    assert!(origin.sessions.lock().unwrap().is_empty());
}

#[tokio::test]
async fn staged_response_scripts_read_argument_and_cached_script_url() {
    use super::config::{Document, PluginInput};
    use sha2::{Digest as _, Sha256};

    let script_url = "https://scripts.example.test/annotate.js";
    let yaml = r#"
scripts:
  - name: invalid-url-rejected
    match: '^http://old\.invalid/'
    type: request
    source: |
      $done({
        url: "http://invalid host/redirect",
        headers: Object.assign({}, $request.headers, { "x-unauthorized": "leaked" })
      });
  - name: same-origin-rewrite
    match: '^http://old\.invalid/'
    type: request
    source: '$done({ url: "http://old.invalid/same-origin" });'
  - name: response-argument
    match: '^http://old\.invalid/'
    type: response
    argument: 'profile=beta&version=3'
    script-url: '__SCRIPT_URL__'
"#
    .replace("__SCRIPT_URL__", script_url);
    let cached_js = r#"
const params = new URLSearchParams($argument);
if ($response.status !== 200 || params.get("version") !== "3") {
  $done({ abort: true });
} else {
  const headers = Object.assign({}, $response.headers, {
    "x-script-profile": params.get("profile")
  });
  $done({ headers });
}
"#;
    let policy = Document::parse_managed(&[PluginInput {
        id: "managed-http-test".into(),
        digest: Sha256::digest(yaml.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
        yaml,
        scripts: [(script_url.into(), cached_js.into())].into(),
    }])
    .unwrap()
    .static_policy()
    .unwrap();
    let (response, origin) = exchange_policy(
        policy,
        b"GET /a HTTP/1.1\r\nHost: old.invalid\r\nX-Mode: original\r\nConnection: close\r\n\r\n",
    )
    .await;
    let response = response.to_ascii_lowercase();
    assert!(response.starts_with("http/1.1 200"), "{response}");
    assert!(
        response.contains("x-script-profile: beta\r\n"),
        "{response}"
    );
    assert!(response.ends_with("\r\n\r\nok"), "{response}");
    assert_eq!(origin.sessions.lock().unwrap().len(), 1);
    let heads = origin.heads.lock().unwrap();
    assert!(
        heads[0].starts_with("GET /same-origin HTTP/1.1"),
        "{heads:?}"
    );
    assert!(!heads[0].contains("x-unauthorized"), "{heads:?}");
}

#[tokio::test]
async fn response_scripts_preserve_success_before_invalid_output() {
    let (response, origin) = exchange(
        r#"
scripts:
  - name: first
    match: '^http://old\.invalid/'
    type: response
    require-body: true
    source: '$done({ body: "native:" + $response.body });'
  - name: change
    match: '^http://old\.invalid/'
    type: response
    require-body: true
    source: '$done({ body: $response.body + ":js" });'
  - name: invalid
    match: '^http://old\.invalid/'
    type: response
    require-body: true
    source: '$done({ status: 204, body: "must-roll-back" });'
  - name: final
    match: '^http://old\.invalid/'
    type: response
    source: '$done({ status: 201, headers: Object.assign({}, $response.headers, { "x-final": "yes" }) });'
"#,
        b"GET /a HTTP/1.1\r\nHost: old.invalid\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 201"), "{response}");
    assert!(
        response.to_ascii_lowercase().contains("x-final: yes\r\n"),
        "{response}"
    );
    assert!(response.ends_with("\r\n\r\nnative:ok:js"), "{response}");
    assert_eq!(origin.sessions.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn request_url_scripts_match_u0_and_only_connect_the_final_target() {
    let (response, origin) = exchange(
        r#"
scripts:
  - name: middle
    match: '^http://old\.invalid/'
    type: request
    source: '$done({ url: "http://middle.invalid/" });'
  - name: original
    match: '^http://old\.invalid/'
    type: request
    source: '$done({ url: "http://final.invalid:8081/end" });'
  - name: set-final-auth
    match: '^http://old\.invalid/'
    type: request
    source: |
      const hasOldCred = Object.keys($request.headers).some(
        (k) => k.toLowerCase() === "authorization" || k.toLowerCase() === "cookie"
      );
      if ($request.url !== "http://final.invalid:8081/end" || hasOldCred) {
        $done({ abort: true });
      } else {
        const headers = Object.assign({}, $request.headers, { "Authorization": "Bearer final" });
        $done({ headers });
      }
  - name: should-not-match
    match: '^http://final\.invalid:8081/'
    type: request
    source: '$done({ abort: true });'
"#,
        b"GET /a HTTP/1.1\r\nHost: old.invalid\r\nAuthorization: old-secret\r\nCookie: old-cookie\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.ends_with("\r\n\r\nok"));
    let sessions = origin.sessions.lock().unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(
        sessions[0].destination,
        Destination::domain("final.invalid", 8081).unwrap()
    );
    let heads = origin.heads.lock().unwrap();
    assert!(heads[0].starts_with("GET /end HTTP/1.1"));
    assert!(
        heads[0]
            .to_ascii_lowercase()
            .contains("authorization: bearer final")
    );
    assert!(!heads[0].contains("old-secret"));
    assert!(!heads[0].contains("old-cookie"));
}
