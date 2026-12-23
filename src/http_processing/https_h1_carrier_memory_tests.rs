//! Exercise the same authenticated HTTP/1.1 exchanges over each real memory carrier.
use super::*;

// Scripts check the native transformations first. Headers and uploaded bytes
// at the origin and client reveal a script failure or rollback.
pub(super) const SCRIPTS: &str = r#"  - name: req-before
    match: '^https://a\.test/'
    type: request
    source: '$done({ headers: Object.assign({}, $request.headers, { "x-native-request": "before-js" }) });'
  - name: actual-request-body
    match: '^https://a\.test/'
    type: request
    require-body: true
    source: |
      const found = Object.keys($request.headers).some(
        (k) => k.toLowerCase() === "x-native-request" && $request.headers[k] === "before-js"
      );
      if (!found || $request.body !== "original") { $done({ abort: true }); }
      else {
        const headers = Object.assign({}, $request.headers, { "x-js-request": "transformed" });
        $done({ headers, body: "transformed" });
      }
  - name: actual-response-body
    match: '^https://a\.test/'
    type: response
    require-body: true
    source: |
      const found = Object.keys($response.headers).some(
        (k) => k.toLowerCase() === "x-native-proof" && $response.headers[k] === "memory-tls"
      );
      if (!found || $response.body !== "changed") { $done({ abort: true }); }
      else {
        const headers = Object.assign({}, $response.headers, { "x-js-response": "native-then-js" });
        $done({ headers, body: "Changed" });
      }
"#;

fn response_witness(result: io::Result<(String, Vec<u8>)>, scripted: bool) {
    if scripted {
        let (head, _) = result.as_ref().expect("scripted response must complete");
        assert!(
            head.to_ascii_lowercase()
                .contains("x-js-response: native-then-js"),
            "actual response script witness missing"
        );
    }
    let expected: &[u8] = if scripted { b"Changed" } else { b"origin" };
    native_response(result, expected);
}

pub(super) async fn exercise(
    fixture: &Fixture,
    scripted: bool,
    begin_shutdown: impl Fn(),
    shutdown: impl Future<Output = ()>,
) {
    let reply = fixture.origin.0.reply;
    let mut running = start(fixture);
    let result = AssertUnwindSafe(async {
        timeout(WAIT * 3, async {
            match reply {
                Reply::Persistent | Reply::FailSecond => {
                    let first = fixed_post(&mut running, "/one", b"original").await;
                    response_witness(first, scripted);
                    let second = fixed_post(&mut running, "/two", b"original").await;
                    if matches!(reply, Reply::FailSecond) {
                        if let Ok((head, body)) = second {
                            let response = framing::ResponseHead::parse(head.as_bytes())?;
                            assert!(matches!(response.status, 400 | 502));
                            assert!(body.is_empty());
                        }
                    } else {
                        response_witness(second, scripted);
                        // Stop a genuinely idle carrier while downstream stays open.
                        begin_shutdown();
                    }
                }
                Reply::WaitPost | Reply::EarlyPost => {
                    let partial =
                        b"POST /partial HTTP/1.1\r\nHost: a.test\r\nContent-Length: 65536\r\n\r\nx";
                    running.client.get_mut().write_all(partial).await?;
                    if matches!(reply, Reply::WaitPost) {
                        timeout(WAIT, fixture.origin.0.partial.notified())
                            .await
                            .map_err(|_| {
                                io::Error::new(io::ErrorKind::TimedOut, "actual partial upload")
                            })?;
                        begin_shutdown();
                    } else {
                        let head = framing::read_head(&mut running.client, 32768).await?;
                        let response = framing::ResponseHead::parse(&head)?;
                        let mut body = Vec::new();
                        framing::transfer_body(
                            &mut running.client,
                            &mut body,
                            response.body("POST"),
                            WAIT,
                            response.trailer_blocklist(),
                            false,
                        )
                        .await?;
                        let mut tail = [0; 1];
                        assert_eq!(running.client.read(&mut tail).await?, 0);
                        assert_eq!(body, b"origin");
                        assert!(
                            String::from_utf8(head)
                                .unwrap()
                                .to_ascii_lowercase()
                                .contains("connection: close")
                        );
                    }
                }
                _ => unreachable!("expected completed or partial POST"),
            }
            Ok::<_, io::Error>(())
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "H1 memory exchange timed out"))?
    })
    .catch_unwind()
    .await;
    // Cleanup still runs if the handshake, exchange or response assertions fail.
    let serving = finish_with_shutdown(running, fixture, shutdown).await;
    match result {
        Ok(result) => result.unwrap(),
        Err(panic) => std::panic::resume_unwind(panic),
    }
    assert_eq!(fixture.origin.count(&fixture.origin.0.opens), 1);
    assert_eq!(fixture.origin.count(&fixture.origin.0.accepts), 1);
    assert_eq!(
        *fixture.origin.0.sni.lock().unwrap(),
        vec!["a.test".to_owned()]
    );
    assert_eq!(
        *fixture.origin.0.negotiated.lock().unwrap(),
        vec![Some(b"http/1.1".to_vec())]
    );
    let expected_heads = if matches!(reply, Reply::Persistent | Reply::FailSecond) {
        2
    } else {
        1
    };
    assert_eq!(
        fixture.origin.count(&fixture.origin.0.prepares),
        expected_heads
    );
    let heads = fixture.origin.0.heads.lock().unwrap();
    assert_eq!(heads.len(), expected_heads);
    assert!(
        heads
            .iter()
            .all(|head| head.to_ascii_lowercase().contains("connection: keep-alive"))
    );
    if scripted {
        assert!(
            heads.iter().all(|head| {
                head.to_ascii_lowercase()
                    .contains("x-js-request: transformed")
            }),
            "actual request script witness missing at origin"
        );
    }
    let uploads = fixture.origin.0.uploads.lock().unwrap();
    let complete_body: &[u8] = if scripted {
        b"transformed"
    } else {
        b"original"
    };
    let expected = match reply {
        Reply::Persistent => vec![complete_body.to_vec(), complete_body.to_vec()],
        Reply::FailSecond => vec![complete_body.to_vec()],
        _ => vec![b"x".to_vec()],
    };
    assert_eq!(*uploads, expected);
    match reply {
        Reply::FailSecond => assert!(
            serving.is_err(),
            "submitted second POST did not reach its fault"
        ),
        Reply::WaitPost => {
            if let Err(error) = serving {
                assert_eq!(
                    error.kind(),
                    io::ErrorKind::ConnectionAborted,
                    "partial upload must finish normally or observe the explicit node cancellation"
                );
            }
        }
        _ => serving.expect("normal HTTP parent failed"),
    }
}
