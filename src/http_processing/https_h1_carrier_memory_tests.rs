//! Exercise the same authenticated HTTP/1.1 exchanges over each real memory carrier.
use super::*;

// Scripts check the native transformations first. Headers and uploaded bytes
// at the origin and client reveal a script failure or rollback.
#[cfg(target_vendor = "apple")]
pub(super) const SCRIPTS: &str = r#"      - match: {url-regex: '^https://a\.test/'}
        request:
          headers:
            - {set: {x-native-request: before-js}}
      - match: {url-regex: '^https://a\.test/'}
        name: actual-request-body
        request:
          js:
            body: text
            source: |
              function rewrite(input) {
                let found = false;
                for (let i = 0; i < input.request.headers.length; i++) {
                  let header = input.request.headers[i];
                  if (header.name === "x-native-request" && header.value === "before-js") found = true;
                }
                if (!found || input.body.data !== "original") return {type:"abort"};
                return {type:"modify",headers:[{op:"set",name:"x-js-request",values:["transformed"]}],body:{kind:"text",data:"transformed"}};
              }
      - match: {url-regex: '^https://a\.test/'}
        name: actual-response-body
        response:
          js:
            body: text
            source: |
              function rewrite(input) {
                let found = false;
                for (let i = 0; i < input.response.headers.length; i++) {
                  let header = input.response.headers[i];
                  if (header.name === "x-native-proof" && header.value === "memory-tls") found = true;
                }
                if (!found || input.body.data !== "changed") return {type:"abort"};
                return {type:"modify",headers:[{op:"set",name:"x-js-response",values:["native-then-js"]}],body:{kind:"text",data:"Changed"}};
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
