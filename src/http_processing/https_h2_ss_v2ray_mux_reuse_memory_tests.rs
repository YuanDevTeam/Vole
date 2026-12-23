//! Real SS2022/plain WS mux beneath the original authenticated TLS/HTTP cache.
//! Pure memory only; no official Go server, sockets or throughput claims.
use super::*;
use crate::{config::ShadowsocksCipher, outbound::MemoryObfsFactory};
async fn exercise(mode: PostReply) {
    for cipher in [
        ShadowsocksCipher::Aes128Gcm,
        ShadowsocksCipher::Aes256Gcm,
        ShadowsocksCipher::Chacha20Poly1305,
    ] {
        let factory = MemoryObfsFactory::new_v2ray_mux(cipher, 4096);
        let weak = Arc::downgrade(&factory);
        super::ss_obfs_reuse::run_with_factory(factory.clone(), mode).await;
        let receipt = factory.snapshot();
        assert!(receipt.owners > 0, "actual mux factory was not entered");
        assert_eq!(
            receipt.mux_new, receipt.owners,
            "one New per actual WS/SS carrier: {receipt:?}"
        );
        drop(factory);
        assert!(
            weak.upgrade().is_none(),
            "HTTP parent retained the carrier factory"
        );
    }
}

#[tokio::test]
async fn ss_v2ray_mux_https_h2_two_posts_share_one_authenticated_carrier() {
    exercise(PostReply::Complete).await;
}

#[tokio::test]
async fn ss_v2ray_mux_https_h2_submitted_second_post_is_not_replayed() {
    exercise(PostReply::FailSecond).await;
}

#[tokio::test]
async fn ss_v2ray_mux_https_h2_active_stop_drops_partial_upload() {
    exercise(PostReply::Wait).await;
}

#[tokio::test]
async fn ss_v2ray_mux_https_h2_early_final_retires_uncertain_upload() {
    exercise(PostReply::Early).await;
}

#[tokio::test]
async fn ss_v2ray_mux_https_h2_native_then_js_reuses_one_authenticated_carrier() {
    // The extra native header is deliberately unacceptable to post_response.
    // Only the response script restores its required value after checking the
    // native body; request-script output is independently read by the origin.
    const SCRIPTS: &str = r#"  - name: mark-before
    match: '^https://a\.test/'
    type: response
    source: '$done({ headers: Object.assign({}, $response.headers, { "x-proof": "before-js" }) });'
  - name: actual-request-body
    match: '^https://a\.test/'
    type: request
    require-body: true
    source: |
      const found = Object.keys($request.headers).some(
        (k) => k.toLowerCase() === "x-request" && $request.headers[k] === "native"
      );
      if (!found || $request.body !== "original") { $done({ abort: true }); }
      else { $done({ body: "transformed" }); }
  - name: actual-response-proof
    match: '^https://a\.test/'
    type: response
    require-body: true
    source: |
      const found = Object.keys($response.headers).some(
        (k) => k.toLowerCase() === "x-proof" && $response.headers[k] === "before-js"
      );
      if (!found || $response.body !== "from_origin") { $done({ abort: true }); }
      else {
        const headers = Object.assign({}, $response.headers, { "x-proof": "native" });
        $done({ headers, body: $response.body });
      }
"#;
    for cipher in [
        ShadowsocksCipher::Aes128Gcm,
        ShadowsocksCipher::Aes256Gcm,
        ShadowsocksCipher::Chacha20Poly1305,
    ] {
        let factory = MemoryObfsFactory::new_v2ray_mux(cipher, 4096);
        let weak = Arc::downgrade(&factory);
        super::ss_obfs_reuse::run_scripted_with_factory(factory.clone(), SCRIPTS).await;
        let receipt = factory.snapshot();
        assert_eq!((receipt.owners, receipt.mux_new), (1, 1), "{receipt:?}");
        drop(factory);
        assert!(
            weak.upgrade().is_none(),
            "scripted HTTP parent retained factory"
        );
    }
}
