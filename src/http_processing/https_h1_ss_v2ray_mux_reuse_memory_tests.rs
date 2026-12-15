//! Real SS2022/plain WS mux beneath the original authenticated TLS/HTTP cache.
//! Pure memory only; no official Go server, sockets or throughput claims.
use super::*;
use crate::outbound::MemoryObfsFactory;

async fn exercise(mode: Reply, scripts: &str) {
    for cipher in ss_obfs_reuse::CIPHERS {
        let factory = MemoryObfsFactory::new_v2ray_mux(cipher, 4096);
        let weak = Arc::downgrade(&factory);
        ss_obfs_reuse::run_with_factory(factory.clone(), mode, scripts).await;
        let receipt = factory.snapshot();
        assert_eq!(receipt.owners, 1, "{receipt:?}");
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
async fn ss_v2ray_mux_https_h1_two_posts_share_one_authenticated_carrier() {
    exercise(Reply::Persistent, "").await;
}

#[tokio::test]
async fn ss_v2ray_mux_https_h1_submitted_second_post_is_not_replayed() {
    exercise(Reply::FailSecond, "").await;
}

#[tokio::test]
async fn ss_v2ray_mux_https_h1_active_stop_drops_partial_upload() {
    exercise(Reply::WaitPost, "").await;
}

#[tokio::test]
async fn ss_v2ray_mux_https_h1_early_final_retires_uncertain_upload() {
    exercise(Reply::EarlyPost, "").await;
}

#[cfg(target_vendor = "apple")]
#[tokio::test]
async fn ss_v2ray_mux_https_h1_native_then_js_reuses_one_authenticated_carrier() {
    exercise(Reply::Persistent, carrier::SCRIPTS).await;
}
