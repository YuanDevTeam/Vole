//! Actual plain VMess HTTP cover under the original TLS/H1 cache.
//! Pure memory model; no official peer, downstream MITM or performance claim.
use super::*;
use crate::outbound::{
    MemoryVmessHttpCoverFactory, MemoryVmessHttpCoverReceipt, vmess::BodyCipher,
};

const CIPHERS: [BodyCipher; 4] = [
    BodyCipher::Auto,
    BodyCipher::None,
    BodyCipher::Aes128Gcm,
    BodyCipher::Chacha20Poly1305,
];

fn closed_witness(r: &MemoryVmessHttpCoverReceipt) {
    assert_eq!(r.owners, 1, "{r:?}");
    assert_eq!(r.opens, 1, "{r:?}");
    assert_eq!(r.target_handshakes, 1, "{r:?}");
    assert_eq!(r.cover_requests, 1, "{r:?}");
    assert_eq!(r.cover_responses, 1, "{r:?}");
    assert_eq!(
        r.client_drops, 1,
        "actual VMess client IO survived parent join: {r:?}"
    );
    assert_eq!(
        r.peer_drops, 1,
        "actual VMess peer IO survived peer join: {r:?}"
    );
    assert_eq!(r.owner_cancelled, 1, "{r:?}");
    assert_eq!(r.owner_closed, 1, "{r:?}");
    assert_eq!(r.owner_wait_returned, 1, "{r:?}");
    assert_eq!(r.owner_tasks_empty, 1, "{r:?}");
    assert_eq!(r.auth_failures, 0, "{r:?}");
}

async fn run(cipher: BodyCipher, reply: Reply, scripts: &str) {
    let scripted = !scripts.is_empty();
    let factory = MemoryVmessHttpCoverFactory::new(cipher, 4096);
    let weak = Arc::downgrade(&factory);
    let fixture = fixture(Some(b"http/1.1"), reply, scripted, scripts);
    *fixture.origin.0.vmess_http_cover.lock().unwrap() = Some(factory.clone());
    carrier::exercise(
        &fixture,
        scripted,
        || factory.begin_shutdown(),
        factory.shutdown(),
    )
    .await;
    let receipt = factory.snapshot();
    drop(fixture);
    drop(factory);
    assert!(
        weak.upgrade().is_none(),
        "HTTP parent retained the actual VMess factory"
    );
    closed_witness(&receipt);
}

#[tokio::test]
async fn vmess_http_cover_https_h1_two_posts_share_one_authenticated_carrier() {
    for cipher in CIPHERS {
        run(cipher, Reply::Persistent, "").await;
    }
}
#[tokio::test]
async fn vmess_http_cover_https_h1_submitted_second_post_is_not_replayed() {
    for cipher in CIPHERS {
        run(cipher, Reply::FailSecond, "").await;
    }
}
#[tokio::test]
async fn vmess_http_cover_https_h1_active_stop_drops_partial_upload() {
    for cipher in CIPHERS {
        run(cipher, Reply::WaitPost, "").await;
    }
}
#[tokio::test]
async fn vmess_http_cover_https_h1_early_final_retires_uncertain_upload() {
    for cipher in CIPHERS {
        run(cipher, Reply::EarlyPost, "").await;
    }
}

#[cfg(target_vendor = "apple")]
#[tokio::test]
async fn vmess_http_cover_https_h1_native_then_js_reuses_one_authenticated_carrier() {
    for cipher in CIPHERS {
        run(cipher, Reply::Persistent, carrier::SCRIPTS).await;
    }
}
