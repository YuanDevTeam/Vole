//! Genuine obfs/SS under the original authenticated TLS and H1 cache.
use super::*;
use crate::{
    config::ShadowsocksCipher,
    outbound::{MemoryObfsFactory, MemoryObfsReceipt},
};

pub(super) const CIPHERS: [ShadowsocksCipher; 3] = [
    ShadowsocksCipher::Aes128Gcm,
    ShadowsocksCipher::Aes256Gcm,
    ShadowsocksCipher::Chacha20Poly1305,
];

fn closed_witness(r: &MemoryObfsReceipt) {
    assert_eq!(r.owners, 1, "{r:?}");
    assert_eq!(r.opens, 1, "{r:?}");
    assert_eq!(r.target_handshakes, 1, "{r:?}");
    assert_eq!(r.cover_requests, 1, "{r:?}");
    assert_eq!(r.cover_responses, 1, "{r:?}");
    assert_eq!(
        r.client_drops, 1,
        "actual SS client IO survived parent join: {r:?}"
    );
    assert_eq!(
        r.peer_drops, 1,
        "actual SS peer IO survived peer join: {r:?}"
    );
    assert_eq!(r.owner_cancelled, 1, "{r:?}");
    assert_eq!(r.owner_closed, 1, "{r:?}");
    assert_eq!(r.owner_wait_returned, 1, "{r:?}");
}

async fn run(cipher: ShadowsocksCipher, tls: bool, reply: Reply) {
    run_with_factory(MemoryObfsFactory::new(cipher, tls, 4096), reply, "").await;
}

pub(super) async fn run_with_factory(factory: Arc<MemoryObfsFactory>, reply: Reply, scripts: &str) {
    let scripted = !scripts.is_empty();
    let fixture = fixture(Some(b"http/1.1"), reply, scripted, scripts);
    *fixture.origin.0.obfs.lock().unwrap() = Some(factory.clone());
    carrier::exercise(
        &fixture,
        scripted,
        || factory.begin_shutdown(),
        factory.shutdown(),
    )
    .await;
    closed_witness(&factory.snapshot());
}

#[tokio::test]
async fn ss_obfs_https_h1_two_posts_share_one_authenticated_carrier() {
    for cipher in CIPHERS {
        for tls in [false, true] {
            run(cipher, tls, Reply::Persistent).await;
        }
    }
}
#[tokio::test]
async fn ss_obfs_https_h1_submitted_second_post_is_not_replayed() {
    for cipher in CIPHERS {
        for tls in [false, true] {
            run(cipher, tls, Reply::FailSecond).await;
        }
    }
}
#[tokio::test]
async fn ss_obfs_https_h1_active_stop_drops_partial_upload() {
    for cipher in CIPHERS {
        for tls in [false, true] {
            run(cipher, tls, Reply::WaitPost).await;
        }
    }
}
#[tokio::test]
async fn ss_obfs_https_h1_early_final_retires_partial_upload() {
    for cipher in CIPHERS {
        for tls in [false, true] {
            run(cipher, tls, Reply::EarlyPost).await;
        }
    }
}
