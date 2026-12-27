use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

#[tokio::test]
async fn mapped_path_joins_on_owner_revocation_and_reports_live_io_failure() {
    struct BoundRead {
        started: Arc<Notify>,
        closed: Arc<Notify>,
        failure: CancellationToken,
    }
    #[async_trait::async_trait]
    impl DatagramTransport for BoundRead {
        fn supports_shared_destinations(&self) -> bool {
            false
        }
        async fn send(&mut self, _: Datagram) -> Result<(), DispatchError> {
            Ok(())
        }
        async fn receive(&mut self) -> Result<Datagram, DispatchError> {
            self.started.notify_one();
            self.failure.cancelled().await;
            Err(DispatchError::NetworkUnreachable)
        }
        async fn close(&mut self) -> Result<(), DispatchError> {
            self.closed.notify_one();
            Ok(())
        }
    }

    let peer = "192.0.2.1:443".parse().unwrap();
    for revoke in [true, false] {
        let owner = CancellationToken::new();
        let failure = if revoke {
            owner.clone()
        } else {
            CancellationToken::new()
        };
        let started = Arc::new(Notify::new());
        let closed = Arc::new(Notify::new());
        let (socket, driver) = attach_mapped_on_network(
            Box::new(BoundRead {
                started: started.clone(),
                closed: closed.clone(),
                failure: failure.clone(),
            }),
            peer,
            peer,
            DatagramBudget::new(1400, 1400),
            Some(owner.clone().cancelled_owned()),
        )
        .unwrap();
        socket
            .try_send(&quinn::udp::Transmit {
                destination: peer,
                ecn: None,
                contents: b"packet",
                segment_size: None,
                src_ip: None,
            })
            .unwrap();
        tokio::time::timeout(CLOSE_TIMEOUT, started.notified())
            .await
            .unwrap();
        failure.cancel();
        tokio::time::timeout(CLOSE_TIMEOUT, closed.notified())
            .await
            .unwrap();
        let joined = driver.stop().await;
        if revoke {
            joined.unwrap();
        } else {
            assert_eq!(joined.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
            assert!(!owner.is_cancelled());
        }
    }
}

struct Sink {
    sent: Arc<AtomicUsize>,
    changed: Arc<Notify>,
}
#[async_trait::async_trait]
impl DatagramTransport for Sink {
    fn supports_shared_destinations(&self) -> bool {
        false
    }

    async fn send(&mut self, _: Datagram) -> Result<(), DispatchError> {
        self.sent.fetch_add(1, Ordering::AcqRel);
        self.changed.notify_one();
        Ok(())
    }
    async fn receive(&mut self) -> Result<Datagram, DispatchError> {
        std::future::pending().await
    }
}
#[tokio::test]
async fn quic_memory_coalesced_notifications_drain_all_queued_packets_without_rx() {
    let sent = Arc::new(AtomicUsize::new(0));
    let changed = Arc::new(Notify::new());
    let peer = "192.0.2.1:443".parse().unwrap();
    let (socket, driver) = attach(
        Box::new(Sink {
            sent: sent.clone(),
            changed: changed.clone(),
        }),
        peer,
        DatagramBudget::new(1400, 1400),
    )
    .unwrap();
    // No await until all notifications have coalesced. The peer never
    // replies, so queued output must itself keep the owner runnable.
    for _ in 0..16 {
        socket
            .try_send(&quinn::udp::Transmit {
                destination: peer,
                ecn: None,
                contents: b"packet",
                segment_size: None,
                src_ip: None,
            })
            .unwrap();
    }
    let result = tokio::time::timeout(std::time::Duration::from_secs(1), async {
        while sent.load(Ordering::Acquire) < 16 {
            changed.notified().await;
        }
    })
    .await;
    driver.stop().await.unwrap();
    assert!(result.is_ok());
    assert_eq!(sent.load(Ordering::Acquire), 16);
}
