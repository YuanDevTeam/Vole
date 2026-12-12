//! Independent implementation of the public Salamander wire specification.
//! This is obfuscation, not authentication; QUIC authenticates decoded packets.
use crate::{
    dispatch::{DatagramBudget, DatagramTransport, DispatchError},
    session::{Datagram, Destination},
};
use async_trait::async_trait;
use blake2::{Blake2b256, Digest};
use bytes::{Buf, Bytes, BytesMut};
use std::io;

pub(super) const OVERHEAD: u16 = 8;

pub(super) fn wrap(
    inner: Box<dyn DatagramTransport>,
    password: &str,
) -> Box<dyn DatagramTransport> {
    let mut base_hash = Blake2b256::new();
    base_hash.update(password.as_bytes());
    Box::new(Salamander { inner, base_hash })
}
struct Salamander {
    inner: Box<dyn DatagramTransport>,
    base_hash: Blake2b256,
}

fn xor_key(key: &[u8; 32], payload: &mut [u8]) {
    let words = [
        u64::from_ne_bytes(key[0..8].try_into().unwrap()),
        u64::from_ne_bytes(key[8..16].try_into().unwrap()),
        u64::from_ne_bytes(key[16..24].try_into().unwrap()),
        u64::from_ne_bytes(key[24..32].try_into().unwrap()),
    ];
    let (chunks, remainder) = payload.as_chunks_mut::<32>();
    for chunk in chunks {
        let (slots, _) = chunk.as_chunks_mut::<8>();
        for (slot, word) in slots.iter_mut().zip(words) {
            let value = u64::from_ne_bytes(*slot) ^ word;
            *slot = value.to_ne_bytes();
        }
    }
    for (byte, key_byte) in remainder.iter_mut().zip(key.iter()) {
        *byte ^= *key_byte;
    }
}

fn mask_with_base(base_hash: &Blake2b256, salt: &[u8], payload: &mut [u8]) {
    let mut hash = base_hash.clone();
    hash.update(salt);
    let key: [u8; 32] = hash.finalize().into();
    xor_key(&key, payload);
}

fn encode_with_base(base_hash: &Blake2b256, salt: [u8; 8], payload: &[u8]) -> Bytes {
    let mut wire = BytesMut::with_capacity(payload.len() + usize::from(OVERHEAD));
    wire.extend_from_slice(&salt);
    wire.extend_from_slice(payload);
    mask_with_base(base_hash, &salt, &mut wire[8..]);
    wire.freeze()
}

fn decode_with_base(base_hash: &Blake2b256, wire: Bytes) -> Option<Bytes> {
    if wire.len() <= usize::from(OVERHEAD) {
        return None;
    }
    match wire.try_into_mut() {
        Ok(mut buffer) => {
            let mut salt = [0u8; 8];
            salt.copy_from_slice(&buffer[..8]);
            buffer.advance(usize::from(OVERHEAD));
            mask_with_base(base_hash, &salt, &mut buffer);
            Some(buffer.freeze())
        }
        Err(wire) => {
            let mut payload = wire[8..].to_vec();
            mask_with_base(base_hash, &wire[..8], &mut payload);
            Some(payload.into())
        }
    }
}

#[cfg(test)]
fn encode(password: &[u8], salt: [u8; 8], payload: &[u8]) -> Bytes {
    let mut base_hash = Blake2b256::new();
    base_hash.update(password);
    encode_with_base(&base_hash, salt, payload)
}

#[cfg(test)]
fn decode(password: &[u8], wire: Bytes) -> Option<Bytes> {
    let mut base_hash = Blake2b256::new();
    base_hash.update(password);
    decode_with_base(&base_hash, wire)
}

#[async_trait]
impl DatagramTransport for Salamander {
    fn supports_shared_destinations(&self) -> bool {
        self.inner.supports_shared_destinations()
    }

    fn supports_poll_receive(&self) -> bool {
        self.inner.supports_poll_receive()
    }
    fn poll_receive(
        &mut self,
        context: &mut std::task::Context<'_>,
        scratch: &mut Vec<u8>,
    ) -> std::task::Poll<Result<Datagram, DispatchError>> {
        for _ in 0..crate::limits::IO_POLL_BUDGET {
            let mut packet = std::task::ready!(self.inner.poll_receive(context, scratch))?;
            let maximum = self.inner.payload_budget(&packet.remote).receive();
            if packet.payload.len() > usize::from(maximum) {
                continue;
            }
            if let Some(payload) = decode_with_base(&self.base_hash, packet.payload) {
                packet.payload = payload;
                return std::task::Poll::Ready(Ok(packet));
            }
        }
        context.waker().wake_by_ref();
        std::task::Poll::Pending
    }
    fn payload_budget(&self, peer: &Destination) -> DatagramBudget {
        self.inner.payload_budget(peer).subtract_overhead(8, 8)
    }
    fn send_owned(
        &mut self,
        packet: Datagram,
    ) -> Result<crate::dispatch::OwnedDatagramSend, Datagram> {
        if packet.payload.is_empty()
            || packet.payload.len() > usize::from(self.payload_budget(&packet.remote).transmit())
        {
            return Err(packet);
        }
        let mut encoded = packet;
        let plain = std::mem::take(&mut encoded.payload);
        encoded.payload = encode_with_base(&self.base_hash, rand::random(), &plain);
        self.inner.send_owned(encoded).map_err(|mut packet| {
            packet.payload = plain;
            packet
        })
    }
    #[cfg(windows)]
    fn send_batch_owned(
        &mut self,
        mut datagrams: Vec<Datagram>,
    ) -> Result<crate::dispatch::OwnedDatagramBatchSend, Vec<Datagram>> {
        if datagrams.is_empty()
            || datagrams.iter().any(|packet| {
                packet.payload.is_empty()
                    || packet.payload.len()
                        > usize::from(self.payload_budget(&packet.remote).transmit())
            })
        {
            return Err(datagrams);
        }
        let mut plains = Vec::with_capacity(datagrams.len());
        for packet in &mut datagrams {
            let plain = std::mem::take(&mut packet.payload);
            packet.payload = encode_with_base(&self.base_hash, rand::random(), &plain);
            plains.push(plain);
        }
        self.inner
            .send_batch_owned(datagrams)
            .map_err(|mut failed| {
                for (packet, plain) in failed.iter_mut().zip(plains) {
                    packet.payload = plain;
                }
                failed
            })
    }
    async fn send(&mut self, mut packet: Datagram) -> Result<(), DispatchError> {
        if packet.payload.is_empty()
            || packet.payload.len() > usize::from(self.payload_budget(&packet.remote).transmit())
        {
            return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
        }
        packet.payload = encode_with_base(&self.base_hash, rand::random(), &packet.payload);
        self.inner.send(packet).await
    }
    async fn receive(&mut self) -> Result<Datagram, DispatchError> {
        loop {
            for _ in 0..crate::limits::IO_POLL_BUDGET {
                let mut packet = self.inner.receive().await?;
                let maximum = self.inner.payload_budget(&packet.remote).receive();
                if packet.payload.len() > usize::from(maximum) {
                    continue;
                }
                if let Some(payload) = decode_with_base(&self.base_hash, packet.payload) {
                    packet.payload = payload;
                    return Ok(packet);
                }
            }
            tokio::task::yield_now().await;
        }
    }
    async fn close(&mut self) -> Result<(), DispatchError> {
        self.inner.close().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        task::{Context, Poll},
    };
    use tokio::sync::mpsc;

    struct Packets {
        shared: bool,
        first: Destination,
        send: mpsc::Sender<Datagram>,
        receive: mpsc::Receiver<Datagram>,
        closed: Arc<AtomicBool>,
    }

    #[async_trait]
    impl DatagramTransport for Packets {
        fn supports_shared_destinations(&self) -> bool {
            self.shared
        }

        fn payload_budget(&self, _: &Destination) -> DatagramBudget {
            DatagramBudget::new(2048, 2048)
        }

        fn supports_poll_receive(&self) -> bool {
            true
        }

        fn poll_receive(
            &mut self,
            cx: &mut Context<'_>,
            _: &mut Vec<u8>,
        ) -> Poll<Result<Datagram, DispatchError>> {
            if self.closed.load(Ordering::Acquire) {
                return Poll::Ready(Err(DispatchError::NotAllowed));
            }
            self.receive
                .poll_recv(cx)
                .map(|packet| packet.ok_or(DispatchError::NotAllowed))
        }

        fn send_owned(
            &mut self,
            packet: Datagram,
        ) -> Result<crate::dispatch::OwnedDatagramSend, Datagram> {
            if self.closed.load(Ordering::Acquire) || (!self.shared && packet.remote != self.first)
            {
                return Err(packet);
            }
            let send = self.send.clone();
            Ok(Box::pin(async move {
                send.send(packet)
                    .await
                    .map_err(|_| DispatchError::NotAllowed)
            }))
        }

        async fn send(&mut self, packet: Datagram) -> Result<(), DispatchError> {
            self.send_owned(packet)
                .map_err(|_| DispatchError::NotAllowed)?
                .await
        }

        async fn receive(&mut self) -> Result<Datagram, DispatchError> {
            std::future::poll_fn(|cx| self.poll_receive(cx, &mut Vec::new())).await
        }

        async fn close(&mut self) -> Result<(), DispatchError> {
            self.closed.store(true, Ordering::Release);
            Ok(())
        }
    }

    #[tokio::test]
    async fn salamander_memory_and_pacer_preserve_address_sharing_owned_send_and_close() {
        for shared in [false, true] {
            let (send, mut sent) = mpsc::channel(4);
            let (reply, receive) = mpsc::channel(4);
            let closed = Arc::new(AtomicBool::new(false));
            let first = Destination::Ip("192.0.2.1:443".parse().unwrap());
            let second = Destination::Ip("[2001:db8::2]:8443".parse().unwrap());
            let mut wrapped = Arc::new(super::super::bandwidth::Bandwidth::default()).wrap(
                wrap(
                    Box::new(Packets {
                        shared,
                        first: first.clone(),
                        send,
                        receive,
                        closed: closed.clone(),
                    }),
                    "memory-obfs",
                ),
                1400,
            );
            assert_eq!(wrapped.supports_shared_destinations(), shared);
            assert!(wrapped.supports_poll_receive());
            assert_eq!(
                wrapped.payload_budget(&first),
                DatagramBudget::new(2040, 2040)
            );
            for (index, remote) in [first.clone(), second.clone()].into_iter().enumerate() {
                let packet = Datagram {
                    remote: remote.clone(),
                    payload: Bytes::from_static(b"addressed QUIC payload"),
                    sniffed_domain: None,
                };
                if !shared && index == 1 {
                    assert!(wrapped.send(packet).await.is_err());
                    assert!(sent.try_recv().is_err());
                    continue;
                }
                if index == 0 {
                    wrapped.send(packet.clone()).await.unwrap();
                } else {
                    wrapped
                        .send_owned(packet.clone())
                        .expect("owned send supported")
                        .await
                        .unwrap();
                }
                let wire = sent.recv().await.unwrap();
                assert_eq!(wire.remote, remote);
                assert_eq!(
                    wire.payload.len(),
                    packet.payload.len() + usize::from(OVERHEAD)
                );
                assert_eq!(
                    decode(b"memory-obfs", wire.payload.clone()).unwrap(),
                    packet.payload
                );
                reply.send(wire).await.unwrap();
                let received = if index == 0 {
                    std::future::poll_fn(|cx| wrapped.poll_receive(cx, &mut Vec::new()))
                        .await
                        .unwrap()
                } else {
                    wrapped.receive().await.unwrap()
                };
                assert_eq!(received.remote, remote);
                assert_eq!(received.payload, packet.payload);
            }
            wrapped.close().await.unwrap();
            assert!(closed.load(Ordering::Acquire));
            assert!(
                wrapped
                    .send(Datagram {
                        remote: first,
                        payload: Bytes::from_static(b"closed"),
                        sniffed_domain: None
                    })
                    .await
                    .is_err()
            );
            assert!(wrapped.receive().await.is_err());
        }
    }

    #[test]
    fn salamander_matches_independent_blake2b256_vector_and_rejects_short_packets() {
        // Python hashlib.blake2b(digest_size=32), password || salt; not a
        // truncated BLAKE2b-512 and not a keyed BLAKE2 MAC.
        let literal = "0001020304050607c4df23f89a88b3e3c7615199d4aaa6d88c9d92aa39a1914b372f674df11d4745e4ff03d8baa893c3";
        let wire: Vec<u8> = (0..literal.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&literal[i..i + 2], 16).unwrap())
            .collect();
        let plain: Vec<u8> = (0..40).collect();
        assert_eq!(
            encode(b"fixture-obfs", [0, 1, 2, 3, 4, 5, 6, 7], &plain),
            wire
        );
        // Verify both shared-Bytes fallback and uniquely-owned in-place decode.
        let shared = Bytes::from(wire.clone());
        let _keep_shared = shared.clone();
        assert_eq!(decode(b"fixture-obfs", shared).unwrap(), plain);
        let unique = Bytes::copy_from_slice(&wire);
        assert_eq!(decode(b"fixture-obfs", unique).unwrap(), plain);
        assert_ne!(decode(b"wrong", wire.into()).unwrap(), plain);
        for size in 0..=8 {
            assert!(decode(b"fixture-obfs", vec![0; size].into()).is_none());
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn salamander_and_pacer_send_batch_owned_encodes_and_restores_on_error() {
        struct BatchSink {
            fail: bool,
            sent: Arc<std::sync::Mutex<Vec<Vec<Datagram>>>>,
        }
        #[async_trait]
        impl DatagramTransport for BatchSink {
            fn supports_shared_destinations(&self) -> bool {
                true
            }
            fn payload_budget(&self, _: &Destination) -> DatagramBudget {
                DatagramBudget::new(2048, 2048)
            }
            fn send_batch_owned(
                &mut self,
                datagrams: Vec<Datagram>,
            ) -> Result<crate::dispatch::OwnedDatagramBatchSend, Vec<Datagram>> {
                if self.fail {
                    return Err(datagrams);
                }
                let count = datagrams.len();
                self.sent.lock().unwrap().push(datagrams);
                Ok(Box::pin(async move { Ok(count) }))
            }
            async fn send(&mut self, _: Datagram) -> Result<(), DispatchError> {
                Ok(())
            }
            async fn receive(&mut self) -> Result<Datagram, DispatchError> {
                Err(DispatchError::NotAllowed)
            }
            async fn close(&mut self) -> Result<(), DispatchError> {
                Ok(())
            }
        }

        let peer = Destination::Ip("192.0.2.1:443".parse().unwrap());
        let plain = vec![
            Datagram {
                remote: peer.clone(),
                payload: Bytes::from_static(b"packet-one-12345"),
                sniffed_domain: None,
            },
            Datagram {
                remote: peer.clone(),
                payload: Bytes::from_static(b"packet-two-67890"),
                sniffed_domain: None,
            },
        ];

        // Failure must restore untouched plain payloads.
        let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
        let bw = Arc::new(super::super::bandwidth::Bandwidth::default());
        let mut failing = wrap(
            bw.wrap(
                Box::new(BatchSink {
                    fail: true,
                    sent: sent.clone(),
                }),
                1400,
            ),
            "batch-obfs",
        );
        let returned = failing
            .send_batch_owned(plain.clone())
            .err()
            .expect("batch send rejected");
        assert_eq!(returned[0].payload, plain[0].payload);
        assert_eq!(returned[1].payload, plain[1].payload);

        // Success encodes each packet with 8-byte Salamander overhead and decodes back.
        let mut ok_transport = wrap(
            bw.wrap(
                Box::new(BatchSink {
                    fail: false,
                    sent: sent.clone(),
                }),
                1400,
            ),
            "batch-obfs",
        );
        let accepted = ok_transport
            .send_batch_owned(plain.clone())
            .expect("batch send accepted")
            .await
            .unwrap();
        assert_eq!(accepted, 2);
        let batch = sent.lock().unwrap().pop().unwrap();
        assert_eq!(batch.len(), 2);
        for (wire, orig) in batch.iter().zip(plain.iter()) {
            assert_eq!(
                wire.payload.len(),
                orig.payload.len() + usize::from(OVERHEAD)
            );
            assert_eq!(
                decode(b"batch-obfs", wire.payload.clone()).unwrap(),
                orig.payload
            );
        }

        // Paced batch send accepts equal-length prefix plus one shorter tail and
        // rejects an ascending-length prefix without mutating plain payloads.
        bw.rate.store(1_000_000_000, Ordering::Relaxed);
        let mut paced = wrap(
            bw.wrap(
                Box::new(BatchSink {
                    fail: false,
                    sent: sent.clone(),
                }),
                1400,
            ),
            "batch-obfs",
        );
        let with_shorter_tail = vec![
            Datagram {
                remote: peer.clone(),
                payload: Bytes::from_static(b"packet-one-12345"),
                sniffed_domain: None,
            },
            Datagram {
                remote: peer.clone(),
                payload: Bytes::from_static(b"packet-two-67890"),
                sniffed_domain: None,
            },
            Datagram {
                remote: peer.clone(),
                payload: Bytes::from_static(b"short-8!"),
                sniffed_domain: None,
            },
            Datagram {
                remote: peer.clone(),
                payload: Bytes::from_static(b"packet-four-abcd"),
                sniffed_domain: None,
            },
        ];
        let accepted = paced
            .send_batch_owned(with_shorter_tail.clone())
            .expect("paced shorter-tail batch accepted")
            .await
            .unwrap();
        assert_eq!(accepted, 3);
        let batch = sent.lock().unwrap().pop().unwrap();
        assert_eq!(batch.len(), 3);
        for (wire, orig) in batch.iter().zip(with_shorter_tail[..3].iter()) {
            assert_eq!(
                decode(b"batch-obfs", wire.payload.clone()).unwrap(),
                orig.payload
            );
        }
        let ascending = vec![with_shorter_tail[2].clone(), with_shorter_tail[0].clone()];
        let restored = paced
            .send_batch_owned(ascending.clone())
            .err()
            .expect("ascending prefix rejected");
        assert_eq!(restored[0].payload, ascending[0].payload);
        assert_eq!(restored[1].payload, ascending[1].payload);
    }
}
