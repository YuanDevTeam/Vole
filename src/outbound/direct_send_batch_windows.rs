//! Send a bounded UDP segmentation prefix on an existing Windows socket.

use crate::{
    dialer::{PhysicalDatagram, is_udp_segmentation_unavailable, send_segmented_datagrams},
    dispatch::{
        DATAGRAM_SEND_BATCH_LIMIT, OwnedDatagramBatchSend, datagram_batch_peer,
        windows_segmented_prefix_len,
    },
    session::Datagram,
};
use std::{
    io::{self, IoSlice},
    net::SocketAddr,
    sync::Arc,
    task::{Context, Poll, ready},
};
use tokio::io::Interest;

fn equal_length_prefix(packets: &[Datagram]) -> Option<(SocketAddr, usize)> {
    let count = windows_segmented_prefix_len(
        packets.iter().map(|packet| packet.payload.len()),
        DATAGRAM_SEND_BATCH_LIMIT,
    );
    if count < 2 {
        return None;
    }
    Some((datagram_batch_peer(&packets[..count])?, count))
}

pub(super) fn send_owned(
    socket: &Arc<PhysicalDatagram>,
    packets: Vec<Datagram>,
) -> Result<OwnedDatagramBatchSend, Vec<Datagram>> {
    let Some((peer, count)) = equal_length_prefix(&packets) else {
        return Err(packets);
    };
    let socket = Arc::clone(socket);
    Ok(send_with(packets, peer, count, move |cx, packets, peer| {
        poll_send(
            cx,
            |cx| socket.poll_send_ready(cx),
            || socket.try_io(Interest::WRITABLE, || send_message(&socket, packets, peer)),
        )
    }))
}

fn send_with(
    mut packets: Vec<Datagram>,
    peer: SocketAddr,
    count: usize,
    mut send: impl FnMut(&mut Context<'_>, &[Datagram], SocketAddr) -> Poll<io::Result<usize>>
    + Send
    + 'static,
) -> OwnedDatagramBatchSend {
    packets.truncate(count);
    let expected: usize = packets.iter().map(|packet| packet.payload.len()).sum();
    Box::pin(std::future::poll_fn(move |cx| {
        let sent = ready!(send(cx, &packets, peer)).map_err(|error| {
            if is_udp_segmentation_unavailable(&error) {
                return io::Error::new(
                    io::ErrorKind::Unsupported,
                    crate::dispatch::UdpSegmentationUnavailable,
                );
            }
            error
        })?;
        if sent != expected {
            // The accepted datagrams cannot be inferred from a short result.
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "incomplete Windows segmented UDP send",
            )));
        }
        Poll::Ready(Ok(count))
    }))
}

fn poll_send(
    cx: &mut Context<'_>,
    mut writable: impl FnMut(&mut Context<'_>) -> Poll<io::Result<()>>,
    mut send: impl FnMut() -> io::Result<usize>,
) -> Poll<io::Result<usize>> {
    loop {
        ready!(writable(cx))?;
        match send() {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            result => return Poll::Ready(result),
        }
    }
}

fn send_message(
    socket: &PhysicalDatagram,
    packets: &[Datagram],
    peer: SocketAddr,
) -> io::Result<usize> {
    let mut buffers: [IoSlice<'_>; DATAGRAM_SEND_BATCH_LIMIT] =
        std::array::from_fn(|_| IoSlice::new(&[]));
    for (buffer, packet) in buffers.iter_mut().zip(packets) {
        *buffer = IoSlice::new(&packet.payload);
    }
    send_segmented_datagrams(
        socket,
        peer,
        &buffers[..packets.len()],
        packets[0].payload.len() as u32,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        task::Waker,
    };
    fn packet_sizes(sizes: &[usize]) -> (SocketAddr, Vec<Datagram>) {
        let peer: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let packets = sizes
            .iter()
            .map(|size| Datagram {
                remote: peer.into(),
                payload: Bytes::from(vec![0; *size]),
                sniffed_domain: None,
            })
            .collect();
        (peer, packets)
    }

    #[test]
    fn segments_only_the_equal_length_fifo_prefix() {
        let (peer, mut packets) = packet_sizes(&[1200, 1200, 1300, 1200]);
        assert_eq!(equal_length_prefix(&packets), Some((peer, 2)));
        assert!(equal_length_prefix(&packets[1..]).is_none());
        let (tail_peer, tail_packets) = packet_sizes(&[1400, 1400, 1250, 1400]);
        assert_eq!(equal_length_prefix(&tail_packets), Some((tail_peer, 3)));
        let (pair_peer, pair_packets) = packet_sizes(&[1400, 1250]);
        assert_eq!(equal_length_prefix(&pair_packets), Some((pair_peer, 2)));
        packets[1].remote = "192.0.2.2:443".parse::<SocketAddr>().unwrap().into();
        assert!(equal_length_prefix(&packets).is_none());
        let (cap_peer, capped) = packet_sizes(&[4100; 4]);
        assert_eq!(equal_length_prefix(&capped), Some((cap_peer, 3)));
        let (_, oversized) = packet_sizes(&[9000; 2]);
        assert!(equal_length_prefix(&oversized).is_none());
    }

    #[cfg(any(feature = "windows-uwp", feature = "windows-wintun"))]
    #[tokio::test]
    async fn segmented_send_requires_full_completion_and_never_replays_an_error() {
        let [no_proto_opt, op_not_supp] = crate::dialer::unsupported_udp_segmentation_errors();
        for result in [Ok(2400), Ok(1200), Err(no_proto_opt), Err(op_not_supp)] {
            let expected = match &result {
                Ok(2400) => Ok(2),
                Ok(_) => Err(io::ErrorKind::InvalidData),
                Err(_) => Err(io::ErrorKind::Unsupported),
            };
            let mut result = Some(result);
            let (peer, packets) = packet_sizes(&[1200, 1200, 1300]);
            let sent = send_with(packets, peer, 2, move |_, packets, actual_peer| {
                assert_eq!(packets.len(), 2);
                assert_eq!(actual_peer, peer);
                Poll::Ready(result.take().expect("segmented datagrams were replayed"))
            })
            .await;
            if expected == Err(io::ErrorKind::Unsupported) {
                assert!(
                    sent.as_ref()
                        .unwrap_err()
                        .get_ref()
                        .unwrap()
                        .is::<crate::dispatch::UdpSegmentationUnavailable>()
                );
            }
            assert_eq!(sent.map_err(|error| error.kind()), expected);
        }
    }

    #[test]
    fn would_block_waits_for_readiness_and_dropping_releases_the_sender() {
        for complete in [false, true] {
            let (peer, packets) = packet_sizes(&[1200; 2]);
            let submissions = Arc::new(AtomicUsize::new(0));
            let sender = Arc::clone(&submissions);
            let mut pending = send_with(packets, peer, 2, move |cx, _, _| {
                let mut writable = true;
                poll_send(
                    cx,
                    |_| {
                        if std::mem::take(&mut writable) {
                            Poll::Ready(Ok(()))
                        } else {
                            Poll::Pending
                        }
                    },
                    || {
                        if sender.fetch_add(1, Ordering::Relaxed) == 0 {
                            Err(io::ErrorKind::WouldBlock.into())
                        } else {
                            Ok(2400)
                        }
                    },
                )
            });
            let mut cx = Context::from_waker(Waker::noop());
            assert!(pending.as_mut().poll(&mut cx).is_pending());
            assert_eq!(submissions.load(Ordering::Relaxed), 1);
            if complete {
                assert!(matches!(pending.as_mut().poll(&mut cx), Poll::Ready(Ok(2))));
            }
            drop(pending);
            assert_eq!(
                submissions.load(Ordering::Relaxed),
                if complete { 2 } else { 1 }
            );
            assert_eq!(Arc::strong_count(&submissions), 1);
        }
    }
}
