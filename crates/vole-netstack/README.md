# vole-netstack

`vole-netstack` is Vole's bounded userspace raw-IP netstack. It accepts
IPv4/IPv6 packets from a TUN device, exposes intercepted TCP streams and UDP
datagrams to async Rust code, and returns generated raw-IP packets.

The default local buffers are intentionally small for an iOS TUN runtime;
Vole does not assume the host process role:

- 32 KiB total buffering per TCP direction, independently configurable;
- bounded raw-packet, TCP-accept and UDP-datagram queues;
- TCP flow state reclaimed by protocol completion or idle timeout;
- no unbounded channel;
- cancellation plus a stop completion barrier.

The repository-root `LICENSE` covers this crate. Upstream projects are credited
in the repository `README.md`.

`NetStackConfig::tcp_recv_buffer` bounds each flow's receive direction from raw
IP to `TcpStream`'s `AsyncRead`, and `tcp_send_buffer` bounds its send direction
from `AsyncWrite` to raw IP. Each total is split equally between the smoltcp
socket buffer and the application-facing byte queue. Both default to 32 KiB
(16 KiB per layer), must be even, and must be at least 4 KiB independently.
Increasing one direction does not reserve additional bytes for the other.

## TCP/ICMP driver and UDP codec

`NetStack::start_tcp(config)` returns `TcpNetStackParts` directly. It creates
bounded raw ingress, raw output and TCP-accept endpoints, but no shared UDP
datagram queue. The TUN runtime can own UDP association admission and use the
pure codec without sending ordinary UDP through the TCP driver:

```rust,ignore
let vole_netstack::TcpNetStackParts {
    packet_sink,
    mut packet_stream,
    tcp_listener,
    control,
    stats,
} = vole_netstack::NetStack::start_tcp(config)?;

if let Some(view) = vole_netstack::parse_udp_packet_view(raw_ip_packet.data()) {
    // Admit the association first; copy view.payload only for async ownership.
} else {
    packet_sink.try_send(raw_ip_packet)?;
}

let mut frame = Vec::with_capacity(mtu);
vole_netstack::encode_udp_packet_into(&response_datagram, mtu, &mut frame)?;
// The platform's single writer can write this frame or a driver output packet.
let raw = packet_stream.try_recv();
control.stop().await;
```

The borrowed parser checks IPv4/IPv6 and UDP header lengths and supports direct
UDP next headers only. It preserves the existing policy: no additional checksum,
fragment or IPv6 extension-header validation. Encoding emits checksums, reuses
the caller's `Vec`, and leaves it unchanged on address-family or MTU errors.
UDP mistakenly sent into the TCP-only driver is ignored.

The optional `diagnostics` feature exposes `NetStack::start_tcp_observed` and
`NetStack::start_tcp_observed_with_fair_egress`. Its synchronous, nonblocking,
nonpanicking callback reports completed drive passes, entries visited, bytes
moved, and ingress, notification, or timer wake counts. Observations contain
counters and wake sources only and use the existing stop barrier.

`NetStack::start_tcp_with_fair_egress` and `NetStack::start_client_with_fair_egress`
reserve raw output capacity for a full TCP socket sweep under downstream
backpressure so high-rate flows do not starve sibling TCP sockets.

## Generic TCP and UDP API

```rust,ignore
let stack = vole_netstack::NetStack::start(config)?;
let vole_netstack::NetStackParts {
    packet_sink,
    packet_stream,
    tcp_listener,
    udp_socket,
    control,
    stats,
} = stack.into_parts();

packet_sink.send(raw_ip_packet).await?;
let tcp = tcp_listener.accept().await;
let udp = udp_socket.recv().await;
control.stop().await;
```

`NetStackControl::stop()` returns only after the driver has released all
smoltcp sockets and woken pending TCP operations. Dropping the sole
`PacketStream` also stops the driver and releases all endpoints.

## Active TCP client

`NetStack::start_client(config, addresses)` returns `ClientNetStackParts` with
the same raw packet endpoints, control and statistics, plus a cloneable
`TcpConnector`. `ClientAddresses` supplies optional IPv4/IPv6 source addresses;
at least one must be unicast. An omitted family fails with `AddrNotAvailable`.
The client mode does not create a passive accept or UDP datagram queue, and
discards incoming TCP packets that do not belong to a requested connection.

An optional `ClientConfig` retains up to two real `ClientPrefix` candidates,
including two addresses in one family, and selects the source for each peer.
It separates the bounded receive packet size from the TX MTU and can opt into
per-flow ICMP PMTU feedback in the packet adapter. Mapped IPv4 and duplicate candidates normalize
before startup. IPv4-only clients permit MTU 68..65535; a real IPv6 candidate
requires at least 1280. Passive TUN validation still requires 1280.
`ClientAddresses` converts with the former receive bound and PMTU disabled.

```rust,ignore
let parts = vole_netstack::NetStack::start_client(config, addresses)?;
// The owner must concurrently pump packet_sink and packet_stream.
let stream = parts.tcp_connector.connect(peer, deadline).await?;
assert_eq!(stream.destination_addr(), peer);
parts.control.stop().await;
```

`connect` takes an IP `SocketAddr` and an absolute Tokio `Instant`; bounded
command admission and the handshake use that one deadline. It returns only
after the socket reaches Established, with `source_addr` representing the
configured local IP and allocated ephemeral port. `destination_addr` is the
remote peer. The driver alone owns socket state and allocates source ports;
there is no host socket, DNS resolver, system interface, route or NAT setup.

The command queue holds at most 32 requests, independently of active socket
count. Waiting for queue space remains cancellable and deadline-bound. Future
Drop, deadline or handshake failure aborts the pending socket and reclaims its
flow after any reset reaches the existing output queue; a full output never
blocks Stop. Successful streams retain the existing direction buffers and TCP
half-close behavior. Stop closes admission, wakes queued/in-flight connects
and releases every socket before returning. Passive `start`/`start_tcp` TUN
uses the same configured data buffers and admits validated TCP PMTU feedback
without changing connection admission or adding packet queues.

An active owner may call `tcp_connector.set_initial_mtu(mtu, deadline)` after
its transport handshake and before any TCP connection. The same bounded
command queue confirms a valid reduction before the first SYN is exposed.
The driver rebuilds smoltcp's device-capability snapshot with unchanged source
prefixes and routes; the independent receive packet limit is retained. Invalid
budgets, increases, expired deadlines or an already started TCP flow fail.

## Driver buffering and scheduling

`ByteQueue` drains both wrapped `VecDeque` slices in a single lock acquisition
and tracks empty-to-nonempty and backpressure transitions so `TcpStream` wakes
the driver only when new data transitions an empty send queue or when a read
relieves receive backpressure. A TCP write or flush that remains pending after
registering its waker and rechecking the queue does not request another driver
pass. Successful reads and writes, shutdown, Drop, packet ingress,
output-capacity recovery and protocol timers retain their existing wakeups.
Flush still completes when the application send queue is empty, without waiting
for remote acknowledgement.

TCP uses the official unmodified smoltcp engine. Active clients initialize its
device with the known transport MTU; callers should use their actual packet
budget when available. ICMP feedback cannot change smoltcp's socket MSS.
Instead, validated feedback reduces that flow's output budget, and the packet
adapter splits later TCP output, including ordinary retransmissions. Recovery
uses smoltcp's own retransmission/congestion timers; no immediate retransmission
or Mihomo timer equality is promised.

Active clients retain the engine's one-second initial retransmission timeout
and use a 200 ms minimum after RTT sampling by default. When
`NetStackConfig::tcp_min_rto` is set, active clients configure a 200 ms initial
RTO together with that minimum RTO floor. `NetStackConfig::tcp_ack_delay`
optionally overrides the default 10 ms delayed-ACK timer (passive Android TUN
defaults to 2 ms). Passive TUN sockets keep the engine RTO defaults; RTT
estimates and timeout backoff remain engine-owned.

Passive TUN TCP enables this bounded fallback as well; an incoming error must
identify an active intercepted flow. Active clients additionally require a
configured local source address and explicitly enable PMTU discovery.
The adapter validates the local/remote tuple, outer destination and quoted
sequence against output actually placed in the raw queue and not acknowledged.
Sent ranges, ACK watermarks and path budgets each hold at most 64 metadata
entries, with no payload history. Exhaustion forgets old optimization metadata;
it cannot authorize a quote for unsent bytes. Partial ACKs trim references,
sequence arithmetic handles wrap, and flow reclamation removes its metadata.

Software segmentation supports non-fragmented IPv4 and plain IPv6 TCP. IP/TCP
options, sequence, checksums and flags are preserved; FIN/PSH appear only on
the last segment and CWR only on the first. Oversized SYN/RST/URG or packets
requiring unsupported IP fragmentation/IPv6 extension handling are dropped;
UDP message boundaries are never split. IPv6 budgets below 1280 are ignored.
Continual software segmentation creates more packets and allocations than a
correct initial device MTU, so it is a fallback for later path reductions.

Device ingress holds at most one pending packet, not another packet queue.
smoltcp TX tokens reserve capacity in the existing bounded raw output queue
before consuming ingress or allocating an output packet. Consuming a token
sends directly into that queue; dropping an unused token returns its permit.
During segmentation, at most one original output packet and its offset remain
in the device; each generated segment reserves its raw queue slot before
allocation. No additional packet queue exists. A pending original prevents
further smoltcp TX tokens until its segments drain. TCP protocol state retains
pending output, including resets, until a token is available. Low-priority ICMP echo
replies are dropped when output is full, without waiting or retaining a reply.

`PacketStream::recv`, `recv_batch` and `try_recv` wake the driver when they
restore output capacity; callers draining a batch may call
`defer_receive_notifications()` and `flush_receive_notification()` to coalesce
those wakeups into one notification per drain. An immediate protocol timer is
deferred while output is full, avoiding a zero-delay retry loop; the wakeup
resumes it promptly. Bounded periodic polling still performs lifecycle
maintenance. Stop releases the pending original and all PMTU metadata before
reporting completion; it never waits for a blocked output consumer.

The driver consumes at most eight already-ready ingress packets before full
socket maintenance by default, 32 on passive Android TUN or Windows passive
fair-egress drivers, and 128 on Windows active client fair-egress drivers. TCP
ingress still advances packet by packet; cancellation or a full output queue
leaves the unconsumed suffix in the existing ingress queue. One TCP packet may
remain in the device pending output capacity. It neither waits to fill a batch
nor introduces another packet queue. Cooperative scheduling is charged per
consumed packet, including the ready suffix. TCP egress can be deferred to
batch maintenance; relative ordering with an immediate ICMP reply is not
guaranteed.
