//! Probe the physical TCP/UDP socket setup without connecting or sending.
use super::*;
use crate::egress::{Lease, Route};
use windows::{Win32::Networking::WinSock::getsockopt, core::PSTR};

fn unicast_index(socket: RawSocket) -> io::Result<u32> {
    let socket = SOCKET(usize::try_from(socket).map_err(|_| io::ErrorKind::InvalidInput)?);
    let mut bytes = [0u8; 4];
    let mut len = 4;
    // SAFETY: the caller retains the open socket and the four-byte output is writable.
    if unsafe {
        getsockopt(
            socket,
            IPPROTO_IP.0,
            IP_UNICAST_IF,
            PSTR(bytes.as_mut_ptr()),
            &mut len,
        )
    } == SOCKET_ERROR
    {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }.0));
    }
    if len != 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid IP_UNICAST_IF size",
        ));
    }
    // Winsock takes the IPv4 index in network order on set, but returns a
    // host-order DWORD when querying the effective option.
    Ok(u32::from_ne_bytes(bytes))
}

// Retain both actual sockets until the next step checks the old path.
pub(super) struct Sockets {
    _tcp: ObservedIo<TcpSocket>,
    _udp: PhysicalDatagram,
    pub(super) path: Lease,
}

pub(super) async fn check_binding(
    dialer: &Dialer,
    expected: &Route,
    dst: SocketAddr,
) -> io::Result<Sockets> {
    let udp = dialer.bind_udp_for(dst).await?;
    // Follow connect_one only up to the bind, without issuing a TCP SYN.
    let pinned = dialer.pin_egress(dialer.connected_address(dst)?)?;
    let (tcp, guard, _) = pinned.prepare_tcp_socket(dst).await?;
    let tcp = ObservedIo::with_guard(tcp, guard).track_path(pinned.bound_path)?;
    let path = tcp.path().ok_or(io::ErrorKind::NetworkUnreachable)?.clone();
    if !udp.path().is_some_and(|udp_path| path.same(udp_path)) {
        return Err(io::Error::new(
            io::ErrorKind::NetworkUnreachable,
            "TCP and UDP paths differ",
        ));
    }
    for (kind, local, socket) in [
        ("UDP", udp.local_addr()?, udp.as_raw_socket()),
        ("TCP", tcp.local_addr()?, tcp.as_raw_socket()),
    ] {
        if local.ip() != expected.address || unicast_index(socket)? != expected.index {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("{kind} source or IP_UNICAST_IF mismatch"),
            ));
        }
    }
    Ok(Sockets {
        _tcp: tcp,
        _udp: udp,
        path,
    })
}
