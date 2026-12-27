//! Shared client-proxy binding policy. All sockets are owned before serving.
#[cfg(any(feature = "inbound-http", feature = "inbound-socks5"))]
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::{future::Future, io, net::SocketAddr, time::Duration};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::TcpListener;
#[cfg(feature = "inbound-socks5")]
use tokio::net::UdpSocket;
use tokio::time::{Instant, sleep_until};

#[cfg(any(feature = "inbound-http", feature = "inbound-socks5"))]
use crate::config::ProxyAccess;

const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);

/// Retains the retry deadline when another select branch wins during accept.
pub(crate) struct AcceptRetry {
    listener: &'static str,
    retry_at: Option<Instant>,
}

impl AcceptRetry {
    pub(crate) fn new(listener: &'static str) -> Self {
        Self {
            listener,
            retry_at: None,
        }
    }

    pub(crate) async fn accept<T, F>(&mut self, mut accept: impl FnMut() -> F) -> io::Result<T>
    where
        F: Future<Output = io::Result<T>>,
    {
        loop {
            if let Some(deadline) = self.retry_at {
                sleep_until(deadline).await;
            }
            match accept().await {
                Ok(accepted) => {
                    self.retry_at = None;
                    return Ok(accepted);
                }
                Err(error) if is_fd_exhaustion(&error) => {
                    if self.retry_at.is_none() {
                        tracing::warn!(
                            listener = self.listener,
                            os_error = ?error.raw_os_error(),
                            "Socket accept deferred because file descriptors are exhausted"
                        );
                    }
                    self.retry_at = Some(Instant::now() + ACCEPT_RETRY_DELAY);
                }
                Err(error) => {
                    tracing::error!(
                        listener = self.listener,
                        error_kind = ?error.kind(),
                        os_error = ?error.raw_os_error(),
                        "Socket accept failed"
                    );
                    return Err(error);
                }
            }
        }
    }
}

fn is_fd_exhaustion(error: &io::Error) -> bool {
    #[cfg(unix)]
    {
        matches!(error.raw_os_error(), Some(libc::EMFILE | libc::ENFILE))
    }
    #[cfg(windows)]
    {
        const WSAEMFILE: i32 = 10024;
        error.raw_os_error() == Some(WSAEMFILE)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = error;
        false
    }
}

pub(crate) fn bind_tcp(address: SocketAddr) -> io::Result<TcpListener> {
    let socket = Socket::new(
        Domain::for_address(address),
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    if address.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    // Do not enable SO_REUSEPORT or Windows SO_REUSEADDR: an occupied port
    // must fail closed, not share or hijack a live listener.
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    socket.listen(128)?;
    TcpListener::from_std(socket.into())
}

#[cfg(any(feature = "inbound-http", feature = "inbound-socks5"))]
pub(crate) fn bind_proxy_tcp(port: u16, access: ProxyAccess) -> io::Result<Vec<TcpListener>> {
    if access.allow_lan
        && let Some(address) = access.bind_address
    {
        return Ok(vec![bind_tcp(SocketAddr::new(address, port))?]);
    }
    let ipv4 = if access.allow_lan {
        Ipv4Addr::UNSPECIFIED
    } else {
        Ipv4Addr::LOCALHOST
    };
    let first = bind_tcp(SocketAddr::new(IpAddr::V4(ipv4), port))?;
    let port = first.local_addr()?.port();
    let mut listeners = vec![first];
    if access.ipv6 {
        let ipv6 = if access.allow_lan {
            Ipv6Addr::UNSPECIFIED
        } else {
            Ipv6Addr::LOCALHOST
        };
        match bind_tcp(SocketAddr::new(IpAddr::V6(ipv6), port)) {
            Ok(listener) => listeners.push(listener),
            Err(error) if address_family_unavailable(&error) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(listeners)
}

#[cfg(feature = "inbound-socks5")]
pub(crate) fn bind_udp(address: SocketAddr) -> io::Result<UdpSocket> {
    let socket = Socket::new(
        Domain::for_address(address),
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    if address.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    // Darwin's default UDP send high-water mark is smaller than a legal SOCKS
    // reply. Configure this owned socket only; do not alter global sysctls.
    socket.set_send_buffer_size(crate::session::SOCKS5_UDP_PACKET_LIMIT + 1)?;
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    UdpSocket::from_std(socket.into())
}

#[cfg(any(feature = "inbound-http", feature = "inbound-socks5"))]
pub(crate) fn address_family_unavailable(error: &io::Error) -> bool {
    #[cfg(unix)]
    {
        matches!(
            error.raw_os_error(),
            Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT)
        )
    }
    #[cfg(windows)]
    {
        matches!(error.raw_os_error(), Some(10047 | 10043))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = error;
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn accepts_again_after_descriptor_pressure_without_resetting_the_delay() {
        for errno in [libc::EMFILE, libc::ENFILE] {
            let mut retry = AcceptRetry::new("test listener");
            let attempts = std::cell::Cell::new(0);
            let accept = || {
                let attempt = attempts.get();
                attempts.set(attempt + 1);
                std::future::ready(if attempt == 0 {
                    Err(io::Error::from_raw_os_error(errno))
                } else {
                    Ok(())
                })
            };
            let start = Instant::now();
            {
                let pending = retry.accept(accept);
                tokio::pin!(pending);
                assert!(futures_util::poll!(&mut pending).is_pending());
            }
            assert_eq!(attempts.get(), 1);
            retry.accept(accept).await.unwrap();
            assert_eq!(attempts.get(), 2);
            assert!(start.elapsed() >= ACCEPT_RETRY_DELAY);
            assert!(retry.retry_at.is_none());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn returns_permanent_accept_errors_without_retrying() {
        let mut retry = AcceptRetry::new("test listener");
        let start = Instant::now();
        let error = retry
            .accept(|| std::future::ready(Err::<(), _>(io::ErrorKind::PermissionDenied.into())))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    #[cfg(feature = "inbound-socks5")]
    #[tokio::test]
    async fn socks_udp_send_buffer_covers_the_declared_wire_limit() {
        let socket = bind_udp("127.0.0.1:0".parse().unwrap()).unwrap();
        assert!(
            socket2::SockRef::from(&socket).send_buffer_size().unwrap()
                >= crate::session::SOCKS5_UDP_PACKET_LIMIT
        );
    }

    #[cfg(any(feature = "inbound-http", feature = "inbound-socks5"))]
    #[tokio::test]
    async fn policy_binds_loopback_or_wildcard_and_respects_ipv6() {
        for allow_lan in [false, true] {
            for ipv6 in [false, true] {
                let listeners = bind_proxy_tcp(
                    0,
                    ProxyAccess {
                        bind_address: None,
                        allow_lan,
                        ipv6,
                    },
                )
                .unwrap();
                let port = listeners[0].local_addr().unwrap().port();
                if !ipv6 {
                    assert_eq!(listeners.len(), 1);
                }
                for listener in &listeners {
                    let address = listener.local_addr().unwrap();
                    assert_eq!(address.port(), port);
                    assert_eq!(address.ip().is_loopback(), !allow_lan);
                    assert_eq!(address.ip().is_unspecified(), allow_lan);
                    if address.is_ipv6() {
                        assert!(ipv6);
                    }
                }
            }
        }
    }

    #[cfg(any(feature = "inbound-http", feature = "inbound-socks5"))]
    #[tokio::test]
    async fn ipv6_bind_failure_releases_ipv4_and_only_missing_family_is_optional() {
        let occupied = match bind_tcp("[::1]:0".parse().unwrap()) {
            Ok(listener) => listener,
            Err(error) if address_family_unavailable(&error) => return,
            Err(error) => panic!("{error}"),
        };
        let port = occupied.local_addr().unwrap().port();
        let error = bind_proxy_tcp(
            port,
            ProxyAccess {
                bind_address: None,
                allow_lan: false,
                ipv6: true,
            },
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        drop(bind_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, port))).unwrap());
        assert!(!address_family_unavailable(&io::Error::from(
            io::ErrorKind::AddrInUse
        )));
        assert!(!address_family_unavailable(&io::Error::from(
            io::ErrorKind::PermissionDenied
        )));
    }
}
