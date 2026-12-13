//! Events trigger a fresh snapshot. Keep link removals across a batch so a
//! delete and recreate with identical addresses cannot revive the old path.
use super::{attribute, invalid, receive, snapshot::ip, socket, take_message, u32_at};
use std::{
    io,
    net::Shutdown,
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::net::UnixStream,
    },
    thread::{self, JoinHandle},
};

const GROUPS: u32 = (libc::RTMGRP_LINK
    | libc::RTMGRP_IPV4_IFADDR
    | libc::RTMGRP_IPV6_IFADDR
    | libc::RTMGRP_IPV4_ROUTE
    | libc::RTMGRP_IPV6_ROUTE) as u32;

fn subscribe() -> io::Result<OwnedFd> {
    let fd = socket()?;
    // SAFETY: zero initializes the padding and requests a kernel-assigned port ID.
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as u16;
    addr.nl_groups = GROUPS;
    // SAFETY: fd is live, and addr is a fully initialized sockaddr_nl.
    if unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&raw const addr).cast(),
            std::mem::size_of_val(&addr) as libc::socklen_t,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

#[derive(Default)]
pub(crate) struct Removed {
    pub(crate) links: Vec<u32>,
    pub(crate) addresses: Vec<(u32, std::net::IpAddr)>,
}

impl Removed {
    fn unknown() -> Self {
        Self {
            links: vec![0],
            addresses: Vec::new(),
        }
    }
}

fn removals(mut bytes: &[u8], removed: &mut Removed) -> io::Result<()> {
    while !bytes.is_empty() {
        let (kind, _, payload) = take_message(&mut bytes)?;
        match kind {
            libc::RTM_DELADDR => {
                let (header, attrs) = payload.split_at_checked(8).ok_or_else(invalid)?;
                if matches!(header[0] as i32, libc::AF_INET | libc::AF_INET6) {
                    let raw = attribute(attrs, libc::IFA_LOCAL)?
                        .or(attribute(attrs, libc::IFA_ADDRESS)?)
                        .ok_or_else(invalid)?;
                    removed
                        .addresses
                        .push((u32_at(&header[4..8])?, ip(header[0], raw)?));
                }
            }
            libc::RTM_DELLINK => removed
                .links
                .push(u32_at(payload.get(4..8).ok_or_else(invalid)?)?),
            2 => return Err(invalid()), // NLMSG_ERROR
            _ => {}
        }
    }
    Ok(())
}

fn batch(fd: &OwnedFd) -> io::Result<Removed> {
    let mut buffer = [0u8; 65536];
    let mut removed = Removed::default();
    // Bound each drain so a burst cannot starve either refresh or shutdown.
    for _ in 0..64 {
        match receive(fd, &mut buffer, GROUPS) {
            Ok(bytes) => removals(bytes, &mut removed)?,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) if e.raw_os_error() == Some(libc::EINTR) => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(removed)
}

fn wait(stop: &UnixStream, fd: Option<&OwnedFd>) -> io::Result<bool> {
    let readable = |fd| libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let mut fds = [
        readable(stop.as_raw_fd()),
        readable(fd.map_or(-1, AsRawFd::as_raw_fd)),
    ];
    // Without a subscription use the same cancellable wait for retry backoff.
    let timeout = if fd.is_some() { -1 } else { 1000 };
    loop {
        // SAFETY: both entries remain valid throughout the synchronous wait.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout) };
        if n >= 0 {
            if fds[0].revents != 0 {
                return Ok(false);
            }
            if fds[1].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                return Err(invalid());
            }
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

pub(crate) struct Monitor {
    stop: UnixStream,
    worker: Option<JoinHandle<()>>,
}

impl Monitor {
    pub(crate) fn start(
        on_change: impl Fn(&Removed) -> io::Result<()> + Send + 'static,
    ) -> io::Result<Self> {
        // Subscribe synchronously before the initial dump, avoiding a blind interval.
        let mut fd = Some(subscribe()?);
        let (stop, wake) = UnixStream::pair()?;
        let worker = thread::Builder::new()
            .name("vole-netlink".into())
            .spawn(move || {
                loop {
                    let removed = match wait(&wake, fd.as_ref()) {
                        Ok(false) => break,
                        Ok(true) => match &fd {
                            Some(active) => batch(active),
                            None => {
                                fd = subscribe().ok();
                                // While disconnected, polling still discovers
                                // changed routes without revoking healthy flows
                                // on every unsuccessful subscription attempt.
                                Ok(if fd.is_some() {
                                    Removed::unknown()
                                } else {
                                    Removed::default()
                                })
                            }
                        },
                        Err(e) => Err(e),
                    };
                    // A truncated packet or ENOBUFS might hide a deleted link.
                    // Zero signals lost continuity and forces a complete reset.
                    let indices = removed.unwrap_or_else(|_| {
                        fd = None;
                        Removed::unknown()
                    });
                    if on_change(&indices).is_err() {
                        fd = None;
                    }
                }
            })?;
        Ok(Self {
            stop,
            worker: Some(worker),
        })
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        let _ = self.stop.shutdown(Shutdown::Both);
        if let Some(worker) = self.worker.take()
            && worker.thread().id() != thread::current().id()
        {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_churn_does_not_mask_reused_indices_or_lost_events() {
        let message = |kind: u16| {
            let mut data = vec![0u8; 32];
            data[..4].copy_from_slice(&32u32.to_ne_bytes());
            data[4..6].copy_from_slice(&kind.to_ne_bytes());
            data[20..24].copy_from_slice(&7u32.to_ne_bytes());
            if kind == libc::RTM_DELADDR {
                data[16] = libc::AF_INET as u8;
                data[24..26].copy_from_slice(&8u16.to_ne_bytes());
                data[26..28].copy_from_slice(&libc::IFA_LOCAL.to_ne_bytes());
                data[28..].copy_from_slice(&[192, 0, 2, 1]);
            }
            data
        };
        let changes = [
            message(libc::RTM_DELADDR),
            message(libc::RTM_DELLINK),
            message(libc::RTM_NEWLINK),
        ]
        .concat();
        let mut removed = Removed::default();
        removals(&changes[..32], &mut removed).unwrap();
        assert!(removed.links.is_empty());
        assert_eq!(removed.addresses, [(7, [192, 0, 2, 1].into())]);
        removals(&changes[32..], &mut removed).unwrap();
        assert_eq!(removed.links, [7]);
        assert!(removals(&message(libc::NLMSG_OVERRUN as u16), &mut removed).is_err());
        assert!(removals(&changes[..60], &mut removed).is_err());
    }
}
