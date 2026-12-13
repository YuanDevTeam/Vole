//! Signed diagnostic build only. Observe the Session Host's approved paths,
//! never install an alternate manager or generate business traffic.
use super::{
    windows_binding::{self, Sockets},
    *,
};
use crate::{
    config::Config,
    windows::{log, profile::WindowsProfileConfiguration},
};
use std::path::PathBuf;

const TARGET: Ipv4Addr = Ipv4Addr::new(10, 253, 0, 5);

pub(crate) fn enabled() -> bool {
    option_env!("VOLE_UWP_VERIFY_BINDING") == Some("1")
}

pub(crate) fn isolated(config: &Config, profile: &WindowsProfileConfiguration) -> bool {
    let tun = &config.tun;
    let settings = profile.network_settings();
    let policy = profile.policy();
    !config.ipv6
        && !config.dns.enable
        && !profile.ipv6_enabled()
        && tun.enable
        && tun.auto_route
        && tun.auto_detect_interface
        && tun.mtu == 1400
        && matches!(tun.network.route_address.as_slice(), [entry]
            if entry.prefix_len == 32 && entry.network == IpAddr::V4(TARGET))
        && tun.network.route_exclude_address.is_empty()
        && settings.ipv4_address() == Ipv4Addr::new(198, 18, 0, 2)
        && settings.dns_ipv4_address() == Ipv4Addr::new(198, 18, 0, 1)
        && policy.allow_local_network()
        && !policy.always_on()
        && policy.excluded_cidrs().is_empty()
        && policy.test_ipv4_egress().is_none()
}

pub(crate) async fn observe(dialer: Dialer, root: PathBuf) -> io::Result<()> {
    let dst = SocketAddr::new(IpAddr::V4(TARGET), 443);
    let mut changes = dialer.egress_changes().ok_or(io::ErrorKind::NotConnected)?;
    let mut previous: Option<Sockets> = None;
    changes.mark_changed();
    while changes.changed().await.is_ok() {
        let revision = *changes.borrow_and_update();
        let Some(path) = dialer.egress_lease(dst).ok().flatten() else {
            log::append(&root, "session", "binding probe withdrawn");
            continue;
        };
        if previous.as_ref().is_some_and(|p| p.path.same(&path)) {
            continue;
        }
        let route = path.route();
        let sockets = windows_binding::check_binding(&dialer, route, dst).await;
        if !path.is_current() || *changes.borrow() != revision {
            continue;
        }
        let Ok(sockets) = sockets else {
            log::append(&root, "session", "binding probe socket error");
            continue;
        };
        if route.prefix != 0 || !path.same(&sockets.path) {
            log::append(&root, "session", "binding probe unexpected path");
            continue;
        }
        let old = match &previous {
            None => "none",
            Some(pair) if pair.path.revoked().is_cancelled() => "revoked",
            Some(pair) if pair.path.is_current() => "current",
            Some(_) => "draining",
        };
        log::append(
            &root,
            "session",
            &format!(
                "binding probe pid={} ifIndex={} source={} revision={revision} tcp=ok udp=ok old={old}",
                std::process::id(),
                route.index,
                route.address
            ),
        );
        previous = Some(sockets);
    }
    std::future::pending().await
}
