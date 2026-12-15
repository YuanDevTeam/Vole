//! Preflight the private Wintun subnet before creating addresses or routes.
use crate::config::{DnsConfig, TunConfig};
use std::{
    collections::HashSet,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

fn base(dns: &DnsConfig) -> u32 {
    match dns.fake_ip.range.map(|r| r.cidr.network) {
        Some(IpAddr::V4(network)) => network.into(),
        _ => Ipv4Addr::new(198, 18, 0, 0).into(),
    }
}

pub(crate) fn resolver(tun: &TunConfig, dns: &DnsConfig) -> Option<Ipv4Addr> {
    // A validated fake-IP range is at least /29. Its first /30 is reserved
    // even if the input CIDR's host bits happen to point into the lease pool.
    let peer = Ipv4Addr::from(base(dns) + 2);
    (dns.enable && tun.hijacks_dns(SocketAddr::new(peer.into(), 53))).then_some(peer)
}

fn allocatable(dns: &DnsConfig, ip: IpAddr) -> bool {
    if !dns.enable || !dns.fake_ip.enabled {
        return false;
    }
    let (pool, value) = match ip {
        IpAddr::V4(ip) => (dns.fake_ip.range, u128::from(u32::from(ip))),
        IpAddr::V6(ip) if dns.ipv6 => (dns.fake_ip.range6, u128::from(ip)),
        IpAddr::V6(_) => return false,
    };
    pool.is_some_and(|pool| {
        let (base, last) = pool.bounds();
        (base + 4..last).contains(&value)
    })
}

pub(crate) fn check_addresses(
    tun: &TunConfig,
    dns: &DnsConfig,
    ipv6: bool,
    occupied: impl IntoIterator<Item = IpAddr>,
) -> io::Result<Ipv4Addr> {
    let local = Ipv4Addr::from(base(dns) + 1);
    if local.is_loopback() || local.is_multicast() || local.octets()[0] == 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut reserved = HashSet::from([IpAddr::V4(local)]);
    if let Some(peer) = resolver(tun, dns) {
        reserved.insert(peer.into());
    }
    if ipv6 {
        for address in &tun.network.inet6_address {
            // A zero on-link prefix would add a default outside the /1 plan.
            if address.prefix_len == 0 {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let ip = IpAddr::V6(address.address);
            if !reserved.insert(ip) || allocatable(dns, ip) {
                return Err(io::ErrorKind::AddrInUse.into());
            }
        }
    }
    if occupied
        .into_iter()
        .any(|ip| reserved.contains(&ip) || ((ip.is_ipv4() || ipv6) && allocatable(dns, ip)))
    {
        return Err(io::ErrorKind::AddrInUse.into());
    }
    Ok(local)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, TunAddress6};

    fn config() -> Config {
        Config::parse_yaml(b"dns: {enable: true, ipv6: true, enhanced-mode: fake-ip, nameserver: [1.1.1.1], fake-ip-range: 198.18.0.4/29, fake-ip-range6: 'fd00::5/125'}\n").unwrap()
    }

    #[test]
    fn reserve_first_subnet_even_when_yaml_contains_host_bits() {
        let Config {
            mut tun, mut dns, ..
        } = config();
        assert_eq!(
            check_addresses(&tun, &dns, true, []).unwrap(),
            Ipv4Addr::new(198, 18, 0, 1)
        );
        assert_eq!(resolver(&tun, &dns), Some(Ipv4Addr::new(198, 18, 0, 2)));
        tun.dns_hijack = vec!["198.18.0.5:53".parse().unwrap()];
        assert_eq!(resolver(&tun, &dns), None);
        tun.dns_hijack = vec!["198.18.0.2:53".parse().unwrap()];
        dns.enable = false;
        assert_eq!(resolver(&tun, &dns), None);
    }

    #[test]
    fn reject_occupied_endpoints_and_allocatable_dual_stack_aliases() {
        let Config { mut tun, dns, .. } = config();
        tun.network.inet6_address = vec![TunAddress6 {
            address: "fd00::1".parse().unwrap(),
            prefix_len: 126,
        }];
        for conflict in [
            "198.18.0.1",
            "198.18.0.2",
            "198.18.0.4",
            "fd00::1",
            "fd00::6",
        ] {
            assert_eq!(
                check_addresses(&tun, &dns, true, [conflict.parse().unwrap()])
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::AddrInUse
            );
        }
        assert!(check_addresses(&tun, &dns, true, ["fd00::7".parse().unwrap()]).is_ok());
        tun.network.inet6_address[0].address = "fd00::4".parse().unwrap();
        assert_eq!(
            check_addresses(&tun, &dns, true, []).unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
        assert!(check_addresses(&tun, &dns, false, []).is_ok());
    }
}
