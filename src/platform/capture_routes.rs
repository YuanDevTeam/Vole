//! Shared native TUN route selection. Subtract exclusions before installing
//! any system state. Wintun must leave the host default routes untouched.
use crate::config::{IpCidr, TunConfig};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

pub(crate) const MAX_ROUTES: usize = 4096;
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "TUN route plan exceeds its bounded system-object budget",
    )
}

pub(crate) fn select(
    config: &TunConfig,
    ipv6: bool,
    split_default: bool,
) -> io::Result<Vec<IpCidr>> {
    let options = &config.network;
    let mut routes = Vec::new();
    for family in [false, true].into_iter().take(if ipv6 { 2 } else { 1 }) {
        let mut include: Vec<_> = options
            .route_address
            .iter()
            .filter(|p| p.network.is_ipv6() == family)
            .copied()
            .collect();
        if include.is_empty() {
            include.push(IpCidr {
                network: if family {
                    Ipv6Addr::UNSPECIFIED.into()
                } else {
                    Ipv4Addr::UNSPECIFIED.into()
                },
                prefix_len: 0,
            });
        }
        let exclude: Vec<_> = options
            .route_exclude_address
            .iter()
            .filter(|p| p.network.is_ipv6() == family)
            .copied()
            .collect();
        let mut selected = route_ranges(include, exclude)?;
        if split_default && selected.len() == 1 && selected[0].prefix_len == 0 {
            let (left, right) = split(selected[0]);
            selected = vec![left, right];
        }
        if routes.len() + selected.len() > MAX_ROUTES {
            return Err(invalid());
        }
        routes.extend(selected);
    }
    Ok(routes)
}
fn key(prefix: IpCidr) -> (bool, u8, u128) {
    (
        prefix.network.is_ipv6(),
        prefix.prefix_len,
        match prefix.network {
            IpAddr::V4(ip) => u128::from(u32::from(ip)),
            IpAddr::V6(ip) => u128::from(ip),
        },
    )
}
fn canonical(mut prefixes: Vec<IpCidr>) -> Vec<IpCidr> {
    prefixes.sort_unstable_by_key(|prefix| key(*prefix));
    let mut output: Vec<IpCidr> = Vec::new();
    for prefix in prefixes {
        if !output.iter().any(|old| old.contains(prefix.network)) {
            output.push(prefix);
        }
    }
    output
}
fn split(prefix: IpCidr) -> (IpCidr, IpCidr) {
    let length = prefix.prefix_len + 1;
    let second = match prefix.network {
        IpAddr::V4(ip) => IpAddr::V4(Ipv4Addr::from(u32::from(ip) | (1u32 << (32 - length)))),
        IpAddr::V6(ip) => IpAddr::V6(Ipv6Addr::from(u128::from(ip) | (1u128 << (128 - length)))),
    };
    (
        IpCidr {
            network: prefix.network,
            prefix_len: length,
        },
        IpCidr {
            network: second,
            prefix_len: length,
        },
    )
}
fn route_ranges(include: Vec<IpCidr>, exclude: Vec<IpCidr>) -> io::Result<Vec<IpCidr>> {
    let mut result = canonical(include);
    for excluded in canonical(exclude) {
        let mut next = Vec::new();
        for mut prefix in result {
            if excluded.contains(prefix.network) && excluded.prefix_len <= prefix.prefix_len {
                continue;
            }
            if !prefix.contains(excluded.network)
                || prefix.network.is_ipv6() != excluded.network.is_ipv6()
            {
                next.push(prefix);
                continue;
            }
            while prefix.prefix_len < excluded.prefix_len {
                let (left, right) = split(prefix);
                let (keep, descend) = if left.contains(excluded.network) {
                    (right, left)
                } else {
                    (left, right)
                };
                if next.len() >= MAX_ROUTES {
                    return Err(invalid());
                }
                next.push(keep);
                prefix = descend;
            }
        }
        if next.len() > MAX_ROUTES {
            return Err(invalid());
        }
        result = next;
    }
    Ok(result)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn cidr(value: &str) -> IpCidr {
        let (ip, bits) = value.split_once('/').unwrap();
        IpCidr {
            network: ip.parse().unwrap(),
            prefix_len: bits.parse().unwrap(),
        }
    }
    #[test]
    fn native_tun_plan_cidr_exclusions_override_more_specific_capture_routes() {
        let output = route_ranges(
            vec![
                cidr("10.0.0.0/8"),
                cidr("10.0.1.0/24"),
                cidr("2001:db8::/32"),
            ],
            vec![cidr("10.0.0.0/16"), cidr("2001:db8:1::/48")],
        )
        .unwrap();
        for (ip, expected) in [
            ("10.0.1.4", false),
            ("10.1.1.4", true),
            ("11.1.1.4", false),
            ("2001:db8:1::4", false),
            ("2001:db8:2::4", true),
        ] {
            assert_eq!(
                output.iter().any(|r| r.contains(ip.parse().unwrap())),
                expected
            );
        }
        assert!(output.len() < 128);
        assert!(
            route_ranges(vec![cidr("0.0.0.0/0")], vec![cidr("0.0.0.0/0")])
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn native_tun_plan_split_defaults_preserve_dual_stack_exclusions() {
        let mut config = TunConfig::default();
        let routes = select(&config, true, true).unwrap();
        assert_eq!(
            routes,
            vec![
                cidr("0.0.0.0/1"),
                cidr("128.0.0.0/1"),
                cidr("::/1"),
                cidr("8000::/1")
            ]
        );
        config.network.route_exclude_address = vec![cidr("192.168.0.0/16")];
        let routes = select(&config, false, true).unwrap();
        assert!(routes.iter().all(
            |route| route.network.is_ipv4() && !route.contains("192.168.1.1".parse().unwrap())
        ));
        assert!(
            routes
                .iter()
                .any(|route| route.contains("8.8.8.8".parse().unwrap()))
        );
    }
}
