//! Read only the kernel's main table. Addresses identify local hosts, not
//! necessarily on-link subnets (point-to-point and NOPREFIXROUTE in particular).
use super::{DUMP, GET_ROUTE, attribute, exchange, invalid, property, u32_at};
use crate::{config::IpCidr, egress::Route};
use std::{collections::BTreeMap, ffi::CStr, io, net::IpAddr};

struct Link {
    name: String,
    sources: Vec<Source>,
}

struct Source {
    address: IpAddr,
    scope: u8,
    flags: u32,
}

pub(super) fn ip(family: u8, bytes: &[u8]) -> io::Result<IpAddr> {
    match family as i32 {
        libc::AF_INET => <[u8; 4]>::try_from(bytes).map(IpAddr::from),
        libc::AF_INET6 => <[u8; 16]>::try_from(bytes).map(IpAddr::from),
        _ => return Err(invalid()),
    }
    .map_err(|_| invalid())
}

fn read_links(excluded: &str, messages: Vec<Vec<u8>>) -> io::Result<BTreeMap<u32, Link>> {
    let mut links = BTreeMap::new();
    for bytes in messages {
        let (header, attrs) = bytes.split_at_checked(16).ok_or_else(invalid)?;
        let index = u32_at(&header[4..8])?;
        let flags = u32_at(&header[8..12])? as i32;
        let online = libc::IFF_UP | libc::IFF_RUNNING;
        if flags & (online | libc::IFF_LOOPBACK) != online || index == 0 {
            continue;
        }
        let raw = attribute(attrs, libc::IFLA_IFNAME)?.ok_or_else(invalid)?;
        let name = CStr::from_bytes_until_nul(raw).map_err(|_| invalid())?;
        let Ok(name) = name.to_str() else { continue };
        if !name.is_empty() && name != excluded {
            links.insert(
                index,
                Link {
                    name: name.to_owned(),
                    sources: Vec::new(),
                },
            );
        }
    }
    Ok(links)
}

fn read_addresses(
    links: &mut BTreeMap<u32, Link>,
    messages: Vec<Vec<u8>>,
    routes: &mut Vec<Route>,
) -> io::Result<()> {
    for bytes in messages {
        let (header, attrs) = bytes.split_at_checked(8).ok_or_else(invalid)?;
        let family = header[0];
        let scope = header[3];
        let index = u32_at(&header[4..8])?;
        let Some(link) = links.get_mut(&index) else {
            continue;
        };
        if !matches!(family as i32, libc::AF_INET | libc::AF_INET6) || scope >= libc::RT_SCOPE_HOST
        {
            continue;
        }
        let flags = property(attrs, libc::IFA_FLAGS, header[2].into())?;
        if flags & (libc::IFA_F_TENTATIVE | libc::IFA_F_DADFAILED) != 0 {
            continue;
        }
        // IFA_ADDRESS can be the peer on a point-to-point link.
        let raw = attribute(attrs, libc::IFA_LOCAL)?.or(attribute(attrs, libc::IFA_ADDRESS)?);
        let address = ip(family, raw.ok_or_else(invalid)?)?;
        if address.is_unspecified() || address.is_multicast() || address.is_loopback() {
            continue;
        }
        link.sources.push(Source {
            address,
            scope,
            flags,
        });
        routes.push(Route {
            interface: link.name.clone(),
            index,
            address,
            prefix: if address.is_ipv4() { 32 } else { 128 },
            gateway: None,
            metric: 0,
        });
    }
    Ok(())
}

fn read_routes(
    links: &BTreeMap<u32, Link>,
    messages: Vec<Vec<u8>>,
    routes: &mut Vec<Route>,
) -> io::Result<()> {
    for bytes in messages {
        let (header, attrs) = bytes.split_at_checked(12).ok_or_else(invalid)?;
        let family = header[0];
        let prefix = header[1];
        if !matches!(family as i32, libc::AF_INET | libc::AF_INET6)
            || header[2] != 0 // source-specific
            || header[3] != 0 // TOS-specific
            || header[7] != libc::RTN_UNICAST
            || u32_at(&header[8..12])? & libc::RTM_F_CLONED != 0
            || property(attrs, libc::RTA_TABLE, header[4].into())? != u32::from(libc::RT_TABLE_MAIN)
        {
            continue;
        }
        let index = property(attrs, libc::RTA_OIF, 0)?;
        let Some(link) = links.get(&index) else {
            continue;
        };
        let addr = |kind| {
            attribute(attrs, kind)?
                .map(|raw| ip(family, raw))
                .transpose()
        };
        let gateway = addr(libc::RTA_GATEWAY)?;
        let ipv4 = family as i32 == libc::AF_INET;
        let network = if prefix == 0 {
            None
        } else if gateway.is_some() {
            continue;
        } else {
            if prefix > if ipv4 { 32 } else { 128 } {
                return Err(invalid());
            }
            Some(IpCidr {
                network: addr(libc::RTA_DST)?.ok_or_else(invalid)?,
                prefix_len: prefix,
            })
        };
        let preferred = addr(libc::RTA_PREFSRC)?;
        let source = link
            .sources
            .iter()
            .filter(|s| {
                s.address.is_ipv4() == ipv4
                    && preferred.is_none_or(|address| address == s.address)
                    && match network {
                        Some(net) => net.contains(s.address),
                        None => s.scope < libc::RT_SCOPE_LINK,
                    }
            })
            .min_by_key(|s| {
                (
                    s.flags & libc::IFA_F_DEPRECATED != 0,
                    s.flags & libc::IFA_F_SECONDARY != 0,
                    s.address,
                )
            });
        let Some(source) = source else { continue };
        routes.push(Route {
            interface: link.name.clone(),
            index,
            address: source.address,
            prefix,
            gateway,
            metric: property(attrs, libc::RTA_PRIORITY, 0)?.into(),
        });
    }
    Ok(())
}

pub(crate) fn routes(excluded: &str) -> io::Result<Vec<Route>> {
    // A partially changed dump is never published. Give startup a bounded
    // retry before falling back to the monitor's cancellable backoff.
    match capture(excluded) {
        Err(e) if e.kind() == io::ErrorKind::Interrupted => capture(excluded),
        result => result,
    }
}

fn capture(excluded: &str) -> io::Result<Vec<Route>> {
    // AF_UNSPEC includes both families and works on kernels without IPv6.
    let mut links = read_links(excluded, exchange(libc::RTM_GETLINK, DUMP, &[0; 16])?)?;
    let mut routes = Vec::new();
    read_addresses(
        &mut links,
        exchange(libc::RTM_GETADDR, DUMP, &[0; 8])?,
        &mut routes,
    )?;
    read_routes(&links, exchange(GET_ROUTE, DUMP, &[0; 12])?, &mut routes)?;
    Ok(routes)
}

#[cfg(test)]
mod tests {
    use super::super::attr;
    use super::*;

    #[test]
    fn snapshot_keeps_main_on_link_routes_and_usable_sources_only() {
        let link = |index: u32, name: &[u8], flags: i32| {
            let mut data = vec![0; 16];
            data[4..8].copy_from_slice(&index.to_ne_bytes());
            data[8..12].copy_from_slice(&flags.to_ne_bytes());
            attr(&mut data, libc::IFLA_IFNAME, name);
            data
        };
        let online = libc::IFF_UP | libc::IFF_RUNNING;
        let mut links = read_links(
            "tun0",
            vec![
                link(1, b"eth0\0", online),
                link(2, b"tun0\0", online),
                link(3, b"eth1\0", libc::IFF_UP),
            ],
        )
        .unwrap();
        let mut routes = Vec::new();
        let v4 = libc::AF_INET as u8;
        let v6 = libc::AF_INET6 as u8;
        let address = |index: u32, family, flags: u32, ip: &[u8]| {
            let mut data = vec![family, if family == v4 { 24 } else { 64 }, 0, 0];
            data.extend(index.to_ne_bytes());
            attr(&mut data, libc::IFA_LOCAL, ip);
            attr(&mut data, libc::IFA_FLAGS, &flags.to_ne_bytes());
            data
        };
        let ip6 = "2001:db8::2".parse::<std::net::Ipv6Addr>().unwrap();
        read_addresses(
            &mut links,
            vec![
                address(1, v4, 0, &[192, 0, 2, 44]),
                address(1, v6, 0, &ip6.octets()),
                address(1, v6, libc::IFA_F_TENTATIVE, &[1; 16]),
                address(2, v4, 0, &[198, 18, 0, 1]),
                address(3, v4, 0, &[192, 0, 2, 7]),
            ],
            &mut routes,
        )
        .unwrap();
        let route = |family, prefix| {
            let mut data = vec![0; 12];
            data[0] = family;
            data[1] = prefix;
            data[4] = libc::RT_TABLE_MAIN;
            data[7] = libc::RTN_UNICAST;
            attr(&mut data, libc::RTA_OIF, &1u32.to_ne_bytes());
            attr(&mut data, libc::RTA_PRIORITY, &70u32.to_ne_bytes());
            data
        };
        let mut capture = route(v4, 0);
        attr(&mut capture, libc::RTA_TABLE, &2022u32.to_ne_bytes());
        let mut lan = route(v4, 24);
        attr(&mut lan, libc::RTA_DST, &[192, 0, 2, 0]);
        let mut default = route(v4, 0);
        attr(&mut default, libc::RTA_GATEWAY, &[192, 0, 2, 1]);
        read_routes(
            &links,
            vec![capture, lan, default, route(v6, 0)],
            &mut routes,
        )
        .unwrap();
        assert_eq!(routes.len(), 5);
        assert!(routes.iter().all(|r| r.interface == "eth0" && r.index == 1));
        assert!(routes.iter().any(|r| r.prefix == 24 && r.metric == 70));
        assert!(routes.iter().any(|r| r.prefix == 0 && r.address == ip6));
        assert!(
            routes
                .iter()
                .any(|r| r.prefix == 0 && r.gateway == Some([192, 0, 2, 1].into()))
        );
    }
}
