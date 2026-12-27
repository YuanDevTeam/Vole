//! Physical Windows egress. The Wintun lease and the full-trust UWP
//! session host share discovery; neither changes the physical interfaces.
use crate::egress::Route;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};
use windows::{
    Win32::{
        Foundation::{NO_ERROR, WIN32_ERROR},
        NetworkManagement::{
            IpHelper::{
                ConvertInterfaceGuidToLuid, FreeMibTable, GetBestRoute2, GetIfEntry2Ex,
                GetIpForwardTable2, GetIpInterfaceEntry, GetUnicastIpAddressTable,
                IF_TYPE_PROP_VIRTUAL, IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL, MIB_IF_ROW2,
                MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
                MIB_UNICASTIPADDRESS_ROW, MIB_UNICASTIPADDRESS_TABLE,
                MibIfEntryNormalWithoutStatistics,
            },
            Ndis::{IfOperStatusUp, MediaConnectStateDisconnected, NET_LUID_LH},
        },
        Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, IpDadStatePreferred, SOCKADDR_INET},
    },
    core::GUID,
};

mod monitor;
pub(crate) use monitor::Monitor;
#[cfg(feature = "windows-wintun")]
mod wintun;
#[cfg(feature = "windows-wintun")]
pub(crate) use wintun::{NetworkLease, open};

fn check(status: WIN32_ERROR) -> io::Result<()> {
    if status == NO_ERROR {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status.0 as i32))
    }
}

fn sockaddr(addr: IpAddr) -> SOCKADDR_INET {
    let mut raw = SOCKADDR_INET::default();
    match addr {
        IpAddr::V4(ip) => {
            raw.Ipv4.sin_family = AF_INET;
            raw.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
        }
        IpAddr::V6(ip) => {
            raw.Ipv6.sin6_family = AF_INET6;
            raw.Ipv6.sin6_addr.u.Byte = ip.octets();
        }
    }
    raw
}

fn ip(raw: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: IP Helper tags the active sockaddr member with its address family.
    unsafe {
        match raw.si_family {
            AF_INET => Some(Ipv4Addr::from(raw.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()).into()),
            AF_INET6 => Some(Ipv6Addr::from(raw.Ipv6.sin6_addr.u.Byte).into()),
            _ => None,
        }
    }
}

pub(crate) fn adapter(index: u32) -> io::Result<MIB_IF_ROW2> {
    let mut row = MIB_IF_ROW2 {
        InterfaceIndex: index,
        ..Default::default()
    };
    // SAFETY: initialized key and writable SDK row for this synchronous call.
    check(unsafe { GetIfEntry2Ex(MibIfEntryNormalWithoutStatistics, &mut row) })?;
    Ok(row)
}

struct Table<T>(*mut T);
impl<T> Drop for Table<T> {
    fn drop(&mut self) {
        // SAFETY: only constructed from a successful IP Helper allocation.
        unsafe { FreeMibTable(self.0.cast()) };
    }
}

fn eligible(addr: IpAddr) -> bool {
    if addr.is_loopback() || addr.is_unspecified() || addr.is_multicast() {
        return false;
    }
    match addr {
        IpAddr::V4(ip) => !ip.is_link_local() && !ip.is_broadcast(),
        IpAddr::V6(ip) => !ip.is_unicast_link_local(),
    }
}

pub(crate) fn snapshot(exclude: Option<u32>) -> io::Result<Vec<Route>> {
    let mut addrs: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    let mut routes: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: both out pointers have the SDK type. The flexible array members
    // contain NumEntries rows and are borrowed only while their guards are live.
    let (_addresses, _routes, addresses, routes) = unsafe {
        check(GetUnicastIpAddressTable(AF_UNSPEC, &mut addrs))?;
        let addresses = Table(addrs);
        check(GetIpForwardTable2(AF_UNSPEC, &mut routes))?;
        (
            addresses,
            Table(routes),
            std::slice::from_raw_parts(
                std::ptr::addr_of!((*addrs).Table).cast::<MIB_UNICASTIPADDRESS_ROW>(),
                (*addrs).NumEntries as usize,
            ),
            std::slice::from_raw_parts(
                std::ptr::addr_of!((*routes).Table).cast::<MIB_IPFORWARD_ROW2>(),
                (*routes).NumEntries as usize,
            ),
        )
    };
    let mut output = Vec::new();
    for source in addresses {
        let index = source.InterfaceIndex;
        if index == 0
            || Some(index) == exclude
            || source.ValidLifetime == 0
            || source.SkipAsSource != 0
            || source.DadState != IpDadStatePreferred
        {
            continue;
        }
        let Some(address) = ip(&source.Address).filter(|a| eligible(*a)) else {
            continue;
        };
        // An adapter may vanish between the two table reads. Preserve
        // working paths on other cards, then process the next notification.
        let card = match adapter(index) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            other => other?,
        };
        // SAFETY: Value is the scalar representation of the initialized LUID.
        if unsafe { card.InterfaceLuid.Value != source.InterfaceLuid.Value }
            || card.OperStatus != IfOperStatusUp
            || card.MediaConnectState == MediaConnectStateDisconnected
            || matches!(
                card.Type,
                IF_TYPE_PROP_VIRTUAL | IF_TYPE_SOFTWARE_LOOPBACK | IF_TYPE_TUNNEL
            )
        {
            continue;
        }
        let mut family = MIB_IPINTERFACE_ROW {
            Family: if address.is_ipv4() { AF_INET } else { AF_INET6 },
            InterfaceLuid: source.InterfaceLuid,
            ..Default::default()
        };
        // SAFETY: this call uses the source's family and LUID, with a writable SDK row.
        if let Err(error) = check(unsafe { GetIpInterfaceEntry(&mut family) }) {
            if error.kind() == io::ErrorKind::NotFound {
                continue;
            }
            return Err(error);
        }
        if family.Connected == 0 {
            continue;
        }
        let local = Route {
            interface: format!("{:?}", card.InterfaceGuid),
            index,
            address,
            prefix: if address.is_ipv4() { 32 } else { 128 },
            gateway: None,
            metric: u64::from(family.Metric),
        };
        // A host route is useful even on a point-to-point interface with no
        // connected subnet. Do not synthesize a default from a zero prefix.
        output.push(local.clone());
        for row in routes {
            let prefix = row.DestinationPrefix.PrefixLength;
            if row.InterfaceIndex != index
                // SAFETY: both LUIDs are initialized scalar values.
                || unsafe {row.InterfaceLuid.Value!=source.InterfaceLuid.Value}
                || row.Loopback != 0
                || row.ValidLifetime == 0
                || (prefix != 0 && prefix != source.OnLinkPrefixLength)
            {
                continue;
            }
            let Some(network) = ip(&row.DestinationPrefix.Prefix) else {
                continue;
            };
            if network.is_ipv4() != address.is_ipv4() {
                continue;
            }
            let Some(next_hop) = ip(&row.NextHop) else {
                continue;
            };
            if prefix != 0
                && (!next_hop.is_unspecified()
                    || !(crate::config::IpCidr {
                        network,
                        prefix_len: prefix,
                    })
                    .contains(address))
            {
                continue;
            }
            output.push(Route {
                prefix,
                gateway: (!next_hop.is_unspecified()).then_some(next_hop),
                metric: local.metric + u64::from(row.Metric),
                ..local.clone()
            });
        }
    }
    output.sort_unstable();
    output.dedup();
    Ok(output)
}

/// Check once at physical socket creation, never on every datagram. An index
/// can have been recycled while a name was resolved or an async dial waited.
pub(crate) fn check_route(route: &Route, destination: IpAddr) -> io::Result<()> {
    let guid = GUID::try_from(route.interface.as_str()).map_err(|_| io::ErrorKind::InvalidInput)?;
    let mut luid = NET_LUID_LH::default();
    let mut best = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    // SAFETY: the source and destination are initialized for this synchronous
    // lookup and the GUID selects the original interface, even on index reuse.
    unsafe {
        check(ConvertInterfaceGuidToLuid(&guid, &mut luid))?;
        check(GetBestRoute2(
            Some(&luid),
            route.index,
            Some(&sockaddr(route.address)),
            &sockaddr(destination),
            0,
            &mut best,
            &mut source,
        ))?;
    }
    if best.InterfaceIndex != route.index
        || ip(&source) != Some(route.address)
        || (best.DestinationPrefix.PrefixLength == 0
            && ip(&best.NextHop).filter(|hop| !hop.is_unspecified()) != route.gateway)
    {
        return Err(io::ErrorKind::NetworkUnreachable.into());
    }
    Ok(())
}
