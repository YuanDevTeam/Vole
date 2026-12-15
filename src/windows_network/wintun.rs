//! Wintun owns capture, not the physical devices discovered by IP Helper.
use super::{Monitor, Table, adapter, check, check_route, ip, snapshot, sockaddr};
use crate::{
    config::{DnsConfig, IpCidr, TunConfig},
    dialer::{Dialer, windows_egress::interface_index},
    egress::EgressManager,
    platform::{WindowsWintunIo, capture_routes, windows_wintun_plan},
};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
};
use windows::{
    Win32::{
        Foundation::ERROR_OBJECT_ALREADY_EXISTS,
        NetworkManagement::{
            IpHelper::{
                CreateIpForwardEntry2, CreateUnicastIpAddressEntry, DNS_INTERFACE_SETTINGS,
                DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_NAMESERVER, DeleteIpForwardEntry2,
                DeleteUnicastIpAddressEntry, FreeInterfaceDnsSettings, GetInterfaceDnsSettings,
                GetIpForwardEntry2, GetUnicastIpAddressTable, InitializeIpForwardEntry,
                InitializeUnicastIpAddressEntry, MIB_IPFORWARD_ROW2, MIB_UNICASTIPADDRESS_ROW,
                MIB_UNICASTIPADDRESS_TABLE, SetInterfaceDnsSettings,
            },
            Ndis::NET_LUID_LH,
        },
        Networking::WinSock::{
            AF_UNSPEC, IpDadStatePreferred, IpPrefixOriginManual, IpSuffixOriginManual,
            MIB_IPPROTO_LOCAL, MIB_IPPROTO_NETMGMT,
        },
    },
    core::{GUID, PWSTR},
};

pub(crate) fn open(
    config: &TunConfig,
    dns: &DnsConfig,
    ipv6: bool,
    dialer: Dialer,
    interface: Option<&str>,
) -> io::Result<(WindowsWintunIo, Dialer)> {
    let name = if config.device.is_empty() {
        "Vole"
    } else {
        &config.device
    };
    let auto = config.auto_route;
    let ipv6 = ipv6 && !config.network.inet6_address.is_empty();
    let owner = if auto {
        if !config.auto_detect_interface && interface.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Wintun auto-route requires auto-detect-interface or interface-name",
            ));
        }
        if interface_index(name).is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "Wintun auto-route requires a new adapter",
            ));
        }
        Some(GUID::new().map_err(io::Error::other)?)
    } else {
        None
    };
    let (mut device, index) = WindowsWintunIo::open(name, config.mtu, owner)?;
    if !auto && !config.auto_detect_interface {
        return Ok((device, dialer));
    }
    let manager = Arc::new(EgressManager::default());
    let publisher = manager.clone();
    let monitor = Monitor::start_with_reset(Some(index), move |routes, deleted| {
        publisher.reset(routes, deleted)
    })?;
    let mut lease = NetworkLease {
        monitor: Some(monitor),
        manager: manager.clone(),
        changes: Vec::new(),
    };
    if let Some(guid) = owner {
        // Establish a usable constrained first hop before installing capture.
        // The Dialer rechecks every destination, also after link changes.
        let explicit = interface.map(interface_index).transpose()?;
        let paths = snapshot(Some(index))?;
        if !paths.iter().any(|r| {
            (ipv6 || r.address.is_ipv4())
                && explicit.is_none_or(|i| r.index == i.get())
                && r.prefix == 0
                && check_route(r, r.gateway.unwrap_or(r.address)).is_ok()
        }) {
            return Err(io::Error::new(
                io::ErrorKind::NetworkUnreachable,
                "Wintun auto-route has no usable physical egress",
            ));
        }
        let card = adapter(index)?;
        if card.InterfaceGuid != guid {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let routes = capture_routes::select(config, ipv6, true)?;
        let local = windows_wintun_plan::check_addresses(config, dns, ipv6, occupied(index)?)?;
        lease.address(card.InterfaceLuid, local.into(), 30)?;
        if ipv6 {
            for address in &config.network.inet6_address {
                lease.address(
                    card.InterfaceLuid,
                    address.address.into(),
                    address.prefix_len,
                )?;
            }
        }
        for range in routes {
            lease.route(card.InterfaceLuid, range)?;
        }
        if let Some(resolver) = windows_wintun_plan::resolver(config, dns) {
            let original = dns_servers(guid)?;
            let mut servers = resolver
                .to_string()
                .encode_utf16()
                .chain([0])
                .collect::<Vec<_>>();
            set_dns(guid, &mut servers)?;
            lease.changes.push(Change::Dns(guid, original));
        }
    }
    device.network = Some(lease);
    Ok((device, dialer.with_windows_egress(manager)))
}

// Egress filters out virtual adapters and SkipAsSource addresses. They can
// still own a local address and intercept packets before a capture route.
fn occupied(exclude: u32) -> io::Result<Vec<IpAddr>> {
    let mut raw: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    // SAFETY: the IP Helper allocation contains NumEntries adapter addresses
    // and is held by the guard until every address has been copied.
    unsafe {
        check(GetUnicastIpAddressTable(AF_UNSPEC, &mut raw))?;
        let _guard = Table(raw);
        let rows = std::slice::from_raw_parts(
            std::ptr::addr_of!((*raw).Table).cast::<MIB_UNICASTIPADDRESS_ROW>(),
            (*raw).NumEntries as usize,
        );
        Ok(rows
            .iter()
            .filter(|r| r.InterfaceIndex != exclude && r.ValidLifetime != 0)
            .filter_map(|r| ip(&r.Address))
            .collect())
    }
}

enum Change {
    Address(MIB_UNICASTIPADDRESS_ROW),
    Route(MIB_IPFORWARD_ROW2),
    Dns(GUID, Vec<u16>),
}

pub(crate) struct NetworkLease {
    monitor: Option<Monitor>,
    manager: Arc<EgressManager>,
    changes: Vec<Change>,
}

impl NetworkLease {
    fn address(&mut self, luid: NET_LUID_LH, ip: IpAddr, prefix: u8) -> io::Result<()> {
        let mut row = MIB_UNICASTIPADDRESS_ROW::default();
        // SAFETY: initialization and creation are synchronous, using an owned SDK row.
        unsafe {
            InitializeUnicastIpAddressEntry(&mut row);
            row.InterfaceLuid = luid;
            row.Address = sockaddr(ip);
            row.OnLinkPrefixLength = prefix;
            row.DadState = IpDadStatePreferred;
            row.PrefixOrigin = IpPrefixOriginManual;
            row.SuffixOrigin = IpSuffixOriginManual;
            check(CreateUnicastIpAddressEntry(&row))?;
        }
        self.changes.push(Change::Address(row));
        Ok(())
    }
    fn route(&mut self, luid: NET_LUID_LH, range: IpCidr) -> io::Result<()> {
        let mut row = MIB_IPFORWARD_ROW2::default();
        // SAFETY: zero next hop of the correct family means an on-link route.
        unsafe {
            InitializeIpForwardEntry(&mut row);
            row.InterfaceLuid = luid;
            row.DestinationPrefix.Prefix = sockaddr(range.network);
            row.DestinationPrefix.PrefixLength = range.prefix_len;
            // InitializeIpForwardEntry leaves sentinel values for the
            // protocol and site length. Capture is private to this host.
            row.Protocol = MIB_IPPROTO_NETMGMT;
            row.SitePrefixLength = range.prefix_len;
            row.Loopback = false;
            row.AutoconfigureAddress = false;
            row.Publish = false;
            row.Immortal = false;
            row.NextHop = sockaddr(if range.network.is_ipv4() {
                Ipv4Addr::UNSPECIFIED.into()
            } else {
                Ipv6Addr::UNSPECIFIED.into()
            });
            row.Metric = 0;
            let status = CreateIpForwardEntry2(&row);
            if status == ERROR_OBJECT_ALREADY_EXISTS {
                // Assigning the private address can already create the exact
                // on-link route. Never own or delete that system row.
                let mut existing = row;
                check(GetIpForwardEntry2(&mut existing))?;
                if existing.Protocol == MIB_IPPROTO_LOCAL
                    && existing.InterfaceLuid.Value == luid.Value
                    && existing.ValidLifetime != 0
                    && ip(&existing.NextHop).is_some_and(|next| next.is_unspecified())
                {
                    return Ok(());
                }
            }
            check(status)?;
        }
        self.changes.push(Change::Route(row));
        Ok(())
    }
}

impl Drop for NetworkLease {
    fn drop(&mut self) {
        drop(self.monitor.take());
        self.manager.publish(Vec::new());
        // Only successful creates on the private adapter are undone. Never
        // delete a pre-existing route after ERROR_OBJECT_ALREADY_EXISTS.
        for change in self.changes.drain(..).rev() {
            // SAFETY: each row still contains the exact LUID and key installed above.
            let result = match change {
                Change::Dns(guid, mut original) => set_dns(guid, &mut original),
                Change::Route(row) => check(unsafe { DeleteIpForwardEntry2(&row) }),
                Change::Address(row) => check(unsafe { DeleteUnicastIpAddressEntry(&row) }),
            };
            if let Err(error) = result {
                tracing::warn!(%error, "failed to release Wintun network setting");
            }
        }
    }
}

fn dns_servers(guid: GUID) -> io::Result<Vec<u16>> {
    let mut row = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        ..Default::default()
    };
    // SAFETY: copy the NUL-terminated value before releasing the SDK allocation.
    unsafe {
        let result = check(GetInterfaceDnsSettings(guid, &mut row));
        if let Err(error) = result {
            FreeInterfaceDnsSettings(&mut row);
            return Err(error);
        }
        let mut servers = if row.NameServer.is_null() {
            Vec::new()
        } else {
            row.NameServer.as_wide().to_vec()
        };
        FreeInterfaceDnsSettings(&mut row);
        servers.push(0);
        Ok(servers)
    }
}

fn set_dns(guid: GUID, servers: &mut [u16]) -> io::Result<()> {
    let row = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: u64::from(DNS_SETTING_NAMESERVER),
        NameServer: PWSTR(servers.as_mut_ptr()),
        ..Default::default()
    };
    // SAFETY: servers includes its terminator and remains live through the call.
    check(unsafe { SetInterfaceDnsSettings(guid, &row) })
}
