//! Compute the complete capture assignment before allocating WinRT routes.
//! Recheck only topology-dependent inputs when the session changes adapters.
use super::*;
use crate::{
    config::{IpCidr, TunConfig},
    platform::capture_routes::{MAX_ROUTES, select},
};
use std::collections::BTreeSet;
use windows::Win32::NetworkManagement::{
    IpHelper::{IF_TYPE_PROP_VIRTUAL, IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL},
    Ndis::IfOperStatusUp,
};

pub(super) struct RoutePlan {
    pub(super) ipv6: bool,
    pub(super) policy: WindowsVpnPolicy,
    pub(super) capture: Vec<WindowsVpnCidr>,
    pub(super) local: Vec<WindowsVpnCidr>,
    yaml_exclusions: Vec<WindowsVpnCidr>,
    monitor: Option<WindowsNetworkSettings>,
}

pub(in crate::windows) fn validate_route_policy(
    tun: &TunConfig,
    ipv6: bool,
    settings: &WindowsNetworkSettings,
    policy: &WindowsVpnPolicy,
) -> Result<()> {
    RoutePlan::configured(tun, ipv6, policy, settings).map(drop)
}

pub(super) fn check_budget(count: usize) -> Result<()> {
    if count > MAX_ROUTES {
        return Err(Error::new(E_FAIL, "Windows VPN route limit exceeded"));
    }
    Ok(())
}

fn cidr(ip: IpCidr) -> Result<WindowsVpnCidr> {
    WindowsVpnCidr::from_address(ip.network, ip.prefix_len)
        .ok_or_else(|| Error::new(E_FAIL, "invalid Windows VPN route"))
}

impl RoutePlan {
    pub(super) fn current(
        tun: &TunConfig,
        profile: &WindowsProfileConfiguration,
        physical: &PhysicalNetwork,
    ) -> Result<Self> {
        let mut plan = Self::configured(
            tun,
            profile.ipv6_enabled(),
            profile.policy(),
            profile.network_settings(),
        )?;
        let local = match &plan.monitor {
            Some(settings) => plan.active_local(settings)?,
            None => local_inclusion_routes(plan.ipv6, &plan.policy, physical)?,
        };
        plan.set_local(local)?;
        Ok(plan)
    }

    pub(super) fn configured(
        tun: &TunConfig,
        ipv6: bool,
        policy: &WindowsVpnPolicy,
        settings: &WindowsNetworkSettings,
    ) -> Result<Self> {
        #[cfg(feature = "interop-test")]
        let fixed_test = policy.test_ipv4_egress().is_some();
        #[cfg(not(feature = "interop-test"))]
        let fixed_test = false;

        let enabled = |cidr: &IpCidr| ipv6 || cidr.network.is_ipv4();
        let custom = tun.auto_route
            && !fixed_test
            && tun
                .network
                .route_address
                .iter()
                .chain(&tun.network.route_exclude_address)
                .any(enabled);
        let mut input = TunConfig::default();
        let mut yaml_exclusions = Vec::new();
        if custom {
            input
                .network
                .route_address
                .clone_from(&tun.network.route_address);
            for entry in tun
                .network
                .route_exclude_address
                .iter()
                .copied()
                .filter(enabled)
            {
                if entry.contains(settings.dns_ipv4_address().into())
                    || (ipv6 && entry.contains(settings.dns_ipv6_address().into()))
                {
                    return Err(Error::new(
                        E_FAIL,
                        "TUN exclusion covers a Windows VPN DNS server",
                    ));
                }
                yaml_exclusions.push(cidr(entry)?);
                input.network.route_exclude_address.push(entry);
            }
            // A narrow YAML inclusion must never reclaim a profile exclusion.
            input
                .network
                .route_exclude_address
                .extend(policy.excluded_cidrs().iter().map(|c| IpCidr {
                    network: c.network(),
                    prefix_len: c.prefix_len(),
                }));
        }
        let mut capture = select(&input, ipv6, true)
            .map_err(windows_error)?
            .into_iter()
            .map(cidr)
            .collect::<Result<Vec<_>>>()?;
        if custom {
            let servers = [
                IpAddr::V4(settings.dns_ipv4_address()),
                IpAddr::V6(settings.dns_ipv6_address()),
            ];
            for server in servers.into_iter().filter(|ip| ipv6 || ip.is_ipv4()) {
                if !capture.iter().any(|entry| entry.contains(server)) {
                    capture.push(cidr(IpCidr {
                        network: server,
                        prefix_len: if server.is_ipv4() { 32 } else { 128 },
                    })?);
                }
            }
        }
        check_budget(capture.len() + policy.excluded_cidrs().len())?;
        Ok(Self {
            ipv6,
            policy: policy.clone(),
            capture,
            local: Vec::new(),
            yaml_exclusions,
            monitor: (tun.auto_detect_interface && !fixed_test && !policy.allow_local_network())
                .then(|| settings.clone()),
        })
    }

    pub(super) fn set_local(&mut self, mut local: Vec<WindowsVpnCidr>) -> Result<()> {
        if local
            .iter()
            .any(|required| self.yaml_exclusions.iter().any(|ex| required.overlaps(ex)))
        {
            return Err(Error::new(
                E_FAIL,
                "TUN exclusion conflicts with required Windows VPN LAN capture",
            ));
        }
        local.retain(|entry| !self.capture.contains(entry));
        check_budget(self.capture.len() + self.policy.excluded_cidrs().len() + local.len())?;
        self.local = local;
        Ok(())
    }

    pub(super) fn independent(&self) -> bool {
        self.policy.allow_local_network()
            && self.policy.excluded_cidrs().is_empty()
            && self.yaml_exclusions.is_empty()
            && !self.policy.captures_only_test_destinations()
    }

    pub(super) fn assignment(&self, physical: &PhysicalNetwork) -> Result<VpnRouteAssignment> {
        #[cfg(feature = "interop-test")]
        if !self.policy.captures_only_test_destinations()
            && let Some(test) = &physical.test_ipv4_egress
        {
            check_budget(
                self.capture.len()
                    + self.local.len()
                    + self.policy.excluded_cidrs().len()
                    + test.binding.destinations.len(),
            )?;
        }
        assign_routes(self, physical)
    }

    fn active_local(&self, settings: &WindowsNetworkSettings) -> Result<Vec<WindowsVpnCidr>> {
        let adapters = read_adapters(|_, adapter| {
            adapter.OperStatus == IfOperStatusUp
                && !matches!(
                    adapter.IfType,
                    IF_TYPE_PROP_VIRTUAL | IF_TYPE_SOFTWARE_LOOPBACK | IF_TYPE_TUNNEL
                )
        })?;
        let mut required = BTreeSet::new();
        for adapter in adapters {
            let addresses = &adapter.addresses;
            if (addresses.ipv4.is_empty() && addresses.ipv6.is_empty())
                || addresses
                    .ipv4
                    .iter()
                    .any(|&(ip, _)| ip == settings.ipv4_address())
                || addresses
                    .ipv6
                    .iter()
                    .any(|&(ip, _)| ip == settings.ipv6_address())
            {
                continue;
            }
            self.extend_required(&mut required, addresses)?;
        }
        Ok(required.into_iter().collect())
    }

    fn extend_required(
        &self,
        required: &mut BTreeSet<WindowsVpnCidr>,
        addresses: &AdapterAddresses,
    ) -> Result<()> {
        let local = local_routes(
            self.ipv6,
            &self.policy,
            &addresses.ipv4_subnets,
            &addresses.ipv6_subnets,
        )?;
        required.extend(
            local
                .into_iter()
                .filter(|entry| !self.capture.contains(entry)),
        );
        check_budget(required.len())
    }

    pub(super) fn is_current(&self) -> Result<bool> {
        match &self.monitor {
            None => Ok(true),
            Some(settings) => Ok(self.active_local(settings)? == self.local),
        }
    }

    pub(super) fn permits(&self, addresses: &AdapterAddresses) -> bool {
        if self.policy.allow_local_network() {
            return true;
        }
        let mut required = BTreeSet::new();
        self.extend_required(&mut required, addresses).is_ok()
            && required
                .iter()
                .all(|entry| self.local.binary_search(entry).is_ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tun(fields: &str) -> TunConfig {
        Config::parse_yaml(format!("tun:\n  enable: true\n  mtu: 1400\n{fields}\n").as_bytes())
            .unwrap()
            .tun
    }

    fn settings() -> WindowsNetworkSettings {
        serde_json::from_str(
            r#"{"ipv4Address":"198.18.0.2","ipv6Address":"fd00::2","dnsIpv4Address":"198.18.0.1","dnsIpv6Address":"fd00::1"}"#,
        ).unwrap()
    }

    fn policy(lan: bool, exclusions: &[&str]) -> WindowsVpnPolicy {
        serde_json::from_value(serde_json::json!({
            "alwaysOn": false, "allowLocalNetwork": lan, "excludedCidrs": exclusions,
        }))
        .unwrap()
    }

    fn contains(plan: &RoutePlan, ip: &str) -> bool {
        let ip = ip.parse().unwrap();
        plan.capture
            .iter()
            .chain(&plan.local)
            .any(|c| c.contains(ip))
    }

    #[test]
    fn omitted_disabled_and_unscoped_auto_route_keep_the_split_defaults() {
        let host = policy(true, &["203.0.113.0/24"]);
        for options in [
            "  route-address: [192.0.2.0/24]",
            "  auto-route: false\n  route-exclude-address: [198.18.0.1/32]",
            "  auto-route: true",
        ] {
            let plan = RoutePlan::configured(&tun(options), true, &host, &settings()).unwrap();
            let actual: Vec<_> = plan.capture.iter().map(ToString::to_string).collect();
            assert_eq!(actual, ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"]);
            assert_eq!(plan.policy.excluded_cidrs(), host.excluded_cidrs());
            assert!(!plan.independent());
        }
    }

    #[test]
    fn yaml_and_host_exclusions_win_over_more_specific_inclusions() {
        let config = tun(
            "  auto-route: true\n  route-address: [10.0.0.0/8, 10.2.3.4/32]\n  route-exclude-address: [10.1.0.0/16, 10.1.2.0/24]",
        );
        let host = policy(true, &["10.2.0.0/16"]);
        let plan = RoutePlan::configured(&config, true, &host, &settings()).unwrap();
        for (ip, expected) in [
            ("10.0.255.255", true),
            ("10.1.0.0", false),
            ("10.1.255.255", false),
            ("10.2.3.4", false),
            ("10.3.0.0", true),
            ("192.0.2.1", false),
            ("198.18.0.1", true),
            ("198.18.0.2", false),
            ("2001:db8::1", true),
        ] {
            assert_eq!(contains(&plan, ip), expected, "{ip}");
        }
        assert!(plan.capture.iter().all(|c| c.prefix_len() != 0));
        assert!(plan.capture.contains(&"198.18.0.1/32".parse().unwrap()));
        assert_eq!(
            plan.capture
                .iter()
                .filter(|c| c.network().is_ipv6())
                .count(),
            2
        );
    }

    #[test]
    fn yaml_only_exclusions_constrain_approval_and_dns_hijack_is_preserved() {
        let host = policy(true, &[]);
        let config = tun(
            "  auto-route: true\n  route-address: ['2001:db8::/32']\n  route-exclude-address: [192.0.2.0/24]",
        );
        let plan = RoutePlan::configured(&config, true, &host, &settings()).unwrap();
        assert!(!plan.independent());
        assert!(!contains(&plan, "192.0.2.4"));
        assert!(plan.capture.contains(&"fd00::1/128".parse().unwrap()));
        let config = tun("  auto-route: true\n  route-exclude-address: ['fd00::/8']");
        assert!(validate_route_policy(&config, true, &settings(), &host).is_err());
        let v4 = RoutePlan::configured(&config, false, &host, &settings()).unwrap();
        assert!(v4.independent());
        assert!(v4.capture.iter().all(|c| c.network().is_ipv4()));
        let config = tun(
            "  auto-route: true\n  route-address: [10.0.0.0/8]\n  route-exclude-address: [198.18.0.0/15]",
        );
        assert!(validate_route_policy(&config, false, &settings(), &host).is_err());
    }

    fn addresses(ip: &str) -> AdapterAddresses {
        let mut adapter = AdapterAddresses::default();
        adapter.record(ip.parse().unwrap(), 24);
        adapter
    }

    #[test]
    fn alternate_adapter_requires_its_complete_lan_assignment() {
        let config =
            tun("  auto-route: true\n  auto-detect-interface: true\n  route-address: [10.0.0.0/8]");
        let host = policy(false, &["192.0.2.0/25"]);
        let mut plan = RoutePlan::configured(&config, false, &host, &settings()).unwrap();
        let a = addresses("192.0.2.145");
        let b = addresses("203.0.113.17");
        let mut required = BTreeSet::new();
        plan.extend_required(&mut required, &a).unwrap();
        plan.set_local(required.iter().copied().collect()).unwrap();
        assert!(plan.permits(&a));
        assert!(plan.permits(&addresses("192.0.2.200")));
        assert!(!plan.permits(&b));
        assert!(!contains(&plan, "192.0.2.8"));
        assert!(contains(&plan, "192.0.2.145"));
        plan.extend_required(&mut required, &b).unwrap();
        plan.set_local(required.into_iter().collect()).unwrap();
        assert!(plan.permits(&a) && plan.permits(&b));
        assert!(contains(&plan, "203.0.113.17"));
        assert_eq!(plan.local.len(), 3);
    }

    #[test]
    fn yaml_cannot_bypass_protected_lan_or_exceed_the_combined_route_budget() {
        let config = tun("  auto-route: true\n  route-exclude-address: [192.0.2.0/25]");
        let subnet = ["192.0.2.0/24".parse().unwrap()];
        let host = policy(false, &[]);
        let mut plan = RoutePlan::configured(&config, false, &host, &settings()).unwrap();
        assert!(
            plan.set_local(local_routes(false, &host, &subnet, &[]).unwrap())
                .is_err()
        );
        let host = policy(false, &["192.0.2.0/25"]);
        let mut plan = RoutePlan::configured(&config, false, &host, &settings()).unwrap();
        plan.set_local(local_routes(false, &host, &subnet, &[]).unwrap())
            .unwrap();
        assert!(!contains(&plan, "192.0.2.7"));
        let many = (0..MAX_ROUTES)
            .map(|n| {
                WindowsVpnCidr::from_address(Ipv4Addr::from(0x0a00_0000 + n as u32).into(), 32)
                    .unwrap()
            })
            .collect();
        assert!(plan.set_local(many).is_err());
    }
}
