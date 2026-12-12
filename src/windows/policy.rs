use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};

const MAX_EXCLUDED_CIDRS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct WindowsVpnPolicy {
    always_on: bool,
    allow_local_network: bool,
    #[serde(deserialize_with = "deserialize_excluded_cidrs")]
    excluded_cidrs: Vec<WindowsVpnCidr>,
    #[cfg(feature = "interop-test")]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_test_ipv4_egress"
    )]
    test_ipv4_egress: Option<TestIpv4EgressPolicy>,
}

#[cfg(feature = "interop-test")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct TestIpv4EgressPolicy {
    pub(crate) adapter_id: String,
    pub(crate) destinations: Vec<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) capture_only_destinations: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_test_tun_capture_aliases"
    )]
    tun_capture_aliases: Option<[Ipv4Addr; 2]>,
}

#[cfg(feature = "interop-test")]
impl TestIpv4EgressPolicy {
    pub(crate) fn tun_capture_aliases(&self) -> Option<&[Ipv4Addr; 2]> {
        self.tun_capture_aliases.as_ref()
    }
}

#[cfg(feature = "interop-test")]
fn deserialize_test_tun_capture_aliases<'de, D>(
    deserializer: D,
) -> Result<Option<[Ipv4Addr; 2]>, D::Error>
where
    D: Deserializer<'de>,
{
    let mut aliases = <[Ipv4Addr; 2]>::deserialize(deserializer)?;
    aliases.sort_unstable();
    if aliases
        != [
            Ipv4Addr::new(198, 19, 254, 4),
            Ipv4Addr::new(198, 19, 254, 5),
        ]
    {
        return Err(D::Error::custom("invalid Windows test TUN capture aliases"));
    }
    Ok(Some(aliases))
}

#[cfg(feature = "interop-test")]
fn deserialize_test_ipv4_egress<'de, D>(
    deserializer: D,
) -> Result<Option<TestIpv4EgressPolicy>, D::Error>
where
    D: Deserializer<'de>,
{
    let mut policy = TestIpv4EgressPolicy::deserialize(deserializer)?;
    let id = policy.adapter_id.as_bytes();
    let canonical_guid = id.len() == 36
        && id.iter().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                *byte == b'-'
            } else {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(byte)
            }
        })
        && id.iter().any(|byte| !matches!(*byte, b'0' | b'-'));
    if !canonical_guid
        || !valid_test_ipv4_destinations(&policy.destinations)
        || (policy.tun_capture_aliases.is_some() && !policy.capture_only_destinations)
    {
        return Err(D::Error::custom("invalid Windows test IPv4 egress"));
    }
    policy.destinations.sort_unstable();
    Ok(Some(policy))
}

#[cfg(feature = "interop-test")]
pub(crate) fn valid_test_ipv4_destinations(destinations: &[Ipv4Addr]) -> bool {
    (1..=3).contains(&destinations.len())
        && destinations.iter().enumerate().all(|(index, address)| {
            address.is_private() && !destinations[..index].contains(address)
        })
}

impl WindowsVpnPolicy {
    pub(crate) fn always_on(&self) -> bool {
        self.always_on
    }

    pub(crate) fn allow_local_network(&self) -> bool {
        self.allow_local_network
    }

    pub(crate) fn excluded_cidrs(&self) -> &[WindowsVpnCidr] {
        &self.excluded_cidrs
    }

    #[cfg(feature = "interop-test")]
    pub(crate) fn test_ipv4_egress(&self) -> Option<&TestIpv4EgressPolicy> {
        self.test_ipv4_egress.as_ref()
    }

    pub(crate) fn captures_only_test_destinations(&self) -> bool {
        #[cfg(feature = "interop-test")]
        {
            self.test_ipv4_egress()
                .is_some_and(|test| test.capture_only_destinations)
        }
        #[cfg(not(feature = "interop-test"))]
        false
    }

    pub(crate) fn validate_for(
        &self,
        ipv6: bool,
        _ipv4_address: Ipv4Addr,
        dns_ipv4: Ipv4Addr,
        dns_ipv6: Ipv6Addr,
    ) -> Result<(), &'static str> {
        if self.excluded_cidrs.iter().any(|cidr| {
            (!ipv6 && cidr.network.is_ipv6())
                || cidr.contains(IpAddr::V4(dns_ipv4))
                || cidr.contains(IpAddr::V6(dns_ipv6))
        }) {
            return Err("Windows VPN exclusion conflicts with network settings");
        }
        #[cfg(feature = "interop-test")]
        if let Some(test) = self.test_ipv4_egress()
            && (self.allow_local_network
                || test.destinations.iter().any(|&address| {
                    address == dns_ipv4
                        || self
                            .excluded_cidrs
                            .iter()
                            .any(|cidr| cidr.contains(IpAddr::V4(address)))
                }))
        {
            return Err("Windows test IPv4 egress conflicts with VPN policy");
        }
        #[cfg(feature = "interop-test")]
        if let Some(aliases) = self
            .test_ipv4_egress()
            .and_then(|test| test.tun_capture_aliases)
            && (aliases.contains(&_ipv4_address) || aliases.contains(&dns_ipv4))
        {
            return Err("Windows test TUN capture aliases conflict with VPN addresses");
        }
        #[cfg(feature = "interop-test")]
        if self.captures_only_test_destinations()
            && (ipv6
                || self.always_on
                || !self.excluded_cidrs.is_empty()
                || !matches!(dns_ipv4.octets(), [198, 18..=19, _, _]))
        {
            return Err(
                "scoped Windows test IPv4 egress requires IPv4-only capture and a 198.18.0.0/15 DNS address",
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct WindowsVpnCidr {
    network: IpAddr,
    prefix_len: u8,
}

impl WindowsVpnCidr {
    pub(crate) fn from_address(address: IpAddr, prefix_len: u8) -> Option<Self> {
        let network = match address {
            IpAddr::V4(address) if prefix_len <= 32 => {
                let mask = if prefix_len == 0 {
                    0
                } else {
                    u32::MAX << (32 - u32::from(prefix_len))
                };
                IpAddr::V4(Ipv4Addr::from(u32::from(address) & mask))
            }
            IpAddr::V6(address) if prefix_len <= 128 => {
                let mask = if prefix_len == 0 {
                    0
                } else {
                    u128::MAX << (128 - u32::from(prefix_len))
                };
                IpAddr::V6(Ipv6Addr::from(u128::from(address) & mask))
            }
            _ => return None,
        };
        Some(Self {
            network,
            prefix_len,
        })
    }

    pub(crate) fn network(&self) -> IpAddr {
        self.network
    }

    pub(crate) fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    pub(crate) fn contains(&self, address: IpAddr) -> bool {
        Self::from_address(address, self.prefix_len)
            .is_some_and(|cidr| cidr.network == self.network)
    }

    pub(crate) fn contains_cidr(&self, other: &Self) -> bool {
        self.prefix_len <= other.prefix_len && self.contains(other.network)
    }

    pub(crate) fn overlaps(&self, other: &Self) -> bool {
        self.contains_cidr(other) || other.contains_cidr(self)
    }

    pub(crate) fn children(&self) -> Option<[Self; 2]> {
        let child_prefix = self.prefix_len.checked_add(1)?;
        let second = match self.network {
            IpAddr::V4(network) if child_prefix <= 32 => IpAddr::V4(Ipv4Addr::from(
                u32::from(network) | (1 << (32 - u32::from(child_prefix))),
            )),
            IpAddr::V6(network) if child_prefix <= 128 => IpAddr::V6(Ipv6Addr::from(
                u128::from(network) | (1 << (128 - u32::from(child_prefix))),
            )),
            _ => return None,
        };
        Some([
            Self {
                network: self.network,
                prefix_len: child_prefix,
            },
            Self {
                network: second,
                prefix_len: child_prefix,
            },
        ])
    }
}

impl FromStr for WindowsVpnCidr {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (address, prefix) = value
            .split_once('/')
            .filter(|(_, prefix)| !prefix.contains('/'))
            .ok_or("invalid Windows VPN exclusion CIDR")?;
        let address = address
            .parse::<IpAddr>()
            .map_err(|_| "invalid Windows VPN exclusion CIDR")?;
        let prefix_len = prefix
            .parse::<u8>()
            .map_err(|_| "invalid Windows VPN exclusion CIDR")?;
        let cidr = Self::from_address(address, prefix_len)
            .filter(|_| prefix_len != 0)
            .ok_or("invalid Windows VPN exclusion CIDR")?;
        if address != cidr.network {
            return Err("invalid Windows VPN exclusion CIDR");
        }
        Ok(cidr)
    }
}

impl fmt::Display for WindowsVpnCidr {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.network, self.prefix_len)
    }
}

impl Serialize for WindowsVpnCidr {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for WindowsVpnCidr {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(D::Error::custom)
    }
}

fn deserialize_excluded_cidrs<'de, D>(deserializer: D) -> Result<Vec<WindowsVpnCidr>, D::Error>
where
    D: Deserializer<'de>,
{
    let mut cidrs = Vec::<WindowsVpnCidr>::deserialize(deserializer)?;
    cidrs.sort_unstable();
    if cidrs.len() > MAX_EXCLUDED_CIDRS || cidrs.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(D::Error::custom("invalid Windows VPN exclusion CIDRs"));
    }
    Ok(cidrs)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn policy_rejects_unsafe_excluded_cidrs() {
        let policy = |excluded_cidrs| {
            serde_json::from_value::<WindowsVpnPolicy>(json!({
                "alwaysOn": false,
                "allowLocalNetwork": true,
                "excludedCidrs": excluded_cidrs
            }))
        };

        for invalid in [
            json!(["192.0.2.0/24", "192.0.2.0/24"]),
            json!(["192.0.2.1/24"]),
            json!(["0.0.0.0/0"]),
            json!(["2001:db8::/129"]),
        ] {
            assert!(policy(invalid).is_err());
        }
        assert!(
            policy(json!(
                (0..65)
                    .map(|index| format!("192.0.2.{index}/32"))
                    .collect::<Vec<_>>()
            ))
            .is_err()
        );
    }

    #[test]
    fn policy_canonicalizes_excluded_cidrs() {
        let policy: WindowsVpnPolicy = serde_json::from_value(json!({
            "alwaysOn": true,
            "allowLocalNetwork": false,
            "excludedCidrs": ["2001:0DB8:0:0::/64", "192.0.2.0/24"]
        }))
        .unwrap();

        assert_eq!(
            serde_json::to_value(policy).unwrap(),
            json!({
                "alwaysOn": true,
                "allowLocalNetwork": false,
                "excludedCidrs": ["192.0.2.0/24", "2001:db8::/64"]
            })
        );
    }

    #[cfg(feature = "interop-test")]
    #[test]
    fn test_ipv4_egress_requires_canonical_bounded_targets_and_matching_policy() {
        let adapter = "c2afe445-9ed9-423d-8c29-6b2cd49691d2";
        let parse = |test, allow_local, excluded| {
            serde_json::from_value::<WindowsVpnPolicy>(json!({
                "alwaysOn": false,
                "allowLocalNetwork": allow_local,
                "excludedCidrs": excluded,
                "testIpv4Egress": test
            }))
        };
        let valid = json!({"adapterId": adapter, "destinations": ["172.30.194.3", "172.30.194.2"]});
        let dns = Ipv4Addr::new(10, 0, 0, 53);
        let client = Ipv4Addr::new(198, 18, 0, 2);
        let policy = parse(valid.clone(), false, json!([])).unwrap();
        assert!(
            policy
                .validate_for(false, client, dns, Ipv6Addr::UNSPECIFIED)
                .is_ok()
        );
        assert_eq!(
            serde_json::to_value(policy).unwrap()["testIpv4Egress"]["destinations"],
            json!(["172.30.194.2", "172.30.194.3"])
        );
        for invalid in [
            json!(null),
            json!({"adapterId": adapter.to_uppercase(), "destinations": ["172.30.194.2"]}),
            json!({"adapterId": adapter, "destinations": []}),
            json!({"adapterId": adapter, "destinations": ["172.30.194.2", "172.30.194.2"]}),
            json!({"adapterId": adapter, "destinations": ["192.0.2.1"]}),
            json!({"adapterId": adapter, "destinations": ["172.30.194.2"], "interfaceIndex": 1}),
            json!({"adapterId": adapter, "destinations": ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"]}),
        ] {
            assert!(parse(invalid, false, json!([])).is_err());
        }
        let local_network = parse(valid.clone(), true, json!([])).unwrap();
        let excluded = parse(valid.clone(), false, json!(["172.30.192.0/20"])).unwrap();
        let dns_target = parse(valid, false, json!([])).unwrap();
        assert!(
            local_network
                .validate_for(false, client, dns, Ipv6Addr::UNSPECIFIED)
                .is_err()
        );
        assert!(
            excluded
                .validate_for(false, client, dns, Ipv6Addr::UNSPECIFIED)
                .is_err()
        );
        assert!(
            dns_target
                .validate_for(
                    false,
                    client,
                    Ipv4Addr::new(172, 30, 194, 2),
                    Ipv6Addr::UNSPECIFIED
                )
                .is_err()
        );
    }

    #[cfg(feature = "interop-test")]
    #[test]
    fn scoped_test_ipv4_egress_requires_no_ambient_capture() {
        let mut value = json!({
            "alwaysOn": false, "allowLocalNetwork": false, "excludedCidrs": [],
            "testIpv4Egress": {
                "adapterId": "c2afe445-9ed9-423d-8c29-6b2cd49691d2",
                "destinations": ["172.30.194.2"], "captureOnlyDestinations": true
            }
        });
        let dns = Ipv4Addr::new(198, 19, 42, 53);
        let client = Ipv4Addr::new(198, 18, 0, 2);
        let policy: WindowsVpnPolicy = serde_json::from_value(value.clone()).unwrap();
        assert!(policy.captures_only_test_destinations());
        assert!(
            policy
                .validate_for(false, client, dns, Ipv6Addr::UNSPECIFIED)
                .is_ok()
        );
        assert!(
            policy
                .validate_for(true, client, dns, Ipv6Addr::UNSPECIFIED)
                .is_err()
        );
        assert!(
            policy
                .validate_for(
                    false,
                    client,
                    Ipv4Addr::new(192, 168, 0, 53),
                    Ipv6Addr::UNSPECIFIED
                )
                .is_err()
        );
        for (key, entry) in [
            ("alwaysOn", json!(true)),
            ("allowLocalNetwork", json!(true)),
            ("excludedCidrs", json!(["192.0.2.0/24"])),
        ] {
            let old = std::mem::replace(&mut value[key], entry);
            let policy: WindowsVpnPolicy = serde_json::from_value(value.clone()).unwrap();
            assert!(
                policy
                    .validate_for(false, client, dns, Ipv6Addr::UNSPECIFIED)
                    .is_err()
            );
            value[key] = old;
        }
    }

    #[cfg(feature = "interop-test")]
    #[test]
    fn scoped_test_aliases_capture_only_the_reserved_pair() {
        let mut value = json!({
            "alwaysOn": false, "allowLocalNetwork": false, "excludedCidrs": [],
            "testIpv4Egress": {
                "adapterId": "c2afe445-9ed9-423d-8c29-6b2cd49691d2",
                "destinations": ["10.200.0.10", "10.200.0.11", "10.200.0.12"],
                "captureOnlyDestinations": true,
                "tunCaptureAliases": ["198.19.254.5", "198.19.254.4"]
            }
        });
        let policy: WindowsVpnPolicy = serde_json::from_value(value.clone()).unwrap();
        let test = policy.test_ipv4_egress().unwrap();
        let aliases = [
            Ipv4Addr::new(198, 19, 254, 4),
            Ipv4Addr::new(198, 19, 254, 5),
        ];
        assert_eq!(test.tun_capture_aliases(), Some(&aliases));
        assert!(!valid_test_ipv4_destinations(&aliases));
        assert_eq!(
            test.destinations,
            [10, 11, 12].map(|last| Ipv4Addr::new(10, 200, 0, last))
        );
        let client = Ipv4Addr::new(198, 18, 0, 2);
        let dns = Ipv4Addr::new(198, 18, 0, 1);
        assert!(
            policy
                .validate_for(false, client, dns, Ipv6Addr::UNSPECIFIED)
                .is_ok()
        );
        assert!(
            policy
                .validate_for(false, aliases[0], dns, Ipv6Addr::UNSPECIFIED)
                .is_err()
        );
        assert!(
            policy
                .validate_for(false, client, aliases[1], Ipv6Addr::UNSPECIFIED)
                .is_err()
        );

        let test = value.get_mut("testIpv4Egress").unwrap();
        test["captureOnlyDestinations"] = json!(false);
        assert!(serde_json::from_value::<WindowsVpnPolicy>(value.clone()).is_err());
        value["testIpv4Egress"]["captureOnlyDestinations"] = json!(true);
        for invalid in [
            json!(null),
            json!(["198.19.254.4"]),
            json!(["198.19.254.4", "198.19.254.4"]),
            json!(["198.19.254.3", "198.19.254.4"]),
            json!(["198.19.254.4", "198.19.254.6"]),
            json!(["198.19.254.4", "10.200.0.10"]),
        ] {
            value["testIpv4Egress"]["tunCaptureAliases"] = invalid;
            assert!(serde_json::from_value::<WindowsVpnPolicy>(value.clone()).is_err());
        }
    }
}
