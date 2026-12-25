//! Pure route/rule plan. No sockets, interfaces or process state are inspected.
use crate::config::{IpCidr, PortRange, TunConfig, UidRange};
use std::io;

pub(super) const RULE_SPAN: u32 = 8;
const MAX_RULES: usize = 2 * (2 * 256 + 16);
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Route {
    pub ipv6: bool,
    pub index: u32,
    pub table: u32,
    pub destination: IpCidr,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Selector {
    Local,
    /// NUL-terminated Linux input-interface name; not an egress binding.
    Ingress([u8; 16]),
    Uid(UidRange),
    SourcePort(PortRange),
    DestinationPort(PortRange),
    Any,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Action {
    Table(u32),
    MainNonDefault,
    Goto(u32),
    Unreachable,
    Nop,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Rule {
    pub ipv6: bool,
    pub priority: u32,
    pub selector: Selector,
    pub action: Action,
}
pub(super) struct Plan {
    pub routes: Vec<IpCidr>,
    pub rules: Vec<Rule>,
    pub ipv6: bool,
}
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "TUN route plan exceeds its bounded system-object budget",
    )
}
impl Plan {
    pub(super) fn new(config: &TunConfig, ipv6: bool) -> io::Result<Self> {
        let options = &config.network;
        let ipv6 = ipv6 && !options.inet6_address.is_empty();
        let routes = crate::platform::capture_routes::select(config, ipv6, false)?;
        let excluded = excluded_uids(&options.include_uid, &options.exclude_uid);
        let mut rules = Vec::new();
        let base = options.rule_index;
        base.checked_add(RULE_SPAN).ok_or_else(invalid)?;
        let hijack_dns_53 = config.hijacks_dns_port_53();
        for family in [false, true] {
            let available = !family || ipv6;
            if !available && !options.strict_route {
                continue;
            }
            let capture_priority = base
                + if available {
                    if hijack_dns_53 { 4 } else { 5 }
                } else {
                    6
                };
            let mut push = |offset, selector, action| {
                rules.push(Rule {
                    ipv6: family,
                    priority: base + offset,
                    selector,
                    action,
                })
            };
            for &range in &options.exclude_src_port {
                push(
                    0,
                    Selector::SourcePort(range),
                    Action::Goto(base + RULE_SPAN),
                );
            }
            for &range in &options.exclude_dst_port {
                push(
                    0,
                    Selector::DestinationPort(range),
                    Action::Goto(base + RULE_SPAN),
                );
            }
            for &range in &excluded {
                push(0, Selector::Uid(range), Action::Goto(base + RULE_SPAN));
            }
            // TUN egress must never be captured a second time. Kernel name
            // selectors survive interface deletion and become dormant; no
            // interface discovery, index cache or background watcher is needed.
            push(
                1,
                ingress(if config.device.is_empty() {
                    "Vole"
                } else {
                    &config.device
                })?,
                Action::Goto(base + RULE_SPAN),
            );
            if !options.include_interface.is_empty() {
                // Fixed sing-tun reference gives include precedence over exclude.
                // Local output has Iif=lo and must be included explicitly.
                for name in &options.include_interface {
                    push(2, ingress(name)?, Action::Goto(capture_priority));
                }
                push(3, Selector::Any, Action::Goto(base + RULE_SPAN));
            } else if !options.exclude_interface.is_empty() {
                for name in &options.exclude_interface {
                    push(2, ingress(name)?, Action::Goto(base + RULE_SPAN));
                }
            } else {
                // Preserve the existing local-only default when no interface
                // scope is requested, rather than expanding the capture domain.
                push(2, Selector::Local, Action::Goto(capture_priority));
                push(3, Selector::Any, Action::Goto(base + RULE_SPAN));
            }
            if available {
                // LAN routes stay usable; offer port 53 to the capture table ahead
                // of main non-default routes only when TUN DNS hijacking actually
                // intercepts port 53. Otherwise keep direct local/WAN DNS on main.
                if hijack_dns_53 {
                    push(
                        4,
                        Selector::DestinationPort(PortRange { start: 53, end: 53 }),
                        Action::Table(options.table_index),
                    );
                }
                push(5, Selector::Any, Action::MainNonDefault);
                push(6, Selector::Any, Action::Table(options.table_index));
            } else {
                // Strict-route applies to the same selected input scope,
                // but never the core's protected physical sockets.
                push(6, Selector::Any, Action::Unreachable);
            }
            push(RULE_SPAN, Selector::Any, Action::Nop);
        }
        if rules.len() > MAX_RULES {
            return Err(invalid());
        }
        Ok(Self {
            routes,
            rules,
            ipv6,
        })
    }
}
fn ingress(name: &str) -> io::Result<Selector> {
    if name.is_empty() || name.len() >= 16 || name.as_bytes().contains(&0) {
        return Err(invalid());
    }
    let mut bytes = [0; 16];
    bytes[..name.len()].copy_from_slice(name.as_bytes());
    Ok(Selector::Ingress(bytes))
}

fn merge(mut ranges: Vec<UidRange>) -> Vec<UidRange> {
    ranges.sort_unstable_by_key(|r| (r.start, r.end));
    let mut output: Vec<UidRange> = Vec::new();
    for range in ranges {
        if let Some(last) = output.last_mut()
            && u64::from(range.start) <= u64::from(last.end) + 1
        {
            last.end = last.end.max(range.end);
        } else {
            output.push(range);
        }
    }
    output
}
fn excluded_uids(include: &[UidRange], exclude: &[UidRange]) -> Vec<UidRange> {
    let mut output = exclude.to_vec();
    if !include.is_empty() {
        let mut next = 0u64;
        for range in merge(include.to_vec()) {
            if next < u64::from(range.start) {
                output.push(UidRange {
                    start: next as u32,
                    end: range.start - 1,
                });
            }
            next = next.max(u64::from(range.end) + 1);
        }
        // uid_t(-1) is not a real Linux UID; reference uses MAX-1 too.
        if next < u64::from(u32::MAX) {
            output.push(UidRange {
                start: next as u32,
                end: u32::MAX - 1,
            });
        }
    }
    merge(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_tun_plan_uid_port_and_strict_family_match_only_local_apps() {
        let mut config = TunConfig::default();
        config.network.include_uid = vec![UidRange {
            start: 1001,
            end: 1003,
        }];
        config.network.exclude_uid = vec![UidRange {
            start: 1002,
            end: 1002,
        }];
        config.network.exclude_src_port = vec![PortRange {
            start: 20000,
            end: 20001,
        }];
        config.network.strict_route = true;
        let plan = Plan::new(&config, false).unwrap();
        assert!(
            plan.rules
                .iter()
                .any(|r| r.ipv6 && r.action == Action::Unreachable && r.selector == Selector::Any)
        );
        for uid in [0, 1000, 1001, 1002, 1003, 1004] {
            let excluded=plan.rules.iter().any(|r|!r.ipv6 && matches!(r.selector,Selector::Uid(range) if (range.start..=range.end).contains(&uid)));
            assert_eq!(excluded, ![1001, 1003].contains(&uid));
        }
        assert!(plan.rules.iter().any(|r| matches!(
            r.selector,
            Selector::SourcePort(PortRange {
                start: 20000,
                end: 20001
            })
        )));
        config.network.inet6_address.clear();
        assert!(!Plan::new(&config, true).unwrap().ipv6);
    }
    fn captured(plan: &Plan, ipv6: bool, input: &str, mark: u32, uid: u32, source: u16) -> bool {
        if mark != 0 {
            return false;
        }
        let mut next = 0;
        while let Some(rule) = plan
            .rules
            .iter()
            .filter(|rule| rule.ipv6 == ipv6 && rule.priority >= next)
            .find(|rule| match rule.selector {
                Selector::Local => input == "lo",
                Selector::Ingress(name) => {
                    name[..input.len().min(16)] == *input.as_bytes()
                        && name.get(input.len()) == Some(&0)
                }
                Selector::Uid(range) => input == "lo" && (range.start..=range.end).contains(&uid),
                Selector::SourcePort(range) => (range.start..=range.end).contains(&source),
                Selector::DestinationPort(range) => (range.start..=range.end).contains(&443),
                Selector::Any => true,
            })
        {
            match rule.action {
                Action::Goto(priority) => next = priority,
                Action::Table(_) => return true,
                Action::Unreachable => return true,
                Action::MainNonDefault | Action::Nop => next = rule.priority + 1,
            }
        }
        false
    }
    #[test]
    fn native_tun_input_interfaces_scope_local_and_ingress_with_reference_precedence() {
        let mut config = TunConfig::default();
        let default = Plan::new(&config, true).unwrap();
        for family in [false, true] {
            assert!(captured(&default, family, "lo", 0, 1000, 42000));
            assert!(!captured(&default, family, "veth-a", 0, 1000, 42000));
        }
        config.network.include_interface =
            vec!["lo".into(), "veth-a".into(), "missing-input".into()];
        config.network.exclude_interface = vec!["lo".into(), "veth-a".into()];
        config.network.exclude_src_port = vec![PortRange {
            start: 5353,
            end: 5353,
        }];
        config.network.exclude_uid = vec![UidRange {
            start: 1005,
            end: 1005,
        }];
        let plan = Plan::new(&config, true).unwrap();
        for family in [false, true] {
            for input in ["lo", "veth-a", "missing-input"] {
                assert!(captured(&plan, family, input, 0, 1000, 42000));
                assert!(!captured(&plan, family, input, 9, 1000, 42000));
                assert!(!captured(&plan, family, input, 0, 1000, 5353));
            }
            assert!(!captured(&plan, family, "veth-b", 0, 1000, 42000));
            assert!(!captured(&plan, family, "lo", 0, 1005, 42000));
            assert!(captured(&plan, family, "veth-a", 0, 1005, 42000));
            assert!(!captured(&plan, family, "Vole", 0, 1000, 42000));
        }
        // No OS lookup occurs. A named device disappearing removes matching
        // packets, without mutating the lease or falling back to another Iif.
        assert_eq!(plan.rules, Plan::new(&config, true).unwrap().rules);
        config.network.include_interface.clear();
        config.network.exclude_interface = vec!["lo".into(), "veth-b".into()];
        let plan = Plan::new(&config, true).unwrap();
        for family in [false, true] {
            assert!(!captured(&plan, family, "lo", 0, 1000, 42000));
            assert!(!captured(&plan, family, "veth-b", 0, 1000, 42000));
            assert!(captured(&plan, family, "veth-a", 0, 1000, 42000));
        }
    }

    #[test]
    fn port_53_preempt_rule_is_emitted_only_when_dns_hijack_targets_port_53() {
        let has_port_53_rule = |plan: &Plan| {
            plan.rules.iter().any(|rule| {
                rule.selector == Selector::DestinationPort(PortRange { start: 53, end: 53 })
                    && matches!(rule.action, Action::Table(_))
            })
        };

        // Default any:53 emits the port-53 capture rule at base + 4.
        let default_plan = Plan::new(&TunConfig::default(), true).unwrap();
        assert!(has_port_53_rule(&default_plan));

        // Empty dns-hijack (e.g. system DNS mode) omits port-53 preemption so
        // direct WAN/LAN DNS servers stay on the main table.
        let mut system_dns = TunConfig::default();
        system_dns.dns_hijack.clear();
        let system_plan = Plan::new(&system_dns, true).unwrap();
        assert!(!has_port_53_rule(&system_plan));
        assert!(
            system_plan
                .rules
                .iter()
                .any(|rule| rule.action == Action::Goto(system_dns.network.rule_index + 5))
        );

        // Non-53 explicit target (e.g. OpenWrt managed DNS on 198.18.0.2:1053)
        // also avoids hijacking port 53 ahead of main non-default routes.
        let mut managed_dns = TunConfig::default();
        managed_dns.dns_hijack = vec!["198.18.0.2:1053".parse().unwrap()];
        let managed_plan = Plan::new(&managed_dns, true).unwrap();
        assert!(!has_port_53_rule(&managed_plan));
    }
}
