use super::GroupSelection;
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, atomic::Ordering},
};

use async_trait::async_trait;

use crate::{
    config::{ProxyGroupId, ProxyGroupMemberTarget, RouteTargetId, SelectProxyGroupConfig},
    dispatch::{BoxStream, DatagramTransport, DispatchError, Dispatcher},
    session::{Datagram, DatagramSession, StreamSession},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProxyGroupState {
    pub kind: crate::config::GroupKind,
    pub(crate) name: String,
    pub(crate) all: Vec<String>,
    pub(crate) now: String,
    pub(crate) hidden: bool,
    pub(crate) icon: String,
    pub(crate) fixed: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProxyGroupError {
    UnknownGroup,
    UnknownMember,
    NotSelectable,
}

impl fmt::Display for ProxyGroupError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::UnknownGroup => "unknown proxy group",
            Self::UnknownMember => "unknown proxy group member",
            Self::NotSelectable => "load-balance does not support manual selection",
        })
    }
}

impl std::error::Error for ProxyGroupError {}

struct SelectProxyGroup {
    config: SelectProxyGroupConfig,
    name: String,
    members: Box<[ProxyGroupMember]>,
    selected: Arc<GroupSelection>,
    disable_udp: bool,
    hidden: bool,
    icon: String,
}

struct ProxyGroupMember {
    name: String,
    target: ProxyGroupMemberTarget,
}

#[derive(Clone)]
pub(crate) struct ResolvedProxyGroupLeaf {
    pub(crate) chain: Vec<String>,
    pub(crate) selections: Vec<Arc<GroupSelection>>,
    pub(crate) dispatcher: Arc<dyn Dispatcher>,
    pub(crate) direct: bool,
}

pub(crate) enum InspectedRuleTarget {
    Control(crate::config::RuleControl),
    Rematch(Arc<super::rematch::RematchTarget>),
    Egress(ResolvedProxyGroupLeaf),
    Unavailable,
}

impl ResolvedProxyGroupLeaf {
    pub(crate) fn report(&self, result: &Result<BoxStream, DispatchError>) {
        if !self.direct && !matches!(result, Err(DispatchError::NotAllowed)) {
            for selection in &self.selections {
                selection.outcome(result.is_ok());
            }
        }
    }
}

/// Immutable select-group graph with one atomically replaceable member index
/// per group. Concrete node dispatchers and DIRECT are shared with the rest of
/// the runtime; groups own no protocol resources or background tasks.
pub(crate) struct ProxyGroups {
    proxies: Box<[Arc<dyn Dispatcher>]>,
    direct: Arc<dyn Dispatcher>,
    reject: Arc<dyn Dispatcher>,
    reject_drop: Arc<dyn Dispatcher>,
    groups: Box<[SelectProxyGroup]>,
    ids_by_name: HashMap<String, ProxyGroupId>,
    rematches: super::RematchTargets,
}

impl fmt::Debug for ProxyGroups {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProxyGroups")
            .field("proxies", &self.proxies.len())
            .field("groups", &self.groups.len())
            .finish_non_exhaustive()
    }
}

impl ProxyGroups {
    #[cfg(test)]
    pub(crate) fn new(
        configs: &[SelectProxyGroupConfig],
        proxies: Vec<Arc<dyn Dispatcher>>,
        direct: Arc<dyn Dispatcher>,
    ) -> Result<Arc<Self>, DispatchError> {
        let selections = configs
            .iter()
            .map(|config| Arc::new(GroupSelection::new(config.initial_member)))
            .collect::<Vec<_>>();
        Self::with_selections(configs, proxies, direct, &selections)
    }

    #[cfg(test)]
    pub(crate) fn with_selections(
        configs: &[SelectProxyGroupConfig],
        proxies: Vec<Arc<dyn Dispatcher>>,
        direct: Arc<dyn Dispatcher>,
        selections: &[Arc<GroupSelection>],
    ) -> Result<Arc<Self>, DispatchError> {
        Self::with_selections_and_drop(
            configs,
            proxies,
            direct,
            selections,
            Arc::new(crate::outbound::ConnectorDispatcher::new(Arc::new(
                crate::outbound::RejectOutbound::drop_connections(),
            ))),
            super::RematchTargets::default(),
        )
    }

    pub(crate) fn with_selections_and_drop(
        configs: &[SelectProxyGroupConfig],
        proxies: Vec<Arc<dyn Dispatcher>>,
        direct: Arc<dyn Dispatcher>,
        selections: &[Arc<GroupSelection>],
        reject_drop: Arc<dyn Dispatcher>,
        rematches: super::RematchTargets,
    ) -> Result<Arc<Self>, DispatchError> {
        if selections.len() != configs.len() {
            return Err(DispatchError::Other(
                "proxy group selection registry length mismatch".to_owned(),
            ));
        }
        let mut ids_by_name = HashMap::with_capacity(configs.len());
        for (index, config) in configs.iter().enumerate() {
            if config.members.is_empty() || config.initial_member >= config.members.len() {
                return Err(DispatchError::Other(format!(
                    "proxy group {index} has invalid members or initial selection"
                )));
            }
            if ids_by_name
                .insert(
                    config.name.clone(),
                    ProxyGroupId::new(index).expect("ProxyGroupId has no count-based ceiling"),
                )
                .is_some()
            {
                return Err(DispatchError::Other(format!(
                    "duplicate proxy group at index {index}"
                )));
            }
            for member in &config.members {
                match member.target {
                    ProxyGroupMemberTarget::Route(RouteTargetId::Proxy(id))
                        if id.index() >= proxies.len() =>
                    {
                        return Err(DispatchError::Other(format!(
                            "proxy group {index} references unknown proxy id {}",
                            id.index()
                        )));
                    }
                    ProxyGroupMemberTarget::Route(RouteTargetId::Group(id))
                        if id.index() >= configs.len() =>
                    {
                        return Err(DispatchError::Other(format!(
                            "proxy group {index} references unknown group id {}",
                            id.index()
                        )));
                    }
                    _ => {}
                }
            }
        }

        Ok(Arc::new(Self {
            proxies: proxies.into_boxed_slice(),
            direct,
            reject: Arc::new(RejectDispatcher),
            reject_drop,
            groups: configs
                .iter()
                .zip(selections)
                .map(|(config, selection)| {
                    let max_failed_times = if config.kind == crate::config::GroupKind::Select {
                        0
                    } else {
                        config.max_failed_times
                    };
                    selection.configure(max_failed_times, config.health.timeout);
                    selection.configure_balance(config);
                    SelectProxyGroup {
                        config: config.clone(),
                        name: config.name.clone(),
                        members: config
                            .members
                            .iter()
                            .map(|member| ProxyGroupMember {
                                name: member.name.clone(),
                                target: member.target,
                            })
                            .collect(),
                        selected: selection.clone(),
                        disable_udp: config.disable_udp,
                        hidden: config.hidden,
                        icon: config.icon.clone(),
                    }
                })
                .collect(),
            ids_by_name,
            rematches,
        }))
    }

    pub(super) fn rematch(
        &self,
        id: crate::config::ProxyId,
    ) -> Option<&Arc<super::rematch::RematchTarget>> {
        self.rematches.get(id)
    }

    #[must_use]
    pub(crate) fn len(&self) -> usize {
        self.groups.len()
    }

    pub(crate) fn group_name(&self, id: ProxyGroupId) -> Option<&str> {
        self.groups.get(id.index()).map(|group| group.name.as_str())
    }

    pub(crate) fn list_states(&self) -> Vec<ProxyGroupState> {
        self.groups.iter().map(SelectProxyGroup::state).collect()
    }

    pub(crate) fn state(&self, group: &str) -> Result<ProxyGroupState, ProxyGroupError> {
        let id = self
            .ids_by_name
            .get(group)
            .copied()
            .ok_or(ProxyGroupError::UnknownGroup)?;
        Ok(self.groups[id.index()].state())
    }

    pub(crate) fn select(&self, group: &str, member: &str) -> Result<(), ProxyGroupError> {
        let id = self
            .ids_by_name
            .get(group)
            .copied()
            .ok_or(ProxyGroupError::UnknownGroup)?;
        let group = &self.groups[id.index()];
        if group.config.kind == crate::config::GroupKind::LoadBalance {
            return Err(ProxyGroupError::NotSelectable);
        }
        let selected = group
            .members
            .iter()
            .position(|candidate| candidate.name == member)
            .ok_or(ProxyGroupError::UnknownMember)?;
        group.selected.force(selected);
        Ok(())
    }
    pub(crate) fn restore_selection(
        &self,
        group: &str,
        member: &str,
    ) -> Result<(), ProxyGroupError> {
        let id = self
            .ids_by_name
            .get(group)
            .copied()
            .ok_or(ProxyGroupError::UnknownGroup)?;
        let group = &self.groups[id.index()];
        if group.config.kind == crate::config::GroupKind::LoadBalance {
            return Err(ProxyGroupError::NotSelectable);
        }
        if let Some(selected) = group
            .members
            .iter()
            .position(|candidate| candidate.name == member)
        {
            group.selected.force(selected);
        } else if !member.is_empty() {
            group.selected.force_pending(member.to_owned());
        }
        Ok(())
    }
    pub(crate) fn clear_fixed(&self, name: &str) -> Result<(), ProxyGroupError> {
        let id = self
            .ids_by_name
            .get(name)
            .copied()
            .ok_or(ProxyGroupError::UnknownGroup)?;
        let group = &self.groups[id.index()];
        if !matches!(
            group.config.kind,
            crate::config::GroupKind::UrlTest | crate::config::GroupKind::Fallback
        ) {
            return Err(ProxyGroupError::NotSelectable);
        }
        group.selected.clear_forced();
        Ok(())
    }
    pub(crate) fn inherit_from(&self, previous: &Self) {
        for next_group in &self.groups {
            if next_group.config.kind == crate::config::GroupKind::LoadBalance {
                continue;
            }
            let Some(&prev_id) = previous.ids_by_name.get(&next_group.name) else {
                continue;
            };
            let prev_group = &previous.groups[prev_id.index()];
            if prev_group.config.kind == crate::config::GroupKind::LoadBalance {
                continue;
            }
            let prev_now = &prev_group.members[prev_group.selected.load(Ordering::Acquire)].name;
            if let Some(forced_name) = prev_group.forced_name() {
                let prev_forced_was_active = prev_group.selected.forced().is_some();
                if let Some(forced_idx) = next_group
                    .members
                    .iter()
                    .position(|member| member.name == forced_name)
                {
                    next_group.selected.force(forced_idx);
                    if prev_forced_was_active
                        && *prev_now != forced_name
                        && let Some(now_idx) = next_group
                            .members
                            .iter()
                            .position(|member| member.name == *prev_now)
                    {
                        next_group.selected.store(now_idx, Ordering::Release);
                    }
                } else {
                    next_group.selected.force_pending(forced_name);
                    if !next_group.has_matched_default_selected()
                        && let Some(now_idx) = next_group
                            .members
                            .iter()
                            .position(|member| member.name == *prev_now)
                    {
                        next_group.selected.store(now_idx, Ordering::Release);
                    }
                }
            } else if !next_group.has_matched_default_selected()
                && let Some(now_idx) = next_group
                    .members
                    .iter()
                    .position(|member| member.name == *prev_now)
            {
                next_group.selected.store(now_idx, Ordering::Release);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn resolve_leaf(
        &self,
        group_id: ProxyGroupId,
    ) -> Result<ResolvedProxyGroupLeaf, DispatchError> {
        self.resolve_leaf_for(group_id, false, None, None, None)
    }

    pub(crate) fn resolve_leaf_for(
        &self,
        mut group_id: ProxyGroupId,
        udp: bool,
        source: Option<std::net::SocketAddr>,
        destination: Option<&crate::session::Destination>,
        user: Option<&str>,
    ) -> Result<ResolvedProxyGroupLeaf, DispatchError> {
        let mut chain = Vec::new();
        let mut selections = Vec::new();
        for _ in 0..=self.groups.len() {
            let group = self.groups.get(group_id.index()).ok_or_else(|| {
                DispatchError::Other(format!("unknown proxy group id {}", group_id.index()))
            })?;
            chain.push(group.name.clone());
            selections.push(group.selected.clone());
            if udp && group.disable_udp {
                return Err(DispatchError::NotAllowed);
            }
            let selected = group.selected.choose_for(source, destination, user);
            let member = group.members.get(selected).ok_or_else(|| {
                DispatchError::Other(format!(
                    "proxy group {} has invalid selected index {selected}",
                    group_id.index()
                ))
            })?;
            match member.target {
                ProxyGroupMemberTarget::Route(RouteTargetId::Proxy(id)) => {
                    if self.rematches.get(id).is_some() {
                        return Err(DispatchError::NotAllowed);
                    }
                    chain.push(member.name.clone());
                    chain.reverse();
                    return self
                        .proxies
                        .get(id.index())
                        .cloned()
                        .map(|dispatcher| ResolvedProxyGroupLeaf {
                            chain,
                            selections,
                            dispatcher,
                            direct: false,
                        })
                        .ok_or_else(|| {
                            DispatchError::Other(format!("unknown proxy id {}", id.index()))
                        });
                }
                ProxyGroupMemberTarget::Route(RouteTargetId::Group(id)) => group_id = id,
                ProxyGroupMemberTarget::Direct => {
                    chain.push(member.name.clone());
                    chain.reverse();
                    return Ok(ResolvedProxyGroupLeaf {
                        chain,
                        selections,
                        dispatcher: self.direct.clone(),
                        direct: true,
                    });
                }
                ProxyGroupMemberTarget::Control(_) => return Err(DispatchError::NotAllowed),
                ProxyGroupMemberTarget::Reject => {
                    chain.push("REJECT".into());
                    chain.reverse();
                    return Ok(ResolvedProxyGroupLeaf {
                        chain,
                        selections,
                        dispatcher: self.reject.clone(),
                        direct: false,
                    });
                }
                ProxyGroupMemberTarget::RejectDrop => {
                    chain.push(member.name.clone());
                    chain.reverse();
                    return Ok(ResolvedProxyGroupLeaf {
                        chain,
                        selections,
                        dispatcher: self.reject_drop.clone(),
                        direct: false,
                    });
                }
            }
        }
        Err(DispatchError::Other(
            "proxy group nesting exceeded the runtime hop ceiling".to_owned(),
        ))
    }

    /// The validated DAG gives group locks one traversal order. No lock is held
    /// across IO; controls and ineligible UDP leaves never advance round robin.
    pub(crate) fn inspect_rule_target(
        &self,
        mut group_id: ProxyGroupId,
        udp: bool,
        commit: bool,
        source: Option<std::net::SocketAddr>,
        destination: Option<&crate::session::Destination>,
        user: Option<&str>,
    ) -> Result<InspectedRuleTarget, DispatchError> {
        let mut inspected = Vec::new();
        let mut chain = Vec::new();
        let mut selections = Vec::new();
        let mut disabled = false;
        for _ in 0..=self.groups.len() {
            let group = self
                .groups
                .get(group_id.index())
                .ok_or(DispatchError::NotAllowed)?;
            // Defend the public constructor as well as the validated config path.
            if selections
                .iter()
                .any(|selection| Arc::ptr_eq(selection, &group.selected))
            {
                return Err(DispatchError::NotAllowed);
            }
            let selected = group.selected.inspect(source, destination, user);
            let member = group
                .members
                .get(selected.index)
                .ok_or(DispatchError::NotAllowed)?;
            inspected.push(selected);
            selections.push(group.selected.clone());
            chain.push(group.name.clone());
            disabled |= group.disable_udp;
            let (dispatcher, direct) = match member.target {
                ProxyGroupMemberTarget::Control(control) => {
                    return Ok(InspectedRuleTarget::Control(control));
                }
                ProxyGroupMemberTarget::Route(RouteTargetId::Group(id)) => {
                    group_id = id;
                    continue;
                }
                ProxyGroupMemberTarget::Route(RouteTargetId::Proxy(id)) => {
                    if let Some(target) = self.rematches.get(id) {
                        return Ok(InspectedRuleTarget::Rematch(target.clone()));
                    }
                    (
                        self.proxies
                            .get(id.index())
                            .ok_or(DispatchError::NotAllowed)?
                            .clone(),
                        false,
                    )
                }
                ProxyGroupMemberTarget::Direct => (self.direct.clone(), true),
                ProxyGroupMemberTarget::Reject => (self.reject.clone(), false),
                ProxyGroupMemberTarget::RejectDrop => (self.reject_drop.clone(), false),
            };
            if udp && (disabled || !dispatcher.supports_udp()) {
                return Ok(InspectedRuleTarget::Unavailable);
            }
            if commit {
                for selected in inspected {
                    selected.commit();
                }
            }
            chain.push(member.name.clone());
            chain.reverse();
            return Ok(InspectedRuleTarget::Egress(ResolvedProxyGroupLeaf {
                chain,
                selections,
                dispatcher,
                direct,
            }));
        }
        Err(DispatchError::NotAllowed)
    }

    pub(crate) fn has_balance(&self) -> bool {
        self.groups
            .iter()
            .any(|g| g.config.kind == crate::config::GroupKind::LoadBalance)
    }
    pub(crate) fn contains_balance(&self, id: ProxyGroupId) -> bool {
        let mut pending = vec![id];
        let mut seen = std::collections::HashSet::new();
        while let Some(id) = pending.pop() {
            if !seen.insert(id) {
                continue;
            }
            let group = &self.groups[id.index()];
            if group.config.kind == crate::config::GroupKind::LoadBalance {
                return true;
            }
            pending.extend(group.members.iter().filter_map(|m| match m.target {
                ProxyGroupMemberTarget::Route(RouteTargetId::Group(id)) => Some(id),
                _ => None,
            }));
        }
        false
    }

    pub(crate) fn selection(&self, index: usize) -> Arc<GroupSelection> {
        self.groups[index].selected.clone()
    }
    pub(crate) fn apply_health(&self, index: usize, samples: &[Option<u64>]) {
        let group = &self.groups[index];
        if group.config.kind == crate::config::GroupKind::Select
            || samples.len() != group.members.len()
        {
            return;
        }
        if group.config.kind == crate::config::GroupKind::LoadBalance {
            group.selected.balance_health(samples);
            return;
        }
        if let Some(forced) = group.selected.forced() {
            if samples[forced].is_some() {
                group.selected.store(forced, Ordering::Release);
                return;
            }
            if group.config.kind == crate::config::GroupKind::Fallback {
                group.selected.clear_forced();
            }
        }
        let old = group.selected.load(Ordering::Acquire);
        let next = if group.config.kind == crate::config::GroupKind::Fallback {
            samples.iter().position(Option::is_some).unwrap_or(0)
        } else {
            let fastest = samples
                .iter()
                .enumerate()
                .filter_map(|(i, d)| d.map(|d| (i, d)))
                .min_by_key(|(_, d)| *d)
                .map(|(i, _)| i)
                .unwrap_or(0);
            if samples[old]
                .zip(samples[fastest])
                .is_some_and(|(a, b)| a <= b.saturating_add(u64::from(group.config.tolerance)))
            {
                old
            } else {
                fastest
            }
        };
        group.selected.store(next, Ordering::Release);
    }

    pub(super) fn dispatcher(self: &Arc<Self>, id: ProxyGroupId) -> Arc<dyn Dispatcher> {
        Arc::new(SelectProxyGroupDispatcher {
            groups: self.clone(),
            id,
        })
    }
}

impl SelectProxyGroup {
    fn forced_name(&self) -> Option<String> {
        self.selected
            .forced_name(|index| self.members[index].name.clone())
    }
    fn has_matched_default_selected(&self) -> bool {
        self.config.kind == crate::config::GroupKind::Select
            && self
                .config
                .default_selected
                .as_deref()
                .is_some_and(|default| {
                    self.members
                        .get(self.config.initial_member)
                        .is_some_and(|member| member.name == default)
                })
    }
    fn state(&self) -> ProxyGroupState {
        let selected = self.selected.load(Ordering::Acquire);
        ProxyGroupState {
            kind: self.config.kind,
            name: self.name.clone(),
            all: self
                .members
                .iter()
                .map(|member| member.name.clone())
                .collect(),
            now: if self.config.kind == crate::config::GroupKind::LoadBalance {
                String::new()
            } else {
                self.members[selected].name.clone()
            },
            hidden: self.hidden,
            icon: self.icon.clone(),
            fixed: matches!(
                self.config.kind,
                crate::config::GroupKind::UrlTest | crate::config::GroupKind::Fallback
            )
            .then(|| self.forced_name().unwrap_or_default()),
        }
    }
}

struct SelectProxyGroupDispatcher {
    groups: Arc<ProxyGroups>,
    id: ProxyGroupId,
}

#[async_trait]
impl Dispatcher for SelectProxyGroupDispatcher {
    fn supports_udp(&self) -> bool {
        let mut id = self.id;
        for _ in 0..=self.groups.groups.len() {
            let Some(group) = self.groups.groups.get(id.index()) else {
                return false;
            };
            if group.disable_udp {
                return false;
            }
            // Mihomo advertises balance-group UDP independently of the next
            // selected leaf. Capability queries must not advance round-robin.
            if group.config.kind == crate::config::GroupKind::LoadBalance {
                return true;
            }
            let Some(member) = group.members.get(group.selected.load(Ordering::Acquire)) else {
                return false;
            };
            match member.target {
                ProxyGroupMemberTarget::Route(RouteTargetId::Proxy(id)) => {
                    return self
                        .groups
                        .proxies
                        .get(id.index())
                        .is_some_and(|d| d.supports_udp());
                }
                ProxyGroupMemberTarget::Route(RouteTargetId::Group(nested)) => id = nested,
                ProxyGroupMemberTarget::Direct
                | ProxyGroupMemberTarget::Reject
                | ProxyGroupMemberTarget::RejectDrop => return true,
                ProxyGroupMemberTarget::Control(_) => return false,
            }
        }
        false
    }

    async fn connect_tcp(&self, session: StreamSession) -> Result<BoxStream, DispatchError> {
        let leaf = self.groups.resolve_leaf_for(
            self.id,
            false,
            Some(session.source),
            Some(&session.destination),
            session.metadata.user.as_deref(),
        )?;
        let result = leaf.dispatcher.connect_tcp(session).await;
        leaf.report(&result);
        result
    }

    async fn open_datagram(
        &self,
        session: DatagramSession,
    ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
        if self.groups.contains_balance(self.id) {
            return Ok(Box::new(BalancedDatagrams {
                groups: self.groups.clone(),
                id: self.id,
                session,
                transport: None,
            }));
        }
        self.groups
            .resolve_leaf_for(
                self.id,
                true,
                Some(session.source),
                None,
                session.metadata.user.as_deref(),
            )?
            .dispatcher
            .open_datagram(session)
            .await
    }
}

// Core-originated DNS/probes also enter groups without a first destination.
// Resolve their leaf on first send and retain it through the association.
#[cfg(all(test, target_vendor = "apple"))]
#[path = "proxy_group_tun_send_memory_tests.rs"]
mod tun_send_memory_tests;

struct BalancedDatagrams {
    groups: Arc<ProxyGroups>,
    id: ProxyGroupId,
    session: DatagramSession,
    transport: Option<Box<dyn DatagramTransport>>,
}
#[async_trait]
impl DatagramTransport for BalancedDatagrams {
    fn supports_shared_destinations(&self) -> bool {
        // The first destination selects a leaf whose framing is not known yet.
        false
    }

    #[cfg(target_vendor = "apple")]
    fn try_begin_tun_send(
        &mut self,
        datagram: Datagram,
        flow_id: Option<&[u8]>,
    ) -> Result<crate::dispatch::TunPendingSend, Datagram> {
        match self.transport.as_mut() {
            Some(transport) => transport.try_begin_tun_send(datagram, flow_id),
            None => Err(datagram),
        }
    }

    #[cfg(target_vendor = "apple")]
    async fn finish_tun_send(
        &mut self,
        completion: crate::dispatch::TunSendToken,
        outcome: crate::dispatch::TunSendOutcome,
    ) -> Result<(), DispatchError> {
        match self.transport.as_mut() {
            Some(transport) => transport.finish_tun_send(completion, outcome).await,
            None => Err(DispatchError::NotAllowed),
        }
    }

    async fn send(&mut self, datagram: Datagram) -> Result<(), DispatchError> {
        if self.transport.is_none() {
            let leaf = self.groups.resolve_leaf_for(
                self.id,
                true,
                Some(self.session.source),
                Some(&datagram.remote),
                self.session.metadata.user.as_deref(),
            )?;
            self.transport = Some(leaf.dispatcher.open_datagram(self.session.clone()).await?);
        }
        self.transport
            .as_mut()
            .expect("group association opened")
            .send(datagram)
            .await
    }
    async fn receive(&mut self) -> Result<Datagram, DispatchError> {
        match &mut self.transport {
            Some(transport) => transport.receive().await,
            None => std::future::pending().await,
        }
    }
    async fn close(&mut self) -> Result<(), DispatchError> {
        match self.transport.take() {
            Some(mut transport) => transport.close().await,
            None => Ok(()),
        }
    }
}

struct RejectDispatcher;

#[async_trait]
impl Dispatcher for RejectDispatcher {
    async fn connect_tcp(&self, _session: StreamSession) -> Result<BoxStream, DispatchError> {
        Err(DispatchError::NotAllowed)
    }

    async fn open_datagram(
        &self,
        _session: DatagramSession,
    ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
        Ok(Box::new(RejectDatagramTransport))
    }
}

struct RejectDatagramTransport;

#[async_trait]
impl DatagramTransport for RejectDatagramTransport {
    fn supports_shared_destinations(&self) -> bool {
        true
    }

    async fn send(&mut self, _datagram: Datagram) -> Result<(), DispatchError> {
        Ok(())
    }

    async fn receive(&mut self) -> Result<Datagram, DispatchError> {
        std::future::pending().await
    }
}

#[cfg(test)]
mod tests {
    use std::{net::SocketAddr, sync::atomic::Ordering, time::Duration};

    use bytes::Bytes;
    use tokio::sync::Semaphore;

    use super::*;
    use crate::{
        config::{ProxyGroupMemberConfig, ProxyId},
        session::{Destination, InboundKind},
    };

    #[derive(Default)]
    struct RecordingDispatcher {
        tcp_calls: AtomicUsize,
        udp_opens: AtomicUsize,
        udp_sends: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl Dispatcher for RecordingDispatcher {
        async fn connect_tcp(&self, _session: StreamSession) -> Result<BoxStream, DispatchError> {
            self.tcp_calls.fetch_add(1, Ordering::Relaxed);
            let (client, _server) = tokio::io::duplex(1);
            Ok(Box::new(client))
        }

        async fn open_datagram(
            &self,
            _session: DatagramSession,
        ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
            self.udp_opens.fetch_add(1, Ordering::Relaxed);
            Ok(Box::new(RecordingDatagramTransport {
                sends: self.udp_sends.clone(),
            }))
        }
    }

    struct RecordingDatagramTransport {
        sends: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl DatagramTransport for RecordingDatagramTransport {
        fn supports_shared_destinations(&self) -> bool {
            false
        }

        async fn send(&mut self, _datagram: Datagram) -> Result<(), DispatchError> {
            self.sends.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }

        async fn receive(&mut self) -> Result<Datagram, DispatchError> {
            std::future::pending().await
        }
    }

    struct GatedDispatcher {
        calls: AtomicUsize,
        started: Semaphore,
        release: Semaphore,
    }

    struct FailingDispatcher;

    #[async_trait]
    impl Dispatcher for FailingDispatcher {
        async fn connect_tcp(&self, _session: StreamSession) -> Result<BoxStream, DispatchError> {
            Err(DispatchError::HostUnreachable)
        }

        async fn open_datagram(
            &self,
            _session: DatagramSession,
        ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
            Err(DispatchError::NetworkUnreachable)
        }
    }

    impl GatedDispatcher {
        fn new() -> Self {
            Self {
                calls: AtomicUsize::new(0),
                started: Semaphore::new(0),
                release: Semaphore::new(0),
            }
        }
    }

    #[async_trait]
    impl Dispatcher for GatedDispatcher {
        async fn connect_tcp(&self, _session: StreamSession) -> Result<BoxStream, DispatchError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            self.started.add_permits(1);
            self.release.acquire().await.unwrap().forget();
            let (client, _server) = tokio::io::duplex(1);
            Ok(Box::new(client))
        }

        async fn open_datagram(
            &self,
            _session: DatagramSession,
        ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
            unreachable!()
        }
    }

    fn member(name: &str, target: ProxyGroupMemberTarget) -> ProxyGroupMemberConfig {
        ProxyGroupMemberConfig {
            name: name.to_owned(),
            target,
        }
    }

    fn group(
        name: &str,
        members: Vec<ProxyGroupMemberConfig>,
        initial_member: usize,
    ) -> SelectProxyGroupConfig {
        SelectProxyGroupConfig {
            kind: crate::config::GroupKind::Select,
            strategy: crate::config::BalanceStrategy::default(),
            hash_key: crate::config::BalanceHashKey::default(),
            health: crate::config::HealthCheckConfig::default(),
            tolerance: 0,
            max_failed_times: 5,
            disable_udp: false,
            hidden: false,
            icon: String::new(),
            name: name.to_owned(),
            members,
            initial_member,
            default_selected: None,
        }
    }

    fn stream_session() -> StreamSession {
        StreamSession {
            metadata: Default::default(),
            inbound: InboundKind::Http,
            source: "127.0.0.1:10000".parse().unwrap(),
            destination: Destination::Ip("192.0.2.1:443".parse().unwrap()),
            sniffed_domain: None,
        }
    }

    fn datagram_session() -> DatagramSession {
        DatagramSession::new(InboundKind::Http, "127.0.0.1:10000".parse().unwrap())
    }

    fn datagram() -> Datagram {
        Datagram {
            remote: Destination::Ip("192.0.2.1:443".parse::<SocketAddr>().unwrap()),
            payload: Bytes::from_static(b"payload"),
            sniffed_domain: None,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn automatic_groups_apply_tolerance_recover_and_restore_selection() {
        let config = crate::config::Config::parse_yaml(
            br#"
mixed-port: 1080
proxies:
  - {name: a, type: socks5, server: 192.0.2.1, port: 1080}
  - {name: b, type: socks5, server: 192.0.2.2, port: 1080}
proxy-groups:
  - {name: fastest, type: url-test, proxies: [a,b], tolerance: 20, max-failed-times: 2}
  - {name: backup, type: fallback, proxies: [a,b]}
  - {name: manual, type: select, proxies: [a,b], default-selected: a}
"#,
        )
        .unwrap();
        let node = Arc::new(FailingDispatcher);
        let groups = ProxyGroups::new(
            &config.proxy_groups,
            vec![node.clone(), node.clone()],
            node.clone(),
        )
        .unwrap();
        groups.apply_health(0, &[Some(100), Some(90)]);
        assert_eq!(groups.state("fastest").unwrap().now, "a");
        groups.apply_health(0, &[Some(100), Some(60)]);
        assert_eq!(groups.state("fastest").unwrap().now, "b");
        groups.apply_health(1, &[None, Some(60)]);
        assert_eq!(groups.state("backup").unwrap().now, "b");
        groups.apply_health(1, &[Some(100), Some(60)]);
        assert_eq!(groups.state("backup").unwrap().now, "a");
        groups.select("fastest", "a").unwrap();
        groups.apply_health(0, &[None, Some(60)]);
        assert_eq!(groups.state("fastest").unwrap().now, "b");
        let selection = groups.selection(0);
        selection.outcome(false);
        selection.outcome(false);
        assert!(selection.take_urgent());
        tokio::time::advance(std::time::Duration::from_secs(301)).await;
        assert!(!selection.active(std::time::Duration::from_secs(300)));
        let root = tempfile::tempdir().unwrap();
        let store = crate::resource::profile::SelectionStore::open(root.path(), true);
        groups.select("manual", "b").unwrap();
        store.save("manual", "b").unwrap();
        let restarted =
            ProxyGroups::new(&config.proxy_groups, vec![node.clone(), node.clone()], node).unwrap();
        crate::resource::profile::SelectionStore::open(root.path(), true).restore(&restarted);
        assert_eq!(restarted.state("manual").unwrap().now, "b");
    }

    #[tokio::test]
    async fn nested_selection_preserves_duplicates_and_snapshots_new_transports() {
        let first = Arc::new(RecordingDispatcher::default());
        let second = Arc::new(RecordingDispatcher::default());
        let direct = Arc::new(RecordingDispatcher::default());
        let configs = [
            group(
                "child",
                vec![
                    member(
                        "first",
                        ProxyGroupMemberTarget::Route(RouteTargetId::Proxy(
                            ProxyId::new(0).unwrap(),
                        )),
                    ),
                    member(
                        "first",
                        ProxyGroupMemberTarget::Route(RouteTargetId::Proxy(
                            ProxyId::new(0).unwrap(),
                        )),
                    ),
                    member(
                        "second",
                        ProxyGroupMemberTarget::Route(RouteTargetId::Proxy(
                            ProxyId::new(1).unwrap(),
                        )),
                    ),
                ],
                2,
            ),
            group(
                "parent",
                vec![
                    member(
                        "child",
                        ProxyGroupMemberTarget::Route(RouteTargetId::Group(
                            ProxyGroupId::new(0).unwrap(),
                        )),
                    ),
                    member("DIRECT", ProxyGroupMemberTarget::Direct),
                    member("REJECT", ProxyGroupMemberTarget::Reject),
                ],
                0,
            ),
        ];
        let groups = ProxyGroups::new(
            &configs,
            vec![first.clone(), second.clone()],
            direct.clone(),
        )
        .unwrap();
        let parent = groups.dispatcher(ProxyGroupId::new(1).unwrap());

        assert_eq!(
            groups.list_states(),
            vec![
                ProxyGroupState {
                    kind: crate::config::GroupKind::Select,
                    name: "child".to_owned(),
                    all: vec!["first".to_owned(), "first".to_owned(), "second".to_owned()],
                    now: "second".to_owned(),
                    hidden: false,
                    icon: String::new(),
                    fixed: None,
                },
                ProxyGroupState {
                    kind: crate::config::GroupKind::Select,
                    name: "parent".to_owned(),
                    all: vec!["child".to_owned(), "DIRECT".to_owned(), "REJECT".to_owned()],
                    now: "child".to_owned(),
                    hidden: false,
                    icon: String::new(),
                    fixed: None,
                },
            ]
        );
        assert_eq!(
            groups.select("missing", "first"),
            Err(ProxyGroupError::UnknownGroup)
        );
        assert_eq!(
            groups.select("child", "missing"),
            Err(ProxyGroupError::UnknownMember)
        );
        assert_eq!(groups.state("child").unwrap().now, "second");

        let mut old_udp = parent.open_datagram(datagram_session()).await.unwrap();
        groups.select("child", "first").unwrap();
        assert_eq!(
            groups.groups[0].selected.load(Ordering::Acquire),
            0,
            "duplicate selection must resolve to the first matching member"
        );
        old_udp.send(datagram()).await.unwrap();
        let mut new_udp = parent.open_datagram(datagram_session()).await.unwrap();
        new_udp.send(datagram()).await.unwrap();

        assert_eq!(second.udp_opens.load(Ordering::Relaxed), 1);
        assert_eq!(second.udp_sends.load(Ordering::Relaxed), 1);
        assert_eq!(first.udp_opens.load(Ordering::Relaxed), 1);
        assert_eq!(first.udp_sends.load(Ordering::Relaxed), 1);

        groups.select("parent", "DIRECT").unwrap();
        parent.connect_tcp(stream_session()).await.unwrap();
        assert_eq!(direct.tcp_calls.load(Ordering::Relaxed), 1);

        groups.select("parent", "REJECT").unwrap();
        assert!(matches!(
            parent.connect_tcp(stream_session()).await,
            Err(DispatchError::NotAllowed)
        ));
        let mut rejected = parent.open_datagram(datagram_session()).await.unwrap();
        rejected.send(datagram()).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(10), rejected.receive())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn in_flight_tcp_keeps_the_leaf_selected_before_await() {
        let old = Arc::new(GatedDispatcher::new());
        let new = Arc::new(RecordingDispatcher::default());
        let direct = Arc::new(RecordingDispatcher::default());
        let groups = ProxyGroups::new(
            &[group(
                "group",
                vec![
                    member(
                        "old",
                        ProxyGroupMemberTarget::Route(RouteTargetId::Proxy(
                            ProxyId::new(0).unwrap(),
                        )),
                    ),
                    member(
                        "new",
                        ProxyGroupMemberTarget::Route(RouteTargetId::Proxy(
                            ProxyId::new(1).unwrap(),
                        )),
                    ),
                ],
                0,
            )],
            vec![old.clone(), new.clone()],
            direct,
        )
        .unwrap();
        let dispatcher = groups.dispatcher(ProxyGroupId::new(0).unwrap());
        let pending = tokio::spawn({
            let dispatcher = dispatcher.clone();
            async move { dispatcher.connect_tcp(stream_session()).await }
        });
        old.started.acquire().await.unwrap().forget();

        groups.select("group", "new").unwrap();
        old.release.add_permits(1);
        pending.await.unwrap().unwrap();
        dispatcher.connect_tcp(stream_session()).await.unwrap();

        assert_eq!(old.calls.load(Ordering::Relaxed), 1);
        assert_eq!(new.tcp_calls.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn selected_member_failure_does_not_fallback_or_change_selection() {
        let fallback = Arc::new(RecordingDispatcher::default());
        let direct = Arc::new(RecordingDispatcher::default());
        let groups = ProxyGroups::new(
            &[group(
                "group",
                vec![
                    member(
                        "failing",
                        ProxyGroupMemberTarget::Route(RouteTargetId::Proxy(
                            ProxyId::new(0).unwrap(),
                        )),
                    ),
                    member(
                        "fallback",
                        ProxyGroupMemberTarget::Route(RouteTargetId::Proxy(
                            ProxyId::new(1).unwrap(),
                        )),
                    ),
                ],
                0,
            )],
            vec![Arc::new(FailingDispatcher), fallback.clone()],
            direct,
        )
        .unwrap();
        let dispatcher = groups.dispatcher(ProxyGroupId::new(0).unwrap());

        assert!(matches!(
            dispatcher.connect_tcp(stream_session()).await,
            Err(DispatchError::HostUnreachable)
        ));
        assert!(matches!(
            dispatcher.open_datagram(datagram_session()).await,
            Err(DispatchError::NetworkUnreachable)
        ));
        assert_eq!(fallback.tcp_calls.load(Ordering::Relaxed), 0);
        assert_eq!(fallback.udp_opens.load(Ordering::Relaxed), 0);
        assert_eq!(groups.state("group").unwrap().now, "failing");
    }

    #[test]
    fn unexpected_group_cycle_hits_the_iterative_hop_ceiling() {
        let direct = Arc::new(RecordingDispatcher::default());
        let groups = ProxyGroups::new(
            &[
                group(
                    "a",
                    vec![member(
                        "b",
                        ProxyGroupMemberTarget::Route(RouteTargetId::Group(
                            ProxyGroupId::new(1).unwrap(),
                        )),
                    )],
                    0,
                ),
                group(
                    "b",
                    vec![member(
                        "a",
                        ProxyGroupMemberTarget::Route(RouteTargetId::Group(
                            ProxyGroupId::new(0).unwrap(),
                        )),
                    )],
                    0,
                ),
            ],
            Vec::new(),
            direct,
        )
        .unwrap();

        let error = match groups.resolve_leaf(ProxyGroupId::new(0).unwrap()) {
            Ok(_) => panic!("unexpected cycle resolved"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("hop ceiling"));
    }

    #[tokio::test(start_paused = true)]
    async fn automatic_fixed_clear_uses_existing_health_without_probe() {
        let mut automatic = group(
            "automatic",
            vec![
                member("first", ProxyGroupMemberTarget::Direct),
                member("second", ProxyGroupMemberTarget::Reject),
            ],
            0,
        );
        automatic.kind = crate::config::GroupKind::UrlTest;
        let manual = group(
            "manual",
            vec![member("first", ProxyGroupMemberTarget::Direct)],
            0,
        );
        let node = Arc::new(FailingDispatcher);
        let groups = ProxyGroups::new(&[automatic, manual], Vec::new(), node).unwrap();
        assert_eq!(
            groups.state("automatic").unwrap().fixed.as_deref(),
            Some("")
        );
        assert_eq!(groups.state("manual").unwrap().fixed, None);
        groups.select("automatic", "first").unwrap();
        groups.apply_health(0, &[Some(100), Some(10)]);
        assert_eq!(groups.state("automatic").unwrap().now, "first");
        assert_eq!(
            groups.state("automatic").unwrap().fixed.as_deref(),
            Some("first")
        );
        groups.clear_fixed("automatic").unwrap();
        groups.apply_health(0, &[Some(100), Some(10)]);
        assert_eq!(groups.state("automatic").unwrap().now, "second");
        assert_eq!(
            groups.state("automatic").unwrap().fixed.as_deref(),
            Some("")
        );
        assert_eq!(
            groups.clear_fixed("manual"),
            Err(ProxyGroupError::NotSelectable)
        );
        assert_eq!(
            groups.clear_fixed("missing"),
            Err(ProxyGroupError::UnknownGroup)
        );
    }

    #[test]
    fn url_test_preserves_forced_across_failure_and_selections_survive_transient_absence() {
        let config = crate::config::Config::parse_yaml(
            br#"
proxies:
  - {name: a, type: socks5, server: 192.0.2.1, port: 1080}
  - {name: b, type: socks5, server: 192.0.2.2, port: 1080}
proxy-groups:
  - {name: fastest, type: url-test, proxies: [a, b]}
  - {name: backup, type: fallback, proxies: [a, b]}
  - {name: manual, type: select, proxies: [a, b], default-selected: b}
rules: ['MATCH,manual']
"#,
        )
        .unwrap();
        let node: Arc<dyn Dispatcher> = Arc::new(FailingDispatcher);
        let groups = ProxyGroups::new(
            &config.proxy_groups,
            vec![node.clone(), node.clone()],
            node.clone(),
        )
        .unwrap();

        // url-test retains forced choice when forced member fails, then restores it on recovery.
        groups.select("fastest", "a").unwrap();
        groups.apply_health(0, &[None, Some(40)]);
        assert_eq!(groups.state("fastest").unwrap().now, "b");
        assert_eq!(groups.state("fastest").unwrap().fixed.as_deref(), Some("a"));
        groups.apply_health(0, &[Some(120), Some(40)]);
        assert_eq!(groups.state("fastest").unwrap().now, "a");
        assert_eq!(groups.state("fastest").unwrap().fixed.as_deref(), Some("a"));

        // fallback clears forced choice when forced member fails.
        groups.select("backup", "b").unwrap();
        groups.apply_health(1, &[Some(30), None]);
        assert_eq!(groups.state("backup").unwrap().now, "a");
        assert_eq!(groups.state("backup").unwrap().fixed.as_deref(), Some(""));
        groups.apply_health(1, &[Some(30), Some(10)]);
        assert_eq!(groups.state("backup").unwrap().now, "a");

        // default-selected takes effect when member arrives in a later generation.
        let without_b = crate::config::Config::parse_yaml(
            br#"
proxies:
  - {name: a, type: socks5, server: 192.0.2.1, port: 1080}
proxy-groups:
  - {name: manual, type: select, proxies: [a], default-selected: b}
rules: ['MATCH,manual']
"#,
        )
        .unwrap();
        let gen1 =
            ProxyGroups::new(&without_b.proxy_groups, vec![node.clone()], node.clone()).unwrap();
        assert_eq!(gen1.state("manual").unwrap().now, "a");
        let gen2 = ProxyGroups::new(
            &config.proxy_groups,
            vec![node.clone(), node.clone()],
            node.clone(),
        )
        .unwrap();
        gen2.inherit_from(&gen1);
        assert_eq!(gen2.state("manual").unwrap().now, "b");

        // Explicit selection survives transient member disappearance and restores when it returns.
        gen2.select("manual", "a").unwrap();
        let only_b = crate::config::Config::parse_yaml(
            br#"
proxies:
  - {name: b, type: socks5, server: 192.0.2.2, port: 1080}
proxy-groups:
  - {name: manual, type: select, proxies: [b], default-selected: b}
rules: ['MATCH,manual']
"#,
        )
        .unwrap();
        let gen3 =
            ProxyGroups::new(&only_b.proxy_groups, vec![node.clone()], node.clone()).unwrap();
        gen3.inherit_from(&gen2);
        assert_eq!(gen3.state("manual").unwrap().now, "b");
        let gen4 = ProxyGroups::new(
            &config.proxy_groups,
            vec![node.clone(), node.clone()],
            node.clone(),
        )
        .unwrap();
        gen4.inherit_from(&gen3);
        assert_eq!(gen4.state("manual").unwrap().now, "a");

        // UrlTest with fixed=a temporarily routing via now=b preserves both across generation swap.
        groups.apply_health(0, &[None, Some(40)]);
        assert_eq!(groups.state("fastest").unwrap().now, "b");
        assert_eq!(groups.state("fastest").unwrap().fixed.as_deref(), Some("a"));
        let swapped =
            ProxyGroups::new(&config.proxy_groups, vec![node.clone(), node.clone()], node).unwrap();
        swapped.inherit_from(&groups);
        assert_eq!(swapped.state("fastest").unwrap().now, "b");
        assert_eq!(
            swapped.state("fastest").unwrap().fixed.as_deref(),
            Some("a")
        );
    }
}
