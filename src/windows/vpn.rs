#![allow(non_snake_case)]

use std::{
    io,
    mem::size_of,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    num::{NonZeroU16, NonZeroU32},
    panic::{AssertUnwindSafe, catch_unwind},
    path::PathBuf,
    slice,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use windows::{
    ApplicationModel::{
        Background::{IBackgroundTask, IBackgroundTask_Impl, IBackgroundTaskInstance},
        Core::CoreApplication,
        FullTrustProcessLauncher, Package,
    },
    Networking::{
        Connectivity::{ConnectionProfile, NetworkInformation, NetworkStatusChangedEventHandler},
        HostName,
        Sockets::DatagramSocket,
        Vpn::{
            IVpnPlugIn, IVpnPlugIn_Impl, VpnChannel, VpnDataPathType, VpnDomainNameAssignment,
            VpnDomainNameInfo, VpnDomainNameType, VpnInterfaceId, VpnPacketBuffer,
            VpnPacketBufferList, VpnPacketBufferStatus, VpnRoute, VpnRouteAssignment,
        },
    },
    Storage::{ApplicationData, Streams::Buffer},
    Win32::{
        Foundation::{
            CLASS_E_CLASSNOTAVAILABLE, E_BOUNDS, E_FAIL, ERROR_BUFFER_OVERFLOW, NO_ERROR,
            WIN32_ERROR,
        },
        NetworkManagement::IpHelper::{
            GET_ADAPTERS_ADDRESSES_FLAGS, GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
        },
        NetworkManagement::Ndis::{
            IF_OPER_STATUS, IfOperStatusDown, IfOperStatusLowerLayerDown, IfOperStatusNotPresent,
            IfOperStatusUp,
        },
        Networking::WinSock::{
            AF_INET, AF_INET6, AF_UNSPEC, IpDadStatePreferred, SOCKADDR_IN, SOCKADDR_IN6,
            SOCKET_ADDRESS,
        },
        System::WinRT::{
            IActivationFactory, IActivationFactory_Impl, IBufferByteAccess, RO_INIT_MULTITHREADED,
            RoInitialize, RoUninitialize,
        },
    },
    core::{
        Error, GUID, HRESULT, HSTRING, IInspectable, Interface as _, OutRef, Ref, Result,
        StaticComObject, implement,
    },
};
use windows_collections::IVectorView;
use windows_core::{AgileReference, IUnknownImpl as _};

use super::{
    egress::{Approval, Endpoint, Proposal, WAKE_CHALLENGE},
    log,
    packet_channel::{
        AddressBindingV4, AddressBindingV6, PacketCounters, PhysicalBinding, ProviderPacketSession,
        TRANSPORT_ACTIVITY_MARKER, TransportCounters, remove_rendezvous,
    },
    policy::{WindowsVpnCidr, WindowsVpnPolicy},
    profile::{WindowsNetworkSettings, WindowsProfileConfiguration},
    shared_packet_queue::ProviderWake,
    snapshot::{SessionReference, SessionSnapshot},
};
#[cfg(feature = "interop-test")]
use super::{packet_channel::TestIpv4EgressBinding, policy::TestIpv4EgressPolicy};
use crate::{
    config::Config,
    platform::{TunIo, WindowsPacketAdapter, WindowsPacketStats, validate_packet_channel_config},
};

mod routes;
use routes::RoutePlan;
pub(super) use routes::validate_route_policy;

const CLASS_NAME: &str = "Vole.VpnBackgroundTask";
const INGRESS_QUEUE_CAPACITY: usize = 1024;
const EGRESS_QUEUE_CAPACITY: usize = 512;
const CALLBACK_DRAIN_BATCH: usize = 32;
const TRANSPORT_ACTIVITY_INTERVAL_MS: u64 = 30_000;
const NO_REQUEST: u8 = 0;
const ANCHOR_LOST: u8 = 1;
const SESSION_FAILURE: u8 = 2;
const FAIL_CLOSED_IDLE: u8 = 0;
const FAIL_CLOSED_STOPPING: u8 = 1;
const FAIL_CLOSED_CANCELLED: u8 = 2;
const NETWORK_CHANGE_DEBOUNCE: Duration = Duration::from_secs(2);
const CONFIRM_LINK_LOSS: Duration = Duration::from_millis(250);
static VPN_RUNNING: AtomicBool = AtomicBool::new(false);
static EXIT_AFTER_RUN: AtomicBool = AtomicBool::new(false);

#[derive(Clone)]
struct FailClosedHandle {
    signal: Arc<FailClosedSignal>,
}

struct FailClosedSignal {
    armed: AtomicBool,
    requested: AtomicU8,
    network_generation: AtomicU64,
    phase: AtomicU8,
    worker: OnceLock<thread::Thread>,
}

impl FailClosedSignal {
    fn checking(&self, generation: u64) -> bool {
        self.phase.load(Ordering::Acquire) == FAIL_CLOSED_IDLE
            && self.requested.load(Ordering::Acquire) == NO_REQUEST
            && self.network_generation.load(Ordering::Acquire) == generation
    }

    fn wake(&self) {
        if let Some(worker) = self.worker.get() {
            worker.unpark();
        }
    }

    fn request(&self, reason: &'static str) {
        self.request_stop(SESSION_FAILURE, reason);
    }

    fn request_stop(&self, cause: u8, reason: &'static str) {
        // A crash, protocol error or packet failure cancels any outstanding
        // permission to recover from an otherwise routine network event.
        if self.requested.fetch_max(cause, Ordering::AcqRel) == NO_REQUEST {
            log(&format!("fail-closed stop requested: {reason}"));
        }
        self.wake();
    }
}

impl FailClosedHandle {
    fn arm(&self) {
        if self.signal.phase.load(Ordering::Acquire) == FAIL_CLOSED_IDLE {
            self.signal.armed.store(true, Ordering::Release);
            self.signal.wake();
        }
    }

    fn request(&self, reason: &'static str) {
        self.signal.request(reason);
    }

    fn network_changed(&self) {
        if self.signal.phase.load(Ordering::Acquire) == FAIL_CLOSED_IDLE {
            self.signal
                .network_generation
                .fetch_add(1, Ordering::AcqRel);
            self.signal.wake();
        }
    }
}

struct FailClosedStop {
    signal: Arc<FailClosedSignal>,
    thread: Option<JoinHandle<()>>,
}

// Only the same usable physical default can complete a short confirmation.
// An unrelated notification must not restart the entire grace period.
#[derive(Default)]
struct LinkLoss {
    pending: Option<(crate::egress::Route, Instant)>,
}

impl LinkLoss {
    fn definite(status: Option<IF_OPER_STATUS>) -> bool {
        status.is_none_or(|state| {
            [
                IfOperStatusDown,
                IfOperStatusLowerLayerDown,
                IfOperStatusNotPresent,
            ]
            .contains(&state)
        })
    }

    fn observe(&mut self, now: Instant, backup: Option<crate::egress::Route>) -> Option<Instant> {
        let Some(backup) = backup else {
            self.pending = None;
            return None;
        };
        if let Some((route, until)) = &self.pending
            && *route == backup
        {
            return Some(*until);
        }
        let until = now + CONFIRM_LINK_LOSS;
        self.pending = Some((backup, until));
        Some(until)
    }
}

impl FailClosedStop {
    fn start(
        channel: &VpnChannel,
        physical: PhysicalNetwork,
        anchor_only: bool,
        route_plan: Arc<RoutePlan>,
        recovery: Option<WindowsProfileConfiguration>,
    ) -> Result<(Self, FailClosedHandle)> {
        let channel = AgileReference::new(channel)?;
        let signal = Arc::new(FailClosedSignal {
            armed: AtomicBool::new(false),
            requested: AtomicU8::new(NO_REQUEST),
            network_generation: AtomicU64::new(0),
            phase: AtomicU8::new(FAIL_CLOSED_IDLE),
            worker: OnceLock::new(),
        });
        let worker_signal = signal.clone();
        let (startup_tx, startup_rx) = std::sync::mpsc::sync_channel(1);
        let thread = thread::Builder::new()
            .name("vole-windows-fail-closed".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                let initialized = unsafe { RoInitialize(RO_INIT_MULTITHREADED) };
                match initialized {
                    Ok(()) => _ = startup_tx.send(Ok(())),
                    Err(error) => {
                        _ = startup_tx.send(Err(error.to_string()));
                        return;
                    }
                }
                let mut checked_network_generation = 0;
                let mut loss = LinkLoss::default();
                loop {
                    if worker_signal.phase.load(Ordering::Acquire) == FAIL_CLOSED_CANCELLED {
                        break;
                    }
                    if worker_signal.armed.load(Ordering::Acquire)
                        && worker_signal.requested.load(Ordering::Acquire) != NO_REQUEST
                        && worker_signal
                            .phase
                            .compare_exchange(
                                FAIL_CLOSED_IDLE,
                                FAIL_CLOSED_STOPPING,
                                Ordering::AcqRel,
                                Ordering::Acquire,
                            )
                            .is_ok()
                    {
                        match channel.resolve().and_then(|channel| channel.Stop()) {
                            Ok(()) => log("fail-closed channel Stop completed"),
                            Err(error) => log(&format!("fail-closed channel Stop failed: {error}")),
                        }
                        break;
                    }

                    let network_generation =
                        worker_signal.network_generation.load(Ordering::Acquire);
                    if worker_signal.armed.load(Ordering::Acquire)
                        && network_generation != checked_network_generation
                    {
                        let deadline = Instant::now() + NETWORK_CHANGE_DEBOUNCE;
                        while worker_signal.checking(network_generation)
                            && Instant::now() < deadline
                        {
                            let backup = recovery
                                .as_ref()
                                .and_then(|config| physical.backup_after_loss(config));
                            let now = Instant::now();
                            let confirmation = loss.observe(now, backup);
                            if confirmation.is_some_and(|at| now >= at) {
                                if worker_signal.checking(network_generation) {
                                    worker_signal.request_stop(
                                        ANCHOR_LOST,
                                        "physical network is no longer available",
                                    );
                                }
                                break;
                            }
                            let wake = confirmation.map_or(deadline, |at| at.min(deadline));
                            thread::park_timeout(wake.saturating_duration_since(now));
                        }
                        if !worker_signal.checking(network_generation) {
                            continue;
                        }
                        loss = LinkLoss::default();
                        checked_network_generation = network_generation;
                        let current = physical.is_available(anchor_only).and_then(|available| {
                            if available {
                                route_plan.is_current()
                            } else {
                                Ok(false)
                            }
                        });
                        if !worker_signal.checking(network_generation) {
                            continue;
                        }
                        match current {
                            Ok(true) => {}
                            Ok(false) => worker_signal.request_stop(
                                ANCHOR_LOST,
                                "physical network is no longer available",
                            ),
                            Err(_) => worker_signal.request("physical network validation failed"),
                        }
                        continue;
                    }
                    thread::park();
                }
                unsafe { RoUninitialize() };
            })
            .map_err(windows_error)?;
        _ = signal.worker.set(thread.thread().clone());

        let mut stop = Self {
            signal: signal.clone(),
            thread: Some(thread),
        };
        match startup_rx.recv_timeout(Duration::from_secs(5)) {
            Ok(Ok(())) => Ok((stop, FailClosedHandle { signal })),
            Ok(Err(message)) => {
                _ = stop.shutdown();
                Err(Error::new(E_FAIL, message))
            }
            Err(error) => {
                _ = stop.shutdown();
                Err(Error::new(
                    E_FAIL,
                    format!("fail-closed worker startup failed: {error}"),
                ))
            }
        }
    }

    fn shutdown(&mut self) -> io::Result<()> {
        let phase = self
            .signal
            .phase
            .compare_exchange(
                FAIL_CLOSED_IDLE,
                FAIL_CLOSED_CANCELLED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .unwrap_or_else(|phase| phase);
        self.signal.wake();
        let Some(thread) = self.thread.take() else {
            return Ok(());
        };
        if phase == FAIL_CLOSED_STOPPING || thread.thread().id() == thread::current().id() {
            return Ok(());
        }
        thread
            .join()
            .map_err(|_| io::Error::other("fail-closed worker panicked"))
    }
}

impl Drop for FailClosedStop {
    fn drop(&mut self) {
        _ = self.signal.phase.compare_exchange(
            FAIL_CLOSED_IDLE,
            FAIL_CLOSED_CANCELLED,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        self.signal.wake();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct InterfaceIndices {
    ipv4: Option<NonZeroU32>,
    ipv6: Option<NonZeroU32>,
}

#[derive(Debug)]
struct AdapterProperties {
    indices: InterfaceIndices,
    addresses: AdapterAddresses,
    status: IF_OPER_STATUS,
}

fn adapter_name_matches(name: &str, adapter_id: GUID) -> bool {
    name.trim()
        .trim_matches(|character| character == '{' || character == '}')
        .eq_ignore_ascii_case(&format!("{adapter_id:?}"))
}

fn socket_address_ip(address: SOCKET_ADDRESS) -> Option<IpAddr> {
    if address.lpSockaddr.is_null() {
        return None;
    }
    // SAFETY: callers pass a `SOCKET_ADDRESS` returned inside the live adapter buffer.
    let family = unsafe { (*address.lpSockaddr).sa_family };
    match family {
        AF_INET if address.iSockaddrLength >= size_of::<SOCKADDR_IN>() as i32 => {
            // SAFETY: the family and recorded length identify a complete `SOCKADDR_IN`.
            let address = unsafe { &*address.lpSockaddr.cast::<SOCKADDR_IN>() };
            // SAFETY: `S_un_b` is the byte view of the network-order IPv4 address.
            let octets = unsafe { address.sin_addr.S_un.S_un_b };
            Some(IpAddr::V4(Ipv4Addr::new(
                octets.s_b1,
                octets.s_b2,
                octets.s_b3,
                octets.s_b4,
            )))
        }
        AF_INET6 if address.iSockaddrLength >= size_of::<SOCKADDR_IN6>() as i32 => {
            // SAFETY: the family and recorded length identify a complete `SOCKADDR_IN6`.
            let address = unsafe { &*address.lpSockaddr.cast::<SOCKADDR_IN6>() };
            // SAFETY: `Byte` is the octet view of the IPv6 address.
            Some(IpAddr::V6(Ipv6Addr::from(unsafe {
                address.sin6_addr.u.Byte
            })))
        }
        _ => None,
    }
}

fn adapter_properties(adapter_id: GUID) -> Result<AdapterProperties> {
    find_adapter_properties(adapter_id)?.ok_or_else(|| {
        Error::new(
            E_FAIL,
            "physical network adapter was not returned by GetAdaptersAddresses",
        )
    })
}

fn find_adapter_properties(adapter_id: GUID) -> Result<Option<AdapterProperties>> {
    Ok(read_adapters(|name, _| adapter_name_matches(name, adapter_id))?.pop())
}

fn read_adapters(
    include: impl Fn(&str, &IP_ADAPTER_ADDRESSES_LH) -> bool,
) -> Result<Vec<AdapterProperties>> {
    let mut storage = vec![0_usize; (15 * 1024_usize).div_ceil(size_of::<usize>())];
    for _ in 0..3 {
        let mut byte_count = u32::try_from(storage.len() * size_of::<usize>())
            .map_err(|_| Error::new(E_FAIL, "network adapter buffer is too large"))?;
        // SAFETY: `storage` is aligned for the returned structures and remains live while walked.
        let status = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC.0),
                GET_ADAPTERS_ADDRESSES_FLAGS(0),
                None,
                Some(storage.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>()),
                &mut byte_count,
            )
        };
        if status == ERROR_BUFFER_OVERFLOW.0 {
            storage.resize(
                (byte_count as usize)
                    .div_ceil(size_of::<usize>())
                    .max(storage.len() + 1),
                0,
            );
            continue;
        }
        if status != NO_ERROR.0 {
            return Err(Error::new(
                WIN32_ERROR(status).to_hresult(),
                "GetAdaptersAddresses failed",
            ));
        }

        let mut selected = Vec::new();
        let mut current = storage.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        while !current.is_null() {
            // SAFETY: successful `GetAdaptersAddresses` linked these entries inside `storage`.
            let adapter = unsafe { &*current };
            if !adapter.AdapterName.is_null() {
                // SAFETY: `AdapterName` is a null-terminated string owned by `storage`.
                let name = unsafe { adapter.AdapterName.to_string() }
                    .map_err(|_| Error::new(E_FAIL, "network adapter name is not UTF-8"))?;
                if include(&name, adapter) {
                    let mut addresses = AdapterAddresses::default();
                    let mut current = adapter.FirstUnicastAddress;
                    while !current.is_null() {
                        // SAFETY: successful `GetAdaptersAddresses` linked this entry in `storage`.
                        let unicast = unsafe { &*current };
                        if unicast.DadState == IpDadStatePreferred
                            && let Some(address) = socket_address_ip(unicast.Address)
                        {
                            addresses.record(address, unicast.OnLinkPrefixLength);
                        }
                        current = unicast.Next;
                    }
                    addresses.normalize();
                    // SAFETY: `Anonymous` is the documented Length/IfIndex view of this union.
                    let ipv4 = NonZeroU32::new(unsafe { adapter.Anonymous1.Anonymous.IfIndex });
                    selected.push(AdapterProperties {
                        indices: InterfaceIndices {
                            ipv4,
                            ipv6: NonZeroU32::new(adapter.Ipv6IfIndex),
                        },
                        addresses,
                        status: adapter.OperStatus,
                    });
                }
            }
            current = adapter.Next;
        }
        return Ok(selected);
    }
    Err(Error::new(
        E_FAIL,
        "network adapter list changed while it was being read",
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NetworkIdentity {
    profile_name: String,
    network_names: Vec<String>,
}

fn network_identity(profile: &ConnectionProfile) -> Result<NetworkIdentity> {
    let names = profile.GetNetworkNames()?;
    let mut network_names = Vec::with_capacity(names.Size()? as usize);
    for index in 0..names.Size()? {
        network_names.push(names.GetAt(index)?.to_string_lossy());
    }
    network_names.sort_unstable();
    Ok(NetworkIdentity {
        profile_name: profile.ProfileName()?.to_string_lossy(),
        network_names,
    })
}

#[derive(Debug, Default)]
struct AdapterAddresses {
    ipv4: Vec<(Ipv4Addr, u8)>,
    ipv6: Vec<(Ipv6Addr, u8)>,
    ipv4_subnets: Vec<WindowsVpnCidr>,
    ipv6_subnets: Vec<WindowsVpnCidr>,
}

impl AdapterAddresses {
    fn record(&mut self, address: IpAddr, prefix: u8) {
        let Some(subnet) = WindowsVpnCidr::from_address(address, prefix) else {
            return;
        };
        match address {
            IpAddr::V4(address)
                if !address.is_loopback()
                    && !address.is_unspecified()
                    && !address.is_multicast()
                    && !address.is_broadcast() =>
            {
                self.ipv4_subnets.push(subnet);
                if !address.is_link_local() {
                    self.ipv4.push((address, prefix));
                }
            }
            IpAddr::V6(address)
                if !address.is_loopback()
                    && !address.is_unspecified()
                    && !address.is_multicast() =>
            {
                self.ipv6_subnets.push(subnet);
                if !address.is_unicast_link_local() {
                    self.ipv6.push((address, prefix));
                }
            }
            _ => {}
        }
    }

    fn normalize(&mut self) {
        self.ipv4.sort_unstable();
        self.ipv4.dedup();
        self.ipv6.sort_unstable();
        self.ipv6.dedup();
        self.ipv4_subnets.sort_unstable();
        self.ipv4_subnets.dedup();
        self.ipv6_subnets.sort_unstable();
        self.ipv6_subnets.dedup();
    }
}

#[derive(Debug, Clone)]
struct PhysicalNetwork {
    adapter_id: GUID,
    identity: NetworkIdentity,
    ipv4: Option<Ipv4Addr>,
    ipv6: Option<Ipv6Addr>,
    ipv4_prefix: Option<u8>,
    ipv6_prefix: Option<u8>,
    ipv4_subnets: Vec<WindowsVpnCidr>,
    ipv6_subnets: Vec<WindowsVpnCidr>,
    ipv4_index: Option<NonZeroU32>,
    ipv6_index: Option<NonZeroU32>,
    #[cfg(feature = "interop-test")]
    test_ipv4_egress: Option<TestIpv4Network>,
}

#[cfg(feature = "interop-test")]
#[derive(Debug, Clone)]
struct TestIpv4Network {
    adapter_id: GUID,
    prefix: u8,
    binding: TestIpv4EgressBinding,
    scoped_dns_address: Option<Ipv4Addr>,
}

#[cfg(feature = "interop-test")]
impl TestIpv4Network {
    fn source_binding(
        properties: &AdapterProperties,
        destinations: &[Ipv4Addr],
    ) -> Result<(AddressBindingV4, u8)> {
        let index = properties
            .indices
            .ipv4
            .filter(|_| properties.status == IfOperStatusUp)
            .ok_or_else(|| Error::new(E_FAIL, "Windows test IPv4 egress adapter is unavailable"))?;
        if properties
            .addresses
            .ipv4
            .iter()
            .any(|(address, _)| destinations.contains(address))
        {
            return Err(Error::new(E_FAIL, "Windows test IPv4 destination is local"));
        }
        let mut candidates =
            properties
                .addresses
                .ipv4
                .iter()
                .copied()
                .filter(|&(source, prefix)| {
                    source.is_private()
                        && destinations
                            .iter()
                            .all(|&address| test_ipv4_on_link(source, prefix, address))
                });
        let (Some((source, prefix)), None) = (candidates.next(), candidates.next()) else {
            return Err(Error::new(
                E_FAIL,
                "Windows test IPv4 egress requires one on-link source",
            ));
        };
        Ok((
            AddressBindingV4 {
                source,
                interface_index: index.get(),
            },
            prefix,
        ))
    }

    fn is_available(&self) -> Result<bool> {
        let properties = adapter_properties(self.adapter_id)?;
        let (binding, prefix) = Self::source_binding(&properties, &self.binding.destinations)?;
        Ok(binding == self.binding.binding && prefix == self.prefix)
    }
}

#[cfg(feature = "interop-test")]
fn test_ipv4_on_link(source: Ipv4Addr, prefix: u8, destination: Ipv4Addr) -> bool {
    if !(1..31).contains(&prefix) {
        return false;
    }
    let mask = u32::MAX << (32 - u32::from(prefix));
    let source = u32::from(source);
    let destination = u32::from(destination);
    let network = source & mask;
    let broadcast = network | !mask;
    source != network
        && source != broadcast
        && destination & mask == network
        && destination != source
        && destination != network
        && destination != broadcast
}

impl PhysicalNetwork {
    fn current() -> Result<Self> {
        let profile = NetworkInformation::GetInternetConnectionProfile()?;
        let adapter_id = profile.NetworkAdapter()?.NetworkAdapterId()?;
        let identity = network_identity(&profile)?;
        let properties = adapter_properties(adapter_id)?;
        let addresses = properties.addresses;
        if properties.status != IfOperStatusUp
            || (addresses.ipv4.is_empty() && addresses.ipv6.is_empty())
        {
            return Err(Error::new(
                E_FAIL,
                "physical network has no usable IP address",
            ));
        }
        let ipv4 = addresses.ipv4.first().copied();
        let ipv6 = addresses.ipv6.first().copied();
        let ipv4_prefix = ipv4.map(|(_, prefix)| prefix);
        let ipv6_prefix = ipv6.map(|(_, prefix)| prefix);
        let ipv4 = ipv4.map(|(address, _)| address);
        let ipv6 = ipv6.map(|(address, _)| address);
        let indices = properties.indices;
        let ipv4_index = match ipv4 {
            Some(_) => Some(indices.ipv4.ok_or_else(|| {
                Error::new(E_FAIL, "physical network has no IPv4 interface index")
            })?),
            None => None,
        };
        let ipv6_index = match ipv6 {
            Some(_) => Some(indices.ipv6.ok_or_else(|| {
                Error::new(E_FAIL, "physical network has no IPv6 interface index")
            })?),
            None => None,
        };
        Ok(Self {
            adapter_id,
            identity,
            ipv4,
            ipv6,
            ipv4_prefix,
            ipv6_prefix,
            ipv4_subnets: addresses.ipv4_subnets,
            ipv6_subnets: addresses.ipv6_subnets,
            ipv4_index,
            ipv6_index,
            #[cfg(feature = "interop-test")]
            test_ipv4_egress: None,
        })
    }

    #[cfg(feature = "interop-test")]
    fn with_test_ipv4_egress(
        mut self,
        policy: Option<&TestIpv4EgressPolicy>,
        settings: &WindowsNetworkSettings,
    ) -> Result<Self> {
        let Some(policy) = policy else {
            return Ok(self);
        };
        let adapter_id = GUID::try_from(policy.adapter_id.as_str())
            .map_err(|_| Error::new(E_FAIL, "invalid Windows test IPv4 egress adapter ID"))?;
        let scoped_dns_address = policy
            .capture_only_destinations
            .then(|| settings.dns_ipv4_address());
        if adapter_id == self.adapter_id
            || policy.destinations.contains(&settings.ipv4_address())
            || self.ipv4.is_some_and(|source| {
                policy.destinations.contains(&source)
                    || Some(source) == scoped_dns_address
                    || policy
                        .tun_capture_aliases()
                        .is_some_and(|aliases| aliases.contains(&source))
            })
        {
            return Err(Error::new(
                E_FAIL,
                "Windows test IPv4 egress conflicts with VPN",
            ));
        }
        let properties = adapter_properties(adapter_id)?;
        let (binding, prefix) = TestIpv4Network::source_binding(&properties, &policy.destinations)?;
        if properties.indices.ipv4 == self.ipv4_index {
            return Err(Error::new(
                E_FAIL,
                "Windows test IPv4 egress uses the physical interface",
            ));
        }
        self.test_ipv4_egress = Some(TestIpv4Network {
            adapter_id,
            prefix,
            binding: TestIpv4EgressBinding {
                binding,
                destinations: policy.destinations.clone(),
            },
            scoped_dns_address,
        });
        Ok(self)
    }

    fn packet_binding(&self) -> PhysicalBinding {
        PhysicalBinding {
            adapter_id: format!("{:?}", self.adapter_id),
            profile_name: self.identity.profile_name.clone(),
            network_names: self.identity.network_names.clone(),
            ipv4: self
                .ipv4
                .zip(self.ipv4_index)
                .map(|(source, index)| AddressBindingV4 {
                    source,
                    interface_index: index.get(),
                }),
            ipv6: self
                .ipv6
                .zip(self.ipv6_index)
                .map(|(source, index)| AddressBindingV6 {
                    source,
                    interface_index: index.get(),
                }),
            #[cfg(feature = "interop-test")]
            test_ipv4_egress: self
                .test_ipv4_egress
                .as_ref()
                .map(|test| test.binding.clone()),
        }
    }

    fn backup_after_loss(
        &self,
        config: &WindowsProfileConfiguration,
    ) -> Option<crate::egress::Route> {
        // A failed enumeration, an ambiguous state or just a changed address
        // must take the normal validation path. No proposal can force a restart.
        let status = find_adapter_properties(self.adapter_id)
            .ok()?
            .map(|a| a.status);
        if !LinkLoss::definite(status) {
            return None;
        }
        super::host::recovery::physical_default(config, |id| id != self.adapter_id)
    }

    fn is_available(&self, anchor_only: bool) -> Result<bool> {
        // An absent adapter is a confirmed network change. An enumeration
        // error is not evidence of one and must never authorize a restart.
        let Some(properties) = find_adapter_properties(self.adapter_id)? else {
            return Ok(false);
        };
        if properties.status != IfOperStatusUp {
            return Ok(false);
        }
        let addresses = properties.addresses;
        let ipv4_found = self
            .ipv4
            .zip(self.ipv4_prefix)
            .is_none_or(|expected| addresses.ipv4.contains(&expected));
        let ipv6_found = self
            .ipv6
            .zip(self.ipv6_prefix)
            .is_none_or(|expected| addresses.ipv6.contains(&expected));
        // The wake socket uses IPv4 when available. A secondary-family
        // renumber must not stop a healthy anchor unless assignments pin it.
        let needs_v6 = !anchor_only || self.ipv4.is_none();
        if !ipv4_found
            || (self.ipv4.is_some() && properties.indices.ipv4 != self.ipv4_index)
            || (needs_v6
                && (!ipv6_found
                    || (self.ipv6.is_some() && properties.indices.ipv6 != self.ipv6_index)))
            || (!anchor_only
                && (addresses.ipv4_subnets != self.ipv4_subnets
                    || addresses.ipv6_subnets != self.ipv6_subnets))
        {
            return Ok(false);
        }
        #[cfg(feature = "interop-test")]
        if let Some(test) = &self.test_ipv4_egress
            && !test.is_available()?
        {
            return Ok(false);
        }

        let profiles = NetworkInformation::GetConnectionProfiles()?;
        for index in 0..profiles.Size()? {
            let profile = profiles.GetAt(index)?;
            let Ok(adapter) = profile.NetworkAdapter() else {
                continue;
            };
            if adapter.NetworkAdapterId()? == self.adapter_id
                && network_identity(&profile)? == self.identity
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

// No destination, proxy or route selection reaches the AppContainer. The
// Provider only checks whether a source can coexist with its system channel.
pub(super) struct ChannelPolicy {
    pub(super) binding: PhysicalBinding,
    dynamic: Option<DynamicPolicy>,
    acknowledged: u64,
    checking_anchor: bool,
}

struct DynamicPolicy {
    channel_id: [u8; 16],
    physical: PhysicalNetwork,
    packets: Arc<ProviderPackets>,
    routes: Arc<RoutePlan>,
    settings: WindowsNetworkSettings,
}

impl ChannelPolicy {
    fn new(
        physical: PhysicalNetwork,
        packets: Arc<ProviderPackets>,
        auto_detect: bool,
        profile: &WindowsProfileConfiguration,
        routes: Arc<RoutePlan>,
    ) -> Result<Self> {
        let mut channel = Self::fixed(physical.packet_binding());
        if auto_detect {
            channel.dynamic = Some(DynamicPolicy {
                channel_id: GUID::new()?.to_u128().to_le_bytes(),
                physical,
                packets,
                routes,
                settings: profile.network_settings().clone(),
            });
        }
        Ok(channel)
    }

    pub(super) fn fixed(binding: PhysicalBinding) -> Self {
        Self {
            binding,
            dynamic: None,
            acknowledged: 0,
            checking_anchor: false,
        }
    }

    pub(super) fn channel_id(&self) -> Option<[u8; 16]> {
        self.dynamic.as_ref().map(|d| d.channel_id)
    }

    pub(super) fn network_rebuild(&self) -> bool {
        self.dynamic.as_ref().is_some_and(|policy| {
            let signal = &policy.packets.fail_closed.signal;
            signal.phase.load(Ordering::Acquire) == FAIL_CLOSED_STOPPING
                && signal.requested.load(Ordering::Acquire) == ANCHOR_LOST
        })
    }

    pub(super) fn approve(&mut self, proposal: Proposal) -> io::Result<Approval> {
        let Some(DynamicPolicy {
            channel_id,
            physical,
            packets,
            routes,
            settings,
        }) = &self.dynamic
        else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        let sequence = proposal.revision.sequence.get();
        if proposal.revision.channel_id != *channel_id
            || sequence <= self.acknowledged
            || proposal.transport != Endpoint::transport(&self.binding)?
            || (self.acknowledged == 0 && (proposal.wake_confirmed || proposal.wake_failed))
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let _winrt = super::session::WinRtGuard::enter()?;
        if proposal.wake_failed
            || !proposal.candidates.contains(&proposal.transport)
            || !physical
                .is_available(routes.independent())
                .map_err(io::Error::other)?
            || !routes.is_current().map_err(io::Error::other)?
        {
            // Withdraw immediately. The independent network worker decides
            // whether the anchor loss is stable enough to stop the channel.
            if !self.checking_anchor {
                self.checking_anchor = true;
                packets.fail_closed.network_changed();
            }
            self.acknowledged = sequence;
            return Ok(Approval {
                revision: proposal.revision,
                approved: Vec::new(),
            });
        }
        self.checking_anchor = false;
        let allow_other = packets.proof.acknowledge(proposal.wake_confirmed)?;
        let mut approved = Vec::new();
        for candidate in proposal.candidates {
            let Ok(adapter) = GUID::try_from(candidate.adapter_id.as_str()) else {
                return Err(io::ErrorKind::InvalidData.into());
            };
            if adapter != physical.adapter_id && !allow_other {
                continue;
            }
            let Ok(properties) = adapter_properties(adapter) else {
                continue;
            };
            if properties.status != IfOperStatusUp || !routes.permits(&properties.addresses) {
                continue;
            }
            if properties
                .addresses
                .ipv4
                .iter()
                .any(|&(ip, _)| ip == settings.ipv4_address())
                || properties
                    .addresses
                    .ipv6
                    .iter()
                    .any(|&(ip, _)| ip == settings.ipv6_address())
            {
                // Exclude the entire VPN adapter, including secondary addresses.
                continue;
            }
            let valid = match candidate.address {
                IpAddr::V4(ip) => {
                    properties.indices.ipv4 == Some(candidate.index)
                        && properties.addresses.ipv4.iter().any(|&(a, _)| a == ip)
                }
                IpAddr::V6(ip) => {
                    properties.indices.ipv6 == Some(candidate.index)
                        && properties.addresses.ipv6.iter().any(|&(a, _)| a == ip)
                }
            };
            if valid {
                approved.push(candidate);
            }
        }
        if !approved.contains(&proposal.transport) {
            approved.clear();
            packets.fail_closed.network_changed();
        }
        #[cfg(feature = "interop-test")]
        if crate::dialer::windows_binding_probe::enabled() {
            let indices: Vec<_> = approved
                .iter()
                .filter(|ep| ep.address.is_ipv4())
                .map(|ep| ep.index.get())
                .collect();
            log(&format!(
                "binding approval anchor={} verified={allow_other} revision={sequence} interfaces={indices:?}",
                proposal.transport.index
            ));
        }
        self.acknowledged = sequence;
        Ok(Approval {
            revision: proposal.revision,
            approved,
        })
    }
}

struct ProviderState {
    transport: Option<DatagramSocket>,
    packets: Option<Arc<ProviderPackets>>,
    session: Option<ProviderPacketSession>,
    fail_closed: Option<FailClosedStop>,
    network_status_token: Option<i64>,
}

impl ProviderState {
    const fn new() -> Self {
        Self {
            transport: None,
            packets: None,
            session: None,
            fail_closed: None,
            network_status_token: None,
        }
    }
}

struct ProviderPackets {
    proof: TransportProof,
    adapter: WindowsPacketAdapter,
    wake: Arc<ProviderWake>,
    fail_closed: FailClosedHandle,
    encapsulated: AtomicU64,
    decapsulated: AtomicU64,
    decapsulation_calls: AtomicU64,
    decapsulation_empty_calls: AtomicU64,
    decapsulation_elapsed_us: AtomicU64,
    activity: TransportActivity,
}

// The first successful round trip must be independent of application traffic.
// Avoid reading the WinRT control buffer in the steady-state callback.
struct TransportProof(AtomicU8);

impl TransportProof {
    const WAITING: u8 = 0;
    const ECHOED: u8 = 1;
    const VERIFIED: u8 = 2;

    fn new(dynamic: bool) -> Self {
        Self(AtomicU8::new(if dynamic {
            Self::WAITING
        } else {
            Self::VERIFIED
        }))
    }

    fn echoed(&self) {
        let _ = self.0.compare_exchange(
            Self::WAITING,
            Self::ECHOED,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }

    fn acknowledge(&self, confirmed: bool) -> io::Result<bool> {
        if !confirmed {
            let _ = self.0.compare_exchange(
                Self::VERIFIED,
                Self::WAITING,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
            return Ok(false);
        }
        if self.0.load(Ordering::Acquire) == Self::WAITING {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.0.store(Self::VERIFIED, Ordering::Release);
        Ok(true)
    }
}

struct TransportActivity {
    epoch: Instant,
    next_ms: AtomicU64,
    sent: AtomicU64,
}

impl TransportActivity {
    fn claim(&self, now_ms: u64) -> bool {
        let next = self.next_ms.load(Ordering::Relaxed);
        now_ms >= next
            && self
                .next_ms
                .compare_exchange(
                    next,
                    now_ms.saturating_add(TRANSPORT_ACTIVITY_INTERVAL_MS),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_ok()
    }

    fn report(&self, channel: &VpnChannel, output: &VpnPacketBufferList) -> Result<()> {
        let elapsed = self.epoch.elapsed().as_millis() as u64;
        if self.claim(elapsed) {
            // Pipe and Session Host traffic does not use the Windows-managed
            // transport. Return a local control datagram for real activity.
            append_filled_packet(
                channel.GetVpnSendPacketBuffer()?,
                output,
                &[TRANSPORT_ACTIVITY_MARKER],
            )?;
            self.sent.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }
}

#[derive(Default)]
struct ProviderFinalStats {
    encapsulated: u64,
    decapsulated: u64,
    queues: WindowsPacketStats,
    activity_sent: u64,
    decapsulation_calls: u64,
    decapsulation_empty_calls: u64,
    decapsulation_elapsed_us: u64,
}

impl ProviderPackets {
    fn counters(&self) -> PacketCounters {
        let stats = self.adapter.stats();
        PacketCounters {
            encapsulated: self.encapsulated.load(Ordering::Relaxed),
            decapsulated: self.decapsulated.load(Ordering::Relaxed),
            ingress_queue_dropped: stats.ingress_queue_dropped,
            ingress_closed: stats.ingress_closed,
            egress_queue_dropped: stats.egress_queue_dropped,
        }
    }
}

fn record_callback_packets(counter: &AtomicU64, count: u64, first: Option<usize>, direction: &str) {
    if count != 0
        && counter.fetch_add(count, Ordering::Relaxed) == 0
        && let Some(length) = first
    {
        log(&format!("first Vole {direction} packet: {length} bytes"));
    }
}

fn parse_provider_config(snapshot: &SessionSnapshot) -> Result<Config> {
    parse_provider_config_parts(snapshot.config_yaml(), snapshot.runtime_overrides())
}

fn parse_provider_config_parts(
    config_yaml: &str,
    runtime_overrides: Option<&crate::config::live_update::RuntimeOverrides>,
) -> Result<Config> {
    let config = Config::parse_yaml_with_overrides(config_yaml.as_bytes(), None, runtime_overrides)
        .map_err(|_| Error::new(E_FAIL, "invalid Vole configuration"))?;
    if !config.tun.enable {
        return Err(Error::new(
            E_FAIL,
            "Windows VPN configuration must enable TUN",
        ));
    }
    Ok(config)
}

#[implement(IVpnPlugIn)]
struct VpnProvider {
    operation: Mutex<()>,
    state: Mutex<ProviderState>,
}

impl VpnProvider {
    const fn new() -> Self {
        Self {
            operation: Mutex::new(()),
            state: Mutex::new(ProviderState::new()),
        }
    }

    fn connect_inner(&self, channel: &VpnChannel) -> Result<()> {
        let local_folder = local_folder()?;
        let profile = WindowsProfileConfiguration::parse(
            &channel.Configuration()?.CustomField()?.to_string_lossy(),
        )?;
        let token = profile.snapshot_token().to_owned();
        let installed_folder = PathBuf::from(
            Package::Current()?
                .InstalledLocation()?
                .Path()?
                .to_os_string(),
        );
        let snapshot = SessionReference::parse(&token)?.read(&local_folder, &installed_folder)?;
        let config = parse_provider_config(&snapshot)?;
        if config.ipv6 != profile.ipv6_enabled() {
            return Err(Error::new(
                E_FAIL,
                "Windows VPN address family does not match snapshot",
            ));
        }
        let mtu = validate_packet_channel_config(&config.tun).map_err(windows_error)?;
        let physical = PhysicalNetwork::current()?;
        #[cfg(feature = "interop-test")]
        let physical = physical.with_test_ipv4_egress(
            profile.policy().test_ipv4_egress(),
            profile.network_settings(),
        )?;

        let route_plan = Arc::new(RoutePlan::current(&config.tun, &profile, &physical)?);
        let routes = route_plan.assignment(&physical)?;
        let binding = physical.packet_binding();
        let transport_address = binding
            .transport_address()
            .map_err(windows_error)?
            .to_string();
        let transport_host = HostName::CreateHostName(&transport_address.into())?;
        let transport = DatagramSocket::new()?;
        channel.AssociateTransport(&transport, None::<&IInspectable>)?;
        transport
            .BindEndpointAsync(&transport_host, &HSTRING::new())?
            .join()?;
        let front_port = transport
            .Information()?
            .LocalPort()?
            .to_string_lossy()
            .parse::<NonZeroU16>()
            .map_err(|_| Error::new(E_FAIL, "invalid Windows VPN wake transport port"))?;

        let ipv6 = profile.ipv6_enabled();
        let (assigned_ipv4, assigned_ipv6) =
            vpn_client_addresses(profile.network_settings(), ipv6)?;
        let no_system_dns = profile.policy().captures_only_test_destinations();
        #[cfg(feature = "interop-test")]
        let no_system_dns = if crate::dialer::windows_binding_probe::enabled() {
            if !crate::dialer::windows_binding_probe::isolated(&config, &profile)
                || Package::Current()?.Id()?.Name()? != "Vole.BindingProbe.Dev"
            {
                return Err(Error::new(
                    E_FAIL,
                    "binding probe requires an isolated test package",
                ));
            }
            true
        } else {
            no_system_dns
        };
        let dns = vpn_dns_assignment(profile.network_settings(), ipv6, no_system_dns)?;

        let wake = Arc::new(ProviderWake::default());
        let wake_signal = Arc::clone(&wake.notification);
        let (tun, packets) = TunIo::new(
            INGRESS_QUEUE_CAPACITY,
            EGRESS_QUEUE_CAPACITY,
            mtu,
            move || {
                wake_signal.notify_one();
                Ok(())
            },
        )
        .map_err(windows_error)?;
        let auto_detect = config.tun.auto_detect_interface;
        #[cfg(feature = "interop-test")]
        let auto_detect = auto_detect && binding.test_ipv4_egress.is_none();
        let anchor_only = auto_detect && route_plan.independent();
        let (fail_closed, fail_closed_handle) = FailClosedStop::start(
            channel,
            physical.clone(),
            anchor_only,
            route_plan.clone(),
            (auto_detect && !profile.policy().always_on()).then(|| profile.clone()),
        )?;

        {
            let mut state = self.lock_state()?;
            state.transport = Some(transport.clone());
            state.packets = Some(Arc::new(ProviderPackets {
                proof: TransportProof::new(auto_detect),
                adapter: packets,
                wake: Arc::clone(&wake),
                fail_closed: fail_closed_handle.clone(),
                encapsulated: AtomicU64::new(0),
                decapsulated: AtomicU64::new(0),
                decapsulation_calls: AtomicU64::new(0),
                decapsulation_empty_calls: AtomicU64::new(0),
                decapsulation_elapsed_us: AtomicU64::new(0),
                activity: TransportActivity {
                    epoch: Instant::now(),
                    next_ms: AtomicU64::new(0),
                    sent: AtomicU64::new(0),
                },
            }));
            state.fail_closed = Some(fail_closed);
        }

        let network_stop = fail_closed_handle.clone();
        let handler = NetworkStatusChangedEventHandler::new(move |_| {
            network_stop.network_changed();
            Ok(())
        });
        let network_status_token = NetworkInformation::NetworkStatusChanged(&handler)?;
        self.lock_state()?.network_status_token = Some(network_status_token);
        if !physical.is_available(anchor_only)? || !route_plan.is_current()? {
            return Err(Error::new(
                E_FAIL,
                "physical network changed during VPN startup",
            ));
        }

        remove_rendezvous(&local_folder).map_err(windows_error)?;
        launch_session_host()?;

        let unexpected_stop = fail_closed_handle.clone();
        let policy = ChannelPolicy::new(
            physical.clone(),
            self.lock_state()?
                .packets
                .clone()
                .ok_or_else(|| Error::new(E_FAIL, "missing VPN packet channel"))?,
            auto_detect,
            &profile,
            route_plan.clone(),
        )?;
        let (session, back_port) = ProviderPacketSession::start(
            local_folder,
            token,
            policy,
            front_port,
            tun,
            wake,
            move || unexpected_stop.request("Session Host exited unexpectedly"),
        )
        .map_err(windows_error)?;

        self.lock_state()?.session = Some(session);
        if !physical.is_available(anchor_only)? || !route_plan.is_current()? {
            return Err(Error::new(
                E_FAIL,
                "Windows VPN anchor changed before activation",
            ));
        }

        transport
            .ConnectAsync(&transport_host, &back_port.to_string().into())?
            .join()?;
        channel.StartWithMainTransport(
            &assigned_ipv4,
            assigned_ipv6.as_ref(),
            None::<&VpnInterfaceId>,
            &routes,
            &dns,
            u32::from(mtu),
            u32::from(mtu) + 12,
            false,
            &transport,
        )?;
        let online = (|| {
            #[cfg(feature = "interop-test")]
            let replacement = if auto_detect && super::probe::replace_enabled() {
                if !physical.is_available(anchor_only)? {
                    return Err(Error::new(
                        E_FAIL,
                        "Windows VPN transport changed during validation",
                    ));
                }
                // Only exercise a same-address replacement. The route and DNS
                // assignment and the Host's authenticated wake endpoint stay put.
                let (next, port) = super::probe::replace(channel, &transport_host, back_port)?;
                self.lock_state()?.transport = Some(next);
                transport.Close()?;
                Some(port)
            } else {
                None
            };
            #[cfg(not(feature = "interop-test"))]
            let replacement = None;
            let mut state = self.lock_state()?;

            state
                .session
                .as_mut()
                .ok_or_else(|| Error::new(E_FAIL, "Windows packet session is missing"))?
                .mark_online(replacement)
                .map_err(windows_error)
        })();
        if let Err(error) = online {
            if let Err(stop_error) = channel.Stop() {
                log(&format!(
                    "could not roll back Windows VPN startup: {stop_error}"
                ));
            }
            return Err(error);
        }

        fail_closed_handle.arm();

        log(&format!(
            "connect ok: ipv4={} ipv6={}",
            physical.ipv4.is_some(),
            physical.ipv6.is_some()
        ));
        Ok(())
    }

    fn lock_operation(&self) -> Result<std::sync::MutexGuard<'_, ()>> {
        self.operation
            .lock()
            .map_err(|_| Error::new(E_FAIL, "Windows VPN lifecycle lock poisoned"))
    }

    fn lock_state(&self) -> Result<std::sync::MutexGuard<'_, ProviderState>> {
        self.state
            .lock()
            .map_err(|_| Error::new(E_FAIL, "Windows VPN provider state lock poisoned"))
    }

    fn stop_session(&self) -> Result<TransportCounters> {
        let (token, mut fail_closed, session, counters) = {
            let mut state = self.lock_state()?;
            let counters = state
                .packets
                .as_deref()
                .map_or_else(PacketCounters::default, ProviderPackets::counters);
            (
                state.network_status_token.take(),
                state.fail_closed.take(),
                state.session.take(),
                counters,
            )
        };
        let mut first_error = None;
        if let Some(token) = token
            && let Err(error) = NetworkInformation::RemoveNetworkStatusChanged(token)
        {
            first_error = Some(error);
        }
        if let Some(stop) = fail_closed.as_mut()
            && let Err(error) = stop.shutdown()
        {
            first_error.get_or_insert_with(|| windows_error(error));
        }
        let transport_counters = if let Some(session) = session {
            match session.stop(counters) {
                Ok(counters) => {
                    log("Session Host stopped");
                    counters
                }
                Err(error) => {
                    first_error.get_or_insert_with(|| windows_error(error));
                    TransportCounters::default()
                }
            }
        } else {
            TransportCounters::default()
        };
        first_error.map_or(Ok(transport_counters), Err)
    }

    fn reset_state(&self) -> Result<ProviderFinalStats> {
        let (counters, transport) = {
            let mut state = self.lock_state()?;
            let counters =
                state
                    .packets
                    .take()
                    .map_or_else(ProviderFinalStats::default, |packets| ProviderFinalStats {
                        encapsulated: packets.encapsulated.load(Ordering::Relaxed),
                        decapsulated: packets.decapsulated.load(Ordering::Relaxed),
                        queues: packets.adapter.stats(),
                        activity_sent: packets.activity.sent.load(Ordering::Relaxed),
                        decapsulation_calls: packets.decapsulation_calls.load(Ordering::Relaxed),
                        decapsulation_empty_calls: packets
                            .decapsulation_empty_calls
                            .load(Ordering::Relaxed),
                        decapsulation_elapsed_us: packets
                            .decapsulation_elapsed_us
                            .load(Ordering::Relaxed),
                    });
            let transport = state.transport.take();
            *state = ProviderState::new();
            (counters, transport)
        };
        if let Some(transport) = transport {
            transport.Close()?;
        }
        Ok(counters)
    }
}

impl IVpnPlugIn_Impl for VpnProvider_Impl {
    fn Connect(&self, channel: Ref<VpnChannel>) -> Result<()> {
        com_boundary(|| {
            let channel = channel.ok()?;
            let _operation = self.lock_operation()?;
            if self.lock_state()?.session.is_some() {
                let error = Error::new(E_FAIL, "Windows VPN provider is already running");
                log("duplicate Connect rejected without disturbing the active session");
                _ = channel.SetErrorMessage(&error.to_string().into());
                return Err(error);
            }
            VPN_RUNNING.store(true, Ordering::Release);
            if let Err(error) = com_boundary(|| self.connect_inner(channel)) {
                _ = self.stop_session();
                _ = self.reset_state();
                VPN_RUNNING.store(false, Ordering::Release);
                EXIT_AFTER_RUN.store(true, Ordering::Release);
                log(&format!("connect failed: {error}"));
                _ = channel.SetErrorMessage(&error.to_string().into());
                Err(error)
            } else {
                Ok(())
            }
        })
    }

    fn Disconnect(&self, channel: Ref<VpnChannel>) -> Result<()> {
        let result = com_boundary(|| {
            let channel = channel.ok()?;
            let _operation = self.lock_operation()?;
            let session_result = self.stop_session();
            let transport = session_result.as_ref().copied().unwrap_or_default();
            let channel_result = channel.Stop();
            let wake = self
                .lock_state()?
                .packets
                .as_ref()
                .map(|p| Arc::clone(&p.wake));
            let stats = self.reset_state()?;
            log(&format!(
                "disconnect: encapsulated={} decapsulated={} ingress_queue_dropped={} ingress_closed={} \
                 egress_queue_dropped={} egress_queue_waits={} activity_sent={} activity_received={} \
                 wake_sent={} wake_elapsed_us={} decapsulation_calls={} \
                 decapsulation_empty_calls={} decapsulation_elapsed_us={}",
                stats.encapsulated,
                stats.decapsulated,
                stats.queues.ingress_queue_dropped,
                stats.queues.ingress_closed,
                stats.queues.egress_queue_dropped,
                stats.queues.egress_queue_waits,
                stats.activity_sent,
                transport.activity_received,
                transport.wake_sent,
                transport.wake_elapsed_us,
                stats.decapsulation_calls,
                stats.decapsulation_empty_calls,
                stats.decapsulation_elapsed_us,
            ));
            channel_result?;
            session_result?;
            if let Some(wake) = wake {
                wake.confirm_disconnect();
            }
            VPN_RUNNING.store(false, Ordering::Release);
            EXIT_AFTER_RUN.store(true, Ordering::Release);
            Ok(())
        });
        if result.is_err() {
            VPN_RUNNING.store(false, Ordering::Release);
            EXIT_AFTER_RUN.store(true, Ordering::Release);
        }
        result
    }

    fn GetKeepAlivePayload(
        &self,
        _channel: Ref<VpnChannel>,
        packet: OutRef<VpnPacketBuffer>,
    ) -> Result<()> {
        com_boundary(|| packet.write(None))
    }

    fn Encapsulate(
        &self,
        channel: Ref<VpnChannel>,
        packets: Ref<VpnPacketBufferList>,
        encapsulated: Ref<VpnPacketBufferList>,
    ) -> Result<()> {
        com_boundary(|| {
            let packets = packets.ok()?;
            let channel = channel.ok()?;
            let encapsulated = encapsulated.ok()?;
            let Some(active) = self.lock_state()?.packets.clone() else {
                return Ok(());
            };
            let mut processed = 0;
            let mut first_length = None;
            let result: Result<()> = (|| {
                for _ in 0..packets.Size()? {
                    let packet = packets.RemoveAtBegin()?;
                    let permit = active.adapter.try_reserve_ingress();
                    let copied = permit
                        .as_ref()
                        .map(|_| packet.Buffer().and_then(|buffer| read_buffer(&buffer)));
                    packets.Append(&packet)?;
                    processed += 1;
                    if let (Some(permit), Some(copied)) = (permit, copied) {
                        let bytes = copied?;
                        first_length.get_or_insert(bytes.len());
                        permit.send(bytes);
                    }
                }
                if first_length.is_some_and(|length| length != 0) {
                    active.activity.report(channel, encapsulated)?;
                }
                Ok(())
            })();
            record_callback_packets(&active.encapsulated, processed, first_length, "ingress");
            if result.is_err() {
                active.fail_closed.request("Windows VPN Encapsulate failed");
            }
            result
        })
    }

    fn Decapsulate(
        &self,
        channel: Ref<VpnChannel>,
        buffer: Ref<VpnPacketBuffer>,
        packets: Ref<VpnPacketBufferList>,
        control: Ref<VpnPacketBufferList>,
    ) -> Result<()> {
        com_boundary(|| {
            let channel = channel.ok()?;
            let _buffer = buffer.ok()?;
            let packets = packets.ok()?;
            let control = control.ok()?;
            let Some(active) = self.lock_state()?.packets.clone() else {
                return Ok(());
            };
            if active.proof.0.load(Ordering::Acquire) != TransportProof::VERIFIED {
                let buffer = _buffer.Buffer()?;
                if buffer.Length()? == 17 {
                    let challenge = read_buffer(&buffer)?;
                    if challenge.first() == Some(&WAKE_CHALLENGE) {
                        append_filled_packet(
                            channel.GetVpnSendPacketBuffer()?,
                            control,
                            &challenge,
                        )?;
                        active.proof.echoed();
                        return Ok(());
                    }
                }
            }
            #[cfg(feature = "interop-test")]
            if super::probe::replace_enabled() {
                let bytes = read_buffer(&_buffer.Buffer()?)?;
                if super::probe::is_challenge(&bytes) {
                    append_filled_packet(channel.GetVpnSendPacketBuffer()?, control, &bytes)?;
                    return Ok(());
                }
            }
            let started = Instant::now();
            let mut batch = Vec::with_capacity(CALLBACK_DRAIN_BATCH);
            let mut processed = 0;
            let mut first_length = None;
            let result: Result<()> = (|| {
                loop {
                    active
                        .adapter
                        .drain_egress_with(&mut batch, CALLBACK_DRAIN_BATCH, || {
                            active.wake.transition()
                        })
                        .map_err(windows_error)?;
                    if batch.is_empty() {
                        if processed != 0 {
                            active.activity.report(channel, control)?;
                        }
                        return Ok(());
                    }
                    for bytes in batch.drain(..) {
                        let mut packet = None;
                        channel.RequestVpnPacketBuffer(VpnDataPathType::Receive, &mut packet)?;
                        let packet = packet.ok_or_else(|| {
                            Error::new(E_FAIL, "Windows VPN receive pool returned no packet buffer")
                        })?;
                        append_filled_packet(packet, packets, &bytes)?;
                        processed += 1;
                        first_length.get_or_insert(bytes.len());
                    }
                }
            })();
            active.decapsulation_calls.fetch_add(1, Ordering::Relaxed);
            if processed == 0 {
                active
                    .decapsulation_empty_calls
                    .fetch_add(1, Ordering::Relaxed);
            }
            active
                .decapsulation_elapsed_us
                .fetch_add(started.elapsed().as_micros() as u64, Ordering::Relaxed);
            record_callback_packets(&active.decapsulated, processed, first_length, "egress");
            if result.is_err() {
                active.fail_closed.request("Windows VPN Decapsulate failed");
            }
            result
        })
    }
}

fn append_filled_packet(
    packet: VpnPacketBuffer,
    output: &VpnPacketBufferList,
    bytes: &[u8],
) -> Result<()> {
    let filled = packet
        .Buffer()
        .and_then(|buffer| write_buffer(&buffer, bytes));
    let status = if filled.is_err() {
        packet.SetStatus(VpnPacketBufferStatus::InvalidBufferSize)
    } else {
        Ok(())
    };
    output.Append(&packet)?;
    status?;
    filled
}

#[implement(IBackgroundTask)]
struct BackgroundTask;

impl IBackgroundTask_Impl for BackgroundTask_Impl {
    fn Run(&self, task: Ref<IBackgroundTaskInstance>) -> Result<()> {
        com_boundary(|| {
            let task = task.ok()?;
            let deferral = task.GetDeferral()?;
            let result = com_boundary(|| {
                log("background task activated");
                let properties = CoreApplication::Properties()?;
                let key: HSTRING = "windows-vpn-provider".into();
                let provider: IVpnPlugIn = if properties.HasKey(&key)? {
                    properties.Lookup(&key)?.cast()?
                } else {
                    let provider: IVpnPlugIn = VpnProvider::new().into();
                    let inspectable: IInspectable = provider.cast()?;
                    properties.Insert(&key, &inspectable)?;
                    provider
                };
                let trigger = task.TriggerDetails()?;
                VpnChannel::ProcessEventAsync(&provider, &trigger)
            });
            let completed = deferral.Complete();
            let result = result.and(completed);
            if EXIT_AFTER_RUN.swap(false, Ordering::AcqRel) && !VPN_RUNNING.load(Ordering::Acquire)
            {
                _ = CoreApplication::Exit();
            }
            result
        })
    }
}

#[implement(IActivationFactory)]
struct ClassFactory;

impl IActivationFactory_Impl for ClassFactory_Impl {
    fn ActivateInstance(&self) -> Result<IInspectable> {
        com_boundary(|| Ok(BackgroundTask.into()))
    }
}

static CLASS_FACTORY: StaticComObject<ClassFactory> = ClassFactory.into_static();

#[unsafe(no_mangle)]
extern "system" fn DllGetActivationFactory(
    name: Ref<HSTRING>,
    factory: OutRef<IActivationFactory>,
) -> HRESULT {
    catch_unwind(AssertUnwindSafe(|| {
        if *name == CLASS_NAME {
            factory
                .write(Some(CLASS_FACTORY.get().to_interface()))
                .into()
        } else {
            _ = factory.write(None);
            CLASS_E_CLASSNOTAVAILABLE
        }
    }))
    .unwrap_or(E_FAIL)
}

fn subtract_exclusion(
    route: WindowsVpnCidr,
    exclusion: &WindowsVpnCidr,
    remaining: &mut Vec<WindowsVpnCidr>,
) -> Result<()> {
    if !route.overlaps(exclusion) {
        routes::check_budget(remaining.len() + 1)?;
        remaining.push(route);
    } else if !exclusion.contains_cidr(&route)
        && let Some(children) = route.children()
    {
        for child in children {
            subtract_exclusion(child, exclusion, remaining)?;
        }
    }
    Ok(())
}

fn local_inclusion_routes(
    ipv6: bool,
    policy: &WindowsVpnPolicy,
    physical: &PhysicalNetwork,
) -> Result<Vec<WindowsVpnCidr>> {
    local_routes(ipv6, policy, &physical.ipv4_subnets, &physical.ipv6_subnets)
}

fn local_routes(
    ipv6: bool,
    policy: &WindowsVpnPolicy,
    v4: &[WindowsVpnCidr],
    v6: &[WindowsVpnCidr],
) -> Result<Vec<WindowsVpnCidr>> {
    let mut routes = Vec::new();
    if policy.allow_local_network() || policy.captures_only_test_destinations() {
        return Ok(routes);
    }
    for subnet in v4.iter().chain(v6.iter().filter(|_| ipv6)) {
        if subnet.prefix_len() == 0 {
            return Err(Error::new(E_FAIL, "invalid Windows VPN on-link prefix"));
        }
        if let Some(children) = subnet.children() {
            routes::check_budget(routes.len() + 2)?;
            routes.extend(children);
        }
    }
    for exclusion in policy.excluded_cidrs() {
        let mut remaining = Vec::new();
        for route in routes.drain(..) {
            subtract_exclusion(route, exclusion, &mut remaining)?;
        }
        routes = remaining;
    }
    routes.sort_unstable();
    routes.dedup();
    Ok(routes)
}

fn assign_routes(plan: &RoutePlan, physical: &PhysicalNetwork) -> Result<VpnRouteAssignment> {
    let policy = &plan.policy;
    #[cfg(not(feature = "interop-test"))]
    let _ = physical;
    let routes = VpnRouteAssignment::new()?;
    routes.SetExcludeLocalSubnets(policy.allow_local_network())?;
    #[cfg(feature = "interop-test")]
    if let Some(scoped) = policy
        .test_ipv4_egress()
        .filter(|test| test.capture_only_destinations)
    {
        let test = physical
            .test_ipv4_egress
            .as_ref()
            .filter(|_| !plan.ipv6)
            .ok_or_else(|| {
                Error::new(E_FAIL, "scoped Windows test VPN requires an IPv4 binding")
            })?;
        let dns = test
            .scoped_dns_address
            .ok_or_else(|| Error::new(E_FAIL, "scoped Windows test VPN requires a DNS route"))?;
        let aliases = scoped
            .tun_capture_aliases()
            .map_or(&[][..], |aliases| aliases.as_slice());
        if !aliases.is_empty() {
            if scoped.destinations != test.binding.destinations {
                return Err(Error::new(
                    E_FAIL,
                    "scoped Windows test capture aliases require the verified egress destinations",
                ));
            }
            if aliases.contains(&dns)
                || test
                    .binding
                    .destinations
                    .iter()
                    .any(|address| *address == dns || aliases.contains(address))
            {
                return Err(Error::new(
                    E_FAIL,
                    "scoped Windows test capture routes must be distinct",
                ));
            }
        }
        for address in test
            .binding
            .destinations
            .iter()
            .copied()
            .chain([dns])
            .chain(aliases.iter().copied())
        {
            append_ipv4_host_route(&routes, address)?;
        }
        return Ok(routes);
    }
    for cidr in plan.capture.iter().chain(&plan.local) {
        let route = VpnRoute::CreateVpnRoute(
            &HostName::CreateHostName(&cidr.network().to_string().into())?,
            cidr.prefix_len(),
        )?;
        match cidr.network() {
            IpAddr::V4(_) => routes.Ipv4InclusionRoutes()?.Append(&route)?,
            IpAddr::V6(_) => routes.Ipv6InclusionRoutes()?.Append(&route)?,
        }
    }
    #[cfg(feature = "interop-test")]
    if let Some(test) = &physical.test_ipv4_egress {
        for &address in &test.binding.destinations {
            append_ipv4_host_route(&routes, address)?;
        }
    }
    for cidr in policy.excluded_cidrs() {
        let route = VpnRoute::CreateVpnRoute(
            &HostName::CreateHostName(&cidr.network().to_string().into())?,
            cidr.prefix_len(),
        )?;
        match cidr.network() {
            IpAddr::V4(_) => routes.Ipv4ExclusionRoutes()?.Append(&route)?,
            IpAddr::V6(_) => routes.Ipv6ExclusionRoutes()?.Append(&route)?,
        }
    }
    Ok(routes)
}

#[cfg(feature = "interop-test")]
fn append_ipv4_host_route(routes: &VpnRouteAssignment, address: Ipv4Addr) -> Result<()> {
    routes
        .Ipv4InclusionRoutes()?
        .Append(&VpnRoute::CreateVpnRoute(
            &HostName::CreateHostName(&address.to_string().into())?,
            32,
        )?)
}

fn vpn_client_addresses(
    settings: &WindowsNetworkSettings,
    ipv6: bool,
) -> Result<(IVectorView<HostName>, Option<IVectorView<HostName>>)> {
    let ipv4 = IVectorView::from(vec![Some(HostName::CreateHostName(
        &settings.ipv4_address().to_string().into(),
    )?)]);
    let ipv6 = if ipv6 {
        Some(IVectorView::from(vec![Some(HostName::CreateHostName(
            &settings.ipv6_address().to_string().into(),
        )?)]))
    } else {
        None
    };
    Ok((ipv4, ipv6))
}

fn vpn_dns_assignment(
    settings: &WindowsNetworkSettings,
    ipv6: bool,
    capture_only_test_destinations: bool,
) -> Result<VpnDomainNameAssignment> {
    let assignment = VpnDomainNameAssignment::new()?;
    if capture_only_test_destinations {
        return Ok(assignment);
    }
    let mut dns_servers = vec![Some(HostName::CreateHostName(
        &settings.dns_ipv4_address().to_string().into(),
    )?)];
    if ipv6 {
        dns_servers.push(Some(HostName::CreateHostName(
            &settings.dns_ipv6_address().to_string().into(),
        )?));
    }
    let dns_servers = IVectorView::from(dns_servers);
    let proxy_servers = IVectorView::from(Vec::<Option<HostName>>::new());
    let info = VpnDomainNameInfo::CreateVpnDomainNameInfo(
        &".".into(),
        VpnDomainNameType::Suffix,
        &dns_servers,
        &proxy_servers,
    )?;
    assignment.DomainNameList()?.Append(&info)?;
    Ok(assignment)
}

fn com_boundary<T>(operation: impl FnOnce() -> Result<T>) -> Result<T> {
    catch_unwind(AssertUnwindSafe(operation)).unwrap_or_else(|_| {
        log("panic contained at Windows COM boundary");
        Err(Error::new(E_FAIL, "Windows VPN provider panicked"))
    })
}

fn read_buffer(buffer: &Buffer) -> Result<Vec<u8>> {
    let length = buffer.Length()? as usize;
    if length == 0 {
        return Ok(Vec::new());
    }
    let access: IBufferByteAccess = buffer.cast()?;
    let pointer = unsafe { access.Buffer()? };
    if pointer.is_null() {
        return Err(Error::new(E_FAIL, "buffer returned a null pointer"));
    }
    Ok(unsafe { slice::from_raw_parts(pointer, length) }.to_vec())
}

fn write_buffer(buffer: &Buffer, bytes: &[u8]) -> Result<()> {
    if bytes.is_empty() {
        return buffer.SetLength(0);
    }
    if bytes.len() > buffer.Capacity()? as usize {
        return Err(Error::from_hresult(E_BOUNDS));
    }
    let access: IBufferByteAccess = buffer.cast()?;
    let pointer = unsafe { access.Buffer()? };
    if pointer.is_null() {
        return Err(Error::new(E_FAIL, "buffer returned a null pointer"));
    }
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), pointer, bytes.len()) };
    buffer.SetLength(bytes.len() as u32)
}

fn launch_session_host() -> Result<()> {
    FullTrustProcessLauncher::LaunchFullTrustProcessForCurrentAppAsync()?.join()
}

fn local_folder() -> Result<PathBuf> {
    Ok(PathBuf::from(
        ApplicationData::Current()?
            .LocalFolder()?
            .Path()?
            .to_os_string(),
    ))
}

fn windows_error(error: impl std::fmt::Display) -> Error {
    Error::new(E_FAIL, error.to_string())
}

fn log(message: &str) {
    if let Ok(path) = local_folder() {
        log::append(&path, "provider", message);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows::host::enter_test_winrt;

    #[test]
    fn only_missing_or_explicitly_down_interfaces_get_short_confirmation() {
        use windows::Win32::NetworkManagement::Ndis::{
            IfOperStatusDormant, IfOperStatusTesting, IfOperStatusUnknown,
        };
        for status in [
            IfOperStatusUp,
            IfOperStatusUnknown,
            IfOperStatusDormant,
            IfOperStatusTesting,
        ] {
            assert!(!LinkLoss::definite(Some(status)));
        }
        assert!(LinkLoss::definite(None));
        for status in [
            IfOperStatusDown,
            IfOperStatusNotPresent,
            IfOperStatusLowerLayerDown,
        ] {
            assert!(LinkLoss::definite(Some(status)));
        }
    }

    #[test]
    fn link_confirmation_yields_to_a_new_generation_stop_or_failure() {
        let signal = FailClosedSignal {
            armed: AtomicBool::new(true),
            requested: AtomicU8::new(NO_REQUEST),
            network_generation: AtomicU64::new(3),
            phase: AtomicU8::new(FAIL_CLOSED_IDLE),
            worker: OnceLock::new(),
        };
        assert!(!signal.checking(2));
        assert!(signal.checking(3));
        signal.phase.store(FAIL_CLOSED_CANCELLED, Ordering::Release);
        assert!(!signal.checking(3));
        signal.phase.store(FAIL_CLOSED_IDLE, Ordering::Release);
        signal.requested.store(SESSION_FAILURE, Ordering::Release);
        assert!(!signal.checking(3));
    }

    #[test]
    fn link_loss_needs_the_same_backup_across_the_confirmation_interval() {
        let mut loss = LinkLoss::default();
        let route = crate::egress::Route {
            interface: format!("{:?}", GUID::from_u128(3)),
            index: 3,
            address: "192.0.2.3".parse().unwrap(),
            prefix: 0,
            gateway: None,
            metric: 20,
        };
        let start = Instant::now();
        let end = start + CONFIRM_LINK_LOSS;
        assert_eq!(loss.observe(start, None), None);
        assert_eq!(loss.observe(start, Some(route.clone())), Some(end));
        let midway = start + CONFIRM_LINK_LOSS / 2;
        assert_eq!(loss.observe(midway, Some(route.clone())), Some(end));
        assert_eq!(loss.observe(end, Some(route.clone())), Some(end));

        let replacement = crate::egress::Route {
            index: 4,
            ..route.clone()
        };
        assert!(loss.observe(end, Some(replacement)).unwrap() > end);
        assert_eq!(loss.observe(end, None), None);
        assert!(loss.observe(end, Some(route)).unwrap() > end);
    }

    #[test]
    fn cross_adapter_approval_needs_a_round_trip_after_each_withdrawal() {
        let proof = TransportProof::new(true);
        assert!(!proof.acknowledge(false).unwrap());
        assert!(proof.acknowledge(true).is_err());
        proof.echoed();
        assert!(!proof.acknowledge(false).unwrap());
        assert!(proof.acknowledge(true).unwrap());
        assert!(proof.acknowledge(true).unwrap());
        assert!(!proof.acknowledge(false).unwrap());
        assert!(proof.acknowledge(true).is_err());
        proof.echoed();
        assert!(proof.acknowledge(true).unwrap());
    }

    fn vpn_routes(
        ipv6: bool,
        policy: &WindowsVpnPolicy,
        physical: &PhysicalNetwork,
    ) -> Result<VpnRouteAssignment> {
        let settings = serde_json::from_str(
            r#"{"ipv4Address":"198.18.0.2","ipv6Address":"fd00::2","dnsIpv4Address":"198.18.0.1","dnsIpv6Address":"fd00::1"}"#,
        )
        .unwrap();
        let mut plan = RoutePlan::configured(&Default::default(), ipv6, policy, &settings)?;
        plan.set_local(local_inclusion_routes(ipv6, policy, physical)?)?;
        plan.assignment(physical)
    }

    #[test]
    fn transport_activity_is_rate_limited_per_session() {
        let activity = TransportActivity {
            epoch: Instant::now(),
            next_ms: AtomicU64::new(0),
            sent: AtomicU64::new(0),
        };
        assert!(activity.claim(0));
        assert!(!activity.claim(0));
        assert!(!activity.claim(TRANSPORT_ACTIVITY_INTERVAL_MS - 1));
        assert!(activity.claim(TRANSPORT_ACTIVITY_INTERVAL_MS));
        assert!(!activity.claim(TRANSPORT_ACTIVITY_INTERVAL_MS));
    }

    #[test]
    fn winrt_factories_survive_separate_provider_threads() {
        // Leave no test thread holding the MTA between these factory calls.
        for _ in 0..2 {
            thread::spawn(|| {
                let _winrt = enter_test_winrt();
                let name = HostName::CreateHostName(&"192.0.2.1".into()).unwrap();
                assert_eq!(name.DisplayName().unwrap(), "192.0.2.1");
            })
            .join()
            .unwrap();
        }
    }

    fn physical_network(
        ipv4: Option<(Ipv4Addr, u8)>,
        ipv6: Option<(Ipv6Addr, u8)>,
    ) -> PhysicalNetwork {
        physical_network_with_subnets(
            &ipv4.into_iter().collect::<Vec<_>>(),
            &ipv6.into_iter().collect::<Vec<_>>(),
        )
    }

    fn physical_network_with_subnets(
        ipv4: &[(Ipv4Addr, u8)],
        ipv6: &[(Ipv6Addr, u8)],
    ) -> PhysicalNetwork {
        let mut addresses = AdapterAddresses::default();
        for &(address, prefix) in ipv4 {
            addresses.record(IpAddr::V4(address), prefix);
        }
        for &(address, prefix) in ipv6 {
            addresses.record(IpAddr::V6(address), prefix);
        }
        addresses.normalize();
        let ipv4 = addresses.ipv4.first().copied();
        let ipv6 = addresses.ipv6.first().copied();
        PhysicalNetwork {
            adapter_id: GUID::from_u128(0),
            identity: NetworkIdentity {
                profile_name: String::new(),
                network_names: Vec::new(),
            },
            ipv4: ipv4.map(|(address, _)| address),
            ipv6: ipv6.map(|(address, _)| address),
            ipv4_prefix: ipv4.map(|(_, prefix)| prefix),
            ipv6_prefix: ipv6.map(|(_, prefix)| prefix),
            ipv4_subnets: addresses.ipv4_subnets,
            ipv6_subnets: addresses.ipv6_subnets,
            ipv4_index: None,
            ipv6_index: None,
            #[cfg(feature = "interop-test")]
            test_ipv4_egress: None,
        }
    }

    #[test]
    fn adapter_name_matches_winrt_network_adapter_id() {
        let id = GUID::from_u128(0xc2afe445_9ed9_423d_8c29_6b2cd49691d2);
        assert!(adapter_name_matches(
            "{C2AFE445-9ED9-423D-8C29-6B2CD49691D2}",
            id
        ));
        assert!(!adapter_name_matches(
            "{00000000-0000-0000-0000-000000000000}",
            id
        ));
    }

    #[test]
    fn network_identity_is_exact_and_order_independent() {
        let mut names = vec!["network-b".to_owned(), "network-a".to_owned()];
        names.sort_unstable();
        let first = NetworkIdentity {
            profile_name: "Ethernet".to_owned(),
            network_names: names,
        };
        let same = NetworkIdentity {
            profile_name: "Ethernet".to_owned(),
            network_names: vec!["network-a".to_owned(), "network-b".to_owned()],
        };
        let other = NetworkIdentity {
            profile_name: "Wi-Fi".to_owned(),
            network_names: same.network_names.clone(),
        };
        assert_eq!(first, same);
        assert_ne!(first, other);
    }

    #[test]
    fn adapter_subnets_normalize_and_deduplicate_addresses() {
        let mut addresses = AdapterAddresses::default();
        for (address, prefix) in [
            (IpAddr::V4(Ipv4Addr::new(198, 51, 100, 129)), 24),
            (IpAddr::V4(Ipv4Addr::new(198, 51, 100, 200)), 24),
            (IpAddr::V4(Ipv4Addr::new(198, 51, 100, 200)), 25),
            (IpAddr::V6("2001:db8:1::2".parse().unwrap()), 64),
            (IpAddr::V6("2001:db8:1::3".parse().unwrap()), 64),
            (IpAddr::V6("2001:db8:2::2".parse().unwrap()), 64),
        ] {
            addresses.record(address, prefix);
        }
        addresses.normalize();

        assert_eq!(
            addresses
                .ipv4_subnets
                .iter()
                .chain(&addresses.ipv6_subnets)
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            [
                "198.51.100.0/24",
                "198.51.100.128/25",
                "2001:db8:1::/64",
                "2001:db8:2::/64",
            ]
        );
    }

    #[test]
    fn socket_addresses_preserve_network_order() {
        let mut ipv4 = SOCKADDR_IN::default();
        ipv4.sin_family = AF_INET;
        ipv4.sin_addr.S_un.S_un_b = windows::Win32::Networking::WinSock::IN_ADDR_0_0 {
            s_b1: 198,
            s_b2: 51,
            s_b3: 100,
            s_b4: 2,
        };
        assert_eq!(
            socket_address_ip(SOCKET_ADDRESS {
                lpSockaddr: std::ptr::from_mut(&mut ipv4).cast(),
                iSockaddrLength: size_of::<SOCKADDR_IN>() as i32,
            }),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)))
        );

        let expected: Ipv6Addr = "fe80::2".parse().unwrap();
        let mut ipv6 = SOCKADDR_IN6::default();
        ipv6.sin6_family = AF_INET6;
        ipv6.sin6_addr.u.Byte = expected.octets();
        assert_eq!(
            socket_address_ip(SOCKET_ADDRESS {
                lpSockaddr: std::ptr::from_mut(&mut ipv6).cast(),
                iSockaddrLength: size_of::<SOCKADDR_IN6>() as i32,
            }),
            Some(IpAddr::V6(expected))
        );
    }

    #[test]
    fn adapter_network_retains_link_local_subnets_but_not_sources() {
        let mut addresses = AdapterAddresses::default();
        for (address, prefix) in [
            (IpAddr::V4(Ipv4Addr::new(169, 254, 10, 2)), 16),
            (IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)), 24),
            (IpAddr::V6("fe80::2".parse().unwrap()), 64),
            (IpAddr::V6("2001:db8::2".parse().unwrap()), 64),
        ] {
            addresses.record(address, prefix);
        }
        addresses.normalize();

        assert_eq!(addresses.ipv4, vec![(Ipv4Addr::new(198, 51, 100, 2), 24)]);
        assert_eq!(addresses.ipv6, vec![("2001:db8::2".parse().unwrap(), 64)]);
        assert_eq!(
            addresses
                .ipv4_subnets
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["169.254.0.0/16", "198.51.100.0/24"]
        );
        assert_eq!(
            addresses
                .ipv6_subnets
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["2001:db8::/64", "fe80::/64"]
        );
    }

    #[cfg(feature = "interop-test")]
    #[test]
    fn test_ipv4_egress_requires_unique_live_on_link_source() {
        let source = Ipv4Addr::new(172, 30, 192, 1);
        let mut properties = AdapterProperties {
            indices: InterfaceIndices {
                ipv4: NonZeroU32::new(33),
                ipv6: None,
            },
            addresses: AdapterAddresses {
                ipv4: vec![(source, 20)],
                ..Default::default()
            },
            status: IfOperStatusUp,
        };
        let destinations = [
            Ipv4Addr::new(172, 30, 194, 2),
            Ipv4Addr::new(172, 30, 194, 3),
        ];
        let (binding, prefix) =
            TestIpv4Network::source_binding(&properties, &destinations).unwrap();
        assert_eq!(
            (binding.source, binding.interface_index, prefix),
            (source, 33, 20)
        );
        for address in [
            source,
            Ipv4Addr::new(172, 30, 192, 0),
            Ipv4Addr::new(172, 30, 207, 255),
            Ipv4Addr::new(172, 30, 208, 1),
        ] {
            assert!(TestIpv4Network::source_binding(&properties, &[address]).is_err());
        }
        properties
            .addresses
            .ipv4
            .push((Ipv4Addr::new(172, 30, 192, 9), 20));
        assert!(TestIpv4Network::source_binding(&properties, &destinations).is_err());
        properties.addresses.ipv4.pop();
        properties.status = IfOperStatusDown;
        assert!(TestIpv4Network::source_binding(&properties, &destinations).is_err());
    }

    #[cfg(feature = "interop-test")]
    #[test]
    fn provider_routes_include_only_exact_test_ipv4_destinations() {
        let _winrt = enter_test_winrt();
        let policy: WindowsVpnPolicy = serde_json::from_str(
            r#"{"alwaysOn":false,"allowLocalNetwork":false,"excludedCidrs":[]}"#,
        )
        .unwrap();
        let mut physical = physical_network(None, None);
        let destinations = vec![
            Ipv4Addr::new(172, 30, 194, 2),
            Ipv4Addr::new(172, 30, 194, 3),
        ];
        physical.test_ipv4_egress = Some(TestIpv4Network {
            adapter_id: GUID::from_u128(1),
            prefix: 20,
            binding: TestIpv4EgressBinding {
                binding: AddressBindingV4 {
                    source: Ipv4Addr::new(172, 30, 192, 1),
                    interface_index: 33,
                },
                destinations: destinations.clone(),
            },
            scoped_dns_address: None,
        });
        let routes = vpn_routes(false, &policy, &physical).unwrap();
        let ipv4 = routes.Ipv4InclusionRoutes().unwrap();
        assert_eq!(ipv4.Size().unwrap(), 4);
        for (index, address) in destinations.iter().enumerate() {
            let route = ipv4.GetAt(index as u32 + 2).unwrap();
            assert_eq!(
                route
                    .Address()
                    .unwrap()
                    .DisplayName()
                    .unwrap()
                    .to_string_lossy(),
                address.to_string()
            );
            assert_eq!(route.PrefixSize().unwrap(), 32);
        }
        assert_eq!(routes.Ipv4ExclusionRoutes().unwrap().Size().unwrap(), 0);

        // Fill the budget with two split defaults and two LAN routes per
        // subnet. The additional fixed test destinations must also fit.
        let subnets = crate::platform::capture_routes::MAX_ROUTES / 2 - 1;
        physical.ipv4_subnets = (0..subnets)
            .map(|n| {
                let address = Ipv4Addr::from(0x0a00_0000 + (n as u32) * 256);
                WindowsVpnCidr::from_address(address.into(), 24).unwrap()
            })
            .collect();
        assert!(vpn_routes(false, &policy, &physical).is_err());
    }

    #[cfg(feature = "interop-test")]
    #[test]
    fn provider_scoped_test_routes_omit_split_default_and_system_dns() {
        let _winrt = enter_test_winrt();
        let digest = "0123456789abcdef".repeat(4);
        let profile = WindowsProfileConfiguration::parse(&format!(
            r#"{{"version":4,"snapshotToken":"vole-session-v2:{digest}","ipv6":false,"networkSettings":{{"ipv4Address":"198.19.42.1","ipv6Address":"fd00:8::2","dnsIpv4Address":"198.19.42.53","dnsIpv6Address":"fd00:8::53"}},"policy":{{"alwaysOn":false,"allowLocalNetwork":false,"excludedCidrs":[],"testIpv4Egress":{{"adapterId":"c2afe445-9ed9-423d-8c29-6b2cd49691d2","destinations":["10.200.0.10","10.200.0.11","10.200.0.12"],"captureOnlyDestinations":true}}}}}}"#
        ))
        .unwrap();
        let dns = profile.network_settings().dns_ipv4_address();
        let destinations = profile
            .policy()
            .test_ipv4_egress()
            .unwrap()
            .destinations
            .clone();
        let mut physical = physical_network(Some((Ipv4Addr::new(192, 168, 1, 2), 24)), None);
        assert!(vpn_routes(false, profile.policy(), &physical).is_err());
        physical.test_ipv4_egress = Some(TestIpv4Network {
            adapter_id: GUID::from_u128(1),
            prefix: 20,
            binding: TestIpv4EgressBinding {
                binding: AddressBindingV4 {
                    source: Ipv4Addr::new(10, 200, 0, 1),
                    interface_index: 33,
                },
                destinations: destinations.clone(),
            },
            scoped_dns_address: Some(dns),
        });

        let tun = Config::parse_yaml(
            b"tun:\n  enable: true\n  mtu: 1400\n  auto-route: true\n  route-address: [192.0.2.0/24]\n",
        )
        .unwrap()
        .tun;
        let routes = RoutePlan::current(&tun, &profile, &physical)
            .unwrap()
            .assignment(&physical)
            .unwrap();
        let ipv4 = routes.Ipv4InclusionRoutes().unwrap();
        assert_eq!(ipv4.Size().unwrap(), 4);
        for (index, address) in destinations.iter().copied().chain([dns]).enumerate() {
            let route = ipv4.GetAt(index as u32).unwrap();
            assert_eq!(route.PrefixSize().unwrap(), 32);
            assert_eq!(
                route
                    .Address()
                    .unwrap()
                    .DisplayName()
                    .unwrap()
                    .to_string_lossy(),
                address.to_string()
            );
        }
        assert_eq!(routes.Ipv6InclusionRoutes().unwrap().Size().unwrap(), 0);
        assert_eq!(routes.Ipv4ExclusionRoutes().unwrap().Size().unwrap(), 0);
        let dns_assignment = vpn_dns_assignment(
            profile.network_settings(),
            false,
            profile.policy().captures_only_test_destinations(),
        )
        .unwrap();
        assert_eq!(dns_assignment.DomainNameList().unwrap().Size().unwrap(), 0);

        let mut policy = serde_json::to_value(profile.policy()).unwrap();
        policy["testIpv4Egress"]["tunCaptureAliases"] =
            serde_json::json!(["198.19.254.4", "198.19.254.5"]);
        let capture_policy: WindowsVpnPolicy = serde_json::from_value(policy).unwrap();
        assert!(capture_policy.captures_only_test_destinations());
        let routes = vpn_routes(false, &capture_policy, &physical).unwrap();
        let ipv4 = routes.Ipv4InclusionRoutes().unwrap();
        let aliases = [
            Ipv4Addr::new(198, 19, 254, 4),
            Ipv4Addr::new(198, 19, 254, 5),
        ];
        assert_eq!(ipv4.Size().unwrap(), 6);
        assert_eq!(routes.Ipv6InclusionRoutes().unwrap().Size().unwrap(), 0);
        assert_eq!(routes.Ipv4ExclusionRoutes().unwrap().Size().unwrap(), 0);
        for (index, expected) in destinations
            .iter()
            .copied()
            .chain([dns])
            .chain(aliases)
            .enumerate()
        {
            let route = ipv4.GetAt(index as u32).unwrap();
            assert_eq!(route.PrefixSize().unwrap(), 32);
            assert_eq!(
                route
                    .Address()
                    .unwrap()
                    .DisplayName()
                    .unwrap()
                    .to_string_lossy(),
                expected.to_string()
            );
        }
        assert_eq!(
            physical
                .packet_binding()
                .test_ipv4_egress
                .unwrap()
                .destinations,
            destinations
        );
        for duplicate in [destinations[0], aliases[0]] {
            physical
                .test_ipv4_egress
                .as_mut()
                .unwrap()
                .scoped_dns_address = Some(duplicate);
            assert!(vpn_routes(false, &capture_policy, &physical).is_err());
        }
        let test = physical.test_ipv4_egress.as_mut().unwrap();
        test.scoped_dns_address = Some(dns);
        test.binding.destinations.truncate(1);
        assert!(vpn_routes(false, &capture_policy, &physical).is_err());
    }

    #[test]
    fn provider_assignments_use_profile_addresses() {
        let _winrt = enter_test_winrt();
        let digest = "0123456789abcdef".repeat(4);
        let profile = WindowsProfileConfiguration::parse(&format!(
            r#"{{"version":4,"snapshotToken":"vole-session-v2:{digest}","ipv6":true,"networkSettings":{{"ipv4Address":"192.168.8.1","ipv6Address":"fd00:8::2","dnsIpv4Address":"223.5.5.5","dnsIpv6Address":"2400:3200::1"}},"policy":{{"alwaysOn":false,"allowLocalNetwork":true,"excludedCidrs":[]}}}}"#
        ))
        .unwrap();

        let routes = vpn_routes(
            profile.ipv6_enabled(),
            profile.policy(),
            &physical_network(None, None),
        )
        .unwrap();
        assert_eq!(routes.Ipv4InclusionRoutes().unwrap().Size().unwrap(), 2);
        assert_eq!(routes.Ipv6InclusionRoutes().unwrap().Size().unwrap(), 2);

        let (ipv4, ipv6) =
            vpn_client_addresses(profile.network_settings(), profile.ipv6_enabled()).unwrap();
        assert_eq!(ipv4.GetAt(0).unwrap().DisplayName().unwrap(), "192.168.8.1");
        assert_eq!(
            ipv6.unwrap().GetAt(0).unwrap().DisplayName().unwrap(),
            "fd00:8::2"
        );

        let dns =
            vpn_dns_assignment(profile.network_settings(), profile.ipv6_enabled(), false).unwrap();
        let info = dns.DomainNameList().unwrap().GetAt(0).unwrap();
        let servers = info.DnsServers().unwrap();
        assert_eq!(
            servers.GetAt(0).unwrap().DisplayName().unwrap(),
            "223.5.5.5"
        );
        assert_eq!(
            servers.GetAt(1).unwrap().DisplayName().unwrap(),
            "2400:3200::1"
        );
    }

    #[test]
    fn provider_routes_apply_narrow_auto_routes_and_retain_host_exclusions() {
        let _winrt = enter_test_winrt();
        let digest = "0123456789abcdef".repeat(4);
        let profile = WindowsProfileConfiguration::parse(&format!(
            r#"{{"version":4,"snapshotToken":"vole-session-v2:{digest}","ipv6":false,"networkSettings":{{"ipv4Address":"198.18.0.2","ipv6Address":"fd00::2","dnsIpv4Address":"198.18.0.1","dnsIpv6Address":"fd00::1"}},"policy":{{"alwaysOn":false,"allowLocalNetwork":true,"excludedCidrs":["203.0.113.64/26"]}}}}"#
        ))
        .unwrap();
        let config = Config::parse_yaml(
            b"tun:\n  enable: true\n  mtu: 1400\n  auto-route: true\n  route-address: [203.0.113.0/24]\n  route-exclude-address: [203.0.113.128/25]\n",
        )
        .unwrap();
        let physical = physical_network(None, None);
        let plan = RoutePlan::current(&config.tun, &profile, &physical).unwrap();
        let routes = plan.assignment(&physical).unwrap();
        assert!(routes.ExcludeLocalSubnets().unwrap());
        assert_eq!(routes.Ipv6InclusionRoutes().unwrap().Size().unwrap(), 0);
        let ipv4 = routes.Ipv4InclusionRoutes().unwrap();
        assert_eq!(ipv4.Size().unwrap(), 2);
        let capture = ipv4.GetAt(0).unwrap();
        assert_eq!(
            capture.Address().unwrap().DisplayName().unwrap(),
            "203.0.113.0"
        );
        assert_eq!(capture.PrefixSize().unwrap(), 26);
        let dns = ipv4.GetAt(1).unwrap();
        assert_eq!(dns.Address().unwrap().DisplayName().unwrap(), "198.18.0.1");
        assert_eq!(dns.PrefixSize().unwrap(), 32);
        let bypass = routes.Ipv4ExclusionRoutes().unwrap();
        assert_eq!(bypass.Size().unwrap(), 1);
        let host = bypass.GetAt(0).unwrap();
        assert_eq!(
            host.Address().unwrap().DisplayName().unwrap(),
            "203.0.113.64"
        );
        assert_eq!(host.PrefixSize().unwrap(), 26);
    }

    #[test]
    fn provider_routes_apply_global_vpn_policy() {
        let _winrt = enter_test_winrt();
        let digest = "0123456789abcdef".repeat(4);
        let profile = WindowsProfileConfiguration::parse(&format!(
            r#"{{"version":4,"snapshotToken":"vole-session-v2:{digest}","ipv6":true,"networkSettings":{{"ipv4Address":"192.168.8.1","ipv6Address":"fd00:8::2","dnsIpv4Address":"223.5.5.5","dnsIpv6Address":"2400:3200::1"}},"policy":{{"alwaysOn":true,"allowLocalNetwork":false,"excludedCidrs":["192.0.2.0/24","2001:db8::/64"]}}}}"#
        ))
        .unwrap();

        let routes = vpn_routes(
            profile.ipv6_enabled(),
            profile.policy(),
            &physical_network(
                Some((Ipv4Addr::new(198, 51, 100, 129), 24)),
                Some(("2001:db8:1::2".parse().unwrap(), 64)),
            ),
        )
        .unwrap();
        assert!(!routes.ExcludeLocalSubnets().unwrap());
        let ipv4_inclusions = routes.Ipv4InclusionRoutes().unwrap();
        assert_eq!(ipv4_inclusions.Size().unwrap(), 4);
        assert_eq!(
            ipv4_inclusions
                .GetAt(2)
                .unwrap()
                .Address()
                .unwrap()
                .DisplayName()
                .unwrap(),
            "198.51.100.0"
        );
        assert_eq!(ipv4_inclusions.GetAt(2).unwrap().PrefixSize().unwrap(), 25);
        assert_eq!(
            ipv4_inclusions
                .GetAt(3)
                .unwrap()
                .Address()
                .unwrap()
                .DisplayName()
                .unwrap(),
            "198.51.100.128"
        );
        let ipv6_inclusions = routes.Ipv6InclusionRoutes().unwrap();
        assert_eq!(ipv6_inclusions.Size().unwrap(), 4);
        assert_eq!(
            ipv6_inclusions
                .GetAt(2)
                .unwrap()
                .Address()
                .unwrap()
                .DisplayName()
                .unwrap(),
            "2001:db8:1::"
        );
        assert_eq!(ipv6_inclusions.GetAt(2).unwrap().PrefixSize().unwrap(), 65);
        assert_eq!(
            ipv6_inclusions
                .GetAt(3)
                .unwrap()
                .Address()
                .unwrap()
                .DisplayName()
                .unwrap(),
            "2001:db8:1:0:8000::"
        );
        let ipv4 = routes.Ipv4ExclusionRoutes().unwrap().GetAt(0).unwrap();
        assert_eq!(ipv4.Address().unwrap().DisplayName().unwrap(), "192.0.2.0");
        assert_eq!(ipv4.PrefixSize().unwrap(), 24);
        let ipv6 = routes.Ipv6ExclusionRoutes().unwrap().GetAt(0).unwrap();
        assert_eq!(ipv6.Address().unwrap().DisplayName().unwrap(), "2001:db8::");
        assert_eq!(ipv6.PrefixSize().unwrap(), 64);
    }

    #[test]
    fn provider_routes_cover_every_physical_subnet() {
        let _winrt = enter_test_winrt();
        let digest = "0123456789abcdef".repeat(4);
        let profile = WindowsProfileConfiguration::parse(&format!(
            r#"{{"version":4,"snapshotToken":"vole-session-v2:{digest}","ipv6":true,"networkSettings":{{"ipv4Address":"192.168.8.1","ipv6Address":"fd00:8::2","dnsIpv4Address":"223.5.5.5","dnsIpv6Address":"2400:3200::1"}},"policy":{{"alwaysOn":false,"allowLocalNetwork":false,"excludedCidrs":[]}}}}"#
        ))
        .unwrap();
        let physical = physical_network_with_subnets(
            &[
                (Ipv4Addr::new(169, 254, 10, 2), 16),
                (Ipv4Addr::new(198, 51, 100, 129), 24),
                (Ipv4Addr::new(198, 51, 100, 200), 24),
                (Ipv4Addr::new(203, 0, 113, 129), 24),
            ],
            &[
                ("fe80::2".parse().unwrap(), 64),
                ("2001:db8:1::2".parse().unwrap(), 64),
                ("2001:db8:1::3".parse().unwrap(), 64),
                ("2001:db8:2::2".parse().unwrap(), 64),
            ],
        );

        let routes = vpn_routes(profile.ipv6_enabled(), profile.policy(), &physical).unwrap();
        let ipv4 = routes.Ipv4InclusionRoutes().unwrap();
        assert_eq!(ipv4.Size().unwrap(), 8);
        assert_eq!(
            ipv4.GetAt(2)
                .unwrap()
                .Address()
                .unwrap()
                .DisplayName()
                .unwrap(),
            "169.254.0.0"
        );
        assert_eq!(
            ipv4.GetAt(6)
                .unwrap()
                .Address()
                .unwrap()
                .DisplayName()
                .unwrap(),
            "203.0.113.0"
        );
        let ipv6 = routes.Ipv6InclusionRoutes().unwrap();
        assert_eq!(ipv6.Size().unwrap(), 8);
        assert_eq!(
            ipv6.GetAt(4)
                .unwrap()
                .Address()
                .unwrap()
                .DisplayName()
                .unwrap(),
            "2001:db8:2::"
        );
        assert_eq!(
            ipv6.GetAt(6)
                .unwrap()
                .Address()
                .unwrap()
                .DisplayName()
                .unwrap(),
            "fe80::"
        );
    }

    #[test]
    fn provider_local_routes_subtract_explicit_exclusions() {
        let _winrt = enter_test_winrt();
        let digest = "0123456789abcdef".repeat(4);
        let profile = WindowsProfileConfiguration::parse(&format!(
            r#"{{"version":4,"snapshotToken":"vole-session-v2:{digest}","ipv6":true,"networkSettings":{{"ipv4Address":"192.168.8.1","ipv6Address":"fd00:8::2","dnsIpv4Address":"223.5.5.5","dnsIpv6Address":"2400:3200::1"}},"policy":{{"alwaysOn":false,"allowLocalNetwork":false,"excludedCidrs":["198.51.100.0/25","198.51.100.192/26","2001:db8:1::/65","2001:db8:1:0:c000::/66"]}}}}"#
        ))
        .unwrap();
        let physical = physical_network(
            Some((Ipv4Addr::new(198, 51, 100, 129), 24)),
            Some(("2001:db8:1::2".parse().unwrap(), 64)),
        );

        let local =
            local_inclusion_routes(profile.ipv6_enabled(), profile.policy(), &physical).unwrap();
        assert_eq!(
            local.iter().map(ToString::to_string).collect::<Vec<_>>(),
            ["198.51.100.128/26", "2001:db8:1:0:8000::/66"]
        );
        assert!(local.iter().all(|route| {
            profile
                .policy()
                .excluded_cidrs()
                .iter()
                .all(|excluded| !route.overlaps(excluded))
        }));

        let routes = vpn_routes(profile.ipv6_enabled(), profile.policy(), &physical).unwrap();
        let ipv4 = routes.Ipv4InclusionRoutes().unwrap();
        assert_eq!(ipv4.Size().unwrap(), 3);
        assert_eq!(
            ipv4.GetAt(2)
                .unwrap()
                .Address()
                .unwrap()
                .DisplayName()
                .unwrap(),
            "198.51.100.128"
        );
        assert_eq!(ipv4.GetAt(2).unwrap().PrefixSize().unwrap(), 26);
        let ipv6 = routes.Ipv6InclusionRoutes().unwrap();
        assert_eq!(ipv6.Size().unwrap(), 3);
        assert_eq!(
            ipv6.GetAt(2)
                .unwrap()
                .Address()
                .unwrap()
                .DisplayName()
                .unwrap(),
            "2001:db8:1:0:8000::"
        );
        assert_eq!(ipv6.GetAt(2).unwrap().PrefixSize().unwrap(), 66);
    }

    #[test]
    fn provider_omits_ipv6_assignments_when_disabled() {
        let _winrt = enter_test_winrt();
        let digest = "0123456789abcdef".repeat(4);
        let profile = WindowsProfileConfiguration::parse(&format!(
            r#"{{"version":4,"snapshotToken":"vole-session-v2:{digest}","ipv6":false,"networkSettings":{{"ipv4Address":"192.168.8.1","ipv6Address":"fd00:8::2","dnsIpv4Address":"223.5.5.5","dnsIpv6Address":"2400:3200::1"}},"policy":{{"alwaysOn":false,"allowLocalNetwork":true,"excludedCidrs":[]}}}}"#
        ))
        .unwrap();

        let routes = vpn_routes(
            profile.ipv6_enabled(),
            profile.policy(),
            &physical_network(None, None),
        )
        .unwrap();
        assert_eq!(routes.Ipv4InclusionRoutes().unwrap().Size().unwrap(), 2);
        assert_eq!(routes.Ipv6InclusionRoutes().unwrap().Size().unwrap(), 0);

        let (ipv4, ipv6) =
            vpn_client_addresses(profile.network_settings(), profile.ipv6_enabled()).unwrap();
        assert_eq!(ipv4.Size().unwrap(), 1);
        assert!(ipv6.is_none());

        let dns =
            vpn_dns_assignment(profile.network_settings(), profile.ipv6_enabled(), false).unwrap();
        let servers = dns
            .DomainNameList()
            .unwrap()
            .GetAt(0)
            .unwrap()
            .DnsServers()
            .unwrap();
        assert_eq!(servers.Size().unwrap(), 1);
        assert_eq!(
            servers.GetAt(0).unwrap().DisplayName().unwrap(),
            "223.5.5.5"
        );
    }

    #[test]
    fn provider_applies_snapshot_runtime_overrides() {
        use crate::config::live_update::{
            ControllerRuntimeOverrides, RuntimeOverrides, TunRuntimeOverrides,
        };

        let overrides = RuntimeOverrides {
            ipv6: Some(false),
            tun: Some(TunRuntimeOverrides {
                enable: Some(true),
                file_descriptor: Some(0),
                mtu: Some(1400),
                auto_route: Some(true),
                auto_detect_interface: Some(true),
                ..TunRuntimeOverrides::default()
            }),
            controller: Some(ControllerRuntimeOverrides {
                http: Some("127.0.0.1:0".into()),
                tls: Some(String::new()),
                unix: Some(String::new()),
                secret: Some(zeroize::Zeroizing::new("secret".into())),
                routing_mark: None,
            }),
            ..RuntimeOverrides::default()
        };
        let config = parse_provider_config_parts(
            "mode: rule\nipv6: true\nexternal-controller-tls: 127.0.0.1:9443\nexternal-controller-unix: /tmp/stale.sock\ntun:\n  enable: false\n  file-descriptor: 9\n  auto-route: false\n  auto-detect-interface: false\nrules:\n  - MATCH,DIRECT\n",
            Some(&overrides),
        )
        .unwrap();
        assert!(!config.ipv6);
        assert!(config.tun.enable);
        assert_eq!(config.tun.file_descriptor, 0);
        assert!(config.tun.auto_route);
        assert!(config.tun.auto_detect_interface);
        let controller = config.external_controller.as_ref().unwrap();
        assert!(controller.tls_listen.is_none());
        assert!(controller.unix_path.is_none());
        assert_eq!(validate_packet_channel_config(&config.tun).unwrap(), 1400);
    }

    #[test]
    fn panic_is_contained_at_the_com_boundary() {
        // The panic handler logs through ApplicationData::Current.
        let _winrt = enter_test_winrt();
        let error = com_boundary(|| -> Result<()> { panic!("test panic") }).unwrap_err();
        assert_eq!(error.code(), E_FAIL);
    }
}
