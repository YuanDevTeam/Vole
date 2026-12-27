//! Every authenticated, online dynamic session may hand over once. A new
//! Provider must authenticate again. A file alone never authorizes a restart.
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tokio::{
    sync::Notify,
    time::{Instant, sleep, timeout_at},
};
use windows::{
    Networking::{
        Connectivity::{NetworkInformation, NetworkStatusChangedEventHandler},
        Vpn::{
            VpnManagementAgent, VpnManagementConnectionStatus as Status, VpnManagementErrorStatus,
        },
    },
    Win32::{
        Foundation::{ERROR_SHARING_VIOLATION, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT},
        System::Threading::{
            GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
            PROCESS_SYNCHRONIZE, WaitForSingleObject,
        },
    },
    core::{GUID, Interface as _, Owned},
};

use super::super::{
    log,
    shared_packet_queue::DisconnectReceipt,
    snapshot::{read_regular_file, session_directory},
};
use super::{WindowsProfileConfiguration, display_error, package_environment, select_profile};
use crate::egress::Route;
use crate::windows_network::{self, Monitor};

const RECORD: &str = "vole/windows/network-intent.json";
const GUARD: &str = "vole/windows/network-intent.lock";
const CONNECTING: &str = "vole/windows/network-activation.lock";
const TIMEOUT: Duration = Duration::from_secs(10);
const STOP_RECHECK: Duration = Duration::from_millis(100);
const SLEEP_JUMP_THRESHOLD: Duration = Duration::from_secs(2);
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// Tracks active wait budget so a system S3/Hibernate sleep jump does not instantly
/// expire a short teardown/disconnect wait before Windows finishes resuming.
struct ActiveBudget {
    remaining: Duration,
    hard_deadline: Option<Instant>,
}

impl ActiveBudget {
    fn new(limit: Duration) -> Self {
        Self {
            remaining: limit,
            hard_deadline: single_attempt_probe().then(|| Instant::now() + limit),
        }
    }

    fn exhausted(&self) -> bool {
        self.remaining.is_zero()
            || self
                .hard_deadline
                .is_some_and(|deadline| Instant::now() >= deadline)
    }

    fn next_step(&self, cap: Duration) -> Duration {
        let step = self.remaining.min(cap);
        match self.hard_deadline {
            Some(deadline) => step.min(deadline.saturating_duration_since(Instant::now())),
            None => step,
        }
    }

    fn charge(&mut self, started: Instant, max_active_step: Duration) {
        let elapsed = started.elapsed();
        let charged = if self.hard_deadline.is_none() && elapsed > SLEEP_JUMP_THRESHOLD {
            // An OS sleep/hibernate jump occurred during a bounded wait; charge only
            // one active polling slice so recovery retains its grace window after wake.
            max_active_step
        } else {
            elapsed
        };
        self.remaining = self.remaining.saturating_sub(charged);
    }

    fn charge_elapsed(&mut self, started: Instant) {
        self.remaining = self.remaining.saturating_sub(started.elapsed());
    }

    fn op_deadline(&self, floor: Duration) -> Instant {
        let candidate = Instant::now() + self.remaining.max(floor);
        match self.hard_deadline {
            Some(deadline) => deadline.min(candidate),
            None => candidate,
        }
    }
}

fn orderly_exit(code: u32, confirmed: bool) -> bool {
    // CoreApplication::Exit can terminate the AppContainer with code 1.
    // Neither exit code alone proves that Disconnect completed successfully.
    confirmed && matches!(code, 0 | 1)
}

fn single_attempt_probe() -> bool {
    cfg!(feature = "interop-test") && option_env!("VOLE_UWP_VERIFY_REBUILD") == Some("1")
}

// An outstanding Connect can still cause Windows to launch a new Host after
// Stop. A Host that observes this barrier must not overwrite that Stop as if
// it were a fresh request from Windows Settings. Kernel release covers a crash.
fn reserve_activation(root: &Path) -> io::Result<File> {
    const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;
    session_directory(root, false).map_err(io::Error::other)?;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_DELETE_ON_CLOSE)
        .open(root.join(CONNECTING))
}

#[derive(Debug, Serialize, Deserialize, Eq, PartialEq)]
enum Phase {
    Requested([u8; 32]),
    Online,
    Stopped,
}

fn requested(configuration: &WindowsProfileConfiguration) -> io::Result<Phase> {
    // Bind a foreground grant to the exact canonical profile without writing
    // the snapshot token or policy to the coordinator's state file.
    Ok(Phase::Requested(
        Sha256::digest(serde_json::to_vec(configuration)?).into(),
    ))
}

#[derive(Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Stamp {
    id: String,
    profile: String,
    phase: Phase,
}

impl Stamp {
    fn new(name: &str, phase: Phase) -> io::Result<Self> {
        Ok(Self {
            id: format!("{:?}", GUID::new().map_err(io::Error::other)?),
            profile: name.to_owned(),
            phase,
        })
    }

    fn read(root: &Path) -> io::Result<Option<Self>> {
        session_directory(root, false).map_err(io::Error::other)?;
        let path = root.join(RECORD);
        if !path.try_exists()? {
            return Ok(None);
        }
        let bytes = read_regular_file(&path, 4096).map_err(io::Error::other)?;
        Ok(Some(serde_json::from_slice(&bytes)?))
    }

    fn live(&self, root: &Path) -> bool {
        matches!(Self::read(root), Ok(Some(current)) if current == *self)
    }
}

// Serialize compare-and-replace with Start/Stop in other full-trust processes.
// Never hold this file across a WinRT call, an await, or a process wait.
struct Guard<'a> {
    root: &'a Path,
    _file: File,
}

impl<'a> Guard<'a> {
    fn acquire(root: &'a Path) -> io::Result<Self> {
        session_directory(root, false).map_err(io::Error::other)?;
        let path = root.join(GUARD);
        let deadline = std::time::Instant::now() + Duration::from_millis(250);
        loop {
            match OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .share_mode(0)
                .open(&path)
            {
                Ok(file) => return Ok(Self { root, _file: file }),
                Err(error)
                    if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION.0 as i32)
                        && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(5))
                }
                Err(error) => return Err(error),
            }
        }
    }

    fn publish(&self, stamp: &Stamp) -> io::Result<()> {
        let destination = self.root.join(RECORD);
        let tmp = destination.with_file_name(format!("{}.tmp", stamp.id));
        let mut file = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
        let result = file.write_all(&serde_json::to_vec(stamp)?);
        drop(file);
        let result = result.and_then(|()| fs::rename(&tmp, destination));
        if result.is_err() {
            let _ = fs::remove_file(tmp);
        }
        result
    }

    fn activate(
        &self,
        previous: Option<&Stamp>,
        name: &str,
        probe: Option<&WindowsProfileConfiguration>,
    ) -> io::Result<Option<Stamp>> {
        // A Stop or a replacement Start during GetProfilesAsync wins.
        if Stamp::read(self.root)?.as_ref() != previous {
            return Ok(None);
        }
        if let Some(configuration) = probe {
            let expected = requested(configuration)?;
            if !previous.is_some_and(|s| s.profile == name && s.phase == expected) {
                return Ok(None);
            }
        }
        if previous.is_some_and(|s| s.phase == Phase::Stopped && s.profile == name)
            && reserve_activation(self.root).is_err()
        {
            return Ok(None);
        }
        let next = Stamp::new(name, Phase::Online)?;
        self.publish(&next)?;
        Ok(Some(next))
    }
}

pub(super) fn cancel(root: &Path, name: &str) -> Result<(), String> {
    if session_directory(root, false).is_err() {
        return Ok(());
    }
    let guard = Guard::acquire(root).map_err(display_error)?;
    if Stamp::read(root)
        .map_err(display_error)?
        .is_some_and(|stamp| stamp.profile != name)
    {
        return Ok(());
    }
    let stamp = Stamp::new(name, Phase::Stopped).map_err(display_error)?;
    guard.publish(&stamp).map_err(display_error)
}

fn eligible(configuration: &WindowsProfileConfiguration) -> bool {
    #[cfg(feature = "interop-test")]
    if configuration.policy().test_ipv4_egress().is_some() {
        return false;
    }
    !configuration.policy().always_on()
}

pub(super) fn prepare(
    root: &Path,
    name: &str,
    configuration: &WindowsProfileConfiguration,
    auto_detect: bool,
) -> Result<(), String> {
    if (!auto_detect || !eligible(configuration)) && !root.join(RECORD).exists() {
        return Ok(());
    }
    let guard = Guard::acquire(root).map_err(display_error)?;
    if auto_detect && eligible(configuration) {
        let expected = requested(configuration).map_err(display_error)?;
        let stamp = Stamp::new(name, expected).map_err(display_error)?;
        guard.publish(&stamp).map_err(display_error)?;
    } else if root.join(RECORD).exists() {
        // Even a fixed replacement supersedes a disconnected dynamic session.
        fs::remove_file(root.join(RECORD)).map_err(display_error)?;
    }
    Ok(())
}

struct Activated {
    stamp: Stamp,
    configuration: WindowsProfileConfiguration,
}

pub(in crate::windows) struct Intent {
    root: PathBuf,
    provider: Owned<HANDLE>,
    token: String,
    previous: Option<Stamp>,
    active: Option<Activated>,
}

impl Intent {
    pub(in crate::windows) fn claim(root: &Path, token: &str, pid: u32) -> Option<Self> {
        // SAFETY: the caller still owns the authenticated peer handle, so
        // this PID cannot have been recycled during the handshake.
        let handle = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                false,
                pid,
            )
        }
        .ok()?;
        // SAFETY: OpenProcess returned an owned, non-inheritable handle.
        let provider = unsafe { Owned::new(handle) };
        let previous = Stamp::read(root).ok()?;
        if previous.as_ref().is_some_and(|s| s.phase == Phase::Stopped) {
            // Capture a Stop that races with launch even if the old Host
            // completes its cancellation before GetProfilesAsync returns.
            drop(reserve_activation(root).ok()?);
        }
        if single_attempt_probe()
            && fs::metadata(root.join(RECORD))
                .ok()?
                .modified()
                .ok()?
                .elapsed()
                .ok()?
                > Duration::from_secs(15)
        {
            return None;
        }
        Some(Self {
            root: root.to_path_buf(),
            provider,
            token: token.to_owned(),
            previous,
            active: None,
        })
    }

    pub(in crate::windows) async fn active_profile_matches(&mut self) -> bool {
        match self.arm().await {
            Ok(Some(active)) => {
                self.active = Some(active);
                log::append(&self.root, "session", "Windows network recovery armed");
                true
            }
            _ => {
                log::append(&self.root, "session", "Windows network recovery not armed");
                false
            }
        }
    }

    async fn arm(&self) -> io::Result<Option<Activated>> {
        let environment = package_environment().map_err(io::Error::other)?;
        let agent = VpnManagementAgent::new().map_err(io::Error::other)?;
        let profiles = timeout_at(
            Instant::now() + Duration::from_secs(2),
            agent.GetProfilesAsync().map_err(io::Error::other)?,
        )
        .await?
        .map_err(io::Error::other)?;

        // Discover the active profile even when Windows Settings started it.
        // select_profile also rejects a second active profile or duplicate name.
        for i in 0..profiles.Size().map_err(io::Error::other)? {
            let entry = profiles.GetAt(i).map_err(io::Error::other)?;
            let Some(profile) = super::plugin_profile(entry.cast()).map_err(io::Error::other)?
            else {
                continue;
            };
            if profile
                .VpnPluginPackageFamilyName()
                .map_err(io::Error::other)?
                != environment.family_name.as_str()
                || !matches!(
                    profile.ConnectionStatus().map_err(io::Error::other)?,
                    Status::Connecting | Status::Connected
                )
                || profile.AlwaysOn().map_err(io::Error::other)?
            {
                continue;
            }
            let name = profile
                .ProfileName()
                .map_err(io::Error::other)?
                .to_string_lossy();
            if name.is_empty()
                || name.len() > super::MAX_PROFILE_NAME_BYTES
                || select_profile(&profiles, &environment.family_name, &name)
                    .map_err(io::Error::other)?
                    .is_none()
            {
                return Ok(None);
            }
            let configuration = WindowsProfileConfiguration::parse(
                &profile
                    .CustomConfiguration()
                    .map_err(io::Error::other)?
                    .to_string_lossy(),
            )
            .map_err(io::Error::other)?;
            if configuration.snapshot_token() != self.token || !eligible(&configuration) {
                return Ok(None);
            }
            let stamp = Guard::acquire(&self.root)?.activate(
                self.previous.as_ref(),
                &name,
                single_attempt_probe().then_some(&configuration),
            )?;
            return Ok(stamp.map(|stamp| Activated {
                stamp,
                configuration,
            }));
        }
        Ok(None)
    }

    pub(in crate::windows) async fn request(self, receipt: DisconnectReceipt) -> io::Result<()> {
        let Some(active) = self.active else {
            return Ok(());
        };
        let mut budget = ActiveBudget::new(TIMEOUT);
        while active.stamp.live(&self.root) && !budget.exhausted() {
            // Only recovery runs on this thread after the old runtime exits.
            // Wake on process exit, periodically checking for Stop or a new Start.
            let step_start = Instant::now();
            let wait = budget.next_step(STOP_RECHECK);
            // SAFETY: the authenticated Provider handle belongs to this Intent.
            match unsafe { WaitForSingleObject(*self.provider, wait.as_millis().max(1) as u32) } {
                WAIT_TIMEOUT => {
                    budget.charge(step_start, STOP_RECHECK);
                    continue;
                }
                WAIT_OBJECT_0 => {
                    budget.charge(step_start, STOP_RECHECK);
                    let mut code = 1;
                    // SAFETY: the live handle supports querying its exit code.
                    unsafe { GetExitCodeProcess(*self.provider, &mut code) }
                        .map_err(io::Error::other)?;
                    let confirmed = receipt.confirmed();
                    drop(receipt);
                    log::append(
                        &self.root,
                        "session",
                        &format!("Windows VPN Provider exit code={code} disconnected={confirmed}"),
                    );
                    if !orderly_exit(code, confirmed)
                        || !active.stamp.live(&self.root)
                        || budget.exhausted()
                    {
                        return Ok(());
                    }
                    return active.reconnect(&self.root, budget).await;
                }
                _ => return Err(io::Error::last_os_error()),
            }
        }
        Ok(())
    }
}

struct NetworkEvents(i64);

impl Drop for NetworkEvents {
    fn drop(&mut self) {
        let _ = NetworkInformation::RemoveNetworkStatusChanged(self.0);
    }
}

impl Activated {
    async fn profile(
        &self,
        agent: &VpnManagementAgent,
        deadline: Instant,
    ) -> io::Result<Option<super::ProfileMatch>> {
        let environment = package_environment().map_err(io::Error::other)?;
        let profiles = timeout_at(
            deadline,
            agent.GetProfilesAsync().map_err(io::Error::other)?,
        )
        .await?
        .map_err(io::Error::other)?;
        let Some(current) =
            select_profile(&profiles, &environment.family_name, &self.stamp.profile)
                .map_err(io::Error::other)?
        else {
            return Ok(None);
        };
        let actual = current
            .profile
            .CustomConfiguration()
            .map_err(io::Error::other)?;
        let matches = WindowsProfileConfiguration::parse(&actual.to_string_lossy())
            .ok()
            .as_ref()
            == Some(&self.configuration)
            && !current.profile.AlwaysOn().map_err(io::Error::other)?;
        Ok(matches.then_some(current))
    }

    async fn reconnect(&self, root: &Path, mut budget: ActiveBudget) -> io::Result<()> {
        let agent = VpnManagementAgent::new().map_err(io::Error::other)?;
        // WinRT can publish connectivity after IP Helper has already signalled.
        // Notifications only prompt a fresh check. Neither registration nor
        // delivery is required for recovery.
        let changed = Arc::new(Notify::new());
        let signal = changed.clone();
        let handler = NetworkStatusChangedEventHandler::new(move |_| {
            signal.notify_one();
            Ok(())
        });
        let events = NetworkInformation::NetworkStatusChanged(&handler)
            .ok()
            .map(NetworkEvents);
        loop {
            if !self.stamp.live(root) || budget.exhausted() {
                return Ok(());
            }
            let op_start = Instant::now();
            let op_deadline = budget.op_deadline(Duration::from_secs(2));
            let Some(current) = self.profile(&agent, op_deadline).await? else {
                return Ok(());
            };
            budget.charge_elapsed(op_start);
            match current.status {
                Status::Disconnecting => {
                    if budget.exhausted() {
                        return Ok(());
                    }
                    let wait_start = Instant::now();
                    let until = wait_start + budget.next_step(STOP_RECHECK);
                    let _ = timeout_at(until, changed.notified()).await;
                    budget.charge(wait_start, STOP_RECHECK);
                }
                Status::Disconnected => break,
                _ => return Ok(()), // Windows or another user action won.
            }
        }
        let deadline = budget
            .hard_deadline
            .unwrap_or_else(|| Instant::now() + TIMEOUT);
        // A verified disconnect can be much longer than a shutdown or connect
        // timeout. The old graphs, pipes and Job have already been released.
        let signal = changed.clone();
        // Registration itself takes a snapshot. During device removal that
        // first snapshot can fail. The timer still requires a fresh, verified
        // default route before any activation can proceed.
        let monitor = Monitor::start_with_reset(None, move |_, _| signal.notify_one()).ok();
        let mut recheck = None;
        let bounded = |at: Instant| {
            if single_attempt_probe() {
                deadline.min(at)
            } else {
                at
            }
        };
        while self.stamp.live(root) {
            if single_attempt_probe() && Instant::now() >= deadline {
                return Ok(());
            }
            if !available(&self.configuration) {
                if recheck.is_none() {
                    log::append(root, "session", "waiting for a physical Windows VPN uplink");
                    recheck = Some(Instant::now() + Duration::from_secs(5));
                } else if recheck.is_some_and(|at| Instant::now() >= at) {
                    // A profile can be removed, edited or reactivated while
                    // both uplinks are down. Retire the waiter in that case.
                    let until = bounded(Instant::now() + Duration::from_secs(2));
                    if !matches!(
                        self.profile(&agent, until).await?,
                        Some(super::ProfileMatch {
                            status: Status::Disconnected,
                            ..
                        })
                    ) {
                        return Ok(());
                    }
                    recheck = Some(Instant::now() + Duration::from_secs(5));
                }
                // Recheck Stop even if neither source delivers another event.
                let until = bounded(Instant::now() + Duration::from_millis(500));
                let _ = timeout_at(until, changed.notified()).await;
                continue;
            }
            let until = bounded(Instant::now() + TIMEOUT);
            // A rapid second change may have already stopped the next
            // Provider while Windows is completing the preceding Connect.
            // Serialize activations, then revalidate before touching Windows.
            let _activation = loop {
                if !self.stamp.live(root) || Instant::now() >= until {
                    return Ok(());
                }
                match reserve_activation(root) {
                    Ok(file) => break file,
                    Err(error)
                        if error.kind() == io::ErrorKind::AlreadyExists
                            || error.raw_os_error() == Some(ERROR_SHARING_VIOLATION.0 as i32) =>
                    {
                        sleep(Duration::from_millis(50)).await;
                    }
                    Err(error) => return Err(error),
                }
            };
            let Some(current) = self.profile(&agent, until).await? else {
                return Ok(());
            };
            if current.status != Status::Disconnected || !self.stamp.live(root) {
                return Ok(());
            }
            if !available(&self.configuration) {
                continue;
            }
            drop(monitor);
            drop(events);
            if !self.stamp.live(root) || Instant::now() >= until {
                return Ok(());
            }
            log::append(
                root,
                "session",
                "requesting one Windows VPN profile activation",
            );
            let operation = agent
                .ConnectProfileAsync(&current.profile)
                .map_err(io::Error::other)?;
            let result = tokio::select! {
                biased;
                _ = async {
                    while !self.stopped(root) && Instant::now() < until {
                        sleep(Duration::from_millis(50)).await;
                    }
                } => {
                    let _ = operation.Cancel();
                    None
                }
                result = operation.clone() => Some(result),
            };
            // The foreground can observe Disconnected just before Windows
            // accepts our request. Only roll back this exact stopped profile.
            if self.stopped(root) {
                let until = Instant::now() + Duration::from_secs(1);
                while self.stopped(root) && Instant::now() < until {
                    let Some(latest) = self.profile(&agent, until).await? else {
                        break;
                    };
                    if latest.status == Status::Disconnected {
                        sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                    if !matches!(latest.status, Status::Connecting | Status::Connected)
                        || !self.stopped(root)
                    {
                        break;
                    }
                    let _ = timeout_at(
                        until,
                        agent
                            .DisconnectProfileAsync(&latest.profile)
                            .map_err(io::Error::other)?,
                    )
                    .await;
                    break;
                }
                return Ok(());
            }
            let Some(result) = result else {
                return Err(io::ErrorKind::TimedOut.into());
            };
            if !matches!(
                result.map_err(io::Error::other)?,
                VpnManagementErrorStatus::Ok | VpnManagementErrorStatus::AlreadyConnected
            ) {
                return Err(io::Error::other("Windows VPN recovery request failed"));
            }
            break;
        }
        Ok(())
    }

    fn stopped(&self, root: &Path) -> bool {
        matches!(Stamp::read(root), Ok(Some(current))
            if current.profile == self.stamp.profile && current.phase == Phase::Stopped)
    }
}

fn available(configuration: &WindowsProfileConfiguration) -> bool {
    let Ok(adapter) = NetworkInformation::GetInternetConnectionProfile()
        .and_then(|p| p.NetworkAdapter())
        .and_then(|a| a.NetworkAdapterId())
    else {
        return false;
    };
    physical_default(configuration, |id| id == adapter).is_some()
}

// Before shutdown this is a hint for shortening the link-loss grace period.
// Activation separately requires WinRT's current adapter and a fresh snapshot.
pub(in crate::windows) fn physical_default(
    configuration: &WindowsProfileConfiguration,
    accept: impl Fn(GUID) -> bool,
) -> Option<Route> {
    windows_network::snapshot(None)
        .ok()?
        .into_iter()
        .find(|route| {
            eligible_default(configuration, &accept, route)
                && windows_network::check_route(route, route.gateway.unwrap_or(route.address))
                    .is_ok()
        })
}

fn eligible_default(
    configuration: &WindowsProfileConfiguration,
    accept: impl Fn(GUID) -> bool,
    route: &Route,
) -> bool {
    route.prefix == 0
        && (configuration.ipv6_enabled() || route.address.is_ipv4())
        && GUID::try_from(route.interface.as_str()).is_ok_and(accept)
        && route.address != configuration.network_settings().ipv4_address()
        && route.address != configuration.network_settings().ipv6_address()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_application_exit_requires_a_completed_disconnect() {
        assert!(orderly_exit(1, true));
        assert!(orderly_exit(0, true));
        assert!(!orderly_exit(1, false));
        assert!(!orderly_exit(0, false));
        assert!(!orderly_exit(0xc0000005, true));
        assert!(!orderly_exit(259, true));
    }

    fn configuration(ipv6: bool) -> WindowsProfileConfiguration {
        let value = serde_json::json!({
            "version": 4,
            "snapshotToken": format!("vole-session-v2:{}", "0".repeat(64)),
            "ipv6": ipv6,
            "networkSettings": {
                "ipv4Address": "192.0.2.1", "ipv6Address": "fd00::1",
                "dnsIpv4Address": "192.0.2.2", "dnsIpv6Address": "fd00::2"
            },
            "policy": {"alwaysOn":false, "allowLocalNetwork":true, "excludedCidrs":[]}
        });
        WindowsProfileConfiguration::parse(&value.to_string()).unwrap()
    }

    fn activate(root: &Path, previous: Option<&Stamp>, name: &str, probe: bool) -> Option<Stamp> {
        Guard::acquire(root)
            .unwrap()
            .activate(previous, name, probe.then(|| configuration(true)).as_ref())
            .unwrap()
    }

    #[test]
    fn recovery_needs_a_default_on_the_selected_physical_adapter() {
        let settings = configuration(true);
        let adapter = GUID::from_u128(42);
        let selected = |id| id == adapter;
        let mut route = Route {
            interface: format!("{adapter:?}"),
            index: 3,
            address: "198.51.100.1".parse().unwrap(),
            prefix: 0,
            gateway: None,
            metric: 10,
        };
        assert!(eligible_default(&settings, selected, &route));
        assert!(!eligible_default(&settings, |id| id != adapter, &route));
        route.prefix = 24;
        assert!(!eligible_default(&settings, selected, &route));
        route.prefix = 32;
        assert!(!eligible_default(&settings, selected, &route));
        route.prefix = 0;
        route.address = settings.network_settings().ipv4_address().into();
        assert!(!eligible_default(&settings, selected, &route));
        route.address = "2001:db8::1".parse().unwrap();
        assert!(eligible_default(&settings, selected, &route));
        assert!(!eligible_default(&configuration(false), selected, &route));
        route.address = settings.network_settings().ipv6_address().into();
        assert!(!eligible_default(&settings, selected, &route));
    }

    #[test]
    fn every_authenticated_session_gets_a_fresh_generation() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        session_directory(root, true).unwrap();
        let first = activate(root, None, "Test", false).unwrap();
        let second = activate(root, Some(&first), "Test", false).unwrap();
        assert!(!first.live(root));
        assert!(activate(root, Some(&first), "Test", false).is_none());
        let third = activate(root, Some(&second), "Test", false).unwrap();
        assert!(!second.live(root));
        cancel(root, "Other").unwrap();
        assert!(third.live(root));
        cancel(root, "Test").unwrap();
        assert!(!third.live(root));
        assert!(activate(root, Some(&third), "Test", false).is_none());
    }

    #[test]
    fn explicit_start_probe_is_single_use_and_stop_wins_during_activation() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        session_directory(root, true).unwrap();
        assert!(activate(root, None, "Test", true).is_none());
        prepare(root, "Test", &configuration(false), true).unwrap();
        let mismatch = Stamp::read(root).unwrap().unwrap();
        assert!(activate(root, Some(&mismatch), "Test", true).is_none());
        prepare(root, "Test", &configuration(true), true).unwrap();
        let pending = Stamp::read(root).unwrap().unwrap();
        assert!(activate(root, Some(&pending), "Other", true).is_none());
        let current = activate(root, Some(&pending), "Test", true).unwrap();
        assert!(activate(root, Some(&current), "Test", true).is_none());
        prepare(root, "Test", &configuration(true), true).unwrap();
        let next = Stamp::read(root).unwrap().unwrap();
        assert!(!current.live(root));
        cancel(root, "Test").unwrap();
        assert!(activate(root, Some(&next), "Test", false).is_none());
    }

    #[test]
    fn stop_during_reconnect_cannot_be_rearmed_by_late_provider_activation() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        session_directory(root, true).unwrap();
        let owner = activate(root, None, "Test", false).unwrap();
        let flight = reserve_activation(root).unwrap();
        assert!(reserve_activation(root).is_err());
        cancel(root, "Test").unwrap();
        let stopped = Stamp::read(root).unwrap().unwrap();
        assert_eq!(stopped.phase, Phase::Stopped);
        assert!(!owner.live(root));
        assert!(activate(root, Some(&stopped), "Test", false).is_none());
        drop(flight);
        assert!(activate(root, Some(&stopped), "Test", false).is_some());
    }

    #[test]
    fn fixed_or_always_on_replacement_revokes_a_disconnected_waiter() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        session_directory(root, true).unwrap();
        let first = activate(root, None, "Test", false).unwrap();
        prepare(root, "Other", &configuration(true), false).unwrap();
        assert!(!first.live(root));
        assert!(Stamp::read(root).unwrap().is_none());
        let second = activate(root, None, "Test", false).unwrap();
        let mut profile = serde_json::to_value(configuration(true)).unwrap();
        profile["policy"]["alwaysOn"] = serde_json::Value::Bool(true);
        let always_on = WindowsProfileConfiguration::parse(&profile.to_string()).unwrap();
        prepare(root, "Test", &always_on, true).unwrap();
        assert!(!second.live(root));
        assert!(Stamp::read(root).unwrap().is_none());
    }

    #[test]
    fn active_budget_caps_sleep_jump_when_no_hard_deadline() {
        let mut budget = ActiveBudget {
            remaining: Duration::from_secs(10),
            hard_deadline: None,
        };
        // Simulate an OS S3/Hibernate sleep jump of 60 seconds during a 100ms slice.
        let before_sleep = Instant::now() - Duration::from_secs(60);
        budget.charge(before_sleep, STOP_RECHECK);
        assert!(!budget.exhausted());
        assert_eq!(budget.remaining, Duration::from_secs(10) - STOP_RECHECK);

        // Normal active wait below SLEEP_JUMP_THRESHOLD is charged directly.
        let active_start = Instant::now() - Duration::from_millis(500);
        budget.charge(active_start, STOP_RECHECK);
        assert!(
            budget.remaining <= Duration::from_secs(10) - STOP_RECHECK - Duration::from_millis(500)
        );

        // Slow operations exceeding SLEEP_JUMP_THRESHOLD still charge their full elapsed time.
        let before_op = budget.remaining;
        let slow_op_start = Instant::now() - Duration::from_secs(3);
        budget.charge_elapsed(slow_op_start);
        assert!(budget.remaining <= before_op - Duration::from_secs(3));
    }
}
