//! Signed-package validation only. A foreground Start grants one attempt;
//! the new Session Host never inherits its predecessor's restart permission.
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    time::Duration,
};

use serde::{Deserialize, Serialize};
use tokio::time::{Instant, sleep, timeout_at};
use windows::{
    Networking::Vpn::{
        VpnManagementAgent, VpnManagementConnectionStatus as Status, VpnManagementErrorStatus,
    },
    Win32::{
        Foundation::{HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT},
        System::Threading::{
            GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
            PROCESS_SYNCHRONIZE, WaitForSingleObject,
        },
    },
    core::{GUID, Owned},
};

use super::super::snapshot::{read_regular_file, session_directory};
use super::{WindowsProfileConfiguration, display_error, package_environment, select_profile};

const PENDING: &str = "vole/windows/rebuild-pending.json";
const ACTIVE: &str = "vole/windows/rebuild-active.json";

pub(in crate::windows) fn enabled() -> bool {
    option_env!("VOLE_UWP_VERIFY_REBUILD") == Some("1")
}

#[derive(Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Start {
    nonce: String,
    profile: String,
    configuration: WindowsProfileConfiguration,
}

pub(super) fn cancel(root: &Path, name: Option<&str>) {
    if enabled() {
        revoke(root, name);
    }
}

fn revoke(root: &Path, name: Option<&str>) {
    if session_directory(root, false).is_err() {
        return;
    }
    // A different package-owned profile must not consume this intent.
    for path in [root.join(PENDING), root.join(ACTIVE)] {
        if name.is_none_or(|name| read(&path).is_some_and(|start| start.profile == name)) {
            let _ = fs::remove_file(path);
        }
    }
}

pub(super) fn prepare(
    root: &Path,
    name: &str,
    configuration: &WindowsProfileConfiguration,
    auto_detect: bool,
) -> Result<Option<Marker>, String> {
    cancel(root, None);
    if !enabled()
        || !auto_detect
        || configuration.policy().always_on()
        || configuration.policy().test_ipv4_egress().is_some()
    {
        return Ok(None);
    }
    let start = Start {
        nonce: format!("{:?}", GUID::new().map_err(display_error)?),
        profile: name.to_owned(),
        configuration: configuration.clone(),
    };
    let path = root.join(PENDING);
    session_directory(root, false).map_err(display_error)?;
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&path)
        .map_err(display_error)?;
    file.write_all(&serde_json::to_vec(&start).map_err(display_error)?)
        .map_err(display_error)?;
    Ok(Some(Marker {
        start,
        active: path,
    }))
}

fn read(path: &Path) -> Option<Start> {
    serde_json::from_slice(&read_regular_file(path, 64 * 1024).ok()?).ok()
}

pub(super) struct Marker {
    start: Start,
    active: PathBuf,
}

impl Marker {
    fn claim(root: &Path, token: &str) -> Option<Self> {
        session_directory(root, false).ok()?;
        let pending = root.join(PENDING);
        let active = root.join(ACTIVE);
        // Ignore an abandoned arm from a foreground crash before activation.
        if fs::symlink_metadata(&pending)
            .ok()?
            .modified()
            .ok()?
            .elapsed()
            .ok()?
            > Duration::from_secs(15)
        {
            return None;
        }
        let start = read(&pending)?;
        if start.configuration.snapshot_token() != token || active.exists() {
            return None;
        }
        fs::rename(pending, &active).ok()?;
        let marker = Marker { start, active };
        marker.live().then_some(marker)
    }

    fn live(&self) -> bool {
        read(&self.active).as_ref() == Some(&self.start)
    }
}

pub(in crate::windows) struct Intent {
    marker: Marker,
    provider: Owned<HANDLE>,
}

impl Intent {
    pub(in crate::windows) fn claim(root: &Path, token: &str, pid: u32) -> Option<Self> {
        if !enabled() {
            return None;
        }
        // The caller still holds the authenticated peer's handle. Avoid
        // reopening an unrelated process if Windows reuses its PID later.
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
        let marker = Marker::claim(root, token)?;
        Some(Self { marker, provider })
    }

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
        let Some(current) = select_profile(
            &profiles,
            &environment.family_name,
            &self.marker.start.profile,
        )
        .map_err(io::Error::other)?
        else {
            return Ok(None);
        };
        let actual = current
            .profile
            .CustomConfiguration()
            .map_err(io::Error::other)?;
        let matches = WindowsProfileConfiguration::parse(&actual.to_string())
            .ok()
            .as_ref()
            == Some(&self.marker.start.configuration)
            && !current.profile.AlwaysOn().map_err(io::Error::other)?;
        Ok(matches.then_some(current))
    }

    pub(in crate::windows) async fn active_profile_matches(&self) -> bool {
        let Ok(agent) = VpnManagementAgent::new() else {
            return false;
        };
        let deadline = Instant::now() + Duration::from_secs(1);
        matches!(
            self.profile(&agent, deadline).await,
            Ok(Some(super::ProfileMatch {
                status: Status::Connecting | Status::Connected,
                ..
            }))
        ) && self.marker.live()
    }

    pub(in crate::windows) async fn request(self) -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(10);
        let agent = VpnManagementAgent::new().map_err(io::Error::other)?;
        while self.marker.live() && Instant::now() < deadline {
            // Disconnected alone is not proof the AppContainer released the
            // old pipes. A crash or an ambiguous shutdown must not reactivate.
            match unsafe { WaitForSingleObject(*self.provider, 0) } {
                WAIT_TIMEOUT => {
                    sleep(Duration::from_millis(100)).await;
                    continue;
                }
                WAIT_OBJECT_0 => {
                    let mut exit_code = 1;
                    unsafe { GetExitCodeProcess(*self.provider, &mut exit_code) }
                        .map_err(io::Error::other)?;
                    if exit_code != 0 {
                        return Ok(());
                    }
                }
                _ => return Err(io::Error::last_os_error()),
            }
            let Some(current) = self.profile(&agent, deadline).await? else {
                return Ok(());
            };
            match current.status {
                Status::Disconnecting => {
                    sleep(Duration::from_millis(100)).await;
                    continue;
                }
                Status::Disconnected if self.marker.live() && Instant::now() < deadline => {}
                _ => return Ok(()), // The system or another user action won.
            }
            let operation = agent
                .ConnectProfileAsync(&current.profile)
                .map_err(io::Error::other)?;
            let result = tokio::select! {
                biased;
                _ = async {
                    while self.marker.live() && Instant::now() < deadline {
                        sleep(Duration::from_millis(50)).await;
                    }
                } => {
                    let _ = operation.Cancel();
                    None
                }
                result = operation.clone() => Some(result.map_err(io::Error::other)?),
            };
            if !self.marker.live() {
                // A simultaneous Stop may have observed Disconnected before
                // Windows accepted the asynchronous request. Never roll back
                // a replacement Start or a changed profile.
                let idle = || {
                    !self.marker.active.exists()
                        && !self
                            .marker
                            .active
                            .with_file_name("rebuild-pending.json")
                            .exists()
                };
                let until = Instant::now() + Duration::from_secs(1);
                if idle()
                    && let Some(latest) = self.profile(&agent, until).await?
                    && matches!(latest.status, Status::Connecting | Status::Connected)
                    && idle()
                {
                    let _ = timeout_at(
                        until,
                        agent
                            .DisconnectProfileAsync(&latest.profile)
                            .map_err(io::Error::other)?,
                    )
                    .await;
                }
                return Ok(());
            }
            let Some(result) = result else {
                return Err(io::ErrorKind::TimedOut.into());
            };
            if !matches!(
                result,
                VpnManagementErrorStatus::Ok | VpnManagementErrorStatus::AlreadyConnected
            ) {
                return Err(io::Error::other("Windows VPN recovery request failed"));
            }
            break;
        }
        Ok(())
    }
}

impl Drop for Marker {
    fn drop(&mut self) {
        if self.live() {
            let _ = fs::remove_file(&self.active);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_intent_is_single_use_and_user_stop_revokes_only_its_profile() {
        let folder = tempfile::tempdir().unwrap();
        let root = folder.path();
        session_directory(root, true).unwrap();
        let token = format!("vole-session-v2:{}", "0".repeat(64));
        let data = serde_json::json!({
            "nonce": "first", "profile": "Test",
            "configuration": {
                "version": 4, "snapshotToken": token, "ipv6": true,
                "networkSettings": {
                    "ipv4Address": "192.0.2.1", "ipv6Address": "fd00::1",
                    "dnsIpv4Address": "192.0.2.2", "dnsIpv6Address": "fd00::2"
                },
                "policy": {"alwaysOn": false, "allowLocalNetwork": true, "excludedCidrs": []}
            }
        });
        fs::write(root.join(PENDING), data.to_string()).unwrap();
        assert!(Marker::claim(root, "other").is_none());
        let lease = Marker::claim(root, &token).unwrap();
        assert!(Marker::claim(root, &token).is_none());
        revoke(root, Some("Different"));
        assert!(lease.live());
        revoke(root, Some("Test"));
        assert!(!lease.live());

        let mut next = data;
        next["nonce"] = "next".into();
        fs::write(root.join(PENDING), next.to_string()).unwrap();
        let replacement = Marker::claim(root, &token).unwrap();
        drop(lease);
        assert!(replacement.live());
    }
}
