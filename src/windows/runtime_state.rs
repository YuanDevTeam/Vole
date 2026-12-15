//! Non-sensitive runtime receipt shared from Windows Session Host to the package host.
//! Never stores secrets, YAML bodies, or CA private material.
use std::{
    fs::{self, OpenOptions},
    io::Write as _,
    os::windows::fs::MetadataExt as _,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use serde::{Deserialize, Serialize};
use windows::{
    Win32::Foundation::E_FAIL,
    core::{Error, Result},
};

use super::{
    packet_channel::PhysicalBinding,
    snapshot::{SessionReference, read_regular_file, session_directory},
};

const RUNTIME_STATE_FILE: &str = "vole/windows/runtime-state.json";
const RUNTIME_STATE_VERSION: u32 = 1;
const MAX_RUNTIME_STATE_BYTES: u64 = 8 * 1024;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
static STAGING_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum RuntimePhase {
    Running,
    Stopped,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct PhysicalEgressSummary {
    pub(crate) adapter_id: String,
    pub(crate) profile_name: String,
    pub(crate) network_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) ipv4_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) ipv4_interface_index: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) ipv6_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) ipv6_interface_index: Option<u32>,
    pub(crate) dynamic_egress: bool,
}

impl PhysicalEgressSummary {
    pub(crate) fn from_binding(binding: &PhysicalBinding, dynamic_egress: bool) -> Self {
        Self {
            adapter_id: binding.adapter_id.clone(),
            profile_name: binding.profile_name.clone(),
            network_names: binding.network_names.clone(),
            ipv4_source: binding.ipv4.as_ref().map(|item| item.source.to_string()),
            ipv4_interface_index: binding.ipv4.as_ref().map(|item| item.interface_index),
            ipv6_source: binding.ipv6.as_ref().map(|item| item.source.to_string()),
            ipv6_interface_index: binding.ipv6.as_ref().map(|item| item.interface_index),
            dynamic_egress,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RuntimeStateReceipt {
    pub(crate) version: u32,
    pub(crate) snapshot_token: String,
    pub(crate) phase: RuntimePhase,
    pub(crate) cleaned_up: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) controller_http: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) config_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) physical_egress: Option<PhysicalEgressSummary>,
}

impl RuntimeStateReceipt {
    pub(crate) fn running(
        snapshot_token: String,
        controller_http: Option<String>,
        config_digest: Option<String>,
        physical_egress: PhysicalEgressSummary,
    ) -> Self {
        Self {
            version: RUNTIME_STATE_VERSION,
            snapshot_token,
            phase: RuntimePhase::Running,
            cleaned_up: false,
            controller_http,
            config_digest,
            physical_egress: Some(physical_egress),
        }
    }

    pub(crate) fn finished(
        snapshot_token: String,
        succeeded: bool,
        cleaned_up: bool,
        config_digest: Option<String>,
    ) -> Self {
        Self {
            version: RUNTIME_STATE_VERSION,
            snapshot_token,
            phase: if succeeded {
                RuntimePhase::Stopped
            } else {
                RuntimePhase::Failed
            },
            cleaned_up,
            controller_http: None,
            config_digest,
            physical_egress: None,
        }
    }

    fn validate(&self) -> Result<()> {
        if self.version != RUNTIME_STATE_VERSION {
            return Err(invalid_state());
        }
        SessionReference::parse(&self.snapshot_token)?;
        if self
            .controller_http
            .as_deref()
            .is_some_and(|addr| addr.is_empty() || addr.len() > 128)
        {
            return Err(invalid_state());
        }
        if self.config_digest.as_deref().is_some_and(|digest| {
            digest.len() != 64
                || !digest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        }) {
            return Err(invalid_state());
        }
        Ok(())
    }
}

pub(crate) fn publish(local_folder: &Path, receipt: &RuntimeStateReceipt) -> Result<()> {
    receipt.validate()?;
    let _ = session_directory(local_folder, true)?;
    let target = state_path(local_folder)?;
    let bytes = serde_json::to_vec(receipt).map_err(|_| invalid_state())?;
    if bytes.len() as u64 > MAX_RUNTIME_STATE_BYTES {
        return Err(invalid_state());
    }
    let parent = target.parent().ok_or_else(invalid_state)?;
    let staging = parent.join(format!(
        "runtime-state-staging-{}-{}.tmp",
        std::process::id(),
        STAGING_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let write_result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&staging)
            .map_err(windows_error)?;
        file.write_all(&bytes).map_err(windows_error)?;
        file.sync_all().map_err(windows_error)?;
        drop(file);
        fs::rename(&staging, &target).map_err(windows_error)
    })();
    if write_result.is_err() {
        _ = fs::remove_file(&staging);
    }
    write_result
}

pub(crate) fn read(local_folder: &Path) -> Result<Option<RuntimeStateReceipt>> {
    if !local_folder.join("vole/windows").exists() {
        return Ok(None);
    }
    let target = state_path(local_folder)?;
    if !target.exists() {
        return Ok(None);
    }
    let bytes = read_regular_file(&target, MAX_RUNTIME_STATE_BYTES)?;
    let receipt: RuntimeStateReceipt =
        serde_json::from_slice(&bytes).map_err(|_| invalid_state())?;
    receipt.validate()?;
    Ok(Some(receipt))
}

fn state_path(local_folder: &Path) -> Result<PathBuf> {
    for dir in [local_folder.join("vole"), local_folder.join("vole/windows")] {
        let metadata = fs::symlink_metadata(&dir).map_err(windows_error)?;
        if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(invalid_state());
        }
    }
    Ok(local_folder.join(RUNTIME_STATE_FILE))
}

fn invalid_state() -> Error {
    Error::new(E_FAIL, "invalid Windows runtime state receipt")
}

fn windows_error(error: impl std::fmt::Display) -> Error {
    Error::new(E_FAIL, error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows::packet_channel::{AddressBindingV4, AddressBindingV6};

    #[test]
    fn runtime_state_round_trips_and_replaces_atomically() {
        let root = tempfile::tempdir().unwrap();
        assert!(read(root.path()).unwrap().is_none());

        let token = format!("vole-session-v2:{}", "a".repeat(64));
        let digest = "b".repeat(64);
        let binding = PhysicalBinding {
            adapter_id: "{11111111-2222-3333-4444-555555555555}".into(),
            profile_name: "Ethernet".into(),
            network_names: vec!["Corp".into()],
            ipv4: Some(AddressBindingV4 {
                source: "192.168.1.10".parse().unwrap(),
                interface_index: 7,
            }),
            ipv6: Some(AddressBindingV6 {
                source: "2001:db8::10".parse().unwrap(),
                interface_index: 7,
            }),
            #[cfg(feature = "interop-test")]
            test_ipv4_egress: None,
        };
        let running = RuntimeStateReceipt::running(
            token.clone(),
            Some("127.0.0.1:26790".into()),
            Some(digest.clone()),
            PhysicalEgressSummary::from_binding(&binding, true),
        );
        publish(root.path(), &running).unwrap();
        assert_eq!(read(root.path()).unwrap(), Some(running));

        let stopped = RuntimeStateReceipt::finished(token, true, true, Some(digest));
        publish(root.path(), &stopped).unwrap();
        assert_eq!(read(root.path()).unwrap(), Some(stopped));
    }

    #[test]
    fn runtime_state_rejects_invalid_tokens_and_digests() {
        let root = tempfile::tempdir().unwrap();
        let bad_token = RuntimeStateReceipt {
            version: 1,
            snapshot_token: "not-a-token".into(),
            phase: RuntimePhase::Stopped,
            cleaned_up: true,
            controller_http: None,
            config_digest: None,
            physical_egress: None,
        };
        assert!(publish(root.path(), &bad_token).is_err());

        let bad_digest = RuntimeStateReceipt {
            version: 1,
            snapshot_token: format!("vole-session-v2:{}", "a".repeat(64)),
            phase: RuntimePhase::Stopped,
            cleaned_up: true,
            controller_http: None,
            config_digest: Some("not-hex".into()),
            physical_egress: None,
        };
        assert!(publish(root.path(), &bad_digest).is_err());
    }
}
