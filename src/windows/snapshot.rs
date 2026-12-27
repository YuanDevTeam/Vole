use std::{
    fs::{self, OpenOptions},
    io::{self, Read as _, Write as _},
    os::windows::fs::{MetadataExt as _, OpenOptionsExt as _},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest as _, Sha256};
use windows::{
    Win32::Foundation::E_FAIL,
    core::{Error, Result},
};

use super::managed_processes::SessionBackend;
use crate::config::{MAX_CONFIG_BYTES, live_update::RuntimeOverrides};
use crate::http_processing::{
    config::{Document, HttpSettings, PluginInput},
    private_context::CaMaterial,
};
use crate::invoke::http::{MAX_HTTP_SETTINGS_BYTES, MAX_RUNTIME_OVERRIDES_BYTES};

pub(crate) const SESSION_DIRECTORY: &str = "vole/windows/sessions";
const SESSION_TOKEN_PREFIX: &str = "vole-session-v2:";
const SESSION_REVISION: u32 = 2;
// Backend validation limits paths to 8 KiB and arguments to 128 KiB in total.
// Their worst-case JSON escaping, process fields and separators fit in 1 MiB.
const MAX_BACKEND_SNAPSHOT_BYTES: usize = 1024 * 1024;
// JSON strings expand by at most six bytes per UTF-8 source byte. The final 1 KiB
// covers field names, revision, the public digest and container punctuation.
// This is only a read ceiling: publication allocates the exact encoded size.
const MAX_SESSION_SNAPSHOT_BYTES: usize = MAX_CONFIG_BYTES * 6
    + crate::invoke::http::MAX_MANAGED_INPUT_BYTES
    + MAX_HTTP_SETTINGS_BYTES
    + MAX_RUNTIME_OVERRIDES_BYTES
    + MAX_BACKEND_SNAPSHOT_BYTES
    + 1024;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
static STAGING_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Eq, PartialEq)]
pub(crate) struct SessionReference {
    digest: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct SessionSnapshot {
    revision: u32,
    config_yaml: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::http_processing::config::nonnull"
    )]
    http: Option<HttpSessionSnapshot>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::http_processing::config::nonnull"
    )]
    runtime_overrides: Option<RuntimeOverrides>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_session_backend"
    )]
    session_backend: Option<SessionBackend>,
    #[cfg(all(feature = "interop-test", feature = "interop-test-hy2-hop"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::http_processing::config::nonnull"
    )]
    hy2_hop_witness: Option<super::hy2_hop_witness::HopWitness>,
}

pub(crate) enum HttpSessionDocuments {
    Raw(Vec<String>),
    Managed(Vec<PluginInput>),
}

pub(crate) enum HttpSnapshotDocuments<'a> {
    Raw(&'a [String]),
    Managed(&'a [PluginInput]),
}

/// A transient publication input. The ordinary snapshot receives only the
/// public certificate identity; the CA is sealed into a separate sidecar.
pub(crate) struct HttpSessionInput<'a> {
    pub(crate) documents: HttpSessionDocuments,
    pub(crate) settings: HttpSettings,
    pub(crate) ca: Option<&'a CaMaterial>,
    pub(crate) package_family: &'a str,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HttpSessionSnapshot {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    documents: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    plugins: Vec<PluginInput>,
    settings: HttpSettings,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::http_processing::config::nonnull"
    )]
    ca_identity: Option<[u8; 32]>,
}

fn deserialize_session_backend<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<SessionBackend>, D::Error>
where
    D: Deserializer<'de>,
{
    SessionBackend::deserialize(deserializer).map(Some)
}

impl SessionReference {
    pub(crate) fn parse(token: &str) -> Result<Self> {
        let digest = token
            .strip_prefix(SESSION_TOKEN_PREFIX)
            .filter(|digest| {
                digest.len() == 64
                    && digest
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            })
            .ok_or_else(|| Error::new(E_FAIL, "invalid Windows session snapshot token"))?;
        Ok(Self {
            digest: digest.to_owned(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn publish(
        local_folder: &Path,
        install_root: &Path,
        config_yaml: String,
        runtime_overrides: Option<RuntimeOverrides>,
        session_backend: Option<SessionBackend>,
        http: Option<HttpSessionInput<'_>>,
        #[cfg(all(feature = "interop-test", feature = "interop-test-hy2-hop"))]
        hy2_hop_witness: Option<super::hy2_hop_witness::HopWitness>,
    ) -> Result<Self> {
        validate_config_yaml(&config_yaml)?;
        let runtime_overrides = runtime_overrides.filter(|overrides| !overrides.is_empty());
        validate_windows_runtime_overrides(runtime_overrides.as_ref())?;
        let public_http = http
            .as_ref()
            .map(|input| -> Result<HttpSessionSnapshot> {
                let (documents, plugins) = match &input.documents {
                    HttpSessionDocuments::Raw(documents) => (documents.clone(), Vec::new()),
                    HttpSessionDocuments::Managed(plugins) => (Vec::new(), plugins.clone()),
                };
                Ok(HttpSessionSnapshot {
                    documents,
                    plugins,
                    settings: input.settings.clone(),
                    ca_identity: input
                        .ca
                        .map(CaMaterial::identity)
                        .transpose()
                        .map_err(|_| invalid_snapshot())?,
                })
            })
            .transpose()?;
        validate_http_snapshot(public_http.as_ref())?;
        if let Some(backend) = &session_backend {
            backend.validate(install_root).map_err(windows_error)?;
        }
        let snapshot = SessionSnapshot {
            revision: SESSION_REVISION,
            config_yaml,
            http: public_http,
            runtime_overrides,
            session_backend,
            #[cfg(all(feature = "interop-test", feature = "interop-test-hy2-hop"))]
            hy2_hop_witness,
        };
        let bytes = snapshot.to_canonical_json()?;
        let reference = Self {
            digest: snapshot_digest(&bytes),
        };
        let sessions = session_directory(local_folder, true)?;
        let private_created = if let Some(input) = &http
            && let Some(ca) = input.ca
        {
            reference.publish_http_ca(local_folder, input.package_family, ca)?
        } else {
            false
        };
        let target = sessions.join(reference.file_name());
        if target.exists() {
            if let Err(error) = reference.read(local_folder, install_root) {
                if private_created {
                    _ = fs::remove_file(sessions.join(reference.private_file_name()));
                }
                return Err(error);
            }
            return Ok(reference);
        }

        let staging = sessions.join(format!(
            "staging-{}-{}",
            std::process::id(),
            STAGING_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let result = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&staging)
                .map_err(windows_error)?;
            file.write_all(&bytes).map_err(windows_error)?;
            file.sync_all().map_err(windows_error)?;
            drop(file);
            match fs::rename(&staging, &target) {
                Ok(()) => Ok(()),
                Err(_) if target.exists() => reference.read(local_folder, install_root).map(|_| ()),
                Err(error) => Err(windows_error(error)),
            }
        })();
        _ = fs::remove_file(staging);
        let result = result.and_then(|()| reference.read(local_folder, install_root).map(|_| ()));
        if let Err(error) = result {
            if private_created && reference.read(local_folder, install_root).is_err() {
                _ = fs::remove_file(sessions.join(reference.private_file_name()));
            }
            return Err(error);
        }
        Ok(reference)
    }

    pub(crate) fn token(&self) -> String {
        format!("{SESSION_TOKEN_PREFIX}{}", self.digest)
    }

    pub(crate) fn file_name(&self) -> String {
        format!("{}.json", self.digest)
    }

    fn private_file_name(&self) -> String {
        format!("{}.http-ca.dpapi", self.digest)
    }

    fn publish_http_ca(
        &self,
        local_folder: &Path,
        package_family: &str,
        ca: &CaMaterial,
    ) -> Result<bool> {
        let identity = ca.identity().map_err(|_| invalid_snapshot())?;
        let sessions = session_directory(local_folder, true)?;
        let target = sessions.join(self.private_file_name());
        if target.exists() {
            self.read_http_ca_file(local_folder, package_family, identity)?;
            return Ok(false);
        }
        let protected = super::http_ca::seal(ca, package_family, &self.token())?;
        let staging = sessions.join(format!(
            "staging-{}-{}-ca",
            std::process::id(),
            STAGING_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let result = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&staging)
                .map_err(windows_error)?;
            file.write_all(&protected).map_err(windows_error)?;
            file.sync_all().map_err(windows_error)?;
            drop(file);
            match fs::rename(&staging, &target) {
                Ok(()) => Ok(true),
                Err(_) if target.exists() => self
                    .read_http_ca_file(local_folder, package_family, identity)
                    .map(|_| false),
                Err(error) => Err(windows_error(error)),
            }
        })();
        _ = fs::remove_file(staging);
        result
    }

    fn read_http_ca_file(
        &self,
        local_folder: &Path,
        package_family: &str,
        identity: [u8; 32],
    ) -> Result<CaMaterial> {
        let path = session_directory(local_folder, false)?.join(self.private_file_name());
        let bytes = read_regular_file(&path, super::http_ca::MAX_PROTECTED_CA_BYTES as u64)?;
        super::http_ca::open(&bytes, package_family, &self.token(), identity)
    }

    pub(crate) fn read_http_ca(
        &self,
        local_folder: &Path,
        package_family: &str,
        snapshot: &SessionSnapshot,
    ) -> Result<Option<CaMaterial>> {
        if snapshot_digest(&snapshot.to_canonical_json()?) != self.digest {
            return Err(invalid_snapshot());
        }
        snapshot
            .http
            .as_ref()
            .and_then(|http| http.ca_identity)
            .map(|identity| self.read_http_ca_file(local_folder, package_family, identity))
            .transpose()
    }

    pub(crate) fn read(&self, local_folder: &Path, install_root: &Path) -> Result<SessionSnapshot> {
        let path = session_directory(local_folder, false)?.join(self.file_name());
        let bytes = read_regular_file(&path, MAX_SESSION_SNAPSHOT_BYTES as u64)?;
        if snapshot_digest(&bytes) != self.digest {
            return Err(Error::new(
                E_FAIL,
                "Windows session snapshot digest mismatch",
            ));
        }
        let snapshot: SessionSnapshot =
            serde_json::from_slice(&bytes).map_err(|_| invalid_snapshot())?;
        snapshot.validate(install_root)?;
        if snapshot.to_canonical_json()? != bytes {
            return Err(invalid_snapshot());
        }
        Ok(snapshot)
    }

    pub(crate) fn prune(
        &self,
        local_folder: &Path,
        previous: Option<&SessionReference>,
    ) -> Result<()> {
        let sessions = session_directory(local_folder, false)?;
        let retained = [
            Some(self.file_name()),
            Some(self.private_file_name()),
            previous.map(Self::file_name),
            previous.map(Self::private_file_name),
        ];
        for entry in fs::read_dir(sessions).map_err(windows_error)? {
            let entry = entry.map_err(windows_error)?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if retained.iter().flatten().any(|retained| retained == &name) {
                continue;
            }
            if name.starts_with("staging-")
                || is_session_file_name(&name)
                || is_private_file_name(&name)
            {
                _ = fs::remove_file(entry.path());
            }
        }
        Ok(())
    }
}

impl std::fmt::Debug for SessionSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionSnapshot")
            .field("revision", &self.revision)
            .field("config_bytes", &self.config_yaml.len())
            .field("http_config_present", &self.http.is_some())
            .field("backend_present", &self.session_backend.is_some())
            .finish_non_exhaustive()
    }
}
impl SessionSnapshot {
    #[cfg(test)]
    pub(crate) fn http_snapshot(&self) -> Option<(&[String], &HttpSettings)> {
        self.http
            .as_ref()
            .filter(|http| !http.documents.is_empty())
            .map(|http| (http.documents.as_slice(), &http.settings))
    }

    pub(crate) fn http_snapshot_inputs(
        &self,
    ) -> Option<(HttpSnapshotDocuments<'_>, &HttpSettings)> {
        self.http.as_ref().map(|http| {
            let docs = if !http.plugins.is_empty() {
                HttpSnapshotDocuments::Managed(http.plugins.as_slice())
            } else {
                HttpSnapshotDocuments::Raw(http.documents.as_slice())
            };
            (docs, &http.settings)
        })
    }

    pub(crate) fn config_yaml(&self) -> &str {
        &self.config_yaml
    }

    pub(crate) fn runtime_overrides(&self) -> Option<&RuntimeOverrides> {
        self.runtime_overrides.as_ref()
    }

    pub(crate) fn session_backend(&self) -> Option<&SessionBackend> {
        self.session_backend.as_ref()
    }

    #[cfg(all(feature = "interop-test", feature = "interop-test-hy2-hop"))]
    pub(crate) fn hy2_hop_witness(&self) -> Option<&super::hy2_hop_witness::HopWitness> {
        self.hy2_hop_witness.as_ref()
    }

    fn validate(&self, install_root: &Path) -> Result<()> {
        if self.revision != SESSION_REVISION {
            return Err(invalid_snapshot());
        }
        validate_config_yaml(&self.config_yaml)?;
        validate_windows_runtime_overrides(self.runtime_overrides.as_ref())?;
        validate_http_snapshot(self.http.as_ref())?;
        #[cfg(all(feature = "interop-test", feature = "interop-test-hy2-hop"))]
        if let Some(witness) = self.hy2_hop_witness() {
            witness.validate_scope().map_err(|_| invalid_snapshot())?;
            if self.session_backend.is_some() {
                return Err(invalid_snapshot());
            }
        }
        if let Some(backend) = &self.session_backend {
            backend.validate(install_root).map_err(windows_error)?;
        }
        Ok(())
    }

    fn to_canonical_json(&self) -> Result<Vec<u8>> {
        validate_config_yaml(&self.config_yaml)?;
        if let Some(overrides) = &self.runtime_overrides {
            serialized_size(overrides, MAX_RUNTIME_OVERRIDES_BYTES)?;
        }
        if let Some(http) = &self.http {
            serialized_size(&http.settings, MAX_HTTP_SETTINGS_BYTES)?;
        }
        if let Some(backend) = &self.session_backend {
            serialized_size(backend, MAX_BACKEND_SNAPSHOT_BYTES)?;
        }
        let size = serialized_size(self, MAX_SESSION_SNAPSHOT_BYTES)?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(size)
            .map_err(|_| invalid_snapshot())?;
        serde_json::to_writer(&mut bytes, self).map_err(|_| invalid_snapshot())?;
        debug_assert_eq!(bytes.len(), size);
        Ok(bytes)
    }
}

fn serialized_size(value: &impl Serialize, maximum: usize) -> Result<usize> {
    struct Counter {
        size: usize,
        maximum: usize,
    }
    impl io::Write for Counter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.size = self
                .size
                .checked_add(bytes.len())
                .filter(|size| *size <= self.maximum)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "session snapshot exceeds limit",
                    )
                })?;
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut counter = Counter { size: 0, maximum };
    serde_json::to_writer(&mut counter, value).map_err(|_| invalid_snapshot())?;
    Ok(counter.size)
}

pub(crate) fn validate_windows_runtime_overrides(
    overrides: Option<&RuntimeOverrides>,
) -> Result<()> {
    let Some(overrides) = overrides else {
        return Ok(());
    };
    serialized_size(overrides, MAX_RUNTIME_OVERRIDES_BYTES)?;
    if let Some(tun) = &overrides.tun {
        if tun.file_descriptor.is_some_and(|fd| fd != 0) {
            return Err(Error::new(
                E_FAIL,
                "Windows VPN runtimeOverrides does not accept tun.fileDescriptor",
            ));
        }
        if tun.mtu.is_some_and(|mtu| !(1_280..=1_400).contains(&mtu)) {
            return Err(Error::new(
                E_FAIL,
                "Windows VPN runtimeOverrides tun.mtu must be 1280..=1400",
            ));
        }
        if tun.include_uid.is_some()
            || tun.include_uid_range.is_some()
            || tun.exclude_uid.is_some()
            || tun.exclude_uid_range.is_some()
        {
            return Err(Error::new(
                E_FAIL,
                "Windows VPN runtimeOverrides does not accept UID filters",
            ));
        }
    }
    if let Some(controller) = &overrides.controller
        && controller
            .unix
            .as_deref()
            .is_some_and(|path| !path.is_empty())
    {
        return Err(Error::new(
            E_FAIL,
            "Windows VPN runtimeOverrides does not support Unix Controller",
        ));
    }
    Ok(())
}

fn validate_http_snapshot(input: Option<&HttpSessionSnapshot>) -> Result<()> {
    if let Some(input) = input {
        serialized_size(&input.settings, MAX_HTTP_SETTINGS_BYTES)?;
        let document = match (!input.documents.is_empty(), !input.plugins.is_empty()) {
            (true, false) => Document::parse_documents(&input.documents),
            (false, true) => Document::parse_managed(&input.plugins),
            _ => return Err(invalid_snapshot()),
        }
        .map_err(|_| invalid_snapshot())?;
        let candidate = document.candidate();
        let requires_ca = candidate
            .requires_ca(&input.settings)
            .map_err(|_| invalid_snapshot())?;
        if requires_ca != input.ca_identity.is_some() {
            return Err(invalid_snapshot());
        }
    }
    Ok(())
}
fn validate_config_yaml(config_yaml: &str) -> Result<()> {
    if config_yaml.is_empty() || config_yaml.len() > MAX_CONFIG_BYTES {
        return Err(Error::new(
            E_FAIL,
            "invalid Windows Vole configuration size",
        ));
    }
    Ok(())
}

pub(super) fn session_directory(local_folder: &Path, create: bool) -> Result<PathBuf> {
    let sessions = local_folder.join(SESSION_DIRECTORY);
    if create {
        fs::create_dir_all(&sessions).map_err(windows_error)?;
    }
    for path in [
        local_folder.join("vole"),
        local_folder.join("vole/windows"),
        sessions.clone(),
    ] {
        reject_reparse_point(&path)?;
    }
    Ok(sessions)
}

fn reject_reparse_point(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path).map_err(windows_error)?;
    if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(Error::new(
            E_FAIL,
            "invalid Windows session snapshot directory",
        ));
    }
    Ok(())
}

fn is_session_file_name(name: &str) -> bool {
    name.len() == 69
        && name.ends_with(".json")
        && name[..64]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn is_private_file_name(name: &str) -> bool {
    name.strip_suffix(".http-ca.dpapi").is_some_and(|digest| {
        digest.len() == 64
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

pub(super) fn read_regular_file(path: &Path, maximum: u64) -> Result<Vec<u8>> {
    // Inspect the opened object, not a path that could be replaced between a
    // metadata lookup and the read. Never follow a final reparse point.
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(windows_error)?;
    let metadata = file.metadata().map_err(windows_error)?;
    if !metadata.is_file()
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || metadata.len() == 0
        || metadata.len() > maximum
    {
        return Err(invalid_snapshot());
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(maximum + 1)
        .read_to_end(&mut bytes)
        .map_err(windows_error)?;
    if bytes.len() as u64 > maximum {
        return Err(invalid_snapshot());
    }
    Ok(bytes)
}

fn snapshot_digest(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    let mut output = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        write!(&mut output, "{byte:02x}").expect("writing to a String cannot fail");
    }
    output
}

fn invalid_snapshot() -> Error {
    Error::new(E_FAIL, "invalid Windows session snapshot")
}

fn windows_error(error: impl std::fmt::Display) -> Error {
    Error::new(E_FAIL, error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn publish_snapshot(
        local_folder: &Path,
        install_root: &Path,
        config_yaml: String,
        session_backend: Option<SessionBackend>,
        http: Option<HttpSessionInput<'_>>,
    ) -> Result<SessionReference> {
        SessionReference::publish(
            local_folder,
            install_root,
            config_yaml,
            None,
            session_backend,
            http,
            #[cfg(all(feature = "interop-test", feature = "interop-test-hy2-hop"))]
            None,
        )
    }

    #[test]
    fn snapshot_json_budget_counts_actual_escaping_before_allocation() {
        let value = "\\\n\"\u{0000}é";
        let expected = serde_json::to_vec(value).unwrap();
        assert_eq!(
            serialized_size(&value, expected.len()).unwrap(),
            expected.len()
        );
        assert!(serialized_size(&value, expected.len() - 1).is_err());
        let snapshot = SessionSnapshot {
            revision: SESSION_REVISION,
            config_yaml: "x".repeat(MAX_CONFIG_BYTES + 1),
            http: None,
            runtime_overrides: None,
            session_backend: None,
            #[cfg(all(feature = "interop-test", feature = "interop-test-hy2-hop"))]
            hy2_hop_witness: None,
        };
        assert!(snapshot.to_canonical_json().is_err());
    }

    #[test]
    fn snapshot_preserves_plugin_yaml_verbatim() {
        let documents = vec![
            "# comment\nrewrites: [{match: '^http://example\\.com/', action: reject}]\n".into(),
            "rewrites: [{match: '^http://a\\.example\\.com/', action: reject}]".into(),
        ];
        let settings = HttpSettings {
            rewrite_enabled: false,
            exclude_domains: (0..512)
                .map(|n| format!("h{n}.{}.{}.example.org", "a".repeat(60), "b".repeat(60)))
                .collect(),
            ..Default::default()
        };
        let snapshot = SessionSnapshot {
            revision: SESSION_REVISION,
            config_yaml: "tun: {enable: true}".into(),
            http: Some(HttpSessionSnapshot {
                documents: documents.clone(),
                plugins: Vec::new(),
                settings: settings.clone(),
                ca_identity: None,
            }),
            runtime_overrides: None,
            session_backend: None,
            #[cfg(all(feature = "interop-test", feature = "interop-test-hy2-hop"))]
            hy2_hop_witness: None,
        };
        snapshot.validate(Path::new(".")).unwrap();
        let encoded = snapshot.to_canonical_json().unwrap();
        let restored: SessionSnapshot = serde_json::from_slice(&encoded).unwrap();
        restored.validate(Path::new(".")).unwrap();
        assert_eq!(
            restored.http_snapshot(),
            Some((documents.as_slice(), &settings))
        );
        assert_eq!(restored.to_canonical_json().unwrap(), encoded);
    }

    fn install_root() -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("bin")).unwrap();
        fs::write(root.path().join("bin/proxy.exe"), b"fixture").unwrap();
        root
    }

    fn backend(arguments: &[&str]) -> SessionBackend {
        serde_json::from_value(serde_json::json!({
            "processes": [{
                "executableRelativePath": "bin\\proxy.exe",
                "arguments": arguments,
            }]
        }))
        .unwrap()
    }

    #[test]
    fn token_accepts_only_the_canonical_session_digest() {
        let digest = "0123456789abcdef".repeat(4);
        let reference = SessionReference::parse(&format!("vole-session-v2:{digest}")).unwrap();
        assert_eq!(reference.file_name(), format!("{digest}.json"));

        for token in [
            digest.clone(),
            format!("vole-v1:{digest}"),
            format!("vole-session-v3:{digest}"),
            format!("vole-session-v2:{}", digest.to_uppercase()),
            "vole-session-v2:../session.json".to_owned(),
            "vole-session-v2:00".to_owned(),
        ] {
            assert!(SessionReference::parse(&token).is_err(), "accepted {token}");
        }
    }

    #[test]
    fn publication_covers_process_order_and_arguments() {
        let local = tempfile::tempdir().unwrap();
        let install = install_root();
        let first = publish_snapshot(
            local.path(),
            install.path(),
            "tun:\n  enable: true\n".to_owned(),
            Some(backend(&["run", "one"])),
            None,
        )
        .unwrap();
        let same = publish_snapshot(
            local.path(),
            install.path(),
            "tun:\n  enable: true\n".to_owned(),
            Some(backend(&["run", "one"])),
            None,
        )
        .unwrap();
        let changed = publish_snapshot(
            local.path(),
            install.path(),
            "tun:\n  enable: true\n".to_owned(),
            Some(backend(&["run", "two"])),
            None,
        )
        .unwrap();

        assert_eq!(first, same);
        assert_ne!(first, changed);
        assert_eq!(
            first
                .read(local.path(), install.path())
                .unwrap()
                .config_yaml(),
            "tun:\n  enable: true\n"
        );
    }

    #[test]
    fn read_rejects_tampering_and_noncanonical_json() {
        let local = tempfile::tempdir().unwrap();
        let install = install_root();
        let reference = publish_snapshot(
            local.path(),
            install.path(),
            "tun:\n  enable: true\n".to_owned(),
            None,
            None,
        )
        .unwrap();
        fs::write(
            local
                .path()
                .join(SESSION_DIRECTORY)
                .join(reference.file_name()),
            b"changed",
        )
        .unwrap();
        assert!(reference.read(local.path(), install.path()).is_err());
    }

    #[test]
    fn snapshot_rejects_an_explicit_null_backend() {
        assert!(
            serde_json::from_value::<SessionSnapshot>(serde_json::json!({
                "revision": 2,
                "configYaml": "tun:\n  enable: true\n",
                "sessionBackend": null
            }))
            .is_err()
        );
    }

    #[test]
    fn cleanup_retains_current_and_previous_sessions() {
        let local = tempfile::tempdir().unwrap();
        let install = install_root();
        let publish = |yaml: &str| {
            publish_snapshot(local.path(), install.path(), yaml.to_owned(), None, None).unwrap()
        };
        let first = publish("first");
        let second = publish("second");
        let third = publish("third");
        fs::write(
            local.path().join(SESSION_DIRECTORY).join("staging-old"),
            b"x",
        )
        .unwrap();

        third.prune(local.path(), Some(&second)).unwrap();
        let sessions = local.path().join(SESSION_DIRECTORY);
        assert!(!sessions.join(first.file_name()).exists());
        assert!(sessions.join(second.file_name()).exists());
        assert!(sessions.join(third.file_name()).exists());
        assert!(!sessions.join("staging-old").exists());
    }

    #[test]
    fn snapshot_identity_and_readback_include_the_http_addendum() {
        let local = tempfile::tempdir().unwrap();
        let install = install_root();
        let main = "tun: {enable: true}".to_owned();
        let initial =
            publish_snapshot(local.path(), install.path(), main.clone(), None, None).unwrap();
        let http = vec!["rewrites: [{match: '^http://example\\.com/', action: reject}]".into()];
        let updated = publish_snapshot(
            local.path(),
            install.path(),
            main,
            None,
            Some(HttpSessionInput {
                documents: HttpSessionDocuments::Raw(http.clone()),
                settings: HttpSettings::default(),
                ca: None,
                package_family: "ExamplePackage",
            }),
        )
        .unwrap();
        assert_ne!(initial, updated);
        let snapshot = updated.read(local.path(), install.path()).unwrap();
        assert_eq!(
            snapshot.http_snapshot(),
            Some((http.as_slice(), &HttpSettings::default()))
        );
        assert!(!format!("{snapshot:?}").contains("action"));
    }

    #[test]
    fn private_ca_stays_outside_snapshot_and_cannot_cross_session_tokens() {
        let local = tempfile::tempdir().unwrap();
        let install = install_root();
        let ca = crate::http_processing::private_context::test_material();
        let documents: Vec<String> = vec![
            "mitm: ['example.com']\nrewrites: [{match: '^https://example\\.com/ad', action: reject-dict}]".into(),
        ];
        let settings = HttpSettings {
            mitm_enabled: true,
            ..Default::default()
        };
        let publish = |main: &str| {
            publish_snapshot(
                local.path(),
                install.path(),
                main.to_owned(),
                None,
                Some(HttpSessionInput {
                    documents: HttpSessionDocuments::Raw(documents.clone()),
                    settings: settings.clone(),
                    ca: Some(&ca),
                    package_family: "ExamplePackage",
                }),
            )
            .unwrap()
        };
        let first = publish("rules: [MATCH,DIRECT]");
        assert_eq!(first, publish("rules: [MATCH,DIRECT]"));
        let second = publish("rules: [MATCH,REJECT]");
        assert_ne!(first, second);
        let snapshot = first.read(local.path(), install.path()).unwrap();
        let restored = first
            .read_http_ca(local.path(), "ExamplePackage", &snapshot)
            .unwrap()
            .unwrap();
        assert_eq!(restored.identity().unwrap(), ca.identity().unwrap());
        let encoded = snapshot.to_canonical_json().unwrap();
        let encoded = std::str::from_utf8(&encoded).unwrap();
        assert!(!encoded.contains("PRIVATE KEY"));
        assert!(!encoded.contains("privateKey"));
        assert!(!encoded.contains("BEGIN CERTIFICATE"));
        let sessions = local.path().join(SESSION_DIRECTORY);
        fs::copy(
            sessions.join(first.private_file_name()),
            sessions.join(second.private_file_name()),
        )
        .unwrap();
        let snapshot = second.read(local.path(), install.path()).unwrap();
        assert!(
            second
                .read_http_ca(local.path(), "ExamplePackage", &snapshot)
                .is_err()
        );
    }

    #[test]
    fn snapshot_supports_managed_http_plugins_and_runtime_overrides() {
        use crate::config::live_update::{ControllerRuntimeOverrides, TunRuntimeOverrides};

        let local = tempfile::tempdir().unwrap();
        let install = install_root();
        let yaml = "rewrites: [{match: '^http://example\\.com/', action: reject}]";
        let digest = snapshot_digest(yaml.as_bytes());
        let plugin = PluginInput {
            id: "plugin-a".into(),
            yaml: yaml.into(),
            digest,
            scripts: Default::default(),
        };
        let overrides = RuntimeOverrides {
            mode: Some("rule".into()),
            ipv6: Some(false),
            tun: Some(TunRuntimeOverrides {
                enable: Some(true),
                file_descriptor: Some(0),
                mtu: Some(1400),
                auto_route: Some(true),
                auto_detect_interface: Some(true),
                ..Default::default()
            }),
            controller: Some(ControllerRuntimeOverrides {
                http: Some("127.0.0.1:0".into()),
                tls: Some(String::new()),
                unix: Some(String::new()),
                secret: Some(zeroize::Zeroizing::new("secret-token".into())),
                routing_mark: None,
            }),
        };
        let reference = SessionReference::publish(
            local.path(),
            install.path(),
            "rules: ['MATCH,DIRECT']".into(),
            Some(overrides.clone()),
            None,
            Some(HttpSessionInput {
                documents: HttpSessionDocuments::Managed(vec![plugin.clone()]),
                settings: HttpSettings::default(),
                ca: None,
                package_family: "ExamplePackage",
            }),
            #[cfg(all(feature = "interop-test", feature = "interop-test-hy2-hop"))]
            None,
        )
        .unwrap();
        let restored = reference.read(local.path(), install.path()).unwrap();
        assert_eq!(restored.runtime_overrides(), Some(&overrides));
        match restored.http_snapshot_inputs() {
            Some((HttpSnapshotDocuments::Managed(plugins), _)) => {
                assert!(plugins == [plugin]);
            }
            _ => panic!("expected managed plugin snapshot"),
        }

        // Invalid Windows UWP runtimeOverrides must be rejected.
        let bad_mtu = RuntimeOverrides {
            tun: Some(TunRuntimeOverrides {
                mtu: Some(1500),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(validate_windows_runtime_overrides(Some(&bad_mtu)).is_err());

        let bad_fd = RuntimeOverrides {
            tun: Some(TunRuntimeOverrides {
                file_descriptor: Some(7),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(validate_windows_runtime_overrides(Some(&bad_fd)).is_err());

        let bad_unix = RuntimeOverrides {
            controller: Some(ControllerRuntimeOverrides {
                unix: Some("/tmp/vole.sock".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(validate_windows_runtime_overrides(Some(&bad_unix)).is_err());

        let bad_uid = RuntimeOverrides {
            tun: Some(TunRuntimeOverrides {
                exclude_uid: Some(vec![1000]),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(validate_windows_runtime_overrides(Some(&bad_uid)).is_err());
    }
}
