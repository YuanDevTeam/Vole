//! Startup resources are owned by the host; a live candidate only replaces graphs.
use super::providers::ProviderTemplate;
use crate::config::yaml::{Mapping, Value};
use crate::{Result, VoleError};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::fmt;
use zeroize::{Zeroize, Zeroizing};
#[cfg(any(feature = "invoke", test))]
use {
    super::Config,
    crate::resource::config_apply::ConfigPatch,
    std::{path::Path, sync::Arc},
};

fn deserialize_opt_zeroizing<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<Zeroizing<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer).map(|value| value.map(Zeroizing::new))
}

fn serialize_opt_zeroizing<S>(
    value: &Option<Zeroizing<String>>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error>
where
    S: Serializer,
{
    match value {
        Some(value) => serializer.serialize_str(value.as_str()),
        None => serializer.serialize_none(),
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct TunRuntimeOverrides {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) enable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) file_descriptor: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) mtu: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) auto_route: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) auto_detect_interface: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) include_uid: Option<Vec<u32>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) include_uid_range: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) exclude_uid: Option<Vec<u32>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) exclude_uid_range: Option<Vec<String>>,
}

#[derive(Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct ControllerRuntimeOverrides {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) http: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) tls: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) unix: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_zeroizing",
        serialize_with = "serialize_opt_zeroizing"
    )]
    pub(crate) secret: Option<Zeroizing<String>>,
    #[serde(skip)]
    pub(crate) routing_mark: Option<u32>,
}

impl fmt::Debug for ControllerRuntimeOverrides {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControllerRuntimeOverrides")
            .field("http", &self.http)
            .field("tls", &self.tls)
            .field("unix", &self.unix)
            .field("secret", &self.secret.as_ref().map(|_| "<redacted>"))
            .field("routing_mark", &self.routing_mark)
            .finish()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct RuntimeOverrides {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) ipv6: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) tun: Option<TunRuntimeOverrides>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) controller: Option<ControllerRuntimeOverrides>,
}

impl RuntimeOverrides {
    pub(crate) fn is_empty(&self) -> bool {
        self.mode.is_none()
            && self.ipv6.is_none()
            && self.tun.is_none()
            && self.controller.is_none()
    }

    /// Startup-locked host bindings replayed on live `PUT /configs` replacements.
    /// Runtime `mode` is intentionally excluded because it can change via `PATCH /configs`.
    pub(crate) fn persistent(&self) -> Option<Self> {
        let copy = Self {
            mode: None,
            ipv6: self.ipv6,
            tun: self.tun.clone(),
            controller: self.controller.clone(),
        };
        (!copy.is_empty()).then_some(copy)
    }

    pub(crate) fn apply_to_mapping(&self, base: &mut Mapping, include_mode: bool) -> Result<()> {
        if include_mode && let Some(mode) = &self.mode {
            base.insert("mode".into(), Value::String(mode.clone()));
        }
        if let Some(ipv6) = self.ipv6 {
            base.insert("ipv6".into(), Value::Bool(ipv6));
        }
        if let Some(tun_ov) = &self.tun {
            let entry = base
                .entry(Value::String("tun".into()))
                .or_insert_with(|| Value::Mapping(Mapping::new()));
            if entry.is_null() {
                *entry = Value::Mapping(Mapping::new());
            }
            let tun = entry
                .as_mapping_mut()
                .ok_or_else(|| VoleError::InvalidConfig("tun must be a mapping".into()))?;
            if let Some(enable) = tun_ov.enable {
                tun.insert("enable".into(), Value::Bool(enable));
                if !enable && tun_ov.file_descriptor.is_none() {
                    tun.remove("file-descriptor");
                }
            }
            if let Some(fd) = tun_ov.file_descriptor {
                tun.insert("file-descriptor".into(), Value::Number(fd.into()));
            }
            if let Some(mtu) = tun_ov.mtu {
                tun.insert("mtu".into(), Value::Number(mtu.into()));
            }
            if let Some(auto_route) = tun_ov.auto_route {
                tun.insert("auto-route".into(), Value::Bool(auto_route));
            }
            if let Some(auto_detect_interface) = tun_ov.auto_detect_interface {
                tun.insert(
                    "auto-detect-interface".into(),
                    Value::Bool(auto_detect_interface),
                );
            }
            if let Some(include_uid) = &tun_ov.include_uid {
                tun.insert(
                    "include-uid".into(),
                    Value::Sequence(
                        include_uid
                            .iter()
                            .copied()
                            .map(|uid| Value::Number(uid.into()))
                            .collect(),
                    ),
                );
            }
            if let Some(include_uid_range) = &tun_ov.include_uid_range {
                tun.insert(
                    "include-uid-range".into(),
                    Value::Sequence(
                        include_uid_range
                            .iter()
                            .cloned()
                            .map(Value::String)
                            .collect(),
                    ),
                );
            }
            if let Some(exclude_uid) = &tun_ov.exclude_uid {
                tun.insert(
                    "exclude-uid".into(),
                    Value::Sequence(
                        exclude_uid
                            .iter()
                            .copied()
                            .map(|uid| Value::Number(uid.into()))
                            .collect(),
                    ),
                );
            }
            if let Some(exclude_uid_range) = &tun_ov.exclude_uid_range {
                tun.insert(
                    "exclude-uid-range".into(),
                    Value::Sequence(
                        exclude_uid_range
                            .iter()
                            .cloned()
                            .map(Value::String)
                            .collect(),
                    ),
                );
            }
        }
        if let Some(ctrl) = &self.controller {
            for (key, value) in [
                ("external-controller", ctrl.http.as_deref()),
                ("external-controller-tls", ctrl.tls.as_deref()),
                ("external-controller-unix", ctrl.unix.as_deref()),
                ("secret", ctrl.secret.as_deref().map(String::as_str)),
            ] {
                if let Some(value) = value
                    && let Some(Value::String(mut old)) =
                        base.insert(key.into(), Value::String(value.to_owned()))
                {
                    old.zeroize();
                }
            }
            if let Some(mark) = ctrl.routing_mark {
                base.insert(
                    "external-controller-routing-mark".into(),
                    Value::Number(mark.into()),
                );
            }
        }
        Ok(())
    }
}

pub(crate) fn config_digest(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

pub(crate) fn extract_raw_tun_mtu(base: &Value) -> Result<Option<u16>> {
    let Some(tun) = base.get("tun") else {
        return Ok(None);
    };
    if tun.is_null() {
        return Ok(None);
    }
    let tun = tun
        .as_mapping()
        .ok_or_else(|| VoleError::InvalidConfig("tun must be a mapping".into()))?;
    let Some(mtu) = tun.get("mtu") else {
        return Ok(None);
    };
    if mtu.is_null() {
        return Ok(None);
    }
    let Some(value) = mtu.as_u64().and_then(|v| u16::try_from(v).ok()) else {
        return Err(VoleError::InvalidConfig(
            "tun.mtu must be 0 or 1280..65535".into(),
        ));
    };
    if value == 0 {
        return Ok(None);
    }
    if value < 1_280 {
        return Err(VoleError::InvalidConfig(
            "tun.mtu must be 0 or 1280..65535".into(),
        ));
    }
    Ok(Some(value))
}

impl ProviderTemplate {
    #[cfg(any(feature = "invoke", test))]
    pub(crate) fn update_yaml(bytes: &[u8], directory: &Path) -> Result<Arc<Self>> {
        let mut template = Self::extract(super::yaml::parse(bytes)?)?;
        template.identity_directory = Some(directory.to_owned());
        template.config_digest = Some(config_digest(bytes));
        template.raw_tun_mtu = extract_raw_tun_mtu(&template.base)?;
        Ok(Arc::new(template))
    }
    pub(crate) fn apply_runtime_overrides(
        &mut self,
        overrides: &RuntimeOverrides,
        include_mode: bool,
    ) -> Result<()> {
        let base = self
            .base
            .as_mapping_mut()
            .ok_or_else(|| VoleError::InvalidConfig("invalid configuration candidate".into()))?;
        overrides.apply_to_mapping(base, include_mode)?;
        self.runtime_overrides = overrides.persistent();
        Ok(())
    }
    #[cfg(any(feature = "invoke", test))]
    pub(crate) fn set_mode(&mut self, mode: &str) -> Result<()> {
        let base = self
            .base
            .as_mapping_mut()
            .ok_or_else(|| VoleError::InvalidConfig("invalid configuration candidate".into()))?;
        base.insert("mode".into(), Value::String(mode.to_owned()));
        Ok(())
    }
    #[cfg(any(feature = "invoke", test))]
    pub(crate) fn patched(&self, patch: &ConfigPatch) -> Result<Arc<Self>> {
        let mut next = self.clone();
        let base = next
            .base
            .as_mapping_mut()
            .ok_or_else(|| VoleError::InvalidConfig("invalid configuration candidate".into()))?;
        for (key, value) in [
            ("mode", patch.mode.as_deref()),
            ("log-level", patch.log_level.as_deref()),
            ("find-process-mode", patch.find_process_mode.as_deref()),
            ("interface-name", patch.interface_name.as_deref()),
        ] {
            if let Some(value) = value {
                base.insert(key.into(), Value::String(value.into()));
            }
        }
        if let Some(value) = patch.tcp_concurrent {
            base.insert("tcp-concurrent".into(), Value::Bool(value));
        }
        if let Some(value) = patch.sniffing {
            let sniffer = base
                .entry(Value::String("sniffer".into()))
                .or_insert_with(|| Value::Mapping(Mapping::new()))
                .as_mapping_mut()
                .ok_or_else(|| {
                    VoleError::InvalidConfig("invalid configuration candidate".into())
                })?;
            sniffer.insert("enable".into(), Value::Bool(value));
        }
        Ok(Arc::new(next))
    }
}

#[cfg(any(feature = "invoke", test))]
pub(crate) fn startup_compatible(current: &Config, next: &Config) -> bool {
    // The adapter lease owns the system resolver until stop. Reloading a
    // graph cannot remove an old resolver or install a newly requested one.
    #[cfg(all(windows, feature = "windows-wintun"))]
    if current.tun.enable && current.tun.auto_route {
        use crate::platform::windows_wintun_plan::resolver;
        if resolver(&current.tun, &current.dns) != resolver(&next.tun, &next.dns) {
            return false;
        }
    }
    let host_overrides_mtu = current
        .runtime_overrides()
        .and_then(|overrides| overrides.tun.as_ref())
        .and_then(|tun| tun.mtu)
        .is_some();
    let active_dns_listen =
        |config: &Config| config.dns.enable.then_some(config.dns.listen).flatten();
    current.tls == next.tls
        && current.ipv6 == next.ipv6
        && current.external_controller == next.external_controller
        && current.inbounds == next.inbounds
        && current.mixed_port == next.mixed_port
        && current.tun == next.tun
        && (!host_overrides_mtu || current.raw_tun_mtu() == next.raw_tun_mtu())
        && current.profile == next.profile
        && current.geodata_update == next.geodata_update
        && active_dns_listen(current) == active_dns_listen(next)
        && current.dns.fake_ip.enabled == next.dns.fake_ip.enabled
        && current.dns.fake_ip.range == next.dns.fake_ip.range
        && current.dns.fake_ip.range6 == next.dns.fake_ip.range6
        && (!current.dns.fake_ip.enabled || current.dns.ipv6 == next.dns.ipv6)
        && (!(current.tun.enable && current.tun.file_descriptor == 0 && current.tun.auto_route)
            || current.egress == next.egress)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{FindProcessMode, Mode, providers::ProviderContents};
    #[test]
    fn patch_keeps_provider_identity_and_maps_the_actual_api_sniffing_field() {
        let config=Config::parse_yaml(b"sniffer: {enable: true, sniff: {TLS: {ports: [443]}}}\nproxy-providers: {fixture: {type: inline, payload: [{name: edge, type: direct}]}}\nproxy-groups: [{name: chosen, type: select, use: [fixture]}]\nrules: ['MATCH,chosen']\n").unwrap();
        let template = config.providers.unwrap();
        let next = template
            .patched(&ConfigPatch {
                mode: Some("direct".into()),
                log_level: Some("warning".into()),
                sniffing: Some(false),
                tcp_concurrent: Some(true),
                find_process_mode: Some("off".into()),
                interface_name: Some("eth0".into()),
            })
            .unwrap();
        assert_eq!(next.proxies, template.proxies);
        assert!(next.base.get("sniffing").is_none());
        let next = next.materialize(&ProviderContents::new()).unwrap();
        assert_eq!(next.mode, Mode::Direct);
        assert!(!next.sniffer.enable);
        assert!(next.connections.tcp_concurrent);
        assert_eq!(next.find_process_mode, FindProcessMode::Off);
    }

    #[test]
    fn startup_compatible_requires_restart_when_active_dns_listen_changes() {
        let base = Config::parse_yaml(
            b"dns:\n  enable: true\n  listen: 127.0.0.1:7874\n  nameserver: [223.5.5.5]\nrules: ['MATCH,DIRECT']\n",
        )
        .unwrap();
        let same = Config::parse_yaml(
            b"dns:\n  enable: true\n  listen: 127.0.0.1:7874\n  nameserver: [119.29.29.29]\nrules: ['MATCH,DIRECT']\n",
        )
        .unwrap();
        let moved = Config::parse_yaml(
            b"dns:\n  enable: true\n  listen: 127.0.0.1:7875\n  nameserver: [223.5.5.5]\nrules: ['MATCH,DIRECT']\n",
        )
        .unwrap();
        let removed = Config::parse_yaml(
            b"dns:\n  enable: true\n  nameserver: [223.5.5.5]\nrules: ['MATCH,DIRECT']\n",
        )
        .unwrap();
        assert!(startup_compatible(&base, &same));
        assert!(!startup_compatible(&base, &moved));
        assert!(!startup_compatible(&base, &removed));
    }
    #[test]
    fn live_candidates_reject_startup_resource_changes_but_allow_new_routes() {
        let config = Config::parse_yaml(b"ipv6: false\nrules: ['MATCH,DIRECT']\n").unwrap();
        for yaml in [
            b"ipv6: true\nrules: ['MATCH,DIRECT']\n".as_slice(),
            b"ipv6: false\nmixed-port: 1080\nrules: ['MATCH,DIRECT']\n",
            b"ipv6: false\nexternal-controller: 127.0.0.1:9090\nrules: ['MATCH,DIRECT']\n",
            b"ipv6: false\ndns: {enhanced-mode: fake-ip}\nrules: ['MATCH,DIRECT']\n",
        ] {
            let next = Config::parse_yaml(yaml).unwrap();
            assert!(!startup_compatible(&config, &next));
        }
        let next = Config::parse_yaml(b"ipv6: false\nrules: ['MATCH,REJECT']\nlog-level: debug\n")
            .unwrap();
        assert!(startup_compatible(&config, &next));
    }

    #[test]
    fn runtime_overrides_apply_preserve_digest_and_guard_raw_tun_mtu() {
        let yaml = b"mode: rule\nipv6: true\ntun: {enable: false, auto-detect-interface: true}\nexternal-controller: 127.0.0.1:9090\nexternal-controller-tls: 127.0.0.1:9443\nexternal-controller-unix: /tmp/stale.sock\nrules: ['MATCH,DIRECT']\n";
        let overrides = RuntimeOverrides {
            mode: Some("global".into()),
            ipv6: Some(false),
            tun: Some(TunRuntimeOverrides {
                enable: Some(true),
                file_descriptor: Some(19),
                mtu: Some(1500),
                auto_route: Some(false),
                auto_detect_interface: Some(false),
                ..Default::default()
            }),
            controller: Some(ControllerRuntimeOverrides {
                http: Some("127.0.0.1:26790".into()),
                tls: Some(String::new()),
                unix: Some(String::new()),
                secret: Some(Zeroizing::new("secret-token".into())),
                routing_mark: None,
            }),
        };
        let started = Config::parse_yaml_with_overrides(yaml, None, Some(&overrides)).unwrap();
        assert_eq!(started.mode, Mode::Global);
        assert!(!started.ipv6);
        assert!(started.tun.enable);
        assert_eq!(started.tun.file_descriptor, 19);
        assert_eq!(started.tun.mtu, 1500);
        assert!(!started.tun.auto_route);
        assert!(!started.tun.auto_detect_interface);
        assert_eq!(started.raw_tun_mtu(), None);
        assert_eq!(started.config_digest(), Some(config_digest(yaml).as_str()));
        let controller = started.external_controller.as_ref().unwrap();
        assert_eq!(controller.listen.port(), 26790);
        assert!(controller.tls_listen.is_none());
        assert!(controller.unix_path.is_none());
        assert_eq!(controller.secret.as_deref(), Some("secret-token"));
        assert!(started.runtime_overrides().unwrap().mode.is_none());

        // Live reload changing rules (or toggling profile auto-detect-interface) stays compatible
        // because startup overrides replay before normalization.
        let same_mtu =
            b"mode: rule\nipv6: true\ntun: {enable: false, auto-detect-interface: true}\nrules: ['MATCH,REJECT']\n";
        let next_ok =
            Config::parse_yaml_with_overrides(same_mtu, None, started.runtime_overrides()).unwrap();
        assert!(!next_ok.tun.auto_detect_interface);
        assert!(startup_compatible(&started, &next_ok));

        // Explicit autoDetectInterface: true overrides a profile's auto-detect-interface: false.
        let force_detect = RuntimeOverrides {
            tun: Some(TunRuntimeOverrides {
                enable: Some(true),
                file_descriptor: Some(0),
                auto_route: Some(true),
                auto_detect_interface: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        };
        let forced = Config::parse_yaml_with_overrides(
            b"tun: {enable: false, file-descriptor: 9, auto-route: false, auto-detect-interface: false}\nrules: ['MATCH,DIRECT']\n",
            None,
            Some(&force_detect),
        )
        .unwrap();
        assert!(forced.tun.enable);
        assert_eq!(forced.tun.file_descriptor, 0);
        assert!(forced.tun.auto_route);
        assert!(forced.tun.auto_detect_interface);

        // Live reload explicitly setting a different tun.mtu requires reconnect even when host overrides mtu.
        let diff_mtu = b"mode: rule\nipv6: true\ntun: {mtu: 1400}\nrules: ['MATCH,REJECT']\n";
        let next_bad =
            Config::parse_yaml_with_overrides(diff_mtu, None, started.runtime_overrides()).unwrap();
        assert_eq!(next_bad.raw_tun_mtu(), Some(1400));
        assert!(!startup_compatible(&started, &next_bad));
    }
}
