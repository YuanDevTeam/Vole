use std::{io, net::Ipv4Addr, path::Path};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::{
    config::{Config, Hysteria2OutboundConfig, ProxyProtocol},
    outbound::hysteria2::hop_observer,
};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct HopWitness {
    #[serde(rename = "runID")]
    run_id: String,
    #[serde(rename = "windowID")]
    window_id: String,
    #[serde(rename = "acceptanceWindowID")]
    acceptance_window_id: String,
    #[serde(rename = "profileID")]
    profile_id: String,
    processing_mode: String,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct HopTarget {
    pub(crate) peer_ipv4: Ipv4Addr,
    pub(crate) candidate_ports: Vec<u16>,
    pub(crate) obfuscated: bool,
}

impl HopTarget {
    pub(crate) fn matches_node(&self, node: &Hysteria2OutboundConfig) -> bool {
        node.address.parse::<Ipv4Addr>() == Ok(self.peer_ipv4)
            && self.candidate_ports.contains(&node.port)
            && node
                .hopping
                .as_ref()
                .is_some_and(|hopping| hopping.ports == self.candidate_ports)
            && node.realm.is_none()
            && node.gecko.is_none()
            && node.obfs_password.is_some() == self.obfuscated
    }
}

impl HopWitness {
    pub(crate) fn validate_scope(&self) -> io::Result<()> {
        if hex_id(&self.run_id)
            && self.window_id.strip_prefix('w').is_some_and(hex_id)
            && slug(&self.profile_id, 64)
            && slug(&self.processing_mode, 32)
            && self.acceptance_window_id == format!("{}::{}", self.profile_id, self.processing_mode)
        {
            return Ok(());
        }
        Err(io::Error::other(
            "invalid scoped Windows HY2 witness identity",
        ))
    }

    pub(crate) fn validate_inputs(
        &self,
        config: &Config,
        destinations: &[Ipv4Addr],
    ) -> io::Result<HopTarget> {
        self.validate_scope()?;
        if let [proxy] = config.proxies.as_slice()
            && let ProxyProtocol::Hysteria2(node) = &proxy.protocol
            && proxy.udp
            && proxy.dialer_proxy.is_none()
            && proxy.smux.is_none()
            && config
                .providers
                .as_ref()
                .is_none_or(|providers| providers.proxies.is_empty() && providers.rules.is_empty())
            && config.tun.enable
            && !config.ipv6
            && node.realm.is_none()
            && node.gecko.is_none()
            && let Ok(peer_ipv4) = node.address.parse::<Ipv4Addr>()
            && peer_ipv4.is_private()
            && destinations.contains(&peer_ipv4)
            && let Some(hopping) = &node.hopping
            && (2..=64).contains(&hopping.ports.len())
            && hopping.ports.contains(&node.port)
        {
            return Ok(HopTarget {
                peer_ipv4,
                candidate_ports: hopping.ports.clone(),
                obfuscated: node.obfs_password.is_some(),
            });
        }
        Err(io::Error::other(
            "Windows HY2 witness requires a single private IPv4 hopping node",
        ))
    }
}

fn hex_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn slug(value: &str, max_len: usize) -> bool {
    let bytes = value.as_bytes();
    (1..=max_len).contains(&bytes.len())
        && bytes
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes
            .last()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Receipt {
    #[serde(flatten)]
    scope: HopWitness,
    schema_version: u8,
    clock: &'static str,
    #[serde(rename = "peerIPv4")]
    peer_ipv4: Ipv4Addr,
    candidate_ports: Vec<u16>,
    #[serde(rename = "sessionHostPID")]
    session_host_pid: u32,
    row_count: usize,
    sha256: String,
    receipt_base64: String,
}

pub(crate) fn emit(local_folder: &Path) {
    let Some((scope, target, row_count, bytes)) = hop_observer::seal_windows() else {
        return;
    };
    let receipt = Receipt {
        candidate_ports: target.candidate_ports,
        scope,
        schema_version: 1,
        clock: "QPC",
        peer_ipv4: target.peer_ipv4,
        session_host_pid: std::process::id(),
        row_count,
        sha256: Sha256::digest(&bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
        receipt_base64: STANDARD.encode(bytes),
    };
    if let Ok(receipt) = serde_json::to_vec(&receipt) {
        // This evidence remains unavailable if the existing stream cannot be
        // verified or has no room. Never rotate or truncate it for a witness.
        let _ = super::log::append_hop_receipt(local_folder, &receipt);
    }
}

pub(crate) fn monotonic_ns() -> io::Result<u64> {
    use std::sync::OnceLock;
    use windows::Win32::System::Performance::{QueryPerformanceCounter, QueryPerformanceFrequency};

    static FREQUENCY: OnceLock<Option<u64>> = OnceLock::new();
    let frequency = FREQUENCY
        .get_or_init(|| {
            let mut frequency = 0;
            // SAFETY: the frequency output is writable for this call.
            unsafe { QueryPerformanceFrequency(&mut frequency) }.ok()?;
            u64::try_from(frequency)
                .ok()
                .filter(|frequency| *frequency != 0)
        })
        .ok_or(io::ErrorKind::InvalidData)?;
    let mut ticks = 0;
    // SAFETY: the counter output is writable for this call.
    unsafe { QueryPerformanceCounter(&mut ticks) }.map_err(io::Error::other)?;
    let ticks = u64::try_from(ticks).map_err(io::Error::other)?;
    u64::try_from(u128::from(ticks) * 1_000_000_000 / u128::from(frequency))
        .map_err(io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const TEST_PEER: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 12);
    const TEST_DESTINATIONS: [Ipv4Addr; 3] = [
        Ipv4Addr::new(10, 200, 0, 10),
        Ipv4Addr::new(10, 200, 0, 11),
        TEST_PEER,
    ];

    #[test]
    fn hy2_witness_scope_validates_identifiers_and_rejects_unknown_fields() {
        let mut scope = json!({
            "runID": "0123456789abcdef0123456789abcdef",
            "windowID": "w0123456789abcdef0123456789abcdef",
            "acceptanceWindowID": "hy2-hop-fixture::mode-a",
            "profileID": "hy2-hop-fixture",
            "processingMode": "mode-a"
        });
        let witness: HopWitness = serde_json::from_value(scope.clone()).unwrap();
        witness.validate_scope().unwrap();

        for (field, invalid) in [
            ("runID", "0123456789abcdef0123456789abcdeF"),
            ("windowID", "../windows-vpn-session.log"),
            ("processingMode", "UPPER"),
            ("processingMode", ""),
            ("acceptanceWindowID", "other-profile::mode-a"),
            ("profileID", "-leading-dash"),
        ] {
            let old = std::mem::replace(&mut scope[field], json!(invalid));
            let witness: HopWitness = serde_json::from_value(scope.clone()).unwrap();
            assert!(witness.validate_scope().is_err());
            scope[field] = old;
        }
        scope["path"] = json!("ignored-path");
        assert!(serde_json::from_value::<HopWitness>(scope).is_err());
    }

    #[test]
    fn hy2_witness_inputs_derive_target_from_validated_node_without_providers() {
        let yaml = br#"
ipv6: false
tun:
  enable: true
proxies:
  - name: edge
    type: hysteria2
    server: 10.200.0.12
    port: 30000
    ports: "30000-30015"
    hop-interval: 5
    udp: true
    password: synthetic
    sni: fixture.invalid
"#;
        let config = Config::parse_yaml(yaml).unwrap();
        let witness: HopWitness = serde_json::from_value(json!({
            "runID": "0123456789abcdef0123456789abcdef",
            "windowID": "w0123456789abcdef0123456789abcdef",
            "acceptanceWindowID": "hy2-hop-fixture::mode-a",
            "profileID": "hy2-hop-fixture",
            "processingMode": "mode-a"
        }))
        .unwrap();
        let target = witness
            .validate_inputs(&config, &TEST_DESTINATIONS)
            .unwrap();
        assert_eq!(target.peer_ipv4, TEST_PEER);
        assert_eq!(target.candidate_ports, (30000..=30015).collect::<Vec<_>>());
        assert!(!target.obfuscated);
        let ProxyProtocol::Hysteria2(node) = &config.proxies[0].protocol else {
            panic!("expected Hysteria2 proxy");
        };
        assert!(target.matches_node(node));

        // Peer outside scoped egress destinations must be rejected.
        assert!(
            witness
                .validate_inputs(&config, &TEST_DESTINATIONS[..2])
                .is_err()
        );

        let with_provider = br#"
ipv6: false
tun:
  enable: true
proxies:
  - name: edge
    type: hysteria2
    server: 10.200.0.12
    port: 30000
    ports: "30000-30015"
    hop-interval: 5
    udp: true
    password: synthetic
    sni: fixture.invalid
rule-providers:
  extra:
    type: inline
    behavior: domain
    payload:
      - "+.example.invalid"
"#;
        let config_with_provider = Config::parse_yaml(with_provider).unwrap();
        assert!(
            witness
                .validate_inputs(&config_with_provider, &TEST_DESTINATIONS)
                .is_err()
        );
    }
}
