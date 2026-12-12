//! Stateless local X.509 CA generation and trust-check leaf issuance for native hosts.
//! Uses `rcgen` + `x509-parser` so Apple/Android/desktop hosts never hand-roll ASN.1 DER.

use super::{InvokeFailure, InvokeResponse, RawRequestEnvelope, check_json_string_limit};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PublicKeyData,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::{json, value::RawValue};
use x509_parser::{parse_x509_certificate, time::ASN1Time};
use zeroize::Zeroizing;

const MAX_OVERHEAD: usize = 64 * 1024;
const MAX_IDENTITY_PEM_BYTES: usize = 32 * 1024;
const MAX_COMMON_NAME_BYTES: usize = 128;
const MAX_HOSTNAME_BYTES: usize = 253;
const DEFAULT_COMMON_NAME: &str = "Vole VPN";
const DEFAULT_VALIDITY_DAYS: u32 = 3650;
const MAX_VALIDITY_DAYS: u32 = 3650;
const LEAF_CHECK_LIFETIME_SECS: i64 = 300;
const CLOCK_SKEW_SECS: i64 = 60;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GeneratePayload {
    common_name: Option<String>,
    validity_days: Option<u32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct IssueLeafPayload<'a> {
    #[serde(borrow)]
    certificate_pem: &'a RawValue,
    #[serde(borrow)]
    private_key_pem: &'a RawValue,
    hostname: String,
}

pub(super) enum Request {
    Generate {
        common_name: String,
        validity_days: u32,
    },
    IssueTrustCheckLeaf {
        certificate_pem: String,
        private_key_pem: Zeroizing<String>,
        hostname: String,
    },
}

#[derive(Serialize)]
#[serde(untagged)]
pub(super) enum SensitiveResponse {
    CertificateAuthority {
        #[serde(rename = "certificatePem")]
        certificate_pem: String,
        #[serde(rename = "certificateDerBase64")]
        certificate_der_base64: String,
        #[serde(rename = "privateKeyPem", serialize_with = "serialize_secret")]
        private_key_pem: Zeroizing<String>,
        #[serde(rename = "createdAt")]
        created_at: i64,
        #[serde(rename = "expiresAt")]
        expires_at: i64,
    },
}

impl SensitiveResponse {
    pub(super) fn text_bytes(&self) -> usize {
        match self {
            Self::CertificateAuthority {
                certificate_pem,
                certificate_der_base64,
                private_key_pem,
                ..
            } => {
                // PEM strings contain `\n`, which JSON escapes to 2 bytes (`\\n`).
                // Over-reserve slightly so serde_json writes into a single buffer without realloc.
                certificate_pem.len() * 2
                    + certificate_der_base64.len()
                    + private_key_pem.len() * 2
                    + 256
            }
        }
    }
}

fn serialize_secret<S: Serializer>(value: &str, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(value)
}

pub(super) fn decode_request(
    raw: &RawRequestEnvelope<'_>,
    envelope_len: usize,
) -> Result<Option<Request>, InvokeFailure> {
    if raw.method.get().len() > 6 * "generateCertificateAuthority".len() + 2 {
        return Ok(None);
    }
    let Ok(method) = serde_json::from_str::<String>(raw.method.get()) else {
        return Ok(None);
    };
    let payload = raw.payload.get();
    let payload_limit = match method.as_str() {
        "generateCertificateAuthority" => MAX_OVERHEAD,
        "issueTrustCheckLeaf" => 6 * (MAX_IDENTITY_PEM_BYTES * 2) + MAX_OVERHEAD,
        _ => return Ok(None),
    };
    if raw.instance_id.is_some() {
        return Err(InvokeFailure::invalid_request(
            "instanceId must be omitted for CA operations",
        ));
    }
    if payload.len() > payload_limit || envelope_len - payload.len() > MAX_OVERHEAD {
        return Err(InvokeFailure::invalid_request(
            "CA request exceeds its input limit",
        ));
    }
    if !payload.starts_with('{') {
        return Err(invalid_payload());
    }
    let request = match method.as_str() {
        "generateCertificateAuthority" => {
            let parsed: GeneratePayload = parse_payload(payload)?;
            let common_name = validate_common_name(parsed.common_name)?;
            let validity_days = parsed.validity_days.unwrap_or(DEFAULT_VALIDITY_DAYS);
            if !(1..=MAX_VALIDITY_DAYS).contains(&validity_days) {
                return Err(InvokeFailure::invalid_request(
                    "validityDays must be between 1 and 3650",
                ));
            }
            Request::Generate {
                common_name,
                validity_days,
            }
        }
        _ => {
            let parsed: IssueLeafPayload<'_> = parse_payload(payload)?;
            let hostname = validate_hostname(parsed.hostname)?;
            let certificate_pem = parse_pem_field(parsed.certificate_pem)?;
            let private_key_pem = Zeroizing::new(parse_pem_field(parsed.private_key_pem)?);
            Request::IssueTrustCheckLeaf {
                certificate_pem,
                private_key_pem,
                hostname,
            }
        }
    };
    Ok(Some(request))
}

fn invalid_payload() -> InvokeFailure {
    InvokeFailure::invalid_request("invalid CA payload")
}

fn parse_payload<'a, T: Deserialize<'a>>(value: &'a str) -> Result<T, InvokeFailure> {
    serde_json::from_str(value).map_err(|_| invalid_payload())
}

fn parse_pem_field(raw: &RawValue) -> Result<String, InvokeFailure> {
    let value = raw.get();
    check_json_string_limit(value, MAX_IDENTITY_PEM_BYTES).map_err(|_| invalid_payload())?;
    let text = serde_json::from_str::<String>(value).map_err(|_| invalid_payload())?;
    if text.trim().is_empty() || text.len() > MAX_IDENTITY_PEM_BYTES {
        return Err(invalid_payload());
    }
    Ok(text)
}

fn validate_common_name(raw: Option<String>) -> Result<String, InvokeFailure> {
    let Some(name) = raw else {
        return Ok(DEFAULT_COMMON_NAME.to_owned());
    };
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_COMMON_NAME_BYTES
        || trimmed.chars().any(char::is_control)
    {
        return Err(InvokeFailure::invalid_request("invalid CA commonName"));
    }
    Ok(trimmed.to_owned())
}

fn validate_hostname(raw: String) -> Result<String, InvokeFailure> {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty()
        || trimmed.len() > MAX_HOSTNAME_BYTES
        || trimmed.parse::<std::net::IpAddr>().is_ok()
        || !matches!(ServerName::try_from(trimmed), Ok(ServerName::DnsName(_)))
    {
        return Err(InvokeFailure::invalid_request(
            "invalid trust check hostname",
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

impl Request {
    pub(super) fn execute(self) -> Result<InvokeResponse, InvokeFailure> {
        match self {
            Self::Generate {
                common_name,
                validity_days,
            } => generate_ca(&common_name, validity_days),
            Self::IssueTrustCheckLeaf {
                certificate_pem,
                private_key_pem,
                hostname,
            } => issue_trust_check_leaf(&certificate_pem, &private_key_pem, &hostname),
        }
    }
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    let encoded = STANDARD.encode(der);
    let mut out = String::with_capacity(encoded.len() + encoded.len() / 64 + label.len() * 2 + 40);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

fn generate_ca(common_name: &str, validity_days: u32) -> Result<InvokeResponse, InvokeFailure> {
    let failed = || InvokeFailure::new("certificate authority generation failed");
    let now = ASN1Time::now().timestamp();
    let expires_at = now
        .checked_add(i64::from(validity_days) * 86_400)
        .ok_or_else(failed)?;
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|_| failed())?;
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.not_before = ASN1Time::from_timestamp(now - CLOCK_SKEW_SECS)
        .map_err(|_| failed())?
        .to_datetime();
    params.not_after = ASN1Time::from_timestamp(expires_at)
        .map_err(|_| failed())?
        .to_datetime();
    params.use_authority_key_identifier_extension = true;
    params.key_identifier_method = KeyIdMethod::Sha256;

    let certificate = params.self_signed(&key).map_err(|_| failed())?;
    let certificate_pem = encode_pem("CERTIFICATE", certificate.der().as_ref());
    let certificate_der_base64 = STANDARD.encode(certificate.der().as_ref());
    let key_der = Zeroizing::new(key.serialize_der());
    let private_key_pem = Zeroizing::new(encode_pem("PRIVATE KEY", &key_der));

    Ok(InvokeResponse::sensitive_ca(
        SensitiveResponse::CertificateAuthority {
            certificate_pem,
            certificate_der_base64,
            private_key_pem,
            created_at: now,
            expires_at,
        },
    ))
}

fn issue_trust_check_leaf(
    certificate_pem: &str,
    private_key_pem: &str,
    hostname: &str,
) -> Result<InvokeResponse, InvokeFailure> {
    let invalid = || InvokeFailure::invalid_request("invalid certificate authority material");
    let mut certificates = CertificateDer::pem_slice_iter(certificate_pem.as_bytes());
    let ca_der = certificates
        .next()
        .ok_or_else(invalid)?
        .map_err(|_| invalid())?;
    if certificates.next().is_some() {
        return Err(invalid());
    }
    let (remaining, parsed) = parse_x509_certificate(ca_der.as_ref()).map_err(|_| invalid())?;
    if !remaining.is_empty()
        || !parsed.validity().is_valid()
        || !parsed
            .basic_constraints()
            .map_err(|_| invalid())?
            .is_some_and(|ext| ext.value.ca)
        || parsed
            .key_usage()
            .map_err(|_| invalid())?
            .is_some_and(|ext| !ext.value.key_cert_sign())
    {
        return Err(invalid());
    }
    let private_der =
        PrivateKeyDer::from_pem_slice(private_key_pem.as_bytes()).map_err(|_| invalid())?;
    let ca_key = KeyPair::try_from(&private_der).map_err(|_| invalid())?;
    if ca_key.subject_public_key_info() != parsed.public_key().raw {
        return Err(invalid());
    }
    let ca_not_before = parsed.validity().not_before.timestamp();
    let ca_not_after = parsed.validity().not_after.timestamp();
    let now = ASN1Time::now().timestamp();
    let leaf_not_before = (now - CLOCK_SKEW_SECS).max(ca_not_before);
    let leaf_not_after = (now + LEAF_CHECK_LIFETIME_SECS).min(ca_not_after);
    if leaf_not_after <= leaf_not_before {
        return Err(invalid());
    }

    let issuer = Issuer::from_ca_cert_der(&ca_der, ca_key).map_err(|_| invalid())?;
    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|_| invalid())?;
    let mut params = CertificateParams::new(vec![hostname.to_owned()]).map_err(|_| invalid())?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, hostname);
    params.distinguished_name = dn;
    params.not_before = ASN1Time::from_timestamp(leaf_not_before)
        .map_err(|_| invalid())?
        .to_datetime();
    params.not_after = ASN1Time::from_timestamp(leaf_not_after)
        .map_err(|_| invalid())?
        .to_datetime();
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.use_authority_key_identifier_extension = true;

    let leaf = params
        .signed_by(&leaf_key, &issuer)
        .map_err(|_| invalid())?;
    Ok(InvokeResponse::success(json!({
        "certificateDerBase64": STANDARD.encode(leaf.der().as_ref()),
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn invoke(request: &str) -> Value {
        serde_json::from_slice(&super::super::invoke_bytes(request.as_bytes())).unwrap()
    }

    #[test]
    fn generates_rfc5280_ca_and_issues_trust_check_leaf() {
        let generated = invoke(r#"{"method":"generateCertificateAuthority","payload":{}}"#);
        assert_eq!(generated["success"], true);
        let data = &generated["data"];
        let cert_pem = data["certificatePem"].as_str().unwrap();
        let key_pem = data["privateKeyPem"].as_str().unwrap();
        let cert_der = STANDARD
            .decode(data["certificateDerBase64"].as_str().unwrap())
            .unwrap();
        let created_at = data["createdAt"].as_i64().unwrap();
        let expires_at = data["expiresAt"].as_i64().unwrap();
        assert_eq!(
            expires_at - created_at,
            i64::from(DEFAULT_VALIDITY_DAYS) * 86_400
        );

        // Verify parsed CA extensions & Core MITM compatibility.
        let (remaining, parsed) = parse_x509_certificate(&cert_der).unwrap();
        assert!(remaining.is_empty());
        assert!(parsed.basic_constraints().unwrap().unwrap().value.ca);
        assert!(parsed.key_usage().unwrap().unwrap().value.key_cert_sign());
        let has_ski = parsed.extensions().iter().any(|ext| {
            matches!(
                ext.parsed_extension(),
                x509_parser::extensions::ParsedExtension::SubjectKeyIdentifier(_)
            )
        });
        assert!(
            has_ski,
            "CA certificate should include SubjectKeyIdentifier"
        );

        // Verify trust-check leaf issuance using the generated CA.
        let leaf_request = json!({
            "method": "issueTrustCheckLeaf",
            "payload": {
                "certificatePem": cert_pem,
                "privateKeyPem": key_pem,
                "hostname": "volevpn-trust-check.invalid",
            }
        });
        let leaf_response = invoke(&leaf_request.to_string());
        assert_eq!(leaf_response["success"], true);
        let leaf_der = STANDARD
            .decode(
                leaf_response["data"]["certificateDerBase64"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
        let (leaf_rem, leaf_parsed) = parse_x509_certificate(&leaf_der).unwrap();
        assert!(leaf_rem.is_empty());
        assert!(!leaf_parsed.is_ca());
        let san = leaf_parsed.subject_alternative_name().unwrap().unwrap();
        assert!(
            !san.critical,
            "SAN must not be critical when Subject DN is non-empty"
        );
        assert!(
            leaf_parsed
                .extended_key_usage()
                .unwrap()
                .unwrap()
                .value
                .server_auth
        );
        assert!(
            leaf_parsed
                .verify_signature(Some(parsed.public_key()))
                .is_ok()
        );
    }

    #[test]
    fn rejects_mismatched_key_and_invalid_inputs_without_echoing_secrets() {
        let ca1 = invoke(r#"{"method":"generateCertificateAuthority","payload":{}}"#);
        let ca2 = invoke(r#"{"method":"generateCertificateAuthority","payload":{}}"#);
        let bad_request = json!({
            "method": "issueTrustCheckLeaf",
            "payload": {
                "certificatePem": ca1["data"]["certificatePem"].as_str().unwrap(),
                "privateKeyPem": ca2["data"]["privateKeyPem"].as_str().unwrap(),
                "hostname": "volevpn-trust-check.invalid",
            }
        });
        let resp = invoke(&bad_request.to_string());
        assert_eq!(resp["success"], false);
        assert!(!resp.to_string().contains("BEGIN PRIVATE KEY"));

        let bad_host = json!({
            "method": "issueTrustCheckLeaf",
            "payload": {
                "certificatePem": ca1["data"]["certificatePem"].as_str().unwrap(),
                "privateKeyPem": ca1["data"]["privateKeyPem"].as_str().unwrap(),
                "hostname": "127.0.0.1",
            }
        });
        assert_eq!(invoke(&bad_host.to_string())["success"], false);
    }
}
