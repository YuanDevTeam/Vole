//! Stateless AGE operations for native hosts.
use super::{
    EmptyPayload, InvokeFailure, InvokeResponse, RawRequestEnvelope, check_json_string_limit,
};
use crate::resource::age_provider::decrypt_x25519;
use age::{secrecy::ExposeSecret, x25519::Identity};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::{json, value::RawValue};
use std::{
    borrow::Cow,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const MAX_PRIVATE_KEY_BYTES: usize = 200;
const MAX_CIPHERTEXT_BYTES: usize = 16 * 1024 * 1024;
const MAX_CIPHERTEXT_BASE64_BYTES: usize = MAX_CIPHERTEXT_BYTES.div_ceil(3) * 4;
const MAX_PLAINTEXT_BYTES: usize = 8 * 1024 * 1024;
const MAX_OVERHEAD: usize = 64 * 1024;
const DECRYPT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct IdentityPayload<'a> {
    #[serde(borrow)]
    private_key: &'a RawValue,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DecryptPayload<'a> {
    #[serde(borrow)]
    private_key: &'a RawValue,
    #[serde(borrow)]
    ciphertext_base64: &'a RawValue,
    maximum_plaintext_bytes: usize,
}

pub(super) enum Request {
    Generate,
    Derive(Identity),
    Decrypt {
        identity: Identity,
        ciphertext: Vec<u8>,
        maximum_plaintext_bytes: usize,
    },
}

#[derive(Serialize)]
#[serde(untagged)]
pub(super) enum SensitiveResponse {
    Identity {
        #[serde(rename = "privateKey", serialize_with = "serialize_secret")]
        private_key: Zeroizing<String>,
        recipient: String,
    },
    Plaintext {
        #[serde(rename = "plaintextBase64", serialize_with = "serialize_secret")]
        plaintext_base64: Zeroizing<String>,
    },
}

impl SensitiveResponse {
    pub(super) fn text_bytes(&self) -> usize {
        match self {
            Self::Identity {
                private_key,
                recipient,
            } => private_key.len() + recipient.len(),
            Self::Plaintext { plaintext_base64 } => plaintext_base64.len(),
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
    if raw.method.get().len() > 6 * "generateAgeIdentity".len() + 2 {
        return Ok(None);
    }
    let Ok(method) = serde_json::from_str::<String>(raw.method.get()) else {
        return Ok(None);
    };
    let payload = raw.payload.get();
    let payload_limit = match method.as_str() {
        "generateAgeIdentity" | "deriveAgeRecipient" => MAX_OVERHEAD,
        // A single ASCII Base64 character can occupy up to 6 JSON bytes.
        "decryptAge" => 6 * MAX_CIPHERTEXT_BASE64_BYTES + MAX_OVERHEAD,
        _ => return Ok(None),
    };
    if raw.instance_id.is_some() {
        return Err(InvokeFailure::invalid_request(
            "instanceId must be omitted for AGE operations",
        ));
    }
    if payload.len() > payload_limit || envelope_len - payload.len() > MAX_OVERHEAD {
        return Err(InvokeFailure::invalid_request(
            "AGE request exceeds its input limit",
        ));
    }
    if !payload.starts_with('{') {
        return Err(invalid_payload());
    }
    let request = match method.as_str() {
        "generateAgeIdentity" => {
            let _: EmptyPayload = parse_payload(payload)?;
            Request::Generate
        }
        "deriveAgeRecipient" => {
            let payload: IdentityPayload<'_> = parse_payload(payload)?;
            Request::Derive(parse_identity(payload.private_key)?)
        }
        _ => {
            let payload: DecryptPayload<'_> = parse_payload(payload)?;
            if !(1..=MAX_PLAINTEXT_BYTES).contains(&payload.maximum_plaintext_bytes) {
                return Err(InvokeFailure::invalid_request(
                    "maximumPlaintextBytes must be between 1 and 8388608",
                ));
            }
            Request::Decrypt {
                identity: parse_identity(payload.private_key)?,
                ciphertext: parse_ciphertext(payload.ciphertext_base64)?,
                maximum_plaintext_bytes: payload.maximum_plaintext_bytes,
            }
        }
    };
    Ok(Some(request))
}

fn invalid_payload() -> InvokeFailure {
    InvokeFailure::invalid_request("invalid AGE payload")
}

fn parse_payload<'a, T: Deserialize<'a>>(value: &'a str) -> Result<T, InvokeFailure> {
    serde_json::from_str(value).map_err(|_| invalid_payload())
}

fn parse_identity(raw: &RawValue) -> Result<Identity, InvokeFailure> {
    fn invalid_key() -> InvokeFailure {
        InvokeFailure::invalid_request("invalid AGE X25519 identity")
    }

    let value = raw.get();
    check_json_string_limit(value, MAX_PRIVATE_KEY_BYTES).map_err(|_| invalid_key())?;
    let secret = Zeroizing::new(serde_json::from_str::<String>(value).map_err(|_| invalid_key())?);
    secret.trim().parse().map_err(|_| invalid_key())
}

fn parse_ciphertext(raw: &RawValue) -> Result<Vec<u8>, InvokeFailure> {
    fn invalid_ciphertext() -> InvokeFailure {
        InvokeFailure::invalid_request("invalid or oversized AGE ciphertext Base64")
    }

    let value = raw.get();
    check_json_string_limit(value, MAX_CIPHERTEXT_BASE64_BYTES)
        .map_err(|_| invalid_ciphertext())?;
    let encoded = if value.as_bytes().contains(&b'\\') {
        Cow::Owned(serde_json::from_str::<String>(value).map_err(|_| invalid_ciphertext())?)
    } else {
        // The length check above established the surrounding JSON quotes.
        Cow::Borrowed(&value[1..value.len() - 1])
    };
    let decoded = STANDARD
        .decode(encoded.as_bytes())
        .map_err(|_| invalid_ciphertext())?;
    if decoded.is_empty() || decoded.len() > MAX_CIPHERTEXT_BYTES {
        return Err(invalid_ciphertext());
    }
    Ok(decoded)
}

impl Request {
    pub(super) fn execute(self) -> Result<InvokeResponse, InvokeFailure> {
        Ok(match self {
            Self::Generate => {
                let identity = Identity::generate();
                let secret = identity.to_string();
                InvokeResponse::sensitive(SensitiveResponse::Identity {
                    private_key: Zeroizing::new(secret.expose_secret().to_owned()),
                    recipient: identity.to_public().to_string(),
                })
            }
            Self::Derive(identity) => {
                InvokeResponse::success(json!({ "recipient": identity.to_public().to_string() }))
            }
            Self::Decrypt {
                identity,
                ciphertext,
                maximum_plaintext_bytes,
            } => {
                let plaintext = decrypt_x25519(
                    &ciphertext,
                    identity,
                    Instant::now() + DECRYPT_TIMEOUT,
                    maximum_plaintext_bytes,
                )
                .map_err(|_| InvokeFailure::invalid_request("AGE decryption failed"))?;
                if plaintext.is_empty() {
                    return Err(InvokeFailure::invalid_request("AGE plaintext is empty"));
                }
                InvokeResponse::sensitive(SensitiveResponse::Plaintext {
                    plaintext_base64: Zeroizing::new(STANDARD.encode(&*plaintext)),
                })
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use std::io::Write;

    const FIXTURE_KEY: &str = include_str!("../../tests/fixtures/provider-age/x25519.key");
    const FIXTURE_ARMOR: &[u8] = include_bytes!("../../tests/fixtures/provider-age/x25519.age");
    const FIXTURE_PLAINTEXT: &[u8] =
        include_bytes!("../../tests/fixtures/provider-age/provider.yaml");

    fn invoke(request: &str) -> Value {
        serde_json::from_slice(&super::super::invoke_bytes(request.as_bytes())).unwrap()
    }

    fn decrypt(secret: &str, ciphertext: &[u8], limit: usize) -> Value {
        let request = json!({
            "method": "decryptAge",
            "payload": {
                "privateKey": secret,
                "ciphertextBase64": STANDARD.encode(ciphertext),
                "maximumPlaintextBytes": limit,
            },
        });
        invoke(&request.to_string())
    }

    fn assert_failure(value: &Value) {
        assert_eq!(value["success"], false);
        assert_eq!(value["data"], Value::Null);
        assert!(!value["error"].as_str().unwrap().is_empty());
        assert!(!value.to_string().contains(FIXTURE_KEY.trim()));
    }

    #[test]
    fn age_identity_generation_derivation_and_binary_decrypt_round_trip() {
        let result = invoke(r#"{"method":"generateAgeIdentity","payload":{}}"#);
        assert_eq!(result["success"], true);
        let private_key = result["data"]["privateKey"].as_str().unwrap();
        let recipient = result["data"]["recipient"].as_str().unwrap();
        let derived = invoke(
            &json!({
                "method": "deriveAgeRecipient",
                "payload": {"privateKey": format!(" \n{private_key}\r\n")},
            })
            .to_string(),
        );
        assert_eq!(
            derived,
            json!({"success":true,"data":{"recipient":recipient},"error":""})
        );

        let recipient: age::x25519::Recipient = recipient.parse().unwrap();
        let plaintext = "# 中文\r\nrules: ['MATCH,DIRECT']\r\n".as_bytes();
        let mut ciphertext = Vec::new();
        let encryptor = age::Encryptor::with_recipients(std::iter::once(&recipient as _)).unwrap();
        let mut writer = encryptor.wrap_output(&mut ciphertext).unwrap();
        writer.write_all(plaintext).unwrap();
        writer.finish().unwrap();

        let decrypted = decrypt(private_key, &ciphertext, plaintext.len());
        assert_eq!(
            decrypted["data"]["plaintextBase64"],
            STANDARD.encode(plaintext)
        );
        assert_failure(&decrypt(private_key, &ciphertext, plaintext.len() - 1));
        assert_failure(&decrypt(FIXTURE_KEY, &ciphertext, plaintext.len()));
        *ciphertext.last_mut().unwrap() ^= 1;
        assert_failure(&decrypt(private_key, &ciphertext, plaintext.len()));
    }

    #[test]
    fn age_decodes_official_armored_fixture_with_json_escaped_base64() {
        let body = STANDARD.encode(FIXTURE_ARMOR);
        let escaped_body = body.replace('L', "\\u004c").replace('/', "\\/");
        let result = invoke(&format!(
            r#"{{"method":"\u0064ecryptAge","payload":{{"privateKey":"{}","ciphertextBase64":"{escaped_body}","maximumPlaintextBytes":{}}}}}"#,
            FIXTURE_KEY.trim(),
            FIXTURE_PLAINTEXT.len(),
        ));
        assert_eq!(result["success"], true);
        assert_eq!(
            result["data"]["plaintextBase64"],
            STANDARD.encode(FIXTURE_PLAINTEXT)
        );
        assert_failure(&decrypt(FIXTURE_KEY, FIXTURE_PLAINTEXT, 128));
    }

    #[cfg(feature = "ffi")]
    #[test]
    fn age_sensitive_result_uses_the_shared_c_abi_and_free() {
        let request = c"{\"method\":\"generateAgeIdentity\",\"payload\":{}}";
        let pointer = unsafe { crate::ffi::VoleInvoke(request.as_ptr()) };
        assert!(!pointer.is_null());
        let data = unsafe { std::ffi::CStr::from_ptr(pointer) };
        let result: Result<Value, _> = serde_json::from_slice(data.to_bytes());
        unsafe { crate::ffi::VoleFree(pointer) };
        let result = result.unwrap();
        assert_eq!(result["success"], true);
        assert!(
            result["data"]["privateKey"]
                .as_str()
                .unwrap()
                .starts_with("AGE-SECRET-KEY-1")
        );
    }

    #[test]
    fn age_envelopes_payloads_and_limits_are_strict_and_errors_are_redacted() {
        for request in [
            r#"{"method":"generateAgeIdentity"}"#,
            r#"{"method":"generateAgeIdentity","payload":null}"#,
            r#"{"method":"generateAgeIdentity","payload":[]}"#,
            r#"{"method":"generateAgeIdentity","payload":{},"instanceId":null}"#,
            r#"{"method":"generateAgeIdentity","payload":{},"instanceId":"1"}"#,
            r#"{"method":"generateAgeIdentity","payload":{},"instanceId":null,"instanceId":null}"#,
            r#"{"method":"generateAgeIdentity","payload":{"extra":"sensitive-fixture"}}"#,
            r#"{"method":"deriveAgeRecipient","payload":{"privateKey":"sensitive-fixture"}}"#,
            r#"{"method":"deriveAgeRecipient","payload":["sensitive-fixture"]}"#,
            r#"{"method":"deriveAgeRecipient","payload":{"privateKey":"sensitive-fixture","privateKey":"sensitive-fixture"}}"#,
            r#"{"method":"deriveAgeRecipient","payload":{"privateKey":{"sensitive-fixture":1}}}"#,
            r#"{"method":"deriveAgeRecipient","payload":{"sensitive-fixture":"secret"}}"#,
            r#"{"sensitive-fixture":true,"method":"deriveAgeRecipient","payload":{}}"#,
            r#"{"method":"decryptAge","payload":{},"sensitive-fixture":true}"#,
        ] {
            let result = invoke(request);
            assert_failure(&result);
            assert!(!result.to_string().contains("sensitive-fixture"));
        }

        let padded_key = format!(
            "{}{}",
            FIXTURE_KEY.trim(),
            " ".repeat(MAX_PRIVATE_KEY_BYTES)
        );
        assert_failure(&invoke(
            &json!({"method":"deriveAgeRecipient","payload":{"privateKey":padded_key}}).to_string(),
        ));
        for limit in [0, MAX_PLAINTEXT_BYTES + 1] {
            assert_failure(&decrypt(FIXTURE_KEY, FIXTURE_ARMOR, limit));
        }
        for base64 in ["", "!", "eA", "===="] {
            assert_failure(&invoke(
                &json!({"method":"decryptAge","payload":{"privateKey":FIXTURE_KEY,"ciphertextBase64":base64,"maximumPlaintextBytes":16}})
                    .to_string(),
            ));
        }

        let at_limit = STANDARD.encode(vec![0; MAX_CIPHERTEXT_BYTES]);
        let over_limit = STANDARD.encode(vec![0; MAX_CIPHERTEXT_BYTES + 1]);
        assert_eq!(at_limit.len(), over_limit.len());
        let accepted = serde_json::value::to_raw_value(&at_limit).unwrap();
        let rejected = serde_json::value::to_raw_value(&over_limit).unwrap();
        assert_eq!(
            parse_ciphertext(&accepted).unwrap().len(),
            MAX_CIPHERTEXT_BYTES
        );
        assert!(parse_ciphertext(&rejected).is_err());
    }
}
